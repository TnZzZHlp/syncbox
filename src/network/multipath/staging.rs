use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};

#[cfg(target_os = "linux")]
use crate::{network::transfer::check_partial, storage::PayloadBatch, types::FileStamp};

use super::{
    super::{
        HASH_BUFFER_BYTES,
        state::ActiveShare,
        transfer::{copy_partial, ensure_partial_file, partial_path, partial_size},
        wire::{TransferFile, validate_transfer_file_shapes},
    },
    scheduler::ChunkKey,
};

pub(super) struct StagedFile {
    file: TransferFile,
    partial: PathBuf,
    prefix: u64,
    remaining: u64,
    output: Option<File>,
    scratch: Option<(PathBuf, File)>,
    ranges: BTreeMap<u64, u64>,
}

pub(super) enum InstallOutcome {
    Installed,
    #[cfg(target_os = "linux")]
    Pending(VerifiedPartial),
}

#[cfg(target_os = "linux")]
pub(super) struct VerifiedPartial {
    file: TransferFile,
    path: PathBuf,
    stamp: FileStamp,
}

#[cfg(target_os = "linux")]
impl VerifiedPartial {
    fn promote(&self, share: &ActiveShare) -> Result<()> {
        ensure!(
            FileStamp::new(&fs::symlink_metadata(&self.path)?) == Some(self.stamp),
            "verified transfer partial changed before publication"
        );
        match share
            .paths
            .promote_object(share.share_id, &self.file.sha256, &self.path)
        {
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::CrossesDevices) =>
            {
                install_partial(share, &self.file, &self.path)
            }
            Err(error) => Err(error),
            Ok(()) => {
                share
                    .causal_object_checks
                    .record_promotion(share, &self.file.sha256, &self.stamp)
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn publish_batch<'a>(
    share: &ActiveShare,
    payloads: &mut Option<PayloadBatch>,
    files: impl IntoIterator<Item = &'a VerifiedPartial>,
) -> Result<Vec<Result<()>>> {
    let batch = payloads
        .as_ref()
        .context("staged object batch previously failed to flush")?;
    if let Err(error) = batch.flush() {
        *payloads = None;
        return Err(error);
    }
    share.paths.prepare_object_batch(share.share_id)?;
    let result = files.into_iter().map(|file| file.promote(share)).collect();
    share
        .causal_objects_dirty
        .store(true, std::sync::atomic::Ordering::Release);
    share.paths.flush_objects(share.share_id)?;
    Ok(result)
}

impl StagedFile {
    pub(super) fn new(share: &Arc<ActiveShare>, file: TransferFile) -> Result<Self> {
        validate_transfer_file_shapes(std::slice::from_ref(&file))?;
        let partial = partial_path(share, &file.path, &file.sha256);
        let available = partial_size(share, &file.path, &file.sha256, file.size)?;
        ensure!(
            available >= file.offset,
            "transfer partial no longer contains its resume prefix"
        );
        remove_stale_scratch(&partial.with_extension("ranges"))?;
        let mut output = ensure_partial_file(&partial, file.offset)?;
        output.seek(SeekFrom::Start(file.offset))?;
        Ok(Self {
            prefix: file.offset,
            remaining: file.size - file.offset,
            file,
            partial,
            output: Some(output),
            scratch: None,
            ranges: BTreeMap::new(),
        })
    }

    pub(super) const fn complete(&self) -> bool {
        self.prefix == self.file.size
    }

    pub(super) const fn remaining(&self) -> u64 {
        self.remaining
    }

    pub(super) fn write(&mut self, key: ChunkKey, data: &[u8], buffer: &mut Vec<u8>) -> Result<()> {
        ensure!(
            data.len() == key.length as usize
                && ChunkKey::at(key.object, &self.file, key.offset) == Some(key),
            "unexpected staged chunk range"
        );
        if key.offset < self.prefix
            || self
                .ranges
                .range(..=key.offset)
                .next_back()
                .is_some_and(|(_, &end)| end >= key.end())
        {
            return self.extend_prefix(buffer);
        }
        if key.offset == self.prefix {
            self.output
                .as_mut()
                .expect("staging output is open")
                .write_all(data)?;
            self.prefix = key.end();
        } else {
            self.write_ahead(key, data)?;
        }
        self.remaining -= u64::from(key.length);
        self.extend_prefix(buffer)
    }

    pub(super) fn prepare(mut self, share: &ActiveShare, batch: bool) -> Result<InstallOutcome> {
        ensure!(self.complete(), "transfer completed with missing chunks");
        #[cfg(target_os = "linux")]
        if batch && self.file.offset == 0 {
            return self.verify_fresh().map(InstallOutcome::Pending);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = batch;
        drop(self.output.take());
        install_partial(share, &self.file, &self.partial)?;
        Ok(InstallOutcome::Installed)
    }

    #[cfg(target_os = "linux")]
    fn verify_fresh(mut self) -> Result<VerifiedPartial> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let mut input = self.output.take().expect("staging output is open");
        let mut metadata = input.metadata()?;
        if metadata.permissions().mode() & 0o7777 != 0o600 {
            input.set_permissions(fs::Permissions::from_mode(0o600))?;
            metadata = input.metadata()?;
        }
        ensure!(
            metadata.nlink() == 1,
            "transfer partial has additional links"
        );
        let before = FileStamp::new(&metadata).context("invalid transfer partial")?;
        ensure!(
            before.size == self.file.size,
            "transfer partial has an invalid size"
        );
        input.rewind()?;
        check_partial(&self.partial, &self.file, &input, &mut std::io::sink())?;
        ensure!(
            FileStamp::new(&input.metadata()?) == Some(before),
            "transfer partial changed during verification"
        );
        Ok(VerifiedPartial {
            file: self.file.clone(),
            path: self.partial.clone(),
            stamp: before,
        })
    }

    pub(super) fn discard(mut self) -> Result<()> {
        drop(self.output.take());
        fs::remove_file(&self.partial)?;
        Ok(())
    }

    fn write_ahead(&mut self, key: ChunkKey, data: &[u8]) -> Result<()> {
        if self.scratch.is_none() {
            let path = self.partial.with_extension("ranges");
            let file = ensure_partial_file(&path, 0)?;
            self.scratch = Some((path, file));
        }
        let (_, scratch) = self.scratch.as_mut().expect("scratch file is open");
        scratch.seek(SeekFrom::Start(key.offset - self.file.offset))?;
        scratch.write_all(data)?;
        let mut start = key.offset;
        let mut end = key.end();
        if let Some((&previous, _)) = self
            .ranges
            .range(..start)
            .next_back()
            .filter(|&(_, &end)| end == start)
        {
            self.ranges.remove(&previous);
            start = previous;
        }
        if let Some(next) = self.ranges.remove(&end) {
            end = next;
        }
        self.ranges.insert(start, end);
        Ok(())
    }

    fn extend_prefix(&mut self, buffer: &mut Vec<u8>) -> Result<()> {
        let Some(&end) = self.ranges.get(&self.prefix) else {
            return Ok(());
        };
        let (_, input) = self
            .scratch
            .as_mut()
            .context("missing out-of-order staging file")?;
        let output = self.output.as_mut().expect("staging output is open");
        input.seek(SeekFrom::Start(self.prefix - self.file.offset))?;
        buffer.resize(HASH_BUFFER_BYTES, 0);
        let mut remaining = end - self.prefix;
        while remaining != 0 {
            let count = usize::try_from(remaining.min(buffer.len() as u64))?;
            input.read_exact(&mut buffer[..count])?;
            output.write_all(&buffer[..count])?;
            remaining -= count as u64;
        }
        self.ranges.remove(&self.prefix);
        self.prefix = end;
        if self.ranges.is_empty() {
            input.set_len(0)?;
        }
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if let Some((path, file)) = self.scratch.take() {
            drop(file);
            let _ = fs::remove_file(path);
        }
    }
}

fn install_partial(share: &ActiveShare, file: &TransferFile, partial: &Path) -> Result<()> {
    share
        .causal_object_checks
        .write_verified(share, &file.sha256, |output| {
            copy_partial(partial, file, output)
        })?;
    fs::remove_file(partial)?;
    Ok(())
}

fn remove_stale_scratch(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            fs::remove_file(path).context("unable to remove stale out-of-order staging file")
        }
        Ok(_) => anyhow::bail!("out-of-order staging path is not a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("unable to inspect out-of-order staging file"),
    }
}
