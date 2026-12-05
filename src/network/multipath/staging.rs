use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read as _, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};

#[cfg(all(test, unix))]
mod tests;
#[cfg(unix)]
mod verification;
#[cfg(unix)]
use crate::network::causal::ContentMismatch;
#[cfg(unix)]
use verification::Verification;

#[cfg(target_os = "linux")]
use crate::storage::PayloadBatch;
#[cfg(unix)]
use crate::{network::transfer::discard_mismatched_partial, types::FileStamp};

use super::{
    super::{
        state::ActiveShare,
        transfer::{check_partial, copy_partial, ensure_partial_file, partial_path, partial_size},
        wire::{TransferFile, validate_transfer_file_shapes},
    },
    delta::{DeltaPlan, DeltaSource},
    scheduler::ChunkKey,
};

struct DeltaScratch(PathBuf);

impl Drop for DeltaScratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) struct StagedFile {
    file: TransferFile,
    partial: PathBuf,
    prefix: u64,
    remaining: u64,
    output: Option<File>,
    scratch: Option<(PathBuf, File)>,
    ranges: BTreeMap<u64, u64>,
    delta: Option<DeltaScratch>,
    delta_source: Option<DeltaSource>,
    #[cfg(unix)]
    streaming: Option<(Verification, FileStamp)>,
}

pub(super) enum InstallOutcome {
    Installed,
    #[cfg(target_os = "linux")]
    Pending(VerifiedPartial),
}

#[cfg(unix)]
pub(super) struct VerifiedPartial {
    file: TransferFile,
    path: PathBuf,
    stamp: FileStamp,
    index: Option<Vec<u8>>,
    _delta: Option<DeltaScratch>,
}

#[cfg(unix)]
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
                share.causal_object_checks.record_promotion(
                    share,
                    &self.file.sha256,
                    &self.stamp,
                )?;
                if let Some(index) = &self.index {
                    share
                        .paths
                        .save_object_index(share.share_id, &self.file.sha256, index);
                }
                Ok(())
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
        remove_stale_scratch(&partial.with_extension("delta"))?;
        remove_stale_scratch(&partial.with_extension("assembled"))?;
        let mut output = ensure_partial_file(&partial, file.offset)?;
        output.seek(SeekFrom::Start(file.offset))?;
        #[cfg(unix)]
        let streaming = if file.offset == 0
            && let Some(worker) = Verification::start(&output, file.size, &file.sha256)
        {
            FileStamp::new(&output.metadata()?).map(|stamp| (worker, stamp))
        } else {
            None
        };
        Ok(Self {
            prefix: file.offset,
            remaining: file.size - file.offset,
            file,
            partial,
            output: Some(output),
            scratch: None,
            ranges: BTreeMap::new(),
            delta: None,
            delta_source: None,
            #[cfg(unix)]
            streaming,
        })
    }

    pub(super) fn with_delta(
        share: &Arc<ActiveShare>,
        object: usize,
        file: TransferFile,
        plan: &DeltaPlan,
    ) -> Result<Self> {
        let path = partial_path(share, &file.path, &file.sha256).with_extension("delta");
        remove_stale_scratch(&path)?;
        let output = ensure_partial_file(&path, 0)?;
        let delta = DeltaScratch(path.clone());
        let delta_source = plan.open(share, &output, file.size)?;
        let remaining = plan
            .missing
            .iter()
            .map(|&offset| {
                u64::from(
                    ChunkKey::at(object, &file, offset)
                        .expect("aligned delta range")
                        .length,
                )
            })
            .sum();
        Ok(Self {
            file,
            partial: path,
            prefix: 0,
            remaining,
            output: Some(output),
            scratch: None,
            ranges: BTreeMap::new(),
            delta: Some(delta),
            delta_source: Some(delta_source),
            #[cfg(unix)]
            streaming: None,
        })
    }

    pub(super) const fn complete(&self) -> bool {
        self.remaining == 0
    }

    pub(super) const fn remaining(&self) -> u64 {
        self.remaining
    }

    pub(super) fn write(&mut self, key: ChunkKey, data: &[u8]) -> Result<()> {
        ensure!(
            data.len() == key.length as usize
                && ChunkKey::at(key.object, &self.file, key.offset) == Some(key),
            "unexpected staged chunk range"
        );
        if self.delta.is_some() {
            let output = self.output.as_mut().expect("staging output is open");
            output.seek(SeekFrom::Start(key.offset))?;
            output.write_all(data)?;
            self.remaining -= u64::from(key.length);
            return Ok(());
        }
        #[cfg(unix)]
        if let Some((_, stamp)) = &self.streaming
            && FileStamp::new(
                &self
                    .output
                    .as_ref()
                    .expect("staging output is open")
                    .metadata()?,
            ) != Some(*stamp)
        {
            self.streaming = None;
        }
        if key.offset < self.prefix
            || self
                .ranges
                .range(..=key.offset)
                .next_back()
                .is_some_and(|(_, &end)| end >= key.end())
        {
            return self.advance_prefix();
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
        self.advance_prefix()
    }

    fn advance_prefix(&mut self) -> Result<()> {
        self.extend_prefix()?;
        #[cfg(unix)]
        if let Some((worker, stamp)) = &mut self.streaming {
            *stamp = FileStamp::new(
                &self
                    .output
                    .as_ref()
                    .expect("staging output is open")
                    .metadata()?,
            )
            .context("invalid transfer partial")?;
            worker.advance(self.prefix);
        }
        Ok(())
    }

    pub(super) fn prepare(self, share: &ActiveShare, batch: bool) -> Result<InstallOutcome> {
        ensure!(self.complete(), "transfer completed with missing chunks");
        #[cfg(target_os = "linux")]
        if batch && self.file.offset == 0 {
            return self
                .verify_with_base(share, false)
                .map(InstallOutcome::Pending);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = batch;
        #[cfg(unix)]
        {
            let partial = self.verify_with_base(share, true)?;
            share.paths.prepare_object_batch(share.share_id)?;
            partial.promote(share)?;
            share.paths.flush_objects(share.share_id)?;
        }
        #[cfg(not(unix))]
        {
            let mut staged = self;
            if let Some(base) = staged.delta_source.take().and_then(|delta| delta.base) {
                let mut patch = staged.output.take().expect("staging output is open");
                let index = share.causal_object_checks.write_verified(
                    share,
                    &staged.file.sha256,
                    |output| {
                        check_partial(
                            &staged.partial,
                            &staged.file,
                            base.reader(&mut patch),
                            output,
                        )
                    },
                )?;
                if let Some(index) = index {
                    share
                        .paths
                        .save_object_index(share.share_id, &staged.file.sha256, &index);
                }
            } else {
                drop(staged.output.take());
                install_partial(share, &staged.file, &staged.partial)?;
            }
        }
        Ok(InstallOutcome::Installed)
    }

    #[cfg(unix)]
    fn verify_with_base(mut self, share: &ActiveShare, sync: bool) -> Result<VerifiedPartial> {
        let check = self
            .delta_source
            .as_mut()
            .and_then(|delta| delta.check.take());
        if let Some(check) = check
            && std::thread::available_parallelism().is_ok_and(|n| n.get() > 1)
        {
            return std::thread::scope(|scope| {
                let _ = std::thread::Builder::new().spawn_scoped(scope, move || check.warm(share));
                self.verify(sync)
            });
        }
        self.verify(sync)
    }

    #[cfg(unix)]
    fn verify(mut self, sync: bool) -> Result<VerifiedPartial> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let started = std::time::Instant::now();
        let mut input = self.output.take().expect("staging output is open");
        let assembled = if let Some(base) = self.delta_source.take().and_then(|delta| delta.base) {
            let path = self.partial.with_extension("assembled");
            remove_stale_scratch(&path)?;
            let mut output = ensure_partial_file(&path, 0)?;
            let assembly = DeltaScratch(path.clone());
            let index = check_partial(&path, &self.file, base.reader(&mut input), &mut output)?;
            input = output;
            self.partial = path;
            self.delta = Some(assembly);
            Some(index)
        } else {
            None
        };
        let mut metadata = input.metadata()?;
        ensure!(
            metadata.nlink() == 1,
            "transfer partial has additional links"
        );
        if metadata.permissions().mode() & 0o7777 != 0o600 {
            input.set_permissions(fs::Permissions::from_mode(0o600))?;
            metadata = input.metadata()?;
        }
        let before = FileStamp::new(&metadata).context("invalid transfer partial")?;
        if before.size != self.file.size {
            return Err(discard_mismatched_partial(&self.partial, &self.file)?.into());
        }
        let index = if let Some(index) = assembled {
            index
        } else if let Some((worker, stamp)) = self.streaming.take()
            && stamp == before
        {
            match worker.finish() {
                Err(error) if error.is::<ContentMismatch>() => {
                    return Err(discard_mismatched_partial(&self.partial, &self.file)?.into());
                }
                result => result?,
            }
        } else {
            input.rewind()?;
            check_partial(&self.partial, &self.file, &input, &mut std::io::sink())?
        };
        let verification = started.elapsed();
        if sync {
            input.sync_all()?;
        }
        if self.file.size >= 4 * 1024 * 1024 {
            tracing::debug!(bytes = self.file.size, ?verification, elapsed = ?started.elapsed(), "staged object verified");
        }
        ensure!(
            FileStamp::new(&input.metadata()?) == Some(before),
            "transfer partial changed during verification"
        );
        Ok(VerifiedPartial {
            file: self.file.clone(),
            path: self.partial.clone(),
            stamp: before,
            index,
            _delta: self.delta.take(),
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

    fn extend_prefix(&mut self) -> Result<()> {
        let Some(&end) = self.ranges.get(&self.prefix) else {
            return Ok(());
        };
        let (_, input) = self
            .scratch
            .as_mut()
            .context("missing out-of-order staging file")?;
        let output = self.output.as_mut().expect("staging output is open");
        input.seek(SeekFrom::Start(self.prefix - self.file.offset))?;
        ensure!(
            io::copy(&mut input.take(end - self.prefix), output)? == end - self.prefix,
            "staging range was truncated"
        );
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
        drop(self.output.take());
        if let Some((path, file)) = self.scratch.take() {
            drop(file);
            let _ = fs::remove_file(path);
        }
    }
}

fn install_partial(share: &ActiveShare, file: &TransferFile, partial: &Path) -> Result<()> {
    let index = share
        .causal_object_checks
        .write_verified(share, &file.sha256, |output| {
            copy_partial(partial, file, output)
        })?;
    if let Some(index) = index {
        share
            .paths
            .save_object_index(share.share_id, &file.sha256, &index);
    }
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
