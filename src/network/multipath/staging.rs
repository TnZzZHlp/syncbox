use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};

use super::{
    super::{
        HASH_BUFFER_BYTES,
        causal::copy_verified,
        state::ActiveShare,
        transfer::{ensure_partial_file, partial_path, partial_size, verify_partial},
        wire::{TransferFile, validate_transfer_file_shapes},
    },
    scheduler::ChunkKey,
};

pub(super) struct StagedFile {
    file: TransferFile,
    partial: PathBuf,
    prefix: u64,
    scratch: Option<PathBuf>,
    ranges: BTreeMap<u64, u64>,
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
        ensure_partial_file(&partial, file.offset)?;
        Ok(Self {
            prefix: file.offset,
            file,
            partial,
            scratch: None,
            ranges: BTreeMap::new(),
        })
    }

    pub(super) const fn complete(&self) -> bool {
        self.prefix == self.file.size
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
            let mut output = ensure_partial_file(&self.partial, self.prefix)?;
            output.seek(SeekFrom::Start(self.prefix))?;
            output.write_all(data)?;
            self.prefix = key.end();
        } else {
            self.write_ahead(key, data)?;
        }
        self.extend_prefix(buffer)
    }

    pub(super) fn verify(&self) -> Result<()> {
        ensure!(self.complete(), "transfer completed with missing chunks");
        ensure_partial_file(&self.partial, self.prefix)?.sync_all()?;
        verify_partial(&self.partial, &self.file, &mut Vec::new())
    }

    pub(super) fn install(self, share: &ActiveShare) -> Result<()> {
        self.verify()?;
        let input = File::open(&self.partial)?;
        share
            .paths
            .write_object(share.share_id, &self.file.sha256, |output| {
                copy_verified(input, output, self.file.size, &self.file.sha256)
            })?;
        fs::remove_file(&self.partial)?;
        Ok(())
    }

    pub(super) fn discard(self) -> Result<()> {
        fs::remove_file(&self.partial)?;
        Ok(())
    }

    fn write_ahead(&mut self, key: ChunkKey, data: &[u8]) -> Result<()> {
        let mut scratch = if let Some(path) = &self.scratch {
            open_scratch(path)?
        } else {
            let path = self.partial.with_extension("ranges");
            let file = ensure_partial_file(&path, 0)?;
            self.scratch = Some(path);
            file
        };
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
        let mut input = open_scratch(
            self.scratch
                .as_deref()
                .context("missing out-of-order staging file")?,
        )?;
        let mut output = ensure_partial_file(&self.partial, self.prefix)?;
        input.seek(SeekFrom::Start(self.prefix - self.file.offset))?;
        output.seek(SeekFrom::Start(self.prefix))?;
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
        if let Some(path) = &self.scratch {
            let _ = fs::remove_file(path);
        }
    }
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

fn open_scratch(path: &Path) -> Result<File> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "out-of-order staging path is not a regular file"
    );
    Ok(OpenOptions::new().read(true).write(true).open(path)?)
}
