use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use tokio::sync::OwnedMutexGuard;

use super::{
    super::{
        HASH_BUFFER_BYTES,
        state::ActiveShare,
        transfer::{
            CompletedFile, ensure_partial_file, partial_path, partial_size, verify_partial,
        },
        wire::{TransferFile, validate_transfer_file_shapes},
    },
    scheduler::ChunkKey,
};

pub(super) struct StagedWriter {
    files: Vec<StagedFile>,
    buffer: Vec<u8>,
}

struct StagedFile {
    file: TransferFile,
    partial: PathBuf,
    prefix: u64,
    scratch: Option<PathBuf>,
    ranges: BTreeMap<u64, u64>,
}

impl StagedWriter {
    pub(super) fn new(share: &Arc<ActiveShare>, files: &[TransferFile]) -> Result<Self> {
        validate_transfer_file_shapes(files)?;
        let files = files
            .iter()
            .map(|file| {
                let partial = partial_path(share, &file.path, &file.sha256);
                let available = partial_size(share, &file.path, &file.sha256, file.size)?;
                ensure!(
                    available >= file.offset,
                    "transfer partial no longer contains its resume prefix"
                );
                remove_stale_scratch(&partial.with_extension("ranges"))?;
                ensure_partial_file(&partial, file.offset)?;
                Ok(StagedFile {
                    file: file.clone(),
                    partial,
                    prefix: file.offset,
                    scratch: None,
                    ranges: BTreeMap::new(),
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            files,
            buffer: Vec::new(),
        })
    }

    pub(super) fn write(&mut self, key: ChunkKey, data: &[u8]) -> Result<bool> {
        let file = &mut self.files[key.file_index];
        ensure!(
            data.len() == key.length as usize,
            "unexpected staged chunk length"
        );
        let new = if key.offset < file.prefix
            || file
                .ranges
                .range(..=key.offset)
                .next_back()
                .is_some_and(|(_, &end)| end >= key.end())
        {
            false
        } else if key.offset == file.prefix {
            let mut output = ensure_partial_file(&file.partial, file.prefix)?;
            output.seek(SeekFrom::Start(file.prefix))?;
            output.write_all(data)?;
            file.prefix = key.end();
            true
        } else {
            file.write_ahead(key, data)?;
            true
        };
        file.extend_prefix(&mut self.buffer)?;
        Ok(new)
    }

    pub(super) async fn verify_with_lock(
        self,
        receive: OwnedMutexGuard<()>,
    ) -> Result<(OwnedMutexGuard<()>, Vec<CompletedFile>)> {
        tokio::task::spawn_blocking(move || {
            let files = self.verify()?;
            Ok((receive, files))
        })
        .await?
    }

    pub(super) fn verify(self) -> Result<Vec<CompletedFile>> {
        let mut buffer = self.buffer;
        self.files
            .into_iter()
            .map(|file| {
                ensure!(
                    file.prefix == file.file.size,
                    "transfer completed with missing chunks"
                );
                ensure_partial_file(&file.partial, file.prefix)?.sync_all()?;
                verify_partial(&file.partial, &file.file, &mut buffer)?;
                Ok(CompletedFile {
                    file: file.file.clone(),
                    staged_path: file.partial.clone(),
                })
            })
            .collect()
    }
}

impl StagedFile {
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
