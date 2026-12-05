use std::{
    fs::File,
    io::{self, Read, Seek as _, SeekFrom},
    path::PathBuf,
};

use anyhow::{Result, ensure};

use crate::{
    chunk_hashes::CHUNK_BYTES,
    manifest::LocalRoot,
    network::{causal::try_reflink, state::ActiveShare},
};

pub(in crate::network) struct DeltaPlan {
    root: PathBuf,
    hash: String,
    size: u64,
    pub(super) missing: Vec<u64>,
}

impl DeltaPlan {
    pub(in crate::network) fn new(
        share: &ActiveShare,
        hash: &str,
        size: u64,
        target_size: u64,
        target: &[u8],
    ) -> Option<Self> {
        let root = share.paths.object_root(share.share_id);
        let index = share
            .causal_object_checks
            .chunk_index(share, hash, size)
            .ok()?;
        let missing = missing_offsets(&index, size, target, target_size);
        (missing.len() < target.len() / blake3::OUT_LEN).then(|| Self {
            root,
            hash: hash.to_owned(),
            size,
            missing,
        })
    }

    pub(super) fn open(
        &self,
        share: &ActiveShare,
        output: &File,
        size: u64,
    ) -> Result<DeltaSource> {
        let source = LocalRoot::open(&self.root)?.open_file(&self.hash)?;
        ensure!(
            source.metadata()?.len() == self.size,
            "delta base has changed size"
        );
        #[cfg(unix)]
        let check = share
            .causal_object_checks
            .verified_stamp(&self.hash, self.size, &source)?
            .is_none()
            .then(|| BaseCheck {
                hash: self.hash.clone(),
                size: self.size,
            });
        #[cfg(not(unix))]
        let _ = share;
        let cloned = self.size == size && try_reflink(&source, output);
        Ok(DeltaSource {
            base: (!cloned).then(|| DeltaBase {
                source,
                missing: self.missing.clone(),
                size,
            }),
            #[cfg(unix)]
            check,
        })
    }
}

fn missing_offsets(base: &[u8], base_size: u64, target: &[u8], target_size: u64) -> Vec<u64> {
    let width = blake3::OUT_LEN;
    let chunk = u64::from(CHUNK_BYTES);
    target
        .chunks_exact(width)
        .enumerate()
        .filter_map(|(i, hash)| {
            let offset = i as u64 * chunk;
            let base_len = base_size.saturating_sub(offset).min(chunk);
            let target_len = (target_size - offset).min(chunk);
            (base_len != target_len || base.get(i * width..(i + 1) * width) != Some(hash))
                .then_some(offset)
        })
        .collect()
}

pub(super) struct DeltaSource {
    pub(super) base: Option<DeltaBase>,
    #[cfg(unix)]
    pub(super) check: Option<BaseCheck>,
}

#[cfg(unix)]
pub(super) struct BaseCheck {
    hash: String,
    size: u64,
}

#[cfg(unix)]
impl BaseCheck {
    pub(super) fn warm(self, share: &ActiveShare) {
        let started = std::time::Instant::now();
        let _ = share.causal_object_checks.has(share, &self.hash, self.size);
        tracing::debug!(bytes = self.size, elapsed = ?started.elapsed(), "delta base object checked");
    }
}

pub(super) struct DeltaBase {
    source: File,
    missing: Vec<u64>,
    size: u64,
}

impl DeltaBase {
    pub(super) fn reader(self, patch: &mut File) -> impl Read + '_ {
        DeltaReader {
            source: self.source,
            patch,
            missing: self.missing.into_iter().peekable(),
            size: self.size,
            offset: 0,
            end: 0,
            from_patch: false,
        }
    }
}

struct DeltaReader<'a> {
    source: File,
    patch: &'a mut File,
    missing: std::iter::Peekable<std::vec::IntoIter<u64>>,
    size: u64,
    offset: u64,
    end: u64,
    from_patch: bool,
}

impl DeltaReader<'_> {
    const fn input(&mut self) -> &mut File {
        if self.from_patch {
            self.patch
        } else {
            &mut self.source
        }
    }
}

impl Read for DeltaReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.size || buffer.is_empty() {
            return Ok(0);
        }
        if self.offset == self.end {
            let next = self.missing.peek().copied().unwrap_or(self.size);
            self.from_patch = self.offset == next;
            let end = if self.from_patch {
                (self.offset + u64::from(CHUNK_BYTES)).min(self.size)
            } else {
                next
            };
            let offset = self.offset;
            self.input().seek(SeekFrom::Start(offset))?;
            self.end = end;
            if self.from_patch {
                self.missing.next();
            }
        }
        let count = usize::try_from((self.end - self.offset).min(buffer.len() as u64))
            .expect("bounded by buffer size");
        let read = self.input().read(&mut buffer[..count])?;
        self.offset += read as u64;
        Ok(read)
    }
}

#[cfg(test)]
mod tests;
