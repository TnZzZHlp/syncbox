use std::{
    fs::File,
    io::{self, Read as _, Seek as _, SeekFrom},
    path::PathBuf,
};

use anyhow::{Result, ensure};

use crate::{
    chunk_hashes::{CHUNK_BYTES, read_index},
    manifest::LocalRoot,
    network::state::ActiveShare,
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
            .paths
            .load_object_index(share.share_id, hash, size)
            .or_else(|| {
                let source = LocalRoot::open(&root).ok()?.open_file(hash).ok()?;
                if source.metadata().ok()?.len() != size {
                    return None;
                }
                read_index(source, size).ok()
            })?;
        let missing = missing_offsets(&index, size, target, target_size);
        (missing.len() < target.len() / blake3::OUT_LEN).then(|| Self {
            root,
            hash: hash.to_owned(),
            size,
            missing,
        })
    }

    pub(super) fn seed(&self, output: &mut File, target_size: u64) -> Result<()> {
        let mut source = LocalRoot::open(&self.root)?.open_file(&self.hash)?;
        ensure!(
            source.metadata()?.len() == self.size,
            "delta base has changed size"
        );
        seed(&mut source, output, target_size, &self.missing)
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

fn seed(source: &mut File, output: &mut File, target_size: u64, missing: &[u64]) -> Result<()> {
    #[cfg(target_os = "linux")]
    if source.metadata()?.len() == target_size
        && rustix::fs::ioctl_ficlone(&*output, &*source).is_ok()
    {
        return Ok(());
    }
    output.set_len(target_size)?;
    let mut start = 0;
    for end in missing.iter().copied().chain(std::iter::once(target_size)) {
        if end > start {
            source.seek(SeekFrom::Start(start))?;
            output.seek(SeekFrom::Start(start))?;
            ensure!(
                io::copy(&mut (&mut *source).take(end - start), output)? == end - start,
                "delta base was truncated during assembly"
            );
        }
        start = end.saturating_add(u64::from(CHUNK_BYTES));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
