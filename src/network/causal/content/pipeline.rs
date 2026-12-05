use std::{
    io::{Read, Write},
    sync::mpsc,
    thread,
};

use anyhow::{Context as _, Result, anyhow, ensure};
use sha2::{Digest as _, Sha256};

use crate::chunk_hashes::IndexBuilder;

use super::{ContentMismatch, copy_hashed, hash_buffer, read_exact};

#[cfg(test)]
mod tests;

const MIN_PARALLEL_BYTES: u64 = 32 * 1024 * 1024;

pub(super) fn copy_scanned(
    mut input: impl Read,
    output: &mut impl Write,
    size: u64,
    mut index: Option<&mut IndexBuilder>,
    buffer: &mut [u8],
) -> Result<String> {
    if size < MIN_PARALLEL_BYTES || thread::available_parallelism().is_ok_and(|n| n.get() == 1) {
        return copy_hashed(input, output, size, index, buffer);
    }
    let (chunks, work) = mpsc::sync_channel::<Vec<u8>>(1);
    let (recycle, available) = mpsc::channel();
    thread::scope(|scope| {
        let Ok(worker) = thread::Builder::new().spawn_scoped(scope, move || {
            let mut hash = Sha256::new();
            for data in work {
                hash.update(&data);
                if recycle.send(data).is_err() {
                    break;
                }
            }
            hex::encode(hash.finalize())
        }) else {
            return copy_hashed(input, output, size, index, buffer);
        };
        let copied = (|| -> Result<()> {
            let mut data = hash_buffer(size);
            let mut spare = Some(hash_buffer(size));
            let mut remaining = size;
            while remaining != 0 {
                let count = usize::try_from(remaining.min(buffer.len() as u64))?;
                data.resize(count, 0);
                read_exact(&mut input, &mut data)?;
                if let Some(index) = index.as_deref_mut() {
                    index.update(&data);
                }
                output.write_all(&data)?;
                chunks.send(data).context("scan hash worker stopped")?;
                remaining -= count as u64;
                if remaining == 0 {
                    break;
                }
                data = match spare.take() {
                    Some(spare) => spare,
                    None => available.recv().context("scan hash worker stopped")?,
                };
            }
            ensure!(input.read(&mut [0])? == 0, ContentMismatch);
            Ok(())
        })();
        drop(chunks);
        let digest = worker
            .join()
            .map_err(|_| anyhow!("scan hash worker panicked"))?;
        copied?;
        Ok(digest)
    })
}
