use std::{
    io::{Read, Write},
    sync::mpsc,
    thread,
};

use anyhow::{Context as _, Result, anyhow, ensure};
use sha2::{Digest as _, Sha256};

use crate::chunk_hashes::IndexBuilder;

use super::{ContentMismatch, copy_hashed, read_exact};

#[cfg(test)]
mod tests;

const MIN_PARALLEL_BYTES: u64 = 4 * 1024 * 1024;
const PIPE_BUFFER_BYTES: usize = 1024 * 1024;

pub(super) fn copy_pipelined(
    mut input: impl Read,
    output: &mut impl Write,
    size: u64,
    mut index: Option<&mut IndexBuilder>,
    buffer: &mut [u8],
) -> Result<String> {
    if size < MIN_PARALLEL_BYTES || thread::available_parallelism().is_ok_and(|n| n.get() == 1) {
        return copy_hashed(input, output, size, index, buffer);
    }
    let (chunks, work) = mpsc::sync_channel::<Vec<u8>>(2);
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
            let mut data = vec![0; PIPE_BUFFER_BYTES];
            let mut spares = [vec![0; PIPE_BUFFER_BYTES], vec![0; PIPE_BUFFER_BYTES]].into_iter();
            let mut remaining = size;
            while remaining != 0 {
                let count = usize::try_from(remaining.min(PIPE_BUFFER_BYTES as u64))?;
                data.resize(count, 0);
                read_exact(&mut input, &mut data)?;
                if let Some(index) = index.as_deref_mut() {
                    index.update(&data);
                }
                output.write_all(&data)?;
                chunks.send(data).context("content hash worker stopped")?;
                remaining -= count as u64;
                if remaining == 0 {
                    break;
                }
                data = match spares.next() {
                    Some(spare) => spare,
                    None => available.recv().context("content hash worker stopped")?,
                };
            }
            ensure!(input.read(&mut [0])? == 0, ContentMismatch);
            Ok(())
        })();
        drop(chunks);
        let digest = worker
            .join()
            .map_err(|_| anyhow!("content hash worker panicked"))?;
        copied?;
        Ok(digest)
    })
}
