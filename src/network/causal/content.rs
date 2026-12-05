use std::{fs::File, io::Read as _};

use anyhow::{Result, ensure};
use sha2::{Digest as _, Sha256};

use crate::{chunk_hashes::IndexBuilder, manifest::hash_file, network::state::ActiveShare};

#[cfg(unix)]
use crate::types::FileStamp;

pub(super) fn capture_scanned(
    share: &ActiveShare,
    input: &mut File,
    size: u64,
    previous: Option<&str>,
    buffer: &mut [u8],
) -> Result<String> {
    let Some(mut index) = IndexBuilder::new(size) else {
        return hash_file(input, buffer);
    };
    let (hash, publish) = share
        .paths
        .capture_scanned_object(share.share_id, |output| {
            let hash = copy_hashed(input, output, size, Some(&mut index))?;
            let publish = previous != Some(hash.as_str())
                && !share.causal_object_checks.has(share, &hash, size)?;
            #[cfg(unix)]
            let stamp = if publish {
                FileStamp::new(&output.metadata()?)
            } else {
                None
            };
            #[cfg(not(unix))]
            let stamp = ();
            Ok((
                (hash.clone(), publish.then_some(stamp)),
                publish.then_some(hash),
            ))
        })?;
    if let Some(stamp) = publish {
        share
            .causal_objects_dirty
            .store(true, std::sync::atomic::Ordering::Release);
        #[cfg(unix)]
        if let Some(stamp) = stamp {
            share
                .causal_object_checks
                .record_promotion(share, &hash, &stamp)?;
        }
        #[cfg(not(unix))]
        let () = stamp;
        share
            .paths
            .save_object_index(share.share_id, &hash, &index.finish());
    }
    Ok(hash)
}

#[derive(Debug, thiserror::Error)]
#[error("file changed while capturing content")]
pub(in crate::network) struct ContentMismatch;

pub(in crate::network) fn copy_verified(
    input: impl std::io::Read,
    output: &mut impl std::io::Write,
    size: u64,
    expected: &str,
) -> Result<()> {
    verify(&copy_hashed(input, output, size, None)?, expected)
}

pub(in crate::network) fn copy_verified_indexed(
    input: impl std::io::Read,
    output: &mut impl std::io::Write,
    size: u64,
    expected: &str,
) -> Result<Option<Vec<u8>>> {
    let mut index = IndexBuilder::new(size);
    verify(&copy_hashed(input, output, size, index.as_mut())?, expected)?;
    Ok(index.map(IndexBuilder::finish))
}

fn copy_hashed(
    input: impl std::io::Read,
    output: &mut impl std::io::Write,
    size: u64,
    mut index: Option<&mut IndexBuilder>,
) -> Result<String> {
    let mut hash = Sha256::new();
    let mut remaining = size;
    let mut input = input.take(size.saturating_add(1));
    let buffer_len = size.clamp(1, crate::network::HASH_BUFFER_BYTES as u64);
    let mut buffer = vec![0; usize::try_from(buffer_len)?];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let count_bytes = count as u64;
        ensure!(
            count_bytes <= remaining,
            "file grew while capturing content"
        );
        remaining -= count_bytes;
        let data = &buffer[..count];
        hash.update(data);
        if let Some(index) = index.as_deref_mut() {
            index.update(data);
        }
        output.write_all(data)?;
    }
    ensure!(remaining == 0, ContentMismatch);
    Ok(hex::encode(hash.finalize()))
}

fn verify(actual: &str, expected: &str) -> Result<()> {
    ensure!(actual == expected, ContentMismatch);
    Ok(())
}
