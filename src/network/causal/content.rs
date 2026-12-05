use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek as _, Write},
};

use anyhow::{Result, ensure};
use sha2::{Digest as _, Sha256};

use crate::{chunk_hashes::IndexBuilder, manifest::causal::Value, network::state::ActiveShare};

#[cfg(unix)]
use crate::types::FileStamp;

mod pipeline;

use pipeline::copy_pipelined;

#[derive(Default)]
pub(super) struct DeferredObjects {
    bytes: usize,
    objects: BTreeMap<String, Vec<u8>>,
}

impl DeferredObjects {
    fn capture(&mut self, hash: &str, data: &[u8]) -> bool {
        if self.objects.contains_key(hash) {
            return true;
        }
        if self.objects.len() >= 512
            || self.bytes + data.len() > 4 * crate::network::HASH_BUFFER_BYTES
        {
            return false;
        }
        self.bytes += data.len();
        self.objects.insert(hash.to_owned(), data.to_vec());
        true
    }

    pub(super) fn publish(&mut self, share: &ActiveShare, value: Option<&Value>) -> Result<bool> {
        if let Some(Value::File { sha256, size, .. }) = value
            && let Some(data) = self.objects.remove(sha256)
        {
            ensure!(data.len() as u64 == *size, ContentMismatch);
            publish_small_object(share, sha256, &data)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn publish_small_object(share: &ActiveShare, hash: &str, data: &[u8]) -> Result<()> {
    if !share
        .causal_object_checks
        .has(share, hash, data.len() as u64)?
    {
        share
            .causal_object_checks
            .write_verified(share, hash, |output| Ok(output.write_all(data)?))?;
        share
            .causal_objects_dirty
            .store(true, std::sync::atomic::Ordering::Release);
    }
    Ok(())
}

pub(super) fn capture_scanned(
    share: &ActiveShare,
    input: &mut File,
    size: u64,
    previous: Option<&str>,
    buffer: &mut [u8],
    deferred: Option<&mut DeferredObjects>,
) -> Result<String> {
    if size <= buffer.len() as u64 {
        let data = &mut buffer[..usize::try_from(size)?];
        read_exact(input, data)?;
        ensure!(input.read(&mut [0])? == 0, ContentMismatch);
        let hash = hex::encode(Sha256::digest(&*data));
        if previous != Some(hash.as_str())
            && !deferred.is_some_and(|objects| objects.capture(&hash, data))
        {
            publish_small_object(share, &hash, data)?;
        }
        return Ok(hash);
    }
    let mut index = IndexBuilder::new(size);
    let (hash, publish) = share
        .paths
        .capture_scanned_object(share.share_id, |output| {
            let hash = if try_reflink(input, output) {
                output.rewind()?;
                copy_pipelined(&*output, &mut io::sink(), size, index.as_mut(), buffer)?
            } else {
                let hash = copy_pipelined(input, output, size, index.as_mut(), buffer)?;
                output.set_len(size)?;
                hash
            };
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
        if let Some(index) = index {
            share
                .paths
                .save_object_index(share.share_id, &hash, &index.finish());
        }
    }
    Ok(hash)
}

#[derive(Debug, thiserror::Error)]
#[error("file changed while capturing content")]
pub(in crate::network) struct ContentMismatch;

pub(in crate::network) fn copy_verified(
    input: impl Read,
    output: &mut impl Write,
    size: u64,
    expected: &str,
) -> Result<()> {
    verify(
        &copy_hashed(input, output, size, None, &mut hash_buffer(size))?,
        expected,
    )
}

pub(in crate::network) fn copy_verified_indexed(
    input: impl Read,
    output: &mut impl Write,
    size: u64,
    expected: &str,
) -> Result<Option<Vec<u8>>> {
    let mut index = IndexBuilder::new(size);
    let hash = copy_pipelined(input, output, size, index.as_mut(), &mut hash_buffer(size))?;
    verify(&hash, expected)?;
    Ok(index.map(IndexBuilder::finish))
}

fn hash_buffer(size: u64) -> Vec<u8> {
    vec![
        0;
        usize::try_from(size.min(crate::network::HASH_BUFFER_BYTES as u64))
            .expect("bounded buffer size")
    ]
}

fn copy_hashed(
    mut input: impl Read,
    output: &mut impl Write,
    size: u64,
    mut index: Option<&mut IndexBuilder>,
    buffer: &mut [u8],
) -> Result<String> {
    let mut hash = Sha256::new();
    let mut remaining = size;
    while remaining != 0 {
        let count = usize::try_from(remaining.min(buffer.len() as u64))?;
        let data = &mut buffer[..count];
        read_exact(&mut input, data)?;
        remaining -= count as u64;
        hash.update(&*data);
        if let Some(index) = index.as_deref_mut() {
            index.update(data);
        }
        output.write_all(data)?;
    }
    ensure!(input.read(&mut [0])? == 0, ContentMismatch);
    Ok(hex::encode(hash.finalize()))
}

fn read_exact(input: &mut impl Read, data: &mut [u8]) -> Result<()> {
    match input.read_exact(data) {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Err(ContentMismatch.into()),
        result => Ok(result?),
    }
}

pub(in crate::network) fn try_reflink(source: &File, output: &File) -> bool {
    #[cfg(target_os = "linux")]
    return rustix::fs::ioctl_ficlone(output, source).is_ok();
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, output);
        false
    }
}

fn verify(actual: &str, expected: &str) -> Result<()> {
    ensure!(actual == expected, ContentMismatch);
    Ok(())
}
