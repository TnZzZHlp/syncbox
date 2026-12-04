use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use sha2::{Digest as _, Sha256};

use super::{HASH_BUFFER_BYTES, state::ActiveShare, wire::TransferFile};

pub fn partial_path(share: &Arc<ActiveShare>, manifest_path: &str, sha256: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(manifest_path.as_bytes());
    hasher.update([0]);
    hasher.update(sha256.as_bytes());
    let mut name = *b"chunk-0000000000000000000000000000000000000000000000000000000000000000.part";
    hex::encode_to_slice(hasher.finalize(), &mut name[6..70])
        .expect("SHA-256 encodes to 64 hexadecimal bytes");
    share
        .paths
        .share_tmp_dir(share.share_id)
        .join(std::str::from_utf8(&name).expect("partial file name contains only ASCII characters"))
}

pub fn partial_size(
    share: &Arc<ActiveShare>,
    manifest_path: &str,
    sha256: &str,
    size: u64,
) -> Result<u64> {
    let path = partial_path(share, manifest_path, sha256);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= size => Ok(metadata.len()),
        Ok(metadata) if metadata.is_file() => {
            fs::remove_file(&path).with_context(|| {
                format!(
                    "unable to remove oversized transfer partial {}",
                    path.display()
                )
            })?;
            Ok(0)
        }
        Ok(_) => bail!("transfer partial path is not a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error)
            .with_context(|| format!("unable to inspect transfer partial {}", path.display())),
    }
}

pub fn ensure_partial_file(path: &Path, offset: u64) -> Result<fs::File> {
    let previous_length = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Some(metadata.len()),
        Ok(_) => bail!("transfer partial path is not a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error)
                .with_context(|| format!("unable to inspect transfer partial {}", path.display()));
        }
    };
    let open = || {
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options
            .read(true)
            .write(true)
            .create_new(previous_length.is_none())
            .open(path)
    };
    let file = match open() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && previous_length.is_none() => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("unable to create transfer state {}", parent.display())
                })?;
            }
            open()
        }
        result => result,
    }
    .with_context(|| format!("unable to open transfer partial {}", path.display()))?;
    if previous_length.unwrap_or(0) != offset {
        file.set_len(offset)
            .with_context(|| format!("unable to resize transfer partial {}", path.display()))?;
    }
    Ok(file)
}

#[derive(Debug)]
pub(super) struct PartialHashMismatch(String);

impl std::fmt::Display for PartialHashMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "transfer partial hash does not match its manifest for {}",
            self.0
        )
    }
}

impl std::error::Error for PartialHashMismatch {}

pub fn verify_partial(path: &Path, file: &TransferFile, buffer: &mut Vec<u8>) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("unable to inspect transfer partial {}", path.display()))?;
    if !metadata.is_file() || metadata.len() != file.size {
        bail!("transfer partial has an invalid size");
    }
    let mut source = fs::File::open(path)
        .with_context(|| format!("unable to open transfer partial {}", path.display()))?;
    let mut hasher = Sha256::new();
    if buffer.len() < HASH_BUFFER_BYTES {
        buffer.resize(HASH_BUFFER_BYTES, 0);
    }
    loop {
        let count = source
            .read(&mut buffer[..HASH_BUFFER_BYTES])
            .with_context(|| format!("unable to read transfer partial {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    if hex::encode(hasher.finalize()) != file.sha256 {
        fs::remove_file(path).with_context(|| {
            format!(
                "transfer partial hash does not match its manifest for {}; unable to remove invalid transfer partial",
                file.path
            )
        })?;
        return Err(PartialHashMismatch(file.path.clone()).into());
    }
    Ok(())
}
