use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::{fs::File, os::unix::fs::PermissionsExt as _};

use anyhow::{Result, ensure};
#[cfg(unix)]
use rustix::fs::{Mode, OFlags, open};
use tracing::debug;

#[cfg(windows)]
use crate::manifest::LocalRoot;
use crate::{manifest::ScanHashes, types::ShareId};

use super::{
    DataPaths,
    atomic::{atomic_write, check_read_size, read_limited},
};

const CACHE_FILE: &str = "scan-hashes";
const CACHE_MAX_BYTES: u64 = 128 * 1024 * 1024;

impl DataPaths {
    fn scan_cache_path(&self, share: ShareId) -> Result<PathBuf> {
        for dir in [self.shares_dir(), self.share_dir(share)] {
            ensure!(
                fs::symlink_metadata(&dir)?.is_dir(),
                "invalid private scan cache directory"
            );
        }
        Ok(self.share_path(share, Some(CACHE_FILE)))
    }

    pub(crate) fn load_scan_hashes(&self, share: ShareId) -> ScanHashes {
        self.read_scan_hashes(share).unwrap_or_default()
    }

    fn read_scan_hashes(&self, share: ShareId) -> Result<ScanHashes> {
        let path = self.scan_cache_path(share)?;
        #[cfg(unix)]
        let file = File::from(open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        #[cfg(windows)]
        let file = LocalRoot::open(&self.share_dir(share))?.open_file(CACHE_FILE)?;
        let metadata = file.metadata()?;
        #[cfg(unix)]
        ensure!(
            metadata.permissions().mode().trailing_zeros() >= 6,
            "scan cache is not private"
        );
        let len = check_read_size(&metadata, &path, CACHE_MAX_BYTES)?;
        let bytes = read_limited(file, &path, len, CACHE_MAX_BYTES)?;
        ScanHashes::decode(share, &bytes)
    }

    pub(crate) fn save_scan_hashes(&self, share: ShareId, hashes: &mut ScanHashes) {
        let result = (|| {
            if let Some(bytes) = hashes.encode(share)? {
                #[cfg(windows)]
                let _root = LocalRoot::open(&self.share_dir(share))?;
                write_cache(&self.scan_cache_path(share)?, &bytes)?;
                hashes.mark_saved();
            }
            Ok::<_, anyhow::Error>(())
        })();
        if let Err(error) = result {
            debug!(%share, %error, "unable to save scan cache");
        }
    }
}

fn write_cache(path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() as u64 <= CACHE_MAX_BYTES,
        "scan cache exceeds its byte limit"
    );
    atomic_write(path, bytes, true)
}
