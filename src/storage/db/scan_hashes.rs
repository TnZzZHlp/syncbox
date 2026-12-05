use anyhow::Result;
use rusqlite::Connection;

use crate::manifest::ScanHashes;

#[cfg(any(unix, windows))]
use crate::{manifest::MAX_MANIFEST_ENTRIES, types::ShareId};
#[cfg(any(unix, windows))]
use anyhow::ensure;
#[cfg(any(unix, windows))]
use rusqlite::params;

#[cfg(any(unix, windows))]
impl super::DataPaths {
    pub(crate) fn load_scan_hashes(&self, share: ShareId) -> ScanHashes {
        match self.with_db(share, |db| db.read(|conn, _, _| load(conn))) {
            Ok(hashes) => hashes,
            Err(error) => {
                tracing::debug!(%share, %error, "ignoring invalid scan cache");
                ScanHashes::discarded()
            }
        }
    }

    pub(crate) fn save_scan_hashes(&self, share: ShareId, hashes: &mut ScanHashes) -> Result<()> {
        if hashes.needs_reset() || hashes.changes().next().is_some() {
            self.update_database(
                share,
                super::Update {
                    hashes: Some(hashes),
                    ..super::Update::default()
                },
            )?;
        }
        Ok(())
    }
}

#[cfg(any(unix, windows))]
fn load(db: &Connection) -> Result<ScanHashes> {
    let mut stmt =
        db.prepare_cached("SELECT path, stamp_blob, sha256 FROM scan_hashes LIMIT ?1")?;
    let mut rows = stmt.query([i64::try_from(MAX_MANIFEST_ENTRIES + 1)?])?;
    let mut entries = std::collections::BTreeMap::new();
    let mut remaining = 128 * 1024 * 1024_usize;
    while let Some(row) = rows.next()? {
        ensure!(
            entries.len() < MAX_MANIFEST_ENTRIES,
            "too many scan cache entries"
        );
        let stamp = row.get_ref(1)?.as_blob()?;
        ensure!(stamp.len() <= 1024, "invalid scan cache stamp length");
        let path = super::rows::bounded_text(row, 0, 4096)?;
        let hash = super::rows::bounded_text(row, 2, 64)?;
        remaining = remaining
            .checked_sub(path.len() + stamp.len() + hash.len())
            .ok_or_else(|| anyhow::anyhow!("scan cache exceeds its byte limit"))?;
        entries.insert(
            path.to_owned(),
            (serde_json::from_slice(stamp)?, hash.to_owned()),
        );
    }
    ScanHashes::from_rows(entries)
}

#[cfg(any(unix, windows))]
pub(super) fn import(db: &Connection, hashes: Option<&ScanHashes>) -> Result<()> {
    if let Some(hashes) = hashes {
        let mut upsert = db.prepare_cached(UPSERT)?;
        for (path, (stamp, hash)) in hashes.entries() {
            upsert.execute(params![path, serde_json::to_vec(stamp)?, hash])?;
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
const UPSERT: &str = "INSERT INTO scan_hashes VALUES (?1, ?2, ?3)
    ON CONFLICT(path) DO UPDATE SET stamp_blob = excluded.stamp_blob, sha256 = excluded.sha256";

#[cfg(any(unix, windows))]
pub(super) fn save(db: &Connection, hashes: &ScanHashes) -> Result<()> {
    if hashes.needs_reset() {
        db.execute("DELETE FROM scan_hashes", [])?;
        return import(db, Some(hashes));
    }
    let mut delete = db.prepare_cached("DELETE FROM scan_hashes WHERE path = ?1")?;
    let mut upsert = db.prepare_cached(UPSERT)?;
    for (path, value) in hashes.changes() {
        if let Some((stamp, hash)) = value {
            upsert.execute(params![path, serde_json::to_vec(stamp)?, hash])?;
        } else {
            delete.execute([path])?;
        }
    }
    Ok(())
}

#[cfg(any(unix, windows))]
pub(super) fn mark_saved(hashes: &mut ScanHashes) {
    hashes.mark_saved();
}

#[cfg(not(any(unix, windows)))]
#[allow(clippy::unnecessary_wraps)]
pub(super) const fn import(_db: &Connection, _hashes: Option<&ScanHashes>) -> Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
#[allow(clippy::unnecessary_wraps)]
pub(super) const fn save(_db: &Connection, _hashes: &ScanHashes) -> Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(super) const fn mark_saved(_hashes: &mut ScanHashes) {}

#[cfg(any(unix, windows))]
pub(super) fn read_legacy(directory: &std::path::Path, share: ShareId) -> Result<ScanHashes> {
    use super::super::atomic::{check_read_size, read_limited};
    const MAX_BYTES: u64 = 128 * 1024 * 1024;
    let path = directory.join("scan-hashes");
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        std::fs::File::from(open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?)
    };
    #[cfg(windows)]
    let file = crate::manifest::LocalRoot::open(directory)?.open_file("scan-hashes")?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        ensure!(
            metadata.permissions().mode().trailing_zeros() >= 6,
            "scan cache is not private"
        );
    }
    let len = check_read_size(&metadata, &path, MAX_BYTES)?;
    ScanHashes::decode(share, &read_limited(file, &path, len, MAX_BYTES)?)
}
