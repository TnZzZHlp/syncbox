use std::{fs, io::ErrorKind, path::Path};

use anyhow::{Context, Result, ensure};

use crate::{identity, manifest::Manifest, types::ShareId};

use super::super::{
    DataPaths,
    atomic::{read_bounded, read_json, sync_parent_directory},
    causal::{CausalStore, PROJECTION_MAX_BYTES, STORE_LIMIT},
    manifest_file_limit,
};
use super::{DB_FILE, Database, checkpoint, private_file};

const MANIFEST: &str = "manifest.json";
const CAUSAL: &str = "causal.json";
const CACHE: &str = "scan-hashes";
const STAGED: &str = "migration-manifest.json";
const FILES: [&str; 4] = [MANIFEST, CAUSAL, CACHE, STAGED];

impl DataPaths {
    pub(super) fn open_database(&self, share: ShareId) -> Result<Database> {
        let directory = self.share_dir(share);
        for path in [&self.shares_dir(), &directory] {
            ensure!(
                fs::symlink_metadata(path)?.is_dir(),
                "invalid private share directory {}",
                path.display()
            );
        }
        let legacy_present = legacy_files(&directory)?;
        if !legacy_present && private_file(&directory.join(DB_FILE))? {
            let db = Database::open(&directory, share)?;
            if db.complete()? {
                return Ok(db);
            }
        }
        let _lock = self.acquire_database_migration_lock(share)?;
        let legacy_present = legacy_files(&directory)?;
        ensure!(
            legacy_present || private_file(&directory.join(DB_FILE))?,
            "share database is missing"
        );
        let db = Database::open(&directory, share)?;
        if !db.complete()? {
            ensure!(
                legacy_present,
                "incomplete share database without legacy state"
            );
            self.import_database(db, &directory, share)?;
        } else if legacy_present {
            ensure!(
                checkpoint(&db.conn)?,
                "unable to checkpoint migrated share database"
            );
            sync_parent_directory(&directory)?;
        } else {
            return Ok(db);
        }
        cleanup(&directory)?;
        let db = Database::open(&directory, share)?;
        ensure!(db.complete()?, "incomplete share database after migration");
        Ok(db)
    }

    fn import_database(&self, db: Database, directory: &Path, share: ShareId) -> Result<()> {
        let config = self.load_config(share)?;
        let causal = read_optional(directory, CAUSAL, |path| {
            read_json::<CausalStore>(path, STORE_LIMIT)
        })?;
        if let Some(causal) = &causal {
            causal.validate(share)?;
        }
        ensure!(
            !config.causal || causal.is_some(),
            "legacy causal state is missing"
        );
        let manifest = read_optional(directory, MANIFEST, |path| {
            let bytes = read_bounded(path, manifest_file_limit(config.causal))?;
            let manifest: Manifest = serde_json::from_slice(&bytes)?;
            manifest.validate(share)?;
            Ok((manifest, bytes.len() as u64))
        })?;
        let staged = read_optional(directory, STAGED, |path| {
            read_json::<Manifest>(path, PROJECTION_MAX_BYTES)
        })?;
        if let Some(staged) = &staged {
            staged.validate(share)?;
        }
        let legacy_upgrade = config.causal && staged.is_some();
        let causal = causal.as_ref().filter(|_| config.causal);
        let staged = staged.filter(|_| config.causal);
        let (manifest, bytes) = if let Some(staged) = staged {
            (staged, None)
        } else if let Some((manifest, bytes)) = manifest {
            (manifest, Some(bytes))
        } else if let Some(store) = causal {
            let endpoint = identity::load_existing(self)?
                .context("device identity is missing")?
                .endpoint_id();
            (store.state.project(endpoint).manifest, None)
        } else {
            (Manifest::empty(share, 0), None)
        };
        #[cfg(any(unix, windows))]
        let mut hashes = super::scan_hashes::read_legacy(directory, share).ok();
        #[cfg(any(unix, windows))]
        let hashes = hashes.as_mut();
        #[cfg(not(any(unix, windows)))]
        let hashes = None;
        db.initialize(
            &manifest,
            causal,
            hashes,
            bytes.filter(|_| !config.causal),
            legacy_upgrade,
            directory,
        )
    }
}

fn legacy_files(directory: &Path) -> Result<bool> {
    for name in FILES {
        match fs::symlink_metadata(directory.join(name)) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

fn read_optional<T>(
    directory: &Path,
    name: &str,
    read: impl FnOnce(&Path) -> Result<T>,
) -> Result<Option<T>> {
    let path = directory.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => ensure!(
            metadata.is_file(),
            "invalid legacy share state {}",
            path.display()
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    read(&path).map(Some)
}

fn cleanup(directory: &Path) -> Result<()> {
    for name in FILES {
        let path = directory.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error)
                if name == CACHE && fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) =>
            {
                tracing::warn!(%error, "unable to remove invalid legacy scan cache directory");
            }
            Err(error) => return Err(error.into()),
        }
    }
    sync_parent_directory(directory)
}
