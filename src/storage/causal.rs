use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    manifest::{
        Manifest,
        causal::{MAX_STATE_BYTES, State},
    },
    types::ShareId,
};

use super::{
    DataPaths, SMALL_STATE_MAX_BYTES,
    atomic::{
        atomic_replace, atomic_write_json_bounded, atomic_write_with, create_secure_dir, read_json,
        sync_parent_directory,
    },
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installation {
    pub id: ShareId,
    pub before: Manifest,
    pub observed: State,
    #[serde(default)]
    pub reconciled_through: u64,
    pub type_removals: BTreeSet<String>,
}

#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentMode {
    pub path: String,
    pub device: u64,
    pub inode: u64,
    pub mode: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalStore {
    format: u16,
    pub writer: ShareId,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub migration_pending: bool,
    pub state: State,
    pub installing: Option<Installation>,
}

pub(super) const PROJECTION_MAX_BYTES: u64 = 128 * 1024 * 1024;
const STORE_LIMIT: u64 = 3 * MAX_STATE_BYTES as u64 + PROJECTION_MAX_BYTES + SMALL_STATE_MAX_BYTES;
#[cfg(unix)]
const PARENT_MODES_LIMIT: u64 = 16 * 1024 * 1024;

impl CausalStore {
    pub(crate) fn new(share: ShareId, ready: bool) -> Self {
        Self {
            format: 1,
            writer: ShareId::random(),
            ready,
            migration_pending: false,
            state: State::empty(share),
            installing: None,
        }
    }

    fn validate(&self, share: ShareId) -> Result<()> {
        ensure!(self.format == 1, "unsupported causal state format");
        self.state.validate(share)?;
        ensure!(
            !self.migration_pending
                || (!self.ready && self.installing.is_none() && self.state == State::empty(share)),
            "invalid pending migration"
        );
        if let Some(installing) = &self.installing {
            installing.observed.validate(share)?;
            ensure!(
                installing.reconciled_through <= self.state.counter(self.writer),
                "invalid reconciled local writer counter"
            );
            installing.before.validate(share)?;
            ensure!(
                installing.type_removals.len() <= crate::manifest::MAX_MANIFEST_ENTRIES,
                "invalid causal replacement list"
            );
            for path in &installing.type_removals {
                crate::manifest::validate_manifest_path(path)?;
            }
            ensure!(
                installing.before.tombstones.is_empty()
                    && installing.before.management_epoch.is_none(),
                "invalid causal installation base"
            );
        }
        Ok(())
    }

    pub(super) fn write_to(&self, share: ShareId, path: &Path) -> Result<()> {
        self.validate(share)?;
        atomic_write_json_bounded(path, self, true, STORE_LIMIT)
    }
}

impl DataPaths {
    pub(crate) fn load_causal(&self, share: ShareId) -> Result<CausalStore> {
        let stored: CausalStore =
            read_json(&self.share_path(share, Some("causal.json")), STORE_LIMIT)?;
        stored.validate(share)?;
        Ok(stored)
    }

    pub(crate) fn save_causal(&self, share: ShareId, store: &CausalStore) -> Result<()> {
        store.write_to(share, &self.share_path(share, Some("causal.json")))
    }

    #[cfg(unix)]
    pub(crate) fn save_parent_modes(&self, share: ShareId, modes: &[ParentMode]) -> Result<()> {
        atomic_write_json_bounded(
            &self.share_path(share, Some("install-parent-modes.json")),
            &modes,
            true,
            PARENT_MODES_LIMIT,
        )
    }

    #[cfg(unix)]
    pub(crate) fn load_parent_modes(&self, share: ShareId) -> Result<Option<Vec<ParentMode>>> {
        let path = self.share_path(share, Some("install-parent-modes.json"));
        match fs::symlink_metadata(&path) {
            Ok(meta) => ensure!(meta.is_file(), "invalid parent mode journal"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let modes: Vec<ParentMode> = read_json(&path, PARENT_MODES_LIMIT)?;
        for mode in &modes {
            if !mode.path.is_empty() {
                crate::manifest::validate_manifest_path(&mode.path)?;
                ensure!(
                    mode.path
                        .split('/')
                        .all(|part| !matches!(part, "" | "." | "..")),
                    "invalid directory in parent mode journal"
                );
            }
            ensure!(
                mode.mode <= 0o7777 && mode.mode & 0o300 != 0o300,
                "invalid permissions in parent mode journal"
            );
        }
        Ok(Some(modes))
    }

    #[cfg(unix)]
    pub(crate) fn clear_parent_modes(&self, share: ShareId) -> Result<()> {
        fs::remove_file(self.share_path(share, Some("install-parent-modes.json")))?;
        sync_parent_directory(&self.share_dir(share))
    }

    pub(crate) fn object_root(&self, share: ShareId) -> PathBuf {
        self.share_path(share, Some("objects"))
    }

    pub(crate) fn object_path(&self, share: ShareId, hash: &str) -> Result<PathBuf> {
        ShareId::parse(hash)?;
        Ok(self.object_root(share).join(hash))
    }

    pub(crate) fn has_object(&self, share: ShareId, hash: &str, size: u64) -> Result<bool> {
        let path = self.object_path(share, hash)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        ensure!(metadata.is_file(), "invalid private content object {hash}");
        if metadata.len() != size {
            return Ok(false);
        }
        let mut digest = Sha256::new();
        let mut input = File::open(path)?.take(size.saturating_add(1));
        let mut buffer = [0; 8192];
        let mut read = 0;
        loop {
            let length = input.read(&mut buffer)?;
            if length == 0 {
                break;
            }
            read += length as u64;
            digest.update(&buffer[..length]);
        }
        Ok(read == size && hex::encode(digest.finalize()) == hash)
    }

    pub(crate) fn write_object<T>(
        &self,
        share: ShareId,
        hash: &str,
        write: impl FnOnce(&mut File) -> Result<T>,
    ) -> Result<T> {
        atomic_write_with(&self.object_path(share, hash)?, true, write)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_object_batch(&self, share: ShareId) -> Result<()> {
        let root = self.object_root(share);
        let existed = match fs::symlink_metadata(&root) {
            Ok(metadata) => {
                ensure!(metadata.is_dir(), "invalid private object directory");
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        create_secure_dir(&root)?;
        if !existed {
            sync_parent_directory(&self.share_dir(share))?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn promote_object(&self, share: ShareId, hash: &str, partial: &Path) -> Result<()> {
        ensure!(
            partial.parent() == Some(self.share_tmp_dir(share).as_path()),
            "content object must be staged in the private transfer directory"
        );
        atomic_replace(partial, &self.object_path(share, hash)?)?;
        Ok(())
    }

    pub(crate) fn flush_objects(&self, share: ShareId) -> Result<()> {
        sync_parent_directory(&self.object_root(share))
    }

    pub(crate) fn prune_objects(&self, share: ShareId, keep: &BTreeMap<&str, u64>) -> Result<()> {
        let root = self.object_root(share);
        let mut removed = false;
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_str().is_some_and(|name| !keep.contains_key(name))
                && entry.file_type()?.is_file()
            {
                fs::remove_file(entry.path())?;
                removed = true;
            }
        }
        if removed {
            sync_parent_directory(&root)?;
        }
        Ok(())
    }
}

pub(super) fn prepare(root: &Path, share: ShareId, ready: bool) -> Result<()> {
    create_secure_dir(&root.join("objects"))?;
    CausalStore::new(share, ready).write_to(share, &root.join("causal.json"))
}

pub fn replace_materialized(staged: &Path, target: &Path) -> Result<()> {
    atomic_replace(staged, target)?;
    Ok(())
}
