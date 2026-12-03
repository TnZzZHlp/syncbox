//! Persistent application state.
//!
//! All durable state goes through [`DataPaths`], which owns layout, validation, locking, and
//! atomic replacement. The implementation is split into:
//!
//! - `locks`: advisory file locks used to serialize device and per-share work.
//! - `atomic`: bounded reads, private permissions, and atomic file replacement.

use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
#[cfg(not(unix))]
use directories_next::BaseDirs;
use fs4::{FileExt, TryLockError};
use iroh::EndpointId;
use rand::RngExt as _;

use crate::{
    manifest::Manifest,
    types::{ClockState, KnownPeers, RuntimeStatus, ShareConfig, ShareId},
};

mod atomic;
mod causal;
mod locks;
mod maintenance;

use atomic::{
    atomic_write, atomic_write_json, atomic_write_json_bounded, create_secure_dir, read_bounded,
    read_json, sync_parent_directory,
};
use locks::{acquire_lock, create_lock_file, try_acquire_lock};

#[cfg(unix)]
pub(crate) use causal::ParentMode;
pub(crate) use causal::{CausalStore, Installation, flush_directory, replace_materialized};

pub(crate) const SMALL_STATE_MAX_BYTES: u64 = 1024 * 1024;
pub(crate) const MANIFEST_MAX_BYTES: u64 = 64 * 1024 * 1024;
const IDENTITY_KEY_BYTES: u64 = 32;

#[derive(Clone, Debug)]
pub struct DataPaths {
    root: PathBuf,
    control_root: Option<PathBuf>,
}

impl DataPaths {
    pub fn discover() -> Result<Self> {
        let control_root = std::env::var_os("SYNCBOX_CONTROL_DIR").map(PathBuf::from);
        if control_root
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            bail!("SYNCBOX_CONTROL_DIR must be an absolute path");
        }
        if let Some(override_path) = std::env::var_os("SYNCBOX_DATA_DIR") {
            let root = PathBuf::from(override_path);
            if !root.is_absolute() {
                bail!("SYNCBOX_DATA_DIR must be an absolute path");
            }
            return Ok(Self { root, control_root });
        }

        #[cfg(unix)]
        let root = PathBuf::from("/var/lib/syncbox");
        #[cfg(not(unix))]
        let root = BaseDirs::new()
            .ok_or_else(|| {
                anyhow!("the operating system did not provide a local application data directory")
            })?
            .data_local_dir()
            .join("syncbox");
        Ok(Self { root, control_root })
    }

    #[cfg(test)]
    pub const fn from_root(root: PathBuf) -> Self {
        Self {
            root,
            control_root: None,
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn with_control_root(self, root: PathBuf) -> Self {
        Self {
            control_root: Some(root),
            ..self
        }
    }

    pub(crate) fn control_root(&self) -> Option<&Path> {
        self.control_root.as_deref()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn identity_dir(&self) -> PathBuf {
        self.root.join("identity")
    }

    pub fn identity_key(&self) -> PathBuf {
        self.identity_dir().join("device.key")
    }

    pub fn shares_dir(&self) -> PathBuf {
        self.root.join("shares")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    fn share_path(&self, share_id: ShareId, name: Option<&str>) -> PathBuf {
        let capacity = self.root.as_os_str().len()
            + "shares".len()
            + 2
            + ShareId::HEX_LENGTH
            + name.map_or(0, |name| name.len() + 1);
        let mut path = PathBuf::with_capacity(capacity);
        path.push(&self.root);
        path.push("shares");
        let encoded = share_id.hex_bytes();
        path.push(std::str::from_utf8(&encoded).expect("hexadecimal encoding is ASCII"));
        if let Some(name) = name {
            path.push(name);
        }
        path
    }

    pub fn share_dir(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, None)
    }

    pub fn share_config(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, Some("config.json"))
    }

    pub fn share_manifest(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, Some("manifest.json"))
    }

    pub fn share_clock(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, Some("clock.json"))
    }

    pub fn share_known_peers(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, Some("known_peers.json"))
    }

    pub fn share_runtime_status(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, Some("runtime-status.json"))
    }

    pub fn share_tmp_dir(&self, share_id: ShareId) -> PathBuf {
        self.share_path(share_id, Some("tmp"))
    }

    pub fn share_lock(&self, share_id: ShareId) -> PathBuf {
        self.locks_dir().join(format!("{share_id}.lock"))
    }

    pub fn registry_lock(&self) -> PathBuf {
        self.locks_dir().join("registry.lock")
    }

    pub fn identity_lock(&self) -> PathBuf {
        self.locks_dir().join("identity.lock")
    }

    pub fn device_run_lock(&self) -> PathBuf {
        self.locks_dir().join("device-run.lock")
    }

    pub fn ensure_layout(&self) -> Result<()> {
        create_secure_dir(&self.root)?;
        create_secure_dir(&self.identity_dir())?;
        create_secure_dir(&self.shares_dir())?;
        create_secure_dir(&self.locks_dir())?;
        Ok(())
    }

    pub fn ensure_share_layout(&self, share_id: ShareId) -> Result<()> {
        self.ensure_layout()?;
        create_secure_dir(&self.share_dir(share_id))?;
        create_secure_dir(&self.share_tmp_dir(share_id))?;
        create_lock_file(&self.share_lock(share_id))?;
        Ok(())
    }

    /// Publishes a complete new share directory only after every state file has been persisted.
    /// Interrupted registration leaves an ignored staging directory instead of a half-registered
    /// share visible to status or run.
    pub fn create_share_state(
        &self,
        config: &ShareConfig,
        manifest: &Manifest,
        clock: &ClockState,
        peers: &KnownPeers,
        runtime: &RuntimeStatus,
    ) -> Result<()> {
        let share_id = config.share_id;
        config.validate(share_id)?;
        manifest.validate(share_id)?;
        clock.validate()?;
        peers.validate()?;
        runtime.validate()?;
        self.ensure_layout()?;
        let target = self.share_dir(share_id);
        if target.exists() {
            bail!(
                "registered share directory {} already exists",
                target.display()
            );
        }
        let staging = self.shares_dir().join(format!(
            ".{}-{}-{}.tmp",
            share_id,
            std::process::id(),
            rand::rng().random::<u64>()
        ));
        create_secure_dir(&staging)?;
        create_secure_dir(&staging.join("tmp"))?;
        let write_result = (|| -> Result<()> {
            atomic_write_json(&staging.join("config.json"), config, true)?;
            atomic_write_json_bounded(
                &staging.join("manifest.json"),
                manifest,
                false,
                manifest_file_limit(config.causal),
            )?;
            atomic_write_json(&staging.join("clock.json"), clock, true)?;
            atomic_write_json(&staging.join("known_peers.json"), peers, false)?;
            atomic_write_json(&staging.join("runtime-status.json"), runtime, false)?;
            if config.causal {
                causal::prepare(&staging, share_id, config.initial_sync_complete)?;
            }
            fs::rename(&staging, &target).with_context(|| {
                format!(
                    "unable to publish registered share directory {}",
                    target.display()
                )
            })?;
            sync_parent_directory(&self.shares_dir())?;
            create_lock_file(&self.share_lock(share_id))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        write_result
    }

    /// Atomically unregisters a share before removing its private state directory.
    /// The caller must hold the registry and share locks for `share_id`.
    pub fn remove_share_state(&self, share_id: ShareId) -> Result<()> {
        let shares = self.shares_dir();
        for (path, description) in [
            (self.root.as_path(), "Syncbox data root"),
            (shares.as_path(), "registered shares path"),
        ] {
            let metadata = fs::symlink_metadata(path)
                .with_context(|| format!("unable to inspect {description} {}", path.display()))?;
            if !metadata.file_type().is_dir() {
                bail!("{description} {} is not a directory", path.display());
            }
        }

        let target = shares.join(share_id.to_string());
        let metadata = fs::symlink_metadata(&target).with_context(|| {
            format!(
                "unable to inspect registered share directory {}",
                target.display()
            )
        })?;
        if !metadata.file_type().is_dir() {
            bail!(
                "registered share path {} is not a directory",
                target.display()
            );
        }

        let removed = shares.join(format!(
            ".{}-{}-{}.removed",
            share_id,
            std::process::id(),
            rand::rng().random::<u64>()
        ));
        fs::rename(&target, &removed).with_context(|| {
            format!("unable to unregister share directory {}", target.display())
        })?;
        sync_parent_directory(&self.shares_dir())?;
        fs::remove_dir_all(&removed).with_context(|| {
            format!(
                "unable to remove unregistered share state {}",
                removed.display()
            )
        })?;
        sync_parent_directory(&self.shares_dir())?;
        Ok(())
    }

    pub fn acquire_registry_lock(&self) -> Result<File> {
        self.ensure_layout()?;
        acquire_lock(&self.registry_lock())
    }

    pub fn acquire_identity_lock(&self) -> Result<File> {
        self.ensure_layout()?;
        acquire_lock(&self.identity_lock())
    }

    pub fn acquire_device_run_lock(&self) -> Result<File> {
        self.ensure_layout()?;
        acquire_lock(&self.device_run_lock())
    }

    pub fn try_acquire_device_run_lock(&self) -> Result<Option<File>> {
        self.ensure_layout()?;
        try_acquire_lock(&self.device_run_lock())
    }

    pub fn acquire_share_lock(&self, share_id: ShareId) -> Result<File> {
        self.ensure_layout()?;
        acquire_lock(&self.share_lock(share_id))
    }

    pub fn try_acquire_share_lock(&self, share_id: ShareId) -> Result<Option<File>> {
        self.ensure_layout()?;
        try_acquire_lock(&self.share_lock(share_id))
    }

    /// Returns whether another process currently owns a share lock without creating data files.
    pub fn share_lock_is_held(&self, share_id: ShareId) -> Result<bool> {
        let path = self.share_lock(share_id);
        match fs::metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("unable to inspect lock file {}", path.display()));
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("unable to open lock file {}", path.display()))?;
        match FileExt::try_lock(&file) {
            Ok(()) => {
                drop(file);
                Ok(false)
            }
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(error)
                .with_context(|| format!("unable to inspect lock file {}", path.display())),
        }
    }

    pub fn list_share_ids(&self) -> Result<Vec<ShareId>> {
        let directory = self.shares_dir();
        match fs::metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!(
                "registered shares path {} is not a directory",
                directory.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "unable to inspect registered shares directory {}",
                        directory.display()
                    )
                });
            }
        }
        let mut share_ids = Vec::new();
        for entry in fs::read_dir(&directory).with_context(|| {
            format!(
                "unable to list registered shares in {}",
                directory.display()
            )
        })? {
            let entry = entry.with_context(|| {
                format!(
                    "unable to inspect registered shares in {}",
                    directory.display()
                )
            })?;
            let file_type = entry
                .file_type()
                .context("unable to inspect registered share entry")?;
            if !file_type.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if let Ok(share_id) = ShareId::parse(name) {
                share_ids.push(share_id);
            }
        }
        share_ids.sort_unstable();
        Ok(share_ids)
    }

    pub fn share_exists(&self, share_id: ShareId) -> bool {
        self.share_dir(share_id).is_dir()
    }

    pub fn load_identity_bytes(&self) -> Result<Option<[u8; 32]>> {
        let path = self.identity_key();
        match fs::metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("unable to inspect device identity {}", path.display())
                });
            }
        }
        let data = read_bounded(&path, IDENTITY_KEY_BYTES)?;
        if data.len() as u64 != IDENTITY_KEY_BYTES {
            bail!("device identity file is malformed; expected exactly 32 bytes");
        }
        let bytes: [u8; 32] = data
            .try_into()
            .map_err(|_| anyhow!("device identity file is malformed"))?;
        Ok(Some(bytes))
    }

    pub fn save_identity_bytes(&self, bytes: &[u8; 32]) -> Result<()> {
        self.ensure_layout()?;
        atomic_write(&self.identity_key(), bytes, true)
    }

    pub fn load_config(&self, share_id: ShareId) -> Result<ShareConfig> {
        let config: ShareConfig = read_json(&self.share_config(share_id), SMALL_STATE_MAX_BYTES)?;
        config.validate(share_id)?;
        Ok(config)
    }

    pub fn save_config(&self, config: &ShareConfig) -> Result<()> {
        config.validate(config.share_id)?;
        atomic_write_json(&self.share_config(config.share_id), config, true)
    }

    pub fn load_manifest(&self, share_id: ShareId) -> Result<Manifest> {
        let limit = self.registered_manifest_file_limit(share_id)?;
        let manifest: Manifest = read_json(&self.share_manifest(share_id), limit)?;
        manifest.validate(share_id)?;
        Ok(manifest)
    }

    pub fn save_manifest(&self, manifest: &Manifest) -> Result<()> {
        manifest.validate(manifest.share_id)?;
        let limit = self.registered_manifest_file_limit(manifest.share_id)?;
        atomic_write_json_bounded(
            &self.share_manifest(manifest.share_id),
            manifest,
            false,
            limit,
        )
    }

    fn registered_manifest_file_limit(&self, share_id: ShareId) -> Result<u64> {
        match self.load_config(share_id) {
            Ok(config) => Ok(manifest_file_limit(config.causal)),
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                Ok(MANIFEST_MAX_BYTES)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn manifest_bytes(&self, share_id: ShareId) -> Result<u64> {
        let path = self.share_manifest(share_id);
        let metadata =
            fs::metadata(&path).with_context(|| format!("unable to inspect {}", path.display()))?;
        if !metadata.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        Ok(metadata.len())
    }

    pub fn load_clock(&self, share_id: ShareId) -> Result<ClockState> {
        let clock: ClockState = read_json(&self.share_clock(share_id), SMALL_STATE_MAX_BYTES)?;
        clock.validate()?;
        Ok(clock)
    }

    pub fn save_clock(&self, share_id: ShareId, clock: &ClockState) -> Result<()> {
        clock.validate()?;
        atomic_write_json(&self.share_clock(share_id), clock, true)
    }

    pub fn load_known_peers(&self, share_id: ShareId) -> Result<KnownPeers> {
        let mut peers: KnownPeers =
            read_json(&self.share_known_peers(share_id), SMALL_STATE_MAX_BYTES)?;
        peers.validate()?;
        peers.upgrade_observations();
        Ok(peers)
    }

    pub fn load_known_peer_ids(&self, share_id: ShareId) -> Result<Vec<EndpointId>> {
        self.load_known_peers(share_id)?.endpoint_ids()
    }

    pub fn save_known_peers(&self, share_id: ShareId, peers: &KnownPeers) -> Result<()> {
        peers.validate()?;
        atomic_write_json(&self.share_known_peers(share_id), peers, false)
    }

    pub fn load_runtime_status(&self, share_id: ShareId) -> Result<Option<RuntimeStatus>> {
        let path = self.share_runtime_status(share_id);
        match fs::metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("unable to inspect runtime status {}", path.display())
                });
            }
        }
        let status: RuntimeStatus = read_json(&path, SMALL_STATE_MAX_BYTES)?;
        status.validate()?;
        Ok(Some(status))
    }

    pub fn save_runtime_status(&self, share_id: ShareId, status: &RuntimeStatus) -> Result<()> {
        status.validate()?;
        atomic_write_json(&self.share_runtime_status(share_id), status, false)
    }

    pub fn read_file_bounded(&self, path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
        read_bounded(path, max_bytes)
    }

    pub fn write_file_atomically(&self, path: &Path, bytes: &[u8], private: bool) -> Result<()> {
        atomic_write(path, bytes, private)
    }
}

const fn manifest_file_limit(causal: bool) -> u64 {
    if causal {
        causal::PROJECTION_MAX_BYTES
    } else {
        MANIFEST_MAX_BYTES
    }
}

#[cfg(test)]
mod tests;
