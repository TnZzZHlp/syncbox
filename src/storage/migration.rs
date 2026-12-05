use std::{fs, io, path::Path};

use anyhow::{Context, Result, ensure};
use tracing::warn;

use crate::{
    app::directory::canonical_or_projected_path,
    manifest::{Manifest, ScanHashes},
    types::{ShareConfig, ShareId},
};

use super::{
    DataPaths,
    atomic::{create_secure_dir, sync_parent_directory},
    causal::CausalStore,
    db::Update,
};

impl DataPaths {
    pub(crate) fn prepare_migration_objects(&self, share: ShareId) -> Result<()> {
        for directory in [self.shares_dir(), self.share_dir(share)] {
            ensure!(
                fs::symlink_metadata(&directory)?.is_dir(),
                "invalid private share directory {}",
                directory.display()
            );
        }
        let root = self.object_root(share);
        match fs::symlink_metadata(&root) {
            Ok(metadata) => ensure!(metadata.is_dir(), "invalid private object directory"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        create_secure_dir(&root)
    }

    pub(crate) fn commit_causal_migration(
        &self,
        config: &ShareConfig,
        store: &CausalStore,
        projection: &Manifest,
        hashes: &mut ScanHashes,
    ) -> Result<()> {
        self.update_database(
            config.share_id,
            Update {
                causal: Some(store),
                manifest: Some(projection),
                hashes: Some(hashes),
                durable: true,
                legacy_upgrade: true,
            },
        )?;
        self.save_config(config)
    }

    pub(crate) fn resume_causal_migration(&self, config: &mut ShareConfig) -> Result<bool> {
        if !self.causal_upgrade_pending(config.share_id)? {
            return Ok(false);
        }
        let store = self.load_causal(config.share_id)?;
        config.causal = true;
        config.managed = false;
        config.initial_sync_complete = store.ready;
        self.save_config(config)?;
        Ok(true)
    }

    pub(crate) fn finish_causal_migration(&self, share: ShareId) -> Result<()> {
        if self.causal_upgrade_pending(share)? {
            self.clean_legacy_state(share);
            self.clear_causal_upgrade(share)?;
        }
        Ok(())
    }

    fn clean_legacy_state(&self, share: ShareId) {
        for name in ["management.json", "clock.json"] {
            log_cleanup_failure(
                share,
                remove_obsolete_file(&self.share_dir(share).join(name)),
            );
        }
        for (variable, name) in [
            ("SYNCBOX_CONTROL_DIR", format!("{share}.p2p.json")),
            ("SYNCBOX_AUTHORITY_DIR", format!("{share}.json")),
        ] {
            if let Some(root) = std::env::var_os(variable) {
                log_cleanup_failure(share, self.clean_external_state(Path::new(&root), &name));
            }
        }
    }

    fn clean_external_state(&self, root: &Path, name: &str) -> Result<()> {
        ensure!(root.is_absolute(), "old control directory must be absolute");
        match fs::symlink_metadata(root) {
            Ok(metadata) => ensure!(metadata.is_dir(), "invalid old control directory"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let root = fs::canonicalize(root)?;
        let data = fs::canonicalize(self.root())?;
        ensure!(
            !overlaps(&root, &data),
            "old control directory overlaps the data root"
        );
        for share in self.list_share_ids()? {
            let config = self.load_config(share)?;
            let local = canonical_or_projected_path(Path::new(&config.local_directory))?;
            ensure!(
                !overlaps(&root, &local),
                "old control directory overlaps a shared directory"
            );
        }
        remove_obsolete_file(&root.join(name))
    }
}

fn overlaps(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn log_cleanup_failure(share: ShareId, result: Result<()>) {
    if let Err(error) = result {
        warn!(%share, error = %format_args!("{error:#}"), "unable to clean obsolete share state");
    }
}

fn remove_obsolete_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            metadata.is_file(),
            "obsolete state is not a regular file: {}",
            path.display()
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    remove_if_present(path)?;
    sync_parent_directory(path.parent().expect("state file has a parent"))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("unable to remove {}", path.display())),
    }
}
