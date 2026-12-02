use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
};

use anyhow::{Context, Result, bail, ensure};
use tracing::info;

use crate::{
    maintenance::{Choice, Control, Decision, Install},
    manifest::Manifest,
    network::state::ActiveShare,
};

pub(super) fn apply_decision(
    share: &ActiveShare,
    state: &mut Control,
    decision: Decision,
) -> Result<()> {
    let install = if let Choice::Compact(digest) = &decision.choice {
        let snapshot = share.manifest_snapshot()?;
        ensure!(
            snapshot.digest == *digest && !snapshot.manifest.tombstones.is_empty(),
            "local manifest does not match the committed P2P checkpoint"
        );
        verify_deleted_paths(share, &snapshot.manifest)?;
        Some(Install {
            digest: *digest,
            after: without_tombstones(&snapshot.manifest).sync_digest_after_validation(),
        })
    } else {
        None
    };
    state.append(decision, install)?;
    share.paths.save_management(state)?;
    finish_checkpoint(share, state)
}

pub(in crate::network) fn finish_checkpoint(
    share: &ActiveShare,
    state: &mut Control,
) -> Result<()> {
    let snapshot = share.manifest_snapshot()?;
    let expected = Some((state.group, state.epoch));
    let stored = snapshot.manifest.management_epoch;
    if let Some(Install {
        digest: before,
        after,
    }) = state.installing
    {
        if snapshot.digest == before && stored == Some((state.group, state.epoch - 1)) {
            verify_deleted_paths(share, &snapshot.manifest)?;
            let mut compacted = without_tombstones(&snapshot.manifest);
            ensure!(
                compacted.sync_digest_after_validation() == after,
                "invalid P2P checkpoint digest"
            );
            compacted.management_epoch = expected;
            share.save_manifest(compacted)?;
            info!(share_id = %share.share_id, epoch = state.epoch, tombstones = snapshot.manifest.tombstones.len(),
                "reclaimed confirmed tombstones");
        } else {
            ensure!(
                snapshot.digest == after && stored == expected,
                "P2P checkpoint journal does not match the local manifest; no state was discarded"
            );
        }
        state.installing = None;
        return share.paths.save_management(state);
    }
    if stored == expected {
        return Ok(());
    }
    if stored.is_none() && state.epoch == 1 {
        let mut manifest = snapshot.manifest.clone();
        manifest.management_epoch = expected;
        return share.save_manifest(manifest);
    }
    bail!("local manifest and P2P epoch do not match; no state was discarded")
}

fn without_tombstones(manifest: &Manifest) -> Manifest {
    Manifest {
        format_version: manifest.format_version,
        share_id: manifest.share_id,
        scanned_at_ms: manifest.scanned_at_ms,
        entries: manifest.entries.clone(),
        directories: manifest.directories.clone(),
        symlinks: manifest.symlinks.clone(),
        tombstones: BTreeMap::new(),
        management_epoch: manifest.management_epoch,
    }
}

pub(super) fn verify_deleted_paths(share: &ActiveShare, manifest: &Manifest) -> Result<()> {
    ensure!(
        cfg!(unix),
        "durable checkpoint deletion verification requires Unix"
    );
    let root = share.local_root()?;
    let mut parents = BTreeSet::from([root.clone()]);
    for path in manifest.tombstones.keys() {
        let mut directory = root.clone();
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            let target = directory.join(component);
            match fs::symlink_metadata(&target) {
                Err(error) if error.kind() == ErrorKind::NotFound => break,
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("unable to verify deletion of {}", target.display())
                    });
                }
                Ok(metadata) if components.peek().is_some() && metadata.is_dir() => {
                    parents.insert(target.clone());
                    directory = target;
                }
                Ok(_) if components.peek().is_some() => break,
                Ok(_) => bail!(
                    "a deleted path is present in the local directory: {}",
                    target.display()
                ),
            }
        }
    }
    for parent in parents.into_iter().rev() {
        fs::File::open(&parent)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("unable to persist deletions below {}", parent.display()))?;
    }
    Ok(())
}
