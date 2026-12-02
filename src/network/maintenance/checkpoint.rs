use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tracing::info;

use crate::{
    maintenance::{Checkpoint, Management, ManifestAck, capacity_warning},
    manifest::{Manifest, current_time_ms, scan_manifest_cached_after_validation},
    network::state::{ActiveShare, ManifestSnapshot},
};

use super::EpochOffer;

pub(in crate::network) fn reclaim_if_due(
    share: &ActiveShare,
    management: &mut Management,
) -> Result<bool> {
    let snapshot = share.manifest_snapshot()?;
    if !cfg!(unix)
        || snapshot.manifest.tombstones.is_empty()
        || !management.can_reclaim(snapshot.digest)
        || !capacity_warning(
            snapshot.manifest.entry_count(),
            share.paths.manifest_bytes(share.share_id)?,
        )
    {
        return Ok(false);
    }
    verify_deleted_paths(share, &snapshot.manifest)?;
    let compacted = without_tombstones(&snapshot.manifest);
    let checkpoint = Checkpoint::new(management.epoch, snapshot.digest, &compacted);
    management.begin_checkpoint(checkpoint)?;
    share.paths.save_management(management)?;
    publish_checkpoint(share, management, Some(compacted))?;
    info!(share_id = %share.share_id, epoch = management.epoch, tombstones = snapshot.manifest.tombstones.len(), "reclaimed confirmed tombstones");
    Ok(true)
}

pub(super) fn accept_epoch(
    share: &ActiveShare,
    management: &mut Management,
    offer: &EpochOffer,
    snapshot: &ManifestSnapshot,
) -> Result<()> {
    ensure!(
        offer.epoch != 0 && offer.epoch >= management.epoch,
        "owner presented an old management epoch"
    );
    if management.epoch == 0 {
        require_empty_join(share)?;
        ensure!(
            offer.advance.is_none(),
            "unexpected checkpoint for an empty member"
        );
        let mut empty = snapshot.manifest.clone();
        empty.management_epoch = Some((management.group, offer.epoch));
        share.save_manifest(empty)?;
        management.epoch = offer.epoch;
        return share.paths.save_management(management);
    }
    if offer.epoch == management.epoch {
        ensure!(
            offer.advance.is_none(),
            "unexpected checkpoint for a current member"
        );
        return Ok(());
    }
    let checkpoint = offer
        .advance
        .filter(|checkpoint| {
            checkpoint.before
                == (ManifestAck {
                    epoch: management.epoch,
                    digest: snapshot.digest,
                })
                && management.epoch.checked_add(1) == Some(offer.epoch)
        })
        .ok_or_else(|| anyhow!("local state does not match the committed checkpoint"))?;
    verify_deleted_paths(share, &snapshot.manifest)?;
    let current = without_tombstones(&snapshot.manifest);
    ensure!(
        current.sync_digest_after_validation() == checkpoint.after,
        "invalid compacted checkpoint digest"
    );
    management.begin_checkpoint(checkpoint)?;
    share.paths.save_management(management)?;
    publish_checkpoint(share, management, Some(current))
}

pub(in crate::network) fn finish_checkpoint(
    share: &ActiveShare,
    management: &mut Management,
) -> Result<()> {
    if !management.installing {
        let snapshot = share.manifest_snapshot()?;
        let stored = snapshot.manifest.management_epoch;
        if management.epoch == 0 {
            ensure!(
                stored.is_none_or(|(group, _)| group == management.group),
                "invalid managed bootstrap manifest"
            );
            return Ok(());
        }
        let expected = Some((management.group, management.epoch));
        if stored == expected {
            return Ok(());
        }
        if stored.is_none() && management.epoch == 1 {
            let mut manifest = snapshot.manifest.clone();
            manifest.management_epoch = expected;
            return share.save_manifest(manifest);
        }
        bail!("local manifest and management epoch do not match; no state was discarded");
    }
    let checkpoint = management
        .checkpoint
        .ok_or_else(|| anyhow!("checkpoint journal is missing"))?;
    let snapshot = share.manifest_snapshot()?;
    let stored = snapshot.manifest.management_epoch;
    let compacted = if snapshot.digest == checkpoint.before.digest
        && stored == Some((management.group, checkpoint.before.epoch))
    {
        verify_deleted_paths(share, &snapshot.manifest)?;
        let compacted = without_tombstones(&snapshot.manifest);
        ensure!(
            compacted.sync_digest_after_validation() == checkpoint.after,
            "invalid compacted checkpoint digest"
        );
        Some(compacted)
    } else if snapshot.digest == checkpoint.after
        && stored == Some((management.group, management.epoch))
    {
        None
    } else {
        bail!("checkpoint journal does not match the local manifest; no state was discarded");
    };
    publish_checkpoint(share, management, compacted)
}

fn publish_checkpoint(
    share: &ActiveShare,
    management: &mut Management,
    compacted: Option<Manifest>,
) -> Result<()> {
    if let Some(mut compacted) = compacted {
        compacted.management_epoch = Some((management.group, management.epoch));
        share.save_manifest(compacted)?;
    }
    management.installing = false;
    share.paths.save_management(management)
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

pub(in crate::network) fn verify_initial_tree(share: &ActiveShare) -> Result<()> {
    if !share.managed {
        return Ok(());
    }
    let snapshot = share.manifest_snapshot()?;
    let clock = share.paths.load_clock(share.share_id)?;
    let result = scan_manifest_cached_after_validation(
        &share.local_root()?,
        &snapshot.manifest,
        clock,
        &share.local_endpoint_id,
        current_time_ms(),
    )?;
    ensure!(
        !result.changed,
        "managed join directory contains unpublished changes; move them outside the share before continuing"
    );
    Ok(())
}

pub(super) fn require_empty_join(share: &ActiveShare) -> Result<()> {
    ensure!(
        !share.config()?.initial_sync_complete
            && share.manifest_snapshot()?.manifest.entry_count() == 0
            && fs::read_dir(share.local_root()?)?
                .next()
                .transpose()?
                .is_none(),
        "bootstrap requires a new registration with an empty directory"
    );
    Ok(())
}

pub(super) fn empty_digest(share: &ActiveShare) -> [u8; 32] {
    Manifest::empty(share.share_id, 0).sync_digest_after_validation()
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
