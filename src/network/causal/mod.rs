use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Result, anyhow};

use crate::{
    manifest::{Manifest, ScanHashes, current_time_ms, scan_live_manifest},
    storage::CausalStore,
};

use super::{
    state::{ActiveShare, update_runtime},
    watch_scans::ScanScope,
};

mod access;
mod content;
mod delta;
mod exchange;
mod materialize;
mod migrate;
mod objects;
mod progress;
mod replica;

pub(super) use content::{ContentMismatch, copy_verified_indexed, try_reflink};
pub(super) use exchange::{Role, synchronize};
pub(super) use migrate::migrate;
pub(super) use objects::{ObjectChecks, run_audits};
pub(super) use replica::resolve;

pub(super) const VERSION: u16 = 4;

fn scan_hashes(share: &ActiveShare) -> Result<std::sync::MutexGuard<'_, ScanHashes>> {
    share
        .causal_scan_hashes
        .lock()
        .map_err(|_| anyhow!("causal scan cache lock was poisoned"))
}

fn read_causal_tree(share: &ActiveShare, root: &Path) -> Result<Manifest> {
    let mut hashes = scan_hashes(share)?;
    scan_live_manifest(
        root,
        share.share_id,
        &share.local_endpoint_id,
        current_time_ms(),
        &mut hashes,
    )
}

#[cfg(any(unix, windows))]
fn persist_scan_hashes(share: &ActiveShare) -> Result<()> {
    let mut hashes = scan_hashes(share)?;
    share.paths.save_scan_hashes(share.share_id, &mut hashes);
    Ok(())
}

#[cfg(test)]
pub(super) fn scan_locked(share: &Arc<ActiveShare>) -> Result<usize> {
    let mut store = share.paths.load_causal(share.share_id)?;
    Ok(scan_loaded(share, &mut store)?.changes)
}

pub(super) fn scan_watched(share: &Arc<ActiveShare>, scope: &ScanScope) -> Result<bool> {
    let mut store = share.paths.load_causal(share.share_id)?;
    Ok(scan_share(share, &mut store, scope)?.full_scan)
}

pub(super) fn scan_loaded(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
) -> Result<replica::ScanOutcome> {
    scan_share(share, store, &ScanScope::Full)
}

fn scan_share(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    scope: &ScanScope,
) -> Result<replica::ScanOutcome> {
    let outcome = match replica::scan(share, store, scope) {
        Ok(outcome) => outcome,
        Err(error) => {
            let Some(replica::MissingObjects(missing)) = error.downcast_ref() else {
                return Err(error);
            };
            update_runtime(share, |status, _| status.pending_downloads = *missing)?;
            return Ok(replica::ScanOutcome::default());
        }
    };
    if store.ready
        && let Ok(_exclusive) = share.causal_object_gate.try_write()
        && share.causal_objects_dirty.swap(false, Ordering::AcqRel)
    {
        let files = store.state.files()?;
        if let Err(error) = share
            .paths
            .prune_objects(share.share_id, &files)
            .and_then(|()| share.causal_object_checks.retain(&files))
        {
            share.causal_objects_dirty.store(true, Ordering::Release);
            return Err(error);
        }
    }
    Ok(outcome)
}
