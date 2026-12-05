use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Result, anyhow};

use crate::{
    manifest::{Manifest, current_time_ms, scan_live_manifest},
    storage::CausalStore,
};

use super::state::{ActiveShare, update_runtime};

mod access;
mod exchange;
mod materialize;
mod migrate;
mod objects;
mod progress;
mod replica;

pub(super) use exchange::{Role, synchronize};
pub(super) use migrate::migrate;
pub(super) use objects::{ObjectChecks, run_audits};
pub(super) use replica::{ContentMismatch, copy_verified, resolve};

pub(super) const VERSION: u16 = 3;

fn read_causal_tree(share: &ActiveShare, root: &Path) -> Result<Manifest> {
    let mut hashes = share
        .causal_scan_hashes
        .lock()
        .map_err(|_| anyhow!("causal scan cache lock was poisoned"))?;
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
    let mut hashes = share
        .causal_scan_hashes
        .lock()
        .map_err(|_| anyhow!("causal scan cache lock was poisoned"))?;
    share.paths.save_scan_hashes(share.share_id, &mut hashes);
    Ok(())
}

pub(super) fn scan_locked(share: &Arc<ActiveShare>) -> Result<usize> {
    let mut store = share.paths.load_causal(share.share_id)?;
    Ok(scan_loaded(share, &mut store)?.changes)
}

pub(super) fn scan_loaded(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
) -> Result<replica::ScanOutcome> {
    let outcome = match replica::scan(share, store) {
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
