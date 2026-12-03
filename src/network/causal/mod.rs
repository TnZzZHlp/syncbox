use std::sync::{Arc, atomic::Ordering};

use anyhow::Result;

use super::state::{ActiveShare, update_runtime};

mod access;
mod exchange;
mod materialize;
mod progress;
mod replica;

pub(super) use exchange::{Role, synchronize};
pub(super) use replica::resolve;

pub(super) const VERSION: u16 = 2;

pub(super) fn scan_locked(share: &Arc<ActiveShare>) -> Result<usize> {
    let mut store = share.paths.load_causal(share.share_id)?;
    let changes = match replica::scan(share, &mut store) {
        Ok(changes) => changes,
        Err(error) => {
            let Some(replica::MissingObjects(missing)) = error.downcast_ref() else {
                return Err(error);
            };
            update_runtime(share, |status, _| status.pending_downloads = *missing)?;
            return Ok(0);
        }
    };
    if let Ok(_exclusive) = share.causal_object_gate.try_write()
        && share.causal_objects_dirty.swap(false, Ordering::AcqRel)
        && let Err(error) = share
            .paths
            .prune_objects(share.share_id, &store.state.files()?)
    {
        share.causal_objects_dirty.store(true, Ordering::Release);
        return Err(error);
    }
    Ok(changes)
}
