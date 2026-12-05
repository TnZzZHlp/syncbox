use std::path::Path;

use anyhow::{Context, Result, ensure};
use iroh::EndpointId;
use tracing::info;

use crate::{
    app::directory::{config_directory, ensure_directory_isolated_from_data_root},
    manifest::{LocalRoot, ScanHashes, causal::Value, current_time_ms, scan_live_manifest},
    storage::{CausalStore, DataPaths},
    types::{ShareConfig, endpoint_id_string},
};

use super::content::copy_verified_indexed;

pub(in crate::network) fn migrate(
    paths: &DataPaths,
    config: &mut ShareConfig,
    endpoint: EndpointId,
) -> Result<()> {
    let share_id = config.share_id;
    ensure!(!config.causal, "share is already causal");
    let previous = paths.load_manifest(share_id)?;
    let root = Path::new(&config.local_directory);
    ensure_directory_isolated_from_data_root(paths, &config_directory(config)?)?;
    let source = LocalRoot::open(root)?;
    let now = current_time_ms();
    let mut hashes = ScanHashes::default();
    let live = scan_live_manifest(root, share_id, &endpoint, now, &mut hashes)?;
    paths.prepare_migration_objects(share_id)?;
    let mut imported = 0;
    for (path, entry) in &live.entries {
        let hash = &entry.sha256;
        if !paths.has_object(share_id, hash, entry.size)? {
            let index = paths
                .write_object(share_id, hash, |output| {
                    copy_verified_indexed(source.open_file(path)?, output, entry.size, hash)
                })
                .with_context(|| {
                    format!("unable to import local file {path} for causal migration")
                })?;
            if let Some(index) = index {
                paths.save_object_index(share_id, hash, &index);
            }
            imported += 1;
        }
    }

    let owner = config.initial_sync_complete
        && config
            .initial_peers
            .contains(&endpoint_id_string(&endpoint));
    let mut store = CausalStore::new(share_id, owner);
    store.migration_pending = config.initial_sync_complete && !owner;
    if owner {
        for path in live.paths() {
            store
                .state
                .change(store.writer, path, None, Value::at(&live, path))?;
        }
        #[cfg(windows)]
        for (path, link) in previous.symlinks {
            if Value::at(&live, &path).is_none() {
                store.state.change(
                    store.writer,
                    &path,
                    None,
                    Some(Value::Symlink {
                        target: link.target,
                    }),
                )?;
            }
        }
    }
    #[cfg(not(windows))]
    drop(previous);
    let projection = if owner {
        let mut projection = store.state.project(endpoint).manifest;
        projection.scanned_at_ms = now;
        projection
    } else {
        live
    };
    config.causal = true;
    config.managed = false;
    config.initial_sync_complete = owner;
    paths.commit_causal_migration(config, &store, &projection)?;
    #[cfg(any(unix, windows))]
    paths.save_scan_hashes(share_id, &mut hashes);
    let role = if owner { "owner" } else { "joiner" };
    info!(%share_id, role, imported_objects = imported, "migrated legacy share to causal synchronization");
    Ok(())
}
