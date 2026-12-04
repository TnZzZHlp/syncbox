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

use super::replica::copy_verified;

pub(in crate::network) fn migrate(
    paths: &DataPaths,
    config: &mut ShareConfig,
    endpoint: EndpointId,
) -> Result<()> {
    let share_id = config.share_id;
    ensure!(
        !config.causal && !config.managed,
        "share is not unmanaged legacy"
    );
    ensure!(
        paths.load_manifest(share_id)?.management_epoch.is_none(),
        "checkpoint manifest requires its P2P control state"
    );
    let root = Path::new(&config.local_directory);
    ensure_directory_isolated_from_data_root(paths, &config_directory(config)?)?;
    let source = LocalRoot::open(root)?;
    let now = current_time_ms();
    let live = scan_live_manifest(root, share_id, &endpoint, now, &mut ScanHashes::default())?;
    paths.prepare_migration_objects(share_id)?;
    let mut imported = 0;
    for (path, entry) in &live.entries {
        let hash = &entry.sha256;
        if !paths.has_object(share_id, hash, entry.size)? {
            paths
                .write_object(share_id, hash, |output| {
                    copy_verified(source.open_file(path)?, output, entry.size, hash)
                })
                .with_context(|| {
                    format!("unable to import local file {path} for causal migration")
                })?;
            imported += 1;
        }
    }

    let owner = config.initial_sync_complete
        && config
            .initial_peers
            .contains(&endpoint_id_string(&endpoint));
    let mut store = CausalStore::new(share_id, owner);
    let projection = if owner {
        for path in live.paths() {
            store
                .state
                .change(store.writer, path, None, Value::at(&live, path))?;
        }
        let mut projection = store.state.project(endpoint).manifest;
        projection.scanned_at_ms = now;
        Some(projection)
    } else {
        None
    };
    config.causal = true;
    config.initial_sync_complete = owner;
    paths.commit_causal_migration(config, &store, projection.as_ref())?;
    let role = if owner { "owner" } else { "joiner" };
    info!(%share_id, role, imported_objects = imported, "migrated legacy share to causal synchronization");
    Ok(())
}
