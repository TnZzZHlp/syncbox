use std::{
    collections::HashMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64},
    },
};

use anyhow::Result;
use iroh::EndpointId;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::{
    identity::{self, DeviceIdentity},
    manifest::causal::Resolution,
    storage::DataPaths,
    types::{RuntimeState, ShareId, SyncHealth},
};

use super::{
    causal,
    lifecycle::heartbeat_loop,
    peer_sessions::sync_known_peers,
    scheduling::initial_sync_status,
    state::{ActiveShare, ShareRuntime, set_runtime_state, set_stopped},
    transport::{ConnectionPool, bind_endpoint},
};

#[derive(Clone)]
pub struct ShareRegistry {
    pub(crate) shares: Arc<HashMap<ShareId, Arc<ActiveShare>>>,
}

pub(super) type WeakShares = std::sync::Weak<HashMap<ShareId, Arc<ActiveShare>>>;

impl ShareRegistry {
    pub(crate) fn get(&self, share_id: ShareId) -> Option<Arc<ActiveShare>> {
        self.shares.get(&share_id).cloned()
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = Arc<ActiveShare>> + '_ {
        self.shares.values().cloned()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialSyncStatus {
    Complete,
    Pending,
    Offline,
}

/// Attempts the mandatory initial peer connection after `join` has already persisted its state.
///
/// The registry lock keeps removal from racing this handoff. Peer-level connection failures are
/// normal and return `Offline`; state and lifecycle errors propagate to the caller.
pub async fn attempt_initial_sync(
    paths: DataPaths,
    identity: DeviceIdentity,
    share_id: ShareId,
) -> Result<InitialSyncStatus> {
    let _registry_lock = paths.acquire_registry_lock()?;
    let Some(_device_lock) = paths.try_acquire_device_run_lock()? else {
        return Ok(InitialSyncStatus::Offline);
    };
    let Some(_share_lock) = paths.try_acquire_share_lock(share_id)? else {
        return Ok(InitialSyncStatus::Offline);
    };
    let registry = load_registered_shares(&paths, identity.endpoint_id(), &[share_id], false)?;
    let Some(share) = registry.get(share_id) else {
        return Ok(InitialSyncStatus::Offline);
    };
    set_runtime_state(
        &share,
        RuntimeState::Synchronizing,
        SyncHealth::Pending,
        None,
    )?;
    let endpoint = match bind_endpoint(identity.secret_key()).await {
        Ok(endpoint) => endpoint,
        Err(error) => {
            warn!(
                share_id = %share_id,
                error = %format_args!("{error:#}"),
                "unable to start Iroh endpoint for initial sync"
            );
            return Err(cleanup_initial_sync_error(
                &share,
                anyhow::Error::new(error).context("unable to start Iroh endpoint for initial sync"),
            ));
        }
    };
    let accept_task = super::lifecycle::spawn_chunk_accept_loop(endpoint.clone(), registry.clone());
    let result = tokio::select! {
        result = sync_known_peers(&endpoint, &share) => result,
        () = heartbeat_loop(&registry) => unreachable!("heartbeat loop returned"),
    };
    endpoint.close().await;
    if let Err(error) = accept_task.await {
        warn!(%error, "initial synchronization chunk accept loop failed");
    }
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) => return Err(cleanup_initial_sync_error(&share, error)),
    };
    if outcome.connected {
        let status = initial_sync_status(&outcome);
        match status {
            InitialSyncStatus::Complete => {
                info!(share_id = %share_id, "initial synchronization completed");
            }
            InitialSyncStatus::Pending => {
                info!(
                    share_id = %share_id,
                    pending_downloads = outcome.pending_downloads,
                    pending_updates = outcome.pending_updates,
                    "initial synchronization remains pending"
                );
            }
            InitialSyncStatus::Offline => unreachable!("connected outcome cannot be offline"),
        }
        set_stopped(&share)?;
        return Ok(status);
    }

    info!(share_id = %share_id, "initial synchronization found no online peers");
    set_runtime_state(
        &share,
        RuntimeState::WaitingForPeers,
        SyncHealth::Offline,
        None,
    )?;
    set_stopped(&share)?;
    Ok(InitialSyncStatus::Offline)
}

pub fn cleanup_initial_sync_error(share: &Arc<ActiveShare>, error: anyhow::Error) -> anyhow::Error {
    let cleanup = set_runtime_state(
        share,
        RuntimeState::WaitingForPeers,
        SyncHealth::Offline,
        Some("initial synchronization failed"),
    )
    .and_then(|()| set_stopped(share));
    if let Err(cleanup_error) = cleanup {
        return error.context(format!(
            "initial synchronization failed; unable to reset runtime state: {cleanup_error:#}"
        ));
    }
    error.context("initial synchronization failed")
}

pub fn load_registry(
    paths: &DataPaths,
    endpoint_id: EndpointId,
    share_ids: &[ShareId],
) -> Result<ShareRegistry> {
    load_registered_shares(paths, endpoint_id, share_ids, true)
}

pub(super) fn load_registered_shares(
    paths: &DataPaths,
    endpoint_id: EndpointId,
    share_ids: &[ShareId],
    migrate_legacy: bool,
) -> Result<ShareRegistry> {
    let mut shares = HashMap::new();
    let connections = Arc::new(ConnectionPool::default());
    for share_id in share_ids {
        let mut config = paths.load_config(*share_id)?;
        let management = paths.load_management(*share_id)?;
        if migrate_legacy && !config.causal && !config.managed && management.is_none() {
            causal::migrate(paths, &mut config, endpoint_id).map_err(|error| {
                error.context(format!("unable to migrate legacy share {share_id}"))
            })?;
        }
        if config.causal {
            anyhow::ensure!(
                management.is_none(),
                "causal shares do not use fixed maintenance rosters"
            );
            paths.load_causal(*share_id)?;
            paths.finish_causal_migration(*share_id)?;
        }
        let control_key = if let Some(control) = &management {
            anyhow::ensure!(
                config.initial_sync_complete && control.seed.contains(&endpoint_id.to_string()),
                "local device is not configured for this P2P roster"
            );
            let identity = identity::load_existing(paths)?.ok_or_else(|| {
                anyhow::anyhow!("P2P control state requires the original device identity")
            })?;
            anyhow::ensure!(
                identity.endpoint_id() == endpoint_id,
                "P2P signing identity does not match the transport"
            );
            Some(identity.secret_key())
        } else {
            if config.managed {
                anyhow::bail!(
                    "share {share_id} is missing its P2P control state; v1.5.0 owner-mode shares require migration"
                );
            }
            None
        };
        shares.insert(
            *share_id,
            Arc::new(ActiveShare {
                paths: paths.clone(),
                share_id: *share_id,
                config: Arc::new(RwLock::new(config)),
                receive_lock: Arc::new(Mutex::new(())),
                chunk_grants: Arc::default(),
                #[cfg(test)]
                chunk_path_reports: Arc::default(),
                operation_lock: Arc::new(Mutex::new(())),
                causal_object_gate: Arc::new(tokio::sync::RwLock::new(())),
                causal_objects_dirty: Arc::new(AtomicBool::new(true)),
                causal_object_checks: Arc::default(),
                causal_scan_hashes: Arc::default(),
                managed: management.is_some(),
                control_key,
                management_gate: Arc::new(Mutex::new(())),
                runtime: Arc::new(std::sync::Mutex::new(ShareRuntime::default())),
                manifest_generation: Arc::new(AtomicU64::new(0)),
                network_generation: Arc::new(AtomicU64::new(0)),
                manifest_cache: Arc::new(std::sync::Mutex::new(None)),
                peer_schedule: Arc::new(Mutex::new(HashMap::new())),
                connections: Arc::clone(&connections),
                scan_dirty: Arc::new(AtomicBool::new(true)),
                watcher_active: Arc::new(AtomicBool::new(false)),
                last_scan: Arc::new(Mutex::new(None)),
                local_endpoint_id: endpoint_id,
            }),
        );
    }
    let shares = Arc::new(shares);
    connections.register_incoming_shares(Arc::downgrade(&shares));
    Ok(ShareRegistry { shares })
}

pub fn resolve_causal_offline(
    paths: &DataPaths,
    share_id: ShareId,
    endpoint: EndpointId,
    path: &str,
    how: Resolution,
) -> Result<()> {
    let registry = load_registry(paths, endpoint, &[share_id])?;
    let share = registry
        .get(share_id)
        .ok_or_else(|| anyhow::anyhow!("unknown share"))?;
    causal::resolve(&share, path, how)
}

pub fn scan_causal_offline(
    paths: &DataPaths,
    share_id: ShareId,
    endpoint: EndpointId,
) -> Result<(usize, usize)> {
    let registry = load_registry(paths, endpoint, &[share_id])?;
    let share = registry
        .get(share_id)
        .ok_or_else(|| anyhow::anyhow!("unknown share"))?;
    let changed = causal::scan_locked(&share)?;
    Ok((changed, share.manifest_snapshot()?.manifest.entries.len()))
}
