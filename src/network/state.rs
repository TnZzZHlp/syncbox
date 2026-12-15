use std::{
    collections::{BTreeSet, HashMap},
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use anyhow::{Result, anyhow};
use iroh::{EndpointId, endpoint::Connection};
use tokio::sync::Mutex;

use crate::{
    manifest::{ScanHashes, current_time_ms},
    runtime::{RuntimeStatusCache, StatusUpdate},
    storage::DataPaths,
    types::{RuntimeState, RuntimeStatus, ShareConfig, ShareId, SyncHealth},
};

use super::{
    causal::ObjectChecks,
    download_rates::DownloadCounter,
    local::directory_root,
    multipath::DownloadCoordinator,
    peer_connections::PeerConnections,
    scheduling::{PeerSchedule, SyncOutcome},
    transport::ConnectionPool,
    watch_scans::WatchScans,
};

/// Error reported when a peer publishes symbolic links on a platform that cannot create them.
pub const WINDOWS_SYMLINK_ERROR: &str = "symbolic links are unsupported on Windows";
#[derive(Clone)]
pub struct ActiveShare {
    pub(crate) paths: DataPaths,
    pub(crate) share_id: ShareId,
    pub(crate) config: Arc<RwLock<ShareConfig>>,
    pub(super) downloads: Arc<DownloadCoordinator>,
    pub(super) chunk_grants: Arc<super::multipath::Grants>,
    #[cfg(test)]
    pub(super) chunk_path_reports: Arc<std::sync::Mutex<Vec<Vec<u64>>>>,
    #[cfg(test)]
    pub(super) chunk_read_budget: Arc<std::sync::Mutex<Option<Arc<tokio::sync::Semaphore>>>>,
    pub(crate) operation_lock: Arc<Mutex<()>>,
    pub(super) causal_object_gate: Arc<tokio::sync::RwLock<()>>,
    pub(super) causal_objects_dirty: Arc<AtomicBool>,
    pub(super) causal_object_checks: Arc<ObjectChecks>,
    pub(super) causal_scan_hashes: Arc<std::sync::Mutex<ScanHashes>>,
    pub(super) runtime: Arc<std::sync::Mutex<ShareRuntime>>,
    pub(crate) manifest_generation: Arc<AtomicU64>,
    pub(crate) network_generation: Arc<AtomicU64>,
    pub(crate) peer_schedule: Arc<Mutex<HashMap<EndpointId, PeerSchedule>>>,
    pub(crate) connections: Arc<ConnectionPool>,
    pub(super) watch_scans: Arc<std::sync::Mutex<WatchScans>>,
    pub(crate) watcher_active: Arc<AtomicBool>,
    pub(crate) local_endpoint_id: EndpointId,
}

#[derive(Default)]
pub(super) struct ShareRuntime {
    status: RuntimeStatusCache,
    peers: PeerConnections,
}

impl ActiveShare {
    pub(super) async fn consume_sync_trigger(&self) -> Result<()> {
        if self.paths.take_sync_trigger(self.share_id)? {
            self.watch_scans
                .lock()
                .expect("watch scans lock poisoned")
                .request_full_scan(Instant::now());
            self.retry_peers().await;
        }
        Ok(())
    }

    pub(super) fn scan_deadline(&self) -> Option<Instant> {
        self.watch_scans
            .lock()
            .expect("watch scans lock poisoned")
            .deadline()
    }

    pub(super) fn connected_peer_ids(&self) -> Result<BTreeSet<EndpointId>> {
        self.runtime
            .lock()
            .map_err(|_| anyhow!("runtime status lock was poisoned"))
            .map(|runtime| runtime.peers.connected_ids())
    }

    pub(super) fn download_counter(&self, peer: EndpointId) -> Option<DownloadCounter> {
        self.runtime
            .lock()
            .ok()
            .map(|mut runtime| runtime.peers.download_counter(peer))
    }

    pub(super) fn select_due_peers(
        &self,
        candidates: &mut Vec<EndpointId>,
        schedules: &HashMap<EndpointId, PeerSchedule>,
        generation: u64,
        limit: usize,
    ) -> Result<()> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|_| anyhow!("runtime status lock was poisoned"))?;
        let priorities = runtime.peers.priorities();
        super::scheduling::select_due_peers(
            candidates,
            schedules,
            Instant::now(),
            generation,
            limit,
            |peer| {
                priorities
                    .get(peer)
                    .copied()
                    .unwrap_or_else(|| (false, runtime.peers.download_speed(peer)))
            },
        );
        drop(runtime);
        Ok(())
    }

    pub(super) fn peer_download_speed(&self, peer: &EndpointId) -> u64 {
        self.runtime
            .lock()
            .map_or(0, |runtime| runtime.peers.download_speed(peer))
    }

    pub(crate) async fn retry_peers(&self) {
        self.network_generation.fetch_add(1, Ordering::AcqRel);
        let mut schedules = self.peer_schedule.lock().await;
        for schedule in schedules.values_mut() {
            schedule.retry_now();
        }
    }

    pub(crate) async fn record_peer_attempt(
        &self,
        peer: EndpointId,
        generation: u64,
        network_generation: u64,
        outcome: Option<&SyncOutcome>,
    ) {
        let mut schedules = self.peer_schedule.lock().await;
        let schedule = schedules.entry(peer).or_default();
        schedule.after_attempt(Instant::now(), generation, outcome);
        if self.network_generation.load(Ordering::Acquire) != network_generation {
            schedule.retry_now();
        }
        drop(schedules);
    }

    pub(crate) fn local_root(&self) -> Result<PathBuf> {
        let directory = self
            .config
            .read()
            .map_err(|_| anyhow!("share configuration lock was poisoned"))?
            .local_directory
            .clone();
        directory_root(&directory)
    }

    pub(crate) fn config(&self) -> Result<ShareConfig> {
        self.config
            .read()
            .map_err(|_| anyhow!("share configuration lock was poisoned"))
            .map(|config| config.clone())
    }

    pub(crate) fn replace_config(&self, config: ShareConfig) -> Result<()> {
        let mut guard = self
            .config
            .write()
            .map_err(|_| anyhow!("share configuration lock was poisoned"))?;
        *guard = config;
        drop(guard);
        Ok(())
    }
}

pub fn update_runtime(
    share: &Arc<ActiveShare>,
    update: impl FnOnce(&mut RuntimeStatus, u64),
) -> Result<()> {
    persist_runtime(share, StatusUpdate::State, None, update)
}

fn truncate_error(mut message: String) -> String {
    message.truncate(message.floor_char_boundary(4096));
    message
}

pub(super) fn record_scan_error(share: &ActiveShare, message: &str) -> Result<()> {
    persist_runtime(share, StatusUpdate::State, None, |status, _| {
        status.scan_error = Some(truncate_error(message.to_owned()));
    })
}

pub(super) fn record_scan(
    share: &ActiveShare,
    changes: usize,
    scan_warning: Option<String>,
) -> Result<()> {
    let kind = if changes == 0 {
        StatusUpdate::QuietScan
    } else {
        StatusUpdate::State
    };
    persist_runtime(share, kind, None, |status, now| {
        status.last_scan_at_ms = Some(now);
        status.scan_error = scan_warning.map(truncate_error);
        if changes > 0 {
            status.pending_updates = changes;
        }
    })
}

pub(super) fn record_peer_connection(share: &ActiveShare, connection: &Connection) -> Result<()> {
    persist_runtime(
        share,
        StatusUpdate::State,
        Some(connection),
        |status, now_ms| {
            status.last_connection_at_ms = Some(now_ms);
        },
    )
}

fn persist_runtime(
    share: &ActiveShare,
    kind: StatusUpdate,
    connection: Option<&Connection>,
    update: impl FnOnce(&mut RuntimeStatus, u64),
) -> Result<()> {
    let mut runtime = share
        .runtime
        .lock()
        .map_err(|_| anyhow!("runtime status lock was poisoned"))?;
    let ShareRuntime { status, peers } = &mut *runtime;
    if let Some(connection) = connection {
        peers.observe(connection);
    }
    let result = status.update(
        &share.paths,
        share.share_id,
        current_time_ms(),
        kind,
        |status, now_ms| {
            update(status, now_ms);
            if status.state == RuntimeState::Stopped {
                peers.clear();
            }
            status.peer_connections = peers.snapshots(matches!(kind, StatusUpdate::Heartbeat));
            status.connected_peers = status.peer_connections.len();
        },
    );
    drop(runtime);
    result
}

pub fn set_runtime_state(
    share: &Arc<ActiveShare>,
    state: RuntimeState,
    health: SyncHealth,
    error: Option<&str>,
) -> Result<()> {
    update_runtime(share, |status, _| {
        status.state = state;
        status.health = health;
        status.last_error = error.map(str::to_owned);
    })
}

pub fn set_runtime_error(share: &Arc<ActiveShare>, message: &str) -> Result<()> {
    update_runtime(share, |status, _| {
        status.state = RuntimeState::Degraded;
        status.health = SyncHealth::Offline;
        status.last_error = Some(message.to_owned());
    })
}

pub fn refresh_heartbeat(share: &Arc<ActiveShare>) -> Result<()> {
    persist_runtime(share, StatusUpdate::Heartbeat, None, |_, _| {})
}

pub fn set_stopped(share: &Arc<ActiveShare>) -> Result<()> {
    update_runtime(share, |status, _| {
        status.process_id = 0;
        status.state = RuntimeState::Stopped;
    })
}
