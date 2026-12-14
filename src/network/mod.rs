//! Peer synchronization engine.
//!
//! The engine is split into small private modules:
//!
//! - `state`: per-share runtime state and status persistence.
//! - `registry`: share lookup, initial-sync handoff, and registry loading.
//! - `scheduling`: peer retry scheduling and scan cadence decisions.
//! - `lifecycle`: watchers, accept loop, sync cycles, and shutdown.
//! - `client`: outbound peer synchronization.
//! - `incoming`: inbound connection and stream handling.
//! - `auth`: per-stream HMAC authentication and ML-KEM key exchange.
//! - `pq`: authenticated encryption records for control and chunk streams.
//! - `wire`: session modes, pull descriptors, and validation.
//! - `transfer`: resumable partial files and content verification.
//! - `local`: shared-directory path, permission, and staged-write helpers.
//! - `transport`, `io`, `diagnostics`, `connectivity`: Iroh plumbing.

use std::{sync::Arc, time::Duration};

use anyhow::{Result, anyhow};
use tokio::sync::Notify;
use tracing::{error, info, warn};

use crate::{
    identity::DeviceIdentity,
    storage::DataPaths,
    types::{RuntimeState, ShareId, SyncHealth},
};

mod auth;
mod batch;
mod causal;
mod client;
mod connection_cache;
mod connectivity;
mod diagnostics;
mod discovery;
mod download_rates;
mod incoming;
mod io;
mod lifecycle;
mod local;
mod multipath;
mod peer_connections;
mod peer_directory;
mod peer_sessions;
mod pq;
mod registry;
mod scheduling;
mod state;
mod transfer;
mod transport;
mod watch_scans;
mod wire;
mod workers;

pub use registry::{InitialSyncStatus, attempt_initial_sync};
pub(crate) use registry::{resolve_causal_offline, scan_causal_offline};

use connectivity::spawn_connectivity_monitor;
use lifecycle::{run_cycles, spawn_accept_loop, spawn_pool_maintenance, start_watchers};
use registry::load_registry;
use state::{set_runtime_error, set_runtime_state, set_stopped};
use transport::bind_endpoint;

pub const SYNCBOX_ALPN: &[u8] = b"syncbox/2";

pub(crate) const HASH_BUFFER_BYTES: usize = 256 * 1024;
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const MAX_INCOMING_HANDLERS: usize = 64;

pub async fn run(
    paths: DataPaths,
    identity: DeviceIdentity,
    share_ids: Vec<ShareId>,
    once: bool,
) -> Result<()> {
    let registry_lock = paths.acquire_registry_lock()?;
    let Some(_device_lock) = paths.try_acquire_device_run_lock()? else {
        anyhow::bail!("syncbox run is already active for this device");
    };
    let mut share_ids = share_ids;
    share_ids.sort_unstable();
    share_ids.dedup();
    let _share_locks = share_ids
        .iter()
        .map(|&share_id| {
            paths.try_acquire_share_lock(share_id)?.ok_or_else(|| {
                anyhow!("share {share_id} is already in use by another Syncbox process")
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let registry = load_registry(&paths, identity.endpoint_id(), &share_ids)?;
    drop(registry_lock);
    if registry.shares.is_empty() {
        return Ok(());
    }

    info!(
        shares = registry.shares.len(),
        once, "starting synchronization"
    );
    for share in registry.values() {
        set_runtime_state(&share, RuntimeState::Starting, SyncHealth::Unknown, None)?;
    }

    let endpoint = match bind_endpoint(identity.secret_key(), discovery::DiscoveryMode::Run).await {
        Ok(endpoint) => {
            info!("Iroh endpoint started");
            endpoint
        }
        Err(error) => {
            error!(
                error = %format_args!("{error:#}"),
                "unable to start the global Iroh endpoint"
            );
            for share in registry.values() {
                let _ = set_runtime_error(&share, "unable to start Iroh endpoint");
            }
            return Err(anyhow!(error).context("unable to start the global Iroh endpoint"));
        }
    };

    let accept_task = spawn_accept_loop(endpoint.clone(), registry.clone());
    let maintenance_task = spawn_pool_maintenance(endpoint.clone(), &registry);
    let object_audit_task =
        (!once).then(|| tokio::spawn(causal::run_audits(endpoint.clone(), registry.clone())));
    let scan_notify = Arc::new(Notify::new());
    let connectivity_task = (!once).then(|| {
        spawn_connectivity_monitor(endpoint.clone(), registry.clone(), Arc::clone(&scan_notify))
    });
    let watchers = if once {
        Vec::new()
    } else {
        let mut watchers = start_watchers(&registry, &scan_notify);
        match lifecycle::start_trigger_watcher(&paths, Arc::clone(&scan_notify)) {
            Ok(watcher) => watchers.push(watcher),
            Err(error) => {
                tracing::warn!(%error, "sync trigger watcher unavailable; using five-second polling");
            }
        }
        watchers
    };
    let result = run_cycles(&endpoint, &registry, once, &scan_notify).await;
    drop(watchers);
    endpoint.close().await;
    if let Err(error) = maintenance_task.await {
        warn!(error = %error, "connection pool maintenance failed during shutdown");
    }
    if let Some(task) = connectivity_task
        && let Err(error) = task.await
    {
        warn!(error = %error, "connectivity monitor failed during shutdown");
    }
    if let Some(task) = object_audit_task
        && let Err(error) = task.await
    {
        warn!(error = %error, "causal object audit failed during shutdown");
    }
    if let Err(error) = accept_task.await {
        warn!(
            error = %format_args!("{error:#}"),
            "incoming accept loop failed during shutdown"
        );
    }
    for share in registry.values() {
        share.downloads.drain().await;
        let _ = set_stopped(&share);
    }
    info!("synchronization stopped");
    result
}

pub(crate) fn run_blocking<T>(operation: impl FnOnce() -> T) -> T {
    if matches!(
        tokio::runtime::Handle::current().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread
    ) {
        tokio::task::block_in_place(operation)
    } else {
        operation()
    }
}

#[cfg(test)]
mod tests;
