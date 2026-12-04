use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::Path,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use anyhow::Context;
#[cfg(unix)]
use anyhow::anyhow;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh::{
    Endpoint, EndpointId, SecretKey, TransportAddr,
    address_lookup::{AddrFilter, EndpointData},
};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::{
    sync::{Mutex, Notify},
    time::timeout,
};

#[cfg(unix)]
use crate::{
    manifest::{DirectoryEntry, Tombstone},
    network::local::*,
};

use super::*;
use crate::{
    manifest::{MANIFEST_FORMAT_VERSION, Manifest, ManifestEntry, SymlinkEntry},
    network::{
        auth::*,
        batch::{MAX_TRANSFER_BATCH_BYTES, MAX_TRANSFER_FILES},
        client::*,
        incoming::*,
        lifecycle::*,
        registry::*,
        scheduling::*,
        state::*,
        transfer::*,
        transport::ConnectionPool,
        wire::*,
    },
    types::{
        ClockState, FORMAT_VERSION, HlcTimestamp, KnownPeers, PROTOCOL_VERSION, RuntimeStatus,
        ShareConfig, ShareId, ShareSecret,
    },
};

mod causal;
mod connection_cache;
mod download_rates;
mod lifecycle;
mod local;
#[cfg(unix)]
mod maintenance;
mod migration;
mod multipath;
mod peer_directory;
mod peer_sessions;
mod scheduling;
mod state;
mod transfer;
mod transport;
mod wire;

pub(super) fn config() -> (ShareConfig, EndpointId, EndpointId) {
    let client = SecretKey::from_bytes(&[1; 32]).public();
    let server = SecretKey::from_bytes(&[2; 32]).public();
    (
        ShareConfig {
            format_version: FORMAT_VERSION,
            share_id: ShareId([3; 32]),
            share_secret: ShareSecret::from_bytes([4; 32]),
            name: "test".to_owned(),
            local_directory: "/tmp/test".to_owned(),
            created_at_ms: 0,
            initial_peers: vec![server.to_string()],
            initial_sync_complete: true,
            managed: false,
            causal: false,
        },
        client,
        server,
    )
}

#[allow(clippy::needless_pass_by_value)]
pub(super) fn active_share(
    root: &Path,
    manifest: Manifest,
    endpoint: EndpointId,
) -> Arc<ActiveShare> {
    let paths = DataPaths::from_root(root.parent().unwrap().join("state"));
    let config = ShareConfig {
        format_version: FORMAT_VERSION,
        share_id: manifest.share_id,
        share_secret: ShareSecret::from_bytes([9; 32]),
        name: "test".to_owned(),
        local_directory: root.to_string_lossy().into_owned(),
        created_at_ms: 0,
        initial_peers: Vec::new(),
        initial_sync_complete: true,
        managed: false,
        causal: false,
    };
    paths
        .create_share_state(
            &config,
            &manifest,
            &ClockState::new(),
            &KnownPeers::empty(),
            &RuntimeStatus::stopped(0),
        )
        .unwrap();
    Arc::new(ActiveShare {
        paths,
        share_id: manifest.share_id,
        config: Arc::new(RwLock::new(config)),
        receive_lock: Arc::new(Mutex::new(())),
        chunk_grants: Arc::default(),
        chunk_path_reports: Arc::default(),
        operation_lock: Arc::new(Mutex::new(())),
        causal_object_gate: Arc::new(tokio::sync::RwLock::new(())),
        causal_objects_dirty: Arc::new(AtomicBool::new(true)),
        causal_object_checks: Arc::default(),
        causal_scan_hashes: Arc::default(),
        managed: false,
        control_key: None,
        management_gate: Arc::new(Mutex::new(())),
        runtime: Arc::new(std::sync::Mutex::new(ShareRuntime::default())),
        manifest_generation: Arc::new(AtomicU64::new(0)),
        network_generation: Arc::new(AtomicU64::new(0)),
        manifest_cache: Arc::new(std::sync::Mutex::new(None)),
        peer_schedule: Arc::new(Mutex::new(HashMap::new())),
        connections: Arc::new(ConnectionPool::default()),
        scan_dirty: Arc::new(AtomicBool::new(true)),
        watcher_active: Arc::new(AtomicBool::new(false)),
        last_scan: Arc::new(Mutex::new(None)),
        local_endpoint_id: endpoint,
    })
}

fn timestamp(wall_ms: u64, endpoint: EndpointId) -> HlcTimestamp {
    HlcTimestamp {
        wall_ms,
        counter: 0,
        author: *endpoint.as_bytes(),
    }
}

#[cfg(unix)]
fn file_entry(bytes: &[u8], permissions: u16, version: HlcTimestamp) -> ManifestEntry {
    ManifestEntry {
        size: bytes.len() as u64,
        modified_at_ns: 0,
        sha256: hex::encode(Sha256::digest(bytes)),
        permissions: Some(permissions),
        version,
    }
}

#[cfg(unix)]
fn directory_entry(permissions: u16, version: HlcTimestamp) -> DirectoryEntry {
    DirectoryEntry {
        permissions: Some(permissions),
        version,
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u16 {
    (fs::metadata(path).unwrap().permissions().mode() & 0o7777) as u16
}
