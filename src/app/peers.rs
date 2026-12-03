use std::{collections::BTreeMap, fmt::Write as _};

use anyhow::{Result, anyhow, ensure};
use serde::Serialize;

use crate::{
    manifest::current_time_ms,
    types::{PeerTransport, RuntimeState, ShareId, parse_endpoint_id},
};

use super::{
    App,
    status::{display_optional, format_timestamp},
};

#[derive(Clone, Serialize)]
pub struct PeerDetails {
    pub endpoint_id: String,
    pub added_at: Option<String>,
    pub last_seen: Option<String>,
    pub initial: bool,
    pub connected: bool,
    pub transport: Option<PeerTransport>,
    pub remote_addr: Option<String>,
    pub download_bytes_per_second: Option<u64>,
}

#[derive(Clone, Serialize)]
pub struct SharePeers {
    pub share_id: ShareId,
    pub name: String,
    pub local_directory: String,
    pub endpoint_id: String,
    pub runtime: RuntimeState,
    pub connected_peers: usize,
    pub known_peers: usize,
    pub initial_peers: Vec<String>,
    pub peers: Vec<PeerDetails>,
}

#[derive(Clone, Serialize)]
pub struct PeersReport {
    pub shares: Vec<SharePeers>,
}

impl App {
    pub fn add_peer(&self, selector: &str, endpoint_id: &str) -> Result<()> {
        let endpoint = parse_endpoint_id(endpoint_id)?.to_string();
        let _registry_lock = self.paths.acquire_registry_lock()?;
        let share = self.resolve_share_selector(selector)?;
        let _share_lock = self
            .paths
            .try_acquire_share_lock(share)?
            .ok_or_else(|| anyhow!("stop synchronization for this share before adding a peer"))?;
        let config = self.paths.load_config(share)?;
        ensure!(
            !config.managed,
            "this share uses a fixed maintenance roster"
        );
        ensure!(
            endpoint != self.inspection_endpoint_id(&[share])?,
            "cannot add the local device as a peer"
        );
        let mut known = self.paths.load_known_peers(share)?;
        let now = current_time_ms();
        known.peers.retain(|peer| !peer.is_expired(now));
        ensure!(
            known.add_manual_candidate(&endpoint, now),
            "the known peers list is full"
        );
        self.paths.save_known_peers(share, &known)
    }

    pub fn peers(&self, selector: Option<&str>) -> Result<PeersReport> {
        let share_ids = self.inspection_share_ids(selector)?;
        let endpoint_id = self.inspection_endpoint_id(&share_ids)?;
        let now_ms = current_time_ms();
        let mut shares = Vec::with_capacity(share_ids.len());
        for share_id in share_ids {
            let config = self.paths.load_config(share_id)?;
            let known = self.paths.load_known_peers(share_id)?;
            let status = self.paths.load_runtime_status(share_id)?;
            let assessment = self.assess_runtime(share_id, status.as_ref(), now_ms)?;
            let mut peers = known
                .peers
                .iter()
                .map(|peer| (peer.endpoint_id.as_str(), (Some(peer), None)))
                .collect::<BTreeMap<_, _>>();
            if let Some(active) = assessment.active_status(status.as_ref()) {
                for connection in &active.peer_connections {
                    peers.entry(&connection.endpoint_id).or_default().1 = Some(connection);
                }
            }
            let peers = peers
                .into_iter()
                .map(|(endpoint_id, (peer, connection))| PeerDetails {
                    initial: config.initial_peers.iter().any(|id| id == endpoint_id),
                    endpoint_id: endpoint_id.to_owned(),
                    added_at: format_timestamp(peer.map(|peer| peer.added_at_ms)),
                    last_seen: format_timestamp(peer.and_then(|peer| peer.last_seen_at_ms)),
                    connected: connection.is_some(),
                    transport: connection.map(|connection| connection.transport),
                    remote_addr: connection.and_then(|connection| connection.remote_addr.clone()),
                    download_bytes_per_second: connection
                        .and_then(|connection| connection.download_bytes_per_second),
                })
                .collect::<Vec<_>>();
            shares.push(SharePeers {
                share_id,
                name: config.name,
                local_directory: config.local_directory,
                endpoint_id: endpoint_id.clone(),
                runtime: assessment.runtime,
                connected_peers: assessment.connected_peers(status.as_ref()),
                known_peers: known.peers.len(),
                initial_peers: config.initial_peers,
                peers,
            });
        }
        Ok(PeersReport { shares })
    }
}

impl PeersReport {
    pub fn human_text(&self) -> String {
        if self.shares.is_empty() {
            return "No shared directories registered\n".to_owned();
        }
        self.shares
            .iter()
            .map(SharePeers::human_text)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl SharePeers {
    fn human_text(&self) -> String {
        let mut lines = vec![
            format!("Share: {}", self.name),
            format!("Share ID: {}", self.share_id),
            format!("Local directory: {}", self.local_directory),
            format!("Endpoint ID: {}", self.endpoint_id),
            String::new(),
            format!("Runtime: {}", self.runtime),
            format!("Connected peers: {}", self.connected_peers),
            format!("Known peers: {}", self.known_peers),
        ];
        if self.initial_peers.is_empty() {
            lines.push("Initial peers: none".to_owned());
        } else {
            lines.push("Initial peers:".to_owned());
            for endpoint_id in &self.initial_peers {
                lines.push(format!("  {endpoint_id}"));
            }
        }
        for peer in &self.peers {
            let initial = if peer.initial { " (initial peer)" } else { "" };
            lines.push(format!("\nPeer: {}{initial}", peer.endpoint_id));
            let mut connection = peer.transport.map_or_else(
                || "disconnected".to_owned(),
                |transport| format!("connected via {transport}"),
            );
            if let Some(address) = &peer.remote_addr {
                let _ = write!(connection, " ({address})");
            }
            lines.push(format!("  Connection: {connection}"));
            if let Some(rate) = peer.download_bytes_per_second {
                lines.push(format!("  Download: {}", format_download_rate(rate)));
            }
            lines.push(format!(
                "  Added at: {}",
                display_optional(peer.added_at.as_deref())
            ));
            lines.push(format!(
                "  Last seen: {}",
                display_optional(peer.last_seen.as_deref())
            ));
        }
        lines.push(String::new());
        lines.join("\n")
    }
}

fn format_download_rate(rate: u64) -> String {
    for (divisor, unit) in [(1 << 30, "GiB/s"), (1 << 20, "MiB/s"), (1 << 10, "KiB/s")] {
        if rate >= divisor {
            return format!(
                "{}.{} {unit}",
                rate / divisor,
                rate % divisor * 10 / divisor
            );
        }
    }
    format!("{rate} B/s")
}
