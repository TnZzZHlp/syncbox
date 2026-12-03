use std::time::Duration;

use iroh::{TransportAddr, endpoint::Connection};
use tracing::{Level, debug};

use crate::types::{PeerConnectionSnapshot, PeerTransport, relay_origin};

const fn transport(addr: Option<&TransportAddr>) -> PeerTransport {
    match addr {
        Some(TransportAddr::Ip(address)) if address.is_ipv6() => PeerTransport::Ipv6,
        Some(TransportAddr::Ip(_)) => PeerTransport::Ipv4,
        Some(TransportAddr::Relay(_)) => PeerTransport::Relay,
        Some(_) => PeerTransport::Other,
        None => PeerTransport::Pending,
    }
}

pub(super) fn connection_snapshot(
    connection: &Connection,
    download_bytes_per_second: u64,
) -> PeerConnectionSnapshot {
    let paths = connection.paths();
    let selected = paths.iter().find(iroh::endpoint::Path::is_selected);
    let address = selected.as_ref().map(iroh::endpoint::Path::remote_addr);
    let mut transport = transport(address);
    let remote_addr = match address {
        Some(TransportAddr::Ip(address)) => Some(address.to_string()),
        Some(TransportAddr::Relay(url)) => relay_origin(url),
        _ => None,
    };
    if transport == PeerTransport::Relay && remote_addr.is_none() {
        transport = PeerTransport::Other;
    }
    PeerConnectionSnapshot {
        endpoint_id: connection.remote_id().to_string(),
        transport,
        remote_addr,
        download_bytes_per_second: Some(download_bytes_per_second),
    }
}

pub(super) fn trace_connection(connection: &Connection, reused: bool, setup: Option<Duration>) {
    if !tracing::enabled!(Level::DEBUG) {
        return;
    }
    let paths = connection.paths();
    let selected = paths.iter().find(iroh::endpoint::Path::is_selected);
    let transport = transport(selected.as_ref().map(iroh::endpoint::Path::remote_addr));
    let selected_ip = selected.as_ref().and_then(|path| match path.remote_addr() {
        TransportAddr::Ip(address) => Some(*address),
        _ => None,
    });
    debug!(
        peer_endpoint_id = %connection.remote_id(),
        connection_id = connection.stable_id(),
        reused,
        setup_ms = ?setup.map(|duration| duration.as_millis()),
        open_paths = paths.len(),
        selected_transport = %transport,
        selected_ip = ?selected_ip,
        rtt_ms = ?selected.map(|path| path.rtt().as_millis()),
        "peer connection path snapshot"
    );
}
