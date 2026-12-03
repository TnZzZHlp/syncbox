use std::collections::BTreeSet;

use anyhow::Result;
use iroh::{EndpointId, endpoint::Connection};

use crate::{
    manifest::current_time_ms,
    types::{KnownPeers, MAX_KNOWN_PEERS},
};

use super::state::{ActiveShare, record_peer_connection};

const LIVE_REFRESH_MS: u64 = 60 * 60 * 1000;

pub(super) fn advertised_peers(share: &ActiveShare, remote: EndpointId) -> Result<Vec<String>> {
    Ok(share
        .connected_peer_ids()?
        .into_iter()
        .filter(|peer| *peer != share.local_endpoint_id && *peer != remote)
        .take(MAX_KNOWN_PEERS)
        .map(|peer| peer.to_string())
        .collect())
}

pub(super) async fn observe_authenticated_peer(
    share: &ActiveShare,
    connection: &Connection,
) -> Result<()> {
    let _operation = share.operation_lock.lock().await;
    observe_authenticated_peer_locked(share, connection)
}

pub(super) fn observe_authenticated_peer_locked(
    share: &ActiveShare,
    connection: &Connection,
) -> Result<()> {
    record_peer_connection(share, connection)?;
    let endpoint = connection.remote_id();
    if endpoint == share.local_endpoint_id {
        return Ok(());
    }
    let now = current_time_ms();
    let mut known = share.paths.load_known_peers(share.share_id)?;
    let live = connected_peer_strings(share)?;
    let refreshed = refresh_known_peers(&mut known, &live, now);
    let observed = record_seen(&mut known, endpoint, &live, now);
    if refreshed || observed {
        share.paths.save_known_peers(share.share_id, &known)?;
    }
    Ok(())
}

pub(super) fn merge_peer_hints_locked(share: &ActiveShare, hints: &[String]) -> Result<()> {
    if hints.is_empty() {
        return Ok(());
    }
    let now = current_time_ms();
    let mut known = share.paths.load_known_peers(share.share_id)?;
    let live = connected_peer_strings(share)?;
    let refreshed = refresh_known_peers(&mut known, &live, now);
    let local = share.local_endpoint_id.to_string();
    let added = known.add_candidates(
        hints
            .iter()
            .map(String::as_str)
            .filter(|hint| *hint != local),
        now,
    );
    if refreshed || added {
        share.paths.save_known_peers(share.share_id, &known)?;
    }
    Ok(())
}

pub(super) async fn current_known_peers(share: &ActiveShare) -> Result<KnownPeers> {
    let _operation = share.operation_lock.lock().await;
    let mut known = share.paths.load_known_peers(share.share_id)?;
    let live = connected_peer_strings(share)?;
    if refresh_known_peers(&mut known, &live, current_time_ms()) {
        share.paths.save_known_peers(share.share_id, &known)?;
    }
    Ok(known)
}

fn connected_peer_strings(share: &ActiveShare) -> Result<BTreeSet<String>> {
    Ok(share
        .connected_peer_ids()?
        .into_iter()
        .map(|peer| peer.to_string())
        .collect())
}

fn refresh_known_peers(known: &mut KnownPeers, live: &BTreeSet<String>, now: u64) -> bool {
    let count = known.peers.len();
    let mut touched = false;
    known.peers.retain_mut(|peer| {
        if live.contains(&peer.endpoint_id) {
            if peer
                .last_seen_at_ms
                .is_none_or(|seen| now.saturating_sub(seen) >= LIVE_REFRESH_MS)
            {
                peer.last_seen_at_ms = Some(now);
                touched = true;
            }
            true
        } else {
            !peer.is_expired(now)
        }
    });
    touched || count != known.peers.len()
}

fn record_seen(
    known: &mut KnownPeers,
    endpoint: EndpointId,
    live: &BTreeSet<String>,
    now: u64,
) -> bool {
    let id = endpoint.to_string();
    if let Some(peer) = known.peers.iter_mut().find(|peer| peer.endpoint_id == id) {
        if peer.last_seen_at_ms.is_some_and(|seen| seen >= now) {
            return false;
        }
        peer.last_seen_at_ms = Some(now);
        return true;
    }
    if known.peers.len() == MAX_KNOWN_PEERS {
        let Some((index, _)) = known
            .peers
            .iter()
            .enumerate()
            .filter(|(_, peer)| peer.last_seen_at_ms.is_none() && !live.contains(&peer.endpoint_id))
            .min_by_key(|(_, peer)| peer.added_at_ms)
        else {
            return false;
        };
        known.peers.remove(index);
    }
    known.add_or_touch(&endpoint, now);
    true
}
