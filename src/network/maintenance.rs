use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::{
    frame,
    maintenance::{
        Ballot, Choice, Control, Decision, Hint, MAX_HISTORY, MAX_MEMBERS, capacity_warning,
    },
    manifest::current_time_ms,
    types::{ShareId, parse_endpoint_id},
};

use super::{
    HANDSHAKE_TIMEOUT,
    io::{RecvStream, SendStream, write_json},
    lifecycle::scan_active_share_locked,
    run_blocking,
    state::ActiveShare,
};

mod checkpoint;
pub(super) use checkpoint::finish_checkpoint;
use checkpoint::{apply_decision, verify_deleted_paths};

const CONTROL_BYTES: usize = 512 * 1024;
const HISTORY_BATCH: usize = 8;
const READINESS_WINDOW_MS: u64 = 5 * 60 * 1000;

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum SessionMode {
    Unmanaged,
    Causal { version: u16 },
    ChunkData { batch: super::multipath::BatchId },
    Mesh { group: ShareId, round: usize },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    round: usize,
    base: usize,
    history: Vec<Decision>,
    ballots: BTreeMap<String, Ballot>,
    hint: Option<Hint>,
}

#[derive(Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    round: usize,
    epoch: u64,
    lineage: [u8; 32],
    frozen: bool,
}

fn required_state(share: &ActiveShare) -> Result<Control> {
    share
        .paths
        .load_management(share.share_id)?
        .ok_or_else(|| anyhow!("P2P control state is missing"))
}

pub(super) fn outbound_members(share: &ActiveShare) -> Result<Vec<EndpointId>> {
    let state = required_state(share)?;
    if !state.active(share.local_endpoint_id) {
        return Ok(Vec::new());
    }
    state
        .members
        .iter()
        .map(|peer| parse_endpoint_id(peer))
        .filter(|peer| {
            peer.as_ref().is_err()
                || peer
                    .as_ref()
                    .is_ok_and(|id| initiates(share.local_endpoint_id, *id))
        })
        .collect()
}

fn initiates(local: EndpointId, remote: EndpointId) -> bool {
    local.as_bytes() < remote.as_bytes()
}

pub(super) async fn drive(share: &Arc<ActiveShare>) -> Result<bool> {
    let mut state = required_state(share)?;
    run_blocking(|| finish_checkpoint(share, &mut state))?;
    let scanned = if state.frozen(share.local_endpoint_id) {
        false
    } else {
        scan_active_share_locked(share).await?
    };
    run_blocking(|| evaluate(share, &mut state, false))?;
    Ok(scanned)
}

pub(super) async fn read_mode(recv: &mut RecvStream) -> Result<SessionMode> {
    timeout(HANDSHAKE_TIMEOUT, frame::read_json(recv, 1024))
        .await
        .context("timed out reading synchronization mode")?
}

async fn read<T: serde::de::DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    frame::read_json(recv, CONTROL_BYTES).await
}

async fn write<T: Serialize + Sync>(send: &mut SendStream, value: &T) -> Result<()> {
    write_json(send, value, CONTROL_BYTES).await
}

pub(super) async fn start_client_session(
    share: &Arc<ActiveShare>,
    peer: EndpointId,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<bool> {
    if !share.managed {
        write(send, &SessionMode::Unmanaged).await?;
        return Ok(true);
    }
    let mut state = session_state(share, peer, true)?;
    write(
        send,
        &SessionMode::Mesh {
            group: state.group,
            round: state.round(),
        },
    )
    .await?;
    refresh_session(share, &mut state).await?;
    let peer_round: usize = read(recv).await?;
    ensure!(peer_round <= MAX_HISTORY, "invalid P2P round");
    write(send, &packet_for(share, &state, peer_round)?).await?;
    let packet: Packet = read(recv).await?;
    run_blocking(|| ingest(share, &mut state, peer, packet))?;
    let local = stamp(share, &state)?;
    write(send, &local).await?;
    let remote: Stamp = read(recv).await?;
    Ok(!local.frozen && local == remote && state.active(peer))
}

pub(super) async fn start_server_session(
    share: &Arc<ActiveShare>,
    peer: EndpointId,
    mode: SessionMode,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<bool> {
    if !share.managed {
        ensure!(
            matches!(mode, SessionMode::Unmanaged),
            "share does not have this P2P configuration"
        );
        return Ok(true);
    }
    let SessionMode::Mesh { group, round } = mode else {
        bail!("share requires a P2P roster");
    };
    let mut state = session_state(share, peer, false)?;
    ensure!(
        state.group == group && round <= MAX_HISTORY,
        "peer has a different P2P roster"
    );
    write(send, &state.round()).await?;
    refresh_session(share, &mut state).await?;
    let packet: Packet = read(recv).await?;
    run_blocking(|| ingest(share, &mut state, peer, packet))?;
    write(send, &packet_for(share, &state, round)?).await?;
    let remote: Stamp = read(recv).await?;
    let local = stamp(share, &state)?;
    write(send, &local).await?;
    Ok(!local.frozen && local == remote && state.active(peer))
}

fn session_state(share: &ActiveShare, remote: EndpointId, client: bool) -> Result<Control> {
    let state = required_state(share)?;
    ensure!(
        remote != share.local_endpoint_id
            && initiates(share.local_endpoint_id, remote) == client
            && state.active(share.local_endpoint_id)
            && state.active(remote),
        "peer is not part of this P2P session or has been retired"
    );
    Ok(state)
}

async fn refresh_session(share: &Arc<ActiveShare>, state: &mut Control) -> Result<()> {
    run_blocking(|| finish_checkpoint(share, state))?;
    if !state.frozen(share.local_endpoint_id) {
        scan_active_share_locked(share).await?;
    }
    Ok(())
}

fn hint(share: &ActiveShare, state: &Control) -> Result<Option<Hint>> {
    if !cfg!(unix) || state.frozen(share.local_endpoint_id) {
        return Ok(None);
    }
    let snapshot = share.manifest_snapshot()?;
    if snapshot.manifest.tombstones.is_empty() {
        return Ok(None);
    }
    Ok(Some(Hint {
        digest: snapshot.digest,
        pressure: capacity_warning(
            snapshot.manifest.entry_count(),
            share.paths.manifest_bytes(share.share_id)?,
        ),
    }))
}

fn packet_for(share: &ActiveShare, state: &Control, remote_round: usize) -> Result<Packet> {
    let end = state.round();
    let base = end.min(remote_round);
    Ok(Packet {
        round: end,
        base,
        history: state.history[base..end.min(base + HISTORY_BATCH)].to_vec(),
        ballots: state.ballots.clone(),
        hint: hint(share, state)?,
    })
}

fn stamp(share: &ActiveShare, state: &Control) -> Result<Stamp> {
    let mut hash = blake3::Hasher::new();
    hash.update(state.group.as_bytes());
    for decision in &state.history {
        let bytes = serde_json::to_vec(&decision.choice)?;
        hash.update(&bytes);
        hash.update(b"\n");
    }
    Ok(Stamp {
        round: state.round(),
        epoch: state.epoch,
        lineage: *hash.finalize().as_bytes(),
        frozen: state.frozen(share.local_endpoint_id),
    })
}

fn ingest(
    share: &ActiveShare,
    state: &mut Control,
    remote: EndpointId,
    packet: Packet,
) -> Result<()> {
    ensure!(
        packet.base <= state.round()
            && packet.round <= MAX_HISTORY
            && packet.history.len() <= HISTORY_BATCH
            && packet.base + packet.history.len() <= packet.round
            && packet.ballots.len() <= MAX_MEMBERS,
        "invalid P2P control packet"
    );
    for (index, decision) in packet.history.into_iter().enumerate() {
        let round = packet.base + index;
        if let Some(known) = state.history.get(round) {
            ensure!(
                known.choice == decision.choice,
                "conflicting P2P decision history"
            );
        } else {
            decision.verify(state.share, state.group, round, &state.members)?;
            for (id, ballot) in &decision.ballots {
                ensure!(
                    state
                        .ballots
                        .get(id)
                        .is_none_or(|previous| previous == ballot),
                    "peer sent an equivocal P2P certificate"
                );
            }
            apply_decision(share, state, decision)?;
        }
    }
    let peer = remote.to_string();
    if state.members.contains(&peer) {
        let now = current_time_ms();
        let seen = state.seen.entry(peer.clone()).or_default();
        *seen = (*seen).max(now);
        if packet.round == state.round() {
            for (id, ballot) in packet.ballots {
                ensure!(id == ballot.voter, "unexpected P2P ballot author");
                state.record_ballot(ballot, true)?;
            }
            if let Some(value) = packet.hint {
                state.hints.insert(peer, value);
            } else {
                state.hints.remove(&peer);
            }
        }
    }
    evaluate(share, state, true)
}

fn evaluate(share: &ActiveShare, state: &mut Control, save: bool) -> Result<()> {
    if !state.active(share.local_endpoint_id) {
        return Ok(());
    }
    if let Some(decision) = state.next_decision() {
        return apply_decision(share, state, decision);
    }
    let mut changed = save;
    if !state.frozen(share.local_endpoint_id) && state.round() < MAX_HISTORY {
        let local = hint(share, state)?;
        let remote_proposal = state
            .ballots
            .values()
            .find_map(|ballot| match &ballot.choice {
                Choice::Compact(digest) => Some(*digest),
                _ => None,
            });
        let local_id = share.local_endpoint_id.to_string();
        let now = current_time_ms();
        let propose = state.ballots.is_empty()
            && local.is_some_and(|value| {
                let peer_hints = state.members.iter().filter(|id| *id != &local_id);
                peer_hints.clone().all(|peer| {
                    state.seen.get(peer).is_some_and(|seen| {
                        now.checked_sub(*seen)
                            .is_some_and(|age| age <= READINESS_WINDOW_MS)
                    }) && state
                        .hints
                        .get(peer)
                        .is_some_and(|other| other.digest == value.digest)
                }) && (value.pressure
                    || peer_hints
                        .filter_map(|id| state.hints.get(id))
                        .any(|other| other.pressure))
            });
        if let Some(digest) =
            remote_proposal.or_else(|| local.filter(|_| propose).map(|hint| hint.digest))
        {
            let choice = if local.is_some_and(|value| value.digest == digest)
                && verify_deleted_paths(share, &share.manifest_snapshot()?.manifest).is_ok()
            {
                Choice::Compact(digest)
            } else {
                Choice::Reject
            };
            state.vote(
                share
                    .control_key
                    .as_ref()
                    .ok_or_else(|| anyhow!("P2P signing identity is missing"))?,
                choice,
            )?;
            changed = true;
        }
    }
    if let Some(decision) = state.next_decision() {
        return apply_decision(share, state, decision);
    }
    if changed {
        share.paths.save_management(state)?;
    }
    Ok(())
}
