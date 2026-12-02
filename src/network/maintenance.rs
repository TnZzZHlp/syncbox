use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tracing::warn;

use crate::{
    frame,
    maintenance::{Approval, Checkpoint, Management, ManifestAck, capacity_warning},
    manifest::current_time_ms,
};

use super::{
    HANDSHAKE_TIMEOUT,
    io::{RecvStream, SendStream},
    lifecycle::scan_active_share_locked,
    run_blocking,
    state::ActiveShare,
};

mod checkpoint;

use checkpoint::{accept_epoch, empty_digest, require_empty_join, verify_deleted_paths};
pub(super) use checkpoint::{finish_checkpoint, reclaim_if_due, verify_initial_tree};

const MAX_MANAGEMENT_FRAME_BYTES: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum SessionMode {
    Unmanaged,
    Managed {
        group: crate::types::ShareId,
        epoch: u64,
        digest: [u8; 32],
        approval: Option<Approval>,
        admission: Option<crate::types::ShareId>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochOffer {
    epoch: u64,
    advance: Option<Checkpoint>,
    candidate: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochAccepted {
    epoch: u64,
    confirmation: Option<[u8; 32]>,
}

pub(super) struct SessionConfirmation {
    management: Management,
    peer: String,
    confirmed: Option<[u8; 32]>,
}

pub(super) fn required_state(share: &ActiveShare) -> Result<Management> {
    share
        .paths
        .load_management(share.share_id)?
        .ok_or_else(|| anyhow!("management state is missing"))
}

pub(super) fn outbound_members(share: &ActiveShare) -> Result<Vec<EndpointId>> {
    let state = required_state(share)?;
    if state.role(share.local_endpoint_id)? {
        Ok(Vec::new())
    } else {
        Ok(vec![crate::types::parse_endpoint_id(&state.owner)?])
    }
}

pub(super) async fn start_client_session(
    share: &Arc<ActiveShare>,
    peer: EndpointId,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    if !share.managed {
        return write_management_frame(send, &SessionMode::Unmanaged).await;
    }
    let mut management = required_state(share)?;
    ensure!(
        !management.role(share.local_endpoint_id)? && management.owner == peer.to_string(),
        "managed shares require synchronization with their owner"
    );
    run_blocking(|| finish_checkpoint(share, &mut management))?;
    if management.epoch == 0 {
        require_empty_join(share)?;
    }
    let snapshot = share.manifest_snapshot()?;
    write_management_frame(
        send,
        &SessionMode::Managed {
            group: management.group,
            epoch: management.epoch,
            digest: snapshot.digest,
            approval: management.approval.clone(),
            admission: management.admission,
        },
    )
    .await?;
    let offer: EpochOffer = read_management_frame(recv).await?;
    run_blocking(|| accept_epoch(share, &mut management, &offer, &snapshot))?;
    scan_active_share_locked(share).await?;
    let confirmation = if let Some(candidate) = offer.candidate
        && cfg!(unix)
    {
        let snapshot = share.manifest_snapshot()?;
        if snapshot.digest == candidate && !snapshot.manifest.tombstones.is_empty() {
            match run_blocking(|| verify_deleted_paths(share, &snapshot.manifest)) {
                Ok(()) => Some(candidate),
                Err(error) => {
                    warn!(share_id = %share.share_id, error = %format_args!("{error:#}"), "unable to confirm checkpoint deletions");
                    None
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    write_management_frame(
        send,
        &EpochAccepted {
            epoch: management.epoch,
            confirmation,
        },
    )
    .await
}

pub(super) async fn read_mode(recv: &mut RecvStream) -> Result<SessionMode> {
    timeout(HANDSHAKE_TIMEOUT, read_management_frame(recv))
        .await
        .context("timed out reading synchronization mode")?
}

async fn read_management_frame<T: serde::de::DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    frame::read_json(recv, MAX_MANAGEMENT_FRAME_BYTES).await
}

async fn write_management_frame<T: Serialize + Sync>(
    send: &mut SendStream,
    value: &T,
) -> Result<()> {
    frame::write_json(send, value, MAX_MANAGEMENT_FRAME_BYTES).await
}

pub(super) async fn start_server_session(
    share: &Arc<ActiveShare>,
    peer: EndpointId,
    mode: SessionMode,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<Option<SessionConfirmation>> {
    if !share.managed {
        ensure!(
            matches!(mode, SessionMode::Unmanaged),
            "share is not a managed owner"
        );
        return Ok(None);
    }
    let SessionMode::Managed {
        group,
        epoch,
        digest,
        approval,
        admission,
    } = mode
    else {
        bail!("managed share requires enrollment before synchronization");
    };
    let mut management = required_state(share)?;
    let peer = peer.to_string();
    ensure!(
        management.role(share.local_endpoint_id)? && management.group == group,
        "peer did not contact the configured management owner"
    );
    let authority = management.authority_mut()?;
    ensure!(
        authority
            .members
            .get(&peer)
            .is_some_and(|member| !member.retired && member.admission == admission),
        "peer is not an active managed member"
    );
    authority.observe(&peer, approval.as_ref(), current_time_ms());
    share.paths.save_management(&management)?;
    run_blocking(|| finish_checkpoint(share, &mut management))?;
    let advance = if epoch == management.epoch || epoch == 0 {
        if epoch == 0 {
            ensure!(
                digest == empty_digest(share),
                "managed bootstrap did not start from an empty manifest"
            );
        }
        None
    } else {
        Some(management.checkpoint.filter(|checkpoint| checkpoint.before == (ManifestAck { epoch, digest }))
            .ok_or_else(|| anyhow!("peer does not have the required checkpoint; re-enroll from an empty directory"))?)
    };
    scan_active_share_locked(share).await?;
    let snapshot = share.manifest_snapshot()?;
    let epoch = management.epoch;
    let candidate = if !snapshot.manifest.tombstones.is_empty()
        && capacity_warning(
            snapshot.manifest.entry_count(),
            share.paths.manifest_bytes(share.share_id)?,
        )
        && management.authority_mut()?.members[&peer].ack
            != Some(ManifestAck {
                epoch,
                digest: snapshot.digest,
            }) {
        Some(snapshot.digest)
    } else {
        None
    };
    write_management_frame(
        send,
        &EpochOffer {
            epoch: management.epoch,
            advance,
            candidate,
        },
    )
    .await?;
    let accepted: EpochAccepted = read_management_frame(recv).await?;
    ensure!(
        accepted.epoch == management.epoch
            && (accepted.confirmation.is_none() || accepted.confirmation == candidate),
        "peer did not accept the current management epoch"
    );
    Ok(Some(SessionConfirmation {
        management,
        peer,
        confirmed: accepted.confirmation,
    }))
}

impl SessionConfirmation {
    pub(super) fn record(
        mut self,
        share: &ActiveShare,
        peer_digest: [u8; 32],
        current_digest: [u8; 32],
    ) -> Result<()> {
        let epoch = self.management.epoch;
        let member = self
            .management
            .authority_mut()?
            .members
            .get_mut(&self.peer)
            .ok_or_else(|| anyhow!("managed member is unavailable"))?;
        let ack = if self.confirmed == Some(peer_digest) && peer_digest == current_digest {
            Some(ManifestAck {
                epoch,
                digest: peer_digest,
            })
        } else {
            member
                .ack
                .filter(|ack| ack.digest == peer_digest && peer_digest == current_digest)
        };
        if ack != member.ack {
            member.ack = ack;
            share.paths.save_management(&self.management)?;
        }
        Ok(())
    }
}
