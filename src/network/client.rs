use std::sync::Arc;

use anyhow::Result;
use iroh::{Endpoint, EndpointId};
use tracing::info;

use super::{
    auth::authenticate_client_stream,
    causal::{self, Role},
    io::{finish_client_stream, write_json},
    multipath::{FreshGrantRequired, Session},
    scheduling::PeerSyncOutcome,
    state::ActiveShare,
    wire::{SESSION_MODE_BYTES, SessionMode},
};

pub async fn sync_with_peer(
    endpoint: &Endpoint,
    share: &Arc<ActiveShare>,
    expected_peer: EndpointId,
) -> Result<PeerSyncOutcome> {
    match exchange(endpoint, share, expected_peer).await {
        Err(error) if error.is::<FreshGrantRequired>() => {
            exchange(endpoint, share, expected_peer).await
        }
        result => result,
    }
}

async fn exchange(
    endpoint: &Endpoint,
    share: &Arc<ActiveShare>,
    expected_peer: EndpointId,
) -> Result<PeerSyncOutcome> {
    let config = share.config()?;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %expected_peer,
        "connecting to peer"
    );
    let (send, recv, _lease, connection) = share
        .connections
        .open_stream(endpoint, expected_peer)
        .await?;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %expected_peer,
        "connected to peer"
    );
    let (mut send, mut recv) =
        authenticate_client_stream(&config, share.local_endpoint_id, expected_peer, send, recv)
            .await?;
    let session = Session {
        endpoint,
        share,
        connection: &connection,
    };
    write_json(
        &mut send,
        &SessionMode::Causal {
            version: causal::VERSION,
        },
        SESSION_MODE_BYTES,
    )
    .await?;
    let result = match causal::synchronize(session, &mut send, &mut recv, Role::Client).await {
        Ok(result) => result,
        Err(error) => {
            send.reset();
            recv.stop();
            return Err(error);
        }
    };
    finish_client_stream(&mut send, &mut recv).await?;
    Ok(result)
}
