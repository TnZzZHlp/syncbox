use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use iroh::{
    Endpoint,
    endpoint::{Connection, RecvStream as RawRecvStream, SendStream as RawSendStream},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};
use tracing::{debug, info, warn};

use crate::frame;

use super::{
    HANDSHAKE_TIMEOUT, MAX_INCOMING_HANDLERS,
    auth::{ClientHello, authenticate_server_stream},
    causal::{self, Role},
    io::{IO_IDLE_TIMEOUT, ProgressIo, finish_server_stream},
    lifecycle::drain_incoming_handlers,
    multipath::{self, Session},
    registry::WeakShares,
    transport::CONNECTION_IDLE_TIMEOUT,
    wire::{SESSION_MODE_BYTES, SessionMode},
};

const STREAM_QUEUE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct StreamLimits {
    authentication: Arc<Semaphore>,
    controls: Semaphore,
    chunk_operations: Semaphore,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self::new(MAX_INCOMING_HANDLERS)
    }
}

impl StreamLimits {
    pub(super) fn new(auth_capacity: usize) -> Self {
        Self {
            authentication: Arc::new(Semaphore::new(auth_capacity)),
            controls: Semaphore::new(MAX_INCOMING_HANDLERS),
            chunk_operations: Semaphore::new(MAX_INCOMING_HANDLERS),
        }
    }
}

struct IncomingConnection {
    endpoint: Endpoint,
    connection: Connection,
    shares: WeakShares,
    limits: Arc<StreamLimits>,
    authenticated: AtomicBool,
    chunk_only: bool,
}

pub(super) async fn handle_incoming(
    endpoint: Endpoint,
    connection: Connection,
    shares: WeakShares,
    limits: Arc<StreamLimits>,
    chunk_only: bool,
) -> Result<()> {
    let peer = connection.remote_id();
    let incoming_connection = Arc::new(IncomingConnection {
        endpoint,
        connection,
        shares,
        limits,
        authenticated: AtomicBool::new(false),
        chunk_only,
    });
    let connection = &incoming_connection.connection;
    let mut streams = tokio::task::JoinSet::new();
    loop {
        let idle_timeout =
            if chunk_only || incoming_connection.authenticated.load(Ordering::Acquire) {
                CONNECTION_IDLE_TIMEOUT
            } else {
                HANDSHAKE_TIMEOUT
            };
        tokio::select! {
            biased;
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result {
                    warn!(peer_endpoint_id = %peer, error = %error, "incoming stream task failed");
                }
            }
            incoming = timeout(idle_timeout, connection.accept_bi()) => {
                match incoming {
                    Ok(Ok((send, recv))) => {
                        let permit = tokio::select! {
                            _ = connection.closed() => break,
                            permit = timeout(STREAM_QUEUE_TIMEOUT, Arc::clone(&incoming_connection.limits.authentication).acquire_owned()) => {
                                match permit {
                                    Ok(Ok(permit)) => permit,
                                    Ok(Err(_)) => break,
                                    Err(_) => continue,
                                }
                            }
                        };
                        let incoming_connection = Arc::clone(&incoming_connection);
                        streams.spawn(async move {
                            if let Err(error) = handle_sync_stream(&incoming_connection, send, recv, permit).await {
                                warn!(peer_endpoint_id = %peer, error = %format_args!("{error:#}"), "incoming synchronization failed");
                                if !incoming_connection.chunk_only && !incoming_connection.authenticated.load(Ordering::Acquire) {
                                    incoming_connection.connection.close(0_u8.into(), b"sync authentication failed");
                                }
                            }
                        });
                    }
                    Ok(Err(_)) => break,
                    Err(_) if !chunk_only && (streams.is_empty() || !incoming_connection.authenticated.load(Ordering::Acquire)) => {
                        connection.close(0_u8.into(), b"sync idle");
                        break;
                    }
                    Err(_) => {}
                }
            }
        }
    }
    drain_incoming_handlers(&mut streams).await;
    Ok(())
}

async fn handle_sync_stream(
    incoming: &IncomingConnection,
    send: RawSendStream,
    recv: RawRecvStream,
    permit: OwnedSemaphorePermit,
) -> Result<()> {
    let connection = &incoming.connection;
    let peer_endpoint_id = connection.remote_id();
    let mut recv = ProgressIo::new(recv, IO_IDLE_TIMEOUT);
    let client_hello = timeout(HANDSHAKE_TIMEOUT, ClientHello::read(&mut recv))
        .await
        .context("timed out waiting for sync authentication")??;
    let share = incoming
        .shares
        .upgrade()
        .and_then(|shares| shares.get(&client_hello.share_id).cloned())
        .ok_or_else(|| anyhow!("unknown share"))?;
    let config = share.config()?;
    let (mut send, mut recv) = authenticate_server_stream(
        &config,
        peer_endpoint_id,
        share.local_endpoint_id,
        &client_hello,
        send,
        recv,
    )
    .await?;
    incoming.authenticated.store(true, Ordering::Release);

    let mode = timeout(
        HANDSHAKE_TIMEOUT,
        frame::read_json(&mut recv, SESSION_MODE_BYTES),
    )
    .await
    .context("timed out reading synchronization mode")??;
    drop(permit);
    if let SessionMode::ChunkData { batch } = mode {
        let result = multipath::serve_chunk_stream(
            &share,
            peer_endpoint_id,
            batch,
            &mut send,
            &mut recv,
            &incoming.limits.chunk_operations,
        )
        .await;
        let result = match result {
            Ok(()) => send
                .finish()
                .await
                .context("unable to finish chunk data stream"),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            debug!(peer_endpoint_id = %peer_endpoint_id, error = %format_args!("{error:#}"), "chunk data stream ended");
        }
        return Ok(());
    }
    ensure!(
        matches!(
            mode,
            SessionMode::Causal {
                version: causal::VERSION
            }
        ),
        "share requires the causal synchronization protocol"
    );
    if incoming.chunk_only {
        debug!(peer_endpoint_id = %peer_endpoint_id, "ignoring reciprocal control stream on a chunk-only connection");
        send.reset();
        recv.stop();
        return Ok(());
    }
    let _control = timeout(STREAM_QUEUE_TIMEOUT, incoming.limits.controls.acquire()).await??;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %peer_endpoint_id,
        "incoming peer authentication completed"
    );
    causal::synchronize(
        Session {
            endpoint: &incoming.endpoint,
            share: &share,
            connection,
        },
        &mut send,
        &mut recv,
        Role::Server,
    )
    .await?;
    finish_server_stream(&mut send, &mut recv).await
}
