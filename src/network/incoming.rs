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

use crate::{
    frame,
    types::{PROTOCOL_VERSION, RuntimeState, SyncHealth},
};

use super::{
    HANDSHAKE_TIMEOUT, MAX_INCOMING_HANDLERS,
    auth::{ClientHello, authenticate_server_stream},
    causal::{self, Role},
    io::{IO_IDLE_TIMEOUT, PROGRESS_INTERVAL, ProgressIo, finish_server_stream, send_while},
    lifecycle::drain_incoming_handlers,
    maintenance::{SessionMode, read_mode, start_server_session},
    multipath::{self, ChunkSourceKind, Session},
    peer_directory::{advertised_peers, merge_peer_hints_locked, observe_authenticated_peer},
    registry::WeakShares,
    run_blocking,
    state::{WINDOWS_SYMLINK_ERROR, unsupported_symlink_count, update_runtime},
    transfer::{
        FileReuse, apply_validated_remote_staged_transfer, build_transfer_files, upload_resumes,
    },
    transport::CONNECTION_IDLE_TIMEOUT,
    wire::{
        ManifestMessage, SyncRequest, SyncResponse, TransferReady, TransferRequest,
        TransferResponse, read_json_frame, validate_manifest_message, validate_sync_request,
        validate_transfer_request_with_validated_manifest, write_json_frame,
    },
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

    let mode = timeout(HANDSHAKE_TIMEOUT, read_mode(&mut recv)).await??;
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
        !incoming.chunk_only,
        "only chunk data streams may be opened on an outbound connection"
    );
    let _control = timeout(STREAM_QUEUE_TIMEOUT, incoming.limits.controls.acquire()).await??;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %peer_endpoint_id,
        "incoming peer authentication completed"
    );
    if config.causal {
        ensure!(
            matches!(
                mode,
                SessionMode::Causal {
                    version: causal::VERSION
                }
            ),
            "share requires the causal synchronization protocol"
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
        finish_server_stream(&mut send, &mut recv).await?;
        return Ok(());
    }
    let _management = if share.managed {
        Some(share.management_gate.lock().await)
    } else {
        None
    };
    let ready = start_server_session(&share, peer_endpoint_id, mode, &mut send, &mut recv).await?;
    observe_authenticated_peer(&share, connection).await?;
    if !ready {
        finish_server_stream(&mut send, &mut recv).await?;
        return Ok(());
    }
    let request: SyncRequest = read_json_frame(&mut recv).await?;
    validate_sync_request(&request, share.share_id)?;
    let (local_manifest, known_peers) = {
        let _operation_lock = share.operation_lock.lock().await;
        merge_peer_hints_locked(&share, &request.known_peers)?;
        let local_snapshot = share.manifest_snapshot()?;
        let known_peers = advertised_peers(&share, peer_endpoint_id)?;
        (local_snapshot, known_peers)
    };
    let local_digest = local_manifest.digest;
    write_json_frame(
        &mut send,
        &SyncResponse {
            protocol_version: PROTOCOL_VERSION,
            share_id: share.share_id,
            manifest_digest: local_digest,
            known_peers,
            direct_addrs: multipath::direct_addrs(&incoming.endpoint),
        },
    )
    .await?;

    if request.manifest_digest == local_digest {
        finish_server_stream(&mut send, &mut recv).await?;
        let unsupported_items = unsupported_symlink_count(&local_manifest.manifest);
        update_runtime(&share, |status, now_ms| {
            status.last_connection_at_ms = Some(now_ms);
            status.pending_downloads = 0;
            if share.managed && unsupported_items == 0 {
                status.state = RuntimeState::Running;
                status.health = SyncHealth::Synchronized;
                status.last_sync_at_ms = Some(now_ms);
                status.last_error = None;
            }
            if unsupported_items > 0 {
                status.state = RuntimeState::Degraded;
                status.health = SyncHealth::Error;
                status.last_error = Some(WINDOWS_SYMLINK_ERROR.to_owned());
            }
        })?;
        info!(
            share_id = %share.share_id,
            peer_endpoint_id = %peer_endpoint_id,
            "incoming peer manifest is unchanged"
        );
        return Ok(());
    }

    if share.managed {
        update_runtime(&share, |status, _| {
            status.state = RuntimeState::Synchronizing;
            status.health = SyncHealth::Pending;
        })?;
    }
    let remote_message: ManifestMessage = read_json_frame(&mut recv).await?;
    let validated_remote =
        validate_manifest_message(&remote_message, share.share_id, &request.manifest_digest)?;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %peer_endpoint_id,
        files = remote_message.manifest.entries.len(),
        directories = remote_message.manifest.directories.len(),
        symlinks = remote_message.manifest.symlinks.len(),
        tombstones = remote_message.manifest.tombstones.len(),
        "received incoming peer manifest"
    );
    let local_message = ManifestMessage {
        protocol_version: PROTOCOL_VERSION,
        share_id: share.share_id,
        manifest: &local_manifest.manifest,
    };
    write_json_frame(&mut send, &local_message).await?;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %peer_endpoint_id,
        files = local_message.manifest.entries.len(),
        directories = local_message.manifest.directories.len(),
        symlinks = local_message.manifest.symlinks.len(),
        tombstones = local_message.manifest.tombstones.len(),
        "sent local manifest to incoming peer"
    );

    let transfer: TransferRequest = read_json_frame(&mut recv).await?;
    validate_transfer_request_with_validated_manifest(&transfer, share.share_id, validated_remote)?;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %peer_endpoint_id,
        uploads = transfer.uploads.len(),
        downloads = transfer.download_paths.len(),
        "received transfer request"
    );
    let (applied, final_manifest, files) = {
        let (receive, uploads, grant) = send_while(&mut send, PROGRESS_INTERVAL, async {
            let receive = Arc::clone(&share.receive_lock).lock_owned().await;
            let uploads = upload_resumes(&share, &transfer, &remote_message.manifest)?;
            let grant = share
                .chunk_grants
                .push(&share, peer_endpoint_id, &uploads)?;
            Ok((receive, uploads, grant))
        })
        .await?;
        write_json_frame(
            &mut send,
            &TransferReady {
                protocol_version: PROTOCOL_VERSION,
                share_id: share.share_id,
                uploads,
                batch: grant.id,
            },
        )
        .await?;
        ensure!(
            frame::read_json_with_progress::<_, bool>(&mut recv, 1024).await?,
            "peer did not complete its upload batch"
        );
        send_while(&mut send, PROGRESS_INTERVAL, async {
            let (_receive, uploaded) = grant.finish_push(receive).await?;
            let _operation_lock = share.operation_lock.lock().await;
            let applied = run_blocking(|| {
                apply_validated_remote_staged_transfer(
                    &share,
                    validated_remote,
                    &uploaded,
                    FileReuse::VerifyLocalContent,
                )
            })?;
            let final_manifest = share.manifest_snapshot()?;
            let files = build_transfer_files(
                &final_manifest.manifest,
                &transfer.download_paths,
                &transfer.download_resumes,
            )?;
            info!(
                share_id = %share.share_id,
                peer_endpoint_id = %peer_endpoint_id,
                applied_records = applied.applied_records,
                pending_downloads = applied.pending_downloads,
                unsupported_items = applied.unsupported_items,
                response_files = files.len(),
                "applied incoming peer transfer"
            );
            Ok((applied, final_manifest, files))
        })
        .await?
    };
    let grant = share.chunk_grants.pull(
        peer_endpoint_id,
        ChunkSourceKind::Manifest,
        share.local_root()?,
        &files,
    )?;
    write_json_frame(
        &mut send,
        &TransferResponse::new(
            share.share_id,
            &local_digest,
            final_manifest.digest,
            &final_manifest.manifest,
            &files,
            grant.id,
        ),
    )
    .await?;
    ensure!(
        frame::read_json_with_progress::<_, bool>(&mut recv, 1024).await?,
        "peer did not complete its download batch"
    );
    drop(grant);
    finish_server_stream(&mut send, &mut recv).await?;
    update_runtime(&share, |status, now_ms| {
        status.last_connection_at_ms = Some(now_ms);
        if applied.applied_records > 0 {
            status.last_remote_update_at_ms = Some(now_ms);
        }
        status.pending_downloads = applied.pending_downloads;
        if applied.unsupported_items > 0 {
            status.state = RuntimeState::Degraded;
            status.health = SyncHealth::Error;
            status.last_error = Some(WINDOWS_SYMLINK_ERROR.to_owned());
        }
    })?;
    info!(
        share_id = %share.share_id,
        peer_endpoint_id = %peer_endpoint_id,
        "incoming synchronization finished"
    );
    Ok(())
}
