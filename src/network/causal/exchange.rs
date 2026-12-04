use std::{
    collections::{BTreeSet, VecDeque},
    fs::{self, File},
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Result, ensure};
use iroh::{EndpointId, endpoint::Connection};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{frame, manifest::causal::State};

use crate::network::{
    batch::TransferBatch,
    io::{RecvStream, SendStream, write_json},
    multipath::{self, BatchId, Session},
    peer_directory::{
        advertised_peers, merge_peer_hints_locked, observe_authenticated_peer_locked,
    },
    scheduling::PeerSyncOutcome,
    state::{ActiveShare, update_runtime},
    transfer::partial_size,
    wire::{
        MAX_CONTROL_FRAME_BYTES, TransferFile, validate_transfer_file_shapes, validate_wire_peers,
    },
};

use super::{progress, replica};

const HELLO_BYTES: usize = 32 * 1024;
const REQUEST_BYTES: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    ready: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    migration_pending: bool,
    digest: [u8; 32],
    peers: Vec<String>,
    direct_addrs: Vec<SocketAddr>,
}

#[derive(Clone, Copy)]
pub(in crate::network) enum Role {
    Client,
    Server,
}

pub(in crate::network) async fn synchronize(
    session: Session<'_>,
    send: &mut SendStream,
    recv: &mut RecvStream,
    role: Role,
) -> Result<PeerSyncOutcome> {
    let Session {
        endpoint,
        share,
        connection,
    } = session;
    let peer = connection.remote_id();
    let ((_pin, mut local, mut hello), mut remote_hello) =
        progress::ordered(send, recv, HELLO_BYTES, role, async {
            let pin = share.causal_object_gate.read().await;
            let (state, hello) =
                prepare_hello(share, connection, multipath::direct_addrs(endpoint)).await?;
            Ok(((pin, state, hello.clone()), hello))
        })
        .await?;
    validate_hello(&remote_hello)?;
    if !hello.ready
        && !remote_hello.ready
        && (hello.migration_pending || remote_hello.migration_pending)
    {
        let seed = hello.migration_pending
            && (!remote_hello.migration_pending || share.local_endpoint_id < peer);
        ((local, hello), remote_hello) = progress::ordered(send, recv, HELLO_BYTES, role, async {
            if seed {
                let operation = Arc::clone(&share.operation_lock).lock_owned().await;
                let share = Arc::clone(share);
                tokio::task::spawn_blocking(move || {
                    let _operation = operation;
                    replica::bootstrap_migration(&share)
                })
                .await??;
            }
            let (state, hello) = prepare_hello(share, connection, hello.direct_addrs).await?;
            Ok(((state, hello.clone()), hello))
        })
        .await?;
        validate_hello(&remote_hello)?;
    }
    let local_ready = hello.ready;
    let local_digest = hello.digest;
    let both_unready = !local_ready && !remote_hello.ready;
    if both_unready {
        warn!(share_id = %share.share_id, %peer, "neither replica is ready; waiting for a ready peer");
    }
    if both_unready || (local_ready && remote_hello.ready && local_digest == remote_hello.digest) {
        let operation = Arc::clone(&share.operation_lock).lock_owned().await;
        let share = Arc::clone(share);
        tokio::task::spawn_blocking(move || {
            let _operation = operation;
            merge_peer_hints_locked(&share, &remote_hello.peers)
        })
        .await??;
        return Ok(PeerSyncOutcome {
            pending_downloads: usize::from(both_unready),
        });
    }
    let remote = Arc::new(exchange_states(send, recv, &local, role).await?);
    share.causal_objects_dirty.store(true, Ordering::Release);
    match role {
        Role::Client => {
            fetch_objects(session, &remote, &remote_hello, local_ready, send, recv).await?;
            serve_objects(share, peer, &local, send, recv).await?;
        }
        Role::Server => {
            serve_objects(share, peer, &local, send, recv).await?;
            fetch_objects(session, &remote, &remote_hello, local_ready, send, recv).await?;
        }
    }
    let (pending_downloads, acknowledged) =
        progress::ordered(send, recv, HELLO_BYTES, role, async {
            let pending_downloads = apply(share, remote, remote_hello).await?;
            Ok((pending_downloads, true))
        })
        .await?;
    ensure!(
        acknowledged,
        "peer did not acknowledge causal synchronization"
    );
    Ok(PeerSyncOutcome { pending_downloads })
}

fn validate_hello(hello: &Hello) -> Result<()> {
    ensure!(
        !(hello.ready && hello.migration_pending),
        "ready peer advertised a pending migration"
    );
    validate_wire_peers(&hello.peers)?;
    multipath::validate_direct_addrs(&hello.direct_addrs)
}

async fn prepare_hello(
    share: &Arc<ActiveShare>,
    connection: &Connection,
    direct_addrs: Vec<SocketAddr>,
) -> Result<(State, Hello)> {
    let operation = Arc::clone(&share.operation_lock).lock_owned().await;
    let share = Arc::clone(share);
    let connection = connection.clone();
    tokio::task::spawn_blocking(move || {
        let _operation = operation;
        observe_authenticated_peer_locked(&share, &connection)?;
        let mut store = share.paths.load_causal(share.share_id)?;
        let ready = match replica::recover(&share, &mut store) {
            Err(error) if error.is::<replica::MissingObjects>() => false,
            Err(error) => return Err(error),
            Ok(()) if share.causal_object_checks.needs_repair(&store.state)? => false,
            Ok(()) => {
                if store.ready && store.state == State::empty(share.share_id) {
                    replica::scan(&share, &mut store)?;
                }
                store.ready
            }
        };
        let state = if ready {
            store.state
        } else {
            State::empty(share.share_id)
        };
        let hello = Hello {
            ready,
            migration_pending: store.migration_pending,
            digest: state.digest()?,
            peers: advertised_peers(&share, connection.remote_id())?,
            direct_addrs,
        };
        Ok((state, hello))
    })
    .await?
}

async fn apply(share: &Arc<ActiveShare>, remote: Arc<State>, hello: Hello) -> Result<usize> {
    let operation = Arc::clone(&share.operation_lock).lock_owned().await;
    let share = Arc::clone(share);
    tokio::task::spawn_blocking(move || {
        let _operation = operation;
        merge_peer_hints_locked(&share, &hello.peers)?;
        if !hello.ready {
            return Ok(0);
        }
        let mut store = share.paths.load_causal(share.share_id)?;
        replica::check_writer(&store, &remote)?;
        match replica::merge(&share, &mut store, &remote) {
            Err(error) if error.is::<replica::MissingObjects>() => {
                Ok(error.downcast::<replica::MissingObjects>()?.0)
            }
            Err(error) => Err(error),
            Ok(merged) => {
                if merged {
                    update_runtime(&share, |status, now| {
                        status.last_remote_update_at_ms = Some(now);
                    })?;
                }
                Ok(0)
            }
        }
    })
    .await?
}

async fn exchange_states(
    send: &mut SendStream,
    recv: &mut RecvStream,
    local: &State,
    role: Role,
) -> Result<State> {
    match role {
        Role::Client => {
            write_json(send, local, MAX_CONTROL_FRAME_BYTES).await?;
            frame::read_json(recv, MAX_CONTROL_FRAME_BYTES).await
        }
        Role::Server => {
            let remote = frame::read_json(recv, MAX_CONTROL_FRAME_BYTES).await?;
            write_json(send, local, MAX_CONTROL_FRAME_BYTES).await?;
            Ok(remote)
        }
    }
}

type Inventory = VecDeque<(String, u64)>;

async fn plan_inventory(
    share: &Arc<ActiveShare>,
    remote: &Arc<State>,
    remote_digest: [u8; 32],
    remote_ready: bool,
    local_ready: bool,
) -> Result<Inventory> {
    let operation = Arc::clone(&share.operation_lock).lock_owned().await;
    let share = Arc::clone(share);
    let remote = Arc::clone(remote);
    tokio::task::spawn_blocking(move || {
        let _operation = operation;
        remote.validate(share.share_id)?;
        ensure!(
            remote.digest()? == remote_digest,
            "causal state does not match its announced digest"
        );
        ensure!(
            remote_ready || *remote == State::empty(share.share_id),
            "uninitialized peer sent nonempty causal state"
        );
        let store = share.paths.load_causal(share.share_id)?;
        replica::check_writer(&store, &remote)?;
        let preview = store.state.merge(&remote)?;
        let mut needed = preview.files()?;
        if !local_ready {
            needed.extend(store.state.files()?);
        }
        Ok(remote
            .files()?
            .into_iter()
            .filter(|&(hash, _size)| needed.contains_key(hash))
            .map(|(hash, size)| (hash.to_owned(), size))
            .collect())
    })
    .await?
}

async fn fetch_objects(
    session: Session<'_>,
    remote: &Arc<State>,
    hello: &Hello,
    local_ready: bool,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let share = session.share;
    let mut files = progress::send_while(
        send,
        progress::INTERVAL,
        plan_inventory(share, remote, hello.digest, hello.ready, local_ready),
    )
    .await?;
    loop {
        let (remaining, request, receive) = progress::send_while(send, progress::INTERVAL, async {
            let receive = Arc::clone(&share.receive_lock).lock_owned().await;
            let share = Arc::clone(share);
            tokio::task::spawn_blocking(move || {
                let request = next_request(&share, &mut files)?;
                Ok::<_, anyhow::Error>((files, request, receive))
            })
            .await?
        })
        .await?;
        files = remaining;
        write_json(send, &request, REQUEST_BYTES).await?;
        if request.is_empty() {
            return Ok(());
        }
        let batch: BatchId = frame::read_json_with_progress(recv, HELLO_BYTES).await?;
        let share = Arc::clone(share);
        progress::send_while(send, progress::INTERVAL, async move {
            let (receive, completed) = session
                .download_batch(&hello.direct_addrs, batch, &request, receive)
                .await?;
            tokio::task::spawn_blocking(move || {
                let _receive = receive;
                for complete in completed {
                    let file = complete.file;
                    if !share
                        .causal_object_checks
                        .has(&share, &file.sha256, file.size)?
                    {
                        let input = File::open(&complete.staged_path)?;
                        share
                            .paths
                            .write_object(share.share_id, &file.sha256, |output| {
                                replica::copy_verified(input, output, file.size, &file.sha256)
                            })?;
                    }
                    fs::remove_file(&complete.staged_path)?;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await?
        })
        .await?;
        write_json(send, &true, HELLO_BYTES).await?;
    }
}

fn next_request(share: &Arc<ActiveShare>, files: &mut Inventory) -> Result<Vec<TransferFile>> {
    let mut request = Vec::new();
    let mut request_bytes = b"[]".len();
    let mut batch = TransferBatch::default();
    while let Some((hash, size)) = files.front() {
        if share.causal_object_checks.has(share, hash, *size)? {
            files.pop_front();
            continue;
        }
        let file = TransferFile {
            path: hash.clone(),
            sha256: hash.clone(),
            size: *size,
            offset: partial_size(share, hash, hash, *size)?,
        };
        let next_bytes =
            request_bytes + usize::from(!request.is_empty()) + serde_json::to_vec(&file)?.len();
        if next_bytes > REQUEST_BYTES {
            ensure!(
                !request.is_empty(),
                "causal object request entry exceeds its frame limit"
            );
            break;
        }
        if !batch.try_add(*size) {
            break;
        }
        files.pop_front();
        request.push(file);
        request_bytes = next_bytes;
    }
    Ok(request)
}

async fn serve_objects(
    share: &Arc<ActiveShare>,
    peer: EndpointId,
    manifest: &State,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<()> {
    let inventory = manifest.files()?;
    let mut sent = BTreeSet::new();
    let root = share.paths.object_root(share.share_id);
    loop {
        let request: Vec<TransferFile> =
            frame::read_json_with_progress(recv, REQUEST_BYTES).await?;
        if request.is_empty() {
            return Ok(());
        }
        validate_transfer_file_shapes(&request)?;
        for file in &request {
            ensure!(
                file.path == file.sha256
                    && inventory.get(file.sha256.as_str()) == Some(&file.size)
                    && sent.insert(file.sha256.clone()),
                "peer requested an unknown or duplicate content object"
            );
        }
        let grant = share.chunk_grants.pull(peer, root.clone(), &request)?;
        write_json(send, &grant.id, HELLO_BYTES).await?;
        ensure!(
            frame::read_json_with_progress::<_, bool>(recv, HELLO_BYTES).await?,
            "peer did not complete its object batch"
        );
    }
}
