use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use iroh::{EndpointId, endpoint::Connection};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt as _},
    sync::OwnedMutexGuard,
    time::timeout,
};
use tracing::debug;

use crate::{frame, types::ShareConfig};

use super::{
    super::{
        auth::authenticate_client_stream,
        io::{RecvStream, SendStream, finish_client_stream, write_json},
        local::safe_local_path,
        maintenance::SessionMode,
        run_blocking,
        state::ActiveShare,
        transfer::CompletedFile,
        wire::{TransferFile, validate_transfer_file_shapes},
    },
    scheduler::ChunkKey,
    staging::StagedWriter,
};

const REQUEST_BYTES: usize = 32 * 1024;
const RESPONSE_BYTES: usize = 1024;

pub(in crate::network) type BatchId = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::network) enum ChunkSourceKind {
    Manifest,
    CausalObject,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Range {
    path: String,
    sha256: String,
    size: u64,
    offset: u64,
    length: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ChunkDataRequest {
    Pull { kind: ChunkSourceKind, range: Range },
    Push { range: Range },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ChunkDataResponse {
    Data { length: u32 },
    Ack,
    Error { message: String },
}

enum Access {
    Pull {
        kind: ChunkSourceKind,
        root: PathBuf,
    },
    Push(Mutex<Option<StagedWriter>>),
}

struct Batch {
    peer: EndpointId,
    files: HashMap<String, (usize, TransferFile)>,
    access: Access,
}

#[derive(Default)]
pub(in crate::network) struct Grants {
    batches: Mutex<HashMap<BatchId, Arc<Batch>>>,
}

pub(in crate::network) struct Grant<'a> {
    table: &'a Grants,
    pub(in crate::network) id: BatchId,
    batch: Arc<Batch>,
}

impl Grants {
    pub(in crate::network) fn pull(
        &self,
        peer: EndpointId,
        kind: ChunkSourceKind,
        root: PathBuf,
        files: &[TransferFile],
    ) -> Result<Grant<'_>> {
        validate_transfer_file_shapes(files)?;
        Ok(self.insert(peer, files, Access::Pull { kind, root }))
    }

    pub(in crate::network) fn push<'a>(
        &'a self,
        share: &Arc<ActiveShare>,
        peer: EndpointId,
        files: &[TransferFile],
    ) -> Result<Grant<'a>> {
        let writer = run_blocking(|| StagedWriter::new(share, files))?;
        Ok(self.insert(peer, files, Access::Push(Mutex::new(Some(writer)))))
    }

    fn insert(&self, peer: EndpointId, files: &[TransferFile], access: Access) -> Grant<'_> {
        let files = files
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, file)| (file.path.clone(), (index, file)))
            .collect();
        let batch = Arc::new(Batch {
            peer,
            files,
            access,
        });
        let mut batches = self.batches.lock().expect("chunk grants lock poisoned");
        let id = loop {
            let id = rand::rng().random();
            if let std::collections::hash_map::Entry::Vacant(entry) = batches.entry(id) {
                entry.insert(Arc::clone(&batch));
                break id;
            }
        };
        Grant {
            table: self,
            id,
            batch,
        }
    }

    fn get(&self, id: BatchId, peer: EndpointId) -> Result<Arc<Batch>> {
        self.batches
            .lock()
            .expect("chunk grants lock poisoned")
            .get(&id)
            .filter(|batch| batch.peer == peer)
            .cloned()
            .context("chunk batch is not active for this peer")
    }
}

impl Grant<'_> {
    pub(in crate::network) async fn finish_push(
        self,
        receive: OwnedMutexGuard<()>,
    ) -> Result<(OwnedMutexGuard<()>, Vec<CompletedFile>)> {
        let writer =
            run_blocking(|| self.take_writer())?.context("chunk upload is no longer active")?;
        drop(self);
        writer.verify_with_lock(receive).await
    }

    fn take_writer(&self) -> Result<Option<StagedWriter>> {
        let Access::Push(writer) = &self.batch.access else {
            bail!("not an upload batch")
        };
        Ok(writer
            .lock()
            .map_err(|_| anyhow::anyhow!("chunk staging lock poisoned"))?
            .take())
    }
}

impl Drop for Grant<'_> {
    fn drop(&mut self) {
        self.table
            .batches
            .lock()
            .expect("chunk grants lock poisoned")
            .remove(&self.id);
        if matches!(self.batch.access, Access::Push(_)) {
            let _ = run_blocking(|| self.take_writer());
        }
    }
}

pub(in crate::network) async fn serve_chunk_stream(
    share: &Arc<ActiveShare>,
    peer: EndpointId,
    id: BatchId,
    send: &mut SendStream,
    recv: &mut RecvStream,
    operations: &tokio::sync::Semaphore,
) -> Result<()> {
    share.chunk_grants.get(id, peer)?;
    write_json(send, &ChunkDataResponse::Ack, RESPONSE_BYTES).await?;
    let download = share.download_counter(peer);
    let mut first = [0];
    while recv.read(&mut first).await? != 0 {
        let request = frame::read_json(
            &mut AsyncReadExt::chain(first.as_slice(), &mut *recv),
            REQUEST_BYTES,
        )
        .await?;
        let result = async {
            let _permit = operations.acquire().await?;
            let batch = share.chunk_grants.get(id, peer)?;
            match (&batch.access, request) {
                (
                    Access::Pull { kind, root },
                    ChunkDataRequest::Pull {
                        kind: requested,
                        range,
                    },
                ) => {
                    ensure!(*kind == requested, "chunk source does not match its batch");
                    let (file, key) = batch.authorize(&range)?;
                    let data = read_source(root, file, key)?;
                    write_json(
                        send,
                        &ChunkDataResponse::Data { length: key.length },
                        RESPONSE_BYTES,
                    )
                    .await?;
                    send.write_all(&data).await?;
                    send.flush().await?;
                }
                (Access::Push(writer), ChunkDataRequest::Push { range }) => {
                    let (_, key) = batch.authorize(&range)?;
                    let mut data = vec![0; key.length as usize];
                    recv.read_exact(&mut data).await?;
                    let stored = run_blocking(|| {
                        writer
                            .lock()
                            .map_err(|_| anyhow::anyhow!("chunk staging lock poisoned"))?
                            .as_mut()
                            .context("chunk upload is no longer active")?
                            .write(key, &data)
                    })?;
                    if stored && let Some(download) = &download {
                        download.add(data.len());
                    }
                    write_json(send, &ChunkDataResponse::Ack, RESPONSE_BYTES).await?;
                }
                _ => bail!("chunk request is not allowed in its batch"),
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            debug!(error = %format_args!("{error:#}"), "chunk request failed");
            write_json(
                send,
                &ChunkDataResponse::Error {
                    message: "chunk request failed".into(),
                },
                RESPONSE_BYTES,
            )
            .await?;
            break;
        }
    }
    Ok(())
}

impl Batch {
    fn authorize(&self, range: &Range) -> Result<(&TransferFile, ChunkKey)> {
        let (index, file) = self
            .files
            .get(&range.path)
            .context("chunk file is not in its batch")?;
        ensure!(
            file.sha256 == range.sha256 && file.size == range.size,
            "chunk metadata does not match the batch"
        );
        let key = ChunkKey::at(*index, file, range.offset).context("invalid chunk offset")?;
        ensure!(range.length == key.length, "invalid chunk length");
        Ok((file, key))
    }
}

pub(super) struct ChunkStream {
    send: SendStream,
    recv: RecvStream,
    finished: bool,
}

impl ChunkStream {
    pub(super) async fn open(
        connection: &Connection,
        config: &ShareConfig,
        local: EndpointId,
        id: BatchId,
    ) -> Result<Self> {
        let (send, recv) = connection.open_bi().await?;
        let (send, recv) =
            authenticate_client_stream(config, local, connection.remote_id(), send, recv).await?;
        let mut stream = Self {
            send,
            recv,
            finished: false,
        };
        write_json(
            &mut stream.send,
            &SessionMode::ChunkData { batch: id },
            RESPONSE_BYTES,
        )
        .await?;
        stream.expect_ack().await?;
        Ok(stream)
    }

    async fn expect_ack(&mut self) -> Result<()> {
        match frame::read_json(&mut self.recv, RESPONSE_BYTES).await? {
            ChunkDataResponse::Ack => Ok(()),
            ChunkDataResponse::Error { .. } => bail!("peer rejected a chunk request"),
            ChunkDataResponse::Data { .. } => bail!("unexpected chunk response"),
        }
    }

    pub(super) async fn pull(
        &mut self,
        kind: ChunkSourceKind,
        file: &TransferFile,
        key: ChunkKey,
    ) -> Result<Vec<u8>> {
        write_json(
            &mut self.send,
            &ChunkDataRequest::Pull {
                kind,
                range: range(file, key),
            },
            REQUEST_BYTES,
        )
        .await?;
        match frame::read_json(&mut self.recv, RESPONSE_BYTES).await? {
            ChunkDataResponse::Data { length } if length == key.length => {
                let mut data = vec![0; length as usize];
                self.recv.read_exact(&mut data).await?;
                Ok(data)
            }
            ChunkDataResponse::Error { .. } => bail!("peer could not read the requested chunk"),
            _ => bail!("unexpected chunk response"),
        }
    }

    pub(super) async fn push(
        &mut self,
        root: &Path,
        file: &TransferFile,
        key: ChunkKey,
    ) -> Result<()> {
        let data = read_source(root, file, key)?;
        write_json(
            &mut self.send,
            &ChunkDataRequest::Push {
                range: range(file, key),
            },
            REQUEST_BYTES,
        )
        .await?;
        self.send.write_all(&data).await?;
        self.send.flush().await?;
        self.expect_ack().await
    }

    pub(super) async fn finish(mut self) {
        let result = timeout(
            Duration::from_secs(5),
            finish_client_stream(&mut self.send, &mut self.recv),
        )
        .await
        .context("timed out closing chunk data stream")
        .and_then(|result| result);
        self.finished = result.is_ok();
        if let Err(error) = result {
            debug!(error = %format_args!("{error:#}"), "chunk data stream ended");
        }
    }
}

impl Drop for ChunkStream {
    fn drop(&mut self) {
        if !self.finished {
            self.send.reset();
            self.recv.stop();
        }
    }
}

fn range(file: &TransferFile, key: ChunkKey) -> Range {
    Range {
        path: file.path.clone(),
        sha256: file.sha256.clone(),
        size: file.size,
        offset: key.offset,
        length: key.length,
    }
}

fn read_source(root: &Path, file: &TransferFile, key: ChunkKey) -> Result<Vec<u8>> {
    run_blocking(|| {
        let path = safe_local_path(root, &file.path, false)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file() && metadata.len() == file.size,
            "chunk source changed before transfer"
        );
        let mut source = File::open(&path)?;
        source.seek(SeekFrom::Start(key.offset))?;
        let mut data = vec![0; key.length as usize];
        source.read_exact(&mut data)?;
        let after = std::fs::symlink_metadata(path)?;
        ensure!(
            after.is_file() && after.len() == file.size,
            "chunk source changed during transfer"
        );
        Ok(data)
    })
}
