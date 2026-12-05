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
    time::timeout,
};
use tracing::debug;

use crate::{frame, types::ShareConfig};

use super::{
    super::{
        auth::authenticate_client_stream,
        io::{RecvStream, SendStream, finish_client_stream, write_json},
        local::safe_local_path,
        run_blocking,
        state::ActiveShare,
        wire::{SESSION_MODE_BYTES, SessionMode, TransferFile, validate_transfer_file_shapes},
    },
    scheduler::ChunkKey,
};

const REQUEST_BYTES: usize = 32 * 1024;
const RESPONSE_BYTES: usize = 1024;

pub(in crate::network) type BatchId = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::network) enum ChunkSourceKind {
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
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ChunkDataResponse {
    Data { length: u32 },
    Ack,
    Error { message: String },
}

struct Batch {
    peer: EndpointId,
    files: HashMap<String, (usize, TransferFile)>,
    root: PathBuf,
}

#[derive(Default)]
pub(in crate::network) struct Grants {
    batches: Mutex<HashMap<BatchId, Arc<Batch>>>,
}

pub(in crate::network) struct Grant<'a> {
    table: &'a Grants,
    pub(in crate::network) id: BatchId,
}

impl Grants {
    pub(in crate::network) fn pull(
        &self,
        peer: EndpointId,
        root: PathBuf,
        files: &[TransferFile],
    ) -> Result<Grant<'_>> {
        validate_transfer_file_shapes(files)?;
        let files = files
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, file)| (file.path.clone(), (index, file)))
            .collect();
        let batch = Arc::new(Batch { peer, files, root });
        let mut batches = self.batches.lock().expect("chunk grants lock poisoned");
        let id = loop {
            let id = rand::rng().random();
            if let std::collections::hash_map::Entry::Vacant(entry) = batches.entry(id) {
                entry.insert(batch);
                break id;
            }
        };
        Ok(Grant { table: self, id })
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

impl Drop for Grant<'_> {
    fn drop(&mut self) {
        self.table
            .batches
            .lock()
            .expect("chunk grants lock poisoned")
            .remove(&self.id);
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
    let mut data = Vec::new();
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
            let ChunkDataRequest::Pull {
                kind: ChunkSourceKind::CausalObject,
                range,
            } = request;
            let (file, key) = batch.authorize(&range)?;
            #[cfg(test)]
            {
                let budget = share.chunk_read_budget.lock().unwrap().clone();
                if let Some(budget) = budget {
                    budget.acquire().await?.forget();
                }
            }
            read_source(&batch.root, file, key, &mut data)?;
            write_json(
                send,
                &ChunkDataResponse::Data { length: key.length },
                RESPONSE_BYTES,
            )
            .await?;
            send.write_all(&data).await?;
            send.flush().await?;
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
            SESSION_MODE_BYTES,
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

    pub(super) async fn pull(&mut self, file: &TransferFile, key: ChunkKey) -> Result<Vec<u8>> {
        write_json(
            &mut self.send,
            &ChunkDataRequest::Pull {
                kind: ChunkSourceKind::CausalObject,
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

fn read_source(root: &Path, file: &TransferFile, key: ChunkKey, data: &mut Vec<u8>) -> Result<()> {
    run_blocking(|| {
        let path = safe_local_path(root, &file.path)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file() && metadata.len() == file.size,
            "chunk source changed before transfer"
        );
        let mut source = File::open(&path)?;
        source.seek(SeekFrom::Start(key.offset))?;
        data.resize(key.length as usize, 0);
        source.read_exact(data)?;
        let after = std::fs::symlink_metadata(path)?;
        ensure!(
            after.is_file() && after.len() == file.size,
            "chunk source changed during transfer"
        );
        Ok(())
    })
}
