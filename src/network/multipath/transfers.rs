use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use iroh::{Endpoint, EndpointId, endpoint::Connection};
use tokio::{
    sync::OwnedSemaphorePermit,
    task::{AbortHandle, JoinSet},
};
use tracing::debug;

use crate::{network::wire::TransferFile, types::ShareConfig};

use super::{
    paths::{self, Path, open_chunk_stream, rtt, validate_path},
    protocol::{BatchId, ChunkStream},
    scheduler::{self, Assignment, ChunkScheduler, PathId, SourceId},
};

pub(super) struct ChunkResult {
    stream: ChunkStream,
    pub(super) data: Vec<u8>,
    elapsed: Duration,
    rtt: Duration,
}

pub(super) type DialResult = (SourceId, PathId, Result<Path>);
pub(super) type AttemptResult = (Assignment, Result<ChunkResult>);

#[derive(Default)]
pub(super) struct Transfers {
    pub(super) scheduler: ChunkScheduler,
    pub(super) dialing: JoinSet<DialResult>,
    pub(super) receiving: JoinSet<AttemptResult>,
    pub(super) closing: JoinSet<()>,
    paths: HashMap<PathId, Path>,
    pending: HashMap<PathId, AbortHandle>,
    attempts: HashMap<u64, AbortHandle>,
    next_path: PathId,
}

impl Transfers {
    pub(super) fn main(
        &mut self,
        source: SourceId,
        endpoint: &Endpoint,
        connection: Connection,
    ) -> PathId {
        let path = self.next_path;
        self.next_path += 1;
        self.scheduler.add_path(path, source);
        self.paths.insert(path, Path::main(endpoint, connection));
        path
    }

    pub(super) fn dial(
        &mut self,
        source: SourceId,
        dial: Dial,
        permit: OwnedSemaphorePermit,
    ) -> PathId {
        let path = self.next_path;
        self.next_path += 1;
        let handle = self.dialing.spawn(async move {
            let result = paths::dial(dial.endpoint, dial.peer, dial.addr, dial.config, dial.batch, permit).await;
            debug!(path_id = path, direct_addr = %dial.addr, connected = result.is_ok(), "direct chunk path dial finished");
            (source, path, result)
        });
        self.pending.insert(path, handle);
        path
    }

    pub(super) fn finish_dial(
        &mut self,
        source: SourceId,
        path: PathId,
        result: Result<Path>,
    ) -> bool {
        if self.pending.remove(&path).is_none() {
            return false;
        }
        match result {
            Ok(connection) => {
                self.scheduler.add_path(path, source);
                self.paths.insert(path, connection);
                true
            }
            Err(error) => {
                debug!(path_id = path, error = %format_args!("{error:#}"), "direct chunk path unavailable");
                false
            }
        }
    }

    pub(super) fn viable(&self, path: PathId) -> bool {
        self.pending.contains_key(&path)
            || self.paths.contains_key(&path) && !self.scheduler.stats(path).disabled()
    }

    pub(super) fn speed(&self, path: PathId) -> Option<f64> {
        self.paths
            .contains_key(&path)
            .then(|| self.scheduler.stats(path).bytes_per_second())
            .flatten()
    }

    pub(super) fn penalize(&mut self, path: PathId) {
        if self.paths.contains_key(&path) {
            self.scheduler.penalize(path);
        }
    }

    pub(super) fn remove_path(&mut self, path: PathId) -> u64 {
        if let Some(dial) = self.pending.remove(&path) {
            dial.abort();
        }
        if let Some(mut connection) = self.paths.remove(&path) {
            let stats = self.scheduler.stats(path);
            let completed = stats.completed;
            debug!(path_id = path, direct_addr = ?connection.addr(), chunks = completed, bytes_per_second = ?stats.bytes_per_second(), "chunk path summary");
            let canceled = self.scheduler.remove_path(path);
            self.cancel(canceled);
            connection.trim_idle(0, &mut self.closing);
            return completed;
        }
        0
    }

    pub(super) fn cancel(&mut self, attempts: Vec<Assignment>) {
        for attempt in attempts {
            if let Some(task) = self.attempts.remove(&attempt.id) {
                task.abort();
            }
        }
    }

    pub(super) fn dispatch(
        &mut self,
        assignment: Assignment,
        config: &Arc<ShareConfig>,
        batch: BatchId,
        file: &TransferFile,
    ) {
        let transfer = ChunkTransfer::new(
            self.paths
                .get_mut(&assignment.path)
                .expect("assigned path is ready"),
            config,
            batch,
            file,
            assignment,
        );
        let handle = self
            .receiving
            .spawn(async move { (assignment, transfer.run().await) });
        self.attempts.insert(assignment.id, handle);
    }

    pub(super) fn finish_attempt(
        &mut self,
        assignment: Assignment,
        result: Result<ChunkResult>,
    ) -> Option<Vec<u8>> {
        self.attempts.remove(&assignment.id)?;
        match result {
            Ok(ChunkResult {
                stream,
                data,
                elapsed,
                rtt,
            }) => {
                let canceled = self.scheduler.mark_completed(assignment, elapsed, rtt)?;
                self.cancel(canceled);
                self.paths
                    .get_mut(&assignment.path)
                    .expect("assigned path is ready")
                    .idle
                    .push(stream);
                Some(data)
            }
            Err(error) => {
                self.scheduler.mark_failed(assignment);
                debug!(path_id = assignment.path, error = %format_args!("{error:#}"), "chunk attempt failed");
                None
            }
        }
    }

    pub(super) fn trim_idle(&mut self) {
        for (&id, path) in &mut self.paths {
            path.trim_idle(self.scheduler.stats(id).spare(), &mut self.closing);
        }
    }
}

pub(super) struct Dial {
    pub(super) endpoint: Endpoint,
    pub(super) peer: EndpointId,
    pub(super) addr: SocketAddr,
    pub(super) config: Arc<ShareConfig>,
    pub(super) batch: BatchId,
}

struct ChunkTransfer {
    connection: Connection,
    addr: Option<SocketAddr>,
    stream: Option<ChunkStream>,
    config: Arc<ShareConfig>,
    local: iroh::EndpointId,
    batch: BatchId,
    file: TransferFile,
    key: scheduler::ChunkKey,
}

impl ChunkTransfer {
    fn new(
        path: &mut Path,
        config: &Arc<ShareConfig>,
        batch: BatchId,
        file: &TransferFile,
        assignment: Assignment,
    ) -> Self {
        Self {
            connection: path.connection.clone(),
            addr: path.addr(),
            stream: path.idle.pop(),
            config: Arc::clone(config),
            local: path.local,
            batch,
            file: file.clone(),
            key: assignment.key,
        }
    }

    async fn run(self) -> Result<ChunkResult> {
        validate_path(&self.connection, self.addr)?;
        let mut stream = match self.stream {
            Some(stream) => stream,
            None => {
                open_chunk_stream(&self.connection, &self.config, self.local, self.batch).await?
            }
        };
        let started = Instant::now();
        let data = stream.pull(&self.file, self.key).await?;
        validate_path(&self.connection, self.addr)?;
        Ok(ChunkResult {
            stream,
            data,
            elapsed: started.elapsed(),
            rtt: rtt(&self.connection),
        })
    }
}
