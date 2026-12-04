mod paths;
mod protocol;
mod scheduler;
mod staging;

#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use iroh::{Endpoint, endpoint::Connection};
use tokio::{sync::OwnedMutexGuard, task::JoinSet, time::MissedTickBehavior};
use tracing::debug;

use crate::types::ShareConfig;

use super::{run_blocking, state::ActiveShare, transfer::CompletedFile, wire::TransferFile};
use paths::{Path, PathPool, open_chunk_stream, rtt, validate_path};
pub(super) use paths::{direct_addrs, validate_direct_addrs};
use protocol::ChunkStream;
pub(super) use protocol::{BatchId, ChunkSourceKind, Grants, serve_chunk_stream};
use scheduler::{Assignment, ChunkScheduler};
use staging::StagedWriter;

#[derive(Clone, Copy)]
pub(super) struct Session<'a> {
    pub(super) endpoint: &'a Endpoint,
    pub(super) share: &'a Arc<ActiveShare>,
    pub(super) connection: &'a Connection,
}

enum Operation {
    Pull(ChunkSourceKind, StagedWriter),
    Push(Arc<PathBuf>),
}

struct ChunkResult {
    stream: ChunkStream,
    data: Option<Vec<u8>>,
    elapsed: Duration,
    rtt: Duration,
}

impl Session<'_> {
    pub(super) async fn download_batch(
        self,
        addrs: &[SocketAddr],
        id: BatchId,
        files: &[TransferFile],
        kind: ChunkSourceKind,
        receive: OwnedMutexGuard<()>,
    ) -> Result<(OwnedMutexGuard<()>, Vec<CompletedFile>)> {
        let writer = run_blocking(|| StagedWriter::new(self.share, files))?;
        let mut operation = Operation::Pull(kind, writer);
        self.transfer(addrs, id, files, &mut operation).await?;
        let Operation::Pull(_, writer) = operation else {
            unreachable!()
        };
        writer.verify_with_lock(receive).await
    }

    pub(super) async fn upload_batch(
        self,
        addrs: &[SocketAddr],
        id: BatchId,
        files: &[TransferFile],
    ) -> Result<()> {
        self.transfer(
            addrs,
            id,
            files,
            &mut Operation::Push(Arc::new(self.share.local_root()?)),
        )
        .await
    }

    async fn transfer(
        self,
        addrs: &[SocketAddr],
        id: BatchId,
        files: &[TransferFile],
        operation: &mut Operation,
    ) -> Result<()> {
        if files.iter().all(|file| file.offset == file.size) {
            return Ok(());
        }
        let config = Arc::new(self.share.config()?);
        let mut pool = PathPool::new(self.endpoint, self.connection, addrs, &config, id);
        let mut scheduler = ChunkScheduler::new(files, pool.paths.len());
        let mut order: Vec<_> = (0..pool.paths.len()).collect();
        let mut tasks = JoinSet::new();
        let mut closing = JoinSet::new();
        let mut attempts = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let download = self.share.download_counter(self.connection.remote_id());
        let mut failure = None;

        while !scheduler.done() {
            order.sort_unstable_by(|&left, &right| {
                let left_stats = &scheduler.paths[left];
                let right_stats = &scheduler.paths[right];
                left_stats
                    .failures()
                    .cmp(&right_stats.failures())
                    .then_with(|| {
                        match (
                            left_stats.bytes_per_second(),
                            right_stats.bytes_per_second(),
                        ) {
                            (None, Some(_)) => std::cmp::Ordering::Less,
                            (Some(_), None) => std::cmp::Ordering::Greater,
                            (Some(left_bps), Some(right_bps)) => right_bps.total_cmp(&left_bps),
                            (None, None) => std::cmp::Ordering::Equal,
                        }
                    })
                    .then_with(|| left.cmp(&right))
            });
            loop {
                let mut dispatched = false;
                for &index in &order {
                    let Some(path) = pool.paths[index].as_mut() else {
                        continue;
                    };
                    let Some(assignment) = scheduler.next_assignment(index, Instant::now()) else {
                        continue;
                    };
                    let transfer =
                        ChunkTransfer::new(path, &config, id, files, assignment, operation);
                    let handle = tasks.spawn(async move { (assignment, transfer.run().await) });
                    attempts.insert(assignment.id, handle);
                    dispatched = true;
                }
                if !dispatched {
                    break;
                }
            }
            for (index, path) in pool.paths.iter_mut().enumerate() {
                if let Some(path) = path {
                    path.trim_idle(scheduler.paths[index].spare(), &mut closing);
                }
            }
            if tasks.is_empty() && pool.dialing.is_empty() {
                bail!(
                    "all chunk paths failed: {:#}",
                    failure.context("no available chunk path")?
                );
            }
            tokio::select! {
                biased;
                Some(result) = pool.dialing.join_next() => {
                    let (index, result) = result?;
                    match result {
                        Ok(path) => pool.paths[index] = Some(path),
                        Err(error) => debug!(path_id = index, error = %format_args!("{error:#}"), "direct chunk path unavailable"),
                    }
                }
                Some(result) = tasks.join_next() => {
                    let (assignment, result) = match result {
                        Ok(result) => result,
                        Err(error) if error.is_cancelled() => continue,
                        Err(error) => return Err(error.into()),
                    };
                    if attempts.remove(&assignment.id).is_none() {
                        continue;
                    }
                    match result {
                        Ok(ChunkResult { stream, data, elapsed, rtt }) => {
                            let canceled = scheduler.mark_completed(assignment, elapsed, rtt)
                                .expect("tracked attempt is active");
                            for loser in canceled {
                                if let Some(handle) = attempts.remove(&loser.id) {
                                    handle.abort();
                                }
                            }
                            if let (Operation::Pull(_, writer), Some(data)) = (&mut *operation, data) {
                                run_blocking(|| writer.write(assignment.key, &data))?;
                                if let Some(download) = &download {
                                    download.add(data.len());
                                }
                            }
                            pool.paths[assignment.path].as_mut().expect("assigned path is ready").idle.push(stream);
                        }
                        Err(error) => {
                            scheduler.mark_failed(assignment);
                            debug!(path_id = assignment.path, error = %format_args!("{error:#}"), "chunk attempt failed");
                            failure = Some(error);
                        }
                    }
                }
                Some(result) = closing.join_next() => result?,
                _ = tick.tick() => {}
            }
        }
        pool.dialing.shutdown().await;
        for path in pool.paths.iter_mut().flatten() {
            path.trim_idle(0, &mut closing);
        }
        while let Some(result) = closing.join_next().await {
            result?;
        }
        #[cfg(test)]
        self.share.chunk_path_reports.lock().unwrap().push(
            scheduler
                .paths
                .iter()
                .map(|stats| stats.completed)
                .collect(),
        );
        for (path_id, stats) in scheduler.paths.iter().enumerate() {
            if let Some(path) = &pool.paths[path_id] {
                debug!(path_id, direct_addr = ?path.addr(), chunks = stats.completed, bytes_per_second = ?stats.bytes_per_second(), "chunk path summary");
            }
        }
        debug!(share_id = %self.share.share_id, peer = %self.connection.remote_id(), paths = pool.paths.iter().flatten().count(), hedges = scheduler.hedges, "chunk batch completed");
        Ok(())
    }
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
    operation: ChunkOperation,
}

enum ChunkOperation {
    Pull(ChunkSourceKind),
    Push(Arc<PathBuf>),
}

impl ChunkTransfer {
    fn new(
        path: &mut Path,
        config: &Arc<ShareConfig>,
        batch: BatchId,
        files: &[TransferFile],
        assignment: Assignment,
        operation: &Operation,
    ) -> Self {
        Self {
            connection: path.connection.clone(),
            addr: path.addr(),
            stream: path.idle.pop(),
            config: Arc::clone(config),
            local: path.local,
            batch,
            file: files[assignment.key.file_index].clone(),
            key: assignment.key,
            operation: match operation {
                Operation::Pull(kind, _) => ChunkOperation::Pull(*kind),
                Operation::Push(root) => ChunkOperation::Push(Arc::clone(root)),
            },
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
        let data = match self.operation {
            ChunkOperation::Pull(kind) => Some(stream.pull(kind, &self.file, self.key).await?),
            ChunkOperation::Push(root) => {
                stream.push(&root, &self.file, self.key).await?;
                None
            }
        };
        validate_path(&self.connection, self.addr)?;
        Ok(ChunkResult {
            stream,
            data,
            elapsed: started.elapsed(),
            rtt: rtt(&self.connection),
        })
    }
}
