use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use iroh::{Endpoint, EndpointId, endpoint::Connection};
use tokio::{
    sync::{mpsc, oneshot},
    task::{Id, JoinError, JoinSet},
    time::MissedTickBehavior,
};
use tracing::{debug, warn};

#[cfg(target_os = "linux")]
use super::super::staging::{VerifiedPartial, publish_batch};
#[cfg(target_os = "linux")]
use crate::{network::batch::MIN_DURABILITY_BATCH_FILES, storage::PayloadBatch};

use crate::{
    network::{
        download_rates::DownloadCounter, run_blocking, state::ActiveShare,
        transfer::PartialHashMismatch, wire::TransferFile,
    },
    types::ShareConfig,
};

use super::super::{
    delta::DeltaPlan,
    objects::{ObjectState, Objects, Reuse},
    paths::direct_candidates,
    scheduler::{Assignment, ObjectId, PathId, SourceId},
    staging::{InstallOutcome, StagedFile},
    transfers::{AttemptResult, ChunkResult, Dial, Transfers},
};
use super::{BatchId, Command, FreshGrantRequired};

const MAX_ACTIVE_OBJECTS: usize = 16;
const MIN_DIRECT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_READY_CHUNKS: usize = 8;
#[cfg(target_os = "linux")]
const MAX_PENDING_OBJECTS: usize = 512;

struct Batch {
    peer: EndpointId,
    files: HashMap<ObjectId, TransferFile>,
    source: Option<PeerSource>,
}

struct PeerSource {
    grant: BatchId,
    deltas: HashMap<String, DeltaPlan>,
    connection: Connection,
    config: Arc<ShareConfig>,
    addresses: VecDeque<SocketAddr>,
    main: PathId,
    paths: Vec<PathId>,
    failures: usize,
    download: Option<DownloadCounter>,
    done: oneshot::Sender<Result<()>>,
    #[cfg(test)]
    counts: BTreeMap<PathId, u64>,
}

struct Actor {
    endpoint: Endpoint,
    share: Arc<ActiveShare>,
    batches: BTreeMap<SourceId, Batch>,
    objects: Objects,
    transfers: Transfers,
    verifying: JoinSet<Result<InstallOutcome>>,
    verification_ids: HashMap<Id, ObjectId>,
    #[cfg(target_os = "linux")]
    payloads: Option<PayloadBatch>,
    #[cfg(target_os = "linux")]
    pending: Vec<(ObjectId, VerifiedPartial)>,
}

pub(super) async fn run(
    endpoint: Endpoint,
    share: Arc<ActiveShare>,
    mut commands: mpsc::UnboundedReceiver<Command>,
) {
    #[cfg(target_os = "linux")]
    let payloads =
        run_blocking(|| PayloadBatch::open(&share.paths.share_tmp_dir(share.share_id))).ok();
    let mut actor = Actor {
        endpoint,
        share,
        batches: BTreeMap::new(),
        objects: Objects::default(),
        transfers: Transfers::default(),
        verifying: JoinSet::new(),
        verification_ids: HashMap::new(),
        #[cfg(target_os = "linux")]
        payloads,
        #[cfg(target_os = "linux")]
        pending: Vec::new(),
    };
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        if actor.batches.is_empty() && actor.verifying.is_empty() && actor.transfers.is_idle() {
            let mut sender = actor
                .share
                .downloads
                .commands
                .lock()
                .expect("download command lock poisoned");
            if commands.is_empty() {
                *sender = None;
                drop(sender);
                return;
            }
        }
        actor.dispatch();
        let reconcile = tokio::select! {
            Some(command) = commands.recv() => {
                actor.command(command);
                true
            }
            Some(result) = actor.transfers.dialing.join_next() => {
                match result {
                    Ok((source, path, result)) => {
                        if !actor.transfers.finish_dial(source, path, result)
                            && let Some(source) = actor.batches.get_mut(&source).and_then(|batch| batch.source.as_mut())
                        {
                            source.paths.retain(|&id| id != path);
                            source.failures += 1;
                        }
                    }
                    Err(error) if !error.is_cancelled() => actor.fail_all(&error.to_string()),
                    Err(_) => {}
                }
                true
            }
            Some(result) = actor.transfers.receiving.join_next() => actor.receive_ready(result),
            Some(result) = actor.verifying.join_next_with_id() => {
                let (id, result) = match result {
                    Ok((id, result)) => (id, result),
                    Err(error) => (error.id(), Err(error.into())),
                };
                let object = actor.verification_ids.remove(&id).expect("verification is tracked");
                actor.verified(object, result);
                true
            }
            Some(_) = actor.transfers.closing.join_next() => false,
            _ = tick.tick(), if !actor.batches.is_empty() => true,
        };
        if reconcile {
            actor.settle();
            #[cfg(target_os = "linux")]
            if actor.publish_ready().await {
                actor.settle();
            }
        }
    }
}

impl Actor {
    fn command(&mut self, command: Command) {
        match command {
            Command::Plan {
                id,
                peer,
                mut inventory,
                reply,
            } => {
                if reply.is_closed() {
                    return;
                }
                let planned = run_blocking(|| {
                    let recovery = self
                        .share
                        .downloads
                        .recovery
                        .lock()
                        .expect("download recovery lock poisoned");
                    self.objects
                        .plan(&self.share, &recovery, peer, &mut inventory)
                });
                let planned = planned.map(|files| {
                    let request = files.iter().map(|(_, file)| file.clone()).collect();
                    if !files.is_empty() {
                        for (object, _) in &files {
                            self.objects
                                .tasks
                                .get_mut(object)
                                .expect("object exists")
                                .batches
                                .insert(id);
                        }
                        self.batches.insert(
                            id,
                            Batch {
                                peer,
                                files: files.into_iter().collect(),
                                source: None,
                            },
                        );
                    }
                    (inventory, request)
                });
                if reply.send(planned).is_err() {
                    self.detach(id);
                }
            }
            Command::Attach {
                id,
                batch,
                connection,
                addresses,
                deltas,
                done,
            } => {
                if done.is_closed() {
                    self.detach(id);
                    return;
                }
                let Some(planned) = self.batches.get_mut(&id) else {
                    let _ = done.send(Err(anyhow!("download batch is no longer available")));
                    return;
                };
                let config = match self.share.config() {
                    Ok(config) => Arc::new(config),
                    Err(error) => {
                        let _ = done.send(Err(error));
                        self.detach(id);
                        return;
                    }
                };
                let addresses = direct_candidates(&self.endpoint, &connection, &addresses);
                let download = self.share.download_counter(planned.peer);
                let main = self.transfers.main(id, &self.endpoint, connection.clone());
                planned.source = Some(PeerSource {
                    grant: batch,
                    deltas,
                    connection,
                    config,
                    addresses,
                    main,
                    paths: vec![main],
                    failures: 0,
                    download,
                    done,
                    #[cfg(test)]
                    counts: BTreeMap::new(),
                });
            }
            Command::Detach(id) => {
                self.detach(id);
            }
        }
    }

    fn detach(&mut self, id: SourceId) -> Option<oneshot::Sender<Result<()>>> {
        let batch = self.batches.remove(&id)?;
        for object in batch.files.keys() {
            self.objects
                .tasks
                .get_mut(object)
                .expect("object exists")
                .batches
                .remove(&id);
        }
        let mut source = batch.source?;
        for path in std::mem::take(&mut source.paths) {
            Self::remove_path(&mut self.transfers, &mut source, path);
        }
        #[cfg(test)]
        self.share
            .chunk_path_reports
            .lock()
            .unwrap()
            .push(source.counts.into_values().collect());
        Some(source.done)
    }

    fn remove_path(transfers: &mut Transfers, source: &mut PeerSource, path: PathId) {
        let completed = transfers.remove_path(path);
        #[cfg(test)]
        source.counts.insert(path, completed);
        #[cfg(not(test))]
        let _ = completed;
        source.paths.retain(|&id| id != path);
    }

    fn fail_all(&mut self, message: &str) {
        warn!(share_id = %self.share.share_id, error = message, "download task failed");
        while let Some(&id) = self.batches.keys().next() {
            if let Some(done) = self.detach(id) {
                let _ = done.send(Err(anyhow!("download task failed: {message}")));
            }
        }
    }

    fn prune(&mut self) {
        let unused: Vec<_> = self
            .objects
            .tasks
            .iter()
            .filter_map(|(&id, task)| {
                if task.batches.is_empty() {
                    match task.state {
                        ObjectState::Verifying => None,
                        #[cfg(target_os = "linux")]
                        ObjectState::Staged => None,
                        _ => Some(id),
                    }
                } else {
                    None
                }
            })
            .collect();
        for id in unused {
            self.remove_work(id);
            run_blocking(|| {
                let mut recovery = self
                    .share
                    .downloads
                    .recovery
                    .lock()
                    .expect("download recovery lock poisoned");
                self.objects.remove(id, &mut recovery);
            });
        }
    }

    fn remove_work(&mut self, id: ObjectId) {
        let canceled = self.transfers.scheduler.remove_object(id);
        self.transfers.cancel(canceled);
    }

    fn retire_unavailable(&mut self) {
        let mut disconnected = Vec::new();
        for (&id, batch) in &mut self.batches {
            let Some(source) = &mut batch.source else {
                continue;
            };
            if source.done.is_closed() || source.connection.close_reason().is_some() {
                disconnected.push(id);
                continue;
            }
            let failed: Vec<_> = source
                .paths
                .iter()
                .copied()
                .filter(|&path| !self.transfers.viable(path))
                .collect();
            for path in failed {
                Self::remove_path(&mut self.transfers, source, path);
                source.failures += 1;
            }
        }
        for id in disconnected {
            if let Some(done) = self.detach(id) {
                let _ = done.send(Err(anyhow!("chunk source disconnected")));
            }
        }
    }

    fn speed(&self, id: SourceId) -> u64 {
        let batch = &self.batches[&id];
        let measured = batch.source.as_ref().and_then(|source| {
            source
                .paths
                .iter()
                .filter_map(|&path| self.transfers.speed(path))
                .max_by(f64::total_cmp)
        });
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "nonnegative throughput, floored for ranking"
        )]
        measured.map_or_else(
            || self.share.peer_download_speed(&batch.peer),
            |bps| bps as u64,
        )
    }

    fn allocate_direct(&mut self) {
        while let Ok(permit) = Arc::clone(&self.share.downloads.direct_paths).try_acquire_owned() {
            let selected = self
                .batches
                .iter()
                .filter_map(|(&id, batch)| {
                    let source = batch.source.as_ref()?;
                    if source.addresses.is_empty()
                        || source.paths.iter().any(|&path| path != source.main)
                    {
                        return None;
                    }
                    let mut remaining = 0_u64;
                    let minimum = if source.paths.is_empty() {
                        1
                    } else {
                        MIN_DIRECT_BYTES
                    };
                    for (object, grant) in &batch.files {
                        let task = &self.objects.tasks[object];
                        if task.excluded(batch.peer) || task.file.offset != grant.offset {
                            continue;
                        }
                        let bytes = match &task.state {
                            ObjectState::Queued => match source.deltas.get(&grant.sha256) {
                                Some(plan)
                                    if task.reuse == Reuse::Eligible
                                        && task.fallback().is_none() =>
                                {
                                    (plan.missing.len() as u64)
                                        * u64::from(crate::chunk_hashes::CHUNK_BYTES)
                                }
                                _ => grant.size - grant.offset,
                            },
                            ObjectState::Downloading(staged) => staged.remaining(),
                            _ => continue,
                        };
                        remaining = remaining.saturating_add(bytes);
                        if remaining >= minimum {
                            return Some(((source.failures, Reverse(self.speed(id)), id), id));
                        }
                    }
                    None
                })
                .min_by_key(|&(priority, _)| priority)
                .map(|(_, id)| id);
            let Some(id) = selected else { break };
            let batch = self.batches.get_mut(&id).expect("batch exists");
            let source = batch.source.as_mut().expect("source is attached");
            let path = self.transfers.dial(
                id,
                Dial {
                    endpoint: self.endpoint.clone(),
                    peer: batch.peer,
                    addr: source
                        .addresses
                        .pop_front()
                        .expect("direct address is available"),
                    config: Arc::clone(&source.config),
                    batch: source.grant,
                },
                permit,
            );
            source.paths.push(path);
        }
    }

    fn settle(&mut self) {
        self.retire_unavailable();
        loop {
            self.prune();
            self.allocate_direct();
            self.reconcile_objects();
            let finished: Vec<_> = self
                .batches
                .iter()
                .filter_map(|(&id, batch)| {
                    batch.source.as_ref()?;
                    let mut complete = true;
                    for (object, grant) in &batch.files {
                        let task = &self.objects.tasks[object];
                        match &task.state {
                            ObjectState::Completed => {}
                            ObjectState::Failed(message) => {
                                let error = if task.file.offset != grant.offset
                                    && !task.excluded(batch.peer)
                                {
                                    anyhow!(FreshGrantRequired).context(message.to_string())
                                } else {
                                    anyhow!("{message}")
                                };
                                return Some((id, Err(error)));
                            }
                            _ => complete = false,
                        }
                    }
                    complete.then_some((id, Ok(())))
                })
                .collect();
            if finished.is_empty() {
                break;
            }
            for (id, result) in finished {
                if let Some(done) = self.detach(id) {
                    let _ = done.send(result);
                }
            }
        }
    }

    fn reconcile_objects(&mut self) {
        let mut slots = MAX_ACTIVE_OBJECTS;
        let mut queued = Vec::new();
        let ids: Vec<_> = self.objects.tasks.keys().copied().collect();
        for id in ids {
            let task = &self.objects.tasks[&id];
            match task.state {
                ObjectState::Completed | ObjectState::Failed(_) => continue,
                #[cfg(target_os = "linux")]
                ObjectState::Staged => continue,
                ObjectState::Verifying => {
                    slots -= 1;
                    continue;
                }
                _ => {}
            }
            let mut ready = Vec::new();
            let mut waiting = HashSet::new();
            for &source in &task.batches {
                let batch = &self.batches[&source];
                if task.excluded(batch.peer) || task.file.offset != batch.files[&id].offset {
                    continue;
                }
                match &batch.source {
                    None => {
                        waiting.insert(batch.peer);
                    }
                    Some(peer) if !peer.paths.is_empty() => ready.push((source, batch.peer)),
                    Some(_) => {}
                }
            }
            if let Some(fallback) = task.fallback() {
                let pinned = fallback.pinned;
                let has_pin = pinned.is_some_and(|pinned| {
                    waiting.contains(&pinned) || ready.iter().any(|&(_, peer)| peer == pinned)
                });
                if !has_pin
                    && let Some(&(source, peer)) = ready.iter().min_by_key(|&&(source, _)| {
                        let attached = self.batches[&source]
                            .source
                            .as_ref()
                            .expect("source is attached");
                        (attached.failures, Reverse(self.speed(source)), source)
                    })
                {
                    self.remove_work(id);
                    let task = self.objects.tasks.get_mut(&id).expect("object exists");
                    if let Err(error) = run_blocking(|| task.reset_pin(&self.share, peer)) {
                        task.state = ObjectState::Failed(format!("{error:#}").into());
                        continue;
                    }
                    if task.file.offset != self.batches[&source].files[&id].offset {
                        ready.clear();
                        waiting.clear();
                    }
                }
                if let Some(pinned) = self.objects.tasks[&id]
                    .fallback()
                    .and_then(|fallback| fallback.pinned)
                {
                    ready.retain(|&(_, peer)| peer == pinned);
                    if has_pin {
                        waiting.retain(|&peer| peer == pinned);
                    }
                }
            }
            let task = self.objects.tasks.get_mut(&id).expect("object exists");
            if ready.is_empty() && waiting.is_empty() {
                task.state = ObjectState::Failed(task.fallback().map_or_else(
                    || "all chunk paths failed".into(),
                    |fallback| Arc::clone(&fallback.error),
                ));
                self.remove_work(id);
                continue;
            }
            let peer_count = ready
                .iter()
                .map(|&(_, peer)| peer)
                .collect::<HashSet<_>>()
                .len();
            let sources = ready.into_iter().map(|(id, _)| id).collect::<HashSet<_>>();
            if matches!(task.state, ObjectState::Downloading(_)) {
                slots -= 1;
                self.transfers
                    .scheduler
                    .set_sources(id, sources, peer_count);
            } else if !sources.is_empty() {
                queued.push((peer_count, id, sources));
            }
        }
        queued.sort_unstable_by_key(|&(count, id, _)| (count, id));
        for (count, id, sources) in queued.into_iter().take(slots) {
            let task = self.objects.tasks.get_mut(&id).expect("object exists");
            let mut missing = None;
            let staged = run_blocking(|| {
                if task.reuse == Reuse::Eligible
                    && task.fallback().is_none()
                    && task.file.offset == 0
                {
                    let delta = sources.iter().find_map(|source| {
                        self.batches
                            .get_mut(source)?
                            .source
                            .as_mut()?
                            .deltas
                            .remove(&task.file.sha256)
                    });
                    if let Some(delta) = delta {
                        match StagedFile::with_delta(&self.share, id, task.file.clone(), &delta) {
                            Ok(staged) => {
                                task.reuse = Reuse::Seeded;
                                missing = Some(delta.missing);
                                return Ok(staged);
                            }
                            Err(error) => {
                                debug!(hash = %task.file.sha256, %error, "delta base could not be reused");
                            }
                        }
                    }
                }
                StagedFile::new(&self.share, task.file.clone())
            });
            match staged {
                Ok(staged) if staged.complete() => {
                    self.verify(id, staged);
                }
                Ok(staged) => {
                    self.transfers
                        .scheduler
                        .start_object(id, task.file.clone(), missing);
                    self.transfers.scheduler.set_sources(id, sources, count);
                    task.state = ObjectState::Downloading(Box::new(staged));
                }
                Err(error) => task.state = ObjectState::Failed(format!("{error:#}").into()),
            }
        }
    }

    fn dispatch(&mut self) {
        let ready = self.transfers.scheduler.ready_paths();
        loop {
            let mut dispatched = false;
            for &path in &ready {
                if let Some(assignment) = self
                    .transfers
                    .scheduler
                    .next_assignment(path, Instant::now())
                {
                    let batch = &self.batches[&self.transfers.scheduler.source(path)];
                    let source = batch.source.as_ref().expect("source is attached");
                    self.transfers.dispatch(
                        assignment,
                        &source.config,
                        source.grant,
                        &batch.files[&assignment.key.object],
                    );
                    dispatched = true;
                }
            }
            if !dispatched {
                break;
            }
        }
    }

    fn receive_ready(&mut self, first: Result<AttemptResult, JoinError>) -> bool {
        run_blocking(|| {
            let mut reconcile = self.receive_result(first);
            for _ in 1..MAX_READY_CHUNKS {
                let Some(result) = self.transfers.receiving.try_join_next() else {
                    break;
                };
                reconcile |= self.receive_result(result);
            }
            reconcile
        })
    }

    fn receive_result(&mut self, result: Result<AttemptResult, JoinError>) -> bool {
        match result {
            Ok((assignment, result)) => self.receive(assignment, result),
            Err(error) if !error.is_cancelled() => {
                self.fail_all(&error.to_string());
                true
            }
            Err(_) => false,
        }
    }

    fn receive(&mut self, assignment: Assignment, result: Result<ChunkResult>) -> bool {
        let Some(data) = self.transfers.finish_attempt(assignment, result) else {
            return true;
        };
        let id = assignment.key.object;
        let source = self.transfers.scheduler.source(assignment.path);
        let peer = &self.batches[&source];
        if let Some(download) = peer
            .source
            .as_ref()
            .and_then(|source| source.download.as_ref())
        {
            download.add(data.len());
        }
        let task = self.objects.tasks.get_mut(&id).expect("object exists");
        let ObjectState::Downloading(staged) = &mut task.state else {
            return false;
        };
        let written = staged.write(assignment.key, &data);
        self.transfers.recycle(data);
        if let Err(error) = written {
            task.state = ObjectState::Failed(format!("{error:#}").into());
            self.remove_work(id);
            return true;
        }
        task.contributors.insert(peer.peer);
        if staged.complete() {
            if task.file.size >= MIN_DIRECT_BYTES {
                debug!(bytes = task.file.size, "last object chunk received");
            }
            let ObjectState::Downloading(staged) =
                std::mem::replace(&mut task.state, ObjectState::Verifying)
            else {
                unreachable!()
            };
            self.verify(id, *staged);
        }
        false
    }

    fn verify(&mut self, id: ObjectId, staged: StagedFile) {
        self.objects
            .tasks
            .get_mut(&id)
            .expect("object exists")
            .state = ObjectState::Verifying;
        self.remove_work(id);
        let share = Arc::clone(&self.share);
        #[cfg(target_os = "linux")]
        let batch = self.payloads.is_some()
            && self.objects.tasks[&id]
                .batches
                .iter()
                .any(|source| self.batches[source].files.len() >= MIN_DURABILITY_BATCH_FILES);
        #[cfg(not(target_os = "linux"))]
        let batch = false;
        let worker = self.verifying.spawn(async move {
            let pin = Arc::clone(&share.causal_object_gate).read_owned().await;
            tokio::task::spawn_blocking(move || {
                let _pin = pin;
                let result = staged.prepare(&share, batch);
                if matches!(&result, Ok(InstallOutcome::Installed) | Err(_)) {
                    share.causal_objects_dirty.store(true, Ordering::Release);
                }
                result
            })
            .await?
        });
        self.verification_ids.insert(worker.id(), id);
    }

    #[cfg(target_os = "linux")]
    async fn publish_ready(&mut self) -> bool {
        if self.pending.is_empty() {
            return false;
        }
        let ready = self.pending.len() >= MAX_PENDING_OBJECTS
            || self.batches.is_empty()
            || self.batches.values().any(|batch| {
                batch.source.is_some()
                    && batch.files.keys().all(|id| {
                        matches!(
                            self.objects.tasks[id].state,
                            ObjectState::Staged | ObjectState::Completed
                        )
                    })
            });
        if !ready {
            return false;
        }
        let share = &self.share;
        let pin = share.causal_object_gate.read().await;
        let pending = std::mem::take(&mut self.pending);
        let results = run_blocking(|| {
            publish_batch(
                share,
                &mut self.payloads,
                pending.iter().map(|(_, object)| object),
            )
        });
        drop(pin);
        for (index, (id, _)) in pending.into_iter().enumerate() {
            let result = match &results {
                Ok(results) => results[index]
                    .as_ref()
                    .map_err(|error| format!("{error:#}")),
                Err(error) => Err(format!("{error:#}")),
            };
            self.objects
                .tasks
                .get_mut(&id)
                .expect("object exists")
                .state = match result {
                Ok(()) => ObjectState::Completed,
                Err(message) => ObjectState::Failed(message.into()),
            };
        }
        true
    }

    fn verified(&mut self, id: ObjectId, result: Result<InstallOutcome>) {
        let task = self.objects.tasks.get_mut(&id).expect("object exists");
        let error = match result {
            Ok(InstallOutcome::Installed) => {
                task.state = ObjectState::Completed;
                return;
            }
            #[cfg(target_os = "linux")]
            Ok(InstallOutcome::Pending(partial)) => {
                task.state = ObjectState::Staged;
                self.pending.push((id, partial));
                return;
            }
            Err(error) => error,
        };
        let Some(mismatch) = error.downcast_ref::<PartialHashMismatch>() else {
            task.state = ObjectState::Failed(format!("{error:#}").into());
            return;
        };
        if task.reuse == Reuse::Seeded {
            task.reuse = Reuse::Disabled;
            task.contributors.clear();
            task.state = ObjectState::Queued;
            debug!(hash = %task.file.sha256, "delta verification failed; retrying without reuse");
            return;
        }
        let contributors = task.contributors.len();
        let bad = task.retry_corrupt(mismatch.to_string().into());
        if matches!(task.state, ObjectState::Failed(_)) {
            return;
        }
        if let Some(bad) = bad {
            for batch in self.batches.values_mut().filter(|batch| batch.peer == bad) {
                if let Some(source) = &mut batch.source {
                    source.failures += 1;
                    for &path in &source.paths {
                        self.transfers.penalize(path);
                    }
                }
            }
        }
        debug!(share_id = %self.share.share_id, hash = %task.file.sha256, contributors, "retrying failed object with a single source");
    }
}
