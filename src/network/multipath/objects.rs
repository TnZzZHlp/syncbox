use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    sync::Arc,
    time::Instant,
};

use anyhow::{Result, ensure};
use iroh::EndpointId;

use crate::{
    network::{
        batch::{MAX_TRANSFER_FILES, TransferBatch},
        scheduling::IDLE_PEER_INTERVAL,
        state::ActiveShare,
        transfer::{partial_path, partial_size},
        wire::TransferFile,
    },
    types::MAX_KNOWN_PEERS,
};

use super::{
    scheduler::{ObjectId, SourceId},
    staging::StagedFile,
};

pub(in crate::network) const REQUEST_BYTES: usize = 64 * 1024;
pub(in crate::network) type Inventory = VecDeque<(String, u64)>;

#[derive(Default)]
pub(super) struct Objects {
    pub(super) tasks: HashMap<ObjectId, ObjectTask>,
    by_hash: HashMap<String, ObjectId>,
    next_id: ObjectId,
}

pub(super) struct ObjectTask {
    pub(super) file: TransferFile,
    pub(super) batches: HashSet<SourceId>,
    pub(super) contributors: HashSet<EndpointId>,
    pub(super) mode: DownloadMode,
    pub(super) reuse: Reuse,
    pub(super) state: ObjectState,
}

pub(super) enum ObjectState {
    Queued,
    Downloading(Box<StagedFile>),
    Verifying,
    #[cfg(target_os = "linux")]
    Staged,
    Completed,
    Failed(Arc<str>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Reuse {
    Eligible,
    Seeded,
    Disabled,
}

pub(super) enum DownloadMode {
    MultiSource,
    SingleSourceFallback(Fallback),
}

#[derive(Clone)]
pub(super) struct Fallback {
    pub(super) pinned: Option<EndpointId>,
    excluded: VecDeque<EndpointId>,
    pub(super) error: Arc<str>,
    updated: Instant,
}

impl Fallback {
    pub(super) fn after_mismatch(
        previous: &DownloadMode,
        bad: Option<EndpointId>,
        error: Arc<str>,
    ) -> Self {
        let mut excluded = match previous {
            DownloadMode::MultiSource => VecDeque::new(),
            DownloadMode::SingleSourceFallback(previous) => previous.excluded.clone(),
        };
        if let Some(bad) = bad
            && !excluded.contains(&bad)
        {
            if excluded.len() == MAX_KNOWN_PEERS {
                excluded.pop_front();
            }
            excluded.push_back(bad);
        }
        Self {
            pinned: None,
            excluded,
            error,
            updated: Instant::now(),
        }
    }
}

#[derive(Default)]
pub(super) struct Recovery(HashMap<String, Fallback>);

impl Recovery {
    fn get(&self, hash: &str) -> Option<&Fallback> {
        self.0
            .get(hash)
            .filter(|fallback| fallback.updated.elapsed() < IDLE_PEER_INTERVAL)
    }

    pub(super) fn remember(&mut self, hash: String, fallback: Fallback) {
        self.0
            .retain(|_, fallback| fallback.updated.elapsed() < IDLE_PEER_INTERVAL);
        if self.0.len() >= MAX_TRANSFER_FILES
            && let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, fallback)| fallback.updated)
                .map(|(hash, _)| hash.clone())
        {
            self.0.remove(&oldest);
        }
        self.0.insert(hash, fallback);
    }

    pub(super) fn forget(&mut self, hash: &str) {
        self.0.remove(hash);
    }
}

impl ObjectTask {
    pub(super) const fn fallback(&self) -> Option<&Fallback> {
        match &self.mode {
            DownloadMode::MultiSource => None,
            DownloadMode::SingleSourceFallback(fallback) => Some(fallback),
        }
    }

    pub(super) fn excluded(&self, peer: EndpointId) -> bool {
        self.fallback()
            .is_some_and(|fallback| fallback.excluded.contains(&peer))
    }

    pub(super) fn retry_corrupt(&mut self, message: Arc<str>) -> Option<EndpointId> {
        let count = self.contributors.len();
        if count == 0 || self.file.offset != 0 && self.fallback().is_none() && count == 1 {
            self.state = ObjectState::Failed(message);
            return None;
        }
        let bad = (count == 1).then(|| *self.contributors.iter().next().expect("one contributor"));
        self.mode =
            DownloadMode::SingleSourceFallback(Fallback::after_mismatch(&self.mode, bad, message));
        self.file.offset = 0;
        self.state = ObjectState::Queued;
        self.contributors.clear();
        bad
    }

    pub(super) fn reset_pin(&mut self, share: &Arc<ActiveShare>, peer: EndpointId) -> Result<()> {
        let DownloadMode::SingleSourceFallback(fallback) = &mut self.mode else {
            return Ok(());
        };
        if fallback.pinned == Some(peer) {
            return Ok(());
        }
        if let ObjectState::Downloading(staged) =
            std::mem::replace(&mut self.state, ObjectState::Queued)
        {
            staged.discard()?;
        } else if self.file.offset != 0 {
            fs::remove_file(partial_path(share, &self.file.path, &self.file.sha256))?;
        }
        self.file.offset = 0;
        self.contributors.clear();
        fallback.pinned = Some(peer);
        Ok(())
    }
}

impl Objects {
    pub(super) fn remove(&mut self, object: ObjectId, recovery: &mut Recovery) {
        let task = self.tasks.remove(&object).expect("object exists");
        self.by_hash.remove(&task.file.sha256);
        let ObjectTask {
            file, mode, state, ..
        } = task;
        if matches!(state, ObjectState::Completed) {
            recovery.forget(&file.sha256);
        } else if let DownloadMode::SingleSourceFallback(fallback) = mode {
            recovery.remember(file.sha256, fallback);
        }
    }

    pub(super) fn plan(
        &mut self,
        share: &Arc<ActiveShare>,
        recovery: &Recovery,
        peer: EndpointId,
        inventory: &mut Inventory,
    ) -> Result<Vec<(ObjectId, TransferFile)>> {
        let mut request = Vec::new();
        let mut bytes = b"[]".len();
        let mut batch = TransferBatch::default();
        while let Some((hash, size)) = inventory.front() {
            let known = self.by_hash.get(hash).map(|&id| (id, &self.tasks[&id]));
            let recovery = recovery.get(hash);
            let (file, id) = if let Some((id, task)) = known {
                ensure!(
                    task.file.size == *size,
                    "peers disagree on the size of content object {hash}"
                );
                if matches!(task.state, ObjectState::Completed) || task.excluded(peer) {
                    inventory.pop_front();
                    continue;
                }
                (task.file.clone(), Some(id))
            } else {
                if share.causal_object_checks.has(share, hash, *size)?
                    || recovery.is_some_and(|fallback| fallback.excluded.contains(&peer))
                {
                    inventory.pop_front();
                    continue;
                }
                let mut offset = partial_size(share, hash, hash, *size)?;
                if offset != 0 && recovery.is_some_and(|fallback| fallback.pinned != Some(peer)) {
                    fs::remove_file(partial_path(share, hash, hash))?;
                    offset = 0;
                }
                (
                    TransferFile {
                        path: hash.clone(),
                        sha256: hash.clone(),
                        size: *size,
                        offset,
                    },
                    None,
                )
            };
            let next_bytes =
                bytes + usize::from(!request.is_empty()) + serde_json::to_vec(&file)?.len();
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
            let id = id.unwrap_or_else(|| {
                let id = self.next_id;
                self.next_id += 1;
                self.by_hash.insert(hash.clone(), id);
                self.tasks.insert(
                    id,
                    ObjectTask {
                        file: file.clone(),
                        batches: HashSet::new(),
                        contributors: HashSet::new(),
                        mode: recovery.cloned().map_or(
                            DownloadMode::MultiSource,
                            DownloadMode::SingleSourceFallback,
                        ),
                        state: ObjectState::Queued,
                        reuse: Reuse::Eligible,
                    },
                );
                id
            });
            request.push((id, file));
            inventory.pop_front();
            bytes = next_bytes;
        }
        Ok(request)
    }
}
