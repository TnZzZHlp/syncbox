use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};

use crate::chunk_hashes::CHUNK_BYTES as MULTIPATH_CHUNK_BYTES;

use super::super::wire::TransferFile;

pub(super) type PathId = usize;
pub(super) type ObjectId = usize;
pub(super) type SourceId = usize;

const MAX_PREEMPT_ATTEMPTS: usize = 2;
const MIN_WINDOW: u32 = 4;
const MAX_WINDOW: u32 = 8;
const FAILURE_LIMIT: u32 = 3;
const ALPHA: f64 = 0.35;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct ChunkKey {
    pub(super) object: ObjectId,
    pub(super) offset: u64,
    pub(super) length: u32,
}

impl ChunkKey {
    pub(super) fn at(object: usize, file: &TransferFile, offset: u64) -> Option<Self> {
        if !(file.offset..file.size).contains(&offset)
            || !(offset - file.offset).is_multiple_of(u64::from(MULTIPATH_CHUNK_BYTES))
        {
            return None;
        }
        let length = u32::try_from((file.size - offset).min(u64::from(MULTIPATH_CHUNK_BYTES)))
            .expect("chunk length is bounded");
        Some(Self {
            object,
            offset,
            length,
        })
    }

    pub(super) fn end(self) -> u64 {
        self.offset + u64::from(self.length)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Assignment {
    pub(super) key: ChunkKey,
    pub(super) path: PathId,
    pub(super) id: u64,
    pub(super) started: Instant,
}

struct InFlight {
    attempts: Vec<Assignment>,
    tried: HashSet<PathId>,
}

pub(super) struct PathStats {
    bps: Option<f64>,
    rtt: Option<f64>,
    in_flight: u32,
    window: u32,
    failures: u32,
    pub(super) completed: u64,
}

impl Default for PathStats {
    fn default() -> Self {
        Self {
            bps: None,
            rtt: None,
            in_flight: 0,
            window: 1,
            failures: 0,
            completed: 0,
        }
    }
}

impl PathStats {
    pub(super) const fn disabled(&self) -> bool {
        self.failures >= FAILURE_LIMIT
    }

    fn eta(&self, length: u32) -> Option<f64> {
        self.bps
            .map(|bps| self.rtt.unwrap_or_default() + f64::from(length) / bps)
    }

    pub(super) const fn bytes_per_second(&self) -> Option<f64> {
        self.bps
    }

    pub(super) const fn spare(&self) -> usize {
        if self.disabled() {
            0
        } else {
            self.window.saturating_sub(self.in_flight) as usize
        }
    }

    pub(super) const fn penalize(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.window = 1;
    }

    pub(super) fn priority(&self, other: &Self) -> std::cmp::Ordering {
        self.failures
            .cmp(&other.failures)
            .then_with(|| match (self.bps, other.bps) {
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(left), Some(right)) => right.total_cmp(&left),
                (None, None) => std::cmp::Ordering::Equal,
            })
    }

    fn sample(&mut self, length: u32, elapsed: Duration, rtt: Duration) {
        if !self.disabled() {
            self.failures = 0;
        }
        let elapsed = elapsed.as_secs_f64();
        let rtt = rtt.as_secs_f64();
        let per_stream = f64::from(length) / (elapsed - rtt).max(elapsed * 0.5).max(0.000_001);
        let smooth = |prior: Option<f64>, sample| {
            prior.map_or(sample, |prior| (1.0 - ALPHA).mul_add(prior, ALPHA * sample))
        };
        let bps = smooth(self.bps, per_stream);
        let rtt = smooth(self.rtt, rtt);
        self.bps = Some(bps);
        self.rtt = Some(rtt);
        let estimated_bdp = bps * rtt;
        self.window = (MIN_WINDOW..MAX_WINDOW)
            .find(|&window| estimated_bdp <= f64::from((window - 1) * MULTIPATH_CHUNK_BYTES))
            .unwrap_or(MAX_WINDOW);
    }
}

struct ObjectWork {
    file: TransferFile,
    next_offset: u64,
    missing: Option<std::vec::IntoIter<u64>>,
    sources: HashSet<SourceId>,
    peer_count: usize,
}

#[derive(Default)]
pub(super) struct ChunkScheduler {
    objects: BTreeMap<ObjectId, ObjectWork>,
    retry: VecDeque<ChunkKey>,
    active: HashMap<ChunkKey, InFlight>,
    paths: HashMap<PathId, (SourceId, PathStats)>,
    next_attempt: u64,
    pub(super) hedges: u64,
}

impl ChunkScheduler {
    pub(super) fn add_path(&mut self, path: PathId, source: SourceId) {
        self.paths.insert(path, (source, PathStats::default()));
    }

    pub(super) fn source(&self, path: PathId) -> SourceId {
        self.paths[&path].0
    }

    pub(super) fn stats(&self, path: PathId) -> &PathStats {
        &self.paths[&path].1
    }

    pub(super) fn penalize(&mut self, path: PathId) {
        self.paths.get_mut(&path).expect("path exists").1.penalize();
    }

    pub(super) fn start_object(
        &mut self,
        object: ObjectId,
        file: TransferFile,
        missing: Option<Vec<u64>>,
    ) {
        let mut missing = missing.map(Vec::into_iter);
        let next_offset = missing
            .as_mut()
            .map_or(file.offset, |offsets| offsets.next().unwrap_or(file.size));
        self.objects.insert(
            object,
            ObjectWork {
                next_offset,
                missing,
                file,
                sources: HashSet::new(),
                peer_count: 0,
            },
        );
    }

    pub(super) fn set_sources(
        &mut self,
        object: ObjectId,
        sources: HashSet<SourceId>,
        peer_count: usize,
    ) {
        let work = self.objects.get_mut(&object).expect("object is active");
        work.sources = sources;
        work.peer_count = peer_count;
    }

    pub(super) fn remove_object(&mut self, object: ObjectId) -> Vec<Assignment> {
        if self.objects.remove(&object).is_none() {
            return Vec::new();
        }
        self.retry.retain(|key| key.object != object);
        let mut canceled = Vec::new();
        self.active.retain(|key, active| {
            if key.object == object {
                canceled.append(&mut active.attempts);
                false
            } else {
                true
            }
        });
        for attempt in &canceled {
            self.paths
                .get_mut(&attempt.path)
                .expect("path exists")
                .1
                .in_flight -= 1;
        }
        canceled
    }

    pub(super) fn remove_path(&mut self, path: PathId) -> Vec<Assignment> {
        let mut canceled = Vec::new();
        self.active.retain(|key, active| {
            active.attempts.retain(|attempt| {
                if attempt.path == path {
                    canceled.push(*attempt);
                    false
                } else {
                    true
                }
            });
            if active.attempts.is_empty() {
                self.retry.push_front(*key);
                false
            } else {
                active.tried.remove(&path);
                true
            }
        });
        self.paths.remove(&path);
        canceled
    }

    pub(super) fn ready_paths(&self) -> Vec<PathId> {
        let mut ready: Vec<_> = self
            .paths
            .keys()
            .copied()
            .filter(|&id| self.stats(id).spare() > 0)
            .collect();
        ready.sort_unstable_by(|&a, &b| self.stats(a).priority(self.stats(b)).then(a.cmp(&b)));
        ready
    }

    fn pending(&mut self, source: SourceId) -> Option<ChunkKey> {
        if let Some(index) = self
            .retry
            .iter()
            .position(|key| self.objects[&key.object].sources.contains(&source))
        {
            return self.retry.remove(index);
        }
        let (&object, work) = self
            .objects
            .iter_mut()
            .filter(|(_, work)| work.next_offset < work.file.size && work.sources.contains(&source))
            .min_by_key(|(_, work)| (work.peer_count, work.next_offset == work.file.offset))?;
        let key = ChunkKey::at(object, &work.file, work.next_offset).expect("valid object offset");
        work.next_offset = work.missing.as_mut().map_or_else(
            || key.end(),
            |offsets| offsets.next().unwrap_or(work.file.size),
        );
        Some(key)
    }

    #[cfg(test)]
    pub(super) fn done(&self) -> bool {
        self.objects
            .values()
            .all(|work| work.next_offset == work.file.size)
            && self.retry.is_empty()
            && self.active.is_empty()
    }

    pub(super) fn next_assignment(&mut self, path: PathId, now: Instant) -> Option<Assignment> {
        let (source, stats) = &self.paths[&path];
        if stats.spare() == 0 {
            return None;
        }
        let key = if let Some(key) = self.pending(*source) {
            key
        } else {
            let key = self.hedge(path, now)?;
            self.hedges += 1;
            key
        };
        self.next_attempt += 1;
        let assignment = Assignment {
            key,
            path,
            id: self.next_attempt,
            started: now,
        };
        let active = self.active.entry(key).or_insert_with(|| InFlight {
            attempts: Vec::with_capacity(MAX_PREEMPT_ATTEMPTS),
            tried: HashSet::new(),
        });
        active.tried.insert(path);
        active.attempts.push(assignment);
        self.paths.get_mut(&path).expect("path exists").1.in_flight += 1;
        Some(assignment)
    }

    fn hedge(&self, path: PathId, now: Instant) -> Option<ChunkKey> {
        let (source, fast) = &self.paths[&path];
        let fast_bps = fast.bps?;
        self.active
            .iter()
            .filter_map(|(&key, active)| {
                if !self.objects[&key.object].sources.contains(source)
                    || active.tried.contains(&path)
                    || active.attempts.len() >= MAX_PREEMPT_ATTEMPTS
                {
                    return None;
                }
                let fast_eta = fast.eta(key.length)?;
                let mut eligible = false;
                let mut remaining = f64::INFINITY;
                for attempt in &active.attempts {
                    let incumbent = self.stats(attempt.path);
                    let elapsed = now.duration_since(attempt.started).as_secs_f64();
                    let expected = incumbent.eta(key.length);
                    let stalled = elapsed > expected.unwrap_or(fast_eta) * 1.5;
                    eligible |= stalled || incumbent.bps.is_some_and(|bps| fast_bps > bps);
                    if !stalled {
                        let eta =
                            expected.map_or(fast_eta, |expected| (expected - elapsed).max(0.0));
                        remaining = remaining.min(eta);
                    }
                }
                (eligible && fast_eta < remaining * 0.85).then_some((key, remaining - fast_eta))
            })
            .max_by(|left, right| left.1.total_cmp(&right.1))
            .map(|(key, _)| key)
    }

    pub(super) fn mark_completed(
        &mut self,
        assignment: Assignment,
        elapsed: Duration,
        rtt: Duration,
    ) -> Option<Vec<Assignment>> {
        let active = self.active.get(&assignment.key)?;
        if !active
            .attempts
            .iter()
            .any(|attempt| attempt.id == assignment.id)
        {
            return None;
        }
        let mut canceled = self.active.remove(&assignment.key)?.attempts;
        for attempt in &canceled {
            self.paths
                .get_mut(&attempt.path)
                .expect("path exists")
                .1
                .in_flight -= 1;
        }
        canceled.retain(|attempt| attempt.id != assignment.id);
        let stats = &mut self.paths.get_mut(&assignment.path).expect("path exists").1;
        stats.sample(assignment.key.length, elapsed, rtt);
        stats.completed += 1;
        Some(canceled)
    }

    pub(super) fn mark_failed(&mut self, assignment: Assignment) {
        let Some(active) = self.active.get_mut(&assignment.key) else {
            return;
        };
        let Some(index) = active
            .attempts
            .iter()
            .position(|attempt| attempt.id == assignment.id)
        else {
            return;
        };
        active.attempts.swap_remove(index);
        let stats = &mut self.paths.get_mut(&assignment.path).expect("path exists").1;
        stats.in_flight -= 1;
        stats.penalize();
        if active.attempts.is_empty() {
            self.active.remove(&assignment.key);
            self.retry.push_front(assignment.key);
        }
    }
}
