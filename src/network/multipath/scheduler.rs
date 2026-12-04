use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use super::super::wire::TransferFile;

pub(super) const MULTIPATH_CHUNK_BYTES: u32 = 256 * 1024;
const MAX_PREEMPT_ATTEMPTS: usize = 2;
const MAX_WINDOW: u32 = 6;
const FAILURE_LIMIT: u32 = 3;
const ALPHA: f64 = 0.35;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct ChunkKey {
    pub(super) file_index: usize,
    pub(super) offset: u64,
    pub(super) length: u32,
}

impl ChunkKey {
    pub(super) fn at(file_index: usize, file: &TransferFile, offset: u64) -> Option<Self> {
        if !(file.offset..file.size).contains(&offset)
            || !(offset - file.offset).is_multiple_of(u64::from(MULTIPATH_CHUNK_BYTES))
        {
            return None;
        }
        let length = u32::try_from((file.size - offset).min(u64::from(MULTIPATH_CHUNK_BYTES)))
            .expect("chunk length is bounded");
        Some(Self {
            file_index,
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
    pub(super) path: usize,
    pub(super) id: u64,
    pub(super) started: Instant,
}

struct InFlight {
    attempts: Vec<Assignment>,
    tried: u32,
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

    pub(super) const fn failures(&self) -> u32 {
        self.failures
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
        self.window = (2..MAX_WINDOW)
            .find(|&window| estimated_bdp <= f64::from((window - 1) * MULTIPATH_CHUNK_BYTES))
            .unwrap_or(MAX_WINDOW);
    }
}

pub(super) struct ChunkScheduler<'a> {
    files: &'a [TransferFile],
    next_file: usize,
    next_offset: u64,
    retry: VecDeque<ChunkKey>,
    active: HashMap<ChunkKey, InFlight>,
    pub(super) paths: Vec<PathStats>,
    next_attempt: u64,
    pub(super) hedges: u64,
}

impl<'a> ChunkScheduler<'a> {
    pub(super) fn new(files: &'a [TransferFile], path_count: usize) -> Self {
        debug_assert!(path_count <= u32::BITS as usize);
        let mut scheduler = Self {
            files,
            next_file: 0,
            next_offset: files.first().map_or(0, |file| file.offset),
            retry: VecDeque::new(),
            active: HashMap::new(),
            paths: (0..path_count).map(|_| PathStats::default()).collect(),
            next_attempt: 0,
            hedges: 0,
        };
        scheduler.skip_finished_files();
        scheduler
    }

    fn skip_finished_files(&mut self) {
        while self
            .files
            .get(self.next_file)
            .is_some_and(|file| self.next_offset == file.size)
        {
            self.next_file += 1;
            self.next_offset = self.files.get(self.next_file).map_or(0, |file| file.offset);
        }
    }

    fn pending(&mut self) -> Option<ChunkKey> {
        if let Some(key) = self.retry.pop_front() {
            return Some(key);
        }
        let key = ChunkKey::at(
            self.next_file,
            self.files.get(self.next_file)?,
            self.next_offset,
        )?;
        self.next_offset = key.end();
        self.skip_finished_files();
        Some(key)
    }

    pub(super) fn done(&self) -> bool {
        self.next_file == self.files.len() && self.retry.is_empty() && self.active.is_empty()
    }

    pub(super) fn next_assignment(&mut self, path: usize, now: Instant) -> Option<Assignment> {
        if self.paths[path].spare() == 0 {
            return None;
        }
        let bit = 1_u32 << path;
        let key = if let Some(key) = self.pending() {
            key
        } else {
            let key = self.hedge(path, bit, now)?;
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
            tried: 0,
        });
        active.tried |= bit;
        active.attempts.push(assignment);
        self.paths[path].in_flight += 1;
        Some(assignment)
    }

    fn hedge(&self, path: usize, bit: u32, now: Instant) -> Option<ChunkKey> {
        let fast = &self.paths[path];
        let fast_bps = fast.bps?;
        self.active
            .iter()
            .filter_map(|(&key, active)| {
                if active.tried & bit != 0 || active.attempts.len() >= MAX_PREEMPT_ATTEMPTS {
                    return None;
                }
                let fast_eta = fast.eta(key.length)?;
                let mut eligible = false;
                let mut remaining = f64::INFINITY;
                for attempt in &active.attempts {
                    let incumbent = &self.paths[attempt.path];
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
            self.paths[attempt.path].in_flight -= 1;
        }
        canceled.retain(|attempt| attempt.id != assignment.id);
        let stats = &mut self.paths[assignment.path];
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
        let stats = &mut self.paths[assignment.path];
        stats.in_flight -= 1;
        stats.failures += 1;
        stats.window = 1;
        if active.attempts.is_empty() {
            self.active.remove(&assignment.key);
            self.retry.push_front(assignment.key);
        }
    }
}
