use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::FileExt as _,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
};

use anyhow::{Result, anyhow};

use crate::network::causal::copy_verified_indexed;

const MIN_BYTES: u64 = 32 * 1024 * 1024;
const MAX_WORKERS: usize = 2;
static WORKERS: AtomicUsize = AtomicUsize::new(0);

struct Slot;

impl Slot {
    fn reserve() -> Option<Self> {
        if WORKERS.fetch_add(1, Ordering::Relaxed) < MAX_WORKERS {
            Some(Self)
        } else {
            WORKERS.fetch_sub(1, Ordering::Relaxed);
            None
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        WORKERS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Progress {
    prefix: Mutex<Option<u64>>,
    advanced: Condvar,
}

pub(super) struct Verification {
    progress: Arc<Progress>,
    worker: Option<JoinHandle<Result<Option<Vec<u8>>>>>,
}

impl Verification {
    pub(super) fn start(file: &File, size: u64, hash: &str) -> Option<Self> {
        if size < MIN_BYTES || thread::available_parallelism().is_ok_and(|n| n.get() < 2) {
            return None;
        }
        let slot = Slot::reserve()?;
        let progress = Arc::new(Progress {
            prefix: Mutex::new(Some(0)),
            advanced: Condvar::new(),
        });
        let reader = PrefixReader {
            file: file.try_clone().ok()?,
            offset: 0,
            size,
            progress: Arc::clone(&progress),
        };
        let hash = hash.to_owned();
        let worker = thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                copy_verified_indexed(reader, &mut io::sink(), size, &hash)
            })
            .ok()?;
        Some(Self {
            progress,
            worker: Some(worker),
        })
    }

    pub(super) fn advance(&self, prefix: u64) {
        *self.progress.prefix.lock().expect("prefix lock poisoned") = Some(prefix);
        self.progress.advanced.notify_one();
    }

    pub(super) fn finish(mut self) -> Result<Option<Vec<u8>>> {
        self.worker
            .take()
            .expect("verification worker exists")
            .join()
            .map_err(|_| anyhow!("staging verification worker panicked"))?
    }
}

impl Drop for Verification {
    fn drop(&mut self) {
        *self.progress.prefix.lock().expect("prefix lock poisoned") = None;
        self.progress.advanced.notify_one();
    }
}

struct PrefixReader {
    file: File,
    offset: u64,
    size: u64,
    progress: Arc<Progress>,
}

impl Read for PrefixReader {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.size || data.is_empty() {
            return Ok(0);
        }
        let progress = &self.progress;
        let prefix = progress
            .advanced
            .wait_while(
                progress.prefix.lock().expect("prefix lock poisoned"),
                |prefix| *prefix == Some(self.offset),
            )
            .expect("prefix lock poisoned");
        let Some(end) = *prefix else {
            return Err(io::Error::other("staged verification canceled"));
        };
        drop(prefix);
        let count = usize::try_from((end - self.offset).min(data.len() as u64))
            .expect("bounded by buffer size");
        let count = self.file.read_at(&mut data[..count], self.offset)?;
        self.offset += count as u64;
        Ok(count)
    }
}
