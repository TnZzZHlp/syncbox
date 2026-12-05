use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, ErrorKind},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use anyhow::{Context as _, Result, anyhow, ensure};
use iroh::Endpoint;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::warn;

use crate::network::{registry::ShareRegistry, state::ActiveShare};
use crate::{
    chunk_hashes::index_len,
    manifest::{LocalRoot, causal::State},
    types::FileStamp,
};

use super::content::copy_verified_indexed;

#[cfg(unix)]
use std::io::{Read as _, Seek as _};

const AUDIT_INTERVAL: Duration = Duration::from_hours(24);
const AUDIT_DELAY: Duration = Duration::from_secs(30);
const BATCH_INTERVAL: Duration = Duration::from_secs(1);
const BATCH_OBJECTS: usize = 256;
const BATCH_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Default)]
pub(in crate::network) struct ObjectChecks {
    status: Mutex<ObjectStatus>,
}

#[derive(Default)]
struct ObjectStatus {
    verified: BTreeMap<String, FileStamp>,
    damaged: BTreeSet<String>,
}

impl ObjectChecks {
    fn lock(&self) -> Result<MutexGuard<'_, ObjectStatus>> {
        self.status
            .lock()
            .map_err(|_| anyhow!("object check lock was poisoned"))
    }

    pub(in crate::network) fn needs_repair(&self, state: &State) -> Result<bool> {
        if self.lock()?.damaged.is_empty() {
            return Ok(false);
        }
        let files = state.files()?;
        let status = self.lock()?;
        let damaged = files.keys().any(|hash| status.damaged.contains(*hash));
        drop(status);
        Ok(damaged)
    }

    pub(super) fn unchecked<'a>(
        &self,
        files: BTreeMap<&'a str, u64>,
        touched: &BTreeSet<String>,
    ) -> Result<Vec<(&'a str, u64)>> {
        let status = self.lock()?;
        Ok(files
            .into_iter()
            .filter(|(hash, size)| {
                touched.contains(*hash)
                    || status
                        .verified
                        .get(*hash)
                        .is_none_or(|stamp| stamp.size != *size)
            })
            .collect())
    }

    pub(in crate::network) fn has(
        &self,
        share: &ActiveShare,
        hash: &str,
        size: u64,
    ) -> Result<bool> {
        self.check(share, hash, size, false)
    }

    pub(in crate::network) fn audit(
        &self,
        share: &ActiveShare,
        hash: &str,
        size: u64,
    ) -> Result<bool> {
        self.check(share, hash, size, true)
    }

    #[cfg(unix)]
    pub(in crate::network) fn verified_stamp(
        &self,
        hash: &str,
        size: u64,
        file: &File,
    ) -> Result<Option<FileStamp>> {
        let stamp = FileStamp::new(&file.metadata()?);
        let status = self.lock()?;
        let verified =
            stamp.filter(|stamp| stamp.size == size && status.verified.get(hash) == Some(stamp));
        drop(status);
        Ok(verified)
    }

    #[cfg(unix)]
    pub(super) fn matches_verified(
        &self,
        share: &ActiveShare,
        hash: &str,
        size: u64,
        input: &mut File,
    ) -> Result<Option<bool>> {
        if !self.lock()?.verified.contains_key(hash) {
            return Ok(None);
        }
        let root = share.paths.object_root(share.share_id);
        let Ok(mut source) = LocalRoot::open(&root).and_then(|root| root.open_file(hash)) else {
            return Ok(None);
        };
        let Some(stamp) = self.verified_stamp(hash, size, &source)? else {
            return Ok(None);
        };
        let equal = same_contents(input, &mut source, size)?;
        input.rewind()?;
        Ok((FileStamp::new(&source.metadata()?) == Some(stamp)).then_some(equal))
    }

    pub(in crate::network) fn chunk_index(
        &self,
        share: &ActiveShare,
        hash: &str,
        size: u64,
    ) -> Result<Vec<u8>> {
        index_len(size).context("object size is not indexable")?;
        crate::types::ShareId::parse(hash)?;
        if let Some(index) = share.paths.load_object_index(share.share_id, hash, size) {
            return Ok(index);
        }
        let source = LocalRoot::open(&share.paths.object_root(share.share_id))?.open_file(hash)?;
        let before = FileStamp::new(&source.metadata()?).context("invalid content object")?;
        ensure!(before.size == size, "invalid content object size");
        let index = copy_verified_indexed(&source, &mut io::sink(), size, hash)?
            .context("missing content chunk index")?;
        ensure!(
            FileStamp::new(&source.metadata()?) == Some(before),
            "content object changed while indexing"
        );
        #[cfg(unix)]
        self.record(hash, true, Some(before))?;
        #[cfg(not(unix))]
        let _ = self;
        share.paths.save_object_index(share.share_id, hash, &index);
        Ok(index)
    }

    fn check(&self, share: &ActiveShare, hash: &str, size: u64, force: bool) -> Result<bool> {
        let before = match stamp(share, hash) {
            Ok(before) => before,
            Err(error) => {
                self.record(hash, false, None)?;
                return Err(error);
            }
        };
        if !force
            && let Some(before) = before
            && before.size == size
            && self.lock()?.verified.get(hash) == Some(&before)
        {
            return Ok(true);
        }
        let result = share.paths.has_object(share.share_id, hash, size);
        let after = stamp(share, hash);
        let valid = result.as_ref().is_ok_and(|valid| *valid)
            && after.as_ref().is_ok_and(|after| *after == before);
        self.record(hash, valid, before)?;
        result?;
        after?;
        Ok(valid)
    }

    #[cfg(unix)]
    pub(in crate::network) fn record_promotion(
        &self,
        share: &ActiveShare,
        hash: &str,
        before: &FileStamp,
    ) -> Result<()> {
        if let Some(after) = stamp(share, hash)?
            && before.matches_after_rename(&after)
        {
            self.record(hash, true, Some(after))?;
        }
        Ok(())
    }

    #[cfg_attr(not(unix), allow(clippy::unused_self))]
    pub(in crate::network) fn write_verified<T>(
        &self,
        share: &ActiveShare,
        hash: &str,
        write: impl FnOnce(&mut File) -> Result<T>,
    ) -> Result<T> {
        #[cfg(unix)]
        {
            let (result, file, before) =
                share.paths.write_object(share.share_id, hash, |output| {
                    let result = write(output)?;
                    Ok((
                        result,
                        output.try_clone()?,
                        FileStamp::new(&output.metadata()?),
                    ))
                })?;
            let after = FileStamp::new(&file.metadata()?);
            if let Some((before, after)) = before.zip(after)
                && before.matches_after_rename(&after)
            {
                self.record(hash, true, Some(after))?;
            }
            Ok(result)
        }
        #[cfg(not(unix))]
        share.paths.write_object(share.share_id, hash, write)
    }

    fn record(&self, hash: &str, valid: bool, stamp: Option<FileStamp>) -> Result<()> {
        let mut status = self.lock()?;
        if valid && let Some(stamp) = stamp {
            status.verified.insert(hash.to_owned(), stamp);
        } else {
            status.verified.remove(hash);
        }
        if valid {
            status.damaged.remove(hash);
        } else {
            status.damaged.insert(hash.to_owned());
        }
        drop(status);
        Ok(())
    }

    pub(in crate::network) fn retain(&self, live: &BTreeMap<&str, u64>) -> Result<()> {
        let mut status = self.lock()?;
        status
            .verified
            .retain(|hash, _| live.contains_key(hash.as_str()));
        status
            .damaged
            .retain(|hash| live.contains_key(hash.as_str()));
        drop(status);
        Ok(())
    }
}

#[cfg(unix)]
fn same_contents(input: &mut File, source: &mut File, size: u64) -> io::Result<bool> {
    const BUFFER_SIZE: usize = crate::network::HASH_BUFFER_BYTES;
    let mut buffers = vec![0; 2 * BUFFER_SIZE];
    let (left, right) = buffers.split_at_mut(BUFFER_SIZE);
    let mut remaining = size;
    while remaining != 0 {
        let count =
            usize::try_from(remaining.min(BUFFER_SIZE as u64)).expect("bounded comparison size");
        match input
            .read_exact(&mut left[..count])
            .and_then(|()| source.read_exact(&mut right[..count]))
        {
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(false),
            result => result?,
        }
        if left[..count] != right[..count] {
            return Ok(false);
        }
        remaining -= count as u64;
    }
    Ok(input.read(&mut [0])? == 0)
}

fn stamp(share: &ActiveShare, hash: &str) -> Result<Option<FileStamp>> {
    match fs::symlink_metadata(share.paths.object_path(share.share_id, hash)?) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "invalid private content object {hash}");
            Ok(FileStamp::new(&metadata))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(in crate::network) async fn run_audits(endpoint: Endpoint, registry: ShareRegistry) {
    let mut cycles = tokio::time::interval_at(Instant::now() + AUDIT_DELAY, AUDIT_INTERVAL);
    cycles.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut batches = tokio::time::interval(BATCH_INTERVAL);
    batches.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            () = endpoint.closed() => return,
            _ = cycles.tick() => {}
        }
        for share in registry.values() {
            if endpoint.is_closed() {
                return;
            }
            if let Err(error) = audit_share(&endpoint, &share, &mut batches).await {
                warn!(share_id = %share.share_id, error = %format_args!("{error:#}"), "causal object audit failed");
            }
        }
    }
}

async fn audit_share(
    endpoint: &Endpoint,
    share: &Arc<ActiveShare>,
    batches: &mut tokio::time::Interval,
) -> Result<()> {
    let source = Arc::clone(share);
    let files = tokio::task::spawn_blocking(move || {
        let state = source.paths.load_causal(source.share_id)?.state;
        Ok::<_, anyhow::Error>(
            state
                .files()?
                .into_iter()
                .map(|(hash, size)| (hash.to_owned(), size))
                .collect::<Vec<_>>(),
        )
    })
    .await??;
    let mut files = files.into_iter().peekable();
    while files.peek().is_some() {
        tokio::select! {
            () = endpoint.closed() => return Ok(()),
            _ = batches.tick() => {}
        }
        let mut batch = Vec::new();
        let mut bytes = 0_u64;
        while let Some((_, size)) = files.peek() {
            let next = bytes.saturating_add(*size);
            if batch.len() == BATCH_OBJECTS || (!batch.is_empty() && next > BATCH_BYTES) {
                break;
            }
            bytes = next;
            batch.extend(files.next());
        }
        let pin = tokio::select! {
            () = endpoint.closed() => return Ok(()),
            pin = Arc::clone(&share.causal_object_gate).read_owned() => pin,
        };
        let source = Arc::clone(share);
        let endpoint = endpoint.clone();
        let damaged = tokio::task::spawn_blocking(move || {
            let _pin = pin;
            let mut damaged = 0;
            for (hash, size) in batch {
                if endpoint.is_closed() {
                    break;
                }
                damaged += usize::from(!source.causal_object_checks.audit(&source, &hash, size)?);
            }
            Ok::<_, anyhow::Error>(damaged)
        })
        .await??;
        if damaged > 0 {
            warn!(share_id = %share.share_id, damaged, "causal object audit found missing or corrupt content");
            share.retry_peers().await;
        }
    }
    Ok(())
}
