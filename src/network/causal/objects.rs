use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::ErrorKind,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use anyhow::{Result, anyhow, ensure};
use iroh::Endpoint;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::warn;

use crate::network::{registry::ShareRegistry, state::ActiveShare};
use crate::{manifest::causal::State, types::FileStamp};

const AUDIT_INTERVAL: Duration = Duration::from_hours(6);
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
