use anyhow::Result;

use crate::{
    storage::DataPaths,
    types::{RuntimeStatus, ShareId},
};

#[derive(Clone, Copy)]
pub enum StatusUpdate {
    State,
    QuietScan,
    Heartbeat,
}

#[derive(Default)]
pub struct RuntimeStatusCache {
    persisted: Option<RuntimeStatus>,
    deferred_scan_at_ms: Option<u64>,
}

impl RuntimeStatusCache {
    pub fn update<F>(
        &mut self,
        paths: &DataPaths,
        share_id: ShareId,
        now_ms: u64,
        kind: StatusUpdate,
        update: F,
    ) -> Result<()>
    where
        F: FnOnce(&mut RuntimeStatus, u64),
    {
        let cached = self.persisted.is_some();
        let previous = match self.persisted.take() {
            Some(status) => status,
            None => paths
                .load_runtime_status(share_id)?
                .unwrap_or_else(|| RuntimeStatus::stopped(now_ms)),
        };
        let mut status = previous.clone();
        if status.process_id != std::process::id() {
            status.process_id = std::process::id();
            status.started_at_ms = now_ms;
        }
        update(&mut status, now_ms);
        let scan_at = status.last_scan_at_ms;
        let quiet_scan = matches!(kind, StatusUpdate::QuietScan);
        if quiet_scan && cached && previous.last_scan_at_ms.is_some() {
            status.last_scan_at_ms = previous.last_scan_at_ms;
        }
        if !matches!(kind, StatusUpdate::Heartbeat) && status == previous {
            if quiet_scan {
                self.deferred_scan_at_ms = scan_at;
            }
            self.persisted = Some(previous);
            return Ok(());
        }
        status.last_scan_at_ms = if quiet_scan || scan_at != previous.last_scan_at_ms {
            scan_at
        } else {
            self.deferred_scan_at_ms.or(scan_at)
        };
        status.heartbeat_at_ms = now_ms;
        paths.save_runtime_status(share_id, &status)?;
        self.deferred_scan_at_ms = None;
        self.persisted = Some(status);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
