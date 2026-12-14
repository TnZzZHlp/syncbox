use std::{collections::BTreeSet, path::Path, time::Instant};

use notify::{
    EventKind,
    event::{ModifyKind, RenameMode},
};

use crate::manifest::relative_manifest_path;

use super::scheduling::{FULL_SCAN_INTERVAL, SCAN_QUIET_PERIOD, SYNC_INTERVAL};

pub(super) const MAX_DIRTY_PATHS: usize = 512;

#[derive(Default)]
pub(super) enum ScanScope {
    #[default]
    Full,
    Dirty(BTreeSet<String>),
}

#[derive(Default)]
pub(super) struct WatchScans {
    pending: Option<ScanScope>,
    deadline: Option<Instant>,
    retry_at: Option<Instant>,
    last_scan: Option<Instant>,
    last_full: Option<Instant>,
}

impl WatchScans {
    pub(super) const fn has_baseline(&self) -> bool {
        self.last_full.is_some()
    }

    pub(super) const fn deadline(&self) -> Option<Instant> {
        if self.retry_at.is_some() {
            self.retry_at
        } else {
            self.deadline
        }
    }

    pub(super) fn request_full_scan(&mut self, now: Instant) {
        self.pending = Some(ScanScope::Full);
        self.deadline = Some(now);
        self.retry_at = None;
    }

    pub(super) fn record(
        &mut self,
        root: &Path,
        event: &notify::Result<notify::Event>,
        now: Instant,
    ) -> bool {
        if event
            .as_ref()
            .is_ok_and(|event| !event.paths.is_empty() && !scan_event_is_relevant(event))
        {
            return false;
        }
        if matches!(self.pending, Some(ScanScope::Full))
            && self.deadline.is_some_and(|deadline| deadline <= now)
        {
            return true;
        }
        self.deadline = Some(now + SCAN_QUIET_PERIOD);
        let scope = self
            .pending
            .get_or_insert_with(|| ScanScope::Dirty(BTreeSet::new()));
        if let ScanScope::Dirty(paths) = scope {
            let usable = event.as_ref().is_ok_and(|event| {
                let ambiguous_rename = match event.kind {
                    EventKind::Modify(ModifyKind::Name(RenameMode::Any | RenameMode::Other)) => {
                        true
                    }
                    EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => event.paths.len() != 2,
                    _ => false,
                };
                !event.need_rescan()
                    && !event.paths.is_empty()
                    && event.paths.iter().all(|path| {
                        let path = if ambiguous_rename && path != root {
                            path.parent().unwrap_or(path)
                        } else {
                            path
                        };
                        relative_manifest_path(root, path).is_ok_and(|relative| {
                            paths.insert(relative);
                            paths.len() <= MAX_DIRTY_PATHS
                        })
                    })
            });
            if !usable {
                *scope = ScanScope::Full;
            }
        }
        true
    }

    fn periodic_due(&self, now: Instant, watching: bool) -> bool {
        let due = |last: Instant, interval| now.saturating_duration_since(last) >= interval;
        match self.last_scan {
            None => true,
            Some(last) if !watching => due(last, SYNC_INTERVAL),
            Some(last) => self.last_full.map_or_else(
                || due(last, SYNC_INTERVAL),
                |full| due(full, FULL_SCAN_INTERVAL),
            ),
        }
    }

    pub(super) fn due(&self, now: Instant, watching: bool) -> bool {
        if let Some(retry) = self.retry_at {
            return now >= retry;
        }
        self.periodic_due(now, watching) || self.deadline.is_some_and(|deadline| now >= deadline)
    }

    pub(super) fn take(&mut self, now: Instant, watching: bool) -> Option<ScanScope> {
        if !self.due(now, watching) {
            return None;
        }
        self.deadline = None;
        self.retry_at = None;
        let pending = self.pending.take().unwrap_or_default();
        Some(
            if !watching || self.last_full.is_none() || self.periodic_due(now, watching) {
                ScanScope::Full
            } else {
                pending
            },
        )
    }

    pub(super) const fn completed(&mut self, now: Instant, full: bool) {
        self.last_scan = Some(now);
        if full {
            self.last_full = Some(now);
        }
    }

    pub(super) fn retry(&mut self, now: Instant) {
        self.pending = Some(ScanScope::Full);
        self.retry_at = self.deadline.or(Some(now + SYNC_INTERVAL));
    }
}

pub(super) fn scan_event_is_relevant(event: &notify::Event) -> bool {
    use notify::event::{AccessKind, AccessMode, MetadataKind};

    event.need_rescan()
        || !matches!(
            event.kind,
            EventKind::Access(
                AccessKind::Open(_) | AccessKind::Read | AccessKind::Close(AccessMode::Read)
            ) | EventKind::Modify(ModifyKind::Metadata(MetadataKind::AccessTime))
        )
}
