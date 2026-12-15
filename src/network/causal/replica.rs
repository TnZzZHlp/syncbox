use std::{
    collections::BTreeSet,
    fs::File,
    sync::{Arc, atomic::Ordering},
};

use anyhow::{Result, anyhow, ensure};

use crate::{
    manifest::{
        LocalRoot, Manifest,
        causal::{LocalPaths, Resolution, State, Value, with_wire_spellings},
        current_time_ms,
        scan::{ScanOutput, UnstableFile, restore, transient},
        scan_dirty_paths_using, scan_live_manifest_using,
    },
    storage::{CausalStore, Installation},
    types::ShareId,
};

use crate::network::{
    state::{ActiveShare, record_scan},
    watch_scans::ScanScope,
};

use super::{
    access::restore_parent_modes,
    content::{DeferredObjects, capture_scanned, copy_verified_indexed},
    materialize::{
        arm_type_removals, changed_paths, flush_before_rebase, install, snapshot, type_change_gap,
        values_match,
    },
    read_causal_tree,
};

#[derive(Debug, thiserror::Error)]
#[error("causal state needs {0} missing or corrupt content objects")]
pub(super) struct MissingObjects(pub usize);

fn require_objects(
    share: &ActiveShare,
    state: &State,
    touched: Option<&BTreeSet<String>>,
) -> Result<()> {
    let missing = missing_objects(share, state, touched)?;
    ensure!(missing == 0, MissingObjects(missing));
    Ok(())
}

fn missing_objects(
    share: &ActiveShare,
    state: &State,
    touched: Option<&BTreeSet<String>>,
) -> Result<usize> {
    let files = state.files()?;
    let check = |count, (hash, size)| {
        Ok(count + usize::from(!share.causal_object_checks.has(share, hash, size)?))
    };
    if let Some(touched) = touched {
        share
            .causal_object_checks
            .unchecked(files, touched)?
            .into_iter()
            .try_fold(0, check)
    } else {
        files.into_iter().try_fold(0, check)
    }
}

pub(super) fn recover(share: &Arc<ActiveShare>, store: &mut CausalStore) -> Result<()> {
    if store.installing.is_some() {
        restore_parent_modes(share, &share.local_root()?)?;
        require_objects(share, &store.state, None)?;
    }
    recover_verified(share, store, None, None)
}

fn recover_verified(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    projected: Option<Manifest>,
    scanned: Option<Manifest>,
) -> Result<()> {
    if let Some(mut pending) = store.installing.clone() {
        let mut target =
            projected.unwrap_or_else(|| store.state.project(share.local_endpoint_id).manifest);
        let actual = match scanned {
            Some(actual) => actual,
            None => snapshot(share, &pending, &target)?,
        };
        let reconciled = reconcile(share, store, &pending, &target, &actual)?;
        if reconciled {
            flush_before_rebase(share, &pending.before, &target)?;
            pending.reconciled_through = store.state.counter(store.writer);
            pending.type_removals.clear();
            target = store.state.project(share.local_endpoint_id).manifest;
            target.validate(share.share_id)?;
            pending.before = with_wire_spellings(actual.clone(), &[&target, &pending.before])?;
            require_objects(share, &store.state, None)?;
            share.paths.flush_objects(share.share_id)?;
        }
        let armed = arm_type_removals(&mut pending, &target, &actual)?;
        if reconciled || armed {
            store.installing = Some(pending.clone());
            share
                .paths
                .save_replica(share.share_id, store, None, None, true)?;
        }
        install(share, &pending, &target, &actual)?;
        complete_installation(share, store, &target, true)?;
    }
    let mut config = share.config()?;
    if store.ready && !config.initial_sync_complete {
        config.initial_sync_complete = true;
        share.paths.save_config(&config)?;
        share.replace_config(config)?;
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("file changes arrived during scan; waiting for a quiet directory")]
pub(in crate::network) struct BusyDirectory;

#[derive(Default)]
pub(in crate::network) struct ScanOutcome {
    pub changes: usize,
    pub unchanged_files: Option<usize>,
    pub full_scan: bool,
    protected: BTreeSet<String>,
}

pub(super) fn scan(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    scope: &ScanScope,
) -> Result<ScanOutcome> {
    scan_with_snapshot(share, store, false, scope).map(|(outcome, _)| outcome)
}

fn scan_with_snapshot(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    compare_previous: bool,
    scope: &ScanScope,
) -> Result<(ScanOutcome, Option<Manifest>)> {
    #[cfg(not(unix))]
    let _ = compare_previous;
    let recovered = store.installing.is_some() || store.migration_pending;
    recover(share, store)?;
    if !store.ready {
        return Ok((ScanOutcome::default(), None));
    }
    let started = std::time::Instant::now();
    let root = share.local_root()?;
    let projection = store.state.project(share.local_endpoint_id);
    let projected_paths = LocalPaths::new(&projection.manifest)?;
    let mut deferred = DeferredObjects::default();
    let (mut output, full_scan) = {
        let mut hashes = super::scan_hashes(share)?;
        let mut buffer = vec![0; crate::network::HASH_BUFFER_BYTES];
        let mut hash = |path: &str,
                        input: &mut File,
                        size,
                        deferred: Option<&mut DeferredObjects>| {
            let previous = projected_paths
                .find(path)
                .and_then(|path| projection.manifest.entries.get(path))
                .filter(|entry| entry.size == size)
                .map(|entry| entry.sha256.as_str());
            #[cfg(unix)]
            if compare_previous
                && size > buffer.len() as u64
                && let Some(hash) = previous
                && share
                    .causal_object_checks
                    .matches_verified(share, hash, size, input)?
                    == Some(true)
            {
                return Ok(hash.to_owned());
            }
            capture_scanned(share, input, size, previous, &mut buffer, deferred).map_err(|error| {
                if error.is::<super::content::ContentMismatch>() {
                    UnstableFile.into()
                } else {
                    error
                }
            })
        };
        let now = current_time_ms();
        let dirty_scan = match scope {
            ScanScope::Dirty(paths) if !recovered => {
                match scan_dirty_paths_using(
                    &root,
                    &projection.manifest,
                    &share.local_endpoint_id,
                    now,
                    paths,
                    &mut hashes,
                    |path, input, size| hash(path, input, size, Some(&mut deferred)),
                ) {
                    Ok(actual) => Some(actual),
                    Err(error) => {
                        deferred = DeferredObjects::default();
                        tracing::debug!(error = %format_args!("{error:#}"), "targeted scan needs a full scan");
                        None
                    }
                }
            }
            _ => None,
        };
        match dirty_scan {
            Some(actual) => (actual, false),
            None => (
                scan_live_manifest_using(
                    &root,
                    &projection.manifest,
                    &share.local_endpoint_id,
                    now,
                    &mut hashes,
                    |path, input, size| hash(path, input, size, None),
                )?,
                true,
            ),
        }
    };
    tracing::debug!(elapsed = ?started.elapsed(), compare_previous, full_scan, "causal directory scanned");
    capture_changes(
        share,
        &root,
        &projection.manifest,
        &mut output,
        &mut deferred,
    )?;
    let ScanOutput {
        manifest: actual,
        skipped,
        protected,
    } = output;
    let actual_paths = LocalPaths::new(&actual)?;
    let mut touched = (!full_scan).then(BTreeSet::new);
    let mut changes = 0;
    for (path, dot) in &projection.visible {
        if actual_paths.find(path).is_none() {
            store.state.change(store.writer, path, Some(*dot), None)?;
            changes += 1;
        }
    }
    for path in actual.paths() {
        let before = projected_paths.value(path);
        let value = Value::at(&actual, path);
        if values_match(value.as_ref(), before.as_ref()) {
            continue;
        }
        if let (Some(touched), Some(Value::File { sha256, .. })) = (&mut touched, &value) {
            touched.insert(sha256.clone());
        }
        let wire_path = projected_paths.wire_path(path);
        store.state.change(
            store.writer,
            &wire_path,
            projection.visible.get(wire_path.as_ref()).copied(),
            value,
        )?;
        changes += 1;
    }
    let snapshot = if changes > 0 {
        ensure!(
            share
                .watch_scans
                .lock()
                .expect("watch scans lock poisoned")
                .event_deadline()
                .is_none_or(|deadline| deadline <= started),
            BusyDirectory
        );
        share.causal_objects_dirty.store(true, Ordering::Release);
        commit(share, store, actual, None, None, touched.as_ref())?;
        None
    } else {
        if full_scan {
            require_objects(share, &store.state, None)?;
        }
        #[cfg(any(unix, windows))]
        super::persist_scan_hashes(share)?;
        Some(actual)
    };
    let warning = share
        .watch_scans
        .lock()
        .expect("watch scans lock poisoned")
        .update_deferred(
            std::time::Instant::now(),
            if full_scan { &ScanScope::Full } else { scope },
            skipped,
        );
    record_scan(share, changes, warning)?;
    Ok((
        ScanOutcome {
            changes,
            unchanged_files: (changes == 0).then_some(projection.manifest.entries.len()),
            full_scan,
            protected,
        },
        snapshot,
    ))
}

pub(super) fn bootstrap_migration(share: &Arc<ActiveShare>) -> Result<()> {
    let mut store = share.paths.load_causal(share.share_id)?;
    if !store.migration_pending {
        return Ok(());
    }
    let root = share.local_root()?;
    let actual = read_causal_tree(
        share,
        &root,
        &Manifest::empty(share.share_id, current_time_ms()),
    )?
    .manifest;
    let observed = store.state.clone();
    for path in actual.paths() {
        let value = Value::at(&actual, path);
        store.state.change(store.writer, path, None, value)?;
    }
    store.ready = true;
    store.migration_pending = false;
    commit(share, &mut store, actual, Some(observed), None, None)?;
    Ok(())
}

pub(super) fn check_writer(store: &CausalStore, remote: &State) -> Result<()> {
    ensure!(
        remote.counter(store.writer) <= store.state.counter(store.writer),
        "local causal state is older than a peer's copy; rejoin with a new local replica"
    );
    Ok(())
}

pub(super) fn merge(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    remote: &State,
) -> Result<bool> {
    if missing_objects(share, &store.state, None)? != 0 {
        return merge_without_obsolete_objects(share, store, remote);
    }
    if store.ready && store.installing.is_none() && store.state.merge(remote)? == store.state {
        return Ok(false);
    }
    let (outcome, snapshot) = scan_with_snapshot(share, store, true, &ScanScope::Full)?;
    let merged = store.state.merge(remote)?;
    if store.ready && merged == store.state {
        return Ok(false);
    }
    let before = store.state.project(share.local_endpoint_id).manifest;
    if !outcome.protected.is_empty() {
        super::materialize::check_protected(
            &before,
            &merged.project(share.local_endpoint_id).manifest,
            &outcome.protected,
        )?;
    }
    let observed = std::mem::replace(&mut store.state, merged);
    store.ready = true;
    store.migration_pending = false;
    commit(share, store, before, Some(observed), snapshot, None)?;
    Ok(true)
}

fn merge_without_obsolete_objects(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    remote: &State,
) -> Result<bool> {
    let root = share.local_root()?;
    restore_parent_modes(share, &root)?;
    let former_target = store.state.project(share.local_endpoint_id).manifest;
    let mut pending = store.installing.clone().unwrap_or_else(|| Installation {
        id: ShareId::random(),
        before: former_target.clone(),
        observed: store.state.clone(),
        reconciled_through: 0,
        type_removals: BTreeSet::new(),
    });
    let actual = snapshot(share, &pending, &former_target)?;
    if reconcile(share, store, &pending, &former_target, &actual)? {
        pending.reconciled_through = store.state.counter(store.writer);
    }
    let merged = store.state.merge(remote)?;
    require_objects(share, &merged, None)?;
    share.paths.flush_objects(share.share_id)?;
    let target = merged.project(share.local_endpoint_id).manifest;
    target.validate(share.share_id)?;
    flush_before_rebase(share, &pending.before, &former_target)?;
    pending.before = with_wire_spellings(actual, &[&target, &pending.before])?;
    pending.type_removals.clear();
    store.state = merged;
    store.installing = Some(pending);
    store.ready = true;
    store.migration_pending = false;
    share
        .paths
        .save_replica(share.share_id, store, None, None, true)?;
    recover_verified(share, store, Some(target), None)?;
    Ok(true)
}

pub(in crate::network) fn resolve(
    share: &Arc<ActiveShare>,
    path: &str,
    how: Resolution,
) -> Result<()> {
    let mut store = share.paths.load_causal(share.share_id)?;
    scan(share, &mut store, &ScanScope::Full)?;
    let projection = store.state.project(share.local_endpoint_id);
    ensure!(
        store
            .state
            .conflicts(&projection)
            .any(|(entry, _, _)| entry == path),
        "no conflict for this path"
    );
    let keep =
        match how {
            Resolution::Visible => Some(*projection.visible.get(path).ok_or_else(|| {
                anyhow!("path has no visible version; choose --keep or --delete")
            })?),
            Resolution::Keep(dot) => Some(dot),
            Resolution::Delete => None,
        };
    let observed = store.state.clone();
    store.state.resolve(store.writer, path, keep)?;
    commit(
        share,
        &mut store,
        projection.manifest,
        Some(observed),
        None,
        None,
    )
}

fn commit(
    share: &Arc<ActiveShare>,
    store: &mut CausalStore,
    before: Manifest,
    observed: Option<State>,
    scanned: Option<Manifest>,
    touched: Option<&BTreeSet<String>>,
) -> Result<()> {
    let target = store.state.project(share.local_endpoint_id).manifest;
    target.validate(share.share_id)?;
    require_objects(share, &store.state, touched)?;
    share.paths.flush_objects(share.share_id)?;
    let before = with_wire_spellings(before, &[&target])?;
    if changed_paths(&before, &target)?.is_empty() {
        complete_installation(share, store, &target, observed.is_some())?;
        return recover_verified(share, store, None, None);
    }
    store.installing = Some(Installation {
        id: ShareId::random(),
        before,
        observed: observed.unwrap_or_else(|| store.state.clone()),
        reconciled_through: 0,
        type_removals: BTreeSet::new(),
    });
    share
        .paths
        .save_replica(share.share_id, store, None, None, true)?;
    recover_verified(share, store, Some(target), scanned)
}

fn complete_installation(
    share: &ActiveShare,
    store: &mut CausalStore,
    target: &Manifest,
    durable: bool,
) -> Result<()> {
    store.installing = None;
    let durable = durable || !share.config()?.initial_sync_complete;
    let mut hashes = super::scan_hashes(share)?;
    if durable {
        hashes.retain_projection(target);
    }
    share.paths.save_replica(
        share.share_id,
        store,
        Some(target),
        Some(&mut hashes),
        durable,
    )?;
    drop(hashes);
    share.manifest_generation.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn reconcile(
    share: &ActiveShare,
    store: &mut CausalStore,
    pending: &Installation,
    target: &Manifest,
    actual: &Manifest,
) -> Result<bool> {
    let observed = pending.observed.project(share.local_endpoint_id);
    let observed_paths = LocalPaths::new(&observed.manifest)?;
    let before_paths = LocalPaths::new(&pending.before)?;
    let target_paths = LocalPaths::new(target)?;
    let actual_paths = LocalPaths::new(actual)?;
    let paths: BTreeSet<_> =
        target_paths
            .paths()
            .chain(
                before_paths
                    .paths()
                    .filter(|path| target_paths.find(path).is_none()),
            )
            .chain(actual_paths.paths().filter(|path| {
                target_paths.find(path).is_none() && before_paths.find(path).is_none()
            }))
            .collect();
    let mut changed = false;
    for path in paths {
        let value = actual_paths.value(path);
        let before = before_paths.value(path);
        let wanted = target_paths.value(path);
        if values_match(value.as_ref(), before.as_ref())
            || values_match(value.as_ref(), wanted.as_ref())
            || type_change_gap(
                pending,
                path,
                value.as_ref(),
                before.as_ref(),
                wanted.as_ref(),
            )
        {
            continue;
        }
        let disk_path = actual_paths.find(path).unwrap_or(path);
        if let Some(value) = value {
            let wire_path = observed_paths.reconciled_wire_path(disk_path, &target_paths, &value);
            let old = store
                .state
                .reconciled_version_at(
                    &wire_path,
                    store.writer,
                    pending.observed.counter(store.writer),
                    pending.reconciled_through,
                )
                .or_else(|| observed.visible.get(wire_path.as_ref()).copied());
            store
                .state
                .change(store.writer, &wire_path, old, Some(value))?;
        } else {
            let wire_path = observed_paths.wire_path(disk_path);
            store.state.delete_observed(
                store.writer,
                &wire_path,
                &pending.observed,
                pending.reconciled_through,
            )?;
        }
        changed = true;
    }
    if changed {
        share.causal_objects_dirty.store(true, Ordering::Release);
    }
    Ok(changed)
}

pub(super) fn capture_changes(
    share: &ActiveShare,
    root: &std::path::Path,
    baseline: &Manifest,
    output: &mut ScanOutput,
    deferred: &mut DeferredObjects,
) -> Result<()> {
    let previous = LocalPaths::new(baseline)?;
    let mut failed = Vec::new();
    let mut source = None;
    for (path, entry) in &output.manifest.entries {
        if previous
            .find(path)
            .and_then(|name| baseline.entries.get(name))
            .is_some_and(|old| old.sha256 == entry.sha256 && old.size == entry.size)
        {
            continue;
        }
        let value = Value::at(&output.manifest, path);
        if deferred.publish(share, value.as_ref())?
            || share
                .causal_object_checks
                .has(share, &entry.sha256, entry.size)?
        {
            continue;
        }
        let source = match &source {
            Some(root) => root,
            None => source.insert(LocalRoot::open(root)?),
        };
        if let Err(error) = capture_object(share, source, path, &entry.sha256, entry.size) {
            if !transient(&error) && !error.is::<super::content::ContentMismatch>() {
                return Err(error);
            }
            tracing::warn!(path, error = %format_args!("{error:#}"), "deferring local capture");
            output.skipped.insert(path.clone(), format!("{error:#}"));
            failed.push(path.clone());
        }
    }
    for path in failed {
        restore(&mut output.manifest, baseline, &path);
        output.protected.insert(path);
    }
    Ok(())
}

fn capture_object(
    share: &ActiveShare,
    source: &LocalRoot,
    path: &str,
    sha256: &str,
    size: u64,
) -> Result<()> {
    let input = source.open_file(path)?;
    let index = share
        .causal_object_checks
        .write_verified(share, sha256, |output| {
            copy_verified_indexed(input, output, size, sha256)
        })?;
    if let Some(index) = index {
        share
            .paths
            .save_object_index(share.share_id, sha256, &index);
    }
    Ok(())
}
