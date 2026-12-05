use std::fs;

use tempfile::TempDir;

use super::*;
use crate::types::RuntimeState;

#[test]
fn unchanged_updates_leave_refreshing_to_the_heartbeat() {
    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share_id = ShareId::random();
    let mut cache = RuntimeStatusCache::default();
    cache
        .update(&paths, share_id, 10, StatusUpdate::State, |_, _| {})
        .unwrap();
    cache
        .update(&paths, share_id, 11, StatusUpdate::State, |_, _| {})
        .unwrap();
    assert_eq!(
        paths
            .load_runtime_status(share_id)
            .unwrap()
            .unwrap()
            .heartbeat_at_ms,
        10
    );
    cache
        .update(&paths, share_id, 12, StatusUpdate::Heartbeat, |_, _| {})
        .unwrap();
    assert_eq!(
        paths
            .load_runtime_status(share_id)
            .unwrap()
            .unwrap()
            .heartbeat_at_ms,
        12
    );
}

#[test]
fn quiet_scans_report_their_timestamp_on_the_next_heartbeat() {
    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share_id = ShareId::random();
    let mut cache = RuntimeStatusCache::default();
    for now in [10, 15] {
        cache
            .update(
                &paths,
                share_id,
                now,
                StatusUpdate::QuietScan,
                |status, now| {
                    status.last_scan_at_ms = Some(now);
                },
            )
            .unwrap();
    }
    cache
        .update(&paths, share_id, 16, StatusUpdate::State, |_, _| {})
        .unwrap();
    assert_eq!(
        paths
            .load_runtime_status(share_id)
            .unwrap()
            .unwrap()
            .last_scan_at_ms,
        Some(10)
    );
    cache
        .update(&paths, share_id, 40, StatusUpdate::Heartbeat, |_, _| {})
        .unwrap();
    assert_eq!(
        paths
            .load_runtime_status(share_id)
            .unwrap()
            .unwrap()
            .last_scan_at_ms,
        Some(15)
    );
}

#[cfg(unix)]
#[test]
fn runtime_status_atomically_replaces_the_private_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share_id = ShareId::random();
    let before = RuntimeStatus::stopped(10);
    paths.save_runtime_status(share_id, &before).unwrap();
    let path = paths.share_runtime_status(share_id);
    let previous_descriptor = fs::File::open(&path).unwrap();
    let after = RuntimeStatus::stopped(40);
    paths.save_runtime_status(share_id, &after).unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(serde_json::from_reader::<_, RuntimeStatus>(previous_descriptor).unwrap() == before);
    assert!(paths.load_runtime_status(share_id).unwrap() == Some(after));
}

#[test]
fn state_changes_are_persisted_without_waiting_for_a_heartbeat() {
    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share_id = ShareId::random();
    let mut cache = RuntimeStatusCache::default();
    cache
        .update(&paths, share_id, 10, StatusUpdate::State, |_, _| {})
        .unwrap();
    cache
        .update(&paths, share_id, 11, StatusUpdate::State, |status, _| {
            status.state = RuntimeState::Running;
        })
        .unwrap();
    let persisted = paths.load_runtime_status(share_id).unwrap().unwrap();
    assert_eq!(persisted.state, RuntimeState::Running);
    assert_eq!(persisted.heartbeat_at_ms, 11);
}

#[test]
fn failed_status_writes_invalidate_the_cache() {
    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share_id = ShareId::random();
    let mut cache = RuntimeStatusCache::default();
    cache
        .update(&paths, share_id, 10, StatusUpdate::State, |_, _| {})
        .unwrap();
    let path = paths.share_runtime_status(share_id);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        cache
            .update(&paths, share_id, 11, StatusUpdate::State, |status, _| {
                status.state = RuntimeState::Running;
            })
            .is_err()
    );
    fs::remove_dir(&path).unwrap();
    let mut restored = RuntimeStatus::stopped(12);
    restored.pending_updates = 7;
    paths.save_runtime_status(share_id, &restored).unwrap();
    cache
        .update(&paths, share_id, 13, StatusUpdate::Heartbeat, |_, _| {})
        .unwrap();
    let persisted = paths.load_runtime_status(share_id).unwrap().unwrap();
    assert_eq!(persisted.pending_updates, 7);
    assert_eq!(persisted.state, RuntimeState::Stopped);
}
