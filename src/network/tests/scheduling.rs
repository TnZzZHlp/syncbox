use super::*;
use crate::network::watch_scans::{MAX_DIRTY_PATHS, ScanScope, WatchScans};
use notify::{
    Event, EventKind,
    event::{Flag, ModifyKind, RenameMode},
};

#[test]
fn deferred_paths_back_off_without_delaying_other_events() {
    let mut scans = WatchScans::default();
    let mut now = Instant::now();
    let root = Path::new("share");
    let skipped = || [("locked".to_owned(), "busy".to_owned())].into();
    scans.completed(now, true);
    scans.update_deferred(now, &ScanScope::Full, skipped());
    for seconds in [5, 15, 30, 60, 60] {
        let retry = now + Duration::from_secs(seconds);
        assert_eq!(scans.deadline(), Some(retry));
        let event = Ok(Event::new(EventKind::Any).add_path(root.join("other")));
        assert!(scans.record(root, &event, now));
        let early = scans.deadline().unwrap();
        assert!(early < retry);
        let scope = scans.take(early, true).unwrap();
        assert!(
            matches!(&scope,ScanScope::Dirty(paths) if paths.contains("other") && paths.len()==1)
        );
        assert!(
            scans
                .update_deferred(early, &scope, std::collections::BTreeMap::new())
                .is_some()
        );
        let scope = scans.take(retry, true).unwrap();
        assert!(
            matches!(&scope,ScanScope::Dirty(paths) if paths.contains("locked") && paths.len()==1)
        );
        scans.update_deferred(retry, &scope, skipped());
        now = retry;
    }
    let retry = scans.deadline().unwrap();
    let scope = scans.take(retry, true).unwrap();
    assert!(
        scans
            .update_deferred(retry, &scope, std::collections::BTreeMap::new())
            .is_none()
    );
    assert!(scans.deadline().is_none());
    scans.update_deferred(retry, &scope, skipped());
    assert_eq!(scans.deadline(), Some(retry + Duration::from_secs(5)));
}

#[test]
fn ignore_changes_force_full_scans_but_office_locks_do_not_wake_scans() {
    let root = Path::new("share");
    let mut scans = WatchScans::default();
    let now = Instant::now();
    scans.completed(now, true);
    let event = |name: &str| Ok(Event::new(EventKind::Any).add_path(root.join(name)));
    assert!(!scans.record(root, &event("~$book.xlsx"), now));
    assert!(scans.deadline().is_none());
    assert!(scans.record(root, &event(".syncboxignore"), now));
    assert!(matches!(
        scans.take(scans.deadline().unwrap(), true),
        Some(ScanScope::Full)
    ));
}

#[test]
fn requested_full_scan_bypasses_a_recent_watched_scan() {
    let mut scans = WatchScans::default();
    let now = Instant::now();
    scans.completed(now, true);
    assert!(!scans.due(now, true));
    scans.request_full_scan(now);
    assert!(scans.due(now, true));
    assert!(matches!(scans.take(now, true), Some(ScanScope::Full)));
}

#[test]
fn scans_follow_events_without_postponing_the_full_scan() {
    let mut scans = WatchScans::default();
    let now = Instant::now();
    assert!(matches!(scans.take(now, true), Some(ScanScope::Full)));
    scans.completed(now, true);
    let root = Path::new("share");
    let event = Ok(
        Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
            .add_path(root.join("from"))
            .add_path(root.join("to")),
    );
    let event_time = now + FULL_SCAN_INTERVAL / 2;
    assert!(scans.record(root, &event, event_time));
    assert!(scans.take(event_time, true).is_none());
    let deadline = scans.deadline().unwrap();
    let Some(ScanScope::Dirty(paths)) = scans.take(deadline, true) else {
        panic!("expected a targeted scan")
    };
    assert_eq!(paths, ["from".to_owned(), "to".to_owned()].into());
    scans.completed(deadline, false);
    let full = now + FULL_SCAN_INTERVAL;
    assert!(scans.record(root, &event, full));
    assert!(matches!(scans.take(full, true), Some(ScanScope::Full)));
}

#[test]
fn inactive_watcher_uses_five_second_full_scans() {
    let mut scans = WatchScans::default();
    let now = Instant::now();
    scans.completed(now, true);
    assert!(scans.take(now + Duration::from_secs(4), false).is_none());
    assert!(matches!(
        scans.take(now + SYNC_INTERVAL, false),
        Some(ScanScope::Full)
    ));
}

#[test]
fn unreliable_or_unbounded_event_paths_require_a_full_scan() {
    let root = Path::new("share");
    let now = Instant::now();
    let unknown = Event::new(EventKind::Any);
    for event in [
        Ok(unknown.clone().add_path(root.to_owned())),
        Ok(unknown
            .clone()
            .add_path(root.join("path"))
            .set_flag(Flag::Rescan)),
        Ok(unknown),
        Err(notify::Error::generic("watch failed")),
    ] {
        let mut scans = WatchScans::default();
        scans.completed(now, true);
        assert!(scans.record(root, &event, now));
        assert!(matches!(
            scans.take(scans.deadline().unwrap(), true),
            Some(ScanScope::Full)
        ));
    }
    let mut scans = WatchScans::default();
    scans.completed(now, true);
    for index in 0..=MAX_DIRTY_PATHS {
        let event = Ok(Event::new(EventKind::Any).add_path(root.join(index.to_string())));
        assert!(scans.record(root, &event, now));
    }
    assert!(matches!(
        scans.take(scans.deadline().unwrap(), true),
        Some(ScanScope::Full)
    ));
}

#[test]
fn idle_peer_schedule_preserves_change_and_pending_work_latency() {
    let now = Instant::now();
    let mut schedule = PeerSchedule::default();
    assert!(schedule.due(now, 0));
    schedule.after_attempt(
        now,
        0,
        Some(&SyncOutcome {
            connected: true,
            ..SyncOutcome::default()
        }),
    );
    assert!(!schedule.due(now + Duration::from_secs(29), 0));
    assert!(schedule.due(now + IDLE_PEER_INTERVAL, 0));
    assert!(schedule.due(now, 1));

    schedule.after_attempt(
        now,
        1,
        Some(&SyncOutcome {
            connected: true,
            pending_downloads: 1,
            ..SyncOutcome::default()
        }),
    );
    assert!(!schedule.due(now + Duration::from_secs(4), 1));
    assert!(schedule.due(now + SYNC_INTERVAL, 1));
    schedule.after_attempt(
        now,
        1,
        Some(&SyncOutcome {
            connected: true,
            pending_downloads: 1,
            ..SyncOutcome::default()
        }),
    );
    assert!(schedule.due(now + SYNC_INTERVAL, 1));
}

#[test]
fn offline_peer_schedule_backs_off_but_recovers_after_a_change() {
    let now = Instant::now();
    let mut schedule = PeerSchedule::default();
    for expected in [5, 10, 20, 30, 30] {
        schedule.after_attempt(now, 0, None);
        assert!(!schedule.due(now + Duration::from_secs(expected - 1), 0));
        assert!(schedule.due(now + Duration::from_secs(expected + 1), 0));
    }
    assert!(schedule.due(now, 1));
    schedule.after_attempt(
        now,
        1,
        Some(&SyncOutcome {
            connected: true,
            ..SyncOutcome::default()
        }),
    );
    schedule.after_attempt(now, 1, None);
    assert!(schedule.due(now + SYNC_INTERVAL + Duration::from_secs(1), 1));
}

#[test]
fn offline_peer_retries_preserve_an_idle_peers_success() {
    let now = Instant::now();
    let online = SecretKey::from_bytes(&[63; 32]).public();
    let offline = SecretKey::from_bytes(&[64; 32]).public();
    let mut schedules = HashMap::new();
    schedules
        .entry(online)
        .or_insert_with(PeerSchedule::default)
        .after_attempt(
            now,
            0,
            Some(&SyncOutcome {
                connected: true,
                ..SyncOutcome::default()
            }),
        );
    schedules
        .entry(offline)
        .or_insert_with(PeerSchedule::default)
        .after_attempt(now, 0, None);
    let mut candidates = vec![online, offline];
    select_due_peers(
        &mut candidates,
        &schedules,
        now + Duration::from_secs(6),
        0,
        MAX_CONCURRENT_PEERS,
        |_| (false, 0),
    );
    assert_eq!(candidates, vec![offline]);
    schedules
        .get_mut(&offline)
        .unwrap()
        .after_attempt(now + Duration::from_secs(6), 0, None);
    assert_eq!(summarize_peer_outcomes(&schedules).connected_peers, 1);
}

#[test]
fn peer_selection_reaches_nodes_beyond_the_first_sixteen() {
    let peers: Vec<_> = (1..=20)
        .map(|seed| SecretKey::from_bytes(&[seed; 32]).public())
        .collect();
    let now = Instant::now();
    let mut schedules = HashMap::new();
    let mut first = peers.clone();
    select_due_peers(
        &mut first,
        &schedules,
        now,
        0,
        MAX_CONCURRENT_PEERS,
        |peer| (true, u64::from(*peer == peers[2])),
    );
    assert_eq!(first.len(), 16);
    assert_eq!(first[0], peers[2]);
    for peer in first {
        let mut schedule = PeerSchedule::default();
        schedule.after_attempt(now, 0, None);
        schedules.insert(peer, schedule);
    }
    let mut next = peers.clone();
    select_due_peers(
        &mut next,
        &schedules,
        now + Duration::from_secs(31),
        0,
        MAX_CONCURRENT_PEERS,
        |peer| (true, u64::from(*peer == peers[2])),
    );
    assert_eq!(&next[..4], &peers[16..]);
}

#[test]
fn peer_selection_preserves_priority_and_stable_ties_at_the_limit() {
    let peers: Vec<_> = (110..118)
        .map(|seed| SecretKey::from_bytes(&[seed; 32]).public())
        .collect();
    let now = Instant::now();
    let mut schedules = HashMap::new();
    for (index, &peer) in peers.iter().enumerate() {
        if index == 6 {
            continue;
        }
        let next_at = match index {
            3 => None,
            4 => Some(now + Duration::from_secs(1)),
            7 => Some(now.checked_sub(Duration::from_secs(3)).unwrap()),
            1 => Some(now.checked_sub(Duration::from_secs(1)).unwrap()),
            _ => Some(now.checked_sub(Duration::from_secs(2)).unwrap()),
        };
        let mut schedule = PeerSchedule::default();
        schedule.next_at = next_at;
        schedule.last_attempted_generation = 1;
        schedules.insert(peer, schedule);
    }
    let mut selected = peers.clone();
    select_due_peers(&mut selected, &schedules, now, 1, 4, |peer| {
        (*peer == peers[6], u64::from(*peer == peers[0]))
    });
    assert_eq!(selected, [peers[6], peers[0], peers[3], peers[7]]);
}

#[test]
fn initial_sync_status_distinguishes_pending_work() {
    assert_eq!(
        initial_sync_status(&SyncOutcome {
            connected: true,
            ..SyncOutcome::default()
        }),
        InitialSyncStatus::Complete
    );
    assert_eq!(
        initial_sync_status(&SyncOutcome {
            connected: true,
            pending_downloads: 1,
            ..SyncOutcome::default()
        }),
        InitialSyncStatus::Pending
    );
    assert_eq!(
        initial_sync_status(&SyncOutcome {
            connected: true,
            unsupported_items: 1,
            ..SyncOutcome::default()
        }),
        InitialSyncStatus::Pending
    );
    assert_eq!(
        initial_sync_status(&SyncOutcome {
            connected: false,
            pending_downloads: 1,
            ..SyncOutcome::default()
        }),
        InitialSyncStatus::Offline
    );
}

#[tokio::test]
async fn recovery_during_an_attempt_is_not_lost_when_that_attempt_finishes() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let peer = SecretKey::from_bytes(&[67; 32]).public();
    let share = active_share(&root, Manifest::empty(ShareId([68; 32]), 0), peer);
    share.record_peer_attempt(peer, 0, 0, None).await;
    assert!(!share.peer_schedule.lock().await[&peer].due(Instant::now(), 0));
    share.retry_peers().await;
    share.record_peer_attempt(peer, 0, 0, None).await;
    assert!(share.peer_schedule.lock().await[&peer].due(Instant::now(), 0));
}
