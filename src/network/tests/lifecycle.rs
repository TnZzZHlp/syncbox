use super::*;
use crate::network::watch_scans::scan_event_is_relevant;

#[tokio::test(flavor = "current_thread")]
async fn run_blocking_falls_back_without_panicking() {
    assert_eq!(run_blocking(|| 42), 42);
}

#[tokio::test]
async fn scan_errors_degrade_status_until_recovery() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        SecretKey::generate().public(),
    );
    let app = crate::app::App::with_paths(share.paths.clone());
    app.device_id().unwrap();
    let _lock = share.paths.acquire_share_lock(id).unwrap();
    let status = || app.status(Some(&id.to_string())).unwrap().shares.remove(0);
    fs::write(root.join(".syncboxignore"), vec![b'x'; 65537]).unwrap();
    assert!(scan_active_share(&share).await.is_err());
    let report = status();
    assert_eq!(report.runtime, "degraded");
    assert_eq!(report.health, "error");
    assert!(report.last_error.unwrap().contains("64 KiB"));
    record_scan(&share, 1, Some("skipped 1 locked file".to_owned())).unwrap();
    assert_eq!(
        status().last_error.as_deref(),
        Some("skipped 1 locked file")
    );
    assert_eq!(status().pending_updates, 1);
    record_scan_error(&share, &format!("{}é", "abc".repeat(1365))).unwrap();
    assert_eq!(status().last_error.unwrap().len(), 4095);
    fs::remove_file(root.join(".syncboxignore")).unwrap();
    share
        .watch_scans
        .lock()
        .unwrap()
        .request_full_scan(Instant::now());
    assert!(scan_active_share(&share).await.unwrap());
    assert!(status().last_error.is_none());
}

#[cfg(windows)]
#[tokio::test]
async fn sharing_violation_preserves_tracked_file_and_syncs_sibling() {
    use crate::network::causal;
    use std::os::windows::fs::OpenOptionsExt as _;
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        SecretKey::generate().public(),
    );
    let path = root.join("locked");
    fs::write(&path, "before").unwrap();
    causal::scan_locked(&share).unwrap();
    fs::write(&path, "after").unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    fs::write(root.join("sibling"), "new").unwrap();
    assert!(scan_active_share(&share).await.unwrap());
    let manifest = share.paths.load_manifest(id).unwrap();
    assert_eq!(manifest.entries["locked"].size, 6);
    assert!(manifest.entries.contains_key("sibling"));
    assert!(
        share
            .paths
            .load_runtime_status(id)
            .unwrap()
            .unwrap()
            .scan_error
            .unwrap()
            .contains("locked")
    );
    drop(lock);
    causal::scan_locked(&share).unwrap();
    assert_eq!(
        share.paths.load_manifest(id).unwrap().entries["locked"].size,
        5
    );
    assert!(
        share
            .paths
            .load_runtime_status(id)
            .unwrap()
            .unwrap()
            .scan_error
            .is_none()
    );
}

#[test]
fn read_events_do_not_rescan_but_write_events_and_overflow_do() {
    use notify::{
        Event, EventKind,
        event::{AccessKind, AccessMode, Flag},
    };

    let read = Event::new(EventKind::Access(AccessKind::Open(AccessMode::Read)));
    assert!(!scan_event_is_relevant(&read));
    let write = Event::new(EventKind::Access(AccessKind::Close(AccessMode::Write)));
    assert!(scan_event_is_relevant(&write));
    assert!(scan_event_is_relevant(&read.set_flag(Flag::Rescan)));
}

#[tokio::test(flavor = "multi_thread")]
async fn worker_scans_missed_changes_on_sync_trigger() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("share");
    fs::create_dir(&root).unwrap();
    let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .bind()
        .await
        .unwrap();
    let id = ShareId::random();
    let share = active_share(&root, Manifest::empty(id, 0), endpoint.id());
    share
        .watcher_active
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(scan_active_share(&share).await.unwrap());
    fs::write(root.join("missed"), "value").unwrap();
    assert!(!scan_active_share(&share).await.unwrap());
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(id, Arc::clone(&share))])),
    };
    let notify = Arc::new(Notify::new());
    let _watcher = start_trigger_watcher(&share.paths, Arc::clone(&notify)).unwrap();
    share.paths.write_sync_trigger(id).unwrap();
    timeout(Duration::from_secs(3), notify.notified())
        .await
        .unwrap();
    let shutdown = async {
        while !share
            .paths
            .load_manifest(id)?
            .entries
            .contains_key("missed")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    };
    timeout(
        Duration::from_secs(3),
        crate::network::workers::run_share_workers(&endpoint, &registry, &notify, shutdown),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!share.paths.take_sync_trigger(id).unwrap());
}

#[tokio::test]
async fn polling_a_sync_trigger_clears_peer_backoff_without_local_changes() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        SecretKey::generate().public(),
    );
    let peer = SecretKey::from_bytes(&[42; 32]).public();
    let mut schedule = PeerSchedule::default();
    schedule.after_attempt(Instant::now(), 0, None);
    assert!(!schedule.due(Instant::now(), 0));
    share.peer_schedule.lock().await.insert(peer, schedule);
    share.paths.write_sync_trigger(id).unwrap();
    share.consume_sync_trigger().await.unwrap();
    assert!(share.peer_schedule.lock().await[&peer].due(Instant::now(), 0));
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn file_changes_wake_a_watched_share() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("share");
    fs::create_dir(&root).unwrap();
    let share_id = ShareId([56; 32]);
    let endpoint = SecretKey::from_bytes(&[57; 32]).public();
    let share = active_share(&root, Manifest::empty(share_id, 0), endpoint);
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(share_id, Arc::clone(&share))])),
    };
    let notify = Arc::new(Notify::new());
    let watchers = start_watchers(&registry, &notify);
    if watchers.is_empty() {
        assert!(!share.watcher_active.load(Ordering::Acquire));
        return; // Systems without available inotify watches use the five-second fallback.
    }
    assert!(scan_active_share(&share).await.unwrap());
    fs::write(root.join("changed.txt"), b"new content").unwrap();
    timeout(Duration::from_secs(3), async {
        while share.scan_deadline().is_none() {
            notify.notified().await;
        }
    })
    .await
    .unwrap();
    assert!(share.watcher_active.load(Ordering::Acquire));
    timeout(Duration::from_secs(3), async {
        while !scan_active_share(&share).await.unwrap() {
            tokio::time::sleep_until(share.scan_deadline().unwrap().into()).await;
        }
    })
    .await
    .unwrap();
    let manifest = share.paths.load_manifest(share_id).unwrap();
    let entry = &manifest.entries["changed.txt"];
    let object = share.paths.object_path(share_id, &entry.sha256).unwrap();
    assert_eq!(fs::read(object).unwrap(), b"new content");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_interrupts_a_peer_wait_without_abandoning_the_cycle() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let lookup = MemoryLookup::new();
    let client = Endpoint::builder(presets::Minimal)
        .address_lookup(lookup.clone())
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let server = Endpoint::builder(presets::Minimal)
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    lookup.add_endpoint_info(server.addr());
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let share_id = ShareId([65; 32]);
    let share = active_share(&root, Manifest::empty(share_id, 0), client.id());
    let mut peers = KnownPeers::empty();
    peers.add_or_touch(&server.id(), crate::manifest::current_time_ms());
    share.paths.save_known_peers(share_id, &peers).unwrap();
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(share_id, share)])),
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let receiver = server.clone();
    let handler = tokio::spawn(async move {
        let connection = receiver.accept().await.unwrap().await.unwrap();
        let (_send, mut recv) = connection.accept_bi().await.unwrap();
        recv.read_exact(&mut [0; CLIENT_HELLO_LENGTH])
            .await
            .unwrap();
        shutdown_tx.send(()).unwrap();
        connection.closed().await;
    });
    let result = timeout(
        Duration::from_secs(3),
        run_sync_cycle_until_shutdown(&client, &registry, async {
            shutdown_rx.await.context("shutdown sender dropped")
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!result);
    handler.await.unwrap();
    server.close().await;
}

#[tokio::test]
async fn address_changes_wake_backed_off_peers() {
    let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let share_id = ShareId([69; 32]);
    let share = active_share(&root, Manifest::empty(share_id, 0), endpoint.id());
    let peer = SecretKey::from_bytes(&[70; 32]).public();
    share.record_peer_attempt(peer, 0, 0, None).await;
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(share_id, Arc::clone(&share))])),
    };
    let notify = Arc::new(Notify::new());
    let monitor = spawn_connectivity_monitor(endpoint.clone(), registry, Arc::clone(&notify));
    endpoint
        .add_external_addr("192.0.2.1:12345".parse().unwrap())
        .await;
    timeout(Duration::from_secs(3), notify.notified())
        .await
        .unwrap();
    assert!(share.peer_schedule.lock().await[&peer].due(Instant::now(), 0));
    endpoint.close().await;
    timeout(Duration::from_secs(3), monitor)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_peer_does_not_block_another_shares_next_scan() {
    use crate::network::workers::run_share_workers;
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let lookup = MemoryLookup::new();
    let client = Endpoint::builder(presets::Minimal)
        .address_lookup(lookup.clone())
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let server = Endpoint::builder(presets::Minimal)
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    lookup.add_endpoint_info(server.addr());
    let temporary = TempDir::new().unwrap();
    let slow_root = temporary.path().join("slow");
    let fast_root = temporary.path().join("fast");
    fs::create_dir(&slow_root).unwrap();
    fs::create_dir(&fast_root).unwrap();
    fs::write(fast_root.join("first.txt"), b"first").unwrap();
    let slow_id = ShareId([74; 32]);
    let fast_id = ShareId([75; 32]);
    let slow = active_share(&slow_root, Manifest::empty(slow_id, 0), client.id());
    let fast = active_share(&fast_root, Manifest::empty(fast_id, 0), client.id());
    let mut peers = KnownPeers::empty();
    peers.add_or_touch(&server.id(), crate::manifest::current_time_ms());
    slow.paths.save_known_peers(slow_id, &peers).unwrap();
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([
            (slow_id, slow),
            (fast_id, Arc::clone(&fast)),
        ])),
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let receiver = server.clone();
    let handler = tokio::spawn(async move {
        let connection = receiver.accept().await.unwrap().await.unwrap();
        let (_send, mut recv) = connection.accept_bi().await.unwrap();
        recv.read_exact(&mut [0; CLIENT_HELLO_LENGTH])
            .await
            .unwrap();
        ready_tx.send(()).unwrap();
        connection.closed().await;
    });
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let notify = Notify::new();
    let runner = run_share_workers(&client, &registry, &notify, async {
        shutdown_rx.await.context("shutdown sender dropped")
    });
    let verify = async {
        timeout(Duration::from_secs(8), async {
            ready_rx.await.unwrap();
            while !fast
                .paths
                .load_manifest(fast_id)
                .unwrap()
                .entries
                .contains_key("first.txt")
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            fs::write(fast_root.join("second.txt"), b"second").unwrap();
            while !fast
                .paths
                .load_manifest(fast_id)
                .unwrap()
                .entries
                .contains_key("second.txt")
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        shutdown_tx.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(runner, verify);
    result.unwrap();
    handler.await.unwrap();
    server.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn incoming_handlers_are_drained_before_shutdown() {
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let mut handlers = tokio::task::JoinSet::new();
    handlers.spawn(async move {
        let _ = release_rx.await;
    });

    let mut drain = Box::pin(drain_incoming_handlers(&mut handlers));
    assert!(
        timeout(Duration::from_millis(10), &mut drain)
            .await
            .is_err()
    );
    release_tx.send(()).unwrap();
    drain.await;
    assert!(handlers.is_empty());
}
