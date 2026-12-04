use super::{multipath::Peers, *};
use crate::{app::App, manifest::causal::Value, network::causal::scan_locked};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_peers_restart_in_causal_mode_without_conflicts_or_object_downloads() {
    let peers = Peers::new(false).await;
    let [owner, joiner] = &peers.shares;
    let share_id = owner.share_id;
    let root = owner.local_root().unwrap();
    let nested = root.join("nested");
    fs::create_dir(&nested).unwrap();
    let files = [
        ("large", vec![0x18; 2 * 1024 * 1024]),
        ("nested/large", vec![0x27; 3 * 1024 * 1024]),
    ];
    for (name, data) in &files {
        fs::write(root.join(name), data).unwrap();
    }
    #[cfg(unix)]
    {
        fs::set_permissions(root.join("nested/large"), fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(nested, fs::Permissions::from_mode(0o750)).unwrap();
    }
    scan_and_save(owner, &owner.config().unwrap()).unwrap();
    let legacy_download = joiner.download_counter(owner.local_endpoint_id).unwrap();
    let before = legacy_download.received();
    peers.sync().await.unwrap();
    assert_eq!(legacy_download.received() - before, 5 * 1024 * 1024);

    let original = peers.shares.each_ref().map(|share| {
        let config = share.config().unwrap();
        assert!(config.initial_sync_complete && !config.causal);
        (
            config,
            fs::read(share.paths.share_known_peers(share_id)).unwrap(),
            share.local_endpoint_id,
        )
    });
    let peers = peers.restart_migrated().await;
    let [owner, joiner] = &peers.shares;
    for ((old, known, endpoint), share) in original.into_iter().zip(&peers.shares) {
        let migrated = share.config().unwrap();
        assert!(migrated.causal);
        assert_eq!(migrated.share_id, share_id);
        assert_eq!(migrated.share_secret, old.share_secret);
        assert_eq!(migrated.local_directory, old.local_directory);
        assert_eq!(migrated.initial_peers, old.initial_peers);
        assert_eq!(share.local_endpoint_id, endpoint);
        assert_eq!(
            fs::read(share.paths.share_known_peers(share_id)).unwrap(),
            known
        );
    }
    assert!(owner.paths.load_causal(share_id).unwrap().ready);
    let pending = joiner.paths.load_causal(share_id).unwrap();
    assert!(!pending.ready);
    assert_eq!(pending.state.version_count(), 0);
    assert!(!joiner.config().unwrap().initial_sync_complete);

    scan_locked(joiner).unwrap();
    let owner_download = owner.download_counter(joiner.local_endpoint_id).unwrap();
    let joiner_download = joiner.download_counter(owner.local_endpoint_id).unwrap();
    assert_eq!(peers.sync().await.unwrap().pending_downloads, 0);
    assert_eq!(owner_download.received(), 0);
    assert_eq!(joiner_download.received(), 0);
    assert!(joiner.config().unwrap().initial_sync_complete);
    for share in [owner, joiner] {
        let store = share.paths.load_causal(share_id).unwrap();
        assert!(store.ready && store.installing.is_none());
        let projection = store.state.project(share.local_endpoint_id);
        assert_eq!(store.state.conflicts(&projection).count(), 0);
        let root = share.local_root().unwrap();
        for (name, data) in &files {
            assert_eq!(fs::read(root.join(name)).unwrap(), *data);
        }
        #[cfg(unix)]
        for (path, mode) in [("nested/large", 0o640), ("nested", 0o750)] {
            assert_eq!(
                fs::metadata(root.join(path)).unwrap().permissions().mode() & 0o7777,
                mode
            );
        }
    }
    peers.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrated_joiner_keeps_unsynced_edits_and_publishes_new_files() {
    let peers = Peers::new(false).await;
    let joiner_root = peers.shares[1].local_root().unwrap();
    fs::write(joiner_root.join("baseline"), b"edited offline").unwrap();
    fs::write(joiner_root.join("new"), b"new offline").unwrap();

    let peers = peers.restart_migrated().await;
    peers.sync().await.unwrap();
    peers.sync().await.unwrap();
    for share in &peers.shares {
        let store = share.paths.load_causal(share.share_id).unwrap();
        let projection = store.state.project(share.local_endpoint_id);
        let root = share.local_root().unwrap();
        assert_eq!(fs::read(root.join("new")).unwrap(), b"new offline");
        let mut contents = vec![fs::read(root.join("baseline")).unwrap()];
        for (path, _, value) in store.state.conflicts(&projection) {
            assert_eq!(path, "baseline");
            let Value::File { sha256, .. } = value else {
                panic!("file conflict expected");
            };
            let object = share.paths.object_path(share.share_id, sha256).unwrap();
            contents.push(fs::read(object).unwrap());
        }
        contents.sort_unstable();
        assert_eq!(contents, [b"baseline".to_vec(), b"edited offline".to_vec()]);
    }
    peers.close().await;
}

#[test]
fn failed_migration_leaves_legacy_config_and_manifest_intact_and_can_retry() {
    let temp = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temp.path().join("data")));
    let root = temp.path().join("shared");
    let share = app.init_legacy(&root, None).unwrap().share_id;
    let paths = app.paths();
    fs::write(root.join("local"), b"not in the stored manifest").unwrap();
    let config_path = paths.share_config(share);
    let legacy = fs::read(&config_path).unwrap();
    let manifest_path = paths.share_manifest(share);
    let manifest = fs::read(&manifest_path).unwrap();
    let blocked = paths.share_dir(share).join("migration-manifest.json");
    fs::create_dir(&blocked).unwrap();

    let error = app.scan(&share.to_string()).err().unwrap();
    assert!(error.to_string().contains("unable to migrate legacy share"));
    assert!(fs::read(config_path).unwrap() == legacy);
    assert_eq!(fs::read(manifest_path).unwrap(), manifest);
    assert!(!paths.share_dir(share).join("causal.json").exists());
    assert_eq!(
        fs::read(root.join("local")).unwrap(),
        b"not in the stored manifest"
    );

    fs::remove_dir(blocked).unwrap();
    assert!(app.scan(&share.to_string()).unwrap().changed);
    assert!(paths.load_config(share).unwrap().causal);
    assert!(
        paths
            .load_manifest(share)
            .unwrap()
            .entries
            .contains_key("local")
    );
}
