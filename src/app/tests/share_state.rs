use super::*;

#[test]
fn sync_without_registered_shares_is_empty() {
    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    assert!(app.sync(None).unwrap().shares.is_empty());
}

#[test]
fn sync_scans_all_offline_shares() {
    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    for name in ["first", "second"] {
        let root = temporary.path().join(name);
        fs::create_dir(&root).unwrap();
        app.init(&root, None).unwrap();
        fs::write(root.join("new"), "value").unwrap();
    }
    let result = app.sync(None).unwrap();
    assert_eq!(result.shares.len(), 2);
    for share in result.shares {
        let SyncShareMode::Offline(scan) = share.outcome.unwrap() else {
            panic!("expected offline scan")
        };
        assert_eq!(scan.files, 1);
        assert!(scan.changed);
        assert!(
            app.paths()
                .load_manifest(share.share_id)
                .unwrap()
                .entries
                .contains_key("new")
        );
    }
}

#[test]
fn sync_selects_one_offline_share_by_prefix() {
    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let root = temporary.path().join("first");
    fs::create_dir(&root).unwrap();
    let id = app.init(&root, None).unwrap().share_id;
    let other = temporary.path().join("second");
    fs::create_dir(&other).unwrap();
    let second = app.init(&other, None).unwrap().share_id;
    fs::write(other.join("new"), "value").unwrap();
    let result = app.sync(Some(&id.to_string()[..16])).unwrap();
    assert_eq!(result.shares.len(), 1);
    assert_eq!(result.shares[0].share_id, id);
    assert!(matches!(
        result.shares[0].outcome,
        Ok(SyncShareMode::Offline(_))
    ));
    assert!(
        app.paths()
            .load_manifest(second)
            .unwrap()
            .entries
            .is_empty()
    );
}

#[test]
fn sync_signals_a_locked_share_without_scanning() {
    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let id = app.init(&root, None).unwrap().share_id;
    let _lock = app.paths().try_acquire_share_lock(id).unwrap().unwrap();
    fs::write(root.join("new"), "value").unwrap();
    let result = app.sync(Some(&id.to_string())).unwrap();
    assert!(matches!(
        result.shares[0].outcome,
        Ok(SyncShareMode::Triggered)
    ));
    assert!(app.paths().take_sync_trigger(id).unwrap());
    assert!(app.paths().load_manifest(id).unwrap().entries.is_empty());
}

#[test]
fn init_registers_state_outside_the_shared_directory() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("workspace");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("settings.txt"), "value").unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let result = app.init(&root, Some("config")).unwrap();
    assert!(!root.join(".syncbox").exists());
    assert!(app.paths().share_config(result.share_id).exists());
    assert!(app.paths().share_database(result.share_id).exists());
    assert!(app.paths().load_causal(result.share_id).is_ok());
    assert!(app.paths().share_known_peers(result.share_id).exists());
    assert!(app.paths().share_runtime_status(result.share_id).exists());
}

#[test]
fn remove_unregisters_share_without_deleting_local_files() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("workspace");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("keep.txt"), "keep").unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let result = app.init(&root, None).unwrap();
    let share_id = result.share_id.to_string();

    let removed = app.remove(&share_id[..8]).unwrap();

    assert_eq!(removed.share_id, result.share_id);
    assert!(!app.paths().share_dir(result.share_id).exists());
    assert_eq!(fs::read_to_string(root.join("keep.txt")).unwrap(), "keep");
    assert_eq!(app.all_share_ids().unwrap(), Vec::<ShareId>::new());
}

#[test]
fn remove_requires_full_id_for_invalid_state() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("workspace");
    fs::create_dir_all(&root).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let result = app.init(&root, None).unwrap();
    let share_id = result.share_id.to_string();
    rusqlite::Connection::open(app.paths().share_database(result.share_id))
        .unwrap()
        .execute("UPDATE meta SET share_id = zeroblob(32)", [])
        .unwrap();

    let error = app.remove(&share_id[..8]).unwrap_err().to_string();
    assert!(error.contains("use its full 64-character Share ID"));
    assert!(app.paths().share_dir(result.share_id).is_dir());

    app.remove(&share_id).unwrap();
    assert!(!app.paths().share_dir(result.share_id).exists());
    assert!(root.is_dir());
}

#[test]
fn remove_rejects_a_share_that_is_in_use() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("workspace");
    fs::create_dir_all(&root).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let result = app.init(&root, None).unwrap();
    let _lock = app.paths().acquire_share_lock(result.share_id).unwrap();

    let error = app.remove(&result.share_id.to_string()).unwrap_err();

    assert!(error.to_string().contains("currently in use"));
    assert!(app.paths().share_dir(result.share_id).is_dir());
}

#[test]
fn multiple_shares_use_one_device_identity_and_independent_state() {
    let temporary = TempDir::new().unwrap();
    let first_directory = temporary.path().join("first");
    let second_directory = temporary.path().join("second");
    fs::create_dir_all(&first_directory).unwrap();
    fs::create_dir_all(&second_directory).unwrap();
    fs::write(first_directory.join("one.txt"), "one").unwrap();
    fs::write(second_directory.join("two.txt"), "two").unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let first = app.init(&first_directory, Some("first")).unwrap();
    let second = app.init(&second_directory, Some("second")).unwrap();
    assert_ne!(first.share_id, second.share_id);
    assert_eq!(first.endpoint_id, second.endpoint_id);
    let report = app.status(None).unwrap();
    assert_eq!(report.shares.len(), 2);
    assert!(app.paths().share_database(first.share_id).exists());
    assert!(app.paths().share_database(second.share_id).exists());
}
