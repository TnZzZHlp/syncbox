use super::*;

use crate::{app::App, manifest::causal::Value};
use rusqlite::Connection;

#[cfg(any(unix, windows))]
#[tokio::test]
async fn legacy_state_migrates_on_status_scan_and_run() {
    use crate::manifest::{ScanHashes, current_time_ms, scan_live_manifest};

    for (command, corrupt_cache) in [
        ("status", false),
        ("status", true),
        ("scan", false),
        ("run", false),
    ] {
        let temporary = TempDir::new().unwrap();
        let root = temporary.path().join("local");
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("dir/file"), b"legacy").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("dir/file", root.join("link")).unwrap();
        let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
        let init = app.init(&root, None).unwrap();
        let share = init.share_id;
        let selector = share.to_string();
        app.scan(&selector).unwrap();
        let paths = app.paths();
        let state = paths.load_causal(share).unwrap();
        let manifest = paths.load_manifest(share).unwrap();
        let directory = paths.share_dir(share);
        let mut hashes = ScanHashes::default();
        scan_live_manifest(
            &root,
            share,
            &init.endpoint_id,
            current_time_ms() + 3_000,
            &mut hashes,
        )
        .unwrap();
        assert_eq!(hashes.entries().len(), 1);
        let legacy_hashes = hashes.encode(share).unwrap();
        let causal = directory.join("causal.json");
        let projection = directory.join("manifest.json");
        let cache = directory.join("scan-hashes");
        paths
            .write_file_atomically(&causal, &serde_json::to_vec(&state).unwrap(), true)
            .unwrap();
        paths
            .write_file_atomically(&projection, &serde_json::to_vec(&manifest).unwrap(), true)
            .unwrap();
        let database = paths.share_database(share);
        if command == "scan" {
            Connection::open(&database).unwrap().execute_batch(
                "UPDATE meta SET migration_complete = 0; DELETE FROM causal_entries; DELETE FROM manifest_files;",
            ).unwrap();
        } else {
            fs::remove_file(&database).unwrap();
        }
        let bytes = if corrupt_cache {
            b"corrupt scan cache".as_slice()
        } else {
            &legacy_hashes
        };
        paths.write_file_atomically(&cache, bytes, true).unwrap();

        match command {
            "status" => {
                assert_eq!(app.status(Some(&selector)).unwrap().shares[0].files, 1);
                let loaded = paths.load_scan_hashes(share);
                if corrupt_cache {
                    assert!(loaded.entries().is_empty());
                } else {
                    assert!(loaded.entries() == hashes.entries());
                }
            }
            "scan" => assert!(!app.scan(&selector).unwrap().changed),
            "run" => {
                app.run(Some(&selector), true).await.unwrap();
            }
            _ => unreachable!(),
        }
        assert!(database.exists());
        for path in [&causal, &projection, &cache] {
            assert!(!path.exists());
        }
        let loaded = paths.load_causal(share).unwrap();
        assert_eq!(loaded.writer, state.writer);
        assert_eq!(loaded.state, state.state);
        assert!(paths.load_manifest(share).unwrap() == manifest);

        paths
            .write_file_atomically(&causal, b"obsolete incomplete file", true)
            .unwrap();
        assert_eq!(paths.load_causal(share).unwrap().state, state.state);
        assert!(!causal.exists());
    }
}

#[test]
fn a_single_path_edit_only_appends_a_few_database_pages() {
    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let init = app.init(&temporary.path().join("local"), None).unwrap();
    let share = init.share_id;
    let paths = app.paths().with_share_database(share).unwrap();
    let mut store = paths.load_causal(share).unwrap();
    for index in 0..4_000 {
        store
            .state
            .change(
                store.writer,
                &format!("file-{index:06}"),
                None,
                Some(Value::File {
                    size: 1_024,
                    sha256: format!("{index:064x}"),
                    permissions: Some(0o644),
                }),
            )
            .unwrap();
    }
    let old = store.state.project(init.endpoint_id);
    paths
        .save_replica(share, &store, Some(&old.manifest), None, false)
        .unwrap();
    assert!(paths.checkpoint_share(share).unwrap());
    let database = paths.share_database(share);
    assert!(fs::metadata(&database).unwrap().len() > 1024 * 1024);
    let path = "file-002000";
    store
        .state
        .change(
            store.writer,
            path,
            Some(old.visible[path]),
            Some(Value::File {
                size: 1_024,
                sha256: "a".repeat(64),
                permissions: Some(0o644),
            }),
        )
        .unwrap();
    let updated = store.state.project(init.endpoint_id).manifest;
    paths
        .save_replica(share, &store, Some(&updated), None, false)
        .unwrap();

    let wal = paths.share_dir(share).join("state.db-wal");
    let bytes = fs::metadata(wal).unwrap().len();
    assert!(
        (0..=32 * 1024).contains(&bytes) && bytes != 0,
        "WAL grew by {bytes} bytes"
    );
    assert_eq!(app.paths().load_causal(share).unwrap().state, store.state);
    assert!(app.paths().load_manifest(share).unwrap() == updated);
}

#[cfg(unix)]
#[test]
fn sqlite_database_and_sidecars_are_private() {
    use std::os::unix::fs::PermissionsExt as _;

    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let share = app
        .init(&temporary.path().join("local"), None)
        .unwrap()
        .share_id;
    let paths = app.paths().with_share_database(share).unwrap();
    let mut manifest = paths.load_manifest(share).unwrap();
    manifest.scanned_at_ms += 1;
    paths.save_manifest(&manifest).unwrap();
    let directory = paths.share_dir(share);
    assert_eq!(
        fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for name in ["state.db", "state.db-wal", "state.db-shm"] {
        assert_eq!(
            fs::metadata(directory.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}
