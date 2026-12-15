use super::*;
use crate::{
    app::App,
    identity,
    network::{causal::scan_locked, registry::load_registry},
    storage::Installation,
};

#[test]
fn ignoring_a_tracked_file_preserves_its_causal_version_until_unignored() {
    use crate::network::{causal::scan_watched, watch_scans::ScanScope};
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        SecretKey::generate().public(),
    );
    let tracked = root.join("tracked");
    fs::write(&tracked, "original").unwrap();
    scan_locked(&share).unwrap();
    let state = || share.paths.load_causal(id).unwrap().state;
    let before = state();
    fs::write(root.join(".syncboxignore"), "tracked").unwrap();
    fs::write(&tracked, "ignored").unwrap();
    scan_locked(&share).unwrap();
    assert_eq!(state().entries["tracked"], before.entries["tracked"]);
    fs::write(root.join("new"), "indexed").unwrap();
    let paths = ["new", "tracked"].map(str::to_owned).into();
    assert!(!scan_watched(&share, &ScanScope::Dirty(paths)).unwrap());
    assert!(state().entries.contains_key("new"));
    assert_eq!(state().entries["tracked"], before.entries["tracked"]);
    fs::remove_file(root.join(".syncboxignore")).unwrap();
    scan_locked(&share).unwrap();
    assert_ne!(state().entries["tracked"], before.entries["tracked"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn returning_peer_does_not_republish_observed_deletions_but_keeps_its_edits() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let temporary = TempDir::new().unwrap();
    let root_a = temporary.path().join("a");
    let root_b = temporary.path().join("b");
    let app_a = App::with_paths(DataPaths::from_root(temporary.path().join("state-a")));
    let app_b = App::with_paths(DataPaths::from_root(temporary.path().join("state-b")));
    fs::create_dir(&root_a).unwrap();
    fs::write(root_a.join("stale"), b"old").unwrap();
    fs::write(root_a.join("edited"), b"base").unwrap();
    let registration = app_a.init(&root_a, None).unwrap();
    let id = registration.share_id;
    app_b.register_join(&registration.ticket, &root_b).unwrap();
    let lookup = MemoryLookup::new();
    let mut endpoints = Vec::new();
    let mut shares = Vec::new();
    let mut tasks = Vec::new();
    for app in [&app_a, &app_b] {
        let identity = identity::load_existing(app.paths()).unwrap().unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret_key())
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        let registry = load_registry(app.paths(), endpoint.id(), &[id]).unwrap();
        let share = registry.get(id).unwrap();
        set_runtime_state(
            &share,
            RuntimeState::Running,
            SyncHealth::Synchronized,
            None,
        )
        .unwrap();
        tasks.push(spawn_accept_loop(endpoint.clone(), registry));
        endpoints.push(endpoint);
        shares.push(share);
    }
    scan_locked(&shares[0]).unwrap();
    timeout(Duration::from_secs(15), async {
        sync_with_peer(&endpoints[1], &shares[1], endpoints[0].id())
            .await
            .unwrap();
        assert_eq!(fs::read(root_b.join("stale")).unwrap(), b"old");
        fs::remove_file(root_a.join("stale")).unwrap();
        fs::remove_file(root_a.join("edited")).unwrap();
        scan_locked(&shares[0]).unwrap();
        fs::write(root_b.join("edited"), b"changed offline").unwrap();
        scan_locked(&shares[1]).unwrap();
        sync_with_peer(&endpoints[1], &shares[1], endpoints[0].id())
            .await
            .unwrap();
        sync_with_peer(&endpoints[0], &shares[0], endpoints[1].id())
            .await
            .unwrap();
    })
    .await
    .unwrap();

    for (root, app) in [(&root_a, &app_a), (&root_b, &app_b)] {
        assert!(!root.join("stale").exists());
        assert_eq!(fs::read(root.join("edited")).unwrap(), b"changed offline");
        assert!(app.paths().load_manifest(id).unwrap().tombstones.is_empty());
    }
    assert_eq!(
        app_a.paths().load_causal(id).unwrap().state,
        app_b.paths().load_causal(id).unwrap().state
    );
    for endpoint in endpoints {
        endpoint.close().await;
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn joining_transfers_small_objects_across_multiple_request_frames() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let temporary = TempDir::new().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let owner = App::with_paths(DataPaths::from_root(temporary.path().join("owner")));
    let joiner = App::with_paths(DataPaths::from_root(temporary.path().join("joiner")));
    fs::create_dir(&source).unwrap();
    for index in 0_u16..400 {
        fs::write(source.join(index.to_string()), index.to_be_bytes()).unwrap();
    }
    let registration = owner.init(&source, None).unwrap();
    let id = registration.share_id;
    joiner
        .register_join(&registration.ticket, &destination)
        .unwrap();
    let lookup = MemoryLookup::new();
    let mut peers = Vec::new();
    for app in [&owner, &joiner] {
        let identity = identity::load_existing(app.paths()).unwrap().unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret_key())
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        let registry = load_registry(app.paths(), endpoint.id(), &[id]).unwrap();
        peers.push((endpoint, registry));
    }
    let [(server, owner_registry), (client, joiner_registry)] = peers.as_slice() else {
        unreachable!();
    };
    let task = spawn_accept_loop(server.clone(), owner_registry.clone());
    timeout(
        Duration::from_secs(30),
        sync_with_peer(client, &joiner_registry.get(id).unwrap(), server.id()),
    )
    .await
    .unwrap()
    .unwrap();
    for index in 0_u16..400 {
        assert_eq!(
            fs::read(destination.join(index.to_string())).unwrap(),
            index.to_be_bytes()
        );
    }
    client.close().await;
    server.close().await;
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn equal_states_skip_object_reads_until_an_audit_flags_damage() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let temporary = TempDir::new().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let owner = App::with_paths(DataPaths::from_root(temporary.path().join("owner")));
    let joiner = App::with_paths(DataPaths::from_root(temporary.path().join("joiner")));
    fs::create_dir(&source).unwrap();
    fs::write(source.join("file"), b"good").unwrap();
    let registration = owner.init(&source, None).unwrap();
    let id = registration.share_id;
    joiner
        .register_join(&registration.ticket, &destination)
        .unwrap();
    let lookup = MemoryLookup::new();
    let mut peers = Vec::new();
    for app in [&owner, &joiner] {
        let identity = identity::load_existing(app.paths()).unwrap().unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret_key())
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        let registry = load_registry(app.paths(), endpoint.id(), &[id]).unwrap();
        peers.push((endpoint, registry));
    }
    let [(server, owner_registry), (client, joiner_registry)] = peers.as_slice() else {
        unreachable!()
    };
    let task = spawn_accept_loop(server.clone(), owner_registry.clone());
    let receiving = joiner_registry.get(id).unwrap();
    timeout(Duration::from_secs(15), async {
        sync_with_peer(client, &receiving, server.id())
            .await
            .unwrap();
        let state = joiner.paths().load_causal(id).unwrap().state;
        let files = state.files().unwrap();
        let (hash, size) = files.first_key_value().unwrap();
        let object = joiner.paths().object_path(id, hash).unwrap();
        fs::write(&object, b"evil").unwrap();

        let outcome = sync_with_peer(client, &receiving, server.id())
            .await
            .unwrap();
        assert_eq!(outcome.pending_downloads, 0);
        assert_eq!(fs::read(&object).unwrap(), b"evil");
        assert!(
            !receiving
                .causal_object_checks
                .audit(&receiving, hash, *size)
                .unwrap()
        );

        sync_with_peer(client, &receiving, server.id())
            .await
            .unwrap();
        assert_eq!(fs::read(&object).unwrap(), b"good");
        assert_eq!(fs::read(destination.join("file")).unwrap(), b"good");
    })
    .await
    .unwrap();
    client.close().await;
    server.close().await;
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_install_repairs_a_same_length_corrupt_object_from_an_equal_peer() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let temporary = TempDir::new().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let owner = App::with_paths(DataPaths::from_root(temporary.path().join("owner")));
    let joiner = App::with_paths(DataPaths::from_root(temporary.path().join("joiner")));
    fs::create_dir(&source).unwrap();
    fs::write(source.join("file"), b"good").unwrap();
    let registration = owner.init(&source, None).unwrap();
    let id = registration.share_id;
    joiner
        .register_join(&registration.ticket, &destination)
        .unwrap();
    owner.scan(&id.to_string()).unwrap();
    let mut pending = joiner.paths().load_causal(id).unwrap();
    pending.installing = Some(Installation {
        id: ShareId::random(),
        before: pending.state.project(joiner.device_id().unwrap()).manifest,
        observed: pending.state,
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    pending.state = owner.paths().load_causal(id).unwrap().state;
    pending.ready = true;
    joiner.paths().save_causal(id, &pending).unwrap();
    let hash = pending.state.files().unwrap().into_keys().next().unwrap();
    let object = joiner.paths().object_path(id, hash).unwrap();
    fs::write(&object, b"evil").unwrap();
    let lookup = MemoryLookup::new();
    let mut peers = Vec::new();
    for app in [&owner, &joiner] {
        let identity = identity::load_existing(app.paths()).unwrap().unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret_key())
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        let registry = load_registry(app.paths(), endpoint.id(), &[id]).unwrap();
        peers.push((endpoint, registry));
    }
    let [(server, owner_registry), (client, joiner_registry)] = peers.as_slice() else {
        unreachable!();
    };
    let task = spawn_accept_loop(server.clone(), owner_registry.clone());
    let receiving = joiner_registry.get(id).unwrap();
    assert_eq!(scan_locked(&receiving).unwrap(), 0);
    timeout(
        Duration::from_secs(15),
        sync_with_peer(client, &receiving, server.id()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(fs::read(object).unwrap(), b"good");
    assert_eq!(fs::read(destination.join("file")).unwrap(), b"good");
    assert!(joiner.paths().load_causal(id).unwrap().installing.is_none());
    client.close().await;
    server.close().await;
    task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_repair_accepts_a_peer_deletion_without_the_obsolete_bytes() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let temporary = TempDir::new().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let owner = App::with_paths(DataPaths::from_root(temporary.path().join("owner")));
    let joiner = App::with_paths(DataPaths::from_root(temporary.path().join("joiner")));
    fs::create_dir(&source).unwrap();
    fs::write(source.join("stale"), b"good").unwrap();
    fs::write(source.join("edited"), b"base").unwrap();
    let registration = owner.init(&source, None).unwrap();
    let id = registration.share_id;
    joiner
        .register_join(&registration.ticket, &destination)
        .unwrap();
    let lookup = MemoryLookup::new();
    let mut peers = Vec::new();
    for app in [&owner, &joiner] {
        let identity = identity::load_existing(app.paths()).unwrap().unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .secret_key(identity.secret_key())
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        let registry = load_registry(app.paths(), endpoint.id(), &[id]).unwrap();
        peers.push((endpoint, registry));
    }
    let [(server, owner_registry), (client, joiner_registry)] = peers.as_slice() else {
        unreachable!();
    };
    let task = spawn_accept_loop(server.clone(), owner_registry.clone());
    let receiving = joiner_registry.get(id).unwrap();
    timeout(Duration::from_secs(15), async {
        sync_with_peer(client, &receiving, server.id())
            .await
            .unwrap();
        let mut pending = joiner.paths().load_causal(id).unwrap();
        let before = pending.state.project(client.id()).manifest;
        let hash = &before.entries["stale"].sha256;
        fs::write(joiner.paths().object_path(id, hash).unwrap(), b"evil").unwrap();
        pending.installing = Some(Installation {
            id: ShareId::random(),
            before,
            observed: pending.state.clone(),
            reconciled_through: 0,
            type_removals: std::collections::BTreeSet::new(),
        });
        joiner.paths().save_causal(id, &pending).unwrap();
        fs::remove_file(source.join("stale")).unwrap();
        fs::remove_file(source.join("edited")).unwrap();
        scan_locked(&owner_registry.get(id).unwrap()).unwrap();
        fs::write(destination.join("edited"), b"local edit").unwrap();
        let result = sync_with_peer(client, &receiving, server.id())
            .await
            .unwrap();
        assert_eq!(result.pending_downloads, 0);
    })
    .await
    .unwrap();
    assert!(!destination.join("stale").exists());
    assert_eq!(fs::read(destination.join("edited")).unwrap(), b"local edit");
    assert!(joiner.paths().load_causal(id).unwrap().installing.is_none());
    client.close().await;
    server.close().await;
    task.await.unwrap();
}

#[test]
fn scanning_at_the_entry_limit_releases_deleted_versions_before_recording_new_paths() {
    use crate::manifest::{MAX_MANIFEST_ENTRIES, causal::Value};

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir_all(root.join("a-new")).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registration = app.init(&root, None).unwrap();
    let id = registration.share_id;
    let mut store = app.paths().load_causal(id).unwrap();
    for index in 0..MAX_MANIFEST_ENTRIES {
        store
            .state
            .change(
                store.writer,
                &format!("z{index}"),
                None,
                Some(Value::Directory { permissions: None }),
            )
            .unwrap();
    }
    app.paths().save_causal(id, &store).unwrap();

    app.scan(&id.to_string()).unwrap();

    let stored = app.paths().load_causal(id).unwrap();
    assert_eq!(stored.state.version_count(), 1);
    assert!(
        stored
            .state
            .project(registration.endpoint_id)
            .visible
            .contains_key("a-new")
    );
}

#[test]
fn physical_deletion_removes_every_observed_conflict_version() {
    use crate::manifest::causal::{State, Value};

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir_all(root.join("folder")).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registration = app.init(&root, None).unwrap();
    let id = registration.share_id;
    app.scan(&id.to_string()).unwrap();
    let mut store = app.paths().load_causal(id).unwrap();
    let mut other = State::empty(id);
    other
        .change(
            ShareId::random(),
            "folder",
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    store.state = store.state.merge(&other).unwrap();
    assert_eq!(store.state.version_count(), 2);
    app.paths().save_causal(id, &store).unwrap();

    fs::remove_dir(root.join("folder")).unwrap();
    app.scan(&id.to_string()).unwrap();

    let deleted = app.paths().load_causal(id).unwrap().state;
    assert!(!root.join("folder").exists());
    assert_eq!(deleted.merge(&store.state).unwrap().version_count(), 0);
    let mut concurrent = State::empty(id);
    concurrent
        .change(
            ShareId::random(),
            "folder",
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    assert_eq!(
        deleted.merge(&concurrent).unwrap(),
        concurrent.merge(&deleted).unwrap()
    );
    assert_eq!(deleted.merge(&concurrent).unwrap().version_count(), 1);
}

#[test]
fn invisible_merge_does_not_let_a_late_deletion_consume_an_unseen_version() {
    use crate::manifest::causal::{State, Value};

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    for name in ["anchor", "folder"] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registered = app.init(&root, None).unwrap();
    let id = registered.share_id;
    app.scan(&id.to_string()).unwrap();
    let mut store = app.paths().load_causal(id).unwrap();
    let observed = store.state.clone();
    let before = observed.project(registered.endpoint_id);
    let mut remote = State::empty(id);
    let remote_writer = ShareId::random();
    remote
        .change(
            remote_writer,
            "folder",
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    store.state = observed.merge(&remote).unwrap();
    assert_eq!(
        store.state.project(registered.endpoint_id).visible,
        before.visible
    );
    store.installing = Some(Installation {
        id: ShareId::random(),
        before: before.manifest,
        observed,
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();
    fs::remove_dir(root.join("folder")).unwrap();

    app.scan(&id.to_string()).unwrap();
    let recovered = app.paths().load_causal(id).unwrap();
    assert!(recovered.installing.is_none());
    assert_eq!(recovered.state.version_count(), 2);
    assert_eq!(
        recovered.state.project(registered.endpoint_id).visible["folder"].writer,
        remote_writer
    );
    assert!(root.join("folder").is_dir());
}

#[test]
fn interrupted_causal_installation_does_not_publish_the_partially_updated_tree() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    for path in ["first", "second"] {
        fs::write(root.join(path), b"old").unwrap();
    }
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registered = app.init(&root, None).unwrap();
    app.scan(&registered.share_id.to_string()).unwrap();
    let id = registered.share_id;
    let mut store = app.paths().load_causal(id).unwrap();
    let observed = store.state.clone();
    let before = observed.project(registered.endpoint_id);
    for (path, dot) in &before.visible {
        store
            .state
            .change(store.writer, path, Some(*dot), None)
            .unwrap();
    }
    let committed_counter = store.state.counter(store.writer);
    store.installing = Some(Installation {
        id: ShareId::random(),
        before: before.manifest,
        observed,
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();
    fs::remove_file(root.join("first")).unwrap();

    app.scan(&id.to_string()).unwrap();
    assert!(!root.join("second").exists());
    let recovered = app.paths().load_causal(id).unwrap();
    assert!(recovered.installing.is_none());
    assert_eq!(recovered.state.counter(store.writer), committed_counter);
}

#[test]
fn local_edit_during_causal_installation_survives_without_republishing_completed_changes() {
    use std::io::Write as _;

    use crate::manifest::causal::Value;

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    for path in ["completed", "edited"] {
        fs::write(root.join(path), b"old").unwrap();
    }
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registered = app.init(&root, None).unwrap();
    let id = registered.share_id;
    app.scan(&id.to_string()).unwrap();
    let mut store = app.paths().load_causal(id).unwrap();
    let observed = store.state.clone();
    let projection = observed.project(registered.endpoint_id);
    let before = projection.manifest;
    let mut remote = observed.clone();
    let writer = ShareId::random();
    let completed = b"remote update";
    let hash = hex::encode(Sha256::digest(completed));
    app.paths()
        .write_object(id, &hash, |file| Ok(file.write_all(completed)?))
        .unwrap();
    remote
        .change(
            writer,
            "completed",
            Some(projection.visible["completed"]),
            Some(Value::File {
                size: completed.len() as u64,
                sha256: hash,
                permissions: before.entries["completed"].permissions,
            }),
        )
        .unwrap();
    remote.change(writer, "edited", None, None).unwrap();
    store.state = observed.merge(&remote).unwrap();
    store.installing = Some(Installation {
        id: ShareId::random(),
        before,
        observed,
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();
    fs::write(root.join("completed"), completed).unwrap();
    fs::write(root.join("edited"), b"concurrent").unwrap();

    app.scan(&id.to_string()).unwrap();
    let recovered = app.paths().load_causal(id).unwrap();
    assert!(recovered.installing.is_none());
    assert_eq!(
        recovered.state.counter(store.writer),
        store.state.counter(store.writer) + 1
    );
    assert_eq!(fs::read(root.join("edited")).unwrap(), b"concurrent");
    assert_eq!(fs::read(root.join("completed")).unwrap(), completed);
    assert_eq!(
        recovered.state.project(registered.endpoint_id).visible["completed"].writer,
        writer
    );
}

#[cfg(unix)]
#[test]
fn causal_recovery_restores_temporary_modes_but_preserves_a_new_directory_mode() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use crate::{manifest::causal::Value, storage::ParentMode};

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    let stable = root.join("stable");
    fs::create_dir_all(&stable).unwrap();
    fs::set_permissions(&stable, fs::Permissions::from_mode(0o555)).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registered = app.init(&root, None).unwrap();
    let id = registered.share_id;
    app.scan(&id.to_string()).unwrap();
    let mut store = app.paths().load_causal(id).unwrap();
    let observed = store.state.clone();
    let before = observed.project(registered.endpoint_id).manifest;
    let mut remote = observed.clone();
    remote
        .change(
            ShareId::random(),
            "new",
            None,
            Some(Value::Directory {
                permissions: Some(0o755),
            }),
        )
        .unwrap();
    store.state = observed.merge(&remote).unwrap();
    store.installing = Some(Installation {
        id: ShareId::random(),
        before,
        observed,
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();
    let modes = [("", &root), ("stable", &stable)].map(|(path, target)| {
        let metadata = fs::symlink_metadata(target).unwrap();
        ParentMode {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: 0o555,
        }
    });
    app.paths().save_parent_modes(id, &modes).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&stable, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(root.join("new")).unwrap();
    fs::set_permissions(root.join("new"), fs::Permissions::from_mode(0o700)).unwrap();

    app.scan(&id.to_string()).unwrap();
    let recovered = app.paths().load_causal(id).unwrap();
    assert!(recovered.installing.is_none());
    assert!(app.paths().load_parent_modes(id).unwrap().is_none());
    for (target, mode) in [(&root, 0o555), (&stable, 0o555), (&root.join("new"), 0o700)] {
        assert_eq!(fs::metadata(target).unwrap().mode() & 0o7777, mode);
    }
    assert_eq!(
        recovered.state.counter(store.writer),
        store.state.counter(store.writer) + 1
    );
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn causal_installation_creates_read_only_directory_as_an_unprivileged_owner() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use crate::manifest::causal::Value;

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registered = app.init(&root, None).unwrap();
    let id = registered.share_id;
    let mut store = app.paths().load_causal(id).unwrap();
    let observed = store.state.clone();
    let before = observed.project(registered.endpoint_id).manifest;
    for path in ["readonly", "readonly/child"] {
        store
            .state
            .change(
                ShareId::random(),
                path,
                None,
                Some(Value::Directory {
                    permissions: Some(0o555),
                }),
            )
            .unwrap();
    }
    store.installing = Some(Installation {
        id: ShareId::random(),
        before,
        observed,
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();

    app.scan(&id.to_string()).unwrap();
    assert!(app.paths().load_causal(id).unwrap().installing.is_none());
    for path in ["readonly/child", "readonly"] {
        let target = root.join(path);
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o7777, 0o555);
        fs::set_permissions(target, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn causal_retry_deletion_does_not_restore_a_previously_reconciled_local_edit() {
    use crate::manifest::causal::Value;

    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let registered = app.init(&root, None).unwrap();
    let id = registered.share_id;
    let mut store = app.paths().load_causal(id).unwrap();
    let observed = store.state.clone();
    store
        .state
        .change(
            store.writer,
            "edited",
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    let before = store.state.project(registered.endpoint_id).manifest;
    store.installing = Some(Installation {
        id: ShareId::random(),
        before,
        observed,
        reconciled_through: store.state.counter(store.writer),
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();

    app.scan(&id.to_string()).unwrap();
    let recovered = app.paths().load_causal(id).unwrap();
    assert!(recovered.installing.is_none());
    assert_eq!(recovered.state.version_count(), 0);
    assert!(!root.join("edited").exists());
}
