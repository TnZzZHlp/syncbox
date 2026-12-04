use std::collections::BTreeSet;

use crate::maintenance::{Choice, Control, INACTIVITY_MS, Install};
use crate::manifest::MAX_MANIFEST_ENTRIES;

use super::*;
use crate::network::maintenance::finish_checkpoint;

#[tokio::test]
async fn mesh_syncs_without_a_hub_reclaims_unanimously_and_fences_old_state() {
    timeout(Duration::from_secs(150), async {
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let mut devices = Vec::new();
        for _ in 0..3 {
            let key = SecretKey::generate();
            let endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
                .secret_key(key.clone())
                .address_lookup(lookup.clone())
                .alpns(vec![SYNCBOX_ALPN.to_vec()])
                .bind()
                .await
                .unwrap();
            lookup.add_endpoint_info(endpoint.addr());
            devices.push((endpoint, key, TempDir::new().unwrap()));
        }
        devices.sort_by_key(|(endpoint, _, _)| *endpoint.id().as_bytes());
        let roster = devices
            .iter()
            .map(|(endpoint, _, _)| endpoint.id().to_string())
            .collect();
        let share_id = ShareId([21; 32]);
        let state = Control::new(share_id, roster, 0).unwrap();
        let mut manifest = Manifest::empty(share_id, 1);
        manifest.management_epoch = Some((state.group, 1));
        let version = timestamp(1, devices[0].0.id());
        for index in 0..MAX_MANIFEST_ENTRIES * 80 / 100 {
            manifest
                .tombstones
                .insert(format!("gone/{index}"), Tombstone { version });
        }

        let mut shares = Vec::new();
        let mut registries = Vec::new();
        for (endpoint, key, tmp) in &devices {
            let root = tmp.path().join("share");
            fs::create_dir(&root).unwrap();
            let mut config = config().0;
            config.share_id = share_id;
            config.managed = true;
            config.local_directory = root.to_string_lossy().into_owned();
            let paths = DataPaths::from_root(tmp.path().join("data"))
                .with_control_root(tmp.path().join("control"));
            paths
                .create_share_state(
                    &config,
                    &manifest,
                    &ClockState::new(),
                    &KnownPeers::empty(),
                    &RuntimeStatus::stopped(0),
                )
                .unwrap();
            paths.save_identity_bytes(&key.to_bytes()).unwrap();
            paths.save_management(&state).unwrap();
            let _share_lock = paths.acquire_share_lock(share_id).unwrap();
            let _control_lock = paths.acquire_control_lock(share_id).unwrap();
            let registry = load_registry(&paths, endpoint.id(), &[share_id]).unwrap();
            let active = registry.get(share_id).unwrap();
            assert!(active.managed);
            assert!(!active.config().unwrap().causal);
            assert!(!paths.object_root(share_id).exists());
            shares.push(active);
            registries.push(registry);
        }
        let foreign = shares[0]
            .paths
            .clone()
            .with_control_root(devices[1].2.path().join("control"));
        assert!(foreign.load_management(share_id).is_err());
        let mut handlers = Vec::new();
        for i in 1..3 {
            handlers.push(spawn_accept_loop(
                devices[i].0.clone(),
                registries[i].clone(),
            ));
        }

        let delivered = shares[2].local_root().unwrap().join("live");
        fs::write(delivered, b"direct link").unwrap();
        sync_with_peer(&devices[1].0, &shares[1], devices[2].0.id())
            .await
            .unwrap();
        assert_eq!(
            fs::read(shares[1].local_root().unwrap().join("live")).unwrap(),
            b"direct link"
        );
        assert_eq!(
            shares[1]
                .paths
                .load_management(share_id)
                .unwrap()
                .unwrap()
                .epoch,
            1
        );
        assert_eq!(
            shares[2]
                .paths
                .load_management(share_id)
                .unwrap()
                .unwrap()
                .epoch,
            1
        );

        for _ in 0..9 {
            for (a, b) in [(0, 1), (0, 2), (1, 2)] {
                sync_with_peer(&devices[a].0, &shares[a], devices[b].0.id())
                    .await
                    .unwrap();
            }
            if shares.iter().all(|share| {
                share
                    .paths
                    .load_management(share_id)
                    .unwrap()
                    .unwrap()
                    .epoch
                    == 2
            }) {
                break;
            }
        }
        for share in &shares {
            assert_eq!(
                share
                    .paths
                    .load_management(share_id)
                    .unwrap()
                    .unwrap()
                    .epoch,
                2
            );
            assert!(
                share
                    .paths
                    .load_manifest(share_id)
                    .unwrap()
                    .tombstones
                    .is_empty()
            );
            assert_eq!(
                fs::read(share.local_root().unwrap().join("live")).unwrap(),
                b"direct link"
            );
        }

        let target = devices[0].0.id();
        for i in 1..3 {
            let mut state = shares[i].paths.load_management(share_id).unwrap().unwrap();
            state.seen.insert(target.to_string(), 0);
            state
                .approve_retirement(&devices[i].1, target, INACTIVITY_MS)
                .unwrap();
            shares[i].paths.save_management(&state).unwrap();
        }
        sync_with_peer(&devices[1].0, &shares[1], devices[2].0.id())
            .await
            .unwrap();
        assert!(
            !shares[2]
                .paths
                .load_management(share_id)
                .unwrap()
                .unwrap()
                .active(target)
        );
        assert!(
            sync_with_peer(&devices[0].0, &shares[0], devices[2].0.id())
                .await
                .is_err()
        );

        shares[1].paths.save_manifest(&manifest).unwrap();
        let restored = load_registry(&shares[1].paths, devices[1].0.id(), &[share_id]).unwrap();
        let error = sync_with_peer(
            &devices[1].0,
            &restored.get(share_id).unwrap(),
            devices[2].0.id(),
        )
        .await
        .err()
        .unwrap();
        assert!(format!("{error:#}").contains("manifest and P2P epoch do not match"));
        for (endpoint, _, _) in devices {
            endpoint.close().await;
        }
        for handler in handlers {
            handler.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[test]
fn checkpoint_journal_resumes_on_either_side_of_manifest_replacement() {
    for replaced in [false, true] {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("share");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("keep"), b"keep").unwrap();
        let share_id = ShareId([22; 32]);
        let key = SecretKey::generate();
        let mut state =
            Control::new(share_id, BTreeSet::from([key.public().to_string()]), 0).unwrap();
        let version = timestamp(1, key.public());
        let mut before = Manifest::empty(share_id, 1);
        before.management_epoch = Some((state.group, 1));
        before
            .entries
            .insert("keep".to_owned(), file_entry(b"keep", 0o644, version));
        before
            .tombstones
            .insert("gone".to_owned(), Tombstone { version });
        let mut after = before.clone();
        after.management_epoch = Some((state.group, 2));
        after.tombstones.clear();
        let digest = before.sync_digest(share_id).unwrap();
        let after_digest = after.sync_digest(share_id).unwrap();
        let mut share =
            (*active_share(&root, if replaced { after } else { before }, key.public())).clone();
        share.paths = share.paths.with_control_root(tmp.path().join("control"));
        share.managed = true;
        share.paths.save_identity_bytes(&key.to_bytes()).unwrap();
        state.vote(&key, Choice::Compact(digest)).unwrap();
        state
            .append(
                state.next_decision().unwrap(),
                Some(Install {
                    digest,
                    after: after_digest,
                }),
            )
            .unwrap();
        share.paths.save_management(&state).unwrap();
        finish_checkpoint(&share, &mut state).unwrap();
        let current = share.paths.load_manifest(share_id).unwrap();
        assert_eq!(current.management_epoch, Some((state.group, 2)));
        assert!(current.tombstones.is_empty());
        assert!(current.entries.contains_key("keep"));
        assert!(
            share
                .paths
                .load_management(share_id)
                .unwrap()
                .unwrap()
                .installing
                .is_none()
        );
    }
}

#[test]
fn checkpoint_keeps_tombstones_if_a_stale_file_reappeared() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("share");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("gone"), b"stale data").unwrap();
    let share_id = ShareId([33; 32]);
    let key = SecretKey::generate();
    let mut state = Control::new(share_id, BTreeSet::from([key.public().to_string()]), 0).unwrap();
    let mut before = Manifest::empty(share_id, 1);
    before.management_epoch = Some((state.group, 1));
    before.tombstones.insert(
        "gone".to_owned(),
        Tombstone {
            version: timestamp(1, key.public()),
        },
    );
    let digest = before.sync_digest_after_validation();
    let after = Manifest::empty(share_id, 0).sync_digest_after_validation();
    let mut share = (*active_share(&root, before, key.public())).clone();
    share.paths = share.paths.with_control_root(tmp.path().join("control"));
    share.managed = true;
    state.vote(&key, Choice::Compact(digest)).unwrap();
    state
        .append(
            state.next_decision().unwrap(),
            Some(Install { digest, after }),
        )
        .unwrap();
    assert!(finish_checkpoint(&share, &mut state).is_err());
    assert_eq!(
        share
            .paths
            .load_manifest(share_id)
            .unwrap()
            .tombstones
            .len(),
        1
    );
    assert_eq!(fs::read(root.join("gone")).unwrap(), b"stale data");
}
