use crate::maintenance::{Checkpoint, INACTIVITY_MS, Management};
use crate::manifest::MAX_MANIFEST_ENTRIES;

use super::{super::maintenance::finish_checkpoint, *};

#[tokio::test]
async fn capacity_reclamation_waits_for_confirmation_and_advances_both_nodes() {
    timeout(Duration::from_secs(90), async {
        let owner_directory = TempDir::new().unwrap();
        let member_directory = TempDir::new().unwrap();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let owner_endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(owner_endpoint.addr());
        let member_endpoint = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .address_lookup(lookup)
            .bind()
            .await
            .unwrap();

        let share_id = ShareId([17; 32]);
        let mut owner_state = Management::owner(share_id, owner_endpoint.id());
        owner_state.add(member_endpoint.id(), 1, None).unwrap();
        let member_state =
            Management::replica(share_id, owner_endpoint.id(), owner_state.group, true);
        let mut manifest = Manifest::empty(share_id, 1);
        manifest.management_epoch = Some((owner_state.group, 1));
        let version = timestamp(1, owner_endpoint.id());
        for index in 0..MAX_MANIFEST_ENTRIES * 80 / 100 {
            manifest
                .tombstones
                .insert(format!("gone/{index}"), Tombstone { version });
        }

        let mut paths = Vec::new();
        for (directory, state) in [
            (&owner_directory, &owner_state),
            (&member_directory, &member_state),
        ] {
            let root = directory.path().join("share");
            fs::create_dir(&root).unwrap();
            let mut config = config().0;
            config.share_id = share_id;
            config.local_directory = root.to_string_lossy().into_owned();
            config.managed = true;
            let data = DataPaths::from_root(directory.path().join("data"))
                .with_authority_root(directory.path().join("authority"));
            data.create_share_state(
                &config,
                &manifest,
                &ClockState::new(),
                &KnownPeers::empty(),
                &RuntimeStatus::stopped(0),
            )
            .unwrap();
            data.save_management(state).unwrap();
            paths.push(data);
        }

        let owner = load_registry(&paths[0], owner_endpoint.id(), &[share_id]).unwrap();
        let owner_share = owner.get(share_id).unwrap();
        let member = load_registry(&paths[1], member_endpoint.id(), &[share_id]).unwrap();
        let member_share = member.get(share_id).unwrap();
        let incoming = spawn_accept_loop(owner_endpoint.clone(), owner);
        scan_active_share(&owner_share).await.unwrap();
        assert_eq!(
            paths[0].load_manifest(share_id).unwrap().entry_count(),
            manifest.entry_count()
        );

        sync_with_peer(&member_endpoint, &member_share, owner_endpoint.id())
            .await
            .unwrap();
        assert!(scan_active_share(&owner_share).await.unwrap());
        assert!(
            paths[0]
                .load_manifest(share_id)
                .unwrap()
                .tombstones
                .is_empty()
        );

        sync_with_peer(&member_endpoint, &member_share, owner_endpoint.id())
            .await
            .unwrap();
        let compacted = paths[1].load_manifest(share_id).unwrap();
        assert!(compacted.tombstones.is_empty());
        assert_eq!(compacted.management_epoch, Some((owner_state.group, 2)));

        paths[1].save_manifest(&manifest).unwrap();
        let restored = load_registry(&paths[1], member_endpoint.id(), &[share_id]).unwrap();
        let error = sync_with_peer(
            &member_endpoint,
            &restored.get(share_id).unwrap(),
            owner_endpoint.id(),
        )
        .await
        .err()
        .unwrap();
        assert!(format!("{error:#}").contains("manifest and management epoch do not match"));
        member_endpoint.close().await;
        owner_endpoint.close().await;
        incoming.await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn checkpoint_journal_can_resume_before_or_after_manifest_replacement() {
    for manifest_was_replaced in [false, true] {
        let directory = TempDir::new().unwrap();
        let root = directory.path().join("share");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("keep"), b"keep").unwrap();
        let share_id = ShareId([22; 32]);
        let peer = SecretKey::generate().public();
        let mut management = Management::replica(
            share_id,
            SecretKey::generate().public(),
            ShareId::random(),
            true,
        );
        let mut before = Manifest::empty(share_id, 1);
        before.management_epoch = Some((management.group, 1));
        before.entries.insert(
            "keep".to_owned(),
            file_entry(b"keep", 0o644, timestamp(1, peer)),
        );
        before.tombstones.insert(
            "gone".to_owned(),
            Tombstone {
                version: timestamp(1, peer),
            },
        );
        let mut after = before.clone();
        after.tombstones.clear();
        after.management_epoch = Some((management.group, 2));
        let checkpoint = Checkpoint::new(1, before.sync_digest(share_id).unwrap(), &after);
        let share = active_share(
            &root,
            if manifest_was_replaced { after } else { before },
            peer,
        );
        management.begin_checkpoint(checkpoint).unwrap();
        share.paths.save_management(&management).unwrap();
        finish_checkpoint(&share, &mut management).unwrap();
        let current = share.paths.load_manifest(share_id).unwrap();
        assert_eq!(current.management_epoch, Some((management.group, 2)));
        assert!(current.tombstones.is_empty());
        assert!(current.entries.contains_key("keep"));
        assert!(
            !share
                .paths
                .load_management(share_id)
                .unwrap()
                .unwrap()
                .installing
        );
        assert_eq!(fs::read(root.join("keep")).unwrap(), b"keep");
    }
}

#[test]
fn checkpoint_resume_refuses_to_forget_a_reappeared_path() {
    let directory = TempDir::new().unwrap();
    let root = directory.path().join("share");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("gone"), b"stale").unwrap();
    let share_id = ShareId([23; 32]);
    let peer = SecretKey::generate().public();
    let mut state = Management::replica(
        share_id,
        SecretKey::generate().public(),
        ShareId::random(),
        true,
    );
    let mut before = Manifest::empty(share_id, 1);
    before.management_epoch = Some((state.group, 1));
    before.tombstones.insert(
        "gone".to_owned(),
        Tombstone {
            version: timestamp(1, peer),
        },
    );
    let checkpoint = Checkpoint::new(
        1,
        before.sync_digest(share_id).unwrap(),
        &Manifest::empty(share_id, 1),
    );
    let share = active_share(&root, before, peer);
    state.begin_checkpoint(checkpoint).unwrap();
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
}

#[tokio::test]
async fn readmission_requires_new_code_and_a_fresh_replica() {
    timeout(Duration::from_secs(20), async {
        let owner_directory = TempDir::new().unwrap();
        let member_directory = TempDir::new().unwrap();
        let lookup = iroh::address_lookup::memory::MemoryLookup::new();
        let owner = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(owner.addr());
        let member = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .address_lookup(lookup)
            .bind()
            .await
            .unwrap();
        let share_id = ShareId([24; 32]);
        let mut state = Management::owner(share_id, owner.id());
        state.add(member.id(), 0, None).unwrap();
        let authority = state.authority_mut().unwrap();
        let proposal = authority.propose(member.id(), INACTIVITY_MS).unwrap();
        authority.retire(proposal, INACTIVITY_MS).unwrap();
        let admission = ShareId::random();
        state
            .add(member.id(), INACTIVITY_MS, Some(admission))
            .unwrap();
        let old = Management::replica(share_id, owner.id(), state.group, true);
        let mut registries = Vec::new();
        for (directory, management, endpoint) in [
            (&owner_directory, &state, owner.id()),
            (&member_directory, &old, member.id()),
        ] {
            let root = directory.path().join("share");
            fs::create_dir(&root).unwrap();
            let mut config = config().0;
            config.share_id = share_id;
            config.local_directory = root.to_string_lossy().into_owned();
            config.managed = true;
            let data = DataPaths::from_root(directory.path().join("data"))
                .with_authority_root(directory.path().join("authority"));
            data.create_share_state(
                &config,
                &Manifest::empty(share_id, 0),
                &ClockState::new(),
                &KnownPeers::empty(),
                &RuntimeStatus::stopped(0),
            )
            .unwrap();
            data.save_management(management).unwrap();
            registries.push(load_registry(&data, endpoint, &[share_id]).unwrap());
        }
        let incoming = spawn_accept_loop(owner.clone(), registries.remove(0));
        let old_share = registries.remove(0).get(share_id).unwrap();
        assert!(
            sync_with_peer(&member, &old_share, owner.id())
                .await
                .is_err()
        );
        fs::write(
            owner_directory.path().join("share").join("keep"),
            b"current",
        )
        .unwrap();
        let mut fresh = Management::replica(share_id, owner.id(), state.group, false);
        fresh.admission = Some(admission);
        old_share.paths.save_management(&fresh).unwrap();
        old_share
            .paths
            .save_manifest(&Manifest::empty(share_id, 1))
            .unwrap();
        let mut config = old_share.config().unwrap();
        config.initial_sync_complete = false;
        old_share.paths.save_config(&config).unwrap();
        let new_registry = load_registry(&old_share.paths, member.id(), &[share_id]).unwrap();
        let new_share = new_registry.get(share_id).unwrap();
        sync_with_peer(&member, &new_share, owner.id())
            .await
            .unwrap();
        assert_eq!(
            fs::read(new_share.local_root().unwrap().join("keep")).unwrap(),
            b"current"
        );
        assert!(new_share.config().unwrap().initial_sync_complete);
        member.close().await;
        owner.close().await;
        incoming.await.unwrap();
    })
    .await
    .unwrap();
}
