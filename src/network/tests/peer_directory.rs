use super::*;
use crate::{
    manifest::current_time_ms,
    network::peer_directory::{current_known_peers, merge_peer_hints_locked},
    types::PeerRecord,
};

#[tokio::test]
async fn repeated_introductions_do_not_extend_a_candidates_lifetime() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let local = SecretKey::from_bytes(&[84; 32]).public();
    let candidate = SecretKey::from_bytes(&[85; 32]).public().to_string();
    let share_id = ShareId([86; 32]);
    let share = active_share(&root, Manifest::empty(share_id, 0), local);
    let _operation = share.operation_lock.lock().await;
    let mut known = KnownPeers::empty();
    let added = current_time_ms() - 29 * 24 * 60 * 60 * 1000;
    known.peers.push(PeerRecord {
        endpoint_id: candidate.clone(),
        added_at_ms: added,
        last_seen_at_ms: None,
    });
    share.paths.save_known_peers(share_id, &known).unwrap();

    merge_peer_hints_locked(&share, &[candidate]).unwrap();
    let after = share.paths.load_known_peers(share_id).unwrap();
    assert_eq!(after.peers[0].added_at_ms, added);
    assert_eq!(after.peers[0].last_seen_at_ms, None);
}

#[tokio::test]
async fn expired_peers_are_removed_from_persisted_dial_candidates() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("shared");
    fs::create_dir(&root).unwrap();
    let local = SecretKey::from_bytes(&[87; 32]).public();
    let expired = SecretKey::from_bytes(&[88; 32]).public();
    let recent = SecretKey::from_bytes(&[89; 32]).public();
    let share_id = ShareId([90; 32]);
    let share = active_share(&root, Manifest::empty(share_id, 0), local);
    let mut known = KnownPeers::empty();
    let now = current_time_ms();
    known.add_or_touch(&expired, now - 31 * 24 * 60 * 60 * 1000);
    known.add_or_touch(&recent, now - 29 * 24 * 60 * 60 * 1000);
    share.paths.save_known_peers(share_id, &known).unwrap();

    assert_eq!(
        current_known_peers(&share)
            .await
            .unwrap()
            .endpoint_ids()
            .unwrap(),
        [recent]
    );
    assert_eq!(share.paths.load_known_peer_ids(share_id).unwrap(), [recent]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_authenticated_exchange_introduces_only_live_peers_as_candidates() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let lookup = MemoryLookup::new();
    let mut endpoints = Vec::new();
    for _ in 0..3 {
        let endpoint = Endpoint::builder(presets::Minimal)
            .address_lookup(lookup.clone())
            .alpns(vec![SYNCBOX_ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        lookup.add_endpoint_info(endpoint.addr());
        endpoints.push(endpoint);
    }
    let [a, b, c]: [Endpoint; 3] = endpoints.try_into().unwrap();
    let temporary = TempDir::new().unwrap();
    let share_id = ShareId([91; 32]);
    let mut shares = Vec::new();
    for (name, endpoint) in [("a", &a), ("b", &b), ("c", &c)] {
        let root = temporary.path().join(name).join("shared");
        fs::create_dir_all(&root).unwrap();
        let share = active_share(&root, Manifest::empty(share_id, 0), endpoint.id());
        set_runtime_state(
            &share,
            RuntimeState::Running,
            SyncHealth::Synchronized,
            None,
        )
        .unwrap();
        shares.push(share);
    }
    let [share_a, share_b, share_c]: [Arc<ActiveShare>; 3] = shares.try_into().ok().unwrap();
    let offline = SecretKey::from_bytes(&[92; 32]).public();
    let mut known = KnownPeers::empty();
    known.add_or_touch(&offline, current_time_ms());
    share_a.paths.save_known_peers(share_id, &known).unwrap();
    let mut handlers = Vec::new();
    for (endpoint, share) in [(&a, Arc::clone(&share_a)), (&b, share_b)] {
        handlers.push(spawn_accept_loop(
            endpoint.clone(),
            ShareRegistry {
                shares: Arc::new(HashMap::from([(share_id, share)])),
            },
        ));
    }

    timeout(Duration::from_secs(8), async {
        sync_with_peer(&a, &share_a, b.id()).await.unwrap();
        sync_with_peer(&c, &share_c, a.id()).await.unwrap();
    })
    .await
    .unwrap();
    let received = share_c.paths.load_known_peers(share_id).unwrap();
    let introduced: Vec<_> = received
        .peers
        .iter()
        .filter(|peer| peer.last_seen_at_ms.is_none())
        .map(|peer| peer.endpoint_id.clone())
        .collect();
    assert_eq!(introduced, [b.id().to_string()]);
    assert_eq!(received.peers.len(), 2);

    c.close().await;
    a.close().await;
    b.close().await;
    for handler in handlers {
        handler.await.unwrap();
    }
}
