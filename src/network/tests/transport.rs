use super::*;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires local multicast networking"]
async fn local_discovery_synchronizes_without_external_lookup() {
    use crate::network::discovery::attach_local_discovery;
    use iroh::endpoint::presets;

    let client = Endpoint::builder(presets::Minimal)
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let server = Endpoint::builder(presets::Minimal)
        .alpns(vec![SYNCBOX_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    assert!(attach_local_discovery(&client, true));
    assert!(attach_local_discovery(&server, true));
    let temporary = TempDir::new().unwrap();
    let client_root = temporary.path().join("client").join("shared");
    let server_root = temporary.path().join("server").join("shared");
    fs::create_dir_all(&client_root).unwrap();
    fs::create_dir_all(&server_root).unwrap();
    fs::write(server_root.join("lan.txt"), b"LAN sync").unwrap();
    let share_id = ShareId([73; 32]);
    let share = active_share(&client_root, Manifest::empty(share_id, 0), client.id());
    let remote = active_share(&server_root, Manifest::empty(share_id, 0), server.id());
    scan_and_save(&remote, &remote.config().unwrap()).unwrap();
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(share_id, remote)])),
    };
    let receiver = server.clone();
    let handler = tokio::spawn(async move {
        let connection = receiver.accept().await.unwrap().await.unwrap();
        handle_incoming(
            connection,
            registry,
            Arc::new(Semaphore::new(MAX_INCOMING_HANDLERS)),
        )
        .await
        .unwrap();
    });
    timeout(
        Duration::from_secs(25),
        sync_with_peer(&client, &share, server.id()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(fs::read(client_root.join("lan.txt")).unwrap(), b"LAN sync");
    client.close().await;
    handler.await.unwrap();
    server.close().await;
}

#[tokio::test]
async fn authenticated_connections_report_direct_paths_on_both_shares_until_disconnect() {
    use crate::types::{PeerConnectionSnapshot, PeerTransport};
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let lookup = MemoryLookup::new();
    let client = Endpoint::builder(presets::Minimal)
        .address_lookup(lookup.clone())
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
    let share_id = ShareId([70; 32]);
    let shares = [(&client, "client"), (&server, "server")].map(|(endpoint, name)| {
        let root = temporary.path().join(name).join("shared");
        fs::create_dir_all(&root).unwrap();
        let share = active_share(&root, Manifest::empty(share_id, 0), endpoint.id());
        set_runtime_state(&share, RuntimeState::Running, SyncHealth::Pending, None).unwrap();
        share
    });
    let [local, remote] = &shares;
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(share_id, Arc::clone(remote))])),
    };
    let handler = spawn_accept_loop(server.clone(), registry);

    timeout(
        Duration::from_secs(10),
        sync_with_peer(&client, local, server.id()),
    )
    .await
    .unwrap()
    .unwrap();
    for (share, peer) in [(local, server.id()), (remote, client.id())] {
        let status = timeout(Duration::from_secs(3), async {
            loop {
                refresh_heartbeat(share).unwrap();
                let status = share.paths.load_runtime_status(share_id).unwrap().unwrap();
                if status
                    .peer_connections
                    .iter()
                    .any(|connection| connection.remote_addr.is_some())
                {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("direct Iroh path was not observed");
        assert_eq!(status.connected_peers, 1);
        let [connection] = status.peer_connections.as_slice() else {
            panic!("expected one peer connection snapshot");
        };
        assert_eq!(connection.endpoint_id, peer.to_string());
        let remote_addr: std::net::SocketAddr =
            connection.remote_addr.as_deref().unwrap().parse().unwrap();
        assert_eq!(
            connection.transport,
            if remote_addr.is_ipv4() {
                PeerTransport::Ipv4
            } else {
                PeerTransport::Ipv6
            }
        );
    }

    client.close().await;
    server.close().await;
    handler.await.unwrap();
    for share in &shares {
        refresh_heartbeat(share).unwrap();
        let status = share.paths.load_runtime_status(share_id).unwrap().unwrap();
        assert_eq!(status.connected_peers, 0);
        assert_eq!(status.peer_connections, [] as [PeerConnectionSnapshot; 0]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initial_sync_downloads_the_next_batch_on_a_second_pull() {
    use iroh::{address_lookup::memory::MemoryLookup, endpoint::presets};

    let lookup = MemoryLookup::new();
    let client = Endpoint::builder(presets::Minimal)
        .address_lookup(lookup.clone())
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
    let client_root = temporary.path().join("client").join("shared");
    let server_root = temporary.path().join("server").join("shared");
    fs::create_dir_all(&client_root).unwrap();
    fs::create_dir_all(&server_root).unwrap();
    for index in 0..MAX_TRANSFER_FILES {
        fs::write(server_root.join(format!("a-{index:04}")), b"").unwrap();
    }
    fs::write(server_root.join("deferred"), b"second batch").unwrap();
    let share_id = ShareId([74; 32]);
    let local = active_share(&client_root, Manifest::empty(share_id, 0), client.id());
    let remote = active_share(&server_root, Manifest::empty(share_id, 0), server.id());
    let mut config = local.config().unwrap();
    config.initial_sync_complete = false;
    local.paths.save_config(&config).unwrap();
    local.replace_config(config).unwrap();
    scan_and_save(&remote, &remote.config().unwrap()).unwrap();
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(share_id, remote)])),
    };
    let handler = spawn_accept_loop(server.clone(), registry);

    timeout(Duration::from_secs(20), async {
        let first = sync_with_peer(&client, &local, server.id()).await.unwrap();
        assert_eq!(first.pending_downloads, 1);
        assert!(!local.config().unwrap().initial_sync_complete);
        assert!(!client_root.join("deferred").exists());

        let second = sync_with_peer(&client, &local, server.id()).await.unwrap();
        assert_eq!(second.pending_downloads, 0);
        assert!(local.config().unwrap().initial_sync_complete);
        assert_eq!(
            fs::read(client_root.join("deferred")).unwrap(),
            b"second batch"
        );
    })
    .await
    .unwrap();
    client.close().await;
    server.close().await;
    handler.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn busy_receiver_waits_for_stream_capacity_instead_of_resetting_the_stream() {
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
    let client_root = temporary.path().join("client").join("shared");
    let server_root = temporary.path().join("server").join("shared");
    fs::create_dir_all(&client_root).unwrap();
    fs::create_dir_all(&server_root).unwrap();
    let share_id = ShareId([71; 32]);
    let share = active_share(&client_root, Manifest::empty(share_id, 0), client.id());
    let registry = ShareRegistry {
        shares: Arc::new(HashMap::from([(
            share_id,
            active_share(&server_root, Manifest::empty(share_id, 0), server.id()),
        )])),
    };
    let receiver = server.clone();
    let handler = tokio::spawn(async move {
        let connection = receiver.accept().await.unwrap().await.unwrap();
        handle_incoming(connection, registry, Arc::new(Semaphore::new(1)))
            .await
            .unwrap();
    });
    timeout(Duration::from_secs(3), async {
        let (send, recv, lease, _connection) = share
            .connections
            .open_stream(&client, server.id())
            .await
            .unwrap();
        let mut send = ProgressIo::new(send, IO_IDLE_TIMEOUT);
        let mut recv = ProgressIo::new(recv, IO_IDLE_TIMEOUT);
        let hello = make_client_hello(
            &share.config().unwrap(),
            &client.id(),
            &server.id(),
            [72; 32],
        );
        send.write_all(&hello).await.unwrap();
        read_server_hello(&mut recv).await.unwrap();
        let (result, ()) = tokio::join!(sync_with_peer(&client, &share, server.id()), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop((send, recv, lease));
        },);
        result.unwrap();
    })
    .await
    .unwrap();
    client.close().await;
    handler.await.unwrap();
    server.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn synchronization_reuses_one_connection_across_shares_and_rounds() {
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
    let connections = Arc::new(ConnectionPool::default());
    let mut clients = Vec::new();
    let mut shares = HashMap::new();
    for seed in [61, 62] {
        let share_id = ShareId([seed; 32]);
        let client_root = temporary.path().join("client").join(seed.to_string());
        let server_root = temporary.path().join("server").join(seed.to_string());
        fs::create_dir_all(&client_root).unwrap();
        fs::create_dir_all(&server_root).unwrap();
        let mut share = active_share(&client_root, Manifest::empty(share_id, 0), client.id());
        Arc::get_mut(&mut share).unwrap().connections = Arc::clone(&connections);
        clients.push(share);
        shares.insert(
            share_id,
            active_share(&server_root, Manifest::empty(share_id, 0), server.id()),
        );
    }
    let registry = ShareRegistry {
        shares: Arc::new(shares),
    };
    let receiver = server.clone();
    let handler = tokio::spawn(async move {
        let connection = receiver.accept().await.unwrap().await.unwrap();
        handle_incoming(
            connection,
            registry,
            Arc::new(Semaphore::new(MAX_INCOMING_HANDLERS)),
        )
        .await
        .unwrap();
    });
    timeout(Duration::from_secs(10), async {
        let (send, recv, stalled_lease, _connection) =
            connections.open_stream(&client, server.id()).await.unwrap();
        let mut stalled_send = ProgressIo::new(send, IO_IDLE_TIMEOUT);
        let mut stalled_recv = ProgressIo::new(recv, IO_IDLE_TIMEOUT);
        let hello = make_client_hello(
            &clients[0].config().unwrap(),
            &client.id(),
            &server.id(),
            [66; 32],
        );
        stalled_send.write_all(&hello).await.unwrap();
        read_server_hello(&mut stalled_recv).await.unwrap();
        sync_with_peer(&client, &clients[1], server.id())
            .await
            .unwrap();
        drop((stalled_send, stalled_recv, stalled_lease));
        for _ in 0..2 {
            for share in &clients {
                sync_with_peer(&client, share, server.id()).await.unwrap();
            }
        }
    })
    .await
    .unwrap();
    client.close().await;
    handler.await.unwrap();
    server.close().await;
}
