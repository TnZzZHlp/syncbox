use super::*;

#[test]
fn peers_reports_stored_initial_and_discovered_peers() {
    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let initial = iroh::SecretKey::generate().public();
    let discovered = iroh::SecretKey::generate().public();
    let share = ShareIdentity::random();
    let ticket = ShareTicket::new(share.share_id, share.share_secret, vec![initial])
        .unwrap()
        .encode()
        .unwrap();
    let directory = temporary.path().join("workspace");
    fs::create_dir(&directory).unwrap();
    let result = app.register_join(&ticket, &directory).unwrap();
    let mut known = app.paths().load_known_peers(share.share_id).unwrap();
    known.add_or_touch(&discovered, 1_234);
    app.paths()
        .save_known_peers(share.share_id, &known)
        .unwrap();

    let report = app.peers(None).unwrap();
    let [summary] = report.shares.as_slice() else {
        panic!("expected one registered share");
    };
    assert_eq!(summary.share_id, share.share_id);
    assert_eq!(summary.endpoint_id, result.endpoint_id.to_string());
    assert_eq!(summary.initial_peers, [initial.to_string()]);
    assert_eq!(summary.known_peers, 2);
    let initial = summary.peers.iter().find(|peer| peer.initial).unwrap();
    assert_eq!(initial.endpoint_id, summary.initial_peers[0]);
    assert!(initial.added_at.is_some());
    assert_eq!(initial.last_seen, None);
    let discovered_peer = summary.peers.iter().find(|peer| !peer.initial).unwrap();
    assert_eq!(discovered_peer.endpoint_id, discovered.to_string());
    assert_eq!(
        discovered_peer.added_at.as_deref(),
        Some("1970-01-01T00:00:01.234Z")
    );
    assert_eq!(discovered_peer.last_seen, discovered_peer.added_at);
}

#[test]
fn manual_peer_addition_displaces_only_the_oldest_unobserved_candidate() {
    use crate::types::MAX_KNOWN_PEERS;

    let temporary = TempDir::new().unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let share = app
        .init(&temporary.path().join("workspace"), None)
        .unwrap()
        .share_id;
    let now = current_time_ms();
    let seen = iroh::SecretKey::generate().public();
    let oldest = iroh::SecretKey::generate().public().to_string();
    let manual = iroh::SecretKey::generate().public().to_string();
    let hints: Vec<_> = (2..MAX_KNOWN_PEERS)
        .map(|_| iroh::SecretKey::generate().public().to_string())
        .collect();
    let mut known = app.paths().load_known_peers(share).unwrap();
    known.add_or_touch(&seen, now - 2);
    assert!(known.add_candidates([oldest.as_str()], now - 1));
    assert!(known.add_candidates(hints.iter().map(String::as_str), now));
    assert!(!known.add_candidates([manual.as_str()], now));
    app.paths().save_known_peers(share, &known).unwrap();

    app.add_peer(&share.to_string(), &manual).unwrap();
    let known = app.paths().load_known_peers(share).unwrap();
    assert_eq!(known.peers.len(), MAX_KNOWN_PEERS);
    assert!(
        known
            .peers
            .iter()
            .any(|peer| peer.endpoint_id == manual && peer.last_seen_at_ms.is_none())
    );
    assert!(
        known
            .peers
            .iter()
            .any(|peer| peer.endpoint_id == seen.to_string())
    );
    assert!(!known.peers.iter().any(|peer| peer.endpoint_id == oldest));
}

#[test]
fn peers_displays_connections_only_for_an_active_runtime() {
    use crate::types::{PeerConnectionSnapshot, PeerTransport};
    let temporary = TempDir::new().unwrap();
    let directory = temporary.path().join("workspace");
    fs::create_dir(&directory).unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let share_id = app.init(&directory, None).unwrap().share_id;
    let _lock = app.paths().acquire_share_lock(share_id).unwrap();
    let mut runtime = RuntimeStatus::stopped(current_time_ms());
    runtime.process_id = std::process::id();
    runtime.state = RuntimeState::Running;
    let peer = iroh::SecretKey::generate().public();
    let mut known = app.paths().load_known_peers(share_id).unwrap();
    known.add_or_touch(&peer, 1_000);
    app.paths().save_known_peers(share_id, &known).unwrap();
    let known_id = peer.to_string();
    let new_id = iroh::SecretKey::generate().public().to_string();
    runtime.connected_peers = 2;
    runtime.peer_connections = vec![
        PeerConnectionSnapshot {
            endpoint_id: known_id.clone(),
            transport: PeerTransport::Ipv4,
            remote_addr: Some("192.0.2.1:1234".to_owned()),
            download_bytes_per_second: Some(512),
        },
        PeerConnectionSnapshot {
            endpoint_id: new_id.clone(),
            transport: PeerTransport::Relay,
            remote_addr: Some("https://relay.example".to_owned()),
            download_bytes_per_second: None,
        },
    ];
    app.paths().save_runtime_status(share_id, &runtime).unwrap();

    let active = app.peers(None).unwrap();
    let summary = &active.shares[0];
    assert_eq!(summary.runtime, RuntimeState::Running);
    assert_eq!(summary.connected_peers, 2);
    assert_eq!(summary.known_peers, 1);
    assert_eq!(summary.peers.len(), 2);
    let peer = summary
        .peers
        .iter()
        .find(|peer| peer.endpoint_id == known_id)
        .unwrap();
    assert!(peer.connected);
    assert_eq!(peer.transport, Some(PeerTransport::Ipv4));
    assert_eq!(peer.remote_addr.as_deref(), Some("192.0.2.1:1234"));
    assert!(peer.last_seen.is_some());
    let peer = summary
        .peers
        .iter()
        .find(|peer| peer.endpoint_id == new_id)
        .unwrap();
    assert!(peer.connected);
    assert_eq!(peer.added_at, None);
    assert!(
        active
            .human_text()
            .contains("connected via relay (https://relay.example)")
    );

    for (state, heartbeat) in [
        (RuntimeState::Running, 0),
        (RuntimeState::Stopped, current_time_ms()),
    ] {
        runtime.state = state;
        runtime.heartbeat_at_ms = heartbeat;
        app.paths().save_runtime_status(share_id, &runtime).unwrap();
        let inactive = app.peers(None).unwrap();
        let summary = &inactive.shares[0];
        assert_eq!(summary.runtime, RuntimeState::Stopped);
        assert_eq!(summary.connected_peers, 0);
        let [peer] = summary.peers.as_slice() else {
            panic!("expected only the known peer");
        };
        assert_eq!(peer.endpoint_id, known_id);
        assert!(!peer.connected);
        assert_eq!(peer.transport, None);
        assert_eq!(peer.remote_addr, None);
        assert_eq!(peer.download_bytes_per_second, None);
        assert!(!inactive.human_text().contains("192.0.2.1"));
    }
}
