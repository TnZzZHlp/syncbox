use serde_json::json;

use super::*;

#[test]
fn runtime_status_accepts_legacy_status_without_peer_connections() {
    let mut value = serde_json::to_value(RuntimeStatus::stopped(0)).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("peer_connections")
        .unwrap();
    value["connected_peers"] = json!(2);
    let status: RuntimeStatus = serde_json::from_value(value).unwrap();
    status.validate().unwrap();
    assert_eq!(status.connected_peers, 2);
    assert_eq!(status.peer_connections, [] as [PeerConnectionSnapshot; 0]);
}

#[test]
fn runtime_status_validates_peer_connection_records() {
    let mut status = RuntimeStatus::stopped(0);
    status.connected_peers = 1;
    status.peer_connections.push(PeerConnectionSnapshot {
        endpoint_id: iroh::SecretKey::generate().public().to_string(),
        transport: PeerTransport::Ipv6,
        remote_addr: Some("[2001:db8::1]:443".to_owned()),
        download_bytes_per_second: None,
    });
    status.validate().unwrap();

    let value = serde_json::to_value(&status).unwrap();
    for (field, invalid) in [
        ("endpoint_id", json!("invalid")),
        ("remote_addr", json!("192.0.2.1:443")),
        ("remote_addr", json!(null)),
        ("transport", json!("pending")),
    ] {
        let mut invalid_record = value.clone();
        invalid_record["peer_connections"][0][field] = invalid;
        let invalid_status: RuntimeStatus = serde_json::from_value(invalid_record).unwrap();
        assert!(invalid_status.validate().is_err(), "{field}");
    }
    let mut unknown = value;
    unknown["peer_connections"][0]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<RuntimeStatus>(unknown).is_err());

    status.peer_connections[0].transport = PeerTransport::Relay;
    status.peer_connections[0].remote_addr = Some("https://relay.example:8443".to_owned());
    status.validate().unwrap();
    status.peer_connections[0].remote_addr =
        Some("https://user:password@relay.example/token?key=1".to_owned());
    assert!(status.validate().is_err());
    status.peer_connections[0].remote_addr = Some("https://relay.example".to_owned());
    status
        .peer_connections
        .push(status.peer_connections[0].clone());
    assert!(status.validate().is_err());
    status.connected_peers = 2;
    assert!(status.validate().is_err());
}
