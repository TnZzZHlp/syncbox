use super::*;
use crate::network::tests::config;

#[tokio::test]
async fn handshake_derives_matching_keys_for_both_directions() {
    let (config, client, server) = config();
    let handshake = ClientHandshake::new(&config, &client, &server);
    let hello = ClientHello::read(&mut handshake.hello.encode().as_slice())
        .await
        .unwrap();
    let (reply, server_keys) = hello.respond(&config, &client, &server).unwrap();
    let reply = ServerHello::read(&mut reply.encode().as_slice())
        .await
        .unwrap();
    let client_keys = handshake
        .complete(&reply, &config, &client, &server)
        .unwrap();

    let message = b"same plaintext in both directions";
    let mut client_send = PqSendStream::new(Vec::new(), client_keys.c2s);
    let mut server_send = PqSendStream::new(Vec::new(), server_keys.s2c);
    for sender in [&mut client_send, &mut server_send] {
        sender.write_all(message).await.unwrap();
        sender.shutdown().await.unwrap();
    }
    let client_wire = client_send.inner_mut();
    let server_wire = server_send.inner_mut();
    assert_ne!(client_wire, server_wire);
    let mut server_recv = PqRecvStream::new(client_wire.as_slice(), server_keys.c2s);
    let mut client_recv = PqRecvStream::new(server_wire.as_slice(), client_keys.s2c);
    for receiver in [&mut server_recv, &mut client_recv] {
        let mut plaintext = Vec::new();
        receiver.read_to_end(&mut plaintext).await.unwrap();
        assert_eq!(plaintext, message);
    }
}

#[test]
fn directions_have_independent_keys() {
    let (config, client, server) = config();
    let hello = ClientHandshake::new(&config, &client, &server).hello;
    let transcript = Transcript::new(&config, &client, &server, &hello);
    let material = transcript.key_material(&[5; 32].into(), &[6; 32]);
    assert!(material[..32] != material[36..68]);
}

#[test]
fn authentication_proof_is_bound_to_each_share() {
    let (config, client, server) = config();
    let mut hello = ClientHandshake::new(&config, &client, &server).hello;
    let mut other = config;
    other.share_id = ShareId([8; 32]);
    hello.share_id = other.share_id;
    assert_eq!(
        hello
            .respond(&other, &client, &server)
            .err()
            .unwrap()
            .to_string(),
        "sync client authentication failed"
    );
}

#[tokio::test]
async fn tampered_encapsulation_key_is_rejected_before_encapsulation() {
    let (config, client, server) = config();
    let mut hello = ClientHandshake::new(&config, &client, &server)
        .hello
        .encode();
    hello[HEADER_LENGTH + 32 * 3 + 17] ^= 1;
    let hello = ClientHello::read(&mut hello.as_slice()).await.unwrap();
    assert_eq!(
        hello
            .respond(&config, &client, &server)
            .err()
            .unwrap()
            .to_string(),
        "sync client authentication failed"
    );
}

#[tokio::test]
async fn tampered_kem_ciphertext_is_rejected_before_decapsulation() {
    let (config, client, server) = config();
    let handshake = ClientHandshake::new(&config, &client, &server);
    let (reply, _) = handshake.hello.respond(&config, &client, &server).unwrap();
    let mut reply = reply.encode();
    reply[HEADER_LENGTH + 32 * 4 + 17] ^= 1;
    let reply = ServerHello::read(&mut reply.as_slice()).await.unwrap();
    assert_eq!(
        handshake
            .complete(&reply, &config, &client, &server)
            .err()
            .unwrap()
            .to_string(),
        "sync server authentication failed"
    );
}
