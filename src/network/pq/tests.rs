use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

use super::*;

fn crypto(direction: Direction) -> RecordCipher {
    RecordCipher::new(&[7; 36], direction)
}

async fn encode(records: &[&[u8]]) -> Vec<u8> {
    let mut send = PqSendStream::new(Vec::new(), crypto(Direction::ClientToServer));
    for record in records {
        send.write_all(record).await.unwrap();
    }
    send.shutdown().await.unwrap();
    std::mem::take(send.inner_mut())
}

async fn decode(wire: &[u8], direction: Direction) -> (Vec<u8>, io::Result<usize>) {
    let mut recv = PqRecvStream::new(wire, crypto(direction));
    let mut data = Vec::new();
    let result = recv.read_to_end(&mut data).await;
    (data, result)
}

#[tokio::test]
async fn large_stream_spans_records_under_backpressure() {
    let message: Vec<_> = (0..=255_u8)
        .cycle()
        .take(MAX_RECORD_PLAINTEXT * 3 + 17)
        .collect();
    let (send, recv) = duplex(313);
    let mut send = PqSendStream::new(send, crypto(Direction::ClientToServer));
    let mut recv = PqRecvStream::new(recv, crypto(Direction::ClientToServer));
    let ((), data) = tokio::join!(
        async {
            send.write_all(&message).await.unwrap();
            send.flush().await.unwrap();
            send.shutdown().await.unwrap();
        },
        async {
            let mut data = Vec::new();
            recv.read_to_end(&mut data).await.unwrap();
            data
        },
    );
    assert_eq!(data, message);
}

#[tokio::test]
async fn empty_stream_has_an_authenticated_final_record() {
    let mut send = PqSendStream::new(Vec::new(), crypto(Direction::ClientToServer));
    assert_eq!(send.write(&[]).await.unwrap(), 0);
    send.shutdown().await.unwrap();
    send.shutdown().await.unwrap();
    let wire = send.inner_mut();
    assert_eq!(wire.len(), HEADER_LEN + TAG_LEN);
    assert_eq!(wire[0], FINAL);
    let (_, result) = decode(wire, Direction::ClientToServer).await;
    assert_eq!(result.unwrap(), 0);
}

#[tokio::test]
async fn ciphertext_from_the_other_direction_is_rejected_even_with_the_same_key() {
    let wire = encode(&[b"data"]).await;
    let (data, result) = decode(&wire, Direction::ServerToClient).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(data, [] as [u8; 0]);
}

#[tokio::test]
async fn tampered_ciphertext_is_not_exposed() {
    let mut wire = encode(&[b"data"]).await;
    wire[HEADER_LEN] ^= 1;
    let (data, result) = decode(&wire, Direction::ClientToServer).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(data, [] as [u8; 0]);
}

#[tokio::test]
async fn tampered_header_is_rejected() {
    let wire = encode(&[b"data"]).await;
    for (index, value) in [(0, FINAL), (2, 3)] {
        let mut modified = wire.clone();
        modified[index] = value;
        let (data, result) = decode(&modified, Direction::ClientToServer).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(data, [] as [u8; 0]);
    }
}

#[tokio::test]
async fn replayed_record_is_rejected() {
    let mut wire = encode(&[b"first", b"later"]).await;
    let end = HEADER_LEN + 5 + TAG_LEN;
    wire.copy_within(..end, end);
    let (data, result) = decode(&wire, Direction::ClientToServer).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(data, b"first");
}

#[tokio::test]
async fn reordered_records_are_rejected() {
    let wire = encode(&[b"first", b"later"]).await;
    let end = HEADER_LEN + 5 + TAG_LEN;
    let reordered = [&wire[end..2 * end], &wire[..end], &wire[2 * end..]].concat();
    let (data, result) = decode(&reordered, Direction::ClientToServer).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_eq!(data, [] as [u8; 0]);
}

#[tokio::test]
async fn transport_eof_does_not_substitute_for_final_record() {
    let wire = encode(&[b"complete data"]).await;
    for cut in [HEADER_LEN + TAG_LEN, 1] {
        let (data, result) = decode(&wire[..wire.len() - cut], Direction::ClientToServer).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(data, b"complete data");
    }
}

#[tokio::test]
async fn tampered_final_record_is_rejected() {
    let mut wire = encode(&[]).await;
    wire[HEADER_LEN] ^= 1;
    let (_, result) = decode(&wire, Direction::ClientToServer).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn exhausted_data_sequence_preserves_the_final_record() {
    let mut cipher = crypto(Direction::ClientToServer);
    cipher.seq = SEQ_LIMIT - 1;
    let mut send = PqSendStream::new(Vec::new(), cipher);
    assert_eq!(
        send.write_all(b"no room for data")
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    send.shutdown().await.unwrap();

    let mut cipher = crypto(Direction::ClientToServer);
    cipher.seq = SEQ_LIMIT - 1;
    let mut recv = PqRecvStream::new(send.inner_mut().as_slice(), cipher);
    assert_eq!(recv.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn batched_write_leaves_room_for_the_final_record() {
    let mut cipher = crypto(Direction::ClientToServer);
    cipher.seq = SEQ_LIMIT - 2;
    let data = vec![0xa5; MAX_RECORD_PLAINTEXT + 1];
    let mut send = PqSendStream::new(Vec::new(), cipher);
    assert_eq!(send.write(&data).await.unwrap(), MAX_RECORD_PLAINTEXT);
    assert!(send.write_all(&data[MAX_RECORD_PLAINTEXT..]).await.is_err());
    send.shutdown().await.unwrap();

    let mut cipher = crypto(Direction::ClientToServer);
    cipher.seq = SEQ_LIMIT - 2;
    let mut recv = PqRecvStream::new(send.inner_mut().as_slice(), cipher);
    let mut actual = Vec::new();
    recv.read_to_end(&mut actual).await.unwrap();
    assert_eq!(actual, data[..MAX_RECORD_PLAINTEXT]);
}

#[tokio::test]
async fn bytes_after_final_record_are_rejected() {
    let mut wire = encode(&[]).await;
    wire.push(0);
    let (_, result) = decode(&wire, Direction::ClientToServer).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
}
