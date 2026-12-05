use super::*;

fn file(size: u64) -> TransferFile {
    let hash = "0".repeat(64);
    TransferFile {
        path: hash.clone(),
        sha256: hash,
        size,
        offset: 0,
    }
}

#[test]
fn requests_require_unique_eligible_indexes() {
    let mut request = Request {
        files: vec![file(4 * 1024 * 1024)],
        delta: vec![0],
    };
    request.validate().unwrap();
    request.delta.push(0);
    assert!(request.validate().is_err());
    request.delta = vec![1];
    assert!(request.validate().is_err());
    request.delta = vec![0];
    request.files[0].offset = 1;
    assert!(request.validate().is_err());
}

#[test]
fn grants_require_requested_indexes_and_exact_lowercase_digests() {
    let size = 4 * 1024 * 1024;
    let request = Request {
        files: vec![file(size)],
        delta: vec![0],
    };
    let len = index_len(size).unwrap();
    let grant = |indexes| Grant {
        id: [0; 16],
        indexes,
    };
    assert_eq!(
        grant(vec![(0, "00".repeat(len))]).decode(&request).unwrap(),
        vec![(0, vec![0; len])]
    );
    for invalid in [
        vec![(0, "00".repeat(len - 1))],
        vec![(0, "AA".repeat(len))],
        vec![(1, "00".repeat(len))],
        vec![(0, "00".repeat(len)), (0, "00".repeat(len))],
    ] {
        assert!(grant(invalid).decode(&request).is_err());
    }
}
