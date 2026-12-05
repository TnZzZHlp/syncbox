use super::*;

#[test]
fn valid_transfer_partial_resumes_and_survives_verification() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("share");
    fs::create_dir(&root).unwrap();
    let share_id = ShareId([30; 32]);
    let endpoint = SecretKey::from_bytes(&[31; 32]).public();
    let share = active_share(&root, Manifest::empty(share_id, 0), endpoint);
    let bytes = b"valid data";
    let file = TransferFile {
        path: "file.txt".to_owned(),
        sha256: hex::encode(Sha256::digest(bytes)),
        size: bytes.len() as u64,
        offset: 0,
    };
    let partial = partial_path(&share, &file.path, &file.sha256);
    fs::write(&partial, &bytes[..5]).unwrap();

    assert_eq!(
        partial_size(&share, &file.path, &file.sha256, file.size).unwrap(),
        5
    );
    fs::write(&partial, bytes).unwrap();
    copy_partial(&partial, &file, &mut std::io::sink()).unwrap();
    assert!(partial.exists());
}

#[cfg(unix)]
#[test]
fn invalid_transfer_partial_is_removed_after_hash_mismatch() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("share");
    fs::create_dir(&root).unwrap();
    let share_id = ShareId([32; 32]);
    let endpoint = SecretKey::from_bytes(&[33; 32]).public();
    let share = active_share(&root, Manifest::empty(share_id, 0), endpoint);
    let bytes = b"valid data";
    let file = TransferFile {
        path: "file.txt".to_owned(),
        sha256: hex::encode(Sha256::digest(bytes)),
        size: bytes.len() as u64,
        offset: 0,
    };
    let partial = partial_path(&share, &file.path, &file.sha256);
    fs::write(&partial, b"corrupt!!!").unwrap();

    let error = copy_partial(&partial, &file, &mut std::io::sink()).unwrap_err();

    assert!(format!("{error:#}").contains("file.txt"));
    assert!(!partial.exists());
    assert_eq!(
        partial_size(&share, &file.path, &file.sha256, file.size).unwrap(),
        0
    );
}

#[cfg(unix)]
#[test]
fn matching_permission_bits_do_not_allow_a_symbolic_link() {
    let temporary = TempDir::new().unwrap();
    let target = temporary.path().join("target");
    let link = temporary.path().join("link");
    fs::write(&target, b"content").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mode = fs::symlink_metadata(&link).unwrap().permissions().mode() & 0o7777;
    assert!(set_permissions(&link, u16::try_from(mode).unwrap(), false).is_err());
}

#[test]
fn unfiltered_pkarr_candidates_keep_direct_addresses() {
    let data = EndpointData::from_iter([
        TransportAddr::Ip("192.0.2.1:443".parse().unwrap()),
        TransportAddr::Relay("https://relay.example.com".parse().unwrap()),
    ]);
    assert_eq!(
        data.apply_filter(&AddrFilter::unfiltered()).addrs().count(),
        2
    );
}
