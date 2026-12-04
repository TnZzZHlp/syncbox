use super::*;

#[cfg(unix)]
#[test]
fn live_scan_does_not_reuse_hash_after_replacement_with_same_mtime_and_size() {
    let temporary = TempDir::new().unwrap();
    let file = temporary.path().join("file");
    fs::write(&file, b"old").unwrap();
    let modified = fs::metadata(&file).unwrap().modified().unwrap();
    let share = ShareId([28; 32]);
    let endpoint = SecretKey::from_bytes(&[29; 32]).public();
    let mut hashes = ScanHashes::default();
    let root = temporary.path().canonicalize().unwrap();
    let before = scan_live_manifest(&root, share, &endpoint, 1, &mut hashes).unwrap();
    let replacement = temporary.path().join("replacement");
    fs::write(&replacement, b"new").unwrap();
    fs::File::open(&replacement)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    fs::rename(&replacement, &file).unwrap();
    let after = scan_live_manifest(&root, share, &endpoint, 2, &mut hashes).unwrap();

    assert_eq!(
        before.entries["file"].modified_at_ns,
        after.entries["file"].modified_at_ns
    );
    assert_ne!(before.entries["file"].sha256, after.entries["file"].sha256);
}

#[cfg(unix)]
#[test]
fn scanner_tracks_symlink_targets_without_following_them() {
    let temporary = TempDir::new().unwrap();
    let target = "../outside";
    std::os::unix::fs::symlink(target, temporary.path().join("link")).unwrap();
    let manifest = scan_live_manifest(
        temporary.path(),
        ShareId::random(),
        &SecretKey::generate().public(),
        1,
        &mut ScanHashes::default(),
    )
    .unwrap();
    assert_eq!(manifest.symlinks["link"].target, target);
    assert!(manifest.entries.is_empty());
}
