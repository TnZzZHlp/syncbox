use super::*;

#[cfg(any(unix, windows))]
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
    let before = scan_live_manifest(
        &root,
        share,
        &endpoint,
        current_time_ms() + 3_000,
        &mut hashes,
    )
    .unwrap();
    let replacement = temporary.path().join("replacement");
    fs::write(&replacement, b"new").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&replacement)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    fs::rename(&replacement, &file).unwrap();
    let after = scan_live_manifest(
        &root,
        share,
        &endpoint,
        current_time_ms() + 3_000,
        &mut hashes,
    )
    .unwrap();

    assert_eq!(
        before.entries["file"].modified_at_ns,
        after.entries["file"].modified_at_ns
    );
    assert_ne!(before.entries["file"].sha256, after.entries["file"].sha256);
}

#[cfg(any(unix, windows))]
#[test]
fn live_scan_uses_the_cached_digest_without_reading_an_unchanged_file() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let file = root.join("file");
    fs::write(&file, b"contents").unwrap();
    #[cfg(unix)]
    let stamp = crate::types::FileStamp::new(&fs::metadata(file).unwrap()).unwrap();
    #[cfg(windows)]
    let stamp = {
        use crate::manifest::scan::windows::{hash_cache_supported, read_stamp};

        let source = LocalRoot::open(&root).unwrap();
        if !hash_cache_supported(&source) {
            return;
        }
        read_stamp(&source, "file").unwrap()
    };
    let sentinel = "0".repeat(64);
    let mut hashes = ScanHashes::default();
    hashes.update(
        0,
        [("file".into(), (stamp, sentinel.clone()))].into(),
        Vec::new(),
        &std::collections::BTreeMap::new(),
    );

    let manifest = scan_live_manifest(
        &root,
        ShareId::random(),
        &SecretKey::generate().public(),
        current_time_ms() + 3_000,
        &mut hashes,
    )
    .unwrap();

    assert_eq!(manifest.entries["file"].sha256, sentinel);
}

#[cfg(unix)]
#[test]
fn live_scan_rehashes_after_size_and_mtime_change() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let file = root.join("file");
    fs::write(&file, b"old").unwrap();
    let share = ShareId::random();
    let endpoint = SecretKey::generate().public();
    let mut hashes = ScanHashes::default();
    let before = scan_live_manifest(
        &root,
        share,
        &endpoint,
        current_time_ms() + 3_000,
        &mut hashes,
    )
    .unwrap();

    fs::write(&file, b"new contents").unwrap();
    fs::File::open(file)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
        .unwrap();
    let after = scan_live_manifest(
        &root,
        share,
        &endpoint,
        current_time_ms() + 3_000,
        &mut hashes,
    )
    .unwrap();

    assert_eq!(after.entries["file"].size, 12);
    assert_ne!(before.entries["file"].sha256, after.entries["file"].sha256);
}

#[cfg(unix)]
#[test]
fn live_scan_does_not_use_a_racy_stamp() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let file = root.join("file");
    fs::write(&file, b"contents").unwrap();
    let stamp = crate::types::FileStamp::new(&fs::metadata(file).unwrap()).unwrap();
    let sentinel = "0".repeat(64);
    let mut hashes = ScanHashes::default();
    hashes.update(
        0,
        [("file".into(), (stamp, sentinel.clone()))].into(),
        Vec::new(),
        &std::collections::BTreeMap::new(),
    );

    let manifest = scan_live_manifest(
        &root,
        ShareId::random(),
        &SecretKey::generate().public(),
        current_time_ms(),
        &mut hashes,
    )
    .unwrap();

    assert_ne!(manifest.entries["file"].sha256, sentinel);
    assert!(hashes.get("file", stamp).is_none());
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
