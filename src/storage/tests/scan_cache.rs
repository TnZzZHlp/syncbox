use std::os::unix::fs::MetadataExt as _;

use super::*;

use crate::manifest::{ScanHashes, current_time_ms, scan_live_manifest};

#[test]
fn unchanged_scan_preserves_the_saved_cache() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("local");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"contents").unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share = ShareId::random();
    paths.ensure_share_layout(share).unwrap();
    let endpoint = iroh::SecretKey::generate().public();
    let now = current_time_ms() + 3_000;
    let mut hashes = ScanHashes::default();
    scan_live_manifest(&root, share, &endpoint, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes);
    let cache = paths.share_dir(share).join("scan-hashes");
    let before = fs::metadata(&cache).unwrap();
    assert_eq!(before.mode() & 0o777, 0o600);

    let mut hashes = paths.load_scan_hashes(share);
    scan_live_manifest(&root, share, &endpoint, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes);

    assert_eq!(before.ino(), fs::metadata(cache).unwrap().ino());
}

#[test]
fn a_corrupt_cache_is_ignored_and_rebuilt() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("local");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"contents").unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let share = ShareId::random();
    paths.ensure_share_layout(share).unwrap();
    let endpoint = iroh::SecretKey::generate().public();
    let now = current_time_ms() + 3_000;
    let mut hashes = ScanHashes::default();
    let before = scan_live_manifest(&root, share, &endpoint, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes);
    let cache = paths.share_dir(share).join("scan-hashes");
    let mut bytes = fs::read(&cache).unwrap();
    let digest = before.entries["file"].sha256.as_bytes();
    let offset = bytes
        .windows(digest.len())
        .position(|window| window == digest)
        .unwrap();
    bytes[offset] = if bytes[offset] == b'0' { b'1' } else { b'0' };
    fs::write(&cache, &bytes).unwrap();

    let mut hashes = paths.load_scan_hashes(share);
    let after = scan_live_manifest(&root, share, &endpoint, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes);

    assert_eq!(before.entries["file"].sha256, after.entries["file"].sha256);
    assert_ne!(fs::read(cache).unwrap(), bytes);
}
