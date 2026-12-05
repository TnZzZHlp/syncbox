use super::*;

#[cfg(unix)]
#[test]
fn dirty_scan_applies_file_and_subtree_changes_without_visiting_unrelated_paths() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    fs::create_dir(root.join("subdir")).unwrap();
    for name in [
        "modify",
        "delete",
        "rename-from",
        "subdir/gone",
        "unrelated",
    ] {
        fs::write(root.join(name), b"old").unwrap();
    }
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
    let untouched = before.entries["unrelated"].clone();

    for name in ["modify", "create", "subdir/nested", "unrelated"] {
        fs::write(root.join(name), b"new contents").unwrap();
    }
    fs::remove_file(root.join("delete")).unwrap();
    fs::remove_file(root.join("subdir/gone")).unwrap();
    fs::rename(root.join("rename-from"), root.join("rename-to")).unwrap();
    fs::write(root.join("invalid\\name"), b"a full scan would fail here").unwrap();

    let dirty = [
        "modify",
        "create",
        "delete",
        "rename-from",
        "rename-to",
        "subdir",
    ]
    .map(str::to_owned)
    .into();
    let after = scan_dirty_paths_using(
        &root,
        before,
        &endpoint,
        current_time_ms(),
        &dirty,
        &mut hashes,
        |_, input, _| super::super::scan::hash_file(input, &mut [0; 64]),
    )
    .unwrap();
    let digest = super::super::scan::hash_file(&b"new contents"[..], &mut [0; 64]).unwrap();
    for name in ["modify", "create", "subdir/nested"] {
        assert_eq!(after.entries[name].sha256, digest);
    }
    for name in ["delete", "rename-from", "subdir/gone"] {
        assert!(!after.entries.contains_key(name));
        assert!(!hashes.contains(name));
    }
    assert_eq!(after.entries["rename-to"].size, 3);
    assert_eq!(after.entries["unrelated"], untouched);
    assert!(!hashes.contains("modify"));
    assert!(hashes.contains("unrelated"));
}

#[cfg(unix)]
#[test]
fn dirty_child_does_not_follow_an_ancestor_replaced_by_a_symlink() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().canonicalize().unwrap().join("share");
    let outside = temporary.path().join("outside");
    fs::create_dir_all(root.join("dir")).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(root.join("dir/file"), b"inside").unwrap();
    fs::write(outside.join("file"), b"outside").unwrap();
    let share = ShareId::random();
    let endpoint = SecretKey::generate().public();
    let mut hashes = ScanHashes::default();
    let baseline =
        scan_live_manifest(&root, share, &endpoint, current_time_ms(), &mut hashes).unwrap();
    fs::remove_dir_all(root.join("dir")).unwrap();
    std::os::unix::fs::symlink("../outside", root.join("dir")).unwrap();
    let actual = scan_dirty_paths_using(
        &root,
        baseline,
        &endpoint,
        current_time_ms(),
        &["dir/file".to_owned()].into(),
        &mut hashes,
        |_, _, _| panic!("must not open the symlink's child"),
    )
    .unwrap();
    assert!(!actual.directories.contains_key("dir"));
    assert!(!actual.entries.contains_key("dir/file"));
    assert_eq!(actual.symlinks["dir"].target, "../outside");
}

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
