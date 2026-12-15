use super::*;
use crate::manifest::scan::{UnstableFile, hash_file, transient};

#[test]
fn only_transient_file_errors_are_recoverable() {
    use std::io::{Error, ErrorKind};
    for (error, expected) in [
        (Error::from(ErrorKind::PermissionDenied), false),
        (Error::from(ErrorKind::NotFound), true),
        (Error::from_raw_os_error(32), cfg!(windows)),
        (Error::from_raw_os_error(33), cfg!(windows)),
        (Error::other("lock"), false),
    ] {
        assert_eq!(
            transient(&anyhow::Error::new(error).context("opening")),
            expected
        );
    }
    assert!(transient(
        &anyhow::Error::new(UnstableFile).context("hashing")
    ));
}

#[test]
fn partial_scans_retain_locked_files_and_index_siblings() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let endpoint = SecretKey::generate().public();
    let mut hashes = ScanHashes::default();
    fs::create_dir(root.join("dir")).unwrap();
    fs::write(root.join("dir/old"), "before").unwrap();
    let before = scan_live_manifest(
        &root,
        ShareId::random(),
        &endpoint,
        current_time_ms() + 3000,
        &mut hashes,
    )
    .unwrap();
    let cached = hashes.contains("dir/old");
    for name in ["old", "new", "sibling"] {
        fs::write(root.join("dir").join(name), "after").unwrap();
    }
    let paths = ["dir".to_owned()].into();
    let hash = |path: &str, input: &mut fs::File, _| match path {
        "dir/old" => Err(anyhow::Error::new(UnstableFile)),
        "dir/new" => Err(std::io::Error::from(std::io::ErrorKind::NotFound).into()),
        _ => hash_file(input, &mut [0; 64]),
    };
    for dirty in [false, true] {
        let result = if dirty {
            scan_dirty_paths_using(&root, &before, &endpoint, 0, &paths, &mut hashes, hash)
        } else {
            scan_live_manifest_using(&root, &before, &endpoint, 0, &mut hashes, hash)
        }
        .unwrap();
        assert_eq!(result.skipped.len(), 2);
        assert_eq!(
            result.manifest.entries["dir/old"],
            before.entries["dir/old"]
        );
        assert_eq!(hashes.contains("dir/old"), cached);
        assert!(!result.manifest.entries.contains_key("dir/new"));
        assert!(result.manifest.entries.contains_key("dir/sibling"));
        assert!(result.manifest.tombstones.is_empty());
    }
    let ok = scan_dirty_paths_using(
        &root,
        &before,
        &endpoint,
        0,
        &paths,
        &mut hashes,
        |_, file, _| hash_file(file, &mut [0; 64]),
    )
    .unwrap();
    assert!(ok.skipped.is_empty());
    assert_eq!(ok.manifest.entries.len(), 3);
    assert_eq!(ok.manifest.entries["dir/old"].size, 5);
}

#[test]
fn ignored_subtrees_preserve_projection_without_hashing() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let endpoint = SecretKey::generate().public();
    let mut hashes = ScanHashes::default();
    fs::create_dir(root.join("cache")).unwrap();
    fs::write(root.join("cache/file"), "original").unwrap();
    let before = scan_live_manifest(&root, ShareId::random(), &endpoint, 0, &mut hashes).unwrap();
    fs::write(root.join(".syncboxignore"), "cache/\n*.tmp").unwrap();
    for path in ["cache/file", "cache/new", "~$report.xlsx", "new.tmp"] {
        fs::write(root.join(path), "changed").unwrap();
    }
    let hash = |path: &str, file: &mut fs::File, _| {
        assert_eq!(path, ".syncboxignore");
        hash_file(file, &mut [0; 64])
    };
    let paths = ["cache/file", "new.tmp", "~$report.xlsx", ".syncboxignore"]
        .map(str::to_owned)
        .into();
    for output in [
        scan_live_manifest_using(&root, &before, &endpoint, 0, &mut hashes, hash).unwrap(),
        scan_dirty_paths_using(&root, &before, &endpoint, 0, &paths, &mut hashes, hash).unwrap(),
    ] {
        assert!(output.skipped.is_empty());
        assert_eq!(output.manifest.entries.len(), 2);
        assert_eq!(
            output.manifest.entries["cache/file"],
            before.entries["cache/file"]
        );
    }
    fs::write(root.join("tracked.tmp"), "before").unwrap();
    fs::remove_file(root.join(".syncboxignore")).unwrap();
    let tracked = scan_live_manifest(&root, ShareId::random(), &endpoint, 0, &mut hashes).unwrap();
    fs::write(root.join(".syncboxignore"), "*.tmp\n").unwrap();
    fs::remove_file(root.join("tracked.tmp")).unwrap();
    let removed = ["tracked.tmp".to_owned()].into();
    for output in [
        scan_live_manifest_using(&root, &tracked, &endpoint, 0, &mut hashes, |_, f, _| {
            hash_file(f, &mut [0; 64])
        })
        .unwrap(),
        scan_dirty_paths_using(
            &root,
            &tracked,
            &endpoint,
            0,
            &removed,
            &mut hashes,
            |_, f, _| hash_file(f, &mut [0; 64]),
        )
        .unwrap(),
    ] {
        assert!(!output.manifest.entries.contains_key("tracked.tmp"));
    }
}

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
        &before,
        &endpoint,
        current_time_ms(),
        &dirty,
        &mut hashes,
        |_, input, _| super::super::scan::hash_file(input, &mut [0; 64]),
    )
    .unwrap()
    .manifest;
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
        &baseline,
        &endpoint,
        current_time_ms(),
        &["dir/file".to_owned()].into(),
        &mut hashes,
        |_, _, _| panic!("must not open the symlink's child"),
    )
    .unwrap()
    .manifest;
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
