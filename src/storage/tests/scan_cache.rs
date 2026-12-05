use super::*;

use crate::{
    app::App,
    manifest::{ScanHashes, current_time_ms, scan_live_manifest},
};

#[test]
fn unchanged_scan_does_not_append_to_the_wal() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("local");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"contents").unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let init = app.init(&root, None).unwrap();
    let share = init.share_id;
    let paths = app.paths().with_share_database(share).unwrap();
    let now = current_time_ms() + 3_000;
    let mut hashes = ScanHashes::default();
    scan_live_manifest(&root, share, &init.endpoint_id, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes).unwrap();
    let wal = paths.share_dir(share).join("state.db-wal");
    let size = fs::metadata(&wal).unwrap().len();
    assert!(size > 0);

    let mut hashes = paths.load_scan_hashes(share);
    scan_live_manifest(&root, share, &init.endpoint_id, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes).unwrap();
    assert_eq!(size, fs::metadata(wal).unwrap().len());
}

#[test]
fn a_corrupt_cache_is_ignored_and_rebuilt() {
    let temporary = TempDir::new().unwrap();
    let root = temporary.path().join("local");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"contents").unwrap();
    let app = App::with_paths(DataPaths::from_root(temporary.path().join("data")));
    let init = app.init(&root, None).unwrap();
    let share = init.share_id;
    let paths = app.paths();
    let now = current_time_ms() + 3_000;
    let mut hashes = ScanHashes::default();
    scan_live_manifest(&root, share, &init.endpoint_id, now, &mut hashes).unwrap();
    paths.save_scan_hashes(share, &mut hashes).unwrap();
    rusqlite::Connection::open(paths.share_database(share))
        .unwrap()
        .execute("UPDATE scan_hashes SET sha256 = 'not a hash'", [])
        .unwrap();

    let mut loaded = paths.load_scan_hashes(share);
    assert!(loaded.entries().is_empty());
    scan_live_manifest(&root, share, &init.endpoint_id, now, &mut loaded).unwrap();
    paths.save_scan_hashes(share, &mut loaded).unwrap();
    assert!(paths.load_scan_hashes(share).entries() == hashes.entries());
}
