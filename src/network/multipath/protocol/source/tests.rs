use super::*;

#[test]
fn cached_handle_serves_concurrent_positioned_reads() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap();
    let chunk = CHUNK_BYTES as usize;
    let mut bytes = vec![17; chunk + 7];
    bytes[chunk..].fill(19);
    std::fs::write(path.join("object"), bytes).unwrap();
    let file = TransferFile {
        path: "object".into(),
        sha256: "0".repeat(64),
        offset: 0,
        size: u64::from(CHUNK_BYTES) + 7,
    };
    let sources = Sources::default();
    let source = sources.get(&path, &file, 3).unwrap();
    std::thread::scope(|scope| {
        for (offset, byte) in [(u64::from(CHUNK_BYTES), 19), (0, 17)] {
            let path = &path;
            let file = &file;
            let sources = &sources;
            scope.spawn(move || {
                let key = ChunkKey::at(3, file, offset).unwrap();
                let mut data = Vec::new();
                sources.read(path, file, key, &mut data).unwrap();
                assert_eq!(data, vec![byte; key.length as usize]);
            });
        }
    });
    assert!(Arc::ptr_eq(&source, &sources.get(&path, &file, 3).unwrap()));
}
