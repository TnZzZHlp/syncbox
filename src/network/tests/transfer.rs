use super::*;

#[test]
fn resized_partial_preserves_prefix_and_returns_a_zero_positioned_handle() {
    use std::io::Read as _;

    let temporary = TempDir::new().unwrap();
    let path = temporary.path().join("partial");
    fs::write(&path, b"prefix-tail").unwrap();
    let mut file = ensure_partial_file(&path, 6).unwrap();
    let mut content = Vec::new();
    file.read_to_end(&mut content).unwrap();
    assert_eq!(content, b"prefix");
}

#[test]
fn partial_creation_recovers_missing_parent_directories() {
    let temporary = TempDir::new().unwrap();
    let path = temporary.path().join("missing/nested/partial");
    let file = ensure_partial_file(&path, 0).unwrap();
    assert_eq!(file.metadata().unwrap().len(), 0);
    assert!(path.is_file());
}
