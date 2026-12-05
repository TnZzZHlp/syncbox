use super::*;

#[test]
fn state_file_replacement_keeps_the_latest_complete_value() {
    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    paths.ensure_layout().unwrap();
    let path = paths.root().join("state.json");
    paths.write_file_atomically(&path, b"first", true).unwrap();
    paths.write_file_atomically(&path, b"second", true).unwrap();
    assert_eq!(fs::read(path).unwrap(), b"second");
}

#[test]
fn failed_streamed_state_write_preserves_the_previous_value() {
    let temporary = TempDir::new().unwrap();
    let path = temporary.path().join("state.json");
    atomic_write(&path, b"previous", true).unwrap();
    let result: Result<()> = atomic_write_with(&path, true, |file| {
        file.write_all(b"incomplete")?;
        bail!("interrupted serialization")
    });
    assert!(result.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"previous");
    assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 1);
}

#[test]
fn valid_causal_projection_larger_than_a_legacy_manifest_can_be_persisted() {
    use crate::{
        app::App,
        manifest::{MAX_MANIFEST_ENTRIES, causal::Value},
        storage::{Installation, MANIFEST_MAX_BYTES},
    };

    let temporary = TempDir::new().unwrap();
    let paths = DataPaths::from_root(temporary.path().join("data"));
    let app = App::with_paths(paths);
    let registered = app.init(&temporary.path().join("shared"), None).unwrap();
    let id = registered.share_id;
    let mut store = app.paths().load_causal(id).unwrap();
    let prefix = "x".repeat(189);
    for index in 0..MAX_MANIFEST_ENTRIES {
        store
            .state
            .change(
                store.writer,
                &format!("{prefix}{index:06}"),
                None,
                Some(Value::File {
                    size: 0,
                    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                        .to_owned(),
                    permissions: Some(0o644),
                }),
            )
            .unwrap();
    }
    let projection = store.state.project(registered.endpoint_id).manifest;
    app.paths().save_manifest(&projection).unwrap();
    assert!(serde_json::to_vec(&projection).unwrap().len() as u64 > MANIFEST_MAX_BYTES);
    store.installing = Some(Installation {
        id: crate::types::ShareId::random(),
        before: projection,
        observed: store.state.clone(),
        reconciled_through: 0,
        type_removals: std::collections::BTreeSet::new(),
    });
    app.paths().save_causal(id, &store).unwrap();
    drop(store);

    assert_eq!(
        app.paths().load_manifest(id).unwrap().entry_count(),
        MAX_MANIFEST_ENTRIES
    );
    assert_eq!(
        app.paths()
            .load_causal(id)
            .unwrap()
            .installing
            .unwrap()
            .before
            .entry_count(),
        MAX_MANIFEST_ENTRIES
    );
}

#[test]
fn oversized_manifest_write_does_not_replace_previous_state() {
    use super::super::atomic::atomic_write_json_bounded;

    let temporary = TempDir::new().unwrap();
    let path = temporary.path().join("manifest.json");
    atomic_write_json_bounded(&path, &"ok", true, 5).unwrap();
    assert!(atomic_write_json_bounded(&path, &"extra", true, 5).is_err());
    assert_eq!(fs::read(path).unwrap(), b"\"ok\"\n");
}
