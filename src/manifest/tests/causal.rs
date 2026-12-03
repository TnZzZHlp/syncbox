use super::*;
use crate::manifest::causal::{State, Value};

#[test]
fn projection_preserves_unicode_aliases_as_platform_appropriate() {
    let share = ShareId([1; 32]);
    let writer = ShareId([2; 32]);
    let endpoint = SecretKey::from_bytes(&[4; 32]).public();
    let composed = "caf\u{e9}";
    let decomposed = "cafe\u{301}";
    let mut state = State::empty(share);
    for (parent, child) in [(composed, "first"), (decomposed, "second")] {
        for path in [parent.to_owned(), format!("{parent}/{child}")] {
            state
                .change(
                    writer,
                    &path,
                    None,
                    Some(Value::Directory { permissions: None }),
                )
                .unwrap();
        }
    }

    let projection = state.project(endpoint);
    #[cfg(target_os = "macos")]
    {
        use crate::manifest::causal::LocalPaths;

        assert!(projection.visible.contains_key(decomposed));
        assert!(
            projection
                .visible
                .contains_key(&format!("{decomposed}/second"))
        );
        let paths = LocalPaths::new(&projection.manifest).unwrap();
        assert_eq!(paths.find(composed), Some(decomposed));
        assert_eq!(
            paths.find(&format!("{composed}/second")),
            Some(format!("{decomposed}/second").as_str())
        );
        assert_eq!(
            paths.wire_path(&format!("{composed}/new/child")),
            format!("{decomposed}/new/child")
        );
        assert_eq!(
            state
                .conflicts(&projection)
                .map(|item| item.0)
                .collect::<Vec<_>>(),
            [composed, &format!("{composed}/first")]
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(projection.visible.len(), 4);
        assert_eq!(state.conflicts(&projection).count(), 0);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn projection_keeps_the_wire_spelling_used_as_a_relative_link_target() {
    use crate::manifest::causal::{LocalPaths, local_spelling_key, with_wire_spellings};

    let share = ShareId([14; 32]);
    let writer = ShareId([15; 32]);
    let endpoint = SecretKey::from_bytes(&[16; 32]).public();
    let name = "\u{1d160}";
    let normalized = local_spelling_key(name);
    assert!(normalized.len() > name.len());
    let mut state = State::empty(share);
    state
        .change(
            writer,
            name,
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    state
        .change(
            writer,
            "link",
            None,
            Some(Value::Symlink {
                target: name.to_owned(),
            }),
        )
        .unwrap();

    let target = state.project(endpoint).manifest;
    assert!(target.directories.contains_key(name));
    assert_eq!(target.symlinks["link"].target, name);
    assert_eq!(
        LocalPaths::new(&target).unwrap().find(&normalized),
        Some(name)
    );

    let mut scan = target.clone();
    let entry = scan.directories.remove(name).unwrap();
    scan.directories.insert(normalized.into_owned(), entry);
    let persisted = with_wire_spellings(scan, &[&target]).unwrap();
    assert!(persisted.directories.contains_key(name));
    assert_eq!(persisted.symlinks["link"].target, name);
}

#[cfg(target_os = "macos")]
#[test]
fn edited_replacement_directory_and_new_child_keep_the_target_wire_spelling() {
    use crate::manifest::causal::LocalPaths;

    let share = ShareId([17; 32]);
    let writer = ShareId([18; 32]);
    let endpoint = SecretKey::from_bytes(&[19; 32]).public();
    let composed = "caf\u{e9}";
    let decomposed = "cafe\u{301}";
    let mut state = State::empty(share);
    state
        .change(
            writer,
            "parent",
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    let observed_name = format!("parent/{decomposed}");
    state
        .change(
            writer,
            &observed_name,
            None,
            Some(Value::File {
                size: 0,
                sha256: "0".repeat(64),
                permissions: None,
            }),
        )
        .unwrap();
    let observed = state.project(endpoint);
    state
        .change(
            writer,
            &observed_name,
            Some(observed.visible[&observed_name]),
            None,
        )
        .unwrap();
    let target_name = format!("parent/{composed}");
    state
        .change(
            writer,
            &target_name,
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    let target = state.project(endpoint).manifest;
    let observed_paths = LocalPaths::new(&observed.manifest).unwrap();
    let target_paths = LocalPaths::new(&target).unwrap();

    let edited = Value::Directory {
        permissions: Some(0o700),
    };
    let parent_wire = observed_paths.reconciled_wire_path(&observed_name, &target_paths, &edited);
    state
        .change(writer, &parent_wire, None, Some(edited))
        .unwrap();

    let scanned = format!("{observed_name}/new");
    let child = Value::Directory { permissions: None };
    let child_wire = observed_paths.reconciled_wire_path(&scanned, &target_paths, &child);
    state
        .change(writer, &child_wire, None, Some(child))
        .unwrap();

    let projected = state.project(endpoint);
    assert_eq!(
        projected.manifest.directories[&target_name].permissions,
        Some(0o700)
    );
    assert!(
        projected
            .visible
            .contains_key(&format!("{target_name}/new"))
    );
}

#[test]
fn complete_states_converge_under_duplicate_and_reordered_merges() {
    let share = ShareId([1; 32]);
    let writer_a = ShareId([2; 32]);
    let writer_b = ShareId([3; 32]);
    let endpoint = SecretKey::from_bytes(&[4; 32]).public();
    let mut original = State::empty(share);
    original
        .change(
            writer_a,
            "folder",
            None,
            Some(Value::Directory { permissions: None }),
        )
        .unwrap();
    let dot = original.project(endpoint).visible["folder"];
    let mut deletion = original.clone();
    deletion
        .change(writer_a, "folder", Some(dot), None)
        .unwrap();
    let mut offline = original.clone();
    offline
        .change(
            writer_b,
            "folder",
            Some(dot),
            Some(Value::Directory {
                permissions: Some(0o750),
            }),
        )
        .unwrap();

    let forward = deletion.merge(&original).unwrap().merge(&offline).unwrap();
    let reverse = offline.merge(&original.merge(&deletion).unwrap()).unwrap();
    assert_eq!(forward, reverse);
    assert_eq!(forward.merge(&forward).unwrap(), forward);
    assert_eq!(forward.version_count(), 1);
    assert_eq!(
        forward.project(endpoint).manifest.directories["folder"].permissions,
        Some(0o750)
    );
}

#[test]
fn resolving_a_conflict_is_not_undone_by_an_older_replica() {
    let share = ShareId([7; 32]);
    let writer_a = ShareId([8; 32]);
    let writer_b = ShareId([9; 32]);
    let endpoint = SecretKey::from_bytes(&[10; 32]).public();
    let mut a = State::empty(share);
    let mut b = State::empty(share);
    a.change(
        writer_a,
        "folder",
        None,
        Some(Value::Directory {
            permissions: Some(0o700),
        }),
    )
    .unwrap();
    b.change(
        writer_b,
        "folder",
        None,
        Some(Value::Directory {
            permissions: Some(0o755),
        }),
    )
    .unwrap();
    let mixed = a.merge(&b).unwrap();
    let mut resolved = mixed.clone();
    resolved
        .resolve(
            writer_a,
            "folder",
            Some(a.project(endpoint).visible["folder"]),
        )
        .unwrap();
    let merged = mixed.merge(&resolved).unwrap();
    assert_eq!(merged.version_count(), 1);
    assert_eq!(
        merged.project(endpoint).manifest.directories["folder"].permissions,
        Some(0o700)
    );
}
