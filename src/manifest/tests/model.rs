use super::*;

#[test]
fn cached_hlc_authors_still_reject_invalid_keys() {
    let valid = HlcTimestamp {
        wall_ms: 1,
        counter: 0,
        author: *SecretKey::from_bytes(&[2; 32]).public().as_bytes(),
    };
    assert!(validate_timestamp(&valid).is_ok());
    assert!(validate_timestamp(&valid).is_ok());
    let invalid_author = (0_u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| EndpointId::from_bytes(bytes).is_err())
        .expect("some compressed points are invalid");
    let invalid = HlcTimestamp {
        author: invalid_author,
        ..valid
    };
    assert!(validate_timestamp(&invalid).is_err());
    assert!(validate_timestamp(&invalid).is_err());
    for index in 0_u64..300 {
        let mut seed = [0_u8; 32];
        seed[..8].copy_from_slice(&index.to_le_bytes());
        let author = HlcTimestamp {
            author: *SecretKey::from_bytes(&seed).public().as_bytes(),
            ..valid
        };
        validate_timestamp(&author).unwrap();
    }
    VALID_AUTHORS.with(|authors| assert_eq!(authors.borrow().len(), MAX_CACHED_AUTHORS));
    assert!(validate_timestamp(&invalid).is_err());
}

#[test]
fn shared_ancestor_validation_still_rejects_new_blocking_prefixes() {
    let share_id = ShareId([99; 32]);
    let version = HlcTimestamp {
        wall_ms: 1,
        counter: 0,
        author: *SecretKey::from_bytes(&[100; 32]).public().as_bytes(),
    };
    let file = ManifestEntry {
        size: 1,
        modified_at_ns: 0,
        sha256: "a".repeat(64),
        permissions: None,
        version,
    };
    for blocker in ["root/a", "root/ab", "root/é"] {
        for kind in 0..3 {
            let mut manifest = Manifest::empty(share_id, 1);
            manifest.entries.insert("root/0".to_owned(), file.clone());
            manifest
                .entries
                .insert(format!("{blocker}/child"), file.clone());
            manifest.directories.insert(
                "root/z/dir".to_owned(),
                DirectoryEntry {
                    permissions: None,
                    version,
                },
            );
            manifest.validate(share_id).unwrap();
            match kind {
                0 => {
                    manifest.entries.insert(blocker.to_owned(), file.clone());
                }
                1 => {
                    manifest.symlinks.insert(
                        blocker.to_owned(),
                        SymlinkEntry {
                            target: "target".to_owned(),
                            version,
                        },
                    );
                }
                _ => {
                    manifest
                        .tombstones
                        .insert(blocker.to_owned(), Tombstone { version });
                }
            }
            assert!(manifest.validate(share_id).is_err());
        }
    }
}
