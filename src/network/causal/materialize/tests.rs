use std::io::Write as _;

use iroh::SecretKey;
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

use crate::network::tests::active_share;

use super::*;

#[test]
fn corrupt_payload_leaves_the_entire_prepared_batch_unpublished() {
    let temp = TempDir::new().unwrap();
    let root = temp.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        SecretKey::from_bytes(&[32; 32]).public(),
    );
    let data = b"good";
    let hash = hex::encode(Sha256::digest(data));
    share
        .paths
        .write_object(id, &hash, |file| Ok(file.write_all(data)?))
        .unwrap();
    let bad_hash = hex::encode(Sha256::digest(b"evil"));
    share
        .causal_object_checks
        .write_verified(&share, &bad_hash, |file| Ok(file.write_all(b"evil")?))
        .unwrap();
    share
        .paths
        .write_object(id, &bad_hash, |file| Ok(file.write_all(data)?))
        .unwrap();
    let paths: Vec<_> = (0..MIN_DURABILITY_BATCH_FILES)
        .map(|index| index.to_string())
        .collect();
    let files = paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let sha256 = if index + 1 == paths.len() {
                bad_hash.clone()
            } else {
                hash.clone()
            };
            (
                path.as_str(),
                Value::File {
                    sha256,
                    size: data.len() as u64,
                    permissions: None,
                },
                None,
            )
        })
        .collect();

    let error = install_files(&share, &root, id, files).unwrap_err();

    assert!(error.is::<super::super::ContentMismatch>());
    assert!(fs::read_dir(&root).unwrap().next().is_none());
}
