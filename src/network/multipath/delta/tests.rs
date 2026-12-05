use std::fs;

use sha2::{Digest as _, Sha256};

use crate::{manifest::Manifest, network::tests::active_share, types::ShareId};

use super::*;

#[test]
fn missing_index_is_persisted_after_verifying_the_base() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("share");
    fs::create_dir(&root).unwrap();
    let id = ShareId::random();
    let share = active_share(
        &root,
        Manifest::empty(id, 0),
        iroh::SecretKey::from_bytes(&[31; 32]).public(),
    );
    let data = vec![3; 4 * 1024 * 1024 + 7];
    let size = data.len() as u64;
    let expected: Vec<u8> = data
        .chunks(CHUNK_BYTES as usize)
        .flat_map(|data| *blake3::hash(data).as_bytes())
        .collect();
    let hash = hex::encode(Sha256::digest(&data));
    let object = share.paths.object_path(id, &hash).unwrap();
    let mut incorrect = data.clone();
    incorrect[0] = 2;
    fs::write(&object, incorrect).unwrap();
    assert!(DeltaPlan::new(&share, &hash, size, size, &expected).is_none());
    assert!(share.paths.load_object_index(id, &hash, size).is_none());

    fs::write(object, data).unwrap();
    let plan = DeltaPlan::new(&share, &hash, size, size, &expected).unwrap();
    assert_eq!(plan.missing, [] as [u64; 0]);
    assert_eq!(
        share.paths.load_object_index(id, &hash, size),
        Some(expected)
    );
}

#[test]
fn assembly_reads_only_matching_base_ranges_and_downloaded_patches() {
    use std::io::Write as _;

    let chunk = u64::from(CHUNK_BYTES);
    let mut source = tempfile::tempfile().unwrap();
    source
        .write_all(&vec![1; 3 * CHUNK_BYTES as usize])
        .unwrap();
    let mut patch = tempfile::tempfile().unwrap();
    patch.seek(SeekFrom::Start(chunk)).unwrap();
    patch.write_all(&vec![2; CHUNK_BYTES as usize]).unwrap();
    patch.seek(SeekFrom::Start(3 * chunk)).unwrap();
    patch.write_all(&[3; 7]).unwrap();
    let base = DeltaBase {
        source,
        missing: vec![chunk, 3 * chunk],
        size: 3 * chunk + 7,
    };
    let mut actual = Vec::new();
    base.reader(&mut patch).read_to_end(&mut actual).unwrap();
    let mut expected = vec![1; 3 * CHUNK_BYTES as usize];
    expected[CHUNK_BYTES as usize..2 * CHUNK_BYTES as usize].fill(2);
    expected.extend_from_slice(&[3; 7]);
    assert_eq!(actual, expected);
}

#[test]
fn diff_skips_equal_aligned_chunks_but_not_a_changed_tail_length() {
    let chunk = u64::from(CHUNK_BYTES);
    let base = [1; 4 * blake3::OUT_LEN];
    let mut target = base;
    target[blake3::OUT_LEN] = 2;
    assert_eq!(
        missing_offsets(&base, 3 * chunk + 1, &target, 4 * chunk),
        [chunk, 3 * chunk]
    );
}
