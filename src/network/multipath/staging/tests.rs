use sha2::{Digest as _, Sha256};

use crate::{
    chunk_hashes::CHUNK_BYTES, manifest::Manifest, network::tests::active_share, types::ShareId,
};

use super::*;

#[test]
fn changed_staged_prefix_is_not_promoted() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("share");
    fs::create_dir(&root).unwrap();
    let share = active_share(
        &root,
        Manifest::empty(ShareId::random(), 0),
        iroh::SecretKey::from_bytes(&[31; 32]).public(),
    );
    let bytes = vec![37; CHUNK_BYTES as usize];
    let chunks = 128;
    let mut digest = Sha256::new();
    for _ in 0..chunks {
        digest.update(&bytes);
    }
    let file = TransferFile {
        path: "object".into(),
        sha256: hex::encode(digest.finalize()),
        offset: 0,
        size: u64::from(CHUNK_BYTES) * chunks,
    };
    let mut staged = StagedFile::new(&share, file.clone()).unwrap();
    for i in 0..chunks {
        let key = ChunkKey::at(0, &file, i * u64::from(CHUNK_BYTES)).unwrap();
        staged.write(key, &bytes).unwrap();
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .open(&staged.partial)
        .unwrap();
    output.write_all(&[38]).unwrap();
    output
        .set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    let result = staged.prepare(&share, false);
    assert!(
        result
            .err()
            .unwrap()
            .is::<crate::network::transfer::PartialHashMismatch>()
    );
}
