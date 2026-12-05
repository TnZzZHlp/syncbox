use super::*;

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
