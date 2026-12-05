use super::*;

#[test]
fn pipelined_capture_hashes_a_partial_tail_in_order() {
    let size = MIN_PARALLEL_BYTES + 7;
    let mut input = vec![0; usize::try_from(size).unwrap()];
    for (i, chunk) in input
        .chunks_mut(crate::network::HASH_BUFFER_BYTES)
        .enumerate()
    {
        chunk.fill(u8::try_from(i).unwrap());
    }
    let expected = hex::encode(Sha256::digest(&input));
    let mut output = Vec::new();
    let mut buffer = hash_buffer(size);

    let actual = copy_scanned(input.as_slice(), &mut output, size, None, &mut buffer).unwrap();

    assert_eq!(actual, expected);
    assert_eq!(output, input);
}
