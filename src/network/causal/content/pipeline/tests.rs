use super::{super::hash_buffer, *};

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

    let mut index = IndexBuilder::new(size).unwrap();
    let actual = copy_pipelined(
        input.as_slice(),
        &mut output,
        size,
        Some(&mut index),
        &mut buffer,
    )
    .unwrap();
    let expected_index: Vec<_> = input
        .chunks(crate::chunk_hashes::CHUNK_BYTES as usize)
        .flat_map(|chunk| *blake3::hash(chunk).as_bytes())
        .collect();

    assert_eq!((actual, index.finish()), (expected, expected_index));
    assert_eq!(output, input);
}
