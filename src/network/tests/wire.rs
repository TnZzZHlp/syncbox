use super::*;

#[test]
fn transfer_description_rejects_multiple_files_over_the_byte_limit() {
    let files = [
        TransferFile {
            path: "full".to_owned(),
            sha256: "a".repeat(64),
            size: MAX_TRANSFER_BATCH_BYTES,
            offset: 0,
        },
        TransferFile {
            path: "extra".to_owned(),
            sha256: "b".repeat(64),
            size: 1,
            offset: 0,
        },
    ];
    assert!(validate_transfer_file_shapes(&files).is_err());
}
