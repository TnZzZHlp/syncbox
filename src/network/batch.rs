pub const MAX_TRANSFER_FILES: usize = 1024;
pub const MAX_TRANSFER_BATCH_BYTES: u64 = 256 * 1024 * 1024;
pub const MIN_DURABILITY_BATCH_FILES: usize = 8;

#[derive(Default)]
pub struct TransferBatch {
    files: usize,
    bytes: u64,
}

impl TransferBatch {
    pub const fn try_add(&mut self, size: u64) -> bool {
        let bytes = self.bytes.saturating_add(size);
        if self.files == MAX_TRANSFER_FILES || (self.files > 0 && bytes > MAX_TRANSFER_BATCH_BYTES)
        {
            return false;
        }
        self.files += 1;
        self.bytes = bytes;
        true
    }
}
