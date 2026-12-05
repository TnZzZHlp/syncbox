use std::io::Read;

use anyhow::{Result, ensure};

pub const CHUNK_BYTES: u32 = 256 * 1024;
pub const MAX_INDEX_BYTES: usize = 512 * 1024;
const MIN_FILE_BYTES: u64 = 4 * 1024 * 1024;
const DIGEST_BYTES: usize = blake3::OUT_LEN;

pub fn index_len(size: u64) -> Option<usize> {
    let count = size.div_ceil(u64::from(CHUNK_BYTES));
    (size >= MIN_FILE_BYTES && count <= (MAX_INDEX_BYTES / DIGEST_BYTES) as u64)
        .then(|| usize::try_from(count).expect("bounded chunk count") * DIGEST_BYTES)
}

pub fn read_index(mut input: impl Read, size: u64) -> Result<Vec<u8>> {
    let mut index = IndexBuilder::new(size).expect("indexable file size");
    let mut buffer = vec![0; CHUNK_BYTES as usize];
    let mut remaining = size;
    while remaining != 0 {
        let count = usize::try_from(remaining.min(u64::from(CHUNK_BYTES)))?;
        input.read_exact(&mut buffer[..count])?;
        index.update(&buffer[..count]);
        remaining -= count as u64;
    }
    let mut extra = [0];
    ensure!(
        input.read(&mut extra)? == 0,
        "chunk source grew while indexing"
    );
    Ok(index.finish())
}

pub struct IndexBuilder {
    hashes: Vec<u8>,
    hasher: blake3::Hasher,
    used: usize,
}

impl IndexBuilder {
    pub(crate) fn new(size: u64) -> Option<Self> {
        Some(Self {
            hashes: Vec::with_capacity(index_len(size)?),
            hasher: blake3::Hasher::new(),
            used: 0,
        })
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let count = (CHUNK_BYTES as usize - self.used).min(data.len());
            self.hasher.update(&data[..count]);
            self.used += count;
            data = &data[count..];
            if self.used == CHUNK_BYTES as usize {
                self.push_hash();
            }
        }
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.used != 0 {
            self.push_hash();
        }
        self.hashes
    }

    fn push_hash(&mut self) {
        self.hashes
            .extend_from_slice(self.hasher.finalize().as_bytes());
        self.hasher.reset();
        self.used = 0;
    }
}
