use std::collections::HashSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::{
    manifest::validate_manifest_path,
    types::{MAX_KNOWN_PEERS, parse_endpoint_id},
};

use super::{
    batch::{MAX_TRANSFER_FILES, TransferBatch},
    multipath::BatchId,
};

pub(super) const SESSION_MODE_BYTES: usize = 1024;
pub(super) const MAX_CONTROL_FRAME_BYTES: usize = 96 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum SessionMode {
    Causal { version: u16 },
    ChunkData { batch: BatchId },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferFile {
    pub(crate) path: String,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) offset: u64,
}

pub fn validate_transfer_file_shapes(files: &[TransferFile]) -> Result<()> {
    if files.len() > MAX_TRANSFER_FILES {
        bail!("network transfer contains too many files");
    }
    let mut unique = HashSet::with_capacity(files.len());
    let mut batch = TransferBatch::default();
    for file in files {
        validate_manifest_path(&file.path)?;
        validate_sha256(&file.sha256)?;
        if file.offset > file.size {
            bail!("network transfer resume offset exceeds file size");
        }
        if !unique.insert(&file.path) {
            bail!("network transfer contains duplicate file paths");
        }
        if !batch.try_add(file.size) {
            bail!("network transfer exceeds its batch byte limit");
        }
    }
    Ok(())
}

fn validate_sha256(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("network transfer hash must be 64 lowercase hexadecimal characters");
    }
    Ok(())
}

pub fn validate_wire_peers(peers: &[String]) -> Result<()> {
    if peers.len() > MAX_KNOWN_PEERS {
        bail!("network peer list is too large");
    }
    let mut unique = HashSet::new();
    for peer in peers {
        parse_endpoint_id(peer)?;
        if !unique.insert(peer) {
            bail!("network peer list contains duplicates");
        }
    }
    Ok(())
}
