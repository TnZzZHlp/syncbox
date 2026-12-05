use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{
    chunk_hashes::{MAX_INDEX_BYTES, index_len},
    manifest::causal::State,
    network::{
        multipath::{BatchId, DeltaPlan, REQUEST_BYTES},
        state::ActiveShare,
        wire::{TransferFile, validate_transfer_file_shapes},
    },
};

pub(super) const REQUEST_FRAME_BYTES: usize = REQUEST_BYTES + 8 * 1024;
pub(super) const GRANT_FRAME_BYTES: usize = MAX_INDEX_BYTES * 2 + 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) files: Vec<TransferFile>,
    delta: Vec<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub(super) id: BatchId,
    indexes: Vec<(usize, String)>,
}

pub(super) struct Base {
    hash: String,
    size: u64,
}

pub(super) fn bases(
    share: &ActiveShare,
    local: &State,
    remote: &State,
    needed: &BTreeMap<&str, u64>,
) -> HashMap<String, Base> {
    let projection = local.project(share.local_endpoint_id);
    let mut bases = HashMap::new();
    for (path, sha256, size) in remote.file_versions() {
        if let Some(base) = projection.manifest.entries.get(path)
            && sha256 != base.sha256
            && needed.contains_key(sha256)
            && index_len(size).is_some()
            && index_len(base.size).is_some()
        {
            bases.entry(sha256.to_owned()).or_insert_with(|| Base {
                hash: base.sha256.clone(),
                size: base.size,
            });
        }
    }
    bases
}

impl Request {
    pub(super) fn new(files: Vec<TransferFile>, bases: &HashMap<String, Base>) -> Self {
        let delta = files
            .iter()
            .enumerate()
            .filter_map(|(i, file)| {
                (eligible(file) && bases.contains_key(&file.sha256)).then_some(i)
            })
            .collect();
        Self { files, delta }
    }

    pub(super) fn validate(&self) -> Result<()> {
        validate_transfer_file_shapes(&self.files)?;
        ensure!(
            self.delta.len() <= self.files.len()
                && self.delta.windows(2).all(|pair| pair[0] < pair[1])
                && self
                    .delta
                    .iter()
                    .all(|&i| self.files.get(i).is_some_and(eligible)),
            "invalid delta index request"
        );
        Ok(())
    }
}

impl Grant {
    pub(super) fn new(share: &ActiveShare, id: BatchId, request: &Request) -> Self {
        let indexes = request
            .delta
            .iter()
            .filter_map(|&i| {
                let file = &request.files[i];
                let data =
                    share
                        .paths
                        .load_object_index(share.share_id, &file.sha256, file.size)?;
                Some((i, hex::encode(data)))
            })
            .collect();
        Self { id, indexes }
    }

    pub(super) fn decode(self, request: &Request) -> Result<Vec<(usize, Vec<u8>)>> {
        ensure!(
            self.indexes.len() <= request.delta.len()
                && self.indexes.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "invalid delta index order or count"
        );
        self.indexes
            .into_iter()
            .map(|(i, index)| {
                ensure!(
                    request.delta.binary_search(&i).is_ok(),
                    "unsolicited delta index"
                );
                let file = &request.files[i];
                ensure!(
                    index_len(file.size).is_some_and(|len| index.len() == len * 2)
                        && index
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                    "invalid delta index length or digest"
                );
                Ok((i, hex::decode(index)?))
            })
            .collect()
    }
}

pub(super) fn plan(
    share: &ActiveShare,
    request: &Request,
    indexes: Vec<(usize, Vec<u8>)>,
    bases: &HashMap<String, Base>,
) -> HashMap<String, DeltaPlan> {
    indexes
        .into_iter()
        .filter_map(|(i, index)| {
            let file = &request.files[i];
            let base = &bases[&file.sha256];
            let plan = DeltaPlan::new(share, &base.hash, base.size, file.size, &index)?;
            Some((file.sha256.clone(), plan))
        })
        .collect()
}

fn eligible(file: &TransferFile) -> bool {
    file.offset == 0 && index_len(file.size).is_some()
}

#[cfg(test)]
mod tests;
