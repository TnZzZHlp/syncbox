use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::{
    manifest::{MAX_MANIFEST_ENTRIES, Manifest},
    storage::MANIFEST_MAX_BYTES,
};

use super::Management;

const WARNING_PERCENT: usize = 80;

pub const fn capacity_warning(entries: usize, bytes: u64) -> bool {
    entries >= MAX_MANIFEST_ENTRIES * WARNING_PERCENT / 100
        || bytes >= MANIFEST_MAX_BYTES * WARNING_PERCENT as u64 / 100
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestAck {
    pub(crate) epoch: u64,
    pub(crate) digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub(crate) before: ManifestAck,
    pub(crate) after: [u8; 32],
}

impl Checkpoint {
    pub(crate) fn new(epoch: u64, digest: [u8; 32], compacted: &Manifest) -> Self {
        Self {
            before: ManifestAck { epoch, digest },
            after: compacted.sync_digest_after_validation(),
        }
    }

    pub(super) fn valid_for(self, epoch: u64) -> bool {
        self.before.epoch > 0
            && self.before.epoch.checked_add(1) == Some(epoch)
            && self.before.digest != self.after
    }
}

impl Management {
    pub(crate) fn can_reclaim(&self, digest: [u8; 32]) -> bool {
        let ack = ManifestAck {
            epoch: self.epoch,
            digest,
        };
        !self.installing
            && self.authority.as_ref().is_some_and(|authority| {
                authority
                    .members
                    .values()
                    .all(|member| member.retired || member.ack == Some(ack))
            })
    }

    pub(crate) fn begin_checkpoint(&mut self, checkpoint: Checkpoint) -> Result<()> {
        let next = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("management epoch overflow"))?;
        if self.installing || !checkpoint.valid_for(next) {
            bail!("checkpoint does not advance the current management epoch");
        }
        self.checkpoint = Some(checkpoint);
        self.installing = true;
        self.epoch = next;
        if let Some(authority) = &mut self.authority {
            authority.clear_acks();
        }
        Ok(())
    }
}
