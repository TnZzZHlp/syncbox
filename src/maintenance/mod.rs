use std::collections::BTreeMap;

use anyhow::{Result, bail};
use iroh::EndpointId;
use rand::RngExt as _;
use serde::{Deserialize, Serialize};

use crate::types::{ShareId, parse_endpoint_id};

mod checkpoint;
mod retirement;
#[cfg(test)]
mod tests;

pub use checkpoint::{Checkpoint, ManifestAck, capacity_warning};
pub use retirement::{Approval, INACTIVITY_MS};

pub const MAX_MEMBERS: usize = 64;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Management {
    pub(crate) share_id: ShareId,
    pub(crate) owner: String,
    pub(crate) group: ShareId,
    pub(crate) epoch: u64,
    pub(crate) checkpoint: Option<Checkpoint>,
    pub(crate) installing: bool,
    pub(crate) authority: Option<Authority>,
    pub(crate) approval: Option<Approval>,
    pub(crate) admission: Option<ShareId>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub(crate) members: BTreeMap<String, Member>,
    pub(crate) retirement: Option<retirement::Retirement>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub(crate) seen_at_ms: u64,
    pub(crate) retired: bool,
    pub(crate) ack: Option<ManifestAck>,
    pub(crate) admission: Option<ShareId>,
}

impl Management {
    pub(crate) fn owner(share_id: ShareId, owner: EndpointId) -> Self {
        Self {
            authority: Some(Authority::default()),
            ..Self::replica(share_id, owner, ShareId(rand::rng().random()), true)
        }
    }

    pub(crate) fn replica(
        share_id: ShareId,
        owner: EndpointId,
        group: ShareId,
        initialized: bool,
    ) -> Self {
        Self {
            share_id,
            owner: owner.to_string(),
            group,
            epoch: u64::from(initialized),
            checkpoint: None,
            installing: false,
            authority: None,
            approval: None,
            admission: None,
        }
    }

    pub(crate) fn validate(&self, share_id: ShareId) -> Result<()> {
        if self.share_id != share_id {
            bail!("management state belongs to another share");
        }
        parse_endpoint_id(&self.owner)?;
        if self.installing && self.checkpoint.is_none()
            || self
                .checkpoint
                .as_ref()
                .is_some_and(|checkpoint| !checkpoint.valid_for(self.epoch))
            || (self.authority.is_some()
                && (self.epoch == 0 || self.approval.is_some() || self.admission.is_some()))
        {
            bail!("invalid management epoch");
        }
        if let Some(approval) = &self.approval {
            parse_endpoint_id(&approval.peer)?;
        }
        if let Some(authority) = &self.authority {
            authority.validate(&self.owner, self.epoch)?;
        }
        Ok(())
    }

    pub(crate) fn role(&self, local: EndpointId) -> Result<bool> {
        let is_owner = parse_endpoint_id(&self.owner)? == local;
        if is_owner != self.authority.is_some() {
            bail!("management role does not match the local device identity");
        }
        Ok(is_owner)
    }

    pub(crate) fn authority_mut(&mut self) -> Result<&mut Authority> {
        self.authority
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("only the management owner can change membership"))
    }

    pub(crate) fn add(
        &mut self,
        peer: EndpointId,
        now_ms: u64,
        admission: Option<ShareId>,
    ) -> Result<()> {
        let peer = peer.to_string();
        if self.owner == peer {
            bail!("the owner is already a member");
        }
        let authority = self.authority_mut()?;
        if let Some(existing) = authority.members.get(&peer) {
            if !existing.retired || admission.is_none() || admission == existing.admission {
                bail!("device is already enrolled or needs a new admission code");
            }
        } else if authority.members.len() >= MAX_MEMBERS {
            bail!("management member limit reached");
        }
        authority.members.insert(
            peer,
            Member {
                seen_at_ms: now_ms,
                retired: false,
                ack: None,
                admission,
            },
        );
        authority.invalidate_membership();
        Ok(())
    }
}

impl Authority {
    fn validate(&self, owner: &str, epoch: u64) -> Result<()> {
        if self.members.len() > MAX_MEMBERS || self.members.contains_key(owner) {
            bail!("invalid managed membership");
        }
        for (id, member) in &self.members {
            parse_endpoint_id(id)?;
            if member
                .ack
                .as_ref()
                .is_some_and(|ack| member.retired || ack.epoch != epoch)
            {
                bail!("invalid checkpoint acknowledgement");
            }
        }
        if let Some(retirement) = &self.retirement {
            retirement.validate(self)?;
        }
        Ok(())
    }

    pub(crate) fn invalidate_membership(&mut self) {
        self.retirement = None;
        self.clear_acks();
    }

    pub(crate) fn clear_acks(&mut self) {
        for member in self.members.values_mut() {
            member.ack = None;
        }
    }
}
