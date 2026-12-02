use std::collections::BTreeSet;

use anyhow::{Result, bail};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

use crate::types::{ShareId, parse_endpoint_id};

use super::Authority;

pub const INACTIVITY_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const APPROVAL_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub(crate) peer: String,
    pub(crate) proposal: ShareId,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub(crate) approval: Approval,
    pub(crate) issued_at_ms: u64,
    pub(crate) approved_by: BTreeSet<String>,
}

impl Retirement {
    pub(super) fn validate(&self, authority: &Authority) -> Result<()> {
        let target = &self.approval.peer;
        parse_endpoint_id(target)?;
        if authority.members.get(target).is_none_or(|m| m.retired)
            || self
                .approved_by
                .iter()
                .any(|id| id == target || authority.members.get(id).is_none_or(|m| m.retired))
        {
            bail!("invalid retirement proposal membership");
        }
        Ok(())
    }

    const fn expired(&self, now_ms: u64) -> bool {
        now_ms < self.issued_at_ms || now_ms - self.issued_at_ms >= APPROVAL_AGE_MS
    }
}

impl Authority {
    pub(crate) fn observe(&mut self, peer: &str, vote: Option<&Approval>, now_ms: u64) {
        if let Some(member) = self.members.get_mut(peer).filter(|m| !m.retired) {
            member.seen_at_ms = member.seen_at_ms.max(now_ms);
            if self
                .retirement
                .as_ref()
                .is_some_and(|r| r.approval.peer == peer || r.expired(now_ms))
            {
                self.retirement = None;
            } else if let (Some(retirement), Some(vote)) = (&mut self.retirement, vote)
                && &retirement.approval == vote
            {
                retirement.approved_by.insert(peer.to_owned());
            }
        }
    }

    pub(crate) fn propose(&mut self, peer: EndpointId, now_ms: u64) -> Result<ShareId> {
        let peer = peer.to_string();
        self.require_inactive(&peer, now_ms)?;
        let proposal = ShareId::random();
        self.retirement = Some(Retirement {
            approval: Approval { peer, proposal },
            issued_at_ms: now_ms,
            approved_by: BTreeSet::new(),
        });
        Ok(proposal)
    }

    pub(crate) fn retire(&mut self, proposal: ShareId, now_ms: u64) -> Result<String> {
        let retirement = self
            .retirement
            .as_ref()
            .filter(|r| r.approval.proposal == proposal && !r.expired(now_ms))
            .ok_or_else(|| anyhow::anyhow!("no matching active retirement proposal"))?;
        let peer = &retirement.approval.peer;
        self.require_inactive(peer, now_ms)?;
        if self.members.iter().any(|(id, member)| {
            id != peer && !member.retired && !retirement.approved_by.contains(id)
        }) {
            bail!("not all remaining members have approved the retirement");
        }
        let peer = peer.clone();
        self.members
            .get_mut(&peer)
            .expect("validated retirement candidate")
            .retired = true;
        self.invalidate_membership();
        Ok(peer)
    }

    fn require_inactive(&self, peer: &str, now_ms: u64) -> Result<()> {
        let member = self
            .members
            .get(peer)
            .filter(|m| !m.retired)
            .ok_or_else(|| anyhow::anyhow!("device is not an active member"))?;
        if now_ms.saturating_sub(member.seen_at_ms) < INACTIVITY_MS {
            bail!("device has not been inactive for 30 days");
        }
        Ok(())
    }
}
