use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail, ensure};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::{
    manifest::MAX_MANIFEST_ENTRIES,
    storage::MANIFEST_MAX_BYTES,
    types::{ShareId, parse_endpoint_id},
};

mod ballot;
pub use ballot::{Ballot, Choice, Decision, tally};

pub const INACTIVITY_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_MEMBERS: usize = 64;
pub const MAX_HISTORY: usize = 1024;

pub const fn capacity_warning(entries: usize, bytes: u64) -> bool {
    entries >= MAX_MANIFEST_ENTRIES * 80 / 100 || bytes >= MANIFEST_MAX_BYTES * 80 / 100
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub(crate) share: ShareId,
    pub(crate) group: ShareId,
    pub(crate) seed: BTreeSet<String>,
    pub(crate) members: BTreeSet<String>,
    pub(crate) epoch: u64,
    pub(crate) history: Vec<Decision>,
    pub(crate) ballots: BTreeMap<String, Ballot>,
    pub(crate) seen: BTreeMap<String, u64>,
    pub(crate) hints: BTreeMap<String, Hint>,
    pub(crate) installing: Option<Install>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hint {
    pub(crate) digest: [u8; 32],
    pub(crate) pressure: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    pub(crate) digest: [u8; 32],
    pub(crate) after: [u8; 32],
}

impl Control {
    pub(crate) fn new(share: ShareId, seed: BTreeSet<String>, now: u64) -> Result<Self> {
        ensure!(
            !seed.is_empty() && seed.len() <= MAX_MEMBERS,
            "invalid peer roster size"
        );
        for peer in &seed {
            parse_endpoint_id(peer)?;
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"syncbox-equal-roster-v1\0");
        hash.update(share.as_bytes());
        for peer in &seed {
            hash.update(peer.as_bytes());
        }
        Ok(Self {
            share,
            group: ShareId(*hash.finalize().as_bytes()),
            epoch: 1,
            seen: seed.iter().map(|id| (id.clone(), now)).collect(),
            members: seed.clone(),
            seed,
            history: Vec::new(),
            ballots: BTreeMap::new(),
            hints: BTreeMap::new(),
            installing: None,
        })
    }

    pub(crate) const fn round(&self) -> usize {
        self.history.len()
    }

    pub(crate) fn active(&self, id: EndpointId) -> bool {
        self.members.contains(&id.to_string())
    }

    pub(crate) fn frozen(&self, local: EndpointId) -> bool {
        !self.active(local)
            || self.installing.is_some()
            || self.ballots.contains_key(&local.to_string())
    }

    pub(crate) fn validate(&self, share: ShareId) -> Result<()> {
        ensure!(
            self.share == share && self.history.len() <= MAX_HISTORY,
            "invalid P2P control state"
        );
        let initial = Self::new(share, self.seed.clone(), 0)?;
        ensure!(
            initial.group == self.group,
            "P2P roster fingerprint does not match"
        );
        let mut expected = initial.members;
        let mut epoch = 1;
        for (round, decision) in self.history.iter().enumerate() {
            decision.validate_shape(round, &expected)?;
            match &decision.choice {
                Choice::Retire(peer) => {
                    expected.remove(peer);
                }
                Choice::Compact(_) => epoch += 1,
                Choice::Reject => {}
            }
        }
        ensure!(
            expected == self.members && epoch == self.epoch,
            "invalid P2P control history"
        );
        ensure!(
            self.seen.keys().all(|id| self.members.contains(id))
                && self.hints.keys().all(|id| self.members.contains(id)),
            "invalid P2P observations"
        );
        ballot::validate_shapes(&self.ballots, self.round(), &self.members)?;
        if let Some(install) = self.installing {
            ensure!(
                self.history
                    .last()
                    .is_some_and(|decision| decision.choice == Choice::Compact(install.digest))
                    && install.digest != install.after,
                "invalid P2P checkpoint journal"
            );
        }
        Ok(())
    }

    pub(crate) fn record_ballot(&mut self, ballot: Ballot, verify: bool) -> Result<()> {
        ballot.validate_shape(self.round(), &self.members)?;
        if let Some(previous) = self.ballots.get(&ballot.voter) {
            ensure!(
                previous == &ballot,
                "peer sent conflicting ballots for a P2P round"
            );
            return Ok(());
        }
        if verify {
            ballot.verify(self.share, self.group)?;
        }
        self.ballots.insert(ballot.voter.clone(), ballot);
        Ok(())
    }

    pub(crate) fn vote(&mut self, key: &SecretKey, choice: Choice) -> Result<()> {
        let voter = key.public().to_string();
        ensure!(
            !self.ballots.contains_key(&voter) && self.round() < MAX_HISTORY,
            "already voted or P2P history is full"
        );
        self.record_ballot(
            Ballot::signed(self.share, self.group, self.round(), key, choice)?,
            false,
        )
    }

    pub(crate) fn approve_retirement(
        &mut self,
        key: &SecretKey,
        peer: EndpointId,
        now: u64,
    ) -> Result<()> {
        let peer = peer.to_string();
        ensure!(
            self.members.contains(&peer) && peer != key.public().to_string(),
            "cannot retire this peer"
        );
        ensure!(
            self.members.len() >= 3,
            "retiring this peer would lose the majority of the old roster"
        );
        if now.saturating_sub(*self.seen.get(&peer).unwrap_or(&now)) < INACTIVITY_MS {
            bail!("peer has not been inactive for 30 days");
        }
        self.vote(key, Choice::Retire(peer))
    }

    pub(crate) fn next_decision(&self) -> Option<Decision> {
        tally(&self.ballots, &self.members).map(|choice| Decision {
            choice,
            ballots: self.ballots.clone(),
        })
    }

    pub(crate) fn append(&mut self, decision: Decision, install: Option<Install>) -> Result<()> {
        ensure!(self.history.len() < MAX_HISTORY, "P2P history is full");
        if let Choice::Retire(peer) = &decision.choice {
            self.members.remove(peer);
            self.seen.remove(peer);
        }
        if matches!(decision.choice, Choice::Compact(_)) {
            self.epoch += 1;
        }
        self.history.push(decision);
        self.ballots.clear();
        self.hints.clear();
        self.installing = install;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
