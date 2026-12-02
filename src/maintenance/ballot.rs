use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use iroh::{SecretKey, Signature};
use serde::{Deserialize, Serialize};

use crate::types::{ShareId, parse_endpoint_id};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    Compact([u8; 32]),
    Retire(String),
    Reject,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ballot {
    pub(crate) voter: String,
    pub(crate) round: usize,
    pub(crate) choice: Choice,
    signature: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub(crate) choice: Choice,
    pub(crate) ballots: BTreeMap<String, Ballot>,
}

impl Ballot {
    pub(super) fn signed(
        share: ShareId,
        group: ShareId,
        round: usize,
        key: &SecretKey,
        choice: Choice,
    ) -> Result<Self> {
        let mut ballot = Self {
            voter: key.public().to_string(),
            round,
            choice,
            signature: String::new(),
        };
        ballot.signature = hex::encode(key.sign(&ballot.message(share, group)?).to_bytes());
        Ok(ballot)
    }

    fn message(&self, share: ShareId, group: ShareId) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "syncbox-p2p-ballot-v1",
            share,
            group,
            &self.voter,
            self.round,
            &self.choice,
        ))?)
    }

    pub(crate) fn verify(&self, share: ShareId, group: ShareId) -> Result<()> {
        let mut encoded = [0; 64];
        hex::decode_to_slice(&self.signature, &mut encoded)
            .context("invalid P2P ballot signature encoding")?;
        let signature = Signature::from_bytes(&encoded);
        parse_endpoint_id(&self.voter)?
            .verify(&self.message(share, group)?, &signature)
            .context("invalid P2P ballot signature")
    }

    pub(super) fn validate_shape(&self, round: usize, members: &BTreeSet<String>) -> Result<()> {
        ensure!(
            self.round == round && members.contains(&self.voter) && self.signature.len() == 128,
            "P2P ballot does not belong to this round or member"
        );
        if let Choice::Retire(peer) = &self.choice {
            ensure!(
                members.len() >= 3 && members.contains(peer) && *peer != self.voter,
                "invalid P2P retirement target"
            );
        }
        Ok(())
    }
}

impl Decision {
    pub(super) fn validate_shape(&self, round: usize, members: &BTreeSet<String>) -> Result<()> {
        validate_shapes(&self.ballots, round, members)?;
        ensure!(
            tally(&self.ballots, members).as_ref() == Some(&self.choice),
            "invalid P2P decision certificate"
        );
        Ok(())
    }

    pub(crate) fn verify(
        &self,
        share: ShareId,
        group: ShareId,
        round: usize,
        members: &BTreeSet<String>,
    ) -> Result<()> {
        self.validate_shape(round, members)?;
        for ballot in self.ballots.values() {
            ballot.verify(share, group)?;
        }
        Ok(())
    }
}

pub(super) fn validate_shapes(
    ballots: &BTreeMap<String, Ballot>,
    round: usize,
    members: &BTreeSet<String>,
) -> Result<()> {
    ensure!(ballots.len() <= members.len(), "too many P2P ballots");
    for (id, ballot) in ballots {
        ensure!(
            id == &ballot.voter,
            "P2P ballot key does not match its author"
        );
        ballot.validate_shape(round, members)?;
    }
    Ok(())
}

pub fn tally(ballots: &BTreeMap<String, Ballot>, members: &BTreeSet<String>) -> Option<Choice> {
    let first = ballots.values().next()?;
    let possible_compaction = matches!(&first.choice, Choice::Compact(_))
        && ballots.values().all(|vote| vote.choice == first.choice);
    if possible_compaction && ballots.len() == members.len() {
        return Some(first.choice.clone());
    }
    let mut possible_retirement = false;
    if members.len() >= 3 {
        for target in members {
            let candidate = Choice::Retire(target.clone());
            let agreed = ballots
                .values()
                .filter(|vote| &vote.voter != target && vote.choice == candidate)
                .count();
            if agreed == members.len() - 1 {
                return Some(candidate);
            }
            if ballots
                .values()
                .all(|vote| &vote.voter == target || vote.choice == candidate)
            {
                possible_retirement = true;
            }
        }
    }
    (!possible_compaction && !possible_retirement).then_some(Choice::Reject)
}
