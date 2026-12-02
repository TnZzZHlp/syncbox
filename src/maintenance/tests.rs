use std::collections::BTreeSet;

use iroh::SecretKey;

use crate::types::ShareId;

use super::{Ballot, Choice, Control, INACTIVITY_MS, capacity_warning, tally};

#[test]
fn serialized_capacity_warning_triggers_at_eighty_percent() {
    let threshold = crate::storage::MANIFEST_MAX_BYTES * 80 / 100;
    assert!(!capacity_warning(1, threshold - 1));
    assert!(capacity_warning(1, threshold));
}

#[test]
fn retirement_needs_the_old_majority_and_every_remaining_peer() {
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let missing = SecretKey::generate().public();
    let two: BTreeSet<_> = [a.public(), missing]
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let mut state = Control::new(ShareId::random(), two.clone(), 0).unwrap();
    assert!(
        state
            .approve_retirement(&a, missing, INACTIVITY_MS)
            .is_err()
    );
    let mut roster = two;
    roster.insert(b.public().to_string());
    let mut state = Control::new(state.share, roster, 0).unwrap();
    assert!(
        state
            .approve_retirement(&a, missing, INACTIVITY_MS - 1)
            .is_err()
    );
    state
        .approve_retirement(&a, missing, INACTIVITY_MS)
        .unwrap();
    assert!(state.next_decision().is_none());
    state
        .approve_retirement(&b, missing, INACTIVITY_MS)
        .unwrap();
    assert_eq!(
        state.next_decision().unwrap().choice,
        Choice::Retire(missing.to_string())
    );
}

#[test]
fn two_network_partitions_cannot_each_commit_a_retirement() {
    let keys: Vec<_> = (0..4).map(|_| SecretKey::generate()).collect();
    let ids: Vec<_> = keys.iter().map(iroh::SecretKey::public).collect();
    let mut left = Control::new(
        ShareId::random(),
        ids.iter().map(ToString::to_string).collect(),
        0,
    )
    .unwrap();
    let mut right = left.clone();
    for key in &keys[..2] {
        left.approve_retirement(key, ids[2], INACTIVITY_MS).unwrap();
    }
    for key in &keys[2..] {
        right
            .approve_retirement(key, ids[0], INACTIVITY_MS)
            .unwrap();
    }
    assert!(left.next_decision().is_none());
    assert!(right.next_decision().is_none());
    for ballot in right.ballots.into_values() {
        left.record_ballot(ballot, true).unwrap();
    }
    assert_eq!(left.next_decision().unwrap().choice, Choice::Reject);
}

#[test]
fn ballot_is_bound_to_the_signed_choice_and_roster() {
    let key = SecretKey::generate();
    let id = key.public().to_string();
    let mut state = Control::new(ShareId::random(), BTreeSet::from([id.clone()]), 0).unwrap();
    state.vote(&key, Choice::Compact([7; 32])).unwrap();
    let mut tampered = state.ballots[&id].clone();
    assert!(tampered.verify(state.share, ShareId::random()).is_err());
    tampered.choice = Choice::Compact([8; 32]);
    assert!(tampered.verify(state.share, state.group).is_err());
}

#[test]
fn different_checkpoint_votes_abort_without_unanimity() {
    let a = SecretKey::generate();
    let b = SecretKey::generate();
    let roster = BTreeSet::from([a.public().to_string(), b.public().to_string()]);
    let mut state = Control::new(ShareId::random(), roster, 0).unwrap();
    state.vote(&a, Choice::Compact([1; 32])).unwrap();
    assert!(state.next_decision().is_none());
    state.vote(&b, Choice::Compact([2; 32])).unwrap();
    assert_eq!(state.next_decision().unwrap().choice, Choice::Reject);
}

#[test]
fn subsets_of_one_vote_per_member_never_prove_conflicting_decisions() {
    let keys: Vec<_> = (0..4).map(|_| SecretKey::generate()).collect();
    let roster: BTreeSet<_> = keys.iter().map(|key| key.public().to_string()).collect();
    let state = Control::new(ShareId::random(), roster, 0).unwrap();
    let possibilities: Vec<Vec<_>> = keys
        .iter()
        .map(|key| {
            let voter = key.public().to_string();
            [
                Choice::Reject,
                Choice::Compact([1; 32]),
                Choice::Compact([2; 32]),
            ]
            .into_iter()
            .chain(
                state
                    .members
                    .iter()
                    .filter(|peer| **peer != voter)
                    .cloned()
                    .map(Choice::Retire),
            )
            .map(|choice| Ballot::signed(state.share, state.group, 0, key, choice).unwrap())
            .collect()
        })
        .collect();
    let base = possibilities[0].len();
    for mut assignment in 0..base.pow(4) {
        let completed: Vec<_> = possibilities
            .iter()
            .map(|choices| {
                let ballot = &choices[assignment % base];
                assignment /= base;
                ballot
            })
            .collect();
        let mut outcome = None;
        for mask in 1..(1_u32 << completed.len()) {
            let subset = completed
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, ballot)| (ballot.voter.clone(), (*ballot).clone()))
                .collect();
            if let Some(decision) = tally(&subset, &state.members) {
                assert!(
                    outcome
                        .as_ref()
                        .is_none_or(|expected| expected == &decision)
                );
                outcome = Some(decision);
            }
        }
    }
}
