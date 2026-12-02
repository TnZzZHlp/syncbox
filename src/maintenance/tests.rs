use iroh::SecretKey;

use crate::types::ShareId;

use super::{INACTIVITY_MS, Management, capacity_warning};

#[test]
fn serialized_capacity_warning_triggers_at_eighty_percent() {
    let threshold = crate::storage::MANIFEST_MAX_BYTES * 80 / 100;
    assert!(!capacity_warning(1, threshold - 1));
    assert!(capacity_warning(1, threshold));
}

#[test]
fn retirement_needs_each_remaining_members_approval() {
    let mut state = Management::owner(ShareId::random(), SecretKey::generate().public());
    let candidate = SecretKey::generate().public();
    let member = SecretKey::generate().public();
    state.add(candidate, 0, None).unwrap();
    state.add(member, 0, None).unwrap();
    let authority = state.authority_mut().unwrap();
    assert!(authority.propose(candidate, INACTIVITY_MS - 1).is_err());
    let proposal = authority.propose(candidate, INACTIVITY_MS).unwrap();
    assert!(authority.retire(proposal, INACTIVITY_MS).is_err());
    let approval = authority.retirement.as_ref().unwrap().approval.clone();
    authority.observe(&member.to_string(), Some(&approval), INACTIVITY_MS);
    assert_eq!(
        authority.retire(proposal, INACTIVITY_MS).unwrap(),
        candidate.to_string()
    );
}

#[test]
fn direct_contact_cancels_a_retirement_proposal() {
    let mut state = Management::owner(ShareId::random(), SecretKey::generate().public());
    let candidate = SecretKey::generate().public();
    state.add(candidate, 0, None).unwrap();
    let authority = state.authority_mut().unwrap();
    let proposal = authority.propose(candidate, INACTIVITY_MS).unwrap();
    authority.observe(&candidate.to_string(), None, INACTIVITY_MS + 1);
    assert!(authority.retire(proposal, INACTIVITY_MS + 1).is_err());
    assert!(!authority.members[&candidate.to_string()].retired);
}
