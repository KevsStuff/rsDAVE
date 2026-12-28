use crate::mls;
use rsdave::session::{CommitOutcome, Session, SessionError};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use tls_codec::{Serialize, VLBytes};
struct Authority(mls::Authority);
impl std::ops::Deref for Authority {
    type Target = mls::Authority;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Authority {
    fn new() -> Self {
        Self(mls::Authority::new(123))
    }
    fn session(&self, user: u64) -> Session {
        let mut s = Session::new(123, user).unwrap();
        s.set_external_sender(&self.package()).unwrap();
        s
    }
    fn joined(&self) -> (Session, Session) {
        let mut first = self.session(11);
        let mut second = self.session(22);
        let bundle = first
            .process_proposals(
                &envelope(&[self.add(0, &second.key_package().unwrap())]),
                &known(),
            )
            .unwrap()
            .unwrap();
        first.process_commit(&bundle.commit, &known()).unwrap();
        second
            .process_welcome(&bundle.welcome.unwrap(), &known())
            .unwrap();
        (first, second)
    }
}

fn known() -> BTreeSet<u64> {
    BTreeSet::from([11, 22, 33, 44])
}

fn envelope(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut encoded = vec![0];
    encoded.extend(
        VLBytes::new(messages.concat())
            .tls_serialize_detached()
            .unwrap(),
    );
    encoded
}

fn revocations(references: &[Vec<u8>]) -> Vec<u8> {
    let content = references
        .iter()
        .flat_map(|reference| {
            VLBytes::new(reference.clone())
                .tls_serialize_detached()
                .unwrap()
        })
        .collect();
    let mut encoded = vec![1];
    encoded.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
    encoded
}

#[test]
fn partially_valid_revocation_batches_preserve_the_original_candidate() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let mut third = authority.session(33);
    let mut fourth = authority.session(44);
    let proposals = envelope(&[
        authority.add(1, &third.key_package().unwrap()),
        authority.add(1, &fourth.key_package().unwrap()),
    ]);
    let candidate = first
        .process_proposals(&proposals, &known())
        .unwrap()
        .unwrap();
    second.process_proposals(&proposals, &known()).unwrap();
    let references = first.proposal_references();
    assert_eq!(references.len(), 2);
    let before = first.epoch_authenticator().unwrap();
    for batch in [
        vec![references[0].clone(), vec![0xf1; 32]],
        vec![references[1].clone(), references[1].clone()],
    ] {
        assert_eq!(
            first
                .process_proposals(&revocations(&batch), &known())
                .unwrap_err(),
            SessionError::Revocation
        );
        assert_eq!(first.proposal_references(), references);
        assert_eq!(first.epoch_authenticator().unwrap(), before);
    }
    assert_eq!(first.proposal_references(), references);
    first.process_commit(&candidate.commit, &known()).unwrap();
    second.process_commit(&candidate.commit, &known()).unwrap();
    third
        .process_welcome(candidate.welcome.as_ref().unwrap(), &known())
        .unwrap();
    fourth
        .process_welcome(candidate.welcome.as_ref().unwrap(), &known())
        .unwrap();
    for session in [&second, &third, &fourth] {
        assert_eq!(
            first.epoch_authenticator().unwrap(),
            session.epoch_authenticator().unwrap()
        );
    }
}

#[test]
fn duplicate_user_candidate_rejects_at_application_then_revocation_recovers() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let mut third = authority.session(33);
    let mut duplicate = authority.session(33);
    assert_ne!(third.signing_public_key(), duplicate.signing_public_key());
    let proposal = envelope(&[authority.add(1, &third.key_package().unwrap())]);
    let candidate = first
        .process_proposals(&proposal, &known())
        .unwrap()
        .unwrap();
    second.process_proposals(&proposal, &known()).unwrap();
    let references = first.proposal_references();
    let invalid = first
        .process_proposals(
            &envelope(&[authority.add(1, &duplicate.key_package().unwrap())]),
            &known(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(first.proposal_references().len(), references.len() + 1);
    assert_eq!(
        first.process_commit(&invalid.commit, &known()).unwrap_err(),
        SessionError::DuplicateUser
    );
    assert_eq!(
        first
            .process_commit(&candidate.commit, &known())
            .unwrap_err(),
        SessionError::Policy
    );
    let duplicate_ref = first.proposal_references().last().unwrap().clone();
    let candidate = first
        .process_proposals(&revocations(&[duplicate_ref]), &known())
        .unwrap()
        .unwrap();
    first.process_commit(&candidate.commit, &known()).unwrap();
    second.process_commit(&candidate.commit, &known()).unwrap();
    third
        .process_welcome(&candidate.welcome.unwrap(), &known())
        .unwrap();
    assert_eq!(
        first.roster().unwrap().get(&33).unwrap(),
        third.signing_public_key()
    );
}

#[test]
fn remove_and_readd_rotates_a_users_identity_and_media_domain() {
    let authority = Authority::new();
    let (mut first, mut old) = authority.joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    for session in [&mut first, &mut old] {
        session.prepare_media(1, now, grace).unwrap();
        session.execute_media(1).unwrap();
    }
    let delayed_old = old.encrypt_opus(b"old participant delayed frame").unwrap();
    let previous_key = old.signing_public_key().to_vec();
    let mut replacement = authority.session(22);
    let proposals = envelope(&[
        authority.remove(1, 1),
        authority.add(1, &replacement.key_package().unwrap()),
    ]);
    let candidate = first
        .process_proposals(&proposals, &known())
        .unwrap()
        .unwrap();
    assert!(old.process_proposals(&proposals, &known()).is_err());
    let outcome = first.process_commit(&candidate.commit, &known()).unwrap();
    assert!(matches!(outcome, CommitOutcome::Applied { changes, .. }
        if changes.get(&22).unwrap().as_slice() == replacement.signing_public_key()));
    let before = old.epoch_authenticator().unwrap();
    assert!(old.process_commit(&candidate.commit, &known()).is_err());
    assert_eq!(old.epoch_authenticator().unwrap(), before);
    replacement
        .process_welcome(&candidate.welcome.unwrap(), &known())
        .unwrap();
    assert_ne!(previous_key, replacement.signing_public_key());
    assert_eq!(
        first.epoch_authenticator().unwrap(),
        replacement.epoch_authenticator().unwrap()
    );
    first.prepare_media(2, now, grace).unwrap();
    replacement.prepare_media(2, now, grace).unwrap();
    replacement.execute_media(2).unwrap();
    let current = replacement.encrypt_opus(b"replacement frame").unwrap();
    assert_eq!(
        first.decrypt_opus(22, &current, now).unwrap(),
        b"replacement frame"
    );
    assert_eq!(
        first.decrypt_opus(22, &delayed_old, now).unwrap(),
        b"old participant delayed frame"
    );
    assert!(first.decrypt_opus(22, &current, now).is_err());
    assert!(first.decrypt_opus(22, &delayed_old, now).is_err());
}

#[test]
fn missing_proposal_reference_rejects_then_accepts_the_original_commit() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let mut third = authority.session(33);
    let proposal = envelope(&[authority.add(1, &third.key_package().unwrap())]);
    let candidate = first
        .process_proposals(&proposal, &known())
        .unwrap()
        .unwrap();
    second.process_proposals(&envelope(&[]), &known()).unwrap();
    let before = second.epoch_authenticator().unwrap();
    assert!(second.process_commit(&candidate.commit, &known()).is_err());
    assert_eq!(second.epoch_authenticator().unwrap(), before);
    assert!(second.proposal_references().is_empty());
    second.process_proposals(&proposal, &known()).unwrap();
    first.process_commit(&candidate.commit, &known()).unwrap();
    second.process_commit(&candidate.commit, &known()).unwrap();
    assert_eq!(
        first.epoch_authenticator().unwrap(),
        second.epoch_authenticator().unwrap()
    );
    assert!(second.process_commit(&candidate.commit, &known()).is_err());
}

#[test]
fn stale_future_and_invalid_remove_proposals_preserve_pending_state() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let mut third = authority.session(33);
    let package = third.key_package().unwrap();
    let proposal = envelope(&[authority.add(1, &package)]);
    let candidate = first
        .process_proposals(&proposal, &known())
        .unwrap()
        .unwrap();
    second.process_proposals(&proposal, &known()).unwrap();
    let references = first.proposal_references();
    let before = first.epoch_authenticator().unwrap();
    for invalid in [
        authority.add(0, &package),
        authority.add(2, &package),
        authority.remove(1, u32::MAX),
        authority.remove(2, 1),
    ] {
        assert!(
            first
                .process_proposals(&envelope(&[invalid]), &known())
                .is_err()
        );
        assert_eq!(first.proposal_references(), references);
        assert_eq!(first.epoch_authenticator().unwrap(), before);
    }
    first.process_commit(&candidate.commit, &known()).unwrap();
    second.process_commit(&candidate.commit, &known()).unwrap();
    assert_eq!(
        first.epoch_authenticator().unwrap(),
        second.epoch_authenticator().unwrap()
    );
}

#[test]
fn unrecognized_noncanonical_basic_identities_preserve_pending_state() {
    let authority = Authority::new();
    let (mut first, _) = authority.joined();
    let mut third = authority.session(33);
    let candidate = first
        .process_proposals(
            &envelope(&[authority.add(1, &third.key_package().unwrap())]),
            &known(),
        )
        .unwrap()
        .unwrap();
    let references = first.proposal_references();
    for length in [0, 1, 7, 9, 32] {
        let package = mls::package(vec![0x71; length], 0, u64::MAX, false);
        let add = authority.add(1, &package);
        assert_eq!(
            first
                .process_proposals(&envelope(&[add]), &known())
                .unwrap_err(),
            SessionError::UnknownUser
        );
        assert_eq!(first.proposal_references(), references);
    }
    first.process_commit(&candidate.commit, &known()).unwrap();
}

#[test]
fn removed_user_need_not_remain_in_the_recognized_set() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let retained = BTreeSet::from([11]);
    let proposal = envelope(&[authority.remove(1, 1)]);
    let candidate = first
        .process_proposals(&proposal, &retained)
        .unwrap()
        .unwrap();
    assert!(second.process_proposals(&proposal, &retained).is_err());
    first.process_commit(&candidate.commit, &retained).unwrap();
    assert!(second.process_commit(&candidate.commit, &retained).is_err());
    assert_eq!(second.roster().unwrap().len(), 2);
    assert_eq!(
        first.roster().unwrap().keys().copied().collect::<Vec<_>>(),
        vec![11]
    );
}

#[test]
fn add_leaf_extensions_are_accepted_like_libdave() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let mut third = authority.session(33);
    let add = envelope(&[authority.add(1, &third.key_package().unwrap())]);
    first.process_proposals(&add, &known()).unwrap().unwrap();
    second.process_proposals(&add, &known()).unwrap();
    let package = mls::package(44u64.to_be_bytes().to_vec(), 0, u64::MAX, true);
    let extended = envelope(&[authority.add(1, &package)]);
    let candidate = first
        .process_proposals(&extended, &known())
        .unwrap()
        .unwrap();
    second.process_proposals(&extended, &known()).unwrap();
    first.process_commit(&candidate.commit, &known()).unwrap();
    second.process_commit(&candidate.commit, &known()).unwrap();
    assert!(first.roster().unwrap().contains_key(&44));
    third
        .process_welcome(&candidate.welcome.unwrap(), &known())
        .unwrap();
    assert_eq!(
        first.epoch_authenticator().unwrap(),
        second.epoch_authenticator().unwrap()
    );
}

#[test]
fn self_removal_short_circuits_before_later_proposals_and_preserves_candidate() {
    let authority = Authority::new();
    let (mut first, mut removed) = authority.joined();
    let mut third = authority.session(33);
    let valid = envelope(&[authority.add(1, &third.key_package().unwrap())]);
    let candidate = first.process_proposals(&valid, &known()).unwrap().unwrap();
    removed.process_proposals(&valid, &known()).unwrap();
    let before = removed.proposal_references();
    let mut damaged = mls::package(44u64.to_be_bytes().to_vec(), 0, u64::MAX, false);
    *damaged.last_mut().unwrap() ^= 1;
    for invalid in [authority.add(1, &damaged), authority.remove(1, 100)] {
        let batch = envelope(&[authority.remove(1, 1), invalid]);
        assert!(removed.process_proposals(&batch, &known()).is_err());
        assert_eq!(removed.proposal_references(), before);
    }
    first.process_commit(&candidate.commit, &known()).unwrap();
    removed.process_commit(&candidate.commit, &known()).unwrap();
    assert_eq!(
        first.epoch_authenticator().unwrap(),
        removed.epoch_authenticator().unwrap()
    );
}

#[test]
fn proposal_batches_are_atomic_and_commits_require_current_recognition_and_full_coverage() {
    let authority = Authority::new();
    let (mut first, mut second) = authority.joined();
    let mut third = authority.session(33);
    let mut fourth = authority.session(44);
    let add_third = authority.add(1, &third.key_package().unwrap());
    let add_fourth = authority.add(1, &fourth.key_package().unwrap());
    let candidate = first
        .process_proposals(&envelope(std::slice::from_ref(&add_third)), &known())
        .unwrap()
        .unwrap();
    second
        .process_proposals(&envelope(std::slice::from_ref(&add_third)), &known())
        .unwrap();
    let original = first.proposal_references();
    assert!(
        first
            .process_proposals(
                &envelope(&[add_fourth.clone(), add_third.clone()]),
                &known()
            )
            .is_err()
    );
    assert_eq!(first.proposal_references(), original);
    assert!(
        first
            .process_proposals(&envelope(&[add_third]), &known())
            .is_err()
    );
    assert_eq!(first.proposal_references(), original);
    assert!(
        first
            .process_commit(&candidate.commit, &BTreeSet::from([11, 22]))
            .is_err()
    );
    assert_eq!(first.proposal_references(), original);
    first
        .process_proposals(&envelope(std::slice::from_ref(&add_fourth)), &known())
        .unwrap();
    second
        .process_proposals(&envelope(&[add_fourth]), &known())
        .unwrap();
    assert!(first.process_commit(&candidate.commit, &known()).is_err());
    assert!(second.process_commit(&candidate.commit, &known()).is_err());
    let fourth_ref = first.proposal_references().last().unwrap().clone();
    first
        .process_proposals(&revocations(std::slice::from_ref(&fourth_ref)), &known())
        .unwrap();
    second
        .process_proposals(&revocations(&[fourth_ref]), &known())
        .unwrap();
    first.process_commit(&candidate.commit, &known()).unwrap();
    second.process_commit(&candidate.commit, &known()).unwrap();
    third
        .process_welcome(&candidate.welcome.unwrap(), &known())
        .unwrap();
    assert_eq!(first.epoch_authenticator(), second.epoch_authenticator());
    assert_eq!(first.epoch_authenticator(), third.epoch_authenticator());
}
