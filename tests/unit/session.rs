use super::*;
use mls_rs::group::{LeafIndex, LeafNodeSource};
use mls_rs_codec::MlsEncode;
use std::collections::BTreeSet;
use tls_codec::{Deserialize, Serialize, VLBytes};

use mls_rs::{CipherSuiteProvider, CryptoProvider};

fn vector(bytes: &[u8]) -> Vec<u8> {
    VLBytes::new(bytes.to_vec())
        .tls_serialize_detached()
        .unwrap()
}

fn external(identity: &SigningIdentity) -> Vec<u8> {
    [
        vector(&identity.public_key()),
        BasicCredential::new(b"authority".to_vec())
            .into_credential()
            .mls_encode_to_vec()
            .unwrap(),
    ]
    .concat()
}

fn add(identity: &SigningIdentity, package: &[u8]) -> Vec<u8> {
    let mut framed = vector(&123u64.to_be_bytes());
    framed.extend(0u64.to_be_bytes());
    framed.push(2);
    framed.extend(0u32.to_be_bytes());
    framed.extend([0, 2, 0, 1]);
    framed.extend(package);
    let mut signed = vector(b"MLS 1.0 FramedContentTBS");
    signed.extend(vector(&[&[0, 1, 0, 1][..], &framed].concat()));
    let signature = BoringSslCryptoProvider::default()
        .cipher_suite_provider(CIPHERSUITE)
        .unwrap()
        .sign(&identity.signer().unwrap(), &signed)
        .unwrap();
    let message = [vec![0, 1, 0, 1], framed, vector(&signature)].concat();
    [vec![0], vector(&message)].concat()
}

#[test]
fn dave_commits_do_not_persist_previous_epoch_secrets() {
    use mls_rs_core::group::GroupStateStorage;
    let authority = SigningIdentity::generate();
    let mut creator = Session::new(123, 11).unwrap();
    let mut joiner = Session::new(123, 22).unwrap();
    creator.set_external_sender(&external(&authority)).unwrap();
    let known = BTreeSet::from([11, 22]);
    let proposal = add(&authority, &joiner.key_package().unwrap());
    let commit = creator
        .process_proposals(&proposal, &known)
        .unwrap()
        .unwrap()
        .commit;
    creator.process_commit(&commit, &known).unwrap();
    creator.group.as_mut().unwrap().write_to_storage().unwrap();
    assert_eq!(
        creator
            .client
            .group_state_storage()
            .max_epoch_id(&creator.group_id)
            .unwrap(),
        None
    );
}

#[test]
fn revocation_removes_the_backend_copy_and_reproposal_still_works() {
    let authority = SigningIdentity::generate();
    let mut creator = Session::new(123, 11).unwrap();
    let mut peer = Session::new(123, 22).unwrap();
    creator.set_external_sender(&external(&authority)).unwrap();
    let known = BTreeSet::from([11, 22]);
    let batch = add(&authority, &peer.key_package().unwrap());
    creator.process_proposals(&batch, &known).unwrap().unwrap();
    let reference = creator.proposal_references().pop().unwrap();
    assert_eq!(
        creator.group.as_ref().unwrap().get_cached_proposals().len(),
        1
    );
    let revoke = [vec![1], vector(&vector(&reference))].concat();
    assert!(
        creator
            .process_proposals(&revoke, &known)
            .unwrap()
            .is_none()
    );
    assert!(
        creator
            .group
            .as_ref()
            .unwrap()
            .get_cached_proposals()
            .is_empty()
    );
    creator.process_proposals(&batch, &known).unwrap().unwrap();
    assert_eq!(creator.proposal_references(), [reference]);
}

#[test]
fn rejection_detail_preserves_exact_sites_backend_variant_and_clears_on_success() {
    let authority = SigningIdentity::generate();
    let mut session = Session::new(123, 11).unwrap();
    let known = BTreeSet::from([11, 22]);
    assert!(matches!(
        session.process_proposals(&[], &known),
        Err(SessionError::State)
    ));
    assert_eq!(
        session.last_failure_detail(),
        Some(SessionFailureDetail {
            site: SessionFailureSite::ProposalsNoGroup,
            backend: None,
        })
    );
    assert_eq!(
        session.process_welcome(&[], &known),
        Err(SessionError::State)
    );
    assert_eq!(
        session.last_failure_detail(),
        Some(SessionFailureDetail {
            site: SessionFailureSite::WelcomeExternalMissing,
            backend: None,
        })
    );
    session.set_external_sender(&external(&authority)).unwrap();
    for (bytes, site) in [
        (&[][..], SessionFailureSite::EnvelopeEmpty),
        (&[2][..], SessionFailureSite::EnvelopeFlag),
        (&[0][..], SessionFailureSite::EnvelopeVector),
    ] {
        assert!(matches!(
            session.process_proposals(bytes, &known),
            Err(SessionError::Encoding)
        ));
        assert_eq!(
            session.last_failure_detail(),
            Some(SessionFailureDetail {
                site,
                backend: None
            })
        );
    }
    let mut peer = Session::new(123, 22).unwrap();
    peer.set_external_sender(&external(&authority)).unwrap();
    let proposal = add(&authority, &peer.key_package().unwrap());
    let mut corrupt = proposal.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(matches!(
        session.process_proposals(&corrupt, &known),
        Err(SessionError::Backend("process proposal"))
    ));
    let detail = session.last_failure_detail().unwrap();
    assert_eq!(detail.site, SessionFailureSite::ProcessProposal);
    assert!(detail.backend.is_some());
    let bundle = session
        .process_proposals(&proposal, &known)
        .unwrap()
        .unwrap();
    assert_eq!(session.last_failure_detail(), None);
    assert_eq!(
        peer.process_welcome(b"invalid", &known),
        Err(SessionError::Encoding)
    );
    assert_eq!(
        peer.last_failure_detail().unwrap().site,
        SessionFailureSite::WelcomeDecode
    );
    peer.process_welcome(bundle.welcome.as_ref().unwrap(), &known)
        .unwrap();
    assert_eq!(peer.last_failure_detail(), None);
}

#[test]
fn mismatched_welcome_suite_preserves_the_pending_join() {
    let authority = SigningIdentity::generate();
    let mut creator = Session::new(123, 11).unwrap();
    let mut peer = Session::new(123, 22).unwrap();
    let sender = external(&authority);
    creator.set_external_sender(&sender).unwrap();
    peer.set_external_sender(&sender).unwrap();
    let known = BTreeSet::from([11, 22]);
    let batch = add(&authority, &peer.key_package().unwrap());
    let bundle = creator.process_proposals(&batch, &known).unwrap().unwrap();
    let welcome = bundle.welcome.unwrap();
    let mut mismatched = welcome.clone();
    // Raw DAVE Welcome starts with a big-endian MLS cipher suite ID.
    mismatched[..2].copy_from_slice(&1u16.to_be_bytes());
    assert!(peer.process_welcome(&mismatched, &known).is_err());
    assert_eq!(
        peer.last_failure_detail(),
        Some(SessionFailureDetail {
            site: SessionFailureSite::JoinWelcome,
            backend: Some(MlsBackendError::CipherSuiteMismatch),
        })
    );
    peer.process_welcome(&welcome, &known).unwrap();
    creator.process_commit(&bundle.commit, &known).unwrap();
    assert_eq!(
        peer.epoch_authenticator().unwrap(),
        creator.epoch_authenticator().unwrap()
    );
}

#[test]
fn backend_diagnostic_names_discard_variant_arguments() {
    use mls_rs::error::MlsError;
    for error in [MlsError::LeafNotFound(1), MlsError::LeafNotFound(u32::MAX)] {
        let code = MlsBackendError::from_mls(&error).unwrap();
        assert_eq!(serde_json::to_value(code).unwrap(), "leaf-not-found");
    }
    assert_eq!(
        MlsBackendError::from_mls(&MlsError::WelcomeKeyPackageNotFound),
        Some(MlsBackendError::WelcomeKeyPackageNotFound)
    );
    assert_eq!(
        serde_json::json!({
            "site": SessionFailureSite::JoinWelcome,
            "backend": MlsBackendError::DuplicateLeafData,
        }),
        serde_json::json!({"site": "join-welcome", "backend": "duplicate-leaf-data"})
    );
}

#[test]
fn poisoned_proposal_lock_recovers_for_control_operations() {
    let authority = SigningIdentity::generate();
    let mut session = Session::new(123, 11).unwrap();
    session.set_external_sender(&external(&authority)).unwrap();
    let mut peer = Session::new(123, 22).unwrap();
    let envelope = add(&authority, &peer.key_package().unwrap());
    let known = BTreeSet::from([11, 22]);
    let proposals = session.proposals.clone();
    assert!(
        std::thread::spawn(move || {
            let _guard = proposals.lock().unwrap();
            panic!("poison proposal lock");
        })
        .join()
        .is_err()
    );
    assert!(session.proposal_references().is_empty());
    assert!(
        session
            .process_proposals(&envelope, &known)
            .unwrap()
            .is_some()
    );
    assert!(session.process_commit(b"garbage", &known).is_err());
    session.reset().unwrap();
    let state = lock(&session.proposals);
    assert!(state.queue.is_empty());
}

#[test]
fn failed_rebuild_after_group_switch_discards_old_commit_secrets() {
    let first = SigningIdentity::generate();
    let second = SigningIdentity::generate();
    let mut session = Session::uninitialized().unwrap();
    session.init(1, 123, 11).unwrap();
    session.set_external_sender(&external(&first)).unwrap();
    let mut peer = Session::new(123, 22).unwrap();
    let known = BTreeSet::from([11, 22, 33]);
    let old = session
        .process_proposals(&add(&first, &peer.key_package().unwrap()), &known)
        .unwrap()
        .unwrap()
        .commit;
    assert_eq!(session.own_commits.len(), 1);
    session.set_external_sender(&external(&second)).unwrap();
    assert!(session.own_commits.is_empty());
    assert!(session.proposal_references().is_empty());
    let context = session
        .group
        .as_ref()
        .unwrap()
        .context()
        .mls_encode_to_vec()
        .unwrap();
    let tree = session
        .group
        .as_ref()
        .unwrap()
        .export_tree()
        .to_bytes()
        .unwrap();
    let authenticator = session
        .group
        .as_ref()
        .unwrap()
        .epoch_authenticator()
        .unwrap();
    let epoch = session.group.as_ref().unwrap().current_epoch();
    let queue = session.proposal_references();
    assert!(matches!(
        session.process_commit(&old, &known),
        Ok(CommitOutcome::IgnoredDuringReset)
    ));
    assert_eq!(
        session
            .group
            .as_ref()
            .unwrap()
            .context()
            .mls_encode_to_vec()
            .unwrap(),
        context
    );
    assert_eq!(
        session
            .group
            .as_ref()
            .unwrap()
            .export_tree()
            .to_bytes()
            .unwrap(),
        tree
    );
    assert_eq!(
        session
            .group
            .as_ref()
            .unwrap()
            .epoch_authenticator()
            .unwrap(),
        authenticator
    );
    assert_eq!(session.group.as_ref().unwrap().current_epoch(), epoch);
    assert_eq!(session.proposal_references(), queue);
    let mut next_peer = Session::new(123, 33).unwrap();
    let next = session
        .process_proposals(&add(&second, &next_peer.key_package().unwrap()), &known)
        .unwrap()
        .unwrap();
    assert!(matches!(
        session.process_commit(&next.commit, &known).unwrap(),
        CommitOutcome::Applied { epoch: 1, .. }
    ));
}

#[test]
fn provisional_leaf_uses_the_full_uint64_lifetime() {
    let mut session = Session::new(123, 11).unwrap();
    let mut external = VLBytes::new(session.signing_public_key().to_vec())
        .tls_serialize_detached()
        .unwrap();
    external.extend(
        BasicCredential::new(b"original lifetime authority".to_vec())
            .into_credential()
            .mls_encode_to_vec()
            .unwrap(),
    );
    session.set_external_sender(&external).unwrap();
    for _ in 0..2 {
        let tree = session.group.as_ref().unwrap().export_tree();
        let leaf = tree
            .get_leaf(LeafIndex::try_from(0).unwrap())
            .unwrap()
            .unwrap();
        let LeafNodeSource::KeyPackage(lifetime) = &leaf.leaf_node_source else {
            panic!("expected initial leaf")
        };
        assert_eq!(
            (
                lifetime.not_before.seconds_since_epoch(),
                lifetime.not_after.seconds_since_epoch()
            ),
            (0, u64::MAX)
        );
        session.restart().unwrap();
    }
}

#[test]
fn key_packages_reuse_pending_group_leaf_until_reinitialization() {
    let mut session = Session::new(123, 11).unwrap();
    session
        .set_external_sender(&external(&SigningIdentity::generate()))
        .unwrap();
    let parse = |package: &[u8]| {
        let mut input = &package[4..];
        let init_key = VLBytes::tls_deserialize(&mut input).unwrap();
        let leaf = mls_rs::group::LeafNode::mls_decode(&mut input).unwrap();
        (init_key, leaf)
    };
    let (first_init, first_leaf) = parse(&session.key_package().unwrap());
    let (second_init, second_leaf) = parse(&session.key_package().unwrap());
    assert_ne!(first_init, second_init);
    assert_eq!(first_leaf, second_leaf);
    let tree = session.group.as_ref().unwrap().export_tree();
    assert_eq!(
        &first_leaf,
        tree.get_leaf(LeafIndex::try_from(0).unwrap())
            .unwrap()
            .unwrap()
    );
    session.reset().unwrap();
    session.init(1, 123, 11).unwrap();
    let (_, next_leaf) = parse(&session.key_package().unwrap());
    assert_ne!(first_leaf.public_key, next_leaf.public_key);
    let tree = session.group.as_ref().unwrap().export_tree();
    assert_eq!(
        &next_leaf,
        tree.get_leaf(LeafIndex::try_from(0).unwrap())
            .unwrap()
            .unwrap()
    );
}

#[test]
fn failed_append_removes_only_new_backend_entries() {
    let authority = SigningIdentity::generate();
    let mut creator = Session::new(123, 11).unwrap();
    creator.set_external_sender(&external(&authority)).unwrap();
    let known = BTreeSet::from([11, 22, 33]);
    let proposal = |user| {
        let mut peer = Session::new(123, user).unwrap();
        add(&authority, &peer.key_package().unwrap())
    };
    let first = proposal(22);
    let candidate = creator.process_proposals(&first, &known).unwrap().unwrap();
    let original = creator.proposal_references();
    let second = proposal(33);
    let unknown = proposal(44);
    for last in [&first, &second, &unknown] {
        let body = [
            read_vector(&mut &second[1..]).unwrap(),
            read_vector(&mut &last[1..]).unwrap(),
        ]
        .concat();
        let envelope = [vec![0], vector(&body)].concat();
        assert!(creator.process_proposals(&envelope, &known).is_err());
        assert_eq!(creator.proposal_references(), original);
        let cache = creator.group.as_ref().unwrap().get_cached_proposals();
        assert_eq!(cache.len(), 1);
        assert_eq!(cache[0].proposal_ref().as_slice(), original[0]);
    }
    creator.process_commit(&candidate.commit, &known).unwrap();
}
