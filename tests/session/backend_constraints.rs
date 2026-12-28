use crate::mls;

#[test]
fn provisional_cache_replay_requires_verified_source_and_revalidates_the_add() {
    use mls_rs_codec::MlsDecode;
    use rsdave::session::Session;
    use std::collections::BTreeSet;
    use tls_codec::{Deserialize, VLBytes};

    fn session(authority: &mls::Authority, user: u64) -> Session {
        let mut session = Session::new(123, user).unwrap();
        session.set_external_sender(&authority.package()).unwrap();
        session
    }
    fn append(messages: &[Vec<u8>]) -> Vec<u8> {
        [vec![0], mls::vector(&messages.concat())].concat()
    }
    fn references(commit: &[u8]) -> Vec<Vec<u8>> {
        let mut input = &commit[4..];
        VLBytes::tls_deserialize(&mut input).unwrap();
        u64::mls_decode(&mut input).unwrap();
        mls_rs::group::Sender::mls_decode(&mut input).unwrap();
        VLBytes::tls_deserialize(&mut input).unwrap();
        assert_eq!(u8::mls_decode(&mut input).unwrap(), 3);
        let proposals = VLBytes::tls_deserialize(&mut input).unwrap();
        let mut input = proposals.as_slice();
        let mut references = Vec::new();
        while !input.is_empty() {
            assert_eq!(u8::mls_decode(&mut input).unwrap(), 2);
            references.push(
                VLBytes::tls_deserialize(&mut input)
                    .unwrap()
                    .as_slice()
                    .to_vec(),
            );
        }
        references
    }
    let authority = mls::Authority::new(123);
    let replacement = mls::Authority::new(123);
    let known = BTreeSet::from([11, 22, 33]);
    let state = |session: &Session| {
        (
            session.proposal_references(),
            session.roster(),
            session.epoch_authenticator(),
        )
    };

    // Established state makes rollback observable through roster/authenticator.
    let mut creator = session(&authority, 11);
    let mut second = session(&authority, 22);
    let initial = append(&[authority.add(0, &second.key_package().unwrap())]);
    let bundle = creator
        .process_proposals(&initial, &known)
        .unwrap()
        .unwrap();
    creator.process_commit(&bundle.commit, &known).unwrap();
    second
        .process_welcome(&bundle.welcome.unwrap(), &known)
        .unwrap();
    let before = state(&creator);
    let mut third = session(&authority, 33);
    let package = third.key_package().unwrap();
    let unauthenticated = append(&[replacement.add(1, &package)]);
    assert!(creator.process_proposals(&unauthenticated, &known).is_err());
    assert_eq!(state(&creator), before);
    let mut damaged = package.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let invalid = append(&[authority.add(1, &damaged)]);
    assert!(creator.process_proposals(&invalid, &known).is_err());
    assert_eq!(state(&creator), before);
    let valid = append(&[authority.add(1, &package)]);
    let bundle = creator.process_proposals(&valid, &known).unwrap().unwrap();
    second.process_proposals(&valid, &known).unwrap();
    assert_eq!(references(&bundle.commit), creator.proposal_references());
    assert_eq!(references(&bundle.commit).len(), 1);
    creator.process_commit(&bundle.commit, &known).unwrap();
    second.process_commit(&bundle.commit, &known).unwrap();
    third
        .process_welcome(&bundle.welcome.unwrap(), &known)
        .unwrap();
    assert_eq!(state(&creator), state(&second));
    assert!(creator.process_proposals(&valid, &known).is_err());
    assert!(creator.proposal_references().is_empty());

    // Replacing the external sender clears all next-epoch state.
    let mut creator = session(&authority, 11);
    let mut survivor = session(&authority, 22);
    let candidate = creator
        .process_proposals(
            &append(&[authority.add(0, &survivor.key_package().unwrap())]),
            &known,
        )
        .unwrap()
        .unwrap();
    let queued = creator.proposal_references();
    creator.set_external_sender(&replacement.package()).unwrap();
    assert!(creator.proposal_references().is_empty());
    let revoke = [vec![1], mls::vector(&mls::vector(&queued[0]))].concat();
    assert!(creator.process_proposals(&revoke, &known).is_err());
    assert!(!matches!(
        creator.process_commit(&candidate.commit, &known),
        Ok(rsdave::session::CommitOutcome::Applied { .. })
    ));
    assert!(
        creator
            .process_proposals(&[0, 0], &known)
            .unwrap()
            .is_none()
    );
}

#[test]
fn incoming_add_lifetimes_do_not_depend_on_wall_clock() {
    use rsdave::session::Session;
    use std::collections::BTreeSet;
    let authority = mls::Authority::new(123);
    for (start, end) in [(0, 1), (u64::MAX - 1, u64::MAX)] {
        let mut session = Session::new(123, 11).unwrap();
        session.set_external_sender(&authority.package()).unwrap();
        let package = mls::package(22u64.to_be_bytes().to_vec(), start, end, false);
        let envelope = [vec![0], mls::vector(&authority.add(0, &package))].concat();
        let bundle = session
            .process_proposals(&envelope, &BTreeSet::from([11, 22]))
            .unwrap()
            .unwrap();
        assert!(!bundle.commit.is_empty());
        assert!(bundle.welcome.is_some_and(|welcome| !welcome.is_empty()));
    }
}
