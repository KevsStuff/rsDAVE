use crate::mls;
use mls_rs::time::MlsTime;
use rsdave::session::Session;
use std::collections::BTreeSet;
use tls_codec::{Serialize, VLBytes};

#[test]
fn timestamp_validation_is_explicit_and_dave_skips_it_without_skipping_signatures() {
    let authority = mls::Authority::new(123);
    for (start, end) in [(0, 1), (u64::MAX - 1, u64::MAX)] {
        let package = mls::package(22u64.to_be_bytes().to_vec(), start, end, false);
        let message = mls::key_package(&package);
        let mut strict = mls::RawCreator::new(&authority.package(), 123, 1, false, false).group;
        assert!(
            strict
                .process_incoming_message_with_time(message.clone(), MlsTime::now())
                .is_err()
        );
        let mut session = Session::new(123, 11).unwrap();
        session.set_external_sender(&authority.package()).unwrap();
        let envelope = |bytes: Vec<u8>| {
            [
                vec![0],
                VLBytes::new(bytes).tls_serialize_detached().unwrap(),
            ]
            .concat()
        };
        let mut damaged = package.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(
            session
                .process_proposals(
                    &envelope(authority.add(0, &damaged)),
                    &BTreeSet::from([11, 22])
                )
                .is_err()
        );
        let mut damaged = authority.add(0, &package);
        *damaged.last_mut().unwrap() ^= 1;
        assert!(
            session
                .process_proposals(&envelope(damaged), &BTreeSet::from([11, 22]))
                .is_err()
        );
        let bundle = session
            .process_proposals(
                &envelope(authority.add(0, &package)),
                &BTreeSet::from([11, 22]),
            )
            .unwrap()
            .unwrap();
        session
            .process_commit(&bundle.commit, &BTreeSet::from([11, 22]))
            .unwrap();
        assert!(
            strict
                .process_incoming_message_with_time(message, MlsTime::now())
                .is_err()
        );
    }
}

#[test]
fn outgoing_join_packages_use_the_full_uint64_span() {
    let mut session = Session::new(123, 11).unwrap();
    let authority = mls::Authority::new(123);
    session.set_external_sender(&authority.package()).unwrap();
    for _ in 0..2 {
        assert_eq!(
            mls::gateway_lifetime(&session.key_package().unwrap()),
            (0, u64::MAX)
        );
        session.restart().unwrap();
    }
}
