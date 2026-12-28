#![no_main]
use libfuzzer_sys::fuzz_target;
use rsdave::session::Session;
#[path = "../../support/mls.rs"]
mod mls;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use tls_codec::{Serialize, VLBytes};

fn envelope(message: Vec<u8>) -> Vec<u8> {
    let mut encoded = vec![0];
    encoded.extend(VLBytes::new(message).tls_serialize_detached().unwrap());
    encoded
}

fn mutate(source: &[u8], data: &[u8]) -> Vec<u8> {
    let mut result = source.to_vec();
    if data.is_empty() {
        return result;
    }
    let index = usize::from(data.get(1).copied().unwrap_or(0))
        | (usize::from(data.get(2).copied().unwrap_or(0)) << 8);
    match data[0] % 4 {
        0 => {
            let len = result.len();
            result[index % len] ^= 1 << (data.get(3).copied().unwrap_or(0) % 8);
        }
        1 => result.truncate(index % result.len()),
        2 => result.extend_from_slice(&data[..data.len().min(64)]),
        _ => result = data.to_vec(),
    }
    result
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    let known = BTreeSet::from([11, 22, 33, 44]);
    let restricted = BTreeSet::from([11, 22]);
    let authority = mls::Authority::new(123);
    let external = authority.package();
    let make = |user| {
        let mut session = Session::new(123, user).unwrap();
        session.set_external_sender(&external).unwrap();
        session
    };
    let add = |epoch: u64, package: &[u8]| envelope(authority.add(epoch, package));
    let mut creator = make(11);
    let mut member = make(22);
    let mut third = make(33);
    let initial = creator
        .process_proposals(&add(0, &member.key_package().unwrap()), &known)
        .unwrap()
        .unwrap();
    creator.process_commit(&initial.commit, &known).unwrap();
    let welcome = initial.welcome.unwrap();
    if member
        .process_welcome(&mutate(&welcome, data), &known)
        .is_err()
    {
        assert!(member.epoch_authenticator().is_err());
        assert!(member.roster().is_err());
        member.process_welcome(&welcome, &known).unwrap();
    }
    assert_eq!(
        creator.epoch_authenticator().unwrap(),
        member.epoch_authenticator().unwrap()
    );
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    for session in [&mut creator, &mut member] {
        session.prepare_media(1, now, grace).unwrap();
        session.execute_media(1).unwrap();
    }
    let old_frame = member.encrypt_opus(b"before MLS input").unwrap();
    creator.decrypt_opus(22, &old_frame, now).unwrap();
    let proposal = add(1, &third.key_package().unwrap());
    let winner = creator
        .process_proposals(&proposal, &known)
        .unwrap()
        .unwrap();
    let mut fourth = make(44);
    let competing_proposal = add(1, &fourth.key_package().unwrap());
    for (index, &instruction) in data.iter().take(8).enumerate() {
        // Two sequential control actions per byte deepen stateful paths without
        // making the fuzzer spend more input bytes encoding an operation.
        for operation in [instruction & 15, instruction >> 4] {
            let before = (
                member.epoch_authenticator(),
                member.roster(),
                member.proposal_references(),
            );
            let fragment = &data[index..];
            let result = match operation {
                0 => member
                    .process_proposals(&mutate(&proposal, fragment), &known)
                    .map(|_| ()),
                1 => member
                    .process_commit(&mutate(&winner.commit, fragment), &known)
                    .map(|_| ()),
                2 => {
                    let mut references = member.proposal_references();
                    references.push(vec![0xa7; 32]);
                    let content: Vec<_> = references
                        .into_iter()
                        .flat_map(|reference| {
                            VLBytes::new(reference).tls_serialize_detached().unwrap()
                        })
                        .collect();
                    let mut revocation = vec![1];
                    revocation.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
                    let result = member.process_proposals(&revocation, &known).map(|_| ());
                    assert!(result.is_err());
                    assert_eq!(member.proposal_references(), before.2);
                    result
                }
                3 => member.process_proposals(fragment, &known).map(|_| ()),
                4 => member.process_commit(fragment, &known).map(|_| ()),
                5 => member.process_welcome(fragment, &known).map(|_| ()),
                6 => member.process_proposals(&proposal, &known).map(|_| ()),
                7 => member.process_commit(&winner.commit, &known).map(|_| ()),
                8 => member.set_external_sender(&mutate(&external, fragment)),
                9 => member.key_package().map(|_| ()),
                10 => member.process_proposals(&proposal, &restricted).map(|_| ()),
                11 => member
                    .process_commit(&winner.commit, &restricted)
                    .map(|_| ()),
                12 | 15 => {
                    let mut references = member.proposal_references();
                    if operation == 12 && !references.is_empty() {
                        let selected = usize::from(instruction) % references.len();
                        references = vec![references.swap_remove(selected)];
                    }
                    let content: Vec<_> = references
                        .iter()
                        .flat_map(|reference| {
                            VLBytes::new(reference.clone())
                                .tls_serialize_detached()
                                .unwrap()
                        })
                        .collect();
                    let mut revocation = vec![1];
                    revocation.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
                    let result = member.process_proposals(&revocation, &known).map(|_| ());
                    if result.is_ok() {
                        let remaining = member.proposal_references();
                        assert_eq!(remaining.len(), before.2.len() - references.len());
                        let mut expected = before.2.clone();
                        for reference in &references {
                            let index = expected.iter().position(|old| old == reference).unwrap();
                            expected.remove(index);
                        }
                        assert_eq!(remaining, expected);
                        assert_eq!(member.epoch_authenticator(), before.0);
                        assert_eq!(member.roster(), before.1);
                    }
                    result
                }
                13 => member
                    .process_proposals(&competing_proposal, &known)
                    .map(|_| ()),
                14 => {
                    // A rejected APPEND leaves the entire queue untouched.
                    let mixed = envelope(
                        [
                            tls_codec::Deserialize::tls_deserialize_exact(&proposal[1..])
                                .map(|payload: VLBytes| payload.as_slice().to_vec())
                                .unwrap(),
                            authority.remove(1, 1),
                        ]
                        .concat(),
                    );
                    let result = member.process_proposals(&mixed, &known).map(|_| ());
                    assert!(result.is_err());
                    assert_eq!(member.proposal_references(), before.2);
                    result
                }
                _ => unreachable!(),
            };
            if result.is_err() {
                assert_eq!(
                    (member.epoch_authenticator(), member.roster(),),
                    (before.0, before.1)
                );
            }
        }
    }
    creator.process_commit(&winner.commit, &known).unwrap();
    if member.epoch_authenticator().unwrap() != creator.epoch_authenticator().unwrap() {
        let contents: Vec<_> = member
            .proposal_references()
            .iter()
            .flat_map(|reference| {
                VLBytes::new(reference.clone())
                    .tls_serialize_detached()
                    .unwrap()
            })
            .collect();
        let mut revoke = vec![1];
        revoke.extend(VLBytes::new(contents).tls_serialize_detached().unwrap());
        member.process_proposals(&revoke, &known).unwrap();
        member.process_proposals(&proposal, &known).unwrap();
        member.process_commit(&winner.commit, &known).unwrap();
    }
    assert_eq!(creator.roster().unwrap(), member.roster().unwrap());
    assert_eq!(
        creator.epoch_authenticator().unwrap(),
        member.epoch_authenticator().unwrap()
    );
    for user in [11, 22, 33] {
        assert_eq!(
            creator.media_secret(user).unwrap(),
            member.media_secret(user).unwrap()
        );
    }
    let after = member.encrypt_opus(b"after MLS input").unwrap();
    assert_eq!(after[after.len() - 4], 2);
    creator.decrypt_opus(22, &after, now).unwrap();
    assert!(creator.decrypt_opus(22, &old_frame, now).is_err());
    for session in [&mut creator, &mut member] {
        session.prepare_media(2, now, grace).unwrap();
        session.execute_media(2).unwrap();
    }
    creator
        .decrypt_opus(22, &member.encrypt_opus(b"new epoch").unwrap(), now)
        .unwrap();

    // Own-removal proposals and their unresolved commits both reject. Recovery
    // requires reset before joining again through a fresh Welcome.
    let stale = creator.encrypt_opus(b"before removal").unwrap();
    let remove = envelope(authority.remove(2, 1));
    let removal = creator.process_proposals(&remove, &known).unwrap().unwrap();
    assert!(member.process_proposals(&remove, &known).is_err());
    let before = (
        member.epoch_authenticator(),
        member.roster(),
        member.proposal_references(),
    );
    assert!(
        member
            .process_commit(&mutate(&removal.commit, data), &known)
            .is_err()
    );
    assert!(member.process_commit(&removal.commit, &known).is_err());
    assert_eq!(
        (
            member.epoch_authenticator(),
            member.roster(),
            member.proposal_references()
        ),
        before
    );
    member.decrypt_opus(11, &stale, now).unwrap();
    creator.process_commit(&removal.commit, &known).unwrap();
    member.restart().unwrap();
    assert!(member.media_secret(22).is_err());
    assert!(member.encrypt_opus(b"reset after removal").is_err());
    assert!(member.execute_media(2).is_err());
    assert!(member.decrypt_opus(11, &stale, now).is_err());
    // Replacing a pending package must not prevent joining through the latest.
    member.key_package().unwrap();
    let rejoin = add(3, &member.key_package().unwrap());
    let bundle = creator.process_proposals(&rejoin, &known).unwrap().unwrap();
    creator.process_commit(&bundle.commit, &known).unwrap();
    let welcome = bundle.welcome.unwrap();
    if member
        .process_welcome(&mutate(&welcome, data), &known)
        .is_err()
    {
        assert!(member.roster().is_err());
        member.process_welcome(&welcome, &known).unwrap();
    }
    assert_eq!(member.roster().unwrap(), creator.roster().unwrap());
    assert_eq!(
        member.epoch_authenticator().unwrap(),
        creator.epoch_authenticator().unwrap()
    );
    for user in [11, 22, 33] {
        assert_eq!(
            member.media_secret(user).unwrap(),
            creator.media_secret(user).unwrap()
        );
    }
    assert!(member.encrypt_opus(b"not prepared").is_err());
    for session in [&mut creator, &mut member] {
        session.prepare_media(4, now, grace).unwrap();
        session.execute_media(4).unwrap();
    }
    assert!(member.decrypt_opus(11, &stale, now).is_err());
    creator
        .decrypt_opus(22, &member.encrypt_opus(b"rejoined").unwrap(), now)
        .unwrap();
});
