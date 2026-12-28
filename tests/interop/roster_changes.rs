use rsdave::session::{CommitOutcome, Session};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use crate::bridge;
use crate::mls;

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    serde_json::from_value(value[name].clone()).unwrap()
}

fn changes(value: &Value) -> BTreeMap<u64, Vec<u8>> {
    serde_json::from_value::<Vec<(u64, Vec<u8>)>>(value["changes"].clone())
        .unwrap()
        .into_iter()
        .collect()
}

#[test]
fn welcome_preserves_full_roster_api_and_reports_changes_across_reset() {
    let authority = mls::Authority::new(123);
    let known = BTreeSet::from([11, 22, 33, 44]);
    let make = |user| {
        let mut session = Session::new(123, user).unwrap();
        session.set_external_sender(&authority.package()).unwrap();
        session
    };
    let batch = |packages: &[Vec<u8>]| {
        let proposals: Vec<_> = packages
            .iter()
            .flat_map(|package| authority.add(0, package))
            .collect();
        [vec![0], mls::vector(&proposals)].concat()
    };
    let mut creator = make(11);
    let mut peer = make(22);
    let mut old = make(33);
    let initial = batch(&[peer.key_package().unwrap(), old.key_package().unwrap()]);
    let candidate = creator
        .process_proposals(&initial, &known)
        .unwrap()
        .unwrap();
    creator.process_commit(&candidate.commit, &known).unwrap();
    let roster = peer
        .process_welcome(&candidate.welcome.unwrap(), &known)
        .unwrap();
    assert_eq!(roster.keys().copied().collect::<Vec<_>>(), [11, 22, 33]);

    creator.restart().unwrap();
    peer.reset().unwrap();
    assert!(peer.roster().is_err());
    peer.init(1, 123, 22).unwrap();
    let mut new_member = make(44);
    let next = batch(&[
        peer.key_package().unwrap(),
        new_member.key_package().unwrap(),
    ]);
    let candidate = creator.process_proposals(&next, &known).unwrap().unwrap();
    let CommitOutcome::Applied { changes, .. } =
        creator.process_commit(&candidate.commit, &known).unwrap()
    else {
        panic!("expected applied commit")
    };
    let welcome = candidate.welcome.unwrap();
    let outcome = peer.process_welcome_with_changes(&welcome, &known).unwrap();
    new_member.process_welcome(&welcome, &known).unwrap();
    assert_eq!(outcome.changes, changes);
    assert_eq!(outcome.changes.get(&33), Some(&Vec::new()));
    assert_eq!(
        outcome.changes.get(&44),
        Some(&new_member.signing_public_key().to_vec())
    );
    assert_eq!(outcome.changes.len(), 2);
    assert_eq!(
        outcome.roster.keys().copied().collect::<Vec<_>>(),
        [11, 22, 44]
    );

    creator.restart().unwrap();
    peer.restart().unwrap();
    new_member.restart().unwrap();
    let next = batch(&[
        peer.key_package().unwrap(),
        new_member.key_package().unwrap(),
    ]);
    let candidate = creator.process_proposals(&next, &known).unwrap().unwrap();
    let CommitOutcome::Applied { changes, .. } =
        creator.process_commit(&candidate.commit, &known).unwrap()
    else {
        panic!("expected applied commit")
    };
    assert!(changes.is_empty());
    assert!(peer.process_welcome_with_changes(&[0xff], &known).is_err());
    let outcome = peer
        .process_welcome_with_changes(&candidate.welcome.unwrap(), &known)
        .unwrap();
    assert!(outcome.changes.is_empty());
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn welcome_and_commit_changes_survive_reinitialization_like_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    let known = BTreeSet::from([11, 22, 33, 44, 55]);
    native.call(json!({"op":"init","slot":"cpp","user":33,"configure":false}));
    native.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    let make = |user| {
        let mut session = Session::new(123, user).unwrap();
        session.set_external_sender(&authority.package()).unwrap();
        session
    };
    let mut creator = make(11);
    let mut peer = make(22);
    let mut fourth = make(44);

    let make_batch = |packages: &[Vec<u8>]| {
        let proposals: Vec<_> = packages
            .iter()
            .flat_map(|package| authority.add(0, package))
            .collect();
        [vec![0], mls::vector(&proposals)].concat()
    };
    let initial = make_batch(&[
        peer.key_package().unwrap(),
        bytes(&native.call(json!({"op":"kp","slot":"cpp"})), "bytes"),
        fourth.key_package().unwrap(),
    ]);
    let initial = creator
        .process_proposals(&initial, &known)
        .unwrap()
        .unwrap();
    creator.process_commit(&initial.commit, &known).unwrap();
    let welcome = initial.welcome.unwrap();
    let rust = peer.process_welcome_with_changes(&welcome, &known).unwrap();
    let cpp = native.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known}));
    assert_eq!(rust.roster, rust.changes);
    assert_eq!(rust.changes, changes(&cpp));

    creator.restart().unwrap();
    peer.restart().unwrap();
    native.call(json!({"op":"reset_init","slot":"cpp"}));
    let mut fifth = make(55);
    let next = make_batch(&[
        peer.key_package().unwrap(),
        bytes(&native.call(json!({"op":"kp","slot":"cpp"})), "bytes"),
        fifth.key_package().unwrap(),
    ]);
    let candidate = creator.process_proposals(&next, &known).unwrap().unwrap();
    let CommitOutcome::Applied {
        changes: creator_changes,
        ..
    } = creator.process_commit(&candidate.commit, &known).unwrap()
    else {
        panic!("expected applied commit")
    };
    let welcome = candidate.welcome.unwrap();
    let rust = peer.process_welcome_with_changes(&welcome, &known).unwrap();
    let cpp = native.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known}));
    assert_eq!(rust.changes, changes(&cpp));
    assert_eq!(rust.changes, creator_changes);
    assert_eq!(rust.changes.get(&44), Some(&Vec::new()));
    assert_eq!(
        rust.changes.get(&55),
        Some(&fifth.signing_public_key().to_vec())
    );
    assert_eq!(rust.changes.len(), 2);

    creator.restart().unwrap();
    peer.restart().unwrap();
    native.call(json!({"op":"reset_init","slot":"cpp"}));
    let mut replacement = make(44);
    let mut rotated = make(55);
    let next = make_batch(&[
        creator.key_package().unwrap(),
        peer.key_package().unwrap(),
        replacement.key_package().unwrap(),
        rotated.key_package().unwrap(),
    ]);
    let candidate = native.call(json!({"op":"proposals","slot":"cpp","bytes":next,"known":known}));
    let outcome =
        native.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&candidate,"commit")}));
    let welcome = bytes(&candidate, "welcome");
    let first = creator
        .process_welcome_with_changes(&welcome, &known)
        .unwrap();
    let second = peer.process_welcome_with_changes(&welcome, &known).unwrap();
    assert_eq!(first.changes, changes(&outcome));
    assert_eq!(second.changes, first.changes);
    assert_eq!(
        first.changes.get(&55),
        Some(&rotated.signing_public_key().to_vec())
    );
    assert_eq!(
        first.changes.get(&44),
        Some(&replacement.signing_public_key().to_vec())
    );
    assert_eq!(first.changes.len(), 2);
}
