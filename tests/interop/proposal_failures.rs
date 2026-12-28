use rsdave::session::Session;
use rsdave_boringssl::sha256;
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[path = "../support/bridge.rs"]
mod bridge;
#[path = "../support/mls.rs"]
mod mls;
use bridge::Bridge;

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    serde_json::from_value(value[field].clone()).unwrap()
}
fn known() -> BTreeSet<u64> {
    BTreeSet::from([11, 22, 33, 44])
}
fn envelope(flag: u8, content: Vec<u8>) -> Vec<u8> {
    [vec![flag], mls::vector(&content)].concat()
}
fn revoke(references: &[Vec<u8>]) -> Vec<u8> {
    envelope(1, references.iter().flat_map(|r| mls::vector(r)).collect())
}
fn setup() -> (Bridge, mls::Authority, Session) {
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    bridge.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    let mut rust = Session::new(123, 11).unwrap();
    rust.set_external_sender(&authority.package()).unwrap();
    let package = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
    let bundle = rust
        .process_proposals(&envelope(0, authority.add(0, &package)), &known())
        .unwrap()
        .unwrap();
    rust.process_commit(&bundle.commit, &known()).unwrap();
    bridge
        .call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known()}));
    (bridge, authority, rust)
}
fn newcomer(authority: &mls::Authority, user: u64) -> (Session, Vec<u8>) {
    let mut session = Session::new(123, user).unwrap();
    session.set_external_sender(&authority.package()).unwrap();
    let proposal = authority.add(1, &session.key_package().unwrap());
    (session, proposal)
}
fn compare(bridge: &mut Bridge, rust: &Session, users: &[u64]) {
    assert_eq!(
        rust.epoch_authenticator().unwrap(),
        bytes(&bridge.call(json!({"op":"auth","slot":"cpp"})), "bytes")
    );
    assert_eq!(
        rust.roster().unwrap().keys().copied().collect::<Vec<_>>(),
        users
    );
    for &user in users {
        let secret = rust.media_secret(user).unwrap();
        assert_eq!(
            sha256(secret.as_slice()).as_ref(),
            bytes(
                &bridge.call(json!({"op":"hashes","slot":"cpp","user":user})),
                "domain"
            )
        );
    }
}
fn native_proposals(bridge: &mut Bridge, envelope: &[u8]) -> Value {
    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":envelope,"known":known()}))
}
fn native_rejects(bridge: &mut Bridge, envelope: &[u8]) {
    assert_eq!(
        bridge.request(&json!({"op":"proposals","slot":"cpp","bytes":envelope,"known":known()}))["ok"],
        false
    );
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn empty_proposals_are_successful_without_failure_callbacks() {
    let (mut bridge, authority, mut rust) = setup();
    let before = bridge.call(json!({"op":"failures","slot":"cpp"}))["count"].clone();
    assert!(rust.process_proposals(&[0, 0], &known()).unwrap().is_none());
    let result = bridge.call(json!({"op":"proposals","slot":"cpp","bytes":[0,0],"known":known()}));
    assert!(result["commit"].is_null());
    assert_eq!(
        bridge.call(json!({"op":"failures","slot":"cpp"}))["count"],
        before
    );

    let (_, add) = newcomer(&authority, 33);
    let batch = envelope(0, add);
    rust.process_proposals(&batch, &known()).unwrap().unwrap();
    native_proposals(&mut bridge, &batch);
    let revoke = revoke(&rust.proposal_references());
    assert!(rust.process_proposals(&revoke, &known()).unwrap().is_none());
    let result = bridge.call(json!({"op":"proposals","slot":"cpp","bytes":revoke,"known":known()}));
    assert!(result["commit"].is_null());
    assert_eq!(
        bridge.call(json!({"op":"failures","slot":"cpp"}))["count"],
        before
    );
    assert!(rust.process_proposals(&revoke, &known()).is_err());
    native_rejects(&mut bridge, &revoke);
    assert_eq!(
        bridge.call(json!({"op":"failures","slot":"cpp"}))["count"],
        before.as_u64().unwrap() + 1
    );
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn duplicate_proposal_precedes_recognition_revalidation() {
    use std::sync::{Arc, Mutex};
    let (mut bridge, authority, mut rust) = setup();
    let (_, add) = newcomer(&authority, 33);
    let batch = envelope(0, add);
    rust.process_proposals(&batch, &known()).unwrap().unwrap();
    native_proposals(&mut bridge, &batch);
    let references = rust.proposal_references();
    let labels = Arc::new(Mutex::new(Vec::new()));
    let observed = labels.clone();
    rust.set_native_failure_callback(Some(Arc::new(move |source, _| {
        observed.lock().unwrap().push(source.to_owned());
    })));
    let reduced = BTreeSet::from([11, 22]);
    assert!(rust.process_proposals(&batch, &reduced).is_err());
    assert_eq!(
        bridge.request(&json!({"op":"proposals","slot":"cpp","bytes":batch,"known":reduced}))["ok"],
        false
    );
    assert_eq!(
        json!(*labels.lock().unwrap()),
        bridge.call(json!({"op":"failures","slot":"cpp"}))["sources"]
    );
    assert_eq!(rust.proposal_references(), references);
}
#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn proposal_batches_are_transactional_and_duplicate_refs_reject() {
    let (mut bridge, authority, mut rust) = setup();
    let (mut third, add) = newcomer(&authority, 33);
    let (_, fourth) = newcomer(&authority, 44);
    let initial = envelope(0, add.clone());
    let candidate = rust.process_proposals(&initial, &known()).unwrap().unwrap();
    native_proposals(&mut bridge, &initial);
    let references = rust.proposal_references();
    for batch in [
        envelope(0, [fourth, add.clone()].concat()),
        envelope(0, add),
        revoke(&[references[0].clone(), vec![0xf1; 32]]),
        revoke(&[references[0].clone(), references[0].clone()]),
        envelope(1, [mls::vector(&references[0]), vec![2, 1]].concat()),
    ] {
        assert!(rust.process_proposals(&batch, &known()).is_err());
        native_rejects(&mut bridge, &batch);
        assert_eq!(rust.proposal_references(), references);
    }
    rust.process_commit(&candidate.commit, &known()).unwrap();
    bridge.call(json!({"op":"commit","slot":"cpp","bytes":candidate.commit}));
    third
        .process_welcome(&candidate.welcome.unwrap(), &known())
        .unwrap();
    compare(&mut bridge, &rust, &[11, 22, 33]);
    assert_eq!(third.epoch_authenticator(), rust.epoch_authenticator());
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn self_removal_and_its_commit_reject_before_reset_and_fresh_rejoin() {
    for rust_removed in [true, false] {
        let (mut bridge, authority, mut rust) = setup();
        let (_, add) = newcomer(&authority, 33);
        let removal = authority.remove(1, u32::from(!rust_removed));
        let batch = envelope(0, [removal.clone(), add].concat());
        let before = rust.epoch_authenticator().unwrap();
        if rust_removed {
            assert!(rust.process_proposals(&batch, &known()).is_err());
            assert!(rust.proposal_references().is_empty());
            let winner = native_proposals(&mut bridge, &envelope(0, removal));
            let commit = bytes(&winner, "commit");
            assert!(rust.process_commit(&commit, &known()).is_err());
            assert_eq!(rust.epoch_authenticator().unwrap(), before);
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
            rust.restart().unwrap();
            let add = envelope(0, authority.add(2, &rust.key_package().unwrap()));
            let rejoin = native_proposals(&mut bridge, &add);
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&rejoin,"commit")}));
            rust.process_welcome(&bytes(&rejoin, "welcome"), &known())
                .unwrap();
        } else {
            native_rejects(&mut bridge, &batch);
            let winner = rust
                .process_proposals(&envelope(0, removal), &known())
                .unwrap()
                .unwrap();
            assert_eq!(
                bridge.request(&json!({"op":"commit","slot":"cpp","bytes":winner.commit}))["ok"],
                false
            );
            assert_eq!(
                bytes(&bridge.call(json!({"op":"auth","slot":"cpp"})), "bytes"),
                before
            );
            rust.process_commit(&winner.commit, &known()).unwrap();
            bridge.call(json!({"op":"reset_init","slot":"cpp"}));
            bridge.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
            let package = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
            let rejoin = rust
                .process_proposals(&envelope(0, authority.add(2, &package)), &known())
                .unwrap()
                .unwrap();
            rust.process_commit(&rejoin.commit, &known()).unwrap();
            bridge.call(json!({"op":"welcome","slot":"cpp","bytes":rejoin.welcome.unwrap(),"known":known()}));
        }
        compare(&mut bridge, &rust, &[11, 22]);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn retains_only_sixteen_outbound_commits_per_epoch() {
    for rust_wins in [false, true] {
        let (mut bridge, authority, mut rust) = setup();
        let (mut third, add) = newcomer(&authority, 33);
        let first = envelope(0, add);
        let mut rust_commits = vec![rust.process_proposals(&first, &known()).unwrap().unwrap()];
        let mut native_commits = vec![native_proposals(&mut bridge, &first)];
        for _ in 0..16 {
            rust_commits.push(rust.process_proposals(&[0, 0], &known()).unwrap().unwrap());
            native_commits.push(native_proposals(&mut bridge, &[0, 0]));
        }
        assert!(
            rust.process_commit(&rust_commits[0].commit, &known())
                .is_err()
        );
        assert_eq!(
            bridge.request(
                &json!({"op":"commit","slot":"cpp","bytes":bytes(&native_commits[0], "commit")})
            )["ok"],
            false
        );
        let (commit, welcome) = if rust_wins {
            (
                rust_commits[1].commit.clone(),
                rust_commits[1].welcome.clone().unwrap(),
            )
        } else {
            (
                bytes(&native_commits[1], "commit"),
                bytes(&native_commits[1], "welcome"),
            )
        };
        rust.process_commit(&commit, &known()).unwrap();
        bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
        third.process_welcome(&welcome, &known()).unwrap();
        compare(&mut bridge, &rust, &[11, 22, 33]);
        assert_eq!(third.epoch_authenticator(), rust.epoch_authenticator());
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn commit_revalidates_recognition_without_losing_candidate() {
    use std::sync::{Arc, Mutex};
    let (mut bridge, authority, mut rust) = setup();
    let labels = Arc::new(Mutex::new(Vec::new()));
    let observed = labels.clone();
    rust.set_native_failure_callback(Some(Arc::new(move |source, _| {
        observed.lock().unwrap().push(source.to_owned());
    })));
    let (mut third, add) = newcomer(&authority, 33);
    let batch = envelope(0, add);
    let candidate = rust.process_proposals(&batch, &known()).unwrap().unwrap();
    native_proposals(&mut bridge, &batch);
    let references = rust.proposal_references();
    let reduced = BTreeSet::from([11, 22]);
    assert!(rust.process_commit(&[0xff], &reduced).is_err());
    assert_eq!(
        bridge.request(&json!({"op":"commit","slot":"cpp","bytes":[255],"known":reduced}))["ok"],
        false
    );
    assert!(rust.process_commit(&candidate.commit, &reduced).is_err());
    assert_eq!(
        bridge
            .request(&json!({"op":"commit","slot":"cpp","bytes":candidate.commit,"known":reduced}))
            ["ok"],
        false
    );
    let native_labels = bridge.call(json!({"op":"failures","slot":"cpp"}));
    assert_eq!(json!(*labels.lock().unwrap()), native_labels["sources"]);
    assert_eq!(labels.lock().unwrap().len(), 3);
    assert_eq!(rust.proposal_references(), references);
    rust.process_commit(&candidate.commit, &known()).unwrap();
    bridge.call(json!({"op":"commit","slot":"cpp","bytes":candidate.commit,"known":known()}));
    third
        .process_welcome(&candidate.welcome.unwrap(), &known())
        .unwrap();
    compare(&mut bridge, &rust, &[11, 22, 33]);
    assert_eq!(third.epoch_authenticator(), rust.epoch_authenticator());
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn proposal_flags_match_native() {
    let (mut bridge, _, mut rust) = setup();
    for flag in 0..=u8::MAX {
        let batch = [flag, 0];
        let actual = rust.process_proposals(&batch, &known()).is_ok();
        let native =
            bridge.request(&json!({"op":"proposals","slot":"cpp","bytes":batch,"known":known()}));
        assert_eq!(actual, native["ok"].as_bool().unwrap(), "flag={flag}");
        assert_eq!(actual, flag <= 1, "flag={flag}");
    }
}
