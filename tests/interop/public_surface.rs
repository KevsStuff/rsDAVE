use crate::bridge;
use crate::mls;
use rsdave::{
    Error, MediaKeyRatchet, MediaType, Receiver, Sender, TRANSITION_GRACE,
    session::{CommitOutcome, Session, SessionError},
};
use rsdave_boringssl::sha256;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
fn bytes(value: &Value, name: &str) -> Vec<u8> {
    serde_json::from_value(value[name].clone()).unwrap()
}

fn native_source(name: &str) -> String {
    if cfg!(target_env = "msvc") {
        format!("discord::dave::mls::Session::{name}")
    } else {
        name.to_owned()
    }
}

#[test]
#[ignore = "requires pinned native libdave bridge"]
fn native_callback_sources_preserve_typed_operations_and_match_policy_rejections() {
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    native.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    let mut rust = Session::new(123, 33).unwrap();
    rust.set_external_sender(&authority.package()).unwrap();
    let typed = Arc::new(Mutex::new(Vec::new()));
    let observed = typed.clone();
    rust.set_failure_callback(Some(Arc::new(move |source, error| {
        observed.lock().unwrap().push((source, error.clone()));
    })));
    let labels = Arc::new(Mutex::new(Vec::new()));
    let observed = labels.clone();
    rust.set_native_failure_callback(Some(Arc::new(move |source, error| {
        observed.lock().unwrap().push((source, error.clone()));
    })));
    let kp = rust.key_package().unwrap();
    let proposal = authority.add(
        0,
        &mls::package(44u64.to_be_bytes().to_vec(), 0, u64::MAX, false),
    );
    let envelope = [vec![0], mls::vector(&proposal)].concat();
    assert!(rust.process_proposals(&envelope, &BTreeSet::new()).is_err());
    assert_eq!(
        native.request(&json!({"op":"proposals","slot":"cpp","bytes":envelope,"known":[]}))["ok"],
        false
    );
    let mut damaged = proposal;
    *damaged.last_mut().unwrap() ^= 1;
    let envelope = [vec![0], mls::vector(&damaged)].concat();
    assert!(
        rust.process_proposals(&envelope, &BTreeSet::from([44]))
            .is_err()
    );
    assert_eq!(
        native.request(&json!({"op":"proposals","slot":"cpp","bytes":envelope,"known":[44]}))["ok"],
        false
    );
    assert!(rust.proposal_references().is_empty());

    let native_kp = bytes(&native.call(json!({"op":"kp","slot":"cpp"})), "bytes");
    let mut creator = Session::new(123, 11).unwrap();
    creator.set_external_sender(&authority.package()).unwrap();
    let proposals = [authority.add(0, &kp), authority.add(0, &native_kp)].concat();
    let known = BTreeSet::from([11, 22, 33]);
    let bundle = creator
        .process_proposals(&[vec![0], mls::vector(&proposals)].concat(), &known)
        .unwrap()
        .unwrap();
    let welcome = bundle.welcome.unwrap();
    assert!(
        rust.process_welcome(&welcome, &BTreeSet::from([22, 33]))
            .is_err()
    );
    assert_eq!(
        native.request(&json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":[22,33]}))["ok"],
        false
    );
    assert!(rust.process_welcome(&[255], &known).is_err());
    assert_eq!(
        native.request(&json!({"op":"welcome","slot":"cpp","bytes":[255],"known":known}))["ok"],
        false
    );
    rust.process_welcome(&welcome, &known).unwrap();
    native.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known}));
    assert_eq!(
        rust.epoch_authenticator().unwrap(),
        bytes(&native.call(json!({"op":"auth","slot":"cpp"})), "bytes")
    );
    let expected = [
        "ValidateProposalMessage",
        "ProcessProposals",
        "VerifyWelcomeState",
        "ProcessWelcome",
    ]
    .map(native_source);
    let events = labels.lock().unwrap();
    assert_eq!(
        events.iter().map(|event| event.0).collect::<Vec<_>>(),
        expected
    );
    assert_eq!(
        native.call(json!({"op":"failures","slot":"cpp"}))["sources"],
        json!(expected)
    );
    let old = typed.lock().unwrap();
    assert_eq!(
        old.iter().map(|event| event.0).collect::<Vec<_>>(),
        [
            "ProcessProposals",
            "ProcessProposals",
            "ProcessWelcome",
            "ProcessWelcome"
        ]
    );
    assert_eq!(
        old.iter().map(|event| &event.1).collect::<Vec<_>>(),
        events.iter().map(|event| &event.1).collect::<Vec<_>>()
    );
}

#[test]
fn native_callback_survives_init_reset_and_can_be_disabled_independently() {
    let mut session = Session::uninitialized().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    session.set_native_failure_callback(Some(Arc::new(move |source, _| {
        observed.lock().unwrap().push(source)
    })));
    assert!(session.set_external_sender(&[255]).is_err());
    session.init(1, 123, 11).unwrap();
    session.reset().unwrap();
    assert_eq!(
        session.process_commit(&[255], &BTreeSet::new()).unwrap(),
        CommitOutcome::IgnoredDuringReset
    );
    session.set_native_failure_callback(None);
    assert!(session.set_external_sender(&[255]).is_err());
    assert_eq!(
        *events.lock().unwrap(),
        ["SetExternalSender", "ProcessCommit"].map(native_source)
    );
}

#[test]
fn default_transition_duration_is_public() {
    const GRACE: Duration = TRANSITION_GRACE;
    assert_eq!(GRACE, Duration::from_secs(10));
}

#[test]
#[ignore = "requires pinned native libdave bridge"]
fn reset_init_version_and_changed_participant_match_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    let mut authority = mls::Authority::new(123);
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    native.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    let mut rust = Session::new(123, 11).unwrap();
    rust.set_external_sender(&authority.package()).unwrap();
    let public = rust.signing_public_key().to_vec();
    let native_public = bytes(
        &native.call(json!({"op":"identity","slot":"cpp"})),
        "public",
    );
    for version in [0, 1, 65535] {
        rust.set_protocol_version(version);
        assert_eq!(
            rust.protocol_version(),
            native.call(json!({"op":"version","slot":"cpp","version":version}))["version"]
        );
    }
    rust.reset().unwrap();
    native.call(json!({"op":"reset","slot":"cpp"}));
    assert_eq!(
        rust.protocol_version(),
        native.call(json!({"op":"version","slot":"cpp"}))["version"]
    );
    assert!(rust.key_package().is_err());
    assert!(bytes(&native.call(json!({"op":"kp","slot":"cpp"})), "bytes").is_empty());
    assert_eq!(
        rust.process_commit(&[0xff], &BTreeSet::new()).unwrap(),
        CommitOutcome::IgnoredDuringReset
    );
    assert_eq!(
        native.call(json!({"op":"commit","slot":"cpp","bytes":[255]}))["ignored"],
        true
    );
    rust.set_external_sender(&authority.package()).unwrap();
    native.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    assert!(rust.process_proposals(&[0, 0], &BTreeSet::new()).is_err());
    assert_eq!(
        native.request(&json!({"op":"proposals","slot":"cpp","bytes":[0,0],"known":[]}))["ok"],
        false
    );
    authority.group = 456;
    rust.init(1, 456, 33).unwrap();
    native.call(json!({"op":"reinit","slot":"cpp","group":456,"user":44}));
    assert_eq!(rust.signing_public_key(), public);
    assert_eq!(
        bytes(
            &native.call(json!({"op":"identity","slot":"cpp"})),
            "public"
        ),
        native_public
    );
    let kp = bytes(&native.call(json!({"op":"kp","slot":"cpp"})), "bytes");
    let known = BTreeSet::from([33, 44]);
    let input = [vec![0], mls::vector(&authority.add(0, &kp))].concat();
    let bundle = rust.process_proposals(&input, &known).unwrap().unwrap();
    rust.process_commit(&bundle.commit, &known).unwrap();
    native.call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known}));
    assert_eq!(
        rust.epoch_authenticator().unwrap(),
        bytes(&native.call(json!({"op":"auth","slot":"cpp"})), "bytes")
    );
    for user in known {
        let ratchet = rust.key_ratchet(user).unwrap();
        assert_eq!(
            sha256(ratchet.domain_identity().as_slice()).as_ref(),
            bytes(
                &native.call(json!({"op":"hashes","slot":"cpp","user":user})),
                "domain"
            )
        );
    }
}

#[test]
#[ignore = "requires pinned native libdave bridge"]
fn ratchet_get_delete_and_domain_match_native() {
    let actions = json!([
        {"op":"get","generation":2},{"op":"get","generation":0},{"op":"delete","generation":1},
        {"op":"get","generation":1},{"op":"get","generation":2},{"op":"delete","generation":100},
        {"op":"get","generation":3},{"op":"delete","generation":3},{"op":"delete","generation":3},{"op":"get","generation":3}
    ]);
    let mut native = bridge::Bridge::new("reference");
    let result =
        native.call(json!({"op":"ratchet_sequence","secret":vec![42;16],"actions":actions}));
    let mut ratchet = MediaKeyRatchet::new([42; 16]);
    assert_eq!(
        sha256(ratchet.domain_identity().as_slice()).as_ref(),
        bytes(&result, "domain")
    );
    let mut index = 0;
    for action in actions.as_array().unwrap() {
        let generation = action["generation"].as_u64().unwrap() as u32;
        if action["op"] == "delete" {
            ratchet.delete_key(generation);
        } else {
            let expected: Vec<u8> = serde_json::from_value(result["keys"][index].clone()).unwrap();
            match ratchet.key(generation) {
                Ok(key) => assert_eq!(sha256(key.as_slice()).as_ref(), expected),
                Err(error) => {
                    assert_eq!(error, Error::Expired);
                    assert!(expected.is_empty());
                }
            }
            index += 1;
        }
    }
}

#[test]
#[ignore = "requires pinned native libdave bridge"]
fn encryptor_and_decryptor_counters_match_native() {
    let mut native = bridge::Bridge::new("reference");
    let expected = native.call(json!({"op":"media_stats"}));
    let sender = Sender::new();
    let mut receiver = Receiver::new();
    let versions = Arc::new(Mutex::new(Vec::new()));
    let observed = versions.clone();
    let queried = sender.clone();
    sender
        .set_protocol_version_changed_callback(Some(Arc::new(move || {
            observed
                .lock()
                .unwrap()
                .push(queried.protocol_version().unwrap())
        })))
        .unwrap();
    let clear = [1, 2, 3, 4];
    assert_eq!(sender.encrypt_opus(&clear), Err(Error::MissingKey));
    sender.set_passthrough(true).unwrap();
    sender.encrypt_opus(&clear).unwrap();
    sender.set_passthrough(false).unwrap();
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new([42; 16])))
        .unwrap();
    let frame = sender.encrypt_opus(&clear).unwrap();
    assert_eq!(frame, bytes(&expected, "ciphertext"));
    let now = Instant::now();
    assert_eq!(receiver.decrypt_opus(&frame, now), Err(Error::MissingKey));
    receiver
        .install_ratchet(MediaKeyRatchet::new([42; 16]), now, Duration::from_secs(10))
        .unwrap();
    let mut damaged = frame.clone();
    damaged[0] ^= 1;
    assert_eq!(
        receiver.decrypt_opus(&damaged, now),
        Err(Error::Authentication)
    );
    assert_eq!(receiver.decrypt_opus(&frame, now).unwrap(), clear);
    assert_eq!(receiver.decrypt_opus(&frame, now), Err(Error::Replay));
    receiver.decrypt_opus(&rsdave::OPUS_SILENCE, now).unwrap();
    assert!(receiver.decrypt_video(&clear, now).is_err());
    receiver
        .transition_passthrough(true, now, Duration::from_secs(10))
        .unwrap();
    receiver.decrypt_video(&clear, now).unwrap();
    let e = sender.stats(MediaType::Audio).unwrap();
    assert_eq!(json!(*versions.lock().unwrap()), expected["versions"]);
    sender.set_protocol_version_changed_callback(None).unwrap();
    assert_eq!(
        json!([
            e.passthrough_count,
            e.encrypt_success_count,
            e.encrypt_failure_count,
            e.encrypt_attempts,
            e.encrypt_max_attempts,
            e.encrypt_missing_key_count
        ]),
        expected["encrypt"]
    );
    for (media, name) in [(MediaType::Audio, "audio"), (MediaType::Video, "video")] {
        let d = receiver.stats(media);
        assert_eq!(
            json!([
                d.passthrough_count,
                d.decrypt_success_count,
                d.decrypt_failure_count,
                d.decrypt_attempts,
                d.decrypt_missing_key_count,
                d.decrypt_invalid_nonce_count
            ]),
            expected[name]
        );
    }
}

#[test]
fn callbacks_can_query_sender_and_survive_session_init() {
    let sender = Sender::new();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observed = events.clone();
    let queried = sender.clone();
    sender
        .set_protocol_version_changed_callback(Some(Arc::new(move || {
            observed
                .lock()
                .unwrap()
                .push(queried.protocol_version().unwrap())
        })))
        .unwrap();
    for enabled in [true, true, false, false] {
        sender.set_passthrough(enabled).unwrap();
    }
    assert_eq!(*events.lock().unwrap(), [0, 1]);
    sender.set_passthrough(true).unwrap();
    sender.reset().unwrap();
    assert_eq!(*events.lock().unwrap(), [0, 1, 0, 1]);
    sender.set_protocol_version_changed_callback(None).unwrap();
    let failures = Arc::new(Mutex::new(Vec::new()));
    let observed = failures.clone();
    let mut session = Session::uninitialized().unwrap();
    session.set_failure_callback(Some(Arc::new(move |source, _| {
        observed.lock().unwrap().push(source)
    })));
    assert!(session.set_external_sender(&[0xff]).is_err());
    session.init(1, 123, 11).unwrap();
    assert!(
        session
            .process_proposals(&[0xff], &BTreeSet::new())
            .is_err()
    );
    assert_eq!(
        *failures.lock().unwrap(),
        ["SetExternalSender", "ProcessProposals"]
    );
}

#[test]
#[ignore = "requires pinned native libdave bridge"]
fn ignored_commits_notify_failure_once_like_native() {
    let mut native = bridge::Bridge::new("reference");
    let external = bytes(&native.call(json!({"op":"authority","group":123})), "bytes");
    for state in ["uninitialized", "reset", "pending"] {
        native
            .call(json!({"op":"init","slot":"cpp","user":22,"configure":state != "uninitialized"}));
        let mut rust = if state == "uninitialized" {
            Session::uninitialized().unwrap()
        } else {
            let mut session = Session::new(123, 11).unwrap();
            session.set_external_sender(&external).unwrap();
            session
        };
        if state != "pending" {
            rust.reset().unwrap();
            native.call(json!({"op":"reset","slot":"cpp"}));
        }
        let failures = Arc::new(Mutex::new(Vec::new()));
        let observed = failures.clone();
        rust.set_failure_callback(Some(Arc::new(move |source, error| {
            observed.lock().unwrap().push((source, error.clone()));
        })));
        for input in [Vec::new(), vec![0xff]] {
            let before = native.call(json!({"op":"failures","slot":"cpp"}))["count"]
                .as_u64()
                .unwrap();
            let rust_before = failures.lock().unwrap().len();
            assert_eq!(
                rust.process_commit(&input, &BTreeSet::new()).unwrap(),
                CommitOutcome::IgnoredDuringReset,
                "state={state}"
            );
            assert_eq!(
                native.call(json!({"op":"commit","slot":"cpp","bytes":input}))["ignored"],
                true
            );
            let after = native.call(json!({"op":"failures","slot":"cpp"}))["count"]
                .as_u64()
                .unwrap();
            assert_eq!(after - before, 1, "state={state}");
            let failures = failures.lock().unwrap();
            assert_eq!(failures.len() - rust_before, 1, "state={state}");
            assert_eq!(
                failures[rust_before],
                ("ProcessCommit", SessionError::State)
            );
        }
    }
}

#[test]
fn installed_ratchets_keep_deleted_keys_and_duplicate_install_keeps_replay() {
    let mut ratchet = MediaKeyRatchet::new([42; 16]);
    ratchet.key(0).unwrap();
    ratchet.delete_key(0);
    let sender = Sender::new();
    sender.set_key_ratchet(Some(ratchet)).unwrap();
    assert_eq!(sender.encrypt_opus(b"frame"), Err(Error::Expired));
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new([42; 16])))
        .unwrap();
    let frame = sender.encrypt_opus(b"frame").unwrap();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver
        .install_ratchet(MediaKeyRatchet::new([42; 16]), now, Duration::ZERO)
        .unwrap();
    receiver.decrypt_opus(&frame, now).unwrap();
    receiver
        .install_ratchet(MediaKeyRatchet::new([42; 16]), now, Duration::from_secs(10))
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&frame, now), Err(Error::Replay));
}
