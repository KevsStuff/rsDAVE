//! Executed mixed-language checks. Build the pinned bridge using
//! tests/interop/harness/build-reference.ps1, then cargo test --test interop -- --ignored.
use crate::video_samples;
use rsdave::session::{CommitOutcome, Session};
use rsdave_boringssl::sha256;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use crate::bridge;
use crate::mls;
use bridge::Bridge;
fn bytes(value: &Value, key: &str) -> Vec<u8> {
    serde_json::from_value(value[key].clone()).unwrap()
}

fn changes(value: &Value) -> BTreeMap<u64, Vec<u8>> {
    serde_json::from_value::<Vec<(u64, Vec<u8>)>>(value["changes"].clone())
        .unwrap()
        .into_iter()
        .collect()
}

fn apply_both(
    bridge: &mut Bridge,
    rust: &mut Session,
    commit: &[u8],
    known: &BTreeSet<u64>,
) -> CommitOutcome {
    let outcome = rust.process_commit(commit, known).unwrap();
    let cpp = bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
    let CommitOutcome::Applied {
        changes: rust_changes,
        roster,
        ..
    } = &outcome
    else {
        panic!("expected active group");
    };
    assert_eq!(*rust_changes, changes(&cpp));
    assert_eq!(*roster, rust.roster().unwrap());
    outcome
}

fn compare(bridge: &mut Bridge, rust: &Session, users: &[u64]) {
    let cpp = bytes(&bridge.call(json!({"op":"auth","slot":"cpp"})), "bytes");
    assert_eq!(rust.epoch_authenticator().unwrap(), cpp);
    for user in users {
        let secret = rust.media_secret(*user).unwrap();
        let hashes = bridge.call(json!({"op":"hashes","slot":"cpp","user":user}));
        // Compare the full exporter via a fingerprint; do not log raw media secrets.
        assert_eq!(sha256(&secret).as_ref(), bytes(&hashes, "domain"));
    }
}
fn media(bridge: &mut Bridge, rust: &mut Session, epoch: u16, users: &[u64]) {
    let now = Instant::now();
    rust.prepare_media(epoch, now, Duration::from_secs(10))
        .unwrap();
    rust.execute_media(epoch).unwrap();
    bridge.call(json!({"op":"media","slot":"cpp","known":users}));
    let mut encrypted = Vec::with_capacity(4096);
    let mut plain = Vec::with_capacity(4096);
    rust.encrypt_opus_into(b"Rust to real libdave", &mut encrypted)
        .unwrap();
    let output = bytes(
        &bridge.call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":encrypted})),
        "bytes",
    );
    assert_eq!(output, b"Rust to real libdave");
    encrypted = bytes(
        &bridge.call(json!({"op":"encrypt","slot":"cpp","bytes":b"real libdave to Rust".to_vec()})),
        "bytes",
    );
    rust.decrypt_opus_into(22, &encrypted, now, &mut plain)
        .unwrap();
    assert_eq!(plain, b"real libdave to Rust");
    for sample in video_samples::samples() {
        rust.encrypt_video_into(sample.codec, &sample.source, &mut encrypted)
            .unwrap();
        let output = bytes(
            &bridge.call(
                json!({"op":"decrypt","slot":"cpp","user":11,"bytes":encrypted,"video":true}),
            ),
            "bytes",
        );
        assert_eq!(output, sample.normalized, "MLS video {}", sample.name);
        encrypted = bytes(
            &bridge.call(
                json!({"op":"encrypt","slot":"cpp","codec":sample.name,"bytes":sample.source}),
            ),
            "bytes",
        );
        rust.decrypt_video_into(22, &encrypted, now, &mut plain)
            .unwrap();
        assert_eq!(plain, sample.normalized, "MLS video {}", sample.name);
    }
}

fn fixed(bridge: &mut Bridge) {
    bridge.call(json!({"op":"init","slot":"cpp","user":22}));
    bridge.call(json!({"op":"fixed_media","slot":"cpp","secret":(0u8..16).collect::<Vec<_>>(),"known":[11,22]}));
}
fn fixed_sender() -> rsdave::Sender {
    let sender = rsdave::Sender::new();
    sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
    sender.execute().unwrap();
    sender
}
fn fixed_receiver(now: Instant) -> rsdave::Receiver {
    let mut receiver = rsdave::Receiver::new();
    receiver
        .install(
            std::array::from_fn(|i| i as u8),
            now,
            Duration::from_secs(10),
        )
        .unwrap();
    receiver
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn large_frames_match_libdave_without_a_library_size_cap() {
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":1234567890u64}));
    for (codec, name, length) in [
        (rsdave::Codec::Opus, "opus", 9 * 1024 * 1024),
        (rsdave::Codec::Vp8, "vp8", 2 * 1024 * 1024),
        (rsdave::Codec::Vp9, "vp9", 2 * 1024 * 1024),
        (rsdave::Codec::H264, "h264", 2 * 1024 * 1024),
        (rsdave::Codec::H265, "h265", 2 * 1024 * 1024),
        (rsdave::Codec::Av1, "av1", 2 * 1024 * 1024),
    ] {
        fixed(&mut bridge);
        let mut plain = vec![0x55; length];
        let video = codec != rsdave::Codec::Opus;
        if codec == rsdave::Codec::Av1 {
            plain[0] = 0x30;
        } else if codec == rsdave::Codec::H264 {
            plain[..6].copy_from_slice(&[0, 0, 0, 1, 0x61, 0xe0]);
        } else if codec == rsdave::Codec::H265 {
            plain[..6].copy_from_slice(&[0, 0, 0, 1, 2, 1]);
        }
        let sender = fixed_sender();
        let rust = if video {
            sender.encrypt_video(codec, &plain)
        } else {
            sender.encrypt_opus(&plain)
        }
        .unwrap();
        let cpp = bytes(
            &bridge.call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":plain})),
            "bytes",
        );
        assert!(rust == cpp, "large {name} ciphertext differs");
        let clear = bytes(
            &bridge.call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":rust,"video":video})),
            "bytes",
        );
        assert!(clear == plain, "large {name} native decryption differs");
        let now = Instant::now();
        let mut receiver = fixed_receiver(now);
        let clear = if video {
            receiver.decrypt_video(&cpp, now)
        } else {
            receiver.decrypt_opus(&cpp, now)
        }
        .unwrap();
        assert!(clear == plain, "large {name} Rust decryption differs");
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn self_removal_rejects_then_reset_rejoins_with_fresh_media() {
    let mut bridge = Bridge::new("reference");
    let external = bytes(
        &bridge.call(json!({"op":"authority","group":1234567890u64})),
        "bytes",
    );
    bridge.call(json!({"op":"init","slot":"cpp","user":22}));
    let mut rust = Session::new(1234567890, 11).unwrap();
    rust.set_external_sender(&external).unwrap();
    let known = BTreeSet::from([11, 22]);
    let public = rust.signing_public_key().to_vec();
    let mut previous_secret: Option<[u8; 16]> = None;
    let mut stale_frame: Option<Vec<u8>> = None;
    for round in 0..2u16 {
        let epoch = u64::from(round) * 2;
        let add = bytes(
            &bridge.call(json!({"op":"add","epoch":epoch,"bytes":rust.key_package().unwrap()})),
            "bytes",
        );
        let bundle = bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
        let commit = bytes(&bundle, "commit");
        bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
        let welcome = bytes(&bundle, "welcome");
        if round == 1 {
            for at in [0, welcome.len() / 2, welcome.len() - 1] {
                let mut damaged = welcome.clone();
                damaged[at] ^= 0x40;
                assert!(rust.process_welcome(&damaged, &known).is_err());
                assert!(rust.roster().is_err());
                assert!(rust.encrypt_opus(b"rejected welcome").is_err());
            }
        }
        rust.process_welcome(&welcome, &known).unwrap();
        compare(&mut bridge, &rust, &[11, 22]);
        assert_eq!(rust.signing_public_key(), public);
        assert!(rust.encrypt_opus(b"not prepared after welcome").is_err());
        assert!(rust.execute_media(1).is_err());
        let secret = rust.media_secret(11).unwrap();
        if let Some(previous) = previous_secret {
            assert_ne!(secret, previous);
        }
        previous_secret = Some(secret);
        media(&mut bridge, &mut rust, round + 1, &[11, 22]);
        if let Some(frame) = &stale_frame {
            assert!(rust.decrypt_opus(22, frame, Instant::now()).is_err());
        }
        if round == 1 {
            break;
        }
        let now = Instant::now();
        let old = bytes(
            &bridge.call(
                json!({"op":"encrypt","slot":"cpp","bytes":b"in flight before removal".to_vec()}),
            ),
            "bytes",
        );
        let remove = bytes(
            &bridge.call(json!({"op":"remove","epoch":1,"leaf":1})),
            "bytes",
        );
        assert!(rust.process_proposals(&remove, &known).is_err());
        let removal =
            bridge.call(json!({"op":"proposals","slot":"cpp","bytes":remove,"known":known}));
        let commit = bytes(&removal, "commit");
        let before = (
            rust.roster(),
            rust.epoch_authenticator(),
            rust.proposal_references(),
        );
        for at in [0, commit.len() / 2, commit.len() - 1] {
            let mut damaged = commit.clone();
            damaged[at] ^= 0x40;
            assert!(rust.process_commit(&damaged, &known).is_err());
            assert_eq!(
                (
                    rust.roster(),
                    rust.epoch_authenticator(),
                    rust.proposal_references()
                ),
                before
            );
            assert_eq!(
                bridge.request(&json!({"op":"commit","slot":"cpp","bytes":damaged}))["ok"],
                false
            );
        }
        assert!(rust.process_commit(&commit, &known).is_err());
        assert_eq!(
            (
                rust.roster(),
                rust.epoch_authenticator(),
                rust.proposal_references()
            ),
            before
        );
        // Rejecting our removal leaves the established media epoch usable.
        rust.decrypt_opus(22, &old, now).unwrap();
        bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
        rust.restart().unwrap();
        assert!(rust.roster().is_err());
        assert!(rust.epoch_authenticator().is_err());
        assert!(rust.media_secret(11).is_err());
        assert!(rust.prepare_media(1, now, Duration::ZERO).is_err());
        assert!(rust.execute_media(1).is_err());
        assert!(rust.encrypt_opus(b"removed participant").is_err());
        assert!(rust.decrypt_opus(22, &old, now).is_err());
        stale_frame = Some(old);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn mls_tree_growth_removal_and_vacant_leaf_reuse_match_libdave() {
    use tls_codec::{Deserialize, Serialize, VLBytes};
    fn batch(envelopes: &[Vec<u8>]) -> Vec<u8> {
        let mut content = Vec::new();
        for envelope in envelopes {
            let mut input = &envelope[1..];
            content.extend_from_slice(VLBytes::tls_deserialize(&mut input).unwrap().as_slice());
            assert!(input.is_empty());
        }
        let mut envelope = vec![0];
        envelope.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
        envelope
    }
    let mut bridge = Bridge::new("reference");
    let external = bytes(
        &bridge.call(json!({"op":"authority","group":1234567890u64})),
        "bytes",
    );
    bridge.call(json!({"op":"init","slot":"cpp","user":22}));
    let mut rust = Session::new(1234567890, 11).unwrap();
    rust.set_external_sender(&external).unwrap();
    let mut known = BTreeSet::from([11, 22]);
    let package = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
    let proposal = bytes(
        &bridge.call(json!({"op":"add","epoch":0,"bytes":package})),
        "bytes",
    );
    let first = rust.process_proposals(&proposal, &known).unwrap().unwrap();
    rust.process_commit(&first.commit, &known).unwrap();
    bridge.call(json!({"op":"welcome","slot":"cpp","bytes":first.welcome.unwrap(),"known":known}));

    // Grow across multiple tree levels, remove alternating leaves, then fill
    // those holes in a single commit. All inputs originate in this test.
    for epoch in 1..=8u16 {
        let mut newcomers = Vec::new();
        let mut proposals = Vec::new();
        if epoch == 7 {
            for leaf in [2, 4, 6] {
                proposals.push(bytes(
                    &bridge.call(json!({"op":"remove","epoch":epoch,"leaf":leaf})),
                    "bytes",
                ));
            }
        } else {
            let users = if epoch == 8 {
                vec![101, 102, 103]
            } else {
                vec![30 + u64::from(epoch)]
            };
            for user in users {
                known.insert(user);
                let mut newcomer = Session::new(1234567890, user).unwrap();
                newcomer.set_external_sender(&external).unwrap();
                proposals.push(bytes(
                    &bridge.call(
                        json!({"op":"add","epoch":epoch,"bytes":newcomer.key_package().unwrap()}),
                    ),
                    "bytes",
                ));
                newcomers.push(newcomer);
            }
        }
        let envelope = batch(&proposals);
        let rust_bundle = rust.process_proposals(&envelope, &known).unwrap().unwrap();
        let cpp_bundle =
            bridge.call(json!({"op":"proposals","slot":"cpp","bytes":envelope,"known":known}));
        let (commit, welcome) = if epoch % 2 == 0 {
            (rust_bundle.commit, rust_bundle.welcome)
        } else {
            (
                bytes(&cpp_bundle, "commit"),
                Some(bytes(&cpp_bundle, "welcome")),
            )
        };
        let outcome = apply_both(&mut bridge, &mut rust, &commit, &known);
        let CommitOutcome::Applied {
            changes, roster, ..
        } = outcome
        else {
            unreachable!()
        };
        if epoch == 7 {
            assert_eq!(
                changes,
                BTreeMap::from([(31, vec![]), (33, vec![]), (35, vec![])])
            );
            for user in [31, 33, 35] {
                compare(&mut bridge, &rust, &[user]);
            }
        } else {
            assert_eq!(changes.len(), newcomers.len());
        }
        for newcomer in &mut newcomers {
            assert_eq!(
                newcomer
                    .process_welcome(welcome.as_ref().unwrap(), &known)
                    .unwrap(),
                roster
            );
            assert_eq!(
                newcomer.epoch_authenticator().unwrap(),
                rust.epoch_authenticator().unwrap()
            );
            for &user in roster.keys() {
                assert_eq!(
                    newcomer.media_secret(user).unwrap(),
                    rust.media_secret(user).unwrap()
                );
            }
        }
        let users: Vec<_> = roster.keys().copied().collect();
        compare(&mut bridge, &rust, &users);
        media(&mut bridge, &mut rust, epoch + 1, &users);
        assert_eq!(
            roster.len(),
            if epoch <= 6 {
                2 + usize::from(epoch)
            } else if epoch == 7 {
                5
            } else {
                8
            }
        );
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn video_codecs_match_actual_libdave_byte_for_byte_and_decrypt_both_ways() {
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":1234567890u64}));
    for sample in video_samples::samples() {
        fixed(&mut bridge);
        let rust = fixed_sender()
            .encrypt_video(sample.codec, &sample.source)
            .unwrap();
        let cpp = bytes(
            &bridge.call(
                json!({"op":"encrypt","slot":"cpp","codec":sample.name,"bytes":sample.source}),
            ),
            "bytes",
        );
        assert_eq!(rust, cpp, "exact {} ciphertext", sample.name);
        let mut tampered = rust.clone();
        tampered[0] ^= 0x40;
        assert_eq!(
            bridge.request(
                &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":tampered,"video":true})
            )["ok"],
            false
        );
        let plain = bytes(
            &bridge.call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":rust,"video":true})),
            "bytes",
        );
        assert_eq!(
            plain, sample.normalized,
            "reference plaintext {}",
            sample.name
        );
        let now = Instant::now();
        assert_eq!(
            fixed_receiver(now).decrypt_video(&cpp, now).unwrap(),
            sample.normalized
        );
    }
    // Exact raw-input comparison preserves upstream's trailing-discard behavior.
    // Outbound tail cleanup is a caller policy.
    let prefix = [
        0x0e, 0x20, 0x82, 0, 0xa5, 0x5a, 0x36, 0x28, 0x82, 0, 0x11, 0x22,
    ];
    let normalized = [0x0e, 0x20, 2, 0xa5, 0x5a, 0x36, 0x28, 2, 0x11, 0x22];
    for suffix in [
        vec![0x12, 0],
        vec![0x42, 0],
        vec![0x7a, 0],
        vec![
            0x12, 0, 0x42, 2, 0x55, 0xaa, 0x7e, 0x20, 0x81, 0, 0xbb, 0x12, 0,
        ],
    ] {
        let mut source = prefix.to_vec();
        source.extend_from_slice(&suffix);
        fixed(&mut bridge);
        let rust = fixed_sender()
            .encrypt_video(rsdave::Codec::Av1, &source)
            .unwrap();
        let cpp = bytes(
            &bridge.call(json!({"op":"encrypt","slot":"cpp","codec":"av1","bytes":source})),
            "bytes",
        );
        assert_eq!(
            rust, cpp,
            "raw reference equivalence with AV1 tails {suffix:?}"
        );
        assert_eq!(
            bytes(
                &bridge
                    .call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":rust,"video":true})),
                "bytes"
            ),
            normalized
        );
        assert_eq!(
            fixed_receiver(Instant::now())
                .decrypt_video(&cpp, Instant::now())
                .unwrap(),
            normalized
        );
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn h26x_retries_and_exhaustion_match_actual_libdave_and_preserve_shared_nonce() {
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":1234567890u64}));
    assert_eq!(
        bridge.call(json!({"op":"manager_case"})),
        json!({
        "future_before_lifetime":false,"future_after_lifetime":true,"replay_allowed":false,
        "previous_missing_nonce_allowed":true,"unrequested_intermediate_retained":false,
        "late_intermediate_created":true,"late_intermediate_at_deadline":true,
        "late_intermediate_after_deadline":false,"domain_expired_at_deadline":false,
        "domain_expired_after_deadline":true})
    );
    for (codec, name) in [(rsdave::Codec::H264, "h264"), (rsdave::Codec::H265, "h265")] {
        fixed(&mut bridge);
        let source = video_samples::boundary_input(codec);
        let rust = fixed_sender().encrypt_video(codec, &source).unwrap();
        let cpp = bridge.call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":source}));
        assert_eq!(rust, bytes(&cpp, "bytes"));
        assert_eq!(cpp["attempts"], 2);
        for exhaust in [false, true] {
            fixed(&mut bridge);
            let sender = fixed_sender();
            let source = video_samples::retry_input(codec, exhaust);
            let rust = sender.encrypt_video(codec, &source);
            let cpp=bridge.call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":source,"allow_failure":true}));
            if exhaust {
                assert_eq!(rust, Err(rsdave::Error::TooManyAttempts));
                assert_eq!(cpp["code"], 4);
                assert_eq!(cpp["attempts"], 10);
            } else {
                assert_eq!(rust.unwrap(), bytes(&cpp, "bytes"));
                assert_eq!(cpp["code"], 0);
                assert_eq!(cpp["attempts"], 2);
            }
            let rust = sender.encrypt_opus(b"shared nonce after retries").unwrap();
            let cpp=bytes(&bridge.call(json!({"op":"encrypt","slot":"cpp","bytes":b"shared nonce after retries".to_vec()})),"bytes");
            assert_eq!(rust, cpp);
            assert_eq!(rust[rust.len() - 4], if exhaust { 11 } else { 3 });
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn mixed_libdave_join_commit_export_and_media_both_directions() {
    fn assert_gateway_lifetime(encoded: &[u8]) {
        assert_eq!(mls::gateway_lifetime(encoded), (0, u64::MAX));
    }
    for rust_creates in [true, false] {
        let mut bridge = Bridge::new("reference");
        let external = bytes(
            &bridge.call(json!({"op":"authority","group":1234567890u64})),
            "bytes",
        );
        // Cross-import both directions: actual C++ exports Rust's identity;
        // C++ imports a separate Rust-generated public test identity.
        bridge.call(json!({"op":"init","slot":"identity","user":11}));
        let cpp_identity = bridge.call(json!({"op":"identity","slot":"identity"}));
        let imported =
            rsdave::SigningIdentity::from_jwk(cpp_identity["jwk"].as_str().unwrap()).unwrap();
        assert_eq!(imported.public_key(), bytes(&cpp_identity, "public"));
        let mut scalar = [0; 32];
        scalar[31] = 2;
        let cpp_signer = rsdave::SigningIdentity::from_bytes(&scalar).unwrap();
        bridge.call(json!({"op":"init","slot":"cpp","user":22,"jwk":cpp_signer.to_jwk().as_str()}));
        let exported = bridge.call(json!({"op":"identity","slot":"cpp"}));
        assert_eq!(
            rsdave::SigningIdentity::from_jwk(exported["jwk"].as_str().unwrap())
                .unwrap()
                .public_key(),
            cpp_signer.public_key()
        );
        let rust_signature = cpp_signer.self_signature("original:auth:session").unwrap();
        assert_eq!(bridge.call(json!({"op":"self_verify","slot":"cpp","session_id":"original:auth:session","public":cpp_signer.public_key(),"bytes":rust_signature}))["valid"], true);
        assert_eq!(bridge.call(json!({"op":"self_verify","slot":"cpp","session_id":"wrong:auth:session","public":cpp_signer.public_key(),"bytes":rust_signature}))["valid"], false);
        let cpp_signature = bytes(
            &bridge
                .call(json!({"op":"self_sign","slot":"cpp","session_id":"original:auth:session"})),
            "bytes",
        );
        rsdave::verify_self_signature(
            "original:auth:session",
            &cpp_signer.public_key(),
            &cpp_signature,
        )
        .unwrap();
        assert!(
            rsdave::verify_self_signature(
                "wrong:auth:session",
                &cpp_signer.public_key(),
                &cpp_signature
            )
            .is_err()
        );
        let mut rust = Session::with_identity(1234567890, 11, imported).unwrap();
        rust.set_external_sender(&external).unwrap();
        let known = BTreeSet::from([11, 22, 33]);
        let known_list = vec![11u64, 22, 33];
        if rust_creates {
            let obsolete = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
            let kp = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
            assert_gateway_lifetime(&kp);
            let obsolete_proposal = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":obsolete})),
                "bytes",
            );
            let mut old_creator = Session::new(1234567890, 11).unwrap();
            old_creator.set_external_sender(&external).unwrap();
            let obsolete = old_creator
                .process_proposals(&obsolete_proposal, &known)
                .unwrap()
                .unwrap();
            assert_eq!(bridge.request(&json!({"op":"welcome","slot":"cpp","bytes":obsolete.welcome.unwrap(),"known":known_list}))["ok"], false);
            let proposal = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":kp})),
                "bytes",
            );
            let bundle = rust.process_proposals(&proposal, &known).unwrap().unwrap();
            rust.process_commit(&bundle.commit, &known).unwrap();
            bridge.call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known_list}));
        } else {
            let obsolete = rust.key_package().unwrap();
            let kp = rust.key_package().unwrap();
            assert_gateway_lifetime(&kp);
            bridge.call(json!({"op":"init","slot":"stale","user":22}));
            let proposal = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":obsolete})),
                "bytes",
            );
            let old = bridge
                .call(json!({"op":"proposals","slot":"stale","bytes":proposal,"known":known_list}));
            assert_eq!(
                rust.process_welcome(&bytes(&old, "welcome"), &known),
                Err(rsdave::session::SessionError::Backend("decrypt welcome"))
            );
            let proposal = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":kp})),
                "bytes",
            );
            let bundle = bridge
                .call(json!({"op":"proposals","slot":"cpp","bytes":proposal,"known":known_list}));
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
            rust.process_welcome(&bytes(&bundle, "welcome"), &known)
                .unwrap();
        }
        compare(&mut bridge, &rust, &[11, 22]);
        assert!(rust.key_package().is_err());
        assert!(bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes").is_empty());
        for version in [0u16, 1, u16::MAX] {
            let cpp = bytes(
                &bridge.call(json!({"op":"fingerprint","slot":"cpp","version":version,"user":11})),
                "bytes",
            );
            assert_eq!(
                rust.pairwise_fingerprint(version, 22).unwrap().as_slice(),
                cpp
            );
        }
        assert_eq!(
            bridge.request(&json!({"op":"fingerprint","slot":"cpp","version":1,"user":99}))["ok"],
            false
        );
        media(&mut bridge, &mut rust, 1, &[11, 22]);

        let mut third = Session::new(1234567890, 33).unwrap();
        third.set_external_sender(&external).unwrap();
        let proposal = bytes(
            &bridge.call(json!({"op":"add","epoch":1,"bytes":third.key_package().unwrap()})),
            "bytes",
        );
        let rust_candidate = rust.process_proposals(&proposal, &known).unwrap().unwrap();
        let references = rust.proposal_references();
        let previous_authenticator = rust.epoch_authenticator().unwrap();
        assert_eq!(
            rust.process_proposals(&proposal, &BTreeSet::from([11, 22]))
                .unwrap_err(),
            rsdave::session::SessionError::Policy
        );
        assert_eq!(rust.proposal_references(), references);
        assert_eq!(rust.epoch_authenticator().unwrap(), previous_authenticator);
        let cpp_candidate =
            bridge.call(json!({"op":"proposals","slot":"cpp","bytes":proposal,"known":known_list}));
        let (commit, welcome) = if rust_creates {
            (
                bytes(&cpp_candidate, "commit"),
                bytes(&cpp_candidate, "welcome"),
            )
        } else {
            (rust_candidate.commit, rust_candidate.welcome.unwrap())
        };
        for at in [0, commit.len() / 2, commit.len() - 1] {
            let mut invalid = commit.clone();
            invalid[at] ^= 0x40;
            assert!(rust.process_commit(&invalid, &known).is_err());
            assert_eq!(
                bridge.request(&json!({"op":"commit","slot":"cpp","bytes":invalid}))["ok"],
                false
            );
            assert_eq!(rust.proposal_references(), references);
            assert_eq!(rust.epoch_authenticator().unwrap(), previous_authenticator);
        }
        apply_both(&mut bridge, &mut rust, &commit, &known);
        third.process_welcome(&welcome, &known).unwrap();
        compare(&mut bridge, &rust, &[11, 22, 33]);
        assert_eq!(
            rust.epoch_authenticator().unwrap(),
            third.epoch_authenticator().unwrap()
        );
        media(&mut bridge, &mut rust, 2, &[11, 22, 33]);

        // Revoke an externally proposed removal of the third member; both
        // implementations must accept the same empty-proposal winning commit.
        let remove = bytes(
            &bridge.call(json!({"op":"remove","epoch":2,"leaf":2})),
            "bytes",
        );
        rust.process_proposals(&remove, &known).unwrap();
        bridge.call(json!({"op":"proposals","slot":"cpp","bytes":remove,"known":known_list}));
        use tls_codec::Serialize;
        let references = rust.proposal_references();
        let content: Vec<_> = references
            .into_iter()
            .flat_map(|reference| {
                tls_codec::VLBytes::new(reference)
                    .tls_serialize_detached()
                    .unwrap()
            })
            .collect();
        let mut revoke = vec![1];
        revoke.extend(
            tls_codec::VLBytes::new(content)
                .tls_serialize_detached()
                .unwrap(),
        );
        assert!(rust.process_proposals(&revoke, &known).unwrap().is_none());
        assert_eq!(
            bridge.call(json!({"op":"proposals","slot":"cpp","bytes":revoke,"known":known_list}))["commit"],
            Value::Null
        );
        compare(&mut bridge, &rust, &[11, 22, 33]);

        let remove = bytes(
            &bridge.call(json!({"op":"remove","epoch":2,"leaf":2})),
            "bytes",
        );
        let bundle = rust.process_proposals(&remove, &known).unwrap().unwrap();
        bridge.call(json!({"op":"proposals","slot":"cpp","bytes":remove,"known":known_list}));
        assert!(matches!(
            apply_both(&mut bridge, &mut rust, &bundle.commit, &known),
            CommitOutcome::Applied { epoch: 3, .. }
        ));
        compare(&mut bridge, &rust, &[11, 22]);
        compare(&mut bridge, &rust, &[33]);
        media(&mut bridge, &mut rust, 3, &[11, 22]);
        assert!(rust.pairwise_fingerprint(1, 33).is_err());
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn disabled_media_is_explicit_and_never_bypasses_authentication() {
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":1234567890u64}));
    fixed(&mut bridge);
    let sender = fixed_sender();
    let now = Instant::now();
    let mut receiver = fixed_receiver(now);
    sender.set_passthrough(true).unwrap();
    receiver
        .transition_passthrough(true, now, Duration::ZERO)
        .unwrap();
    bridge.call(json!({"op":"sender_passthrough","slot":"cpp","enabled":true}));
    bridge.call(json!({"op":"receiver_passthrough","slot":"cpp","user":11,"enabled":true}));
    for (codec, name, video, plain) in [
        (rsdave::Codec::Opus, "opus", false, vec![0x55, 1, 2]),
        (rsdave::Codec::Vp8, "vp8", true, vec![0x55, 3, 4]),
    ] {
        let rust = if video {
            sender.encrypt_video(codec, &plain)
        } else {
            sender.encrypt_opus(&plain)
        }
        .unwrap();
        assert_eq!(
            bytes(
                &bridge.call(
                    json!({"op":"decrypt","slot":"cpp","user":11,"bytes":rust,"video":video})
                ),
                "bytes"
            ),
            plain
        );
        let cpp = bytes(
            &bridge.call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":plain})),
            "bytes",
        );
        assert_eq!(
            if video {
                receiver.decrypt_video(&cpp, now)
            } else {
                receiver.decrypt_opus(&cpp, now)
            }
            .unwrap(),
            plain
        );
    }
    sender.set_passthrough(false).unwrap();
    bridge.call(json!({"op":"sender_passthrough","slot":"cpp","enabled":false}));
    let rust = sender.encrypt_opus(b"authenticated").unwrap();
    assert_eq!(rust[rust.len() - 4], 1);
    let cpp = bytes(
        &bridge.call(json!({"op":"encrypt","slot":"cpp","bytes":b"authenticated".to_vec()})),
        "bytes",
    );
    assert_eq!(rust, cpp);
    let mut bad = rust.clone();
    bad[0] ^= 1;
    assert!(receiver.decrypt_opus(&bad, now).is_err());
    assert_eq!(
        bridge.request(&json!({"op":"decrypt","slot":"cpp","user":11,"bytes":bad}))["ok"],
        false
    );
    assert_eq!(receiver.decrypt_opus(&cpp, now).unwrap(), b"authenticated");
    assert_eq!(
        bytes(
            &bridge.call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":rust})),
            "bytes"
        ),
        b"authenticated"
    );
    receiver
        .transition_passthrough(false, now, Duration::ZERO)
        .unwrap();
    bridge.call(
        json!({"op":"receiver_passthrough","slot":"cpp","user":11,"enabled":false,"grace":0}),
    );
    assert!(receiver.decrypt_opus(b"disabled", now).is_err());
    assert_eq!(
        bridge
            .request(&json!({"op":"decrypt","slot":"cpp","user":11,"bytes":b"disabled".to_vec()}))
            ["ok"],
        false
    );
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn external_sender_replacement_clears_pending_commits_and_proposals() {
    for rust_creates in [false, true] {
        let mut bridge = Bridge::new("reference");
        bridge.call(json!({"op":"authority","group":1234567890u64}));
        let original = mls::Authority::new(1234567890);
        let replacement = mls::Authority::new(1234567890);
        let known = BTreeSet::from([11, 22]);
        bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
        bridge.call(json!({"op":"set_external","slot":"cpp","bytes":original.package()}));
        let mut rust = Session::new(1234567890, 11).unwrap();
        rust.set_external_sender(&original.package()).unwrap();
        let package = if rust_creates {
            bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes")
        } else {
            rust.key_package().unwrap()
        };
        let proposal = [vec![0], mls::vector(&original.add(0, &package))].concat();
        let old = if rust_creates {
            rust.process_proposals(&proposal, &known)
                .unwrap()
                .unwrap()
                .commit
        } else {
            bytes(
                &bridge.call(json!({"op":"proposals","slot":"cpp","bytes":proposal,"known":known})),
                "commit",
            )
        };
        rust.set_external_sender(&replacement.package()).unwrap();
        bridge.call(json!({"op":"set_external","slot":"cpp","bytes":replacement.package()}));
        if rust_creates {
            assert!(rust.proposal_references().is_empty());
            assert_eq!(
                rust.process_commit(&old, &known).unwrap(),
                CommitOutcome::IgnoredDuringReset
            );
        } else {
            assert_eq!(
                bridge.call(json!({"op":"commit","slot":"cpp","bytes":old}))["ignored"],
                true
            );
        }
        let proposal = [vec![0], mls::vector(&replacement.add(0, &package))].concat();
        if rust_creates {
            let bundle = rust.process_proposals(&proposal, &known).unwrap().unwrap();
            rust.process_commit(&bundle.commit, &known).unwrap();
            bridge.call(
                json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known}),
            );
        } else {
            let bundle =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":proposal,"known":known}));
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
            rust.process_welcome(&bytes(&bundle, "welcome"), &known)
                .unwrap();
        }
        compare(&mut bridge, &rust, &[11, 22]);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn configuration_ordering_replacement_and_reset_match_actual_libdave() {
    for rust_creates in [true, false] {
        let mut bridge = Bridge::new("reference");
        let external = bytes(
            &bridge.call(json!({"op":"authority","group":1234567890u64})),
            "bytes",
        );
        bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
        let mut rust = Session::new(1234567890, 11).unwrap();
        let known = BTreeSet::from([11, 22]);
        let rust_public = rust.signing_public_key().to_vec();
        // Packages may be issued before external-sender configuration, and
        // remain valid across pending configuration replacement.
        let mut rust_kp = rust.key_package().unwrap();
        let mut cpp_kp = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
        rust.set_external_sender(&external).unwrap();
        bridge.call(json!({"op":"set_external","slot":"cpp","bytes":external}));
        assert!(rust.set_external_sender(&[0xff]).is_err());
        assert_eq!(
            bridge.request(&json!({"op":"set_external","slot":"cpp","bytes":[255]}))["ok"],
            false
        );
        let external = bytes(
            &bridge.call(json!({"op":"authority","group":1234567890u64,"rotate":true})),
            "bytes",
        );
        for _ in 0..2 {
            rust.set_external_sender(&external).unwrap();
            bridge.call(json!({"op":"set_external","slot":"cpp","bytes":external}));
        }
        let mut previous_authenticator = Vec::new();
        for round in 0..2 {
            if round == 1 {
                rust.restart().unwrap();
                bridge.call(json!({"op":"reset_init","slot":"cpp"}));
                assert_eq!(rust.signing_public_key(), rust_public);
                assert!(rust.encrypt_opus(b"reset cleared readiness").is_err());
                assert_eq!(
                    rust.process_commit(&[0], &known).unwrap(),
                    CommitOutcome::IgnoredDuringReset
                );
                assert_eq!(
                    bridge.call(json!({"op":"commit","slot":"cpp","bytes":[0]}))["ignored"],
                    true
                );
                rust_kp = rust.key_package().unwrap();
                cpp_kp = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
            }
            if rust_creates != (round == 1) {
                let proposal = bytes(
                    &bridge.call(json!({"op":"add","epoch":0,"bytes":cpp_kp})),
                    "bytes",
                );
                let bundle = rust.process_proposals(&proposal, &known).unwrap().unwrap();
                rust.process_commit(&bundle.commit, &known).unwrap();
                bridge.call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":[11,22]}));
            } else {
                let proposal = bytes(
                    &bridge.call(json!({"op":"add","epoch":0,"bytes":rust_kp})),
                    "bytes",
                );
                let bundle = bridge
                    .call(json!({"op":"proposals","slot":"cpp","bytes":proposal,"known":[11,22]}));
                bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
                rust.process_welcome(&bytes(&bundle, "welcome"), &known)
                    .unwrap();
            }
            compare(&mut bridge, &rust, &[11, 22]);
            let authenticator = rust.epoch_authenticator().unwrap();
            assert_ne!(authenticator, previous_authenticator);
            previous_authenticator = authenticator;
            assert!(rust.set_external_sender(&external).is_err());
            assert_eq!(
                bridge.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"],
                false
            );
            media(&mut bridge, &mut rust, 1, &[11, 22]);
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn mls_policy_rejection_retry_and_identity_rotation_match_actual_libdave() {
    use tls_codec::{Deserialize, Serialize, VLBytes};
    fn batch(messages: &[Vec<u8>]) -> Vec<u8> {
        let content: Vec<u8> = messages
            .iter()
            .flat_map(|message| {
                VLBytes::tls_deserialize_exact(&message[1..])
                    .unwrap()
                    .as_slice()
                    .to_vec()
            })
            .collect();
        let mut result = vec![0];
        result.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
        result
    }
    for rust_creates in [true, false] {
        let mut bridge = Bridge::new("reference");
        let external = bytes(
            &bridge.call(json!({"op":"authority","group":1234567890u64})),
            "bytes",
        );
        bridge.call(json!({"op":"init","slot":"cpp","user":22}));
        let mut rust = Session::new(1234567890, 11).unwrap();
        rust.set_external_sender(&external).unwrap();
        let known = BTreeSet::from([11, 22, 33]);
        if rust_creates {
            let kp = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":kp})),
                "bytes",
            );
            let candidate = rust.process_proposals(&add, &known).unwrap().unwrap();
            rust.process_commit(&candidate.commit, &known).unwrap();
            let welcome = candidate.welcome.unwrap();
            // Native application-level rejection must retain the one-use package.
            assert_eq!(
                bridge.request(&json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":[22]}))
                    ["ok"],
                false
            );
            bridge.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":[11,22,33]}));
        } else {
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":rust.key_package().unwrap()})),
                "bytes",
            );
            let candidate =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":[11,22,33]}));
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&candidate,"commit")}));
            let welcome = bytes(&candidate, "welcome");
            assert!(
                rust.process_welcome(&welcome, &BTreeSet::from([11]))
                    .is_err()
            );
            rust.process_welcome(&welcome, &known).unwrap();
        }
        compare(&mut bridge, &rust, &[11, 22]);
        let before = rust.epoch_authenticator().unwrap();
        for (epoch, leaf) in [(0, 1), (2, 1), (1, 99)] {
            let invalid = bytes(
                &bridge.call(json!({"op":"remove","epoch":epoch,"leaf":leaf})),
                "bytes",
            );
            assert!(rust.process_proposals(&invalid, &known).is_err());
            assert_eq!(
                bridge.request(
                    &json!({"op":"proposals","slot":"cpp","bytes":invalid,"known":[11,22,33]})
                )["ok"],
                false
            );
            assert_eq!(rust.epoch_authenticator().unwrap(), before);
            compare(&mut bridge, &rust, &[11, 22]);
        }
        let mut third = Session::new(1234567890, 33).unwrap();
        third.set_external_sender(&external).unwrap();
        let add = bytes(
            &bridge.call(json!({"op":"add","epoch":1,"bytes":third.key_package().unwrap()})),
            "bytes",
        );
        let candidate = rust.process_proposals(&add, &known).unwrap().unwrap();
        // Commit references cannot be resolved before the proposal arrives.
        assert_eq!(
            bridge.request(&json!({"op":"commit","slot":"cpp","bytes":candidate.commit}))["ok"],
            false
        );
        compare(&mut bridge, &rust, &[11, 22]);
        bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":[11,22,33]}));
        let references = rust.proposal_references();
        let mut revoke = vec![1];
        let contents: Vec<u8> = [references[0].clone(), vec![0xf1; 32]]
            .into_iter()
            .flat_map(|reference| VLBytes::new(reference).tls_serialize_detached().unwrap())
            .collect();
        revoke.extend(VLBytes::new(contents).tls_serialize_detached().unwrap());
        assert!(rust.process_proposals(&revoke, &known).is_err());
        assert_eq!(rust.proposal_references(), references);
        assert_eq!(
            bridge
                .request(&json!({"op":"proposals","slot":"cpp","bytes":revoke,"known":[11,22,33]}))
                ["ok"],
            false
        );
        apply_both(&mut bridge, &mut rust, &candidate.commit, &known);
        third
            .process_welcome(&candidate.welcome.unwrap(), &known)
            .unwrap();
        compare(&mut bridge, &rust, &[11, 22, 33]);
        let old_key = third.signing_public_key().to_vec();
        let mut replacement = Session::new(1234567890, 33).unwrap();
        replacement.set_external_sender(&external).unwrap();
        let remove = bytes(
            &bridge.call(json!({"op":"remove","epoch":2,"leaf":2})),
            "bytes",
        );
        let add = bytes(
            &bridge.call(json!({"op":"add","epoch":2,"bytes":replacement.key_package().unwrap()})),
            "bytes",
        );
        let proposals = batch(&[remove, add]);
        let candidate = rust.process_proposals(&proposals, &known).unwrap().unwrap();
        bridge.call(json!({"op":"proposals","slot":"cpp","bytes":proposals,"known":[11,22,33]}));
        let outcome = apply_both(&mut bridge, &mut rust, &candidate.commit, &known);
        let CommitOutcome::Applied { changes, .. } = outcome else {
            panic!("rotation removed creator")
        };
        assert_eq!(changes.get(&33).unwrap(), replacement.signing_public_key());
        assert_ne!(old_key, replacement.signing_public_key());
        replacement
            .process_welcome(&candidate.welcome.unwrap(), &known)
            .unwrap();
        compare(&mut bridge, &rust, &[11, 22, 33]);
        assert_eq!(
            rust.epoch_authenticator().unwrap(),
            replacement.epoch_authenticator().unwrap()
        );
        media(&mut bridge, &mut rust, 3, &[11, 22, 33]);
        let now = Instant::now();
        replacement
            .prepare_media(3, now, Duration::from_secs(10))
            .unwrap();
        replacement.execute_media(3).unwrap();
        let encrypted = replacement
            .encrypt_opus(b"replacement identity media")
            .unwrap();
        assert_eq!(
            bytes(
                &bridge.call(json!({"op":"decrypt","slot":"cpp","user":33,"bytes":encrypted})),
                "bytes"
            ),
            b"replacement identity media"
        );
        assert_eq!(
            rust.decrypt_opus(33, &encrypted, now).unwrap(),
            b"replacement identity media"
        );
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn selective_revocation_and_later_reproposal_match_actual_libdave() {
    use tls_codec::{Serialize, VLBytes};
    for rust_creates in [true, false] {
        for rust_wins in [true, false] {
            let mut bridge = Bridge::new("reference");
            let external = bytes(
                &bridge.call(json!({"op":"authority","group":1234567890u64})),
                "bytes",
            );
            bridge.call(json!({"op":"init","slot":"cpp","user":22}));
            let mut rust = Session::new(1234567890, 11).unwrap();
            rust.set_external_sender(&external).unwrap();
            let known = BTreeSet::from([11, 22, 33, 44]);
            let package = if rust_creates {
                bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes")
            } else {
                rust.key_package().unwrap()
            };
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":package})),
                "bytes",
            );
            if rust_creates {
                let bundle = rust.process_proposals(&add, &known).unwrap().unwrap();
                rust.process_commit(&bundle.commit, &known).unwrap();
                bridge.call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known}));
            } else {
                let bundle =
                    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
                bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
                rust.process_welcome(&bytes(&bundle, "welcome"), &known)
                    .unwrap();
            }
            let mut deferred = Session::new(1234567890, 33).unwrap();
            deferred.set_external_sender(&external).unwrap();
            let deferred_package = deferred.key_package().unwrap();
            let deferred_add = bytes(
                &bridge.call(json!({"op":"add","epoch":1,"bytes":deferred_package})),
                "bytes",
            );
            rust.process_proposals(&deferred_add, &known).unwrap();
            bridge.call(json!({"op":"proposals","slot":"cpp","bytes":deferred_add,"known":known}));
            let deferred_reference = rust.proposal_references().pop().unwrap();
            let mut admitted = Session::new(1234567890, 44).unwrap();
            admitted.set_external_sender(&external).unwrap();
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":1,"bytes":admitted.key_package().unwrap()})),
                "bytes",
            );
            let superseded_rust = rust.process_proposals(&add, &known).unwrap().unwrap();
            let superseded_cpp =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
            let references = rust.proposal_references();
            assert_eq!(references.len(), 2);
            let retained_reference = references
                .into_iter()
                .find(|r| *r != deferred_reference)
                .unwrap();
            let mut revoke = vec![1];
            revoke.extend(
                VLBytes::new(
                    VLBytes::new(deferred_reference.clone())
                        .tls_serialize_detached()
                        .unwrap(),
                )
                .tls_serialize_detached()
                .unwrap(),
            );
            let rust_bundle = rust.process_proposals(&revoke, &known).unwrap().unwrap();
            let cpp_bundle =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":revoke,"known":known}));
            assert_eq!(rust.proposal_references(), vec![retained_reference.clone()]);
            let before = rust.epoch_authenticator().unwrap();
            assert!(
                rust.process_commit(&bytes(&superseded_cpp, "commit"), &known)
                    .is_err()
            );
            assert_eq!(rust.proposal_references(), vec![retained_reference.clone()]);
            assert_eq!(rust.epoch_authenticator().unwrap(), before);
            compare(&mut bridge, &rust, &[11, 22]);
            let (commit, welcome) = if rust_wins {
                (rust_bundle.commit, rust_bundle.welcome.unwrap())
            } else {
                (bytes(&cpp_bundle, "commit"), bytes(&cpp_bundle, "welcome"))
            };
            let outcome = if rust_wins {
                let mut damaged = superseded_rust.commit.clone();
                *damaged.last_mut().unwrap() ^= 1;
                assert!(rust.process_commit(&damaged, &known).is_err());
                assert_eq!(rust.epoch_authenticator().unwrap(), before);
                assert!(
                    rust.process_commit(&superseded_rust.commit, &known)
                        .is_err()
                );
                assert_eq!(rust.proposal_references(), vec![retained_reference.clone()]);
                assert_eq!(rust.epoch_authenticator().unwrap(), before);
                let outcome = rust.process_commit(&commit, &known).unwrap();
                let cpp = bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
                let CommitOutcome::Applied {
                    changes: rust_changes,
                    ..
                } = &outcome
                else {
                    unreachable!()
                };
                assert_eq!(*rust_changes, changes(&cpp));
                outcome
            } else {
                // libdave 1.2.2 binds cached successor state to its producing commit.
                assert_eq!(bridge.request(
                    &json!({"op":"commit","slot":"cpp","bytes":bytes(&superseded_cpp,"commit")}),
                )["ok"], false);
                compare(&mut bridge, &rust, &[11, 22]);
                let cpp = bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
                let outcome = rust.process_commit(&commit, &known).unwrap();
                let CommitOutcome::Applied {
                    changes: rust_changes,
                    ..
                } = &outcome
                else {
                    unreachable!()
                };
                assert_eq!(*rust_changes, changes(&cpp));
                outcome
            };
            let CommitOutcome::Applied {
                changes, roster, ..
            } = outcome
            else {
                unreachable!()
            };
            assert_eq!(
                changes,
                BTreeMap::from([(44, admitted.signing_public_key().to_vec())])
            );
            assert_eq!(roster.keys().copied().collect::<Vec<_>>(), [11, 22, 44]);
            assert_eq!(admitted.process_welcome(&welcome, &known).unwrap(), roster);
            assert!(deferred.process_welcome(&welcome, &known).is_err());
            compare(&mut bridge, &rust, &[33]);
            assert!(rust.proposal_references().is_empty());
            compare(&mut bridge, &rust, &[11, 22, 44]);
            media(&mut bridge, &mut rust, 2, &[11, 22, 44]);

            // The revoked package was never consumed; a fresh epoch's external
            // proposal can use it after rejection of the unrelated Welcome.
            assert!(rust.process_proposals(&deferred_add, &known).is_err());
            assert_eq!(
                bridge.request(
                    &json!({"op":"proposals","slot":"cpp","bytes":deferred_add,"known":known})
                )["ok"],
                false
            );
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":2,"bytes":deferred_package})),
                "bytes",
            );
            let rust_bundle = rust.process_proposals(&add, &known).unwrap().unwrap();
            let cpp_bundle =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
            assert!(!rust.proposal_references().contains(&deferred_reference));
            let (commit, welcome) = if rust_wins {
                (bytes(&cpp_bundle, "commit"), bytes(&cpp_bundle, "welcome"))
            } else {
                (rust_bundle.commit, rust_bundle.welcome.unwrap())
            };
            let outcome = apply_both(&mut bridge, &mut rust, &commit, &known);
            let CommitOutcome::Applied {
                changes, roster, ..
            } = outcome
            else {
                unreachable!()
            };
            assert_eq!(
                changes,
                BTreeMap::from([(33, deferred.signing_public_key().to_vec())])
            );
            admitted.process_proposals(&add, &known).unwrap();
            admitted.process_commit(&commit, &known).unwrap();
            assert_eq!(deferred.process_welcome(&welcome, &known).unwrap(), roster);
            for participant in [&admitted, &deferred] {
                assert_eq!(
                    participant.epoch_authenticator().unwrap(),
                    rust.epoch_authenticator().unwrap()
                );
                for &user in roster.keys() {
                    assert_eq!(
                        participant.media_secret(user).unwrap(),
                        rust.media_secret(user).unwrap()
                    );
                }
            }
            compare(&mut bridge, &rust, &[11, 22, 33, 44]);
            media(&mut bridge, &mut rust, 3, &[11, 22, 33, 44]);
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn incoming_lifetimes_follow_dave_policy_and_keep_signature_validation() {
    use tls_codec::{Deserialize, Serialize, VLBytes};

    for (start, end) in [(0, 1), (u64::MAX - 1, u64::MAX)] {
        for rust_creates in [true, false] {
            let mut bridge = Bridge::new("reference");
            let external = bytes(
                &bridge.call(json!({"op":"authority","group":1234567890u64})),
                "bytes",
            );
            let known = BTreeSet::from([11, 22, 33, 44, 55]);
            bridge.call(json!({"op":"init","slot":"cpp","user":22}));
            let mut rust = Session::new(1234567890, 11).unwrap();
            rust.set_external_sender(&external).unwrap();
            let package = if rust_creates {
                bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes")
            } else {
                rust.key_package().unwrap()
            };
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":0,"bytes":package})),
                "bytes",
            );
            if rust_creates {
                let bundle = rust.process_proposals(&add, &known).unwrap().unwrap();
                rust.process_commit(&bundle.commit, &known).unwrap();
                bridge.call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known}));
            } else {
                let bundle =
                    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
                bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
                rust.process_welcome(&bytes(&bundle, "welcome"), &known)
                    .unwrap();
            }
            let package = mls::package(33u64.to_be_bytes().to_vec(), start, end, false);
            let mut strict = mls::RawCreator::new(&external, 1234567890, 1, false, false).group;
            let message = mls::key_package(&package);
            assert!(
                strict
                    .process_incoming_message_with_time(
                        message.clone(),
                        mls_rs::time::MlsTime::now()
                    )
                    .is_err()
            );
            let mut damaged_package = package.clone();
            *damaged_package.last_mut().unwrap() ^= 1;
            // The native bridge signs the enclosing external proposal correctly,
            // isolating the invalid inner KeyPackage signature.
            let damaged_add = bytes(
                &bridge.call(json!({"op":"add","epoch":1,"bytes":damaged_package})),
                "bytes",
            );
            let before = (
                rust.epoch_authenticator().unwrap(),
                rust.roster().unwrap(),
                rust.proposal_references(),
            );
            assert!(rust.process_proposals(&damaged_add, &known).is_err());
            assert_eq!(
                bridge.request(
                    &json!({"op":"proposals","slot":"cpp","bytes":damaged_add,"known":known})
                )["ok"],
                false
            );
            assert_eq!(
                (
                    rust.epoch_authenticator().unwrap(),
                    rust.roster().unwrap(),
                    rust.proposal_references()
                ),
                before
            );
            compare(&mut bridge, &rust, &[11, 22]);
            let add = bytes(
                &bridge.call(json!({"op":"add","epoch":1,"bytes":package})),
                "bytes",
            );
            let rust_bundle = rust.process_proposals(&add, &known).unwrap().unwrap();
            let cpp_bundle =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
            let commit = if rust_creates {
                rust_bundle.commit
            } else {
                bytes(&cpp_bundle, "commit")
            };
            apply_both(&mut bridge, &mut rust, &commit, &known);
            compare(&mut bridge, &rust, &[11, 22, 33]);
            media(&mut bridge, &mut rust, 2, &[11, 22, 33]);

            // The next Welcome contains the expired/future leaf, which has not
            // committed or updated. Both native and rsdave newcomers must join.
            let mut newcomer = Session::new(1234567890, 44).unwrap();
            newcomer.set_external_sender(&external).unwrap();
            bridge.call(json!({"op":"init","slot":"newcomer","user":55}));
            let mut content = Vec::new();
            for package in [
                newcomer.key_package().unwrap(),
                bytes(&bridge.call(json!({"op":"kp","slot":"newcomer"})), "bytes"),
            ] {
                let add = bytes(
                    &bridge.call(json!({"op":"add","epoch":2,"bytes":package})),
                    "bytes",
                );
                content.extend_from_slice(
                    VLBytes::tls_deserialize_exact(&add[1..])
                        .unwrap()
                        .as_slice(),
                );
            }
            let mut add = vec![0];
            add.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
            let rust_bundle = rust.process_proposals(&add, &known).unwrap().unwrap();
            let cpp_bundle =
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
            let (commit, welcome) = if rust_creates {
                (bytes(&cpp_bundle, "commit"), bytes(&cpp_bundle, "welcome"))
            } else {
                (rust_bundle.commit, rust_bundle.welcome.unwrap())
            };
            apply_both(&mut bridge, &mut rust, &commit, &known);
            let mut damaged = welcome.clone();
            *damaged.last_mut().unwrap() ^= 1;
            assert!(newcomer.process_welcome(&damaged, &known).is_err());
            assert!(newcomer.roster().is_err());
            assert_eq!(
                bridge.request(
                    &json!({"op":"welcome","slot":"newcomer","bytes":damaged,"known":known})
                )["ok"],
                false
            );
            assert_eq!(
                newcomer.process_welcome(&welcome, &known).unwrap(),
                rust.roster().unwrap()
            );
            bridge.call(json!({"op":"welcome","slot":"newcomer","bytes":welcome,"known":known}));
            assert_eq!(
                newcomer.epoch_authenticator().unwrap(),
                rust.epoch_authenticator().unwrap()
            );
            assert_eq!(
                bytes(
                    &bridge.call(json!({"op":"auth","slot":"newcomer"})),
                    "bytes"
                ),
                rust.epoch_authenticator().unwrap()
            );
            for user in &known {
                assert_eq!(
                    newcomer.media_secret(*user).unwrap(),
                    rust.media_secret(*user).unwrap()
                );
            }
            compare(&mut bridge, &rust, &[11, 22, 33, 44, 55]);
            media(&mut bridge, &mut rust, 3, &[11, 22, 33, 44, 55]);
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn clients_reject_commits_that_omit_queued_proposals() {
    use tls_codec::{Deserialize, Serialize, VLBytes};
    fn batch(envelopes: &[Vec<u8>]) -> Vec<u8> {
        let content: Vec<u8> = envelopes
            .iter()
            .flat_map(|envelope| {
                VLBytes::tls_deserialize_exact(&envelope[1..])
                    .unwrap()
                    .as_slice()
                    .to_vec()
            })
            .collect();
        let mut result = vec![0];
        result.extend(VLBytes::new(content).tls_serialize_detached().unwrap());
        result
    }
    for rust_creates in [true, false] {
        for native_subset in [true, false] {
            let mut bridge = Bridge::new("reference");
            let external = bytes(
                &bridge.call(json!({"op":"authority","group":1234567890u64})),
                "bytes",
            );
            bridge.call(json!({"op":"init","slot":"cpp","user":22}));
            let known = BTreeSet::from([11, 22, 33, 44, 55]);
            let make = |user| {
                let mut session = Session::new(1234567890, user).unwrap();
                session.set_external_sender(&external).unwrap();
                session
            };
            let mut rust = make(11);
            let mut witness = make(33);
            let first_package = if rust_creates {
                bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes")
            } else {
                rust.key_package().unwrap()
            };
            let mut proposals = Vec::new();
            for package in [first_package, witness.key_package().unwrap()] {
                proposals.push(bytes(
                    &bridge.call(json!({"op":"add","epoch":0,"bytes":package})),
                    "bytes",
                ));
            }
            let initial = batch(&proposals);
            let welcome = if rust_creates {
                let bundle = rust.process_proposals(&initial, &known).unwrap().unwrap();
                rust.process_commit(&bundle.commit, &known).unwrap();
                let welcome = bundle.welcome.unwrap();
                bridge.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known}));
                welcome
            } else {
                let bundle = bridge
                    .call(json!({"op":"proposals","slot":"cpp","bytes":initial,"known":known}));
                bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
                let welcome = bytes(&bundle, "welcome");
                rust.process_welcome(&welcome, &known).unwrap();
                welcome
            };
            witness.process_welcome(&welcome, &known).unwrap();
            compare(&mut bridge, &rust, &[11, 22, 33]);
            media(&mut bridge, &mut rust, 1, &[11, 22, 33]);
            let now = Instant::now();
            let consumed = bytes(&bridge.call(json!({"op":"encrypt","slot":"cpp","bytes":b"consumed before rejected commit".to_vec()})),"bytes");
            rust.decrypt_opus(22, &consumed, now).unwrap();

            let mut admitted = make(44);
            let mut omitted = make(55);
            let mut proposals = Vec::new();
            for package in [
                admitted.key_package().unwrap(),
                omitted.key_package().unwrap(),
            ] {
                proposals.push(bytes(
                    &bridge.call(json!({"op":"add","epoch":1,"bytes":package})),
                    "bytes",
                ));
            }
            let full = batch(&proposals);
            let full_candidate = rust.process_proposals(&full, &known).unwrap().unwrap();
            let (commit, welcome) = if native_subset {
                witness.process_proposals(&full, &known).unwrap();
                let bundle = bridge.call(
                    json!({"op":"proposals","slot":"cpp","bytes":proposals[0],"known":known}),
                );
                (bytes(&bundle, "commit"), bytes(&bundle, "welcome"))
            } else {
                bridge.call(json!({"op":"proposals","slot":"cpp","bytes":full,"known":known}));
                let bundle = witness
                    .process_proposals(&proposals[0], &known)
                    .unwrap()
                    .unwrap();
                (bundle.commit, bundle.welcome.unwrap())
            };
            let before = (
                rust.epoch_authenticator().unwrap(),
                rust.roster().unwrap(),
                rust.proposal_references(),
            );
            assert_eq!(before.2.len(), 2);
            let damaged = &commit[..commit.len() / 2];
            assert!(rust.process_commit(damaged, &known).is_err());
            assert_eq!(
                bridge.request(&json!({"op":"commit","slot":"cpp","bytes":damaged}))["ok"],
                false
            );
            assert_eq!(
                (
                    rust.epoch_authenticator().unwrap(),
                    rust.roster().unwrap(),
                    rust.proposal_references()
                ),
                before
            );
            assert!(rust.decrypt_opus(22, &consumed, now).is_err());
            compare(&mut bridge, &rust, &[11, 22, 33]);

            // The recipient with both queued Adds rejects a subset commit.
            assert!(rust.process_commit(&commit, &known).is_err());
            if !native_subset {
                assert_eq!(
                    bridge.request(&json!({"op":"commit","slot":"cpp","bytes":commit}))["ok"],
                    false
                );
            } else {
                assert!(witness.process_commit(&commit, &known).is_err());
            }
            assert_eq!(rust.proposal_references(), before.2);
            assert!(admitted.process_welcome(&welcome, &known).is_ok());
            assert!(omitted.process_welcome(&welcome, &known).is_err());
            assert!(!full_candidate.commit.is_empty());
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn dave_parameter_acceptance_matches_pinned_native_extensions() {
    use rsdave::session::SessionError;
    for (extra_group, extra_leaf) in [(true, false), (false, true)] {
        let mut bridge = Bridge::new("reference");
        let external = bytes(
            &bridge.call(json!({"op":"authority","group":1234567890u64})),
            "bytes",
        );
        let non_basic = mls::non_basic_external(&external);
        bridge.call(json!({"op":"init","slot":"credential","user":99,"configure":false}));
        assert_eq!(
            bridge.request(&json!({"op":"set_external","slot":"credential","bytes":non_basic}))["ok"],
            false
        );
        bridge.call(json!({"op":"set_external","slot":"credential","bytes":external}));
        let mut check = Session::new(1234567890, 99).unwrap();
        assert_eq!(
            check.set_external_sender(&non_basic),
            Err(SessionError::Policy)
        );
        check.set_external_sender(&external).unwrap();
        bridge.call(json!({"op":"init","slot":"cpp","user":22}));
        let mut rust = Session::new(1234567890, 33).unwrap();
        rust.set_external_sender(&external).unwrap();
        let package = rust.key_package().unwrap();
        let native_package = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
        let mut raw = mls::RawCreator::new(&external, 1234567890, 1, extra_group, extra_leaf);
        let (_, welcome) = raw.add(&[package, native_package]);
        let group = raw.group;
        assert_eq!(
            group
                .roster()
                .members_iter()
                .any(|member| member.extensions.iter().next().is_some()),
            extra_leaf
        );
        let known = BTreeSet::from([11, 22, 33]);
        rust.process_welcome(&welcome, &known).unwrap();
        bridge.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known}));
        assert_eq!(
            bytes(&bridge.call(json!({"op":"auth","slot":"cpp"})), "bytes"),
            group.epoch_authenticator().unwrap().as_bytes()
        );
        assert_eq!(
            rust.epoch_authenticator().unwrap(),
            group.epoch_authenticator().unwrap().as_bytes()
        );
    }

    let mut bridge = Bridge::new("reference");
    let external = bytes(
        &bridge.call(json!({"op":"authority","group":1234567890u64})),
        "bytes",
    );
    bridge.call(json!({"op":"init","slot":"cpp","user":22}));
    let known = BTreeSet::from([11, 22, 33, 44, 55, 66]);
    let make = |user| {
        let mut session = Session::new(1234567890, user).unwrap();
        session.set_external_sender(&external).unwrap();
        session
    };
    let mut rust = make(33);
    let mut raw = mls::RawCreator::new(&external, 1234567890, 1, false, false);
    let (_, welcome) = raw.add(&[
        rust.key_package().unwrap(),
        bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes"),
    ]);
    rust.process_welcome(&welcome, &known).unwrap();
    bridge.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known}));
    let mut good = make(55);
    let add = bytes(
        &bridge.call(json!({"op":"add","epoch":1,"bytes":good.key_package().unwrap()})),
        "bytes",
    );
    rust.process_proposals(&add, &known).unwrap().unwrap();
    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
    raw.queue(&add);
    let package = mls::package(44u64.to_be_bytes().to_vec(), 0, u64::MAX, true);
    let invalid = bytes(
        &bridge.call(json!({"op":"add","epoch":1,"bytes":package})),
        "bytes",
    );
    let candidate = rust.process_proposals(&invalid, &known).unwrap().unwrap();
    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":invalid,"known":known}));
    raw.queue(&invalid);
    apply_both(&mut bridge, &mut rust, &candidate.commit, &known);
    raw.group
        .process_incoming_message(mls_rs::MlsMessage::from_bytes(&candidate.commit).unwrap())
        .unwrap();
    good.process_welcome(&candidate.welcome.unwrap(), &known)
        .unwrap();
    compare(&mut bridge, &rust, &[11, 22, 33, 44, 55]);

    let mut newcomer = make(66);
    let add = bytes(
        &bridge.call(json!({"op":"add","epoch":2,"bytes":newcomer.key_package().unwrap()})),
        "bytes",
    );
    rust.process_proposals(&add, &known).unwrap().unwrap();
    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":add,"known":known}));
    raw.queue(&add);
    let (extended, welcome) = raw.extended_commit();
    rust.process_commit(&extended, &known).unwrap();
    bridge.call(json!({"op":"commit","slot":"cpp","bytes":extended}));
    raw.group.apply_pending_commit().unwrap();
    assert_eq!(
        bytes(&bridge.call(json!({"op":"auth","slot":"cpp"})), "bytes"),
        raw.group.epoch_authenticator().unwrap().as_bytes()
    );
    newcomer.process_welcome(&welcome, &known).unwrap();
    assert_eq!(
        newcomer.epoch_authenticator().unwrap(),
        rust.epoch_authenticator().unwrap()
    );
}
