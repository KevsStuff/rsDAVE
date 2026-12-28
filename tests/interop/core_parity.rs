use crate::bridge;
use crate::mls;
use bridge::Bridge;
use rsdave::{Codec, Error, Receiver, Sender, session::Session};
use rsdave_boringssl::sha256;
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    serde_json::from_value(value[field].clone()).unwrap()
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn key_package_leaf_reuse_matches_native_across_reinitialization() {
    use mls_rs_codec::MlsDecode;
    use tls_codec::Deserialize;

    let parse = |package: &[u8]| {
        let mut input = &package[4..];
        let init = tls_codec::VLBytes::tls_deserialize(&mut input).unwrap();
        let leaf = mls_rs::group::LeafNode::mls_decode(&mut input).unwrap();
        (init, leaf)
    };
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":123}));
    bridge.call(json!({"op":"init","slot":"cpp","user":11}));
    let mut rust = Session::new(123, 11).unwrap();
    for _ in 0..2 {
        let native_first = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
        let native_second = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
        let (ni1, nl1) = parse(&native_first);
        let (ni2, nl2) = parse(&native_second);
        let (ri1, rl1) = parse(&rust.key_package().unwrap());
        let (ri2, rl2) = parse(&rust.key_package().unwrap());
        assert_ne!(ni1, ni2);
        assert_eq!(nl1, nl2);
        assert_ne!(ri1, ri2);
        assert_eq!(rl1, rl2);
        bridge.call(json!({"op":"reinit","slot":"cpp","group":123,"user":11}));
        rust.init(1, 123, 11).unwrap();
        let native_next = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
        let (_, nl3) = parse(&native_next);
        let (_, rl3) = parse(&rust.key_package().unwrap());
        assert_ne!(nl1.public_key, nl3.public_key);
        assert_ne!(rl1.public_key, rl3.public_key);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn draft_external_sender_credentials_join_in_both_directions() {
    use mls_rs_core::identity::{Credential, CredentialType, CustomCredential};
    let jwt = include_str!("../vectors/userinfo-vc.jwt")
        .trim_end()
        .as_bytes();
    let binding = [
        vec![0, 2, 0xfe, 0],
        mls::vector(jwt),
        mls::vector(b"binding key"),
        mls::vector(b"binding signature"),
    ]
    .concat();
    for (kind, body) in [(0xfe00, jwt), (0xff00, binding.as_slice())] {
        let authority = mls::Authority::new(123);
        let sender = mls::external(
            &authority.public,
            &Credential::Custom(CustomCredential::new(
                CredentialType::new(kind),
                body.to_vec(),
            )),
        );
        let mut bridge = Bridge::new("reference");
        bridge.call(json!({"op":"authority","group":123}));
        for native_creates in [false, true] {
            bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
            bridge.call(json!({"op":"set_external","slot":"cpp","bytes":sender}));
            let mut rust = Session::new(123, 11).unwrap();
            rust.set_external_sender(&sender).unwrap();
            if native_creates {
                let input = envelope(&authority.add(0, &rust.key_package().unwrap()));
                let b = proposal(&mut bridge, &input, &known());
                bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&b,"commit")}));
                rust.process_welcome(&bytes(&b, "welcome"), &known())
                    .unwrap();
            } else {
                let kp = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
                let b = rust
                    .process_proposals(&envelope(&authority.add(0, &kp)), &known())
                    .unwrap()
                    .unwrap();
                rust.process_commit(&b.commit, &known()).unwrap();
                bridge.call(
                    json!({"op":"welcome","slot":"cpp","bytes":b.welcome.unwrap(),"known":known()}),
                );
            }
            compare(&mut bridge, &rust);
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn x509_external_sender_matches_native_configuration_and_join() {
    use mls_rs_core::identity::CertificateChain;

    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    let leaf = include_bytes!("../vectors/x509_leaf.der").to_vec();
    let root = include_bytes!("../vectors/x509_root.der").to_vec();
    let wrong = include_bytes!("../vectors/x509_wrong.der").to_vec();
    let ed_root = include_bytes!("../vectors/x509_ed448.der").to_vec();
    let ed_wrong = include_bytes!("../vectors/x509_ed448_wrong.der").to_vec();
    let ed_leaf = include_bytes!("../vectors/x509_ed448_leaf.der").to_vec();
    let p256_under_ed = include_bytes!("../vectors/x509_ed448_ecdsa_leaf.der").to_vec();
    let ed_under_p256 = include_bytes!("../vectors/x509_ecdsa_ed448_leaf.der").to_vec();
    let external = |chain: Vec<Vec<u8>>| {
        mls::external(
            &authority.public,
            &CertificateChain::from(chain).into_credential(),
        )
    };
    bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let mut altered = ed_leaf.clone();
    *altered.last_mut().unwrap() ^= 1;
    let mut mismatched_algorithm = ed_leaf.clone();
    let oid = [0x06, 0x03, 0x2b, 0x65, 0x71];
    let index = mismatched_algorithm
        .windows(oid.len())
        .position(|value| value == oid)
        .unwrap();
    mismatched_algorithm[index + 4] = 0x70;
    let mut invalid_name_type = ed_root.clone();
    assert_eq!(invalid_name_type[47], 0x0c);
    invalid_name_type[47] = 0x04;
    let mut embedded_nul = ed_root.clone();
    embedded_nul[50] = 0;
    for chain in [
        vec![],
        vec![vec![0]],
        vec![invalid_name_type],
        vec![embedded_nul],
        vec![leaf.clone(), wrong],
        vec![ed_leaf.clone(), ed_wrong],
        vec![altered, ed_root.clone()],
        vec![mismatched_algorithm, ed_root.clone()],
    ] {
        let sender = external(chain);
        assert!(rust.set_external_sender(&sender).is_err());
        assert_eq!(
            bridge.request(&json!({"op":"set_external","slot":"cpp","bytes":sender}))["ok"],
            false
        );
    }
    for chain in [
        vec![leaf.clone(), root.clone()],
        vec![ed_root.clone()],
        vec![ed_leaf.clone(), ed_root.clone()],
        vec![p256_under_ed, ed_root.clone()],
        vec![ed_under_p256, root.clone()],
    ] {
        let sender = external(chain);
        rust.set_external_sender(&sender).unwrap();
        bridge.call(json!({"op":"set_external","slot":"cpp","bytes":sender}));
    }
    let sender = external(vec![ed_leaf, ed_root]);
    rust.set_external_sender(&sender).unwrap();
    bridge.call(json!({"op":"set_external","slot":"cpp","bytes":sender}));
    let package = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
    let input = envelope(&authority.add(0, &package));
    let bundle = rust.process_proposals(&input, &known()).unwrap().unwrap();
    rust.process_commit(&bundle.commit, &known()).unwrap();
    bridge
        .call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known()}));
    compare(&mut bridge, &rust);

    bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    bridge.call(json!({"op":"set_external","slot":"cpp","bytes":sender}));
    let mut rust = Session::new(123, 11).unwrap();
    rust.set_external_sender(&sender).unwrap();
    let input = envelope(&authority.add(0, &rust.key_package().unwrap()));
    let bundle = proposal(&mut bridge, &input, &known());
    bridge.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&bundle,"commit")}));
    rust.process_welcome(&bytes(&bundle, "welcome"), &known())
        .unwrap();
    compare(&mut bridge, &rust);
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn secp256k1_x509_matches_native_for_configuration_and_signatures() {
    use mls_rs_core::identity::CertificateChain;
    let root = include_bytes!("../vectors/x509_k1_root.der").to_vec();
    let wrong = include_bytes!("../vectors/x509_wrong.der").to_vec();
    for leaf in [
        include_bytes!("../vectors/x509_k1_sha256.der").as_slice(),
        include_bytes!("../vectors/x509_k1_sha384.der").as_slice(),
        include_bytes!("../vectors/x509_k1_sha512.der").as_slice(),
    ] {
        let mut bridge = Bridge::new("reference");
        bridge.call(json!({"op":"authority","group":123}));
        let authority = mls::Authority::new(123);
        bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
        let mut rust = Session::new(123, 11).unwrap();
        let external = |chain: Vec<Vec<u8>>| {
            mls::external(
                &authority.public,
                &CertificateChain::from(chain).into_credential(),
            )
        };
        let mut damaged = leaf.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        for chain in [
            vec![leaf.to_vec(), wrong.clone()],
            vec![damaged, root.clone()],
        ] {
            let sender = external(chain);
            assert!(rust.set_external_sender(&sender).is_err());
            assert_eq!(
                bridge.request(&json!({"op":"set_external","slot":"cpp","bytes":sender}))["ok"],
                false
            );
        }
        for chain in [vec![root.clone()], vec![leaf.to_vec(), root.clone()]] {
            let sender = external(chain);
            rust.set_external_sender(&sender).unwrap();
            bridge.call(json!({"op":"set_external","slot":"cpp","bytes":sender}));
        }
        let package = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
        let input = envelope(&authority.add(0, &package));
        let bundle = rust.process_proposals(&input, &known()).unwrap().unwrap();
        rust.process_commit(&bundle.commit, &known()).unwrap();
        bridge.call(
            json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known()}),
        );
        compare(&mut bridge, &rust);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn ber_rsa_and_ed25519_issuer_signatures_match_native() {
    use mls_rs_core::identity::CertificateChain;
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let sender = |chain: Vec<Vec<u8>>| {
        mls::external(
            &authority.public,
            &CertificateChain::from(chain).into_credential(),
        )
    };
    for (leaf, root) in [
        (
            include_bytes!("../vectors/x509_ber_rsa_leaf.der").as_slice(),
            include_bytes!("../vectors/x509_ber_rsa_root.der").as_slice(),
        ),
        (
            include_bytes!("../vectors/x509_ber_ed25519_leaf.der").as_slice(),
            include_bytes!("../vectors/x509_ber_ed25519_root.der").as_slice(),
        ),
    ] {
        let value = sender(vec![leaf.to_vec(), root.to_vec()]);
        rust.set_external_sender(&value).unwrap();
        bridge.call(json!({"op":"set_external","slot":"cpp","bytes":value}));
    }
    let invalid = sender(vec![
        include_bytes!("../vectors/x509_ber_rsa_bad_alg.der").to_vec(),
        include_bytes!("../vectors/x509_ber_rsa_root.der").to_vec(),
    ]);
    assert!(rust.set_external_sender(&invalid).is_err());
    assert_eq!(
        bridge.request(&json!({"op":"set_external","slot":"cpp","bytes":invalid}))["ok"],
        false
    );
}
fn known() -> BTreeSet<u64> {
    BTreeSet::from([11, 22, 33])
}
fn envelope(messages: &[u8]) -> Vec<u8> {
    [vec![0], mls::vector(messages)].concat()
}
fn setup() -> (Bridge, mls::Authority, Session) {
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    bridge.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    let mut rust = Session::new(123, 11).unwrap();
    rust.set_external_sender(&authority.package()).unwrap();
    let kp = bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes");
    let bundle = rust
        .process_proposals(&envelope(&authority.add(0, &kp)), &known())
        .unwrap()
        .unwrap();
    rust.process_commit(&bundle.commit, &known()).unwrap();
    bridge
        .call(json!({"op":"welcome","slot":"cpp","bytes":bundle.welcome.unwrap(),"known":known()}));
    (bridge, authority, rust)
}
fn proposal(bridge: &mut Bridge, input: &[u8], recognized: &BTreeSet<u64>) -> Value {
    bridge.call(json!({"op":"proposals","slot":"cpp","bytes":input,"known":recognized}))
}
fn compare(bridge: &mut Bridge, rust: &Session) {
    assert_eq!(
        rust.epoch_authenticator().unwrap(),
        bytes(&bridge.call(json!({"op":"auth","slot":"cpp"})), "bytes")
    );
    for user in rust.roster().unwrap().keys() {
        assert_eq!(
            sha256(rust.media_secret(*user).unwrap().as_slice()).as_ref(),
            bytes(
                &bridge.call(json!({"op":"hashes","slot":"cpp","user":user})),
                "domain"
            )
        );
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn existing_members_are_not_rechecked_against_the_add_allowlist() {
    for native_wins in [false, true] {
        let (mut bridge, authority, mut rust) = setup();
        let mut third = Session::new(123, 33).unwrap();
        third.set_external_sender(&authority.package()).unwrap();
        let input = envelope(&authority.add(1, &third.key_package().unwrap()));
        let only_new_user = BTreeSet::from([33]);
        let native = proposal(&mut bridge, &input, &only_new_user);
        let local = rust
            .process_proposals(&input, &only_new_user)
            .unwrap()
            .unwrap();
        let commit = if native_wins {
            bytes(&native, "commit")
        } else {
            local.commit
        };
        rust.process_commit(&commit, &only_new_user).unwrap();
        bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
        compare(&mut bridge, &rust);
        let welcome = if native_wins {
            bytes(&native, "welcome")
        } else {
            local.welcome.unwrap()
        };
        assert!(third.process_welcome(&welcome, &only_new_user).is_err());
        third.process_welcome(&welcome, &known()).unwrap();
        assert_eq!(third.epoch_authenticator(), rust.epoch_authenticator());
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn duplicate_user_candidate_is_created_but_rejected_when_applied() {
    let (mut bridge, authority, mut rust) = setup();
    let mut duplicate = Session::new(123, 22).unwrap();
    duplicate.set_external_sender(&authority.package()).unwrap();
    let input = envelope(&authority.add(1, &duplicate.key_package().unwrap()));
    let native = proposal(&mut bridge, &input, &known());
    let local = rust.process_proposals(&input, &known()).unwrap().unwrap();
    for commit in [bytes(&native, "commit"), local.commit] {
        assert_eq!(
            bridge.request(&json!({"op":"commit","slot":"cpp","bytes":commit}))["ok"],
            false
        );
        assert!(rust.process_commit(&commit, &known()).is_err());
        compare(&mut bridge, &rust);
    }
    let refs = rust.proposal_references();
    let revoke = [vec![1], mls::vector(&mls::vector(&refs[0]))].concat();
    assert_eq!(
        bridge.call(json!({"op":"proposals","slot":"cpp","bytes":revoke,"known":[]}))["commit"],
        serde_json::Value::Null
    );
    assert!(
        rust.process_proposals(&revoke, &BTreeSet::new())
            .unwrap()
            .is_none()
    );
    compare(&mut bridge, &rust);
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn trailing_envelope_and_commit_bytes_follow_native_prefix_decoding() {
    let (mut bridge, authority, mut rust) = setup();
    let mut third = Session::new(123, 33).unwrap();
    third.set_external_sender(&authority.package()).unwrap();
    let input = [
        envelope(&authority.add(1, &third.key_package().unwrap())),
        vec![0xa5, 0xff],
    ]
    .concat();
    let native = proposal(&mut bridge, &input, &known());
    rust.process_proposals(&input, &known()).unwrap().unwrap();
    let commit = [bytes(&native, "commit"), vec![0xa5, 0xff]].concat();
    bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
    rust.process_commit(&commit, &known()).unwrap();
    compare(&mut bridge, &rust);
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn unsupported_proposals_match_native_batch_decode_and_validation_stages() {
    // Known non-Add/Remove variants decode before DAVE rejects them. Unknown
    // discriminants fail decoding before the valid prefix can be queued.
    for kind in [2, 4, 5, 6, 7, 0, 8, 0xf123] {
        let (mut bridge, authority, mut rust) = setup();
        let mut third = Session::new(123, 33).unwrap();
        third.set_external_sender(&authority.package()).unwrap();
        let package = third.key_package().unwrap();
        let add = authority.add(1, &package);
        let payload = match kind {
            2 => {
                use mls_rs_codec::{MlsDecode, MlsEncode};
                use tls_codec::Deserialize;
                let mut input = &package[4..];
                tls_codec::VLBytes::tls_deserialize(&mut input).unwrap();
                mls_rs::group::LeafNode::mls_decode(&mut input)
                    .unwrap()
                    .mls_encode_to_vec()
                    .unwrap()
            }
            4 => [
                vec![1],
                mls::vector(b"original psk id"),
                mls::vector(&[0; 32]),
            ]
            .concat(),
            5 => [mls::vector(&123u64.to_be_bytes()), vec![0, 1, 0, 2, 0]].concat(),
            6 => mls::vector(&[1, 2]),
            _ => vec![0],
        };
        let tail = mls::proposal(&authority.signer, 123, 1, kind, &payload);
        let input = envelope(&[add, tail].concat());
        assert_eq!(
            bridge.request(&json!({"op":"proposals","slot":"cpp","bytes":input,"known":known()}))["ok"],
            false
        );
        assert!(rust.process_proposals(&input, &known()).is_err());
        assert!(rust.proposal_references().is_empty());
        compare(&mut bridge, &rust);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn external_welcome_and_provisional_commit_allow_native_trailing_bytes() {
    for native_wins in [false, true] {
        let mut bridge = Bridge::new("reference");
        bridge.call(json!({"op":"authority","group":123}));
        let authority = mls::Authority::new(123);
        let external = [authority.package(), vec![0xa5, 0xff]].concat();
        bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
        bridge.call(json!({"op":"set_external","slot":"cpp","bytes":external}));
        let mut rust = Session::new(123, 11).unwrap();
        rust.set_external_sender(&external).unwrap();
        let kp = if native_wins {
            rust.key_package().unwrap()
        } else {
            bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes")
        };
        let input = envelope(&authority.add(0, &kp));
        if native_wins {
            let native = proposal(&mut bridge, &input, &known());
            let commit = [bytes(&native, "commit"), vec![0xa5, 0xff]].concat();
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
            let welcome = [bytes(&native, "welcome"), vec![0xa5, 0xff]].concat();
            rust.process_welcome(&welcome, &known()).unwrap();
        } else {
            let local = rust.process_proposals(&input, &known()).unwrap().unwrap();
            rust.process_commit(&[local.commit, vec![0xa5, 0xff]].concat(), &known())
                .unwrap();
            let welcome = [local.welcome.unwrap(), vec![0xa5, 0xff]].concat();
            bridge.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known()}));
        }
        compare(&mut bridge, &rust);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn sender_registry_queries_and_size_estimates_match_native() {
    let mut bridge = Bridge::new("reference");
    let frame = vec![1, 2, 3, 4, 5]; // VP8 delta frame; only the first byte stays clear.
    let native = bridge.call(json!({"op":"sender_api","bytes":frame}));
    let sender = Sender::new();
    assert_eq!(sender.has_key_ratchet().unwrap(), native["initial_key"]);
    assert_eq!(
        sender.protocol_version().unwrap(),
        native["initial_version"]
    );
    assert_eq!(sender.codec_for_ssrc(7).unwrap(), Codec::Unknown);
    assert_eq!(native["unknown"], 0);
    assert_eq!(
        Sender::max_ciphertext_byte_size(frame.len()).unwrap(),
        native["ciphertext_size"]
    );
    assert_eq!(
        Receiver::max_plaintext_byte_size(frame.len()),
        native["plaintext_size"]
    );
    assert_eq!(
        Sender::max_ciphertext_byte_size(usize::MAX),
        Err(Error::FrameTooLarge)
    );
    sender.assign_ssrc_to_codec(7, Codec::Vp8).unwrap();
    assert_eq!(sender.codec_for_ssrc(7).unwrap(), Codec::Vp8);
    assert_eq!(native["assigned"], 2);
    assert_eq!(sender.encrypt_ssrc(7, &frame), Err(Error::MissingKey));
    assert_eq!(
        sender.encrypt_video(Codec::Vp8, &[0]),
        Err(Error::MissingKey)
    );
    assert_eq!(native["missing_key"], 2);
    sender.set_passthrough(true).unwrap();
    assert_eq!(
        sender.protocol_version().unwrap(),
        native["disabled_version"]
    );
    sender.set_passthrough(false).unwrap();
    sender.prepare([42; 16]).unwrap();
    sender.execute().unwrap();
    assert_eq!(sender.has_key_ratchet().unwrap(), native["active_key"]);
    assert_eq!(sender.protocol_version().unwrap(), native["active_version"]);
    for (field, ssrc) in [("unknown", 9), ("assigned", 7), ("reassigned", 7)] {
        if field == "reassigned" {
            sender.assign_ssrc_to_codec(7, Codec::Vp9).unwrap();
        }
        assert_eq!(native[format!("{field}_result")], 0);
        assert_eq!(
            sender.encrypt_ssrc(ssrc, &frame).unwrap(),
            bytes(&native, &format!("{field}_ciphertext"))
        );
    }
    sender.reset().unwrap();
    assert_eq!(sender.codec_for_ssrc(7).unwrap(), Codec::Vp9);
    assert!(!sender.has_key_ratchet().unwrap());
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn authenticated_commit_path_rejects_changed_committer_credential() {
    use mls_rs::{
        CipherSuiteProvider,
        identity::{SigningIdentity, basic::BasicCredential},
    };
    let mut bridge = Bridge::new("reference");
    bridge.call(json!({"op":"authority","group":123}));
    let authority = mls::Authority::new(123);
    bridge.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    bridge.call(json!({"op":"set_external","slot":"cpp","bytes":authority.package()}));
    let mut rust = Session::new(123, 33).unwrap();
    rust.set_external_sender(&authority.package()).unwrap();
    let mut creator = mls::RawCreator::new(&authority.package(), 123, 1, false, false);
    let (_, welcome) = creator.add(&[
        bytes(&bridge.call(json!({"op":"kp","slot":"cpp"})), "bytes"),
        rust.key_package().unwrap(),
    ]);
    rust.process_welcome(&welcome, &known()).unwrap();
    bridge.call(json!({"op":"welcome","slot":"cpp","bytes":welcome,"known":known()}));
    assert_eq!(
        bridge.call(json!({"op":"proposals","slot":"cpp","bytes":[0,0],"known":known()}))["commit"],
        serde_json::Value::Null
    );
    assert!(rust.process_proposals(&[0, 0], &known()).unwrap().is_none());
    let (secret, public) = mls::provider().signature_key_generate().unwrap();
    let output = creator
        .group
        .commit_builder()
        .set_new_signing_identity(
            secret,
            SigningIdentity::new(
                BasicCredential::new(44u64.to_be_bytes().to_vec()).into_credential(),
                public,
            ),
        )
        .build()
        .unwrap();
    creator.group.apply_pending_commit().unwrap();
    let commit = output.commit_message.to_bytes().unwrap();
    assert_eq!(
        bridge.request(&json!({"op":"commit","slot":"cpp","bytes":commit}))["ok"],
        false
    );
    assert!(rust.process_commit(&commit, &known()).is_err());
    compare(&mut bridge, &rust);
    assert_eq!(
        rust.roster().unwrap().keys().copied().collect::<Vec<_>>(),
        [11, 22, 33]
    );
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn basic_identity_bytes_follow_native_uint64_conversion() {
    for identity in [
        vec![],
        vec![33],
        vec![0, 0, 0, 0, 0, 0, 33],
        vec![0x71; 9],
        vec![0x71; 32],
    ] {
        for native_wins in [false, true] {
            let (mut bridge, authority, mut rust) = setup();
            let expected = if identity.len() > 8 {
                0
            } else {
                identity.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b))
            };
            let known = BTreeSet::from([0, 11, 22, 33]);
            let package = mls::package(identity.clone(), 0, u64::MAX, false);
            let input = envelope(&authority.add(1, &package));
            let native = proposal(&mut bridge, &input, &known);
            let local = rust.process_proposals(&input, &known).unwrap().unwrap();
            let commit = if native_wins {
                bytes(&native, "commit")
            } else {
                local.commit
            };
            bridge.call(json!({"op":"commit","slot":"cpp","bytes":commit}));
            rust.process_commit(&commit, &known).unwrap();
            compare(&mut bridge, &rust);
            assert!(rust.roster().unwrap().contains_key(&expected));
        }
    }
}
