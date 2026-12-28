use rsdave::{Error, MediaKeyRatchet, Sender};

#[path = "../support/bridge.rs"]
mod bridge;

#[test]
fn equivalent_mls_base_secret_encodings_keep_nonce_and_replay_state() {
    use rsdave::Receiver;
    use std::time::{Duration, Instant};
    let now = Instant::now();
    for (suite, alias_suite, base, alias) in [
        (1, 2, vec![7; 16], [&[7; 16][..], &[0; 16]].concat()),
        (
            2,
            2,
            vec![9; 65],
            rsdave_boringssl::sha256(&[9; 65]).to_vec(),
        ),
        (
            4,
            6,
            vec![9; 129],
            rsdave_boringssl::sha512(&[9; 129]).to_vec(),
        ),
        (
            7,
            7,
            vec![9; 129],
            rsdave_boringssl::sha384(&[9; 129]).to_vec(),
        ),
    ] {
        let tx = Sender::new();
        let mut rx = Receiver::new();
        tx.install_raw_ratchet(suite, &base).unwrap();
        rx.install_raw_ratchet(suite, &base, now, Duration::ZERO)
            .unwrap();
        let one = tx.encrypt_opus(b"first").unwrap();
        assert_eq!(rx.decrypt_opus(&one, now).unwrap(), b"first");
        tx.install_raw_ratchet(alias_suite, &alias).unwrap();
        rx.install_raw_ratchet(alias_suite, &alias, now, Duration::ZERO)
            .unwrap();
        assert_eq!(rx.decrypt_opus(&one, now), Err(Error::Replay));
        let two = tx.encrypt_opus(b"second").unwrap();
        assert_eq!(rx.decrypt_opus(&two, now).unwrap(), b"second");
    }
}

fn sender(secret: [u8; 16]) -> Sender {
    let sender = Sender::new();
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new(secret)))
        .unwrap();
    sender
}

#[test]
fn same_domain_reinstallation_preserves_shared_nonce_sequence() {
    for replacement in 0..4 {
        let sender = sender([7; 16]);
        let sibling = sender.clone();
        let uninterrupted = self::sender([7; 16]);
        assert_eq!(
            sender.encrypt_opus(b"first").unwrap(),
            uninterrupted.encrypt_opus(b"first").unwrap()
        );
        match replacement {
            0 => (),
            1 => {
                sibling.set_key_ratchet(None).unwrap();
                assert!(!sender.has_key_ratchet().unwrap());
                assert_eq!(sender.encrypt_opus(b"disabled"), Err(Error::MissingKey));
            }
            2 => sibling.reset().unwrap(),
            3 => {
                sibling.prepare([7; 16]).unwrap();
                sibling.execute().unwrap();
            }
            _ => unreachable!(),
        }
        if replacement != 3 {
            sibling
                .set_key_ratchet(Some(MediaKeyRatchet::new([7; 16])))
                .unwrap();
        }
        for frame in [b"second".as_slice(), b"third"] {
            assert_eq!(
                sender.encrypt_opus(frame).unwrap(),
                uninterrupted.encrypt_opus(frame).unwrap(),
                "replacement={replacement}"
            );
        }
    }
}

#[test]
fn changed_domain_restarts_nonce_sequence() {
    for remove_first in [false, true] {
        let sender = sender([7; 16]);
        sender.encrypt_opus(b"old domain").unwrap();
        let sibling = sender.clone();
        if remove_first {
            sibling.set_key_ratchet(None).unwrap();
        }
        sibling
            .set_key_ratchet(Some(MediaKeyRatchet::new([8; 16])))
            .unwrap();
        let fresh = self::sender([8; 16]);
        assert_eq!(
            sender.encrypt_opus(b"new domain").unwrap(),
            fresh.encrypt_opus(b"new domain").unwrap()
        );
    }
}

#[test]
#[ignore = "requires the pinned official libdave bridge"]
fn reinstalls_match_actual_libdave() {
    use serde_json::json;
    let mut native = bridge::Bridge::new("reference");
    let sender = Sender::new();
    let old = [7u8; 16];
    let new = [8u8; 16];
    let actions = json!([
        {"op":"install","secret":old},
        {"op":"encrypt","bytes":b"first"},
        {"op":"install","secret":old},
        {"op":"encrypt","bytes":b"second"},
        {"op":"remove"},
        {"op":"install","secret":old},
        {"op":"encrypt","bytes":b"third"},
        {"op":"install","secret":new},
        {"op":"encrypt","bytes":b"new domain"}
    ]);
    let expected = native.call(json!({"op":"send_sequence","actions":actions}));
    let mut packets = Vec::new();
    for action in actions.as_array().unwrap() {
        match action["op"].as_str().unwrap() {
            "install" => {
                let secret: [u8; 16] = serde_json::from_value(action["secret"].clone()).unwrap();
                sender
                    .set_key_ratchet(Some(MediaKeyRatchet::new(secret)))
                    .unwrap();
            }
            "remove" => sender.set_key_ratchet(None).unwrap(),
            "encrypt" => {
                let input: Vec<u8> = serde_json::from_value(action["bytes"].clone()).unwrap();
                packets.push(json!({"code":0,"bytes":sender.encrypt_opus(&input).unwrap()}));
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(json!(packets), expected);
}

#[test]
fn retired_used_domain_is_rejected_without_replacing_active_key() {
    let old = [7u8; 16];
    let new = [8u8; 16];
    let fresh = sender(new);
    let sender = sender(old);
    sender.encrypt_opus(b"old domain").unwrap();
    let sibling = sender.clone();
    sibling
        .set_key_ratchet(Some(MediaKeyRatchet::new(new)))
        .unwrap();
    assert_eq!(
        sibling.set_key_ratchet(Some(MediaKeyRatchet::new(old))),
        Err(Error::InvalidTransition)
    );
    sibling.prepare(old).unwrap();
    assert_eq!(sibling.execute(), Err(Error::InvalidTransition));
    assert_eq!(
        sender.encrypt_opus(b"current domain").unwrap(),
        fresh.encrypt_opus(b"current domain").unwrap()
    );
    sender.reset().unwrap();
    assert_eq!(
        sibling.set_key_ratchet(Some(MediaKeyRatchet::new(old))),
        Err(Error::InvalidTransition)
    );
    assert_eq!(sender.encrypt_opus(b"reset"), Err(Error::MissingKey));
}

#[test]
fn a_domain_that_never_allocated_a_nonce_can_be_installed_again() {
    let sender = sender([7; 16]);
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new([8; 16])))
        .unwrap();
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new([7; 16])))
        .unwrap();
    assert!(sender.encrypt_opus(b"first frame").is_ok());
}

#[test]
fn same_domain_replacement_discards_the_cached_cipher() {
    let sender = sender([7; 16]);
    let uninterrupted = self::sender([7; 16]);
    assert_eq!(
        sender.encrypt_opus(b"first").unwrap(),
        uninterrupted.encrypt_opus(b"first").unwrap()
    );
    let mut replacement = MediaKeyRatchet::new([7; 16]);
    replacement.key(0).unwrap();
    replacement.delete_key(0);
    sender.set_key_ratchet(Some(replacement)).unwrap();
    assert_eq!(sender.encrypt_opus(b"missing key"), Err(Error::Expired));
    uninterrupted.encrypt_opus(b"consumed nonce").unwrap();
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new([7; 16])))
        .unwrap();
    assert_eq!(
        sender.encrypt_opus(b"third").unwrap(),
        uninterrupted.encrypt_opus(b"third").unwrap()
    );
}
