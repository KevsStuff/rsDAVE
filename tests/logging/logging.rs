#![cfg(feature = "log")]

use base64ct::{Base64UrlUnpadded, Encoding};
use log::{Level, LevelFilter, Log, Metadata, Record};
use rsdave::{
    Codec, Error, MediaKeyRatchet, MediaType, OPUS_SILENCE, Receiver, Sender, TRANSITION_GRACE,
    session::Session,
};
use std::{
    collections::BTreeSet,
    sync::Mutex,
    time::{Duration, Instant},
};

#[path = "../support/mls.rs"]
mod mls;
#[allow(dead_code)]
#[path = "../support/video_samples.rs"]
mod video_samples;

struct Captured {
    level: Level,
    target: String,
    message: String,
    file: Option<String>,
    line: Option<u32>,
}

struct Capture(Mutex<Vec<Captured>>);
static LOGGER: Capture = Capture(Mutex::new(Vec::new()));

impl Log for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &Record<'_>) {
        self.0.lock().unwrap().push(Captured {
            level: record.level(),
            target: record.target().to_owned(),
            message: record.args().to_string(),
            file: record.file().map(str::to_owned),
            line: record.line(),
        });
    }
    fn flush(&self) {}
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// Construct an Opus packet with a chosen nonce to reach generation boundaries
// without allocating millions of Sender nonces. The wire format is libdave's.
fn generation_frame(key: &[u8; 16], nonce: u32) -> Vec<u8> {
    let mut iv = [0; 12];
    iv[8..].copy_from_slice(&nonce.to_le_bytes());
    let clear = b"generation boundary frame";
    let mut frame = vec![0; clear.len()];
    let tag = rsdave_boringssl::Aes128Gcm8::new(key)
        .unwrap()
        .seal(&iv, &[], clear, &mut frame)
        .unwrap();
    frame.extend(tag);
    let start = frame.len();
    let mut value = nonce;
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        frame.push(byte | if value == 0 { 0 } else { 0x80 });
        if value == 0 {
            break;
        }
    }
    let supplemental = 11 + frame.len() - start;
    frame.extend([supplemental as u8, 0xfa, 0xfa]);
    frame
}

#[test]
fn native_levels_three_member_flow_and_secrets() {
    log::set_logger(&LOGGER).unwrap();
    log::set_max_level(LevelFilter::Trace);
    let authority = mls::Authority::new(123);
    let external = authority.package();
    let known = BTreeSet::from([11, 22, 33]);
    let mut sessions: Vec<_> = known
        .iter()
        .map(|&user| {
            let mut session = Session::uninitialized().unwrap();
            let before_init = LOGGER.0.lock().unwrap().len();
            session.init(1, 123, user).unwrap();
            assert!(
                !LOGGER.0.lock().unwrap()[before_init..]
                    .iter()
                    .any(|record| { record.message == "Creating a new MLS session" }),
                "Init emitted a constructor record"
            );
            session.set_external_sender(&external).unwrap();
            session
        })
        .collect();
    let mut secrets = vec![("external signing key", authority.signer.as_ref().to_vec())];
    let mut private_d = Vec::new();
    for session in &sessions {
        let jwk: serde_json::Value = serde_json::from_str(&session.signing_identity_jwk()).unwrap();
        let d = jwk["d"].as_str().unwrap().to_owned();
        secrets.push(("JWK d", Base64UrlUnpadded::decode_vec(&d).unwrap()));
        private_d.push(d);
    }
    let packages: Vec<_> = sessions
        .iter_mut()
        .skip(1)
        .map(|s| s.key_package().unwrap())
        .collect();
    let wrong_epoch = authority.add(99, &packages[0]);
    let mut corrupt_signature = authority.add(0, &packages[0]);
    *corrupt_signature.last_mut().unwrap() ^= 1;
    for proposal in [wrong_epoch, corrupt_signature] {
        let input = [vec![0], mls::vector(&proposal)].concat();
        let start = LOGGER.0.lock().unwrap().len();
        // An unknown Add credential must not cause a policy diagnostic before
        // its enclosing proposal has passed epoch and signature checks.
        assert!(
            sessions[0]
                .process_proposals(&input, &BTreeSet::from([11, 33]))
                .is_err()
        );
        let records = LOGGER.0.lock().unwrap();
        let records = &records[start..];
        assert!(records.iter().any(|record| record.level == Level::Error
            && record.message.starts_with("Failed to parse MLS proposals:")));
        for prefix in [
            "MLS proposal message must be PublicMessage",
            "MLS proposal message must be for current epoch",
            "ProcessProposals called with non-proposal message",
            "MLS proposal must be from external sender",
            "MLS add proposal must be for recognized user",
            "Attempted to verify credential for unrecognized user ID:",
        ] {
            assert!(
                !records
                    .iter()
                    .any(|record| record.message.starts_with(prefix)),
                "unauthenticated proposal emitted {prefix}"
            );
        }
    }
    let append = [
        vec![0],
        mls::vector(
            &packages
                .iter()
                .flat_map(|kp| authority.add(0, kp))
                .collect::<Vec<_>>(),
        ),
    ]
    .concat();
    let bundle = sessions[0]
        .process_proposals(&append, &known)
        .unwrap()
        .unwrap();
    sessions[0].process_commit(&bundle.commit, &known).unwrap();
    for session in sessions.iter_mut().skip(1) {
        session
            .process_welcome(bundle.welcome.as_ref().unwrap(), &known)
            .unwrap();
    }
    let now = Instant::now();
    for transition in [1, 2] {
        let authenticator = sessions[0].epoch_authenticator().unwrap();
        for session in &mut sessions {
            assert_eq!(session.epoch_authenticator().unwrap(), authenticator);
            secrets.push((
                "epoch authenticator",
                session.epoch_authenticator().unwrap(),
            ));
            for &user in &known {
                let secret = session.media_secret(user).unwrap();
                secrets.push(("media secret", secret.to_vec()));
                secrets.push((
                    "media generation key",
                    MediaKeyRatchet::new(secret).key(0).unwrap().to_vec(),
                ));
            }
            for &peer in &known {
                let fingerprint = session.pairwise_fingerprint(0, peer).unwrap();
                secrets.push((
                    "displayable code",
                    rsdave::generate_displayable_code(&fingerprint, 30, 5)
                        .unwrap()
                        .into_bytes(),
                ));
                secrets.push(("pairwise fingerprint", fingerprint.to_vec()));
            }
            session
                .prepare_media(transition, now, TRANSITION_GRACE)
                .unwrap();
            session.execute_media(transition).unwrap();
        }
        for (index, &user) in known.iter().enumerate() {
            let packet = sessions[index].encrypt_opus(b"audio round trip").unwrap();
            for (peer, session) in sessions.iter_mut().enumerate() {
                if peer != index {
                    assert_eq!(
                        session.decrypt_opus(user, &packet, now).unwrap(),
                        b"audio round trip"
                    );
                }
            }
            for sample in video_samples::samples() {
                let packet = sessions[index]
                    .encrypt_video(sample.codec, &sample.source)
                    .unwrap();
                for (peer, session) in sessions.iter_mut().enumerate() {
                    if peer != index {
                        assert_eq!(
                            session.decrypt_video(user, &packet, now).unwrap(),
                            sample.normalized,
                            "{}",
                            sample.name
                        );
                    }
                }
            }
        }
        if transition == 1 {
            let append_remove = [vec![0], mls::vector(&authority.remove(1, 2))].concat();
            // The removed member rejects its own Remove proposal; the two
            // remaining members revoke it before anyone applies a commit.
            for session in sessions.iter_mut().take(2) {
                session
                    .process_proposals(&append_remove, &known)
                    .unwrap()
                    .unwrap();
            }
            let references = sessions[0].proposal_references();
            assert_eq!(references.len(), 1);
            let revoke = [
                vec![1],
                mls::vector(
                    &references
                        .iter()
                        .flat_map(|r| mls::vector(r))
                        .collect::<Vec<_>>(),
                ),
            ]
            .concat();
            for session in sessions.iter_mut().take(2) {
                assert!(
                    session
                        .process_proposals(&revoke, &known)
                        .unwrap()
                        .is_none()
                );
            }
            assert!(
                sessions[2]
                    .process_proposals(&[1, 0], &known)
                    .unwrap()
                    .is_none()
            );
            assert!(sessions[0].process_commit(&[0xff], &known).is_err());
        }
    }
    assert!(sessions[0].process_commit(&[0xff], &known).is_err());

    let base = [0x97; 16];
    secrets.push(("base secret", base.to_vec()));
    let sender = Sender::new();
    assert_eq!(
        sender.encrypt_opus(b"missing sender"),
        Err(Error::MissingKey)
    );
    sender.prepare(base).unwrap();
    sender.execute().unwrap();
    let packet = sender.encrypt_opus(b"authenticated media frame").unwrap();
    secrets.push(("frame plaintext", b"authenticated media frame".to_vec()));
    secrets.push(("frame ciphertext", packet.clone()));
    let mut receiver = Receiver::new();
    assert_eq!(receiver.decrypt_opus(&packet, now), Err(Error::MissingKey));
    receiver.install(base, now, TRANSITION_GRACE).unwrap();
    receiver.install(base, now, TRANSITION_GRACE).unwrap();
    let mut tampered = packet.clone();
    tampered[0] ^= 1;
    assert_eq!(
        receiver.decrypt_opus(&tampered, now),
        Err(Error::Authentication)
    );
    receiver.decrypt_opus(&packet, now).unwrap();
    assert_eq!(receiver.decrypt_opus(&packet, now), Err(Error::Replay));
    assert_eq!(
        receiver.decrypt_opus(b"plaintext", now),
        Err(Error::InvalidFrame)
    );
    assert_eq!(
        receiver.decrypt_opus(&OPUS_SILENCE, now).unwrap(),
        OPUS_SILENCE
    );
    assert!(receiver.decrypt_opus(&[0xfa, 0xfa], now).is_err());
    sender.encrypt_video(Codec::H264, &[0]).unwrap();
    for (codec, frame) in [
        (Codec::Vp8, &[][..]),
        (Codec::Vp8, &[0][..]),
        (Codec::H264, &[1, 2, 3, 4][..]),
        (Codec::H264, &[5, 0, 0, 1, 0x67, 2][..]),
        (Codec::H265, &[0, 0, 1, 0x40, 0, 0, 1, 0x40, 0x55][..]),
        (Codec::H264, &[0, 0, 1, 0x61, 0][..]),
        (Codec::H264, &[0, 0, 1, 0x61, 0, 0, 0, 0][..]),
    ] {
        sender.encrypt_video(codec, frame).unwrap();
    }

    let mut ratchet = MediaKeyRatchet::new(base);
    let keys: Vec<_> = [0, 1, 251]
        .into_iter()
        .map(|g| {
            let key = ratchet.key(g).unwrap();
            secrets.push(("generation key", key.to_vec()));
            key
        })
        .collect();
    let future = generation_frame(&keys[2], 251 << 24);
    assert_eq!(receiver.decrypt_opus(&future, now), Err(Error::Generation));
    let newer = generation_frame(&keys[1], (1 << 24) | 1);
    assert_eq!(receiver.decrypt_opus(&newer, now), Err(Error::Generation));
    let later = now + Duration::from_secs(100_000);
    assert_eq!(
        receiver.decrypt_opus(&newer, later).unwrap(),
        b"generation boundary frame"
    );
    let old = generation_frame(&keys[0], 0x00ff_ffff);
    assert_eq!(
        receiver.decrypt_opus(&old, later + TRANSITION_GRACE + Duration::from_nanos(1)),
        Err(Error::Generation)
    );

    // Trailer ranges are rejected before authentication or passthrough.
    let mut outside_body = vec![0; 9];
    outside_body.extend([0, 0, 2, 14, 0xfa, 0xfa]);
    for passthrough in [false, true] {
        let mut receiver = Receiver::new();
        receiver.install(base, now, TRANSITION_GRACE).unwrap();
        receiver
            .transition_passthrough(passthrough, now, Duration::ZERO)
            .unwrap();
        let before = receiver.stats(MediaType::Audio);
        let start = LOGGER.0.lock().unwrap().len();
        assert_eq!(
            receiver.decrypt_opus(&outside_body, now),
            Err(Error::InvalidFrame)
        );
        let after = receiver.stats(MediaType::Audio);
        assert_eq!(
            after.decrypt_failure_count,
            before.decrypt_failure_count + 1
        );
        assert_eq!(after.passthrough_count, before.passthrough_count);
        assert_eq!(after.decrypt_attempts, before.decrypt_attempts);
        assert!(
            !LOGGER.0.lock().unwrap()[start..].iter().any(|record| {
                record.message
                    == "Decrypt failed, frame is not encrypted and pass through is disabled"
            }),
            "Encrypted frame was logged as plaintext, passthrough={passthrough}"
        );
    }
    for operation in ["passthrough", "silence", "install", "retire", "decrypt"] {
        let mut receiver = Receiver::new();
        receiver.install(base, now, TRANSITION_GRACE).unwrap();
        receiver.retire(now, Duration::ZERO).unwrap();
        let start = LOGGER.0.lock().unwrap().len();
        let expired = now + Duration::from_nanos(1);
        match operation {
            "passthrough" => receiver
                .transition_passthrough(true, expired, TRANSITION_GRACE)
                .unwrap(),
            "silence" => assert_eq!(
                receiver.decrypt_opus(&OPUS_SILENCE, expired).unwrap(),
                OPUS_SILENCE
            ),
            "install" => receiver.install(base, expired, TRANSITION_GRACE).unwrap(),
            "retire" => receiver.retire(expired, TRANSITION_GRACE).unwrap(),
            "decrypt" => assert_eq!(
                receiver.decrypt_opus(&packet, expired),
                Err(Error::MissingKey)
            ),
            _ => unreachable!(),
        }
        let records = LOGGER.0.lock().unwrap();
        let cleanup: Vec<_> = records[start..]
            .iter()
            .filter(|record| record.message == "Removing expired cryptor manager.")
            .collect();
        assert_eq!(
            cleanup.len(),
            usize::from(matches!(operation, "install" | "retire" | "decrypt")),
            "cleanup during {operation}"
        );
        assert!(cleanup.iter().all(|record| record.level == Level::Info));
    }

    let records = LOGGER.0.lock().unwrap();
    for (level, target, prefix) in [
        (Level::Info, "rsdave::session", "Creating a new MLS session"),
        (Level::Info, "rsdave::session", "Revoking: 1"),
        (
            Level::Error,
            "rsdave::session",
            "Failed to process MLS commit:",
        ),
        (
            Level::Info,
            "rsdave::receiver",
            "Transitioning to new key ratchet: present, expiry: 10",
        ),
        (
            Level::Trace,
            "rsdave::receiver",
            "Decrypt skipping silence of size: 3",
        ),
        (
            Level::Info,
            "rsdave::receiver",
            "Decrypt failed, cannot process nonce:",
        ),
        (
            Level::Info,
            "rsdave::receiver",
            "Decrypt failed, frame is not encrypted and pass through is disabled",
        ),
        (
            Level::Warn,
            "rsdave::receiver",
            "Decrypt failed, no valid cryptor found, type: audio",
        ),
        (
            Level::Info,
            "rsdave::receiver",
            "Received frame with future generation: 251, newest generation: 0",
        ),
        (
            Level::Info,
            "rsdave::receiver",
            "Received frame with old generation: 0, oldest generation: 1",
        ),
        (Level::Info, "rsdave::receiver", "Decrypted audio:"),
        (Level::Info, "rsdave::sender", "Encrypted audio:"),
        (
            Level::Info,
            "rsdave::sender",
            "Last encrypted frame, type: audio, size:",
        ),
        (
            Level::Warn,
            "rsdave::wire",
            "Encrypted frame is too small to contain min supplemental bytes",
        ),
        (
            Level::Warn,
            "rsdave::wire",
            "Unencrypted range extends beyond the media payload",
        ),
        (
            Level::Warn,
            "rsdave::codec",
            "H26X frame is too small to contain a NAL unit",
        ),
        (Level::Warn, "rsdave::codec", "VP8 frame is empty"),
        (
            Level::Warn,
            "rsdave::codec",
            "VP8 frame is too small to contain its payload header",
        ),
        (
            Level::Warn,
            "rsdave::codec",
            "H26X frame does not contain a NAL unit",
        ),
        (
            Level::Warn,
            "rsdave::codec",
            "H26X frame does not start with an Annex B start code",
        ),
        (
            Level::Warn,
            "rsdave::codec",
            "Malformed H26X frame: NAL unit header is truncated",
        ),
        (
            Level::Warn,
            "rsdave::codec",
            "Malformed H264 frame: PPS ID overflows NAL unit",
        ),
        (
            Level::Warn,
            "rsdave::codec",
            "Unexpectedly large exponential golomb encoded value",
        ),
    ] {
        assert!(
            records
                .iter()
                .any(|r| r.level == level && r.target == target && r.message.starts_with(prefix)),
            "missing {level} {target}: {prefix}"
        );
    }
    for (prefix, bytes) in [
        ("Sender: ", &external),
        ("Proposals: ", &append),
        ("Commit: ", &bundle.commit),
        ("Welcome: ", bundle.welcome.as_ref().unwrap()),
    ] {
        let expected = format!("{prefix}{}", hex(bytes));
        assert!(
            records
                .iter()
                .any(|r| r.level == Level::Trace && r.message == expected),
            "missing MLS dump {prefix}"
        );
        assert!(
            !records
                .iter()
                .any(|r| r.level == Level::Info && r.message == expected)
        );
    }
    assert!(
        records
            .iter()
            .any(|r| r.level == Level::Info && r.message == "Generated key package")
    );
    assert!(
        records
            .iter()
            .any(|r| r.level == Level::Trace && r.message.starts_with("Output: "))
    );
    for record in records.iter() {
        if record.target.starts_with("rsdave::") {
            assert!(record.file.is_some() && record.line.is_some());
        }
        for (name, secret) in &secrets {
            assert!(!secret.is_empty());
            let lower = hex(secret);
            assert!(
                !record.message.contains(&lower),
                "{name} leaked as lowercase hex"
            );
            assert!(
                !record.message.contains(&lower.to_uppercase()),
                "{name} leaked as uppercase hex"
            );
            assert!(
                !record
                    .message
                    .as_bytes()
                    .windows(secret.len())
                    .any(|window| window == secret),
                "{name} leaked as raw bytes"
            );
        }
        for d in &private_d {
            assert!(!record.message.contains(d), "JWK d leaked as base64url");
        }
    }
}
