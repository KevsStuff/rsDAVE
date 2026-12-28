use crate::mls;
use rsdave::session::{CommitOutcome, Session, SessionError};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
use tls_codec::{Serialize, VLBytes};
#[allow(dead_code)]
#[path = "../support/video_samples.rs"]
mod video_samples;
struct Authority(mls::Authority);
impl std::ops::Deref for Authority {
    type Target = mls::Authority;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Authority {
    fn new(group: u64) -> Self {
        Self(mls::Authority::new(group))
    }
    fn add(&self, epoch: u64, package: &[u8]) -> Vec<u8> {
        envelope(&[self.0.add(epoch, package)])
    }
    fn remove(&self, epoch: u64, leaf: u32) -> Vec<u8> {
        envelope(&[self.0.remove(epoch, leaf)])
    }
}
fn envelope(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend(
        VLBytes::new(messages.concat())
            .tls_serialize_detached()
            .unwrap(),
    );
    bytes
}
fn revoke(references: &[Vec<u8>]) -> Vec<u8> {
    let bytes = references
        .iter()
        .flat_map(|reference| {
            VLBytes::new(reference.clone())
                .tls_serialize_detached()
                .unwrap()
        })
        .collect();
    let mut out = vec![1];
    out.extend(VLBytes::new(bytes).tls_serialize_detached().unwrap());
    out
}

#[test]
fn x509_external_sender_validates_certificate_chains() {
    use mls_rs_core::identity::CertificateChain;
    let authority = Authority::new(123);
    let leaf = include_bytes!("../vectors/x509_leaf.der").to_vec();
    let root = include_bytes!("../vectors/x509_root.der").to_vec();
    let wrong = include_bytes!("../vectors/x509_wrong.der").to_vec();
    let ed_leaf = include_bytes!("../vectors/x509_ed448_leaf.der").to_vec();
    let ed_root = include_bytes!("../vectors/x509_ed448.der").to_vec();
    let ed_wrong = include_bytes!("../vectors/x509_ed448_wrong.der").to_vec();
    let external = |chain: Vec<Vec<u8>>| {
        mls::external(
            &authority.public,
            &CertificateChain::from(chain).into_credential(),
        )
    };
    let mut session = Session::new(123, 11).unwrap();
    for chain in [
        vec![],
        vec![vec![0]],
        vec![leaf.clone(), wrong],
        vec![ed_leaf.clone(), ed_wrong],
    ] {
        assert!(session.set_external_sender(&external(chain)).is_err());
    }
    for chain in [vec![leaf, root], vec![ed_leaf, ed_root]] {
        session.set_external_sender(&external(chain)).unwrap();
    }
}
fn make(authority: &Authority, user: u64) -> Session {
    let mut s = Session::new(authority.group, user).unwrap();
    s.set_external_sender(&authority.package()).unwrap();
    s
}
#[test]
fn reinitialization_can_replace_signing_identity() {
    let authority = Authority::new(123);
    let mut session = make(&authority, 11);
    let original = session.signing_public_key().to_vec();
    let replacement = rsdave::SigningIdentity::generate();
    let expected = replacement.public_key();
    assert_ne!(original, expected);
    session.init_with_identity(1, 123, 11, replacement).unwrap();
    assert_eq!(session.signing_public_key(), expected);
    assert!(session.epoch_authenticator().is_err());
}

#[test]
fn implicit_self_recognition_can_be_disabled_across_init() {
    let authority = Authority::new(123);
    let mut creator = make(&authority, 11);
    let mut peer = make(&authority, 22);
    peer.set_implicit_self_recognition(false);
    peer.init(1, 123, 22).unwrap();
    let known = BTreeSet::from([11, 22]);
    let candidate = creator
        .process_proposals(&authority.add(0, &peer.key_package().unwrap()), &known)
        .unwrap()
        .unwrap();
    creator.process_commit(&candidate.commit, &known).unwrap();
    let welcome = candidate.welcome.unwrap();
    assert_eq!(
        peer.process_welcome(&welcome, &BTreeSet::from([11])),
        Err(SessionError::UnknownUser)
    );
    peer.process_welcome(&welcome, &known).unwrap();
}

fn joined() -> (Authority, Session, Session, BTreeSet<u64>) {
    let auth = Authority::new(1234567890);
    let mut a = make(&auth, 11);
    let mut b = make(&auth, 22);
    let known = BTreeSet::from([11, 22, 33]);
    let bundle = a
        .process_proposals(&auth.add(0, &b.key_package().unwrap()), &known)
        .unwrap()
        .unwrap();
    assert!(matches!(
        a.process_commit(&bundle.commit, &known).unwrap(),
        CommitOutcome::Applied { epoch: 1, .. }
    ));
    b.process_welcome(bundle.welcome.as_ref().unwrap(), &known)
        .unwrap();
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        b.epoch_authenticator().unwrap()
    );
    (auth, a, b, known)
}

#[test]
fn session_caller_buffers_share_owned_nonce_and_replay_state() {
    let (_, mut a, mut b, _) = joined();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session
            .prepare_media(1, now, Duration::from_secs(10))
            .unwrap();
        session.execute_media(1).unwrap();
    }
    // An isolated shadow checks the exact sequence; it never transmits separately.
    let shadow = rsdave::Sender::new();
    shadow.prepare(a.media_secret(11).unwrap()).unwrap();
    shadow.execute().unwrap();
    let mut encrypted = Vec::with_capacity(64 * 1024);
    let mut plain = Vec::with_capacity(64 * 1024);
    let pointers = (encrypted.as_ptr(), plain.as_ptr());
    for sample in video_samples::samples() {
        a.encrypt_video_into(sample.codec, &sample.source, &mut encrypted)
            .unwrap();
        assert_eq!(
            encrypted,
            shadow.encrypt_video(sample.codec, &sample.source).unwrap()
        );
        b.decrypt_video_into(11, &encrypted, now, &mut plain)
            .unwrap();
        assert_eq!(plain, sample.normalized);
        assert_eq!((encrypted.as_ptr(), plain.as_ptr()), pointers);
        let owned = a.encrypt_video(sample.codec, &sample.source).unwrap();
        assert_eq!(
            owned,
            shadow.encrypt_video(sample.codec, &sample.source).unwrap()
        );
        assert_eq!(b.decrypt_video(11, &owned, now).unwrap(), sample.normalized);
    }
    for length in [0, 160, 16 * 1024, 3] {
        let input = vec![0x53; length];
        a.encrypt_opus_into(&input, &mut encrypted).unwrap();
        assert_eq!(encrypted, shadow.encrypt_opus(&input).unwrap());
        b.decrypt_opus_into(11, &encrypted, now, &mut plain)
            .unwrap();
        assert_eq!(plain, input);
        assert_eq!((encrypted.as_ptr(), plain.as_ptr()), pointers);
        let owned = a.encrypt_opus(&input).unwrap();
        assert_eq!(owned, shadow.encrypt_opus(&input).unwrap());
        assert_eq!(b.decrypt_opus(11, &owned, now).unwrap(), input);
    }
    a.encrypt_opus_into(b"valid after tamper", &mut encrypted)
        .unwrap();
    let mut bad = encrypted.clone();
    bad[0] ^= 1;
    assert_eq!(
        b.decrypt_opus_into(11, &bad, now, &mut plain),
        Err(SessionError::Media(rsdave::Error::Authentication))
    );
    assert!(plain.is_empty());
    b.decrypt_opus_into(11, &encrypted, now, &mut plain)
        .unwrap();
    assert_eq!(plain, b"valid after tamper");
    assert_eq!(
        b.decrypt_video_into(11, &encrypted, now, &mut plain),
        Err(SessionError::Media(rsdave::Error::Replay))
    );
    assert!(plain.is_empty());
}

#[test]
fn session_caller_buffers_empty_errors_and_preserve_passthrough_controls() {
    let mut session = Session::new(7, 11).unwrap();
    let now = Instant::now();
    let mut output = b"previous output".to_vec();
    assert_eq!(
        session.encrypt_opus_into(b"audio", &mut output),
        Err(SessionError::Media(rsdave::Error::MissingKey))
    );
    assert!(output.is_empty());
    output.extend_from_slice(b"previous output");
    assert_eq!(
        session.encrypt_video_into(rsdave::Codec::Vp9, b"video", &mut output),
        Err(SessionError::Media(rsdave::Error::MissingKey))
    );
    assert!(output.is_empty());
    for video in [false, true] {
        output.extend_from_slice(b"previous output");
        let result = if video {
            session.decrypt_video_into(99, b"frame", now, &mut output)
        } else {
            session.decrypt_opus_into(99, b"frame", now, &mut output)
        };
        assert_eq!(result, Err(SessionError::UnknownUser));
        assert!(output.is_empty());
    }
    session.set_sender_passthrough(true).unwrap();
    session
        .transition_receiver_passthrough(11, true, now, Duration::ZERO)
        .unwrap();
    let mut packet = Vec::new();
    session
        .encrypt_opus_into(b"plain audio", &mut packet)
        .unwrap();
    session
        .decrypt_opus_into(11, &packet, now, &mut output)
        .unwrap();
    assert_eq!(output, b"plain audio");
    session
        .encrypt_video_into(rsdave::Codec::Vp9, b"plain video", &mut packet)
        .unwrap();
    session
        .decrypt_video_into(11, &packet, now, &mut output)
        .unwrap();
    assert_eq!(output, b"plain video");
    assert_eq!(
        session.encrypt_video_into(rsdave::Codec::Opus, b"invalid video codec", &mut output),
        Err(SessionError::Media(rsdave::Error::InvalidCodec))
    );
    assert!(output.is_empty());
    session
        .transition_receiver_passthrough(11, false, now, Duration::ZERO)
        .unwrap();
    output.extend_from_slice(b"previous output");
    assert_eq!(
        session.decrypt_video_into(11, &packet, now, &mut output),
        Err(SessionError::Media(rsdave::Error::InvalidFrame))
    );
    assert!(output.is_empty());
    session.reset().unwrap();
    output.extend_from_slice(b"previous output");
    assert_eq!(
        session.encrypt_opus_into(b"after reset", &mut output),
        Err(SessionError::Media(rsdave::Error::MissingKey))
    );
    assert!(output.is_empty());
}

#[test]
fn portable_identity_reuses_only_signatures_and_validates_jwk() {
    use rsdave::SigningIdentity;
    let mut scalar = [0; 32];
    scalar[31] = 1; // Public test identity, not a persisted production secret.
    let identity = SigningIdentity::from_bytes(&scalar).unwrap();
    let public = identity.public_key();
    let signature = identity.self_signature("original:session").unwrap();
    rsdave::verify_self_signature("original:session", &public, &signature).unwrap();
    assert!(rsdave::verify_self_signature("different:session", &public, &signature).is_err());
    for at in 0..signature.len() {
        let mut bad = signature.clone();
        bad[at] ^= 1;
        assert!(rsdave::verify_self_signature("original:session", &public, &bad).is_err());
    }
    assert!(rsdave::verify_self_signature("original:session", &[0; 65], &signature).is_err());
    assert!(rsdave::verify_self_signature("original:session", &public, &[0; 73]).is_err());
    let long_session = "x".repeat(4097);
    let signature = identity.self_signature(&long_session).unwrap();
    rsdave::verify_self_signature(&long_session, &public, &signature).unwrap();
    let jwk = identity.to_jwk();
    let padded_jwk = format!("{}{}", " ".repeat(4097), jwk.as_str());
    assert_eq!(
        SigningIdentity::from_jwk(&padded_jwk).unwrap().public_key(),
        public
    );
    let mut a = Session::with_identity(123, 11, identity).unwrap();
    let mut b = Session::with_identity(123, 11, SigningIdentity::from_jwk(&jwk).unwrap()).unwrap();
    assert_eq!(a.signing_public_key(), public);
    assert_eq!(b.signing_public_key(), public);
    assert_ne!(a.key_package().unwrap(), b.key_package().unwrap());
    a.restart().unwrap();
    assert_eq!(a.signing_public_key(), public);
    assert_eq!(
        SigningIdentity::from_jwk(&a.signing_identity_jwk())
            .unwrap()
            .public_key(),
        public
    );
    assert!(SigningIdentity::from_bytes(&[0; 32]).is_err());
    assert!(SigningIdentity::from_bytes(&[0xff; 32]).is_err());
    let valid: serde_json::Value = serde_json::from_str(&jwk).unwrap();
    for field in ["kty", "crv", "d"] {
        let mut invalid = valid.clone();
        invalid[field] = serde_json::json!(if field == "d" { "" } else { "invalid" });
        assert!(
            SigningIdentity::from_jwk(&invalid.to_string()).is_err(),
            "{field}"
        );
        invalid = valid.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(
            SigningIdentity::from_jwk(&invalid.to_string()).is_err(),
            "missing{field}"
        );
    }
    let mut mismatched = valid;
    scalar[31] = 2;
    let other: serde_json::Value =
        serde_json::from_str(&SigningIdentity::from_bytes(&scalar).unwrap().to_jwk()).unwrap();
    mismatched["d"] = other["d"].clone();
    assert_eq!(
        SigningIdentity::from_jwk(&mismatched.to_string())
            .unwrap()
            .public_key(),
        SigningIdentity::from_bytes(&scalar).unwrap().public_key()
    );
    let wrong_public = SigningIdentity::from_bytes(&scalar).unwrap().public_key();
    assert!(rsdave::verify_self_signature("original:session", &wrong_public, &signature).is_err());
    assert!(SigningIdentity::from_jwk(&" ".repeat(4097)).is_err());
    assert_eq!(a.pairwise_fingerprint(1, 11), Err(SessionError::State));
}

#[test]
fn only_latest_join_package_can_accept_a_welcome() {
    let authority = Authority::new(123);
    let known = BTreeSet::from([11, 22]);
    let mut old_creator = make(&authority, 11);
    let mut creator = make(&authority, 11);
    let mut joiner = make(&authority, 22);
    let old = joiner.key_package().unwrap();
    let latest = joiner.key_package().unwrap();
    assert_ne!(old, latest);
    let obsolete = old_creator
        .process_proposals(&authority.add(0, &old), &known)
        .unwrap()
        .unwrap();
    assert_eq!(
        joiner.process_welcome(&obsolete.welcome.unwrap(), &known),
        Err(SessionError::Backend("decrypt welcome"))
    );
    let valid = creator
        .process_proposals(&authority.add(0, &latest), &known)
        .unwrap()
        .unwrap();
    creator.process_commit(&valid.commit, &known).unwrap();
    joiner
        .process_welcome(&valid.welcome.unwrap(), &known)
        .unwrap();
    assert_eq!(
        creator.epoch_authenticator().unwrap(),
        joiner.epoch_authenticator().unwrap()
    );
    assert_eq!(joiner.key_package(), Err(SessionError::State));
}

#[test]
fn rejected_proposal_policy_preserves_candidate_and_live_media() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    a.prepare_media(1, now, Duration::from_secs(10)).unwrap();
    b.prepare_media(1, now, Duration::from_secs(10)).unwrap();
    a.execute_media(1).unwrap();
    b.execute_media(1).unwrap();
    let before = a.encrypt_opus(b"nonce before rejected control").unwrap();
    assert_eq!(before[before.len() - 4], 1);
    b.decrypt_opus(11, &before, now).unwrap();
    let consumed = b.encrypt_opus(b"replay before rejected control").unwrap();
    a.decrypt_opus(22, &consumed, now).unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let valid = a.process_proposals(&proposal, &known).unwrap().unwrap();
    b.process_proposals(&proposal, &known).unwrap();
    let references = a.proposal_references();
    let authenticator = a.epoch_authenticator().unwrap();
    assert_eq!(
        a.process_proposals(&proposal, &BTreeSet::from([11, 22]))
            .unwrap_err(),
        SessionError::Policy
    );
    assert_eq!(a.proposal_references(), references);
    assert_eq!(a.epoch_authenticator().unwrap(), authenticator);
    assert_eq!(
        a.decrypt_opus(22, &consumed, now),
        Err(SessionError::Media(rsdave::Error::Replay))
    );
    let media = a.encrypt_opus(b"live during rejected control").unwrap();
    assert_eq!(media[media.len() - 4], 2);
    assert_eq!(
        b.decrypt_opus(11, &media, now).unwrap(),
        b"live during rejected control"
    );
    a.process_commit(&valid.commit, &known).unwrap();
    b.process_commit(&valid.commit, &known).unwrap();
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        b.epoch_authenticator().unwrap()
    );
}

#[test]
fn pending_configuration_replacement_and_same_context_reset() {
    let old = Authority::new(123);
    let authority = Authority::new(123);
    let known = BTreeSet::from([11, 22]);
    let mut a = make(&old, 11);
    let mut b = make(&old, 22);
    let kp = b.key_package().unwrap();
    let proposal = old.add(0, &kp);
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    let references = a.proposal_references();
    a.set_external_sender(&old.package()).unwrap();
    assert_eq!(
        a.proposal_references(),
        references,
        "identical setup is idempotent"
    );
    assert!(a.set_external_sender(&[0xff]).is_err());
    assert_eq!(a.proposal_references(), references);
    a.set_external_sender(&authority.package()).unwrap();
    b.set_external_sender(&authority.package()).unwrap();
    assert!(a.proposal_references().is_empty());
    assert_eq!(
        a.process_commit(&candidate.commit, &known).unwrap(),
        CommitOutcome::IgnoredDuringReset
    );
    assert!(a.process_proposals(&proposal, &known).is_err());
    a.set_external_sender(&old.package()).unwrap();
    b.set_external_sender(&old.package()).unwrap();
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    b.process_welcome(&candidate.welcome.unwrap(), &known)
        .unwrap();
    assert_eq!(
        a.set_external_sender(&authority.package()),
        Err(SessionError::State)
    );
    let previous = a.epoch_authenticator().unwrap();
    let signing = a.signing_public_key().to_vec();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    let old_sender = a.media_sender();
    let old_secret = a.media_secret(11).unwrap();
    let old_frame = a.encrypt_opus(b"before rejoin").unwrap();
    a.restart().unwrap();
    b.restart().unwrap();
    assert_eq!(
        old_sender.encrypt_opus(b"stale sender"),
        Err(rsdave::Error::MissingKey)
    );
    assert!(a.encrypt_opus(b"waiting for keys").is_err());
    a.set_external_sender(&authority.package()).unwrap();
    b.set_external_sender(&authority.package()).unwrap();
    assert_eq!(a.signing_public_key(), signing);
    assert!(a.epoch_authenticator().is_err());
    let fresh = a
        .process_proposals(&authority.add(0, &b.key_package().unwrap()), &known)
        .unwrap()
        .unwrap();
    a.process_commit(&fresh.commit, &known).unwrap();
    b.process_welcome(&fresh.welcome.unwrap(), &known).unwrap();
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        b.epoch_authenticator().unwrap()
    );
    assert_ne!(a.epoch_authenticator().unwrap(), previous);
    assert_ne!(a.media_secret(11).unwrap(), old_secret);
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        assert!(session.encrypt_opus(b"waiting for execute").is_err());
        session.execute_media(1).unwrap();
    }
    assert_eq!(
        b.decrypt_opus(11, &old_frame, now),
        Err(SessionError::Media(rsdave::Error::Authentication))
    );
    let new_frame = a.encrypt_opus(b"after rejoin").unwrap();
    assert_eq!(
        b.decrypt_opus(11, &new_frame, now).unwrap(),
        b"after rejoin"
    );
}

#[test]
fn failed_media_preparation_and_unknown_user_controls_are_atomic() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    let future = now + Duration::from_secs(5);
    a.prepare_media(1, now, Duration::from_secs(10)).unwrap();
    b.prepare_media(1, now, Duration::from_secs(10)).unwrap();
    a.execute_media(1).unwrap();
    b.execute_media(1).unwrap();
    let frame = b.encrypt_opus(b"advance one receiver clock").unwrap();
    a.decrypt_opus(22, &frame, future).unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    assert_eq!(
        a.prepare_media(2, now + Duration::from_secs(1), Duration::MAX),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(
        a.prepare_media(2, now + Duration::from_secs(1), Duration::from_secs(10)),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(a.execute_media(2), Err(SessionError::Transition));
    // Dedicated probe for a not-yet-activated epoch. The Session sender is never
    // executed in that epoch in this test, so no key/nonce domain is reused.
    let probe = rsdave::Sender::new();
    probe.prepare(a.media_secret(11).unwrap()).unwrap();
    probe.execute().unwrap();
    let encrypted = probe
        .encrypt_opus(b"not ready before successful prepare")
        .unwrap();
    assert!(
        a.decrypt_opus(11, &encrypted, now + Duration::from_secs(2))
            .is_err()
    );
    a.prepare_media(2, future, Duration::from_secs(10)).unwrap();
    assert_eq!(
        a.decrypt_opus(11, &encrypted, future).unwrap(),
        b"not ready before successful prepare"
    );
    assert_eq!(
        a.transition_receiver_passthrough(99, true, future, Duration::MAX),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(
        a.decrypt_opus(99, b"plain", future),
        Err(SessionError::UnknownUser)
    );
}

#[test]
fn shared_sender_pending_key_cannot_override_session_preparation() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.media_sender().prepare([9; 16]).unwrap();
    a.execute_media(1).unwrap();
    let frame = a.encrypt_opus(b"sender override").unwrap();
    let mut expected = rsdave::Receiver::new();
    expected
        .install(a.media_secret(11).unwrap(), now, grace)
        .unwrap();
    assert_eq!(
        expected.decrypt_opus(&frame, now).unwrap(),
        b"sender override"
    );
    let mut override_receiver = rsdave::Receiver::new();
    override_receiver.install([9; 16], now, grace).unwrap();
    assert!(override_receiver.decrypt_opus(&frame, now).is_err());
}

#[test]
fn public_sender_execute_does_not_consume_session_pending_key() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    let sender = a.media_sender();
    sender.prepare([9; 16]).unwrap();
    sender.execute().unwrap();
    a.execute_media(1).unwrap();
    let frame = a.encrypt_opus(b"session key").unwrap();
    let mut expected = rsdave::Receiver::new();
    expected
        .install(a.media_secret(11).unwrap(), now, grace)
        .unwrap();
    assert_eq!(expected.decrypt_opus(&frame, now).unwrap(), b"session key");
}

#[test]
fn duplicate_execution_checks_sender_after_external_key_change() {
    let (_, mut session, _, _) = joined();
    session
        .prepare_media_now(1, Duration::from_secs(10))
        .unwrap();
    session.execute_media(1).unwrap();
    let sender = session.media_sender();
    sender.set_key_ratchet(None).unwrap();
    assert_eq!(
        session.execute_media(1),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(
        sender.encrypt_opus(b"blocked"),
        Err(rsdave::Error::TransitionBusy)
    );
}

#[test]
fn external_active_key_change_is_detected_on_same_epoch_execution() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    a.prepare_media(2, now, grace).unwrap();
    a.media_sender()
        .set_key_ratchet(Some(rsdave::MediaKeyRatchet::new([9; 16])))
        .unwrap();
    assert_eq!(
        a.execute_media(2),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(
        a.encrypt_opus(b"blocked"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
}

#[test]
fn session_execution_rejects_a_retired_used_domain_and_pauses_sending() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    let sender = a.media_sender();
    sender
        .set_key_ratchet(Some(a.key_ratchet(11).unwrap()))
        .unwrap();
    sender.encrypt_opus(b"old domain").unwrap();
    sender
        .set_key_ratchet(Some(rsdave::MediaKeyRatchet::new([9; 16])))
        .unwrap();
    assert_eq!(
        a.execute_media(1),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(
        a.encrypt_opus(b"blocked"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
}

#[test]
fn shared_sender_reset_invalidates_session_pending_key() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    a.prepare_media(1, now, Duration::from_secs(10)).unwrap();
    a.media_sender().reset().unwrap();
    assert_eq!(
        a.execute_media(1),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert!(a.encrypt_opus(b"blocked").is_err());
    a.prepare_media(1, now, Duration::from_secs(10)).unwrap();
    a.execute_media(1).unwrap();
    assert!(a.encrypt_opus(b"restaged").is_ok());
}

#[test]
fn repeated_transition_id_tracks_latest_epoch() {
    let (authority, mut a, _, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    a.prepare_media(7, now, grace).unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    a.prepare_media(7, now, grace).unwrap();
    a.execute_media(7).unwrap();
    let frame = a.encrypt_opus(b"latest").unwrap();
    let mut receiver = rsdave::Receiver::new();
    receiver
        .install(a.media_secret(11).unwrap(), now, grace)
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&frame, now).unwrap(), b"latest");
}

#[test]
fn another_transition_can_complete_while_execute_is_deferred() {
    let (authority, mut a, _, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    let receiver = a.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    assert_eq!(
        a.prepare_media(2, now, grace),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    assert_eq!(
        a.execute_media(2),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    drop(guard);
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    a.prepare_media(3, now, grace).unwrap();
    assert_eq!(
        a.encrypt_opus(b"blocked"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    a.execute_media(3).unwrap();
    let frame = a.encrypt_opus(b"current").unwrap();
    let mut receiver = rsdave::Receiver::new();
    receiver
        .install(a.media_secret(11).unwrap(), now, grace)
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&frame, now).unwrap(), b"current");
    assert_eq!(a.execute_media(2), Err(SessionError::Transition));
}

#[test]
fn multiple_deferred_executes_complete_with_current_key() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    let receiver = a.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    for id in [2, 3] {
        assert_eq!(
            a.prepare_media(id, now, grace),
            Err(SessionError::Media(rsdave::Error::TransitionBusy))
        );
        assert_eq!(
            a.execute_media(id),
            Err(SessionError::Media(rsdave::Error::TransitionBusy))
        );
    }
    drop(guard);
    a.prepare_media(2, now, grace).unwrap();
    assert!(a.encrypt_opus(b"resumed").is_ok());
    assert_eq!(a.execute_media(3), Err(SessionError::Transition));
}

#[test]
fn old_preparation_executes_current_epoch_after_commit() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    for s in [&mut a, &mut b] {
        s.prepare_media(1, now, grace).unwrap();
        s.execute_media(1).unwrap();
    }
    a.prepare_media(2, now, grace).unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    a.execute_media(2).unwrap();
    let frame = a.encrypt_opus(b"current epoch").unwrap();
    let mut current = rsdave::Receiver::new();
    current
        .install(a.media_secret(11).unwrap(), now, grace)
        .unwrap();
    assert_eq!(current.decrypt_opus(&frame, now).unwrap(), b"current epoch");
    assert!(b.decrypt_opus(11, &frame, now).is_err());
}

#[test]
fn cross_epoch_overlapping_ids_keep_current_key_and_nonce_sequence() {
    let (authority, mut a, _, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    a.prepare_media(2, now, grace).unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    a.prepare_media(3, now, grace).unwrap();
    a.execute_media(3).unwrap();
    let first = a.encrypt_opus(b"first").unwrap();
    a.execute_media(2).unwrap();
    let second = a.encrypt_opus(b"second").unwrap();
    let mut receiver = rsdave::Receiver::new();
    receiver
        .install(a.media_secret(11).unwrap(), Instant::now(), grace)
        .unwrap();
    assert_eq!(receiver.decrypt_opus_now(&first).unwrap(), b"first");
    assert_eq!(receiver.decrypt_opus_now(&second).unwrap(), b"second");
    assert!(receiver.decrypt_opus_now(&first).is_err());
}

#[test]
fn cross_epoch_execute_waits_for_current_receivers_without_sending_old_keys() {
    let (authority, mut a, _, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    a.prepare_media(2, now, grace).unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    let receiver = a.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    assert_eq!(
        a.execute_media(2),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    assert_eq!(
        a.encrypt_opus(b"blocked"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    drop(guard);
    a.prepare_media_now(2, grace).unwrap();
    let frame = a.encrypt_opus(b"current").unwrap();
    let mut current = rsdave::Receiver::new();
    current
        .install(a.media_secret(11).unwrap(), Instant::now(), grace)
        .unwrap();
    assert_eq!(current.decrypt_opus_now(&frame).unwrap(), b"current");
}

#[test]
fn epoch_change_during_deferred_execution_retry_resumes_current_epoch() {
    let (authority, mut a, _, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    let receiver = a.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    assert_eq!(
        a.prepare_media(2, now, grace),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    drop(guard);
    assert_eq!(
        a.execute_media(2),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    assert_eq!(
        a.encrypt_opus(b"blocked"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    a.prepare_media(2, now, grace).unwrap();
    let frame = a.encrypt_opus(b"resumed").unwrap();
    let mut receiver = rsdave::Receiver::new();
    receiver
        .install(a.media_secret(11).unwrap(), now, grace)
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&frame, now).unwrap(), b"resumed");
}

#[test]
fn repeated_preparation_validates_receiver_locks_and_deadlines() {
    let (_, mut session, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    session.prepare_media(1, now, grace).unwrap();
    let receiver = session.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    assert_eq!(
        session.prepare_media(1, now, grace),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    drop(guard);
    assert_eq!(
        session.prepare_media(1, now, Duration::MAX),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    receiver
        .lock()
        .unwrap()
        .transition_passthrough(true, now + Duration::from_secs(1), Duration::ZERO)
        .unwrap();
    assert_eq!(
        session.prepare_media(1, now, grace),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    session
        .prepare_media(1, now + Duration::from_secs(1), grace)
        .unwrap();
    session.execute_media(1).unwrap();
}

#[test]
fn overlapping_preparations_execute_in_either_order_without_reusing_nonces() {
    for order in [[2, 3], [3, 2]] {
        let (_, mut a, mut b, _) = joined();
        let now = Instant::now();
        let grace = Duration::from_secs(10);
        a.prepare_media(1, now, grace).unwrap();
        b.prepare_media(1, now, grace).unwrap();
        a.execute_media(1).unwrap();
        a.prepare_media(2, now, grace).unwrap();
        a.prepare_media(3, now, grace).unwrap();
        for id in order {
            a.execute_media(id).unwrap();
            let frame = a.encrypt_opus(b"overlap").unwrap();
            assert_eq!(b.decrypt_opus(11, &frame, now).unwrap(), b"overlap");
        }
    }
}

#[test]
fn superseded_busy_transition_does_not_pause_active_sender() {
    let (_, mut a, _, _) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(1, now, grace).unwrap();
    a.execute_media(1).unwrap();
    let receiver = a.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    assert_eq!(
        a.prepare_media(2, now, grace),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    drop(guard);
    a.prepare_media(3, now, grace).unwrap();
    a.execute_media(3).unwrap();
    assert_eq!(a.execute_media(2), Err(SessionError::Transition));
    assert!(a.encrypt_opus(b"still sending").is_ok());
}

#[test]
fn concurrent_receiver_activity_cannot_partially_prepare_media() {
    use std::{sync::mpsc, thread};

    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, grace).unwrap();
        session.execute_media(1).unwrap();
    }
    let old = a.encrypt_opus(b"old epoch").unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    let probe = rsdave::Sender::new();
    probe.prepare(a.media_secret(11).unwrap()).unwrap();
    probe.execute().unwrap();
    probe.encrypt_opus(b"discarded").unwrap();
    let new = probe.encrypt_opus(b"new epoch").unwrap();

    let second = a.receiver(22).unwrap();
    let mut busy = second.lock().unwrap();
    let (finished, result_rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let result = a.prepare_media(2, now + Duration::from_secs(1), grace);
        finished.send((a, result)).unwrap();
    });
    let completed = result_rx.recv_timeout(Duration::from_secs(5));
    let future = now + Duration::from_secs(5);
    busy.transition_passthrough(true, future, Duration::ZERO)
        .unwrap();
    drop(busy);
    let (mut a, result) = completed.expect("preparation blocked on an active receiver");
    worker.join().unwrap();
    assert_eq!(
        result,
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    assert!(a.receiver(33).is_none());
    assert_eq!(
        a.execute_media(2),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    assert_eq!(
        a.encrypt_opus(b"must not send"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    assert_eq!(a.execute_media(3), Err(SessionError::Transition));
    assert_eq!(
        a.prepare_media(2, future, Duration::MAX),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert_eq!(
        a.encrypt_opus(b"still paused"),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    assert!(a.decrypt_opus(11, &new, future).is_err());
    assert_eq!(
        a.decrypt_opus(11, &old, future + grace + Duration::from_secs(1))
            .unwrap(),
        b"old epoch"
    );
    let retry = future + grace + Duration::from_secs(1);
    a.prepare_media(2, retry, grace).unwrap();
    assert_eq!(a.decrypt_opus(11, &new, retry).unwrap(), b"new epoch");
    assert_eq!(
        a.decrypt_opus(
            11,
            &a.encrypt_opus(b"activated after retry").unwrap(),
            retry
        )
        .unwrap(),
        b"activated after retry"
    );
    a.execute_media(2).unwrap();
}

#[test]
fn live_clock_retry_starts_grace_after_contention() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, grace).unwrap();
        session.execute_media(1).unwrap();
    }
    let at_deadline = a.encrypt_opus(b"at deadline").unwrap();
    let after_deadline = a.encrypt_opus(b"after deadline").unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let candidate = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&candidate.commit, &known).unwrap();
    let receiver = a.receiver(22).unwrap();
    let guard = receiver.lock().unwrap();
    assert_eq!(
        a.prepare_media_now(2, grace),
        Err(SessionError::Media(rsdave::Error::TransitionBusy))
    );
    std::thread::sleep(Duration::from_millis(20));
    drop(guard);
    let before = Instant::now();
    a.prepare_media_now(2, grace).unwrap();
    let after = Instant::now();
    assert_eq!(
        a.decrypt_opus(11, &at_deadline, before + grace).unwrap(),
        b"at deadline"
    );
    assert!(
        a.decrypt_opus(11, &after_deadline, after + grace + Duration::from_nanos(1))
            .is_err()
    );
}

#[test]
fn fingerprints_are_symmetric_versioned_and_require_verified_roster() {
    let (_, a, b, _) = joined();
    assert_eq!(a.roster().unwrap(), b.roster().unwrap());
    assert_eq!(
        a.roster().unwrap().get(&11).unwrap(),
        a.signing_public_key()
    );
    let fingerprint = a.pairwise_fingerprint(1, 22).unwrap();
    assert_eq!(fingerprint, b.pairwise_fingerprint(1, 11).unwrap());
    assert_ne!(fingerprint, a.pairwise_fingerprint(2, 22).unwrap());
    assert_eq!(
        a.pairwise_fingerprint(1, 99),
        Err(SessionError::UnknownUser)
    );
}

#[test]
fn duplicate_media_controls_preserve_nonces_replay_and_passthrough_reset() {
    let (_, mut a, mut b, _) = joined();
    let now = Instant::now();
    for (index, transition) in [7, 7, 8].into_iter().enumerate() {
        a.prepare_media(transition, now, Duration::from_secs(10))
            .unwrap();
        b.prepare_media(transition, now, Duration::from_secs(10))
            .unwrap();
        a.execute_media(transition).unwrap();
        a.execute_media(transition).unwrap();
        let encrypted = a.encrypt_opus(b"same epoch").unwrap();
        assert_eq!(usize::from(encrypted[encrypted.len() - 4]), index + 1);
        assert_eq!(b.decrypt_opus(11, &encrypted, now).unwrap(), b"same epoch");
        assert!(b.decrypt_opus(11, &encrypted, now).is_err());
    }
    a.set_sender_passthrough(true).unwrap();
    b.transition_receiver_passthrough(11, true, now, Duration::ZERO)
        .unwrap();
    assert_eq!(
        b.decrypt_opus(11, &a.encrypt_opus(b"disabled").unwrap(), now)
            .unwrap(),
        b"disabled"
    );
    a.set_sender_passthrough(false).unwrap();
    let encrypted = a.encrypt_opus(b"back to keys").unwrap();
    assert_eq!(encrypted[encrypted.len() - 4], 4);
    assert_eq!(
        b.decrypt_opus(11, &encrypted, now).unwrap(),
        b"back to keys"
    );
    b.restart().unwrap();
    assert!(b.decrypt_opus(11, b"disabled", now).is_err());
}

#[test]
fn av1_uses_session_epoch_transitions_and_reset() {
    let (auth, mut a, mut b, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(1);
    let source = [0x32, 2, 0x55, 0xaa];
    let normalized = [0x30, 0x55, 0xaa];
    assert!(a.encrypt_video(rsdave::Codec::Av1, &source).is_err());
    assert!(b.decrypt_video(11, &[], now).is_err());
    a.prepare_media(7, now, grace).unwrap();
    b.prepare_media(7, now, grace).unwrap();
    a.execute_media(7).unwrap();
    let first = a.encrypt_video(rsdave::Codec::Av1, &source).unwrap();
    assert_eq!(b.decrypt_video(11, &first, now).unwrap(), normalized);
    let mut c = make(&auth, 33);
    let proposal = auth.add(1, &c.key_package().unwrap());
    b.process_proposals(&proposal, &known).unwrap();
    let bundle = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&bundle.commit, &known).unwrap();
    b.process_commit(&bundle.commit, &known).unwrap();
    a.prepare_media(8, now, grace).unwrap();
    b.prepare_media(8, now, grace).unwrap();
    let old = a.encrypt_video(rsdave::Codec::Av1, &source).unwrap();
    assert_eq!(b.decrypt_video(11, &old, now).unwrap(), normalized);
    a.execute_media(8).unwrap();
    let current = a.encrypt_video(rsdave::Codec::Av1, &source).unwrap();
    assert_eq!(b.decrypt_video(11, &current, now).unwrap(), normalized);
    assert!(b.decrypt_video(11, &old, now).is_err());
    b.restart().unwrap();
    assert_eq!(
        b.decrypt_video(11, &current, now),
        Err(SessionError::UnknownUser)
    );
}

#[test]
fn own_commit_requires_complete_stored_prefix() {
    let (auth, mut a, mut b, known) = joined();
    let mut c = make(&auth, 33);
    let proposal = auth.add(1, &c.key_package().unwrap());
    let commit = a
        .process_proposals(&proposal, &known)
        .unwrap()
        .unwrap()
        .commit;
    b.process_proposals(&proposal, &known).unwrap();
    let before = a.epoch_authenticator().unwrap();
    let mut altered = commit.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert!(a.process_commit(&altered, &known).is_err());
    assert!(
        a.process_commit(&commit[..commit.len() - 1], &known)
            .is_err()
    );
    assert_eq!(a.epoch_authenticator().unwrap(), before);
    let mut suffixed = commit.clone();
    suffixed.push(0xff);
    a.process_commit(&suffixed, &known).unwrap();
    b.process_commit(&commit, &known).unwrap();
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        b.epoch_authenticator().unwrap()
    );
}

#[test]
fn mls_join_winning_commit_removal_and_media_transitions() {
    let (auth, mut a, mut b, known) = joined();
    assert_eq!(a.media_secret(11).unwrap(), b.media_secret(11).unwrap());
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(7, now, grace).unwrap();
    b.prepare_media(7, now, grace).unwrap();
    assert!(a.encrypt_opus(b"wait").is_err());
    assert_eq!(a.execute_media(8), Err(SessionError::Transition));
    a.execute_media(7).unwrap();
    b.execute_media(7).unwrap();
    let old = a.encrypt_opus(b"old epoch").unwrap();
    assert_eq!(b.decrypt_opus(11, &old, now).unwrap(), b"old epoch");
    let mut c = make(&auth, 33);
    let proposal = auth.add(1, &c.key_package().unwrap());
    let losing = a.process_proposals(&proposal, &known).unwrap().unwrap();
    let winner = b.process_proposals(&proposal, &known).unwrap().unwrap();
    assert_ne!(losing.commit, winner.commit);
    a.process_commit(&winner.commit, &known).unwrap();
    b.process_commit(&winner.commit, &known).unwrap();
    c.process_welcome(winner.welcome.as_ref().unwrap(), &known)
        .unwrap();
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        b.epoch_authenticator().unwrap()
    );
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        c.epoch_authenticator().unwrap()
    );
    let current = a.encrypt_opus(b"sender has not switched").unwrap();
    assert_eq!(
        b.decrypt_opus(11, &current, now).unwrap(),
        b"sender has not switched"
    );
    a.prepare_media(9, now, grace).unwrap();
    b.prepare_media(9, now, grace).unwrap();
    a.execute_media(9).unwrap();
    b.execute_media(9).unwrap();
    assert_eq!(
        b.decrypt_opus(11, &a.encrypt_opus(b"new epoch").unwrap(), now)
            .unwrap(),
        b"new epoch"
    );
    let removed_delayed = b.encrypt_opus(b"removed delayed").unwrap();
    let removed_expired = b.encrypt_opus(b"removed expired").unwrap();
    let remove = auth.remove(2, 1);
    let removal = a.process_proposals(&remove, &known).unwrap().unwrap();
    assert!(b.process_proposals(&remove, &known).is_err());
    c.process_proposals(&remove, &known).unwrap();
    a.process_commit(&removal.commit, &known).unwrap();
    let before = b.epoch_authenticator().unwrap();
    assert!(b.process_commit(&removal.commit, &known).is_err());
    assert_eq!(b.epoch_authenticator().unwrap(), before);
    c.process_commit(&removal.commit, &known).unwrap();
    assert_eq!(
        a.epoch_authenticator().unwrap(),
        c.epoch_authenticator().unwrap()
    );
    assert!(b.encrypt_opus(b"removal rejected").is_ok());
    b.restart().unwrap();
    assert!(b.encrypt_opus(b"reset removed participant").is_err());
    assert!(a.media_secret(22).is_ok());
    a.prepare_media(10, now, grace).unwrap();
    assert_eq!(
        a.decrypt_opus(22, &removed_delayed, now + grace).unwrap(),
        b"removed delayed"
    );
    assert!(
        a.decrypt_opus(22, &removed_expired, now + grace + Duration::from_nanos(1))
            .is_err()
    );
    a.restart().unwrap();
    assert!(a.encrypt_opus(b"reset").is_err());
    assert!(a.epoch_authenticator().is_err());
    assert_eq!(
        a.process_commit(&removal.commit, &known).unwrap(),
        CommitOutcome::IgnoredDuringReset
    );
}

#[test]
fn proposal_revocation_and_input_policy() {
    let (auth, mut a, mut b, known) = joined();
    let mut c = make(&auth, 33);
    let proposal = auth.add(1, &c.key_package().unwrap());
    a.process_proposals(&proposal, &known).unwrap();
    b.process_proposals(&proposal, &known).unwrap();
    let references = a.proposal_references();
    assert_eq!(references, b.proposal_references());
    assert!(
        a.process_proposals(&revoke(&references), &known)
            .unwrap()
            .is_none()
    );
    assert!(
        b.process_proposals(&revoke(&references), &known)
            .unwrap()
            .is_none()
    );
    assert!(a.proposal_references().is_empty());
    assert!(a.process_proposals(&revoke(&references), &known).is_err());
    let unknown = auth.add(1, &c.key_package().unwrap());
    assert!(
        a.process_proposals(&unknown, &BTreeSet::from([11, 22]))
            .is_err()
    );
    assert!(a.process_proposals(&[2, 0], &known).is_err());
    assert!(a.process_proposals(&[0, 0, 99], &known).is_ok());
    assert!(a.process_commit(&[1, 2, 3], &known).is_err());
    let fake = Authority::new(auth.group);
    let forged = fake.add(1, &c.key_package().unwrap());
    assert!(a.process_proposals(&forged, &known).is_err());
}

#[test]
fn welcome_rejects_group_external_and_unknown_users() {
    for mode in 0..3 {
        let auth = Authority::new(7);
        let mut a = make(&auth, 11);
        let mut b = if mode == 0 {
            Session::new(8, 22).unwrap()
        } else {
            Session::new(7, 22).unwrap()
        };
        let external = if mode == 1 {
            Authority::new(7).package()
        } else {
            auth.package()
        };
        b.set_external_sender(&external).unwrap();
        let known = BTreeSet::from([11, 22]);
        let bundle = a
            .process_proposals(&auth.add(0, &b.key_package().unwrap()), &known)
            .unwrap()
            .unwrap();
        let allowed = if mode == 2 {
            BTreeSet::from([22])
        } else {
            known
        };
        assert!(
            b.process_welcome(bundle.welcome.as_ref().unwrap(), &allowed)
                .is_err()
        );
        assert!(b.epoch_authenticator().is_err());
        assert!(b.media_secret(11).is_err());
        if mode == 2 {
            b.process_welcome(bundle.welcome.as_ref().unwrap(), &BTreeSet::from([11, 22]))
                .unwrap();
            assert!(b.epoch_authenticator().is_ok());
        }
    }
}

struct RawCreator {
    group: mls::TestGroup,
}
impl RawCreator {
    fn new(authority: &Authority, count: usize) -> Self {
        Self::with_parameters(authority, count, false, false)
    }
    fn with_parameters(
        authority: &Authority,
        count: usize,
        extra_group: bool,
        extra_leaf: bool,
    ) -> Self {
        Self {
            group: mls::RawCreator::new(
                &authority.package(),
                authority.group,
                count,
                extra_group,
                extra_leaf,
            )
            .group,
        }
    }
    fn add(&mut self, packages: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let mut raw = mls::RawCreator {
            group: self.group.clone(),
        };
        let out = raw.add(packages);
        self.group = raw.group;
        out
    }
}

#[test]
fn welcome_accepts_native_supported_group_and_leaf_extensions() {
    for (extra_group, extra_leaf) in [(true, false), (false, true)] {
        let authority = Authority::new(7);
        let mut creator = RawCreator::with_parameters(&authority, 1, extra_group, extra_leaf);
        let mut joiner = make(&authority, 22);
        let package = joiner.key_package().unwrap();
        let known = BTreeSet::from([11, 22]);
        let (_, welcome) = creator.add(std::slice::from_ref(&package));
        joiner.process_welcome(&welcome, &known).unwrap();
        assert_eq!(
            joiner.epoch_authenticator().unwrap(),
            creator.group.epoch_authenticator().unwrap().as_bytes()
        );
    }
}

#[test]
fn unsupported_external_sender_credential_does_not_discard_candidate() {
    let authority = Authority::new(7);
    let mut creator = make(&authority, 11);
    let mut joiner = make(&authority, 22);
    let known = BTreeSet::from([11, 22]);
    let candidate = creator
        .process_proposals(&authority.add(0, &joiner.key_package().unwrap()), &known)
        .unwrap()
        .unwrap();
    let references = creator.proposal_references();
    let non_basic = mls::non_basic_external(&authority.package());
    assert_eq!(
        creator.set_external_sender(&non_basic),
        Err(SessionError::Policy)
    );
    assert_eq!(creator.proposal_references(), references);
    creator.process_commit(&candidate.commit, &known).unwrap();
    joiner
        .process_welcome(&candidate.welcome.unwrap(), &known)
        .unwrap();
}

#[test]
fn commit_update_path_leaf_extensions_follow_native_acceptance() {
    let authority = Authority::new(7);
    let known = BTreeSet::from([11, 22, 33]);
    let mut raw = RawCreator::new(&authority, 1);
    let mut member = make(&authority, 22);
    let (_, welcome) = raw.add(&[member.key_package().unwrap()]);
    member.process_welcome(&welcome, &known).unwrap();
    let mut newcomer = make(&authority, 33);
    let proposal = authority.add(1, &newcomer.key_package().unwrap());
    member
        .process_proposals(&proposal, &known)
        .unwrap()
        .unwrap();
    let mut fixture = mls::RawCreator {
        group: raw.group.clone(),
    };
    fixture.queue(&proposal);
    let (extended, welcome) = fixture.extended_commit();
    raw.group = fixture.group;
    member.process_commit(&extended, &known).unwrap();
    raw.group.apply_pending_commit().unwrap();
    assert_eq!(
        member.epoch_authenticator().unwrap(),
        raw.group.epoch_authenticator().unwrap().as_bytes()
    );
    newcomer.process_welcome(&welcome, &known).unwrap();
}

#[test]
fn welcome_requires_one_external_sender_and_unique_identities() {
    for count in [0, 2] {
        let authority = Authority::new(7);
        let mut creator = RawCreator::new(&authority, count);
        let mut joiner = make(&authority, 22);
        let (_, welcome) = creator.add(&[joiner.key_package().unwrap()]);
        assert_eq!(
            joiner.process_welcome(&welcome, &BTreeSet::from([11, 22])),
            Err(SessionError::ExternalSender)
        );
    }
    let authority = Authority::new(7);
    let mut creator = RawCreator::new(&authority, 1);
    let mut duplicate = make(&authority, 11);
    let mut joiner = make(&authority, 22);
    let (_, welcome) = creator.add(&[
        duplicate.key_package().unwrap(),
        joiner.key_package().unwrap(),
    ]);
    assert_eq!(
        joiner.process_welcome(&welcome, &BTreeSet::from([11, 22])),
        Err(SessionError::DuplicateUser)
    );
    assert!(joiner.epoch_authenticator().is_err());
}

#[test]
fn member_proposals_inline_commits_and_unsupported_external_types_are_rejected() {
    let authority = Authority::new(7);
    let mut creator = RawCreator::new(&authority, 1);
    let mut joiner = make(&authority, 22);
    let known = BTreeSet::from([11, 22, 33]);
    let (_, welcome) = creator.add(&[joiner.key_package().unwrap()]);
    joiner.process_welcome(&welcome, &known).unwrap();
    let mut third = make(&authority, 33);
    let package = third.key_package().unwrap();
    let member_proposal = creator
        .group
        .propose_add(mls::key_package(&package), Vec::new())
        .unwrap();
    assert_eq!(
        joiner
            .process_proposals(&envelope(&[member_proposal.to_bytes().unwrap()]), &known)
            .unwrap_err(),
        SessionError::Policy
    );
    let unsupported = mls::proposal(&authority.signer, 7, 1, 7, &[0]);
    assert_eq!(
        joiner
            .process_proposals(&envelope(&[unsupported]), &known)
            .unwrap_err(),
        SessionError::Policy
    );
    creator.group.clear_proposal_cache();
    let (inline, _) = creator.add(&[package]);
    let before = joiner.epoch_authenticator().unwrap();
    joiner.process_proposals(&envelope(&[]), &known).unwrap();
    assert_eq!(
        joiner.process_commit(&inline, &known).unwrap_err(),
        SessionError::Policy
    );
    assert_eq!(joiner.epoch_authenticator().unwrap(), before);
}

#[test]
fn session_sender_clones_allocate_unique_nonces_and_all_concurrent_frames_decrypt() {
    let (_, mut a, mut b, _) = joined();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    let workers: Vec<_> = (0u8..8)
        .map(|worker| {
            let sender = a.media_sender();
            std::thread::spawn(move || {
                (0u8..64)
                    .map(|index| {
                        let plaintext = [worker, index];
                        let mut frame = Vec::new();
                        sender.encrypt_opus_into(&plaintext, &mut frame).unwrap();
                        let start = frame.len() - usize::from(frame[frame.len() - 3]) + 8;
                        let mut nonce = 0u32;
                        let mut complete = false;
                        for (shift, &byte) in frame[start..frame.len() - 3].iter().enumerate() {
                            assert!(shift < 5);
                            nonce |= u32::from(byte & 0x7f) << (7 * shift);
                            if byte & 0x80 == 0 {
                                complete = true;
                                break;
                            }
                        }
                        assert!(complete);
                        (nonce, frame, plaintext)
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut frames: Vec<_> = workers
        .into_iter()
        .flat_map(|worker| worker.join().unwrap())
        .collect();
    frames.sort_unstable_by_key(|(nonce, _, _)| *nonce);
    assert_eq!(frames.len(), 512);
    let mut plaintext = Vec::new();
    for (index, (nonce, frame, expected)) in frames.iter().enumerate() {
        assert_eq!(*nonce as usize, index + 1);
        b.decrypt_opus_into(11, frame, now, &mut plaintext).unwrap();
        assert_eq!(plaintext, *expected);
        assert_eq!(
            b.decrypt_opus(11, frame, now),
            Err(SessionError::Media(rsdave::Error::Replay))
        );
    }
    assert_eq!(
        a.media_sender()
            .stats(rsdave::MediaType::Audio)
            .unwrap()
            .encrypt_success_count,
        512
    );
}

#[test]
fn session_receiver_handles_share_decryption_and_replay_state_across_threads() {
    let (_, mut a, mut b, _) = joined();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    assert!(b.receiver(99).is_none());
    let receiver = b.receiver(11).unwrap();
    assert!(std::sync::Arc::ptr_eq(&receiver, &b.receiver(11).unwrap()));
    let mut frames = Vec::new();
    let workers: Vec<_> = (0u8..32)
        .map(|index| {
            let frame = a.encrypt_opus(&[index]).unwrap();
            frames.push(frame.clone());
            let receiver = receiver.clone();
            std::thread::spawn(move || {
                let mut plaintext = Vec::new();
                receiver
                    .lock()
                    .unwrap()
                    .decrypt_opus_into(&frame, now, &mut plaintext)
                    .unwrap();
                assert_eq!(plaintext, [index]);
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    for frame in frames {
        assert_eq!(
            b.decrypt_opus(11, &frame, now),
            Err(SessionError::Media(rsdave::Error::Replay))
        );
    }
    assert_eq!(
        receiver
            .lock()
            .unwrap()
            .stats(rsdave::MediaType::Audio)
            .decrypt_success_count,
        32
    );
}

#[test]
fn retired_session_receiver_handle_accepts_exact_deadline_and_rejects_afterward() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    let receiver = a.receiver(22).unwrap();
    let bundle = a
        .process_proposals(&authority.remove(1, 1), &known)
        .unwrap()
        .unwrap();
    a.process_commit(&bundle.commit, &known).unwrap();
    let retire_at = now + Duration::from_secs(1);
    a.prepare_media(2, retire_at, Duration::from_secs(10))
        .unwrap();
    let deadline = retire_at + Duration::from_secs(10);
    {
        let active = a.receiver(11).unwrap();
        let _held = active.lock().unwrap();
        assert_eq!(
            a.prepare_media(2, deadline + Duration::from_nanos(1), Duration::ZERO),
            Err(SessionError::Media(rsdave::Error::TransitionBusy))
        );
        assert!(a.receiver(22).is_some());
    }
    let before = b.encrypt_opus(b"before retirement cutoff").unwrap();
    let exact = b.encrypt_opus(b"at retirement cutoff").unwrap();
    let after = b.encrypt_opus(b"past retirement cutoff").unwrap();
    let after_for_worker = after.clone();
    let worker_receiver = receiver.clone();
    let worker = std::thread::spawn(move || {
        let mut receiver = worker_receiver.lock().unwrap();
        assert_eq!(
            receiver
                .decrypt_opus(&before, deadline - Duration::from_nanos(1))
                .unwrap(),
            b"before retirement cutoff"
        );
        assert_eq!(
            receiver.decrypt_opus(&exact, deadline).unwrap(),
            b"at retirement cutoff"
        );
        assert_eq!(
            receiver.decrypt_opus(&after_for_worker, deadline + Duration::from_nanos(1)),
            Err(rsdave::Error::MissingKey)
        );
    });
    worker.join().unwrap();
    assert_eq!(
        a.decrypt_opus(22, &after, deadline + Duration::from_nanos(1)),
        Err(SessionError::Media(rsdave::Error::MissingKey))
    );
    let mut held = receiver.lock().unwrap();
    a.prepare_media(2, deadline + Duration::from_nanos(1), Duration::ZERO)
        .unwrap();
    assert!(a.receiver(22).is_none());
    assert_eq!(
        held.decrypt_opus(&after, deadline),
        Err(rsdave::Error::MissingKey)
    );
}

#[test]
fn reset_and_reinitialization_revoke_sender_before_notifying() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    for restart in [false, true] {
        let (_, _, mut peer, _) = joined();
        let sender = peer.media_sender();
        sender.set_passthrough(true).unwrap();
        let observed = Arc::new(AtomicBool::new(false));
        let called = observed.clone();
        let old = sender.clone();
        sender
            .set_protocol_version_changed_callback(Some(Arc::new(move || {
                called.store(true, Ordering::Release);
                assert_eq!(old.set_passthrough(true), Err(rsdave::Error::MissingKey));
                assert_eq!(old.prepare([5; 16]), Err(rsdave::Error::MissingKey));
            })))
            .unwrap();
        if restart {
            peer.restart().unwrap();
        } else {
            peer.reset().unwrap();
        }
        assert!(observed.load(Ordering::Acquire));
        assert!(peer.encrypt_opus(b"after teardown").is_err());
    }
}

#[test]
fn dropping_session_revokes_sender_and_locked_receiver() {
    let (_, mut a, mut b, _) = joined();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    let sender = b.media_sender();
    let receiver = b.receiver(11).unwrap();
    let mut held = receiver.lock().unwrap();
    let frame = a.encrypt_opus(b"old session").unwrap();
    assert!(sender.has_key_ratchet().unwrap());
    drop(b);
    assert!(!sender.has_key_ratchet().unwrap());
    assert_eq!(sender.set_passthrough(true), Err(rsdave::Error::MissingKey));
    assert_eq!(sender.prepare([7; 16]), Err(rsdave::Error::MissingKey));
    assert_eq!(
        sender.encrypt_opus(b"closed"),
        Err(rsdave::Error::MissingKey)
    );
    assert_eq!(
        held.decrypt_opus(&frame, now),
        Err(rsdave::Error::MissingKey)
    );
    held.reset();
    assert_eq!(
        held.transition_passthrough(true, now, Duration::ZERO),
        Err(rsdave::Error::MissingKey)
    );
}

#[test]
fn session_restart_revokes_held_receiver_keys_and_passthrough() {
    let (_, mut a, mut b, _) = joined();
    let now = Instant::now();
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, Duration::ZERO).unwrap();
        session.execute_media(1).unwrap();
    }
    let receiver = b.receiver(11).unwrap();
    let encrypted = a.encrypt_opus(b"unconsumed before reset").unwrap();
    b.transition_receiver_passthrough(11, true, now, Duration::ZERO)
        .unwrap();
    b.restart().unwrap();
    assert!(b.receiver(11).is_none());
    let worker = std::thread::spawn(move || {
        let mut receiver = receiver.lock().unwrap();
        assert_eq!(
            receiver.decrypt_opus(&encrypted, now),
            Err(rsdave::Error::MissingKey)
        );
        assert!(receiver.decrypt_opus(b"passthrough revoked", now).is_err());
    });
    worker.join().unwrap();
}

#[test]
fn busy_final_receiver_check_defers_switch_and_retries_once() {
    let (_, mut session, _, _) = joined();
    let now = Instant::now();
    session.prepare_media(1, now, Duration::ZERO).unwrap();
    let handle = session.receiver(22).unwrap();
    let guard = handle.lock().unwrap();
    let busy = Err(SessionError::Media(rsdave::Error::TransitionBusy));
    assert_eq!(session.execute_media(1), busy);
    assert_eq!(session.execute_media(99), Err(SessionError::Transition));
    assert!(session.encrypt_opus(b"paused").is_err());
    drop(guard);
    session.prepare_media(1, now, Duration::ZERO).unwrap();
    let first = session.encrypt_opus(b"resumed").unwrap();
    assert_eq!(first[first.len() - 4], 1);
    let _guard = handle.lock().unwrap();
    assert_eq!(session.execute_media(1), busy);
    let second = session.encrypt_opus(b"still sending").unwrap();
    assert_eq!(second[second.len() - 4], 2);
}

#[test]
fn repeated_preparation_rejects_a_replaced_receiver() {
    let (_, mut session, _, _) = joined();
    let now = Instant::now();
    session.prepare_media(1, now, Duration::ZERO).unwrap();
    let handle = session.receiver(22).unwrap();
    *handle.lock().unwrap() = rsdave::Receiver::new();
    for id in [1, 2] {
        assert_eq!(
            session.prepare_media(id, now, Duration::ZERO),
            Err(SessionError::Media(rsdave::Error::InvalidTransition))
        );
    }
    assert_eq!(
        session.execute_media(1),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
}

#[test]
fn same_epoch_transitions_preserve_replay_and_the_old_epoch_deadline() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    for session in [&mut a, &mut b] {
        session.prepare_media(1, now, grace).unwrap();
        session.execute_media(1).unwrap();
    }
    let old = b.encrypt_opus(b"before").unwrap();
    let expired = b.encrypt_opus(b"after").unwrap();
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let bundle = a.process_proposals(&proposal, &known).unwrap().unwrap();
    b.process_proposals(&proposal, &known).unwrap();
    for session in [&mut a, &mut b] {
        session.process_commit(&bundle.commit, &known).unwrap();
        session.prepare_media(2, now, grace).unwrap();
        session.execute_media(2).unwrap();
    }
    let current = b.encrypt_opus(b"current").unwrap();
    assert_eq!(a.decrypt_opus(22, &current, now).unwrap(), b"current");
    let deadline = now + grace;
    a.prepare_media(3, deadline, grace).unwrap();
    a.execute_media(3).unwrap();
    assert_eq!(a.decrypt_opus(22, &old, deadline).unwrap(), b"before");
    let later = deadline + Duration::from_nanos(1);
    a.prepare_media(4, later, grace).unwrap();
    a.execute_media(4).unwrap();
    assert!(a.decrypt_opus(22, &expired, later).is_err());
    assert_eq!(
        a.decrypt_opus(22, &current, later),
        Err(SessionError::Media(rsdave::Error::Replay))
    );
}

#[test]
fn shared_receiver_reset_invalidates_preparation_until_fresh_epoch() {
    let (authority, mut a, mut b, known) = joined();
    let now = Instant::now();
    let grace = Duration::from_secs(10);
    a.prepare_media(7, now, grace).unwrap();
    b.prepare_media(7, now, grace).unwrap();
    b.execute_media(7).unwrap();
    let frame = b.encrypt_opus(b"received").unwrap();
    assert_eq!(a.decrypt_opus(22, &frame, now).unwrap(), b"received");
    a.receiver(22).unwrap().lock().unwrap().reset();
    for id in [7, 8] {
        assert_eq!(
            a.prepare_media(id, now, grace),
            Err(SessionError::Media(rsdave::Error::InvalidTransition))
        );
    }
    assert_eq!(
        a.execute_media(7),
        Err(SessionError::Media(rsdave::Error::InvalidTransition))
    );
    assert!(a.decrypt_opus(22, &frame, now).is_err());
    let mut c = make(&authority, 33);
    let proposal = authority.add(1, &c.key_package().unwrap());
    let bundle = a.process_proposals(&proposal, &known).unwrap().unwrap();
    a.process_commit(&bundle.commit, &known).unwrap();
    a.prepare_media(8, now, grace).unwrap();
    a.execute_media(8).unwrap();
    assert!(a.encrypt_opus(b"fresh").is_ok());
    assert!(a.decrypt_opus(22, &frame, now).is_err());
}
