use rsdave::{Codec, Error, Receiver, Sender};
use std::time::{Duration, Instant};

#[test]
fn trailer_ranges_never_pass_as_plaintext_or_consume_a_nonce() {
    use rsdave::MediaType;
    let frame = [vec![0; 16], vec![1, 8, 1, 14, 0xfa, 0xfa]].concat();
    for video in [false, true] {
        for mode in 0..4 {
            let start = Instant::now();
            let mut receiver = Receiver::new();
            receiver.install([1; 16], start, Duration::ZERO).unwrap();
            if mode != 0 {
                receiver
                    .transition_passthrough(true, start, Duration::ZERO)
                    .unwrap();
            }
            if mode >= 2 {
                receiver
                    .transition_passthrough(false, start, Duration::from_secs(5))
                    .unwrap();
            }
            let now = start + Duration::from_secs(if mode == 3 { 5 } else { 1 });
            let malformed = if video {
                receiver.decrypt_video(&frame, now)
            } else {
                receiver.decrypt_opus(&frame, now)
            };
            assert_eq!(malformed, Err(Error::InvalidFrame));
            let stats = receiver.stats(if video {
                MediaType::Video
            } else {
                MediaType::Audio
            });
            assert_eq!(stats.passthrough_count, 0);
            assert_eq!(stats.decrypt_failure_count, 1);
            assert_eq!(stats.decrypt_attempts, 0);
            let plain = if video {
                receiver.decrypt_video(b"plaintext control", now)
            } else {
                receiver.decrypt_opus(b"plaintext control", now)
            };
            assert_eq!(plain.is_ok(), mode == 1 || mode == 2);
            let sender = Sender::new();
            sender.prepare([1; 16]).unwrap();
            sender.execute().unwrap();
            let encrypted = sender.encrypt_opus(b"nonce remains unconsumed").unwrap();
            assert_eq!(
                receiver.decrypt_opus(&encrypted, now).unwrap(),
                b"nonce remains unconsumed"
            );
            assert_eq!(receiver.decrypt_opus(&encrypted, now), Err(Error::Replay));
        }
    }
}

#[test]
fn rejected_deadlines_do_not_commit_receiver_time_or_key_state() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    assert_eq!(
        receiver.install([1; 16], now + Duration::from_secs(1), Duration::MAX),
        Err(Error::InvalidTransition)
    );
    receiver.install([2; 16], now, Duration::ZERO).unwrap();
    assert_eq!(
        receiver.retire(now + Duration::from_secs(1), Duration::MAX),
        Err(Error::InvalidTransition)
    );
    let sender = Sender::new();
    sender.prepare([2; 16]).unwrap();
    sender.execute().unwrap();
    assert_eq!(
        receiver
            .decrypt_opus(
                &sender
                    .encrypt_opus(b"valid after rejected control")
                    .unwrap(),
                now
            )
            .unwrap(),
        b"valid after rejected control"
    );
    // Locate the platform's largest representable whole-second clock advance.
    let (mut low, mut high) = (0u64, u64::MAX);
    while low < high {
        let mid = low + (high - low) / 2 + 1;
        if now.checked_add(Duration::from_secs(mid)).is_some() {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let maximum = now.checked_add(Duration::from_secs(low)).unwrap();
    assert!(maximum.checked_add(Duration::from_secs(10)).is_none());
    assert_eq!(
        receiver.decrypt_opus(b"malformed", maximum),
        Err(Error::InvalidTransition)
    );
    assert_eq!(
        receiver
            .decrypt_opus(&sender.encrypt_opus(b"clock unchanged").unwrap(), now)
            .unwrap(),
        b"clock unchanged"
    );
}

#[test]
fn explicit_sender_mode_is_shared_and_preserves_nonce_state() {
    let sender = Sender::new();
    let clone = sender.clone();
    assert_eq!(sender.encrypt_opus(b"plain"), Err(Error::MissingKey));
    clone.set_passthrough(true).unwrap();
    assert!(sender.is_passthrough().unwrap());
    assert_eq!(
        sender.encrypt_video(Codec::Av1, b"plain").unwrap(),
        b"plain"
    );
    let large = vec![0; (1 << 20) + 1];
    assert_eq!(sender.encrypt_opus(&large).unwrap(), large);
    sender.prepare([1; 16]).unwrap();
    sender.execute().unwrap();
    assert_eq!(sender.encrypt_opus(b"still plain").unwrap(), b"still plain");
    clone.set_passthrough(false).unwrap();
    let encrypted = sender.encrypt_opus(b"encrypted").unwrap();
    assert_eq!(encrypted[encrypted.len() - 4], 1);
    sender.set_passthrough(true).unwrap();
    sender.encrypt_opus(b"no nonce consumed").unwrap();
    sender.set_passthrough(false).unwrap();
    let encrypted = sender.encrypt_opus(b"encrypted again").unwrap();
    assert_eq!(encrypted[encrypted.len() - 4], 2);
    sender.set_passthrough(true).unwrap();
    sender.reset().unwrap();
    assert!(!clone.is_passthrough().unwrap());
    assert_eq!(sender.encrypt_opus(b"after reset"), Err(Error::MissingKey));
}

#[test]
fn receive_grace_only_shortens_and_is_exclusive() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    assert!(receiver.decrypt_video(b"plain", now).is_err());
    receiver
        .transition_passthrough(false, now, Duration::from_secs(10))
        .unwrap();
    assert!(receiver.decrypt_video(b"plain", now).is_err());
    receiver
        .transition_passthrough(true, now, Duration::ZERO)
        .unwrap();
    receiver
        .transition_passthrough(false, now, Duration::from_secs(5))
        .unwrap();
    receiver
        .transition_passthrough(false, now + Duration::from_secs(1), Duration::from_secs(10))
        .unwrap();
    assert_eq!(
        receiver
            .decrypt_video(b"plain", now + Duration::from_secs(4))
            .unwrap(),
        b"plain"
    );
    assert!(
        receiver
            .decrypt_video(b"plain", now + Duration::from_secs(5))
            .is_err()
    );
    receiver
        .transition_passthrough(true, now + Duration::from_secs(5), Duration::ZERO)
        .unwrap();
    receiver
        .transition_passthrough(false, now + Duration::from_secs(5), Duration::ZERO)
        .unwrap();
    assert!(
        receiver
            .decrypt_video(b"plain", now + Duration::from_secs(5))
            .is_err()
    );
    receiver
        .transition_passthrough(true, now + Duration::from_secs(5), Duration::ZERO)
        .unwrap();
    receiver.reset();
    assert!(receiver.decrypt_opus(b"plain", now).is_err());
}

#[test]
fn enabled_receiver_still_authenticates_encrypted_frames_and_replay() {
    let now = Instant::now();
    let sender = Sender::new();
    sender.prepare([1; 16]).unwrap();
    sender.execute().unwrap();
    let encrypted = sender.encrypt_opus(b"authenticated").unwrap();
    let mut receiver = Receiver::new();
    receiver
        .transition_passthrough(true, now, Duration::ZERO)
        .unwrap();
    assert!(receiver.decrypt_opus(&encrypted, now).is_err());
    receiver
        .install([1; 16], now, Duration::from_secs(10))
        .unwrap();
    let mut damaged = encrypted.clone();
    damaged[0] ^= 1;
    assert_eq!(
        receiver.decrypt_opus(&damaged, now),
        Err(Error::Authentication)
    );
    assert_eq!(
        receiver.decrypt_opus(&encrypted, now).unwrap(),
        b"authenticated"
    );
    assert_eq!(receiver.decrypt_opus(&encrypted, now), Err(Error::Replay));
    let large = vec![0; (1 << 20) + 256];
    assert_eq!(receiver.decrypt_video(&large, now).unwrap(), large);
    assert_eq!(
        receiver.transition_passthrough(false, now - Duration::from_nanos(1), Duration::ZERO),
        Err(Error::InvalidTransition)
    );
}
