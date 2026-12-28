use rsdave::{Error, OPUS_SILENCE, Receiver, Sender, exporter_context};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

const GRACE: Duration = Duration::from_secs(10);

fn sender(secret: [u8; 16]) -> Sender {
    let sender = Sender::new();
    sender.prepare(secret).unwrap();
    sender.execute().unwrap();
    sender
}

fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn independently_generated_openssl_frame_vector() {
    // Python cryptography AESGCM, independent of Rust and libdave execution.
    // Construction and pinned protocol references are recorded in THIRD_PARTY.md.
    let secret = std::array::from_fn(|i| i as u8);
    let plaintext = b"rsdave independent media vector";
    let expected = hex(
        "a9ad6782d272a52c360862c7163fbc32d379fd17f2711924e2f3521eb509893266b0ed12cb2061010cfafa",
    );
    assert_eq!(sender(secret).encrypt_opus(plaintext).unwrap(), expected);
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install(secret, now, GRACE).unwrap();
    assert_eq!(receiver.decrypt_opus(&expected, now).unwrap(), plaintext);
    assert_eq!(receiver.decrypt_opus(&expected, now), Err(Error::Replay));
    assert_eq!(
        exporter_context(0x0102_0304_0506_0708),
        [8, 7, 6, 5, 4, 3, 2, 1]
    );
}

#[test]
fn authentication_failures_do_not_consume_replay_window() {
    let now = Instant::now();
    let sender = sender([8; 16]);
    let frame = sender.encrypt_opus(b"authenticated audio").unwrap();
    for index in 0..frame.len() {
        let mut receiver = Receiver::new();
        receiver.install([8; 16], now, GRACE).unwrap();
        let mut tampered = frame.clone();
        tampered[index] ^= 0x40;
        assert!(
            receiver.decrypt_opus(&tampered, now).is_err(),
            "byte {index}"
        );
        assert_eq!(
            receiver.decrypt_opus(&frame, now).unwrap(),
            b"authenticated audio"
        );
    }
}

#[test]
fn first_packet_reordering_and_missing_window_cap() {
    let now = Instant::now();
    let sender = sender([2; 16]);
    let frames: Vec<_> = (0..1200)
        .map(|_| sender.encrypt_opus(b"x").unwrap())
        .collect();
    let mut receiver = Receiver::new();
    receiver.install([2; 16], now, GRACE).unwrap();
    receiver.decrypt_opus(&frames[1199], now).unwrap();
    assert_eq!(receiver.decrypt_opus(&frames[198], now), Err(Error::Replay));
    receiver.decrypt_opus(&frames[199], now).unwrap();
    assert_eq!(receiver.decrypt_opus(&frames[199], now), Err(Error::Replay));
    receiver.decrypt_opus(&frames[1198], now).unwrap();
}

#[test]
fn cloned_senders_share_nonce_allocator_across_threads() {
    let sender = sender([3; 16]);
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let sender = sender.clone();
            std::thread::spawn(move || {
                (0..64)
                    .map(|_| sender.encrypt_opus(b"same audio").unwrap())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let frames: Vec<_> = threads
        .into_iter()
        .flat_map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(frames.iter().collect::<HashSet<_>>().len(), 512);
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([3; 16], now, GRACE).unwrap();
    for frame in frames.iter().rev() {
        receiver.decrypt_opus(frame, now).unwrap();
    }
}

#[test]
fn preparation_execution_and_reset() {
    let sender = Sender::new();
    assert_eq!(sender.encrypt_opus(b"x"), Err(Error::MissingKey));
    sender.prepare([4; 16]).unwrap();
    assert_eq!(sender.encrypt_opus(b"x"), Err(Error::MissingKey));
    sender.execute().unwrap();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([4; 16], now, GRACE).unwrap();
    sender.prepare([5; 16]).unwrap();
    receiver
        .decrypt_opus(&sender.encrypt_opus(b"old").unwrap(), now)
        .unwrap();
    sender.execute().unwrap();
    let new = sender.encrypt_opus(b"new").unwrap();
    assert_eq!(receiver.decrypt_opus(&new, now), Err(Error::Replay));
    receiver.install([5; 16], now, GRACE).unwrap();
    receiver.decrypt_opus(&new, now).unwrap();
    sender.prepare([6; 16]).unwrap();
    let clone = sender.clone();
    sender.reset().unwrap();
    assert_eq!(clone.encrypt_opus(b"x"), Err(Error::MissingKey));
    assert_eq!(sender.execute(), Err(Error::InvalidTransition));
    sender.prepare([4; 16]).unwrap();
    assert_eq!(sender.execute(), Err(Error::InvalidTransition));
    sender.prepare([6; 16]).unwrap();
    sender.execute().unwrap();
    assert_eq!(
        sender.encrypt_opus(b"fresh").unwrap(),
        self::sender([6; 16]).encrypt_opus(b"fresh").unwrap()
    );
    receiver.reset();
    assert_eq!(receiver.decrypt_opus(&new, now), Err(Error::MissingKey));
}

#[test]
fn live_duplicate_install_preserves_replay_and_does_not_extend_expiry() {
    let now = Instant::now();
    let a = sender([1; 16]);
    let first = a.encrypt_opus(b"first").unwrap();
    let delayed = a.encrypt_opus(b"delayed").unwrap();
    let mut receiver = Receiver::new();
    receiver.install([1; 16], now, GRACE).unwrap();
    receiver.decrypt_opus(&first, now).unwrap();
    receiver.install([1; 16], now, GRACE).unwrap();
    assert_eq!(receiver.decrypt_opus(&first, now), Err(Error::Replay));
    receiver.install([2; 16], now, GRACE).unwrap();
    receiver
        .install(
            [1; 16],
            now + Duration::from_secs(9),
            Duration::from_secs(100),
        )
        .unwrap();
    assert!(
        receiver
            .decrypt_opus(&delayed, now + GRACE + Duration::from_nanos(1))
            .is_err()
    );
}

#[test]
fn transitions_only_shorten_expiry_and_preserve_old_epochs_during_grace() {
    let now = Instant::now();
    let old = sender([1; 16]);
    let frame = old.encrypt_opus(b"old epoch").unwrap();
    let late = old.encrypt_opus(b"too late").unwrap();
    let mut receiver = Receiver::new();
    receiver.install([1; 16], now, GRACE).unwrap();
    receiver.install([2; 16], now, GRACE).unwrap();
    receiver
        .retire(now + Duration::from_secs(1), Duration::from_secs(100))
        .unwrap();
    receiver
        .decrypt_opus(&frame, now + Duration::from_secs(9))
        .unwrap();
    assert!(
        receiver
            .decrypt_opus(&late, now + GRACE + Duration::from_nanos(1))
            .is_err()
    );
    assert_eq!(
        receiver.install([3; 16], now, GRACE),
        Err(Error::InvalidTransition)
    );
}

#[test]
fn silence_is_audio_only_api_and_other_plaintext_is_rejected() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    assert_eq!(
        receiver.decrypt_opus(&OPUS_SILENCE, now).unwrap(),
        OPUS_SILENCE
    );
    assert_eq!(
        receiver.decrypt_opus(b"plain audio", now),
        Err(Error::InvalidFrame)
    );
}

#[test]
fn malformed_trailers_never_panic() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([0; 16], now, GRACE).unwrap();
    for length in 0..260 {
        for supplemental in 0..=255u8 {
            let mut frame = vec![0xff; length];
            if length >= 3 {
                frame[length - 3] = supplemental;
                frame[length - 2..].copy_from_slice(&[0xfa, 0xfa]);
            }
            assert!(receiver.decrypt_opus(&frame, now).is_err());
        }
    }
}
