use rsdave::{Codec, Receiver, Sender};
use std::time::{Duration, Instant};

// Reproducible boundary exploration, not a cryptographic random generator.
fn byte(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state as u8
}

fn sender() -> Sender {
    let sender = Sender::new();
    sender.prepare([0x93; 16]).unwrap();
    sender.execute().unwrap();
    sender
}

fn receiver(now: Instant) -> Receiver {
    let mut receiver = Receiver::new();
    receiver.install([0x93; 16], now, Duration::ZERO).unwrap();
    receiver
}

#[test]
fn bounded_codec_corpus_has_stable_authenticated_normalization() {
    let now = Instant::now();
    let mut state = 0x3952_98af_e261_47bdu64;
    for codec in [Codec::Vp8, Codec::Vp9, Codec::H264, Codec::H265, Codec::Av1] {
        let sender = sender();
        let mut receiver = receiver(now);
        let mut accepted = 0;
        for case in 0..1024 {
            let mut source: Vec<_> = (0..case % 257).map(|_| byte(&mut state)).collect();
            match (codec, case % 4) {
                (Codec::H264, 0) => source.splice(..0, [0, 0, 1, 0x61, 0xe0]).for_each(drop),
                (Codec::H265, 0) => source.splice(..0, [0, 0, 1, 2, 1]).for_each(drop),
                (Codec::Av1, 0) => {
                    source.insert(0, source.len() as u8 & 127);
                    source.insert(0, 0x32);
                }
                _ => {}
            }
            let Ok(encrypted) = sender.encrypt_video(codec, &source) else {
                continue;
            };
            accepted += 1;
            let normalized = receiver.decrypt_video(&encrypted, now).unwrap();
            assert!(normalized.len() <= 1 << 20);
            let repeated = sender.encrypt_video(codec, &normalized).unwrap();
            let repeated_plain = receiver.decrypt_video(&repeated, now).unwrap();
            if codec == Codec::Av1 {
                // libdave can retain the final size when discarded tails were
                // present; the next pass then sees a different input boundary.
                let stable = sender.encrypt_video(codec, &repeated_plain).unwrap();
                assert_eq!(
                    receiver.decrypt_video(&stable, now).unwrap(),
                    repeated_plain
                );
                continue;
            }
            assert_eq!(repeated_plain, normalized, "{codec:?} case {case}");
        }
        assert!(
            accepted > 100,
            "corpus missed accepted {codec:?} structures"
        );
    }
}

#[test]
fn bounded_malformed_receive_corpus_preserves_authentication_and_replay() {
    let now = Instant::now();
    let mut receiver = receiver(now);
    let mut state = 0x13f9_485b_7062_ae51u64;
    for case in 0..4096 {
        let mut input: Vec<_> = (0..case % 513).map(|_| byte(&mut state)).collect();
        if input.len() >= 12 && case % 2 == 0 {
            let len = input.len();
            input[len - 3] = (12 + case % (len.min(255) - 11)) as u8;
            input[len - 2..].copy_from_slice(&[0xfa, 0xfa]);
        }
        if input.len() > 2 && case % 3 == 0 {
            input[0] = 0x32;
            input[1] = (input.len() - 2) as u8 & 127;
        }
        assert!(receiver.decrypt_video(&input, now).is_err(), "case {case}");
        assert!(receiver.decrypt_opus(&input, now).is_err(), "case {case}");
    }
    let frame = sender()
        .encrypt_opus(b"valid after malformed input")
        .unwrap();
    assert_eq!(
        receiver.decrypt_opus(&frame, now).unwrap(),
        b"valid after malformed input"
    );
    assert!(receiver.decrypt_opus(&frame, now).is_err());
}
