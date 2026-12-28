use crate::video_samples;
use rsdave::{Codec, Error, OPUS_SILENCE, Receiver, Sender};
use std::time::{Duration, Instant};

fn sender() -> Sender {
    let sender = Sender::new();
    sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
    sender.execute().unwrap();
    sender
}
fn receiver(now: Instant) -> Receiver {
    let mut receiver = Receiver::new();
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
fn h26x_without_start_code_encrypts_full_frame() {
    let now = Instant::now();
    for codec in [Codec::H264, Codec::H265] {
        for source in [
            vec![],
            vec![0x55],
            vec![0xaa; 4],
            vec![0xaa; 5],
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        ] {
            for reuse in [false, true] {
                let sender = sender();
                let mut frame = vec![0xcc; 128];
                if reuse {
                    sender
                        .encrypt_video_into(codec, &source, &mut frame)
                        .unwrap();
                } else {
                    frame = sender.encrypt_video(codec, &source).unwrap();
                }
                let expected = source.as_slice();
                assert_eq!(frame.len(), expected.len() + 12);
                assert_eq!(receiver(now).decrypt_video(&frame, now).unwrap(), expected);
                if !expected.is_empty() {
                    let mut damaged = frame.clone();
                    damaged[0] ^= 1;
                    assert_eq!(
                        receiver(now).decrypt_video(&damaged, now),
                        Err(Error::Authentication)
                    );
                }
                let next = sender.encrypt_opus(b"next").unwrap();
                assert_eq!(next[next.len() - 4], 2);
            }
        }
    }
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
fn video_roundtrips_normalized_payload_and_authenticates_every_byte() {
    let now = Instant::now();
    for sample in video_samples::samples() {
        let sender = sender();
        let encrypted = sender.encrypt_video(sample.codec, &sample.source).unwrap();
        assert_eq!(
            receiver(now).decrypt_video(&encrypted, now).unwrap(),
            sample.normalized,
            "{}",
            sample.name
        );
        for index in 0..encrypted.len() {
            let mut receiver = receiver(now);
            let mut tampered = encrypted.clone();
            tampered[index] ^= 0x40;
            assert!(
                receiver.decrypt_video(&tampered, now).is_err(),
                "{} byte {index}",
                sample.name
            );
            assert_eq!(
                receiver.decrypt_video(&encrypted, now).unwrap(),
                sample.normalized
            );
        }
    }
}

#[test]
fn h26x_collision_retries_match_independent_dotnet_vectors() {
    for (codec, expected) in [
        (
            Codec::H264,
            "0000000161E08DA6925982AEF87B2714177E4AEF206B933E0BA4E97722741D270357CE7707F30200060EFAFA",
        ),
        (
            Codec::H265,
            "0000000102018DA6925982AEF87B2714177E4AEF206B933E0BA4E97722749B2CE0DA4796987D0200060EFAFA",
        ),
    ] {
        let sender = sender();
        assert_eq!(
            sender
                .encrypt_video(codec, &video_samples::retry_input(codec, false))
                .unwrap(),
            hex(expected)
        );
        let next = sender.encrypt_opus(b"shared allocator").unwrap();
        assert_eq!(next[next.len() - 4], 3);
    }
}

#[test]
fn h26x_retry_detects_collision_across_ciphertext_tag_boundary() {
    for (codec, expected) in [
        (
            Codec::H264,
            "0000000161E0397890BA26B97D3E7F7810C939BEF83C2E33D6DE7E62227473B11BF953C22C490200060EFAFA",
        ),
        (
            Codec::H265,
            "0000000102014A7890BA26B97D3E7F7810C939BEF83C2E33D6DE7E62227473DFD125D56FC70A0200060EFAFA",
        ),
    ] {
        assert_eq!(
            sender()
                .encrypt_video(codec, &video_samples::boundary_input(codec))
                .unwrap(),
            hex(expected)
        );
    }
}

#[test]
fn all_ten_failed_attempts_consume_nonces_and_leave_sender_usable() {
    for codec in [Codec::H264, Codec::H265] {
        let sender = sender();
        assert_eq!(
            sender.encrypt_video(codec, &video_samples::retry_input(codec, true)),
            Err(Error::TooManyAttempts)
        );
        let next = sender
            .encrypt_video(Codec::Vp9, b"after exhaustion")
            .unwrap();
        assert_eq!(next[next.len() - 4], 11);
        let now = Instant::now();
        assert_eq!(
            receiver(now).decrypt_video(&next, now).unwrap(),
            b"after exhaustion"
        );
    }
}

#[test]
fn malformed_vp8_fallback_consumes_nonces_and_video_has_no_silence_exemption() {
    let sender = sender();
    for source in [vec![], vec![0], vec![0; 9]] {
        let encrypted = sender.encrypt_video(Codec::Vp8, &source).unwrap();
        let now = Instant::now();
        assert_eq!(
            receiver(now).decrypt_video(&encrypted, now).unwrap(),
            source
        );
    }
    assert_eq!(
        sender.encrypt_video(Codec::Opus, b"x"),
        Err(Error::InvalidCodec)
    );
    let encrypted = sender.encrypt_opus(b"first").unwrap();
    assert_eq!(encrypted[encrypted.len() - 4], 4);
    let now = Instant::now();
    assert_eq!(
        receiver(now).decrypt_video(&OPUS_SILENCE, now),
        Err(Error::InvalidFrame)
    );
}

#[test]
fn invalid_and_trailer_reaching_ranges_are_rejected_without_panics() {
    let now = Instant::now();
    for ranges in [
        vec![3, 1, 2, 1],
        vec![0, 2, 1, 1],
        vec![0x80],
        vec![0xff; 20],
        [vec![0xff; 9], vec![1, 1]].concat(),
        vec![0, 5],
        vec![4, 1],
        vec![3, 2],
    ] {
        let mut frame = vec![0; 12];
        frame.push(1);
        frame.extend_from_slice(&ranges);
        frame.extend_from_slice(&[(12 + ranges.len()) as u8, 0xfa, 0xfa]);
        assert_eq!(
            receiver(now).decrypt_video(&frame, now),
            Err(Error::InvalidFrame)
        );
    }
    let mut many = Vec::new();
    for _ in 0..128 {
        many.extend_from_slice(&[0, 0, 0, 1, 2, 1, 0xaa]);
    }
    assert_eq!(
        sender().encrypt_video(Codec::H265, &many),
        Err(Error::FrameTooLarge)
    );
}

#[test]
fn malformed_h264_pps_fallback_consumes_nonces() {
    let sender = sender();
    assert!(
        sender
            .encrypt_video(Codec::H264, &[0, 0, 0, 1, 0x61, 0])
            .is_ok()
    );
    let source = [0, 0, 0, 1, 0x61, 0, 0, 0, 0, 0];
    let frame = sender.encrypt_video(Codec::H264, &source).unwrap();
    let now = Instant::now();
    assert_eq!(receiver(now).decrypt_video(&frame, now).unwrap(), source);
    let next = sender.encrypt_opus(b"next").unwrap();
    assert_eq!(next[next.len() - 4], 3);
}

#[test]
fn audio_and_video_share_replay_state_and_one_nonce_sequence() {
    let sender = sender();
    let now = Instant::now();
    let mut receiver = receiver(now);
    let audio = sender.encrypt_opus(b"audio").unwrap();
    let video = sender.encrypt_video(Codec::Vp8, &[1, 2, 3]).unwrap();
    receiver.decrypt_video(&video, now).unwrap();
    receiver.decrypt_opus(&audio, now).unwrap();
    assert_eq!(receiver.decrypt_video(&video, now), Err(Error::Replay));
    assert_eq!(receiver.decrypt_opus(&audio, now), Err(Error::Replay));
}

#[test]
fn codec_parser_handles_bounded_adversarial_payloads_without_panicking() {
    let sender = sender();
    let now = Instant::now();
    let mut receiver = receiver(now);
    let mut state = 0x9e37_79b9u32;
    for length in 0..96 {
        for _ in 0..8 {
            let mut frame = Vec::new();
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                frame.push(state as u8);
            }
            for codec in [Codec::Vp8, Codec::Vp9, Codec::H264, Codec::H265, Codec::Av1] {
                if let Ok(encrypted) = sender.encrypt_video(codec, &frame) {
                    receiver.decrypt_video(&encrypted, now).unwrap();
                }
            }
            if frame.len() >= 4 {
                frame[..3].copy_from_slice(&[0, 0, 1]);
                for codec in [Codec::H264, Codec::H265] {
                    if let Ok(encrypted) = sender.encrypt_video(codec, &frame) {
                        receiver.decrypt_video(&encrypted, now).unwrap();
                    }
                }
            }
        }
    }
}
