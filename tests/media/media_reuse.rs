use rsdave::{Codec, Error, MediaType, Receiver, Sender};
use std::time::{Duration, Instant};

use crate::video_samples;

fn sender() -> Sender {
    let sender = Sender::new();
    sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
    sender.execute().unwrap();
    sender
}

#[test]
fn bounded_encryption_checks_normalized_size_before_growing_output() {
    for sample in video_samples::samples() {
        let bounded = sender();
        let owned = sender();
        bounded.assign_ssrc_to_codec(42, sample.codec).unwrap();
        let mut output = vec![99];
        let initial = output.capacity();
        let expected = owned.encrypt_video(sample.codec, &sample.source).unwrap();
        assert_eq!(
            bounded.encrypt_media_into_bounded(
                MediaType::Video,
                42,
                &sample.source,
                &mut output,
                expected.len() - 1,
            ),
            Err(Error::FrameTooLarge)
        );
        assert!(output.is_empty());
        assert_eq!(output.capacity(), initial, "{}", sample.name);
        let expected = owned.encrypt_video(sample.codec, &sample.source).unwrap();
        bounded
            .encrypt_media_into_bounded(
                MediaType::Video,
                42,
                &sample.source,
                &mut output,
                expected.len(),
            )
            .unwrap();
        assert_eq!(output, expected);
    }
}

#[test]
fn bounded_opus_accounts_for_nonce_growth_without_allocating_on_failure() {
    let sender = sender();
    let mut output = Vec::new();
    for _ in 1..128 {
        sender.encrypt_opus(b"x").unwrap();
    }
    assert_eq!(
        sender.encrypt_media_into_bounded(MediaType::Audio, 0, b"x", &mut output, 13),
        Err(Error::FrameTooLarge)
    );
    assert_eq!(output.capacity(), 0);
    sender
        .encrypt_media_into_bounded(MediaType::Audio, 0, b"x", &mut output, 14)
        .unwrap();
    assert_eq!(&output[9..], &[0x81, 1, 13, 0xfa, 0xfa]);
}

#[test]
fn caller_buffers_match_owned_apis_across_codecs_retries_and_failures() {
    let owned = sender();
    let reused = sender();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver
        .install(std::array::from_fn(|i| i as u8), now, Duration::ZERO)
        .unwrap();
    let mut encrypted = Vec::with_capacity(4096);
    let mut plain = Vec::with_capacity(4096);
    let pointers = (encrypted.as_ptr(), plain.as_ptr());
    for _ in 0..3 {
        for sample in video_samples::samples() {
            reused
                .encrypt_video_into(sample.codec, &sample.source, &mut encrypted)
                .unwrap();
            assert_eq!(
                encrypted,
                owned.encrypt_video(sample.codec, &sample.source).unwrap()
            );
            receiver
                .decrypt_video_into(&encrypted, now, &mut plain)
                .unwrap();
            assert_eq!(plain, sample.normalized);
            assert_eq!((encrypted.as_ptr(), plain.as_ptr()), pointers);
        }
        for codec in [Codec::H264, Codec::H265] {
            for exhaust in [false, true] {
                let input = video_samples::retry_input(codec, exhaust);
                let expected = owned.encrypt_video(codec, &input);
                let actual = reused.encrypt_video_into(codec, &input, &mut encrypted);
                match expected {
                    Ok(expected) => assert_eq!(encrypted, expected),
                    Err(error) => {
                        assert_eq!(actual, Err(error));
                        assert!(encrypted.is_empty());
                    }
                }
            }
        }
        let expected = owned.encrypt_video(Codec::Vp8, &[]).unwrap();
        reused
            .encrypt_video_into(Codec::Vp8, &[], &mut encrypted)
            .unwrap();
        assert_eq!(encrypted, expected);
    }
    reused
        .encrypt_opus_into(b"audio after failures", &mut encrypted)
        .unwrap();
    assert_eq!(
        encrypted,
        owned.encrypt_opus(b"audio after failures").unwrap()
    );
    let mut tampered = encrypted.clone();
    tampered[0] ^= 0x40;
    assert!(
        receiver
            .decrypt_opus_into(&tampered, now, &mut plain)
            .is_err()
    );
    assert!(plain.is_empty());
    receiver
        .decrypt_opus_into(&encrypted, now, &mut plain)
        .unwrap();
    assert_eq!(plain, b"audio after failures");
    assert_eq!(
        receiver.decrypt_opus_into(&encrypted, now, &mut plain),
        Err(Error::Replay)
    );
    assert!(plain.is_empty());
    assert_eq!(
        receiver.decrypt_opus_into(&encrypted, now - Duration::from_nanos(1), &mut plain),
        Err(Error::InvalidTransition)
    );
    assert!(plain.is_empty());
    assert_eq!(
        reused.stats(MediaType::Audio).unwrap().encrypt_attempts,
        owned.stats(MediaType::Audio).unwrap().encrypt_attempts
    );
    let actual = reused.stats(MediaType::Video).unwrap();
    let expected = owned.stats(MediaType::Video).unwrap();
    assert_eq!(actual.encrypt_attempts, expected.encrypt_attempts);
    assert_eq!(actual.encrypt_success_count, expected.encrypt_success_count);
    assert_eq!(actual.encrypt_failure_count, expected.encrypt_failure_count);
}

#[test]
fn caller_output_restores_source_and_consumes_fresh_nonces_on_retry() {
    for codec in [Codec::H264, Codec::H265] {
        for exhaust in [false, true] {
            let owned = sender();
            let reused = sender();
            let input = video_samples::retry_input(codec, exhaust);
            let mut output = Vec::with_capacity(4096);
            let expected = owned.encrypt_video(codec, &input);
            let actual = reused.encrypt_video_into(codec, &input, &mut output);
            if exhaust {
                assert_eq!(expected, Err(Error::TooManyAttempts));
                assert_eq!(actual, Err(Error::TooManyAttempts));
                assert!(output.is_empty());
            } else {
                actual.unwrap();
                assert_eq!(output, expected.unwrap());
            }
            assert!(reused.stats(MediaType::Video).unwrap().encrypt_attempts > 1);
            reused
                .encrypt_opus_into(b"next nonce", &mut output)
                .unwrap();
            assert_eq!(output, owned.encrypt_opus(b"next nonce").unwrap());
        }
    }
}

#[test]
fn caller_output_handles_passthrough_missing_keys_and_typed_ssrcs() {
    let sender = Sender::new();
    let mut output = b"stale packet".to_vec();
    assert_eq!(
        sender.encrypt_opus_into(b"audio", &mut output),
        Err(Error::MissingKey)
    );
    assert!(output.is_empty());
    sender.set_passthrough(true).unwrap();
    sender.encrypt_opus_into(b"audio", &mut output).unwrap();
    assert_eq!(output, b"audio");
    sender.set_passthrough(false).unwrap();
    sender.prepare([4; 16]).unwrap();
    sender.execute().unwrap();
    sender.assign_ssrc_to_codec(9, Codec::Vp9).unwrap();
    sender
        .encrypt_media_into(MediaType::Video, 9, b"video", &mut output)
        .unwrap();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([4; 16], now, Duration::ZERO).unwrap();
    let mut plain = b"stale plaintext".to_vec();
    receiver
        .decrypt_video_into(&output, now, &mut plain)
        .unwrap();
    assert_eq!(plain, b"video");
    receiver
        .transition_passthrough(true, now, Duration::ZERO)
        .unwrap();
    receiver
        .decrypt_video_into(b"plain", now, &mut plain)
        .unwrap();
    assert_eq!(plain, b"plain");
    assert_eq!(
        sender.encrypt_video_into(Codec::Opus, b"audio", &mut output),
        Err(Error::InvalidCodec)
    );
    assert!(output.is_empty());
}

#[test]
fn missing_keys_and_replays_leave_fresh_output_unallocated_across_codecs() {
    let sender = sender();
    let packet = sender
        .encrypt_video(Codec::Vp9, &vec![7; 64 * 1024])
        .unwrap();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    let mut output = Vec::new();
    assert_eq!(
        receiver.decrypt_video_into(&packet, now, &mut output),
        Err(Error::MissingKey)
    );
    assert_eq!(output.capacity(), 0);
    for sample in video_samples::samples() {
        let encrypted = sender.encrypt_video(sample.codec, &sample.source).unwrap();
        assert_eq!(
            receiver.decrypt_video_into(&encrypted, now, &mut output),
            Err(Error::MissingKey)
        );
        assert_eq!(output.capacity(), 0, "{}", sample.name);
    }
    receiver
        .install(std::array::from_fn(|i| i as u8), now, Duration::ZERO)
        .unwrap();
    receiver.decrypt_video(&packet, now).unwrap();
    assert_eq!(
        receiver.decrypt_video_into(&packet, now, &mut output),
        Err(Error::Replay)
    );
    assert_eq!(output.capacity(), 0);
    for sample in video_samples::samples() {
        let packet = sender.encrypt_video(sample.codec, &sample.source).unwrap();
        assert_eq!(
            receiver.decrypt_video(&packet, now).unwrap(),
            sample.normalized
        );
        assert_eq!(
            receiver.decrypt_video_into(&packet, now, &mut output),
            Err(Error::Replay)
        );
        assert_eq!(output.capacity(), 0, "{}", sample.name);
    }
}

#[test]
fn receive_output_grows_shrinks_and_clears_after_failure() {
    let sender = sender();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver
        .install(std::array::from_fn(|i| i as u8), now, Duration::ZERO)
        .unwrap();
    let mut output = Vec::new();
    for length in [1024, 16_384, 160, 1, 4096, 0] {
        let input = vec![length as u8; length];
        let packet = sender.encrypt_video(Codec::Vp9, &input).unwrap();
        receiver
            .decrypt_video_into(&packet, now, &mut output)
            .unwrap();
        assert_eq!(output, input);
    }
    let packet = sender.encrypt_opus(b"authenticated replacement").unwrap();
    output.extend_from_slice(b"previous private plaintext");
    let mut bad = packet.clone();
    bad[0] ^= 0x40;
    assert_eq!(
        receiver.decrypt_opus_into(&bad, now, &mut output),
        Err(Error::Authentication)
    );
    assert!(output.is_empty());
    receiver
        .decrypt_opus_into(&packet, now, &mut output)
        .unwrap();
    assert_eq!(output, b"authenticated replacement");
}

#[test]
fn fresh_outputs_restore_ciphertext_after_failed_epoch_authentication() {
    let now = Instant::now();
    for sample in video_samples::samples() {
        let old = Sender::new();
        old.prepare([31; 16]).unwrap();
        old.execute().unwrap();
        let new = Sender::new();
        new.prepare([47; 16]).unwrap();
        new.execute().unwrap();
        let mut receiver = Receiver::new();
        receiver.install([31; 16], now, Duration::ZERO).unwrap();
        receiver
            .install([47; 16], now, Duration::from_secs(10))
            .unwrap();
        let packet = old.encrypt_video(sample.codec, &sample.source).unwrap();
        let mut tampered = packet.clone();
        tampered[0] ^= 1;
        let mut output = Vec::new();
        assert_eq!(
            receiver.decrypt_video_into(&tampered, now, &mut output),
            Err(Error::Authentication)
        );
        assert!(output.is_empty());
        // The newest epoch fails first; the older epoch must still authenticate
        // the original packet, without advancing either epoch on failure.
        let mut output = Vec::new();
        receiver
            .decrypt_video_into(&packet, now, &mut output)
            .unwrap();
        assert_eq!(output, sample.normalized);
        assert_eq!(receiver.decrypt_video(&packet, now), Err(Error::Replay));
        let next = new.encrypt_video(sample.codec, &sample.source).unwrap();
        assert_eq!(
            receiver.decrypt_video(&next, now).unwrap(),
            sample.normalized
        );
    }
}

#[test]
fn fresh_outputs_match_reused_at_copy_strategy_boundary() {
    let owned = sender();
    let reused = sender();
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver
        .install(std::array::from_fn(|i| i as u8), now, Duration::ZERO)
        .unwrap();
    let mut output = Vec::new();
    for length in [0, 1, 160, 8191, 8192, 8193, 16384] {
        let input: Vec<u8> = (0..length).map(|i| (i * 71) as u8).collect();
        let packet = owned.encrypt_video(Codec::Vp9, &input).unwrap();
        reused
            .encrypt_video_into(Codec::Vp9, &input, &mut output)
            .unwrap();
        assert_eq!(output, packet);
        assert_eq!(receiver.decrypt_video(&packet, now).unwrap(), input);
    }
}

#[test]
fn fragmented_outputs_match_through_failed_keys_tampering_and_replay() {
    let sender = sender();
    let now = Instant::now();
    let mut owned = Receiver::new();
    let mut reused = Receiver::new();
    for receiver in [&mut owned, &mut reused] {
        receiver
            .install(std::array::from_fn(|i| i as u8), now, Duration::ZERO)
            .unwrap();
        receiver
            .install([9; 16], now, Duration::from_secs(10))
            .unwrap();
    }
    let mut output = Vec::with_capacity(4096);
    let pointer = output.as_ptr();
    for _ in 0..3 {
        for sample in video_samples::samples().into_iter().filter(|sample| {
            matches!(sample.codec, Codec::H264 | Codec::H265) && sample.source.len() > 16
        }) {
            let packet = sender.encrypt_video(sample.codec, &sample.source).unwrap();
            let mut damaged = packet.clone();
            damaged[0] ^= 1;
            assert!(owned.decrypt_video(&damaged, now).is_err());
            output.extend_from_slice(b"old output");
            assert!(
                reused
                    .decrypt_video_into(&damaged, now, &mut output)
                    .is_err()
            );
            assert!(output.is_empty());
            assert_eq!(
                owned.decrypt_video(&packet, now).unwrap(),
                sample.normalized
            );
            reused
                .decrypt_video_into(&packet, now, &mut output)
                .unwrap();
            assert_eq!(output, sample.normalized);
            assert_eq!(output.as_ptr(), pointer);
            assert_eq!(owned.decrypt_video(&packet, now), Err(Error::Replay));
            assert_eq!(
                reused.decrypt_video_into(&packet, now, &mut output),
                Err(Error::Replay)
            );
            assert!(output.is_empty());
        }
    }
    assert_eq!(
        owned.stats(MediaType::Video).decrypt_attempts,
        reused.stats(MediaType::Video).decrypt_attempts
    );
}
