//! Focused safe edge cases compared with the pinned native implementation.
use crate::bridge;
use crate::video_samples;
use bridge::Bridge;
use rsdave::{Codec, Receiver, Sender};
use serde_json::json;
use std::time::{Duration, Instant};

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn pipelined_requests_match_serial_results_and_preserve_state() {
    let mut serial = Bridge::new("reference");
    let mut pipelined = Bridge::new("reference");
    for bridge in [&mut serial, &mut pipelined] {
        bridge.call(json!({"op":"authority","group":1234567890}));
        fixed(bridge);
    }
    assert!(pipelined.request_many(&[]).is_empty());
    let mut requests = Vec::new();
    for i in 0..128u8 {
        requests.push(json!({"op":"encrypt","slot":"cpp","codec":"opus","bytes":vec![i; 256]}));
        if i == 50 {
            requests.push(json!({"op":"encrypt","slot":"cpp","codec":"invalid","bytes":[1]}));
        }
    }
    let expected: Vec<_> = requests
        .iter()
        .map(|request| serial.request(request))
        .collect();
    let actual = pipelined.request_many(&requests);
    assert_eq!(actual, expected);
    assert_eq!(
        actual.iter().filter(|result| result["ok"] == false).count(),
        1
    );
    let next = json!({"op":"encrypt","slot":"cpp","codec":"opus","bytes":[1,2,3]});
    assert_eq!(serial.call(next.clone()), pipelined.call(next));
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn unframed_h26x_matches_native_full_frame_fallback() {
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890}));
    for (codec, name, source) in [
        (Codec::H264, "h264", vec![0xaa; 4]),
        (Codec::H265, "h265", vec![0xaa; 5]),
        (
            Codec::H264,
            "h264",
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        ),
        (
            Codec::H265,
            "h265",
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        ),
    ] {
        for reuse in [false, true] {
            fixed(&mut native);
            let dropped =
                native.call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":source}));
            let dropped: Vec<u8> = serde_json::from_value(dropped["bytes"].clone()).unwrap();
            let now = Instant::now();
            assert_eq!(dropped.len(), source.len() + 12);
            assert_eq!(receiver(now).decrypt_video(&dropped, now).unwrap(), source);

            let sender = sender();
            let frame = if reuse {
                let mut output = vec![0xcc; 128];
                sender
                    .encrypt_video_into(codec, &source, &mut output)
                    .unwrap();
                output
            } else {
                sender.encrypt_video(codec, &source).unwrap()
            };
            assert_eq!(frame, dropped);
            assert_eq!(receiver(now).decrypt_video(&frame, now).unwrap(), source);
            let next = sender.encrypt_opus(b"next").unwrap();
            let expected =
                native.call(json!({"op":"encrypt","slot":"cpp","codec":"opus","bytes":b"next"}));
            assert_eq!(
                next,
                serde_json::from_value::<Vec<u8>>(expected["bytes"].clone()).unwrap()
            );
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn malformed_h264_fallback_can_be_encrypted_again() {
    let now = Instant::now();
    let initial_sender = sender();
    let source = [0, 0, 1, 1, 0, 0, 0, 0, 1, 2];
    let frame = initial_sender.encrypt_video(Codec::H264, &source).unwrap();
    let normalized = receiver(now).decrypt_video(&frame, now).unwrap();
    assert_eq!(normalized, source);
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890}));
    fixed(&mut native);
    let rust = sender().encrypt_video(Codec::H264, &normalized).unwrap();
    let native =
        native.call(json!({"op":"encrypt","slot":"cpp","codec":"h264","bytes":normalized}));
    assert_eq!(
        rust,
        serde_json::from_value::<Vec<u8>>(native["bytes"].clone()).unwrap()
    );
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn bounded_h26x_nal_boundaries_match_native_without_weakening_slice_bounds() {
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890}));
    fixed(&mut native);
    let sender = sender();
    let now = Instant::now();
    let mut receiver = receiver(now);
    let mut cases = vec![
        // The next long start code completes the safe 32-zero PPS fallback.
        (
            Codec::H264,
            "h264",
            vec![0, 0, 0, 1, 0x61, 0, 0, 0, 0, 1, 0x67, 0x77],
            vec![0, 0, 0, 1, 0x61, 0, 0, 0, 0, 1, 0x67, 0x77],
        ),
        // Native preserves an empty H264 NAL as a normalized start code.
        (
            Codec::H264,
            "h264",
            vec![0, 0, 1, 0, 0, 1, 0x67, 0x55],
            vec![0, 0, 1, 0, 0, 1, 0x67, 0x55],
        ),
        // Non-VCL H265 copies the whole unit, including a bounded one-byte unit.
        (
            Codec::H265,
            "h265",
            vec![0, 0, 1, 0x40, 0, 0, 1, 0x40, 0x55],
            vec![0, 0, 1, 0x40, 0, 0, 1, 0x40, 0x55],
        ),
    ];
    for header in 0..=255 {
        let payload = [header, 0xe0, 0x55];
        for (codec, name) in [(Codec::H264, "h264"), (Codec::H265, "h265")] {
            cases.push((
                codec,
                name,
                [vec![0, 0, 1], payload.to_vec()].concat(),
                [vec![0, 0, 0, 1], payload.to_vec()].concat(),
            ));
        }
    }
    let requests: Vec<_> = cases
        .iter()
        .flat_map(|(_, name, source, _)| {
            (0..2).map(move |_| json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":source}))
        })
        .collect();
    let expected = native.call_many(&requests);
    let mut decrypt_requests = Vec::with_capacity(expected.len());
    let mut normalized_frames = Vec::with_capacity(expected.len());
    let (pairs, remainder) = expected.as_chunks::<2>();
    assert!(remainder.is_empty());
    for ((codec, name, source, normalized), responses) in cases.into_iter().zip(pairs) {
        for (reuse, encoded) in [false, true].into_iter().zip(responses) {
            let expected: Vec<u8> = serde_json::from_value(encoded["bytes"].clone()).unwrap();
            let frame = if reuse {
                let mut output = vec![0xaa; 64];
                sender
                    .encrypt_video_into(codec, &source, &mut output)
                    .unwrap();
                output
            } else {
                sender.encrypt_video(codec, &source).unwrap()
            };
            assert_eq!(frame, expected, "codec={name}, reuse={reuse}");
            let mut decoded = vec![0xaa; 64];
            receiver
                .decrypt_video_into(&frame, now, &mut decoded)
                .unwrap();
            assert_eq!(decoded, normalized);
            decrypt_requests
                .push(json!({"op":"decrypt","slot":"cpp","user":22,"video":true,"bytes":frame}));
            normalized_frames.push(normalized.clone());
        }
    }
    for (decoded, normalized) in native
        .call_many(&decrypt_requests)
        .into_iter()
        .zip(normalized_frames)
    {
        assert_eq!(
            serde_json::from_value::<Vec<u8>>(decoded["bytes"].clone()).unwrap(),
            normalized
        );
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn bounded_h264_pps_fallback_and_nonce_progression_match_native() {
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890}));
    fixed(&mut native);
    let sender = sender();
    let now = Instant::now();
    let mut receiver = receiver(now);
    for start_code in [vec![0, 0, 1], vec![0, 0, 0, 1]] {
        for header in [0x61, 0x65] {
            for count in [4, 5] {
                let source = [start_code.clone(), vec![header], vec![0; count]].concat();
                let expected = source.clone();
                let mut frame = Vec::new();
                sender
                    .encrypt_video_into(Codec::H264, &source, &mut frame)
                    .unwrap();
                let encoded =
                    native.call(json!({"op":"encrypt","slot":"cpp","codec":"h264","bytes":source}));
                assert_eq!(
                    frame,
                    serde_json::from_value::<Vec<u8>>(encoded["bytes"].clone()).unwrap()
                );
                assert_eq!(receiver.decrypt_video(&frame, now).unwrap(), expected);
                let decoded = native.call(
                    json!({"op":"decrypt","slot":"cpp","user":22,"video":true,"bytes":frame}),
                );
                assert_eq!(
                    serde_json::from_value::<Vec<u8>>(decoded["bytes"].clone()).unwrap(),
                    expected
                );
            }
        }
    }
    let frame = sender.encrypt_opus(b"next").unwrap();
    let encoded = native.call(json!({"op":"encrypt","slot":"cpp","codec":"opus","bytes":b"next"}));
    assert_eq!(
        frame,
        serde_json::from_value::<Vec<u8>>(encoded["bytes"].clone()).unwrap()
    );
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn reused_processors_match_native_across_codec_changes_and_parse_failures() {
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890}));
    fixed(&mut native);
    let sender = sender();
    let start = Instant::now();
    let mut receiver = receiver(start);
    let mut cases = video_samples::samples();
    cases.push(video_samples::Sample {
        codec: Codec::Av1,
        name: "av1",
        source: vec![0x0a, 1, 0x55, 0x32, 0x7f, 0x11],
        normalized: vec![0x0a, 1, 0x55, 0x32, 0x7f, 0x11],
    });
    for _ in 0..3 {
        for sample in &cases {
            let fallback = sender.encrypt_video(Codec::Vp8, &[0]).unwrap();
            let native_fallback =
                native.call(json!({"op":"encrypt","slot":"cpp","codec":"vp8","bytes":[0]}));
            assert_eq!(
                fallback,
                serde_json::from_value::<Vec<u8>>(native_fallback["bytes"].clone()).unwrap()
            );
            let frame = sender.encrypt_video(sample.codec, &sample.source).unwrap();
            let expected = native.call(
                json!({"op":"encrypt","slot":"cpp","codec":sample.name,"bytes":sample.source}),
            );
            assert_eq!(
                frame,
                serde_json::from_value::<Vec<u8>>(expected["bytes"].clone()).unwrap(),
                "{}",
                sample.name
            );
            let mut tampered = frame.clone();
            tampered[frame.len() - 12] ^= 1;
            assert!(receiver.decrypt_video(&tampered, start).is_err());
            assert_eq!(
                native.request(
                    &json!({"op":"decrypt","slot":"cpp","user":22,"video":true,"bytes":tampered})
                )["ok"],
                false
            );
            assert_eq!(
                receiver.decrypt_video(&frame, start).unwrap(),
                sample.normalized
            );
            let decoded = native
                .call(json!({"op":"decrypt","slot":"cpp","user":22,"video":true,"bytes":frame}));
            assert_eq!(
                serde_json::from_value::<Vec<u8>>(decoded["bytes"].clone()).unwrap(),
                sample.normalized
            );
            assert!(receiver.decrypt_video(&frame, start).is_err());
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn failed_new_domain_uses_unchanged_ciphertext_for_cached_old_domain() {
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890}));
    fixed(&mut native);
    let sender = sender();
    let start = Instant::now();
    let mut receiver = receiver(start);
    for index in 0..4 {
        if index == 1 {
            receiver
                .install([9; 16], start, Duration::from_secs(10))
                .unwrap();
            native.call(json!({"op":"fixed_media","slot":"cpp","secret":vec![9;16],"known":[22]}));
        }
        let frame = sender.encrypt_video(Codec::Vp8, &[1, 0x23, 0x45]).unwrap();
        assert_eq!(
            receiver.decrypt_video(&frame, start).unwrap(),
            [1, 0x23, 0x45]
        );
        let decoded =
            native.call(json!({"op":"decrypt","slot":"cpp","user":22,"video":true,"bytes":frame}));
        assert_eq!(
            serde_json::from_value::<Vec<u8>>(decoded["bytes"].clone()).unwrap(),
            [1, 0x23, 0x45]
        );
        assert!(receiver.decrypt_video(&frame, start).is_err());
        assert_eq!(
            native.request(
                &json!({"op":"decrypt","slot":"cpp","user":22,"video":true,"bytes":frame})
            )["ok"],
            false
        );
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn receive_rejection_order_and_expiry_match_native() {
    use rsdave::{Error, MediaKeyRatchet, MediaType};
    use rsdave_boringssl::Aes128Gcm8;
    let mut ratchet = MediaKeyRatchet::new([9; 16]);
    let mut frame = |generation: u32, truncated: u32| {
        let key = ratchet.key(generation).unwrap();
        let cipher = Aes128Gcm8::new(&key).unwrap();
        let mut nonce = [0; 12];
        nonce[8..].copy_from_slice(&truncated.to_le_bytes());
        let mut bytes = vec![0; 5];
        let tag = cipher.seal(&nonce, &[], b"audio", &mut bytes).unwrap();
        bytes.extend_from_slice(&tag);
        let mut value = truncated;
        let mut metadata = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            metadata.push(byte | if value == 0 { 0 } else { 0x80 });
            if value == 0 {
                break;
            }
        }
        bytes.extend_from_slice(&metadata);
        bytes.extend_from_slice(&[(11 + metadata.len()) as u8, 0xfa, 0xfa]);
        bytes
    };
    // Replays must be classified before generation cleanup; an unconsumed old
    // nonce reaches GetCryptor, whose cleanup can move the wrapping anchor.
    let cases = [
        (0, 1, 1 << 24, 4),
        (0, 0, 1, 0),
        (0, 0, 1, 3),
        (100000, 1, 1 << 24, 0),
        (100010, 0, 0x00ff_ffff, 0),
        (100011, 0, 1, 3),
        (100011, 0, 0x00ff_fffe, 4),
        (100011, 0, 0x00ff_fffe, 4),
        (100011, 1, (1 << 24) | 1, 0),
        (30000000, 252, 252 << 24, 4),
        (30000000, 251, 251 << 24, 0),
        (30000000, 255, u32::MAX, 0),
        (30000011, 256, 0, 0),
        (30000011, 256, 0, 3),
    ];
    let actions: Vec<_> = cases.iter().map(|&(seconds, generation, nonce, _)| {
        json!({"time_ns": seconds * 1_000_000_000u64, "bytes": frame(generation, nonce)})
    }).collect();
    let mut reference = Bridge::new("reference");
    let native = reference.call(json!({"op":"receive_sequence", "actions":actions}));
    let start = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, Duration::ZERO).unwrap();
    let mut expected_stats = [0u64; 5];
    for (index, ((seconds, _, _, expected), action)) in cases.iter().zip(&actions).enumerate() {
        let bytes: Vec<u8> = serde_json::from_value(action["bytes"].clone()).unwrap();
        let result = receiver.decrypt_opus(&bytes, start + Duration::from_secs(*seconds));
        let code = match &result {
            Ok(_) => 0,
            Err(Error::Replay) => 3,
            Err(Error::Generation | Error::Expired) => 4,
            Err(Error::MissingKey) => 2,
            Err(Error::Authentication | Error::InvalidFrame) => 1,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert_eq!(native[index]["code"], *expected, "native case {index}");
        assert_eq!(code, *expected, "Rust case {index}: {result:?}");
        expected_stats[usize::from(code != 0)] += 1;
        expected_stats[2] += u64::from(code == 0 || code == 1);
        expected_stats[3] += u64::from(code == 2);
        expected_stats[4] += u64::from(code == 3);
        assert_eq!(
            native[index]["stats"],
            json!(expected_stats),
            "native counters case {index}"
        );
        if let Ok(plain) = result {
            assert_eq!(json!(plain), native[index]["bytes"]);
        }
        let stats = receiver.stats(MediaType::Audio);
        assert_eq!(
            json!([
                stats.decrypt_success_count,
                stats.decrypt_failure_count,
                stats.decrypt_attempts,
                stats.decrypt_missing_key_count,
                stats.decrypt_invalid_nonce_count
            ]),
            json!(expected_stats),
            "case {index}"
        );
    }
}

fn fixed(reference: &mut Bridge) {
    reference.call(json!({"op":"init","slot":"cpp","user":22}));
    reference.call(json!({"op":"fixed_media","slot":"cpp","secret":(0u8..16).collect::<Vec<_>>(),"known":[11,22]}));
}
fn sender() -> Sender {
    let sender = Sender::new();
    sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
    sender.execute().unwrap();
    sender
}
fn receiver(now: Instant) -> Receiver {
    let mut receiver = Receiver::new();
    receiver
        .install(std::array::from_fn(|i| i as u8), now, Duration::ZERO)
        .unwrap();
    receiver
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn stricter_trailer_range_validation_preserves_native_passthrough_behavior() {
    use rsdave::{Error, MediaType};
    fn frame(ranges: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; 16]; // Eight media bytes and eight tag bytes.
        frame.push(1);
        frame.extend_from_slice(ranges);
        frame.extend_from_slice(&[(12 + ranges.len()) as u8, 0xfa, 0xfa]);
        frame
    }
    let mut broken_footer = frame(&[8, 1]);
    let at = broken_footer.len() - 3;
    broken_footer[at] = 255;
    let mut overflowing_range = vec![0xff; 9];
    overflowing_range.extend_from_slice(&[1, 1]);
    let cases = [
        ("tag", frame(&[8, 1]), true),
        ("crossing body", frame(&[7, 2]), true),
        ("empty after body", frame(&[9, 0]), true),
        ("nonce bytes", frame(&[16, 1]), true),
        ("entire trailer", frame(&[8, 14]), true),
        ("past whole frame", frame(&[8, 15]), false),
        ("overlap", frame(&[8, 1, 8, 1]), false),
        ("incomplete later range", frame(&[8, 1, 9]), false),
        ("unordered later range", frame(&[8, 1, 0, 0]), false),
        ("range overflow", frame(&overflowing_range), false),
        ("varint overflow", frame(&[0xff; 10]), false),
        ("invalid footer", broken_footer, false),
        ("plain", b"plain range control".to_vec(), false),
    ];
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    for video in [false, true] {
        for passthrough in [false, true] {
            for (name, frame, native_encrypted) in &cases {
                fixed(&mut reference);
                reference.call(json!({"op":"receiver_passthrough","slot":"cpp","user":11,"enabled":passthrough}));
                let now = Instant::now();
                let mut receiver = receiver(now);
                receiver
                    .transition_passthrough(passthrough, now, Duration::ZERO)
                    .unwrap();
                let native = reference.request(
                    &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":video}),
                );
                let rust = if video {
                    receiver.decrypt_video(frame, now)
                } else {
                    receiver.decrypt_opus(frame, now)
                };
                let passed = passthrough && !native_encrypted;
                assert_eq!(
                    native["ok"], passed,
                    "native {name}, video={video}, passthrough={passthrough}"
                );
                assert_eq!(
                    rust.is_ok(),
                    passed,
                    "Rust {name}, video={video}, passthrough={passthrough}: {rust:?}"
                );
                if passed {
                    assert_eq!(rust.unwrap(), *frame);
                    assert_eq!(native["result"]["bytes"], json!(frame));
                } else {
                    assert_eq!(rust, Err(Error::InvalidFrame));
                }
                let stats = receiver.stats(if video {
                    MediaType::Video
                } else {
                    MediaType::Audio
                });
                assert_eq!(stats.passthrough_count, u64::from(passed));
                assert_eq!(stats.decrypt_failure_count, u64::from(!passed));
                assert_eq!(stats.decrypt_attempts, 0);
                let source: &[u8] = b"authenticated after malformed range";
                let packet = if video {
                    sender().encrypt_video(Codec::Vp9, source).unwrap()
                } else {
                    sender().encrypt_opus(source).unwrap()
                };
                let plain = if video {
                    receiver.decrypt_video(&packet, now)
                } else {
                    receiver.decrypt_opus(&packet, now)
                };
                assert_eq!(plain.unwrap(), source);
                assert_eq!(
                    reference.call(
                        json!({"op":"decrypt","slot":"cpp","user":11,"bytes":packet,"video":video})
                    )["bytes"],
                    json!(source)
                );
                let replay = if video {
                    receiver.decrypt_video(&packet, now)
                } else {
                    receiver.decrypt_opus(&packet, now)
                };
                assert_eq!(replay, Err(Error::Replay));
                assert_eq!(
                    reference.request(
                        &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":packet,"video":video})
                    )["ok"],
                    false
                );
            }
        }
    }
    eprintln!(
        "{} native/Rust range rejection and recovery cases passed",
        cases.len() * 4
    );
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn widened_nonce_encodings_match_native_authentication_and_replay() {
    use rsdave::Error;
    fn encode(mut value: u64) -> Vec<u8> {
        let mut output = Vec::new();
        loop {
            let byte = (value & 127) as u8;
            value >>= 7;
            output.push(byte | if value == 0 { 0 } else { 128 });
            if value == 0 {
                return output;
            }
        }
    }
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    for (video, passthrough) in [(false, false), (false, true), (true, false), (true, true)] {
        for original_first in [false, true] {
            for high in [1, 0x8000_0000, u64::from(u32::MAX)] {
                fixed(&mut reference);
                let source: &[u8] = b"independent nonce alias interoperability";
                let original = if video {
                    sender().encrypt_video(Codec::Vp9, source).unwrap()
                } else {
                    sender().encrypt_opus(source).unwrap()
                };
                let body_end = original.len() - usize::from(original[original.len() - 3]);
                let mut alias = original[..body_end + 8].to_vec();
                let metadata = encode((high << 32) | 1);
                alias.extend_from_slice(&metadata);
                alias.extend_from_slice(&[(11 + metadata.len()) as u8, 0xfa, 0xfa]);
                let now = Instant::now();
                let mut receiver = receiver(now);
                if passthrough {
                    receiver
                        .transition_passthrough(true, now, Duration::ZERO)
                        .unwrap();
                    reference.call(
                        json!({"op":"receiver_passthrough","slot":"cpp","user":11,"enabled":true}),
                    );
                }
                let mut damaged = alias.clone();
                damaged[body_end] ^= 1;
                assert_eq!(
                    if video {
                        receiver.decrypt_video(&damaged, now)
                    } else {
                        receiver.decrypt_opus(&damaged, now)
                    },
                    Err(Error::Authentication)
                );
                assert_eq!(
                    reference.request(&json!({"op":"decrypt","slot":"cpp","user":11,"bytes":damaged,"video":video}))["ok"],
                    false
                );
                let frames = if original_first {
                    [&original, &alias]
                } else {
                    [&alias, &original]
                };
                for (index, frame) in frames.into_iter().enumerate() {
                    let rust = if video {
                        receiver.decrypt_video(frame, now)
                    } else {
                        receiver.decrypt_opus(frame, now)
                    };
                    let native = reference.request(
                        &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":video}),
                    );
                    if index == 0 {
                        assert_eq!(rust.unwrap(), source);
                        assert_eq!(native["ok"], true);
                        assert_eq!(native["result"]["bytes"], json!(source));
                    } else {
                        assert_eq!(rust, Err(Error::Replay));
                        assert_eq!(native["ok"], false);
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn safe_h26x_input_boundaries_match_native_ciphertext() {
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    for (codec, name, cases) in [
        (
            Codec::H264,
            "h264",
            vec![
                vec![0x55],
                vec![0, 0, 1],
                vec![0, 0, 1, 0x67],
                vec![0x99, 0, 0, 1, 0x67, 0xaa],
                vec![0, 0, 1, 0x67, 0xaa, 0, 0, 1, 0x68],
                vec![0, 0, 1, 0xec, 0, 0, 1, 0xec],
                vec![0, 0, 0, 1, 0xec],
            ],
        ),
        (
            Codec::H265,
            "h265",
            vec![
                vec![0x55],
                vec![0, 0, 1, 2],
                vec![0, 0, 1, 2, 1],
                vec![0x99, 0, 0, 1, 2, 1, 0xaa],
                vec![0, 0, 1, 2, 1, 0xaa, 0, 0, 1, 2],
            ],
        ),
    ] {
        for source in cases {
            fixed(&mut reference);
            let rust = sender().encrypt_video(codec, &source).unwrap();
            let result =
                reference.call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":source}));
            let native: Vec<u8> = serde_json::from_value(result["bytes"].clone()).unwrap();
            assert_eq!(rust, native, "{name} {source:?}");
            let now = Instant::now();
            let plain = receiver(now).decrypt_video(&rust, now).unwrap();
            let result = reference
                .call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":rust,"video":true}));
            let native: Vec<u8> = serde_json::from_value(result["bytes"].clone()).unwrap();
            assert_eq!(plain, native);
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn authenticated_empty_and_adjacent_ranges_match_native_acceptance() {
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    fixed(&mut reference);
    let source = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    let mut frame = sender().encrypt_video(Codec::Vp8, &source).unwrap();
    let body_end = frame.len() - usize::from(frame[frame.len() - 3]);
    frame.truncate(body_end + 8);
    let metadata = [1, 0, 0, 0, 4, 4, 0, 4, 6, 10, 0];
    frame.extend_from_slice(&metadata);
    frame.extend_from_slice(&[(11 + metadata.len()) as u8, 0xfa, 0xfa]);
    let now = Instant::now();
    assert_eq!(receiver(now).decrypt_video(&frame, now).unwrap(), source);
    let result =
        reference.call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":true}));
    let native: Vec<u8> = serde_json::from_value(result["bytes"].clone()).unwrap();
    assert_eq!(native, source);
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn authenticated_ranges_are_accepted_for_audio_as_well_as_video() {
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    fixed(&mut reference);
    let source = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    let frame = sender().encrypt_video(Codec::Vp8, &source).unwrap();
    let native =
        reference.call(json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":false}));
    assert_eq!(
        serde_json::from_value::<Vec<u8>>(native["bytes"].clone()).unwrap(),
        source
    );
    let now = Instant::now();
    let mut rust = receiver(now);
    assert_eq!(rust.decrypt_opus(&frame, now).unwrap(), source);
    assert_eq!(rust.decrypt_video(&frame, now), Err(rsdave::Error::Replay));
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn h264_normalization_preserves_single_byte_nals() {
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    let mut source = vec![0, 0, 1, 0xec, 0, 0, 1, 0xec];
    for expected in [
        vec![0, 0, 0, 1, 0xec, 0, 0, 0, 1, 0xec],
        vec![0, 0, 0, 1, 0xec, 0, 0, 0, 1, 0xec],
    ] {
        fixed(&mut reference);
        let frame = sender().encrypt_video(Codec::H264, &source).unwrap();
        let native =
            reference.call(json!({"op":"encrypt","slot":"cpp","codec":"h264","bytes":source}));
        assert_eq!(
            frame,
            serde_json::from_value::<Vec<u8>>(native["bytes"].clone()).unwrap()
        );
        let now = Instant::now();
        let plaintext = receiver(now).decrypt_video(&frame, now).unwrap();
        assert_eq!(plaintext, expected);
        source = plaintext;
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn single_byte_h264_nal_matches_native() {
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    fixed(&mut reference);
    let source = vec![0, 0, 1, 0x0a];
    let frame = sender().encrypt_video(Codec::H264, &source).unwrap();
    let native = reference.call(json!({"op":"encrypt","slot":"cpp","codec":"h264","bytes":source}));
    assert_eq!(
        frame,
        serde_json::from_value::<Vec<u8>>(native["bytes"].clone()).unwrap()
    );
    let now = Instant::now();
    assert_eq!(
        receiver(now).decrypt_video(&frame, now).unwrap(),
        [0, 0, 0, 1, 0x0a]
    );
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn av1_header_and_obu_sequences_match_native() {
    let mut native = Bridge::new("reference");
    native.call(json!({"op":"authority","group":1234567890u64}));
    fixed(&mut native);
    let sender = sender();
    let mut cases = Vec::new();
    for header in 0..=u8::MAX {
        for tail in [vec![], vec![0], vec![1, 0xaa], vec![0x80, 0, 0xbb]] {
            cases.push([vec![header], tail.clone()].concat());
            cases.push([vec![0x12, 1, 0xcc, header], tail].concat());
        }
    }
    // Exercise noncanonical, truncated and overlong LEB128 sizes as well as
    // multiple OBUs and payloads that resemble headers.
    for continuation in 0..=11 {
        for last in [0, 1, 2, 0x7f, 0x80, 0xff] {
            for header in [0x02, 0x0a, 0x12, 0x42, 0x7a, 0x0e] {
                let mut bytes = vec![header];
                if header & 4 != 0 {
                    bytes.push(0x81);
                }
                bytes.extend(std::iter::repeat_n(0x80, continuation));
                bytes.extend([last, 0x0a, 0x01, 0xab]);
                cases.push(bytes);
            }
        }
    }
    let mut state = 0x2764_a953u32;
    for length in 0..=64 {
        for _ in 0..64 {
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                bytes.push(state as u8);
            }
            cases.push(bytes);
        }
    }
    let requests: Vec<_> = cases
        .iter()
        .map(|bytes| json!({"op":"encrypt","slot":"cpp","codec":"av1","bytes":bytes}))
        .collect();
    let expected = native.call_many(&requests);
    for (source, encoded) in cases.iter().zip(expected) {
        assert_eq!(
            sender.encrypt_video(Codec::Av1, source).unwrap(),
            serde_json::from_value::<Vec<u8>>(encoded["bytes"].clone()).unwrap(),
            "source={source:02x?}"
        );
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn trailer_ranges_are_rejected_before_authentication_and_preserve_replay_state() {
    use rsdave::{Error, MediaType};
    let mut frames = Vec::new();
    for ranges in [&[8, 1][..], &[7, 2], &[9, 0], &[16, 1], &[8, 14]] {
        let mut frame = vec![0; 16];
        frame.push(1);
        frame.extend_from_slice(ranges);
        frame.extend_from_slice(&[(12 + ranges.len()) as u8, 0xfa, 0xfa]);
        frames.push(frame);
    }
    let sender = Sender::new();
    sender.prepare([9; 16]).unwrap();
    sender.execute().unwrap();
    let valid = sender.encrypt_opus(b"authenticated").unwrap();
    let malformed_count = frames.len();
    frames.extend([valid.clone(), valid]);
    let actions: Vec<_> = frames
        .iter()
        .map(|bytes| json!({"time_ns":0, "bytes":bytes}))
        .collect();
    let mut reference = Bridge::new("reference");
    let native = reference.call(json!({"op":"receive_sequence", "actions":actions}));
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], now, Duration::ZERO).unwrap();
    for (index, frame) in frames.iter().enumerate() {
        let result = receiver.decrypt_opus(frame, now);
        let code = match &result {
            Ok(_) => 0,
            Err(Error::InvalidFrame) if index < malformed_count => 1,
            Err(Error::Replay) => 3,
            other => panic!("unexpected result: {other:?}"),
        };
        assert_eq!(native[index]["code"], code, "case {index}");
        if let Ok(bytes) = result {
            assert_eq!(native[index]["bytes"], json!(bytes));
        }
        let stats = receiver.stats(MediaType::Audio);
        assert_eq!(
            native[index]["stats"],
            json!([
                stats.decrypt_success_count,
                stats.decrypt_failure_count,
                stats.decrypt_attempts + (index + 1).min(malformed_count) as u64,
                stats.decrypt_missing_key_count,
                stats.decrypt_invalid_nonce_count
            ]),
            "case {index}"
        );
    }
}
