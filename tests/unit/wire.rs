use super::*;

#[test]
fn short_leb_encodings_match_the_general_encoder_and_consume_exactly_one_field() {
    let mut buf = Vec::new();
    for value in 0..=16384 {
        buf.clear();
        write_leb(&mut buf, value);
        let (expected, n) = leb_bytes(value);
        assert_eq!(buf, expected[..n]);
        buf.extend_from_slice(&[0, 128, 1]);
        let mut input = buf.as_slice();
        assert_eq!(read_leb(&mut input), Ok(value));
        assert_eq!(input, &[0, 128, 1]);
    }
}

#[test]
fn parsed_range_layout_matches_prefix_detection_including_empty_spans() {
    for a in 0..=8 {
        for b in a..=8 {
            for c in b..=8 {
                for d in c..=8 {
                    let ranges = [
                        Range {
                            offset: a,
                            size: b - a,
                        },
                        Range {
                            offset: c,
                            size: d - c,
                        },
                    ];
                    let mut packet = vec![0; 16];
                    finish(&mut packet, 1, &ranges).unwrap();
                    let mut decoded = Vec::new();
                    let parsed = parse_into(&packet, &mut decoded).unwrap();
                    assert_eq!(parsed.aad_len, (b - a) + (d - c));
                    assert_eq!(
                        parsed.contiguous.then_some(parsed.aad_len),
                        clear_prefix(&ranges)
                    );
                }
            }
        }
    }
}

#[test]
fn tail_interleaving_restores_fragmented_payloads_and_empty_ranges() {
    for length in 0..=64 {
        let body: Vec<_> = (0..length).map(|i| i as u8).collect();
        for stride in 1..=9 {
            let ranges: Vec<_> = (0..length)
                .step_by(stride)
                .map(|offset| Range {
                    offset,
                    size: (stride / 2).min(length - offset),
                })
                .collect();
            let mut aad = Vec::new();
            let mut encrypted = Vec::new();
            split_into(&body, &ranges, &mut aad, &mut encrypted);
            let mut output = aad.clone();
            output.extend_from_slice(&encrypted);
            interleave_from_tail(&mut output, &aad, &ranges);
            assert_eq!(output, body);
        }
    }
}

#[test]
fn reverse_interleaving_preserves_payload_with_overlapping_moves_and_empty_ranges() {
    for length in 0..=64 {
        let body: Vec<_> = (0..length).map(|i| i as u8).collect();
        for stride in 1..=9 {
            let ranges: Vec<_> = (0..length)
                .step_by(stride)
                .map(|offset| Range {
                    offset,
                    size: (stride / 2).min(length - offset),
                })
                .collect();
            let mut aad = Vec::new();
            let mut encrypted = Vec::new();
            split_into(&body, &ranges, &mut aad, &mut encrypted);
            let cipher_len = encrypted.len();
            let mut output = Vec::with_capacity(body.len());
            output.extend_from_slice(&encrypted);
            let pointer = output.as_ptr();
            interleave_in_place(&mut output, &aad, &ranges, cipher_len);
            assert_eq!(output, body);
            assert_eq!(output.as_ptr(), pointer);
            output[..cipher_len].copy_from_slice(&encrypted);
            interleave_in_place(&mut output, &aad, &ranges, cipher_len);
            assert_eq!(output, body);
        }
    }
}

#[test]
fn common_clear_prefixes_do_not_allocate_range_storage() {
    for size in [1, 10] {
        let mut frame = vec![0; size + 8]; // Body and authentication tag.
        let expected = [Range { offset: 0, size }];
        finish(&mut frame, 128, &expected).unwrap();
        let mut scratch = Vec::new();
        let parsed = parse_into(&frame, &mut scratch).unwrap();
        assert_eq!(parsed.ranges, expected);
        assert_eq!(parsed.aad_len, size);
        assert!(parsed.contiguous);
        assert_eq!(scratch.capacity(), 0);
    }
}

#[test]
fn reused_ranges_reset_after_partial_parse_and_keep_their_allocation() {
    let mut frame = vec![0; 32];
    let expected = [Range { offset: 0, size: 2 }, Range { offset: 4, size: 3 }];
    finish(&mut frame, 17, &expected).unwrap();
    let mut ranges = Vec::new();
    assert_eq!(parse_into(&frame, &mut ranges).unwrap().ranges, expected);
    let pointer = ranges.as_ptr();
    let mut malformed = frame.clone();
    let length = malformed.len();
    malformed[length - 4] = 0x80;
    assert_eq!(
        parse_into(&malformed, &mut ranges),
        Err(ParseError::NotEncrypted)
    );
    assert_eq!(parse_into(&frame, &mut ranges).unwrap().ranges, expected);
    assert_eq!(ranges.as_ptr(), pointer);
    let mut empty = vec![0; 8];
    finish(&mut empty, 18, &[]).unwrap();
    assert!(parse_into(&empty, &mut ranges).unwrap().ranges.is_empty());
    assert_eq!(ranges.as_ptr(), pointer);
}

#[test]
fn exact_nonce_layout_and_footer_capacity_boundary() {
    assert_eq!(nonce(0x04030201), [0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
    let ranges = vec![Range { offset: 0, size: 0 }; 121];
    let mut frame = vec![0; 8];
    finish(&mut frame, 128, &ranges).unwrap();
    assert_eq!(frame[frame.len() - 3], 255);
    assert_eq!(parse_into(&frame, &mut Vec::new()).unwrap().ranges, ranges);
    let original = frame.clone();
    let oversized = vec![Range { offset: 0, size: 0 }; 122];
    assert_eq!(
        finish(&mut frame, 128, &oversized),
        Err(Error::FrameTooLarge)
    );
    assert_eq!(frame, original);
    for value in [0, 127, 128, u32::MAX as u64, u64::MAX] {
        let (bytes, size) = leb_bytes(value);
        let mut rest = &bytes[..size];
        assert_eq!(read_leb(&mut rest), Ok(value));
        assert!(rest.is_empty());
    }
}
#[test]
fn nonce_boundaries_narrowing_and_malformed_varints() {
    for nonce in [0, 1, 127, 128, 16383, 16384, 0x00ff_ffff, u32::MAX] {
        let mut frame = vec![0; 8];
        finish(&mut frame, nonce, &[]).unwrap();
        assert_eq!(parse_into(&frame, &mut Vec::new()).unwrap().nonce, nonce);
    }
    for value in [u64::from(u32::MAX) + 1, 1 + (1u64 << 32), u64::MAX] {
        let mut frame = vec![0; 8];
        write_leb(&mut frame, value);
        let length = frame.len() + 3;
        frame.extend_from_slice(&[length as u8, 0xfa, 0xfa]);
        assert_eq!(
            parse_into(&frame, &mut Vec::new()).unwrap().nonce,
            value as u32
        );
    }
    for bytes in [&[0x80; 10][..], &[0x80][..], &[0xff; 10][..]] {
        let mut frame = vec![0; 8];
        frame.extend_from_slice(bytes);
        frame.extend_from_slice(&[(11 + bytes.len()) as u8, 0xfa, 0xfa]);
        assert_eq!(
            parse_into(&frame, &mut Vec::new()),
            Err(ParseError::NotEncrypted)
        );
    }
}

#[test]
fn ranges_must_end_within_the_media_payload() {
    fn frame(ranges: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; 16];
        frame.push(1);
        frame.extend_from_slice(ranges);
        frame.extend_from_slice(&[(12 + ranges.len()) as u8, 0xfa, 0xfa]);
        frame
    }
    for ranges in [&[8, 1][..], &[9, 0], &[7, 2], &[16, 1]] {
        assert_eq!(
            parse_into(&frame(ranges), &mut Vec::new()),
            Err(ParseError::InvalidFrame)
        );
    }
    for ranges in [&[8, 15][..], &[8, 1, 8, 1], &[8, 1, 9], &[8, 1, 0, 0]] {
        assert_eq!(
            parse_into(&frame(ranges), &mut Vec::new()),
            Err(ParseError::NotEncrypted)
        );
    }
    for ranges in [&[8, 0][..], &[7, 1]] {
        assert_eq!(
            parse_into(&frame(ranges), &mut Vec::new())
                .unwrap()
                .body
                .len(),
            8
        );
    }
}
