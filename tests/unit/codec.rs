use super::*;

#[test]
fn fragmented_video_bounds_scratch_and_preserves_late_parse_fallback() {
    let mut prepared = Prepared::default();
    for (codec, unit, malformed) in [
        (Codec::H265, &[0, 0, 1, 2, 1, 9][..], &[0, 0, 1, 2][..]),
        (Codec::Av1, &[0x32, 1, 9][..], &[0x32, 5, 9][..]),
    ] {
        let mut source = unit.repeat(10_000);
        prepare(codec, &source, &mut prepared).unwrap();
        assert_eq!(prepared.ranges.len(), wire::MAX_RANGES + 1);
        assert!(prepared.encrypted.len() <= wire::MAX_RANGES);
        assert!(prepared.aad.len() <= 6 * (wire::MAX_RANGES + 1));
        source.extend_from_slice(malformed);
        assert_eq!(prepare(codec, &source, &mut prepared), Ok(Some(0)));
        assert!(prepared.ranges.is_empty());
        assert!(prepared.encrypted.is_empty());
        assert!(prepared.aad.is_empty());
    }
}

#[test]
fn oversized_scratch_is_released_after_sustained_small_frames() {
    let mut prepared = Prepared::default();
    prepared.clear(&vec![1; 2 * 1024 * 1024]);
    prepared.release_oversized();
    assert!(prepared.aad.capacity() >= 2 * 1024 * 1024);
    prepared.reset();
    prepared
        .ranges
        .reserve(2 * 1024 * 1024 / std::mem::size_of::<Range>());
    prepared
        .encrypted
        .reserve(2 * 1024 * 1024 / std::mem::size_of::<Range>());
    prepared.clear(&[1; 32]);
    for _ in 0..255 {
        prepared.release_oversized();
    }
    assert!(prepared.aad.capacity() >= 2 * 1024 * 1024);
    prepared.release_oversized();
    assert_eq!(prepared.aad.capacity(), 0);
    assert_eq!(prepared.ranges.capacity(), 0);
    assert_eq!(prepared.encrypted.capacity(), 0);
}

#[test]
fn alternating_frames_keep_large_scratch() {
    let mut prepared = Prepared::default();
    let large = vec![1; 2 * 1024 * 1024];
    for _ in 0..100 {
        prepared.clear(&large);
        prepared.release_oversized();
        prepared.reset();
        prepared.clear(&[1; 32]);
        prepared.release_oversized();
        assert!(prepared.aad.capacity() >= large.len());
        prepared.reset();
    }
}

#[test]
fn encrypted_spans_borrow_suffixes_and_gather_without_plaintext_storage() {
    let mut prepared = Prepared::default();
    prepared.encrypted(1, 2);
    prepared.encrypted(3, 1);
    prepared.encrypted(5, 1);
    assert_eq!(
        prepared.encrypted,
        [Range { offset: 1, size: 3 }, Range { offset: 5, size: 1 }]
    );
    let mut output = Vec::with_capacity(32);
    let pointer = output.as_ptr();
    prepared.gather(b"abcdef", &mut output);
    assert_eq!(output, b"bcdf");
    assert_eq!(output.as_ptr(), pointer);
    assert_eq!(
        prepare(Codec::H265, &[0, 0, 1, 2, 1, 9, 8], &mut prepared),
        Ok(Some(5))
    );
    let mut empty = Prepared::default();
    assert_eq!(prepare(Codec::H264, &[0x55; 4096], &mut empty), Ok(Some(0)));
    assert!(empty.encrypted.is_empty());
    assert_eq!(empty.encrypted.capacity(), 0);
}

#[test]
fn scanner_matches_bytewise_search_exhaustively() {
    for length in 0..=10u32 {
        for mut pattern in 0..3usize.pow(length) {
            let mut bytes = vec![0; length as usize];
            for byte in &mut bytes {
                *byte = [0, 1, 2][pattern % 3];
                pattern /= 3;
            }
            for from in 0..=bytes.len() {
                let expected = (from..bytes.len().saturating_sub(3))
                    .find(|&at| bytes[at..at + 3] == [0, 0, 1])
                    .map(|at| (at + 3, 3 + usize::from(at > from && bytes[at - 1] == 0)));
                assert_eq!(find_nal(&bytes, from), expected);
            }
            assert_eq!(find_nal(&bytes, usize::MAX), None);
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn finished_h26x_collision_windows_match_native() {
    use serde_json::json;
    let mut reference = reference::Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890}));
    reference.call(json!({"op":"init","slot":"s","user":1}));
    let sender = crate::Sender::new();
    sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
    sender.execute().unwrap();
    for (codec, name, header) in [
        (Codec::H264, "h264", vec![0x65, 0xe0]),
        (Codec::H265, "h265", vec![2, 1]),
    ] {
        for prefix in [&[0, 0, 1][..], &[0, 0, 0, 1][..]] {
            let mut source = prefix.to_vec();
            source.extend_from_slice(&header);
            source.extend(std::iter::repeat_n(0x53, 4096));
            let finished = sender.encrypt_video(codec, &source).unwrap();
            let mut prepared = Prepared::default();
            prepare(codec, &source, &mut prepared).unwrap();
            let native = reference.call(json!({"op":"validate_collisions","slot":"s","codec":name,"bytes":source,"frame":finished}));
            let outcomes: Vec<bool> = serde_json::from_value(native["outcomes"].clone()).unwrap();
            let mut candidate = finished.clone();
            for (at, expected) in outcomes.into_iter().enumerate() {
                candidate.copy_from_slice(&finished);
                candidate[at..at + 3].copy_from_slice(&[0, 0, 1]);
                assert_eq!(
                    prepared.validate_ciphertext(codec, &candidate),
                    expected,
                    "{name}, offset {at}"
                );
            }
        }
    }
}
