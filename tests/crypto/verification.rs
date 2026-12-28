use rsdave::{
    VerificationError, generate_displayable_code, generate_key_fingerprint,
    generate_pairwise_fingerprint, serialize_key,
};

#[test]
fn rust_scrypt_matches_native_for_fingerprint_parameters() {
    let params = scrypt::Params::new(14, 8, 2).unwrap();
    for password in [b"".as_slice(), b"fingerprint", &[0xff; 150]] {
        let salt = [
            0x24, 0xca, 0xb1, 0x7a, 0x7a, 0xf8, 0xec, 0x2b, 0x82, 0xb4, 0x12, 0xb9, 0x2d, 0xab,
            0x19, 0x2e,
        ];
        let mut native = [0; 64];
        let mut rust = [0; 64];
        rsdave_boringssl::scrypt(password, &salt, 14, 8, 2, &mut native).unwrap();
        scrypt::scrypt(password, &salt, &params, &mut rust).unwrap();
        assert_eq!(rust, native);
    }
}

#[test]
fn decimal_codes_preserve_width_and_consume_only_the_requested_bytes() {
    assert_eq!(
        generate_displayable_code(&[255; 7], 7, 7).unwrap(),
        "7927935"
    );
    assert_eq!(
        generate_displayable_code(&[0; 8], 8, 4).unwrap(),
        "00000000"
    );
    assert_eq!(generate_displayable_code(&[1, 2, 255], 2, 1).unwrap(), "12");
    assert_eq!(generate_displayable_code(&[], 0, 7).unwrap(), "");
    assert_eq!(
        generate_displayable_code(&[255; 8], 8, 8).unwrap(),
        "09551615"
    );
    assert_eq!(
        generate_displayable_code(&[255; 30], 30, 5).unwrap(),
        "27775".repeat(6)
    );
    for group in [0, 9, usize::MAX] {
        assert_eq!(
            generate_displayable_code(&[0; 8], 0, group),
            Err(VerificationError::InvalidGroupSize)
        );
    }
    for (length, group) in [(9, 1), (7, 2)] {
        assert_eq!(
            generate_displayable_code(&[0; 8], length, group),
            Err(VerificationError::InvalidLength)
        );
    }
}

#[test]
fn key_fingerprints_encode_full_width_ids_and_validate_the_js_domain() {
    let mut expected = vec![0, 0, 0x80, 0xff, 0];
    expected.extend_from_slice(&[255; 8]);
    assert_eq!(
        generate_key_fingerprint(0, &[0x80, 0xff, 0], u64::MAX).unwrap(),
        expected
    );
    assert_eq!(
        generate_key_fingerprint(1, &[1], 0),
        Err(VerificationError::UnsupportedVersion)
    );
    assert_eq!(
        generate_key_fingerprint(0, &[], 0),
        Err(VerificationError::EmptyKey)
    );
    assert_eq!(
        generate_pairwise_fingerprint(1, &[1], 0, &[2], 1),
        Err(VerificationError::UnsupportedVersion)
    );
    assert_eq!(
        generate_pairwise_fingerprint(0, &[1], 0, &[], 1),
        Err(VerificationError::EmptyKey)
    );
}

#[test]
fn standalone_pairwise_fingerprints_order_peers_and_bind_their_ids() {
    let a = generate_pairwise_fingerprint(0, &[100], 0, &[20], u64::MAX).unwrap();
    assert_eq!(
        a,
        generate_pairwise_fingerprint(0, &[20], u64::MAX, &[100], 0).unwrap()
    );
    assert_ne!(
        a,
        generate_pairwise_fingerprint(0, &[100], 1, &[20], u64::MAX).unwrap()
    );
}

#[test]
fn key_serialization_uses_standard_base64_and_padding() {
    assert_eq!(serialize_key(&[]), "");
    assert_eq!(serialize_key(&[255]), "/w==");
    assert_eq!(serialize_key(&[255, 255]), "//8=");
    assert_eq!(serialize_key(&[251, 255, 255]), "+///");
}

#[test]
#[ignore = "requires Node and npm ci --prefix tests/interop/harness/verification"]
fn verification_helpers_match_executed_official_js() {
    use serde_json::{Value, json};
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
    };
    let mut cases = Vec::new();
    for data in [vec![0u8; 64], vec![255; 64], (0u8..64).collect()] {
        for group in 1..8 {
            for length in [0, group, 4 * group, 8 * group] {
                cases.push((
                    json!({"op":"display","bytes":data,"length":length,"group":group}),
                    Some(json!(
                        generate_displayable_code(&data, length, group).unwrap()
                    )),
                ));
            }
        }
    }
    for (length, group) in [(0, 0), (0, 9), (33, 1), (31, 2)] {
        cases.push((
            json!({"op":"display","bytes":vec![0;32],"length":length,"group":group}),
            None,
        ));
    }
    for size in [1, 2, 33, 65] {
        let data: Vec<_> = (0..size).map(|i| (i * 71 + 203) as u8).collect();
        for user in [0, 1, u64::MAX] {
            cases.push((
                json!({"op":"key","version":0,"bytes":data,"user":user.to_string()}),
                Some(json!(generate_key_fingerprint(0, &data, user).unwrap())),
            ));
        }
    }
    for (version, data) in [(1, vec![1]), (u16::MAX, vec![1]), (0, vec![])] {
        cases.push((
            json!({"op":"key","version":version,"bytes":data,"user":"0"}),
            None,
        ));
        cases.push((json!({"op":"pair","version":version,"bytes":[1],"user":"0","peer":data,"peerUser":"1"}), None));
    }
    for length in (0..=34).chain([255]) {
        let data: Vec<_> = (0..length).map(|i| (i * 53 + 241) as u8).collect();
        cases.push((
            json!({"op":"serialize","bytes":data}),
            Some(json!(serialize_key(&data))),
        ));
    }
    for (a, b) in [
        (vec![100], vec![20]),
        (vec![7; 33], vec![9; 65]),
        (vec![1, 2], vec![1, 2, 3]),
        (vec![255; 65], vec![255; 65]),
    ] {
        for reverse in [false, true] {
            let (a, user_a, b, user_b) = if reverse {
                (&b, u64::MAX, &a, 0)
            } else {
                (&a, 0, &b, u64::MAX)
            };
            let expected = generate_pairwise_fingerprint(0, a, user_a, b, user_b).unwrap();
            cases.push((json!({"op":"pair","version":0,"bytes":a,"user":user_a.to_string(),"peer":b,"peerUser":user_b.to_string()}), Some(json!(expected.to_vec()))));
        }
    }
    let mut child = Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/interop/harness/verification/reference.mjs"
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("install the official JS reference dependencies");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    for (index, (request, expected)) in cases.iter().enumerate() {
        writeln!(input, "{request}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let response: Value =
            serde_json::from_str(&line).expect("official JS returned no response");
        assert_eq!(
            response["ok"],
            expected.is_some(),
            "case {index}: {response}"
        );
        if let Some(expected) = expected {
            assert_eq!(response["result"], *expected, "case {index}");
        }
    }
    // Match native JS for eight-byte groups.
    for (length, expected) in [(0, ""), (8, "09551615")] {
        let request = json!({"op":"display","bytes":vec![255;8],"length":length,"group":8});
        writeln!(input, "{request}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["ok"], true);
        assert_eq!(response["result"], expected);
        assert_eq!(
            generate_displayable_code(&[255; 8], length, 8),
            Ok(expected.to_string())
        );
    }
    drop(input);
    assert!(child.wait().unwrap().success());
    eprintln!("{} cases matched executed official JS helpers", cases.len());
}
