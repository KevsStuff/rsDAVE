use mls_rs_core::identity::CertificateChain;
use rsdave::session::Session;
use serde_json::json;
#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;
type CurveCase = (&'static str, &'static [u8], [&'static [u8]; 3]);

fn cases() -> [CurveCase; 11] {
    [
        (
            "p224",
            include_bytes!("vectors/x509_p224_root.der"),
            [
                include_bytes!("vectors/x509_p224_sha256.der"),
                include_bytes!("vectors/x509_p224_sha384.der"),
                include_bytes!("vectors/x509_p224_sha512.der"),
            ],
        ),
        (
            "p384",
            include_bytes!("vectors/x509_p384_root.der"),
            [
                include_bytes!("vectors/x509_p384_sha256.der"),
                include_bytes!("vectors/x509_p384_sha384.der"),
                include_bytes!("vectors/x509_p384_sha512.der"),
            ],
        ),
        (
            "p521",
            include_bytes!("vectors/x509_p521_root.der"),
            [
                include_bytes!("vectors/x509_p521_sha256.der"),
                include_bytes!("vectors/x509_p521_sha384.der"),
                include_bytes!("vectors/x509_p521_sha512.der"),
            ],
        ),
        (
            "secp256k1-explicit",
            include_bytes!("vectors/x509_explicit_secp256k1_root.der"),
            [include_bytes!("vectors/x509_explicit_secp256k1_leaf.der"); 3],
        ),
        (
            "brainpoolP256r1-explicit",
            include_bytes!("vectors/x509_explicit_brainpoolP256r1_root.der"),
            [include_bytes!("vectors/x509_explicit_brainpoolP256r1_leaf.der"); 3],
        ),
        (
            "brainpoolP256t1-explicit",
            include_bytes!("vectors/x509_explicit_brainpoolP256t1_root.der"),
            [include_bytes!("vectors/x509_explicit_brainpoolP256t1_leaf.der"); 3],
        ),
        (
            "brainpoolP384r1-explicit",
            include_bytes!("vectors/x509_explicit_brainpoolP384r1_root.der"),
            [include_bytes!("vectors/x509_explicit_brainpoolP384r1_leaf.der"); 3],
        ),
        (
            "brainpoolP384t1-explicit",
            include_bytes!("vectors/x509_explicit_brainpoolP384t1_root.der"),
            [include_bytes!("vectors/x509_explicit_brainpoolP384t1_leaf.der"); 3],
        ),
        (
            "p256-explicit",
            include_bytes!("vectors/x509_explicitP256_root.der"),
            [
                include_bytes!("vectors/x509_explicitP256_sha256.der"),
                include_bytes!("vectors/x509_explicitP256_sha384.der"),
                include_bytes!("vectors/x509_explicitP256_sha512.der"),
            ],
        ),
        (
            "p384-explicit",
            include_bytes!("vectors/x509_p384_explicit_root.der"),
            [
                include_bytes!("vectors/x509_p384_explicit_sha256.der"),
                include_bytes!("vectors/x509_p384_explicit_sha384.der"),
                include_bytes!("vectors/x509_p384_explicit_sha512.der"),
            ],
        ),
        (
            "p521-explicit",
            include_bytes!("vectors/x509_p521_explicit_root.der"),
            [
                include_bytes!("vectors/x509_p521_explicit_sha256.der"),
                include_bytes!("vectors/x509_p521_explicit_sha384.der"),
                include_bytes!("vectors/x509_p521_explicit_sha512.der"),
            ],
        ),
    ]
}

#[test]
fn named_curve_boundaries_and_tampering() {
    for (name, root, leaves) in cases() {
        let expected = name != "p224";
        assert_eq!(
            rsdave_boringssl::validate_x509_chain(&[root]).is_ok(),
            expected
        );
        for leaf in leaves {
            assert_eq!(
                rsdave_boringssl::validate_x509_chain(&[leaf, root]).is_ok(),
                expected
            );
            let mut bad = leaf.to_vec();
            *bad.last_mut().unwrap() ^= 1;
            assert!(rsdave_boringssl::validate_x509_chain(&[bad.as_slice(), root]).is_err());
        }
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn curves_match_native() {
    let auth = mls::Authority::new(123);
    let mut reference = bridge::Bridge::new("reference");
    reference.call(json!({"op":"authority","group":123}));
    reference.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases() {
        for leaf in std::iter::once(None).chain(leaves.iter().map(|v| Some(*v))) {
            let mut certs = Vec::new();
            if let Some(leaf) = leaf {
                certs.push(leaf.to_vec())
            };
            certs.push(root.to_vec());
            let credential = CertificateChain::from(certs).into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b = reference.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
                ["ok"]
                .as_bool()
                .unwrap();
            println!("{name} chain={} rust={a} native={b}", leaf.is_some());
            assert_eq!(a, b);
            assert_eq!(a, name != "p224");
        }
    }
}

fn read(input: &[u8]) -> (u8, &[u8], usize) {
    let tag = input[0];
    let mut header = 2;
    let mut len = usize::from(input[1]);
    if len & 0x80 != 0 {
        let count = len & 0x7f;
        assert!(count > 0 && count <= std::mem::size_of::<usize>());
        len = 0;
        for &byte in &input[2..2 + count] {
            len = len * 256 + usize::from(byte);
        }
        header += count;
    }
    (tag, &input[header..header + len], header + len)
}

fn children(input: &[u8]) -> Vec<Vec<u8>> {
    let mut input = input;
    let mut out = Vec::new();
    while !input.is_empty() {
        let (_, _, end) = read(input);
        out.push(input[..end].to_vec());
        input = &input[end..];
    }
    out
}

fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        let length = body.len().to_be_bytes();
        let first = length.iter().position(|&b| b != 0).unwrap();
        out.push(0x80 | (length.len() - first) as u8);
        out.extend_from_slice(&length[first..]);
    }
    out.extend_from_slice(body);
    out
}

fn contents(input: &[u8], tag: u8) -> &[u8] {
    let (actual, body, end) = read(input);
    assert_eq!(actual, tag);
    assert_eq!(end, input.len());
    body
}

fn explicit_cofactor(root: &[u8], value: Option<u8>) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    assert_eq!(params.last().unwrap().as_slice(), &[2, 1, 1]);
    params.pop();
    if let Some(v) = value {
        params.push(vec![2, 1, v]);
    }
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_cofactors_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for cofactor in std::iter::once(None).chain((0..=127).map(Some)) {
            let credential =
                CertificateChain::from(vec![leaves[0].to_vec(), explicit_cofactor(root, cofactor)])
                    .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert_eq!((a, b), (true, true), "{name} {cofactor:?}");
        }
    }
}

fn explicit_bad_parameter(root: &[u8], parameter: usize) -> Vec<u8> {
    let normalized = explicit_cofactor(root, Some(0));
    let mut cert = children(contents(&normalized, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    if parameter == 3 {
        let header = params[3].len() - contents(&params[3], 4).len();
        params[3][header + 1] ^= 2;
    } else {
        *params[parameter].last_mut().unwrap() ^= 2;
    }
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn corrupted_explicit_order_with_nonstandard_cofactor_matches_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        let corrupted = explicit_bad_parameter(root, 4);
        let credential =
            CertificateChain::from(vec![leaves[0].to_vec(), corrupted]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let local = rust.set_external_sender(&external).is_ok();
        let reference = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        println!("{name} bad order: rust={local} native={reference}");
        assert!(!local && !reference);
    }
}

#[test]
fn explicit_cofactor_matching_preserves_curve_validation() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for value in [None, Some(0), Some(2), Some(127)] {
            let root = explicit_cofactor(root, value);
            for leaf in leaves {
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[leaf, root.as_slice()]).is_ok(),
                    "{name} {value:?}"
                );
                let mut bad = leaf.to_vec();
                *bad.last_mut().unwrap() ^= 1;
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[bad.as_slice(), root.as_slice()])
                        .is_err()
                );
            }
        }
        let bad = explicit_bad_parameter(root, 4);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[leaves[0], bad.as_slice()]).is_err(),
            "{name} invalid order"
        );
        let bad_generator = explicit_bad_parameter(root, 3);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[leaves[0], bad_generator.as_slice()]).is_err(),
            "{name} invalid generator"
        );
    }
}

fn explicit_cofactor_bytes(root: &[u8], value: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    assert_eq!(params.last().unwrap().as_slice(), &[2, 1, 1]);
    *params.last_mut().unwrap() = wrap(2, value);
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn multibyte_explicit_cofactors_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for cofactor in [
            &[0, 128][..],
            &[0, 255],
            &[1, 0],
            &[0, 128, 0, 0, 0],
            &[127, 255, 255, 255, 255, 255, 255, 255],
            &[127; 16],
            &[127; 32],
            &[127; 64],
            &[127; 128],
            &[127; 255],
        ] {
            let credential = CertificateChain::from(vec![
                leaves[0].to_vec(),
                explicit_cofactor_bytes(root, cofactor),
            ])
            .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert!(a && b, "{name} cofactor={cofactor:02x?}");
        }
    }
}

#[test]
fn malformed_explicit_cofactors_are_rejected_safely() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for value in [&[][..], &[0, 0], &[0, 1], &[0, 0x7f], &[0x80], &[0xff]] {
            let root = explicit_cofactor_bytes(root, value);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], root.as_slice()]).is_err(),
                "{name} {value:02x?}"
            );
        }
    }
}

fn explicit_generator(root: &[u8], hybrid: bool, parity_flip: bool) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let point = contents(&params[3], 4);
    assert_eq!(point[0], 4);
    let width = (point.len() - 1) / 2;
    let prefix =
        (if hybrid { 6 } else { 2 }) | ((point[point.len() - 1] & 1) ^ u8::from(parity_flip));
    let mut encoded = vec![prefix];
    encoded.extend_from_slice(if hybrid {
        &point[1..]
    } else {
        &point[1..1 + width]
    });
    params[3] = wrap(4, &encoded);
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
fn equivalent_generators_preserve_signature_and_curve_validation() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for hybrid in [false, true] {
            let altered_order = explicit_bad_parameter(root, 4);
            let altered_order = explicit_generator(&altered_order, hybrid, false);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], altered_order.as_slice()])
                    .is_err(),
                "{name} modified order"
            );
            let altered_generator = explicit_bad_parameter(root, 3);
            let altered_generator = explicit_generator(&altered_generator, hybrid, false);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], altered_generator.as_slice()])
                    .is_err(),
                "{name} modified generator"
            );
            for cofactor in [&[1][..], &[0, 128], &[127; 255]] {
                let root = explicit_cofactor_bytes(root, cofactor);
                let encoded = explicit_generator(&root, hybrid, false);
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[leaves[0], encoded.as_slice()]).is_ok(),
                    "{name}"
                );
                let mut bad_sig = leaves[0].to_vec();
                *bad_sig.last_mut().unwrap() ^= 1;
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[
                        bad_sig.as_slice(),
                        encoded.as_slice()
                    ])
                    .is_err()
                );
                let invalid = explicit_generator(&root, hybrid, true);
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[leaves[0], invalid.as_slice()])
                        .is_err(),
                    "{name} wrong parity"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn equivalent_generators_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for hybrid in [false, true] {
            for flip in if hybrid {
                &[false][..]
            } else {
                &[false, true][..]
            } {
                for cofactor in [&[1][..], &[0, 128], &[127; 255]] {
                    let root = explicit_cofactor_bytes(root, cofactor);
                    let root = explicit_generator(&root, hybrid, *flip);
                    let credential =
                        CertificateChain::from(vec![leaves[0].to_vec(), root]).into_credential();
                    let external = mls::external(&auth.public, &credential);
                    let actual = rust.set_external_sender(&external).is_ok();
                    let reference = native
                        .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                        .as_bool()
                        .unwrap();
                    assert_eq!(
                        (actual, reference),
                        (!flip, !flip),
                        "{name} hybrid={hybrid} flip={flip}"
                    );
                }
            }
        }
    }
}

fn explicit_curve_seed(root: &[u8], seed: Option<&[u8]>) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let mut curve = children(contents(&params[2], 0x30));
    curve.truncate(2);
    if let Some(seed) = seed {
        curve.push(wrap(3, seed));
    }
    params[2] = wrap(0x30, &curve.concat());
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_curve_seed_variants_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for seed in [
            None,
            Some(&[0, 0x42][..]),
            Some(&[0, 0xaa, 0xbb, 0xcc][..]),
            Some(&[3, 0xa0][..]),
            Some(&[7, 0x80][..]),
            Some(&[1, 0x43][..]),
            Some(&[7, 0xff][..]),
            Some(&[0; 256][..]),
        ] {
            let credential =
                CertificateChain::from(vec![leaves[0].to_vec(), explicit_curve_seed(root, seed)])
                    .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert!(a && b, "{name} seed={seed:02x?}");
        }
    }
}

fn explicit_curve_padded_coefficients(root: &[u8], trim: bool) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let mut curve = children(contents(&params[2], 0x30));
    for c in &mut curve[..2] {
        let bytes = contents(c, 4);
        let altered = if trim {
            let first = bytes
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(bytes.len() - 1);
            bytes[first..].to_vec()
        } else {
            [vec![0], bytes.to_vec()].concat()
        };
        *c = wrap(4, &altered);
    }
    params[2] = wrap(0x30, &curve.concat());
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_curve_coefficient_padding_matches_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for trim in [false, true] {
            let credential = CertificateChain::from(vec![
                leaves[0].to_vec(),
                explicit_curve_padded_coefficients(root, trim),
            ])
            .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert!(a && b, "{name} trim={trim}");
        }
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn empty_zero_coefficient_matches_native() {
    let auth = mls::Authority::new(123);
    let root = cases()
        .into_iter()
        .find(|c| c.0 == "secp256k1-explicit")
        .unwrap();
    let mut cert = children(contents(root.1, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let mut curve = children(contents(&params[2], 0x30));
    curve[0] = wrap(4, &[]);
    params[2] = wrap(0x30, &curve.concat());
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    let altered = wrap(0x30, &cert.concat());
    let credential = CertificateChain::from(vec![root.2[0].to_vec(), altered]).into_credential();
    let external = mls::external(&auth.public, &credential);
    let mut rust = Session::new(123, 11).unwrap();
    let a = rust.set_external_sender(&external).is_ok();
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let b = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
        .as_bool()
        .unwrap();
    assert!(a && b);
}

#[test]
#[ignore = "requires native libdave bridge"]
fn zero_coefficient_encoded_as_prime_matches_native() {
    let auth = mls::Authority::new(123);
    let root = cases()
        .into_iter()
        .find(|c| c.0 == "secp256k1-explicit")
        .unwrap();
    let mut cert = children(contents(root.1, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let field = children(contents(&params[1], 0x30));
    let prime = contents(&field[1], 2);
    let prime = prime.strip_prefix(&[0]).unwrap_or(prime);
    let mut curve = children(contents(&params[2], 0x30));
    curve[0] = wrap(4, prime);
    params[2] = wrap(0x30, &curve.concat());
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    let altered = wrap(0x30, &cert.concat());
    let credential = CertificateChain::from(vec![root.2[0].to_vec(), altered]).into_credential();
    let external = mls::external(&auth.public, &credential);
    let mut rust = Session::new(123, 11).unwrap();
    let a = rust.set_external_sender(&external).is_ok();
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let b = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
        .as_bool()
        .unwrap();
    assert!(a && b);
}

fn explicit_coefficients_plus_prime(root: &[u8], alter: bool) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let field = children(contents(&params[1], 0x30));
    let prime = contents(&field[1], 2);
    let prime = prime.strip_prefix(&[0]).unwrap_or(prime);
    let mut curve = children(contents(&params[2], 0x30));
    for (index, coefficient) in curve[..2].iter_mut().enumerate() {
        let original = contents(coefficient, 4);
        let len = original.len().max(prime.len());
        let mut sum = vec![0; len + 1];
        let mut carry = u16::from(alter && index == 0);
        for i in 0..len {
            let a = original
                .len()
                .checked_sub(i + 1)
                .map_or(0, |j| u16::from(original[j]));
            let b = prime
                .len()
                .checked_sub(i + 1)
                .map_or(0, |j| u16::from(prime[j]));
            let value = a + b + carry;
            sum[len - i] = value as u8;
            carry = value >> 8;
        }
        sum[0] = carry as u8;
        *coefficient = wrap(4, sum.strip_prefix(&[0]).unwrap_or(&sum));
    }
    params[2] = wrap(0x30, &curve.concat());
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
fn coefficients_reduced_modulo_prime_remain_validated() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        let equivalent = explicit_coefficients_plus_prime(root, false);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[leaves[0], equivalent.as_slice()]).is_ok(),
            "{name}"
        );
        let altered = explicit_coefficients_plus_prime(root, true);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[leaves[0], altered.as_slice()]).is_err(),
            "{name} altered coefficient"
        );
    }
}
#[test]
#[ignore = "requires native libdave bridge"]
fn coefficients_reduced_modulo_prime_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        let credential = CertificateChain::from(vec![
            leaves[0].to_vec(),
            explicit_coefficients_plus_prime(root, false),
        ])
        .into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let reference = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert!(actual && reference, "{name}");
    }
}

fn combined_explicit_variants(root: &[u8], invalid: bool) -> Vec<u8> {
    let root = explicit_coefficients_plus_prime(root, invalid);
    let root = explicit_curve_seed(&root, Some(&[0, 0x42]));
    let root = explicit_cofactor_bytes(&root, &[0, 128]);
    explicit_generator(&root, true, false)
}
#[test]
fn combined_explicit_variants_preserve_curve_validation() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        let good = combined_explicit_variants(root, false);
        let bad = combined_explicit_variants(root, true);
        assert!(
            rsdave_boringssl::validate_x509_chain(&[leaves[0], good.as_slice()]).is_ok(),
            "{name}"
        );
        assert!(
            rsdave_boringssl::validate_x509_chain(&[leaves[0], bad.as_slice()]).is_err(),
            "{name}"
        );
    }
}
#[test]
#[ignore = "requires native libdave bridge"]
fn combined_explicit_variants_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        let credential = CertificateChain::from(vec![
            leaves[0].to_vec(),
            combined_explicit_variants(root, false),
        ])
        .into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let reference = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert!(actual && reference, "{name}");
    }
}

#[test]
fn seed_and_coefficient_variants_preserve_signature_validation() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for seed in [
            None,
            Some(&[0, 0x42][..]),
            Some(&[1, 0x43][..]),
            Some(&[0; 256][..]),
        ] {
            let root = explicit_curve_seed(root, seed);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], root.as_slice()]).is_ok(),
                "{name}"
            );
            let mut bad = leaves[0].to_vec();
            *bad.last_mut().unwrap() ^= 1;
            assert!(
                rsdave_boringssl::validate_x509_chain(&[bad.as_slice(), root.as_slice()]).is_err(),
                "{name}"
            );
        }
        for trim in [false, true] {
            let root = explicit_curve_padded_coefficients(root, trim);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], root.as_slice()]).is_ok(),
                "{name}"
            );
        }
    }
}

fn explicit_order_ber_length(root: &[u8], extra_zero: bool) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let order = contents(&params[4], 2);
    assert!(order.len() < 128);
    let mut encoded = if extra_zero {
        vec![2, 0x82, 0, order.len() as u8]
    } else {
        vec![2, 0x81, order.len() as u8]
    };
    encoded.extend_from_slice(order);
    params[4] = encoded;
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_order_ber_length_matches_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for extra in [false, true] {
            let credential = CertificateChain::from(vec![
                leaves[0].to_vec(),
                explicit_order_ber_length(root, extra),
            ])
            .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert!(a && b, "{name} extra={extra}");
        }
    }
}

fn explicit_prime_ber_length(root: &[u8], extra_zero: bool) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let mut field = children(contents(&params[1], 0x30));
    let prime = contents(&field[1], 2);
    assert!(prime.len() < 128);
    let mut encoded = if extra_zero {
        vec![2, 0x82, 0, prime.len() as u8]
    } else {
        vec![2, 0x81, prime.len() as u8]
    };
    encoded.extend_from_slice(prime);
    field[1] = encoded;
    params[1] = wrap(0x30, &field.concat());
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_prime_ber_length_matches_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for extra in [false, true] {
            let credential = CertificateChain::from(vec![
                leaves[0].to_vec(),
                explicit_prime_ber_length(root, extra),
            ])
            .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert!(a && b, "{name} extra={extra}");
        }
    }
}

fn explicit_component_ber_length(root: &[u8], index: usize) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    let (tag, body, end) = read(&params[index]);
    assert_eq!(end, params[index].len());
    assert!(body.len() < 256);
    let mut encoded = vec![tag, 0x82, 0, body.len() as u8];
    encoded.extend_from_slice(body);
    params[index] = encoded;
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_component_ber_lengths_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for index in 0..6 {
            let credential = CertificateChain::from(vec![
                leaves[0].to_vec(),
                explicit_component_ber_length(root, index),
            ])
            .into_credential();
            let external = mls::external(&auth.public, &credential);
            let a = rust.set_external_sender(&external).is_ok();
            let b =
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
            assert!(a && b, "{name} component={index} rust={a} native={b}");
        }
    }
}

#[test]
fn ber_lengths_do_not_weaken_explicit_curve_validation() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for extra in [false, true] {
            for good in [
                explicit_order_ber_length(root, extra),
                explicit_prime_ber_length(root, extra),
            ] {
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[leaves[0], good.as_slice()]).is_ok(),
                    "{name}"
                );
                let mut bad_signature = leaves[0].to_vec();
                *bad_signature.last_mut().unwrap() ^= 1;
                assert!(
                    rsdave_boringssl::validate_x509_chain(&[
                        bad_signature.as_slice(),
                        good.as_slice()
                    ])
                    .is_err()
                );
            }
            let bad_order = explicit_order_ber_length(&explicit_bad_parameter(root, 4), extra);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], bad_order.as_slice()]).is_err(),
                "{name} bad order"
            );
            let bad_prime = explicit_prime_ber_length(&explicit_bad_parameter(root, 1), extra);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], bad_prime.as_slice()]).is_err(),
                "{name} bad prime"
            );
        }
    }
}

fn explicit_curve_version(root: &[u8], version: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let mut params = children(contents(&alg[1], 0x30));
    params[0] = wrap(2, version);
    alg[1] = wrap(0x30, &params.concat());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn explicit_curve_versions_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for version in [&[0][..], &[1], &[2], &[3], &[4], &[0xff], &[0, 0x80]] {
            let root = explicit_curve_version(root, version);
            let credential =
                CertificateChain::from(vec![leaves[0].to_vec(), root]).into_credential();
            let external = mls::external(&auth.public, &credential);
            let actual = rust.set_external_sender(&external).is_ok();
            let expected = native
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                .as_bool()
                .unwrap();
            assert!(
                actual && expected,
                "{name} version={version:?} rust={actual} native={expected}"
            );
        }
    }
}

#[test]
fn explicit_curve_versions_preserve_signature_validation() {
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        for version in [&[0][..], &[2], &[0xff], &[0, 0x80]] {
            let root = explicit_curve_version(root, version);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], &root]).is_ok(),
                "{name}"
            );
            let bad_curve = explicit_bad_parameter(&root, 4);
            assert!(
                rsdave_boringssl::validate_x509_chain(&[leaves[0], &bad_curve]).is_err(),
                "{name} altered order"
            );
            let mut bad_leaf = leaves[0].to_vec();
            *bad_leaf.last_mut().unwrap() ^= 1;
            assert!(
                rsdave_boringssl::validate_x509_chain(&[&bad_leaf, &root]).is_err(),
                "{name}"
            );
        }
    }
}

fn root_name_value(root: &[u8], subject: bool, tag: u8, body: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let version = usize::from(tbs[0][0] == 0xa0);
    let index = if subject { 4 } else { 2 } + version;
    let mut name = children(contents(&tbs[index], 0x30));
    let mut set = children(contents(&name[0], 0x31));
    let mut entry = children(contents(&set[0], 0x30));
    entry[1] = wrap(tag, body);
    set[0] = wrap(0x30, &entry.concat());
    name[0] = wrap(0x31, &set.concat());
    tbs[index] = wrap(0x30, &name.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_name_encodings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for subject in [false, true] {
        for tag in [7, 8, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20, 22, 28, 29, 30] {
            for body in [&b"abc"[..], &b"a\0b"[..], &b""[..], &b"\0abc"[..]] {
                let cert = root_name_value(root, subject, tag, body);
                let credential = CertificateChain::from(vec![cert]).into_credential();
                let external = mls::external(&auth.public, &credential);
                let actual = rust.set_external_sender(&external).is_ok();
                let expected = native
                    .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
                assert_eq!(
                    actual, expected,
                    "subject={subject} tag={tag} body={body:?}"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn constructed_signature_bit_strings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| !c.0.ends_with("explicit")) {
        let mut cert = children(contents(leaves[0], 0x30));
        let bits = contents(&cert[2], 3);
        assert_eq!(bits[0], 0);
        let split = bits.len() / 2;
        let first = wrap(3, &[&[0], &bits[1..split]].concat());
        let second = wrap(3, &[&[0], &bits[split..]].concat());
        cert[2] = wrap(0x23, &[first, second].concat());
        let cert = wrap(0x30, &cert.concat());
        let credential = CertificateChain::from(vec![cert, root.to_vec()]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}

fn root_time_value(root: &[u8], tag: u8, body: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let index = 3 + usize::from(tbs[0][0] == 0xa0);
    let mut validity = children(contents(&tbs[index], 0x30));
    validity[0] = wrap(tag, body);
    tbs[index] = wrap(0x30, &validity.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_time_encodings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let root = include_bytes!("vectors/x509_root.der");
    for (tag, body) in [
        (23, "250101000000Z"),
        (23, "2501010000Z"),
        (23, "250101000000+0100"),
        (23, "250101000000-0100"),
        (23, "250101000000"),
        (23, "250231000000Z"),
        (23, "250101240000Z"),
        (23, "250101006000Z"),
        (24, "20250101000000Z"),
        (24, "202501010000Z"),
        (24, "20250101000000.1Z"),
        (24, "20250101000000+0100"),
        (24, "20250229000000Z"),
        (24, "20240229000000Z"),
        (23, "2501010000+0100"),
        (23, "2501010000.1Z"),
        (23, "250101000060Z"),
        (23, "250101000000+2400"),
        (23, "250101000000+0060"),
        (24, "202501010000.1Z"),
        (24, "20250101000000,1Z"),
        (24, "20250101000000.Z"),
        (24, "20250101000000.123456Z"),
        (24, "20250101000000.1+0100"),
        (24, "20250101000000-2359"),
        (24, "20250101000000+1200"),
        (24, "20250101000000+1259"),
        (24, "20250101000000+1300"),
        (24, "20250101000000+1400"),
        (24, "20250101000000+1500"),
        (24, "20250101000000+1900"),
        (24, "20250101000000+2000"),
        (24, "20250101000000-1200"),
        (24, "20250101000000-1300"),
        (24, "20250101000000-1400"),
        (24, "20250101000000+2400"),
        (24, "00000101000000Z"),
        (24, "99991231235959Z"),
        (23, "250101000000z"),
        (23, "250101000000Zextra"),
    ] {
        let cert = root_time_value(root, tag, body.as_bytes());
        let credential = CertificateChain::from(vec![cert.clone()]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        let actual = rsdave_boringssl::validate_x509_chain(&[cert]).is_ok();
        assert_eq!(actual, expected, "tag={tag} body={body}");
    }
}

fn explicit_parameters_indefinite(root: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    let body = contents(&alg[1], 0x30);
    alg[1] = [&[0x30, 0x80][..], body, &[0, 0]].concat();
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn indefinite_explicit_parameters_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root, leaves) in cases().into_iter().filter(|c| c.0.ends_with("explicit")) {
        let root = explicit_parameters_indefinite(root);
        let credential = CertificateChain::from(vec![leaves[0].to_vec(), root]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}

fn root_spki_parameter(root: &[u8], parameter: Option<&[u8]>) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    alg.truncate(1);
    if let Some(value) = parameter {
        alg.push(value.to_vec());
    }
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn public_key_algorithm_parameters_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for (name, root) in [
        (
            "rsa",
            include_bytes!("vectors/x509_rsa_root.der").as_slice(),
        ),
        (
            "ed25519",
            include_bytes!("vectors/x509_ber_ed25519_root.der").as_slice(),
        ),
    ] {
        for parameter in [
            None,
            Some(&[5, 0][..]),
            Some(&[2, 1, 1]),
            Some(&[4, 1, 1]),
            Some(&[0x30, 0]),
        ] {
            if name == "ed25519" && parameter.is_some() {
                // The native bridge terminates on Ed25519 parameters.
                continue;
            }
            let cert = root_spki_parameter(root, parameter);
            let credential = CertificateChain::from(vec![cert]).into_credential();
            let external = mls::external(&auth.public, &credential);
            let actual = rust.set_external_sender(&external).is_ok();
            let expected = native
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                .as_bool()
                .unwrap();
            assert_eq!(actual, expected, "{name} parameter={parameter:?}");
        }
    }
}

fn root_spki_append(root: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let bits = contents(&spki[1], 3);
    spki[1] = wrap(3, &[bits, tail].concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn rsa_public_key_trailing_bytes_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_rsa_root.der");
    for tail in [&[][..], &[0], &[0, 0], &[5, 0], &[1, 2, 3]] {
        let cert = root_spki_append(root, tail);
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "tail={tail:?}");
    }
}

fn root_certificate_version(root: &[u8], value: Option<&[u8]>) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    if tbs[0][0] == 0xa0 {
        tbs.remove(0);
    }
    if let Some(value) = value {
        tbs.insert(0, wrap(0xa0, &wrap(2, value)));
    }
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_version_encodings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for value in [
        None,
        Some(&[0][..]),
        Some(&[1]),
        Some(&[2]),
        Some(&[3]),
        Some(&[0xff]),
        Some(&[0, 1]),
        Some(&[]),
        Some(&[0x7f; 8]),
        Some(&[0x7f; 9]),
    ] {
        let cert = root_certificate_version(root, value);
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "version={value:?}");
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn root_signature_bit_strings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for body in [
        &[][..],
        &[0],
        &[1],
        &[7],
        &[8],
        &[0, 0],
        &[1, 0xfe],
        &[1, 0xff],
        &[7, 0xff],
    ] {
        let mut cert = children(contents(root, 0x30));
        cert[2] = wrap(3, body);
        let cert = wrap(0x30, &cert.concat());
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "body={body:?}");
    }
}

fn root_name_oid(root: &[u8], body: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = 2 + usize::from(tbs[0][0] == 0xa0);
    let mut name = children(contents(&tbs[ix], 0x30));
    let mut set = children(contents(&name[0], 0x31));
    let mut entry = children(contents(&set[0], 0x30));
    entry[0] = wrap(6, body);
    set[0] = wrap(0x30, &entry.concat());
    name[0] = wrap(0x31, &set.concat());
    tbs[ix] = wrap(0x30, &name.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_name_oids_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for oid in [
        &[][..],
        &[0],
        &[0x2a],
        &[0x80],
        &[0x80, 0],
        &[0x81, 0],
        &[0x2a, 0x80],
        &[0x2a, 0x80, 0],
        &[0x2a, 0x81, 0],
        &[0xff; 16],
    ] {
        let cert = root_name_oid(root, oid);
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "oid={oid:?}");
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_serial_encodings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for integer in [
        &[][..],
        &[0],
        &[0xff],
        &[0, 0],
        &[0xff, 0xff],
        &[0, 0x80],
        &[0x80],
        &[0x7f],
        &[0x7f; 20],
        &[0xff; 20],
    ] {
        let mut cert = children(contents(root, 0x30));
        let mut tbs = children(contents(&cert[0], 0x30));
        let index = usize::from(tbs[0][0] == 0xa0);
        tbs[index] = wrap(2, integer);
        cert[0] = wrap(0x30, &tbs.concat());
        let cert = wrap(0x30, &cert.concat());
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "integer={integer:?}");
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_utf8_name_bytes_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for byte in 0..=u8::MAX {
        let cert = root_name_value(root, false, 12, &[byte]);
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "byte={byte:#x}");
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_bmp_name_values_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for body in [
        &[0x12, 0x34][..],
        &[0xd8, 0x01],
        &[0xdc, 0x01],
        &[0xd8, 0x01, 0xdc, 0x01],
        &[0xff, 0xff],
        &[0x12, 0x34, 0x56, 0x78],
    ] {
        let cert = root_name_value(root, false, 30, body);
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "body={body:?}");
    }
}

#[test]
fn malformed_certificates_do_not_panic() {
    for original in [
        include_bytes!("vectors/x509_root.der").as_slice(),
        include_bytes!("vectors/x509_rsa_root.der").as_slice(),
        include_bytes!("vectors/x509_ed448.der").as_slice(),
    ] {
        for index in 0..original.len() {
            for mask in [1, 0x80] {
                let mut input = original.to_vec();
                input[index] ^= mask;
                let _ = rsdave_boringssl::validate_x509_chain(&[input]);
            }
        }
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn certificate_extension_boolean_encodings_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let root = include_bytes!("vectors/x509_root.der");
    for value in [&[][..], &[0], &[1], &[0xff], &[0x80], &[0, 0], &[1, 0]] {
        let mut cert = children(contents(root, 0x30));
        let mut tbs = children(contents(&cert[0], 0x30));
        if tbs[0][0] != 0xa0 {
            tbs.insert(0, wrap(0xa0, &wrap(2, &[2])));
        }
        let extension = wrap(
            0x30,
            &[wrap(6, &[0x2a, 3, 4]), wrap(1, value), wrap(4, &[5, 0])].concat(),
        );
        tbs.push(wrap(0xa3, &wrap(0x30, &extension)));
        cert[0] = wrap(0x30, &tbs.concat());
        let credential = CertificateChain::from(vec![wrap(0x30, &cert.concat())]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let actual = rust.set_external_sender(&external).is_ok();
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "boolean={value:?}");
    }
}

#[test]
#[ignore = "requires native libdave bridge"]
fn optional_certificate_fields_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let root = include_bytes!("vectors/x509_root.der");
    let extension = |octets| {
        wrap(
            0xa3,
            &wrap(
                0x30,
                &wrap(0x30, &[wrap(6, &[0x2a, 3, 4]), octets].concat()),
            ),
        )
    };
    let mut variants = vec![
        extension(wrap(4, &[5, 0])),
        extension(wrap(0x24, &[4, 1, 5, 4, 1, 0])),
        extension(vec![0x24, 0x80, 4, 1, 5, 4, 1, 0, 0, 0]),
    ];
    for tag in [0x81, 0x82, 0xa1, 0xa2] {
        for value in [&[][..], &[0], &[7, 0xff], &[8, 0xff], &[3, 2, 0, 0x42]] {
            variants.push(wrap(tag, value));
        }
    }
    for tag in [0xa1, 0xa2] {
        for chunks in [
            vec![3, 2, 0, 0x42, 3, 2, 7, 0xff],
            vec![3, 2, 7, 0xff, 3, 2, 0, 0x42],
            vec![0x23, 0],
            vec![0x23, 4, 3, 2, 0, 0x42],
        ] {
            variants.push(wrap(tag, &chunks));
        }
    }
    for name in [b"example.test".as_slice(), b"example\0test"] {
        let san = wrap(0x30, &wrap(0x82, name));
        let octets = wrap(0x24, &[wrap(4, &san[..5]), wrap(4, &san[5..])].concat());
        variants.push(wrap(
            0xa3,
            &wrap(
                0x30,
                &wrap(0x30, &[wrap(6, &[0x55, 0x1d, 0x11]), octets].concat()),
            ),
        ));
    }
    for optional in variants {
        let mut cert = children(contents(root, 0x30));
        let mut tbs = children(contents(&cert[0], 0x30));
        tbs.insert(0, wrap(0xa0, &wrap(2, &[2])));
        tbs.push(optional.clone());
        cert[0] = wrap(0x30, &tbs.concat());
        let cert = wrap(0x30, &cert.concat());
        let actual = rsdave_boringssl::validate_x509_chain(&[&cert]).is_ok();
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let expected = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected, "optional field {optional:02x?}");
    }
}
