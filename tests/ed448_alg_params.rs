use mls_rs_core::identity::CertificateChain;
use rsdave::session::Session;
use serde_json::json;
#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;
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

fn root_with_parameter(root: &[u8], parameter: &[u8]) -> Vec<u8> {
    let mut cert = children(contents(root, 0x30));
    let mut tbs = children(contents(&cert[0], 0x30));
    let ix = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[ix], 0x30));
    let mut alg = children(contents(&spki[0], 0x30));
    alg.push(parameter.to_vec());
    spki[0] = wrap(0x30, &alg.concat());
    tbs[ix] = wrap(0x30, &spki.concat());
    cert[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &cert.concat())
}
#[test]
fn ed448_public_key_parameters_are_rejected() {
    let auth = mls::Authority::new(123);
    let root = include_bytes!("vectors/x509_ed448.der");
    let leaf = include_bytes!("vectors/x509_ed448_leaf.der");
    let mut rust = Session::new(123, 11).unwrap();
    for param in [&[5, 0][..], &[2, 1, 0][..], &[4, 0][..], &[0x30, 0][..]] {
        let bad = root_with_parameter(root, param);
        let credential = CertificateChain::from(vec![leaf.to_vec(), bad]).into_credential();
        let external = mls::external(&auth.public, &credential);
        assert!(
            rust.set_external_sender(&external).is_err(),
            "unexpected parameters {param:02x?}"
        );
    }
}

#[test]
#[ignore = "requires pinned native bridge"]
fn forged_noncanonical_r_matches_native() {
    let auth = mls::Authority::new(123);
    let mut root = include_bytes!("vectors/x509_ed448.der").to_vec();
    let mut leaf = include_bytes!("vectors/x509_ed448_leaf.der").to_vec();
    let prefix = [0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00];
    let start = root
        .windows(prefix.len())
        .position(|x| x == prefix)
        .unwrap()
        + prefix.len();
    root[start..start + 57].copy_from_slice(include_bytes!("vectors/ed448-forged-public.bin"));
    let end = leaf.len();
    leaf[end - 114..].copy_from_slice(include_bytes!("vectors/ed448-forged-signature.bin"));
    let credential = CertificateChain::from(vec![leaf, root]).into_credential();
    let external = mls::external(&auth.public, &credential);
    let mut rust = Session::new(123, 11).unwrap();
    let a = rust.set_external_sender(&external).is_ok();
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let b = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
        .as_bool()
        .unwrap();
    println!("forged noncanonical R rust={a} native={b}");
    assert!(!a && !b);
}

#[test]
#[ignore = "requires pinned native bridge"]
fn forged_noncanonical_public_matches_native() {
    let auth = mls::Authority::new(123);
    let mut root = include_bytes!("vectors/x509_ed448.der").to_vec();
    let mut leaf = include_bytes!("vectors/x509_ed448_leaf.der").to_vec();
    let prefix = [0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00];
    let start = root
        .windows(prefix.len())
        .position(|x| x == prefix)
        .unwrap()
        + prefix.len();
    root[start..start + 57].copy_from_slice(include_bytes!("vectors/ed448-forged-bad-public.bin"));
    let end = leaf.len();
    leaf[end - 114..].copy_from_slice(include_bytes!(
        "vectors/ed448-forged-bad-public-signature.bin"
    ));
    let credential = CertificateChain::from(vec![leaf, root]).into_credential();
    let external = mls::external(&auth.public, &credential);
    let mut rust = Session::new(123, 11).unwrap();
    let a = rust.set_external_sender(&external).is_ok();
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let b = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
        .as_bool()
        .unwrap();
    println!("forged noncanonical public rust={a} native={b}");
    assert!(!a && !b);
}

#[test]
#[ignore = "requires pinned native bridge"]
fn ed448_signature_parameters_match_native() {
    let auth = mls::Authority::new(123);
    let mut root = include_bytes!("vectors/x509_ed448.der").to_vec();
    let leaf = include_bytes!("vectors/ed448-null-alg-leaf.der").to_vec();
    let prefix = [0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00];
    let start = root
        .windows(prefix.len())
        .position(|x| x == prefix)
        .unwrap()
        + prefix.len();
    root[start..start + 57].copy_from_slice(include_bytes!("vectors/ed448-forged-public.bin"));
    let credential = CertificateChain::from(vec![leaf, root]).into_credential();
    let external = mls::external(&auth.public, &credential);
    let mut rust = Session::new(123, 11).unwrap();
    let a = rust.set_external_sender(&external).is_ok();
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let b = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
        .as_bool()
        .unwrap();
    println!("signature NULL rust={a} native={b}");
    assert!(a && b);
}

#[test]
#[ignore = "requires pinned native bridge"]
fn single_ed448_certificate_public_key_handling_matches_native() {
    let auth = mls::Authority::new(123);
    let root = include_bytes!("vectors/x509_ed448.der");
    let prefix = [0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00];
    let start = root
        .windows(prefix.len())
        .position(|x| x == prefix)
        .unwrap()
        + prefix.len();
    let mut identity = [0u8; 57];
    identity[0] = 1;
    let keys = [
        [0u8; 57],
        identity,
        [255u8; 57],
        *include_bytes!("vectors/ed448-forged-bad-public.bin"),
    ];
    let mut rust = Session::new(123, 11).unwrap();
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    for key in keys {
        let mut cert = root.to_vec();
        cert[start..start + 57].copy_from_slice(&key);
        let credential = CertificateChain::from(vec![cert]).into_credential();
        let external = mls::external(&auth.public, &credential);
        let a = rust.set_external_sender(&external).is_ok();
        let b = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
            .as_bool()
            .unwrap();
        println!(
            "key[0]={:02x} key[56]={:02x} rust={} native={}",
            key[0], key[56], a, b
        );
        assert!(a && b);
    }
}

fn torsion_external(public: &[u8; 57], signature: &[u8; 114], auth: &mls::Authority) -> Vec<u8> {
    let mut root = include_bytes!("vectors/x509_ed448.der").to_vec();
    let mut leaf = include_bytes!("vectors/x509_ed448_leaf.der").to_vec();
    let prefix = [0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00];
    let start = root
        .windows(prefix.len())
        .position(|x| x == prefix)
        .unwrap()
        + prefix.len();
    root[start..start + 57].copy_from_slice(public);
    let end = leaf.len();
    leaf[end - 114..].copy_from_slice(signature);
    let credential = CertificateChain::from(vec![leaf, root]).into_credential();
    mls::external(&auth.public, &credential)
}
fn torsion_test_cases() -> Vec<([u8; 57], [u8; 114], bool)> {
    let mut identity = [0u8; 57];
    identity[0] = 1;
    let mut order_two = [0xff; 57];
    order_two[0] = 0xfe;
    order_two[28] = 0xfe;
    order_two[56] = 0;
    let mut order_four_negative = [0u8; 57];
    order_four_negative[56] = 0x80;
    let forgery = *include_bytes!("vectors/ed448-pure-torsion-signature.bin");
    vec![
        ([0; 57], forgery, false),
        (order_four_negative, forgery, false),
        (identity, forgery, false),
        (order_two, forgery, false),
        (
            *include_bytes!("vectors/ed448-torsion-public.bin"),
            *include_bytes!("vectors/ed448-torsion-signature.bin"),
            true,
        ),
        (
            *include_bytes!("vectors/ed448-forged-public.bin"),
            *include_bytes!("vectors/ed448-torsion-r-signature.bin"),
            true,
        ),
        (
            *include_bytes!("vectors/ed448-torsion-public.bin"),
            *include_bytes!("vectors/ed448-torsion-both-signature.bin"),
            true,
        ),
        (
            *include_bytes!("vectors/ed448-forged-public.bin"),
            *include_bytes!("vectors/ed448-identity-r-signature.bin"),
            false,
        ),
    ]
}

#[test]
fn ed448_rejects_pure_torsion_and_preserves_mixed_order() {
    let auth = mls::Authority::new(123);
    let mut rust = Session::new(123, 11).unwrap();
    for (key, sig, expected) in torsion_test_cases() {
        let external = torsion_external(&key, &sig, &auth);
        assert_eq!(rust.set_external_sender(&external).is_ok(), expected);
        if expected {
            let mut bad = sig;
            bad[0] ^= 1;
            let external = torsion_external(&key, &bad, &auth);
            assert!(rust.set_external_sender(&external).is_err());
        }
    }
}
#[test]
fn ed448_rejects_noncanonical_signature_scalars() {
    let auth = mls::Authority::new(123);
    let mut rust = Session::new(123, 11).unwrap();
    for (key, sig, expected) in torsion_test_cases() {
        if !expected {
            continue;
        }
        for scalar in [
            {
                let mut s = [0xff; 57];
                s[56] = 0;
                s
            },
            {
                let mut s = [0u8; 57];
                s[56] = 1;
                s
            },
        ] {
            let mut bad = sig;
            bad[57..].copy_from_slice(&scalar);
            let external = torsion_external(&key, &bad, &auth);
            assert!(rust.set_external_sender(&external).is_err());
        }
    }
}

#[test]
#[ignore = "requires pinned native bridge"]
fn mixed_order_keys_match_native_and_order_four_forgery_is_rejected() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    for ((key, sig, expected), native_expected) in torsion_test_cases()
        .into_iter()
        .zip([true, true, false, false, true, true, true, false])
    {
        let external = torsion_external(&key, &sig, &auth);
        let actual = rust.set_external_sender(&external).is_ok();
        let reference = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            reference, native_expected,
            "native reference behavior changed"
        );
        if expected {
            // Probe canonical scalar boundaries on both mixed-order paths.
            let mut order = [0u8; 57];
            let order_be = [
                0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0x7c, 0xca, 0x23, 0xe9, 0xc4, 0x4e, 0xdb, 0x49, 0xae, 0xd6, 0x36, 0x90, 0x21, 0x6c,
                0xc2, 0x72, 0x8d, 0xc5, 0x8f, 0x55, 0x23, 0x78, 0xc2, 0x92, 0xab, 0x58, 0x44, 0xf3,
            ];
            for (i, byte) in order_be.iter().rev().enumerate() {
                order[i] = *byte;
            }
            for scalar in [
                [0u8; 57],
                order,
                {
                    let mut s = order;
                    s[0] += 1;
                    s
                },
                {
                    let mut s = [0u8; 57];
                    s[56] = 1;
                    s
                },
            ] {
                let mut invalid = sig;
                invalid[57..].copy_from_slice(&scalar);
                let external = torsion_external(&key, &invalid, &auth);
                let actual = rust.set_external_sender(&external).is_ok();
                let reference = native
                    .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                    .as_bool()
                    .unwrap();
                assert!(!actual && !reference, "invalid scalar accepted");
            }
            for index in 0..sig.len() {
                for mask in [1, 0x80] {
                    let mut invalid = sig;
                    invalid[index] ^= mask;
                    let external = torsion_external(&key, &invalid, &auth);
                    let actual = rust.set_external_sender(&external).is_ok();
                    let reference = native
                        .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                        .as_bool()
                        .unwrap();
                    assert_eq!(actual, reference, "byte {index} mask {mask:#x}");
                    assert!(!actual, "altered signature was accepted");
                }
            }
        }
    }
}

#[test]
fn ed448_torsion_matrix_and_low_order_signature_points() {
    let auth = mls::Authority::new(123);
    let mut rust = Session::new(123, 11).unwrap();
    let mixed = include_bytes!("vectors/ed448-torsion-matrix.bin");
    assert_eq!(mixed.len(), 16 * 171);
    for record in mixed.as_chunks::<171>().0.iter() {
        let public: &[u8; 57] = record[..57].try_into().unwrap();
        let signature: &[u8; 114] = record[57..].try_into().unwrap();
        let external = torsion_external(public, signature, &auth);
        assert!(rust.set_external_sender(&external).is_ok());
    }
    let low = include_bytes!("vectors/ed448-pure-r-matrix.bin");
    assert_eq!(low.len(), 4 * 171);
    for (record, expected) in low
        .as_chunks::<171>()
        .0
        .iter()
        .zip([false, true, false, true])
    {
        let public: &[u8; 57] = record[..57].try_into().unwrap();
        let signature: &[u8; 114] = record[57..].try_into().unwrap();
        let external = torsion_external(public, signature, &auth);
        assert_eq!(rust.set_external_sender(&external).is_ok(), expected);
    }
}

#[test]
#[ignore = "requires pinned native bridge"]
fn ed448_torsion_matrix_matches_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let matrix = include_bytes!("vectors/ed448-torsion-matrix.bin");
    assert_eq!(matrix.len(), 16 * 171);
    for (index, record) in matrix.as_chunks::<171>().0.iter().enumerate() {
        let public: &[u8; 57] = record[..57].try_into().unwrap();
        let signature: &[u8; 114] = record[57..].try_into().unwrap();
        let mut cases = vec![*signature];
        for offset in [0, 56, 57, 112, 113] {
            for mask in [1, 0x80] {
                let mut bad = *signature;
                bad[offset] ^= mask;
                cases.push(bad);
            }
        }
        for (case, sig) in cases.iter().enumerate() {
            let external = torsion_external(public, sig, &auth);
            let actual = rust.set_external_sender(&external).is_ok();
            let reference = native
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                .as_bool()
                .unwrap();
            assert_eq!(actual, reference, "matrix {index}, case {case}");
            assert_eq!(
                actual,
                case == 0,
                "unexpected acceptance: matrix {index}, case {case}"
            );
        }
    }
}

#[test]
#[ignore = "requires pinned native bridge"]
fn low_order_signature_points_match_native() {
    let auth = mls::Authority::new(123);
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let matrix = include_bytes!("vectors/ed448-pure-r-matrix.bin");
    for (i, record) in matrix.as_chunks::<171>().0.iter().enumerate() {
        let key: &[u8; 57] = record[..57].try_into().unwrap();
        let sig: &[u8; 114] = record[57..].try_into().unwrap();
        let external = torsion_external(key, sig, &auth);
        let actual = rust.set_external_sender(&external).is_ok();
        let reference = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(actual, reference, "low-order signature point {i}");
        assert_eq!(actual, [false, true, false, true][i]);
    }
}
