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

fn replace_root_point(root: &[u8], variant: &str) -> Vec<u8> {
    let mut certificate = children(contents(root, 0x30));
    let mut tbs = children(contents(&certificate[0], 0x30));
    let spki_index = if tbs[0][0] == 0xa0 { 6 } else { 5 };
    let mut spki = children(contents(&tbs[spki_index], 0x30));
    let bits = contents(&spki[1], 0x03);
    assert_eq!(bits[0], 0);
    let point = &bits[1..];
    assert_eq!(point[0], 4);
    let field = (point.len() - 1) / 2;
    let parity = point[point.len() - 1] & 1;
    let mut encoded = match variant {
        "compressed" => [vec![2 | parity], point[1..1 + field].to_vec()].concat(),
        "hybrid" => {
            let mut p = point.to_vec();
            p[0] = 6 | parity;
            p
        }
        "bad hybrid parity" => {
            let mut p = point.to_vec();
            p[0] = 6 | (parity ^ 1);
            p
        }
        "off curve" => {
            let mut p = vec![0; point.len()];
            p[0] = 4;
            p
        }
        "infinity" => vec![0],
        _ => panic!("unknown point variant"),
    };
    encoded.insert(0, 0);
    spki[1] = wrap(0x03, &encoded);
    tbs[spki_index] = wrap(0x30, &spki.concat());
    certificate[0] = wrap(0x30, &tbs.concat());
    wrap(0x30, &certificate.concat())
}

fn negate_s(leaf: &[u8], parameters: &[u8]) -> Vec<u8> {
    let groups = children(contents(parameters, 0x30));
    let order = contents(&groups[4], 0x02);
    let order = order.strip_prefix(&[0]).unwrap_or(order);
    let mut certificate = children(contents(leaf, 0x30));
    let bits = contents(&certificate[2], 0x03);
    assert_eq!(bits[0], 0);
    let mut signature = children(contents(&bits[1..], 0x30));
    let s = contents(&signature[1], 0x02);
    let s = s.strip_prefix(&[0]).unwrap_or(s);
    assert!(s.len() <= order.len());
    let mut result = vec![0; order.len()];
    let mut borrow = 0i16;
    for offset in 0..order.len() {
        let i = order.len() - 1 - offset;
        let part = if offset < s.len() {
            i16::from(s[s.len() - 1 - offset])
        } else {
            0
        };
        let value = i16::from(order[i]) - part - borrow;
        result[i] = value.rem_euclid(256) as u8;
        borrow = i16::from(value < 0);
    }
    assert_eq!(borrow, 0);
    let first = result.iter().position(|&b| b != 0).unwrap();
    let mut encoded = result[first..].to_vec();
    if encoded[0] & 0x80 != 0 {
        encoded.insert(0, 0);
    }
    signature[1] = wrap(0x02, &encoded);
    certificate[2] = wrap(0x03, &[vec![0], wrap(0x30, &signature.concat())].concat());
    wrap(0x30, &certificate.concat())
}

fn malformed_signature(leaf: &[u8], variant: &str) -> Vec<u8> {
    let mut certificate = children(contents(leaf, 0x30));
    let bits = contents(&certificate[2], 0x03);
    let mut signature = children(contents(&bits[1..], 0x30));
    match variant {
        "trailing" => {
            let mut encoded = bits.to_vec();
            encoded.push(0);
            certificate[2] = wrap(0x03, &encoded);
        }
        "redundant zero" => {
            let r = contents(&signature[0], 0x02);
            signature[0] = wrap(0x02, &[vec![0], r.to_vec()].concat());
            certificate[2] = wrap(0x03, &[vec![0], wrap(0x30, &signature.concat())].concat());
        }
        "oversized integer" => {
            let mut r = vec![0; 1024];
            r[0] = 1;
            signature[0] = wrap(0x02, &r);
            signature[1] = wrap(0x02, &[1]);
            certificate[2] = wrap(0x03, &[vec![0], wrap(0x30, &signature.concat())].concat());
        }
        _ => panic!("unknown signature variant"),
    }
    wrap(0x30, &certificate.concat())
}

struct Curve {
    name: &'static str,
    parameters: &'static [u8],
    named_root: &'static [u8],
    named_leaves: [&'static [u8]; 3],
    explicit_root: &'static [u8],
    explicit_leaf: &'static [u8],
}

fn curves() -> [Curve; 5] {
    macro_rules! curve {
        ($curve:literal, $named:literal) => {
            Curve {
                name: $curve,
                parameters: include_bytes!(concat!(
                    "../dependencies/boringssl/src/ec_parameters/",
                    $curve,
                    ".der"
                )),
                named_root: include_bytes!(concat!("vectors/x509_", $named, "_root.der")),
                named_leaves: [
                    include_bytes!(concat!("vectors/x509_", $named, "_sha256.der")),
                    include_bytes!(concat!("vectors/x509_", $named, "_sha384.der")),
                    include_bytes!(concat!("vectors/x509_", $named, "_sha512.der")),
                ],
                explicit_root: include_bytes!(concat!(
                    "vectors/x509_explicit_",
                    $curve,
                    "_root.der"
                )),
                explicit_leaf: include_bytes!(concat!(
                    "vectors/x509_explicit_",
                    $curve,
                    "_leaf.der"
                )),
            }
        };
    }
    [
        curve!("secp256k1", "k1"),
        curve!("brainpoolP256r1", "brainpoolP256r1"),
        curve!("brainpoolP256t1", "brainpoolP256t1"),
        curve!("brainpoolP384r1", "brainpoolP384r1"),
        curve!("brainpoolP384t1", "brainpoolP384t1"),
    ]
}

#[test]
fn custom_curve_encodings_and_oversized_signatures_are_checked() {
    let authority = mls::Authority::new(123);
    let mut session = Session::new(123, 11).unwrap();
    for curve in curves() {
        for (root, leaf) in [
            (curve.named_root, curve.named_leaves[0]),
            (curve.explicit_root, curve.explicit_leaf),
        ] {
            let accepted = |session: &mut Session, root: Vec<u8>, leaf: Vec<u8>| {
                let credential = CertificateChain::from(vec![leaf, root]).into_credential();
                let external = mls::external(&authority.public, &credential);
                session.set_external_sender(&external).is_ok()
            };
            for variant in ["compressed", "hybrid"] {
                assert!(
                    accepted(
                        &mut session,
                        replace_root_point(root, variant),
                        leaf.to_vec()
                    ),
                    "{} {variant}",
                    curve.name
                );
            }
            assert!(
                accepted(
                    &mut session,
                    root.to_vec(),
                    negate_s(leaf, curve.parameters)
                ),
                "{} alternate s",
                curve.name
            );
            for variant in ["bad hybrid parity", "off curve", "infinity"] {
                assert!(
                    !accepted(
                        &mut session,
                        replace_root_point(root, variant),
                        leaf.to_vec()
                    ),
                    "{} {variant}",
                    curve.name
                );
            }
            for variant in ["trailing", "redundant zero", "oversized integer"] {
                assert!(
                    !accepted(
                        &mut session,
                        root.to_vec(),
                        malformed_signature(leaf, variant)
                    ),
                    "{} {variant}",
                    curve.name
                );
            }
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn custom_curve_point_encodings_and_signature_forms_match_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority", "group":123}));
    native.call(json!({"op":"init", "slot":"cpp", "user":22, "configure":false}));
    let authority = mls::Authority::new(123);
    let mut rust = Session::new(123, 11).unwrap();
    for curve in curves() {
        let chains = curve
            .named_leaves
            .into_iter()
            .map(|leaf| (curve.named_root, leaf))
            .chain(std::iter::once((curve.explicit_root, curve.explicit_leaf)));
        for (root, leaf) in chains {
            let mut inputs = vec![("original", root.to_vec(), leaf.to_vec(), true)];
            // The native bridge crashed on bad hybrid parity and off-curve
            // secp256k1 points; infinity is also unverified. Test locally.
            for variant in ["bad hybrid parity", "off curve", "infinity"] {
                let root = replace_root_point(root, variant);
                let credential =
                    CertificateChain::from(vec![leaf.to_vec(), root]).into_credential();
                let external = mls::external(&authority.public, &credential);
                assert!(
                    rust.set_external_sender(&external).is_err(),
                    "{} {variant}",
                    curve.name
                );
            }
            for (variant, accepted) in [("compressed", true), ("hybrid", true)] {
                inputs.push((
                    variant,
                    replace_root_point(root, variant),
                    leaf.to_vec(),
                    accepted,
                ));
            }
            inputs.push((
                "alternate s",
                root.to_vec(),
                negate_s(leaf, curve.parameters),
                true,
            ));
            for variant in ["trailing", "redundant zero", "oversized integer"] {
                inputs.push((
                    variant,
                    root.to_vec(),
                    malformed_signature(leaf, variant),
                    false,
                ));
            }
            for (variant, root, leaf, expected) in inputs {
                let credential = CertificateChain::from(vec![leaf, root]).into_credential();
                let external = mls::external(&authority.public, &credential);
                let local = rust.set_external_sender(&external).is_ok();
                let remote = native
                    .request(&json!({"op":"set_external", "slot":"cpp", "bytes":external}))["ok"]
                    == true;
                assert_eq!(
                    (local, remote),
                    (expected, expected),
                    "{} {variant}",
                    curve.name
                );
            }
        }
    }
}
