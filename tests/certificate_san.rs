use rsdave_boringssl::validate_x509_chain;
#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;

const CERTIFICATE: &[u8] = include_bytes!("../dependencies/boringssl/tests/fixtures/san.der");

fn with_nul(value: &[u8]) -> Vec<u8> {
    let mut certificate = CERTIFICATE.to_vec();
    let position = certificate
        .windows(value.len())
        .position(|bytes| bytes == value)
        .expect("SAN fixture contains the expected name");
    certificate[position + 3] = 0;
    certificate
}

#[test]
fn dns_and_email_sans_reject_embedded_nul() {
    assert!(validate_x509_chain(&[CERTIFICATE]).is_ok());
    for value in [&b"abc.example"[..], &b"abc@example"[..]] {
        assert!(validate_x509_chain(&[with_nul(value)]).is_err());
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn san_nul_rejections_match_libdave() {
    use mls_rs_core::identity::CertificateChain;
    use serde_json::json;

    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let authority = mls::Authority::new(123);
    for (certificate, accepted) in [
        (CERTIFICATE.to_vec(), true),
        (with_nul(b"abc.example"), false),
        (with_nul(b"abc@example"), false),
    ] {
        let credential = CertificateChain::from(vec![certificate.clone()]).into_credential();
        let external = mls::external(&authority.public, &credential);
        let native_result =
            native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}));
        assert_eq!(native_result["ok"], accepted);
        assert_eq!(validate_x509_chain(&[certificate]).is_ok(), accepted);
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn mixed_san_encodings_match_native() {
    use mls_rs_core::identity::CertificateChain;
    use serde_json::json;
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let authority = mls::Authority::new(123);
    let first = CERTIFICATE
        .windows(11)
        .position(|value| value == b"abc.example")
        .unwrap();
    for tag in 0x80..=0xbf {
        for nul in [false, true] {
            let mut cert = if nul {
                with_nul(b"abc@example")
            } else {
                CERTIFICATE.to_vec()
            };
            cert[first - 2] = tag;
            let credential = CertificateChain::from(vec![cert.clone()]).into_credential();
            let external = mls::external(&authority.public, &credential);
            let expected = native
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                .as_bool()
                .unwrap();
            assert_eq!(
                validate_x509_chain(&[cert]).is_ok(),
                expected,
                "tag={tag:#x} nul={nul}"
            );
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn malformed_constructed_san_matches_native() {
    use mls_rs_core::identity::CertificateChain;
    use serde_json::json;
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let authority = mls::Authority::new(123);
    let first = CERTIFICATE
        .windows(11)
        .position(|value| value == b"abc.example")
        .unwrap();
    for tag in [0xa0, 0xa3, 0xa4, 0xa5] {
        for value in [
            [0x30, 9, 4, 7, 1, 2, 3, 4, 5, 6, 7],
            [0x06, 1, 42, 0xa0, 6, 4, 4, 1, 2, 3, 4],
            [4, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ] {
            let mut cert = with_nul(b"abc@example");
            cert[first - 2] = tag;
            cert[first..first + 11].copy_from_slice(&value);
            let credential = CertificateChain::from(vec![cert.clone()]).into_credential();
            let external = mls::external(&authority.public, &credential);
            let expected = native
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                .as_bool()
                .unwrap();
            assert_eq!(
                validate_x509_chain(&[cert]).is_ok(),
                expected,
                "tag={tag:#x} value={value:?}"
            );
        }
    }
}
