use rsdave::session::Session;
use serde_json::json;

#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn signature_algorithms_match_native() {
    use mls_rs_core::identity::CertificateChain;

    let cases: &[(&str, &[u8], &[u8], bool)] = &[
        (
            "generated ecdsa sha256",
            include_bytes!("vectors/x509_ecdsa_sha256.der"),
            include_bytes!("vectors/x509_root.der"),
            true,
        ),
        (
            "generated rsa sha256",
            include_bytes!("vectors/x509_rsa_sha256.der"),
            include_bytes!("vectors/x509_rsa_root.der"),
            true,
        ),
        (
            "ecdsa sha1",
            include_bytes!("vectors/x509_ecdsa_sha1.der"),
            include_bytes!("vectors/x509_root.der"),
            false,
        ),
        (
            "ecdsa sha224",
            include_bytes!("vectors/x509_ecdsa_sha224.der"),
            include_bytes!("vectors/x509_root.der"),
            false,
        ),
        (
            "rsa sha224",
            include_bytes!("vectors/x509_rsa_sha224.der"),
            include_bytes!("vectors/x509_rsa_root.der"),
            false,
        ),
        (
            "rsa pss",
            include_bytes!("vectors/x509_rsa_pss.der"),
            include_bytes!("vectors/x509_rsa_root.der"),
            false,
        ),
    ];
    let mut native = bridge::Bridge::new("reference");
    native.call(json!({"op":"authority","group":123}));
    native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let authority = mls::Authority::new(123);
    let mut rust = Session::new(123, 11).unwrap();
    for (name, leaf, root, accepted) in cases {
        let credential =
            CertificateChain::from(vec![leaf.to_vec(), root.to_vec()]).into_credential();
        let external = mls::external(&authority.public, &credential);
        let local = rust.set_external_sender(&external).is_ok();
        let response = native.request(&json!({"op":"set_external","slot":"cpp","bytes":external}));
        let remote = response["ok"] == true;
        assert_eq!(
            (local, remote),
            (*accepted, *accepted),
            "{name}: {response}"
        );
    }
}

#[test]
fn supported_certificate_signatures_verify_and_reject_tampering() {
    for (leaf, root) in [
        (
            include_bytes!("vectors/x509_ecdsa_sha256.der").as_slice(),
            include_bytes!("vectors/x509_root.der").as_slice(),
        ),
        (
            include_bytes!("vectors/x509_rsa_sha256.der").as_slice(),
            include_bytes!("vectors/x509_rsa_root.der").as_slice(),
        ),
        (
            include_bytes!("vectors/x509_ber_ed25519_leaf.der").as_slice(),
            include_bytes!("vectors/x509_ber_ed25519_root.der").as_slice(),
        ),
        (
            include_bytes!("vectors/x509_ed448_leaf.der").as_slice(),
            include_bytes!("vectors/x509_ed448.der").as_slice(),
        ),
    ] {
        assert!(rsdave_boringssl::validate_x509_chain(&[leaf, root]).is_ok());
        let mut damaged = leaf.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(rsdave_boringssl::validate_x509_chain(&[damaged.as_slice(), root]).is_err());
    }
}
