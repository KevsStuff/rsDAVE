use rsdave::session::Session;
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;
use bridge::Bridge;

fn cases() -> Vec<(&'static [u8], [&'static [u8]; 3])> {
    vec![
        (
            include_bytes!("vectors/x509_brainpoolP256r1_root.der").as_slice(),
            [
                include_bytes!("vectors/x509_brainpoolP256r1_sha256.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP256r1_sha384.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP256r1_sha512.der").as_slice(),
            ],
        ),
        (
            include_bytes!("vectors/x509_brainpoolP256t1_root.der").as_slice(),
            [
                include_bytes!("vectors/x509_brainpoolP256t1_sha256.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP256t1_sha384.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP256t1_sha512.der").as_slice(),
            ],
        ),
        (
            include_bytes!("vectors/x509_brainpoolP384r1_root.der").as_slice(),
            [
                include_bytes!("vectors/x509_brainpoolP384r1_sha256.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP384r1_sha384.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP384r1_sha512.der").as_slice(),
            ],
        ),
        (
            include_bytes!("vectors/x509_brainpoolP384t1_root.der").as_slice(),
            [
                include_bytes!("vectors/x509_brainpoolP384t1_sha256.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP384t1_sha384.der").as_slice(),
                include_bytes!("vectors/x509_brainpoolP384t1_sha512.der").as_slice(),
            ],
        ),
        (
            include_bytes!("vectors/x509_explicitP256_root.der").as_slice(),
            [
                include_bytes!("vectors/x509_explicitP256_sha256.der").as_slice(),
                include_bytes!("vectors/x509_explicitP256_sha384.der").as_slice(),
                include_bytes!("vectors/x509_explicitP256_sha512.der").as_slice(),
            ],
        ),
    ]
}

#[test]
fn extra_ec_chain_validation_rejects_tampering() {
    for (root, leaves) in cases() {
        assert!(rsdave_boringssl::validate_x509_chain(&[root]).is_ok());
        for leaf in leaves {
            assert!(rsdave_boringssl::validate_x509_chain(&[leaf, root]).is_ok());
            let mut invalid = leaf.to_vec();
            *invalid.last_mut().unwrap() ^= 1;
            assert!(rsdave_boringssl::validate_x509_chain(&[invalid.as_slice(), root]).is_err());
        }
    }
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn extra_ec_chains_and_mixed_joins_match_native() {
    use mls_rs_core::identity::CertificateChain;
    let known = BTreeSet::from([11, 22]);
    for (root, leaves) in cases() {
        for leaf in leaves {
            let mut bridge = Bridge::new("reference");
            bridge.call(json!({"op":"authority", "group":123}));
            let authority = mls::Authority::new(123);
            bridge.call(json!({"op":"init", "slot":"cpp", "user":22, "configure":false}));
            let external = |chain: Vec<Vec<u8>>| {
                mls::external(
                    &authority.public,
                    &CertificateChain::from(chain).into_credential(),
                )
            };
            let mut rust = Session::new(123, 11).unwrap();
            let mut invalid = leaf.to_vec();
            *invalid.last_mut().unwrap() ^= 1;
            let invalid = external(vec![invalid, root.to_vec()]);
            assert!(rust.set_external_sender(&invalid).is_err());
            assert_eq!(
                bridge.request(&json!({"op":"set_external", "slot":"cpp", "bytes":invalid}))["ok"],
                false
            );
            for chain in [vec![root.to_vec()], vec![leaf.to_vec(), root.to_vec()]] {
                let value = external(chain);
                rust.set_external_sender(&value).unwrap();
                bridge.call(json!({"op":"set_external", "slot":"cpp", "bytes":value}));
            }
            let response = bridge.call(json!({"op":"kp", "slot":"cpp"}));
            let package: Vec<u8> = serde_json::from_value(response["bytes"].clone()).unwrap();
            let envelope = [vec![0], mls::vector(&authority.add(0, &package))].concat();
            let bundle = rust.process_proposals(&envelope, &known).unwrap().unwrap();
            rust.process_commit(&bundle.commit, &known).unwrap();
            bridge.call(json!({"op":"welcome", "slot":"cpp", "bytes":bundle.welcome.unwrap(), "known":known}));
            let native: Vec<u8> = serde_json::from_value::<Value>(
                bridge.call(json!({"op":"auth", "slot":"cpp"}))["bytes"].clone(),
            )
            .and_then(serde_json::from_value)
            .unwrap();
            assert_eq!(rust.epoch_authenticator().unwrap(), native);
        }
    }
}
