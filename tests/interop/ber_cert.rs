use rsdave::session::Session;
use serde_json::{Value, json};
use std::collections::BTreeSet;

use crate::bridge;
use crate::mls;

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    serde_json::from_value(value[field].clone()).unwrap()
}

#[test]
#[ignore = "requires compiled pinned libdave reference bridge"]
fn ber_external_sender_preserves_original_signed_certificate() {
    use mls_rs_core::identity::CertificateChain;

    for (leaf, parent) in [
        (
            include_bytes!("../vectors/x509_ber_longform.der").as_slice(),
            include_bytes!("../vectors/x509_ed448.der").as_slice(),
        ),
        (
            include_bytes!("../vectors/x509_ber_primitive_set.der").as_slice(),
            include_bytes!("../vectors/x509_ed448.der").as_slice(),
        ),
        (
            include_bytes!("../vectors/x509_ber_p256_longform.der").as_slice(),
            include_bytes!("../vectors/x509_root.der").as_slice(),
        ),
        (
            include_bytes!("../vectors/x509_ber_p256_primitive_set.der").as_slice(),
            include_bytes!("../vectors/x509_root.der").as_slice(),
        ),
        (
            include_bytes!("../vectors/x509_ber_rsa_longform.der").as_slice(),
            include_bytes!("../vectors/x509_rsa_root.der").as_slice(),
        ),
        (
            include_bytes!("../vectors/x509_ber_rsa_primitive_set.der").as_slice(),
            include_bytes!("../vectors/x509_rsa_root.der").as_slice(),
        ),
    ] {
        for rust_creates in [true, false] {
            let mut native = bridge::Bridge::new("reference");
            native.call(json!({"op":"authority","group":123}));
            let authority = mls::Authority::new(123);
            let external = |leaf: Vec<u8>| {
                mls::external(
                    &authority.public,
                    &CertificateChain::from(vec![leaf, parent.to_vec()]).into_credential(),
                )
            };
            native.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
            let mut rust = Session::new(123, 11).unwrap();
            let mut damaged = leaf.to_vec();
            *damaged.last_mut().unwrap() ^= 1;
            let invalid = external(damaged);
            assert!(rust.set_external_sender(&invalid).is_err());
            assert_eq!(
                native.request(&json!({"op":"set_external","slot":"cpp","bytes":invalid}))["ok"],
                false
            );

            let sender = external(leaf.to_vec());
            rust.set_external_sender(&sender).unwrap();
            native.call(json!({"op":"set_external","slot":"cpp","bytes":sender}));
            let known = BTreeSet::from([11, 22]);
            if rust_creates {
                let package = bytes(&native.call(json!({"op":"kp","slot":"cpp"})), "bytes");
                let proposal = [vec![0], mls::vector(&authority.add(0, &package))].concat();
                let candidate = rust.process_proposals(&proposal, &known).unwrap().unwrap();
                rust.process_commit(&candidate.commit, &known).unwrap();
                native.call(json!({"op":"welcome","slot":"cpp","bytes":candidate.welcome.unwrap(),"known":known}));
            } else {
                let package = rust.key_package().unwrap();
                let proposal = [vec![0], mls::vector(&authority.add(0, &package))].concat();
                let candidate = native
                    .call(json!({"op":"proposals","slot":"cpp","bytes":proposal,"known":known}));
                native.call(json!({"op":"commit","slot":"cpp","bytes":bytes(&candidate,"commit")}));
                rust.process_welcome(&bytes(&candidate, "welcome"), &known)
                    .unwrap();
            }
            assert_eq!(
                rust.epoch_authenticator().unwrap(),
                bytes(&native.call(json!({"op":"auth","slot":"cpp"})), "bytes")
            );
        }
    }
}
