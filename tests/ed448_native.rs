use mls_rs_core::identity::CertificateChain;
use rsdave::session::Session;
use serde_json::json;
#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/mls.rs"]
mod mls;
#[test]
#[ignore = "requires pinned reference bridge"]
fn ed448_signature_mutations_match_native() {
    let authority = mls::Authority::new(123);
    let root = include_bytes!("vectors/x509_ed448.der").to_vec();
    let leaf = include_bytes!("vectors/x509_ed448_leaf.der").to_vec();
    let mut reference = bridge::Bridge::new("reference");
    reference.call(json!({"op":"authority","group":123}));
    reference.call(json!({"op":"init","slot":"cpp","user":22,"configure":false}));
    let mut rust = Session::new(123, 11).unwrap();
    let mut cases = vec![("valid".to_string(), leaf.clone())];
    for i in 0..114 {
        for mask in [1u8, 0x80] {
            let mut bad = leaf.clone();
            let index = bad.len() - 114 + i;
            bad[index] ^= mask;
            cases.push((format!("signature byte {i} mask {mask}"), bad));
        }
    }
    let prefix = [0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00];
    let start = root
        .windows(prefix.len())
        .position(|x| x == prefix)
        .unwrap()
        + prefix.len();
    let mut identity = [0u8; 57];
    identity[0] = 1;
    for (name, key) in [
        ("zero", [0u8; 57]),
        ("identity", identity),
        ("all_ff", [255u8; 57]),
    ] {
        let mut invalid_root = root.clone();
        invalid_root[start..start + 57].copy_from_slice(&key);
        for forged in [false, true] {
            let mut invalid_leaf = leaf.clone();
            if forged {
                let end = invalid_leaf.len();
                invalid_leaf[end - 114..].fill(0);
                invalid_leaf[end - 114] = 1;
            }
            let credential =
                CertificateChain::from(vec![invalid_leaf, invalid_root.clone()]).into_credential();
            let external = mls::external(&authority.public, &credential);
            let candidate = rust.set_external_sender(&external).is_ok();
            let native = reference
                .request(&json!({"op":"set_external","slot":"cpp","bytes":external}))["ok"]
                .as_bool()
                .unwrap();
            println!("key {name} forged={forged} rust={candidate} native={native}");
            assert_eq!(candidate, native, "{name} forged={forged}");
        }
    }
    for (name, cert) in cases {
        let credential = CertificateChain::from(vec![cert, root.clone()]).into_credential();
        let external = mls::external(&authority.public, &credential);
        let candidate = rust.set_external_sender(&external).is_ok();
        let native = reference.request(&json!({"op":"set_external","slot":"cpp","bytes":external}))
            ["ok"]
            .as_bool()
            .unwrap();
        assert_eq!(candidate, native, "{name}");
        assert_eq!(candidate, name == "valid", "unexpected acceptance: {name}");
    }
}
