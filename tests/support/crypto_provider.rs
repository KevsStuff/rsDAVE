use super::*;
use mls_rs_core::crypto::{HpkeContextR, HpkeContextS};
fn cross_hpke<S: CipherSuiteProvider, R: CipherSuiteProvider>(sender: &S, receiver: &R) {
    let info = b"MLS HPKE interoperability";
    let aad = Some(b"associated data".as_slice());
    let (secret, public) = receiver.kem_generate().unwrap();
    for length in [0, 1, 16, 123, 2000] {
        let plaintext = vec![0x53; length];
        let sealed = sender.hpke_seal(&public, info, aad, &plaintext).unwrap();
        assert_eq!(
            *receiver
                .hpke_open(&sealed, &secret, &public, info, aad)
                .unwrap(),
            plaintext
        );
        assert!(
            receiver
                .hpke_open(&sealed, &secret, &public, b"wrong info", aad)
                .is_err()
        );
        assert!(
            receiver
                .hpke_open(&sealed, &secret, &public, info, None)
                .is_err()
        );
        let psk = HpkePsk::new(b"PSK id", &[7; 32]);
        let sealed = sender
            .hpke_seal_psk(&public, info, aad, &plaintext, psk.clone())
            .unwrap();
        assert_eq!(
            *receiver
                .hpke_open_psk(&sealed, &secret, &public, info, aad, psk.clone())
                .unwrap(),
            plaintext
        );
        assert!(
            receiver
                .hpke_open(&sealed, &secret, &public, info, aad)
                .is_err()
        );
        for wrong in [
            HpkePsk::new(b"other id", psk.value),
            HpkePsk::new(psk.id, &[8; 32]),
        ] {
            assert!(
                receiver
                    .hpke_open_psk(&sealed, &secret, &public, info, aad, wrong)
                    .is_err()
            );
        }
        let empty_id = HpkePsk::new(b"", &[7; 32]);
        let sealed = sender
            .hpke_seal_psk(&public, info, aad, &plaintext, empty_id.clone())
            .unwrap();
        assert_eq!(
            *receiver
                .hpke_open_psk(&sealed, &secret, &public, info, aad, empty_id)
                .unwrap(),
            plaintext
        );
        assert!(
            sender
                .hpke_seal_psk(&public, info, aad, &plaintext, HpkePsk::new(b"id", &[]))
                .is_err()
        );
    }
    let (kem_output, mut send) = sender.hpke_setup_s(&public, info).unwrap();
    let mut receive = receiver
        .hpke_setup_r(&kem_output, &secret, &public, info)
        .unwrap();
    for context in [b"".as_slice(), b"exporter context"] {
        for length in [0, 1, 16, 64, 255 * 32] {
            assert_eq!(
                send.export(context, length).unwrap(),
                receive.export(context, length).unwrap()
            );
        }
        assert!(send.export(context, 255 * 32 + 1).is_err());
        assert!(receive.export(context, 255 * 32 + 1).is_err());
    }
    for sequence in 0..5 {
        let plaintext = vec![sequence; 17 * sequence as usize];
        let sealed = send.seal(aad, &plaintext).unwrap();
        let mut corrupt = sealed.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(receive.open(aad, &corrupt).is_err());
        assert!(receive.open(None, &sealed).is_err());
        assert_eq!(*receive.open(aad, &sealed).unwrap(), plaintext);
        assert!(receive.open(aad, &sealed).is_err());
    }
}

#[test]
fn bidirectional_hpke_psk_exporters_and_failed_open_sequence_preservation() {
    cross_hpke(
        &BoringSslCipherSuite::default(),
        &BoringSslCipherSuite::default(),
    );
}

#[test]
fn provider_rejects_bad_lengths_keys_signatures_and_unsupported_suites() {
    let crypto = BoringSslCryptoProvider::default();
    let provider = BoringSslCipherSuite::default();
    assert_eq!(crypto.supported_cipher_suites(), [CIPHERSUITE]);
    for suite in [
        CipherSuite::CURVE25519_AES128,
        CipherSuite::P384_AES256,
        CipherSuite::from(65535),
    ] {
        assert!(crypto.cipher_suite_provider(suite).is_none());
    }
    for key_length in [0, 15, 17, 32] {
        let key = vec![0; key_length];
        assert!(provider.aead_seal(&key, b"data", None, &[0; 12]).is_err());
        assert!(provider.aead_open(&key, &[0; 32], None, &[0; 12]).is_err());
    }
    for nonce_length in [0, 8, 11, 13, 24] {
        let nonce = vec![0; nonce_length];
        assert!(provider.aead_seal(&[0; 16], b"data", None, &nonce).is_err());
        assert!(
            provider
                .aead_open(&[0; 16], &[0; 32], None, &nonce)
                .is_err()
        );
    }
    for length in [0, 1, 15] {
        assert!(
            provider
                .aead_open(&[0; 16], &vec![0; length], None, &[0; 12])
                .is_err()
        );
    }
    assert!(
        provider
            .kdf_expand(&[7; 32], b"info", 255 * 32 + 1)
            .is_err()
    );
    let (secret, public) = provider.kem_generate().unwrap();
    for bytes in [vec![], vec![0; 65], vec![4; 65], public[..64].to_vec()] {
        let invalid = HpkePublicKey::from(bytes);
        assert!(provider.kem_public_key_validate(&invalid).is_err());
        assert!(
            provider
                .hpke_seal(&invalid, b"info", None, b"data")
                .is_err()
        );
    }
    let ciphertext = provider.hpke_seal(&public, b"info", None, b"data").unwrap();
    let (_, wrong_public) = provider.kem_generate().unwrap();
    assert!(
        provider
            .hpke_open(&ciphertext, &secret, &wrong_public, b"info", None)
            .is_err()
    );
    assert!(
        provider
            .hpke_setup_r(&[0; 65], &secret, &public, b"info")
            .is_err()
    );
    let invalid_secret = SignatureSecretKey::from(vec![0; 32]);
    assert!(provider.sign(&invalid_secret, b"data").is_err());
    assert!(
        provider
            .signature_key_derive_public(&invalid_secret)
            .is_err()
    );
}

#[test]
fn hpke_opens_fixed_libdave_vectors() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/hpke_libdave.json")).unwrap();
    assert_eq!(
        fixture["revision"],
        "6396c90aedbb9a6ee117ea9ce1ce9832af6a3375"
    );
    let provider = BoringSslCipherSuite::default();
    let mut secret = vec![0; 32];
    secret[31] = 1;
    let secret = HpkeSecretKey::from(secret);
    let public =
        HpkePublicKey::from(serde_json::from_value::<Vec<u8>>(fixture["public"].clone()).unwrap());
    for case in fixture["cases"].as_array().unwrap() {
        let ciphertext = HpkeCiphertext {
            kem_output: serde_json::from_value(case["kem_output"].clone()).unwrap(),
            ciphertext: serde_json::from_value(case["bytes"].clone()).unwrap(),
        };
        let key = [7; 32];
        let psk = HpkePsk::new(b"PSK id", &key);
        let info = b"libdave fixed HPKE";
        let aad = b"fixed aad";
        let is_psk = case["psk"].as_bool().unwrap();
        let opened = if is_psk {
            provider.hpke_open_psk(&ciphertext, &secret, &public, info, Some(aad), psk.clone())
        } else {
            provider.hpke_open(&ciphertext, &secret, &public, info, Some(aad))
        }
        .unwrap();
        assert_eq!(opened.as_slice(), b"fixed plaintext");
        if !is_psk {
            let context = provider
                .hpke_setup_r(&ciphertext.kem_output, &secret, &public, info)
                .unwrap();
            let actual = rsdave_boringssl::sha256(&context.export(&[1, 2, 3], 64).unwrap());
            let expected: Vec<u8> = serde_json::from_value(case["export_hash"].clone()).unwrap();
            assert_eq!(actual.as_slice(), expected);
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn hpke_multiple_lengths_match_native_in_both_directions() {
    use crate::reference::Bridge;
    use serde_json::json;
    let provider = BoringSslCipherSuite::default();
    let mut native = Bridge::new("reference");
    let (secret, public) = provider.kem_generate().unwrap();
    let info = b"independent HPKE";
    let aad = b"associated data";
    for length in [0, 1, 16, 123, 2000] {
        let plaintext = vec![0x53; length];
        for use_psk in [false, true] {
            let key = [7; 32];
            let psk = HpkePsk::new(b"PSK id", &key);
            let mut request = json!({"op":"hpke_seal", "public":public.as_ref(), "info":info, "aad":aad, "bytes":plaintext});
            if use_psk {
                request["psk"] = json!(key);
                request["psk_id"] = json!(psk.id);
            }
            let response = native.call(request);
            let ciphertext = HpkeCiphertext {
                kem_output: serde_json::from_value(response["kem_output"].clone()).unwrap(),
                ciphertext: serde_json::from_value(response["bytes"].clone()).unwrap(),
            };
            let opened = if use_psk {
                provider.hpke_open_psk(&ciphertext, &secret, &public, info, Some(aad), psk.clone())
            } else {
                provider.hpke_open(&ciphertext, &secret, &public, info, Some(aad))
            }
            .unwrap();
            assert_eq!(opened.as_slice(), plaintext);
            let sealed = if use_psk {
                provider.hpke_seal_psk(&public, info, Some(aad), &plaintext, psk.clone())
            } else {
                provider.hpke_seal(&public, info, Some(aad), &plaintext)
            }
            .unwrap();
            let mut request = json!({"op":"hpke_open", "secret":secret.as_ref(), "kem_output":sealed.kem_output, "info":info, "aad":aad, "bytes":sealed.ciphertext});
            if use_psk {
                request["psk"] = json!(key);
                request["psk_id"] = json!(psk.id);
            }
            let result = native.call(request);
            assert_eq!(result["valid"], true);
            assert_eq!(
                serde_json::from_value::<Vec<u8>>(result["bytes"].clone()).unwrap(),
                plaintext
            );
        }
    }
}

fn encodings(public: &[u8]) -> [Vec<u8>; 3] {
    let mut compressed = public[..33].to_vec();
    compressed[0] = 2 | (public[64] & 1);
    let mut hybrid = public.to_vec();
    hybrid[0] = 6 | (public[64] & 1);
    [public.to_vec(), compressed, hybrid]
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn noncanonical_sec1_signature_and_hpke_transcripts_match_native() {
    use crate::reference::Bridge;
    use serde_json::{Value, json};
    fn bytes(value: &Value, key: &str) -> Vec<u8> {
        serde_json::from_value(value[key].clone()).unwrap()
    }
    let provider = BoringSslCipherSuite::default();
    let mut native = Bridge::new("reference");
    let (sign_secret, sign_public) = provider.signature_key_generate().unwrap();
    let data = b"signed wire bytes remain exact";
    let signature = provider.sign(&sign_secret, data).unwrap();
    for public in encodings(&sign_public) {
        provider
            .verify(&public.clone().into(), &signature, data)
            .unwrap();
        let result = native.call(
            json!({"op":"crypto_verify", "public":public, "signature":signature, "bytes":data}),
        );
        assert_eq!(result["valid"], true);
        assert_eq!(bytes(&result, "public"), sign_public.as_ref());
    }
    let mut invalid = encodings(&sign_public)[2].clone();
    invalid[0] ^= 1;
    assert!(
        provider
            .verify(&invalid.clone().into(), &signature, data)
            .is_err()
    );
    assert_eq!(
        native.request(
            &json!({"op":"crypto_verify", "public":invalid, "signature":signature, "bytes":data})
        )["ok"],
        false
    );

    let (secret, canonical) = provider.kem_generate().unwrap();
    let info = b"HPKE SEC1 compatibility";
    let aad = b"authenticated data";
    let plaintext = b"cross implementation plaintext";
    let exporter_context = [1, 2, 3];
    for encoded in encodings(&canonical) {
        let public: HpkePublicKey = encoded.clone().into();
        provider.kem_public_key_validate(&public).unwrap();
        let result = native.call(
            json!({"op":"hpke_seal", "public":encoded, "info":info, "aad":aad, "bytes":plaintext}),
        );
        let ciphertext = HpkeCiphertext {
            kem_output: bytes(&result, "kem_output"),
            ciphertext: bytes(&result, "bytes"),
        };
        assert_eq!(
            provider
                .hpke_open(&ciphertext, &secret, &public, info, Some(aad))
                .unwrap()
                .as_slice(),
            plaintext
        );
        let mut receive = provider
            .hpke_setup_r(&ciphertext.kem_output, &secret, &public, info)
            .unwrap();
        assert_eq!(
            rsdave_boringssl::sha256(&receive.export(&exporter_context, 64).unwrap()).as_slice(),
            bytes(&result, "export_hash")
        );
        assert_eq!(
            receive
                .open(Some(aad), &ciphertext.ciphertext)
                .unwrap()
                .as_slice(),
            plaintext
        );

        let (enc, mut send) = provider.hpke_setup_s(&public, info).unwrap();
        let encrypted = send.seal(Some(aad), plaintext).unwrap();
        for enc in encodings(&enc) {
            let result = native.call(json!({"op":"hpke_open", "secret":secret.as_ref(), "kem_output":enc, "info":info, "aad":aad, "bytes":encrypted}));
            let mut receive = provider.hpke_setup_r(&enc, &secret, &public, info).unwrap();
            let expected = receive.open(Some(aad), &encrypted);
            assert_eq!(result["valid"], expected.is_ok());
            if let Ok(opened) = expected {
                assert_eq!(opened.as_slice(), plaintext);
                assert_eq!(bytes(&result, "bytes"), plaintext);
            }
            // Raw encapsulation bytes enter the KEM transcript. Normalizing enc
            // would incorrectly accept the altered form and change this export.
            assert_eq!(
                rsdave_boringssl::sha256(&receive.export(&exporter_context, 64).unwrap())
                    .as_slice(),
                bytes(&result, "export_hash")
            );
        }
        for psk in [false, true] {
            let mut request = json!({"op":"hpke_seal", "public":encoded, "info":info, "aad":aad, "bytes":plaintext});
            let key = [7; 32];
            let psk_bundle = HpkePsk::new(b"PSK id", &key);
            if psk {
                request["psk"] = json!(key);
                request["psk_id"] = json!(psk_bundle.id);
            }
            let result = native.call(request);
            let ciphertext = HpkeCiphertext {
                kem_output: bytes(&result, "kem_output"),
                ciphertext: bytes(&result, "bytes"),
            };
            let opened = if psk {
                provider.hpke_open_psk(
                    &ciphertext,
                    &secret,
                    &public,
                    info,
                    Some(aad),
                    psk_bundle.clone(),
                )
            } else {
                provider.hpke_open(&ciphertext, &secret, &public, info, Some(aad))
            };
            assert_eq!(opened.unwrap().as_slice(), plaintext);
            let ciphertext = if psk {
                provider.hpke_seal_psk(&public, info, Some(aad), plaintext, psk_bundle.clone())
            } else {
                provider.hpke_seal(&public, info, Some(aad), plaintext)
            }
            .unwrap();
            let mut request = json!({"op":"hpke_open", "secret":secret.as_ref(),"kem_output":ciphertext.kem_output,"bytes":ciphertext.ciphertext,"info":info,"aad":aad});
            if psk {
                request["psk"] = json!(key);
                request["psk_id"] = json!(psk_bundle.id);
            }
            let result = native.call(request);
            assert_eq!(result["valid"], true);
            assert_eq!(bytes(&result, "bytes"), plaintext);
        }
        assert_eq!(public.as_ref(), encoded);
    }
}
