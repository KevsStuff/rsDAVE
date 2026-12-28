use rsdave::SigningIdentity;
use rsdave_boringssl::{Aes128Gcm8, scrypt};
use serde_json::Value;
#[path = "../support/bridge.rs"]
mod bridge;
#[path = "../support/mls.rs"]
mod mls;

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn private_jwk_base64_variants_match_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    let vectors = vectors();
    for identity in vectors["identities"].as_array().unwrap() {
        let canonical = identity["jwk"].as_str().unwrap();
        let key = SigningIdentity::from_jwk(canonical).unwrap();
        for alphabet in 0..3 {
            for mask in 0..8 {
                let mut jwk: Value = serde_json::from_str(canonical).unwrap();
                for (index, field) in ["x", "y", "d"].iter().enumerate() {
                    let mut value = jwk[field].as_str().unwrap().to_owned();
                    if alphabet != 0 {
                        value = value.replace('-', "+");
                    }
                    if alphabet == 1 {
                        value = value.replace('_', "/");
                    }
                    if mask & (1 << index) != 0 {
                        value.push('=');
                    }
                    jwk[field] = value.into();
                }
                let imported = SigningIdentity::from_jwk(&jwk.to_string()).unwrap();
                native.call(
                    serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk.to_string()}),
                );
                let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
                assert_eq!(imported.to_jwk(), canonical);
                assert_eq!(imported.to_jwk(), exported["jwk"]);
                assert_eq!(imported.public_key(), key.public_key());
                let mut damaged = jwk;
                damaged["x"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into();
                assert_eq!(
                    SigningIdentity::from_jwk(&damaged.to_string())
                        .unwrap()
                        .to_jwk(),
                    canonical
                );
            }
        }
    }
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../vectors/crypto.json")).unwrap()
}

fn hex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).unwrap())
        .collect()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex(value.as_str().unwrap())
}

#[test]
fn aes_gcm8_matches_pinned_native_length_aad_nonce_matrix_and_in_place() {
    let vectors = vectors();
    let matrix = vectors["aes_matrix"].as_array().unwrap();
    assert_eq!(matrix.len(), 3 * 11 * 4);
    let mut cases = 0;
    for row in matrix {
        let seed = row["seed"].as_u64().unwrap() as u8;
        let length = row["length"].as_u64().unwrap() as usize;
        let counter = row["counter"].as_u64().unwrap() as u32;
        let key = std::array::from_fn(|i| seed.wrapping_add(i as u8));
        let cipher = Aes128Gcm8::new(&key).unwrap();
        let mut nonce = [0; 12];
        nonce[8..].copy_from_slice(&counter.to_le_bytes());
        let input: Vec<_> = (0..length).map(|i| (i as u8).wrapping_mul(137)).collect();
        let expected = bytes(&row["ciphertext"]);
        assert_eq!(expected.len(), length);
        let tags = row["tags"].as_array().unwrap();
        assert_eq!(tags.len(), 7);
        for (aad_length, tag) in [0, 1, 15, 16, 17, 63, 257].into_iter().zip(tags) {
            let aad = vec![seed; aad_length];
            let tag = bytes(tag);
            let mut output = vec![0; length];
            assert_eq!(
                cipher
                    .seal(&nonce, &aad, &input, &mut output)
                    .unwrap()
                    .as_slice(),
                tag
            );
            assert_eq!(output, expected);
            output.copy_from_slice(&input);
            assert_eq!(
                cipher
                    .seal_in_place(&nonce, &aad, &mut output)
                    .unwrap()
                    .as_slice(),
                tag
            );
            assert_eq!(output, expected);
            cipher
                .open(&nonce, &aad, &expected, &tag, &mut output)
                .unwrap();
            assert_eq!(output, input);
            cases += 1;
        }
    }
    assert_eq!(cases, 924);
}

#[test]
fn aes_gcm8_matches_nist_with_twelve_byte_iv_and_truncated_tag() {
    for row in vectors()["nist"].as_array().unwrap() {
        let key = bytes(&row["key"]).try_into().unwrap();
        let nonce = bytes(&row["nonce"]).try_into().unwrap();
        let aad = bytes(&row["aad"]);
        let input = bytes(&row["plaintext"]);
        let cipher = Aes128Gcm8::new(&key).unwrap();
        let mut output = vec![0; input.len()];
        let tag = cipher.seal(&nonce, &aad, &input, &mut output).unwrap();
        assert_eq!(tag.as_slice(), bytes(&row["tag"]));
        assert_eq!(output, bytes(&row["ciphertext"]));
        let ciphertext = output.clone();
        cipher
            .open(&nonce, &aad, &ciphertext, &tag, &mut output)
            .unwrap();
        assert_eq!(output, input);
    }
}

#[test]
fn scrypt_matches_rfc7914_known_answers() {
    for row in vectors()["scrypt"].as_array().unwrap() {
        let mut output = [0; 64];
        scrypt(
            &bytes(&row["password"]),
            &bytes(&row["salt"]),
            row["log_n"].as_u64().unwrap() as u8,
            row["r"].as_u64().unwrap() as u32,
            row["p"].as_u64().unwrap() as u32,
            &mut output,
        )
        .unwrap();
        assert_eq!(output.as_slice(), bytes(&row["expected"]));
    }
}

#[test]
fn fixed_p256_identities_import_and_export_exact_native_jwk_strings() {
    for row in vectors()["identities"].as_array().unwrap() {
        let private = bytes(&row["private"]).try_into().unwrap();
        let jwk = row["jwk"].as_str().unwrap();
        let identity = SigningIdentity::from_bytes(&private).unwrap();
        assert_eq!(identity.public_key(), bytes(&row["public"]));
        assert_eq!(identity.to_jwk(), jwk);
        let imported = SigningIdentity::from_jwk(jwk).unwrap();
        assert_eq!(imported.public_key(), identity.public_key());
        assert_eq!(imported.to_jwk(), jwk);
    }
}

#[test]
fn pairwise_fingerprints_match_pinned_native_fixed_identity_outputs() {
    use rsdave::session::Session;
    use std::collections::BTreeSet;
    let vectors = vectors();
    let identities = vectors["identities"].as_array().unwrap();
    let authority = mls::Authority::new(1234567890);
    let mut a = Session::with_identity(
        1234567890,
        0,
        SigningIdentity::from_jwk(identities[0]["jwk"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let mut b = Session::with_identity(
        1234567890,
        u64::MAX,
        SigningIdentity::from_jwk(identities[1]["jwk"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    for session in [&mut a, &mut b] {
        session.set_external_sender(&authority.package()).unwrap();
    }
    let known = BTreeSet::from([0, u64::MAX]);
    let proposal = authority.add(0, &b.key_package().unwrap());
    let mut envelope = vec![0];
    envelope.extend(mls::vector(&proposal));
    let bundle = a.process_proposals(&envelope, &known).unwrap().unwrap();
    a.process_commit(&bundle.commit, &known).unwrap();
    b.process_welcome(&bundle.welcome.unwrap(), &known).unwrap();
    for row in vectors["pairwise"].as_array().unwrap() {
        let version = row["version"].as_u64().unwrap() as u16;
        let expected = bytes(&row["expected"]);
        assert_eq!(
            a.pairwise_fingerprint(version, u64::MAX)
                .unwrap()
                .as_slice(),
            expected
        );
        assert_eq!(
            b.pairwise_fingerprint(version, 0).unwrap().as_slice(),
            expected
        );
        if version == 0 {
            assert_eq!(
                rsdave::generate_pairwise_fingerprint(
                    0,
                    &bytes(&row["key_a"]),
                    0,
                    &bytes(&row["key_b"]),
                    u64::MAX
                )
                .unwrap()
                .as_slice(),
                expected
            );
        }
    }
}

#[test]
fn scrypt_rejects_invalid_or_over_budget_parameters_and_zeros_output() {
    for (log_n, r, p) in [
        (0, 1, 1),
        (64, 1, 1),
        (255, 1, 1),
        (4, 0, 1),
        (4, 1, 0),
        (20, 8, 1),
        (4, u32::MAX, u32::MAX),
    ] {
        let mut output = [0x53; 64];
        assert!(scrypt(b"password", b"salt", log_n, r, p, &mut output).is_err());
        assert_eq!(output, [0; 64]);
    }
}

#[test]
fn fixed_identity_jwk_rejects_invalid_scalars() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let vectors = vectors();
    let jwk = vectors["identities"][0]["jwk"].as_str().unwrap();
    let valid: Value = serde_json::from_str(jwk).unwrap();
    for field in ["d"] {
        for length in [0, 33, 64] {
            let mut invalid = valid.clone();
            invalid[field] = Base64UrlUnpadded::encode_string(&vec![2; length]).into();
            assert!(
                SigningIdentity::from_jwk(&invalid.to_string()).is_err(),
                "{field}, length {length}"
            );
        }
    }
    for scalar in [[0; 32], [255; 32]] {
        let mut invalid = valid.clone();
        invalid["d"] = Base64UrlUnpadded::encode_string(&scalar).into();
        assert!(SigningIdentity::from_jwk(&invalid.to_string()).is_err());
    }
}

#[test]
fn identity_jwk_accepts_json_escapes_and_duplicate_required_fields() {
    let vectors = vectors();
    let jwk = vectors["identities"][0]["jwk"].as_str().unwrap();
    let escaped = jwk
        .replace("\"EC\"", "\"\\u0045C\"")
        .replace("\"P-256\"", "\"P-\\u003256\"");
    assert_ne!(escaped, jwk);
    let identity = SigningIdentity::from_jwk(&escaped).unwrap();
    assert_eq!(identity.to_jwk(), jwk);
    let valid: Value = serde_json::from_str(jwk).unwrap();
    for field in ["kty", "crv", "x", "y", "d"] {
        let duplicate = format!("{{\"{field}\":{},{}", valid[field], &jwk[1..]);
        assert_eq!(
            SigningIdentity::from_jwk(&duplicate).unwrap().to_jwk(),
            jwk,
            "duplicate {field}"
        );
        let invalid_last = format!("{},\"{field}\":\"\"}}", &jwk[..jwk.len() - 1]);
        if field == "x" || field == "y" {
            assert_eq!(
                SigningIdentity::from_jwk(&invalid_last).unwrap().to_jwk(),
                jwk
            );
        } else {
            assert!(
                SigningIdentity::from_jwk(&invalid_last).is_err(),
                "duplicate {field}"
            );
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn duplicate_jwk_fields_use_the_last_value_like_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    let v = vectors();
    let canonical = v["identities"][0]["jwk"].as_str().unwrap();
    for field in ["kty", "crv", "x", "y", "d"] {
        for earlier in ["null", "123", "{}", "\"bad\""] {
            let duplicate = format!("{{\"{field}\":{earlier},{}", &canonical[1..]);
            let imported = SigningIdentity::from_jwk(&duplicate).unwrap();
            native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":duplicate}));
            let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
            assert_eq!(imported.to_jwk(), canonical);
            assert_eq!(
                exported["jwk"], canonical,
                "field={field} earlier={earlier}"
            );
        }
    }
}

fn jwk_with_unused_bits(canonical: &str, bits: u8, padded: bool) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut jwk: Value = serde_json::from_str(canonical).unwrap();
    for (index, field) in ["x", "y", "d"].iter().enumerate() {
        let mut bytes = jwk[field].as_str().unwrap().as_bytes().to_vec();
        let last = bytes.len() - 1;
        let value = ALPHABET.iter().position(|c| *c == bytes[last]).unwrap();
        bytes[last] = ALPHABET[value | usize::from((bits >> (index * 2)) & 3)];
        if padded {
            bytes.push(b'=');
        }
        jwk[field] = String::from_utf8(bytes).unwrap().into();
    }
    jwk.to_string()
}

#[test]
fn jwk_unused_base64_bits_do_not_change_the_key() {
    for identity in vectors()["identities"].as_array().unwrap() {
        let canonical = identity["jwk"].as_str().unwrap();
        for bits in 0..64 {
            for padded in [false, true] {
                let jwk = jwk_with_unused_bits(canonical, bits, padded);
                assert_eq!(SigningIdentity::from_jwk(&jwk).unwrap().to_jwk(), canonical);
            }
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_unused_base64_bits_match_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    for identity in vectors()["identities"].as_array().unwrap() {
        let canonical = identity["jwk"].as_str().unwrap();
        for bits in 0..64 {
            for padded in [false, true] {
                let jwk = jwk_with_unused_bits(canonical, bits, padded);
                let imported = SigningIdentity::from_jwk(&jwk).unwrap();
                native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
                let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
                assert_eq!(
                    imported.to_jwk(),
                    exported["jwk"],
                    "bits={bits} padded={padded}"
                );
            }
        }
    }
}

#[test]
fn jwk_accepts_equivalent_scalar_encodings() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let canonical = SigningIdentity::from_bytes(&scalar).unwrap().to_jwk();
    for length in [1, 2, 31, 32, 33, 64] {
        let mut value: Value = serde_json::from_str(&canonical).unwrap();
        let mut bytes = vec![0; length];
        *bytes.last_mut().unwrap() = 1;
        value["d"] = Base64UrlUnpadded::encode_string(&bytes).into();
        assert_eq!(
            SigningIdentity::from_jwk(&value.to_string())
                .unwrap()
                .to_jwk(),
            canonical
        );
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_scalar_encodings_match_native() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let canonical = SigningIdentity::from_bytes(&scalar).unwrap().to_jwk();
    for length in 1..=64 {
        let mut value: Value = serde_json::from_str(&canonical).unwrap();
        let mut scalar = vec![0; length];
        *scalar.last_mut().unwrap() = 1;
        value["d"] = Base64UrlUnpadded::encode_string(&scalar).into();
        let jwk = value.to_string();
        let imported = SigningIdentity::from_jwk(&jwk).unwrap();
        native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
        let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
        assert_eq!(imported.to_jwk(), canonical, "length={length}");
        assert_eq!(exported["jwk"], canonical, "length={length}");
    }
}

#[test]
fn jwk_y_coordinate_is_optional_and_ignored() {
    for identity in vectors()["identities"].as_array().unwrap() {
        let canonical = identity["jwk"].as_str().unwrap();
        let mut value: Value = serde_json::from_str(canonical).unwrap();
        value.as_object_mut().unwrap().remove("y");
        assert_eq!(
            SigningIdentity::from_jwk(&value.to_string())
                .unwrap()
                .to_jwk(),
            canonical
        );
        value["y"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
        assert_eq!(
            SigningIdentity::from_jwk(&value.to_string())
                .unwrap()
                .to_jwk(),
            canonical
        );
        value.as_object_mut().unwrap().remove("y");
        value.as_object_mut().unwrap().remove("x");
        assert!(SigningIdentity::from_jwk(&value.to_string()).is_err());
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_missing_y_matches_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    for identity in vectors()["identities"].as_array().unwrap() {
        let canonical = identity["jwk"].as_str().unwrap();
        let mut value: Value = serde_json::from_str(canonical).unwrap();
        value.as_object_mut().unwrap().remove("y");
        let jwk = value.to_string();
        let imported = SigningIdentity::from_jwk(&jwk).unwrap();
        native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
        let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
        assert_eq!(imported.to_jwk(), canonical);
        assert_eq!(exported["jwk"], canonical);
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_public_coordinates_are_ignored_like_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    for identity in vectors()["identities"].as_array().unwrap() {
        let canonical = identity["jwk"].as_str().unwrap();
        for field in ["x", "y"] {
            for change in [
                serde_json::json!(null),
                serde_json::json!(123),
                serde_json::json!({}),
                serde_json::json!(""),
                serde_json::json!("not a base64 key"),
                serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            ] {
                let mut value: Value = serde_json::from_str(canonical).unwrap();
                value[field] = change;
                let jwk = value.to_string();
                let imported = SigningIdentity::from_jwk(&jwk).unwrap();
                native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
                let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
                assert_eq!(imported.to_jwk(), canonical, "{field}");
                assert_eq!(exported["jwk"], canonical, "{field}");
            }
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_nonstandard_scalar_padding_matches_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let canonical = SigningIdentity::from_bytes(&scalar).unwrap().to_jwk();
    for d in [
        "AQ",
        "AQ=",
        "AQ==",
        "AQ===",
        "AQ====",
        "AQ=====",
        "AQ======",
        "AQ=======",
        "AQ========",
        "A=Q",
        "A=QA",
        "AQ=A",
        "AQ==A",
        "AQ==AA",
        "AQ==AAA",
        "AQ==AAAA",
    ] {
        let mut value: Value = serde_json::from_str(&canonical).unwrap();
        value["d"] = d.into();
        let jwk = value.to_string();
        let imported = SigningIdentity::from_jwk(&jwk).unwrap();
        native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
        let exported = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
        assert_eq!(imported.to_jwk(), exported["jwk"], "d={d:?}");
    }
}

#[test]
fn jwk_extra_padding_can_change_the_scalar_like_libdave() {
    let mut one = [0; 32];
    one[31] = 1;
    let mut shifted = [0; 32];
    shifted[28] = 1;
    let mut value: Value =
        serde_json::from_str(&SigningIdentity::from_bytes(&one).unwrap().to_jwk()).unwrap();
    value["d"] = "AQ===".into();
    assert_eq!(
        SigningIdentity::from_jwk(&value.to_string())
            .unwrap()
            .public_key(),
        SigningIdentity::from_bytes(&shifted).unwrap().public_key()
    );
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_base64_small_scalars_match_native() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let canonical = SigningIdentity::from_bytes(&scalar).unwrap().to_jwk();
    let mut value: Value = serde_json::from_str(&canonical).unwrap();
    for a in ['A', 'Q', '=', '/'] {
        for b in ['A', 'Q', '=', '/'] {
            for c in ['A', 'Q', '=', '/'] {
                let d = format!("AQ{a}{b}{c}");
                value["d"] = d.clone().into();
                let jwk = value.to_string();
                let actual = SigningIdentity::from_jwk(&jwk).unwrap().to_jwk();
                native.call(serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
                let expected = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
                assert_eq!(actual, expected["jwk"], "d={d}");
            }
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_scalar_decoder_differential() {
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    let mut scalar = [0; 32];
    scalar[31] = 1;
    let canonical = SigningIdentity::from_bytes(&scalar).unwrap().to_jwk();
    let mut value: Value = serde_json::from_str(&canonical).unwrap();
    let alphabet = b"AQZz09-_/+=! .\t\n";
    let mut state = 0x57ea_27d3u32;
    for len in 0..=18 {
        for index in 0..64 {
            let mut d = String::from("AQ");
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                d.push(char::from(alphabet[state as usize % alphabet.len()]));
            }
            value["d"] = d.clone().into();
            let jwk = value.to_string();
            let actual = SigningIdentity::from_jwk(&jwk).map(|key| key.to_jwk());
            let result =
                native.request(&serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
            let accepted = result["ok"].as_bool().unwrap();
            assert_eq!(actual.is_ok(), accepted, "d={d:?}, sample={index}");
            if let Ok(actual) = actual {
                let expected = native.call(serde_json::json!({"op":"identity","slot":"jwk"}));
                assert_eq!(actual, expected["jwk"], "d={d:?}");
            }
        }
    }
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn jwk_invalid_scalar_boundaries_match_native() {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let order: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc,
        0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
    let mut plus = order;
    plus[31] += 1;
    let v = vectors();
    let canonical = v["identities"][0]["jwk"].as_str().unwrap();
    let mut native = bridge::Bridge::new("reference");
    native.call(serde_json::json!({"op":"authority","group":123}));
    for (name, scalar) in [
        ("zero", [0; 32]),
        ("order", order),
        ("order+1", plus),
        ("max", [255; 32]),
    ] {
        let mut value: Value = serde_json::from_str(canonical).unwrap();
        value["d"] = Base64UrlUnpadded::encode_string(&scalar).into();
        let jwk = value.to_string();
        assert!(SigningIdentity::from_jwk(&jwk).is_err(), "{name}");
        let result =
            native.request(&serde_json::json!({"op":"init","slot":"jwk","user":22,"jwk":jwk}));
        assert_eq!(result["ok"], false, "{name}");
    }
}
