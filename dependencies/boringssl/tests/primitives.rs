use rsdave_boringssl::{
    Aead, Aes128Gcm, Aes128Gcm8, Aes256Gcm, P256, XChaCha20Poly1305, constant_time_eq, hkdf_expand,
    hkdf_extract, hmac_sha256, random_bytes, sha256,
};

fn hex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    (0..value.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&value[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn sha256_hmac_and_hkdf_known_answers_and_rejection_wiping() {
    assert_eq!(
        sha256(b"abc").as_slice(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        hmac_sha256(&[0x0b; 20], b"Hi There").unwrap().as_slice(),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract(&salt, &[0x0b; 22]).unwrap();
    assert_eq!(
        prk.as_slice(),
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut out = [0; 42];
    hkdf_expand(prk.as_slice(), &info, &mut out).unwrap();
    assert_eq!(
        out.as_slice(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
    hkdf_expand(prk.as_slice(), &info, &mut []).unwrap();
    let mut invalid = vec![7; 255 * 32 + 1];
    assert!(hkdf_expand(prk.as_slice(), &info, &mut invalid).is_err());
    assert!(invalid.iter().all(|&b| b == 0));
    random_bytes(&mut out).unwrap();
    random_bytes(&mut []).unwrap();
    assert!(constant_time_eq(&[], &[]));
    assert!(constant_time_eq(&out, &out));
    assert!(!constant_time_eq(&out, &out[..41]));
    for at in 0..out.len() {
        let mut changed = out;
        changed[at] ^= 1;
        assert!(!constant_time_eq(&out, &changed));
    }
}

#[test]
fn full_length_aead_known_answers() {
    let aes128 = Aes128Gcm::new(&[0; 16]).unwrap();
    assert_eq!(
        aes128.seal_combined(&[0; 12], &[], &[0; 16]).unwrap(),
        hex("0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    );
    let aes256 = Aes256Gcm::new(&[0; 32]).unwrap();
    let ciphertext = aes256.seal_combined(&[0; 12], &[], &[0; 16]).unwrap();
    assert_eq!(
        ciphertext,
        hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
    );
    assert_eq!(
        aes256.open_combined(&[0; 12], &[], &ciphertext).unwrap(),
        [0; 16]
    );
    // First pinned upstream crypto/cipher/test/xchacha20_poly1305_tests.txt case.
    let key = hex("1f4774fbe6324700d62dd6a104e7b3ca7160cfd958413f2afdb96695475f007e")
        .try_into()
        .unwrap();
    let nonce = hex("029174e5102710975a8a4a936075eb3e0f470d436884d250")
        .try_into()
        .unwrap();
    let xchacha = XChaCha20Poly1305::new(&key).unwrap();
    assert_eq!(
        xchacha.seal_combined(&nonce, &[], &[]).unwrap(),
        hex("f55cf0949af356f977479f1f187d7291")
    );
}

fn buffer_matrix<const K: usize, const N: usize, const T: usize>(cipher: Aead<K, N, T>) {
    let aad = b"authenticated bytes";
    let mut out = Vec::with_capacity(65536 + 32);
    for (counter, length) in [0, 1, 15, 16, 17, 4096, 65536].into_iter().enumerate() {
        let mut nonce = [0; N];
        nonce[0] = counter as u8;
        let input: Vec<_> = (0..length).map(|i| i as u8).collect();
        let combined = cipher.seal_combined(&nonce, aad, &input).unwrap();
        out.clear();
        out.extend_from_slice(b"prefix");
        let allocation = out.as_ptr();
        let tag = cipher.seal_append(&nonce, aad, &input, &mut out).unwrap();
        assert_eq!(allocation, out.as_ptr());
        assert_eq!(&out[6..], &combined[..length]);
        assert_eq!(&tag, &combined[length..]);
        let mut in_place = input.clone();
        assert_eq!(
            cipher.seal_in_place(&nonce, aad, &mut in_place).unwrap(),
            tag
        );
        assert_eq!(in_place, out[6..]);
        cipher
            .open_in_place(&nonce, aad, &tag, &mut in_place)
            .unwrap();
        assert_eq!(in_place, input);
        let mut corrupt = tag;
        corrupt[0] ^= 1;
        let mut rejected = vec![0x53; length];
        assert!(
            cipher
                .open(&nonce, aad, &out[6..], &corrupt, &mut rejected)
                .is_err()
        );
        assert!(rejected.iter().all(|&b| b == 0));
        let mut prefix = Vec::with_capacity(6 + length);
        prefix.extend_from_slice(b"prefix");
        assert!(
            cipher
                .open_append(&nonce, aad, &out[6..], &corrupt, &mut prefix)
                .is_err()
        );
        assert_eq!(prefix, b"prefix");
        cipher
            .open_append(&nonce, aad, &out[6..], &tag, &mut prefix)
            .unwrap();
        assert_eq!(&prefix[6..], input);
        for invalid in [0, T - 1, T + 1] {
            rejected.fill(0x53);
            assert!(
                cipher
                    .open(&nonce, aad, &out[6..], &vec![0; invalid], &mut rejected)
                    .is_err()
            );
            assert!(rejected.iter().all(|&b| b == 0));
        }
        assert!(cipher.open_combined(&nonce, aad, &vec![0; T - 1]).is_err());
    }
    std::thread::scope(|scope| {
        for id in 0..8 {
            let cipher = &cipher;
            scope.spawn(move || {
                let mut nonce = [0; N];
                nonce[0] = 0x80 | id;
                for sequence in 0..100 {
                    nonce[1] = sequence;
                    let encrypted = cipher.seal_combined(&nonce, aad, &[id; 96]).unwrap();
                    assert_eq!(
                        cipher.open_combined(&nonce, aad, &encrypted).unwrap(),
                        [id; 96]
                    );
                }
            });
        }
    });
}

#[test]
fn all_aeads_reuse_buffers_reject_tampering_and_share_read_only_contexts() {
    buffer_matrix(Aes128Gcm8::new(&[7; 16]).unwrap());
    buffer_matrix(Aes128Gcm::new(&[7; 16]).unwrap());
    buffer_matrix(Aes256Gcm::new(&[7; 32]).unwrap());
    buffer_matrix(XChaCha20Poly1305::new(&[7; 32]).unwrap());
}

#[test]
fn p256_rejects_invalid_keys_and_der_and_shares_immutable_keys() {
    let key = P256::generate().unwrap();
    let secret = key.secret().unwrap();
    let public = key.public().unwrap();
    assert_eq!(
        P256::from_secret(secret.as_slice())
            .unwrap()
            .public()
            .unwrap(),
        public
    );
    let imported = P256::from_public(&public).unwrap();
    assert!(imported.secret().is_err());
    assert!(imported.sign(b"no private scalar").is_err());
    let signature = key.sign(b"signed bytes").unwrap();
    imported.verify(&signature, b"signed bytes").unwrap();
    imported
        .verify(
            &P256::sign_with_secret(secret.as_slice(), b"signed bytes").unwrap(),
            b"signed bytes",
        )
        .unwrap();
    for data in [b"".as_slice(), b"wrong bytes"] {
        assert!(imported.verify(&signature, data).is_err());
    }
    for length in [0, 1, 8, signature.len() - 1, 73, 1024] {
        assert!(imported.verify(&vec![0; length], b"signed bytes").is_err());
    }
    let mut trailing = signature.clone();
    trailing.push(0);
    assert!(imported.verify(&trailing, b"signed bytes").is_err());
    let order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let mut above_order = order.clone();
    *above_order.last_mut().unwrap() += 1;
    for invalid in [
        vec![],
        vec![1; 31],
        vec![1; 33],
        vec![0; 32],
        vec![255; 32],
        order,
        above_order,
    ] {
        assert!(P256::from_secret(&invalid).is_err());
        assert!(P256::sign_with_secret(&invalid, b"signed bytes").is_err());
        assert!(P256::dh_with_secret(&invalid, &public).is_err());
    }
    for invalid in [
        vec![],
        vec![0],
        vec![0; 65],
        vec![4; 65],
        public[..64].to_vec(),
    ] {
        assert!(P256::from_public(&invalid).is_err());
        assert!(key.dh(&invalid).is_err());
    }
    let other = P256::generate().unwrap();
    assert_eq!(
        key.dh(&other.public().unwrap()).unwrap(),
        other.dh(&public).unwrap()
    );
    assert_eq!(
        P256::dh_with_secret(secret.as_slice(), &other.public().unwrap()).unwrap(),
        key.dh(&other.public().unwrap()).unwrap()
    );
    assert!(imported.dh(&other.public().unwrap()).is_err());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                key.verify(&key.sign(b"shared key").unwrap(), b"shared key")
                    .unwrap();
            });
        }
    });
}

#[test]
fn sec1_compressed_and_hybrid_imports_validate_the_point_and_redundant_parity() {
    let key = P256::generate().unwrap();
    let public = key.public().unwrap();
    let mut compressed = public[..33].to_vec();
    compressed[0] = 2 | (public[64] & 1);
    let mut hybrid = public.clone();
    hybrid[0] = 6 | (public[64] & 1);
    let signature = key.sign(b"SEC1 formats").unwrap();
    for encoded in [&public, &compressed, &hybrid] {
        let imported = P256::from_public(encoded).unwrap();
        assert_eq!(imported.public().unwrap(), public);
        imported.verify(&signature, b"SEC1 formats").unwrap();
        assert_eq!(key.dh(encoded).unwrap(), key.dh(&public).unwrap());
    }
    hybrid[0] ^= 1;
    assert!(P256::from_public(&hybrid).is_err());
    let mut outside_field = vec![255; 33];
    outside_field[0] = 2;
    assert!(P256::from_public(&outside_field).is_err());
}
