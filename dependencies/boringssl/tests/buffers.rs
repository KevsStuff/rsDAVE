use rsdave_boringssl::Aes128Gcm8;

#[test]
fn append_crypto_matches_slice_apis_and_reuses_prefix_capacity_across_lengths() {
    let cipher = Aes128Gcm8::new(&[7; 16]).unwrap();
    let aad = b"authenticated structure";
    let prefix = b"existing prefix";
    let mut encrypted = Vec::with_capacity(8192);
    let mut plaintext = Vec::with_capacity(8192);
    for (counter, length) in [0, 1, 16, 15, 4096, 17, 0, 65536, 1, 0]
        .into_iter()
        .enumerate()
    {
        let pointers = (encrypted.as_ptr(), plaintext.as_ptr());
        let fits = encrypted.capacity() >= prefix.len() + length
            && plaintext.capacity() >= prefix.len() + length;
        let mut nonce = [0; 12];
        nonce[8..].copy_from_slice(&(counter as u32).to_le_bytes());
        let input: Vec<_> = (0..length).map(|at| at as u8).collect();
        let mut expected = vec![0; length];
        let tag = cipher.seal(&nonce, aad, &input, &mut expected).unwrap();
        encrypted.clear();
        encrypted.extend_from_slice(prefix);
        assert_eq!(
            cipher
                .seal_append(&nonce, aad, &input, &mut encrypted)
                .unwrap(),
            tag
        );
        assert_eq!(&encrypted[..prefix.len()], prefix);
        assert_eq!(&encrypted[prefix.len()..], expected);
        plaintext.clear();
        plaintext.extend_from_slice(prefix);
        cipher
            .open_append(
                &nonce,
                aad,
                &encrypted[prefix.len()..],
                &tag,
                &mut plaintext,
            )
            .unwrap();
        assert_eq!(&plaintext[..prefix.len()], prefix);
        assert_eq!(&plaintext[prefix.len()..], input);
        let mut slice_plaintext = vec![0; length];
        cipher
            .open(&nonce, aad, &expected, &tag, &mut slice_plaintext)
            .unwrap();
        assert_eq!(slice_plaintext, plaintext[prefix.len()..]);
        if fits {
            assert_eq!((encrypted.as_ptr(), plaintext.as_ptr()), pointers);
        }
        assert!(encrypted.capacity() >= prefix.len() + length);
        assert!(plaintext.capacity() >= prefix.len() + length);
    }
}

#[test]
fn failed_open_append_preserves_prefix_and_length_without_exposing_plaintext() {
    let cipher = Aes128Gcm8::new(&[9; 16]).unwrap();
    let nonce = [3; 12];
    let aad = b"authenticated structure";
    for length in [0, 1, 16, 4096] {
        let input = vec![0x53; length];
        let mut ciphertext = vec![0; length];
        let tag = cipher.seal(&nonce, aad, &input, &mut ciphertext).unwrap();
        let check = |candidate_nonce: &[u8; 12],
                     candidate_aad: &[u8],
                     candidate_ciphertext: &[u8],
                     candidate_tag: &[u8]| {
            for spare_capacity in [0, length + 32] {
                let mut output = Vec::with_capacity(7 + spare_capacity);
                output.extend_from_slice(b"prefix!");
                assert!(
                    cipher
                        .open_append(
                            candidate_nonce,
                            candidate_aad,
                            candidate_ciphertext,
                            candidate_tag,
                            &mut output
                        )
                        .is_err()
                );
                assert_eq!(output, b"prefix!");
                // A valid subsequent append must replace any discarded native tail.
                cipher
                    .open_append(&nonce, aad, &ciphertext, &tag, &mut output)
                    .unwrap();
                assert_eq!(&output[..7], b"prefix!");
                assert_eq!(&output[7..], input);
            }
        };
        for at in 0..nonce.len() {
            let mut corrupt = nonce;
            corrupt[at] ^= 1;
            check(&corrupt, aad, &ciphertext, &tag);
        }
        for at in 0..aad.len() {
            let mut corrupt = *aad;
            corrupt[at] ^= 1;
            check(&nonce, &corrupt, &ciphertext, &tag);
        }
        for at in 0..tag.len() {
            let mut corrupt = tag;
            corrupt[at] ^= 1;
            check(&nonce, aad, &ciphertext, &corrupt);
        }
        for at in 0..ciphertext.len() {
            let mut corrupt = ciphertext.clone();
            corrupt[at] ^= 1;
            check(&nonce, aad, &corrupt, &tag);
        }
        for tag_length in [0, 1, 7, 9, 16] {
            check(&nonce, aad, &ciphertext, &vec![0; tag_length]);
        }
    }
}
