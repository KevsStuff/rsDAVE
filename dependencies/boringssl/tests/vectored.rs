use rsdave_boringssl::{Aead, Aes128Gcm, Aes128Gcm8, Aes256Gcm, XChaCha20Poly1305};

fn check<const K: usize, const N: usize, const T: usize>(cipher: Aead<K, N, T>) {
    let nonce = [3; N];
    let prefix = b"retained prefix";
    for length in [0, 1, 15, 16, 17, 31, 32, 129, 4097] {
        let input: Vec<_> = (0..length).map(|i| i as u8).collect();
        for aad in [&[][..], &b"AAD"[..], &[0x42; 129][..]] {
            let expected = cipher.seal_combined(&nonce, aad, &input).unwrap();
            for chunk in [1, 7, 16, 31, 4096] {
                let mut encrypted = Vec::with_capacity(prefix.len() + length);
                encrypted.extend_from_slice(prefix);
                let pointer = encrypted.as_ptr();
                let tag = cipher
                    .seal_vectored_append(
                        &nonce,
                        aad,
                        input.chunks(chunk).chain(std::iter::once(&[][..])),
                        &mut encrypted,
                    )
                    .unwrap();
                assert_eq!(encrypted.as_ptr(), pointer);
                assert_eq!(&encrypted[..prefix.len()], prefix);
                assert_eq!(&encrypted[prefix.len()..], &expected[..length]);
                assert_eq!(&tag, &expected[length..]);
                let mut plain = Vec::with_capacity(prefix.len() + length);
                plain.extend_from_slice(prefix);
                let pointer = plain.as_ptr();
                let mut bad = tag;
                bad[T - 1] ^= 1;
                assert!(
                    cipher
                        .open_vectored_append(
                            &nonce,
                            aad,
                            encrypted[prefix.len()..].chunks(chunk),
                            &bad,
                            &mut plain,
                        )
                        .is_err()
                );
                assert_eq!(plain, prefix);
                assert!(
                    cipher
                        .open_vectored_append(
                            &nonce,
                            aad,
                            encrypted[prefix.len()..].chunks(chunk),
                            &tag[..T - 1],
                            &mut plain,
                        )
                        .is_err()
                );
                assert_eq!(plain, prefix);
                for (wrong_nonce, wrong_aad) in [([4; N], aad), (nonce, &b"wrong AAD"[..])] {
                    assert!(
                        cipher
                            .open_vectored_append(
                                &wrong_nonce,
                                wrong_aad,
                                encrypted[prefix.len()..].chunks(chunk),
                                &tag,
                                &mut plain,
                            )
                            .is_err()
                    );
                    assert_eq!(plain, prefix);
                }
                cipher
                    .open_vectored_append(
                        &nonce,
                        aad,
                        encrypted[prefix.len()..]
                            .chunks(chunk)
                            .chain(std::iter::once(&[][..])),
                        &tag,
                        &mut plain,
                    )
                    .unwrap();
                assert_eq!(plain.as_ptr(), pointer);
                assert_eq!(&plain[..prefix.len()], prefix);
                assert_eq!(&plain[prefix.len()..], input);
            }
        }
    }
}

#[test]
fn vectored_crypto_matches_scalar_apis_through_empty_partial_blocks_and_overflow() {
    check(Aes128Gcm8::new(&[7; 16]).unwrap());
    check(Aes128Gcm::new(&[7; 16]).unwrap());
    check(Aes256Gcm::new(&[7; 32]).unwrap());
    check(XChaCha20Poly1305::new(&[7; 32]).unwrap());
}
