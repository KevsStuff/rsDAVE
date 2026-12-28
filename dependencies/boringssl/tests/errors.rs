use rsdave_boringssl::{Aes128Gcm8, Error};

fn nonce(counter: u32) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[8..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

#[test]
fn tampering_and_length_failures_zero_the_output() {
    let cipher = Aes128Gcm8::new(&[7; 16]).unwrap();
    let nonce = nonce(19);
    let aad = b"clear structure";
    let mut encrypted = [0; 96];
    let tag = cipher.seal(&nonce, aad, &[83; 96], &mut encrypted).unwrap();
    let check = |nonce: &[u8; 12], aad: &[u8], input: &[u8], tag: &[u8], length| {
        let mut output = vec![0x53; length];
        assert_eq!(cipher.open(nonce, aad, input, tag, &mut output), Err(Error));
        assert!(output.iter().all(|&byte| byte == 0));
    };
    for at in 0..8 {
        let mut changed = tag;
        changed[at] ^= 1;
        check(&nonce, aad, &encrypted, &changed, 96);
    }
    for at in 0..12 {
        let mut changed = nonce;
        changed[at] ^= 1;
        check(&changed, aad, &encrypted, &tag, 96);
    }
    for at in 0..96 {
        let mut changed = encrypted;
        changed[at] ^= 1;
        check(&nonce, aad, &changed, &tag, 96);
    }
    for at in 0..aad.len() {
        let mut changed = *aad;
        changed[at] ^= 1;
        check(&nonce, &changed, &encrypted, &tag, 96);
    }
    for length in [0, 7, 9, 16] {
        check(&nonce, aad, &encrypted, &vec![0; length], 96);
    }
    for length in [0, 95, 97] {
        check(&nonce, aad, &encrypted, &tag, length);
        assert_eq!(
            cipher.seal(&nonce, aad, &[83; 96], &mut vec![0; length]),
            Err(Error)
        );
    }
}

#[test]
fn invalid_scrypt_parameters_and_memory_limit_zero_the_output() {
    for (log_n, r, p) in [
        (0, 1, 1),
        (64, 1, 1),
        (255, 1, 1),
        (4, 0, 1),
        (4, 1, 0),
        (4, u32::MAX, u32::MAX),
        (20, 8, 1),
    ] {
        let mut out = [7; 64];
        assert_eq!(
            rsdave_boringssl::scrypt(b"password", b"salt", log_n, r, p, &mut out),
            Err(Error)
        );
        assert_eq!(out, [0; 64]);
    }
    assert_eq!(
        rsdave_boringssl::scrypt(b"", b"", 4, 1, 1, &mut []),
        Err(Error)
    );
}
