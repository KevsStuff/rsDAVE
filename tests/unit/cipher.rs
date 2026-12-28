use super::*;
#[test]
fn authentication_and_length_failures_are_rejected() {
    let cipher = Cipher::new(&[7; 16]).unwrap();
    let nonce = crate::wire::nonce(19);
    let aad = b"clear structure";
    let mut encrypted = [0; 96];
    let tag = cipher
        .encrypt(nonce, aad, &[83; 96], &mut encrypted)
        .unwrap();
    let check = |nonce, aad: &[u8], input: &[u8], tag: &[u8], length| {
        let mut output = vec![0x53; length];
        assert_eq!(
            cipher.decrypt(nonce, Payload { msg: input, aad }, tag, &mut output),
            Err(Error::Authentication)
        );
    };
    for at in 0..8 {
        let mut changed = tag;
        changed[at] ^= 1;
        check(nonce, aad, &encrypted, &changed, 96);
    }
    for at in 0..12 {
        let mut changed = nonce;
        changed[at] ^= 1;
        check(changed, aad, &encrypted, &tag, 96);
    }
    for at in 0..96 {
        let mut changed = encrypted;
        changed[at] ^= 1;
        check(nonce, aad, &changed, &tag, 96);
    }
    for length in [0, 7, 9, 16] {
        check(nonce, aad, &encrypted, &vec![0; length], 96);
    }
    check(nonce, b"wrong structure", &encrypted, &tag, 96);
    for length in [0, 95, 97] {
        check(nonce, aad, &encrypted, &tag, length);
    }
}
