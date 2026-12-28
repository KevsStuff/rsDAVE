use super::*;
use crate::mls_boringssl::Primitives;

fn context() -> EncryptionContext<Primitives> {
    EncryptionContext::new(vec![0xa5; 12], Primitives, Zeroizing::new(vec![42; 16])).unwrap()
}

#[test]
fn nonce_matches_big_endian_sequence_at_every_carry() {
    let mut ctx = context();
    let allocation = ctx.nonce.as_ptr();
    for bit in 0..64 {
        let sequence = 1u64 << bit;
        ctx.advance(sequence - 1);
        let mut expected = [0xa5; 12];
        for (byte, counter) in expected[4..].iter_mut().zip(sequence.to_be_bytes()) {
            *byte ^= counter;
        }
        ctx.seal(None, b"test").unwrap();
        assert_eq!(ctx.nonce.as_slice(), expected);
        assert_eq!(ctx.nonce.as_ptr(), allocation);
    }
}

#[test]
fn failed_open_can_retry_and_exhaustion_precedes_aead() {
    let mut tx = context();
    let mut rx = context();
    tx.advance(u64::MAX - 1);
    rx.advance(u64::MAX - 1);
    let ciphertext = tx.seal(None, b"last").unwrap();
    assert!(matches!(
        rx.open(Some(b"wrong"), &ciphertext),
        Err(HpkeError::AeadError(_))
    ));
    assert_eq!(rx.open(None, &ciphertext).unwrap(), b"last");
    assert!(matches!(
        rx.open(None, &[]),
        Err(HpkeError::SequenceNumberOverflow)
    ));
    assert!(matches!(
        tx.seal(None, b"past limit"),
        Err(HpkeError::SequenceNumberOverflow)
    ));
    assert_eq!(tx.seq_number, u64::MAX);
    assert_eq!(rx.nonce, tx.nonce);
}
