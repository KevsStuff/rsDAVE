use super::*;
use crate::mls_boringssl::Primitives;

#[test]
fn labeled_extract_returns_zeroizing_intermediate() {
    fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let kdf = HpkeKdf::new(b"KEM\0\x10".to_vec(), Primitives);
    let result = kdf.labeled_extract(&[], b"eae_prk", &[7; 32]).unwrap();
    wipes_on_drop(&result);
    assert_eq!(result.len(), 32);
    assert_eq!(
        result,
        kdf.labeled_extract(&[], b"eae_prk", &[7; 32]).unwrap()
    );
}
