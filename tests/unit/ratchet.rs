use super::*;

#[test]
fn host_domain_ids_keep_exact_byte_identity() {
    let short = [3; 16];
    let mut long = [0; 64];
    long[..short.len()].copy_from_slice(&short);
    assert_ne!(provider_identity(&short), provider_identity(&long));
    assert_eq!(
        base_identity(&short),
        Ratchet::raw_domain(&long, RawSuite::Sha256Key16).0
    );
    assert_ne!(base_identity(&short), provider_identity(&short));
}

#[test]
fn domain_secret_is_zeroizing_and_still_drives_the_ratchet() {
    fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let mut ratchet = MediaKeyRatchet::new([3; 16]);
    wipes_on_drop(&*ratchet.domain);
    assert_eq!(ratchet.domain_identity(), [3; 16]);
    assert_eq!(
        ratchet.key(0).unwrap(),
        Ratchet::new(&[3; 16]).key(0).unwrap().clone()
    );
    use zeroize::Zeroize;
    ratchet.domain.zeroize();
    assert_eq!(ratchet.domain_identity(), [0; 16]);
}

#[test]
fn ciphers_are_lazy_reused_and_deleted() {
    let mut ratchet = Ratchet::new(&[3; 16]);
    ratchet.key(250).unwrap();
    assert!(ratchet.keys.values().all(|key| key.cipher.is_none()));
    let first = ratchet.entry(0).unwrap().cipher().unwrap() as *const Cipher;
    assert_eq!(
        first,
        ratchet.entry(0).unwrap().cipher().unwrap() as *const Cipher
    );
    ratchet.keys.remove(&0);
    assert!(matches!(ratchet.entry(0), Err(Error::Expired)));
    assert!(ratchet.keys.values().all(|key| key.cipher.is_none()));
    eprintln!(
        "cached Key bytes={}, Cipher bytes={}",
        std::mem::size_of::<Key>(),
        std::mem::size_of::<Cipher>()
    );
}

#[test]
fn cached_key_storage_stays_put_when_map_grows() {
    let mut ratchet = Ratchet::new(&[3; 16]);
    ratchet.key(0).unwrap();
    let first = ratchet.key(0).unwrap() as *const [u8; 16];
    ratchet.key(250).unwrap();
    assert_eq!(first, ratchet.key(0).unwrap() as *const [u8; 16]);
}

#[test]
fn pinned_mlspp_derivation() {
    // Independently generated with Python HMAC-SHA256 from pinned MLS++
    // crypto.cpp/key_schedule.cpp; see THIRD_PARTY.md.
    let mut ratchet = Ratchet::new(&std::array::from_fn(|i| i as u8));
    for expected in [
        [
            0x58, 0xfc, 0x01, 0x31, 0x08, 0xdb, 0xf9, 0x96, 0xef, 0x65, 0x1e, 0x3f, 0x01, 0x65,
            0x8b, 0xfb,
        ],
        [
            0x9c, 0xdd, 0xc0, 0x8f, 0x0c, 0x8a, 0x7c, 0xfe, 0xca, 0xbf, 0xe7, 0x57, 0xdc, 0x33,
            0xb0, 0x39,
        ],
        [
            0xef, 0x24, 0x27, 0x77, 0x8f, 0xb7, 0x09, 0xd7, 0xd1, 0xe0, 0x70, 0x84, 0x6f, 0x92,
            0x00, 0x24,
        ],
        [
            0xc9, 0x69, 0xe3, 0x34, 0x5d, 0xde, 0xf8, 0x3a, 0x9d, 0x79, 0x90, 0x3f, 0x77, 0xdb,
            0x32, 0x42,
        ],
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(ratchet.key(expected.0 as u32).unwrap(), expected.1);
    }
}
