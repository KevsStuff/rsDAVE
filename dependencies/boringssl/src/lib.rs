//! Pinned BoringSSL primitives, independent of DAVE and transport state.
//!
//! Keyed AEAD contexts permit concurrent calls. Callers own nonce uniqueness,
//! replay protection, key lifetimes and output buffers. See README.md for
//! supported platforms and build records.
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

#[allow(
    clippy::upper_case_acronyms,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    dead_code
)]
mod ffi;
#[cfg(target_os = "windows")]
mod native_windows_keystore;
#[cfg(target_os = "windows")]
pub use native_windows_keystore::{delete_p256, load_or_create_p256};

#[cfg(all(target_os = "macos", feature = "apple-keychain"))]
mod native_apple_keystore;
#[cfg(all(target_os = "macos", feature = "apple-keychain"))]
pub use native_apple_keystore::{delete_p256, load_or_create_p256};

mod aead;
mod hash_kdf;
mod p256;
#[cfg(feature = "x509")]
mod x509;

pub use aead::{Aead, Aes128Gcm, Aes128Gcm8, Aes256Gcm, XChaCha20Poly1305};
pub use hash_kdf::{
    HkdfHash, constant_time_eq, hkdf_expand, hkdf_expand_with_hash, hkdf_extract, hmac_sha256,
    random_bytes, scrypt, sha256, sha384, sha512,
};
pub use p256::P256;
#[cfg(feature = "x509")]
pub use x509::{validate_p384_public, validate_x509_chain};

use std::fmt;

// Paired with tools/check_layout.c, compiled against the pinned target headers.
#[cfg(target_pointer_width = "64")]
const _: () = {
    use ffi::*;
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<SHA256_CTX>() == 112 && align_of::<SHA256_CTX>() == 4);
    assert!(size_of::<SHA512_CTX>() == 208 && align_of::<SHA512_CTX>() == 8);
    assert!(size_of::<CRYPTO_IOVEC>() == 24 && align_of::<CRYPTO_IOVEC>() == 8);
    assert!(offset_of!(CRYPTO_IOVEC, in_) == 8 && offset_of!(CRYPTO_IOVEC, len) == 16);
    assert!(size_of::<CRYPTO_IVEC>() == 16 && offset_of!(CRYPTO_IVEC, len) == 8);
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoringSSL operation failed")
    }
}
impl std::error::Error for Error {}
