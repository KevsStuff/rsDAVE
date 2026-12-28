//! Public-key construction and verification using Rust-parsed key material.
use super::super::{canonical_ed448_point, custom_ec, ed448_compat};
use super::{PublicKeyInfo, explicit_ec, parse_tree};
use crate::{Error, ffi::*, sha256, sha384, sha512};
use std::ptr::{self, NonNull};

pub(crate) struct Evp(NonNull<EVP_PKEY>);
impl Drop for Evp {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the live EVP key.
        unsafe { EVP_PKEY_free(self.0.as_ptr()) }
    }
}
pub(crate) struct Ec(NonNull<EC_KEY>);
impl Drop for Ec {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the live EC key.
        unsafe { EC_KEY_free(self.0.as_ptr()) }
    }
}
struct Rsa(NonNull<RSA>);
impl Drop for Rsa {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the live RSA key.
        unsafe { RSA_free(self.0.as_ptr()) }
    }
}

fn ec_point(nid: u32, point: &[u8]) -> Result<Ec, Error> {
    // SAFETY: nid identifies a supported group and the result is newly owned.
    let key = Ec(NonNull::new(unsafe { EC_KEY_new_by_curve_name(nid as i32) }).ok_or(Error)?);
    // SAFETY: key is live, point is readable, and BoringSSL validates the point.
    if unsafe {
        EC_KEY_oct2key(key.0.as_ptr(), point.as_ptr(), point.len(), ptr::null_mut()) != 1
            || EC_KEY_check_key(key.0.as_ptr()) != 1
    } {
        return Err(Error);
    }
    Ok(key)
}

pub(crate) fn validate_p384(point: &[u8]) -> Result<(), Error> {
    ec_point(NID_secp384r1, point).map(drop)
}

pub(crate) enum Key {
    Rsa(Evp),
    Ed25519(Evp),
    Ec(Ec),
    Custom(custom_ec::Key),
    Ed448([u8; 57]),
}

fn oid(input: &[u8]) -> Option<&[u8]> {
    if input.first() != Some(&6) {
        return None;
    }
    let first = *input.get(1)?;
    let (header, len) = if first < 128 {
        (2, usize::from(first))
    } else {
        let count = usize::from(first & 127);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return None;
        }
        let end = 2usize.checked_add(count)?;
        let len = input.get(2..end)?.iter().try_fold(0usize, |n, &v| {
            n.checked_mul(256)?.checked_add(usize::from(v))
        })?;
        (end, len)
    };
    let end = header.checked_add(len)?;
    (end == input.len()).then(|| &input[header..end])
}

impl Key {
    pub(crate) fn parse(info: &PublicKeyInfo<'_>) -> Result<Self, Error> {
        match info.algorithm {
            [0x2b, 0x65, 0x71] if info.parameters.is_none() => {
                Ok(Self::Ed448(info.bytes.try_into().map_err(|_| Error)?))
            }
            [0x2b, 0x65, 0x70] if info.parameters.is_none() => {
                // SAFETY: input is readable for its length; output is a newly owned key.
                let key = unsafe {
                    EVP_PKEY_new_raw_public_key(
                        NID_ED25519 as i32,
                        ptr::null_mut(),
                        info.bytes.as_ptr(),
                        info.bytes.len(),
                    )
                };
                Ok(Self::Ed25519(Evp(NonNull::new(key).ok_or(Error)?)))
            }
            [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1] => {
                let (nodes, _) = parse_tree(info.bytes, false).map_err(|_| Error)?;
                let fields = nodes[0].children.as_ref().ok_or(Error)?;
                if fields.len() != 2 {
                    return Err(Error);
                }
                let number = |index: usize| -> Result<NonNull<BIGNUM>, Error> {
                    let node = &nodes[fields[index]];
                    if info.bytes.get(node.tag.clone()) != Some(&[2]) {
                        return Err(Error);
                    }
                    let bytes = &info.bytes[node.content.clone()];
                    if bytes.is_empty()
                        || bytes[0] & 0x80 != 0
                        || (bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0)
                    {
                        return Err(Error);
                    }
                    // SAFETY: bytes is readable for its length; null requests a new BIGNUM.
                    NonNull::new(unsafe { BN_bin2bn(bytes.as_ptr(), bytes.len(), ptr::null_mut()) })
                        .ok_or(Error)
                };
                // SAFETY: RSA_new returns a newly owned key.
                let rsa = Rsa(NonNull::new(unsafe { RSA_new() }).ok_or(Error)?);
                let n = number(0)?;
                let e = match number(1) {
                    Ok(e) => e,
                    Err(error) => {
                        // SAFETY: n is owned and has not been transferred.
                        unsafe { BN_free(n.as_ptr()) };
                        return Err(error);
                    }
                };
                // SAFETY: n and e are owned and transferred only on success.
                if unsafe { RSA_set0_key(rsa.0.as_ptr(), n.as_ptr(), e.as_ptr(), ptr::null_mut()) }
                    != 1
                {
                    // SAFETY: neither number was transferred on failure.
                    unsafe {
                        BN_free(n.as_ptr());
                        BN_free(e.as_ptr());
                    }
                    return Err(Error);
                }
                // SAFETY: EVP_PKEY_new returns a newly owned key.
                let key = Evp(NonNull::new(unsafe { EVP_PKEY_new() }).ok_or(Error)?);
                // SAFETY: key and rsa are live, and set1 retains its own reference.
                if unsafe { EVP_PKEY_set1_RSA(key.0.as_ptr(), rsa.0.as_ptr()) } != 1 {
                    return Err(Error);
                }
                Ok(Self::Rsa(key))
            }
            [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1] => {
                let params = info.parameters.ok_or(Error)?;
                let named = oid(params);
                let mut point = std::borrow::Cow::Borrowed(info.bytes);
                if matches!(point.len(), 65 | 97 | 133) && matches!(point[0], 6 | 7) {
                    if point[0] & 1 != point[point.len() - 1] & 1 {
                        return Err(Error);
                    }
                    point.to_mut()[0] = 4;
                }
                let explicit = named
                    .is_none()
                    .then(|| parse_tree(params, false).ok())
                    .flatten();
                macro_rules! is {
                    ($path:literal) => {{
                        static TRUSTED: std::sync::OnceLock<Option<Vec<super::Node>>> =
                            std::sync::OnceLock::new();
                        explicit.as_ref().is_some_and(|(actual, _)| {
                            let expected = include_bytes!($path);
                            TRUSTED
                                .get_or_init(|| {
                                    parse_tree(expected, false).ok().map(|(nodes, _)| nodes)
                                })
                                .as_ref()
                                .is_some_and(|trusted| {
                                    explicit_ec::matches(params, actual, expected, trusted)
                                })
                        })
                    }};
                }
                let custom = if named == Some(&[0x2b, 0x81, 4, 0, 10])
                    || is!("ec_parameters/secp256k1.der")
                {
                    Some(custom_ec::Curve::Secp256k1)
                } else if named == Some(&[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 7])
                    || is!("ec_parameters/brainpoolP256r1.der")
                {
                    Some(custom_ec::Curve::BrainpoolP256r1)
                } else if named == Some(&[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 8])
                    || is!("ec_parameters/brainpoolP256t1.der")
                {
                    Some(custom_ec::Curve::BrainpoolP256t1)
                } else if named == Some(&[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 11])
                    || is!("ec_parameters/brainpoolP384r1.der")
                {
                    Some(custom_ec::Curve::BrainpoolP384r1)
                } else if named == Some(&[0x2b, 0x24, 3, 3, 2, 8, 1, 1, 12])
                    || is!("ec_parameters/brainpoolP384t1.der")
                {
                    Some(custom_ec::Curve::BrainpoolP384t1)
                } else {
                    None
                };
                if let Some(curve) = custom {
                    return Ok(Self::Custom(custom_ec::Key::new(curve, &point)?));
                }
                let nid = if named == Some(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7])
                    || is!("ec_parameters/prime256v1.der")
                {
                    NID_X9_62_prime256v1
                } else if named == Some(&[0x2b, 0x81, 4, 0, 34])
                    || is!("ec_parameters/secp384r1.der")
                {
                    NID_secp384r1
                } else if named == Some(&[0x2b, 0x81, 4, 0, 35])
                    || is!("ec_parameters/secp521r1.der")
                {
                    NID_secp521r1
                } else {
                    return Err(Error);
                };
                let key = ec_point(nid, &point)?;
                Ok(Self::Ec(key))
            }
            _ => Err(Error),
        }
    }

    pub(crate) fn verify(
        &self,
        algorithm: u32,
        ed448: bool,
        signature: &[u8],
        tbs: &[u8],
    ) -> Result<(), Error> {
        match self {
            Self::Ed448(public) => {
                if !ed448
                    || signature.len() != 114
                    || !canonical_ed448_point(public)
                    || !canonical_ed448_point(&signature[..57])
                {
                    return Err(Error);
                }
                ed448_compat::verify(public, signature, tbs)
            }
            Self::Ec(_) | Self::Custom(_) => {
                let mut digest = [0; 64];
                let len = if algorithm == NID_ecdsa_with_SHA256 {
                    digest[..32].copy_from_slice(&sha256(tbs));
                    32
                } else if algorithm == NID_ecdsa_with_SHA384 {
                    digest[..48].copy_from_slice(&sha384(tbs));
                    48
                } else if algorithm == NID_ecdsa_with_SHA512 {
                    digest.copy_from_slice(&sha512(tbs));
                    64
                } else {
                    return Err(Error);
                };
                match self {
                    Self::Custom(key) => key.verify(&digest[..len], signature),
                    Self::Ec(key) => {
                        // SAFETY: the key and input slices remain live for verification.
                        if unsafe {
                            ECDSA_verify(
                                0,
                                digest.as_ptr(),
                                len,
                                signature.as_ptr(),
                                signature.len(),
                                key.0.as_ptr(),
                            )
                        } == 1
                        {
                            Ok(())
                        } else {
                            Err(Error)
                        }
                    }
                    _ => unreachable!(),
                }
            }
            Self::Rsa(key) | Self::Ed25519(key) => {
                // SAFETY: digest accessors return static descriptors.
                let digest = unsafe {
                    match (self, algorithm) {
                        (Self::Rsa(_), n) if n == NID_sha1WithRSAEncryption => EVP_sha1(),
                        (Self::Rsa(_), n) if n == NID_sha256WithRSAEncryption => EVP_sha256(),
                        (Self::Rsa(_), n) if n == NID_sha384WithRSAEncryption => EVP_sha384(),
                        (Self::Rsa(_), n) if n == NID_sha512WithRSAEncryption => EVP_sha512(),
                        (Self::Ed25519(_), NID_ED25519) => ptr::null(),
                        _ => return Err(Error),
                    }
                };
                // SAFETY: context is newly allocated; the key and input slices remain live.
                let verified = unsafe {
                    let ctx = EVP_MD_CTX_new();
                    if ctx.is_null() {
                        return Err(Error);
                    }
                    let ok = EVP_DigestVerifyInit(
                        ctx,
                        ptr::null_mut(),
                        digest,
                        ptr::null_mut(),
                        key.0.as_ptr(),
                    ) == 1
                        && EVP_DigestVerify(
                            ctx,
                            signature.as_ptr(),
                            signature.len(),
                            tbs.as_ptr(),
                            tbs.len(),
                        ) == 1;
                    EVP_MD_CTX_free(ctx);
                    ok
                };
                if verified { Ok(()) } else { Err(Error) }
            }
        }
    }
}
