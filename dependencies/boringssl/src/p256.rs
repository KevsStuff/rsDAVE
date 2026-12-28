use crate::{Error, ffi::*, sha256};
use std::ptr::{self, NonNull};
use zeroize::Zeroize;

/// Owned P-256 key. No raw pointer or borrowed provider storage escapes this module.
pub struct P256(NonNull<EC_KEY>);
// SAFETY: ec_key.h permits concurrent const operations. Construction and import
// finish before ownership escapes; no method mutates the native key afterwards.
unsafe impl Send for P256 {}
// SAFETY: All shared methods use the native non-mutating const-key operations.
unsafe impl Sync for P256 {}
impl Drop for P256 {
    fn drop(&mut self) {
        // SAFETY: This allocation is owned exactly once; EC_KEY_free clears the scalar.
        unsafe { EC_KEY_free(self.0.as_ptr()) };
    }
}
impl P256 {
    fn new() -> Result<Self, Error> {
        // SAFETY: The generated NID selects the pinned P-256 group.
        NonNull::new(unsafe { EC_KEY_new_by_curve_name(NID_X9_62_prime256v1 as _) })
            .map(Self)
            .ok_or(Error)
    }
    pub fn generate() -> Result<Self, Error> {
        let key = Self::new()?;
        // SAFETY: key is an exclusively owned initialized EC_KEY.
        if unsafe { EC_KEY_generate_key(key.0.as_ptr()) } == 1 {
            Ok(key)
        } else {
            Err(Error)
        }
    }
    fn import_secret(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 32 {
            return Err(Error);
        }
        let key = Self::new()?;
        // SAFETY: Import consumes the live, exact-sized input without retaining it.
        // At the pin, EC_KEY_oct2priv calls EC_KEY_set_private_key, which rejects
        // zero and scalars outside the group order via ec_bignum_to_scalar.
        if unsafe { EC_KEY_oct2priv(key.0.as_ptr(), bytes.as_ptr(), bytes.len()) } != 1 {
            return Err(Error);
        }
        Ok(key)
    }

    pub fn from_secret(bytes: &[u8]) -> Result<Self, Error> {
        let key = Self::import_secret(bytes)?;
        // SAFETY: Borrowed group/scalar remain live with key; point is freed on all paths.
        let ok = unsafe {
            let group = EC_KEY_get0_group(key.0.as_ptr());
            let point = NonNull::new(EC_POINT_new(group)).ok_or(Error)?;
            let ok = EC_POINT_mul(
                group,
                point.as_ptr(),
                EC_KEY_get0_private_key(key.0.as_ptr()),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
            ) == 1
                && EC_KEY_set_public_key(key.0.as_ptr(), point.as_ptr()) == 1
                && EC_KEY_check_key(key.0.as_ptr()) == 1;
            EC_POINT_free(point.as_ptr());
            ok
        };
        if ok { Ok(key) } else { Err(Error) }
    }

    /// Sign with a natively validated scalar, without deriving an unused public
    /// point. The scalar-only native key never escapes this operation.
    pub fn sign_with_secret(secret: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
        Self::import_secret(secret)?.sign(data)
    }

    /// ECDH with a natively validated scalar and fully validated peer point,
    /// without deriving an unused local public point.
    pub fn dh_with_secret(
        secret: &[u8],
        public: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        Self::import_secret(secret)?.dh(public)
    }
    pub fn from_public(bytes: &[u8]) -> Result<Self, Error> {
        let mut hybrid = [0; 65];
        // libdave's OpenSSL reference also accepts SEC1 hybrid points. BoringSSL
        // omits that encoding: check its redundant public parity bit, then let
        // the native parser validate the unchanged affine coordinates.
        let bytes = if bytes.len() == 65 && matches!(bytes[0], 6 | 7) {
            if bytes[0] & 1 != bytes[64] & 1 {
                return Err(Error);
            }
            hybrid.copy_from_slice(bytes);
            hybrid[0] = 4;
            &hybrid[..]
        } else {
            bytes
        };
        if !((bytes.len() == 65 && bytes[0] == 4)
            || (bytes.len() == 33 && matches!(bytes[0], 2 | 3)))
        {
            return Err(Error);
        }
        let key = Self::new()?;
        // SAFETY: The bounded input is live; import validates the point on the P-256 group.
        let ok = unsafe {
            EC_KEY_oct2key(key.0.as_ptr(), bytes.as_ptr(), bytes.len(), ptr::null_mut()) == 1
                && EC_KEY_check_key(key.0.as_ptr()) == 1
        };
        if ok { Ok(key) } else { Err(Error) }
    }
    pub fn secret(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        let mut out = zeroize::Zeroizing::new([0; 32]);
        // SAFETY: The provider writes at most out.len() bytes; key remains live.
        if unsafe { EC_KEY_priv2oct(self.0.as_ptr(), out.as_mut_ptr(), out.len()) } == 32 {
            Ok(out)
        } else {
            Err(Error)
        }
    }
    pub fn public(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![0; 65];
        // SAFETY: Borrowed point/group stay live; 4 selects uncompressed X9.62 encoding.
        let len = unsafe {
            EC_POINT_point2oct(
                EC_KEY_get0_group(self.0.as_ptr()),
                EC_KEY_get0_public_key(self.0.as_ptr()),
                point_conversion_form_t_POINT_CONVERSION_UNCOMPRESSED,
                out.as_mut_ptr(),
                out.len(),
                ptr::null_mut(),
            )
        };
        if len == 65 { Ok(out) } else { Err(Error) }
    }
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let digest = sha256(data);
        let mut out = vec![0; 72];
        let mut len = 0;
        // SAFETY: 72 is the maximum DER P-256 signature size; digest is SHA-256.
        let ok = unsafe {
            ECDSA_sign(
                0,
                digest.as_ptr(),
                digest.len(),
                out.as_mut_ptr(),
                &mut len,
                self.0.as_ptr(),
            )
        };
        if ok != 1 || len as usize > out.len() {
            out.zeroize();
            return Err(Error);
        }
        out.truncate(len as usize);
        Ok(out)
    }
    pub fn verify(&self, signature: &[u8], data: &[u8]) -> Result<(), Error> {
        if signature.len() > 72 {
            return Err(Error);
        }
        let digest = sha256(data);
        // SAFETY: All input buffers remain live and key contains a validated P-256 point.
        if unsafe {
            ECDSA_verify(
                0,
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                self.0.as_ptr(),
            )
        } == 1
        {
            Ok(())
        } else {
            Err(Error)
        }
    }
    pub fn dh(&self, public: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        let public = Self::from_public(public)?;
        let mut out = zeroize::Zeroizing::new([0; 32]);
        // SAFETY: Both keys are validated P-256 keys, and out has the exact shared-secret size.
        let len = unsafe {
            ECDH_compute_key(
                out.as_mut_ptr().cast(),
                out.len(),
                EC_KEY_get0_public_key(public.0.as_ptr()),
                self.0.as_ptr(),
                None,
            )
        };
        if len == 32 { Ok(out) } else { Err(Error) }
    }
}
