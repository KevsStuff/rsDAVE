use crate::{Error, ffi::*};
use zeroize::Zeroize;

/// Compare equal-length contents in constant time. Lengths are not secret.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        // SAFETY: Both live slices provide the checked equal number of bytes.
        && unsafe { CRYPTO_memcmp(left.as_ptr().cast(), right.as_ptr().cast(), left.len()) } == 0
}

// Upstream's inline one-shot helpers use this same stack-based sequence.
macro_rules! sha2_digest {
    ($vis:vis $name:ident, $size:literal, $ctx:ty, $init:ident, $update:ident, $final:ident) => {
        $vis fn $name(data: &[u8]) -> [u8; $size] {
            let mut out = [0; $size];
            let mut ctx = std::mem::MaybeUninit::<$ctx>::uninit();
            // SAFETY: Every operation uses the correctly sized context.
            // Init initializes it, and Final writes exactly the digest width.
            let ok = unsafe {
                let ctx = ctx.as_mut_ptr();
                let ok = $init(ctx) == 1
                    && $update(ctx, data.as_ptr().cast(), data.len()) == 1
                    && $final(out.as_mut_ptr(), ctx) == 1;
                OPENSSL_cleanse(ctx.cast(), std::mem::size_of::<$ctx>());
                ok
            };
            assert!(ok, "BoringSSL SHA-2 operation failed");
            out
        }
    };
}

sha2_digest!(pub sha256, 32, SHA256_CTX, SHA256_Init, SHA256_Update, SHA256_Final);
sha2_digest!(
    pub sha384,
    48,
    SHA512_CTX,
    SHA384_Init,
    SHA384_Update,
    SHA384_Final
);
sha2_digest!(
    pub sha512,
    64,
    SHA512_CTX,
    SHA512_Init,
    SHA512_Update,
    SHA512_Final
);

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], Error> {
    let mut out = [0; 32];
    let mut len = 0;
    // SAFETY: All slices remain live; EVP_sha256 writes exactly 32 output bytes.
    let ok = unsafe {
        HMAC(
            EVP_sha256(),
            key.as_ptr().cast(),
            key.len(),
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            &mut len,
        )
    };
    if !ok.is_null() && len == 32 {
        Ok(out)
    } else {
        out.zeroize();
        Err(Error)
    }
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
    let mut out = zeroize::Zeroizing::new([0; 32]);
    let mut len = 0;
    // SAFETY: SHA-256 extract writes 32 bytes; input slices are live and disjoint.
    let ok = unsafe {
        HKDF_extract(
            out.as_mut_ptr(),
            &mut len,
            EVP_sha256(),
            ikm.as_ptr(),
            ikm.len(),
            salt.as_ptr(),
            salt.len(),
        )
    };
    if ok == 1 && len == 32 {
        Ok(out)
    } else {
        out.zeroize();
        Err(Error)
    }
}

/// SHA-2 hash used by the MLS ratchet.
#[derive(Clone, Copy)]
pub enum HkdfHash {
    Sha256,
    Sha384,
    Sha512,
}

/// RFC 5869 expansion with SHA-256; rejection clears the complete output.
pub fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    hkdf_expand_with_hash(HkdfHash::Sha256, prk, info, out)
}

/// RFC 5869 expansion with the selected hash; rejection clears the output.
pub fn hkdf_expand_with_hash(
    hash: HkdfHash,
    prk: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    // SAFETY: The exclusive output slice supplies its declared capacity.
    let ok = unsafe {
        let md = match hash {
            HkdfHash::Sha256 => EVP_sha256(),
            HkdfHash::Sha384 => EVP_sha384(),
            HkdfHash::Sha512 => EVP_sha512(),
        };
        HKDF_expand(
            out.as_mut_ptr(),
            out.len(),
            md,
            prk.as_ptr(),
            prk.len(),
            info.as_ptr(),
            info.len(),
        )
    };
    if ok == 1 {
        Ok(())
    } else {
        out.zeroize();
        Err(Error)
    }
}

/// Derive a key with RFC 7914 scrypt, limited to 64 MiB of working memory.
/// Invalid parameters or native failure clear the entire output.
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    out: &mut [u8],
) -> Result<(), Error> {
    const MAX_MEM: usize = 64 * 1024 * 1024;
    let n = 1u64.checked_shl(u32::from(log_n));
    let memory = n
        .and_then(|n| n.checked_mul(u64::from(r)))
        .and_then(|v| v.checked_mul(128));
    if log_n == 0
        || r == 0
        || p == 0
        || u64::from(r) * u64::from(p) >= 1 << 30
        || u64::from(log_n) >= 16 * u64::from(r)
        || out.is_empty()
        || out.len() as u64 > 32 * u64::from(u32::MAX)
        || memory.is_none_or(|m| m > MAX_MEM as u64)
    {
        out.zeroize();
        return Err(Error);
    }
    // SAFETY: All pointers reference live input/output slices with their exact
    // lengths. Checked scrypt parameters bound N and memory; out is exclusive.
    let ok = unsafe {
        EVP_PBE_scrypt(
            password.as_ptr().cast(),
            password.len(),
            salt.as_ptr(),
            salt.len(),
            n.unwrap(),
            u64::from(r),
            u64::from(p),
            MAX_MEM,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if ok == 1 {
        Ok(())
    } else {
        out.zeroize();
        Err(Error)
    }
}

pub fn random_bytes(out: &mut [u8]) -> Result<(), Error> {
    // SAFETY: out is exclusively writable for its declared length.
    if unsafe { RAND_bytes(out.as_mut_ptr(), out.len()) } == 1 {
        Ok(())
    } else {
        out.zeroize();
        Err(Error)
    }
}
