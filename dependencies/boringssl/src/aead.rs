use crate::{Error, ffi::*};
use std::ptr::{self, NonNull};
use zeroize::Zeroize;

const MAX_INPUT: u64 = (1 << 36) - 32;

fn vectored_append<'a>(
    inputs: impl IntoIterator<Item = &'a [u8]>,
    out: &mut Vec<u8>,
    call: impl FnOnce(&[CRYPTO_IOVEC]) -> bool,
) -> Result<(), Error> {
    let empty = CRYPTO_IOVEC {
        out: ptr::null_mut(),
        in_: ptr::null(),
        len: 0,
    };
    let inputs = inputs.into_iter();
    // Hints are advisory. Avoid reserving unbounded descriptor storage for
    // iterators that yield few nonempty pieces.
    let input_count = inputs.size_hint().0.min(1024);
    let mut local = [empty; 8];
    let mut overflow = Vec::new();
    let mut count = 0;
    let mut length = 0usize;
    for input in inputs {
        if input.is_empty() {
            continue;
        }
        length = length.checked_add(input.len()).ok_or(Error)?;
        if length as u64 > MAX_INPUT {
            return Err(Error);
        }
        let item = CRYPTO_IOVEC {
            out: ptr::null_mut(),
            in_: input.as_ptr(),
            len: input.len(),
        };
        if count < local.len() {
            local[count] = item;
        } else {
            if count == local.len() {
                overflow
                    .try_reserve(input_count.max(local.len() + 1))
                    .map_err(|_| Error)?;
                overflow.extend_from_slice(&local);
            }
            overflow.try_reserve(1).map_err(|_| Error)?;
            overflow.push(item);
        }
        count += 1;
    }
    let vectors = if count <= local.len() {
        &mut local[..count]
    } else {
        overflow.as_mut_slice()
    };
    let start = out.len();
    out.try_reserve(length).map_err(|_| Error)?;
    let destination = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
    let mut at = 0;
    for item in vectors.iter_mut() {
        // SAFETY: The checked aggregate length fits the reserved, disjoint tail.
        item.out = unsafe { destination.add(at) };
        at += item.len;
    }
    if call(vectors) {
        // SAFETY: Successful native AEAD initializes every vector's full output.
        unsafe { out.set_len(start + length) };
        Ok(())
    } else {
        // SAFETY: The complete attempted tail remains writable reserved storage.
        unsafe { OPENSSL_cleanse(destination.cast(), length) };
        Err(Error)
    }
}

/// Immutable keyed AEAD context with compile-time key, nonce and tag lengths.
/// Construct one of the algorithm aliases below; callers must never reuse a
/// nonce for encryption with the same key. No counters or replay state are held.
pub struct Aead<const KEY: usize, const NONCE: usize, const TAG: usize>(NonNull<EVP_AEAD_CTX>);

/// DAVE media AES-128-GCM with an eight-byte tag and twelve-byte nonce.
pub type Aes128Gcm8 = Aead<16, 12, 8>;
/// AES-128-GCM with a full sixteen-byte tag and twelve-byte nonce (MLS/HPKE).
pub type Aes128Gcm = Aead<16, 12, 16>;
/// AES-256-GCM with a sixteen-byte tag and twelve-byte nonce.
pub type Aes256Gcm = Aead<32, 12, 16>;
/// XChaCha20-Poly1305 with a sixteen-byte tag and twenty-four-byte nonce.
pub type XChaCha20Poly1305 = Aead<32, 24, 16>;

impl Aes128Gcm8 {
    pub fn new(key: &[u8; 16]) -> Result<Self, Error> {
        // SAFETY: This returns the process-lifetime AES-128-GCM descriptor.
        Self::with_algorithm(unsafe { EVP_aead_aes_128_gcm() }, key)
    }
}
impl Aes128Gcm {
    pub fn new(key: &[u8; 16]) -> Result<Self, Error> {
        // SAFETY: This returns the process-lifetime AES-128-GCM descriptor.
        Self::with_algorithm(unsafe { EVP_aead_aes_128_gcm() }, key)
    }
}
impl Aes256Gcm {
    pub fn new(key: &[u8; 32]) -> Result<Self, Error> {
        // SAFETY: This returns the process-lifetime AES-256-GCM descriptor.
        Self::with_algorithm(unsafe { EVP_aead_aes_256_gcm() }, key)
    }
}
impl XChaCha20Poly1305 {
    pub fn new(key: &[u8; 32]) -> Result<Self, Error> {
        // SAFETY: This returns the process-lifetime XChaCha20-Poly1305 descriptor.
        Self::with_algorithm(unsafe { EVP_aead_xchacha20_poly1305() }, key)
    }
}

// SAFETY: aead.h permits concurrent seal/open on these stateless algorithms.
// Each context is initialized once, read-only until exclusive destruction.
unsafe impl<const K: usize, const N: usize, const T: usize> Send for Aead<K, N, T> {}
// SAFETY: The same native contract permits shared calls using disjoint outputs.
unsafe impl<const K: usize, const N: usize, const T: usize> Sync for Aead<K, N, T> {}

impl<const KEY: usize, const NONCE: usize, const TAG: usize> Aead<KEY, NONCE, TAG> {
    fn with_algorithm(algorithm: *const EVP_AEAD, key: &[u8; KEY]) -> Result<Self, Error> {
        // SAFETY: Only the four constructors call this, with their exact key/tag
        // lengths and matching static descriptor. Native allocation copies key.
        NonNull::new(unsafe { EVP_AEAD_CTX_new(algorithm, key.as_ptr(), KEY, TAG) })
            .map(Self)
            .ok_or(Error)
    }

    /// Initialize a disjoint, possibly uninitialized destination with ciphertext.
    /// The returned tag authenticates the entire input and associated data.
    #[inline]
    pub fn seal_uninit(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
        out: &mut [std::mem::MaybeUninit<u8>],
    ) -> Result<[u8; TAG], Error> {
        if out.len() != input.len() {
            return Err(Error);
        }
        // SAFETY: The exclusive destination spans exactly input.len() bytes.
        // seal_raw never reads the destination before writing it.
        unsafe {
            self.seal_raw(
                nonce,
                aad,
                input.as_ptr(),
                out.as_mut_ptr().cast(),
                input.len(),
            )
        }
    }

    /// Encrypt into an equally sized disjoint output; return the detached tag.
    /// Rejection clears the complete output.
    #[inline]
    pub fn seal(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<[u8; TAG], Error> {
        if out.len() != input.len() {
            out.zeroize();
            return Err(Error);
        }
        // SAFETY: Disjoint slices provide readable/writable storage for len bytes.
        unsafe { self.seal_raw(nonce, aad, input.as_ptr(), out.as_mut_ptr(), input.len()) }
    }

    /// Encrypt in place and return the detached tag. Rejection clears the buffer.
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG], Error> {
        let data = buf.as_mut_ptr();
        // SAFETY: Exact aliasing is permitted by BoringSSL; buf is exclusive.
        unsafe { self.seal_raw(nonce, aad, data, data, buf.len()) }
    }

    /// Append ciphertext directly into spare capacity and return the detached tag.
    /// Failure wipes the attempted tail and preserves the prefix and length.
    #[inline]
    pub fn seal_append(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<[u8; TAG], Error> {
        if input.len() as u64 > MAX_INPUT {
            return Err(Error);
        }
        let start = out.len();
        out.try_reserve(input.len()).map_err(|_| Error)?;
        let output = out.spare_capacity_mut().as_mut_ptr().cast();
        // SAFETY: Reserved spare capacity is writable and disjoint from input.
        let tag = unsafe { self.seal_raw(nonce, aad, input.as_ptr(), output, input.len()) }?;
        // SAFETY: Successful encryption initialized the complete appended tail.
        unsafe { out.set_len(start + input.len()) };
        Ok(tag)
    }

    /// Encrypt logically concatenated input pieces without gathering their bytes.
    /// Append output; rejection wipes the attempted tail and preserves the prefix.
    pub fn seal_vectored_append<'a>(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        inputs: impl IntoIterator<Item = &'a [u8]>,
        out: &mut Vec<u8>,
    ) -> Result<[u8; TAG], Error> {
        let mut tag = [0; TAG];
        let mut tag_len = 0;
        let ad = CRYPTO_IVEC {
            in_: aad.as_ptr(),
            len: aad.len(),
        };
        let result = vectored_append(inputs, out, |vectors| {
            // SAFETY: Inputs stay live for this call; validated disjoint output
            // spans cover the reserved tail. Nonce, AAD and tag are separate.
            (unsafe {
                EVP_AEAD_CTX_sealv(
                    self.0.as_ptr(),
                    vectors.as_ptr(),
                    vectors.len(),
                    tag.as_mut_ptr(),
                    &mut tag_len,
                    TAG,
                    nonce.as_ptr(),
                    NONCE,
                    &ad,
                    1,
                )
            }) == 1
                && tag_len == TAG
        });
        if result.is_err() {
            tag.zeroize();
        }
        result.map(|()| tag)
    }

    /// Authenticate logically concatenated input pieces before exposing output.
    /// Rejection wipes the attempted tail and preserves the existing prefix.
    pub fn open_vectored_append<'a>(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        inputs: impl IntoIterator<Item = &'a [u8]>,
        tag: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if tag.len() != TAG {
            return Err(Error);
        }
        let ad = CRYPTO_IVEC {
            in_: aad.as_ptr(),
            len: aad.len(),
        };
        vectored_append(inputs, out, |vectors| {
            // SAFETY: Validated disjoint output spans cover the reserved tail;
            // borrowed inputs, fixed nonce/tag and AAD remain live and separate.
            (unsafe {
                EVP_AEAD_CTX_openv_detached(
                    self.0.as_ptr(),
                    vectors.as_ptr(),
                    vectors.len(),
                    nonce.as_ptr(),
                    NONCE,
                    tag.as_ptr(),
                    tag.len(),
                    &ad,
                    1,
                )
            }) == 1
        })
    }

    /// Allocate ciphertext followed by its authentication tag.
    pub fn seal_combined(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if input.len() as u64 > MAX_INPUT {
            return Err(Error);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(input.len().checked_add(TAG).ok_or(Error)?)
            .map_err(|_| Error)?;
        let tag = self.seal_append(nonce, aad, input, &mut out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    // Input/output address len bytes and either are disjoint or alias exactly.
    #[inline]
    unsafe fn seal_raw(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: *const u8,
        output: *mut u8,
        len: usize,
    ) -> Result<[u8; TAG], Error> {
        let mut tag = [0; TAG];
        let mut tag_len = 0;
        // SAFETY: Callers guarantee bounds/aliasing. Other slices remain live;
        // the initialized context is read-only and tag storage is disjoint.
        let ok = len as u64 <= MAX_INPUT
            && unsafe {
                EVP_AEAD_CTX_seal_scatter(
                    self.0.as_ptr(),
                    output,
                    tag.as_mut_ptr(),
                    &mut tag_len,
                    TAG,
                    nonce.as_ptr(),
                    NONCE,
                    input,
                    len,
                    ptr::null(),
                    0,
                    aad.as_ptr(),
                    aad.len(),
                )
            } == 1;
        if ok && tag_len == TAG {
            Ok(tag)
        } else {
            tag.zeroize();
            // SAFETY: All callers provide writable storage for the entire output.
            unsafe { OPENSSL_cleanse(output.cast(), len) };
            Err(Error)
        }
    }

    /// Authenticate into an equally sized disjoint output. Rejection clears it.
    #[inline]
    pub fn open(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
        tag: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        if out.len() != input.len() || tag.len() != TAG || input.len() as u64 > MAX_INPUT {
            out.zeroize();
            return Err(Error);
        }
        // SAFETY: Checked disjoint input/output and exact nonce/tag bounds.
        unsafe {
            self.open_raw(
                nonce,
                aad,
                input.as_ptr(),
                input.len(),
                tag,
                out.as_mut_ptr(),
            )
        }
    }

    /// Authenticate in place. Rejection clears the complete buffer.
    #[inline]
    pub fn open_in_place(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        tag: &[u8],
        buf: &mut [u8],
    ) -> Result<(), Error> {
        if tag.len() != TAG || buf.len() as u64 > MAX_INPUT {
            buf.zeroize();
            return Err(Error);
        }
        let data = buf.as_mut_ptr();
        // SAFETY: Exact aliasing is permitted; the slice is initialized/exclusive.
        unsafe { self.open_raw(nonce, aad, data, buf.len(), tag, data) }
    }

    /// Append authenticated plaintext directly into spare capacity.
    /// Failure wipes the attempted tail and preserves the prefix and length.
    #[inline]
    pub fn open_append(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
        tag: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if tag.len() != TAG || input.len() as u64 > MAX_INPUT {
            return Err(Error);
        }
        let start = out.len();
        out.try_reserve(input.len()).map_err(|_| Error)?;
        let output = out.spare_capacity_mut().as_mut_ptr().cast();
        // SAFETY: Writable spare capacity is disjoint from input. Failed native
        // output is cleansed; only success exposes the fully initialized tail.
        unsafe { self.open_raw(nonce, aad, input.as_ptr(), input.len(), tag, output) }?;
        // SAFETY: Successful authentication initialized the entire appended tail.
        unsafe { out.set_len(start + input.len()) };
        Ok(())
    }

    /// Authenticate ciphertext followed by its tag and allocate plaintext.
    pub fn open_combined(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let len = input.len().checked_sub(TAG).ok_or(Error)?;
        if len as u64 > MAX_INPUT {
            return Err(Error);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len).map_err(|_| Error)?;
        self.open_append(nonce, aad, &input[..len], &input[len..], &mut out)?;
        Ok(out)
    }

    // Input/output address len bytes and are disjoint or alias exactly; tag is exact.
    #[inline]
    unsafe fn open_raw(
        &self,
        nonce: &[u8; NONCE],
        aad: &[u8],
        input: *const u8,
        len: usize,
        tag: &[u8],
        output: *mut u8,
    ) -> Result<(), Error> {
        // SAFETY: Callers guarantee live storage, bounds, aliasing and exact tag.
        let ok = unsafe {
            EVP_AEAD_CTX_open_gather(
                self.0.as_ptr(),
                output,
                nonce.as_ptr(),
                NONCE,
                input,
                len,
                tag.as_ptr(),
                TAG,
                aad.as_ptr(),
                aad.len(),
            )
        };
        if ok == 1 {
            Ok(())
        } else {
            // SAFETY: Caller provides writable storage for the entire output.
            unsafe { OPENSSL_cleanse(output.cast(), len) };
            Err(Error)
        }
    }
}

impl<const K: usize, const N: usize, const T: usize> Drop for Aead<K, N, T> {
    fn drop(&mut self) {
        // SAFETY: Exclusively owned native allocation. aead.h/mem.h guarantee
        // cleanup/free cleanse the context, including inline key material.
        unsafe { EVP_AEAD_CTX_free(self.0.as_ptr()) };
    }
}
