use super::{destroy, input, session::Ratchet};
use rsdave::{
    Codec, DecryptorStats, EncryptorStats, Error, MediaKeyRatchet, MediaType, Receiver, Sender,
    TRANSITION_GRACE,
};
use std::{
    cell::RefCell,
    ffi::c_void,
    ptr,
    sync::{Arc, Mutex},
    time::Instant,
};

use zeroize::Zeroize;

fn media(value: i32) -> Option<MediaType> {
    match value {
        0 => Some(MediaType::Audio),
        1 => Some(MediaType::Video),
        _ => None,
    }
}
fn codec(value: i32) -> Codec {
    match value {
        1 => Codec::Opus,
        2 => Codec::Vp8,
        3 => Codec::Vp9,
        4 => Codec::H264,
        5 => Codec::H265,
        6 => Codec::Av1,
        _ => Codec::Unknown,
    }
}

#[derive(Default)]
struct Decryptor {
    receiver: Mutex<Receiver>,
    // Foreign key callbacks may inspect stats during decryption. Publish only
    // completed operations and never take the receiver lock for those reads.
    published: std::sync::OnceLock<Mutex<[DecryptorStats; 2]>>,
}
thread_local! {
    static FRAME: RefCell<FrameScratch> = const { RefCell::new(FrameScratch {
        bytes: Vec::new(), small: 0,
    }) };
}

#[derive(Default)]
struct FrameScratch {
    bytes: Vec<u8>,
    small: u8,
}

impl FrameScratch {
    fn clear(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        if self.bytes.len() < 64 * 1024 {
            self.small = self.small.saturating_add(1);
        } else {
            self.small = 0;
        }
        self.bytes.clear();
        // Reuse ordinary large video bursts, but never retain huge outliers.
        if self.bytes.capacity() > 8 * 1024 * 1024
            || (self.small >= 64 && self.bytes.capacity() > 1024 * 1024)
        {
            self.bytes = Vec::new();
        }
    }
}

// The transform reports the bytes already written directly. Any remaining
// bytes are staged, including all plaintext and overlapping input/output.
unsafe fn transform(
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
    run: impl FnOnce(&[u8], &mut Vec<u8>) -> Result<usize, Error>,
) -> Result<(), Error> {
    if written.is_null() {
        return Err(Error::InvalidFrame);
    }
    unsafe { written.write(0) };
    if out.is_null() && cap != 0 {
        return Err(Error::InvalidFrame);
    }
    let frame = unsafe { input(p, n) }.ok_or(Error::InvalidFrame)?;
    let apply = |storage: &mut FrameScratch| {
        let scratch = &mut storage.bytes;
        let result = run(frame, scratch).and_then(|prefix| {
            let size = prefix
                .checked_add(scratch.len())
                .filter(|&size| size <= cap)
                .ok_or(Error::FrameTooLarge)?;
            if !scratch.is_empty() {
                unsafe {
                    ptr::copy_nonoverlapping(scratch.as_ptr(), out.add(prefix), scratch.len())
                };
            }
            unsafe { written.write(size) };
            Ok(())
        });
        storage.clear();
        result
    };
    FRAME.with(|slot| match slot.try_borrow_mut() {
        Ok(mut scratch) => apply(&mut scratch),
        Err(_) => apply(&mut FrameScratch::default()),
    })
}

#[unsafe(no_mangle)]
extern "C" fn daveEncryptorCreate() -> *mut Sender {
    Box::into_raw(Box::new(Sender::new()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveEncryptorDestroy(h: *mut Sender) {
    unsafe { destroy(h) }
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorSetKeyRatchet(h: Option<&Sender>, r: Option<&Ratchet>) {
    if let Some(h) = h {
        let _ = h.set_key_ratchet_for_native(r.map(|s| MediaKeyRatchet::new(**s)));
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorSetPassthroughMode(h: Option<&Sender>, enabled: bool) {
    if let Some(h) = h {
        let _ = h.set_passthrough(enabled);
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorAssignSsrcToCodec(h: Option<&Sender>, ssrc: u32, c: i32) {
    if let Some(h) = h {
        let _ = h.assign_ssrc_to_codec(ssrc, codec(c));
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorGetProtocolVersion(h: Option<&Sender>) -> u16 {
    h.and_then(|s| s.protocol_version().ok()).unwrap_or(0)
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorGetMaxCiphertextByteSize(
    h: Option<&Sender>,
    _media: i32,
    n: usize,
) -> usize {
    h.and_then(|_| Sender::max_ciphertext_byte_size(n).ok())
        .unwrap_or(0)
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorHasKeyRatchet(h: Option<&Sender>) -> bool {
    h.and_then(|s| s.has_key_ratchet().ok()).unwrap_or(false)
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorIsPassthroughMode(h: Option<&Sender>) -> bool {
    h.and_then(|s| s.is_passthrough().ok()).unwrap_or(false)
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveEncryptorEncrypt(
    h: Option<&Sender>,
    kind: i32,
    ssrc: u32,
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    let result = unsafe {
        transform(p, n, out, cap, written, |frame, scratch| {
            let sender = h.ok_or(Error::InvalidFrame)?;
            let kind = media(kind).ok_or(Error::InvalidFrame)?;
            // Use the direct path only when both complete spans are disjoint.
            // Foreign output storage need not contain initialized bytes.
            let disjoint = p.addr().checked_add(n).is_some_and(|end| end <= out.addr())
                || out
                    .addr()
                    .checked_add(cap)
                    .is_some_and(|end| end <= p.addr());
            if disjoint && cap != 0 && cap <= isize::MAX as usize {
                let destination = std::slice::from_raw_parts_mut(out.cast(), cap);
                sender.encrypt_media_split(kind, ssrc, frame, scratch, destination)
            } else {
                sender
                    .encrypt_media_into_bounded(kind, ssrc, frame, scratch, cap)
                    .map(|_| 0)
            }
        })
    };
    match result {
        Ok(()) => 0,
        Err(Error::MissingKey) => 2,
        Err(Error::Expired | Error::Generation) => 3,
        Err(Error::TooManyAttempts) => 4,
        Err(_) => 1,
    }
}
type VersionChanged = extern "C" fn(*mut c_void);

#[cfg(target_family = "wasm")]
#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveEncryptorSetBaseSecret(
    h: Option<&Sender>,
    p: *const u8,
    n: usize,
    suite: u16,
) -> bool {
    h.zip(unsafe { input(p, n) })
        .is_some_and(|(h, s)| h.install_raw_ratchet(suite, s).is_ok())
}
#[cfg(target_family = "wasm")]
#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveDecryptorSetBaseSecret(
    h: Option<&Decryptor>,
    p: *const u8,
    n: usize,
    suite: u16,
) -> bool {
    h.zip(unsafe { input(p, n) }).is_some_and(|(h, s)| {
        Receiver::with_locked(&h.receiver, |r| {
            r.install_raw_ratchet(suite, s, Instant::now(), TRANSITION_GRACE)
        })
        .is_ok_and(|result| result.is_ok())
    })
}

// The C++ adapter transfers unique ownership of its IKeyRatchet to this object.
// The sender/receiver lock serializes access to the generation source.
#[repr(C)]
struct Provider {
    object: usize,
    get: extern "C" fn(usize, u32, *mut u8) -> bool,
    delete: extern "C" fn(usize, u32),
    destroy: extern "C" fn(usize),
}

impl rsdave::MediaKeyProvider for Provider {
    fn key(&mut self, generation: u32) -> Result<[u8; 16], Error> {
        let mut key = zeroize::Zeroizing::new([0; 16]);
        (self.get)(self.object, generation, key.as_mut_ptr())
            .then_some(*key)
            .ok_or(Error::Expired)
    }
    fn delete_key(&mut self, generation: u32) {
        (self.delete)(self.object, generation)
    }
}
impl Drop for Provider {
    fn drop(&mut self) {
        (self.destroy)(self.object)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveEncryptorSetProvider(
    h: Option<&Sender>,
    provider: Provider,
    domain: *const u8,
    n: usize,
) {
    if let (Some(h), Some(id)) = (h, unsafe { input(domain, n) }) {
        let _ = h.install_key_provider(id, Box::new(provider));
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveDecryptorSetProvider(
    h: Option<&Decryptor>,
    provider: Provider,
    domain: *const u8,
    n: usize,
    grace: u64,
) {
    if let (Some(h), Some(id)) = (h, unsafe { input(domain, n) }) {
        let _ = Receiver::with_locked(&h.receiver, |rx| {
            h.published.get_or_init(|| {
                Mutex::new([rx.stats(MediaType::Audio), rx.stats(MediaType::Video)])
            });
            rx.install_key_provider(
                id,
                Box::new(provider),
                Instant::now(),
                std::time::Duration::from_secs(grace),
            )
        });
    }
}

#[unsafe(no_mangle)]
extern "C" fn rsdaveDecryptorRetire(h: Option<&Decryptor>, grace: u64) {
    if let Some(h) = h {
        let _ = Receiver::with_locked(&h.receiver, |rx| {
            rx.retire(Instant::now(), std::time::Duration::from_secs(grace))
        });
    }
}
#[unsafe(no_mangle)]
extern "C" fn rsdaveDecryptorPassthrough(h: Option<&Decryptor>, enabled: bool, grace: u64) {
    if let Some(h) = h {
        let _ = Receiver::with_locked(&h.receiver, |rx| {
            rx.transition_passthrough(
                enabled,
                Instant::now(),
                std::time::Duration::from_secs(grace),
            )
        });
    }
}
#[unsafe(no_mangle)]
extern "C" fn rsdaveEncryptorCodec(h: Option<&Sender>, ssrc: u32) -> i32 {
    h.and_then(|s| s.codec_for_ssrc(ssrc).ok())
        .unwrap_or(Codec::Unknown) as i32
}

#[unsafe(no_mangle)]
extern "C" fn rsdaveRatchetOpen(secret: Option<&Ratchet>) -> *mut MediaKeyRatchet {
    secret.map_or(ptr::null_mut(), |s| {
        Box::into_raw(Box::new(MediaKeyRatchet::new(**s)))
    })
}
#[unsafe(no_mangle)]
extern "C" fn rsdaveRatchetGet(
    h: Option<&mut MediaKeyRatchet>,
    generation: u32,
    out: Option<&mut std::mem::MaybeUninit<[u8; 16]>>,
) -> bool {
    let Some((h, out)) = h.zip(out) else {
        return false;
    };
    match h.key(generation) {
        Ok(key) => {
            out.write(key);
            true
        }
        Err(_) => false,
    }
}
#[unsafe(no_mangle)]
extern "C" fn rsdaveRatchetDelete(h: Option<&mut MediaKeyRatchet>, generation: u32) {
    if let Some(h) = h {
        h.delete_key(generation);
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveRatchetClose(h: *mut MediaKeyRatchet) {
    unsafe { destroy(h) }
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorSetProtocolVersionChangedCallback(
    h: Option<&Sender>,
    cb: Option<VersionChanged>,
    data: *mut c_void,
) {
    let data = data as usize;
    if let Some(h) = h {
        let _ =
            h.set_protocol_version_changed_callback(cb.map(|f| -> Arc<dyn Fn() + Send + Sync> {
                Arc::new(move || f(data as *mut c_void))
            }));
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveEncryptorGetStats(
    h: Option<&Sender>,
    kind: i32,
    stats: Option<&mut std::mem::MaybeUninit<EncryptorStats>>,
) {
    if let Some(stats) = stats {
        stats.write(
            h.zip(media(kind))
                .and_then(|(h, m)| h.stats(m).ok())
                .unwrap_or_default(),
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn daveDecryptorCreate() -> *mut Decryptor {
    Box::into_raw(Box::new(Decryptor::default()))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveDecryptorDestroy(h: *mut Decryptor) {
    unsafe { destroy(h) }
}
#[unsafe(no_mangle)]
extern "C" fn daveDecryptorTransitionToKeyRatchet(h: Option<&Decryptor>, r: Option<&Ratchet>) {
    if let Some(h) = h {
        let _ = Receiver::with_locked(&h.receiver, |rx| match r {
            Some(secret) => rx.install(**secret, Instant::now(), TRANSITION_GRACE),
            None => rx.retire(Instant::now(), TRANSITION_GRACE),
        });
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveDecryptorTransitionToPassthroughMode(h: Option<&Decryptor>, enabled: bool) {
    if let Some(h) = h {
        let _ = Receiver::with_locked(&h.receiver, |rx| {
            rx.transition_passthrough(enabled, Instant::now(), TRANSITION_GRACE)
        });
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveDecryptorDecrypt(
    h: Option<&Decryptor>,
    kind: i32,
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    written: *mut usize,
) -> i32 {
    let result = rsdave::with_deferred_native_logs(|| unsafe {
        transform(p, n, out, cap, written, |bytes, scratch| {
            let h = h.ok_or(Error::InvalidFrame)?;
            let mut rx = h.receiver.lock().map_err(|_| Error::LockPoisoned)?;
            let media = media(kind).ok_or(Error::InvalidFrame)?;
            let result = rx.decrypt_into_bounded(media, bytes, Instant::now(), scratch, cap);
            if let Some(published) = h.published.get() {
                published
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)[media as usize] =
                    rx.stats(media);
            }
            result.map(|_| 0)
        })
    });
    match result {
        Ok(()) => 0,
        Err(Error::MissingKey) => 2,
        Err(Error::Replay) => 3,
        Err(Error::Expired | Error::Generation) => 4,
        Err(_) => 1,
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveDecryptorGetMaxPlaintextByteSize(
    h: Option<&Decryptor>,
    _kind: i32,
    n: usize,
) -> usize {
    h.map_or(0, |_| Receiver::max_plaintext_byte_size(n))
}
#[unsafe(no_mangle)]
extern "C" fn daveDecryptorGetStats(
    h: Option<&Decryptor>,
    kind: i32,
    stats: Option<&mut std::mem::MaybeUninit<DecryptorStats>>,
) {
    if let Some(stats) = stats {
        stats.write(
            h.zip(media(kind))
                .and_then(|(h, m)| {
                    if let Some(published) = h.published.get() {
                        return published.lock().ok().map(|stats| stats[m as usize]);
                    }
                    h.receiver.lock().ok().map(|r| r.stats(m))
                })
                .unwrap_or_default(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_scratch_reuses_large_bursts_and_releases_after_small_frames() {
        let mut storage = FrameScratch::default();
        storage.bytes.resize(2 * 1024 * 1024, 1);
        storage.clear();
        assert!(storage.bytes.is_empty());
        let capacity = storage.bytes.capacity();
        for _ in 0..63 {
            storage.bytes.extend_from_slice(b"audio");
            storage.clear();
        }
        assert_eq!(storage.bytes.capacity(), capacity);
        storage.clear();
        assert_eq!(storage.bytes.capacity(), 0);
        storage.bytes.reserve(9 * 1024 * 1024);
        storage.clear();
        assert_eq!(storage.bytes.capacity(), 0);
    }

    #[test]
    fn direct_and_partially_overlapping_ciphertext_match_owned_output() {
        for codec in [1, 2, 3] {
            let tx = Sender::new();
            let expected = Sender::new();
            for sender in [&tx, &expected] {
                daveEncryptorSetKeyRatchet(Some(sender), Some(&Ratchet::new([5; 16])));
                daveEncryptorAssignSsrcToCodec(Some(sender), 7, codec);
            }
            let frame = vec![1; 8192];
            let mut buffer = vec![0u8; frame.len() + 256];
            for offset in [None, Some(3), Some(0)] {
                let mut written = 999;
                buffer[..frame.len()].copy_from_slice(&frame);
                let src = if offset.is_some() {
                    buffer.as_ptr()
                } else {
                    frame.as_ptr()
                };
                let start = offset.unwrap_or(0);
                // SAFETY: the two advertised spans are live and written is separate.
                let result = unsafe {
                    daveEncryptorEncrypt(
                        Some(&tx),
                        1,
                        7,
                        src,
                        frame.len(),
                        buffer.as_mut_ptr().add(start),
                        buffer.len() - start,
                        &mut written,
                    )
                };
                assert_eq!(result, 0);
                assert_eq!(
                    &buffer[start..start + written],
                    expected.encrypt_media(MediaType::Video, 7, &frame).unwrap()
                );
            }
            let mut written = 123;
            buffer.fill(9);
            // SAFETY: the provided destination contains frame.len() initialized bytes.
            assert_eq!(
                unsafe {
                    daveEncryptorEncrypt(
                        Some(&tx),
                        1,
                        7,
                        frame.as_ptr(),
                        frame.len(),
                        buffer.as_mut_ptr(),
                        frame.len(),
                        &mut written,
                    )
                },
                1
            );
            assert_eq!(written, 0);
            assert!(buffer.iter().all(|b| *b == 9));
        }
    }

    #[test]
    fn aliased_buffers_and_short_output_preserve_retry_and_native_passthrough() {
        let tx = Sender::new();
        let rx = Decryptor::default();
        let secret = Ratchet::new([7; 16]);
        daveEncryptorSetKeyRatchet(Some(&tx), Some(&secret));
        daveDecryptorTransitionToKeyRatchet(Some(&rx), Some(&secret));
        daveEncryptorAssignSsrcToCodec(Some(&tx), 7, 1);
        let plain = b"bounded round trip";
        let mut buffer = [0u8; 128];
        buffer[..plain.len()].copy_from_slice(plain);
        let p = buffer.as_mut_ptr();
        let mut written = 0;
        // SAFETY: each input/output range is contained in the same live array;
        // written is separate writable storage, as required by dave.h.
        unsafe {
            assert_eq!(
                daveEncryptorEncrypt(
                    Some(&tx),
                    0,
                    7,
                    p,
                    plain.len(),
                    p,
                    buffer.len(),
                    &mut written
                ),
                0
            );
            let cipher_len = written;
            assert_eq!(
                daveDecryptorDecrypt(Some(&rx), 0, p, cipher_len, p, 3, &mut written),
                1
            );
            assert_eq!(written, 0);
            assert_eq!(
                daveDecryptorDecrypt(Some(&rx), 0, p, cipher_len, p, plain.len(), &mut written),
                0
            );
            assert_eq!(&buffer[..written], plain);
            daveEncryptorSetPassthroughMode(Some(&tx), true);
            assert_eq!(
                daveEncryptorEncrypt(Some(&tx), 0, 7, p, plain.len(), p, 3, &mut written),
                0
            );
            assert_eq!(&buffer[..written], &plain[..3]);
        }
    }
}
