use crate::{
    Codec, EncryptorStats, Error, MediaKeyRatchet, MediaType, codec,
    ratchet::{DomainIdentity, Ratchet, SHIFT, base_identity, provider_identity},
    wire,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_RETIRED_DOMAINS: usize = 65_536;

thread_local! {
    // Per-thread codec scratch, so encryption runs outside the sender lock.
    static PREPARED: RefCell<codec::Prepared> = RefCell::default();
}

#[derive(Clone, Copy)]
enum CodecSource {
    Explicit(Codec),
    Ssrc(u32),
}

struct Frame<'a> {
    #[cfg(feature = "log")]
    source: CodecSource,
    bytes: &'a [u8],
    media: MediaType,
    transition_generation: u64,
    capacity: usize,
}

struct Domain {
    ratchet: Ratchet,
    generation: Option<u32>,
    cipher: Option<Arc<crate::cipher::Cipher>>,
}

// Hold the installed host source until after the media mutex is released. Its
// destructor may inspect the sender or log through application code.
struct KeyChange<'a> {
    state: std::sync::MutexGuard<'a, State>,
    _retained: Option<crate::ratchet::SharedProvider>,
}
impl<'a> KeyChange<'a> {
    fn new(state: std::sync::MutexGuard<'a, State>) -> Self {
        let retained = state
            .active
            .as_ref()
            .and_then(|d| d.ratchet.external.clone());
        Self {
            state,
            _retained: retained,
        }
    }
}
impl std::ops::Deref for KeyChange<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.state
    }
}
impl std::ops::DerefMut for KeyChange<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

#[derive(Default)]
struct State {
    closed: bool,
    active: Option<Domain>,
    key_domain_identity: Option<DomainIdentity>,
    retired_domains: BTreeSet<DomainIdentity>,
    counter: u64,
    pending: Option<Box<Zeroizing<[u8; 16]>>>,
    session_pending: Option<Box<Zeroizing<[u8; 16]>>>,
    passthrough: bool,
    passthrough_generation: u64,
    transition_paused: bool,
    session_finalizing: bool,
    transition_generation: u64,
    codecs: BTreeMap<u32, Codec>,
    stats: [EncryptorStats; 2],
    protocol_changed: Option<Arc<dyn Fn() + Send + Sync>>,
    // None represents libdave's initial TimePoint::min().
    #[cfg(feature = "log")]
    last_stats: Option<std::time::Instant>,
}

impl State {
    fn clear_media(&mut self) {
        self.active = None;
        self.pending = None;
        self.session_pending = None;
        self.transition_paused = false;
        self.transition_generation = self.transition_generation.wrapping_add(1);
    }

    fn install_secret(&mut self, secret: &[u8; 16]) -> Result<bool, Error> {
        self.install_domain(Some((base_identity(secret), Ratchet::new(secret))))
    }

    fn install_domain(
        &mut self,
        ratchet: Option<(DomainIdentity, Ratchet)>,
    ) -> Result<bool, Error> {
        if self.closed {
            return Err(Error::MissingKey);
        }
        let Some((domain, ratchet)) = ratchet else {
            if self.active.take().is_some() {
                self.transition_generation = self.transition_generation.wrapping_add(1);
            }
            return Ok(false);
        };
        let reinstalled = self.key_domain_identity == Some(domain);
        if !reinstalled {
            if self.retired_domains.contains(&domain) {
                return Err(Error::InvalidTransition);
            }
            if let Some(previous) = self.key_domain_identity.filter(|_| self.counter != 0) {
                if self.retired_domains.len() >= MAX_RETIRED_DOMAINS {
                    return Err(Error::NonceExhausted);
                }
                self.retired_domains.insert(previous);
            }
            self.key_domain_identity = Some(domain);
            self.counter = 0;
            self.transition_generation = self.transition_generation.wrapping_add(1);
        }
        self.active = Some(Domain {
            ratchet,
            generation: None,
            cipher: None,
        });
        Ok(reinstalled)
    }

    fn set_passthrough(&mut self, enabled: bool) -> Option<Arc<dyn Fn() + Send + Sync>> {
        if self.passthrough == enabled {
            return None;
        }
        self.passthrough = enabled;
        self.passthrough_generation = self.passthrough_generation.wrapping_add(1);
        self.protocol_changed.clone()
    }
}

/// A shared nonce allocator for every media stream belonging to one sender.
///
/// Preparation does not activate a key. Call `execute` only when the protocol's
/// execute-transition instruction arrives. Never instantiate another `Sender`
/// for a previously used exporter secret, including after dropping this object.
#[derive(Clone, Default)]
pub struct Sender(Arc<Mutex<State>>);

pub(crate) enum SessionKey<'a> {
    Install(&'a [u8; 16]),
    Active(DomainIdentity),
}

pub(crate) struct SessionFinalizationGuard(Sender);
impl Drop for SessionFinalizationGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.0.lock() {
            state.session_finalizing = false;
        }
    }
}

impl Sender {
    pub(crate) fn finalization_guard(&self) -> SessionFinalizationGuard {
        SessionFinalizationGuard(self.clone())
    }
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn close(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let (notify, callback) = {
            let mut state = KeyChange::new(
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            state.closed = true;
            state.clear_media();
            let notify = std::mem::take(&mut state.passthrough);
            (notify, state.protocol_changed.take())
        };
        callback.filter(|_| notify)
    }

    pub(crate) fn revoke_and_replace(&mut self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let (next, callback) = {
            let mut old = KeyChange::new(
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            old.closed = true;
            old.clear_media();
            let notify = std::mem::take(&mut old.passthrough);
            let callback = old.protocol_changed.take();
            let next = State {
                key_domain_identity: old.key_domain_identity,
                counter: old.counter,
                retired_domains: std::mem::take(&mut old.retired_domains),
                codecs: std::mem::take(&mut old.codecs),
                stats: old.stats,
                protocol_changed: callback.clone(),
                ..State::default()
            };
            (next, callback.filter(|_| notify))
        };
        *self = Self(Arc::new(Mutex::new(next)));
        callback
    }

    /// Explicitly select unencrypted protocol-disabled media. This trusted
    /// control affects all clones without resetting keys or nonce allocation.
    pub fn set_passthrough(&self, enabled: bool) -> Result<(), Error> {
        let callback = {
            let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
            if state.closed {
                return Err(Error::MissingKey);
            }
            if state.session_finalizing {
                return Err(Error::TransitionBusy);
            }
            state.set_passthrough(enabled)
        };
        // User callbacks can query this sender; never invoke one under its lock.
        if let Some(callback) = callback {
            callback();
        }
        Ok(())
    }

    pub fn set_protocol_version_changed_callback(
        &self,
        callback: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<(), Error> {
        let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
        if state.closed {
            return Err(Error::MissingKey);
        }
        let previous = std::mem::replace(&mut state.protocol_changed, callback);
        drop(state);
        drop(previous);
        Ok(())
    }
    pub fn stats(&self, media: MediaType) -> Result<EncryptorStats, Error> {
        Ok(self.0.lock().map_err(|_| Error::LockPoisoned)?.stats[media as usize])
    }
    /// Replace the ratchet, preserving the nonce sequence for the current key domain
    /// even after removing its ratchet. A new domain restarts the sequence.
    /// Returns `InvalidTransition` for a retired domain that allocated nonces, or
    /// `NonceExhausted` if the sender cannot track another retired domain.
    pub fn set_key_ratchet(&self, ratchet: Option<MediaKeyRatchet>) -> Result<(), Error> {
        self.install_key_ratchet(ratchet, false)
    }

    /// The native setter has no error return. Remove its active key atomically
    /// if a rejected install would otherwise leave it sending in the wrong epoch.
    pub fn set_key_ratchet_for_native(
        &self,
        ratchet: Option<MediaKeyRatchet>,
    ) -> Result<(), Error> {
        self.install_key_ratchet(ratchet, true)
    }

    /// Install a variable-length SHA-256 MLS ratchet base secret.
    pub fn install_base_secret(&self, secret: &[u8]) -> Result<(), Error> {
        self.install_raw_ratchet(2, secret)
    }

    /// Install a raw libdave WASM ratchet, using the selected MLS cipher suite
    /// for key derivation and AES-128-GCM for DAVE media.
    pub fn install_raw_ratchet(&self, suite_id: u16, secret: &[u8]) -> Result<(), Error> {
        if secret.is_empty() {
            return Err(Error::MissingKey);
        }
        let suite = crate::ratchet::RawSuite::from_id(suite_id)?;
        self.install_domain(Some(Ratchet::raw_domain(secret, suite)), true)
    }

    /// Install a host-owned generation source with its stable, opaque nonce-domain ID.
    /// Keep one source type and ID for each key domain for the sender's lifetime.
    pub fn install_key_provider(
        &self,
        domain: &[u8],
        provider: Box<dyn crate::MediaKeyProvider>,
    ) -> Result<(), Error> {
        self.install_domain(
            Some((provider_identity(domain), Ratchet::from_provider(provider))),
            true,
        )
    }

    fn install_key_ratchet(
        &self,
        ratchet: Option<MediaKeyRatchet>,
        clear_on_rejection: bool,
    ) -> Result<(), Error> {
        self.install_domain(
            ratchet.map(|r| (base_identity(r.domain_identity_ref()), r.into_inner())),
            clear_on_rejection,
        )
    }

    fn install_domain(
        &self,
        ratchet: Option<(DomainIdentity, Ratchet)>,
        clear_on_rejection: bool,
    ) -> Result<(), Error> {
        // A rejected incoming provider must likewise be destroyed outside the lock.
        let _incoming = ratchet.as_ref().and_then(|(_, r)| r.external.clone());
        let mut state = KeyChange::new(self.0.lock().map_err(|_| Error::LockPoisoned)?);
        if state.session_finalizing {
            return Err(Error::TransitionBusy);
        }
        let reinstalled = match state.install_domain(ratchet) {
            Ok(reinstalled) => reinstalled,
            Err(error) => {
                if clear_on_rejection {
                    state.clear_media();
                }
                return Err(error);
            }
        };
        state.pending = None;
        drop(state);
        if reinstalled {
            dave_info!("Key ratchet re-installed for current key domain, keeping nonce sequence");
        }
        Ok(())
    }

    pub fn is_passthrough(&self) -> Result<bool, Error> {
        Ok(self.0.lock().map_err(|_| Error::LockPoisoned)?.passthrough)
    }

    /// Register or replace an SSRC's codec, as in libdave's AssignSsrcToCodec.
    pub fn assign_ssrc_to_codec(&self, ssrc: u32, codec: Codec) -> Result<(), Error> {
        self.0
            .lock()
            .map_err(|_| Error::LockPoisoned)?
            .codecs
            .insert(ssrc, codec);
        Ok(())
    }

    pub fn codec_for_ssrc(&self, ssrc: u32) -> Result<Codec, Error> {
        Ok(self
            .0
            .lock()
            .map_err(|_| Error::LockPoisoned)?
            .codecs
            .get(&ssrc)
            .copied()
            .unwrap_or(Codec::Unknown))
    }

    /// Encrypt using the SSRC registry; an unassigned SSRC is fully encrypted.
    pub fn encrypt_ssrc(&self, ssrc: u32, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.encrypt(CodecSource::Ssrc(ssrc), frame, None)
    }
    pub fn encrypt_media(
        &self,
        media: MediaType,
        ssrc: u32,
        frame: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.encrypt(CodecSource::Ssrc(ssrc), frame, Some(media))
    }

    /// Reuse a caller-owned output buffer, growing it as needed. The output is
    /// cleared on failure; nonce allocation is identical to `encrypt_media`.
    pub fn encrypt_media_into(
        &self,
        media: MediaType,
        ssrc: u32,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.encrypt_media_into_bounded(media, ssrc, frame, output, usize::MAX)
    }

    /// Write an encrypted frame that fits the caller's capacity. Passthrough copies
    /// only the available bytes, matching libdave's fixed-buffer API.
    pub fn encrypt_media_into_bounded(
        &self,
        media: MediaType,
        ssrc: u32,
        frame: &[u8],
        output: &mut Vec<u8>,
        capacity: usize,
    ) -> Result<(), Error> {
        self.encrypt_typed_into(
            CodecSource::Ssrc(ssrc),
            frame,
            Some(media),
            output,
            capacity,
        )
    }

    pub fn has_key_ratchet(&self) -> Result<bool, Error> {
        Ok(self
            .0
            .lock()
            .map_err(|_| Error::LockPoisoned)?
            .active
            .is_some())
    }

    pub fn protocol_version(&self) -> Result<u16, Error> {
        Ok(if self.is_passthrough()? {
            0
        } else {
            crate::PROTOCOL_VERSION
        })
    }

    /// Native GetMaxCiphertextByteSize estimate; not a total-frame limit.
    pub fn max_ciphertext_byte_size(frame_size: usize) -> Result<usize, Error> {
        frame_size.checked_add(75).ok_or(Error::FrameTooLarge)
    }

    /// Stage a key for `execute` without changing the active ratchet.
    pub fn prepare(&self, mut secret: [u8; 16]) -> Result<(), Error> {
        let mut pending = Box::new(Zeroizing::new([0; 16]));
        pending.copy_from_slice(&secret);
        secret.zeroize();
        let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
        if state.closed {
            return Err(Error::MissingKey);
        }
        state.pending = Some(pending);
        Ok(())
    }

    pub(crate) fn try_prepare(&self, secret: &[u8; 16]) -> Result<(), Error> {
        let mut state = self.0.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => Error::TransitionBusy,
            std::sync::TryLockError::Poisoned(_) => Error::LockPoisoned,
        })?;
        let mut pending = Box::new(Zeroizing::new([0; 16]));
        pending.copy_from_slice(secret);
        state.session_pending = Some(pending);
        Ok(())
    }

    pub(crate) fn session_key_is_pending(&self) -> Result<bool, Error> {
        self.0
            .try_lock()
            .map(|state| state.session_pending.is_some())
            .map_err(|error| match error {
                std::sync::TryLockError::WouldBlock => Error::TransitionBusy,
                std::sync::TryLockError::Poisoned(_) => Error::LockPoisoned,
            })
    }

    pub(crate) fn execute_session(
        &self,
        key: SessionKey<'_>,
    ) -> Result<(bool, DomainIdentity), Error> {
        let mut state = KeyChange::new(self.0.lock().map_err(|_| Error::LockPoisoned)?);
        state.transition_paused = true;
        state.transition_generation = state.transition_generation.wrapping_add(1);
        let (reinstalled, domain) = match key {
            SessionKey::Install(secret) => {
                let pending = state
                    .session_pending
                    .take()
                    .ok_or(Error::InvalidTransition)?;
                if **pending != *secret {
                    return Err(Error::InvalidTransition);
                }
                let domain = base_identity(&pending);
                let reinstalled = state.install_domain(Some((domain, Ratchet::new(&pending))))?;
                (reinstalled, domain)
            }
            SessionKey::Active(domain) => {
                if state.active.is_none() || state.key_domain_identity != Some(domain) {
                    return Err(Error::InvalidTransition);
                }
                (false, domain)
            }
        };
        state.session_finalizing = true;
        Ok((reinstalled, domain))
    }

    pub(crate) fn finish_session(&self, domain: DomainIdentity) -> Result<(), Error> {
        let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
        state.session_finalizing = false;
        if state.active.is_none() || state.key_domain_identity != Some(domain) {
            return Err(Error::InvalidTransition);
        }
        state.transition_paused = false;
        Ok(())
    }

    pub(crate) fn check_session_key(&self, domain: DomainIdentity) -> Result<(), Error> {
        let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
        if state.active.is_some() && state.key_domain_identity == Some(domain) {
            return Ok(());
        }
        state.transition_paused = true;
        state.transition_generation = state.transition_generation.wrapping_add(1);
        Err(Error::InvalidTransition)
    }

    /// Apply the staged key using the same nonce checks as `set_key_ratchet`.
    pub fn execute(&self) -> Result<(), Error> {
        let mut state = KeyChange::new(self.0.lock().map_err(|_| Error::LockPoisoned)?);
        if state.session_finalizing {
            return Err(Error::TransitionBusy);
        }
        let secret = state.pending.take().ok_or(Error::InvalidTransition)?;
        let reinstalled = state.install_secret(&secret)?;
        drop(state);
        if reinstalled {
            dave_info!("Key ratchet re-installed for current key domain, keeping nonce sequence");
        }
        Ok(())
    }

    pub(crate) fn pause_transition(&self) -> Result<(), Error> {
        let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
        state.transition_paused = true;
        state.transition_generation = state.transition_generation.wrapping_add(1);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn resume_transition(&self) -> Result<(), Error> {
        self.0
            .lock()
            .map_err(|_| Error::LockPoisoned)?
            .transition_paused = false;
        Ok(())
    }

    /// Drop active and prepared secrets, retaining the current domain's nonce
    /// sequence and retired-domain history.
    pub fn reset(&self) -> Result<(), Error> {
        let callback = {
            let mut state = KeyChange::new(self.0.lock().map_err(|_| Error::LockPoisoned)?);
            if state.session_finalizing {
                return Err(Error::TransitionBusy);
            }
            state.clear_media();
            state.set_passthrough(false)
        };
        if let Some(callback) = callback {
            callback();
        }
        Ok(())
    }

    /// Encrypt one complete Opus payload. A failed encryption consumes its nonce.
    /// Callers enforce their own media resource limits before encryption.
    pub fn encrypt_opus(&self, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.encrypt(
            CodecSource::Explicit(Codec::Opus),
            frame,
            Some(MediaType::Audio),
        )
    }

    /// Reuse a caller-owned output buffer, growing it as needed and clearing it
    /// on failure. Shares the same nonce allocator as the owned-output API.
    pub fn encrypt_opus_into(&self, frame: &[u8], output: &mut Vec<u8>) -> Result<(), Error> {
        self.encrypt_typed_into(
            CodecSource::Explicit(Codec::Opus),
            frame,
            Some(MediaType::Audio),
            output,
            usize::MAX,
        )
    }

    /// Normalize and encrypt video. H26x collisions consume up to ten fresh
    /// nonces, including validation of the tag/trailer and boundary bytes.
    /// Malformed VP8/H26x payloads fall back to full-frame encryption and consume a nonce.
    /// Opus is rejected by this video API.
    pub fn encrypt_video(&self, codec: Codec, frame: &[u8]) -> Result<Vec<u8>, Error> {
        if codec == Codec::Opus {
            return Err(Error::InvalidCodec);
        }
        self.encrypt(CodecSource::Explicit(codec), frame, Some(MediaType::Video))
    }

    /// Reuse a caller-owned output buffer, growing it as needed and clearing it
    /// on failure. Normalization and collision retries match `encrypt_video`.
    pub fn encrypt_video_into(
        &self,
        codec: Codec,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if codec == Codec::Opus {
            output.clear();
            return Err(Error::InvalidCodec);
        }
        self.encrypt_typed_into(
            CodecSource::Explicit(codec),
            frame,
            Some(MediaType::Video),
            output,
            usize::MAX,
        )
    }

    fn encrypt(
        &self,
        source: CodecSource,
        frame: &[u8],
        media: Option<MediaType>,
    ) -> Result<Vec<u8>, Error> {
        let mut output = Vec::new();
        self.encrypt_typed_into(source, frame, media, &mut output, usize::MAX)?;
        Ok(output)
    }

    fn complete_passthrough(
        &self,
        media: MediaType,
        generation: u64,
        passthrough_generation: u64,
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| Error::LockPoisoned)
            .inspect_err(|_| output.clear())?;
        if state.transition_paused
            || state.transition_generation != generation
            || !state.passthrough
            || state.passthrough_generation != passthrough_generation
        {
            output.clear();
            return Err(Error::TransitionBusy);
        }
        state.stats[media as usize].passthrough_count += 1;
        Ok(())
    }

    fn encrypt_typed_into(
        &self,
        source: CodecSource,
        frame: &[u8],
        media: Option<MediaType>,
        output: &mut Vec<u8>,
        capacity: usize,
    ) -> Result<(), Error> {
        self.encrypt_output(source, frame, media, output, capacity, None)
            .map(|_| ())
    }

    /// Native fixed-buffer path. Returns the ciphertext prefix initialized in
    /// destination. Append scratch after that prefix to obtain the full frame.
    /// On failure discard both buffers. The input must be disjoint.
    #[doc(hidden)]
    pub fn encrypt_media_split(
        &self,
        media: MediaType,
        ssrc: u32,
        frame: &[u8],
        scratch: &mut Vec<u8>,
        destination: &mut [std::mem::MaybeUninit<u8>],
    ) -> Result<usize, Error> {
        self.encrypt_output(
            CodecSource::Ssrc(ssrc),
            frame,
            Some(media),
            scratch,
            destination.len(),
            Some(destination),
        )
    }

    fn encrypt_output(
        &self,
        source: CodecSource,
        frame: &[u8],
        media: Option<MediaType>,
        output: &mut Vec<u8>,
        capacity: usize,
        destination: Option<&mut [std::mem::MaybeUninit<u8>]>,
    ) -> Result<usize, Error> {
        let mut direct_len = 0;
        let (transition_generation, codec, media, state) = {
            let mut state = self
                .0
                .lock()
                .map_err(|_| Error::LockPoisoned)
                .inspect_err(|_| {
                    output.clear();
                })?;
            let codec = match source {
                CodecSource::Explicit(codec) => codec,
                CodecSource::Ssrc(ssrc) => {
                    state.codecs.get(&ssrc).copied().unwrap_or(Codec::Unknown)
                }
            };
            let media = media.unwrap_or(if codec == Codec::Opus {
                MediaType::Audio
            } else {
                MediaType::Video
            });
            if state.transition_paused {
                output.clear();
                return Err(Error::TransitionBusy);
            }
            if state.passthrough {
                let generation = state.transition_generation;
                let passthrough_generation = state.passthrough_generation;
                drop(state);
                output.clear();
                output.extend_from_slice(&frame[..frame.len().min(capacity)]);
                return self
                    .complete_passthrough(media, generation, passthrough_generation, output)
                    .map(|_| 0);
            }
            if state.active.is_none() {
                state.stats[media as usize].encrypt_failure_count += 1;
                state.stats[media as usize].encrypt_missing_key_count += 1;
                output.clear();
                return Err(Error::MissingKey);
            }
            (state.transition_generation, codec, media, state)
        };
        let frame = Frame {
            #[cfg(feature = "log")]
            source,
            bytes: frame,
            media,
            transition_generation,
            capacity,
        };
        let started = std::time::Instant::now();
        let mut attempts = 0;
        let mut result = if matches!(codec, Codec::Unknown | Codec::Opus | Codec::Vp9) {
            self.encrypt_whole_payload(state, &frame, output, destination, &mut attempts)
                .map(|len| direct_len = len)
        } else {
            drop(state);
            PREPARED.with(|scratch| {
                let mut fallback;
                let mut borrowed = scratch.try_borrow_mut();
                let prepared = match &mut borrowed {
                    Ok(prepared) => &mut **prepared,
                    Err(_) => {
                        fallback = codec::Prepared::default();
                        &mut fallback
                    }
                };
                self.encrypt_prepared(prepared, codec, &frame, output, &mut attempts)
            })
        };
        if result.is_ok() && output.len() > capacity - direct_len {
            result = Err(Error::FrameTooLarge);
        }
        self.complete_encryption(&frame, started, attempts, direct_len, result, output)
    }

    // Only nonce allocation and cipher selection hold the lock, as in libdave.
    fn acquire_nonce_cipher(
        &self,
        mut state: std::sync::MutexGuard<'_, State>,
        transition_generation: u64,
    ) -> Result<(u32, Arc<crate::cipher::Cipher>), Error> {
        state.counter = state.counter.checked_add(1).ok_or(Error::NonceExhausted)?;
        let counter = state.counter;
        let generation = u32::try_from(counter >> SHIFT).map_err(|_| Error::NonceExhausted)?;
        let domain = state.active.as_mut().expect("active ratchet checked");
        if domain.generation == Some(generation)
            && let Some(cipher) = &domain.cipher
        {
            return Ok((counter as u32, Arc::clone(cipher)));
        }
        self.refresh_cipher(state, transition_generation, counter, generation)
    }

    #[cold]
    fn refresh_cipher(
        &self,
        mut state: std::sync::MutexGuard<'_, State>,
        transition_generation: u64,
        counter: u64,
        generation: u32,
    ) -> Result<(u32, Arc<crate::cipher::Cipher>), Error> {
        let domain = state.active.as_mut().expect("active ratchet checked");
        if let Some(provider) = domain.ratchet.external.clone() {
            drop(state);
            // An opaque source can call back into the sender. Serialize
            // derivation independently of media state and recheck the
            // installation before publishing the cached cipher.
            let cipher = crate::ratchet::host_sender_cipher(&provider, generation)?;
            let mut state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
            if state.transition_paused || state.transition_generation != transition_generation {
                return Err(Error::TransitionBusy);
            }
            let domain = state.active.as_mut().ok_or(Error::MissingKey)?;
            if !domain
                .ratchet
                .external
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &provider))
            {
                return Err(Error::TransitionBusy);
            }
            if domain
                .generation
                .is_none_or(|current| current <= generation)
            {
                domain.generation = Some(generation);
                domain.cipher = Some(cipher.clone());
            }
            return Ok((counter as u32, cipher));
        }
        let key = domain.ratchet.key(generation)?;
        let cipher = Arc::new(crate::cipher::Cipher::new(key)?);
        domain.ratchet.keys.retain(|&key, _| key == generation);
        domain.generation = Some(generation);
        domain.cipher = Some(cipher);
        Ok((counter as u32, domain.cipher.clone().expect("cipher set")))
    }

    fn encrypt_whole_payload(
        &self,
        state: std::sync::MutexGuard<'_, State>,
        frame: &Frame<'_>,
        output: &mut Vec<u8>,
        destination: Option<&mut [std::mem::MaybeUninit<u8>]>,
        attempts: &mut u64,
    ) -> Result<usize, Error> {
        let (nonce, cipher) = self.acquire_nonce_cipher(state, frame.transition_generation)?;
        let capacity = frame.capacity;
        let frame = frame.bytes;
        *attempts += 1;
        let (direct_len, footer, tag) = if let Some(destination) = destination {
            let available = capacity
                .checked_sub(frame.len())
                .ok_or(Error::FrameTooLarge)?;
            let footer = wire::reserve_frame(output, available, 0, nonce, &[])?;
            let tag = cipher.encrypt_uninit(
                wire::nonce(nonce),
                frame,
                &mut destination[..frame.len()],
            )?;
            (frame.len(), footer, tag)
        } else {
            let footer = wire::reserve_frame(output, capacity, frame.len(), nonce, &[])?;
            let tag = cipher.encrypt_append(wire::nonce(nonce), &[], frame, output)?;
            (0, footer, tag)
        };
        output.extend_from_slice(&tag);
        wire::append_footer(output, nonce, &[], footer);
        Ok(direct_len)
    }

    fn encrypt_prepared(
        &self,
        prepared: &mut codec::Prepared,
        codec: Codec,
        frame: &Frame<'_>,
        output: &mut Vec<u8>,
        attempts: &mut u64,
    ) -> Result<(), Error> {
        let transition_generation = frame.transition_generation;
        let capacity = frame.capacity;
        let frame = frame.bytes;
        let result = (|| {
            let borrowed = codec::prepare(codec, frame, prepared)?;
            let body_len =
                borrowed.map_or(prepared.len(), |at| prepared.aad.len() + (frame.len() - at));
            let prefix = wire::clear_prefix(&prepared.ranges);
            for _ in 0..10 {
                let state = self.0.lock().map_err(|_| Error::LockPoisoned)?;
                if state.transition_paused || state.transition_generation != transition_generation {
                    return Err(Error::TransitionBusy);
                }
                if state.active.is_none() {
                    return Err(Error::MissingKey);
                }
                // The wire nonce intentionally wraps.
                let (truncated, cipher) =
                    self.acquire_nonce_cipher(state, transition_generation)?;
                *attempts += 1;
                let footer =
                    wire::reserve_frame(output, capacity, body_len, truncated, &prepared.ranges)?;
                output.extend_from_slice(&prepared.aad);
                let tag = if let (Some(_), Some(offset)) = (prefix, borrowed) {
                    cipher.encrypt_append(
                        wire::nonce(truncated),
                        &prepared.aad,
                        &frame[offset..],
                        output,
                    )?
                } else {
                    let tag = cipher.encrypt_vectored_append(
                        wire::nonce(truncated),
                        &prepared.aad,
                        prepared.payloads(frame),
                        output,
                    )?;
                    wire::interleave_from_tail(output, &prepared.aad, &prepared.ranges);
                    tag
                };
                output.extend_from_slice(&tag);
                wire::append_footer(output, truncated, &prepared.ranges, footer);
                if prepared.validate_ciphertext(codec, output) {
                    return Ok(());
                }
            }
            Err(Error::TooManyAttempts)
        })();
        prepared.release_oversized();
        prepared.reset();
        result
    }

    fn complete_encryption(
        &self,
        frame: &Frame<'_>,
        started: std::time::Instant,
        attempts: u64,
        direct_len: usize,
        mut result: Result<(), Error>,
        output: &mut Vec<u8>,
    ) -> Result<usize, Error> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| Error::LockPoisoned)
            .inspect_err(|_| output.clear())?;
        let media = frame.media;
        if state.transition_generation != frame.transition_generation || state.transition_paused {
            result = Err(Error::TransitionBusy);
        }
        let stats = &mut state.stats[media as usize];
        stats.encrypt_attempts += attempts;
        stats.encrypt_max_attempts = stats.encrypt_max_attempts.max(attempts);
        if matches!(result, Err(Error::Expired | Error::Generation)) {
            stats.encrypt_missing_key_count += 1;
        }
        let ended = std::time::Instant::now();
        stats.encrypt_duration = stats.encrypt_duration.saturating_add(
            ended
                .duration_since(started)
                .as_micros()
                .min(u128::from(u64::MAX)) as u64,
        );
        if result.is_ok() {
            stats.encrypt_success_count += 1;
        } else {
            stats.encrypt_failure_count += 1;
            output.clear();
        }
        #[cfg(feature = "log")]
        let snapshot = {
            let now = ended;
            if state
                .last_stats
                .is_none_or(|last| now.duration_since(last) > crate::STATS_INTERVAL)
            {
                state.last_stats = Some(now);
                Some(state.stats)
            } else {
                None
            }
        };
        drop(state);
        #[cfg(feature = "log")]
        {
            if let Some(stats) = snapshot {
                dave_info!(
                    "Encrypted audio: {}, video: {}. Failed audio: {}, video: {}",
                    stats[MediaType::Audio as usize].encrypt_success_count,
                    stats[MediaType::Video as usize].encrypt_success_count,
                    stats[MediaType::Audio as usize].encrypt_failure_count,
                    stats[MediaType::Video as usize].encrypt_failure_count
                );
                let kind = if media == MediaType::Audio {
                    "audio"
                } else {
                    "video"
                };
                if let CodecSource::Ssrc(ssrc) = frame.source {
                    dave_info!(
                        "Last encrypted frame, type: {}, ssrc: {}, size: {}",
                        kind,
                        ssrc,
                        frame.bytes.len()
                    );
                } else {
                    dave_info!(
                        "Last encrypted frame, type: {}, size: {}",
                        kind,
                        frame.bytes.len()
                    );
                }
            }
        }
        result.map(|()| direct_len)
    }
}

#[cfg(test)]
#[path = "../tests/unit/sender.rs"]
mod tests;
