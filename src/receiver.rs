use crate::{
    DecryptorStats, Error, MediaType, OPUS_SILENCE,
    cipher::Payload,
    ratchet::{CRYPTOR_EXPIRY, DomainIdentity, Ratchet, base_identity, provider_identity},
    wire,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

mod replay;
mod stats;

use replay::Domain;
use stats::Stats;

#[derive(Clone, Copy, Default, PartialEq)]
enum Passthrough {
    #[default]
    Disabled,
    Enabled,
    Until(Instant),
}

/// Media receiver for one remote user, with independent replay windows per epoch.
/// Use one receiver for all of that user's streams. Time is supplied explicitly
/// for deterministic operation; backwards time is rejected.
#[derive(Default)]
pub struct Receiver {
    revoked: Option<Arc<AtomicBool>>,
    session_ready: Option<Arc<AtomicBool>>,
    small_frames: u16,
    // Stable addresses keep key material in place when the collection grows.
    #[allow(clippy::vec_box)]
    domains: Vec<Box<Domain>>,
    last_time: Option<Instant>,
    passthrough: Passthrough,
    stats: Stats,
    aad: Vec<u8>,
    ranges: Vec<wire::Range>,
}

pub(crate) struct TransitionLog {
    present: bool,
    grace: Duration,
    expired: usize,
    duplicate: bool,
}

impl TransitionLog {
    pub(crate) fn emit(self, transition: bool) {
        #[cfg(feature = "log")]
        {
            if transition {
                dave_info!(
                    "Transitioning to new key ratchet: {}, expiry: {}",
                    if self.present { "present" } else { "none" },
                    self.grace.as_secs()
                );
            }
            for _ in 0..self.expired {
                dave_info!("Removing expired cryptor manager.");
            }
            if self.duplicate {
                dave_info!("Ignoring key ratchet for already installed key domain");
            }
        }
        #[cfg(not(feature = "log"))]
        let _ = (
            self.present,
            self.grace,
            self.expired,
            self.duplicate,
            transition,
        );
    }
}

impl Receiver {
    pub(crate) fn session_managed(revoked: Arc<AtomicBool>, ready: Arc<AtomicBool>) -> Self {
        Self {
            revoked: Some(revoked),
            session_ready: Some(ready),
            ..Self::default()
        }
    }

    fn invalidate_session_key(&self) {
        if let Some(ready) = &self.session_ready {
            ready.store(false, Ordering::Release);
        }
    }

    pub(crate) fn belongs_to_session(&self, ready: &Arc<AtomicBool>) -> bool {
        self.session_ready
            .as_ref()
            .is_some_and(|flag| Arc::ptr_eq(flag, ready))
    }

    // The session has already checked ownership, epoch, readiness and time
    // while holding this receiver's lock. Duplicate installs still prune old
    // domains, but must not change replay state or extend grace deadlines.
    pub(crate) fn repeat_session_install(
        &mut self,
        now: Instant,
        grace: Duration,
    ) -> TransitionLog {
        TransitionLog {
            present: true,
            grace,
            expired: self.cleanup_expired_domains(now),
            duplicate: true,
        }
    }

    fn is_revoked(&self) -> bool {
        self.revoked
            .as_ref()
            .is_some_and(|revoked| revoked.load(Ordering::Acquire))
    }

    /// Run an operation on a shared receiver and emit its logs after unlocking.
    /// This permits logging callbacks to inspect the same receiver without deadlock.
    pub fn with_locked<T>(
        receiver: &std::sync::Mutex<Self>,
        operation: impl FnOnce(&mut Self) -> T,
    ) -> Result<T, Error> {
        crate::log::defer(|| {
            let mut guard = receiver.lock().map_err(|_| Error::LockPoisoned)?;
            Ok(operation(&mut guard))
        })
    }

    pub fn stats(&self, media: MediaType) -> DecryptorStats {
        self.stats.get(media as usize)
    }
    pub fn new() -> Self {
        Self::default()
    }

    /// Native GetMaxPlaintextByteSize returns the encrypted input size.
    pub fn max_plaintext_byte_size(encrypted_frame_size: usize) -> usize {
        encrypted_frame_size
    }

    /// Trusted protocol-disabled control. Disabling only shortens the grace
    /// window; unlike key expiry, plaintext is rejected at its exact deadline.
    /// Pass `TRANSITION_GRACE` for libdave's default.
    pub fn transition_passthrough(
        &mut self,
        enabled: bool,
        now: Instant,
        grace: Duration,
    ) -> Result<(), Error> {
        let deadline = self.transition_deadline(now, grace)?;
        self.last_time = Some(now);
        #[cfg(feature = "log")]
        let previous = self.passthrough;
        self.passthrough = if enabled {
            Passthrough::Enabled
        } else {
            match self.passthrough {
                Passthrough::Enabled => Passthrough::Until(deadline),
                Passthrough::Until(previous) => Passthrough::Until(previous.min(deadline)),
                Passthrough::Disabled => Passthrough::Disabled,
            }
        };
        #[cfg(feature = "log")]
        if self.passthrough != previous {
            dave_info!(
                "Transitioning to passthrough mode: {}, expiry: {}",
                u8::from(enabled),
                grace.as_secs()
            );
        }
        Ok(())
    }

    // Call after validating the timestamp and receiver lifecycle.
    fn cleanup_expired_domains(&mut self, now: Instant) -> usize {
        self.last_time = Some(now);
        // Transitions shorten all existing deadlines together, keeping oldest first.
        let expired = self
            .domains
            .iter()
            .take_while(|domain| domain.expires.is_some_and(|expiry| now > expiry))
            .count();
        if expired != 0 {
            self.domains.drain(..expired);
        }
        expired
    }

    pub(crate) fn transition_deadline(
        &self,
        now: Instant,
        grace: Duration,
    ) -> Result<Instant, Error> {
        if self.is_revoked() {
            return Err(Error::MissingKey);
        }
        if self.last_time.is_some_and(|last| now < last) {
            return Err(Error::InvalidTransition);
        }
        now.checked_add(grace).ok_or(Error::InvalidTransition)
    }

    /// Install a ready receive key immediately; shorten existing epochs' expiry.
    /// Reinstalling a live domain is a no-op, preserving replay state and expiry.
    /// The caller must not reinstall retired secrets after their grace period.
    /// Pass `TRANSITION_GRACE` for libdave's default.
    pub fn install(
        &mut self,
        mut secret: [u8; 16],
        now: Instant,
        grace: Duration,
    ) -> Result<(), Error> {
        let mut protected = Zeroizing::new([0; 16]);
        protected.copy_from_slice(&secret);
        secret.zeroize();
        dave_info!(
            "Transitioning to new key ratchet: present, expiry: {}",
            grace.as_secs()
        );
        self.install_secret_silent(&protected, now, grace)?
            .emit(false);
        Ok(())
    }

    /// Install a ready receive ratchet, preserving any live duplicate domain.
    /// Pass `TRANSITION_GRACE` for libdave's default.
    pub fn install_ratchet(
        &mut self,
        ratchet: crate::MediaKeyRatchet,
        now: Instant,
        grace: Duration,
    ) -> Result<(), Error> {
        dave_info!(
            "Transitioning to new key ratchet: present, expiry: {}",
            grace.as_secs()
        );
        self.install_domain(
            base_identity(ratchet.domain_identity_ref()),
            ratchet.into_inner(),
            now,
            grace,
        )?
        .emit(false);
        Ok(())
    }

    pub(crate) fn install_secret_silent(
        &mut self,
        secret: &[u8; 16],
        now: Instant,
        grace: Duration,
    ) -> Result<TransitionLog, Error> {
        self.install_domain(base_identity(secret), Ratchet::new(secret), now, grace)
    }

    /// Install a variable-length SHA-256 MLS ratchet base secret.
    pub fn install_base_secret(
        &mut self,
        secret: &[u8],
        now: Instant,
        grace: Duration,
    ) -> Result<(), Error> {
        self.install_raw_ratchet(2, secret, now, grace)
    }

    /// Install a raw libdave WASM ratchet, using the selected MLS cipher suite
    /// for key derivation and AES-128-GCM for DAVE media.
    pub fn install_raw_ratchet(
        &mut self,
        suite_id: u16,
        secret: &[u8],
        now: Instant,
        grace: Duration,
    ) -> Result<(), Error> {
        if secret.is_empty() {
            return Err(Error::MissingKey);
        }
        let suite = crate::ratchet::RawSuite::from_id(suite_id)?;
        let (identity, ratchet) = Ratchet::raw_domain(secret, suite);
        self.install_domain(identity, ratchet, now, grace)?
            .emit(true);
        Ok(())
    }

    /// Install a host-owned generation source for this receive domain.
    pub fn install_key_provider(
        &mut self,
        domain: &[u8],
        provider: Box<dyn crate::MediaKeyProvider>,
        now: Instant,
        grace: Duration,
    ) -> Result<(), Error> {
        self.install_domain(
            provider_identity(domain),
            Ratchet::from_provider(provider),
            now,
            grace,
        )?
        .emit(true);
        Ok(())
    }

    fn install_domain(
        &mut self,
        domain_id: DomainIdentity,
        ratchet: Ratchet,
        now: Instant,
        grace: Duration,
    ) -> Result<TransitionLog, Error> {
        let expiry = self.transition_deadline(now, grace)?;
        let expired = self.cleanup_expired_domains(now);
        let duplicate = self
            .domains
            .iter()
            .any(|domain| domain.identity == domain_id);
        if !duplicate {
            self.invalidate_session_key();
            self.shorten_domain_expiry(expiry);
            self.domains
                .push(Box::new(Domain::new(domain_id, ratchet, now)));
        }
        Ok(TransitionLog {
            present: true,
            grace,
            expired,
            duplicate,
        })
    }

    /// Shorten the lifetime of every installed domain without installing a key.
    /// Pass `TRANSITION_GRACE` for libdave's default.
    pub fn retire(&mut self, now: Instant, grace: Duration) -> Result<(), Error> {
        dave_info!(
            "Transitioning to new key ratchet: none, expiry: {}",
            grace.as_secs()
        );
        let log = self.retire_silent(now, grace)?;
        log.emit(false);
        Ok(())
    }

    pub(crate) fn retire_silent(
        &mut self,
        now: Instant,
        grace: Duration,
    ) -> Result<TransitionLog, Error> {
        let expiry = self.transition_deadline(now, grace)?;
        let expired = self.cleanup_expired_domains(now);
        self.invalidate_session_key();
        self.shorten_domain_expiry(expiry);
        Ok(TransitionLog {
            present: false,
            grace,
            expired,
            duplicate: false,
        })
    }

    fn shorten_domain_expiry(&mut self, expiry: Instant) {
        // Older domains already have equal or earlier deadlines.
        for domain in self.domains.iter_mut().rev() {
            if domain.expires.is_some_and(|previous| previous <= expiry) {
                break;
            }
            domain.expires = Some(expiry);
        }
    }

    pub(crate) fn retire_session(
        &mut self,
        now: Instant,
        grace: Duration,
    ) -> Result<TransitionLog, Error> {
        let log = self.retire_silent(now, grace)?;
        self.passthrough = Passthrough::Disabled;
        Ok(log)
    }

    /// Clear receive secrets, replay state, and readiness during a session reset.
    pub fn reset(&mut self) {
        self.invalidate_session_key();
        *self = Self {
            revoked: self.revoked.take(),
            session_ready: self.session_ready.take(),
            ..Self::default()
        };
    }

    pub fn decrypt_opus(&mut self, frame: &[u8], now: Instant) -> Result<Vec<u8>, Error> {
        self.decrypt(frame, now, false)
    }

    /// Decrypt with a timestamp captured after the caller acquired this receiver.
    pub fn decrypt_opus_now(&mut self, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.decrypt_opus(frame, Instant::now())
    }

    /// Decrypt with a clock sampled after obtaining exclusive receiver access.
    pub fn decrypt_opus_into_now(
        &mut self,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.decrypt_opus_into(frame, Instant::now(), output)
    }

    /// Reuse a caller-owned output buffer, growing it as needed. Failures
    /// empty the output; successful calls replace its previous contents.
    pub fn decrypt_opus_into(
        &mut self,
        frame: &[u8],
        now: Instant,
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.decrypt_into(frame, now, false, output)
    }

    /// Video framing carries authenticated cleartext ranges, so the codec is
    /// not needed to decrypt. The audio silence exemption never applies here.
    pub fn decrypt_video(&mut self, frame: &[u8], now: Instant) -> Result<Vec<u8>, Error> {
        self.decrypt(frame, now, true)
    }

    /// Decrypt with a timestamp captured after the caller acquired this receiver.
    pub fn decrypt_video_now(&mut self, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.decrypt_video(frame, Instant::now())
    }

    /// Decrypt with a clock sampled after obtaining exclusive receiver access.
    pub fn decrypt_video_into_now(
        &mut self,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.decrypt_video_into(frame, Instant::now(), output)
    }

    /// Reuse a caller-owned output buffer, growing it as needed. Failures
    /// empty the output; successful calls replace its previous contents.
    pub fn decrypt_video_into(
        &mut self,
        frame: &[u8],
        now: Instant,
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.decrypt_into(frame, now, true, output)
    }

    fn decrypt(&mut self, frame: &[u8], now: Instant, video: bool) -> Result<Vec<u8>, Error> {
        let mut output = Vec::new();
        self.decrypt_into(frame, now, video, &mut output)?;
        Ok(output)
    }

    fn decrypt_into(
        &mut self,
        frame: &[u8],
        now: Instant,
        video: bool,
        output: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.decrypt_into_bounded(
            if video {
                MediaType::Video
            } else {
                MediaType::Audio
            },
            frame,
            now,
            output,
            usize::MAX,
        )
    }

    /// Decrypt to a bounded caller buffer. Insufficient space for authenticated
    /// plaintext leaves the replay window intact so the caller can retry.
    pub fn decrypt_into_bounded(
        &mut self,
        media: MediaType,
        frame: &[u8],
        now: Instant,
        output: &mut Vec<u8>,
        capacity: usize,
    ) -> Result<(), Error> {
        // A short burst of large fragmented video should not permanently
        // enlarge a receiver that subsequently handles only small packets.
        if self.aad.capacity() > 1024 * 1024 {
            self.small_frames = if frame.len() < 64 * 1024 {
                self.small_frames + 1
            } else {
                0
            };
            if self.small_frames == 256 {
                self.aad = Vec::new();
                self.small_frames = 0;
            }
        }
        let result = self.decrypt_reusing(frame, now, media == MediaType::Video, output, capacity);
        if self.is_revoked() {
            self.reset();
            output.clear();
            return Err(Error::MissingKey);
        }
        if result.is_err() {
            output.clear();
        }
        result
    }

    fn decrypt_reusing(
        &mut self,
        frame: &[u8],
        now: Instant,
        video: bool,
        output: &mut Vec<u8>,
        capacity: usize,
    ) -> Result<(), Error> {
        let started = Instant::now();
        let cryptor_expiry = self.transition_deadline(now, CRYPTOR_EXPIRY)?;
        if !video && frame == OPUS_SILENCE {
            // Native returns before cleaning up expired cryptor managers.
            self.last_time = Some(now);
            #[cfg(feature = "log")]
            dave_trace!("Decrypt skipping silence of size: {}", frame.len());
            output.clear();
            output.extend_from_slice(&frame[..frame.len().min(capacity)]);
            return Ok(());
        }
        let expired = self.cleanup_expired_domains(now);
        #[cfg(feature = "log")]
        for _ in 0..expired {
            dave_info!("Removing expired cryptor manager.");
        }
        #[cfg(not(feature = "log"))]
        let _ = expired;
        let media = usize::from(video);
        let parsed = match wire::parse_into(frame, &mut self.ranges) {
            Ok(parsed) => parsed,
            Err(error) => {
                let allowed = match self.passthrough {
                    Passthrough::Enabled => true,
                    Passthrough::Until(deadline) => now < deadline,
                    Passthrough::Disabled => false,
                };
                if allowed && matches!(error, wire::ParseError::NotEncrypted) {
                    self.stats.get_mut(media).passthrough_count += 1;
                    output.clear();
                    output.extend_from_slice(&frame[..frame.len().min(capacity)]);
                    return Ok(());
                }
                #[cfg(feature = "log")]
                if matches!(error, wire::ParseError::NotEncrypted) && !allowed {
                    dave_info!(
                        "Decrypt failed, frame is not encrypted and pass through is disabled"
                    );
                }
                self.stats.get_mut(media).decrypt_failure_count += 1;
                return Err(Error::InvalidFrame);
            }
        };
        if parsed.body.len() > capacity {
            self.stats.get_mut(media).decrypt_failure_count += 1;
            return Err(Error::FrameTooLarge);
        }
        let prefix = parsed.contiguous.then_some(parsed.aad_len);
        output.clear();
        let mut error = Error::MissingKey;
        let stats = self.stats.get_mut(media);
        for domain in self.domains.iter_mut().rev() {
            match domain.decrypt(
                parsed.nonce,
                |cipher, nonce| {
                    // Only prepare clear bytes after replay and key checks.
                    // A failed AEAD append preserves the prefix for older epochs.
                    if let Some(offset) = prefix {
                        let (aad, msg) = parsed.body.split_at(offset);
                        if offset != 0 && output.is_empty() {
                            output
                                .try_reserve(parsed.body.len())
                                .map_err(|_| Error::FrameTooLarge)?;
                            output.extend_from_slice(aad);
                        }
                        cipher.decrypt_append(nonce, Payload { msg, aad }, parsed.tag, output)
                    } else {
                        if output.is_empty() {
                            wire::gather_aad(
                                parsed.body,
                                parsed.ranges,
                                parsed.aad_len,
                                &mut self.aad,
                            )?;
                            output
                                .try_reserve(parsed.body.len())
                                .map_err(|_| Error::FrameTooLarge)?;
                            output.extend_from_slice(&self.aad);
                        }
                        cipher.decrypt_vectored_append(
                            nonce,
                            &self.aad,
                            wire::ciphertext_slices(parsed.body, parsed.ranges),
                            parsed.tag,
                            output,
                        )
                    }
                },
                now,
                cryptor_expiry,
                &mut stats.decrypt_attempts,
            ) {
                Ok(()) => {
                    if prefix.is_none() {
                        wire::interleave_from_tail(output, &self.aad, parsed.ranges);
                    }
                    stats.decrypt_success_count += 1;
                    stats.decrypt_duration = stats.decrypt_duration.saturating_add(
                        started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
                    );
                    #[cfg(feature = "log")]
                    self.stats.log_if_due(now);
                    return Ok(());
                }
                Err(failure) => error = failure,
            }
        }
        stats.decrypt_failure_count += 1;
        #[cfg(feature = "log")]
        dave_warn!(
            "Decrypt failed, no valid cryptor found, type: {}, encrypted frame size: {}, plaintext frame size: {}, number of cryptor managers: {}, pass through enabled: {}",
            if video { "video" } else { "audio" },
            frame.len(),
            Self::max_plaintext_byte_size(frame.len()),
            self.domains.len(),
            if matches!(self.passthrough, Passthrough::Enabled)
                || matches!(self.passthrough, Passthrough::Until(deadline) if now < deadline)
            {
                "yes"
            } else {
                "no"
            }
        );
        if error == Error::Replay {
            stats.decrypt_invalid_nonce_count += 1;
        }
        if error == Error::MissingKey {
            stats.decrypt_missing_key_count += 1;
        }
        stats.decrypt_duration = stats
            .decrypt_duration
            .saturating_add(started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
        #[cfg(feature = "log")]
        self.stats.log_if_due(now);
        Err(error)
    }
}

#[cfg(test)]
use crate::reference;

#[cfg(test)]
#[path = "../tests/unit/receiver.rs"]
mod tests;
