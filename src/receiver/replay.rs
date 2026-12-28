use crate::{
    Error,
    ratchet::{DomainIdentity, Ratchet, SHIFT},
    wire,
};
use std::{collections::VecDeque, time::Instant};

pub(super) struct Domain {
    pub(super) identity: DomainIdentity,
    pub(super) ratchet: Ratchet,
    pub(super) created: Instant,
    pub(super) expires: Option<Instant>,
    pub(super) oldest: u32,
    pub(super) newest: u32,
    pub(super) next_expiry: Option<Instant>,
    pub(super) highest: Option<u64>,
    pub(super) missing: VecDeque<u64>,
}

pub(super) enum ReplayUpdate {
    Advance(u64),
    FillGap(usize),
}

impl Domain {
    pub(super) fn new(identity: DomainIdentity, ratchet: Ratchet, created: Instant) -> Self {
        Self {
            identity,
            ratchet,
            created,
            expires: None,
            oldest: 0,
            newest: 0,
            next_expiry: None,
            highest: None,
            missing: VecDeque::new(),
        }
    }

    pub(super) fn check_nonce(&self, nonce: u64) -> Result<ReplayUpdate, Error> {
        if self.highest.is_none_or(|highest| nonce > highest) {
            return Ok(ReplayUpdate::Advance(nonce));
        }
        self.missing
            .binary_search(&nonce)
            .map(ReplayUpdate::FillGap)
            .map_err(|_| Error::Replay)
    }

    pub(super) fn remember(&mut self, update: ReplayUpdate) {
        let nonce = match update {
            ReplayUpdate::Advance(nonce) => nonce,
            ReplayUpdate::FillGap(index) => {
                self.missing.remove(index);
                return;
            }
        };
        let expected = self.highest.map_or(0, |highest| highest + 1);
        if nonce > expected {
            let start = expected.max(nonce.saturating_sub(1000));
            let added = (nonce - start) as usize;
            let excess = (self.missing.len() + added).saturating_sub(1000);
            self.missing.drain(..excess);
            let needed = self.missing.len() + added;
            if needed > self.missing.capacity() {
                let capacity = needed.max(self.missing.capacity() * 2).min(1000);
                self.missing.reserve_exact(capacity - self.missing.len());
            }
            self.missing.extend(start..nonce);
        }
        self.highest = Some(nonce);
    }

    fn cleanup(&mut self, now: Instant) {
        // Only keys before the newest authenticated generation can expire.
        if self.oldest == self.newest || self.next_expiry.is_some_and(|t| now <= t) {
            return;
        }
        self.next_expiry = None;
        self.ratchet.keys.retain(|&_generation, key| {
            #[cfg(feature = "log")]
            if key.expires.is_some_and(|expiry| now > expiry) {
                dave_info!("Removing expired cryptor, generation: {}", _generation);
            }
            if let Some(expiry) = key.expires {
                if now > expiry {
                    return false;
                }
                self.next_expiry = Some(self.next_expiry.map_or(expiry, |t| t.min(expiry)));
            }
            true
        });
        while self.oldest < self.newest
            && !self
                .ratchet
                .keys
                .get(&self.oldest)
                .is_some_and(|key| key.requested)
        {
            #[cfg(feature = "log")]
            dave_info!("Deleting key for old generation: {}", self.oldest);
            self.ratchet.delete_key(self.oldest);
            self.oldest += 1;
        }
    }

    pub(super) fn decrypt(
        &mut self,
        truncated: u32,
        decrypt: impl FnOnce(&crate::cipher::Cipher, [u8; 12]) -> Result<(), Error>,
        now: Instant,
        cryptor_expiry: Instant,
        attempts: &mut u64,
    ) -> Result<(), Error> {
        let mut generation = (self.oldest & !255) | (truncated >> SHIFT);
        if generation < self.oldest {
            generation = generation.checked_add(256).ok_or(Error::Generation)?;
        }
        let nonce = (u64::from(generation) << SHIFT) | u64::from(truncated & 0x00ff_ffff);
        // Only remember mutates the replay window. Reuse the gap index after
        // authentication so out-of-order packets need just one search.
        let update = self.check_nonce(nonce).inspect_err(|_| {
            #[cfg(feature = "log")]
            dave_info!("Decrypt failed, cannot process nonce: {}", truncated);
        })?;
        // libdave reconstructs and checks the nonce before GetCryptor cleans up
        // old generations. Preserve that anchor and rejection precedence.
        self.cleanup(now);
        // The receiver rejects backwards timestamps. The newest authenticated
        // generation already passed the lifetime check (zero always fits).
        if generation != self.newest {
            self.validate_generation(generation, now)?;
        }
        let key = self.ratchet.entry(generation)?;
        if !key.requested {
            key.requested = true;
            #[cfg(feature = "log")]
            if generation < self.newest {
                dave_info!("Creating cryptor for old generation: {}", generation);
            } else {
                dave_info!("Creating cryptor for new generation: {}", generation);
            }
            if generation < self.newest {
                key.expires = Some(cryptor_expiry);
                self.next_expiry = Some(
                    self.next_expiry
                        .map_or(cryptor_expiry, |t| t.min(cryptor_expiry)),
                );
            }
        }
        // Keys derived on failed attempts remain bounded by the 250-generation
        // window; only authenticated packets advance replay or the newest generation.
        *attempts += 1;
        decrypt(key.cipher()?, wire::nonce(truncated))?;
        self.remember(update);
        if generation > self.newest {
            self.advance_generation(generation, cryptor_expiry);
        }
        Ok(())
    }

    fn validate_generation(&self, generation: u32, now: Instant) -> Result<(), Error> {
        let elapsed = now.duration_since(self.created).as_secs();
        let max_generation = elapsed.saturating_mul(170) >> SHIFT;
        if generation < self.oldest
            || u64::from(generation) > u64::from(self.newest) + 250
            || u64::from(generation) > max_generation
        {
            #[cfg(feature = "log")]
            {
                if generation < self.oldest {
                    dave_info!(
                        "Received frame with old generation: {}, oldest generation: {}",
                        generation,
                        self.oldest
                    );
                } else if u64::from(generation) > u64::from(self.newest) + 250 {
                    dave_info!(
                        "Received frame with future generation: {}, newest generation: {}",
                        generation,
                        self.newest
                    );
                } else {
                    dave_info!(
                        "Received frame with generation {} beyond ratchet max lifetime generations: {}, ratchet lifetime: {}s",
                        generation,
                        max_generation,
                        elapsed
                    );
                }
                dave_info!(
                    "Decrypt failed, no cryptor found for generation: {}",
                    generation
                );
            }
            return Err(Error::Generation);
        }
        Ok(())
    }

    fn advance_generation(&mut self, generation: u32, cryptor_expiry: Instant) {
        #[cfg(feature = "log")]
        dave_info!("Reporting cryptor success, generation: {}", generation);
        self.newest = generation;
        // The next cleanup must also discard unrequested intermediate keys.
        self.next_expiry = None;
        for (&generation, key) in &mut self.ratchet.keys {
            if generation < self.newest && key.requested {
                #[cfg(feature = "log")]
                dave_info!("Updating expiry for cryptor, generation: {}", generation);
                key.expires = Some(
                    key.expires
                        .map_or(cryptor_expiry, |previous| previous.min(cryptor_expiry)),
                );
            }
        }
    }
}
