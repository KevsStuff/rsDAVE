use crate::Error;
pub(crate) use crate::cipher::Cipher;
use rsdave_boringssl::{HkdfHash, hkdf_expand_with_hash, sha256, sha384, sha512};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const SHIFT: u32 = 24;
/// libdave `kCryptorExpiry` (common.h)
pub(crate) const CRYPTOR_EXPIRY: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum DomainIdentity {
    Mls([u8; 32]),
    Provider([u8; 32]),
}

/// DAVE's sequential MLS media hash ratchet. Key deletion is irreversible once
/// that generation has been derived. No Debug implementation exposes secrets.
pub struct MediaKeyRatchet {
    inner: Ratchet,
    domain: Box<Zeroizing<[u8; 16]>>,
}
impl MediaKeyRatchet {
    pub fn new(mut secret: [u8; 16]) -> Self {
        let ratchet = Self::from_secret(&secret);
        secret.zeroize();
        ratchet
    }
    pub(crate) fn from_secret(secret: &[u8; 16]) -> Self {
        let mut domain = Box::new(Zeroizing::new([0; 16]));
        domain.copy_from_slice(secret);
        Self {
            inner: Ratchet::new(secret),
            domain,
        }
    }
    /// Return a key copy; the caller must protect and wipe it.
    pub fn key(&mut self, generation: u32) -> Result<[u8; 16], Error> {
        self.inner.key(generation).copied()
    }
    pub fn delete_key(&mut self, generation: u32) {
        self.inner.keys.remove(&generation);
    }
    /// The native domain identity is the base secret, not a public identifier.
    /// The caller is responsible for protecting and wiping the returned copy.
    pub fn domain_identity(&self) -> [u8; 16] {
        **self.domain
    }
    pub(crate) fn domain_identity_ref(&self) -> &[u8; 16] {
        &self.domain
    }
    pub(crate) fn into_inner(self) -> Ratchet {
        self.inner
    }
}

pub(crate) struct Key {
    pub bytes: Zeroizing<[u8; 16]>,
    pub expires: Option<Instant>,
    pub requested: bool,
    cipher: Option<Cipher>,
}

impl Key {
    pub fn cipher(&mut self) -> Result<&Cipher, Error> {
        if self.cipher.is_none() {
            self.cipher = Some(Cipher::new(&self.bytes)?);
        }
        Ok(self.cipher.as_ref().expect("initialized cipher"))
    }
}

// Adapted from libdave MlsKeyRatchet and pinned MLS++ HashRatchet.
// MLS HKDF-Expand uses the provided secret directly, including the initial 16 bytes.
pub(crate) struct Ratchet {
    // Pinned MLS++ HashRatchet uses wiping bytes for its secret and cached keys.
    secret: Zeroizing<[u8; 128]>,
    suite: RawSuite,
    next: u64,
    pub external: Option<SharedProvider>,
    pub keys: BTreeMap<u32, Box<Key>>,
}

/// Key-generation interface for a host-supplied libdave IKeyRatchet.
pub trait MediaKeyProvider: Send {
    fn key(&mut self, generation: u32) -> Result<[u8; 16], Error>;
    fn delete_key(&mut self, generation: u32);
}
pub(crate) struct HostKeys {
    source: Box<dyn MediaKeyProvider>,
    sender_cipher: Option<(u32, Arc<Cipher>)>,
}
pub(crate) type SharedProvider = Arc<Mutex<HostKeys>>;

pub(crate) fn host_sender_cipher(
    provider: &SharedProvider,
    generation: u32,
) -> Result<Arc<Cipher>, Error> {
    thread_local! {static IN_SOURCE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
    struct Restore<'a>(&'a std::cell::Cell<bool>, bool);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            self.0.set(self.1);
        }
    }
    IN_SOURCE.with(|active| {
        let nested = active.replace(true);
        let _restore = Restore(active, nested);
        let mut keys = if nested {
            provider.try_lock().map_err(|e| match e {
                std::sync::TryLockError::WouldBlock => Error::TransitionBusy,
                std::sync::TryLockError::Poisoned(_) => Error::LockPoisoned,
            })?
        } else {
            provider.lock().map_err(|_| Error::LockPoisoned)?
        };
        if let Some((current, cipher)) = &keys.sender_cipher
            && *current == generation
        {
            return Ok(cipher.clone());
        }
        let key = Zeroizing::new(keys.source.key(generation)?);
        let cipher = Arc::new(Cipher::new(&key)?);
        if keys
            .sender_cipher
            .as_ref()
            .is_none_or(|(n, _)| *n <= generation)
        {
            keys.sender_cipher = Some((generation, cipher.clone()));
        }
        Ok(cipher)
    })
}

#[derive(Clone, Copy)]
pub(crate) enum RawSuite {
    Sha256Key16,
    Sha256Key32,
    Sha384Key32,
    Sha512Key32,
}

impl RawSuite {
    pub(crate) fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            1 | 2 => Ok(Self::Sha256Key16),
            3 => Ok(Self::Sha256Key32),
            4..=6 => Ok(Self::Sha512Key32),
            7 => Ok(Self::Sha384Key32),
            _ => Err(Error::InvalidTransition),
        }
    }

    fn hash(self) -> HkdfHash {
        match self {
            Self::Sha256Key16 | Self::Sha256Key32 => HkdfHash::Sha256,
            Self::Sha384Key32 => HkdfHash::Sha384,
            Self::Sha512Key32 => HkdfHash::Sha512,
        }
    }

    fn hash_len(self) -> usize {
        match self.hash() {
            HkdfHash::Sha256 => 32,
            HkdfHash::Sha384 => 48,
            HkdfHash::Sha512 => 64,
        }
    }

    fn block_len(self) -> usize {
        match self.hash() {
            HkdfHash::Sha256 => 64,
            _ => 128,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Sha256Key16 => 16,
            _ => 32,
        }
    }

    fn normalize(self, input: &[u8], output: &mut [u8]) {
        if input.len() <= self.block_len() {
            output[..input.len()].copy_from_slice(input);
            return;
        }
        match self.hash() {
            HkdfHash::Sha256 => output[..32].copy_from_slice(&*Zeroizing::new(sha256(input))),
            HkdfHash::Sha384 => output[..48].copy_from_slice(&*Zeroizing::new(sha384(input))),
            HkdfHash::Sha512 => output[..64].copy_from_slice(&*Zeroizing::new(sha512(input))),
        }
    }
}

impl Ratchet {
    pub fn new(secret: &[u8; 16]) -> Self {
        Self::from_base_secret(secret, RawSuite::Sha256Key16)
    }

    pub fn from_base_secret(secret: &[u8], suite: RawSuite) -> Self {
        let mut stored = Zeroizing::new([0; 128]);
        suite.normalize(secret, &mut stored[..]);
        Self {
            secret: stored,
            suite,
            next: 0,
            external: None,
            keys: BTreeMap::new(),
        }
    }

    pub fn raw_domain(secret: &[u8], suite: RawSuite) -> (DomainIdentity, Self) {
        let ratchet = Self::from_base_secret(secret, suite);
        let length = suite.block_len();
        let block = &ratchet.secret[..length];
        let digest = if matches!(suite, RawSuite::Sha256Key16) {
            // Preserve the established DAVE identity, including suites 1 and 2.
            sha256(block)
        } else {
            let mut encoded = Zeroizing::new([0; 129]);
            encoded[..length].copy_from_slice(block);
            encoded[length] = suite.hash_len() as u8;
            sha256(&encoded[..=length])
        };
        (DomainIdentity::Mls(digest), ratchet)
    }

    pub fn from_provider(provider: Box<dyn MediaKeyProvider>) -> Self {
        Self {
            external: Some(Arc::new(Mutex::new(HostKeys {
                source: provider,
                sender_cipher: None,
            }))),
            ..Self::new(&[0; 16])
        }
    }

    pub fn delete_key(&mut self, generation: u32) {
        self.keys.remove(&generation);
        if let Some(provider) = &mut self.external {
            provider
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .source
                .delete_key(generation);
        }
    }

    pub fn key(&mut self, generation: u32) -> Result<&[u8; 16], Error> {
        self.entry(generation).map(|key| &*key.bytes)
    }

    pub fn entry(&mut self, generation: u32) -> Result<&mut Key, Error> {
        if let Some(provider) = &mut self.external {
            use std::collections::btree_map::Entry;
            let entry = match self.keys.entry(generation) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => e.insert(Box::new(Key {
                    bytes: Zeroizing::new(
                        provider
                            .lock()
                            .map_err(|_| Error::LockPoisoned)?
                            .source
                            .key(generation)?,
                    ),
                    expires: None,
                    requested: false,
                    cipher: None,
                })),
            };
            return Ok(entry);
        }
        while self.next <= u64::from(generation) {
            let generation = self.next as u32;
            let mac = &self.secret[..self.suite.block_len()];
            let mut derived = Zeroizing::new([0; 32]);
            expand(
                self.suite.hash(),
                mac,
                b"key",
                generation,
                &mut derived[..self.suite.key_len()],
            )?;
            // The official WASM build's OpenSSL media cipher uses the first
            // 16 bytes, but MLS derives the suite's full key before truncation.
            let mut key = Zeroizing::new([0; 16]);
            key.copy_from_slice(&derived[..16]);
            let mut next = Zeroizing::new([0; 64]);
            let hash_len = self.suite.hash_len();
            expand(
                self.suite.hash(),
                mac,
                b"secret",
                generation,
                &mut next[..hash_len],
            )?;
            self.secret[..hash_len].copy_from_slice(&next[..hash_len]);
            if self.next == 0 {
                self.secret[hash_len..].zeroize();
            }
            self.keys.insert(
                generation,
                Box::new(Key {
                    bytes: key,
                    expires: None,
                    requested: false,
                    cipher: None,
                }),
            );
            self.next += 1;
        }
        self.keys
            .get_mut(&generation)
            .map(Box::as_mut)
            .ok_or(Error::Expired)
    }
}

pub(crate) fn base_identity(secret: &[u8; 16]) -> DomainIdentity {
    let mut block = Zeroizing::new([0; 64]);
    block[..secret.len()].copy_from_slice(secret);
    DomainIdentity::Mls(sha256(&*block))
}

pub(crate) fn provider_identity(domain: &[u8]) -> DomainIdentity {
    DomainIdentity::Provider(sha256(domain))
}

fn expand(
    hash: HkdfHash,
    key: &[u8],
    label: &[u8],
    generation: u32,
    output: &mut [u8],
) -> Result<(), Error> {
    // TLS MLS variable-length vectors are one byte at these fixed lengths (<64).
    let mut info = [0; 22];
    info[..2].copy_from_slice(&(output.len() as u16).to_be_bytes());
    info[2] = (8 + label.len()) as u8;
    info[3..11].copy_from_slice(b"MLS 1.0 ");
    let end = 11 + label.len();
    info[11..end].copy_from_slice(label);
    info[end] = 4;
    info[end + 1..end + 5].copy_from_slice(&generation.to_be_bytes());
    hkdf_expand_with_hash(hash, key, &info[..end + 5], output).map_err(|_| Error::Authentication)
}

#[cfg(test)]
#[path = "../tests/unit/ratchet.rs"]
mod tests;
