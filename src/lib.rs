//! DAVE MLS sessions and Opus/VP8/VP9/H264/H265/AV1 secure frames.
//!
//! Use [`session::Session`] for the authenticated control plane, or supply a
//! 16-byte per-user MLS exporter secret directly. Clone a [`Sender`] to share
//! its nonce allocator across streams; never create independent senders from the
//! same secret. See README.md for protocol scope and attribution.
#![forbid(unsafe_code)]

mod mls_boringssl;

#[macro_use]
mod log;
#[cfg(feature = "log")]
pub use log::{NativeLogSink, set_native_log_sink, set_native_log_sink_with_minimum};

/// Defer Rust and native log callbacks until an operation has released its locks.
#[cfg(feature = "log")]
pub fn with_deferred_native_logs<T>(operation: impl FnOnce() -> T) -> T {
    log::defer(operation)
}
mod cipher;
mod codec;
mod hpke;
mod identity;
mod ratchet;
mod receiver;

#[cfg(test)]
#[path = "../tests/support/bridge.rs"]
mod reference;
mod sender;
pub mod session;
mod verification;
mod wire;

pub use codec::Codec;
pub use identity::{SigningIdentity, verify_self_signature};
pub use ratchet::{MediaKeyProvider, MediaKeyRatchet};
pub use receiver::Receiver;
pub(crate) use receiver::TransitionLog;
pub use sender::Sender;
use std::{fmt, time::Duration};
pub use verification::pairwise_from_keys as generate_native_pairwise_fingerprint;
pub use verification::{
    VerificationError, generate_displayable_code, generate_key_fingerprint,
    generate_pairwise_fingerprint, serialize_key,
};

/// The audio-only unencrypted Opus silence packet accepted by DAVE receivers.
pub const OPUS_SILENCE: [u8; 3] = [0xf8, 0xff, 0xfe];
/// MLS exporter label for the 16-byte per-user media secret.
pub const EXPORTER_LABEL: &str = "Discord Secure Frames v0";
pub const EXPORTER_LENGTH: usize = 16;
/// The sole supported enabled DAVE wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// libdave `kDefaultTransitionDuration` (dave_interfaces.h): the default grace
/// period for key and passthrough transitions.
pub const TRANSITION_GRACE: Duration = Duration::from_secs(10);

#[cfg(feature = "log")]
pub(crate) const STATS_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum MediaType {
    Audio,
    Video,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct EncryptorStats {
    pub passthrough_count: u64,
    pub encrypt_success_count: u64,
    pub encrypt_failure_count: u64,
    /// Accumulated elapsed microseconds, as in libdave.
    pub encrypt_duration: u64,
    pub encrypt_attempts: u64,
    pub encrypt_max_attempts: u64,
    pub encrypt_missing_key_count: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct DecryptorStats {
    pub passthrough_count: u64,
    pub decrypt_success_count: u64,
    pub decrypt_failure_count: u64,
    /// Accumulated elapsed microseconds, as in libdave.
    pub decrypt_duration: u64,
    pub decrypt_attempts: u64,
    pub decrypt_missing_key_count: u64,
    pub decrypt_invalid_nonce_count: u64,
}

/// User IDs in the MLS media exporter context are little-endian.
pub fn exporter_context(user_id: u64) -> [u8; 8] {
    user_id.to_le_bytes()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MissingKey,
    InvalidFrame,
    Authentication,
    Replay,
    Generation,
    Expired,
    InvalidTransition,
    /// A media transition could not acquire all locks; retry later.
    TransitionBusy,
    NonceExhausted,
    FrameTooLarge,
    InvalidCodec,
    InvalidCodecFrame,
    TooManyAttempts,
    LockPoisoned,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
