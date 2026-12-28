#![allow(dead_code)]
#[cfg(test)]
use provider as mls_boringssl;
#[path = "../../../src/hpke/mod.rs"]
mod hpke;
#[cfg(test)]
#[path = "../../support/bridge.rs"]
mod reference;
mod session {
    pub const CIPHERSUITE: mls_rs_core::crypto::CipherSuite =
        mls_rs_core::crypto::CipherSuite::P256_AES128;
}
#[path = "../../../src/mls_boringssl.rs"]
pub mod provider;
