//! P256_AES128 MLS provider backed exclusively by pinned BoringSSL primitives.
use crate::hpke::{
    context::{ContextR, ContextS},
    dhkem::DhKem,
    hpke::Hpke,
};
use mls_rs_core::crypto::{
    CipherSuite, CipherSuiteProvider, CryptoProvider, HpkeCiphertext, HpkePsk, HpkePublicKey,
    HpkeSecretKey, SignaturePublicKey, SignatureSecretKey,
};
use mls_rs_crypto_traits::{AeadType, DhType, KdfType, SamplingMethod};
use rsdave_boringssl::Aes128Gcm;
use rsdave_boringssl::P256;
use std::{
    borrow::Cow,
    sync::{Arc, LazyLock, OnceLock},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::session::CIPHERSUITE;

struct LocalSigner {
    key: Arc<P256>,
    public: Vec<u8>,
    leaf: OnceLock<(Vec<u8>, Vec<u8>)>,
}

#[derive(Clone, Default)]
pub struct BoringSslCryptoProvider(Option<Arc<LocalSigner>>);
impl BoringSslCryptoProvider {
    pub fn with_signer(key: Arc<P256>) -> Result<Self, BoringSslError> {
        Ok(Self(Some(Arc::new(LocalSigner {
            public: key.public()?,
            key,
            leaf: OnceLock::new(),
        }))))
    }
}
impl CryptoProvider for BoringSslCryptoProvider {
    type CipherSuiteProvider = BoringSslCipherSuite;

    fn supported_cipher_suites(&self) -> Vec<CipherSuite> {
        vec![CIPHERSUITE]
    }

    fn cipher_suite_provider(
        &self,
        cipher_suite: CipherSuite,
    ) -> Option<Self::CipherSuiteProvider> {
        if cipher_suite != CIPHERSUITE {
            return None;
        }

        Some(BoringSslCipherSuite(self.0.clone()))
    }
}

#[derive(Clone, Default)]
pub struct BoringSslCipherSuite(Option<Arc<LocalSigner>>);
type BoringHpke = Hpke<DhKem<Primitives, Primitives>, Primitives, Primitives>;
fn hpke() -> &'static BoringHpke {
    static HPKE: LazyLock<BoringHpke> = LazyLock::new(|| {
        Hpke::new(
            DhKem::new(Primitives, Primitives, 0x10, 32),
            Primitives,
            Some(Primitives),
        )
    });
    &HPKE
}
#[derive(Clone, Copy, Debug)]
pub struct BoringSslError;

impl core::fmt::Display for BoringSslError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BoringSSL MLS operation failed")
    }
}
impl std::error::Error for BoringSslError {}
impl mls_rs_core::error::IntoAnyError for BoringSslError {
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}
impl From<rsdave_boringssl::Error> for BoringSslError {
    fn from(_: rsdave_boringssl::Error) -> Self {
        Self
    }
}

fn bssl_error(_: impl core::fmt::Debug) -> BoringSslError {
    BoringSslError
}

fn key_128(key: &[u8]) -> Result<&[u8; 16], BoringSslError> {
    key.try_into().map_err(|_| BoringSslError)
}

fn nonce_96(nonce: &[u8]) -> Result<&[u8; 12], BoringSslError> {
    nonce.try_into().map_err(|_| BoringSslError)
}

fn canonical_public(key: &HpkePublicKey) -> Result<Cow<'_, HpkePublicKey>, BoringSslError> {
    // Native MLS++ serializes recipient keys canonically into the KEM context.
    // Preserve the signed MLS bytes and raw encapsulation; normalize only this
    // crypto argument. Ordinary uncompressed keys need no import or allocation.
    if key.len() == 65 && key[0] == 4 {
        Ok(Cow::Borrowed(key))
    } else {
        Ok(Cow::Owned(P256::from_public(key)?.public()?.into()))
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(all(target_arch = "wasm32", mls_build_async), maybe_async::must_be_async(?Send))]
#[cfg_attr(
    all(not(target_arch = "wasm32"), mls_build_async),
    maybe_async::must_be_async
)]
impl CipherSuiteProvider for BoringSslCipherSuite {
    type Error = BoringSslError;
    type HpkeContextS = ContextS<Primitives, Primitives>;
    type HpkeContextR = ContextR<Primitives, Primitives>;

    fn cipher_suite(&self) -> CipherSuite {
        CIPHERSUITE
    }

    async fn hash(&self, data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(rsdave_boringssl::sha256(data).to_vec())
    }

    async fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Self::Error> {
        rsdave_boringssl::hmac_sha256(key, data)
            .map(|tag| tag.to_vec())
            .map_err(bssl_error)
    }

    async fn aead_seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Primitives.seal(key, data, aad, nonce).await
    }

    async fn aead_open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Primitives
            .open(key, ciphertext, aad, nonce)
            .await
            .map(Zeroizing::new)
    }

    fn aead_key_size(&self) -> usize {
        16
    }

    fn aead_nonce_size(&self) -> usize {
        12
    }

    async fn kdf_extract(
        &self,
        salt: &[u8],
        ikm: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Primitives.extract(salt, ikm).await.map(Zeroizing::new)
    }

    async fn kdf_expand(
        &self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        Primitives.expand(prk, info, len).await.map(Zeroizing::new)
    }

    fn kdf_extract_size(&self) -> usize {
        32
    }

    async fn hpke_seal(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
    ) -> Result<HpkeCiphertext, Self::Error> {
        let remote_key = canonical_public(remote_key)?;
        hpke()
            .seal(&remote_key, info, None, aad, pt)
            .await
            .map_err(bssl_error)
    }

    async fn hpke_seal_psk(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        pt: &[u8],
        psk: HpkePsk<'_>,
    ) -> Result<HpkeCiphertext, Self::Error> {
        let remote_key = canonical_public(remote_key)?;
        hpke()
            .seal(&remote_key, info, Some(psk), aad, pt)
            .await
            .map_err(bssl_error)
    }

    async fn hpke_open(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        let local_public = canonical_public(local_public)?;
        hpke()
            .open(ciphertext, local_secret, &local_public, info, None, aad)
            .await
            .map_err(bssl_error)
    }

    async fn hpke_open_psk(
        &self,
        ciphertext: &HpkeCiphertext,
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
        aad: Option<&[u8]>,
        psk: HpkePsk<'_>,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error> {
        let local_public = canonical_public(local_public)?;
        hpke()
            .open(
                ciphertext,
                local_secret,
                &local_public,
                info,
                Some(psk),
                aad,
            )
            .await
            .map_err(bssl_error)
    }

    async fn hpke_setup_s(
        &self,
        remote_key: &HpkePublicKey,
        info: &[u8],
    ) -> Result<(Vec<u8>, Self::HpkeContextS), Self::Error> {
        let remote_key = canonical_public(remote_key)?;
        hpke()
            .setup_sender(&remote_key, info, None)
            .await
            .map_err(bssl_error)
    }

    async fn hpke_setup_r(
        &self,
        kem_output: &[u8],
        local_secret: &HpkeSecretKey,
        local_public: &HpkePublicKey,
        info: &[u8],
    ) -> Result<Self::HpkeContextR, Self::Error> {
        let local_public = canonical_public(local_public)?;
        hpke()
            .setup_receiver(kem_output, local_secret, &local_public, info, None)
            .await
            .map_err(bssl_error)
    }

    async fn kem_derive(&self, ikm: &[u8]) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        hpke().derive(ikm).await.map_err(bssl_error)
    }

    async fn kem_generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        hpke().generate().await.map_err(bssl_error)
    }

    fn kem_public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        hpke().public_key_validate(key).map_err(bssl_error)
    }

    fn random_bytes(&self, out: &mut [u8]) -> Result<(), Self::Error> {
        rsdave_boringssl::random_bytes(out).map_err(bssl_error)
    }

    async fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), Self::Error> {
        let key = P256::generate()?;
        Ok((key.secret()?.to_vec().into(), key.public()?.into()))
    }

    async fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, Self::Error> {
        Ok(P256::from_secret(secret_key)?.public()?.into())
    }

    async fn sign(
        &self,
        secret_key: &SignatureSecretKey,
        data: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        if let Some(local) = &self.0
            && bool::from(local.key.secret()?.as_slice().ct_eq(secret_key.as_ref()))
        {
            let signature = local.key.sign(data)?;
            if data.starts_with(LEAF_LABEL) && data.len() <= 1024 {
                local
                    .leaf
                    .get_or_init(|| (data.to_vec(), signature.clone()));
            }
            return Ok(signature);
        }
        P256::sign_with_secret(secret_key, data).map_err(bssl_error)
    }

    async fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), Self::Error> {
        verify_signature(public_key, signature, data, self.0.as_deref())
    }
}

const LEAF_LABEL: &[u8] = b"\x13MLS 1.0 LeafNodeTBS";
// A welcome can carry the same public signed leaves to many local sessions.
// Only reuse a successful verification of exactly the same inputs.
#[inline(never)]
fn verify_signature(
    key: &[u8],
    signature: &[u8],
    data: &[u8],
    local: Option<&LocalSigner>,
) -> Result<(), BoringSslError> {
    use std::{cell::RefCell, collections::VecDeque};

    struct VerifiedLeaf {
        key: Vec<u8>,
        signature: Vec<u8>,
        data: Vec<u8>,
    }
    thread_local! {
        static LEAVES: RefCell<VecDeque<VerifiedLeaf>> = const { RefCell::new(VecDeque::new()) };
    }

    let verify = || {
        P256::from_public(key)?
            .verify(signature, data)
            .map_err(bssl_error)
    };
    if !data.starts_with(LEAF_LABEL) || data.len() > 1024 {
        return verify();
    }
    LEAVES
        .try_with(|leaves| {
            let mut leaves = leaves.borrow_mut();
            if leaves
                .iter()
                .any(|leaf| leaf.key == key && leaf.signature == signature && leaf.data == data)
            {
                return Ok(());
            }
            // A session may reuse its own successful signing operation only
            // when the key, signed bytes and signature are all identical.
            let local_match = local.is_some_and(|local| {
                local.public == key
                    && local
                        .leaf
                        .get()
                        .is_some_and(|(signed, sig)| signed == data && sig == signature)
            });
            if !local_match {
                verify()?;
            }
            if leaves.len() == 64 {
                leaves.pop_front();
            }
            leaves.push_back(VerifiedLeaf {
                key: key.to_vec(),
                signature: signature.to_vec(),
                data: data.to_vec(),
            });
            Ok(())
        })
        .unwrap_or_else(|_| verify())
}

#[derive(Clone, Copy)]
pub struct Primitives;
#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl AeadType for Primitives {
    type Error = BoringSslError;
    fn aead_id(&self) -> u16 {
        1
    }
    fn key_size(&self) -> usize {
        16
    }
    fn nonce_size(&self) -> usize {
        12
    }
    async fn seal(
        &self,
        key: &[u8],
        data: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Aes128Gcm::new(key_128(key)?)?
            .seal_combined(nonce_96(nonce)?, aad.unwrap_or_default(), data)
            .map_err(bssl_error)
    }
    async fn open(
        &self,
        key: &[u8],
        ciphertext: &[u8],
        aad: Option<&[u8]>,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Aes128Gcm::new(key_128(key)?)?
            .open_combined(nonce_96(nonce)?, aad.unwrap_or_default(), ciphertext)
            .map_err(bssl_error)
    }
}
#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl KdfType for Primitives {
    type Error = BoringSslError;
    fn kdf_id(&self) -> u16 {
        1
    }
    fn extract_size(&self) -> usize {
        32
    }
    async fn extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(rsdave_boringssl::hkdf_extract(salt, ikm)?.to_vec())
    }
    async fn expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, Self::Error> {
        if len > 255 * 32 {
            return Err(BoringSslError);
        }
        let mut out = vec![0; len];
        rsdave_boringssl::hkdf_expand(prk, info, &mut out)?;
        Ok(out)
    }
}
#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(mls_build_async, maybe_async::must_be_async)]
impl DhType for Primitives {
    type Error = BoringSslError;
    async fn dh(
        &self,
        secret_key: &HpkeSecretKey,
        public_key: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        P256::dh_with_secret(secret_key, public_key)
            .map(|secret| secret.to_vec())
            .map_err(bssl_error)
    }
    async fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let key = P256::generate()?;
        Ok((key.secret()?.to_vec().into(), key.public()?.into()))
    }
    async fn to_public(&self, secret_key: &HpkeSecretKey) -> Result<HpkePublicKey, Self::Error> {
        Ok(P256::from_secret(secret_key)?.public()?.into())
    }
    fn bitmask_for_rejection_sampling(&self) -> SamplingMethod {
        SamplingMethod::HpkeWithBitmask(0xff)
    }
    fn secret_key_size(&self) -> usize {
        32
    }
    fn public_key_size(&self) -> usize {
        65
    }
    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        P256::from_public(key).map(|_| ()).map_err(bssl_error)
    }
}

#[cfg(test)]
#[path = "../tests/support/crypto_provider.rs"]
mod tests;

#[test]
fn local_leaf_requires_exact_signed_inputs_and_matching_signer() {
    let key = Arc::new(P256::generate().unwrap());
    let provider = BoringSslCryptoProvider::with_signer(key.clone())
        .unwrap()
        .cipher_suite_provider(CIPHERSUITE)
        .unwrap();
    let secret = SignatureSecretKey::from(key.secret().unwrap().to_vec());
    let public = SignaturePublicKey::from(key.public().unwrap());
    let (other_secret, other_public) = provider.signature_key_generate().unwrap();
    let leaf = b"\x13MLS 1.0 LeafNodeTBS\x01\x00";
    let other_sig = provider.sign(&other_secret, leaf).unwrap();
    assert!(provider.verify(&public, &other_sig, leaf).is_err());
    provider.verify(&other_public, &other_sig, leaf).unwrap();
    let signature = provider.sign(&secret, leaf).unwrap();
    provider.verify(&public, &signature, leaf).unwrap();
    assert!(provider.verify(&other_public, &signature, leaf).is_err());
    assert!(provider.verify(&public, &other_sig, leaf).is_err());
    assert!(
        provider
            .verify(&public, &signature, b"\x13MLS 1.0 LeafNodeTBS\x01\x01")
            .is_err()
    );
}

#[test]
fn cached_leaf_requires_exact_inputs() {
    let provider = BoringSslCipherSuite::default();
    let (secret, public) = provider.signature_key_generate().unwrap();
    let (_, other) = provider.signature_key_generate().unwrap();
    let data = b"\x13MLS 1.0 LeafNodeTBS\x01\x00";
    let signature = provider.sign(&secret, data).unwrap();
    for _ in 0..2 {
        provider.verify(&public, &signature, data).unwrap();
    }
    assert!(provider.verify(&other, &signature, data).is_err());
    assert!(
        provider
            .verify(&public, &signature, b"\x13MLS 1.0 LeafNodeTBS\x01\x01")
            .is_err()
    );
    assert!(
        provider
            .verify(&public, &signature[..signature.len() - 1], data)
            .is_err()
    );
}
