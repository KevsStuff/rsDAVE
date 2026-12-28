//! DAVE-specific MLS operations kept together to simplify upstream updates.
use crate::{
    client_config::ClientConfig,
    crypto::HpkeSecretKey,
    error::MlsError,
    group::{framing::MlsMessagePayload, GroupBuilder, LeafNode, Sender, Welcome},
    hash_reference::HashReference,
    identity::CredentialType,
    mls_rules::ProposalRef,
    storage_provider::in_memory::InMemoryKeyPackageStorage,
    time::MlsTime,
    CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, MlsMessage, ProtocolVersion,
};
#[cfg(feature = "grease")]
use crate::{signer::Signable, KeyPackage};
#[cfg(feature = "grease")]
use alloc::vec;
use alloc::vec::Vec;
use mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs_core::{error::IntoAnyError, key_package::KeyPackageData};

/// A signed leaf and its private key, retained for one DAVE initialization.
#[derive(Clone)]
pub struct DaveLeaf {
    pub(crate) node: LeafNode,
    pub(crate) secret: HpkeSecretKey,
    #[cfg(not(feature = "grease"))]
    encoded: alloc::sync::Arc<[u8]>,
}

pub(crate) fn supports_external_credential(leaf: &LeafNode, kind: CredentialType) -> bool {
    matches!(*kind, 2 | 0xfe00 | 0xff00) && leaf.signing_identity.credential.as_basic().is_some()
}

impl<C> GroupBuilder<C> {
    pub fn with_dave_leaf(mut self, leaf: DaveLeaf) -> Self {
        self.dave_leaf = Some(leaf);
        self
    }
}

impl<C: ClientConfig> Client<C> {
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    pub async fn dave_generate_leaf(
        &self,
        timestamp: Option<MlsTime>,
    ) -> Result<DaveLeaf, MlsError> {
        let (identity, suite) = self.signing_identity()?;
        let provider = self
            .config
            .crypto_provider()
            .cipher_suite_provider(suite)
            .ok_or(MlsError::UnsupportedCipherSuite(suite))?;
        let (node, secret) = LeafNode::generate(
            &provider,
            self.config.leaf_properties(ExtensionList::new()),
            identity.clone(),
            self.signer.as_ref().ok_or(MlsError::SignerNotFound)?,
            self.config.lifetime(timestamp),
        )
        .await?;
        #[cfg(not(feature = "grease"))]
        let encoded = node.mls_encode_to_vec()?.into();
        Ok(DaveLeaf {
            node,
            secret,
            #[cfg(not(feature = "grease"))]
            encoded,
        })
    }

    /// Sign a fresh init key with the existing leaf. Serialize the package once
    /// for the reference, the join store and the gateway.
    #[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
    pub async fn dave_generate_key_package_bytes(
        &self,
        leaf: &DaveLeaf,
    ) -> Result<Vec<u8>, MlsError>
    where
        C: ClientConfig<KeyPackageRepository = InMemoryKeyPackageStorage>,
    {
        let (identity, suite) = self.signing_identity()?;
        if &leaf.node.signing_identity != identity {
            return Err(MlsError::SignerNotFound);
        }
        let provider = self
            .config
            .crypto_provider()
            .cipher_suite_provider(suite)
            .ok_or(MlsError::UnsupportedCipherSuite(suite))?;
        let (init, hpke_init_key) = provider
            .kem_generate()
            .await
            .map_err(|e| MlsError::CryptoProviderError(e.into_any_error()))?;
        leaf.node.validate_no_default_values_listed()?;

        #[cfg(feature = "grease")]
        let mut bytes = {
            let mut package = KeyPackage {
                version: self.version,
                cipher_suite: suite,
                hpke_init_key,
                leaf_node: leaf.node.clone(),
                extensions: ExtensionList::new(),
                signature: vec![],
            };
            package.grease(&provider)?;
            package.signable_content(&())?
        };
        #[cfg(not(feature = "grease"))]
        let mut bytes = {
            let mut bytes = Vec::with_capacity(leaf.encoded.len() + hpke_init_key.len() + 88);
            self.version.mls_encode(&mut bytes)?;
            suite.mls_encode(&mut bytes)?;
            mls_rs_codec::byte_vec::mls_encode(&hpke_init_key, &mut bytes)?;
            bytes.extend_from_slice(&leaf.encoded);
            ExtensionList::new().mls_encode(&mut bytes)?;
            bytes
        };
        let mut signed = Vec::with_capacity(bytes.len() + 32);
        mls_rs_codec::byte_vec::mls_encode(b"MLS 1.0 KeyPackageTBS", &mut signed)?;
        mls_rs_codec::byte_vec::mls_encode(&bytes, &mut signed)?;
        let signature = provider
            .sign(
                self.signer.as_ref().ok_or(MlsError::SignerNotFound)?,
                &signed,
            )
            .await
            .map_err(|e| MlsError::CryptoProviderError(e.into_any_error()))?;
        mls_rs_codec::byte_vec::mls_encode(&signature, &mut bytes)?;
        let reference =
            HashReference::compute(&bytes, b"MLS 1.0 KeyPackage Reference", &provider).await?;
        let crate::group::LeafNodeSource::KeyPackage(lifetime) = &leaf.node.leaf_node_source else {
            return Err(MlsError::InvalidLeafNodeSource);
        };
        let data = KeyPackageData::new(
            bytes.clone(),
            init,
            leaf.secret.clone(),
            lifetime.not_after.seconds_since_epoch(),
        );
        self.config
            .key_package_repo()
            .replace_single(reference.to_vec(), data);
        Ok(bytes)
    }
}

impl MlsMessage {
    pub fn dave_decode_welcome(input: &mut &[u8]) -> Result<Self, mls_rs_codec::Error> {
        let welcome = Welcome::mls_decode(input)?;
        Ok(Self::new(
            ProtocolVersion::MLS_10,
            MlsMessagePayload::Welcome(welcome),
        ))
    }

    pub fn dave_encode_welcome(&self) -> Result<Vec<u8>, MlsError> {
        match &self.payload {
            MlsMessagePayload::Welcome(welcome) => Ok(welcome.mls_encode_to_vec()?),
            _ => Err(MlsError::InvalidWelcomeMessage),
        }
    }
}

impl<C: ClientConfig> Group<C> {
    /// Prune only authenticated external proposals. For no-std builds visit
    /// each occurrence so a rejected duplicate can be removed independently.
    pub fn retain_external_proposals(&mut self, mut keep: impl FnMut(&ProposalRef) -> bool) {
        let proposals = &mut self.state.proposals.proposals;
        #[cfg(feature = "std")]
        proposals.retain(|key, value| !matches!(value.sender, Sender::External(_)) || keep(key));
        #[cfg(not(feature = "std"))]
        proposals.retain(|(key, value)| !matches!(value.sender, Sender::External(_)) || keep(key));
    }
}
