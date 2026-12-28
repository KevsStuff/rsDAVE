#![allow(dead_code)]
use mls_rs::{
    CipherSuiteProvider, Client, CryptoProvider, Extension, ExtensionList, Group, MlsMessage,
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider},
    crypto::{SignaturePublicKey, SignatureSecretKey},
    extension::{
        ExtensionType,
        built_in::{ExternalSendersExt, RequiredCapabilitiesExt},
    },
    identity::{
        Credential, CredentialType, SigningIdentity,
        basic::{BasicCredential, BasicIdentityProvider, BasicIdentityProviderError},
    },
    time::MlsTime,
};
use mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs_core::identity::{IdentityProvider, MemberValidationContext};
use rsdave::session::CIPHERSUITE;
use rsdave_test_provider::provider::{BoringSslCipherSuite, BoringSslCryptoProvider};
use std::time::Duration;
use tls_codec::{Deserialize, Serialize, VLBytes};

// Raw MLS fixtures permit duplicate application IDs so DAVE's roster checks
// can be tested with otherwise valid, independently signed group state.
#[derive(Clone)]
pub struct FixtureIdentities;
impl IdentityProvider for FixtureIdentities {
    type Error = BasicIdentityProviderError;
    fn validate_member(
        &self,
        id: &SigningIdentity,
        time: Option<MlsTime>,
        context: MemberValidationContext<'_>,
    ) -> Result<(), Self::Error> {
        BasicIdentityProvider.validate_member(id, time, context)
    }
    fn validate_external_sender(
        &self,
        id: &SigningIdentity,
        time: Option<MlsTime>,
        extensions: Option<&ExtensionList>,
    ) -> Result<(), Self::Error> {
        BasicIdentityProvider.validate_external_sender(id, time, extensions)
    }
    fn identity(
        &self,
        id: &SigningIdentity,
        extensions: &ExtensionList,
    ) -> Result<Vec<u8>, Self::Error> {
        let mut identity = BasicIdentityProvider.identity(id, extensions)?;
        identity.extend_from_slice(&id.signature_key);
        Ok(identity)
    }
    fn valid_successor(
        &self,
        first: &SigningIdentity,
        second: &SigningIdentity,
        extensions: &ExtensionList,
    ) -> Result<bool, Self::Error> {
        BasicIdentityProvider.identity(first, extensions)?;
        BasicIdentityProvider.identity(second, extensions)?;
        Ok(true)
    }
    fn supported_types(&self) -> Vec<CredentialType> {
        BasicIdentityProvider.supported_types()
    }
}

pub type Config = WithCryptoProvider<
    BoringSslCryptoProvider,
    WithIdentityProvider<FixtureIdentities, BaseConfig>,
>;
pub type TestGroup = Group<Config>;
pub const EXTRA: u16 = 0xf123;

pub fn provider() -> BoringSslCipherSuite {
    BoringSslCryptoProvider::default()
        .cipher_suite_provider(CIPHERSUITE)
        .unwrap()
}
pub fn vector(bytes: &[u8]) -> Vec<u8> {
    VLBytes::new(bytes.to_vec())
        .tls_serialize_detached()
        .unwrap()
}
pub fn sign(secret: &SignatureSecretKey, label: &[u8], bytes: &[u8]) -> Vec<u8> {
    let mut content = vector(&[b"MLS 1.0 ".as_slice(), label].concat());
    content.extend(vector(bytes));
    provider().sign(secret, &content).unwrap()
}
pub fn external(public: &SignaturePublicKey, credential: &Credential) -> Vec<u8> {
    [vector(public), credential.mls_encode_to_vec().unwrap()].concat()
}
pub fn external_identity(bytes: &[u8]) -> SigningIdentity {
    let mut input = bytes;
    let public = VLBytes::tls_deserialize(&mut input).unwrap();
    let credential = Credential::mls_decode(&mut input).unwrap();
    assert!(input.is_empty());
    SigningIdentity::new(credential, public.as_slice().to_vec().into())
}
pub fn non_basic_external(bytes: &[u8]) -> Vec<u8> {
    let mut input = bytes;
    let public = VLBytes::tls_deserialize(&mut input).unwrap();
    // Unknown credential formats are opaque to the receiving application.
    [
        vector(public.as_slice()),
        EXTRA.to_be_bytes().to_vec(),
        vec![0x71],
    ]
    .concat()
}
pub fn proposal(
    secret: &SignatureSecretKey,
    group: u64,
    epoch: u64,
    kind: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut framed = vector(&group.to_be_bytes());
    framed.extend(epoch.to_be_bytes());
    framed.push(2); // external sender
    framed.extend(0u32.to_be_bytes());
    framed.push(0); // authenticated_data
    framed.push(2); // proposal
    framed.extend(kind.to_be_bytes());
    framed.extend(payload);
    let mut tbs = vec![0, 1, 0, 1]; // MLS 1.0, public message
    tbs.extend(&framed);
    let signature = sign(secret, b"FramedContentTBS", &tbs);
    [vec![0, 1, 0, 1], framed, vector(&signature)].concat()
}
pub struct Authority {
    pub signer: SignatureSecretKey,
    pub public: SignaturePublicKey,
    pub group: u64,
}
impl Authority {
    pub fn new(group: u64) -> Self {
        let (signer, public) = provider().signature_key_generate().unwrap();
        Self {
            signer,
            public,
            group,
        }
    }
    pub fn package(&self) -> Vec<u8> {
        external(
            &self.public,
            &BasicCredential::new(vec![0, 1, 1, 0]).into_credential(),
        )
    }
    pub fn add(&self, epoch: u64, package: &[u8]) -> Vec<u8> {
        proposal(&self.signer, self.group, epoch, 1, package)
    }
    pub fn remove(&self, epoch: u64, leaf: u32) -> Vec<u8> {
        proposal(&self.signer, self.group, epoch, 3, &leaf.to_be_bytes())
    }
}
pub fn client(identity: Vec<u8>, duration: u64) -> Client<Config> {
    let (secret, public) = provider().signature_key_generate().unwrap();
    Client::builder()
        .crypto_provider(BoringSslCryptoProvider::default())
        .identity_provider(FixtureIdentities)
        .extension_type(ExtensionType::new(EXTRA))
        .key_package_lifetime(Duration::from_secs(duration))
        .signing_identity(
            SigningIdentity::new(BasicCredential::new(identity).into_credential(), public),
            secret,
            CIPHERSUITE,
        )
        .build()
}
pub fn leaves(extra: bool) -> ExtensionList {
    let mut extensions = ExtensionList::new();
    if extra {
        extensions.set(Extension::new(ExtensionType::new(EXTRA), vec![0x71]));
    }
    extensions
}
pub fn package(identity: Vec<u8>, start: u64, end: u64, extra_leaf: bool) -> Vec<u8> {
    client(identity, end - start)
        .generate_key_package_message(
            ExtensionList::new(),
            leaves(extra_leaf),
            Some(MlsTime::from(start)),
        )
        .unwrap()
        .to_bytes()
        .unwrap()[4..]
        .to_vec()
}
pub fn key_package(bytes: &[u8]) -> MlsMessage {
    MlsMessage::from_bytes(&[&[0, 1, 0, 5][..], bytes].concat()).unwrap()
}
pub fn gateway_lifetime(bytes: &[u8]) -> (u64, u64) {
    let mut input = &bytes[4..]; // version, cipher suite
    VLBytes::tls_deserialize(&mut input).unwrap(); // init key
    let leaf = mls_rs::group::LeafNode::mls_decode(&mut input).unwrap();
    let mls_rs::group::LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source else {
        panic!("expected key-package lifetime")
    };
    (
        lifetime.not_before.seconds_since_epoch(),
        lifetime.not_after.seconds_since_epoch(),
    )
}
pub struct RawCreator {
    pub group: TestGroup,
}
impl RawCreator {
    pub fn new(
        external: &[u8],
        group: u64,
        count: usize,
        extra_group: bool,
        extra_leaf: bool,
    ) -> Self {
        let client = client(11u64.to_be_bytes().to_vec(), u64::MAX);
        let mut extensions = ExtensionList::new();
        if count != 0 {
            extensions
                .set_from(ExternalSendersExt::new(vec![
                    external_identity(external);
                    count
                ]))
                .unwrap();
        }
        if extra_group {
            extensions
                .set_from(RequiredCapabilitiesExt::default())
                .unwrap();
        }
        let group = client
            .group_builder()
            .unwrap()
            .with_group_id(group.to_be_bytes().to_vec())
            .with_group_context_extensions(extensions)
            .with_leaf_node_extensions(leaves(extra_leaf))
            .with_now_time(MlsTime::from(0))
            .build()
            .unwrap();
        Self { group }
    }
    pub fn add(&mut self, packages: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
        let mut builder = self.group.commit_builder();
        for package in packages {
            builder = builder.add_member(key_package(package)).unwrap();
        }
        let output = builder.build().unwrap();
        self.group.apply_pending_commit().unwrap();
        (
            output.commit_message.to_bytes().unwrap(),
            output.welcome_messages[0].to_bytes().unwrap()[4..].to_vec(),
        )
    }
    pub fn queue(&mut self, envelope: &[u8]) {
        let payload = VLBytes::tls_deserialize_exact(&envelope[1..]).unwrap();
        self.group
            .process_incoming_message(MlsMessage::from_bytes(payload.as_slice()).unwrap())
            .unwrap();
    }
    pub fn extended_commit(&mut self) -> (Vec<u8>, Vec<u8>) {
        let output = self
            .group
            .commit_builder()
            .set_leaf_node_extensions(leaves(true))
            .build()
            .unwrap();
        let preview = {
            let mut preview = self.group.clone();
            preview.apply_pending_commit().unwrap()
        };
        let mls_rs::group::CommitEffect::NewEpoch(epoch) = preview.effect else {
            panic!("expected epoch")
        };
        assert_eq!(epoch.applied_proposals.len(), 1);
        assert!(epoch.applied_proposals.iter().all(|p| p.is_by_reference()));
        (
            output.commit_message.to_bytes().unwrap(),
            output.welcome_messages[0].to_bytes().unwrap()[4..].to_vec(),
        )
    }
}
