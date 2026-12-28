//! Authenticated DAVE MLS control plane backed by mls-rs and BoringSSL.
use crate::{
    EXPORTER_LABEL, EXPORTER_LENGTH, Receiver, Sender as MediaSender, SigningIdentity,
    exporter_context,
};
mod commits;
mod credentials;
mod init;
mod lifecycle;
mod media;
mod proposals;
mod rules;
mod state;
mod transition_state;
mod transitions;
mod welcome;
use crate::mls_boringssl::BoringSslCryptoProvider;
use mls_rs::{
    CipherSuite, Client, ExtensionList, Group, MlsMessage, MlsMessageDescription,
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider, WithMlsRules},
    extension::built_in::ExternalSendersExt,
    group::proposal::Proposal,
    group::{CommitEffect, CommitSecrets, ContentType, ProposalSender, ReceivedMessage, Sender},
    identity::{
        Credential, SigningIdentity as MlsIdentity,
        basic::{BasicCredential, BasicIdentityProvider, BasicIdentityProviderError},
    },
    mls_rules::{DefaultMlsRules, ProposalSource},
    storage_provider::in_memory::InMemoryKeyPackageStorage,
    time::MlsTime,
};
use mls_rs_codec::MlsDecode;
use mls_rs_core::identity::{CredentialType, IdentityProvider, MemberValidationContext};
use rules::{
    DaveMlsRules, Queued, SharedProposals, lock, validate_commit, validate_decoded_proposal_types,
    validate_external, validate_members,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transition_state::TransitionState;
use zeroize::Zeroizing;

pub const CIPHERSUITE: CipherSuite = CipherSuite::P256_AES128;
type Config = WithMlsRules<
    DaveMlsRules,
    WithCryptoProvider<
        BoringSslCryptoProvider,
        WithIdentityProvider<DaveIdentityProvider, BaseConfig>,
    >,
>;
pub type FailureCallback = std::sync::Arc<dyn Fn(&'static str, &SessionError) + Send + Sync>;

// Native MLS permits duplicate application IDs until ReplaceState validates the
// roster. Keep backend leaf identity distinct from the DAVE application ID.
#[derive(Clone)]
struct DaveIdentityProvider;
impl IdentityProvider for DaveIdentityProvider {
    type Error = BasicIdentityProviderError;
    fn validate_member(
        &self,
        id: &MlsIdentity,
        time: Option<MlsTime>,
        context: MemberValidationContext<'_>,
    ) -> std::result::Result<(), Self::Error> {
        BasicIdentityProvider.validate_member(id, time, context)
    }
    fn validate_external_sender(
        &self,
        id: &MlsIdentity,
        time: Option<MlsTime>,
        extensions: Option<&ExtensionList>,
    ) -> std::result::Result<(), Self::Error> {
        // The configured external credential was validated on import. Every
        // accepted Welcome/commit must match that complete configured sender.
        if matches!(*id.credential.credential_type(), 2 | 0xfe00 | 0xff00) {
            Ok(())
        } else {
            BasicIdentityProvider.validate_external_sender(id, time, extensions)
        }
    }
    fn identity(
        &self,
        id: &MlsIdentity,
        extensions: &ExtensionList,
    ) -> std::result::Result<Vec<u8>, Self::Error> {
        let mut identity = BasicIdentityProvider.identity(id, extensions)?;
        identity.extend_from_slice(&id.signature_key);
        Ok(identity)
    }
    fn valid_successor(
        &self,
        first: &MlsIdentity,
        second: &MlsIdentity,
        extensions: &ExtensionList,
    ) -> std::result::Result<bool, Self::Error> {
        BasicIdentityProvider.validate_external_sender(first, None, Some(extensions))?;
        BasicIdentityProvider.validate_external_sender(second, None, Some(extensions))?;
        Ok(true)
    }
    fn supported_types(&self) -> Vec<CredentialType> {
        BasicIdentityProvider.supported_types()
    }
}
mod errors;
pub use errors::{MlsBackendError, SessionError, SessionFailureDetail, SessionFailureSite};
use errors::{Result, backend_reject, reject};

#[cfg(test)]
#[path = "../../tests/unit/session.rs"]
mod tests;
enum ProposalBatch<'a> {
    Revoke(Vec<&'a [u8]>),
    Append(Vec<MlsMessage>),
}

#[derive(Debug)]
pub struct CommitBundle {
    pub commit: Vec<u8>,
    /// Raw MLS Welcome, matching libdave's ProcessWelcome input.
    pub welcome: Option<Vec<u8>>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    Applied {
        epoch: u64,
        /// Full current roster of user IDs and signing public keys.
        roster: BTreeMap<u64, Vec<u8>>,
        /// Added/changed keys; an empty value indicates a removed user.
        changes: BTreeMap<u64, Vec<u8>>,
    },
    Removed,
    IgnoredDuringReset,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WelcomeOutcome {
    /// Full current roster of user IDs and signing public keys.
    pub roster: BTreeMap<u64, Vec<u8>>,
    /// Added/changed keys; an empty value indicates a removed user.
    pub changes: BTreeMap<u64, Vec<u8>>,
}

struct SessionReceiver {
    handle: Arc<Mutex<Receiver>>,
    revoked: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    installed_epoch: Option<u64>,
    retire_at: Option<Instant>,
}

impl Default for SessionReceiver {
    fn default() -> Self {
        let revoked = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        Self {
            handle: Arc::new(Mutex::new(Receiver::session_managed(
                revoked.clone(),
                ready.clone(),
            ))),
            ready,
            installed_epoch: None,
            revoked,
            retire_at: None,
        }
    }
}

impl Drop for SessionReceiver {
    fn drop(&mut self) {
        // A media worker may hold this mutex, including on the dropping thread.
        self.revoked.store(true, Ordering::Release);
        let mut receiver = match self.handle.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        if receiver.belongs_to_session(&self.ready) {
            receiver.reset();
        }
    }
}

/// One participant's MLS and secure-frame state.
pub struct Session {
    client: Client<Config>,
    join_leaf: Option<mls_rs::DaveLeaf>,
    key_packages: InMemoryKeyPackageStorage,
    identity: SigningIdentity,
    public_key: Vec<u8>,
    group_id: Vec<u8>,
    user_id: u64,
    recognize_self: bool,
    protocol_version: u16,
    failure_callback: Option<FailureCallback>,
    native_failure_callback: Option<FailureCallback>,
    failure_detail: Option<SessionFailureDetail>,
    external: Option<MlsIdentity>,
    group: Option<Group<Config>>,
    last_roster: BTreeMap<u64, Vec<u8>>,
    established: bool,
    proposals_active: bool,
    own_commits: Vec<(Vec<u8>, CommitSecrets)>,
    proposals: SharedProposals,
    sender: MediaSender,
    receivers: BTreeMap<u64, SessionReceiver>,
    transition: TransitionState,
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.sender.close());
    }
}

fn uid(credential: &Credential) -> Result<u64> {
    let basic = credential.as_basic().ok_or(SessionError::Policy)?;
    // libdave's FromBigEndianBytes accepts short inputs and returns zero for
    // more than eight bytes. Outgoing credentials remain canonical BE64.
    Ok(if basic.identifier.len() > 8 {
        0
    } else {
        basic
            .identifier
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte))
    })
}
fn decode<T: MlsDecode>(bytes: &[u8]) -> Result<T> {
    let mut input = bytes;
    T::mls_decode(&mut input).map_err(|_| SessionError::Encoding)
}

fn read_vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, _) = tls_codec::vlen::read_length(input).ok()?;
    let (value, rest) = input.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

fn roster_changes(
    previous: &BTreeMap<u64, Vec<u8>>,
    current: &BTreeMap<u64, Vec<u8>>,
) -> BTreeMap<u64, Vec<u8>> {
    let mut changes: BTreeMap<_, _> = current
        .iter()
        .filter(|(user, key)| previous.get(user) != Some(key))
        .map(|(user, key)| (*user, key.clone()))
        .collect();
    for user in previous.keys().filter(|user| !current.contains_key(user)) {
        changes.insert(*user, Vec::new());
    }
    changes
}
