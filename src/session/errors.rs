#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SessionError {
    Encoding,
    State,
    Policy,
    UnknownUser,
    DuplicateUser,
    ExternalSender,
    GroupId,
    Revocation,
    Transition,
    Identity,
    Backend(&'static str),
    Media(crate::Error),
}

/// Payload-free rejection location for the last proposals/welcome operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionFailureSite {
    ProposalsNoGroup,
    EnvelopeEmpty,
    EnvelopeFlag,
    EnvelopeVector,
    RevokeReferenceVector,
    RevokeUnknownReference,
    ProposalDecode,
    DecodedProposalType,
    DecodedProposalGroupId,
    DecodedProposalEpoch,
    DecodedProposalSender,
    DecodedProposalAuthenticatedData,
    DecodedProposalContentType,
    DecodedProposalKind,
    ProposalEnvelope,
    ProcessProposal,
    ProcessedProposalKind,
    ProposalSender,
    ProposalCredential,
    ProposalUnknownUser,
    ProposalType,
    RemoveTarget,
    CreateCommit,
    UnusedBackendProposal,
    CommitEncode,
    WelcomeEncode,
    WelcomeState,
    WelcomeExternalMissing,
    WelcomeDecode,
    JoinWelcome,
    WelcomeGroupId,
    WelcomeCipherSuite,
    ExternalExtensionDecode,
    ExternalExtensionMissing,
    ExternalSenderMismatch,
    MemberCredential,
    MemberUnknownUser,
    MemberDuplicate,
    WelcomeSelfMissing,
}

/// Only the pinned MLS enum discriminant; never its arguments or provider text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MlsBackendError {
    IdentityProviderError,
    CryptoProviderError,
    KeyPackageRepoError,
    GroupStorageError,
    PskStoreError,
    MlsRulesError,
    SerializationError,
    ExtensionError,
    CipherSuiteMismatch,
    InitialEpochNotOne,
    CommitMissingPath,
    InvalidEpoch,
    InvalidSignature,
    InvalidConfirmationTag,
    InvalidMembershipTag,
    InvalidTreeKemPrivateKey,
    WelcomeKeyPackageNotFound,
    LeafNotFound,
    CantProcessMessageFromSelf,
    CommitRequired,
    RatchetTreeNotFound,
    ExternalSenderCannotCommit,
    UnsupportedProtocolVersion,
    ProtocolVersionMismatch,
    UnsupportedCipherSuite,
    UnknownSigningIdentityForExternalSender,
    ExternalProposalsDisabled,
    InvalidExternalSigningIdentity,
    MissingExternalPubExtension,
    EpochNotFound,
    UnencryptedApplicationMessage,
    ExpectedCommitForNewMemberCommit,
    ExpectedAddProposalForNewMemberProposal,
    ExternalCommitMissingExternalInit,
    GroupUsedAfterReInit,
    PendingReInitNotFound,
    ReInitExtensionsMismatch,
    SignerNotFound,
    ExistingPendingCommit,
    PendingCommitNotFound,
    UnexpectedMessageType,
    MembershipTagForNonMember,
    MemberNotFound,
    GroupNotFound,
    UnexpectedPskId,
    InvalidSender,
    GroupIdMismatch,
    NonZeroRetentionRequired,
    TooManyPskIds,
    MissingRequiredPsk,
    OldGroupStateNotFound,
    InvalidLeafConsumption,
    KeyMissing,
    InvalidFutureGeneration,
    LeafNodeNoParent,
    InvalidTreeIndex,
    TimeOverflow,
    InvalidLeafNodeSource,
    InvalidLifetime,
    RequiredExtensionNotFound,
    RequiredProposalNotFound,
    RequiredCredentialNotFound,
    ExtensionNotInCapabilities,
    ExpectedNode,
    InvalidNodeIndex,
    UnexpectedEmptyNode,
    DuplicateLeafData,
    InUseCredentialTypeUnsupportedByNewLeaf,
    CredentialTypeOfNewLeafIsUnsupported,
    WrongPathLen,
    SameHpkeKey,
    InvalidInitKey,
    InitLeafKeyEquality,
    DifferentIdentityInUpdate,
    PubKeyMismatch,
    TreeHashMismatch,
    UpdateErrorNoSecretKey,
    LcaNotFoundInDirectPath,
    ParentHashMismatch,
    UnmergedLeavesMismatch,
    UnexpectedEmptyTree,
    UnexpectedTrailingBlanks,
    InvalidCommitSelfUpdate,
    InvalidTypeOrUsageInPreSharedKeyProposal,
    InvalidPskNonceLength,
    InvalidProtocolVersionInReInit,
    MoreThanOneProposalForLeaf,
    MoreThanOneGroupContextExtensionsProposal,
    InvalidProposalTypeForSender,
    ExternalCommitMustHaveExactlyOneExternalInit,
    ExternalCommitMustHaveNewLeaf,
    ExternalCommitRemovesOtherIdentity,
    ExternalCommitWithMoreThanOneRemove,
    DuplicatePskIds,
    InvalidProposalTypeInExternalCommit,
    CommitterSelfRemoval,
    OnlyMembersCanCommitProposalsByRef,
    OtherProposalWithReInit,
    UnsupportedGroupExtension,
    UnsupportedCustomProposal,
    ProposalNotFound,
    RemovingNonExistingMember,
    InvalidSuccessor,
    UpdatingNonExistingMember,
    FailedGeneratingPathSecret,
    InvalidGroupInfo,
    InvalidWelcomeMessage,
    ExporterDeleted,
    SelfRemoveAlreadyProposed,
    DefaultValueListed,
    NotASubgroup,
    TransactionInProgress,
}
impl MlsBackendError {
    pub(super) fn from_mls(error: &mls_rs::error::MlsError) -> Option<Self> {
        use mls_rs::error::MlsError;
        Some(match error {
            MlsError::IdentityProviderError(..) => Self::IdentityProviderError,
            MlsError::CryptoProviderError(..) => Self::CryptoProviderError,
            MlsError::KeyPackageRepoError(..) => Self::KeyPackageRepoError,
            MlsError::GroupStorageError(..) => Self::GroupStorageError,
            MlsError::PskStoreError(..) => Self::PskStoreError,
            MlsError::MlsRulesError(..) => Self::MlsRulesError,
            MlsError::SerializationError(..) => Self::SerializationError,
            MlsError::ExtensionError(..) => Self::ExtensionError,
            MlsError::CipherSuiteMismatch => Self::CipherSuiteMismatch,
            MlsError::InitialEpochNotOne => Self::InitialEpochNotOne,
            MlsError::CommitMissingPath => Self::CommitMissingPath,
            MlsError::InvalidEpoch => Self::InvalidEpoch,
            MlsError::InvalidSignature => Self::InvalidSignature,
            MlsError::InvalidConfirmationTag => Self::InvalidConfirmationTag,
            MlsError::InvalidMembershipTag => Self::InvalidMembershipTag,
            MlsError::InvalidTreeKemPrivateKey => Self::InvalidTreeKemPrivateKey,
            MlsError::WelcomeKeyPackageNotFound => Self::WelcomeKeyPackageNotFound,
            MlsError::LeafNotFound(..) => Self::LeafNotFound,
            MlsError::CantProcessMessageFromSelf => Self::CantProcessMessageFromSelf,
            MlsError::CommitRequired => Self::CommitRequired,
            MlsError::RatchetTreeNotFound => Self::RatchetTreeNotFound,
            MlsError::ExternalSenderCannotCommit => Self::ExternalSenderCannotCommit,
            MlsError::UnsupportedProtocolVersion(..) => Self::UnsupportedProtocolVersion,
            MlsError::ProtocolVersionMismatch => Self::ProtocolVersionMismatch,
            MlsError::UnsupportedCipherSuite(..) => Self::UnsupportedCipherSuite,
            MlsError::UnknownSigningIdentityForExternalSender => {
                Self::UnknownSigningIdentityForExternalSender
            }
            MlsError::ExternalProposalsDisabled => Self::ExternalProposalsDisabled,
            MlsError::InvalidExternalSigningIdentity => Self::InvalidExternalSigningIdentity,
            MlsError::MissingExternalPubExtension => Self::MissingExternalPubExtension,
            MlsError::EpochNotFound => Self::EpochNotFound,
            MlsError::UnencryptedApplicationMessage => Self::UnencryptedApplicationMessage,
            MlsError::ExpectedCommitForNewMemberCommit => Self::ExpectedCommitForNewMemberCommit,
            MlsError::ExpectedAddProposalForNewMemberProposal => {
                Self::ExpectedAddProposalForNewMemberProposal
            }
            MlsError::ExternalCommitMissingExternalInit => Self::ExternalCommitMissingExternalInit,
            MlsError::GroupUsedAfterReInit => Self::GroupUsedAfterReInit,
            MlsError::PendingReInitNotFound => Self::PendingReInitNotFound,
            MlsError::ReInitExtensionsMismatch => Self::ReInitExtensionsMismatch,
            MlsError::SignerNotFound => Self::SignerNotFound,
            MlsError::ExistingPendingCommit => Self::ExistingPendingCommit,
            MlsError::PendingCommitNotFound => Self::PendingCommitNotFound,
            MlsError::UnexpectedMessageType => Self::UnexpectedMessageType,
            MlsError::MembershipTagForNonMember => Self::MembershipTagForNonMember,
            MlsError::MemberNotFound => Self::MemberNotFound,
            MlsError::GroupNotFound => Self::GroupNotFound,
            MlsError::UnexpectedPskId => Self::UnexpectedPskId,
            MlsError::InvalidSender => Self::InvalidSender,
            MlsError::GroupIdMismatch => Self::GroupIdMismatch,
            MlsError::NonZeroRetentionRequired => Self::NonZeroRetentionRequired,
            MlsError::TooManyPskIds => Self::TooManyPskIds,
            MlsError::MissingRequiredPsk => Self::MissingRequiredPsk,
            MlsError::OldGroupStateNotFound => Self::OldGroupStateNotFound,
            MlsError::InvalidLeafConsumption => Self::InvalidLeafConsumption,
            MlsError::KeyMissing(..) => Self::KeyMissing,
            MlsError::InvalidFutureGeneration(..) => Self::InvalidFutureGeneration,
            MlsError::LeafNodeNoParent => Self::LeafNodeNoParent,
            MlsError::InvalidTreeIndex => Self::InvalidTreeIndex,
            MlsError::TimeOverflow => Self::TimeOverflow,
            MlsError::InvalidLeafNodeSource => Self::InvalidLeafNodeSource,
            MlsError::InvalidLifetime { .. } => Self::InvalidLifetime,
            MlsError::RequiredExtensionNotFound(..) => Self::RequiredExtensionNotFound,
            MlsError::RequiredProposalNotFound(..) => Self::RequiredProposalNotFound,
            MlsError::RequiredCredentialNotFound(..) => Self::RequiredCredentialNotFound,
            MlsError::ExtensionNotInCapabilities(..) => Self::ExtensionNotInCapabilities,
            MlsError::ExpectedNode => Self::ExpectedNode,
            MlsError::InvalidNodeIndex(..) => Self::InvalidNodeIndex,
            MlsError::UnexpectedEmptyNode => Self::UnexpectedEmptyNode,
            MlsError::DuplicateLeafData(..) => Self::DuplicateLeafData,
            MlsError::InUseCredentialTypeUnsupportedByNewLeaf => {
                Self::InUseCredentialTypeUnsupportedByNewLeaf
            }
            MlsError::CredentialTypeOfNewLeafIsUnsupported => {
                Self::CredentialTypeOfNewLeafIsUnsupported
            }
            MlsError::WrongPathLen => Self::WrongPathLen,
            MlsError::SameHpkeKey(..) => Self::SameHpkeKey,
            MlsError::InvalidInitKey => Self::InvalidInitKey,
            MlsError::InitLeafKeyEquality => Self::InitLeafKeyEquality,
            MlsError::DifferentIdentityInUpdate(..) => Self::DifferentIdentityInUpdate,
            MlsError::PubKeyMismatch => Self::PubKeyMismatch,
            MlsError::TreeHashMismatch => Self::TreeHashMismatch,
            MlsError::UpdateErrorNoSecretKey => Self::UpdateErrorNoSecretKey,
            MlsError::LcaNotFoundInDirectPath => Self::LcaNotFoundInDirectPath,
            MlsError::ParentHashMismatch => Self::ParentHashMismatch,
            MlsError::UnmergedLeavesMismatch => Self::UnmergedLeavesMismatch,
            MlsError::UnexpectedEmptyTree => Self::UnexpectedEmptyTree,
            MlsError::UnexpectedTrailingBlanks => Self::UnexpectedTrailingBlanks,
            MlsError::InvalidCommitSelfUpdate => Self::InvalidCommitSelfUpdate,
            MlsError::InvalidTypeOrUsageInPreSharedKeyProposal => {
                Self::InvalidTypeOrUsageInPreSharedKeyProposal
            }
            MlsError::InvalidPskNonceLength => Self::InvalidPskNonceLength,
            MlsError::InvalidProtocolVersionInReInit => Self::InvalidProtocolVersionInReInit,
            MlsError::MoreThanOneProposalForLeaf(..) => Self::MoreThanOneProposalForLeaf,
            MlsError::MoreThanOneGroupContextExtensionsProposal => {
                Self::MoreThanOneGroupContextExtensionsProposal
            }
            MlsError::InvalidProposalTypeForSender => Self::InvalidProposalTypeForSender,
            MlsError::ExternalCommitMustHaveExactlyOneExternalInit => {
                Self::ExternalCommitMustHaveExactlyOneExternalInit
            }
            MlsError::ExternalCommitMustHaveNewLeaf => Self::ExternalCommitMustHaveNewLeaf,
            MlsError::ExternalCommitRemovesOtherIdentity => {
                Self::ExternalCommitRemovesOtherIdentity
            }
            MlsError::ExternalCommitWithMoreThanOneRemove => {
                Self::ExternalCommitWithMoreThanOneRemove
            }
            MlsError::DuplicatePskIds => Self::DuplicatePskIds,
            MlsError::InvalidProposalTypeInExternalCommit(..) => {
                Self::InvalidProposalTypeInExternalCommit
            }
            MlsError::CommitterSelfRemoval => Self::CommitterSelfRemoval,
            MlsError::OnlyMembersCanCommitProposalsByRef => {
                Self::OnlyMembersCanCommitProposalsByRef
            }
            MlsError::OtherProposalWithReInit => Self::OtherProposalWithReInit,
            MlsError::UnsupportedGroupExtension(..) => Self::UnsupportedGroupExtension,
            MlsError::UnsupportedCustomProposal(..) => Self::UnsupportedCustomProposal,
            MlsError::ProposalNotFound => Self::ProposalNotFound,
            MlsError::RemovingNonExistingMember => Self::RemovingNonExistingMember,
            MlsError::InvalidSuccessor => Self::InvalidSuccessor,
            MlsError::UpdatingNonExistingMember => Self::UpdatingNonExistingMember,
            MlsError::FailedGeneratingPathSecret => Self::FailedGeneratingPathSecret,
            MlsError::InvalidGroupInfo => Self::InvalidGroupInfo,
            MlsError::InvalidWelcomeMessage => Self::InvalidWelcomeMessage,
            MlsError::ExporterDeleted => Self::ExporterDeleted,
            MlsError::SelfRemoveAlreadyProposed => Self::SelfRemoveAlreadyProposed,
            MlsError::DefaultValueListed => Self::DefaultValueListed,
            MlsError::NotASubgroup => Self::NotASubgroup,
            MlsError::TransactionInProgress => Self::TransactionInProgress,
            // MlsError is non-exhaustive. A future variant has no invented name.
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionFailureDetail {
    pub site: SessionFailureSite,
    pub backend: Option<MlsBackendError>,
}
pub(super) fn reject(
    detail: &mut Option<SessionFailureDetail>,
    site: SessionFailureSite,
    error: SessionError,
) -> SessionError {
    *detail = Some(SessionFailureDetail {
        site,
        backend: None,
    });
    error
}
pub(super) fn backend_reject(
    detail: &mut Option<SessionFailureDetail>,
    site: SessionFailureSite,
    step: &'static str,
    error: mls_rs::error::MlsError,
) -> SessionError {
    *detail = Some(SessionFailureDetail {
        site,
        backend: MlsBackendError::from_mls(&error),
    });
    SessionError::Backend(step)
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SessionError {}
impl From<crate::Error> for SessionError {
    fn from(value: crate::Error) -> Self {
        Self::Media(value)
    }
}
pub(super) type Result<T> = std::result::Result<T, SessionError>;
