use super::{
    Config, MlsIdentity, SessionError, SessionFailureDetail, SessionFailureSite, read_vector,
    reject, uid,
};
use mls_rs::{
    Group, MlsMessage, MlsMessageDescription, MlsRules,
    error::MlsError,
    extension::built_in::ExternalSendersExt,
    group::{
        CommitEffect, CommitMessageDescription, ContentType, GroupContext, Roster, Sender,
        proposal::Proposal,
    },
    mls_rules::{
        CommitDirection, CommitOptions, CommitSource, DefaultMlsRules, EncryptionOptions,
        ProposalBundle, ProposalRef, ProposalSource,
    },
};
use mls_rs_codec::MlsDecode;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

pub(super) struct Queued {
    pub reference: ProposalRef,
    pub proposal: Proposal,
}

#[derive(Clone, Default)]
pub(super) struct ProposalState {
    pub queue: Vec<Arc<Queued>>,
    pub commit_known: Option<BTreeSet<u64>>,
    pub commit_rejection: Option<SessionError>,
}

pub(super) type SharedProposals = Arc<Mutex<ProposalState>>;

pub(super) fn lock(p: &SharedProposals) -> MutexGuard<'_, ProposalState> {
    p.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
pub(super) struct DaveMlsRules {
    pub inner: DefaultMlsRules,
    pub proposals: SharedProposals,
}

impl MlsRules for DaveMlsRules {
    type Error = MlsError;

    fn filter_proposals(
        &self,
        direction: CommitDirection,
        source: CommitSource,
        roster: &Roster,
        context: &GroupContext,
        mut bundle: ProposalBundle,
    ) -> Result<ProposalBundle, Self::Error> {
        {
            let mut state = lock(&self.proposals);
            match direction {
                CommitDirection::Send => {
                    bundle.retain(|p| {
                        Ok::<_, MlsError>(!matches!(p.source, ProposalSource::ByReference(_)))
                    })?;
                    for entry in &state.queue {
                        bundle.add(
                            entry.proposal.clone(),
                            Sender::External(0),
                            ProposalSource::ByReference(entry.reference.clone()),
                        );
                    }
                }
                CommitDirection::Receive => {
                    let mut committed = BTreeSet::new();
                    for entry in bundle.iter_proposals() {
                        let ProposalSource::ByReference(reference) = entry.source else {
                            return Err(MlsError::ProposalNotFound);
                        };
                        if !committed.insert(reference) {
                            return Err(MlsError::ProposalNotFound);
                        }
                    }
                    if committed.len() != state.queue.len()
                        || !state.queue.iter().all(|p| committed.contains(&p.reference))
                    {
                        return Err(MlsError::ProposalNotFound);
                    }
                    if let Some(known) = &state.commit_known {
                        let failure = state.queue.iter().find_map(|entry| {
                            validate_proposal_at(
                                &entry.proposal,
                                Sender::External(0),
                                known,
                                &mut None,
                            )
                            .err()
                        });
                        if let Some(error) = failure {
                            state.commit_rejection = Some(error);
                            return Err(MlsError::ProposalNotFound);
                        }
                    }
                }
            }
        }
        self.inner
            .filter_proposals(direction, source, roster, context, bundle)
            .map_err(|never| match never {})
    }

    fn commit_options(
        &self,
        roster: &Roster,
        context: &GroupContext,
        proposals: &ProposalBundle,
    ) -> Result<CommitOptions, Self::Error> {
        self.inner
            .commit_options(roster, context, proposals)
            .map_err(|never| match never {})
    }

    fn encryption_options(
        &self,
        roster: &Roster,
        context: &GroupContext,
    ) -> Result<EncryptionOptions, Self::Error> {
        self.inner
            .encryption_options(roster, context)
            .map_err(|never| match never {})
    }
}

pub(super) fn validate_members<'a>(
    members: impl Iterator<Item = &'a MlsIdentity>,
    known: Option<&BTreeSet<u64>>,
) -> super::Result<BTreeMap<u64, Vec<u8>>> {
    validate_members_at(members, known, &mut None)
}
pub(super) fn validate_members_at<'a>(
    members: impl Iterator<Item = &'a MlsIdentity>,
    known: Option<&BTreeSet<u64>>,
    detail: &mut Option<SessionFailureDetail>,
) -> super::Result<BTreeMap<u64, Vec<u8>>> {
    let mut roster = BTreeMap::new();
    for member in members {
        let user = uid(&member.credential);
        #[cfg(feature = "log")]
        if known.is_some() && user.is_err() {
            dave_error!("Attempted to verify credential of unexpected type");
            dave_error!("MLS welcome lists unrecognized user ID");
        }
        let user =
            user.map_err(|error| reject(detail, SessionFailureSite::MemberCredential, error))?;
        if known.is_some_and(|known| !known.contains(&user)) {
            #[cfg(feature = "log")]
            {
                dave_error!("Attempted to verify credential for unrecognized user ID: {user}");
                dave_error!("MLS welcome lists unrecognized user ID");
            }
            return Err(reject(
                detail,
                SessionFailureSite::MemberUnknownUser,
                SessionError::UnknownUser,
            ));
        }
        if roster.insert(user, member.signature_key.to_vec()).is_some() {
            return Err(reject(
                detail,
                SessionFailureSite::MemberDuplicate,
                SessionError::DuplicateUser,
            ));
        }
    }
    Ok(roster)
}
pub(super) fn validate_external(
    group: &Group<Config>,
    external: &MlsIdentity,
) -> super::Result<()> {
    validate_external_at(group, external, &mut None)
}
pub(super) fn validate_external_at(
    group: &Group<Config>,
    external: &MlsIdentity,
    detail: &mut Option<SessionFailureDetail>,
) -> super::Result<()> {
    match group.context().extensions.get_as::<ExternalSendersExt>() {
        Ok(Some(senders))
            if senders.allowed_senders.as_slice() == std::slice::from_ref(external) =>
        {
            Ok(())
        }
        Ok(None) => Err(reject(
            detail,
            SessionFailureSite::ExternalExtensionMissing,
            SessionError::ExternalSender,
        )),
        Ok(Some(_)) => Err(reject(
            detail,
            SessionFailureSite::ExternalSenderMismatch,
            SessionError::ExternalSender,
        )),
        Err(_) => Err(reject(
            detail,
            SessionFailureSite::ExternalExtensionDecode,
            SessionError::ExternalSender,
        )),
    }
}
pub(super) fn validate_proposal_at(
    proposal: &Proposal,
    sender: Sender,
    known: &BTreeSet<u64>,
    detail: &mut Option<SessionFailureDetail>,
) -> super::Result<()> {
    if sender != Sender::External(0) {
        return Err(reject(
            detail,
            SessionFailureSite::ProposalSender,
            SessionError::Policy,
        ));
    }
    match proposal {
        Proposal::Add(add) => {
            let credential = &add.signing_identity().credential;
            let user = uid(credential)
                .inspect_err(|_| {
                    #[cfg(feature = "log")]
                    {
                        dave_error!("Attempted to verify credential of unexpected type");
                        dave_error!("MLS add proposal must be for recognized user");
                    }
                })
                .map_err(|error| reject(detail, SessionFailureSite::ProposalCredential, error))?;
            if !known.contains(&user) {
                #[cfg(feature = "log")]
                {
                    dave_error!("Attempted to verify credential for unrecognized user ID: {user}");
                    dave_error!("MLS add proposal must be for recognized user");
                }
                return Err(reject(
                    detail,
                    SessionFailureSite::ProposalUnknownUser,
                    SessionError::UnknownUser,
                ));
            }
            Ok(())
        }
        Proposal::Remove(_) => Ok(()),
        _ => {
            #[cfg(feature = "log")]
            dave_error!("MLS proposal must be add or remove");
            Err(reject(
                detail,
                SessionFailureSite::ProposalType,
                SessionError::Policy,
            ))
        }
    }
}
pub(super) fn validate_commit(description: &CommitMessageDescription) -> super::Result<()> {
    let epoch = match &description.effect {
        CommitEffect::NewEpoch(epoch)
        | CommitEffect::Removed {
            new_epoch: epoch, ..
        } => epoch,
        _ => return Err(SessionError::Policy),
    };
    for proposal in &epoch.applied_proposals {
        if !proposal.is_by_reference() {
            return Err(SessionError::Policy);
        }
        if proposal.sender != Sender::External(0)
            || !matches!(proposal.proposal, Proposal::Add(_) | Proposal::Remove(_))
        {
            return Err(SessionError::Policy);
        }
    }
    Ok(())
}

pub(super) fn validate_decoded_proposal_types(
    message: &MlsMessage,
    bytes: &[u8],
) -> super::Result<()> {
    validate_decoded_proposal_types_at(message, bytes, &mut None)
}
pub(super) fn validate_decoded_proposal_types_at(
    message: &MlsMessage,
    bytes: &[u8],
    detail: &mut Option<SessionFailureDetail>,
) -> super::Result<()> {
    if message
        .proposals_by_value()
        .iter()
        .any(|p| !(1..=7).contains(&p.proposal_type().raw_value()))
    {
        return Err(reject(
            detail,
            SessionFailureSite::DecodedProposalType,
            SessionError::Encoding,
        ));
    }
    if let MlsMessageDescription::PublicProtocolMessage {
        content_type: ContentType::Proposal,
        ..
    } = message.description()
    {
        let mut input = &bytes[4..];
        read_vector(&mut input).ok_or_else(|| {
            reject(
                detail,
                SessionFailureSite::DecodedProposalGroupId,
                SessionError::Encoding,
            )
        })?;
        u64::mls_decode(&mut input).map_err(|_| {
            reject(
                detail,
                SessionFailureSite::DecodedProposalEpoch,
                SessionError::Encoding,
            )
        })?;
        Sender::mls_decode(&mut input).map_err(|_| {
            reject(
                detail,
                SessionFailureSite::DecodedProposalSender,
                SessionError::Encoding,
            )
        })?;
        read_vector(&mut input).ok_or_else(|| {
            reject(
                detail,
                SessionFailureSite::DecodedProposalAuthenticatedData,
                SessionError::Encoding,
            )
        })?;
        u8::mls_decode(&mut input).map_err(|_| {
            reject(
                detail,
                SessionFailureSite::DecodedProposalContentType,
                SessionError::Encoding,
            )
        })?;
        let kind = u16::mls_decode(&mut input).map_err(|_| {
            reject(
                detail,
                SessionFailureSite::DecodedProposalKind,
                SessionError::Encoding,
            )
        })?;
        if !(1..=7).contains(&kind) {
            return Err(reject(
                detail,
                SessionFailureSite::DecodedProposalType,
                SessionError::Encoding,
            ));
        }
    }
    Ok(())
}
