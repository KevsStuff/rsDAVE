use super::*;
use std::collections::BTreeSet;

impl Session {
    /// DAVE APPEND/REVOKE envelopes contain MLS variable-length vectors.
    pub fn process_proposals(
        &mut self,
        envelope: &[u8],
        known: &BTreeSet<u64>,
    ) -> Result<Option<CommitBundle>> {
        self.failure_detail = None;
        let mut detail = None;
        let result = self
            .decode_proposals(envelope, &mut detail)
            .and_then(|batch| {
                let empty = match &batch {
                    ProposalBatch::Append(messages) => messages.is_empty(),
                    ProposalBatch::Revoke(references) => references.is_empty(),
                };
                if empty && lock(&self.proposals).queue.is_empty() {
                    self.proposals_active = true;
                    #[cfg(feature = "log")]
                    dave_info!("No queued MLS proposals to commit");
                    return Ok(None);
                }
                // DAVE only accepts public external proposals and builds detached
                // commits. These operations change the cache, not epoch secrets.
                // The send filter uses the ordered queue, so backend revocation
                // can wait until the candidate has been built successfully.
                let revoking = matches!(&batch, ProposalBatch::Revoke(refs) if !refs.is_empty());
                let (original_len, snapshot) = {
                    let state = lock(&self.proposals);
                    (state.queue.len(), revoking.then(|| state.queue.clone()))
                };
                let old_active = self.proposals_active;
                let mut recognized = std::borrow::Cow::Borrowed(known);
                if self.recognize_self && !known.contains(&self.user_id) {
                    recognized.to_mut().insert(self.user_id);
                }
                self.proposals_active = true;
                let result = self.apply_proposals(batch, &recognized, &mut detail);
                if result.is_err() || revoking {
                    let mut state = lock(&self.proposals);
                    if result.is_err() {
                        if let Some(queue) = snapshot {
                            state.queue = queue;
                        } else {
                            state.queue.truncate(original_len);
                        }
                        self.proposals_active = old_active;
                    }
                    // The no_std cache is a vector and can contain the same
                    // proposal twice after a duplicate append. Keep one copy.
                    if let Some(group) = &mut self.group {
                        let mut keep: BTreeSet<_> = state
                            .queue
                            .iter()
                            .map(|entry| entry.reference.as_slice())
                            .collect();
                        group.retain_external_proposals(|r| keep.remove(r.as_slice()));
                    }
                }
                result
            });
        self.failure_detail = detail;
        #[cfg(feature = "log")]
        if let Err(error @ (SessionError::Encoding | SessionError::Backend(_))) = &result {
            dave_error!("Failed to parse MLS proposals: {error}");
        }
        self.report_failure("ProcessProposals", result)
    }
    fn decode_proposals<'a>(
        &self,
        envelope: &'a [u8],
        detail: &mut Option<SessionFailureDetail>,
    ) -> Result<ProposalBatch<'a>> {
        if self.group.is_none() {
            #[cfg(feature = "log")]
            dave_error!(
                "Cannot process proposals without any pending or established MLS group state"
            );
            return Err(reject(
                detail,
                SessionFailureSite::ProposalsNoGroup,
                SessionError::State,
            ));
        }
        #[cfg(feature = "log")]
        dave_info!(
            "Processing MLS proposals message of {} bytes",
            envelope.len()
        );
        #[cfg(feature = "log")]
        dave_trace!("Proposals: {}", crate::log::Hex(envelope, &[]));
        let (&flag, mut input) = envelope.split_first().ok_or_else(|| {
            reject(
                detail,
                SessionFailureSite::EnvelopeEmpty,
                SessionError::Encoding,
            )
        })?;
        if flag > 1 {
            return Err(reject(
                detail,
                SessionFailureSite::EnvelopeFlag,
                SessionError::Encoding,
            ));
        }
        #[cfg(feature = "log")]
        dave_info!("Revoking: {}", flag);
        let mut payload = read_vector(&mut input).ok_or_else(|| {
            reject(
                detail,
                SessionFailureSite::EnvelopeVector,
                SessionError::Encoding,
            )
        })?;
        if flag == 1 {
            let mut references = Vec::new();
            while !payload.is_empty() {
                references.push(read_vector(&mut payload).ok_or_else(|| {
                    reject(
                        detail,
                        SessionFailureSite::RevokeReferenceVector,
                        SessionError::Encoding,
                    )
                })?);
            }
            Ok(ProposalBatch::Revoke(references))
        } else {
            // libdave decodes the entire TLS vector before processing its items.
            let mut messages = Vec::new();
            while !payload.is_empty() {
                let original = payload;
                let message = MlsMessage::mls_decode(&mut payload).map_err(|_| {
                    reject(
                        detail,
                        SessionFailureSite::ProposalDecode,
                        SessionError::Encoding,
                    )
                })?;
                rules::validate_decoded_proposal_types_at(&message, original, detail)?;
                messages.push(message);
            }
            Ok(ProposalBatch::Append(messages))
        }
    }

    fn apply_proposals(
        &mut self,
        batch: ProposalBatch<'_>,
        known: &BTreeSet<u64>,
        detail: &mut Option<SessionFailureDetail>,
    ) -> Result<Option<CommitBundle>> {
        match batch {
            ProposalBatch::Revoke(references) => {
                let mut state = lock(&self.proposals);
                let revoked: BTreeSet<_> = references.iter().copied().collect();
                let matches = state
                    .queue
                    .iter()
                    .filter(|entry| revoked.contains(entry.reference.as_slice()))
                    .count();
                if matches != references.len() {
                    dave_error!("Cannot revoke unrecognized or repeated proposal ref");
                    return Err(reject(
                        detail,
                        SessionFailureSite::RevokeUnknownReference,
                        SessionError::Revocation,
                    ));
                }
                state
                    .queue
                    .retain(|entry| !revoked.contains(entry.reference.as_slice()));
            }
            ProposalBatch::Append(messages) => {
                let group = self.group.as_mut().ok_or_else(|| {
                    reject(
                        detail,
                        SessionFailureSite::ProposalsNoGroup,
                        SessionError::State,
                    )
                })?;
                // A single append needs just one scan. Build an index once
                // for larger batches, keeping wire order in the queue.
                let mut seen = (messages.len() > 1).then(|| {
                    lock(&self.proposals)
                        .queue
                        .iter()
                        .map(|entry| entry.reference.clone())
                        .collect::<BTreeSet<_>>()
                });
                for message in messages {
                    match message.description() {
                        MlsMessageDescription::PublicProtocolMessage {
                            content_type: ContentType::Proposal,
                            sender: Sender::External(0),
                            ..
                        } => (),
                        _ => {
                            return Err(reject(
                                detail,
                                SessionFailureSite::ProposalEnvelope,
                                SessionError::Policy,
                            ));
                        }
                    }
                    let ReceivedMessage::Proposal(proposal) =
                        group.process_incoming_message(message).map_err(|error| {
                            backend_reject(
                                detail,
                                SessionFailureSite::ProcessProposal,
                                "process proposal",
                                error,
                            )
                        })?
                    else {
                        return Err(reject(
                            detail,
                            SessionFailureSite::ProcessedProposalKind,
                            SessionError::Policy,
                        ));
                    };
                    let duplicate = match &mut seen {
                        Some(refs) => !refs.insert(proposal.proposal_ref.clone()),
                        None => lock(&self.proposals)
                            .queue
                            .iter()
                            .any(|p| p.reference == proposal.proposal_ref),
                    };
                    if duplicate {
                        #[cfg(feature = "log")]
                        dave_error!("Duplicate MLS proposal ref");
                        return Err(reject(
                            detail,
                            SessionFailureSite::ProcessProposal,
                            SessionError::Policy,
                        ));
                    }
                    let entry = Arc::new(Queued {
                        reference: proposal.proposal_ref,
                        proposal: proposal.proposal,
                    });
                    lock(&self.proposals).queue.push(entry.clone());
                    if proposal.sender != ProposalSender::External(0) {
                        return Err(reject(
                            detail,
                            SessionFailureSite::ProposalSender,
                            SessionError::Policy,
                        ));
                    }
                    rules::validate_proposal_at(
                        &entry.proposal,
                        Sender::External(0),
                        known,
                        detail,
                    )?;
                    if let Proposal::Remove(remove) = &entry.proposal
                        && (remove.to_remove() == group.current_member_index()
                            || group.member_at_index(remove.to_remove()).is_none())
                    {
                        return Err(reject(
                            detail,
                            SessionFailureSite::RemoveTarget,
                            SessionError::Backend("validate proposal"),
                        ));
                    }
                }
            }
        }
        {
            let state = lock(&self.proposals);
            for entry in &state.queue {
                rules::validate_proposal_at(&entry.proposal, Sender::External(0), known, detail)?;
            }
            if state.queue.is_empty() {
                #[cfg(feature = "log")]
                dave_info!("No queued MLS proposals to commit");
                return Ok(None);
            }
        }
        // A failed build leaves the previous detached candidate intact.
        let (output, secrets) = self
            .group
            .as_mut()
            .ok_or_else(|| {
                reject(
                    detail,
                    SessionFailureSite::ProposalsNoGroup,
                    SessionError::State,
                )
            })?
            .commit_builder()
            .build_detached()
            .map_err(|error| {
                backend_reject(
                    detail,
                    SessionFailureSite::CreateCommit,
                    "create commit",
                    error,
                )
            })?;
        {
            let state = lock(&self.proposals);
            // Stock MLS also reports cached entries deliberately excluded by our filter.
            // Only entries in the authoritative backend list can fail this operation.
            let queued = std::cell::LazyCell::new(|| {
                state
                    .queue
                    .iter()
                    .map(|entry| &entry.reference)
                    .collect::<BTreeSet<_>>()
            });
            if output.unused_proposals.iter().any(|proposal| {
                matches!(&proposal.source, ProposalSource::ByReference(reference)
                    if queued.contains(reference))
            }) {
                return Err(reject(
                    detail,
                    SessionFailureSite::UnusedBackendProposal,
                    SessionError::Backend("validate proposal"),
                ));
            }
        }
        #[cfg(feature = "log")]
        dave_info!("Prepared commit/welcome/next state for MLS group from received proposals");
        if !output.commit_message.proposals_by_value().is_empty() {
            return Err(SessionError::Policy);
        }
        let commit = output.commit_message.to_bytes().map_err(|_| {
            reject(
                detail,
                SessionFailureSite::CommitEncode,
                SessionError::Encoding,
            )
        })?;
        let welcome = output
            .welcome_messages
            .first()
            .map(|message| {
                message.dave_encode_welcome().map_err(|_| {
                    reject(
                        detail,
                        SessionFailureSite::WelcomeEncode,
                        SessionError::Encoding,
                    )
                })
            })
            .transpose()?;
        if self.own_commits.len() == 16 {
            self.own_commits.remove(0);
        }
        self.own_commits.push((commit.clone(), secrets));
        #[cfg(feature = "log")]
        dave_trace!(
            "Output: {}",
            crate::log::Hex(&commit, welcome.as_deref().unwrap_or_default())
        );
        Ok(Some(CommitBundle { commit, welcome }))
    }
}
