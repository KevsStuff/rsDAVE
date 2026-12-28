use super::*;
use std::collections::BTreeSet;

impl Session {
    pub fn process_commit(&mut self, bytes: &[u8], known: &BTreeSet<u64>) -> Result<CommitOutcome> {
        let result = self.process_commit_inner(bytes, known);
        if matches!(result, Ok(CommitOutcome::IgnoredDuringReset)) {
            self.notify_failure("ProcessCommit", &SessionError::State);
        }
        #[cfg(feature = "log")]
        if let Err(error) = &result {
            dave_error!("Failed to process MLS commit: {error}");
        }
        self.report_failure("ProcessCommit", result)
    }
    fn process_commit_inner(
        &mut self,
        bytes: &[u8],
        known: &BTreeSet<u64>,
    ) -> Result<CommitOutcome> {
        #[cfg(feature = "log")]
        dave_info!("Processing MLS commit of {} bytes", bytes.len());
        #[cfg(feature = "log")]
        dave_trace!("Commit: {}", crate::log::Hex(bytes, &[]));
        let Some(group) = self.group.as_ref() else {
            #[cfg(feature = "log")]
            dave_error!("ProcessCommit called without state");
            return Ok(CommitOutcome::IgnoredDuringReset);
        };
        if !self.proposals_active {
            #[cfg(feature = "log")]
            if !self.established {
                dave_error!("ProcessCommit called without state");
            }
            return if self.established {
                Err(SessionError::State)
            } else {
                Ok(CommitOutcome::IgnoredDuringReset)
            };
        }
        // A locally generated commit is already bound to this group and epoch.
        // Matching the entire stored prefix preserves the accepted trailing-data rule.
        let own_commit = self
            .own_commits
            .iter()
            .position(|(old, _)| bytes.starts_with(old));
        if !self.established && own_commit.is_none() {
            return Err(SessionError::State);
        }
        let (sender, message) = if own_commit.is_some() {
            (group.current_member_index(), None)
        } else {
            let mut remaining = bytes;
            let message =
                MlsMessage::mls_decode(&mut remaining).map_err(|_| SessionError::Encoding)?;
            validate_decoded_proposal_types(&message, bytes)?;
            let sender = match message.description() {
                MlsMessageDescription::PublicProtocolMessage {
                    content_type: ContentType::Commit,
                    sender: Sender::Member(sender),
                    group_id,
                    epoch_id,
                    ..
                } if group_id == self.group_id && epoch_id == group.current_epoch() => sender,
                _ => return Err(SessionError::Policy),
            };
            if !message.proposals_by_value().is_empty() {
                return Err(SessionError::Policy);
            }
            (sender, Some(message))
        };
        let external = group
            .context()
            .extensions
            .get_as::<ExternalSendersExt>()
            .map_err(|_| SessionError::ExternalSender)?
            .filter(|senders| senders.allowed_senders.len() == 1)
            .and_then(|mut senders| senders.allowed_senders.pop())
            .ok_or(SessionError::ExternalSender)?;
        let mut staged = group.clone();
        let mut recognized = std::borrow::Cow::Borrowed(known);
        if self.recognize_self && !known.contains(&self.user_id) {
            recognized.to_mut().insert(self.user_id);
        }
        let description = if sender == group.current_member_index() {
            let index = own_commit.ok_or(SessionError::Backend("merge own commit"))?;
            staged
                .apply_detached_commit_ref(&self.own_commits[index].1)
                .map_err(|_| SessionError::Backend("merge own commit"))?
        } else {
            {
                let mut state = lock(&self.proposals);
                state.commit_known = Some(recognized.as_ref().clone());
                state.commit_rejection = None;
            }
            let received = staged.process_incoming_message(message.ok_or(SessionError::Policy)?);
            let rejection = {
                let mut state = lock(&self.proposals);
                state.commit_known = None;
                state.commit_rejection.take()
            };
            if let Some(error) = rejection {
                self.notify_native_failure("ValidateProposalMessage", &error);
                return Err(error);
            }
            let ReceivedMessage::Commit(description) =
                received.map_err(|_| SessionError::Backend("process commit"))?
            else {
                return Err(SessionError::Policy);
            };
            description
        };
        validate_commit(&description)?;
        let epoch = match &description.effect {
            CommitEffect::NewEpoch(epoch)
            | CommitEffect::Removed {
                new_epoch: epoch, ..
            } => epoch,
            _ => return Err(SessionError::Policy),
        };
        let mut committed: Vec<_> = epoch
            .applied_proposals
            .iter()
            .filter_map(|p| match &p.source {
                ProposalSource::ByReference(reference) => Some(reference),
                _ => None,
            })
            .collect();
        committed.sort_unstable();
        committed.dedup();
        let queued_proposals = {
            let state = lock(&self.proposals);
            if committed.len() != epoch.applied_proposals.len()
                || committed.len() != state.queue.len()
                || !state
                    .queue
                    .iter()
                    .all(|p| committed.binary_search(&&p.reference).is_ok())
            {
                return Err(SessionError::Policy);
            }
            state.queue.clone()
        };
        for entry in queued_proposals {
            if let Err(error) = rules::validate_proposal_at(
                &entry.proposal,
                Sender::External(0),
                &recognized,
                &mut None,
            ) {
                self.notify_native_failure("ValidateProposalMessage", &error);
                return Err(error);
            }
        }
        #[cfg(feature = "log")]
        if let Some(index) = own_commit
            && index + 1 < self.own_commits.len()
        {
            dave_info!(
                "Commit matches an earlier one of the {} outbound commits retained for this epoch",
                self.own_commits.len()
            );
        }
        if group
            .member_at_index(sender)
            .map(|m| m.signing_identity.credential)
            != staged
                .member_at_index(sender)
                .map(|m| m.signing_identity.credential)
        {
            return Err(SessionError::Policy);
        }
        let removed = matches!(description.effect, CommitEffect::Removed { .. });
        #[cfg(feature = "log")]
        dave_info!(
            "Successfully processed MLS commit, updating state; our leaf index is {}; current epoch is {}",
            staged.current_member_index(),
            staged.current_epoch()
        );
        let roster = if removed {
            BTreeMap::new()
        } else {
            validate_external(&staged, &external)?;
            validate_members(staged.roster().member_identities_iter(), None)?
        };
        self.group = Some(staged);
        self.join_leaf = None;
        self.own_commits.clear();
        *lock(&self.proposals) = Default::default();
        self.proposals_active = false;
        self.key_packages.clear();
        self.established = !removed;
        if removed {
            self.transition.reset();
            self.receivers.clear();
            self.last_roster.clear();
            if let Some(notify) = self.sender.revoke_and_replace() {
                notify();
            }
            return Ok(CommitOutcome::Removed);
        }
        let changes = roster_changes(&self.last_roster, &roster);
        self.last_roster.clone_from(&roster);
        Ok(CommitOutcome::Applied {
            epoch: self
                .group
                .as_ref()
                .ok_or(SessionError::State)?
                .current_epoch(),
            roster,
            changes,
        })
    }
}
