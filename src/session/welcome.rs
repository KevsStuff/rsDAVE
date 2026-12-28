use super::*;
use std::collections::BTreeSet;

impl Session {
    pub fn process_welcome(
        &mut self,
        bytes: &[u8],
        known: &BTreeSet<u64>,
    ) -> Result<BTreeMap<u64, Vec<u8>>> {
        self.process_welcome_with_changes(bytes, known)
            .map(|outcome| outcome.roster)
    }

    /// Apply a Welcome and return both the full roster and libdave-style changes.
    /// Changes compare against the last verified roster, including across Reset/Init.
    pub fn process_welcome_with_changes(
        &mut self,
        bytes: &[u8],
        known: &BTreeSet<u64>,
    ) -> Result<WelcomeOutcome> {
        self.failure_detail = None;
        let mut detail = None;
        let result = self
            .process_welcome_inner(bytes, known, &mut detail)
            .map(|roster| {
                let changes = roster_changes(&self.last_roster, &roster);
                self.last_roster.clone_from(&roster);
                WelcomeOutcome { roster, changes }
            });
        self.failure_detail = detail;
        #[cfg(feature = "log")]
        if let Err(error) = &result
            && !matches!(
                error,
                SessionError::GroupId | SessionError::ExternalSender | SessionError::UnknownUser
            )
        {
            dave_error!("Failed to create group state from MLS welcome: {error}");
        }
        self.report_failure("ProcessWelcome", result)
    }
    fn process_welcome_inner(
        &mut self,
        bytes: &[u8],
        known: &BTreeSet<u64>,
        detail: &mut Option<SessionFailureDetail>,
    ) -> Result<BTreeMap<u64, Vec<u8>>> {
        if self.established || self.group_id.is_empty() {
            return Err(reject(
                detail,
                SessionFailureSite::WelcomeState,
                SessionError::State,
            ));
        }
        let external = self.external.as_ref().ok_or_else(|| {
            reject(
                detail,
                SessionFailureSite::WelcomeExternalMissing,
                SessionError::State,
            )
        })?;
        #[cfg(feature = "log")]
        dave_info!("Processing MLS welcome of {} bytes", bytes.len());
        #[cfg(feature = "log")]
        dave_trace!("Welcome: {}", crate::log::Hex(bytes, &[]));
        let mut input = bytes;
        let message = MlsMessage::dave_decode_welcome(&mut input).map_err(|_| {
            reject(
                detail,
                SessionFailureSite::WelcomeDecode,
                SessionError::Encoding,
            )
        })?;
        let (group, _) = self
            .client
            .join_group(None, &message, None)
            .map_err(|error| {
                let cause = if matches!(error, mls_rs::error::MlsError::DuplicateLeafData(_)) {
                    SessionError::DuplicateUser
                } else {
                    SessionError::Backend("decrypt welcome")
                };
                *detail = Some(SessionFailureDetail {
                    site: SessionFailureSite::JoinWelcome,
                    backend: MlsBackendError::from_mls(&error),
                });
                cause
            })?;
        if group.group_id() != self.group_id {
            #[cfg(feature = "log")]
            {
                dave_error!("Unexpected group ID in MLS welcome");
                dave_error!("Group received in MLS welcome is not valid");
            }
            return Err(reject(
                detail,
                SessionFailureSite::WelcomeGroupId,
                SessionError::GroupId,
            ));
        }
        if group.cipher_suite() != CIPHERSUITE {
            return Err(reject(
                detail,
                SessionFailureSite::WelcomeCipherSuite,
                SessionError::Policy,
            ));
        }
        #[cfg(feature = "log")]
        match group.context().extensions.get_as::<ExternalSendersExt>() {
            Ok(None) => dave_error!("MLS welcome missing external senders extension"),
            Ok(Some(senders)) if senders.allowed_senders.len() != 1 => {
                dave_error!(
                    "MLS welcome lists unexpected number of external senders: {}",
                    senders.allowed_senders.len()
                );
            }
            Ok(Some(senders)) if senders.allowed_senders.first() != Some(external) => {
                dave_error!("MLS welcome lists unexpected external sender");
            }
            _ => (),
        }
        let validation = rules::validate_external_at(&group, external, detail);
        #[cfg(feature = "log")]
        if validation.is_err() {
            dave_error!("Group received in MLS welcome is not valid");
        }
        validation?;
        let mut recognized = std::borrow::Cow::Borrowed(known);
        if self.recognize_self && !known.contains(&self.user_id) {
            recognized.to_mut().insert(self.user_id);
        }
        let roster = rules::validate_members_at(
            group.roster().member_identities_iter(),
            Some(&recognized),
            detail,
        );
        #[cfg(feature = "log")]
        if matches!(
            roster,
            Err(SessionError::UnknownUser | SessionError::Policy)
        ) {
            dave_error!("Group received in MLS welcome is not valid");
        }
        #[cfg(feature = "log")]
        if roster.is_ok() || matches!(roster, Err(SessionError::DuplicateUser)) {
            dave_info!(
                "Successfully welcomed to MLS Group, our leaf index is {}; current epoch is {}",
                group.current_member_index(),
                group.current_epoch()
            );
        }
        let roster = roster?;
        if !roster.contains_key(&self.user_id) {
            return Err(reject(
                detail,
                SessionFailureSite::WelcomeSelfMissing,
                SessionError::UnknownUser,
            ));
        }
        self.group = Some(group);
        self.established = true;
        self.join_leaf = None;
        self.key_packages.clear();
        self.own_commits.clear();
        *lock(&self.proposals) = Default::default();
        self.proposals_active = false;
        Ok(roster)
    }
}
