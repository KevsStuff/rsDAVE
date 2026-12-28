use super::*;

impl Session {
    /// Create an uninitialized session, allowing external configuration before Init.
    pub fn uninitialized() -> Result<Self> {
        let identity = SigningIdentity::try_generate()?;
        #[cfg(feature = "log")]
        dave_info!("Creating a new MLS session");
        let session = Self::create(None, 0, identity)?;
        #[cfg(feature = "log")]
        dave_info!("Resetting MLS session");
        Ok(session)
    }

    /// Initialize fresh MLS/HPKE material, retaining the portable signing identity.
    /// Version bookkeeping follows native libdave; the current suite remains P-256.
    pub fn init(&mut self, version: u16, group_id: u64, user_id: u64) -> Result<()> {
        let identity = self.identity.share_for_session();
        self.init_with_identity(version, group_id, user_id, identity)
    }

    /// Initialize with a borrowed transient key, as in the libdave C++ and WASM APIs.
    pub fn init_with_transient_key(
        &mut self,
        version: u16,
        group_id: u64,
        user_id: u64,
        identity: &SigningIdentity,
    ) -> Result<()> {
        self.init_with_identity(version, group_id, user_id, identity.share_for_session())
    }

    /// Reinitialize the session with a supplied signing identity, retaining the last roster.
    pub fn init_with_identity(
        &mut self,
        version: u16,
        group_id: u64,
        user_id: u64,
        identity: SigningIdentity,
    ) -> Result<()> {
        #[cfg(feature = "log")]
        dave_info!("Resetting MLS session");
        #[cfg(feature = "log")]
        dave_info!(
            "Initializing MLS session with protocol version {} and group ID {}",
            version,
            group_id
        );
        let external = self.external.clone();
        let mut next = Self::create(Some(group_id), user_id, identity)?;
        next.recognize_self = self.recognize_self;
        next.protocol_version = version;
        next.failure_callback = self.failure_callback.clone();
        next.native_failure_callback = self.native_failure_callback.clone();
        if let Some(external) = external {
            let result = next.configure_external(external);
            #[cfg(feature = "log")]
            if let Err(error) = &result {
                dave_error!("Failed to create MLS group: {error}");
            }
            result?;
        }
        #[cfg(feature = "log")]
        if next.external.is_none() {
            dave_info!("Waiting for external sender to create a pending group");
        }
        // Clear shared media handles before replacing the Session.
        let notify = self.sender.close();
        self.receivers.clear();
        next.last_roster = std::mem::take(&mut self.last_roster);
        *self = next;
        if let Some(notify) = notify {
            notify();
        }
        Ok(())
    }

    pub fn set_protocol_version(&mut self, version: u16) {
        self.protocol_version = version;
    }

    /// Control implicit recognition of the numeric self ID. This defaults to true;
    /// native integrations with a noncanonical self-ID string can disable it.
    pub fn set_implicit_self_recognition(&mut self, enabled: bool) {
        self.recognize_self = enabled;
    }
    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// Payload-free detail from the last proposal/Welcome operation. Starting
    /// either operation clears the prior detail; success leaves it empty.
    pub fn last_failure_detail(&self) -> Option<SessionFailureDetail> {
        self.failure_detail
    }
    /// Receive typed operation failures independently of the optional log hook.
    /// As in libdave, commits ignored without state also notify `State`.
    pub fn set_failure_callback(&mut self, callback: Option<FailureCallback>) {
        self.failure_callback = callback;
    }
    /// Receive the same typed errors with corresponding native routine names.
    /// Authenticated proposal policy and Welcome policy failures identify
    /// `ValidateProposalMessage` and `VerifyWelcomeState`, respectively.
    /// Other failures, including Rust-only prechecks, use the public operation.
    /// On MSVC targets names include `discord::dave::mls::Session::`, as in native.
    /// This callback is independent of `set_failure_callback`; both survive Init/Reset.
    pub fn set_native_failure_callback(&mut self, callback: Option<FailureCallback>) {
        self.native_failure_callback = callback;
    }
    pub(super) fn notify_failure(&self, operation: &'static str, error: &SessionError) {
        if let Some(callback) = &self.failure_callback {
            callback(operation, error);
        }
        if self.native_failure_callback.is_some() {
            use SessionFailureSite::*;
            let source = match (operation, self.failure_detail.map(|detail| detail.site)) {
                (
                    "ProcessProposals",
                    Some(ProposalSender | ProposalCredential | ProposalUnknownUser | ProposalType),
                ) => "ValidateProposalMessage",
                (
                    "ProcessWelcome",
                    Some(
                        WelcomeGroupId
                        | ExternalExtensionMissing
                        | ExternalSenderMismatch
                        | MemberCredential
                        | MemberUnknownUser,
                    ),
                ) => "VerifyWelcomeState",
                _ => operation,
            };
            self.notify_native_failure(source, error);
        }
    }
    pub(super) fn notify_native_failure(&self, source: &'static str, error: &SessionError) {
        if let Some(callback) = &self.native_failure_callback {
            #[cfg(target_env = "msvc")]
            let source = match source {
                "SetExternalSender" => "discord::dave::mls::Session::SetExternalSender",
                "GetMarshalledKeyPackage" => "discord::dave::mls::Session::GetMarshalledKeyPackage",
                "ProcessProposals" => "discord::dave::mls::Session::ProcessProposals",
                "ProcessCommit" => "discord::dave::mls::Session::ProcessCommit",
                "ProcessWelcome" => "discord::dave::mls::Session::ProcessWelcome",
                "ValidateProposalMessage" => "discord::dave::mls::Session::ValidateProposalMessage",
                "VerifyWelcomeState" => "discord::dave::mls::Session::VerifyWelcomeState",
                _ => source,
            };
            callback(source, error);
        }
    }
    pub(super) fn report_failure<T>(&self, source: &'static str, result: Result<T>) -> Result<T> {
        if let Err(error) = &result {
            self.notify_failure(source, error);
        }
        result
    }
    pub fn key_ratchet(&self, user_id: u64) -> Result<crate::MediaKeyRatchet> {
        #[cfg(feature = "log")]
        if !self.established {
            dave_info!("Cannot get key ratchet without an established MLS group");
        }
        Ok(crate::MediaKeyRatchet::from_secret(
            &*self.media_secret_protected(user_id)?,
        ))
    }

    /// Convenience Reset + Init for this participant. Native Reset alone clears it.
    pub fn restart(&mut self) -> Result<()> {
        let group: [u8; 8] = self
            .group_id
            .as_slice()
            .try_into()
            .map_err(|_| SessionError::State)?;
        self.init(
            self.protocol_version,
            u64::from_be_bytes(group),
            self.user_id,
        )
    }

    /// Native Reset: discard MLS/media state and clear group/version until Init.
    /// The signing identity and external sender configuration remain available.
    pub fn reset(&mut self) -> Result<()> {
        #[cfg(feature = "log")]
        dave_info!("Resetting MLS session");
        let notify = self.sender.revoke_and_replace();
        self.receivers.clear();
        self.transition.reset();
        self.group = None;
        self.join_leaf = None;
        self.own_commits.clear();
        *lock(&self.proposals) = Default::default();
        self.proposals_active = false;
        self.established = false;
        self.key_packages.clear();
        self.group_id.clear();
        self.protocol_version = 0;
        if let Some(notify) = notify {
            notify();
        }
        Ok(())
    }
}
