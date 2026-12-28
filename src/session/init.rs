use super::*;

impl Session {
    pub fn new(group_id: u64, user_id: u64) -> Result<Self> {
        Self::with_identity(group_id, user_id, SigningIdentity::try_generate()?)
    }

    /// Create a session using libdave's persisted platform signing identity.
    /// Storage errors are returned to the caller.
    #[cfg(any(
        target_os = "windows",
        target_os = "linux",
        all(target_os = "macos", feature = "apple-keychain")
    ))]
    pub fn with_persisted_identity(group_id: u64, user_id: u64, session_id: &str) -> Result<Self> {
        Self::with_identity(
            group_id,
            user_id,
            SigningIdentity::load_or_create_persisted(session_id)?,
        )
    }

    /// Reuse an explicit signing identity while generating fresh MLS/HPKE state.
    pub fn with_identity(group_id: u64, user_id: u64, identity: SigningIdentity) -> Result<Self> {
        #[cfg(feature = "log")]
        dave_info!("Creating a new MLS session");
        Self::create(Some(group_id), user_id, identity)
    }

    pub(super) fn create(
        group_id: Option<u64>,
        user_id: u64,
        identity: SigningIdentity,
    ) -> Result<Self> {
        let public_key = identity.try_public_key()?;
        let key_packages = InMemoryKeyPackageStorage::new();
        let proposals = SharedProposals::default();
        let client = Client::builder()
            .mls_rules(DaveMlsRules {
                inner: DefaultMlsRules::new(),
                proposals: proposals.clone(),
            })
            .identity_provider(DaveIdentityProvider)
            .crypto_provider(
                BoringSslCryptoProvider::with_signer(identity.0.clone())
                    .map_err(|_| SessionError::Identity)?,
            )
            .key_package_repo(key_packages.clone())
            .key_package_lifetime(Duration::from_secs(u64::MAX))
            .signing_identity(
                MlsIdentity::new(
                    BasicCredential::new(user_id.to_be_bytes().to_vec()).into_credential(),
                    public_key.clone().into(),
                ),
                identity.signer()?,
                CIPHERSUITE,
            )
            .build();
        let join_leaf = if group_id.is_some() {
            Some(
                client
                    .dave_generate_leaf(Some(MlsTime::from(0)))
                    .map_err(|_| SessionError::Backend("create leaf"))?,
            )
        } else {
            None
        };
        Ok(Self {
            client,
            join_leaf,
            key_packages,
            identity,
            public_key,
            group_id: group_id.map_or_else(Vec::new, |id| id.to_be_bytes().to_vec()),
            user_id,
            recognize_self: true,
            protocol_version: if group_id.is_some() {
                crate::PROTOCOL_VERSION
            } else {
                0
            },
            failure_callback: None,
            native_failure_callback: None,
            failure_detail: None,
            external: None,
            group: None,
            last_roster: BTreeMap::new(),
            established: false,
            proposals_active: false,
            own_commits: Vec::new(),
            proposals,
            sender: MediaSender::new(),
            receivers: BTreeMap::new(),
            transition: TransitionState::default(),
        })
    }

    pub fn set_external_sender(&mut self, bytes: &[u8]) -> Result<()> {
        let result = self.set_external_sender_inner(bytes);
        self.report_failure("SetExternalSender", result)
    }
    fn set_external_sender_inner(&mut self, bytes: &[u8]) -> Result<()> {
        if self.established {
            #[cfg(feature = "log")]
            dave_error!(
                "Failed to unmarshal external sender: {}",
                SessionError::State
            );
            return Err(SessionError::State);
        }
        #[cfg(feature = "log")]
        dave_info!("Unmarshalling MLS external sender");
        #[cfg(feature = "log")]
        dave_trace!("Sender: {}", crate::log::Hex(bytes, &[]));
        // RFC ExternalSender orders the key before its credential; SigningIdentity does not.
        let mut fields = bytes;
        let public = read_vector(&mut fields).ok_or_else(|| {
            #[cfg(feature = "log")]
            dave_error!(
                "Failed to unmarshal external sender: {}",
                SessionError::Encoding
            );
            SessionError::Encoding
        })?;
        if !matches!(
            fields.get(..2),
            Some([0, 1] | [0, 2] | [0xfe, 0] | [0xff, 0])
        ) {
            #[cfg(feature = "log")]
            dave_error!(
                "Failed to unmarshal external sender: {}",
                SessionError::Policy
            );
            return Err(SessionError::Policy);
        }
        let credential: Credential = decode(fields).inspect_err(|_error| {
            #[cfg(feature = "log")]
            dave_error!("Failed to unmarshal external sender: {_error}");
        })?;
        if self.group.is_some()
            && self.external.as_ref().is_some_and(|external| {
                external.credential == credential && external.signature_key.as_ref() == public
            })
        {
            #[cfg(feature = "log")]
            dave_info!("External sender unchanged, keeping pending MLS group");
            return Ok(());
        }
        if !credentials::valid(&credential) {
            #[cfg(feature = "log")]
            dave_error!(
                "Failed to unmarshal external sender: {}",
                SessionError::Policy
            );
            return Err(SessionError::Policy);
        }
        let external = MlsIdentity::new(credential, public.to_vec().into());
        let result = self.configure_external(external);
        #[cfg(feature = "log")]
        if let Err(error) = &result {
            dave_error!("Failed to create MLS group: {error}");
        }
        result
    }

    pub(super) fn configure_external(&mut self, external: MlsIdentity) -> Result<()> {
        if self.group_id.is_empty() {
            #[cfg(feature = "log")]
            dave_info!("Waiting for group ID to create a pending group");
            self.external = Some(external);
            return Ok(());
        }
        #[cfg(feature = "log")]
        dave_info!("Creating a pending MLS group");
        self.external = Some(external.clone());
        self.group = None;
        self.proposals_active = false;
        self.own_commits.clear();
        *lock(&self.proposals) = Default::default();
        let mut extensions = ExtensionList::new();
        extensions
            .set_from(ExternalSendersExt::new(vec![external]))
            .map_err(|_| SessionError::Encoding)?;
        let group = self
            .client
            .group_builder()
            .map_err(|_| SessionError::Backend("group builder"))?
            .with_group_id(self.group_id.clone())
            .with_group_context_extensions(extensions)
            .with_dave_leaf(self.join_leaf.as_ref().ok_or(SessionError::State)?.clone())
            .with_now_time(MlsTime::from(0))
            .build()
            .map_err(|_| SessionError::Backend("create group"))?;
        #[cfg(feature = "log")]
        dave_info!("Created a pending MLS group");
        self.group = Some(group);
        Ok(())
    }

    /// Generate a fresh one-use join package, invalidating its predecessor.
    pub fn key_package(&mut self) -> Result<Vec<u8>> {
        let result = self.key_package_inner();
        self.report_failure("GetMarshalledKeyPackage", result)
    }
    fn key_package_inner(&mut self) -> Result<Vec<u8>> {
        if self.established || self.group_id.is_empty() {
            return Err(SessionError::State);
        }
        let encoded = self
            .client
            .dave_generate_key_package_bytes(self.join_leaf.as_ref().ok_or(SessionError::State)?)
            .map_err(|_| {
                #[cfg(feature = "log")]
                dave_error!("Failed to initialize join key package");
                SessionError::Backend("key package")
            })?;
        #[cfg(feature = "log")]
        dave_info!("Generated key package");
        #[cfg(feature = "log")]
        dave_trace!("Key package: {}", crate::log::Hex(&encoded, &[]));
        Ok(encoded)
    }

    pub fn proposal_references(&self) -> Vec<Vec<u8>> {
        lock(&self.proposals)
            .queue
            .iter()
            .map(|entry| entry.reference.to_vec())
            .collect()
    }
}
