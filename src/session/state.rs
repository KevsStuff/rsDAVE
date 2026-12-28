use super::*;

impl Session {
    pub fn epoch_authenticator(&self) -> Result<Vec<u8>> {
        if !self.established {
            #[cfg(feature = "log")]
            dave_error!("Cannot get epoch authenticator without an established MLS group");
            return Err(SessionError::State);
        }
        Ok(self
            .group
            .as_ref()
            .ok_or(SessionError::State)?
            .epoch_authenticator()
            .map_err(|_| SessionError::Backend("epoch authenticator"))?
            .to_vec())
    }

    /// Look up a verified member's signing key in the current roster.
    pub fn member_signing_key(&self, user: u64) -> Result<&[u8]> {
        if !self.established {
            return Err(SessionError::State);
        }
        self.last_roster
            .get(&user)
            .map(Vec::as_slice)
            .ok_or(SessionError::UnknownUser)
    }

    /// Current verified roster; provisional/reset groups have none.
    pub fn roster(&self) -> Result<BTreeMap<u64, Vec<u8>>> {
        if !self.established || self.group.is_none() {
            return Err(SessionError::State);
        }
        Ok(self.last_roster.clone())
    }
    pub fn signing_public_key(&self) -> &[u8] {
        &self.public_key
    }
    /// Explicit secret export for protected application storage. Never log it.
    pub fn signing_identity_jwk(&self) -> String {
        self.identity.to_jwk()
    }
    /// libdave's 64-byte pairwise verification fingerprint. This synchronous
    /// scrypt operation uses about 16 MiB and should run off an async/UI thread.
    /// `version` is the fingerprint domain, not MLS protocol negotiation.
    pub fn pairwise_fingerprint(&self, version: u16, user: u64) -> Result<[u8; 64]> {
        let result = (|| {
            let remote = self.member_signing_key(user)?;
            crate::verification::pairwise_from_keys(
                version,
                remote,
                user,
                self.signing_public_key(),
                self.user_id,
            )
            .map_err(|_| SessionError::Backend("fingerprint"))
        })();
        #[cfg(feature = "log")]
        if let Err(error) = &result {
            dave_error!("Failed to generate pairwise fingerprint: {error}");
        }
        result
    }

    /// Export a media secret. The caller must protect and wipe the returned copy.
    pub fn media_secret(&self, user: u64) -> Result<[u8; 16]> {
        Ok(**self.media_secret_protected(user)?)
    }

    pub(super) fn media_secret_protected(&self, user: u64) -> Result<Box<Zeroizing<[u8; 16]>>> {
        if !self.established {
            return Err(SessionError::State);
        }
        let group = self.group.as_ref().ok_or(SessionError::State)?;
        let secret = group
            .export_secret(
                EXPORTER_LABEL.as_bytes(),
                &exporter_context(user),
                EXPORTER_LENGTH,
            )
            .map_err(|_| SessionError::Backend("media export"))?;
        let bytes = secret.as_bytes();
        if bytes.len() != 16 {
            return Err(SessionError::Backend("export length"));
        }
        let mut output = Box::new(Zeroizing::new([0; 16]));
        output.copy_from_slice(bytes);
        Ok(output)
    }
}
