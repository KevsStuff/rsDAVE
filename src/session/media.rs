use super::*;

impl Session {
    pub fn encrypt_opus(&self, frame: &[u8]) -> Result<Vec<u8>> {
        Ok(self.sender.encrypt_opus(frame)?)
    }
    /// Reuse caller output with the session's active sender and shared nonce sequence.
    /// Grows as needed; replaces output on success and empties it on failure.
    pub fn encrypt_opus_into(&self, frame: &[u8], output: &mut Vec<u8>) -> Result<()> {
        Ok(self.sender.encrypt_opus_into(frame, output)?)
    }
    pub fn encrypt_video(&self, codec: crate::Codec, frame: &[u8]) -> Result<Vec<u8>> {
        Ok(self.sender.encrypt_video(codec, frame)?)
    }
    /// Reuse caller output with the same normalization and retries as `encrypt_video`.
    /// Grows as needed; replaces output on success and empties it on failure.
    pub fn encrypt_video_into(
        &self,
        codec: crate::Codec,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<()> {
        Ok(self.sender.encrypt_video_into(codec, frame, output)?)
    }
    pub fn decrypt_video(&mut self, user: u64, frame: &[u8], now: Instant) -> Result<Vec<u8>> {
        self.with_receiver(user, |receiver| receiver.decrypt_video(frame, now))
    }
    /// Decrypt using a timestamp taken after acquiring the receiver lock.
    pub fn decrypt_video_now(&mut self, user: u64, frame: &[u8]) -> Result<Vec<u8>> {
        self.with_receiver(user, |receiver| receiver.decrypt_video_now(frame))
    }
    fn with_receiver<T>(
        &self,
        user: u64,
        decrypt: impl FnOnce(&mut Receiver) -> std::result::Result<T, crate::Error>,
    ) -> Result<T> {
        let receiver = self.receivers.get(&user).ok_or(SessionError::UnknownUser)?;
        Ok(Receiver::with_locked(&receiver.handle, decrypt)??)
    }
    fn with_receiver_output(
        &self,
        user: u64,
        output: &mut Vec<u8>,
        decrypt: impl FnOnce(&mut Receiver, &mut Vec<u8>) -> std::result::Result<(), crate::Error>,
    ) -> Result<()> {
        self.with_receiver(user, |receiver| decrypt(receiver, output))
            .inspect_err(|_| output.clear())
    }

    /// Reuse caller output with the user's session-managed keys and replay state.
    /// Grows as needed; replaces output on success and empties it on any error.
    pub fn decrypt_video_into(
        &mut self,
        user: u64,
        frame: &[u8],
        now: Instant,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        self.with_receiver_output(user, output, |receiver, output| {
            receiver.decrypt_video_into(frame, now, output)
        })
    }
    /// Decrypt into a reusable buffer using the clock after acquiring the receiver.
    pub fn decrypt_video_into_now(
        &mut self,
        user: u64,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<()> {
        self.with_receiver_output(user, output, |receiver, output| {
            receiver.decrypt_video_into_now(frame, output)
        })
    }
    pub fn decrypt_opus(&mut self, user: u64, frame: &[u8], now: Instant) -> Result<Vec<u8>> {
        self.with_receiver(user, |receiver| receiver.decrypt_opus(frame, now))
    }
    /// Decrypt using a timestamp taken after acquiring the receiver lock.
    pub fn decrypt_opus_now(&mut self, user: u64, frame: &[u8]) -> Result<Vec<u8>> {
        self.with_receiver(user, |receiver| receiver.decrypt_opus_now(frame))
    }
    /// Reuse caller output with the user's session-managed keys and replay state.
    /// Grows as needed; replaces output on success and empties it on any error.
    pub fn decrypt_opus_into(
        &mut self,
        user: u64,
        frame: &[u8],
        now: Instant,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        self.with_receiver_output(user, output, |receiver, output| {
            receiver.decrypt_opus_into(frame, now, output)
        })
    }
    /// Decrypt into a reusable buffer using the clock after acquiring the receiver.
    pub fn decrypt_opus_into_now(
        &mut self,
        user: u64,
        frame: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<()> {
        self.with_receiver_output(user, output, |receiver, output| {
            receiver.decrypt_opus_into_now(frame, output)
        })
    }
}
