use crate::DecryptorStats;

#[derive(Default)]
pub(super) struct Stats {
    values: [DecryptorStats; 2],
    #[cfg(feature = "log")]
    pub(super) last_time: Option<std::time::Instant>,
}

impl Stats {
    pub(super) fn get(&self, media: usize) -> DecryptorStats {
        self.values[media]
    }

    pub(super) fn get_mut(&mut self, media: usize) -> &mut DecryptorStats {
        &mut self.values[media]
    }

    #[cfg(feature = "log")]
    pub(super) fn log_if_due(&mut self, now: std::time::Instant) {
        if self
            .last_time
            .is_none_or(|last| now.duration_since(last) > crate::STATS_INTERVAL)
        {
            self.last_time = Some(now);
            dave_info!(
                "Decrypted audio: {}, video: {}. Failed audio: {}, video: {}",
                self.values[0].decrypt_success_count,
                self.values[1].decrypt_success_count,
                self.values[0].decrypt_failure_count,
                self.values[1].decrypt_failure_count
            );
        }
    }
}
