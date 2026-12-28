use super::{transition_state::Executed, *};
use crate::sender::SessionKey;

type LockedReceiver<'a> = (u64, std::sync::MutexGuard<'a, Receiver>);

fn lock_preparation_receivers(
    receivers: &BTreeMap<u64, SessionReceiver>,
    epoch: u64,
    prune_time: Instant,
) -> Result<(Vec<LockedReceiver<'_>>, usize)> {
    let mut locked = Vec::with_capacity(receivers.len());
    let mut current_members = 0;
    for (&user, receiver) in receivers {
        if receiver
            .retire_at
            .is_some_and(|deadline| prune_time > deadline)
        {
            continue;
        }
        let guard = receiver.handle.try_lock().map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => crate::Error::TransitionBusy,
            std::sync::TryLockError::Poisoned(_) => crate::Error::LockPoisoned,
        })?;
        if !guard.belongs_to_session(&receiver.ready) {
            receiver.ready.store(false, Ordering::Release);
            return Err(crate::Error::InvalidTransition.into());
        }
        if receiver.installed_epoch == Some(epoch) {
            if !receiver.ready.load(Ordering::Acquire) {
                return Err(crate::Error::InvalidTransition.into());
            }
            current_members += 1;
        }
        locked.push((user, guard));
    }
    Ok((locked, current_members))
}

fn check_preparation_deadlines(
    receivers: &[LockedReceiver<'_>],
    now: Instant,
    grace: Duration,
) -> Result<()> {
    for (_, receiver) in receivers {
        receiver.transition_deadline(now, grace)?;
    }
    Ok(())
}

fn repeat_preparation(
    state: &mut TransitionState,
    receivers: &mut [LockedReceiver<'_>],
    transition: u16,
    epoch: u64,
    grace: Duration,
    now: Instant,
    repeated_id: bool,
) -> Vec<crate::TransitionLog> {
    let mut logs = Vec::new();
    if !repeated_id {
        state.prepared.insert(transition, (epoch, grace));
        if cfg!(feature = "log") {
            logs.reserve(receivers.len());
        }
        for (_, receiver) in receivers {
            let log = receiver.repeat_session_install(now, grace);
            if cfg!(feature = "log") {
                logs.push(log);
            }
        }
    }
    logs
}

impl Session {
    /// Receive keys become ready during preparation; the sender remains on its
    /// current key until execute_media receives the matching transition ID.
    /// Pass `TRANSITION_GRACE` for libdave's default. A stale timestamp returns
    /// `InvalidTransition`. Lock contention returns `TransitionBusy`; retry with
    /// a fresh time.
    pub fn prepare_media(&mut self, transition: u16, now: Instant, grace: Duration) -> Result<()> {
        self.prepare_media_retry(transition, Some(now), grace)
    }

    /// Prepare using the current clock after acquiring receiver locks. On lock
    /// contention, retry `TransitionBusy` without reporting ready yet. If the
    /// matching execute arrived while busy, a successful retry executes it.
    pub fn prepare_media_now(&mut self, transition: u16, grace: Duration) -> Result<()> {
        self.prepare_media_retry(transition, None, grace)
    }

    fn prepare_media_retry(
        &mut self,
        transition: u16,
        now: Option<Instant>,
        grace: Duration,
    ) -> Result<()> {
        match self.prepare_media_inner(transition, now, grace) {
            Err(SessionError::Media(crate::Error::TransitionBusy)) => {
                self.transition.busy_preparations.insert(transition);
                Err(crate::Error::TransitionBusy.into())
            }
            Err(error) => Err(error),
            Ok(()) => {
                self.transition.busy_preparations.remove(&transition);
                if self.transition.deferred_execution.contains(&transition) {
                    self.execute_media(transition)?;
                }
                Ok(())
            }
        }
    }

    // A manually cleared replay window must never be recreated with the
    // same exporter. A new epoch (or fresh join) permits preparation again.
    fn check_receiver_readiness(&self, epoch: u64) -> Result<()> {
        for receiver in self
            .receivers
            .values()
            .filter(|r| r.installed_epoch == Some(epoch))
        {
            // A caller may have replaced the entire value through its public
            // mutex. A stale readiness flag alone cannot detect that change.
            match receiver.handle.try_lock() {
                Ok(guard) if !guard.belongs_to_session(&receiver.ready) => {
                    receiver.ready.store(false, Ordering::Release);
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(crate::Error::LockPoisoned.into());
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(crate::Error::TransitionBusy.into());
                }
                Ok(_) => {}
            }
            if !receiver.ready.load(Ordering::Acquire) {
                return Err(crate::Error::InvalidTransition.into());
            }
        }
        Ok(())
    }

    fn prepare_media_inner(
        &mut self,
        transition: u16,
        now: Option<Instant>,
        grace: Duration,
    ) -> Result<()> {
        if !self.established {
            return Err(SessionError::State);
        }
        let group = self.group.as_ref().ok_or(SessionError::State)?;
        let epoch = group.current_epoch();
        let prune_time = now.unwrap_or_else(Instant::now);
        prune_time
            .checked_add(grace)
            .ok_or(crate::Error::InvalidTransition)?;
        // Preparation locks every live receiver before installing any key.
        let (mut receivers, current_members) =
            lock_preparation_receivers(&self.receivers, epoch, prune_time)?;
        let now = now.unwrap_or_else(Instant::now);
        let deadline = now
            .checked_add(grace)
            .ok_or(crate::Error::InvalidTransition)?;
        check_preparation_deadlines(&receivers, now, grace)?;
        let is_live = |receiver: &SessionReceiver| {
            receiver
                .retire_at
                .is_none_or(|deadline| prune_time <= deadline)
        };
        let repeated_id = self
            .transition
            .prepared
            .get(&transition)
            .is_some_and(|(e, _)| *e == epoch);
        // Only the authenticated roster is marked installed for this epoch.
        // A live departed or passthrough-only receiver needs normal retirement.
        let same_roster =
            current_members == self.last_roster.len() && current_members == receivers.len();
        if repeated_id || same_roster {
            if self.transition.active(epoch).is_none() && !self.sender.session_key_is_pending()? {
                let secret = self.media_secret_protected(self.user_id)?;
                self.sender.try_prepare(&secret)?;
            }
            let prune = receivers.len() != self.receivers.len();
            let logs = repeat_preparation(
                &mut self.transition,
                &mut receivers,
                transition,
                epoch,
                grace,
                now,
                repeated_id,
            );
            drop(receivers);
            if prune {
                self.receivers.retain(|_, receiver| is_live(receiver));
            }
            for log in logs {
                log.emit(true);
            }
            return Ok(());
        }
        let secrets = self
            .last_roster
            .keys()
            .map(|&user| Ok((user, self.media_secret_protected(user)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let secret = secrets
            .get(&self.user_id)
            .ok_or(SessionError::UnknownUser)?;
        let mut logs = Vec::with_capacity(secrets.len().max(receivers.len()));
        let mut new_receivers = BTreeMap::new();
        for (user, secret) in &secrets {
            if !self.receivers.get(user).is_some_and(is_live) {
                let mut receiver = SessionReceiver::default();
                let handle = Arc::get_mut(&mut receiver.handle)
                    .expect("new receiver is unshared")
                    .get_mut()
                    .expect("new receiver is unpoisoned");
                logs.push(handle.install_secret_silent(secret, now, grace)?);
                receiver.ready.store(true, Ordering::Release);
                receiver.installed_epoch = Some(epoch);
                new_receivers.insert(*user, receiver);
            }
        }
        if self.transition.active(epoch).is_none() {
            self.sender.try_prepare(secret)?;
        }
        for (user, receiver) in &mut receivers {
            if let Some(secret) = secrets.get(user) {
                logs.push(receiver.install_secret_silent(secret, now, grace)?);
                self.receivers[user].ready.store(true, Ordering::Release);
            } else {
                logs.push(receiver.retire_session(now, grace)?);
            }
        }
        drop(receivers);
        self.receivers.retain(|_, receiver| is_live(receiver));
        for (user, receiver) in &mut self.receivers {
            receiver.installed_epoch = secrets.contains_key(user).then_some(epoch);
            receiver.retire_at = if receiver.installed_epoch.is_some() {
                None
            } else {
                Some(receiver.retire_at.map_or(deadline, |old| old.min(deadline)))
            };
        }
        self.receivers.extend(new_receivers);
        self.transition.prepared.insert(transition, (epoch, grace));
        for log in logs {
            log.emit(true);
        }
        Ok(())
    }
    /// Execute a prepared transition. If preparation or the final receiver
    /// check is busy, pause sending and return `TransitionBusy`. Retry
    /// preparation to complete the execution.
    pub fn execute_media(&mut self, transition: u16) -> Result<()> {
        let epoch = self
            .group
            .as_ref()
            .ok_or(SessionError::State)?
            .current_epoch();
        if self
            .transition
            .prepared
            .get(&transition)
            .is_none_or(|(e, _)| *e != epoch)
        {
            if let Some(&(_, grace)) = self.transition.prepared.get(&transition) {
                self.sender.pause_transition()?;
                self.transition.deferred_execution.insert(transition);
                return self.prepare_media_retry(transition, None, grace);
            }
            return if let Some(active) = self
                .transition
                .active(epoch)
                .filter(|active| active.id == transition)
            {
                if let Err(error) = self.check_receiver_readiness(epoch) {
                    // A duplicate execute performs no switch. Contention
                    // alone must not suspend the already active sender.
                    if !matches!(error, SessionError::Media(crate::Error::TransitionBusy)) {
                        self.sender.pause_transition()?;
                    }
                    return Err(error);
                }
                self.sender.check_session_key(active.domain)?;
                Ok(())
            } else if self.transition.busy_preparations.contains(&transition) {
                self.sender.pause_transition()?;
                self.transition.deferred_execution.insert(transition);
                Err(crate::Error::TransitionBusy.into())
            } else {
                Err(SessionError::Transition)
            };
        }
        if let Err(error) = self.check_receiver_readiness(epoch) {
            self.sender.pause_transition()?;
            if matches!(error, SessionError::Media(crate::Error::TransitionBusy)) {
                self.transition.deferred_execution.insert(transition);
            }
            return Err(error);
        }
        // The exporter is fixed for the authenticated epoch. Keep only its domain
        // identity and recheck the actual sender, which can be changed by a clone.
        let secret;
        let key = if let Some(active) = self.transition.active(epoch) {
            SessionKey::Active(active.domain)
        } else {
            secret = self.media_secret_protected(self.user_id)?;
            SessionKey::Install(&secret)
        };
        let (reinstalled, domain) = self.sender.execute_session(key)?;
        let _finalization = self.sender.finalization_guard();
        if reinstalled {
            dave_info!("Key ratchet re-installed for current key domain, keeping nonce sequence");
        }
        self.sender.finish_session(domain)?;
        self.transition.executed = Some(Executed {
            id: transition,
            epoch,
            domain,
        });
        self.transition.prepared.remove(&transition);
        for id in &self.transition.deferred_execution {
            self.transition.prepared.remove(id);
        }
        // A successful execution supersedes preparations that never became ready.
        self.transition.busy_preparations.clear();
        self.transition.deferred_execution.clear();
        Ok(())
    }
    /// Trusted, explicit protocol-disabled sending; enabled MLS keys are retained.
    pub fn set_sender_passthrough(&self, enabled: bool) -> Result<()> {
        Ok(self.sender.set_passthrough(enabled)?)
    }
    /// Opt one user into protocol-disabled reception. Encrypted-looking frames
    /// still require authentication. This trusted control can precede MLS setup.
    /// Pass `TRANSITION_GRACE` for libdave's default.
    pub fn transition_receiver_passthrough(
        &mut self,
        user: u64,
        enabled: bool,
        now: Instant,
        grace: Duration,
    ) -> Result<()> {
        crate::log::defer(|| {
            now.checked_add(grace)
                .ok_or(SessionError::Media(crate::Error::InvalidTransition))?;
            Ok(self
                .receivers
                .entry(user)
                .or_default()
                .handle
                .lock()
                .map_err(|_| crate::Error::LockPoisoned)?
                .transition_passthrough(enabled, now, grace)?)
        })
    }
    /// Share this session's nonce allocator without locking the Session for media.
    /// Dropping or reinitializing the session closes existing sender handles.
    pub fn media_sender(&self) -> MediaSender {
        self.sender.clone()
    }

    /// Share one user's keys, retirement deadlines and replay state across threads.
    /// Release the guard before calling Session control or decrypt methods.
    /// Use [`Receiver::with_locked`] when log callbacks may access this receiver;
    /// callbacks invoked while holding a manually acquired guard can deadlock.
    /// Reset, reinitialization, and teardown revoke existing receive handles.
    pub fn receiver(&self, user: u64) -> Option<Arc<Mutex<Receiver>>> {
        self.receivers
            .get(&user)
            .map(|receiver| receiver.handle.clone())
    }
}
