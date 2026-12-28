use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use crate::ratchet::DomainIdentity;

#[derive(Clone, Copy)]
pub(super) struct Executed {
    pub id: u16,
    pub epoch: u64,
    pub domain: DomainIdentity,
}

#[derive(Default)]
pub(super) struct TransitionState {
    pub(super) prepared: BTreeMap<u16, (u64, Duration)>,
    pub(super) executed: Option<Executed>,
    pub(super) busy_preparations: BTreeSet<u16>,
    pub(super) deferred_execution: BTreeSet<u16>,
}

impl TransitionState {
    pub(super) fn active(&self, epoch: u64) -> Option<Executed> {
        self.executed.filter(|active| active.epoch == epoch)
    }

    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }
}
