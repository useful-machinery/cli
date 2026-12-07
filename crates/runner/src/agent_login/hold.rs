//! The sign-in generations leased to steps in assignments on this runner.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use super::readiness::LastUse;
use crate::control_protocol::AgentLoginProvider;

#[derive(Debug)]
pub(super) struct LoginHold {
    pub(super) assignment_id: String,
    pub(super) command_epoch: u64,
    pub(super) provider: AgentLoginProvider,
    pub(super) agent_login_id: String,
    pub(super) generation: u64,
}

#[derive(Default)]
pub(super) struct LoginHoldState {
    sign_in_entries: BTreeMap<String, LoginHold>,
    deferred_sign_ins: BTreeSet<String>,
    sign_in_uses: BTreeMap<String, (u64, LastUse)>,
    closed: bool,
}

impl LoginHoldState {
    pub(super) fn holds_sign_in(&self, id: &str) -> bool {
        self.sign_in_entries
            .values()
            .any(|hold| hold.agent_login_id == id)
    }

    pub(super) fn take_sign_in(&mut self, lease_id: &str, hold: LoginHold) -> bool {
        let id = &hold.agent_login_id;
        if self.closed || (self.deferred_sign_ins.contains(id) && !self.holds_sign_in(id)) {
            return false;
        }
        self.sign_in_entries.insert(lease_id.to_owned(), hold);
        true
    }

    pub(super) fn sign_in_changed(&mut self, id: &str) {
        self.deferred_sign_ins.remove(id);
        self.sign_in_uses.remove(id);
    }

    pub(super) fn retain_sign_in_changes(&mut self, mut still_needed: impl FnMut(&str) -> bool) {
        self.deferred_sign_ins.retain(|id| still_needed(id));
    }

    pub(super) fn sign_in_use(&self, id: &str, generation: u64) -> Option<LastUse> {
        let (used_generation, last_use) = self.sign_in_uses.get(id)?;
        (*used_generation == generation).then_some(*last_use)
    }
}

#[derive(Default)]
pub(super) struct LoginHolds {
    state: Mutex<LoginHoldState>,
    pass_requested: Notify,
}

impl LoginHolds {
    pub(super) fn lock(&self) -> MutexGuard<'_, LoginHoldState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps the registry locked through a sign-in change.
    pub(super) fn change_sign_in(&self, id: &str) -> Option<MutexGuard<'_, LoginHoldState>> {
        let mut state = self.lock();
        if state.closed {
            return None;
        }
        if state.holds_sign_in(id) {
            state.deferred_sign_ins.insert(id.to_owned());
            return None;
        }
        Some(state)
    }

    /// Records the generation actually leased, which may still be the old
    /// generation while the runner waits to install a renewal.
    pub(super) fn release_sign_in(
        &self,
        assignment_id: &str,
        lease_id: &str,
        last_use: Option<LastUse>,
    ) -> bool {
        let mut state = self.lock();
        let Entry::Occupied(entry) = state.sign_in_entries.entry(lease_id.to_owned()) else {
            return false;
        };
        if entry.get().assignment_id != assignment_id {
            return true;
        }
        let hold = entry.remove();
        if let Some(last_use) = last_use {
            state
                .sign_in_uses
                .insert(hold.agent_login_id.clone(), (hold.generation, last_use));
        }
        if last_use.is_some()
            || (state.deferred_sign_ins.contains(&hold.agent_login_id)
                && !state.holds_sign_in(&hold.agent_login_id))
        {
            self.request_pass();
        }
        true
    }

    pub(super) async fn next_pass_requested(&self) {
        self.pass_requested.notified().await;
    }

    pub(super) fn request_pass(&self) {
        self.pass_requested.notify_one();
    }

    /// Release every lease from an ended assignment, or those from its last tree command group.
    pub(super) fn clear(&self, assignment_id: &str, command_epoch: Option<u64>) {
        let mut state = self.lock();
        let keep = |hold: &LoginHold| {
            hold.assignment_id != assignment_id
                || command_epoch.is_some_and(|epoch| hold.command_epoch != epoch)
        };
        let mut sign_ins = BTreeSet::new();
        state.sign_in_entries.retain(|_, hold| {
            let keep = keep(hold);
            if !keep {
                sign_ins.insert(hold.agent_login_id.clone());
            }
            keep
        });
        if sign_ins
            .iter()
            .any(|id| state.deferred_sign_ins.contains(id) && !state.holds_sign_in(id))
        {
            self.request_pass();
        }
    }

    pub(super) fn close(&self) {
        self.lock().closed = true;
    }
}
