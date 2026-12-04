//! The native login generations leased to steps in assignments on this runner.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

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
    pub(super) entries: BTreeMap<String, LoginHold>,
    sign_in_entries: BTreeMap<String, LoginHold>,
    deferred_sign_ins: BTreeSet<String>,
    sign_in_uses: BTreeMap<String, (u64, LastUse)>,
    deferred: BTreeSet<AgentLoginProvider>,
    unrecorded: BTreeSet<AgentLoginProvider>,
    closed: bool,
}

impl LoginHoldState {
    fn held(&self, provider: AgentLoginProvider) -> bool {
        self.entries.values().any(|hold| hold.provider == provider)
    }

    pub(super) fn recorded(&mut self, provider: AgentLoginProvider, recorded: bool) {
        if recorded {
            self.unrecorded.remove(&provider);
        } else {
            self.unrecorded.insert(provider);
        }
    }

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
    recorded: Condvar,
}

impl LoginHolds {
    pub(super) fn lock(&self) -> MutexGuard<'_, LoginHoldState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn held(&self, provider: AgentLoginProvider) -> bool {
        self.lock().held(provider)
    }

    /// Keeps the registry locked through a change and its readiness write.
    /// If a step has the login, remember to retry on its final release.
    pub(super) fn change(
        &self,
        provider: AgentLoginProvider,
    ) -> Option<MutexGuard<'_, LoginHoldState>> {
        let mut state = self.lock();
        if state.closed {
            return None;
        }
        if state.held(provider) {
            state.deferred.insert(provider);
            return None;
        }
        Some(state)
    }

    /// No directory is moved or removed while a step holds this sign-in.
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

    /// A pass can settle the releases it found ready at its start. Releases
    /// during the pass still wake the schedule for another pass.
    pub(super) fn deferred_pass(&self) -> DeferredPass<'_> {
        let state = self.lock();
        let ready = state
            .deferred
            .iter()
            .copied()
            .filter(|&provider| !state.held(provider))
            .collect();
        DeferredPass { holds: self, ready }
    }

    /// Once the last step releases a deferred login, a later step waits
    /// until the pass has settled that login before reading its generation.
    pub(super) fn for_resolution(
        &self,
        requests: impl Fn(AgentLoginProvider) -> bool,
    ) -> Option<MutexGuard<'_, LoginHoldState>> {
        let state = self
            .recorded
            .wait_while(self.lock(), |state| {
                !state.closed
                    && state
                        .deferred
                        .iter()
                        .copied()
                        .any(|provider| requests(provider) && !state.held(provider))
            })
            .unwrap_or_else(PoisonError::into_inner);
        (!state.closed && !state.unrecorded.iter().copied().any(requests)).then_some(state)
    }

    pub(super) fn released(&self, state: &LoginHoldState, provider: AgentLoginProvider) {
        if state.deferred.contains(&provider) && !state.held(provider) {
            self.request_pass();
        }
    }

    /// Release every lease from an ended assignment, or those from its last tree command group.
    pub(super) fn clear(&self, assignment_id: &str, command_epoch: Option<u64>) {
        let mut state = self.lock();
        let mut released = BTreeSet::new();
        let keep = |hold: &LoginHold| {
            hold.assignment_id != assignment_id
                || command_epoch.is_some_and(|epoch| hold.command_epoch != epoch)
        };
        state.entries.retain(|_, hold| {
            let keep = keep(hold);
            if !keep {
                released.insert(hold.provider);
            }
            keep
        });
        for provider in released {
            self.released(&state, provider);
        }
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
        self.recorded.notify_all();
    }
}

pub(super) struct DeferredPass<'a> {
    holds: &'a LoginHolds,
    ready: Vec<AgentLoginProvider>,
}

impl Drop for DeferredPass<'_> {
    fn drop(&mut self) {
        let mut state = self.holds.lock();
        for provider in &self.ready {
            state.deferred.remove(provider);
        }
        self.holds.recorded.notify_all();
    }
}
