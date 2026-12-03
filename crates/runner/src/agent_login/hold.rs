//! The native login generations leased to steps in assignments on this runner.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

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
}

#[derive(Default)]
pub(super) struct LoginHolds {
    state: Mutex<LoginHoldState>,
    released: Notify,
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

    pub(super) async fn next_pass_requested(&self) {
        self.released.notified().await;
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
            self.released.notify_one();
        }
    }

    /// Release every lease from an ended assignment, or those from its last tree command group.
    pub(super) fn clear(&self, assignment_id: &str, command_epoch: Option<u64>) {
        let mut state = self.lock();
        let mut released = BTreeSet::new();
        state.entries.retain(|_, hold| {
            let keep = hold.assignment_id != assignment_id
                || command_epoch.is_some_and(|epoch| hold.command_epoch != epoch);
            if !keep {
                released.insert(hold.provider);
            }
            keep
        });
        for provider in released {
            self.released(&state, provider);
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
