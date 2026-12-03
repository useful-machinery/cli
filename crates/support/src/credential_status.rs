//! The credential status vocabulary: one runner state and one next action
//! every surface reports for a credential. Each side maps its own facts to it:
//! `useful-runner` a provider's readiness, the `useful` binary what Cloud's API
//! returns for an agent login's authorization and for a provider grant. The
//! vocabulary holds no provider and no state of either.

use serde::{Deserialize, Serialize};

/// The state of a credential on a runner.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerCredentialState {
    /// Cloud holds what the runner has not reported installing.
    Pending,
    /// In place and accepted at its last use, or an active OAuth grant.
    Ready,
    /// In place and not yet used at this generation.
    Unverified,
    /// Refused at its last use, or an OAuth grant that needs a new consent.
    Refused,
    /// In place and at its provider's usage limit.
    Exhausted,
    /// No delivery, for example because installation failed or no authorization is in force.
    NotDelivered,
}

impl RunnerCredentialState {
    /// Every runner credential state, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Pending,
        Self::Ready,
        Self::Unverified,
        Self::Refused,
        Self::Exhausted,
        Self::NotDelivered,
    ];

    /// The runner state's name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Unverified => "unverified",
            Self::Refused => "refused",
            Self::Exhausted => "exhausted",
            Self::NotDelivered => "not_delivered",
        }
    }

    /// The next action fixed by this runner state, if there is one.
    /// For `not_delivered` the next action depends on the reason delivery did not occur.
    pub const fn fixed_next_action(self) -> Option<NextAction> {
        match self {
            Self::Ready | Self::Unverified => Some(NextAction::None),
            Self::Refused => Some(NextAction::Reconnect),
            Self::Exhausted => Some(NextAction::WaitForReset),
            Self::Pending => Some(NextAction::WaitForRunner),
            Self::NotDelivered => None,
        }
    }
}

/// What to do about a credential's state on a runner.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    /// Nothing.
    None,
    /// Store a new sign-in, or consent again for a grant.
    Reconnect,
    /// Wait for the runner to install what Cloud holds and report it.
    WaitForRunner,
    /// Wait for the provider's usage limit to reset.
    WaitForReset,
    /// Ask the runner to set up its agent logins again.
    SyncRunner,
    /// Check that the deployment serves the provider for the runner's
    /// operating system.
    CheckTarget,
    /// The runner's credential mode leaves the coding agent's login to the service.
    ResolveServiceLogin,
    /// End the other login's authorization on the runner.
    ResolveRunnerConflict,
    /// Authorize a runner for an agent login that has none in force.
    AuthorizeRunner,
    /// Connect a provider the member has nothing unrevoked for.
    Connect,
}

impl NextAction {
    /// Every next action, in declaration order.
    pub const ALL: [Self; 10] = [
        Self::None,
        Self::Reconnect,
        Self::WaitForRunner,
        Self::WaitForReset,
        Self::SyncRunner,
        Self::CheckTarget,
        Self::ResolveServiceLogin,
        Self::ResolveRunnerConflict,
        Self::AuthorizeRunner,
        Self::Connect,
    ];

    /// The next action's name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Reconnect => "reconnect",
            Self::WaitForRunner => "wait_for_runner",
            Self::WaitForReset => "wait_for_reset",
            Self::SyncRunner => "sync_runner",
            Self::CheckTarget => "check_target",
            Self::ResolveRunnerConflict => "resolve_runner_conflict",
            Self::ResolveServiceLogin => "resolve_service_login",
            Self::AuthorizeRunner => "authorize_runner",
            Self::Connect => "connect",
        }
    }
}

/// A credential's runner state with its next action, serialized as
/// `{runnerState, nextAction}`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CredentialStatus {
    pub runner_state: RunnerCredentialState,
    pub next_action: NextAction,
}

impl CredentialStatus {
    /// The status as one line of text: the runner state and, unless it is
    /// `none`, the next action with the command or step it names.
    pub fn text(self, step: Option<&str>) -> String {
        let runner_state = self.runner_state.as_str();
        match (self.next_action, step) {
            (NextAction::None, _) => format!("runner state {runner_state}"),
            (next_action, None) => {
                format!(
                    "runner state {runner_state}, next action {}",
                    next_action.as_str()
                )
            }
            (next_action, Some(step)) => format!(
                "runner state {runner_state}, next action {}: {step}",
                next_action.as_str()
            ),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    reason = "credential status unit tests use Rust assertions"
)]
mod tests {
    use super::{NextAction, RunnerCredentialState};

    #[test]
    fn wire_names_are_the_serialized_names() {
        for runner_state in RunnerCredentialState::ALL {
            assert_eq!(
                crate::wire_name(runner_state).as_deref(),
                Some(runner_state.as_str())
            );
        }
        for next_action in NextAction::ALL {
            assert_eq!(
                crate::wire_name(next_action).as_deref(),
                Some(next_action.as_str())
            );
        }
    }
}
