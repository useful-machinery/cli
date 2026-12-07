//! Checks a runner's declared host credential by invoking its coding agent.

use std::io;
use std::time::Duration;

use useful_execution::{
    CLAUDE_CODE_CLOUD_SELECTORS, ClaudeCodeCloudProvider, CoordinatorClock, EnvironmentSnapshot,
    HarnessLoginCheck, HarnessLoginCheckCause, HarnessLoginOutcome, MINIMUM_CANCELLATION_GRACE,
    ValidatedClaudeCodeInstallation, check_claude_code_login,
};

use super::blocked::BlockedNames;
use crate::control_protocol::AgentLoginCheckCause;

/// How long a check waits for the program to end its turn.
pub(crate) const CHECK_BOUND: Duration = Duration::from_secs(60);

/// The longest a check takes: its bound, and the grace a program stopped at
/// the bound has to exit before it is forced.
pub(crate) const CHECK_ALLOWANCE: Duration = CHECK_BOUND.saturating_add(MINIMUM_CANCELLATION_GRACE);

/// What a check of a login found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoginCheckOutcome {
    /// The provider gave an answer about the login: its last use.
    Answered(HarnessLoginOutcome),
    /// The check gave no answer, which says nothing of the login.
    NoAnswer(AgentLoginCheckCause),
}

/// Checks the declared host credential with its provider.
pub(crate) trait LoginCheck: Send + Sync {
    /// Checks the declared provider using its credential on the runner's host.
    fn check_declaration(&self, provider: ClaudeCodeCloudProvider) -> LoginCheckOutcome;
}

/// Uses the validated Claude Code installation and the service environment.
pub(crate) struct ProgramLoginCheck<Clock> {
    claude_code: Option<ValidatedClaudeCodeInstallation>,
    process: EnvironmentSnapshot,
    clock: Clock,
}

impl<Clock: CoordinatorClock> ProgramLoginCheck<Clock> {
    pub(crate) fn new(claude_code: Option<ValidatedClaudeCodeInstallation>, clock: Clock) -> Self {
        Self {
            claude_code,
            process: EnvironmentSnapshot::new(std::env::vars_os()),
            clock,
        }
    }
}

fn declaration_environment(
    process: &EnvironmentSnapshot,
    provider: ClaudeCodeCloudProvider,
) -> EnvironmentSnapshot {
    let blocked = BlockedNames::fixed();
    EnvironmentSnapshot::new(
        process
            .variables()
            .iter()
            .filter(|(name, _)| {
                name.to_str().is_none_or(|name| {
                    provider.selectors().contains(&name)
                        || provider.configures(name)
                        || (!blocked.blocks(name)
                            && !CLAUDE_CODE_CLOUD_SELECTORS.contains(&name)
                            && !ClaudeCodeCloudProvider::ALL
                                .into_iter()
                                .any(|other| other.configures(name)))
                })
            })
            .map(|(name, value)| (name.clone(), value.clone())),
    )
}

fn check_runtime() -> io::Result<tokio::runtime::Runtime> {
    // The check's spawned work needs a runtime, and the setup's thread is
    // not one of the service's workers.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

impl<Clock: CoordinatorClock> LoginCheck for ProgramLoginCheck<Clock> {
    fn check_declaration(&self, provider: ClaudeCodeCloudProvider) -> LoginCheckOutcome {
        let Some(installation) = &self.claude_code else {
            return LoginCheckOutcome::NoAnswer(AgentLoginCheckCause::ProgramUnavailable);
        };
        let Ok(runtime) = check_runtime() else {
            return LoginCheckOutcome::NoAnswer(AgentLoginCheckCause::StartFailed);
        };
        outcome(runtime.block_on(check_claude_code_login(
            installation,
            declaration_environment(&self.process, provider),
            provider,
            CHECK_BOUND,
            self.clock.clone(),
        )))
    }
}

/// What the execution component's check found, as the runner records it.
fn outcome(found: HarnessLoginCheck) -> LoginCheckOutcome {
    match found {
        HarnessLoginCheck::Accepted => LoginCheckOutcome::Answered(HarnessLoginOutcome::Accepted),
        HarnessLoginCheck::Refused => LoginCheckOutcome::Answered(HarnessLoginOutcome::Refused),
        HarnessLoginCheck::Exhausted { resets_at } => {
            LoginCheckOutcome::Answered(HarnessLoginOutcome::Exhausted { resets_at })
        }
        HarnessLoginCheck::NoAnswer(cause) => LoginCheckOutcome::NoAnswer(match cause {
            HarnessLoginCheckCause::Preparation { .. }
            | HarnessLoginCheckCause::StartFailed { .. } => AgentLoginCheckCause::StartFailed,
            HarnessLoginCheckCause::TimedOut => AgentLoginCheckCause::TimedOut,
            HarnessLoginCheckCause::HarnessError { .. }
            | HarnessLoginCheckCause::HarnessFailed { .. } => AgentLoginCheckCause::HarnessError,
        }),
    }
}

#[cfg(test)]
mod tests;
