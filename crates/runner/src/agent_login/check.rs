//! The runner's check of a login it holds: the coding agent's own program,
//! run once through the execution component's login check with the
//! environment an admission would be offered for that login. The check
//! writes nothing; setup notes what it found as the login's last use and a
//! pass records it.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use useful_execution::{
    CLAUDE_CODE_CLOUD_SELECTORS, CODEX_LOGIN_VARIABLE, ClaudeCodeCloudProvider, CoordinatorClock,
    EnvironmentSnapshot, HarnessLoginCheck, HarnessLoginCheckCause, HarnessLoginOutcome,
    MINIMUM_CANCELLATION_GRACE, ValidatedClaudeCodeInstallation, ValidatedCodexInstallation,
    check_claude_code_login, check_codex_login,
};

use super::blocked::BlockedNames;
use super::codex;
use super::directory::LoginDirectory;
use super::readiness::Installation;
use crate::control_protocol::{AgentLoginCheckCause, AgentLoginProvider, CredentialMode};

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

/// Checks a login the runner holds with its provider.
pub(crate) trait LoginCheck: Send + Sync {
    /// Checks `login`, the provider's install the readiness document
    /// records, going by `mode`, the credential mode of the setup that asks, and blocks until the check ends.
    fn check(
        &self,
        provider: AgentLoginProvider,
        login: &Installation,
        mode: Option<CredentialMode>,
    ) -> LoginCheckOutcome;

    /// Checks the declared provider using its credential on the runner's host.
    fn check_declaration(&self, provider: ClaudeCodeCloudProvider) -> LoginCheckOutcome;
}

/// The serving runner's check: the `claude` and `codex` installations it
/// validated when it started, run with the process environment and the
/// login's variable as the offer sets it from the runner's directory. A
/// provider whose program it has none of answers `program_unavailable`.
pub(crate) struct ProgramLoginCheck<Clock> {
    claude_code: Option<ValidatedClaudeCodeInstallation>,
    codex: Option<ValidatedCodexInstallation>,
    process: EnvironmentSnapshot,
    directory: LoginDirectory,
    client_version: Arc<str>,
    clock: Clock,
}

impl<Clock: CoordinatorClock> ProgramLoginCheck<Clock> {
    /// The check of the runner whose protected state is at
    /// `runner_state_path`, from the process's own environment;
    /// `client_version` is the version the Codex adapter introduces itself
    /// with.
    pub(crate) fn new(
        claude_code: Option<ValidatedClaudeCodeInstallation>,
        codex: Option<ValidatedCodexInstallation>,
        runner_state_path: &Path,
        client_version: &str,
        clock: Clock,
    ) -> Self {
        Self {
            claude_code,
            codex,
            process: EnvironmentSnapshot::new(std::env::vars_os()),
            directory: LoginDirectory::beside(runner_state_path),
            client_version: Arc::from(client_version),
            clock,
        }
    }
}

/// A Codex check uses the runner's Codex home and under Cloud mode drops the
/// blocked names, just as an admission would.
fn checked_environment(
    process: &EnvironmentSnapshot,
    mode: Option<CredentialMode>,
    home: &Path,
) -> EnvironmentSnapshot {
    let login = (CODEX_LOGIN_VARIABLE.into(), home.as_os_str().to_owned());
    let process = match mode {
        Some(CredentialMode::Cloud) => BlockedNames::fixed().remove_from(process),
        None | Some(CredentialMode::Host) => process.clone(),
    };
    EnvironmentSnapshot::new(
        process
            .variables()
            .iter()
            .filter(|(name, _)| name.as_os_str() != OsStr::new(CODEX_LOGIN_VARIABLE))
            .map(|(name, value)| (name.clone(), value.clone()))
            .chain([login]),
    )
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
    // The offer reads the login from the runner's directory, where the pass
    // that recorded `_login` installed it.
    fn check(
        &self,
        provider: AgentLoginProvider,
        login: &Installation,
        mode: Option<CredentialMode>,
    ) -> LoginCheckOutcome {
        let Some(installation) = self
            .codex
            .as_ref()
            .filter(|_| provider == AgentLoginProvider::Codex)
        else {
            return LoginCheckOutcome::NoAnswer(AgentLoginCheckCause::ProgramUnavailable);
        };
        let Ok(runtime) = check_runtime() else {
            return LoginCheckOutcome::NoAnswer(AgentLoginCheckCause::StartFailed);
        };
        // Use the runner's Codex home so Codex keeps any login refresh it makes.
        let Some(home) = codex::held_home(&self.directory, login) else {
            return LoginCheckOutcome::NoAnswer(AgentLoginCheckCause::StartFailed);
        };
        let environment = checked_environment(&self.process, mode, &home);
        outcome(runtime.block_on(check_codex_login(
            installation,
            environment,
            CHECK_BOUND,
            self.clock.clone(),
            &self.client_version,
        )))
    }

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
