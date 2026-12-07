use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, anyhow};
use clap::Args;
use serde::Serialize;

use crate::exit_code::{ExitCode, OutcomeClass};
use useful_runner::{
    AgentLoginProvider, AgentLoginReadiness, ControlError, CredentialMode, CredentialSource,
    DeclarationReadiness, Operation, ProviderReadiness, RequestFailure, Response, SignInReadiness,
};
use useful_support::{CredentialStatus, NextAction, utc_now};

use super::super::{CommandFailure, CommandResult, JsonArgs, RunnerJson};

pub(super) const ABOUT: &str = "Ask Runner Serve to set up credentials now";

#[derive(Debug, Args)]
pub(super) struct Command {
    /// Read the control socket path from the closed runner operator
    /// configuration; the runner home under the useful home is the default, read
    /// without creating anything.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    #[command(flatten)]
    output: JsonArgs<RunnerJson>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncOutput<'a> {
    schema_version: u8,
    outcome: &'static str,
    credentials: ReadinessView<'a>,
    /// The credential mode the runner's setup went by; absent while it goes by none.
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_mode: Option<CredentialMode>,
}

/// The readiness the control socket returned, each provider with its
/// runner state and next action; the control socket carries only the facts.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReadinessView<'a> {
    updated_at: &'a str,
    providers: Vec<ProviderView<'a>>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    declarations: &'a [DeclarationReadiness],
    sign_ins: &'a [SignInReadiness],
}

#[derive(Serialize)]
struct ProviderView<'a> {
    #[serde(flatten)]
    readiness: &'a ProviderReadiness,
    #[serde(flatten)]
    status: CredentialStatus,
}

impl<'a> ReadinessView<'a> {
    fn of(readiness: &'a AgentLoginReadiness) -> Self {
        Self {
            updated_at: &readiness.updated_at,
            providers: readiness
                .providers
                .iter()
                .map(|entry| ProviderView {
                    readiness: entry,
                    status: entry.credential_status(),
                })
                .collect(),
            declarations: &readiness.declarations,
            sign_ins: &readiness.sign_ins,
        }
    }
}

impl Command {
    // The live runner runs the setup, checks included; this command contacts no
    // Cloud deployment itself.
    pub(super) fn execute(self) -> CommandResult {
        let socket_path = super::configured_control_socket_path(self.config.as_deref())?;
        let synced = match useful_runner::request(&socket_path, Operation::SyncAgentLogins) {
            Ok(Response::AgentLoginsSynced(synced)) => synced,
            Ok(Response::Error(error)) => return Err(control_failure(error)),
            Ok(Response::Status(_) | Response::Reloaded { .. } | Response::Drained) => {
                return Err(CommandFailure::for_outcome(
                    anyhow!("Runner Serve control protocol is invalid"),
                    OutcomeClass::Protocol,
                ));
            }
            Err(error) => {
                let outcome = match error {
                    RequestFailure::NotReachable => OutcomeClass::Unreachable,
                    RequestFailure::Protocol(_) => OutcomeClass::Protocol,
                };
                return Err(CommandFailure::for_outcome(
                    anyhow::Error::new(error),
                    outcome,
                ));
            }
        };
        let readiness = &synced.readiness;
        let mut stdout = io::stdout().lock();
        if self.output.json {
            serde_json::to_writer_pretty(
                &mut stdout,
                &SyncOutput {
                    schema_version: 1,
                    outcome: "synced",
                    credentials: ReadinessView::of(readiness),
                    credential_mode: synced.credential_mode,
                },
            )
            .context("write credential readiness")?;
            writeln!(stdout).context("write credential readiness")?;
        } else {
            write_readiness(&mut stdout, readiness)
                .and_then(|()| write_credential_mode(&mut stdout, synced.credential_mode))
                .context("write credential readiness")?;
        }
        let now = utc_now();
        Ok(
            if readiness
                .declarations
                .iter()
                .any(DeclarationReadiness::fails_readiness)
                || readiness
                    .sign_ins
                    .iter()
                    .any(|entry| entry.failure_code_at(now).is_some())
            {
                ExitCode::GeneralFailure
            } else {
                ExitCode::Success
            },
        )
    }
}

fn control_failure(error: ControlError) -> CommandFailure {
    match error {
        ControlError::RunnerBusy => CommandFailure::with_exit_code(
            anyhow!(
                "Runner Serve did not finish credential setup because a running step holds a login the setup would change (runner_busy); the change is applied when that step ends, so retry then"
            ),
            ExitCode::Unavailable,
        ),
        ControlError::NotYetConnected => CommandFailure::with_exit_code(
            anyhow!(
                "credential setup not started: Runner Serve has not connected to Cloud since it started\n\ncode: not_yet_connected\n\nRetry once `useful runner show` reports the connection as connected:\n  useful runner sync"
            ),
            ExitCode::Unavailable,
        ),
        // Only a serving process older than this release refuses the
        // well-formed request this command sends.
        ControlError::InvalidRequest => CommandFailure::new(anyhow!(
            "Runner Serve does not offer credential setup (invalid_request); restart the running `useful runner serve` on this release"
        )),
        error => CommandFailure::new(anyhow!(
            "Runner Serve could not set up credentials ({})",
            super::show::enum_json(error).unwrap_or_else(|_| "unknown".to_owned())
        )),
    }
}

/// Writes OAuth provider, host declaration and sign-in readiness.
pub(super) fn write_readiness(
    output: &mut impl Write,
    readiness: &AgentLoginReadiness,
) -> io::Result<()> {
    for entry in &readiness.providers {
        let provider = super::show::enum_json(entry.provider)?;
        let label = format!("{provider} credential:");
        let state = super::show::enum_json(entry.state)?;
        let as_of = as_of(entry);
        let generation = entry
            .generation
            .map(|generation| format!(" (generation {generation})"))
            .unwrap_or_default();
        let status = entry.credential_status();
        let step = grant_step(status, entry.provider);
        let source = match entry.source {
            Some(source) => format!(" · source: {}", source_words(source)),
            None => String::new(),
        };
        writeln!(
            output,
            "{label:23} {state}{as_of}{generation}, {}{source}",
            status.text(step.as_deref())
        )?;
    }
    for declaration in &readiness.declarations {
        let label = format!(
            "{} declaration:",
            super::show::enum_json(declaration.cloud_provider)?
        );
        let state = super::show::enum_json(declaration.state)?;
        write!(output, "{label:23} {state} ({})", declaration.id)?;
        if let (Some(last_use), Some(at)) =
            (declaration.last_use, declaration.last_use_at.as_deref())
        {
            writeln!(
                output,
                " · last check: {} at {at}",
                super::show::enum_json(last_use)?
            )?;
        } else {
            writeln!(output)?;
        }
    }
    for entry in &readiness.sign_ins {
        let id = &entry.id;
        let state = entry.state.as_str();
        let generation = entry.generation;
        let label = format!("{} sign-in:", entry.provider_name());
        write!(output, "{label:23} {id} {state} (generation {generation})")?;
        if let Some(at) = &entry.login_expires_at {
            write!(output, " · login expires at {at}")?;
        }
        if let (Some(last_use), Some(at)) = (entry.last_use, &entry.last_use_at) {
            write!(
                output,
                " · last use: {} at {at}",
                super::show::enum_json(last_use)?
            )?;
        }
        if let Some(at) = &entry.resets_at {
            write!(output, " · resets at {at}")?;
        }
        writeln!(output)?;
    }
    Ok(())
}

/// Writes, when the setup went by a credential mode, one line naming it;
/// for `host` it also says that Cloud was asked for nothing.
fn write_credential_mode(output: &mut impl Write, mode: Option<CredentialMode>) -> io::Result<()> {
    match mode {
        None => Ok(()),
        Some(CredentialMode::Host) => writeln!(
            output,
            "{:<19}host · Cloud was asked for no credential, list or token",
            "credential mode:"
        ),
        Some(mode @ CredentialMode::Cloud) => {
            writeln!(output, "{:<19}{}", "credential mode:", mode.as_str())
        }
    }
}

/// The words a readiness line prints for a recorded source: `org_integration`
/// as the installation it names, every other source by its wire name, which
/// `--json` and the doctor check carry for all of them.
fn source_words(source: CredentialSource) -> &'static str {
    match source {
        CredentialSource::OrgIntegration => "the organization's GitHub App installation",
        CredentialSource::Host | CredentialSource::Credential => source.as_str(),
    }
}

/// What an OAuth provider's entry of an ended assignment is as of: its run,
/// where the entry names one, and the time of its check. An entry without an
/// end is current and is as of nothing.
fn as_of(entry: &ProviderReadiness) -> String {
    if entry.ended_at.is_none() {
        return String::new();
    }
    match (entry.run_id.as_deref(), entry.checked_at.as_deref()) {
        (Some(run_id), Some(at)) => format!(" as of run {run_id} at {at}"),
        (Some(run_id), None) => format!(" as of run {run_id}"),
        (None, Some(at)) => format!(" as of {at}"),
        (None, None) => " as of an ended run".to_owned(),
    }
}

/// The step an OAuth provider's next action names. Its entry is one
/// assignment's outcome, which no runner command changes: the next
/// assignment the runner admits asks for a token again, and only the
/// grant's owner can consent again. For `github`, Cloud also refuses an
/// organization's GitHub App installation that no owner of the organization
/// has verified, so its reconnection names that owner's command beside the
/// grant's.
fn grant_step(status: CredentialStatus, provider: AgentLoginProvider) -> Option<String> {
    let installation = if provider == AgentLoginProvider::Github {
        ", or an owner of the organization verifies its GitHub App installation with `useful org credential connect github`"
    } else {
        ""
    };
    let provider = provider.grant_provider().unwrap_or(provider.as_str());
    match status.next_action {
        NextAction::SyncRunner => {
            Some("the next assignment the runner admits asks for a token again".to_owned())
        }
        NextAction::CheckTarget => Some(
            "the deployment issues no tokens for this provider; the next assignment the runner admits asks again"
                .to_owned(),
        ),
        NextAction::Reconnect => Some(format!(
            "the owner of the credential consents again with `useful account credential reconnect {provider}`{installation}; only they can"
        )),
        _ => runner_step(status),
    }
}

/// The command or step a runner's next action names.
pub(super) fn runner_step(status: CredentialStatus) -> Option<String> {
    match status.next_action {
        NextAction::Reconnect => Some(
            "the owner of the credential signs in again with `useful account credential reconnect CREDENTIAL`; only they can".to_owned(),
        ),
        NextAction::SyncRunner => {
            Some("set credentials up again with `useful runner sync`".to_owned())
        }
        NextAction::CheckTarget => Some(
            "the deployment does not serve this provider for the runner's operating system"
                .to_owned(),
        ),
        NextAction::None
        | NextAction::ResolveServiceLogin
        | NextAction::WaitForRunner
        | NextAction::WaitForReset
        | NextAction::Connect
        | NextAction::Disconnect => None,
    }
}
