use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::{Context, anyhow};
use clap::Args;
use serde::Serialize;
use time::OffsetDateTime;

use crate::exit_code::{ExitCode, OutcomeClass};
use useful_runner::{
    AgentLoginProvider, AgentLoginReadiness, CodexLoginReadiness, ControlError, CredentialMode,
    CredentialSource, DeclarationReadiness, Operation, ProviderReadiness, RequestFailure, Response,
    SignInReadiness,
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
struct SyncOutput<'a, Check: Serialize> {
    schema_version: u8,
    outcome: &'static str,
    credentials: ReadinessView<'a>,
    /// Each login whose check in the setup gave no answer, with why, as the
    /// control socket names them; absent when there is none.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    unanswered_checks: &'a [Check],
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
    logins: Vec<CodexLoginView<'a>>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    declarations: &'a [DeclarationReadiness],
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    sign_ins: &'a [SignInReadiness],
}

#[derive(Serialize)]
struct ProviderView<'a> {
    #[serde(flatten)]
    readiness: &'a ProviderReadiness,
    #[serde(flatten)]
    status: CredentialStatus,
}

#[derive(Serialize)]
struct CodexLoginView<'a> {
    #[serde(flatten)]
    readiness: &'a CodexLoginReadiness,
    #[serde(flatten)]
    status: CredentialStatus,
}

impl<'a> ReadinessView<'a> {
    fn of(readiness: &'a AgentLoginReadiness, now: OffsetDateTime) -> Self {
        Self {
            updated_at: &readiness.updated_at,
            providers: readiness
                .providers
                .iter()
                .map(|entry| ProviderView {
                    readiness: entry,
                    status: entry.credential_status_at(now),
                })
                .collect(),
            declarations: &readiness.declarations,
            logins: readiness
                .logins
                .iter()
                .map(|entry| CodexLoginView {
                    readiness: entry,
                    status: entry.as_provider_readiness().credential_status_at(now),
                })
                .collect(),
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
        let now = utc_now();
        let mut stdout = io::stdout().lock();
        if self.output.json {
            serde_json::to_writer_pretty(
                &mut stdout,
                &SyncOutput {
                    schema_version: 1,
                    outcome: "synced",
                    credentials: ReadinessView::of(readiness, now),
                    unanswered_checks: &synced.unanswered_checks,
                    credential_mode: synced.credential_mode,
                },
            )
            .context("write credential readiness")?;
            writeln!(stdout).context("write credential readiness")?;
        } else {
            write_readiness(&mut stdout, readiness, synced.credential_mode, now)
                .and_then(|()| {
                    write_unanswered_checks(
                        &mut stdout,
                        synced
                            .unanswered_checks
                            .iter()
                            .map(|check| (check.provider, check.cause)),
                    )
                })
                .and_then(|()| write_credential_mode(&mut stdout, synced.credential_mode))
                .context("write credential readiness")?;
        }
        Ok(
            if readiness
                .providers
                .iter()
                .any(|entry| entry.fails_readiness(now))
                || readiness
                    .logins
                    .iter()
                    .any(|entry| entry.failure_code_at(now).is_some())
                || readiness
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

/// Writes each provider or member login's readiness, source, and next action.
/// The line includes the generation, last use, and reset time when recorded.
/// An ended assignment's OAuth entry states the check time and any recorded run.
pub(super) fn write_readiness(
    output: &mut impl Write,
    readiness: &AgentLoginReadiness,
    mode: Option<CredentialMode>,
    now: OffsetDateTime,
) -> io::Result<()> {
    let logins: Vec<_> = readiness
        .logins
        .iter()
        .map(CodexLoginReadiness::as_provider_readiness)
        .collect();
    for (entry, id) in readiness.providers.iter().map(|entry| (entry, None)).chain(
        logins
            .iter()
            .map(|entry| (entry, entry.credential_id.as_deref())),
    ) {
        let provider = super::show::enum_json(entry.provider)?;
        let label = match id {
            Some(id) => format!("{provider} {id}:"),
            None => format!("{provider} credential:"),
        };
        let state = super::show::enum_json(entry.state)?;
        let as_of = as_of(entry);
        let generation = entry
            .generation
            .map(|generation| format!(" (generation {generation})"))
            .unwrap_or_default();
        let status = entry.credential_status_at(now);
        let step = if entry.provider.is_brokered() {
            grant_step(status, entry.provider)
        } else if mode == Some(CredentialMode::Host)
            && matches!(status.next_action, NextAction::ResolveServiceLogin)
        {
            Some(HOST_MODE_STEP.to_owned())
        } else {
            let login = Login {
                provider: &super::show::enum_json(entry.provider)?,
                id: entry.credential_id.as_deref(),
            };
            runner_step(status, Some(login))
        };
        let last_use = match entry.last_use {
            Some(last_use) => {
                let last_use = super::show::enum_json(last_use)?;
                match entry.last_use_at.as_deref() {
                    Some(at) => format!(" · last use: {last_use} at {at}"),
                    None => format!(" · last use: {last_use}"),
                }
            }
            None => String::new(),
        };
        let reset = entry
            .resets_at
            .as_deref()
            .map(|at| format!(" · resets at {at}"))
            .unwrap_or_default();
        let source = match entry.source {
            Some(source) => format!(" · source: {}", source_words(source)),
            None => String::new(),
        };
        writeln!(
            output,
            "{label:23} {state}{as_of}{generation}, {}{last_use}{reset}{source}",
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
        write!(
            output,
            "Claude Code sign-in:    {id} {state} (generation {generation})"
        )?;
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

/// The step beside a coding agent's `foreign_login` on a runner that goes by
/// `host`: the runner stands back for the service's own logins by its mode,
/// which only an owner changes.
const HOST_MODE_STEP: &str = "the runner's credential mode is host, so it uses the service's own logins; an owner changes the mode with `useful runner credentials`";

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
    if !entry.provider.is_brokered() || entry.ended_at.is_none() {
        return String::new();
    }
    match (entry.run_id.as_deref(), entry.checked_at.as_deref()) {
        (Some(run_id), Some(at)) => format!(" as of run {run_id} at {at}"),
        (Some(run_id), None) => format!(" as of run {run_id}"),
        (None, Some(at)) => format!(" as of {at}"),
        (None, None) => " as of an ended run".to_owned(),
    }
}

/// Writes, after the readiness lines, one line per login whose check gave no
/// answer, naming its provider and the cause. A check with no answer says
/// nothing of the login, so it changes no exit status.
fn write_unanswered_checks<Provider: Serialize, Cause: Serialize>(
    output: &mut impl Write,
    checks: impl IntoIterator<Item = (Provider, Cause)>,
) -> io::Result<()> {
    for (provider, cause) in checks {
        let label = format!("{} check:", super::show::enum_json(provider)?);
        writeln!(
            output,
            "{label:<19}no answer ({})",
            super::show::enum_json(cause)?
        )?;
    }
    Ok(())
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
        _ => runner_step(status, None),
    }
}

/// The login a runner's next action is about: its provider, and the agent
/// login the runner holds for it when the runner names one.
pub(super) struct Login<'a> {
    pub(super) provider: &'a str,
    pub(super) id: Option<&'a str>,
}

/// The command or step a runner's next action names. A reconnect command names the agent
/// login, which only its owner can reconnect.
pub(super) fn runner_step(status: CredentialStatus, login: Option<Login<'_>>) -> Option<String> {
    let id = login.as_ref().and_then(|login| login.id);
    let credential = id.map_or_else(
        || "the credential".to_owned(),
        |id| format!("credential {id}"),
    );
    match status.next_action {
        // The owner names the grant by the agent login's ID, which is the grant's, when the
        // runner reports it, and otherwise by its provider.
        NextAction::Reconnect => Some(format!(
            "the owner of {credential} signs in again with `useful account credential reconnect {}`; only they can",
            id.or(login.as_ref().map(|login| login.provider))
                .unwrap_or("CREDENTIAL")
        )),
        NextAction::SyncRunner => {
            Some("set credentials up again with `useful runner sync`".to_owned())
        }
        NextAction::CheckTarget => Some(
            "the deployment does not serve this provider for the runner's operating system"
                .to_owned(),
        ),
        NextAction::ResolveServiceLogin => Some(
            "the runner leaves this coding agent to the service's own login and installs no credential. Credential mode `host` always skips installation. An owner changes the mode with `useful runner credentials`"
                .to_owned(),
        ),
        NextAction::None
        | NextAction::WaitForRunner
        | NextAction::WaitForReset
        | NextAction::Connect
        | NextAction::Disconnect => None,
    }
}
