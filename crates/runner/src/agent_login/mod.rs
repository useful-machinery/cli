//! Agent-login setup for the serving runner: asking Cloud which agent logins
//! the runner may hold, fetching one delivery at a time, keeping it in the
//! runner's own agent-login directory, recording each provider's readiness,
//! and offering what it keeps to each assignment it admits, once it has set
//! them up for that admission, noting how the provider answered each use of
//! what it offered, and checking a login it holds with its provider. Each
//! admission also asks Cloud for the grant tokens of its own assignment and
//! keeps them, in a directory of that assignment's own, until the assignment
//! ends. With no credential mode set, the runner offers Cloud credentials
//! first and falls back to the host where it holds none. The readiness
//! document and admission reports use the source settled by
//! `credential_source`.

pub(crate) mod blocked;
pub(crate) mod check;
pub(crate) mod claude_code;
pub(crate) mod cloud;
pub(crate) mod codex;
pub(crate) mod directory;
pub(crate) mod grant_token;
mod hold;
pub(crate) mod mode;
pub(crate) mod readiness;
pub(crate) mod setup;
pub(crate) mod sign_in;
pub(crate) mod step;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use useful_execution::{
    CLAUDE_CODE_OAUTH_TOKEN_VARIABLE, CODEX_LOGIN_VARIABLE, ClaudeCodeCloudProvider,
    EnvironmentSnapshot, USEFUL_RUNNER_CREDENTIAL_MODE, USEFUL_RUNNER_MANAGED_WORKFLOW,
};

use crate::control_protocol::{
    AgentLoginCheckCause, AgentLoginProvider, AgentLoginState, CredentialMode, CredentialSource,
};
use crate::telemetry;
use blocked::AdmittedMode;
use directory::LoginDirectory;
use readiness::HostDeclarationReadiness;

/// A token the runner keeps in a file of its own, a Claude Code login or a
/// grant access token, is one line of at most this many printable
/// characters.
pub(crate) const TOKEN_LIMIT: usize = 4096;

/// Whether `bytes` are one such token: one line of 1 to `TOKEN_LIMIT`
/// printable characters without spaces, the form Cloud accepts and an
/// environment variable can carry.
pub(crate) fn valid_token(bytes: &[u8]) -> bool {
    (1..=TOKEN_LIMIT).contains(&bytes.len()) && bytes.iter().all(u8::is_ascii_graphic)
}

/// The serving process's environment as far as identifying the service's
/// credentials needs it. Setup takes it as a value so that the
/// decision rests on the service's environment, which only the serving
/// process has. It keeps the name of every variable the service carries,
/// never a value, so that whether the host provides an OAuth provider can be
/// answered for any name, one first seen in Cloud's list of an assignment's
/// providers included; whether the service carries `CLAUDE_CODE_OAUTH_TOKEN`
/// or `CODEX_HOME`; and where its `HOME` and `CLAUDE_CONFIG_DIR` are, so
/// that a login file under them can be looked for.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ServiceEnvironment {
    home: Option<OsString>,
    claude_config_dir: Option<OsString>,
    claude_code_oauth_token: bool,
    pub(crate) selected_cloud_providers: Vec<ClaudeCodeCloudProvider>,
    codex_home: bool,
    /// The name of every variable the service carries.
    names: BTreeSet<OsString>,
}

impl ServiceEnvironment {
    /// The environment of a service whose variables are `variables`, for
    /// example `std::env::vars_os()`: the name of each, and the values of
    /// `HOME` and `CLAUDE_CONFIG_DIR`, and which cloud providers have a nonempty selector.
    pub(crate) fn from_variables<I, Name, Value>(variables: I) -> Self
    where
        I: IntoIterator<Item = (Name, Value)>,
        Name: Into<OsString>,
        Value: Into<OsString>,
    {
        let mut environment = Self::default();
        for (name, value) in variables {
            let name = name.into();
            if name == "HOME" {
                environment.home = Some(value.into());
            } else if name == "CLAUDE_CONFIG_DIR" {
                environment.claude_config_dir = Some(value.into());
            } else if let Some(provider) =
                ClaudeCodeCloudProvider::ALL.into_iter().find(|provider| {
                    provider
                        .selectors()
                        .iter()
                        .any(|selector| name == *selector)
                })
                && !value.into().is_empty()
                && !environment.selected_cloud_providers.contains(&provider)
            {
                environment.selected_cloud_providers.push(provider);
            }
            environment.names.insert(name);
        }
        environment.claude_code_oauth_token = environment.carries(CLAUDE_CODE_OAUTH_TOKEN_VARIABLE);
        environment.codex_home = environment.carries(CODEX_LOGIN_VARIABLE);
        environment
    }

    /// The environment of the service whose process environment is
    /// `process`.
    pub(crate) fn of(process: &EnvironmentSnapshot) -> Self {
        Self::from_variables(
            process
                .variables()
                .iter()
                .map(|(name, value)| (name.clone(), value.clone())),
        )
    }

    /// Whether the service carries the variable `name`, whatever its value.
    pub(crate) fn carries(&self, name: &str) -> bool {
        self.names.contains(OsStr::new(name))
    }

    /// Whether the host provides the OAuth provider by carrying either of its two names.
    pub(crate) fn provides(&self, provider: AgentLoginProvider) -> bool {
        grant_token::OFFERED_VARIABLES
            .iter()
            .any(|&(offered, variable, file_variable)| {
                offered == provider && (self.carries(variable) || self.carries(file_variable))
            })
    }

    /// `relative` under the service's `HOME`; none while `HOME` is unset or
    /// not absolute.
    fn under_home(&self, relative: &str) -> Option<PathBuf> {
        self.home
            .as_ref()
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .map(|home| home.join(relative))
    }
}

/// Whether a file of the service's own login is present at `path`. It is
/// only looked at, never opened or followed, and one the runner cannot tell
/// is absent counts as present.
fn login_file_present(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

/// Why a delivery was not kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InstallRefusal {
    /// The delivery is older than the generation the runner installed.
    StaleGeneration,
    /// The runner's directory or the file could not be written, or the
    /// material is not a login of the provider's form.
    InstallFailed(StepFailure),
}

impl InstallRefusal {
    pub(crate) const fn state(self) -> AgentLoginState {
        match self {
            Self::StaleGeneration => AgentLoginState::StaleGeneration,
            Self::InstallFailed(_) => AgentLoginState::InstallFailed,
        }
    }

    /// The step that failed, for a refusal that is a failure.
    pub(crate) const fn failure(self) -> Option<StepFailure> {
        match self {
            Self::StaleGeneration => None,
            Self::InstallFailed(failure) => Some(failure),
        }
    }

    /// The refusal of an install whose `stage` failed with `error`.
    pub(crate) fn failed(stage: FailureStage, error: &io::Error) -> Self {
        Self::InstallFailed(StepFailure {
            stage,
            cause: FailureCause::Io(error.kind()),
        })
    }
}

/// A step of agent-login setup for one provider that failed, as the
/// `runner.agent_login_setup` record names it: closed values only, never
/// a path, a message or material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StepFailure {
    pub(crate) stage: FailureStage,
    pub(crate) cause: FailureCause,
}

/// Where a provider's setup failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FailureStage {
    /// Asking Cloud for the runner's status.
    Status,
    /// Asking Cloud for a delivery, or keeping material that is not a login
    /// of the provider's form.
    Delivery,
    /// Making the runner's directory or its Codex home.
    Directory,
    /// Writing a file in it.
    Write,
    /// Removing the provider's file from it.
    Remove,
    /// Checking the provider's installed login with its provider, which
    /// gave no answer.
    Check,
}

impl FailureStage {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Delivery => "delivery",
            Self::Directory => "directory",
            Self::Write => "write",
            Self::Remove => "remove",
            Self::Check => "check",
        }
    }
}

/// Why a step failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FailureCause {
    /// An operating-system call failed with this kind.
    Io(io::ErrorKind),
    /// Cloud answered with a status the request does not expect.
    HttpStatus(u16),
    /// Cloud gave no answer: the connection failed or timed out.
    Transport,
    /// Cloud's answer, or the material it delivered, is not one the runner
    /// may trust.
    InvalidResponse,
    /// A check of the login gave no answer for this reason.
    Check(AgentLoginCheckCause),
}

impl FailureCause {
    /// The closed class the record carries; an HTTP status's code is a
    /// separate attribute.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Io(kind) => telemetry::io_error_class(kind),
            Self::HttpStatus(_) => "http_status",
            Self::Transport => "transport",
            Self::InvalidResponse => "invalid_response",
            Self::Check(cause) => cause.as_str(),
        }
    }
}

/// The source the admission can actually offer. Host mode uses only the
/// service's credentials. With no mode, the host is the fallback when the
/// runner holds no credential it can offer from Cloud.
pub(crate) fn credential_source(
    provider: AgentLoginProvider,
    mode: Option<CredentialMode>,
    service: &ServiceEnvironment,
    grant_tokens: Option<&grant_token::AssignmentGrantTokens>,
) -> Option<CredentialSource> {
    let host_source = || {
        let provided = match provider {
            AgentLoginProvider::Codex => codex::foreign_login(service),
            AgentLoginProvider::ClaudeCode => claude_code::foreign_login(service),
            _ => service.provides(provider),
        };
        provided.then_some(CredentialSource::Host)
    };
    if mode == Some(CredentialMode::Host) {
        return host_source();
    }
    let cloud_source = match provider {
        AgentLoginProvider::Codex | AgentLoginProvider::ClaudeCode => None,
        AgentLoginProvider::Github | AgentLoginProvider::Gitlab | AgentLoginProvider::Linear => {
            grant_tokens
                .filter(|tokens| tokens.holds(provider))
                .and_then(|tokens| tokens.issuer(provider))
                .map(|issuer| match issuer {
                    cloud::Issuer::Installation(_) => CredentialSource::OrgIntegration,
                    cloud::Issuer::Grant(_) | cloud::Issuer::IntegrationToken(_) => {
                        CredentialSource::Credential
                    }
                })
        }
    };
    if mode.is_none() {
        cloud_source.or_else(host_source)
    } else {
        cloud_source
    }
}

/// A provider's credential source as an admission settled it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProviderSource {
    pub(crate) provider: AgentLoginProvider,
    pub(crate) source: CredentialSource,
}

/// What an admission is offered: the environment its steps draw from, and
/// where each provider's credential in it comes from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Offer {
    /// The process environment with the assignment's credential mode applied.
    pub(crate) environment: EnvironmentSnapshot,
    pub(crate) sources: Vec<ProviderSource>,
    pub(crate) commands: CommandEnvironment,
}

/// The environment of a tree engine command. Native logins are selected in
/// the step resolver after Cloud identifies the run actor's credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CommandEnvironment {
    process: EnvironmentSnapshot,
    /// Each grant token variable the admission added or replaced.
    grant_tokens: Vec<(OsString, OsString)>,
    /// The credential mode the assignment was admitted under, with the
    /// names it blocks in `cloud`.
    mode: AdmittedMode,
    step_resolver: Option<std::sync::Arc<step::StepResolver>>,
}

impl CommandEnvironment {
    /// Marks the engine commands the runner starts to drive its tree run.
    pub(crate) fn for_runner_workflow(&self) -> Self {
        let mut variables = self.process.variables().clone();
        variables.insert(USEFUL_RUNNER_MANAGED_WORKFLOW.into(), "1".into());
        Self {
            process: EnvironmentSnapshot::new(variables),
            ..self.clone()
        }
    }

    /// The resolver shared by this assignment's engines, when it holds credentials.
    pub(crate) fn step_resolver(&self) -> Option<std::sync::Arc<step::StepResolver>> {
        self.step_resolver.clone()
    }

    /// What a runner that keeps no agent login offers: the process
    /// environment, unchanged.
    pub(crate) fn process(process: EnvironmentSnapshot) -> Self {
        Self {
            process,
            grant_tokens: Vec::new(),
            mode: AdmittedMode::Unnamed,
            step_resolver: None,
        }
    }

    /// The environment shared by an assignment's commands. The step resolver
    /// supplies any member login when the step asks for credentials.
    pub(crate) fn build(&self) -> EnvironmentSnapshot {
        let mut variables = self.offered_variables();
        // Only the runner's word on the mode reaches the command, which then
        // makes its own provider calls with the offered names alone.
        let mode = OsStr::new(USEFUL_RUNNER_CREDENTIAL_MODE);
        match self.mode {
            AdmittedMode::Cloud(_) => {
                variables.insert(mode.to_owned(), OsString::from("cloud"));
            }
            AdmittedMode::Unnamed | AdmittedMode::Host => {
                variables.remove(mode);
            }
        }
        EnvironmentSnapshot::new(variables)
    }

    /// What `build` offers before it settles the credential mode variable.
    fn offered_variables(&self) -> BTreeMap<OsString, OsString> {
        let base = match &self.mode {
            AdmittedMode::Host => return self.process.variables().clone(),
            AdmittedMode::Unnamed => self.process.clone(),
            AdmittedMode::Cloud(blocked) => blocked.remove_from(&self.process),
        };
        let mut variables = base.variables().clone();
        variables.extend(self.grant_tokens.iter().cloned());
        variables
    }
}

fn offer(process: &EnvironmentSnapshot, mode: AdmittedMode) -> Offer {
    let service = ServiceEnvironment::of(process);
    let environment = match &mode {
        AdmittedMode::Host | AdmittedMode::Unnamed => process.clone(),
        AdmittedMode::Cloud(blocked) => blocked.remove_from(process),
    };
    Offer {
        environment,
        sources: sources(&service, mode.credential_mode(), None),
        commands: CommandEnvironment {
            process: process.clone(),
            grant_tokens: Vec::new(),
            mode,
            step_resolver: None,
        },
    }
}

/// Applies the assignment's credential mode and adds its held grant tokens.
pub(crate) fn offer_with_grant_tokens(
    process: &EnvironmentSnapshot,
    directory: Option<&LoginDirectory>,
    grant_tokens: Option<&grant_token::AssignmentGrantTokens>,
    declarations: Vec<HostDeclarationReadiness>,
    mode: Option<CredentialMode>,
) -> Offer {
    let offered = offer(process, AdmittedMode::of(mode, grant_tokens));
    match mode {
        Some(CredentialMode::Host) => return offered,
        None | Some(CredentialMode::Cloud) => {}
    }
    let environment = grant_token::offer(&offered.environment, grant_tokens);
    let added = environment
        .variables()
        .iter()
        .filter(|(name, value)| offered.environment.variable(name) != Some(value.as_os_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    Offer {
        environment,
        sources: sources(&ServiceEnvironment::of(process), mode, grant_tokens),
        commands: CommandEnvironment {
            grant_tokens: added,
            step_resolver: grant_tokens.and_then(|tokens| {
                step::StepResolver::new(
                    process,
                    directory,
                    &offered.commands.mode,
                    tokens,
                    declarations,
                )
            }),
            ..offered.commands
        },
    }
}

/// A coding agent credential selected for one step.
struct AddedLogin {
    provider: AgentLoginProvider,
    added: (OsString, OsString),
}

/// Each provider's source under the assignment's credential mode `mode`, in
/// `AgentLoginProvider::ALL`'s order, leaving out those with none
/// (`credential_source`).
fn sources(
    service: &ServiceEnvironment,
    mode: Option<CredentialMode>,
    grant_tokens: Option<&grant_token::AssignmentGrantTokens>,
) -> Vec<ProviderSource> {
    AgentLoginProvider::ALL
        .into_iter()
        .filter_map(|provider| {
            credential_source(provider, mode, service, grant_tokens)
                .map(|source| ProviderSource { provider, source })
        })
        .collect()
}

/// The whole-run picks of an offer without a step resolver.
pub(crate) fn reported_sources(
    offer: &Offer,
    grant_tokens: Option<&grant_token::AssignmentGrantTokens>,
) -> Vec<cloud::CredentialPick> {
    use cloud::{CredentialPick, CredentialPickSource};

    offer
        .sources
        .iter()
        .filter_map(|&ProviderSource { provider, source }| {
            let issuer = || grant_tokens?.issuer(provider);
            let source = match source {
                CredentialSource::Host => CredentialPickSource::Host,
                CredentialSource::OrgIntegration => CredentialPickSource::OrgIntegration {
                    installation_id: issuer()?.installation_id()?.to_owned(),
                },
                CredentialSource::Credential if provider.is_brokered() => {
                    CredentialPickSource::Credential {
                        credential_id: Some(issuer()?.grant_id()?.to_owned()),
                    }
                }
                CredentialSource::Credential => return None,
            };
            Some(CredentialPick::whole_run(
                provider.grant_provider().unwrap_or(provider.as_str()),
                source,
            ))
        })
        .take(cloud::MAXIMUM_CREDENTIAL_PICKS)
        .collect()
}

fn recorded_readiness(directory: &LoginDirectory) -> Option<readiness::ReadinessDocument> {
    readiness::ReadinessDocument::load(&readiness::readiness_path(directory.path()))
        .ok()
        .flatten()
}

/// The agent-login side of the control protocol's provider: which of them
/// this build of the runner can install, and in what form.
impl AgentLoginProvider {
    /// Every provider this build can install, in a stable order.
    pub(crate) const INSTALLABLE: [Self; 1] = [Self::Codex];

    /// The installable provider `name` names on the wire; `None` for a
    /// provider this build does not install.
    pub(crate) fn installable(name: &str) -> Option<Self> {
        Self::named(name).filter(|provider| Self::INSTALLABLE.contains(provider))
    }

    /// The record schema versions of the provider's material this build can
    /// install.
    pub(crate) const fn record_schema_versions(self) -> &'static [u32] {
        match self {
            Self::Codex => &[1],
            Self::ClaudeCode | Self::Github | Self::Gitlab | Self::Linear => &[],
        }
    }
}

/// The runner host's operating system as Cloud lists it for a provider.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OperatingSystem {
    Linux,
    Macos,
}

impl OperatingSystem {
    /// The operating system this build runs on; the runner is built only for
    /// Linux and macOS.
    pub(crate) const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}
