use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use useful_execution::ClaudeCodeCloudProvider;
use useful_support::{CredentialStatus, NextAction, RunnerCredentialState, is_identifier, utc_now};

use super::enrollment::{parse_rfc3339, present};

pub(crate) const REQUEST_LIMIT: usize = 4_096;
pub(crate) const RESPONSE_LIMIT: usize = 262_144;
/// The bound of the four large answers, the open `overview` and `assignment` and the closed
/// `kept` and `pruned`, including the LF; every other answer keeps `RESPONSE_LIMIT`.
pub(crate) const OVERVIEW_RESPONSE_LIMIT: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Status,
    ReloadCredential,
    DrainRegistration,
    SyncAgentLogins,
}

/// A request the serving process reads: one of the operations `request` sends, or the
/// `overview`, the `assignment`, the `kept` report or the `prune` pass a client asks for by
/// name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ControlRequest {
    Operation(Operation),
    Overview,
    Assignment(AssignmentQuery),
    Kept(PruneScope),
    Prune(PruneScope),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlError {
    InvalidRequest,
    UnsupportedVersion,
    RunnerBusy,
    /// Agent-login setup asked for before Cloud has first welcomed the
    /// runner since it started.
    NotYetConnected,
    NoPendingCredential,
    PendingRegistrationMismatch,
    PendingAuthenticationFailed,
    PendingProtocolFailed,
    PendingConnectionFailed,
    StateUpdateFailed,
    DrainCredentialRefused,
    DrainNotServed,
    CloudUnreachable,
    DrainFailed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    Running,
    Stopping,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Connecting,
    Connected,
    BackingOff,
    AuthenticationFailed,
    ProtocolFailed,
    Stopping,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionFailure {
    Network,
    RateLimited,
    CloudUnavailable,
    Authentication,
    Protocol,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AssignmentCounts {
    pub preparing: u64,
    pub accepted: u64,
    pub running: u64,
    /// The held tree runs whose activity reads waiting (their loops reported a
    /// wait and no answer, retry or Cloud event has resumed them since), which
    /// are not counted `running`.
    /// Omitted when zero, so a `useful runner status` that predates it
    /// reads a serving process that holds no waiting run, and absent from the answer
    /// of a serving process that predates it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub waiting: u64,
    pub finishing: u64,
    pub reporting: u64,
}

impl AssignmentCounts {
    pub fn total(self) -> Option<u64> {
        self.preparing
            .checked_add(self.accepted)?
            .checked_add(self.running)?
            .checked_add(self.waiting)?
            .checked_add(self.finishing)?
            .checked_add(self.reporting)
    }
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Whether a held run is working or waiting, the two words Cloud's reads of a runner's
/// runs use.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldRunState {
    Working,
    Waiting,
}

/// A run the runner holds that has not ended.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HeldRun {
    pub run_id: String,
    pub state: HeldRunState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_for_cloud_since: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub process_state: ProcessState,
    pub boot_id: String,
    pub uptime_milliseconds: u64,
    /// The absolute path of the log file `runner.log` the process appends its records
    /// to, present exactly when the process opened its log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<String>,
    /// The serving process's newest reading of the work root's disk, present exactly when
    /// its monitor has published one. A `useful runner status` older than it refuses the
    /// answer of a process that has one, since the status answer admits no unknown field.
    /// Boxed so the reading does not grow every `Response` by its size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<Box<StatusDisk>>,
    pub connection_state: ConnectionState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_connected_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_credential_id: Option<String>,
    pub assignment_counts: AssignmentCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_connection_failure: Option<ConnectionFailure>,
    /// Each provider's readiness, once the runner has set up credentials.
    #[serde(rename = "credentials", skip_serializing_if = "Option::is_none")]
    pub agent_logins: Option<AgentLoginReadiness>,
    /// Each run the runner holds that has not ended, the working ones first and then in
    /// the order the runner took them. Omitted when empty, so a `useful runner status`
    /// that predates it reads a serving process that holds no run, and absent from the
    /// answer of a serving process that predates it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_runs: Vec<HeldRun>,
    /// The credential mode the runner goes by.
    /// Omitted while it goes by none, so a `useful runner status` that predates it reads
    /// the answer of a runner that goes by none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_mode: Option<CredentialMode>,
}

/// A reading of the work root's disk as the serving process's monitor judged it. Closed
/// like the snapshot that carries it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatusDisk {
    /// The absolute path read, the work root.
    pub path: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub minimum_free_bytes: u64,
    /// Whether `available_bytes` is below `minimum_free_bytes`.
    pub low: bool,
    /// When the read ended, RFC 3339.
    pub read_at: String,
    /// Why the latest reclaim fell short, while the disk is low.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_short: Option<DiskReclaimCause>,
}

/// Why reclaiming space from the build caches fell short.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskReclaimCause {
    StepsRunning,
    NoBuildCaches,
    CachesExhausted,
    ReclaimFailed,
}

impl DiskReclaimCause {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::StepsRunning => "steps_running",
            Self::NoBuildCaches => "no_build_caches",
            Self::CachesExhausted => "caches_exhausted",
            Self::ReclaimFailed => "reclaim_failed",
        }
    }
}

/// A provider in the runner's agent-login readiness.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLoginProvider {
    ClaudeCode,
    Codex,
    Github,
    Gitlab,
    Linear,
}

impl AgentLoginProvider {
    /// Every provider this build knows, the brokered ones in the order the
    /// readiness lists them.
    pub const ALL: [Self; 5] = [
        Self::ClaudeCode,
        Self::Codex,
        Self::Github,
        Self::Gitlab,
        Self::Linear,
    ];

    /// The provider `name` names on the wire; `None` for one this build
    /// does not know.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|provider| provider.as_str() == name)
    }

    /// An OAuth provider, whose token Cloud issues for each assignment
    /// rather than once to the runner: its entry records one assignment's
    /// outcome.
    pub const fn is_brokered(self) -> bool {
        matches!(self, Self::Github | Self::Gitlab | Self::Linear)
    }

    /// An OAuth provider's name as a grant's provider, which the grant-token
    /// route and `useful account credential` take: GitLab is the instance `gitlab.com`.
    /// `None` for an installable provider.
    pub const fn grant_provider(self) -> Option<&'static str> {
        match self {
            Self::Github => Some("github"),
            Self::Gitlab => Some("gitlab.com"),
            Self::Linear => Some("linear"),
            Self::Codex | Self::ClaudeCode => None,
        }
    }

    /// The provider's name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude_code",
            Self::Codex => "codex",
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Linear => "linear",
        }
    }
}

/// A provider's readiness state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLoginState {
    #[serde(rename = "delivered")]
    Ready,
    NotAuthorized,
    Revoked,
    ForeignLogin,
    UnsupportedTarget,
    StaleGeneration,
    CloudUnavailable,
    InstallFailed,
    NotDelivered,
    /// Cloud refused an OAuth provider's token because its grant needs the
    /// member's consent again; never an agent login's state.
    NeedsAttention,
}

impl AgentLoginState {
    /// Whether an agent login's provider is, or may be, authorized for the
    /// runner without its login being ready: every state but `delivered`, the
    /// two Cloud answers that no login is authorized, and the brokered
    /// providers' `not_delivered`. `cloud_unavailable` counts: a runner
    /// records it only for a provider it last knew as authorized or
    /// installed. `foreign_login` counts too, though it fails nothing
    /// (`fails_readiness`).
    pub const fn authorized_not_ready(self) -> bool {
        !matches!(
            self,
            Self::Ready | Self::NotAuthorized | Self::Revoked | Self::NotDelivered
        )
    }

    /// Whether an agent login's provider in the state fails readiness: it is
    /// authorized and not ready, and not in `foreign_login`, where the
    /// host's own login is in use.
    pub const fn fails_readiness(self) -> bool {
        self.authorized_not_ready() && !matches!(self, Self::ForeignLogin)
    }

    /// Whether an OAuth provider's entry may hold the state: every state
    /// but the two only an installed agent login has.
    pub const fn held_by_grant(self) -> bool {
        !matches!(self, Self::ForeignLogin | Self::StaleGeneration)
    }

    /// Whether an agent login's entry may hold the state: every state
    /// but the two only an OAuth provider has.
    pub const fn held_by_login(self) -> bool {
        !matches!(self, Self::NotDelivered | Self::NeedsAttention)
    }

    /// The state's name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "delivered",
            Self::NotAuthorized => "not_authorized",
            Self::Revoked => "revoked",
            Self::ForeignLogin => "foreign_login",
            Self::UnsupportedTarget => "unsupported_target",
            Self::StaleGeneration => "stale_generation",
            Self::CloudUnavailable => "cloud_unavailable",
            Self::InstallFailed => "install_failed",
            Self::NotDelivered => "not_delivered",
            Self::NeedsAttention => "needs_attention",
        }
    }
}

/// The credential mode Cloud names for the runner in its last `welcome` or
/// `assignment_offer`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialMode {
    /// Cloud's agent logins and grants are the runner's credentials.
    Cloud,
    /// The runner's host provides its credentials.
    Host,
}

impl CredentialMode {
    /// The mode's name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cloud => "cloud",
            Self::Host => "host",
        }
    }
}

impl From<useful_runner_protocol::CredentialMode> for CredentialMode {
    fn from(mode: useful_runner_protocol::CredentialMode) -> Self {
        match mode {
            useful_runner_protocol::CredentialMode::Cloud => Self::Cloud,
            useful_runner_protocol::CredentialMode::Host => Self::Host,
        }
    }
}

/// Where a provider's credential comes from on the runner.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    /// The runner's host provides it: the service environment carries an
    /// OAuth provider's names, or the service has a coding agent's login of
    /// its own.
    Host,
    /// A member's grant provides it: the token an assignment was issued and
    /// holds, or the agent login the runner keeps and offers.
    Credential,
    /// For `github`, the organization's GitHub App installation: the token
    /// an assignment was issued under that installation and holds.
    OrgIntegration,
}

impl CredentialSource {
    /// The source's name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Credential => "credential",
            Self::OrgIntegration => "org_integration",
        }
    }
}

/// How the provider answered the last use of an installed
/// login.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLoginUse {
    /// An agent step that received the login's variable finished
    /// successfully.
    Accepted,
    /// An agent step that received the login's variable failed with the
    /// harness error `unauthorized`.
    Refused,
    /// The provider denied a turn because the login reached a usage limit.
    Exhausted,
}

/// One provider's readiness as the control socket returns it: the readiness
/// document's entry without the path of the install. An OAuth provider's
/// entry carries, while `ready`, the grant, or for `github` the connection
/// authorization, the generation and expiry of the token issued, and the run
/// of its assignment and when that ended where the document records them,
/// never the token.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProviderReadiness {
    pub provider: AgentLoginProvider,
    pub state: AgentLoginState,
    /// The coding agent's credential or the credential a token was issued from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<String>,
    /// The installation `github`'s `ready` token was issued
    /// under, in place of a credential ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<String>,
    /// When an OAuth provider's `ready` token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Whether an earlier release recorded the provider as selected:
    /// accepted from a serving process of that release, and never written.
    #[serde(default, rename = "selected", skip_serializing)]
    pub(crate) earlier_selection: EarlierSelection,
    /// How the provider answered the last use of the login
    /// installed; only ever beside an install.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_use: Option<AgentLoginUse>,
    /// When that last use was; only ever beside a last use, and absent
    /// where a serving process that predates it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_use_at: Option<String>,
    /// When the provider said its usage limit resets, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<String>,
    /// The run of the assignment an OAuth provider's entry was recorded for;
    /// only beside a check time, and absent where a serving process that
    /// predates it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// When that assignment ended on the runner; only beside a check time,
    /// absent while it runs and where a serving process that predates it
    /// answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// Where the provider's credential comes from, as the readiness document
    /// records it: a coding agent's as of the last setup pass, an OAuth
    /// provider's for the run of `run_id`, beside which alone it is
    /// recorded; absent for a provider neither the host nor a grant
    /// provides, and where a serving process that predates it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<CredentialSource>,
}

/// The `selected` member an earlier release wrote on a provider's
/// entry: read as a boolean so what that release wrote still parses,
/// and holding nothing of it, since no provider is selected. Nothing
/// writes it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct EarlierSelection;

impl<'de> Deserialize<'de> for EarlierSelection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        bool::deserialize(deserializer).map(|_| Self)
    }
}

impl ProviderReadiness {
    /// The provider's credential state and next action on the runner. An OAuth
    /// provider's `delivered` projects as `ready` while its assignment runs, since no
    /// use of a grant token is recorded, and `unverified` once that has
    /// ended, which says nothing of the next one; any other state of its
    /// entry is projected as an agent login's is.
    pub fn credential_status(&self) -> CredentialStatus {
        self.credential_status_at(utc_now())
    }

    /// Projects the credential state and next action at the supplied time.
    pub fn credential_status_at(&self, now: OffsetDateTime) -> CredentialStatus {
        let (runner_state, next_action) = match self.state {
            AgentLoginState::Ready if self.provider.is_brokered() && self.ended_at.is_some() => {
                (RunnerCredentialState::Unverified, NextAction::None)
            }
            AgentLoginState::Ready if self.provider.is_brokered() => {
                (RunnerCredentialState::Ready, NextAction::None)
            }
            AgentLoginState::Ready => match self.last_use {
                Some(AgentLoginUse::Accepted) => (RunnerCredentialState::Ready, NextAction::None),
                None => (RunnerCredentialState::Unverified, NextAction::None),
                Some(AgentLoginUse::Refused) => {
                    (RunnerCredentialState::Refused, NextAction::Reconnect)
                }
                Some(AgentLoginUse::Exhausted) if self.reset_pending(now) => {
                    (RunnerCredentialState::Exhausted, NextAction::WaitForReset)
                }
                Some(AgentLoginUse::Exhausted) => {
                    (RunnerCredentialState::Unverified, NextAction::None)
                }
            },
            AgentLoginState::InstallFailed
            | AgentLoginState::StaleGeneration
            | AgentLoginState::CloudUnavailable => {
                (RunnerCredentialState::NotDelivered, NextAction::SyncRunner)
            }
            AgentLoginState::UnsupportedTarget => {
                (RunnerCredentialState::NotDelivered, NextAction::CheckTarget)
            }
            AgentLoginState::NotAuthorized
            | AgentLoginState::Revoked
            | AgentLoginState::NotDelivered => {
                (RunnerCredentialState::NotDelivered, NextAction::None)
            }
            AgentLoginState::ForeignLogin => (
                RunnerCredentialState::NotDelivered,
                NextAction::ResolveServiceLogin,
            ),
            AgentLoginState::NeedsAttention => {
                (RunnerCredentialState::Refused, NextAction::Reconnect)
            }
        };
        CredentialStatus {
            runner_state,
            next_action,
        }
    }

    /// The failure code of a provider Cloud authorized for the runner whose
    /// login is not ready to use: its state when that fails readiness;
    /// `refused` for a `delivered` login refused at its last use and
    /// `exhausted` while a usage limit's reset is pending;
    /// and `None` otherwise: `foreign_login`, where the host's own login is
    /// in use, `not_authorized` and an OAuth provider's entry included,
    /// which records one assignment's outcome and not the runner's.
    pub fn failure_code(&self) -> Option<&'static str> {
        self.failure_code_at(utc_now())
    }

    /// Judges readiness at the supplied time.
    pub fn failure_code_at(&self, now: OffsetDateTime) -> Option<&'static str> {
        if self.provider.is_brokered() {
            None
        } else if self.state.fails_readiness() {
            Some(self.state.as_str())
        } else if self.state == AgentLoginState::Ready {
            match self.last_use {
                Some(AgentLoginUse::Refused) => Some("refused"),
                Some(AgentLoginUse::Exhausted) if self.reset_pending(now) => Some("exhausted"),
                _ => None,
            }
        } else {
            None
        }
    }

    /// Whether the provider fails readiness: it has a failure code.
    pub fn fails_readiness(&self, now: OffsetDateTime) -> bool {
        self.failure_code_at(now).is_some()
    }

    fn reset_pending(&self, now: OffsetDateTime) -> bool {
        self.resets_at
            .as_deref()
            .and_then(parse_rfc3339)
            .is_none_or(|at| at > now)
    }
}

/// The readiness the runner last recorded for each provider.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AgentLoginReadiness {
    pub updated_at: String,
    pub providers: Vec<ProviderReadiness>,
    pub logins: Vec<CodexLoginReadiness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declarations: Vec<DeclarationReadiness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_ins: Vec<SignInReadiness>,
}

/// One Codex credential, with installation details only while the runner holds it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CodexLoginReadiness {
    pub credential_id: String,
    pub state: AgentLoginState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub generation: Option<u64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub installed_at: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use: Option<AgentLoginUse>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use_at: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub resets_at: Option<String>,
}

impl CodexLoginReadiness {
    pub fn failure_code_at(&self, now: OffsetDateTime) -> Option<&'static str> {
        self.as_provider_readiness().failure_code_at(now)
    }

    pub fn as_provider_readiness(&self) -> ProviderReadiness {
        ProviderReadiness {
            provider: AgentLoginProvider::Codex,
            state: self.state,
            credential_id: Some(self.credential_id.clone()),
            generation: self.generation,
            checked_at: None,
            installed_at: self.installed_at.clone(),
            installation_id: None,
            expires_at: None,
            earlier_selection: EarlierSelection,
            last_use: self.last_use,
            last_use_at: self.last_use_at.clone(),
            resets_at: self.resets_at.clone(),
            run_id: None,
            ended_at: None,
            source: None,
        }
    }
}

pub(crate) const MAXIMUM_LOGINS: usize = 256;

pub(crate) fn valid_codex_login_readiness(entries: &[CodexLoginReadiness]) -> bool {
    let mut ids = BTreeSet::new();
    entries.len() <= MAXIMUM_LOGINS
        && entries.iter().all(|entry| {
            useful_support::valid_typed_id(&entry.credential_id, "agl_")
                && ids.insert(entry.credential_id.as_str())
                && entry.state.held_by_login()
                && (entry.state != AgentLoginState::Ready || entry.generation.is_some())
                && entry.generation.is_some() == entry.installed_at.is_some()
                && entry
                    .generation
                    .is_none_or(|generation| generation > 0 && i64::try_from(generation).is_ok())
                && entry.installed_at.as_deref().is_none_or(valid_timestamp)
                && entry.last_use.is_some() == entry.last_use_at.is_some()
                && (entry.last_use.is_none() || entry.generation.is_some())
                && entry.last_use_at.as_deref().is_none_or(valid_timestamp)
                && entry.resets_at.as_deref().is_none_or(|at| {
                    entry.last_use == Some(AgentLoginUse::Exhausted) && valid_timestamp(at)
                })
        })
}

/// What the runner reports about a sign-in without its directory or credentials.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignInReadiness {
    pub id: String,
    pub generation: u64,
    pub state: SignInState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub login_expires_at: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use: Option<AgentLoginUse>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use_at: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub resets_at: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignInState {
    SignedIn,
    SignedOut,
}

impl SignInState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignedIn => "signed_in",
            Self::SignedOut => "signed_out",
        }
    }
}

impl SignInReadiness {
    pub fn failure_code_at(&self, now: OffsetDateTime) -> Option<&'static str> {
        if self.state == SignInState::SignedOut {
            return Some("signed_out");
        }
        match self.last_use {
            Some(AgentLoginUse::Refused) => Some("refused"),
            Some(AgentLoginUse::Exhausted)
                if self
                    .resets_at
                    .as_deref()
                    .and_then(parse_rfc3339)
                    .is_none_or(|at| at > now) =>
            {
                Some("exhausted")
            }
            _ => None,
        }
    }
}

pub(crate) const MAXIMUM_SIGN_INS: usize = 256;

pub(crate) fn valid_sign_in_readiness(entries: &[SignInReadiness]) -> bool {
    let mut ids = BTreeSet::new();
    entries.len() <= MAXIMUM_SIGN_INS
        && entries.iter().all(|entry| {
            useful_support::valid_typed_id(&entry.id, "rsi_")
                && ids.insert(entry.id.as_str())
                && entry.generation > 0
                && i64::try_from(entry.generation).is_ok()
                && entry.login_expires_at.as_deref().is_none_or(|expires_at| {
                    entry.state == SignInState::SignedIn && valid_timestamp(expires_at)
                })
                && entry.last_use.is_some() == entry.last_use_at.is_some()
                && entry.last_use_at.as_deref().is_none_or(valid_timestamp)
                && entry.resets_at.as_deref().is_none_or(|resets_at| {
                    entry.last_use == Some(AgentLoginUse::Exhausted) && valid_timestamp(resets_at)
                })
        })
}

/// Whether the runner's service environment selects the declared provider.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclarationState {
    Found,
    NotFound,
}

/// What the runner learned and last checked about a declared host credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DeclarationReadiness {
    pub id: String,
    pub cloud_provider: ClaudeCodeCloudProvider,
    pub state: DeclarationState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use: Option<AgentLoginUse>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use_at: Option<String>,
}

impl DeclarationReadiness {
    pub fn fails_readiness(&self) -> bool {
        self.state == DeclarationState::NotFound || self.last_use == Some(AgentLoginUse::Refused)
    }
}

pub(crate) fn valid_declaration_readiness(declarations: &[DeclarationReadiness]) -> bool {
    declarations.len() <= ClaudeCodeCloudProvider::ALL.len()
        && declarations.iter().enumerate().all(|(index, entry)| {
            useful_support::valid_typed_id(&entry.id, "hcd_")
                && entry.last_use.is_some() == entry.last_use_at.is_some()
                && entry.last_use_at.as_deref().is_none_or(valid_timestamp)
                && declarations[..index].iter().all(|previous| {
                    previous.id != entry.id && previous.cloud_provider != entry.cloud_provider
                })
        })
}

/// Why a check of an installed login gave no answer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLoginCheckCause {
    /// The coding agent's program was not found, or not in the supported
    /// range, when the runner started.
    ProgramUnavailable,
    /// The program or the login could not be read or started.
    StartFailed,
    /// The program did not end the turn within the check's bound.
    TimedOut,
    /// The turn ended with a harness error other than `unauthorized`.
    HarnessError,
}

impl AgentLoginCheckCause {
    /// The cause's name on the wire and in telemetry.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProgramUnavailable => "program_unavailable",
            Self::StartFailed => "start_failed",
            Self::TimedOut => "timed_out",
            Self::HarnessError => "harness_error",
        }
    }
}

/// An installed login whose check in the setup gave no answer, with
/// why.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnansweredCheck {
    pub provider: AgentLoginProvider,
    pub cause: AgentLoginCheckCause,
}

/// The `synced` answer: the readiness the setup recorded, each login whose
/// check in that setup gave no answer, and the credential mode the setup
/// went by, none where it went by none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncedAgentLogins {
    pub readiness: AgentLoginReadiness,
    pub unanswered_checks: Vec<UnansweredCheck>,
    pub credential_mode: Option<CredentialMode>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Response {
    Status(StatusSnapshot),
    Reloaded { credential_id: String },
    Drained,
    AgentLoginsSynced(SyncedAgentLogins),
    Error(ControlError),
}

#[derive(Serialize)]
#[serde(untagged)]
enum EncodedResponse<'a> {
    Status {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        outcome: &'static str,
        status: &'a StatusSnapshot,
    },
    Drained {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        outcome: &'static str,
    },
    Reloaded {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        outcome: &'static str,
        #[serde(rename = "credentialId")]
        credential_id: &'a str,
    },
    AgentLoginsSynced {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        outcome: &'static str,
        #[serde(rename = "credentials")]
        agent_logins: &'a AgentLoginReadiness,
        #[serde(rename = "unansweredChecks", skip_serializing_if = "<[_]>::is_empty")]
        unanswered_checks: &'a [UnansweredCheck],
        #[serde(rename = "credentialMode", skip_serializing_if = "Option::is_none")]
        credential_mode: Option<CredentialMode>,
    },
    Error {
        #[serde(rename = "schemaVersion")]
        schema_version: u8,
        outcome: &'static str,
        error: ControlError,
    },
}

// A member present in a closed answer must have its stated type, null refused, even
// when another outcome would allow that member to be absent.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DecodedResponse {
    schema_version: u8,
    outcome: String,
    #[serde(default, deserialize_with = "present")]
    status: Option<StatusSnapshot>,
    #[serde(default, deserialize_with = "present")]
    credential_id: Option<String>,
    #[serde(rename = "credentials", default, deserialize_with = "present")]
    agent_logins: Option<AgentLoginReadiness>,
    #[serde(default, deserialize_with = "present")]
    unanswered_checks: Option<Vec<UnansweredCheck>>,
    #[serde(default, deserialize_with = "present")]
    credential_mode: Option<CredentialMode>,
    #[serde(default, deserialize_with = "present")]
    error: Option<ControlError>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ProtocolFailure {
    Invalid,
    Oversized,
}

impl fmt::Display for ProtocolFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Runner Serve control protocol is invalid")
    }
}

impl std::error::Error for ProtocolFailure {}

pub(crate) fn decode_request(bytes: &[u8]) -> Result<ControlRequest, ControlError> {
    let request = request_object(bytes)?;
    match request.get("operation").and_then(serde_json::Value::as_str) {
        Some("status") => Ok(ControlRequest::Operation(Operation::Status)),
        Some("drain_registration") => Ok(ControlRequest::Operation(Operation::DrainRegistration)),
        Some("reload_credential") => Ok(ControlRequest::Operation(Operation::ReloadCredential)),
        Some("sync_credentials") => Ok(ControlRequest::Operation(Operation::SyncAgentLogins)),
        Some("overview") => Ok(ControlRequest::Overview),
        // An `assignment` request with a member it does not admit is
        // `invalid_request`.
        Some("assignment") => assignment_query(&request)
            .map(ControlRequest::Assignment)
            .ok_or(ControlError::InvalidRequest),
        // `all` is a JSON boolean, and nothing else is admitted.
        Some("kept") => prune_scope(&request).map(ControlRequest::Kept),
        Some("prune") => prune_scope(&request).map(ControlRequest::Prune),
        _ => Err(ControlError::InvalidRequest),
    }
}

/// One request line's object, once it holds exactly the members its operation admits and
/// names this version: `schemaVersion` and `operation`, for `assignment` also
/// `assignmentId` and, optionally, `run` and `step`, and for `kept` and `prune` also `all`.
fn request_object(
    bytes: &[u8],
) -> Result<serde_json::Map<String, serde_json::Value>, ControlError> {
    if bytes.len() > REQUEST_LIMIT
        || bytes.last() != Some(&b'\n')
        || bytes[..bytes.len() - 1].contains(&b'\n')
    {
        return Err(ControlError::InvalidRequest);
    }
    let serde_json::Value::Object(object) = serde_json::from_slice(&bytes[..bytes.len() - 1])
        .map_err(|_| ControlError::InvalidRequest)?
    else {
        return Err(ControlError::InvalidRequest);
    };
    let (required, optional): (&[&str], &[&str]) =
        match object.get("operation").and_then(serde_json::Value::as_str) {
            Some("assignment") => (
                &["schemaVersion", "operation", "assignmentId"],
                &["run", "step"],
            ),
            Some("kept" | "prune") => (&["schemaVersion", "operation", "all"], &[]),
            _ => (&["schemaVersion", "operation"], &[]),
        };
    if !required.iter().all(|key| object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(ControlError::InvalidRequest);
    }
    let version = object
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64)
        .ok_or(ControlError::InvalidRequest)?;
    if version != 1 {
        return Err(ControlError::UnsupportedVersion);
    }
    Ok(object)
}

/// The query of an `assignment` request whose members are the ones it admits.
fn assignment_query(
    request: &serde_json::Map<String, serde_json::Value>,
) -> Option<AssignmentQuery> {
    let assignment_id = request
        .get("assignmentId")?
        .as_str()
        .filter(|id| super::validation::valid_typed_id(id, "asn_"))?
        .to_owned();
    let run = match request.get("run") {
        None => Vec::new(),
        Some(serde_json::Value::Array(elements)) if elements.len() <= MAXIMUM_RUN_PATH => elements
            .iter()
            .map(requested_run_element)
            .collect::<Option<Vec<_>>>()?,
        Some(_) => return None,
    };
    let step = match request.get("step") {
        None => None,
        Some(step) => Some(step.as_str().filter(|step| is_identifier(step))?.to_owned()),
    };
    Some(AssignmentQuery {
        assignment_id,
        run,
        step,
    })
}

/// One level of a requested child run's path: exactly `step`, an optional `item` and
/// `ordinal`, each number within the bound the engine puts on it.
fn requested_run_element(element: &serde_json::Value) -> Option<OverviewRunElement> {
    let element = element.as_object()?;
    if element
        .keys()
        .any(|key| !matches!(key.as_str(), "step" | "item" | "ordinal"))
    {
        return None;
    }
    let number = |value: &serde_json::Value| {
        value
            .as_u64()
            .filter(|number| *number <= MAXIMUM_RUN_NUMBER)
    };
    let item = match element.get("item") {
        None => None,
        Some(item) => Some(number(item)?),
    };
    Some(OverviewRunElement {
        step: element
            .get("step")?
            .as_str()
            .filter(|step| is_identifier(step))?
            .to_owned(),
        item,
        ordinal: number(element.get("ordinal")?)?,
    })
}

pub(crate) fn encode_request(operation: Operation) -> Vec<u8> {
    encode_operation(match operation {
        Operation::Status => "status",
        Operation::DrainRegistration => "drain_registration",
        Operation::ReloadCredential => "reload_credential",
        Operation::SyncAgentLogins => "sync_credentials",
    })
}

/// The `overview` request, which a client asks for by name and `Operation` does not
/// carry.
pub(crate) fn encode_overview_request() -> Vec<u8> {
    encode_operation("overview")
}

fn encode_operation(operation: &str) -> Vec<u8> {
    let mut request = format!(r#"{{"schemaVersion":1,"operation":"{operation}"}}"#).into_bytes();
    request.push(b'\n');
    request
}

pub(crate) fn encode_response(response: &Response) -> Result<Vec<u8>, ProtocolFailure> {
    let value = match response {
        Response::Status(status) => EncodedResponse::Status {
            schema_version: 1,
            outcome: "ok",
            status,
        },
        Response::Drained => EncodedResponse::Drained {
            schema_version: 1,
            outcome: "drained",
        },
        Response::Reloaded { credential_id } => EncodedResponse::Reloaded {
            schema_version: 1,
            outcome: "reloaded",
            credential_id,
        },
        Response::AgentLoginsSynced(synced) => EncodedResponse::AgentLoginsSynced {
            schema_version: 1,
            outcome: "synced",
            agent_logins: &synced.readiness,
            unanswered_checks: &synced.unanswered_checks,
            credential_mode: synced.credential_mode,
        },
        Response::Error(error) => EncodedResponse::Error {
            schema_version: 1,
            outcome: "error",
            error: *error,
        },
    };
    let mut bytes = serde_json::to_vec(&value).map_err(|_| ProtocolFailure::Invalid)?;
    bytes.push(b'\n');
    if bytes.len() > RESPONSE_LIMIT {
        return Err(ProtocolFailure::Oversized);
    }
    Ok(bytes)
}

/// The JSON of one answer line: at most `limit` bytes, ending in its only LF.
fn answer_json(bytes: &[u8], limit: usize) -> Result<&[u8], ProtocolFailure> {
    match bytes.split_last() {
        Some((b'\n', json)) if bytes.len() <= limit && !json.contains(&b'\n') => Ok(json),
        _ => Err(ProtocolFailure::Invalid),
    }
}

pub(crate) fn decode_response(bytes: &[u8]) -> Result<Response, ProtocolFailure> {
    let response: DecodedResponse = serde_json::from_slice(answer_json(bytes, RESPONSE_LIMIT)?)
        .map_err(|_| ProtocolFailure::Invalid)?;
    if response.schema_version != 1 {
        return Err(ProtocolFailure::Invalid);
    }
    match (
        response.outcome.as_str(),
        response.status,
        response.credential_id,
        response.agent_logins,
        response.unanswered_checks,
        response.credential_mode,
        response.error,
    ) {
        ("ok", Some(status), None, None, None, None, None) if valid_status(&status) => {
            Ok(Response::Status(status))
        }
        ("drained", None, None, None, None, None, None) => Ok(Response::Drained),
        ("reloaded", None, Some(credential_id), None, None, None, None)
            if super::validation::valid_typed_id(&credential_id, "rrc_") =>
        {
            Ok(Response::Reloaded { credential_id })
        }
        ("synced", None, None, Some(readiness), unanswered_checks, credential_mode, None)
            if valid_readiness(&readiness)
                && unanswered_checks
                    .as_deref()
                    .is_none_or(valid_unanswered_checks) =>
        {
            Ok(Response::AgentLoginsSynced(SyncedAgentLogins {
                readiness,
                unanswered_checks: unanswered_checks.unwrap_or_default(),
                credential_mode,
            }))
        }
        ("error", None, None, None, None, None, Some(error)) => Ok(Response::Error(error)),
        _ => Err(ProtocolFailure::Invalid),
    }
}

/// A `synced` answer's unanswered checks, when it carries the member: at
/// least one, each of a different installable provider.
fn valid_unanswered_checks(checks: &[UnansweredCheck]) -> bool {
    let mut providers = BTreeSet::new();
    !checks.is_empty()
        && checks
            .iter()
            .all(|check| !check.provider.is_brokered() && providers.insert(check.provider))
}

fn valid_status(status: &StatusSnapshot) -> bool {
    super::validation::valid_typed_id(&status.boot_id, "rbt_")
        && status
            .current_credential_id
            .as_deref()
            .is_none_or(|value| super::validation::valid_typed_id(value, "rrc_"))
        && status
            .pending_credential_id
            .as_deref()
            .is_none_or(|value| super::validation::valid_typed_id(value, "rrc_"))
        && status.assignment_counts.total().is_some()
        && valid_held_runs(&status.held_runs)
        && status
            .last_connected_at
            .as_deref()
            .is_none_or(valid_timestamp)
        && status.agent_logins.as_ref().is_none_or(valid_readiness)
        && status.log_path.as_deref().is_none_or(valid_host_path)
        && status
            .disk
            .as_ref()
            .is_none_or(|disk| valid_disk_reading(&disk.path, &disk.read_at))
}

/// The longest host path an answer may carry, in characters.
const MAXIMUM_HOST_PATH: usize = 4096;

/// A host path an answer carries, the log's or the disk's: an absolute path of at most
/// `MAXIMUM_HOST_PATH` characters.
fn valid_host_path(path: &str) -> bool {
    path.starts_with('/') && path.chars().count() <= MAXIMUM_HOST_PATH
}

/// A disk reading's path and time, as the status and the overview carry them.
fn valid_disk_reading(path: &str, read_at: &str) -> bool {
    valid_host_path(path) && valid_timestamp(read_at)
}

/// The most runs a status may list, the most assignments a runner holds.
const MAXIMUM_HELD_RUNS: usize = 128;

/// A status's held runs: at most `MAXIMUM_HELD_RUNS`, each a run's ID listed once.
fn valid_held_runs(held_runs: &[HeldRun]) -> bool {
    let mut run_ids = BTreeSet::new();
    held_runs.len() <= MAXIMUM_HELD_RUNS
        && held_runs.iter().all(|held| {
            super::validation::valid_typed_id(&held.run_id, "run_")
                && run_ids.insert(held.run_id.as_str())
                && held
                    .waiting_for_cloud_since
                    .as_deref()
                    .is_none_or(valid_timestamp)
        })
}

/// The most providers a readiness may list, as in `runner-credentials-v3`.
const MAXIMUM_PROVIDERS: usize = 16;

fn valid_readiness(readiness: &AgentLoginReadiness) -> bool {
    let mut providers = BTreeSet::new();
    valid_timestamp(&readiness.updated_at)
        && readiness.providers.len() <= MAXIMUM_PROVIDERS
        && readiness
            .providers
            .iter()
            .all(|entry| providers.insert(entry.provider) && valid_provider_readiness(entry))
        && valid_declaration_readiness(&readiness.declarations)
        && valid_sign_in_readiness(&readiness.sign_ins)
        && valid_codex_login_readiness(&readiness.logins)
}

fn valid_provider_readiness(entry: &ProviderReadiness) -> bool {
    if entry.provider.is_brokered() {
        return valid_grant_readiness(entry);
    }
    entry.state.held_by_login()
        && entry.credential_id.is_none()
        && entry.generation.is_none()
        && entry.installed_at.is_none()
        && entry.installation_id.is_none()
        && entry.expires_at.is_none()
        && entry.run_id.is_none()
        && entry.ended_at.is_none()
        && entry.source != Some(CredentialSource::OrgIntegration)
        && entry.last_use.is_none()
        && entry.last_use_at.is_none()
        && entry.resets_at.is_none()
        && entry.checked_at.as_deref().is_none_or(valid_timestamp)
}

/// An OAuth provider's entry: a state such an entry holds, with the
/// generation, the expiry and exactly one of the grant and, on `github`'s
/// entry alone, the installation exactly when `delivered`, a run and
/// an end only beside a check time, `source` `org_integration` on `github`'s
/// entry alone, and none of an agent login's members. The source and the
/// kind of the ID are not tied: a switch during the run records the new ID
/// beside the admission's source.
fn valid_grant_readiness(entry: &ProviderReadiness) -> bool {
    let github = entry.provider == AgentLoginProvider::Github;
    let issued = match (
        &entry.credential_id,
        &entry.installation_id,
        entry.generation,
        &entry.expires_at,
    ) {
        (None, None, None, None) => false,
        (Some(grant_id), None, Some(generation), Some(expires_at)) => {
            if !super::validation::valid_typed_id(grant_id, "pgr_")
                || generation == 0
                || !valid_timestamp(expires_at)
            {
                return false;
            }
            true
        }
        (None, Some(installation_id), Some(generation), Some(expires_at)) => {
            if !github
                || !super::validation::valid_typed_id(installation_id, "ghi_")
                || generation == 0
                || !valid_timestamp(expires_at)
            {
                return false;
            }
            true
        }
        _ => return false,
    };
    entry.state.held_by_grant()
        && issued == (entry.state == AgentLoginState::Ready)
        && entry.installed_at.is_none()
        && entry.last_use.is_none()
        && entry.last_use_at.is_none()
        && entry.resets_at.is_none()
        && entry.checked_at.as_deref().is_none_or(valid_timestamp)
        && entry
            .run_id
            .as_deref()
            .is_none_or(|value| super::validation::valid_typed_id(value, "run_"))
        && entry.ended_at.as_deref().is_none_or(valid_timestamp)
        && (entry.checked_at.is_some() || (entry.run_id.is_none() && entry.ended_at.is_none()))
        && (entry.source.is_none() || entry.run_id.is_some())
        && (github || entry.source != Some(CredentialSource::OrgIntegration))
}

fn valid_timestamp(value: &str) -> bool {
    parse_rfc3339(value).is_some()
}

/// A vocabulary word of the open `overview` answer: the word this release knows, or the
/// string as received. Either is written as the plain word.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OpenWord<T> {
    Known(T),
    Unknown(String),
}

impl<T> From<T> for OpenWord<T> {
    fn from(known: T) -> Self {
        Self::Known(known)
    }
}

impl<T: Serialize> Serialize for OpenWord<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Known(known) => known.serialize(serializer),
            Self::Unknown(word) => serializer.serialize_str(word),
        }
    }
}

impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for OpenWord<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::IntoDeserializer;
        let word = String::deserialize(deserializer)?;
        let known: Result<T, serde::de::value::Error> =
            T::deserialize(word.as_str().into_deserializer());
        Ok(known.map_or(Self::Unknown(word), Self::Known))
    }
}

/// An overview entry's phase, as the assignment counts name it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentPhase {
    Preparing,
    Accepted,
    Running,
    Waiting,
    Finishing,
    Reporting,
}

/// The state of a step running now.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveStepState {
    Starting,
    Running,
    CapturingOutputs,
    /// The step's recovery handler runs; only a single-workflow run reports it.
    Recovering,
    Cancelling,
}

/// What the serving process is doing, from what it holds in memory. Open at every
/// level: a member this release does not know is dropped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub runner: OverviewRunner,
    /// The serving process's newest disk reading, absent while it has
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<OverviewDisk>,
    pub connection: OverviewConnection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_credential_id: Option<String>,
    #[serde(
        rename = "credentials",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub agent_logins: Option<OverviewAgentLogins>,
    pub assignment_counts: OverviewCounts,
    /// The runner's reports Cloud has not yet acknowledged.
    pub unacknowledged_reports: u64,
    pub assignments: Vec<OverviewAssignment>,
    /// The entries left out past the bound.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub assignments_omitted: u64,
    /// The assignments that ended in this process and that the runner holds no longer,
    /// newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_assignments: Vec<OverviewRecentAssignment>,
    /// The recent assignments left out past the bound.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub recent_assignments_omitted: u64,
    /// The runner's own events, newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<OverviewEvent>,
    /// The events left out past the bound.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub events_omitted: u64,
}

/// How an assignment's run ended, the word its `runner.run` record ends with as
/// `um.run.result`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunResult {
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
    Aborted,
    Rejected,
    Fenced,
}

/// An assignment that ended in this process and that the runner holds no
/// longer.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewRecentAssignment {
    pub assignment_id: String,
    pub run_id: String,
    pub workflow_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub result: OpenWord<RunResult>,
    /// The root's chosen outcome, when a tree run exited with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interruption_cause: Option<String>,
    /// When the run ended, or when the runner gave the offer up if it never ran.
    pub ended_at: String,
    /// How long the runner had held the assignment then.
    pub held_milliseconds: u64,
}

/// The kind of one of the runner's own events.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerEventKind {
    Connected,
    ConnectionFailed,
    CredentialReloaded,
    CredentialReloadFailed,
    AgentLoginsSetUp,
    RunContinued,
    WorkspacesFound,
    ObservationRefused,
    TelemetryDropped,
    DiskSpaceLow,
    DiskSpaceRecovered,
    DiskLowOfferDeclined,
    DiskReclaimed,
    DiskReclaimShort,
    Stopping,
}

/// What asked for an agent-login setup.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLoginSetupCause {
    Schedule,
    Sync,
    Admission,
}

/// How an agent-login setup ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentLoginSetupResult {
    Finished,
    RunnerBusy,
    Failed,
}

/// One of the runner's own events: one flat shape whose facts are optional members, so a
/// reader keeps a kind it does not know with the members it knows.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewEvent {
    pub at: String,
    pub kind: OpenWord<RunnerEventKind>,
    /// How many times in a row the event happened; absent reads as once.
    #[serde(default = "once")]
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<OpenWord<ConnectionFailure>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_in_milliseconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OpenWord<ControlError>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_cause: Option<OpenWord<AgentLoginSetupCause>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_result: Option<OpenWord<AgentLoginSetupResult>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspaces: Option<u64>,
    /// The space available on the work root's disk, of a `disk_space_low`,
    /// `disk_space_recovered` or `disk_reclaim_short`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    /// The minimum the disk fell below, of a `disk_space_low` or `disk_reclaim_short`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_free_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_cause: Option<OpenWord<DiskReclaimCause>>,
}

const fn once() -> u64 {
    1
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewRunner {
    pub runner_id: String,
    pub boot_id: String,
    pub version: String,
    pub uptime_milliseconds: u64,
    pub process_state: OpenWord<ProcessState>,
    /// The time left of the stop's bound, while the process is stopping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_time_left_milliseconds: Option<u64>,
}

/// The disk reading as the status snapshot gives it, open like every overview type.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewDisk {
    /// The absolute path read, the work root.
    pub path: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub minimum_free_bytes: u64,
    /// Whether `available_bytes` is below `minimum_free_bytes`.
    pub low: bool,
    /// When the read ended, RFC 3339.
    pub read_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewConnection {
    pub state: OpenWord<ConnectionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<OpenWord<ConnectionFailure>>,
    /// The failed attempts since the last connection, while backing off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts_since_connected: Option<u64>,
    /// The time until the next attempt, while backing off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_in_milliseconds: Option<u64>,
}

/// Each provider's readiness with the members `status` gives.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewAgentLogins {
    pub updated_at: String,
    pub providers: Vec<OverviewProviderReadiness>,
    pub logins: Vec<CodexLoginReadiness>,
}

impl From<AgentLoginReadiness> for OverviewAgentLogins {
    fn from(readiness: AgentLoginReadiness) -> Self {
        Self {
            updated_at: readiness.updated_at,
            logins: readiness.logins,
            providers: readiness
                .providers
                .into_iter()
                .map(OverviewProviderReadiness::Known)
                .collect(),
        }
    }
}

/// A provider's entry in an overview: the entry this release reads as its own, or else
/// the provider and state as received.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum OverviewProviderReadiness {
    Known(ProviderReadiness),
    Unknown { provider: String, state: String },
}

impl<'de> Deserialize<'de> for OverviewProviderReadiness {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        if let Ok(entry) = ProviderReadiness::deserialize(&value)
            && valid_provider_readiness(&entry)
        {
            return Ok(Self::Known(entry));
        }
        let word = |member: &str| value.get(member).and_then(serde_json::Value::as_str);
        match (word("provider"), word("state")) {
            (Some(provider), Some(state)) => Ok(Self::Unknown {
                provider: provider.to_owned(),
                state: state.to_owned(),
            }),
            _ => Err(serde::de::Error::custom(
                "a credential entry without its provider and state",
            )),
        }
    }
}

/// The six assignment counts; a count absent reads as zero.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewCounts {
    #[serde(default)]
    pub preparing: u64,
    #[serde(default)]
    pub accepted: u64,
    #[serde(default)]
    pub running: u64,
    #[serde(default)]
    pub waiting: u64,
    #[serde(default)]
    pub finishing: u64,
    #[serde(default)]
    pub reporting: u64,
}

impl OverviewCounts {
    pub fn total(self) -> Option<u64> {
        self.preparing
            .checked_add(self.accepted)?
            .checked_add(self.running)?
            .checked_add(self.waiting)?
            .checked_add(self.finishing)?
            .checked_add(self.reporting)
    }
}

/// One assignment the runner holds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewAssignment {
    pub assignment_id: String,
    pub run_id: String,
    pub attempt_number: u64,
    pub workflow_path: String,
    pub phase: OpenWord<AssignmentPhase>,
    /// `working` or `waiting` as `status` lists the held run; absent once it has ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<OpenWord<HeldRunState>>,
    /// The time since the runner took the offer.
    pub held_milliseconds: u64,
    pub continues_earlier_attempt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<Vec<StepPathPart>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<OverviewWait>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_wait: Option<OverviewCloudWait>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub running_steps: Vec<OverviewRunningStep>,
    /// The running steps left out past the 16 listed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub running_steps_omitted: u64,
}

/// One part of a position or a wait's step: a step ID or an element number.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum StepPathPart {
    Name(String),
    Number(u64),
}

/// The wait a tree run's resume loop last read; `kind` is the engine's word.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewWait {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub step: Vec<StepPathPart>,
}

/// The earliest current wait for Cloud and the steps waiting to start on a credential.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewCloudWait {
    pub since: String,
    pub steps: Vec<OverviewCloudWaitStep>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewCloudWaitStep {
    pub workflow_path: String,
    pub step: String,
}

/// A step running now, named by its run's path, its run's attempt and its ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewRunningStep {
    pub run: Vec<OverviewRunElement>,
    pub run_attempt: u64,
    pub step: String,
    pub state: OpenWord<LiveStepState>,
}

/// One level of a child run's path: the `workflow` step, its fan-out element and the
/// child's ordinal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewRunElement {
    pub step: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<u64>,
    pub ordinal: u64,
}

/// What an `overview` request is answered: the overview, or the closed error the
/// serving process refused it with, `invalid_request` from an earlier release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OverviewAnswer {
    Overview(Box<Overview>),
    Refused(ControlError),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecodedOverview {
    schema_version: u8,
    outcome: String,
    #[serde(default)]
    overview: Option<Overview>,
    #[serde(default)]
    error: Option<ControlError>,
}

const OVERVIEW_SCHEMA_VERSION: u8 = 2;

/// Writes an `overview` answer within `OVERVIEW_RESPONSE_LIMIT`.
pub(crate) fn encode_overview_response(overview: &Overview) -> Result<Vec<u8>, ProtocolFailure> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct EncodedOverview<'a> {
        schema_version: u8,
        outcome: &'static str,
        overview: &'a Overview,
    }

    open_answer_bytes(&EncodedOverview {
        schema_version: OVERVIEW_SCHEMA_VERSION,
        outcome: "overview",
        overview,
    })
}

/// One large answer's line within `OVERVIEW_RESPONSE_LIMIT`, the LF included.
fn open_answer_bytes(answer: &impl Serialize) -> Result<Vec<u8>, ProtocolFailure> {
    let mut bytes = serde_json::to_vec(answer).map_err(|_| ProtocolFailure::Invalid)?;
    bytes.push(b'\n');
    if bytes.len() > OVERVIEW_RESPONSE_LIMIT {
        return Err(ProtocolFailure::Oversized);
    }
    Ok(bytes)
}

/// Reads the answer to an `overview` request by its
/// `outcome`.
pub(crate) fn decode_overview_response(bytes: &[u8]) -> Result<OverviewAnswer, ProtocolFailure> {
    let response: DecodedOverview =
        serde_json::from_slice(answer_json(bytes, OVERVIEW_RESPONSE_LIMIT)?)
            .map_err(|_| ProtocolFailure::Invalid)?;
    match (
        response.schema_version,
        response.outcome.as_str(),
        response.overview,
        response.error,
    ) {
        (OVERVIEW_SCHEMA_VERSION, "overview", Some(overview), _) if valid_overview(&overview) => {
            Ok(OverviewAnswer::Overview(Box::new(overview)))
        }
        (1, "error", _, Some(error)) => Ok(OverviewAnswer::Refused(error)),
        _ => Err(ProtocolFailure::Invalid),
    }
}

/// The most entries an overview lists: the 128 assignments a runner holds and the
/// ended ones still reporting beside them.
pub(crate) const MAXIMUM_OVERVIEW_ASSIGNMENTS: usize = 256;
/// The most running steps an overview entry lists, which the writer cuts to and the reader
/// refuses past.
pub(crate) const MAXIMUM_RUNNING_STEPS: usize = 16;
/// The most entries an overview's recent assignments and its events each list: more
/// than the writer keeps, so a later change of what it keeps does not break this
/// release's reader.
const MAXIMUM_OVERVIEW_HISTORY: usize = 256;

fn valid_overview(overview: &Overview) -> bool {
    let typed = |value: &str, prefix| super::validation::valid_typed_id(value, prefix);
    let typed_if =
        |value: &Option<String>, prefix| value.as_deref().is_none_or(|value| typed(value, prefix));
    let mut assignment_ids = BTreeSet::new();
    typed(&overview.runner.runner_id, "rnr_")
        && typed(&overview.runner.boot_id, "rbt_")
        && overview
            .disk
            .as_ref()
            .is_none_or(|disk| valid_disk_reading(&disk.path, &disk.read_at))
        && overview
            .connection
            .last_connected_at
            .as_deref()
            .is_none_or(valid_timestamp)
        && typed_if(&overview.current_credential_id, "rrc_")
        && typed_if(&overview.pending_credential_id, "rrc_")
        && overview
            .agent_logins
            .as_ref()
            .is_none_or(|readiness| valid_codex_login_readiness(&readiness.logins))
        && overview.assignment_counts.total().is_some()
        && overview.assignments.len() <= MAXIMUM_OVERVIEW_ASSIGNMENTS
        && overview.assignments.iter().all(|entry| {
            valid_overview_entry(entry) && assignment_ids.insert(entry.assignment_id.as_str())
        })
        && overview.recent_assignments.len() <= MAXIMUM_OVERVIEW_HISTORY
        && overview.recent_assignments.iter().all(|entry| {
            typed(&entry.assignment_id, "asn_")
                && typed(&entry.run_id, "run_")
                && valid_timestamp(&entry.ended_at)
        })
        && overview.events.len() <= MAXIMUM_OVERVIEW_HISTORY
        && overview.events.iter().all(|event| {
            valid_timestamp(&event.at)
                && event.count >= 1
                && typed_if(&event.run_id, "run_")
                && typed_if(&event.assignment_id, "asn_")
                && typed_if(&event.credential_id, "rrc_")
        })
}

/// An entry an overview or an assignment answer may hold.
fn valid_overview_entry(entry: &OverviewAssignment) -> bool {
    super::validation::valid_typed_id(&entry.assignment_id, "asn_")
        && super::validation::valid_typed_id(&entry.run_id, "run_")
        && entry.running_steps.len() <= MAXIMUM_RUNNING_STEPS
        && entry
            .cloud_wait
            .as_ref()
            .is_none_or(|wait| valid_timestamp(&wait.since))
}

/// The deepest child run a request or an answer names: a run path holds at most 16
/// levels, as the overview's running steps do.
pub(crate) const MAXIMUM_RUN_PATH: usize = 16;
/// The engine's bound on a fan-out element and a child ordinal.
const MAXIMUM_RUN_NUMBER: u64 = 2_147_483_647;
/// The most steps an assignment answer lists, the rest counted in `stepsOmitted`.
pub(crate) const WRITTEN_ASSIGNMENT_STEPS: usize = 1_024;
/// The most steps the reader admits: more than the writer lists, so a later change of
/// what it lists does not break this release's reader.
pub(crate) const MAXIMUM_ASSIGNMENT_STEPS: usize = 4_096;
/// The most records of a `step_records` log the reader admits: more than a step's ring
/// holds.
pub(crate) const MAXIMUM_LOG_RECORDS: usize = 16_384;
/// The most child runs an assignment answer lists of one step, the earlier ones counted
/// in `childRunsOmitted`.
pub(crate) const WRITTEN_CHILD_RUNS: usize = 64;
/// The most child runs of one step the reader admits.
pub(crate) const MAXIMUM_CHILD_RUNS: usize = 256;
/// The most bytes of a retained output or of the run log an assignment answer
/// gives.
pub(crate) const LOG_WINDOW_BYTES: u64 = 262_144;

/// What an `assignment` request asks for: one held assignment, the child run `run` names,
/// the root when it is empty, and the step whose output is wanted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentQuery {
    pub assignment_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub run: Vec<OverviewRunElement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
}

/// One assignment the runner holds, its run as the run directory says and the output of a
/// step or the end of the run log. Open at every level: a member this release does not
/// know is dropped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentDetail {
    /// The entry `overview` lists for the assignment.
    pub entry: OverviewAssignment,
    /// The run read, present while the assignment runs or waits and its run directory
    /// read whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<AssignmentRun>,
    /// Absent while the assignment has no run log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<AssignmentLog>,
}

/// The run an assignment answer reads: the root, or the child run the request named.
/// Every vocabulary is the engine's word as it wrote it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentRun {
    /// The child run asked for; empty for the root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<OverviewRunElement>,
    pub workflow_path: String,
    /// The run record's state: `running`, `waiting` or `exited`.
    pub state: String,
    pub attempts: u64,
    /// The run record's outcome, once it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// The newest attempt's number and state.
    pub attempt_number: u64,
    pub attempt_state: String,
    /// The root wait record's kind, start and step while the run waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<OverviewWait>,
    /// The newest attempt's steps then finalizers, in the definition's presentation order.
    pub steps: Vec<AssignmentStep>,
    /// The steps left out past the bound.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub steps_omitted: u64,
}

/// One step or finalizer of the newest attempt. Exactly one of `command`, `agent` and
/// `workflow` says what it runs, as the workflow declares it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentStep {
    pub id: String,
    /// `step` or `finalizer`.
    pub role: String,
    /// The workflow format's word: `cmd`, `agent` or `workflow`.
    pub kind: String,
    /// The step's direct dependencies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    pub state: String,
    pub failure_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// The time since the start of a step in flight, or to the last finish among a settled
    /// step's invocations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_milliseconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<AssignmentCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AssignmentAgent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<AssignmentWorkflow>,
    /// Each declared output and whether the attempt committed it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<AssignmentOutput>,
    /// A `workflow` step's child runs in the engine's order, the last of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub child_runs: Vec<AssignmentChildRun>,
    /// The earlier child runs left out.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub child_runs_omitted: u64,
}

/// What a `cmd` step runs; `cwd` is the declared one, never resolved against the host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentCommand {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// What an `agent` step runs: its profile and that profile's harness, model and effort.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentAgent {
    pub profile: String,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
}

/// What a `workflow` step runs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentWorkflow {
    pub file: String,
}

/// A declared output of a step and whether the attempt committed it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentOutput {
    pub name: String,
    pub kind: String,
    pub committed: bool,
}

/// A child run of a `workflow` step: its ordinal, a fan-out's element, the child record's
/// state and its outcome once exited.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentChildRun {
    pub ordinal: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<u64>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// Where an assignment answer's log comes from.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentLogSource {
    /// The retained output of a settled step's newest invocation that retained any.
    Step,
    /// The end of the assignment's `tree-run.log`.
    RunLog,
    /// A single-workflow assignment's named step's newest records.
    StepRecords,
}

/// The output of a named settled step, the end of the run log, or a single-workflow
/// assignment's named step's newest records. A `step` log carries `step`, and the
/// invocation's ID and streams when it retained output; a `run_log` log carries `text`
/// and `omittedBytes`; a `step_records` log carries `step`, `records` and the older
/// records' count and bytes when it names a step of the run.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentLog {
    pub source: OpenWord<AssignmentLogSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<AssignmentLogStream>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<AssignmentLogStream>,
    /// The step's earlier invocations that retained output.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub earlier_invocations_omitted: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The run log's bytes before `text`, or the older records' bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted_bytes: Option<u64>,
    /// The step's newest whole records in the order observed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<AssignmentLogRecord>,
    /// The step's older records left out.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted_records: u64,
}

/// One record of a step's output: `stdout` or `stderr` for a command, the engine's word
/// for an agent's, the record made visible, and whether it is a piece the output was
/// split into. Open: a member this release does not know is dropped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentLogRecord {
    pub source: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub continuation: bool,
}

/// One retained stream of a step's invocation: the record's retained and discarded counts,
/// the end of the retained file as text and the bytes of the file before it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentLogStream {
    pub retained_bytes: u64,
    pub discarded_bytes: u64,
    pub omitted_bytes: u64,
    pub text: String,
}

/// What an `assignment` request is answered: the assignment, `assignment_not_held` for an
/// assignment the runner neither holds nor still reports, or the closed error the serving
/// process refused it with, `invalid_request` from an earlier release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssignmentAnswer {
    Assignment(Box<AssignmentDetail>),
    NotHeld,
    Refused(ControlError),
}

/// The error word of the answer to an assignment the runner does not hold.
const ASSIGNMENT_NOT_HELD: &str = "assignment_not_held";

/// Writes the `assignment` request for `query`, refused past `REQUEST_LIMIT`.
pub(crate) fn encode_assignment_request(
    query: &AssignmentQuery,
) -> Result<Vec<u8>, ProtocolFailure> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct EncodedAssignmentRequest<'a> {
        schema_version: u8,
        operation: &'static str,
        #[serde(flatten)]
        query: &'a AssignmentQuery,
    }

    let mut bytes = serde_json::to_vec(&EncodedAssignmentRequest {
        schema_version: 1,
        operation: "assignment",
        query,
    })
    .map_err(|_| ProtocolFailure::Invalid)?;
    bytes.push(b'\n');
    if bytes.len() > REQUEST_LIMIT {
        return Err(ProtocolFailure::Oversized);
    }
    Ok(bytes)
}

/// Writes an `assignment` answer within `OVERVIEW_RESPONSE_LIMIT`.
pub(crate) fn encode_assignment_response(
    detail: &AssignmentDetail,
) -> Result<Vec<u8>, ProtocolFailure> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct EncodedAssignment<'a> {
        schema_version: u8,
        outcome: &'static str,
        assignment: &'a AssignmentDetail,
    }

    open_answer_bytes(&EncodedAssignment {
        schema_version: 1,
        outcome: "assignment",
        assignment: detail,
    })
}

/// The answer to an `assignment` request for an assignment the runner neither holds nor
/// still reports.
pub(crate) fn encode_assignment_not_held() -> Vec<u8> {
    let mut bytes =
        format!(r#"{{"schemaVersion":1,"outcome":"error","error":"{ASSIGNMENT_NOT_HELD}"}}"#)
            .into_bytes();
    bytes.push(b'\n');
    bytes
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecodedAssignment {
    schema_version: u8,
    outcome: String,
    #[serde(default)]
    assignment: Option<AssignmentDetail>,
    #[serde(default)]
    error: Option<String>,
}

/// Reads the answer to an `assignment` request by its `outcome`.
pub(crate) fn decode_assignment_response(
    bytes: &[u8],
) -> Result<AssignmentAnswer, ProtocolFailure> {
    let response: DecodedAssignment =
        serde_json::from_slice(answer_json(bytes, OVERVIEW_RESPONSE_LIMIT)?)
            .map_err(|_| ProtocolFailure::Invalid)?;
    if response.schema_version != 1 {
        return Err(ProtocolFailure::Invalid);
    }
    match (
        response.outcome.as_str(),
        response.assignment,
        response.error,
    ) {
        ("assignment", Some(detail), _) if valid_assignment(&detail) => {
            Ok(AssignmentAnswer::Assignment(Box::new(detail)))
        }
        ("error", _, Some(word)) if word == ASSIGNMENT_NOT_HELD => Ok(AssignmentAnswer::NotHeld),
        ("error", _, Some(word)) => {
            use serde::de::IntoDeserializer;
            let error: Result<ControlError, serde::de::value::Error> =
                ControlError::deserialize(word.as_str().into_deserializer());
            error
                .map(AssignmentAnswer::Refused)
                .map_err(|_| ProtocolFailure::Invalid)
        }
        _ => Err(ProtocolFailure::Invalid),
    }
}

fn valid_assignment(detail: &AssignmentDetail) -> bool {
    valid_overview_entry(&detail.entry)
        && detail.run.as_ref().is_none_or(|run| {
            run.path.len() <= MAXIMUM_RUN_PATH
                && run.steps.len() <= MAXIMUM_ASSIGNMENT_STEPS
                && run
                    .steps
                    .iter()
                    .all(|step| step.child_runs.len() <= MAXIMUM_CHILD_RUNS)
        })
        && detail
            .log
            .as_ref()
            .is_none_or(|log| log.records.len() <= MAXIMUM_LOG_RECORDS)
}

/// What a `kept` or a `prune` request covers: the kept-run bounds in force, or every kept
/// workspace and every cache file, its request's `all`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PruneScope {
    Bounds,
    All,
}

impl PruneScope {
    const fn all(self) -> bool {
        matches!(self, Self::All)
    }
}

/// The scope of a `kept` or `prune` request whose members are the ones it admits: `all`
/// is a JSON boolean.
fn prune_scope(
    request: &serde_json::Map<String, serde_json::Value>,
) -> Result<PruneScope, ControlError> {
    match request.get("all") {
        Some(serde_json::Value::Bool(true)) => Ok(PruneScope::All),
        Some(serde_json::Value::Bool(false)) => Ok(PruneScope::Bounds),
        _ => Err(ControlError::InvalidRequest),
    }
}

/// The `kept` request for `scope`.
pub(crate) fn encode_kept_request(scope: PruneScope) -> Vec<u8> {
    encode_scoped_operation("kept", scope)
}

/// The `prune` request for `scope`.
pub(crate) fn encode_prune_request(scope: PruneScope) -> Vec<u8> {
    encode_scoped_operation("prune", scope)
}

fn encode_scoped_operation(operation: &str, scope: PruneScope) -> Vec<u8> {
    let all = scope.all();
    let mut request =
        format!(r#"{{"schemaVersion":1,"operation":"{operation}","all":{all}}}"#).into_bytes();
    request.push(b'\n');
    request
}

/// The kept-run bounds in force, each `None` when that bound is off. Both members are
/// required, null where the bound is off.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeptRunsBounds {
    #[serde(deserialize_with = "Option::deserialize")]
    pub maximum_age_days: Option<u64>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub maximum_total_bytes: Option<u64>,
}

/// Why a workspace was kept, the words of the service's retention reason.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptReason {
    Succeeded,
    Released,
    Failed,
    Cancelled,
    Interrupted,
    ArtifactDeliveryFailed,
    OutcomeUnknown,
    ProcessStopFailed,
    CredentialTeardownFailed,
    ReleaseWorkerUnavailable,
}

/// What a prune would do with a kept workspace now.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptWorkspaceState {
    Kept,
    Due,
    InUse,
    Failed,
}

/// The bound that chooses a kept directory: its age, the kept total, or an operator's
/// `all`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptBound {
    Age,
    TotalSize,
    Operator,
}

/// One kept workspace: its run directories, the newest attempt's first, and that
/// attempt's IDs when its records give them. `bytes` is present exactly when `state` is
/// `kept` or `due`, and `bound` exactly when it is `due`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeptWorkspace {
    pub directories: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub reason: KeptReason,
    pub age_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    pub state: KeptWorkspaceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<KeptBound>,
}

/// What lies at a build cache's `path`: a directory measured, or why nothing there can
/// be evicted.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptCacheState {
    Measured,
    Missing,
    NotADirectory,
    Unreadable,
    Protected,
}

/// One build cache the configuration names. `bytes` and `dueBytes` are present exactly
/// when it is `measured`, `dueBytes` at most `bytes`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeptCache {
    pub path: String,
    pub maximum_bytes: u64,
    pub state: KeptCacheState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub due_bytes: Option<u64>,
}

/// The `kept` report: the bounds in force, the kept workspaces with the ones cut counted
/// in `workspacesOmitted`, the build caches, and the bytes a prune would free in all, the
/// omitted workspaces included.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeptReport {
    pub all: bool,
    pub kept_runs: KeptRunsBounds,
    pub workspaces: Vec<KeptWorkspace>,
    pub workspaces_omitted: u64,
    pub build_caches: Vec<KeptCache>,
    pub due_bytes: u64,
}

/// What became of a run directory a prune chose.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrunedOutcome {
    Removed,
    Failed,
}

/// One run directory a prune removed or failed to remove, with its attempt's IDs when its
/// records give them, its bytes and the bound that chose it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PrunedDirectory {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub bytes: u64,
    pub bound: KeptBound,
    pub result: PrunedOutcome,
}

/// One build cache a prune evicted from: the files and bytes removed, the files it could
/// not remove, and the bytes the cache still occupies.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PrunedCache {
    pub path: String,
    pub maximum_bytes: u64,
    pub removed_files: u64,
    pub removed_bytes: u64,
    pub failed_files: u64,
    pub bytes: u64,
}

/// The `pruned` result: whether the pass finished, the directories with the ones cut
/// counted in `directoriesOmitted`, `failedDirectories` counting every failed one, the
/// omitted ones included, the caches, and the bytes removed in all.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PruneReport {
    pub all: bool,
    pub complete: bool,
    pub directories: Vec<PrunedDirectory>,
    pub directories_omitted: u64,
    pub failed_directories: u64,
    pub build_caches: Vec<PrunedCache>,
    pub removed_bytes: u64,
}

/// What a `kept` request is answered: the report, or the closed error the serving
/// process refused it with, `invalid_request` from an earlier release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeptAnswer {
    Kept(Box<KeptReport>),
    Refused(ControlError),
}

/// What a `prune` request is answered: the result, or the closed error the serving
/// process refused it with, `runner_busy` while a held run is working or
/// `invalid_request` from an earlier release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PruneAnswer {
    Pruned(Box<PruneReport>),
    Refused(ControlError),
}

/// The most workspaces a `kept` report and directories a `pruned` result list to a
/// reader, the rest counted as omitted.
pub(crate) const MAXIMUM_KEPT_ENTRIES: usize = 4_096;
/// The most build caches either lists, the most a configuration
/// names.
const MAXIMUM_KEPT_CACHES: usize = 16;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EncodedKept<'a> {
    schema_version: u8,
    outcome: &'static str,
    kept: &'a KeptReport,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EncodedPruned<'a> {
    schema_version: u8,
    outcome: &'static str,
    pruned: &'a PruneReport,
}

/// Writes a `kept` answer within `OVERVIEW_RESPONSE_LIMIT`.
pub(crate) fn encode_kept_response(report: &KeptReport) -> Result<Vec<u8>, ProtocolFailure> {
    open_answer_bytes(&EncodedKept {
        schema_version: 1,
        outcome: "kept",
        kept: report,
    })
}

/// Writes a `pruned` answer within `OVERVIEW_RESPONSE_LIMIT`.
pub(crate) fn encode_prune_response(report: &PruneReport) -> Result<Vec<u8>, ProtocolFailure> {
    open_answer_bytes(&EncodedPruned {
        schema_version: 1,
        outcome: "pruned",
        pruned: report,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DecodedKept {
    schema_version: u8,
    outcome: String,
    #[serde(default)]
    kept: Option<KeptReport>,
    #[serde(default)]
    error: Option<ControlError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DecodedPruned {
    schema_version: u8,
    outcome: String,
    #[serde(default)]
    pruned: Option<PruneReport>,
    #[serde(default)]
    error: Option<ControlError>,
}

/// Reads the answer to a `kept` request by its `outcome`.
pub(crate) fn decode_kept_response(bytes: &[u8]) -> Result<KeptAnswer, ProtocolFailure> {
    let response: DecodedKept =
        serde_json::from_slice(answer_json(bytes, OVERVIEW_RESPONSE_LIMIT)?)
            .map_err(|_| ProtocolFailure::Invalid)?;
    match (
        response.schema_version,
        response.outcome.as_str(),
        response.kept,
        response.error,
    ) {
        (1, "kept", Some(report), None) if valid_kept_report(&report) => {
            Ok(KeptAnswer::Kept(Box::new(report)))
        }
        (1, "error", None, Some(error)) => Ok(KeptAnswer::Refused(error)),
        _ => Err(ProtocolFailure::Invalid),
    }
}

/// Reads the answer to a `prune` request by its `outcome`.
pub(crate) fn decode_prune_response(bytes: &[u8]) -> Result<PruneAnswer, ProtocolFailure> {
    let response: DecodedPruned =
        serde_json::from_slice(answer_json(bytes, OVERVIEW_RESPONSE_LIMIT)?)
            .map_err(|_| ProtocolFailure::Invalid)?;
    match (
        response.schema_version,
        response.outcome.as_str(),
        response.pruned,
        response.error,
    ) {
        (1, "pruned", Some(report), None) if valid_prune_report(&report) => {
            Ok(PruneAnswer::Pruned(Box::new(report)))
        }
        (1, "error", None, Some(error)) => Ok(PruneAnswer::Refused(error)),
        _ => Err(ProtocolFailure::Invalid),
    }
}

/// A path on the runner host a `kept` or `pruned` answer names: absolute.
fn valid_kept_path(path: &str) -> bool {
    path.starts_with('/')
}

/// An attempt's three IDs, all of them typed or none of them.
fn valid_attempt_ids(
    assignment_id: Option<&str>,
    run_id: Option<&str>,
    attempt_id: Option<&str>,
) -> bool {
    let typed = |value: &str, prefix| super::validation::valid_typed_id(value, prefix);
    match (assignment_id, run_id, attempt_id) {
        (None, None, None) => true,
        (Some(assignment_id), Some(run_id), Some(attempt_id)) => {
            typed(assignment_id, "asn_") && typed(run_id, "run_") && typed(attempt_id, "atm_")
        }
        _ => false,
    }
}

fn valid_kept_report(report: &KeptReport) -> bool {
    report
        .kept_runs
        .maximum_age_days
        .is_none_or(|days| (1..=3_650).contains(&days))
        && report.kept_runs.maximum_total_bytes != Some(0)
        && report.workspaces.len() <= MAXIMUM_KEPT_ENTRIES
        && report.workspaces.iter().all(valid_kept_workspace)
        && report.build_caches.len() <= MAXIMUM_KEPT_CACHES
        && report.build_caches.iter().all(valid_kept_cache)
}

fn valid_kept_workspace(workspace: &KeptWorkspace) -> bool {
    use KeptWorkspaceState::{Due, Failed, InUse, Kept};
    !workspace.directories.is_empty()
        && workspace
            .directories
            .iter()
            .all(|directory| valid_kept_path(directory))
        && valid_attempt_ids(
            workspace.assignment_id.as_deref(),
            workspace.run_id.as_deref(),
            workspace.attempt_id.as_deref(),
        )
        && matches!(
            (workspace.state, workspace.bytes, workspace.bound),
            (Kept, Some(_), None) | (Due, Some(_), Some(_)) | (InUse | Failed, None, None)
        )
}

fn valid_kept_cache(cache: &KeptCache) -> bool {
    valid_kept_path(&cache.path)
        && cache.maximum_bytes > 0
        && match (cache.state, cache.bytes, cache.due_bytes) {
            (KeptCacheState::Measured, Some(bytes), Some(due_bytes)) => due_bytes <= bytes,
            (KeptCacheState::Measured, _, _) => false,
            (_, bytes, due_bytes) => bytes.is_none() && due_bytes.is_none(),
        }
}

fn valid_prune_report(report: &PruneReport) -> bool {
    report.directories.len() <= MAXIMUM_KEPT_ENTRIES
        && report.directories.iter().all(|directory| {
            valid_kept_path(&directory.path)
                && valid_attempt_ids(
                    directory.assignment_id.as_deref(),
                    directory.run_id.as_deref(),
                    directory.attempt_id.as_deref(),
                )
        })
        && report.build_caches.len() <= MAXIMUM_KEPT_CACHES
        && report
            .build_caches
            .iter()
            .all(|cache| valid_kept_path(&cache.path) && cache.maximum_bytes > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_drain_round_trips_each_fixture_and_refuses_extra_members() {
        let request = overview_fixture("valid/drain-registration-request.json");
        let Ok(ControlRequest::Operation(operation)) = decode_request(&request) else {
            panic!("drain request refused");
        };
        assert_eq!(encode_request(operation), request);
        for path in [
            "valid/drained-response.json",
            "valid/drain-credential-refused-response.json",
            "valid/drain-not-served-response.json",
            "valid/cloud-unreachable-response.json",
            "valid/drain-failed-response.json",
        ] {
            let fixture = overview_fixture(path);
            let answer = decode_response(&fixture).unwrap();
            assert_eq!(encode_response(&answer).unwrap(), fixture, "{path}");
        }
        assert_eq!(
            decode_request(&overview_fixture(
                "invalid/drain-registration-request-extra-member.json"
            )),
            Err(ControlError::InvalidRequest)
        );
        assert_eq!(
            decode_response(&overview_fixture(
                "invalid/drained-response-extra-member.json"
            )),
            Err(ProtocolFailure::Invalid)
        );
    }

    #[test]
    fn protocol_is_closed_and_lf_delimited() {
        assert_eq!(
            decode_request(b"{\"schemaVersion\":1,\"operation\":\"status\"}\n"),
            Ok(ControlRequest::Operation(Operation::Status))
        );
        assert_eq!(
            decode_request(b"{\"schemaVersion\":2,\"operation\":\"status\"}\n"),
            Err(ControlError::UnsupportedVersion)
        );
        for request in [
            b"{\"schemaVersion\":1,\"operation\":\"other\"}\n".as_slice(),
            b"{\"schemaVersion\":1,\"operation\":\"status\",\"path\":\"/tmp/x\"}\n",
            b"{\"schemaVersion\":1,\"operation\":\"status\"}",
            b"{}\n",
        ] {
            assert_eq!(decode_request(request), Err(ControlError::InvalidRequest));
        }
    }

    #[test]
    fn request_and_response_bounds_include_the_lf_delimiter() {
        let mut request = encode_request(Operation::Status);
        request.splice(
            request.len() - 1..request.len() - 1,
            std::iter::repeat_n(b' ', REQUEST_LIMIT - request.len()),
        );
        assert_eq!(request.len(), REQUEST_LIMIT);
        assert_eq!(
            decode_request(&request),
            Ok(ControlRequest::Operation(Operation::Status))
        );
        request.insert(request.len() - 1, b' ');
        assert_eq!(decode_request(&request), Err(ControlError::InvalidRequest));

        let response = Response::Status(StatusSnapshot {
            process_state: ProcessState::Running,
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            uptime_milliseconds: 0,
            log_path: None,
            disk: None,
            connection_state: ConnectionState::Connecting,
            last_connected_at: None,
            current_credential_id: None,
            pending_credential_id: None,
            assignment_counts: AssignmentCounts::default(),
            last_connection_failure: None,
            agent_logins: None,
            held_runs: Vec::new(),
            credential_mode: None,
        });
        let mut encoded = encode_response(&response).unwrap();
        encoded.splice(
            encoded.len() - 1..encoded.len() - 1,
            std::iter::repeat_n(b' ', RESPONSE_LIMIT - encoded.len()),
        );
        assert_eq!(encoded.len(), RESPONSE_LIMIT);
        assert_eq!(decode_response(&encoded), Ok(response));
        encoded.insert(encoded.len() - 1, b' ');
        assert_eq!(decode_response(&encoded), Err(ProtocolFailure::Invalid));
    }

    // a runner that goes by no mode answers without the member, so a
    // `useful runner status` that predates it reads the answer.
    #[test]
    fn a_status_without_a_credential_mode_encodes_no_credential_mode_member() {
        let encoded = encode_response(&Response::Status(StatusSnapshot {
            process_state: ProcessState::Running,
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            uptime_milliseconds: 0,
            connection_state: ConnectionState::Connecting,
            last_connected_at: None,
            current_credential_id: None,
            pending_credential_id: None,
            assignment_counts: AssignmentCounts::default(),
            last_connection_failure: None,
            agent_logins: None,
            held_runs: Vec::new(),
            disk: None,
            log_path: None,
            credential_mode: None,
        }))
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(value["status"].get("credentialMode").is_none(), "{value}");
    }

    #[test]
    fn canonical_schema_accepts_only_valid_control_fixtures() {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let validator = control_validator();
        let fixtures = cli_root.join("tests/fixtures/runner-control/v1");
        for (kind, expected) in [("valid", true), ("invalid", false)] {
            for entry in std::fs::read_dir(fixtures.join(kind)).unwrap() {
                let path = entry.unwrap().path();
                let value: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                assert_eq!(validator.is_valid(&value), expected, "{}", path.display());
            }
        }
    }

    #[test]
    fn status_and_overview_round_trip_cloud_waits() {
        let status = overview_fixture("valid/status-cloud-wait-response.json");
        let answer = decode_response(&status).unwrap();
        assert_eq!(encode_response(&answer).unwrap(), status);

        let overview = overview_fixture("valid/overview-cloud-wait-response.json");
        let answer = decoded_overview(&overview);
        assert_eq!(encode_overview_response(&answer).unwrap(), overview);
    }

    // A snapshot of several held runs, one waiting, decodes with each nonzero count
    // and each run's state; a run in a state other than working or waiting is
    // refused.
    #[test]
    fn status_with_held_runs_decodes_and_an_unknown_held_run_state_is_refused() {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixtures = cli_root.join("tests/fixtures/runner-control/v1");
        let validator = control_validator();
        let read = |path: &str| std::fs::read(fixtures.join(path)).unwrap();

        let valid = read("valid/status-held-runs-response.json");
        assert!(validator.is_valid(&serde_json::from_slice(&valid).unwrap()));
        let Ok(Response::Status(status)) = decode_response(&valid) else {
            panic!("the held-runs snapshot did not decode");
        };
        assert_eq!(
            status.assignment_counts,
            AssignmentCounts {
                preparing: 1,
                waiting: 1,
                ..AssignmentCounts::default()
            }
        );
        assert_eq!(
            status.held_runs,
            [
                HeldRun {
                    run_id: "run_01k0z6r1w8f4jy2m7q9v3x5abp".to_owned(),
                    state: HeldRunState::Working,
                    waiting_for_cloud_since: None,
                },
                HeldRun {
                    run_id: "run_01k0z6r1w8f4jy2m7q9v3x5abq".to_owned(),
                    state: HeldRunState::Waiting,
                    waiting_for_cloud_since: None,
                },
            ]
        );
        assert_eq!(
            encode_response(&Response::Status(status.clone())).unwrap(),
            valid
        );
        let invalid = read("invalid/status-held-run-unknown-state.json");
        assert!(!validator.is_valid(&serde_json::from_slice(&invalid).unwrap()));
        assert_eq!(decode_response(&invalid), Err(ProtocolFailure::Invalid));

        // The same run listed twice, or a listed ID that is not a run's, is refused.
        let mut twice = status.clone();
        twice.held_runs[1].run_id = twice.held_runs[0].run_id.clone();
        let mut foreign = status;
        foreign.held_runs[0].run_id = "asn_01k0z6r1w8f4jy2m7q9v3x5abp".to_owned();
        for refused in [twice, foreign] {
            let encoded = encode_response(&Response::Status(refused)).unwrap();
            assert_eq!(decode_response(&encoded), Err(ProtocolFailure::Invalid));
        }
    }

    // The path of the log the process writes travels as an absolute path; a status whose
    // log path is relative or empty is refused.
    #[test]
    fn status_with_a_log_path_decodes_and_a_relative_or_empty_one_is_refused() {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixtures = cli_root.join("tests/fixtures/runner-control/v1");
        let read = |path: &str| std::fs::read(fixtures.join(path)).unwrap();

        let valid = read("valid/status-log-path-response.json");
        let Ok(Response::Status(status)) = decode_response(&valid) else {
            panic!("the log-path snapshot did not decode");
        };
        assert_eq!(
            status.log_path.as_deref(),
            Some("/var/lib/runner/logs/runner.log")
        );
        assert_eq!(
            encode_response(&Response::Status(status.clone())).unwrap(),
            valid
        );

        let relative = read("invalid/status-log-path-relative.json");
        assert_eq!(decode_response(&relative), Err(ProtocolFailure::Invalid));
        let empty = StatusSnapshot {
            log_path: Some(String::new()),
            ..status
        };
        let encoded = encode_response(&Response::Status(empty)).unwrap();
        assert_eq!(decode_response(&encoded), Err(ProtocolFailure::Invalid));
    }

    /// The reading the disk fixtures state.
    fn fixture_disk_reading() -> (String, u64, u64, u64, bool, String) {
        (
            "/var/lib/useful/runner/work".to_owned(),
            6_186_599,
            423_054_278_656,
            5_368_709_120,
            true,
            "2026-11-19T14:00:30Z".to_owned(),
        )
    }

    // The status snapshot's disk reading decodes and encodes back to its bytes; the
    // snapshot stays closed inside the reading, which carries an absolute path, and a
    // snapshot without one decodes with none.
    #[test]
    fn status_with_a_disk_reading_decodes_and_an_unknown_member_or_relative_path_is_refused() {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixtures = cli_root.join("tests/fixtures/runner-control/v1");
        let read = |path: &str| std::fs::read(fixtures.join(path)).unwrap();

        let valid = read("valid/status-disk-low-response.json");
        let Ok(Response::Status(status)) = decode_response(&valid) else {
            panic!("the disk snapshot did not decode");
        };
        let disk = status
            .disk
            .clone()
            .expect("the snapshot carries its reading");
        assert_eq!(
            (
                disk.path,
                disk.available_bytes,
                disk.total_bytes,
                disk.minimum_free_bytes,
                disk.low,
                disk.read_at,
            ),
            fixture_disk_reading()
        );
        assert_eq!(
            encode_response(&Response::Status(status.clone())).unwrap(),
            valid
        );

        assert_eq!(status.disk.as_ref().unwrap().reclaim_short, None);

        let short = read("valid/status-disk-reclaim-short-response.json");
        let Ok(Response::Status(short_status)) = decode_response(&short) else {
            panic!("the short reclaim snapshot did not decode");
        };
        assert_eq!(
            short_status.disk.as_ref().unwrap().reclaim_short,
            Some(DiskReclaimCause::StepsRunning)
        );
        assert_eq!(
            encode_response(&Response::Status(short_status)).unwrap(),
            short
        );

        for refused in [
            "invalid/status-disk-unknown-member.json",
            "invalid/status-disk-relative-path.json",
        ] {
            assert_eq!(
                decode_response(&read(refused)),
                Err(ProtocolFailure::Invalid),
                "{refused}"
            );
        }
        let mut unreadable_time = status;
        if let Some(disk) = unreadable_time.disk.as_mut() {
            disk.read_at = "yesterday".to_owned();
        }
        let encoded = encode_response(&Response::Status(unreadable_time)).unwrap();
        assert_eq!(decode_response(&encoded), Err(ProtocolFailure::Invalid));

        let Ok(Response::Status(idle)) = decode_response(&read("valid/status-idle-response.json"))
        else {
            panic!("the idle snapshot did not decode");
        };
        assert_eq!(idle.disk, None);
    }

    // The overview's disk reading decodes with what it states, a member of it this release
    // does not know dropped.
    #[test]
    fn an_overview_disk_reading_decodes_and_drops_a_member_it_does_not_know() {
        let overview = decoded_overview(&overview_fixture("valid/overview-disk-response.json"));
        let disk = overview.disk.expect("the overview carries its reading");
        assert_eq!(
            (
                disk.path,
                disk.available_bytes,
                disk.total_bytes,
                disk.minimum_free_bytes,
                disk.low,
                disk.read_at,
            ),
            fixture_disk_reading()
        );
        let idle = decoded_overview(&overview_fixture("valid/overview-idle-response.json"));
        assert_eq!(idle.disk, None);
    }

    fn readiness() -> AgentLoginReadiness {
        let brokered = |provider| ProviderReadiness {
            provider,
            state: AgentLoginState::NotDelivered,
            credential_id: None,
            generation: None,
            checked_at: None,
            installed_at: None,
            installation_id: None,
            expires_at: None,
            earlier_selection: EarlierSelection,
            last_use: None,
            last_use_at: None,
            resets_at: None,
            run_id: None,
            ended_at: None,
            source: None,
        };
        AgentLoginReadiness {
            logins: vec![CodexLoginReadiness {
                credential_id: "agl_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                generation: Some(3),
                installed_at: Some("2026-11-12T00:55:00Z".to_owned()),
                state: AgentLoginState::Ready,
                last_use: None,
                last_use_at: None,
                resets_at: None,
            }],
            sign_ins: Vec::new(),
            updated_at: "2026-11-12T01:00:00Z".to_owned(),
            declarations: Vec::new(),
            providers: vec![
                ProviderReadiness {
                    provider: AgentLoginProvider::Codex,
                    state: AgentLoginState::Ready,
                    credential_id: None,
                    generation: None,
                    checked_at: Some("2026-11-12T01:00:00Z".to_owned()),
                    installed_at: None,
                    installation_id: None,
                    expires_at: None,
                    earlier_selection: EarlierSelection,
                    last_use: None,
                    last_use_at: None,
                    resets_at: None,
                    run_id: None,
                    ended_at: None,
                    source: None,
                },
                brokered(AgentLoginProvider::Github),
                brokered(AgentLoginProvider::Gitlab),
                brokered(AgentLoginProvider::Linear),
            ],
        }
    }

    /// The `synced` answer carrying `readiness` and no unanswered check.
    fn synced(readiness: AgentLoginReadiness) -> Response {
        Response::AgentLoginsSynced(SyncedAgentLogins {
            readiness,
            unanswered_checks: Vec::new(),
            credential_mode: None,
        })
    }

    fn control_validator() -> jsonschema::Validator {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let schema: serde_json::Value = serde_json::from_slice(
            &std::fs::read(cli_root.join("schemas/runner-control-v1.schema.json")).unwrap(),
        )
        .unwrap();
        jsonschema::validator_for(&schema).unwrap()
    }

    #[test]
    fn sync_request_decodes_and_its_answer_is_closed_and_pathless() {
        let request = encode_request(Operation::SyncAgentLogins);
        assert_eq!(
            request,
            b"{\"schemaVersion\":1,\"operation\":\"sync_credentials\"}\n"
        );
        assert_eq!(
            decode_request(b"{\"schemaVersion\":1,\"operation\":\"sync_agent_logins\"}\n"),
            Err(ControlError::InvalidRequest)
        );
        assert_eq!(
            decode_request(&request),
            Ok(ControlRequest::Operation(Operation::SyncAgentLogins))
        );
        let validator = control_validator();
        let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
        assert!(validator.is_valid(&request));

        let response = synced(readiness());
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded), Ok(response));
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["outcome"], "synced");
        assert!(validator.is_valid(&value));

        let busy = encode_response(&Response::Error(ControlError::RunnerBusy)).unwrap();
        assert!(validator.is_valid(&serde_json::from_slice(&busy).unwrap()));

        // The control socket returns no path: an entry that names one is
        // neither valid nor decoded.
        value["credentials"]["providers"][0]["installedPath"] =
            serde_json::Value::from("/var/lib/um-runner/.runner-agent-login/codex/auth.json");
        assert!(!validator.is_valid(&value));
        let mut with_path = serde_json::to_vec(&value).unwrap();
        with_path.push(b'\n');
        assert_eq!(decode_response(&with_path), Err(ProtocolFailure::Invalid));
    }

    #[test]
    fn synced_readiness_fits_the_closed_answer_at_login_and_sign_in_capacity() {
        let timestamp = "2026-11-12T01:00:00.123456789+00:00";
        let sign_in = |index| SignInReadiness {
            id: format!("rsi_{index:026x}"),
            generation: i64::MAX as u64,
            state: SignInState::SignedIn,
            login_expires_at: Some(timestamp.to_owned()),
            last_use: Some(AgentLoginUse::Exhausted),
            last_use_at: Some(timestamp.to_owned()),
            resets_at: Some(timestamp.to_owned()),
        };
        let mut readiness = readiness();
        readiness.sign_ins = (0..MAXIMUM_SIGN_INS).map(sign_in).collect();
        readiness.logins = (0..MAXIMUM_LOGINS)
            .map(|index| CodexLoginReadiness {
                credential_id: format!("agl_{index:026x}"),
                generation: Some(i64::MAX as u64),
                state: AgentLoginState::Ready,
                installed_at: Some(timestamp.to_owned()),
                last_use: Some(AgentLoginUse::Exhausted),
                last_use_at: Some(timestamp.to_owned()),
                resets_at: Some(timestamp.to_owned()),
            })
            .collect();
        let response = synced(readiness.clone());
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded), Ok(response));

        let validator = control_validator();
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(validator.is_valid(&value));
        value["credentials"]["signIns"][0]["installedPath"] = "/private/sign-in".into();
        assert!(!validator.is_valid(&value));
        assert_eq!(
            decode_response(&encoded_value(&value)),
            Err(ProtocolFailure::Invalid)
        );

        readiness.sign_ins.push(sign_in(MAXIMUM_SIGN_INS));
        let encoded = encode_response(&synced(readiness)).unwrap();
        assert!(!validator.is_valid(&serde_json::from_slice(&encoded).unwrap()));
        assert_eq!(decode_response(&encoded), Err(ProtocolFailure::Invalid));
    }

    #[test]
    fn a_synced_answer_names_each_unanswered_check_by_provider_and_closed_cause() {
        let response = Response::AgentLoginsSynced(SyncedAgentLogins {
            readiness: readiness(),
            unanswered_checks: vec![UnansweredCheck {
                provider: AgentLoginProvider::Codex,
                cause: AgentLoginCheckCause::TimedOut,
            }],
            credential_mode: None,
        });
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded), Ok(response));
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            value["unansweredChecks"],
            serde_json::json!([{"provider": "codex", "cause": "timed_out"}])
        );

        // Absent when every check answered, and only then.
        let answered = encode_response(&synced(readiness())).unwrap();
        let answered: serde_json::Value = serde_json::from_slice(&answered).unwrap();
        assert!(answered.get("unansweredChecks").is_none(), "{answered}");
        for checks in [
            serde_json::json!([]),
            serde_json::json!([{"provider": "codex", "cause": "overloaded"}]),
            serde_json::json!([{"provider": "github", "cause": "timed_out"}]),
            serde_json::json!([
                {"provider": "codex", "cause": "timed_out"},
                {"provider": "codex", "cause": "start_failed"}
            ]),
            serde_json::json!([{"provider": "codex", "cause": "timed_out", "detail": "x"}]),
        ] {
            let mut invalid = answered.clone();
            invalid["unansweredChecks"] = checks;
            let mut bytes = serde_json::to_vec(&invalid).unwrap();
            bytes.push(b'\n');
            assert_eq!(
                decode_response(&bytes),
                Err(ProtocolFailure::Invalid),
                "{invalid}"
            );
        }
    }

    /// An OAuth provider's entry in `state`, holding the grant issued when
    /// it is `ready`.
    fn grant_entry(state: AgentLoginState) -> ProviderReadiness {
        let ready = state == AgentLoginState::Ready;
        ProviderReadiness {
            provider: AgentLoginProvider::Github,
            state,
            generation: ready.then_some(4),
            checked_at: Some("2026-11-12T01:00:00Z".to_owned()),
            installed_at: None,
            credential_id: ready.then(|| "pgr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
            installation_id: None,
            expires_at: ready.then(|| "2026-11-12T09:00:00Z".to_owned()),
            earlier_selection: EarlierSelection,
            last_use: None,
            last_use_at: None,
            resets_at: None,
            run_id: None,
            ended_at: None,
            source: None,
        }
    }

    /// Every state an OAuth provider's entry may hold.
    const GRANT_STATES: [AgentLoginState; 8] = [
        AgentLoginState::NotDelivered,
        AgentLoginState::Ready,
        AgentLoginState::NotAuthorized,
        AgentLoginState::Revoked,
        AgentLoginState::NeedsAttention,
        AgentLoginState::UnsupportedTarget,
        AgentLoginState::CloudUnavailable,
        AgentLoginState::InstallFailed,
    ];

    #[test]
    fn readiness_carries_each_oauth_entry_and_only_as_the_schema_admits_it() {
        let validator = control_validator();
        for state in GRANT_STATES {
            let mut readiness = readiness();
            readiness.providers[1] = grant_entry(state);
            let response = synced(readiness);
            let encoded = encode_response(&response).unwrap();
            assert_eq!(decode_response(&encoded), Ok(response), "{state:?}");
            let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            assert!(validator.is_valid(&value), "{value}");
        }
    }

    const RUN_ID: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abc";

    #[test]
    fn an_oauth_entry_carries_its_run_and_end_and_only_well_formed() {
        let validator = control_validator();
        let ended = ProviderReadiness {
            run_id: Some(RUN_ID.to_owned()),
            ended_at: Some("2026-11-12T01:05:00Z".to_owned()),
            ..grant_entry(AgentLoginState::Ready)
        };
        let mut carrying = readiness();
        carrying.providers[1] = ended.clone();
        let response = synced(carrying);
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded), Ok(response));
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(validator.is_valid(&value), "{value}");
        assert_eq!(value["credentials"]["providers"][1]["runId"], RUN_ID);
        assert_eq!(
            value["credentials"]["providers"][1]["endedAt"],
            "2026-11-12T01:05:00Z"
        );

        let codex = readiness().providers[0].clone();
        for (index, invalid) in [
            (
                1,
                ProviderReadiness {
                    run_id: Some("asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
                    ..ended.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    ended_at: Some("after the run".to_owned()),
                    ..ended.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    checked_at: None,
                    ended_at: None,
                    ..ended.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    checked_at: None,
                    run_id: None,
                    ..ended.clone()
                },
            ),
            // A source is an assignment's, so one with no run is
            // refused.
            (
                1,
                ProviderReadiness {
                    run_id: None,
                    ended_at: None,
                    source: Some(CredentialSource::Host),
                    ..ended.clone()
                },
            ),
            (
                0,
                ProviderReadiness {
                    run_id: Some(RUN_ID.to_owned()),
                    ..codex.clone()
                },
            ),
            (
                0,
                ProviderReadiness {
                    ended_at: Some("2026-11-12T01:05:00Z".to_owned()),
                    ..codex.clone()
                },
            ),
        ] {
            let mut readiness = readiness();
            readiness.providers[index] = invalid.clone();
            let encoded = encode_response(&synced(readiness)).unwrap();
            assert_eq!(
                decode_response(&encoded),
                Err(ProtocolFailure::Invalid),
                "{invalid:?}"
            );
        }
    }

    const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";

    /// `github` ready for the run `RUN_ID` with a token issued under the
    /// installation, with `source`.
    fn github_under_installation(source: CredentialSource) -> ProviderReadiness {
        ProviderReadiness {
            credential_id: None,
            installation_id: Some(INSTALLATION_ID.to_owned()),
            run_id: Some(RUN_ID.to_owned()),
            source: Some(source),
            ..grant_entry(AgentLoginState::Ready)
        }
    }

    #[test]
    fn githubs_entry_carries_its_connection_authorization_and_either_source() {
        let validator = control_validator();
        // The source and the ID's kind are the admission's and the token's
        // now, which a switch during the run sets apart.
        for github in [
            github_under_installation(CredentialSource::OrgIntegration),
            github_under_installation(CredentialSource::Credential),
            ProviderReadiness {
                run_id: Some(RUN_ID.to_owned()),
                source: Some(CredentialSource::OrgIntegration),
                ..grant_entry(AgentLoginState::Ready)
            },
        ] {
            let mut carrying = readiness();
            carrying.providers[1] = github.clone();
            let response = synced(carrying);
            let encoded = encode_response(&response).unwrap();
            assert_eq!(decode_response(&encoded), Ok(response), "{github:?}");
            let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            assert!(validator.is_valid(&value), "{value}");
        }

        let github = github_under_installation(CredentialSource::OrgIntegration);
        let codex = readiness().providers[0].clone();
        for (index, invalid) in [
            (
                1,
                ProviderReadiness {
                    provider: AgentLoginProvider::Gitlab,
                    source: Some(CredentialSource::Credential),
                    ..github.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    provider: AgentLoginProvider::Linear,
                    source: Some(CredentialSource::Credential),
                    ..github.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    credential_id: Some("pgr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
                    ..github.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    state: AgentLoginState::Revoked,
                    generation: None,
                    expires_at: None,
                    ..github.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    installation_id: Some("pgr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
                    ..github.clone()
                },
            ),
            (
                1,
                ProviderReadiness {
                    provider: AgentLoginProvider::Linear,
                    ..ProviderReadiness {
                        run_id: Some(RUN_ID.to_owned()),
                        source: Some(CredentialSource::OrgIntegration),
                        ..grant_entry(AgentLoginState::NotDelivered)
                    }
                },
            ),
            (
                0,
                ProviderReadiness {
                    source: Some(CredentialSource::OrgIntegration),
                    ..codex.clone()
                },
            ),
            (
                0,
                ProviderReadiness {
                    installation_id: Some(INSTALLATION_ID.to_owned()),
                    ..codex.clone()
                },
            ),
        ] {
            let mut readiness = readiness();
            readiness.providers[index] = invalid.clone();
            let encoded = encode_response(&synced(readiness)).unwrap();
            assert_eq!(
                decode_response(&encoded),
                Err(ProtocolFailure::Invalid),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn the_runner_reads_only_the_pinned_answers_the_schema_admits_of_an_installation() {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fixtures = cli_root.join("tests/fixtures/runner-control/v1");
        let validator = control_validator();
        let read = |path: &str| std::fs::read(fixtures.join(path)).unwrap();

        let valid = read("valid/status-org-integration-response.json");
        let Ok(Response::Status(status)) = decode_response(&valid) else {
            panic!("the org-integration snapshot did not decode");
        };
        let github = status
            .agent_logins
            .as_ref()
            .and_then(|readiness| {
                readiness
                    .providers
                    .iter()
                    .find(|entry| entry.provider == AgentLoginProvider::Github)
            })
            .unwrap();
        assert_eq!(
            (
                github.installation_id.as_deref(),
                github.credential_id.as_deref(),
                github.source,
            ),
            (
                Some(INSTALLATION_ID),
                None,
                Some(CredentialSource::OrgIntegration),
            )
        );
        // What the runner writes back, the schema accepts.
        let encoded = encode_response(&Response::Status(status)).unwrap();
        assert!(validator.is_valid(&serde_json::from_slice(&encoded).unwrap()));

        for invalid in [
            "invalid/brokered-credential-installation-on-gitlab.json",
            "invalid/brokered-credential-installation-on-linear.json",
            "invalid/brokered-entry-with-both-ids.json",
            "invalid/brokered-credential-installation-not-delivered.json",
            "invalid/brokered-credential-org-integration-on-linear.json",
            "invalid/credential-org-integration-on-codex.json",
        ] {
            let bytes = read(invalid);
            assert!(
                !validator.is_valid(&serde_json::from_slice(&bytes).unwrap()),
                "{invalid}"
            );
            assert_eq!(
                decode_response(&bytes),
                Err(ProtocolFailure::Invalid),
                "{invalid}"
            );
        }
    }

    #[test]
    fn readiness_is_refused_unless_each_entry_is_one_its_provider_holds() {
        let mut brokered_ready_without_grant = readiness();
        brokered_ready_without_grant.providers[1].state = AgentLoginState::Ready;
        let mut brokered_grant_not_ready = readiness();
        brokered_grant_not_ready.providers[1] = ProviderReadiness {
            state: AgentLoginState::Revoked,
            ..grant_entry(AgentLoginState::Ready)
        };
        let mut brokered_malformed_grant = readiness();
        brokered_malformed_grant.providers[1] = ProviderReadiness {
            credential_id: Some("agl_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
            ..grant_entry(AgentLoginState::Ready)
        };
        let mut brokered_agent_login_state = readiness();
        brokered_agent_login_state.providers[1] = grant_entry(AgentLoginState::ForeignLogin);
        let mut brokered_install = readiness();
        brokered_install.providers[1] = ProviderReadiness {
            installed_at: Some("2026-11-12T00:55:00Z".to_owned()),
            ..grant_entry(AgentLoginState::Ready)
        };
        let mut brokered_last_use_at = readiness();
        brokered_last_use_at.providers[1] = ProviderReadiness {
            last_use_at: Some("2026-11-12T00:58:00Z".to_owned()),
            ..grant_entry(AgentLoginState::Ready)
        };
        let mut codex_not_delivered = readiness();
        codex_not_delivered.providers[0] = ProviderReadiness {
            state: AgentLoginState::NotDelivered,
            credential_id: None,
            generation: None,
            checked_at: None,
            installed_at: None,
            ..codex_not_delivered.providers[0].clone()
        };
        let mut codex_needs_attention = readiness();
        codex_needs_attention.providers[0].state = AgentLoginState::NeedsAttention;
        let mut codex_grant = readiness();
        codex_grant.providers[0].credential_id = Some("pgr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned());
        let mut duplicate = readiness();
        duplicate.providers.push(duplicate.providers[1].clone());
        let mut generation_without_install = readiness();
        generation_without_install.logins[0].installed_at = None;
        let mut last_use_without_install = readiness();
        last_use_without_install.logins[0] = CodexLoginReadiness {
            state: AgentLoginState::NotAuthorized,
            generation: None,
            installed_at: None,
            last_use: Some(AgentLoginUse::Refused),
            last_use_at: Some("2026-11-12T00:58:00Z".to_owned()),
            ..last_use_without_install.logins[0].clone()
        };
        // A time is stated only with the last use it dates.
        let mut last_use_at_without_last_use = readiness();
        last_use_at_without_last_use.logins[0].last_use_at =
            Some("2026-11-12T00:58:00Z".to_owned());
        let mut reset_with_accepted = readiness();
        reset_with_accepted.logins[0].last_use = Some(AgentLoginUse::Accepted);
        reset_with_accepted.logins[0].resets_at = Some("2026-11-12T02:00:00Z".to_owned());
        for invalid in [
            brokered_ready_without_grant,
            brokered_grant_not_ready,
            brokered_malformed_grant,
            brokered_agent_login_state,
            brokered_install,
            brokered_last_use_at,
            codex_not_delivered,
            codex_needs_attention,
            codex_grant,
            duplicate,
            generation_without_install,
            last_use_without_install,
            last_use_at_without_last_use,
            reset_with_accepted,
        ] {
            let encoded = encode_response(&synced(invalid)).unwrap();
            assert_eq!(decode_response(&encoded), Err(ProtocolFailure::Invalid));
        }
    }

    #[test]
    fn an_oauth_entry_projects_like_an_agent_login_and_never_fails_readiness() {
        use AgentLoginState as S;
        use useful_support::NextAction as N;
        for (state, runner_state, next_action) in [
            (S::Ready, "ready", N::None),
            (S::NeedsAttention, "refused", N::Reconnect),
            (S::NotAuthorized, "not_delivered", N::None),
            (S::Revoked, "not_delivered", N::None),
            (S::UnsupportedTarget, "not_delivered", N::CheckTarget),
            (S::CloudUnavailable, "not_delivered", N::SyncRunner),
            (S::InstallFailed, "not_delivered", N::SyncRunner),
            (S::NotDelivered, "not_delivered", N::None),
        ] {
            let entry = grant_entry(state);
            assert_eq!(
                serde_json::to_value(entry.credential_status()).unwrap(),
                serde_json::json!({"runnerState": runner_state, "nextAction": next_action}),
                "{state:?}"
            );
            // One assignment's outcome, never the
            // runner's.
            assert_eq!(
                entry.failure_code_at(OffsetDateTime::UNIX_EPOCH),
                None,
                "{state:?}"
            );
            assert!(
                !entry.fails_readiness(OffsetDateTime::UNIX_EPOCH),
                "{state:?}"
            );
        }
        // An active grant token projects as ready. Grant tokens record no last use.
        let mut refused = grant_entry(S::Ready);
        refused.last_use = Some(AgentLoginUse::Refused);
        assert_eq!(
            serde_json::to_value(refused.credential_status()).unwrap()["runnerState"],
            "ready"
        );
    }

    #[test]
    fn an_ended_oauth_entry_that_was_ready_is_unverified_and_no_other_state_changes() {
        use useful_support::NextAction as N;
        for state in GRANT_STATES {
            let current = grant_entry(state);
            let mut ended = current.clone();
            ended.run_id = Some("run_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned());
            ended.ended_at = Some("2026-11-12T02:00:00Z".to_owned());
            if state == AgentLoginState::Ready {
                assert_eq!(
                    serde_json::to_value(current.credential_status()).unwrap(),
                    serde_json::json!({"runnerState": "ready", "nextAction": N::None})
                );
                // An ended assignment's token says nothing of the next one.
                assert_eq!(
                    serde_json::to_value(ended.credential_status()).unwrap(),
                    serde_json::json!({"runnerState": "unverified", "nextAction": N::None})
                );
            } else {
                assert_eq!(
                    ended.credential_status(),
                    current.credential_status(),
                    "{state:?}"
                );
            }
            assert_eq!(
                current.failure_code_at(OffsetDateTime::UNIX_EPOCH),
                None,
                "{state:?}"
            );
            assert_eq!(
                ended.failure_code_at(OffsetDateTime::UNIX_EPOCH),
                None,
                "{state:?}"
            );
        }
    }

    #[test]
    fn only_an_authorized_provider_that_is_not_ready_fails_readiness() {
        // `foreign_login` is authorized, or may be, and not ready, but the
        // host's own login is in use: it fails nothing.
        for (state, authorized_not_ready, fails) in [
            (AgentLoginState::Ready, false, false),
            (AgentLoginState::NotAuthorized, false, false),
            (AgentLoginState::Revoked, false, false),
            (AgentLoginState::NotDelivered, false, false),
            (AgentLoginState::ForeignLogin, true, false),
            (AgentLoginState::UnsupportedTarget, true, true),
            (AgentLoginState::StaleGeneration, true, true),
            (AgentLoginState::CloudUnavailable, true, true),
            (AgentLoginState::InstallFailed, true, true),
            (AgentLoginState::NeedsAttention, true, true),
        ] {
            assert_eq!(
                state.authorized_not_ready(),
                authorized_not_ready,
                "{state:?}"
            );
            assert_eq!(state.fails_readiness(), fails, "{state:?}");
        }
    }

    #[test]
    fn each_readiness_maps_to_one_runner_credential_state_and_next_action() {
        use AgentLoginState as S;
        use useful_support::NextAction as N;
        let accepted = Some(AgentLoginUse::Accepted);
        let refused = Some(AgentLoginUse::Refused);
        for (state, last_use, runner_state, next_action) in [
            (S::Ready, accepted, "ready", N::None),
            (S::Ready, None, "unverified", N::None),
            (S::Ready, refused, "refused", N::Reconnect),
            (S::InstallFailed, None, "not_delivered", N::SyncRunner),
            (S::StaleGeneration, None, "not_delivered", N::SyncRunner),
            (S::CloudUnavailable, None, "not_delivered", N::SyncRunner),
            (S::UnsupportedTarget, None, "not_delivered", N::CheckTarget),
            (S::NotAuthorized, None, "not_delivered", N::None),
            (S::Revoked, None, "not_delivered", N::None),
            (
                S::ForeignLogin,
                None,
                "not_delivered",
                N::ResolveServiceLogin,
            ),
            (S::NotDelivered, None, "not_delivered", N::None),
        ] {
            let entry = ProviderReadiness {
                provider: AgentLoginProvider::Codex,
                state,
                credential_id: None,
                generation: None,
                checked_at: None,
                installed_at: None,
                installation_id: None,
                expires_at: None,
                earlier_selection: EarlierSelection,
                last_use,
                last_use_at: None,
                resets_at: None,
                run_id: None,
                ended_at: None,
                source: None,
            };
            assert_eq!(
                serde_json::to_value(entry.credential_status()).unwrap(),
                serde_json::json!({"runnerState": runner_state, "nextAction": next_action}),
                "{state:?} {last_use:?}"
            );
            // The mapping keeps every next action fixed by the runner state.
            assert!(
                entry
                    .credential_status()
                    .runner_state
                    .fixed_next_action()
                    .is_none_or(|fixed| fixed == next_action),
                "{runner_state:?}"
            );
        }
    }

    #[test]
    fn a_ready_login_refused_at_its_last_use_fails_readiness() {
        let mut entry = readiness().providers[0].clone();
        for (last_use, code) in [
            (None, None),
            (Some(AgentLoginUse::Accepted), None),
            (Some(AgentLoginUse::Refused), Some("refused")),
        ] {
            entry.last_use = last_use;
            assert_eq!(
                entry.failure_code_at(OffsetDateTime::UNIX_EPOCH),
                code,
                "{last_use:?}"
            );
            assert_eq!(
                entry.fails_readiness(OffsetDateTime::UNIX_EPOCH),
                code.is_some(),
                "{last_use:?}"
            );
        }
        entry.state = AgentLoginState::InstallFailed;
        assert_eq!(
            entry.failure_code_at(OffsetDateTime::UNIX_EPOCH),
            Some("install_failed")
        );
    }

    #[test]
    fn a_ready_login_exhausted_at_its_last_use_fails_until_the_reset() {
        let now = parse_rfc3339("2026-11-12T01:00:00Z").unwrap();
        let mut entry = readiness().providers[0].clone();
        entry.last_use = Some(AgentLoginUse::Exhausted);
        for (reset, failure, state, next) in [
            (
                None,
                Some("exhausted"),
                RunnerCredentialState::Exhausted,
                NextAction::WaitForReset,
            ),
            (
                Some("2026-11-11T21:00:01-04:00"),
                Some("exhausted"),
                RunnerCredentialState::Exhausted,
                NextAction::WaitForReset,
            ),
            (
                Some("2026-11-12T01:00:00Z"),
                None,
                RunnerCredentialState::Unverified,
                NextAction::None,
            ),
            (
                Some("2026-11-12T00:59:59Z"),
                None,
                RunnerCredentialState::Unverified,
                NextAction::None,
            ),
        ] {
            entry.resets_at = reset.map(str::to_owned);
            assert_eq!(entry.failure_code_at(now), failure, "{reset:?}");
            assert_eq!(entry.fails_readiness(now), failure.is_some(), "{reset:?}");
            assert_eq!(
                entry.credential_status_at(now),
                CredentialStatus {
                    runner_state: state,
                    next_action: next
                },
                "{reset:?}"
            );
        }
    }

    #[test]
    fn a_provider_cloud_refuses_or_the_host_logs_in_for_never_fails_readiness() {
        use useful_support::NextAction as N;
        // An entry as a serving process answers it: one of an earlier
        // release may still say whether the provider was selected, which
        // changes nothing.
        let entry = |state: &str, selected: Option<bool>| {
            let mut entry = serde_json::json!({
                "provider": "claude_code",
                "state": state,
                "credentialId": "agl_01k0z6r1w8f4jy2m7q9v3x5abc",
                "checkedAt": "2026-11-12T01:00:00Z",
            });
            if let Some(selected) = selected {
                entry["selected"] = selected.into();
            }
            serde_json::from_value::<ProviderReadiness>(entry).unwrap()
        };
        for selected in [Some(true), Some(false), None] {
            // Cloud refuses the provider: no login is authorized for it.
            let refused = entry("not_authorized", selected);
            assert_eq!(
                serde_json::to_value(refused.credential_status()).unwrap(),
                serde_json::json!({"runnerState": "not_delivered", "nextAction": N::None}),
                "{selected:?}"
            );
            assert_eq!(
                refused.failure_code_at(OffsetDateTime::UNIX_EPOCH),
                None,
                "{selected:?}"
            );
            assert!(
                !refused.fails_readiness(OffsetDateTime::UNIX_EPOCH),
                "{selected:?}"
            );

            // The host's own login is in use.
            let host = entry("foreign_login", selected);
            assert_eq!(
                serde_json::to_value(host.credential_status()).unwrap(),
                serde_json::json!({"runnerState": "not_delivered", "nextAction": N::ResolveServiceLogin}),
                "{selected:?}"
            );
            assert_eq!(
                host.failure_code_at(OffsetDateTime::UNIX_EPOCH),
                None,
                "{selected:?}"
            );
            assert!(
                !host.fails_readiness(OffsetDateTime::UNIX_EPOCH),
                "{selected:?}"
            );
        }
    }

    #[test]
    fn status_reads_without_readiness_and_round_trips_with_it() {
        let without = b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0}}}\n";
        let Ok(Response::Status(status)) = decode_response(without) else {
            panic!("a status without readiness did not decode");
        };
        assert_eq!(status.agent_logins, None);
        assert_eq!(
            encode_response(&Response::Status(status.clone())).unwrap(),
            without
        );

        let response = Response::Status(StatusSnapshot {
            agent_logins: Some(readiness()),
            ..status
        });
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded), Ok(response));
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(control_validator().is_valid(&value));
        assert_eq!(value["status"]["credentials"]["logins"][0]["generation"], 3);

        // The last use, with its time, travels beside the state where the
        // document records it.
        let mut with_last_use = readiness();
        with_last_use.logins[0].last_use = Some(AgentLoginUse::Refused);
        with_last_use.logins[0].last_use_at = Some("2026-11-12T00:58:00Z".to_owned());
        let response = synced(with_last_use);
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded), Ok(response.clone()));
        let mut value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(control_validator().is_valid(&value), "{value}");
        assert_eq!(value["credentials"]["logins"][0]["lastUse"], "refused");
        assert_eq!(
            value["credentials"]["logins"][0]["lastUseAt"],
            "2026-11-12T00:58:00Z"
        );

        // A serving process of an earlier release still says whether the
        // provider was selected: its answer decodes, and the member is
        // written on none.
        assert!(
            value["credentials"]["providers"][0]
                .get("selected")
                .is_none()
        );
        value["credentials"]["providers"][0]["selected"] = true.into();
        assert!(control_validator().is_valid(&value), "{value}");
        let mut earlier = serde_json::to_vec(&value).unwrap();
        earlier.push(b'\n');
        assert_eq!(decode_response(&earlier), Ok(response.clone()));
        assert_eq!(encode_response(&response).unwrap(), encoded);
    }

    #[test]
    fn error_responses_carry_only_the_closed_control_error_set() {
        let closed = [
            (ControlError::InvalidRequest, "invalid_request"),
            (ControlError::UnsupportedVersion, "unsupported_version"),
            (ControlError::RunnerBusy, "runner_busy"),
            (ControlError::NotYetConnected, "not_yet_connected"),
            (ControlError::NoPendingCredential, "no_pending_credential"),
            (
                ControlError::PendingRegistrationMismatch,
                "pending_registration_mismatch",
            ),
            (
                ControlError::PendingAuthenticationFailed,
                "pending_authentication_failed",
            ),
            (
                ControlError::PendingProtocolFailed,
                "pending_protocol_failed",
            ),
            (
                ControlError::PendingConnectionFailed,
                "pending_connection_failed",
            ),
            (ControlError::StateUpdateFailed, "state_update_failed"),
            (
                ControlError::DrainCredentialRefused,
                "drain_credential_refused",
            ),
            (ControlError::DrainNotServed, "drain_not_served"),
            (ControlError::CloudUnreachable, "cloud_unreachable"),
            (ControlError::DrainFailed, "drain_failed"),
        ];
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let schema: serde_json::Value = serde_json::from_slice(
            &std::fs::read(cli_root.join("schemas/runner-control-v1.schema.json")).unwrap(),
        )
        .unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        let schema_codes = schema["$defs"]["errorResponse"]["properties"]["error"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|code| code.as_str().unwrap())
            .collect::<Vec<_>>();
        // `assignment_not_held` answers only an `assignment` request, whose reader alone
        // knows it.
        assert_eq!(
            schema_codes,
            closed
                .iter()
                .map(|(_, code)| *code)
                .chain(["assignment_not_held"])
                .collect::<Vec<_>>()
        );
        for (error, code) in closed {
            let encoded = encode_response(&Response::Error(error)).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(value["outcome"], "error");
            assert_eq!(value["error"], code);
            assert!(validator.is_valid(&value), "{code}");
            assert_eq!(decode_response(&encoded), Ok(Response::Error(error)));
        }
        assert_eq!(
            decode_response(
                b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"credential_missing\"}\n"
            ),
            Err(ProtocolFailure::Invalid)
        );
    }

    #[test]
    fn status_round_trips_with_exact_idle_counts() {
        let response = Response::Status(StatusSnapshot {
            process_state: ProcessState::Running,
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            uptime_milliseconds: 10,
            log_path: None,
            disk: None,
            connection_state: ConnectionState::Connecting,
            last_connected_at: None,
            current_credential_id: Some("rrc_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
            pending_credential_id: None,
            assignment_counts: AssignmentCounts::default(),
            last_connection_failure: None,
            agent_logins: None,
            held_runs: Vec::new(),
            credential_mode: None,
        });
        let encoded = encode_response(&response).unwrap();
        assert_eq!(decode_response(&encoded).unwrap(), response);
        assert_eq!(encoded.iter().filter(|byte| **byte == b'\n').count(), 1);
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            value["status"]["assignmentCounts"]
                .as_object()
                .unwrap()
                .len(),
            5
        );
    }

    fn overview_fixture(path: &str) -> Vec<u8> {
        let cli_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read(cli_root.join("tests/fixtures/runner-control/v1").join(path)).unwrap()
    }

    /// The overview `valid/overview-response.json` states.
    fn stated_overview() -> Overview {
        let workflow_path = ".useful/engineering/workflow.yaml".to_owned();
        Overview {
            runner: OverviewRunner {
                runner_id: "rnr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                version: "0.83.0".to_owned(),
                uptime_milliseconds: 11_520_000,
                process_state: OpenWord::Known(ProcessState::Stopping),
                stop_time_left_milliseconds: Some(298_000),
            },
            disk: None,
            connection: OverviewConnection {
                state: OpenWord::Known(ConnectionState::BackingOff),
                last_connected_at: Some("2026-11-19T14:02:00Z".to_owned()),
                last_failure: Some(OpenWord::Known(ConnectionFailure::Network)),
                attempts_since_connected: Some(3),
                next_attempt_in_milliseconds: Some(4_200),
            },
            current_credential_id: Some("rrc_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned()),
            pending_credential_id: Some("rrc_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned()),
            agent_logins: Some(OverviewAgentLogins {
                logins: vec![CodexLoginReadiness {
                    credential_id: "agl_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                    state: AgentLoginState::Ready,
                    generation: Some(3),
                    installed_at: Some("2026-11-19T13:55:00Z".to_owned()),
                    last_use: None,
                    last_use_at: None,
                    resets_at: None,
                }],
                updated_at: "2026-11-19T14:00:00Z".to_owned(),
                providers: vec![
                    OverviewProviderReadiness::Known(ProviderReadiness {
                        provider: AgentLoginProvider::Codex,
                        state: AgentLoginState::Ready,
                        credential_id: None,
                        generation: None,
                        checked_at: Some("2026-11-19T14:00:00Z".to_owned()),
                        installed_at: None,
                        installation_id: None,
                        expires_at: None,
                        earlier_selection: EarlierSelection,
                        last_use: None,
                        last_use_at: None,
                        resets_at: None,
                        run_id: None,
                        ended_at: None,
                        source: None,
                    }),
                    OverviewProviderReadiness::Known(ProviderReadiness {
                        checked_at: None,
                        ..grant_entry(AgentLoginState::NotDelivered)
                    }),
                ],
            }),
            assignment_counts: OverviewCounts {
                running: 1,
                waiting: 1,
                ..OverviewCounts::default()
            },
            unacknowledged_reports: 2,
            assignments: vec![
                OverviewAssignment {
                    assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                    run_id: "run_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                    attempt_number: 1,
                    workflow_path: workflow_path.clone(),
                    phase: OpenWord::Known(AssignmentPhase::Running),
                    activity: Some(OpenWord::Known(HeldRunState::Working)),
                    held_milliseconds: 1_080_000,
                    continues_earlier_attempt: false,
                    subject: None,
                    run_url: Some(
                        "https://cloud.example.test/runs/run_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                    ),
                    position: Some(vec![StepPathPart::Name("build".to_owned())]),
                    wait: None,
                    cloud_wait: None,
                    running_steps: vec![OverviewRunningStep {
                        run: vec![OverviewRunElement {
                            step: "build".to_owned(),
                            item: Some(0),
                            ordinal: 1,
                        }],
                        run_attempt: 1,
                        step: "implement".to_owned(),
                        state: OpenWord::Known(LiveStepState::Running),
                    }],
                    running_steps_omitted: 2,
                },
                OverviewAssignment {
                    assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned(),
                    run_id: "run_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned(),
                    attempt_number: 2,
                    workflow_path,
                    phase: OpenWord::Known(AssignmentPhase::Waiting),
                    activity: Some(OpenWord::Known(HeldRunState::Waiting)),
                    held_milliseconds: 3_600_000,
                    continues_earlier_attempt: true,
                    subject: Some("AUTO-751".to_owned()),
                    run_url: None,
                    position: Some(vec![
                        StepPathPart::Name("review".to_owned()),
                        StepPathPart::Number(0),
                    ]),
                    wait: Some(OverviewWait {
                        kind: "external".to_owned(),
                        since: Some("2026-11-19T14:10:00Z".to_owned()),
                        step: vec![
                            StepPathPart::Name("review".to_owned()),
                            StepPathPart::Number(0),
                            StepPathPart::Name("queue".to_owned()),
                        ],
                    }),
                    cloud_wait: None,
                    running_steps: Vec::new(),
                    running_steps_omitted: 0,
                },
            ],
            assignments_omitted: 1,
            recent_assignments: stated_recent_assignments(),
            recent_assignments_omitted: 1,
            events: stated_events(),
            events_omitted: 2,
        }
    }

    /// The recent assignments `valid/overview-response.json` states, newest first.
    fn stated_recent_assignments() -> Vec<OverviewRecentAssignment> {
        let recent =
            |suffix: &str, result, ended_at: &str, held_milliseconds| OverviewRecentAssignment {
                assignment_id: format!("asn_01k0z6r1w8f4jy2m7q9v3x5{suffix}"),
                run_id: format!("run_01k0z6r1w8f4jy2m7q9v3x5{suffix}"),
                workflow_path: ".useful/engineering/workflow.yaml".to_owned(),
                subject: None,
                result: OpenWord::Known(result),
                chosen_outcome: None,
                failure_code: None,
                interruption_cause: None,
                ended_at: ended_at.to_owned(),
                held_milliseconds,
            };
        vec![
            OverviewRecentAssignment {
                subject: Some("AUTO-740".to_owned()),
                chosen_outcome: Some("merged".to_owned()),
                ..recent("abe", RunResult::Succeeded, "2026-11-19T13:50:00Z", 720_000)
            },
            OverviewRecentAssignment {
                failure_code: Some("step_failed".to_owned()),
                ..recent("abf", RunResult::Failed, "2026-11-19T13:40:00Z", 41_000)
            },
            OverviewRecentAssignment {
                interruption_cause: Some("executor_shutdown".to_owned()),
                ..recent(
                    "abg",
                    RunResult::Interrupted,
                    "2026-11-19T13:30:00Z",
                    96_000,
                )
            },
        ]
    }

    /// The events `valid/overview-response.json` states, one of each kind, newest first.
    fn stated_events() -> Vec<OverviewEvent> {
        let event = |minute: u8, kind, count| OverviewEvent {
            at: format!("2026-11-19T14:{minute:02}:00Z"),
            kind: OpenWord::Known(kind),
            count,
            failure: None,
            next_attempt_in_milliseconds: None,
            credential_id: None,
            error: None,
            setup_cause: None,
            setup_result: None,
            run_id: None,
            assignment_id: None,
            workspaces: None,
            available_bytes: None,
            minimum_free_bytes: None,
            removed_bytes: None,
            reclaim_cause: None,
        };
        vec![
            event(12, RunnerEventKind::Stopping, 1),
            event(11, RunnerEventKind::TelemetryDropped, 512),
            event(10, RunnerEventKind::ObservationRefused, 40),
            OverviewEvent {
                workspaces: Some(2),
                ..event(9, RunnerEventKind::WorkspacesFound, 1)
            },
            OverviewEvent {
                run_id: Some("run_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned()),
                assignment_id: Some("asn_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned()),
                ..event(8, RunnerEventKind::RunContinued, 1)
            },
            OverviewEvent {
                setup_cause: Some(OpenWord::Known(AgentLoginSetupCause::Schedule)),
                setup_result: Some(OpenWord::Known(AgentLoginSetupResult::Finished)),
                ..event(6, RunnerEventKind::AgentLoginsSetUp, 12)
            },
            OverviewEvent {
                error: Some(OpenWord::Known(ControlError::NoPendingCredential)),
                ..event(5, RunnerEventKind::CredentialReloadFailed, 1)
            },
            OverviewEvent {
                credential_id: Some("rrc_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned()),
                ..event(4, RunnerEventKind::CredentialReloaded, 1)
            },
            OverviewEvent {
                failure: Some(OpenWord::Known(ConnectionFailure::Network)),
                next_attempt_in_milliseconds: Some(4_200),
                ..event(3, RunnerEventKind::ConnectionFailed, 3)
            },
            event(2, RunnerEventKind::Connected, 1),
        ]
    }

    fn decoded_overview(bytes: &[u8]) -> Overview {
        match decode_overview_response(bytes) {
            Ok(OverviewAnswer::Overview(overview)) => *overview,
            other => panic!("the overview did not decode: {other:?}"),
        }
    }

    fn encoded_value(value: &serde_json::Value) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(value).unwrap();
        bytes.push(b'\n');
        bytes
    }

    // The overview answer, with its recent assignments and its events, decodes to what
    // it states and encodes back to its bytes; the idle answer carries only the
    // required members, and neither list nor its count.
    #[test]
    fn an_overview_decodes_to_what_it_states_and_encodes_to_its_bytes() {
        let bytes = overview_fixture("valid/overview-response.json");
        let overview = decoded_overview(&bytes);
        assert_eq!(overview, stated_overview());
        assert_eq!(encode_overview_response(&overview).unwrap(), bytes);

        let idle = overview_fixture("valid/overview-idle-response.json");
        let overview = decoded_overview(&idle);
        assert_eq!(overview.assignments, []);
        assert_eq!(overview.assignment_counts, OverviewCounts::default());
        assert_eq!(overview.agent_logins, None);
        assert_eq!(overview.recent_assignments, []);
        assert_eq!(overview.recent_assignments_omitted, 0);
        assert_eq!(overview.events, []);
        assert_eq!(overview.events_omitted, 0);
        assert_eq!(encode_overview_response(&overview).unwrap(), idle);

        assert_eq!(
            encode_overview_request(),
            overview_fixture("valid/overview-request.json")
        );
        assert_eq!(
            decode_request(&overview_fixture("valid/overview-request.json")),
            Ok(ControlRequest::Overview)
        );
        assert_eq!(
            decode_request(&overview_fixture(
                "invalid/overview-request-extra-field.json"
            )),
            Err(ControlError::InvalidRequest)
        );
    }

    // The disk events decode with the facts of each kind and encode back to their bytes.
    #[test]
    fn the_disk_events_decode_with_their_facts_and_encode_to_their_bytes() {
        let bytes = overview_fixture("valid/overview-disk-events-response.json");
        let overview = decoded_overview(&bytes);
        let facts = overview
            .events
            .iter()
            .map(|event| {
                (
                    event.kind.clone(),
                    event.count,
                    event.available_bytes,
                    event.minimum_free_bytes,
                    event.removed_bytes,
                    event.reclaim_cause.clone(),
                    event.run_id.as_deref(),
                    event.assignment_id.as_deref(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            facts,
            [
                (
                    OpenWord::Known(RunnerEventKind::DiskSpaceRecovered),
                    1,
                    Some(8_589_934_592),
                    None,
                    None,
                    None,
                    None,
                    None
                ),
                (
                    OpenWord::Known(RunnerEventKind::DiskReclaimed),
                    1,
                    None,
                    None,
                    Some(10_737_418_240),
                    None,
                    None,
                    None
                ),
                (
                    OpenWord::Known(RunnerEventKind::DiskReclaimShort),
                    3,
                    Some(2_147_483_648),
                    Some(5_368_709_120),
                    None,
                    Some(OpenWord::Known(DiskReclaimCause::StepsRunning)),
                    None,
                    None
                ),
                (
                    OpenWord::Known(RunnerEventKind::DiskLowOfferDeclined),
                    1,
                    None,
                    None,
                    None,
                    None,
                    Some("run_01k0z6r1w8f4jy2m7q9v3x5abg"),
                    Some("asn_01k0z6r1w8f4jy2m7q9v3x5abh")
                ),
                (
                    OpenWord::Known(RunnerEventKind::DiskSpaceLow),
                    1,
                    Some(1_073_741_824),
                    Some(5_368_709_120),
                    None,
                    None,
                    None,
                    None
                ),
            ]
        );
        assert_eq!(encode_overview_response(&overview).unwrap(), bytes);
    }

    // A member this release does not know is dropped at every level, a vocabulary word it
    // does not know is kept as received, an agent-login entry it cannot read as its own
    // is kept as its provider and state, and an event without its count happened once.
    #[test]
    fn an_overview_keeps_unknown_words_and_drops_unknown_members() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&overview_fixture("valid/overview-response.json")).unwrap();
        let unknown = serde_json::json!({"nested": [1, "two"]});
        for member in [
            "",
            "/overview",
            "/overview/runner",
            "/overview/connection",
            "/overview/credentials",
            "/overview/assignmentCounts",
            "/overview/assignments/0",
            "/overview/assignments/0/runningSteps/0",
            "/overview/assignments/0/runningSteps/0/run/0",
            "/overview/assignments/1/wait",
            "/overview/recentAssignments/0",
            "/overview/events/0",
        ] {
            value.pointer_mut(member).unwrap()["laterMember"] = unknown.clone();
        }
        let overview = &mut value["overview"];
        overview["recentAssignments"][0]["result"] = "superseded".into();
        overview["events"][0]["kind"] = "rebooted".into();
        let set_up_index = overview["events"]
            .as_array()
            .unwrap()
            .iter()
            .position(|event| event["kind"] == "agent_logins_set_up")
            .unwrap();
        let set_up = overview["events"][set_up_index].as_object_mut().unwrap();
        assert_eq!(set_up.remove("count"), Some(12.into()));
        overview["runner"]["processState"] = "draining".into();
        overview["connection"]["state"] = "probing".into();
        overview["connection"]["lastFailure"] = "tls".into();
        overview["assignments"][0]["phase"] = "paused".into();
        overview["assignments"][0]["activity"] = "thinking".into();
        overview["assignments"][0]["runningSteps"][0]["state"] = "retrying".into();
        let providers = overview["credentials"]["providers"].as_array_mut().unwrap();
        providers.push(serde_json::json!({"provider": "gemini", "state": "delivered"}));
        providers.push(serde_json::json!({"provider": "codex", "state": "warming"}));
        providers.push(
            serde_json::json!({"provider": "github", "state": "not_delivered", "laterMember": 1}),
        );

        let mut expected = stated_overview();
        fn word<T>(word: &str) -> OpenWord<T> {
            OpenWord::Unknown(word.to_owned())
        }
        expected.runner.process_state = word("draining");
        expected.connection.state = word("probing");
        expected.connection.last_failure = Some(word("tls"));
        let entry = &mut expected.assignments[0];
        entry.phase = word("paused");
        entry.activity = Some(word("thinking"));
        entry.running_steps[0].state = word("retrying");
        expected.recent_assignments[0].result = word("superseded");
        expected.events[0].kind = word("rebooted");
        expected.events[set_up_index].count = 1;
        if let Some(logins) = expected.agent_logins.as_mut() {
            for (provider, state) in [
                ("gemini", "delivered"),
                ("codex", "warming"),
                ("github", "not_delivered"),
            ] {
                logins.providers.push(OverviewProviderReadiness::Unknown {
                    provider: provider.to_owned(),
                    state: state.to_owned(),
                });
            }
        }

        let decoded = decoded_overview(&encoded_value(&value));
        assert_eq!(decoded, expected);
        let encoded: serde_json::Value =
            serde_json::from_slice(&encode_overview_response(&decoded).unwrap()).unwrap();
        assert_eq!(encoded["overview"]["runner"]["processState"], "draining");
        assert_eq!(
            encoded["overview"]["recentAssignments"][0]["result"],
            "superseded"
        );
        assert_eq!(encoded["overview"]["events"][0]["kind"], "rebooted");
        assert_eq!(encoded["overview"]["events"][set_up_index]["count"], 1);
        assert_eq!(
            encoded["overview"]["credentials"]["providers"][2],
            serde_json::json!({"provider": "gemini", "state": "delivered"})
        );
        assert!(control_validator().is_valid(&value));
    }

    // An overview the reader cannot read is a protocol failure, never a partial view.
    #[test]
    fn an_overview_the_reader_cannot_read_is_invalid() {
        let value: serde_json::Value =
            serde_json::from_slice(&overview_fixture("valid/overview-response.json")).unwrap();
        let mut refused = Vec::new();

        let mut foreign_run = value.clone();
        foreign_run["overview"]["assignments"][0]["runId"] =
            "asn_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        refused.push(foreign_run);

        let mut repeated = value.clone();
        repeated["overview"]["assignments"][1]["assignmentId"] =
            repeated["overview"]["assignments"][0]["assignmentId"].clone();
        refused.push(repeated);

        let mut seventeen = value.clone();
        let step = seventeen["overview"]["assignments"][0]["runningSteps"][0].clone();
        seventeen["overview"]["assignments"][0]["runningSteps"] =
            serde_json::Value::Array(vec![step; 17]);
        refused.push(seventeen);

        let mut ok = value.clone();
        ok["outcome"] = "ok".into();
        refused.push(ok);

        let mut nameless = value.clone();
        nameless["overview"]["credentials"]["providers"][0] = serde_json::json!({"ready": true});
        refused.push(nameless);

        let mut recent_foreign_run = value.clone();
        recent_foreign_run["overview"]["recentAssignments"][0]["runId"] =
            "asn_01k0z6r1w8f4jy2m7q9v3x5abe".into();
        refused.push(recent_foreign_run);

        let mut recent_untimed = value.clone();
        recent_untimed["overview"]["recentAssignments"][0]["endedAt"] = "2026-11-19 13:50".into();
        refused.push(recent_untimed);

        let mut event_untimed = value.clone();
        event_untimed["overview"]["events"][0]["at"] = "yesterday".into();
        refused.push(event_untimed);

        let mut never_happened = value.clone();
        never_happened["overview"]["events"][0]["count"] = 0.into();
        refused.push(never_happened);

        let mut foreign_credential = value.clone();
        let reload = foreign_credential["overview"]["events"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|event| event["kind"] == "credential_reloaded")
            .unwrap();
        reload["credentialId"] = "rbt_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        refused.push(foreign_credential);

        let mut too_many_events = value.clone();
        let event = too_many_events["overview"]["events"][0].clone();
        too_many_events["overview"]["events"] = serde_json::Value::Array(vec![event; 257]);
        refused.push(too_many_events);

        let mut later_version = value;
        later_version["schemaVersion"] = 3.into();
        refused.push(later_version);

        for refused in refused {
            assert_eq!(
                decode_overview_response(&encoded_value(&refused)),
                Err(ProtocolFailure::Invalid),
                "{refused}"
            );
        }
        for invalid in [
            "invalid/overview-without-runner.json",
            "invalid/overview-entry-without-assignment-id.json",
            "invalid/overview-recent-assignment-without-result.json",
            "invalid/overview-event-without-kind.json",
        ] {
            assert_eq!(
                decode_overview_response(&overview_fixture(invalid)),
                Err(ProtocolFailure::Invalid),
                "{invalid}"
            );
        }

        assert_eq!(
            decode_overview_response(&overview_fixture("valid/error-response.json")),
            Ok(OverviewAnswer::Refused(
                ControlError::PendingAuthenticationFailed
            ))
        );
    }

    // Overview answers allow 1 MiB including the LF. Status answers use the 256 KiB bound.
    #[test]
    fn overview_and_status_answers_have_distinct_bounds() {
        let mut encoded = overview_fixture("valid/overview-response.json");
        encoded.splice(
            encoded.len() - 1..encoded.len() - 1,
            std::iter::repeat_n(b' ', OVERVIEW_RESPONSE_LIMIT - encoded.len()),
        );
        assert_eq!(encoded.len(), 1_048_576);
        assert_eq!(decoded_overview(&encoded), stated_overview());
        encoded.insert(encoded.len() - 1, b' ');
        assert_eq!(
            decode_overview_response(&encoded),
            Err(ProtocolFailure::Invalid)
        );

        let mut status = overview_fixture("valid/status-idle-response.json");
        status.splice(
            status.len() - 1..status.len() - 1,
            std::iter::repeat_n(b' ', 262_145 - status.len()),
        );
        assert_eq!(status.len(), 262_145);
        assert_eq!(decode_response(&status), Err(ProtocolFailure::Invalid));
    }

    fn timestamp_free_entry(id: &str, phase: AssignmentPhase) -> OverviewAssignment {
        OverviewAssignment {
            assignment_id: format!("asn_01k0z6r1w8f4jy2m7q9v3x5{id}"),
            run_id: format!("run_01k0z6r1w8f4jy2m7q9v3x5{id}"),
            attempt_number: 1,
            workflow_path: ".useful/engineering/workflow.yaml".to_owned(),
            phase: phase.into(),
            activity: None,
            held_milliseconds: 2_000,
            continues_earlier_attempt: false,
            subject: None,
            run_url: None,
            position: None,
            wait: None,
            cloud_wait: None,
            running_steps: Vec::new(),
            running_steps_omitted: 0,
        }
    }

    fn element(step: &str, item: Option<u64>, ordinal: u64) -> OverviewRunElement {
        OverviewRunElement {
            step: step.to_owned(),
            item,
            ordinal,
        }
    }

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// A required step of the run with no times, no declaration and no outputs.
    fn required_step(id: &str, kind: &str, state: &str) -> AssignmentStep {
        AssignmentStep {
            id: id.to_owned(),
            role: "step".to_owned(),
            kind: kind.to_owned(),
            needs: Vec::new(),
            state: state.to_owned(),
            failure_policy: "required".to_owned(),
            started_at: None,
            duration_milliseconds: None,
            command: None,
            agent: None,
            workflow: None,
            outputs: Vec::new(),
            child_runs: Vec::new(),
            child_runs_omitted: 0,
        }
    }

    /// The assignment `valid/assignment-response.json` states.
    fn stated_assignment() -> AssignmentDetail {
        let path = vec![element("build", Some(1), 2)];
        let mut entry = timestamp_free_entry("abc", AssignmentPhase::Running);
        entry.attempt_number = 2;
        entry.activity = Some(HeldRunState::Working.into());
        entry.held_milliseconds = 1_080_000;
        entry.continues_earlier_attempt = true;
        entry.position = Some(vec![StepPathPart::Name("build".to_owned())]);
        entry.running_steps = vec![OverviewRunningStep {
            run: path.clone(),
            run_attempt: 2,
            step: "implement".to_owned(),
            state: LiveStepState::Running.into(),
        }];
        let output = |name: &str, kind: &str, committed| AssignmentOutput {
            name: name.to_owned(),
            kind: kind.to_owned(),
            committed,
        };
        let stream =
            |retained_bytes, discarded_bytes, omitted_bytes, text: &str| AssignmentLogStream {
                retained_bytes,
                discarded_bytes,
                omitted_bytes,
                text: text.to_owned(),
            };
        AssignmentDetail {
            entry,
            run: Some(AssignmentRun {
                path,
                workflow_path: "build.yaml".to_owned(),
                state: "running".to_owned(),
                attempts: 2,
                outcome: None,
                attempt_number: 2,
                attempt_state: "running".to_owned(),
                wait: Some(OverviewWait {
                    kind: "external".to_owned(),
                    since: Some("2026-11-19T14:10:00Z".to_owned()),
                    step: vec![StepPathPart::Name("queue".to_owned())],
                }),
                steps: vec![
                    AssignmentStep {
                        started_at: Some("2026-11-19T14:02:00Z".to_owned()),
                        duration_milliseconds: Some(4_100),
                        command: Some(AssignmentCommand {
                            argv: strings(&["scripts/plan", "--all"]),
                            cwd: Some("tools".to_owned()),
                        }),
                        outputs: vec![output("plan", "text", true), output("notes", "file", false)],
                        ..required_step("plan", "cmd", "succeeded")
                    },
                    AssignmentStep {
                        needs: strings(&["plan"]),
                        started_at: Some("2026-11-19T14:02:05Z".to_owned()),
                        duration_milliseconds: Some(61_000),
                        workflow: Some(AssignmentWorkflow {
                            file: "implement.yaml".to_owned(),
                        }),
                        child_runs: vec![
                            AssignmentChildRun {
                                ordinal: 1,
                                item: Some(0),
                                state: "exited".to_owned(),
                                outcome: Some("approved".to_owned()),
                            },
                            AssignmentChildRun {
                                ordinal: 1,
                                item: Some(1),
                                state: "running".to_owned(),
                                outcome: None,
                            },
                        ],
                        child_runs_omitted: 2,
                        ..required_step("implement", "workflow", "running")
                    },
                    AssignmentStep {
                        role: "finalizer".to_owned(),
                        failure_policy: "advisory".to_owned(),
                        agent: Some(AssignmentAgent {
                            profile: "reviewer".to_owned(),
                            harness: "claude_code".to_owned(),
                            model: Some("claude-opus-4".to_owned()),
                            effort: Some("high".to_owned()),
                        }),
                        ..required_step("review", "agent", "pending")
                    },
                ],
                steps_omitted: 0,
            }),
            log: Some(AssignmentLog {
                source: AssignmentLogSource::Step.into(),
                step: Some("plan".to_owned()),
                invocation_id: Some(3),
                stdout: Some(stream(9_000, 12, 8_989, "plan ready\n")),
                stderr: Some(stream(0, 0, 0, "")),
                earlier_invocations_omitted: 1,
                text: None,
                omitted_bytes: None,
                records: Vec::new(),
                omitted_records: 0,
            }),
        }
    }

    /// The query `valid/assignment-request.json` states.
    fn stated_query() -> AssignmentQuery {
        AssignmentQuery {
            assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            run: vec![element("build", Some(1), 2), element("fix", None, 1)],
            step: Some("implement".to_owned()),
        }
    }

    /// The query an `assignment` request line states, as the serving process reads it.
    fn decoded_query(bytes: &[u8]) -> Result<AssignmentQuery, ControlError> {
        match decode_request(bytes)? {
            ControlRequest::Assignment(query) => Ok(query),
            other => panic!("an assignment request read as {other:?}"),
        }
    }

    fn decoded_assignment(bytes: &[u8]) -> AssignmentDetail {
        match decode_assignment_response(bytes) {
            Ok(AssignmentAnswer::Assignment(detail)) => *detail,
            other => panic!("the assignment did not decode: {other:?}"),
        }
    }

    // The assignment answer decodes to what it states and encodes back to its bytes; an
    // entry alone is an answer with no run and no log; an assignment the runner does not
    // hold, and a request an earlier release refuses, are answers.
    #[test]
    fn an_assignment_decodes_to_what_it_states_and_encodes_to_its_bytes() {
        let bytes = overview_fixture("valid/assignment-response.json");
        let detail = decoded_assignment(&bytes);
        assert_eq!(detail, stated_assignment());
        assert_eq!(encode_assignment_response(&detail).unwrap(), bytes);

        let entry_only = overview_fixture("valid/assignment-entry-response.json");
        let detail = decoded_assignment(&entry_only);
        assert_eq!(
            detail,
            AssignmentDetail {
                entry: timestamp_free_entry("abd", AssignmentPhase::Preparing),
                run: None,
                log: None,
            }
        );
        assert_eq!(encode_assignment_response(&detail).unwrap(), entry_only);

        let not_held = overview_fixture("valid/assignment-not-held-response.json");
        assert_eq!(
            decode_assignment_response(&not_held),
            Ok(AssignmentAnswer::NotHeld)
        );
        assert_eq!(encode_assignment_not_held(), not_held);
        assert_eq!(
            decode_assignment_response(
                b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"invalid_request\"}\n"
            ),
            Ok(AssignmentAnswer::Refused(ControlError::InvalidRequest))
        );
    }

    // An `assignment` request reads into the query it states, and admits exactly its
    // ID, a bounded `run` path of identifiers and numbers and a step identifier; no
    // other operation admits those members.
    #[test]
    fn an_assignment_request_reads_into_its_query_and_admits_nothing_else() {
        let request = overview_fixture("valid/assignment-request.json");
        assert_eq!(decoded_query(&request), Ok(stated_query()));
        assert_eq!(encode_assignment_request(&stated_query()).unwrap(), request);
        let root = overview_fixture("valid/assignment-root-request.json");
        let root_query = AssignmentQuery {
            assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            run: Vec::new(),
            step: None,
        };
        assert_eq!(decoded_query(&root), Ok(root_query.clone()));
        assert_eq!(encode_assignment_request(&root_query).unwrap(), root);

        let value: serde_json::Value = serde_json::from_slice(&request).unwrap();
        let mut refused = Vec::new();
        let mut without_id = value.clone();
        without_id.as_object_mut().unwrap().remove("assignmentId");
        refused.push(without_id);
        let mut run_id = value.clone();
        run_id["assignmentId"] = "run_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        refused.push(run_id);
        let mut seventeen = value.clone();
        seventeen["run"] = serde_json::Value::Array(vec![value["run"][1].clone(); 17]);
        refused.push(seventeen);
        let mut extra_member = value.clone();
        extra_member["run"][0]["attempt"] = 1.into();
        refused.push(extra_member);
        let mut past_the_bound = value.clone();
        past_the_bound["run"][0]["ordinal"] = 2_147_483_648_u64.into();
        refused.push(past_the_bound);
        let mut not_an_identifier = value.clone();
        not_an_identifier["step"] = "../implement".into();
        refused.push(not_an_identifier);
        let mut unknown_key = value.clone();
        unknown_key["path"] = "/tmp/x".into();
        refused.push(unknown_key);
        for refused in refused {
            assert_eq!(
                decoded_query(&encoded_value(&refused)),
                Err(ControlError::InvalidRequest),
                "{refused}"
            );
        }
        for invalid in [
            "invalid/assignment-request-without-assignment-id.json",
            "invalid/assignment-request-extra-field.json",
        ] {
            assert_eq!(
                decoded_query(&overview_fixture(invalid)),
                Err(ControlError::InvalidRequest),
                "{invalid}"
            );
        }

        let mut sixteen = value;
        sixteen["run"] = serde_json::Value::Array(vec![sixteen["run"][1].clone(); 16]);
        assert_eq!(
            decoded_query(&encoded_value(&sixteen)).map(|query| query.run.len()),
            Ok(16)
        );

        for operation in ["status", "overview"] {
            let request = format!(
                r#"{{"schemaVersion":1,"operation":"{operation}","assignmentId":"asn_01k0z6r1w8f4jy2m7q9v3x5abc"}}"#
            );
            assert_eq!(
                decode_request(&encoded_value(&serde_json::from_str(&request).unwrap())),
                Err(ControlError::InvalidRequest),
                "{operation}"
            );
        }
    }

    // A member this release does not know is dropped at every level of the assignment
    // answer, and a step state, a kind and a log source it does not know are kept as
    // received.
    #[test]
    fn an_assignment_keeps_unknown_words_and_drops_unknown_members() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&overview_fixture("valid/assignment-response.json")).unwrap();
        let unknown = serde_json::json!({"nested": [1, "two"]});
        for member in [
            "",
            "/assignment",
            "/assignment/entry",
            "/assignment/run",
            "/assignment/run/path/0",
            "/assignment/run/wait",
            "/assignment/run/steps/0",
            "/assignment/run/steps/0/command",
            "/assignment/run/steps/0/outputs/0",
            "/assignment/run/steps/1/workflow",
            "/assignment/run/steps/1/childRuns/0",
            "/assignment/run/steps/2/agent",
            "/assignment/log",
            "/assignment/log/stdout",
        ] {
            value.pointer_mut(member).unwrap()["laterMember"] = unknown.clone();
        }
        value["assignment"]["run"]["steps"][0]["state"] = "skipped_later".into();
        value["assignment"]["run"]["steps"][2]["kind"] = "subagent".into();
        value["assignment"]["log"]["source"] = "artifact".into();

        let mut expected = stated_assignment();
        if let Some(run) = expected.run.as_mut() {
            run.steps[0].state = "skipped_later".to_owned();
            run.steps[2].kind = "subagent".to_owned();
        }
        if let Some(log) = expected.log.as_mut() {
            log.source = OpenWord::Unknown("artifact".to_owned());
        }
        let decoded = decoded_assignment(&encoded_value(&value));
        assert_eq!(decoded, expected);
        let encoded: serde_json::Value =
            serde_json::from_slice(&encode_assignment_response(&decoded).unwrap()).unwrap();
        assert_eq!(encoded["assignment"]["log"]["source"], "artifact");
        assert_eq!(encoded["assignment"]["run"]["steps"][2]["kind"], "subagent");
        assert!(control_validator().is_valid(&value));
    }

    // With no step output to give, the answer's log is the end of the run log with the
    // bytes before it counted.
    #[test]
    fn a_run_log_answer_carries_its_text_and_what_was_left_out() {
        let bytes = overview_fixture("valid/assignment-run-log-response.json");
        let detail = decoded_assignment(&bytes);
        assert_eq!(detail.run, None);
        assert_eq!(
            detail.log,
            Some(AssignmentLog {
                source: AssignmentLogSource::RunLog.into(),
                step: None,
                invocation_id: None,
                stdout: None,
                stderr: None,
                earlier_invocations_omitted: 0,
                text: Some("resumed the run\nwaiting for the queue\n".to_owned()),
                omitted_bytes: Some(4_096),
                records: Vec::new(),
                omitted_records: 0,
            })
        );
        assert_eq!(encode_assignment_response(&detail).unwrap(), bytes);
    }

    /// The assignment `valid/assignment-step-records-response.json` states.
    fn stated_step_records_assignment() -> AssignmentDetail {
        let mut entry = timestamp_free_entry("abe", AssignmentPhase::Running);
        entry.workflow_path = "ci.yaml".to_owned();
        entry.activity = Some(HeldRunState::Working.into());
        entry.held_milliseconds = 61_000;
        entry.running_steps = vec![OverviewRunningStep {
            run: Vec::new(),
            run_attempt: 1,
            step: "build".to_owned(),
            state: LiveStepState::Running.into(),
        }];
        let record = |source: &str, text: &str, continuation| AssignmentLogRecord {
            source: source.to_owned(),
            text: text.to_owned(),
            continuation,
        };
        AssignmentDetail {
            entry,
            run: Some(AssignmentRun {
                path: Vec::new(),
                workflow_path: "ci.yaml".to_owned(),
                state: "running".to_owned(),
                attempts: 1,
                outcome: None,
                attempt_number: 1,
                attempt_state: "running".to_owned(),
                wait: None,
                steps: vec![
                    AssignmentStep {
                        started_at: Some("2026-11-20T14:02:00Z".to_owned()),
                        duration_milliseconds: Some(61_000),
                        command: Some(AssignmentCommand {
                            argv: strings(&["make", "build"]),
                            cwd: None,
                        }),
                        ..required_step("build", "cmd", "running")
                    },
                    AssignmentStep {
                        needs: strings(&["build"]),
                        agent: Some(AssignmentAgent {
                            profile: "reviewer".to_owned(),
                            harness: "claude_code".to_owned(),
                            model: Some("claude-opus-4".to_owned()),
                            effort: Some("high".to_owned()),
                        }),
                        ..required_step("review", "agent", "pending")
                    },
                ],
                steps_omitted: 0,
            }),
            log: Some(AssignmentLog {
                source: AssignmentLogSource::StepRecords.into(),
                step: Some("build".to_owned()),
                invocation_id: None,
                stdout: None,
                stderr: None,
                earlier_invocations_omitted: 0,
                text: None,
                omitted_bytes: Some(3_400),
                records: vec![
                    record("stdout", "compiling core", false),
                    record("stderr", "warning: unused import", false),
                    record("stdout", " in core/src/lib.rs", true),
                ],
                omitted_records: 12,
            }),
        }
    }

    // A single-workflow assignment's log is the named step's records with the older ones
    // counted; with no step named it is its source alone.
    #[test]
    fn a_step_records_answer_carries_the_records_and_what_was_left_out() {
        let bytes = overview_fixture("valid/assignment-step-records-response.json");
        let detail = decoded_assignment(&bytes);
        assert_eq!(detail, stated_step_records_assignment());
        assert_eq!(encode_assignment_response(&detail).unwrap(), bytes);

        let none = overview_fixture("valid/assignment-step-records-none-response.json");
        let detail = decoded_assignment(&none);
        let mut expected = stated_step_records_assignment();
        expected.log = Some(AssignmentLog {
            source: AssignmentLogSource::StepRecords.into(),
            step: None,
            invocation_id: None,
            stdout: None,
            stderr: None,
            earlier_invocations_omitted: 0,
            text: None,
            omitted_bytes: None,
            records: Vec::new(),
            omitted_records: 0,
        });
        assert_eq!(detail, expected);
        assert_eq!(encode_assignment_response(&detail).unwrap(), none);
    }

    // A record source and a running step's state this release does not know are kept as
    // received, a member it does not know inside a record is dropped, and `recovering` is
    // a known running step's state.
    #[test]
    fn a_step_records_answer_keeps_unknown_words() {
        let mut value: serde_json::Value = serde_json::from_slice(&overview_fixture(
            "valid/assignment-step-records-response.json",
        ))
        .unwrap();
        value["assignment"]["log"]["records"][1]["source"] = "screenshot".into();
        value["assignment"]["log"]["records"][1]["laterMember"] = 7.into();
        let mut expected = stated_step_records_assignment();
        if let Some(log) = expected.log.as_mut() {
            log.records[1].source = "screenshot".to_owned();
        }
        assert_eq!(decoded_assignment(&encoded_value(&value)), expected);

        for (word, state) in [
            ("recovering", OpenWord::Known(LiveStepState::Recovering)),
            ("paused_later", OpenWord::Unknown("paused_later".to_owned())),
        ] {
            value["assignment"]["entry"]["runningSteps"][0]["state"] = word.into();
            let detail = decoded_assignment(&encoded_value(&value));
            assert_eq!(detail.entry.running_steps[0].state, state, "{word}");
        }
    }

    // A log of 16384 records is read and one more is invalid.
    #[test]
    fn a_step_records_answer_past_the_record_bound_is_invalid() {
        let mut value: serde_json::Value = serde_json::from_slice(&overview_fixture(
            "valid/assignment-step-records-response.json",
        ))
        .unwrap();
        let record = serde_json::json!({"source": "stdout", "text": ""});
        value["assignment"]["log"]["records"] =
            serde_json::Value::Array(vec![record.clone(); 16_384]);
        assert_eq!(
            decoded_assignment(&encoded_value(&value))
                .log
                .map(|log| log.records.len()),
            Some(16_384)
        );
        value["assignment"]["log"]["records"] = serde_json::Value::Array(vec![record; 16_385]);
        assert_eq!(
            decode_assignment_response(&encoded_value(&value)),
            Err(ProtocolFailure::Invalid)
        );
        assert_eq!(
            decode_assignment_response(&overview_fixture(
                "invalid/assignment-log-record-without-text.json"
            )),
            Err(ProtocolFailure::Invalid)
        );
    }

    // The assignment answer shares the overview's bound, and an answer the reader
    // cannot read, or that passes the bounds it puts on a run, is a protocol failure,
    // never a partial view.
    #[test]
    fn an_assignment_the_reader_cannot_read_is_invalid() {
        let mut encoded = overview_fixture("valid/assignment-response.json");
        encoded.splice(
            encoded.len() - 1..encoded.len() - 1,
            std::iter::repeat_n(b' ', 1_048_576 - encoded.len()),
        );
        assert_eq!(decoded_assignment(&encoded), stated_assignment());
        encoded.insert(encoded.len() - 1, b' ');
        assert_eq!(
            decode_assignment_response(&encoded),
            Err(ProtocolFailure::Invalid)
        );

        let value: serde_json::Value =
            serde_json::from_slice(&overview_fixture("valid/assignment-response.json")).unwrap();
        let mut refused = Vec::new();
        let mut wrong_type = value.clone();
        wrong_type["assignment"]["entry"]["runId"] = 7.into();
        refused.push(wrong_type);
        let mut foreign_run = value.clone();
        foreign_run["assignment"]["entry"]["runId"] = "asn_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        refused.push(foreign_run);
        let mut deep = value.clone();
        let level = deep["assignment"]["run"]["path"][0].clone();
        deep["assignment"]["run"]["path"] = serde_json::Value::Array(vec![level; 17]);
        refused.push(deep);
        // A step of the required members alone, so that thousands stay within the bound.
        let pending = serde_json::json!({
            "id": "a", "role": "step", "kind": "cmd", "state": "pending", "failurePolicy": "required"
        });
        let mut too_many_steps = value.clone();
        too_many_steps["assignment"]["run"]["steps"] =
            serde_json::Value::Array(vec![pending.clone(); 4_097]);
        refused.push(too_many_steps);
        let mut too_many_children = value.clone();
        let child = too_many_children["assignment"]["run"]["steps"][1]["childRuns"][1].clone();
        too_many_children["assignment"]["run"]["steps"][1]["childRuns"] =
            serde_json::Value::Array(vec![child; 257]);
        refused.push(too_many_children);
        let mut overview = value.clone();
        overview["outcome"] = "overview".into();
        refused.push(overview);
        let mut unknown_error = value.clone();
        unknown_error["outcome"] = "error".into();
        unknown_error["error"] = "credential_missing".into();
        refused.push(unknown_error);
        let mut later_version = value.clone();
        later_version["schemaVersion"] = 2.into();
        refused.push(later_version);
        for refused in refused {
            assert_eq!(
                decode_assignment_response(&encoded_value(&refused)),
                Err(ProtocolFailure::Invalid),
                "{}",
                refused["outcome"]
            );
        }
        assert_eq!(
            decode_assignment_response(&overview_fixture("invalid/assignment-without-entry.json")),
            Err(ProtocolFailure::Invalid)
        );

        let mut at_the_bounds = value;
        let run = &mut at_the_bounds["assignment"]["run"];
        let level = run["path"][0].clone();
        run["path"] = serde_json::Value::Array(vec![level; 16]);
        let child = run["steps"][1]["childRuns"][1].clone();
        run["steps"][1]["childRuns"] = serde_json::Value::Array(vec![child; 256]);
        let steps = run["steps"].as_array_mut().unwrap();
        steps.resize(4_096, pending);
        let detail = decoded_assignment(&encoded_value(&at_the_bounds));
        assert_eq!(
            detail.run.map(|run| (
                run.path.len(),
                run.steps.len(),
                run.steps[1].child_runs.len()
            )),
            Some((16, 4_096, 256))
        );
    }

    const KEPT_ID: &str = "01k0z6r1w8f4jy2m7q9v3x5abc";

    fn workspace_ids(suffix: &str) -> (Option<String>, Option<String>, Option<String>) {
        let id = |prefix: &str| Some(format!("{prefix}{}{suffix}", &KEPT_ID[..23]));
        (id("asn_"), id("run_"), id("atm_"))
    }

    fn run_directory(suffix: &str) -> String {
        format!("/srv/useful/work/runs/{}{suffix}", &KEPT_ID[..23])
    }

    fn kept_workspace(
        directories: &[&str],
        ids: Option<(&str, &str)>,
        reason: KeptReason,
        age_seconds: u64,
        bytes: Option<u64>,
        state: KeptWorkspaceState,
        bound: Option<KeptBound>,
    ) -> KeptWorkspace {
        let (assignment_id, run_id, attempt_id) = match ids {
            Some((run, attempt)) => {
                let (assignment_id, run_id, _) = workspace_ids(run);
                (assignment_id, run_id, workspace_ids(attempt).2)
            }
            None => (None, None, None),
        };
        KeptWorkspace {
            directories: directories
                .iter()
                .map(|suffix| run_directory(suffix))
                .collect(),
            assignment_id,
            run_id,
            attempt_id,
            reason,
            age_seconds,
            bytes,
            state,
            bound,
        }
    }

    fn unmeasured_cache(path: &str, state: KeptCacheState) -> KeptCache {
        KeptCache {
            path: path.to_owned(),
            maximum_bytes: 1_073_741_824,
            state,
            bytes: None,
            due_bytes: None,
        }
    }

    /// The report `valid/kept-response.json` states: every workspace state and every
    /// cache state once.
    fn stated_kept_report() -> KeptReport {
        KeptReport {
            all: false,
            kept_runs: KeptRunsBounds {
                maximum_age_days: Some(14),
                maximum_total_bytes: Some(53_687_091_200),
            },
            workspaces: vec![
                kept_workspace(
                    &["abc"],
                    Some(("abc", "abc")),
                    KeptReason::Succeeded,
                    86_400,
                    Some(1_048_576),
                    KeptWorkspaceState::Kept,
                    None,
                ),
                kept_workspace(
                    &["abe", "abd"],
                    Some(("abd", "abe")),
                    KeptReason::Cancelled,
                    1_296_000,
                    Some(2_097_152),
                    KeptWorkspaceState::Due,
                    Some(KeptBound::Age),
                ),
                kept_workspace(
                    &["abg"],
                    None,
                    KeptReason::Interrupted,
                    3_600,
                    None,
                    KeptWorkspaceState::InUse,
                    None,
                ),
                kept_workspace(
                    &["abf"],
                    Some(("abf", "abf")),
                    KeptReason::ArtifactDeliveryFailed,
                    7_200,
                    None,
                    KeptWorkspaceState::Failed,
                    None,
                ),
            ],
            workspaces_omitted: 1,
            build_caches: vec![
                KeptCache {
                    path: "/srv/cache/cargo-target".to_owned(),
                    maximum_bytes: 10_737_418_240,
                    state: KeptCacheState::Measured,
                    bytes: Some(12_884_901_888),
                    due_bytes: Some(2_147_483_648),
                },
                unmeasured_cache("/srv/cache/missing", KeptCacheState::Missing),
                unmeasured_cache("/srv/cache/file", KeptCacheState::NotADirectory),
                unmeasured_cache("/srv/cache/locked", KeptCacheState::Unreadable),
                unmeasured_cache("/srv/cache/protected", KeptCacheState::Protected),
            ],
            due_bytes: 2_149_584_896,
        }
    }

    fn idle_kept_report() -> KeptReport {
        KeptReport {
            all: false,
            kept_runs: KeptRunsBounds {
                maximum_age_days: None,
                maximum_total_bytes: None,
            },
            workspaces: Vec::new(),
            workspaces_omitted: 0,
            build_caches: Vec::new(),
            due_bytes: 0,
        }
    }

    fn pruned_directory(
        suffix: &str,
        ids: bool,
        bytes: u64,
        bound: KeptBound,
        result: PrunedOutcome,
    ) -> PrunedDirectory {
        let (assignment_id, run_id, attempt_id) = if ids {
            workspace_ids(suffix)
        } else {
            (None, None, None)
        };
        PrunedDirectory {
            path: run_directory(suffix),
            assignment_id,
            run_id,
            attempt_id,
            bytes,
            bound,
            result,
        }
    }

    /// The result `valid/pruned-response.json` states.
    fn stated_prune_report() -> PruneReport {
        PruneReport {
            all: true,
            complete: true,
            directories: vec![
                pruned_directory(
                    "abc",
                    true,
                    1_048_576,
                    KeptBound::Operator,
                    PrunedOutcome::Removed,
                ),
                pruned_directory(
                    "abh",
                    false,
                    4_096,
                    KeptBound::Operator,
                    PrunedOutcome::Failed,
                ),
            ],
            directories_omitted: 0,
            failed_directories: 1,
            build_caches: vec![PrunedCache {
                path: "/srv/cache/cargo-target".to_owned(),
                maximum_bytes: 10_737_418_240,
                removed_files: 120,
                removed_bytes: 12_884_897_792,
                failed_files: 0,
                bytes: 4_096,
            }],
            removed_bytes: 12_885_946_368,
        }
    }

    /// The result `valid/pruned-incomplete-response.json` states.
    fn incomplete_prune_report() -> PruneReport {
        PruneReport {
            all: false,
            complete: false,
            directories: vec![pruned_directory(
                "abd",
                true,
                2_097_152,
                KeptBound::Age,
                PrunedOutcome::Removed,
            )],
            directories_omitted: 0,
            failed_directories: 0,
            build_caches: Vec::new(),
            removed_bytes: 2_097_152,
        }
    }

    // A `kept` or `prune` request carries exactly its scope, `all`, a JSON boolean,
    // and no other operation carries it.
    #[test]
    fn kept_and_prune_requests_carry_exactly_their_scope() {
        assert_eq!(
            decode_request(b"{\"schemaVersion\":1,\"operation\":\"kept\",\"all\":false}\n"),
            Ok(ControlRequest::Kept(PruneScope::Bounds))
        );
        assert_eq!(
            decode_request(b"{\"schemaVersion\":1,\"operation\":\"prune\",\"all\":true}\n"),
            Ok(ControlRequest::Prune(PruneScope::All))
        );
        assert_eq!(
            encode_kept_request(PruneScope::Bounds),
            b"{\"schemaVersion\":1,\"operation\":\"kept\",\"all\":false}\n"
        );
        assert_eq!(
            encode_prune_request(PruneScope::All),
            b"{\"schemaVersion\":1,\"operation\":\"prune\",\"all\":true}\n"
        );
        assert_eq!(
            encode_kept_request(PruneScope::Bounds),
            overview_fixture("valid/kept-request.json")
        );
        assert_eq!(
            encode_kept_request(PruneScope::All),
            overview_fixture("valid/kept-all-request.json")
        );
        assert_eq!(
            encode_prune_request(PruneScope::All),
            overview_fixture("valid/prune-request.json")
        );
        for scope in [PruneScope::Bounds, PruneScope::All] {
            assert_eq!(
                decode_request(&encode_kept_request(scope)),
                Ok(ControlRequest::Kept(scope))
            );
            assert_eq!(
                decode_request(&encode_prune_request(scope)),
                Ok(ControlRequest::Prune(scope))
            );
        }

        let mut refused = vec![
            b"{\"schemaVersion\":1,\"operation\":\"status\",\"all\":false}\n".to_vec(),
            overview_fixture("invalid/kept-request-without-all.json"),
            overview_fixture("invalid/prune-request-extra-field.json"),
            overview_fixture("invalid/prune-request-all-not-boolean.json"),
        ];
        for operation in ["kept", "prune"] {
            for members in [
                "",
                r#","all":1"#,
                r#","all":"true""#,
                r#","all":null"#,
                r#","all":false,"step":"build""#,
            ] {
                let mut request =
                    format!(r#"{{"schemaVersion":1,"operation":"{operation}"{members}}}"#)
                        .into_bytes();
                request.push(b'\n');
                refused.push(request);
            }
        }
        for request in refused {
            assert_eq!(
                decode_request(&request),
                Err(ControlError::InvalidRequest),
                "{}",
                String::from_utf8_lossy(&request)
            );
        }
    }

    // The `kept` answer decodes to the report it states and the report encodes to its
    // bytes; the idle answer has no workspace, no cache and both bounds off.
    #[test]
    fn a_kept_report_decodes_to_what_it_states_and_encodes_to_its_bytes() {
        for (path, report) in [
            ("valid/kept-response.json", stated_kept_report()),
            ("valid/kept-idle-response.json", idle_kept_report()),
        ] {
            let bytes = overview_fixture(path);
            assert_eq!(
                decode_kept_response(&bytes),
                Ok(KeptAnswer::Kept(Box::new(report.clone()))),
                "{path}"
            );
            assert_eq!(encode_kept_response(&report), Ok(bytes), "{path}");
        }
    }

    // The `pruned` answer decodes to the result it states, finished or not, and the
    // result encodes to its bytes.
    #[test]
    fn a_prune_result_decodes_to_what_it_states_and_encodes_to_its_bytes() {
        for (path, report) in [
            ("valid/pruned-response.json", stated_prune_report()),
            (
                "valid/pruned-incomplete-response.json",
                incomplete_prune_report(),
            ),
        ] {
            let bytes = overview_fixture(path);
            assert_eq!(
                decode_prune_response(&bytes),
                Ok(PruneAnswer::Pruned(Box::new(report.clone()))),
                "{path}"
            );
            assert_eq!(encode_prune_response(&report), Ok(bytes), "{path}");
        }
    }

    // A `prune` refused because a held run is working is `runner_busy`, and an earlier
    // serving process's `invalid_request` is a refusal of either request; an error word
    // outside the closed set is unreadable.
    #[test]
    fn a_refused_kept_or_prune_request_is_its_closed_error() {
        assert_eq!(
            decode_prune_response(&overview_fixture("valid/runner-busy-response.json")),
            Ok(PruneAnswer::Refused(ControlError::RunnerBusy))
        );
        let invalid_request =
            b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"invalid_request\"}\n";
        assert_eq!(
            decode_kept_response(invalid_request),
            Ok(KeptAnswer::Refused(ControlError::InvalidRequest))
        );
        assert_eq!(
            decode_prune_response(invalid_request),
            Ok(PruneAnswer::Refused(ControlError::InvalidRequest))
        );
        let not_held =
            b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"assignment_not_held\"}\n";
        assert_eq!(
            decode_kept_response(not_held),
            Err(ProtocolFailure::Invalid)
        );
        assert_eq!(
            decode_prune_response(not_held),
            Err(ProtocolFailure::Invalid)
        );
    }

    /// A change to an answer's JSON that makes it one the reader refuses.
    type Edit = fn(&mut serde_json::Value);

    /// The JSON of a fixture, to change before it is encoded again.
    fn fixture_value(path: &str) -> serde_json::Value {
        serde_json::from_slice(&overview_fixture(path)).unwrap()
    }

    // A `kept` answer whose members do not pair as the report states them, or that
    // names a path, an ID or more entries than a reader admits, is invalid.
    #[test]
    fn a_kept_report_the_reader_cannot_read_is_invalid() {
        for path in [
            "invalid/kept-due-without-bound.json",
            "invalid/kept-in-use-with-bytes.json",
            "invalid/kept-unknown-state.json",
            "invalid/kept-cache-measured-without-bytes.json",
        ] {
            assert_eq!(
                decode_kept_response(&overview_fixture(path)),
                Err(ProtocolFailure::Invalid),
                "{path}"
            );
        }

        let stated = fixture_value("valid/kept-response.json");
        let edits: [(&str, Edit); 15] = [
            ("schema version", |value| value["schemaVersion"] = 2.into()),
            ("pruned outcome", |value| value["outcome"] = "pruned".into()),
            ("unknown member", |value| value["kept"]["extra"] = 1.into()),
            ("absent bound", |value| {
                value["kept"]["keptRuns"]
                    .as_object_mut()
                    .unwrap()
                    .remove("maximumAgeDays");
            }),
            ("kept with a bound", |value| {
                value["kept"]["workspaces"][0]["bound"] = "age".into();
            }),
            ("failed with bytes", |value| {
                value["kept"]["workspaces"][3]["bytes"] = 1.into();
            }),
            ("one ID alone", |value| {
                value["kept"]["workspaces"][2]["runId"] = "run_01k0z6r1w8f4jy2m7q9v3x5abg".into();
            }),
            ("mistyped ID", |value| {
                value["kept"]["workspaces"][0]["attemptId"] =
                    "run_01k0z6r1w8f4jy2m7q9v3x5abc".into();
            }),
            ("relative directory", |value| {
                value["kept"]["workspaces"][0]["directories"][0] = "runs/abc".into();
            }),
            ("no directory", |value| {
                value["kept"]["workspaces"][0]["directories"] = serde_json::json!([]);
            }),
            ("unknown reason", |value| {
                value["kept"]["workspaces"][0]["reason"] = "unknown_reason".into();
            }),
            ("relative cache", |value| {
                value["kept"]["buildCaches"][1]["path"] = "cache".into();
            }),
            ("due past the cache", |value| {
                value["kept"]["buildCaches"][0]["dueBytes"] = 12_884_901_889_u64.into();
            }),
            ("unmeasured with bytes", |value| {
                value["kept"]["buildCaches"][1]["bytes"] = 0.into();
            }),
            ("too many caches", |value| {
                let cache = value["kept"]["buildCaches"][1].clone();
                value["kept"]["buildCaches"] = serde_json::Value::Array(vec![cache; 17]);
            }),
        ];
        for (name, edit) in edits {
            let mut refused = stated.clone();
            edit(&mut refused);
            assert_eq!(
                decode_kept_response(&encoded_value(&refused)),
                Err(ProtocolFailure::Invalid),
                "{name}"
            );
        }

        // The workspace without IDs, so that 4097 of them still fit the byte bound.
        let mut at_the_bounds = stated;
        let workspace = at_the_bounds["kept"]["workspaces"][2].clone();
        at_the_bounds["kept"]["workspaces"] = serde_json::Value::Array(vec![workspace; 4_096]);
        let cache = at_the_bounds["kept"]["buildCaches"][1].clone();
        at_the_bounds["kept"]["buildCaches"] = serde_json::Value::Array(vec![cache; 16]);
        let Ok(KeptAnswer::Kept(report)) = decode_kept_response(&encoded_value(&at_the_bounds))
        else {
            panic!("the report at its bounds did not decode");
        };
        assert_eq!(
            (report.workspaces.len(), report.build_caches.len()),
            (4_096, 16)
        );
        let workspace = at_the_bounds["kept"]["workspaces"][0].clone();
        at_the_bounds["kept"]["workspaces"]
            .as_array_mut()
            .unwrap()
            .push(workspace);
        assert_eq!(
            decode_kept_response(&encoded_value(&at_the_bounds)),
            Err(ProtocolFailure::Invalid)
        );
    }

    // A `pruned` answer with an unknown result or bound, a lone ID, a relative path or
    // more entries than a reader admits is invalid.
    #[test]
    fn a_prune_result_the_reader_cannot_read_is_invalid() {
        assert_eq!(
            decode_prune_response(&overview_fixture("invalid/pruned-unknown-result.json")),
            Err(ProtocolFailure::Invalid)
        );
        let stated = fixture_value("valid/pruned-response.json");
        let edits: [(&str, Edit); 8] = [
            ("kept outcome", |value| value["outcome"] = "kept".into()),
            ("unknown member", |value| {
                value["pruned"]["extra"] = 1.into()
            }),
            ("no completion", |value| {
                value["pruned"].as_object_mut().unwrap().remove("complete");
            }),
            ("unknown bound", |value| {
                value["pruned"]["directories"][0]["bound"] = "size".into();
            }),
            ("one ID alone", |value| {
                value["pruned"]["directories"][1]["assignmentId"] =
                    "asn_01k0z6r1w8f4jy2m7q9v3x5abh".into();
            }),
            ("relative directory", |value| {
                value["pruned"]["directories"][0]["path"] = "runs/abc".into();
            }),
            ("relative cache", |value| {
                value["pruned"]["buildCaches"][0]["path"] = "cache".into();
            }),
            ("too many caches", |value| {
                let cache = value["pruned"]["buildCaches"][0].clone();
                value["pruned"]["buildCaches"] = serde_json::Value::Array(vec![cache; 17]);
            }),
        ];
        for (name, edit) in edits {
            let mut refused = stated.clone();
            edit(&mut refused);
            assert_eq!(
                decode_prune_response(&encoded_value(&refused)),
                Err(ProtocolFailure::Invalid),
                "{name}"
            );
        }

        // The directory without IDs, so that 4097 of them still fit the byte bound.
        let mut at_the_bounds = stated;
        let directory = at_the_bounds["pruned"]["directories"][1].clone();
        at_the_bounds["pruned"]["directories"] =
            serde_json::Value::Array(vec![directory.clone(); 4_096]);
        let Ok(PruneAnswer::Pruned(report)) = decode_prune_response(&encoded_value(&at_the_bounds))
        else {
            panic!("the result at its bounds did not decode");
        };
        assert_eq!(report.directories.len(), 4_096);
        at_the_bounds["pruned"]["directories"]
            .as_array_mut()
            .unwrap()
            .push(directory);
        assert_eq!(
            decode_prune_response(&encoded_value(&at_the_bounds)),
            Err(ProtocolFailure::Invalid)
        );
    }

    // Both answers are read within the 1048576-byte bound of the large answers,
    // the LF included.
    #[test]
    fn kept_and_pruned_answers_share_the_large_answer_bound() {
        type Decode = fn(&[u8]) -> Result<bool, ProtocolFailure>;
        let kept: Decode =
            |bytes| decode_kept_response(bytes).map(|answer| matches!(answer, KeptAnswer::Kept(_)));
        let pruned: Decode = |bytes| {
            decode_prune_response(bytes).map(|answer| matches!(answer, PruneAnswer::Pruned(_)))
        };
        for (path, decode) in [
            ("valid/kept-response.json", kept),
            ("valid/pruned-response.json", pruned),
        ] {
            let mut encoded = overview_fixture(path);
            encoded.splice(
                encoded.len() - 1..encoded.len() - 1,
                std::iter::repeat_n(b' ', OVERVIEW_RESPONSE_LIMIT - encoded.len()),
            );
            assert_eq!(encoded.len(), 1_048_576);
            assert_eq!(decode(&encoded), Ok(true), "{path}");
            encoded.insert(encoded.len() - 1, b' ');
            assert_eq!(encoded.len(), 1_048_577);
            assert_eq!(decode(&encoded), Err(ProtocolFailure::Invalid), "{path}");
        }
    }
}
