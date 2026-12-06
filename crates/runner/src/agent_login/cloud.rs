//! The runner's requests to Cloud for what it keeps in its agent-login
//! directory: its agent-login status and one delivery, which name neither a
//! boot nor an assignment, since an agent login is a standing install bound
//! to the runner alone, and the OAuth providers an assignment can be issued
//! a grant token of, the names of every row of Cloud's
//! provider table and the token of one of them, which name
//! both; and its report of where an assignment's credentials
//! come from and whether a provider refused or limited a key it issued, and
//! its question whether the assignment's run acts as a member, which name
//! both too. Each is a POST on the
//! HTTP base of the runner's endpoint, authenticated by the enrolled runner
//! credential.

use std::time::Duration;

use base64::Engine as _;
use reqwest::StatusCode;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use useful_execution::{ClaudeCodeCloudProvider, IntegrationAs};
use zeroize::Zeroizing;

use super::readiness::{LastUse, UseOutcome};
use super::sign_in::{SignInAnswer, SignInReport};
use super::{FailureCause, OperatingSystem};
use crate::control_protocol::{AgentLoginProvider, AgentLoginState};
use crate::runner_http::{self, SensitiveString, ServingTarget};

const STATUS_PATH: &str = "/v1/runner/credentials/status";
const DELIVERY_PATH: &str = "/v1/runner/credentials/delivery";
const GRANT_TOKEN_PATH: &str = "/v1/runner/credentials/access-token";
const SECRET_PATH: &str = "/v1/runner/credentials/secret";
const GRANT_PROVIDERS_PATH: &str = "/v1/runner/credentials/oauth-providers";
const CREDENTIAL_PROVIDERS_PATH: &str = "/v1/runner/credentials/providers";
const CREDENTIAL_SOURCES_PATH: &str = "/v1/runner/credential-sources";
const TOKEN_FAILURE_PATH: &str = "/v1/runner/credentials/token-failure";
const HOST_DECLARATIONS_PATH: &str = "/v1/runner/credentials/host-declarations";
const SIGN_INS_PATH: &str = "/v1/runner/credentials/sign-ins";
const ASSIGNMENT_LOGIN_PATH: &str = "/v1/runner/credentials/login";
const ASSIGNMENT_SIGN_IN_PATH: &str = "/v1/runner/credentials/sign-in";
const RUN_ACTOR_PATH: &str = "/v1/runner/credentials/run-actor";
/// Cloud accepts no larger material for any provider.
const MAXIMUM_MATERIAL_BYTES: usize = 32 * 1024;
/// Cloud lists no more providers for an assignment.
const MAXIMUM_LISTED_PROVIDERS: usize = 32;
/// Cloud's provider table has no more rows, the Gateway's
/// `MaximumCredentialProviders`.
const MAXIMUM_CREDENTIAL_PROVIDERS: usize = 256;
/// The longest provider id, `^[a-z][a-z0-9.-]{0,62}$`.
const MAXIMUM_PROVIDER_ID_BYTES: usize = 63;

/// Cloud's side of agent-login setup. Each call blocks until Cloud answers
/// or the request fails, so a caller on an async runtime runs it on a
/// blocking thread.
pub(crate) trait AgentLoginCloud: Send + Sync {
    /// Which agent logins Cloud has authorized for this runner among the
    /// providers the request names. An entry for a provider this build
    /// cannot install is dropped.
    fn status(&self, request: &StatusRequest) -> Result<Vec<ProviderLogin>, CloudFailure>;

    /// One generation of one agent login.
    fn delivery(&self, request: &DeliveryRequest) -> Result<Delivery, DeliveryFailure>;

    /// The access token of the grant Cloud resolves for the assignment the
    /// request names. A Cloud without the route answers `NoRoute`.
    fn grant_token(&self, request: &GrantTokenRequest) -> Result<IssuedToken, GrantTokenFailure>;

    /// The secret Cloud resolves for a key and side of this assignment.
    fn secret(&self, request: &SecretRequest) -> Result<IssuedSecret, SecretFailure>;

    /// The OAuth providers Cloud can issue the assignment the request names
    /// a grant token of, in its order, each with the two names its token is
    /// offered under. A Cloud without the route answers `NoRoute`.
    fn grant_providers(
        &self,
        request: &GrantProvidersRequest,
    ) -> Result<Vec<ListedProvider>, GrantProvidersFailure>;

    /// Every row of Cloud's provider table, each with the two names its token is offered under,
    /// which the runner blocks for an assignment admitted in `cloud`: the request and answers of
    /// `grant_providers` under another path, with at most 256 entries, the
    /// runner's three among them. A Cloud without the route answers
    /// `NoRoute`.
    fn credential_providers(
        &self,
        request: &GrantProvidersRequest,
    ) -> Result<Vec<ListedProvider>, GrantProvidersFailure>;

    /// Tells Cloud where the credentials of the assignment the request names
    /// come from in one bounded request; Cloud
    /// answers nothing more than that it recorded the report. A Cloud
    /// without the route answers `NoRoute`.
    fn credential_picks(
        &self,
        request: &CredentialPicksRequest,
    ) -> Result<(), CredentialPicksFailure>;

    /// Reports an observed failure of an API key issued to the assignment.
    fn token_failure(&self, request: &TokenFailureRequest)
    -> Result<(), TokenFailureReportFailure>;

    /// Reports the host's selections and last checks, and learns the runner's declarations.
    fn host_declarations(
        &self,
        report: &HostDeclarationReport,
    ) -> Result<Vec<HostDeclaration>, CloudFailure>;

    /// Reports the runner's held sign-ins and the progress of its login processes.
    fn sign_ins(&self, _report: &SignInReport<'_>) -> Result<SignInAnswer, CloudFailure> {
        Err(CloudFailure::Status(404))
    }

    /// Resolves the run actor's Codex credential on the runner holding the assignment.
    fn assignment_login(
        &self,
        _boot_id: &str,
        _assignment_id: &str,
    ) -> Result<AssignmentLoginAnswer, CloudFailure> {
        Ok(AssignmentLoginAnswer::NotConnected)
    }

    /// Resolves the run actor's Claude Code sign-in on the runner that holds this assignment.
    fn assignment_sign_in(
        &self,
        _boot_id: &str,
        _assignment_id: &str,
    ) -> Result<AssignmentSignInAnswer, CloudFailure> {
        Ok(AssignmentSignInAnswer::NotSignedIn)
    }

    /// Whether the run acts as a member, as answered for the boot holding this assignment.
    fn assignment_has_member(
        &self,
        _boot_id: &str,
        _assignment_id: &str,
    ) -> Result<bool, CloudFailure> {
        Err(CloudFailure::Status(404))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AssignmentLoginAnswer {
    Connected(AssignmentLogin),
    NotConnected,
    NoMember,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AssignmentLogin {
    schema_version: u32,
    #[serde(rename = "credentialId")]
    pub(crate) agent_login_id: String,
    pub(crate) generation: u64,
}

#[cfg(test)]
impl AssignmentLogin {
    pub(crate) fn fixture(agent_login_id: &str, generation: u64) -> Self {
        Self {
            schema_version: 1,
            agent_login_id: agent_login_id.to_owned(),
            generation,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssignmentLoginRefusal {
    schema_version: u32,
    reason: LoginRefusalReason,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum LoginRefusalReason {
    AssignmentNotCurrent,
    NoMember,
    Unauthorized,
    NotConnected,
}

#[derive(Clone, Debug)]
pub(crate) enum AssignmentSignInAnswer {
    SignedIn(AssignmentSignIn),
    NotSignedIn,
    NoMember,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AssignmentSignIn {
    schema_version: u32,
    pub(crate) sign_in_id: String,
    pub(crate) generation: u64,
}

#[cfg(test)]
impl AssignmentSignIn {
    pub(crate) fn fixture(sign_in_id: &str, generation: u64) -> Self {
        Self {
            schema_version: 1,
            sign_in_id: sign_in_id.to_owned(),
            generation,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssignmentCredentialRequest<'a> {
    schema_version: u32,
    boot_id: &'a str,
    assignment_id: &'a str,
    provider: AgentLoginProvider,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AssignmentSignInRefusal {
    schema_version: u32,
    reason: SignInRefusalReason,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SignInRefusalReason {
    AssignmentNotCurrent,
    NoMember,
    Unauthorized,
    NotSignedIn,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunActorRequest<'a> {
    schema_version: u32,
    boot_id: &'a str,
    assignment_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunActorAnswer {
    schema_version: u32,
    member: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RunActorRefusal {
    schema_version: u32,
    reason: RunActorRefusalReason,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RunActorRefusalReason {
    AssignmentNotCurrent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostDeclarationReport {
    pub(crate) selected: Vec<ClaudeCodeCloudProvider>,
    pub(crate) checks: Vec<HostDeclarationCheck>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HostDeclarationCheck {
    pub(crate) cloud_provider: ClaudeCodeCloudProvider,
    pub(crate) outcome: UseOutcome,
    #[serde(serialize_with = "serialize_check_time")]
    pub(crate) checked_at: OffsetDateTime,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HostDeclaration {
    pub(crate) id: String,
    pub(crate) cloud_provider: ClaudeCodeCloudProvider,
}

/// What the runner tells Cloud when it asks for its status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StatusRequest {
    pub(crate) os: OperatingSystem,
    /// Each provider the runner can install, at most once.
    pub(crate) providers: Vec<AgentLoginProvider>,
    pub(crate) installed: Vec<InstalledLogin>,
}

/// One installed credential and the runner's last observation of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InstalledLogin {
    pub(crate) agent_login_id: String,
    pub(crate) generation: u64,
    pub(crate) state: AgentLoginState,
    pub(crate) last_use: Option<LastUse>,
}

/// Cloud's answer about one provider the runner named.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ProviderLogin {
    pub(crate) provider: AgentLoginProvider,
    pub(crate) agent_login_id: String,
    pub(crate) status: LoginStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoginStatus {
    Authorized {
        generation: u64,
        record_schema_version: u32,
    },
    Revoked,
    Unauthorized,
    UnsupportedTarget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DeliveryRequest {
    pub(crate) os: OperatingSystem,
    pub(crate) provider: AgentLoginProvider,
    pub(crate) agent_login_id: String,
    pub(crate) generation: u64,
}

/// One delivered generation of an agent login.
#[derive(Debug)]
pub(crate) struct Delivery {
    pub(crate) provider: AgentLoginProvider,
    pub(crate) agent_login_id: String,
    pub(crate) generation: u64,
    pub(crate) record_schema_version: u32,
    pub(crate) material: LoginMaterial,
}

/// Decoded agent-login material: cleared when dropped and never shown by
/// `Debug`.
pub(crate) struct LoginMaterial(Zeroizing<Vec<u8>>);

impl LoginMaterial {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }
}

impl std::fmt::Debug for LoginMaterial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LoginMaterial([redacted])")
    }
}

/// The reason Cloud names when it refuses a delivery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeliveryRefusal {
    Unauthorized,
    Revoked,
    StaleGeneration,
    UnsupportedTarget,
}

/// A request Cloud did not answer usefully; the runner records any of them
/// as `cloud_unavailable` for a provider it last knew as authorized or
/// installed, and keeps what it knew of any other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CloudFailure {
    /// No answer: the connection failed or timed out.
    Transport,
    /// A status other than the request's answers, as from a Cloud without
    /// the routes or one that is failing.
    Status(u16),
    /// An answer the runner must not trust: not private, not JSON, too
    /// large, or not the closed shape of schema version 1.
    InvalidResponse,
}

impl CloudFailure {
    pub(crate) const fn cause(self) -> FailureCause {
        match self {
            Self::Transport => FailureCause::Transport,
            Self::Status(status) => FailureCause::HttpStatus(status),
            Self::InvalidResponse => FailureCause::InvalidResponse,
        }
    }
}

/// A provider whose token the runner asks Cloud for: one of the runner's
/// three OAuth providers, GitHub, GitLab.com and Linear, an OAuth provider a
/// deployment added by configuration, which Cloud lists by its id, or the key
/// service of a coding agent, whose key Cloud issues over the secret route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GrantProvider(GrantProviderKind);

#[derive(Clone, Debug, Eq, PartialEq)]
enum GrantProviderKind {
    /// GitHub, GitLab.com or Linear.
    Runner(RunnerGrantProvider),
    /// A valid provider id of the OAuth list that is not one of the
    /// runner's three.
    Configured(String),
    /// A coding agent's key service, never one of the runner's three; its key is
    /// issued from an integration token.
    TokenService(String),
}

/// One of the runner's three OAuth providers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerGrantProvider {
    Github,
    Gitlab,
    Linear,
}

impl RunnerGrantProvider {
    const ALL: [Self; 3] = [Self::Github, Self::Gitlab, Self::Linear];

    const fn agent_login_provider(self) -> AgentLoginProvider {
        match self {
            Self::Github => AgentLoginProvider::Github,
            Self::Gitlab => AgentLoginProvider::Gitlab,
            Self::Linear => AgentLoginProvider::Linear,
        }
    }

    /// Cloud's id of the provider, as `AgentLoginProvider::grant_provider`
    /// names it.
    const fn cloud_id(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab.com",
            Self::Linear => "linear",
        }
    }
}

impl GrantProvider {
    /// The provider Cloud lists as `id`: one of the runner's three where
    /// `id` is the grant provider of one (`github`, `gitlab.com` or
    /// `linear`), and a configured provider for any other valid provider id,
    /// so `gitlab` is a configured provider and not the runner's GitLab.
    /// `None` for an id outside `^[a-z][a-z0-9.-]{0,62}$`.
    pub(crate) fn listed(id: &str) -> Option<Self> {
        if !valid_provider_id(id) {
            return None;
        }
        Some(Self(
            RunnerGrantProvider::ALL
                .into_iter()
                .find(|provider| provider.cloud_id() == id)
                .map_or_else(
                    || GrantProviderKind::Configured(id.to_owned()),
                    GrantProviderKind::Runner,
                ),
        ))
    }

    /// The key service Cloud knows as `id`; `None` for an id outside
    /// `^[a-z][a-z0-9.-]{0,62}$` and for `github`, `gitlab.com` and
    /// `linear`, which are never key services.
    pub(crate) fn token_service(id: &str) -> Option<Self> {
        (valid_provider_id(id) && !runner_provider_id(id))
            .then(|| Self(GrantProviderKind::TokenService(id.to_owned())))
    }

    /// Cloud's id of the provider, which a token request names and its
    /// answer repeats: `github`, `gitlab.com` or `linear` for the runner's
    /// three, and the listed id for any other provider.
    pub(crate) fn cloud_id(&self) -> &str {
        match &self.0 {
            GrantProviderKind::Runner(provider) => provider.cloud_id(),
            GrantProviderKind::Configured(id) | GrantProviderKind::TokenService(id) => id,
        }
    }

    /// The runner's own provider for its three; `None` for a configured
    /// provider and a key service.
    pub(crate) const fn agent_login_provider(&self) -> Option<AgentLoginProvider> {
        match &self.0 {
            GrantProviderKind::Runner(provider) => Some(provider.agent_login_provider()),
            GrantProviderKind::Configured(_) | GrantProviderKind::TokenService(_) => None,
        }
    }

    /// Whether Cloud issues an organization's OAuth credential for this kind of provider.
    pub(crate) const fn supports_organization_grant(&self) -> bool {
        matches!(&self.0, GrantProviderKind::Configured(_))
    }

    const fn is_token_service(&self) -> bool {
        matches!(self.0, GrantProviderKind::TokenService(_))
    }

    /// What the ID `id` Cloud named a token of the provider by issued it:
    /// for `github` a grant (`pgr_`) or a GitHub App installation
    /// (`ghi_`), for any other OAuth provider a grant alone, and for a key
    /// service an integration token (`itk_`) alone. `None` for an ID
    /// of another kind or form, an answer the runner cannot trust.
    pub(crate) fn issuer(&self, id: String) -> Option<Issuer> {
        let issuer = match &self.0 {
            GrantProviderKind::TokenService(_) => Issuer::IntegrationToken(id),
            GrantProviderKind::Runner(RunnerGrantProvider::Github)
                if id.starts_with(Issuer::INSTALLATION_PREFIX) =>
            {
                Issuer::Installation(id)
            }
            GrantProviderKind::Runner(_) | GrantProviderKind::Configured(_) => Issuer::Grant(id),
        };
        issuer.valid().then_some(issuer)
    }
}

/// What Cloud issued a token under, by its ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Issuer {
    /// A member's or organization's grant, by its `pgr_` ID.
    Grant(String),
    /// For `github`, the organization's GitHub App installation, by its `ghi_` ID.
    Installation(String),
    /// For a key service, an integration token, by its `itk_` ID.
    IntegrationToken(String),
}

impl Issuer {
    const INSTALLATION_PREFIX: &'static str = "ghi_";

    /// The issuer's ID.
    pub(crate) fn id(&self) -> &str {
        match self {
            Self::Grant(id) | Self::Installation(id) | Self::IntegrationToken(id) => id,
        }
    }

    /// The prefix an ID of the issuer's kind has.
    const fn prefix(&self) -> &'static str {
        match self {
            Self::Grant(_) => "pgr_",
            Self::Installation(_) => Self::INSTALLATION_PREFIX,
            Self::IntegrationToken(_) => "itk_",
        }
    }

    /// Whether the issuer's ID is one of its kind's form.
    pub(crate) fn valid(&self) -> bool {
        useful_support::valid_typed_id(self.id(), self.prefix())
    }

    /// The grant's `pgr_` ID, where the issuer is a grant.
    pub(crate) fn grant_id(&self) -> Option<&str> {
        match self {
            Self::Grant(id) => Some(id),
            Self::Installation(_) | Self::IntegrationToken(_) => None,
        }
    }

    /// The installation's `ghi_` ID, where the issuer is an installation.
    pub(crate) fn installation_id(&self) -> Option<&str> {
        match self {
            Self::Installation(id) => Some(id),
            Self::Grant(_) | Self::IntegrationToken(_) => None,
        }
    }
}

/// Whether `id` is Cloud's id of one of the runner's three.
fn runner_provider_id(id: &str) -> bool {
    RunnerGrantProvider::ALL
        .into_iter()
        .any(|provider| provider.cloud_id() == id)
}

impl TryFrom<AgentLoginProvider> for GrantProvider {
    /// An installable provider, which has no grant token.
    type Error = AgentLoginProvider;

    /// GitHub, GitLab or Linear; an installable provider is refused as
    /// itself.
    fn try_from(provider: AgentLoginProvider) -> Result<Self, Self::Error> {
        let runner = match provider {
            AgentLoginProvider::Github => RunnerGrantProvider::Github,
            AgentLoginProvider::Gitlab => RunnerGrantProvider::Gitlab,
            AgentLoginProvider::Linear => RunnerGrantProvider::Linear,
            AgentLoginProvider::Codex | AgentLoginProvider::ClaudeCode => return Err(provider),
        };
        Ok(Self(GrantProviderKind::Runner(runner)))
    }
}

/// Whether `id` is a provider id, `^[a-z][a-z0-9.-]{0,62}$`.
fn valid_provider_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    id.len() <= MAXIMUM_PROVIDER_ID_BYTES
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
}

/// A request for the access token of the grant of an assignment the runner
/// holds, for one provider and credential side.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GrantTokenRequest {
    pub(crate) boot_id: String,
    pub(crate) assignment_id: String,
    pub(crate) provider: GrantProvider,
    pub(crate) side: IntegrationAs,
}

/// A request for the OAuth providers of an assignment the runner
/// holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GrantProvidersRequest {
    pub(crate) boot_id: String,
    pub(crate) assignment_id: String,
}

/// One provider Cloud lists for an assignment: its id, which is a provider
/// id, and the names its token and the path of its file are to be offered
/// under, which the runner has not yet checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ListedProvider {
    pub(crate) provider: String,
    pub(crate) token: String,
    pub(crate) token_file: String,
}

/// A provider list Cloud did not answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantProvidersFailure {
    /// Cloud has no such route (404): it lists nothing, and is asked for
    /// the runner's three as before the list.
    NoRoute,
    /// Cloud does not count the assignment as one this boot holds (409).
    AssignmentNotCurrent,
    Cloud(CloudFailure),
}

impl From<CloudFailure> for GrantProvidersFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

/// The concrete credential side Cloud used to issue a token.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum IssuedTokenSide {
    Member,
    Org,
}

impl IssuedTokenSide {
    pub(crate) fn matches_request(self, requested: IntegrationAs) -> bool {
        matches!(
            (requested, self),
            (IntegrationAs::Any, _)
                | (IntegrationAs::Member, Self::Member)
                | (IntegrationAs::Org, Self::Org)
        )
    }

    fn matches(self, requested: IntegrationAs, issuer: &Issuer, provider: &GrantProvider) -> bool {
        self.matches_request(requested)
            && match (issuer, self) {
                (Issuer::Grant(_), Self::Member)
                | (Issuer::Installation(_), Self::Org)
                | (Issuer::IntegrationToken(_), _) => true,
                (Issuer::Grant(_), Self::Org) => provider.supports_organization_grant(),
                (Issuer::Installation(_), Self::Member) => false,
            }
    }
}

/// The access token Cloud issued from a member's or organization's grant,
/// for `github` under the organization's installation, or a coding agent's key
/// from an integration token.
#[derive(Debug)]
pub(crate) struct IssuedToken {
    /// What issued it, as the provider admits (`GrantProvider::issuer`).
    pub(crate) issuer: Issuer,
    pub(crate) side: IssuedTokenSide,
    /// The grant's generation the token belongs to, or the integration
    /// token's version, at least 1.
    pub(crate) generation: u64,
    pub(crate) access_token: GrantAccessToken,
    pub(crate) expires_at: OffsetDateTime,
    /// How long the runner waits before asking again.
    pub(crate) refresh_after: std::time::Duration,
}

/// A grant access token: one line of 1 to 4096 printable characters
/// without spaces, cleared when dropped and never shown by `Debug`.
pub(crate) struct GrantAccessToken(Zeroizing<Vec<u8>>);

impl GrantAccessToken {
    /// The token `bytes` hold; `None` when they are not one of its form.
    pub(crate) fn new(bytes: &[u8]) -> Option<Self> {
        super::valid_token(bytes).then(|| Self(Zeroizing::new(bytes.to_vec())))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for GrantAccessToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("GrantAccessToken([redacted])")
    }
}

/// The reason Cloud names when it issues no token.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantTokenRefusal {
    Unauthorized,
    NoMember,
    Revoked,
    NeedsAttention,
    ProviderUnavailable,
    AssignmentNotCurrent,
}

/// Why Cloud refused a credential that needs attention.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CredentialReason {
    Expired,
    Refused,
    Exhausted,
    ScopeMissing,
    UnverifiedAuthority,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantTokenFailure {
    Refused(GrantTokenRefusal),
    NeedsAttention(CredentialReason),
    /// The organization's side refused after Cloud found the run has no member.
    RefusedWithoutMember(GrantTokenRejection),
    /// Cloud has no such route, so it authorizes nothing.
    NoRoute,
    Cloud(CloudFailure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GrantTokenRejection {
    Refused(GrantTokenRefusal),
    NeedsAttention(CredentialReason),
}

impl GrantTokenRejection {
    fn failure(self, no_member: bool) -> GrantTokenFailure {
        if no_member {
            return GrantTokenFailure::RefusedWithoutMember(self);
        }
        match self {
            Self::Refused(reason) => GrantTokenFailure::Refused(reason),
            Self::NeedsAttention(reason) => GrantTokenFailure::NeedsAttention(reason),
        }
    }
}

impl GrantTokenFailure {
    pub(super) fn rejection(self) -> Option<GrantTokenRejection> {
        match self {
            Self::Refused(reason) => Some(GrantTokenRejection::Refused(reason)),
            Self::NeedsAttention(reason) => Some(GrantTokenRejection::NeedsAttention(reason)),
            Self::RefusedWithoutMember(rejection) => Some(rejection),
            Self::NoRoute | Self::Cloud(_) => None,
        }
    }

    pub(super) fn no_member(self) -> bool {
        matches!(
            self,
            Self::Refused(GrantTokenRefusal::NoMember) | Self::RefusedWithoutMember(_)
        )
    }

    /// The refusal label used in credential pick reports.
    pub(crate) fn refusal(self) -> Option<GrantTokenRefusal> {
        Some(match self.rejection()? {
            GrantTokenRejection::Refused(GrantTokenRefusal::NoMember) => {
                GrantTokenRefusal::Unauthorized
            }
            GrantTokenRejection::Refused(refusal) => refusal,
            GrantTokenRejection::NeedsAttention(_) => GrantTokenRefusal::NeedsAttention,
        })
    }
}

impl From<CloudFailure> for GrantTokenFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SecretRequest {
    pub(crate) boot_id: String,
    pub(crate) assignment_id: String,
    pub(crate) key: String,
    pub(crate) side: IntegrationAs,
}

#[derive(Debug)]
pub(crate) struct IssuedSecret {
    pub(crate) key: String,
    pub(crate) side: IssuedTokenSide,
    pub(crate) secret_id: String,
    pub(crate) version: u64,
    pub(crate) value: GrantAccessToken,
    pub(crate) expires_at: OffsetDateTime,
    pub(crate) refresh_after: Duration,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SecretRefusal {
    Unauthorized,
    NoMember,
    Revoked,
    NeedsAttention,
    AssignmentNotCurrent,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SecretFailure {
    Refused {
        reason: SecretRefusal,
        no_member: bool,
    },
    NoRoute,
    Cloud(CloudFailure),
}

/// A refusal of the secret route, with the reason of a credential that needs attention.
fn secret_route_refusal(
    body: &[u8],
    side: IntegrationAs,
) -> Result<SecretRefusalAnswer, CloudFailure> {
    let refusal: SecretRefusalAnswer =
        serde_json::from_slice(body).map_err(|_| CloudFailure::InvalidResponse)?;
    // Cloud names a credential reason exactly when the credential needs attention.
    if refusal.schema_version != 1
        || (refusal.reason == SecretRefusal::NeedsAttention) != refusal.credential_reason.is_some()
        || refusal.no_member
            && (side != IntegrationAs::Any || refusal.reason == SecretRefusal::NoMember)
    {
        return Err(CloudFailure::InvalidResponse);
    }
    Ok(refusal)
}

impl From<CloudFailure> for SecretFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

/// The most picks Cloud accepts in one report.
pub(super) const MAXIMUM_CREDENTIAL_PICKS: usize = 256;

/// A snapshot of the assignment's credential picks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CredentialPicksRequest {
    pub(crate) boot_id: String,
    pub(crate) assignment_id: String,
    pub(crate) picks: Vec<CredentialPick>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CredentialPickKind {
    Integration,
    Secret,
}

/// The runner's claim about what answered an integration or secret requirement.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialPick {
    pub(crate) workflow_path: Option<String>,
    pub(crate) kind: CredentialPickKind,
    pub(crate) integration: String,
    pub(crate) replaced_integration: Option<String>,
    pub(crate) requirement: Option<IntegrationAs>,
    pub(crate) ordinal: usize,
    pub(crate) step: Option<String>,
    #[serde(flatten)]
    pub(crate) source: CredentialPickSource,
    pub(crate) reason: Option<CredentialPickReason>,
}

impl CredentialPick {
    pub(crate) fn whole_run(integration: &str, source: CredentialPickSource) -> Self {
        Self {
            workflow_path: None,
            kind: CredentialPickKind::Integration,
            integration: integration.to_owned(),
            replaced_integration: None,
            requirement: None,
            ordinal: 0,
            step: None,
            source,
            reason: None,
        }
    }
}

/// The claim's source and the identifier Cloud uses to verify it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "source",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum CredentialPickSource {
    Host,
    None,
    Credential {
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
    },
    OrgIntegration {
        installation_id: String,
    },
    Token {
        credential_id: String,
    },
    Secret {
        credential_id: String,
    },
    DeclaredHost {
        credential_id: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CredentialPickReason {
    CloudUnavailable,
    PreferredCredentialAvailable,
    #[serde(untagged)]
    Refused(GrantTokenRefusal),
}

/// A credential-source report Cloud did not record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CredentialPicksFailure {
    /// Cloud has no such route, so it records no source.
    NoRoute,
    /// Cloud refused the report (409), or answered it with another status,
    /// or did not answer.
    Cloud(CloudFailure),
}

impl From<CloudFailure> for CredentialPicksFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TokenFailureRequest {
    pub(crate) boot_id: String,
    pub(crate) assignment_id: String,
    pub(crate) token_id: String,
    pub(crate) version: u64,
    pub(crate) outcome: TokenFailureOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TokenFailureOutcome {
    Refused,
    Exhausted { resets_at: Option<u64> },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TokenFailureRefusal {
    CredentialUnknown,
    AssignmentNotCurrent,
}

/// Cloud did not record this report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TokenFailureReportFailure {
    NoRoute,
    Refused(TokenFailureRefusal),
    Cloud(CloudFailure),
}

impl From<CloudFailure> for TokenFailureReportFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeliveryFailure {
    Refused(DeliveryRefusal),
    Cloud(CloudFailure),
}

impl From<CloudFailure> for DeliveryFailure {
    fn from(failure: CloudFailure) -> Self {
        Self::Cloud(failure)
    }
}

/// The requests over HTTP with the runner's current credential.
pub(crate) struct HttpAgentLoginCloud {
    target: ServingTarget,
    timeout: Duration,
}

impl std::fmt::Debug for HttpAgentLoginCloud {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAgentLoginCloud")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HttpAgentLoginCloud {
    pub(crate) fn new(target: ServingTarget) -> Self {
        Self {
            target,
            timeout: runner_http::REQUEST_TIMEOUT,
        }
    }

    /// A provider list of the shape of `grant_providers` from `path`,
    /// each id a provider id, at most once.
    fn list(
        &self,
        path: &str,
        request: &GrantProvidersRequest,
        maximum: usize,
    ) -> Result<Vec<ListedProvider>, GrantProvidersFailure> {
        let body = GrantProvidersRequestBody {
            schema_version: 1,
            boot_id: &request.boot_id,
            assignment_id: &request.assignment_id,
        };
        let response = self.post(path, &body, &[StatusCode::OK, StatusCode::CONFLICT])?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::CONFLICT => {
                let refusal: GrantProvidersRefusalAnswer =
                    serde_json::from_slice(&response.body)
                        .map_err(|_| CloudFailure::InvalidResponse)?;
                if refusal.schema_version != 1 || refusal.reason != "assignment_not_current" {
                    return Err(CloudFailure::InvalidResponse.into());
                }
                return Err(GrantProvidersFailure::AssignmentNotCurrent);
            }
            StatusCode::NOT_FOUND => return Err(GrantProvidersFailure::NoRoute),
            status => return Err(CloudFailure::Status(status.as_u16()).into()),
        }
        let answer: GrantProvidersAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 1 || answer.providers.len() > maximum {
            return Err(CloudFailure::InvalidResponse.into());
        }
        let mut listed: Vec<ListedProvider> = Vec::with_capacity(answer.providers.len());
        for entry in answer.providers {
            // The names are checked where the token is offered, one entry
            // at a time.
            if !valid_provider_id(&entry.provider)
                || listed.iter().any(|known| known.provider == entry.provider)
            {
                return Err(CloudFailure::InvalidResponse.into());
            }
            listed.push(ListedProvider {
                provider: entry.provider,
                token: entry.environment.token,
                token_file: entry.environment.token_file,
            });
        }
        Ok(listed)
    }

    fn post(
        &self,
        path: &str,
        body: &impl Serialize,
        json_statuses: &[StatusCode],
    ) -> Result<runner_http::Response, CloudFailure> {
        // A body that cannot be encoded is never sent.
        let body = serde_json::to_vec(body).map_err(|_| CloudFailure::Transport)?;
        let target = self.target.current();
        runner_http::post_json(
            &target.url(path),
            target.credential(),
            body,
            json_statuses,
            self.timeout,
            None,
        )
        .map_err(|failure| match failure {
            runner_http::Failure::Unavailable | runner_http::Failure::Cancelled => {
                CloudFailure::Transport
            }
            runner_http::Failure::InvalidResponse => CloudFailure::InvalidResponse,
        })
    }
}

impl HttpAgentLoginCloud {
    /// A coding agent's API key, asked over the route that issues a required secret and
    /// answered as the token of its key service.
    fn provider_key(&self, request: &GrantTokenRequest) -> Result<IssuedToken, GrantTokenFailure> {
        let provider = request.provider.cloud_id();
        let body = SecretRequestBody {
            schema_version: 1,
            boot_id: &request.boot_id,
            assignment_id: &request.assignment_id,
            key: None,
            provider: Some(provider),
            side: request.side,
        };
        let response = self.post(SECRET_PATH, &body, &[StatusCode::OK, StatusCode::CONFLICT])?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::CONFLICT => {
                let answer = secret_route_refusal(&response.body, request.side)?;
                let refusal = match (answer.reason, answer.credential_reason) {
                    (SecretRefusal::NeedsAttention, Some(reason)) => {
                        return Err(
                            GrantTokenRejection::NeedsAttention(reason).failure(answer.no_member)
                        );
                    }
                    (SecretRefusal::Unauthorized, _) => GrantTokenRefusal::Unauthorized,
                    (SecretRefusal::NoMember, _) => GrantTokenRefusal::NoMember,
                    (SecretRefusal::Revoked, _) => GrantTokenRefusal::Revoked,
                    (SecretRefusal::AssignmentNotCurrent, _) => {
                        GrantTokenRefusal::AssignmentNotCurrent
                    }
                    (SecretRefusal::Unavailable, _) => GrantTokenRefusal::ProviderUnavailable,
                    (SecretRefusal::NeedsAttention, None) => {
                        return Err(CloudFailure::InvalidResponse.into());
                    }
                };
                return Err(GrantTokenRejection::Refused(refusal).failure(answer.no_member));
            }
            StatusCode::NOT_FOUND => return Err(GrantTokenFailure::NoRoute),
            status => return Err(CloudFailure::Status(status.as_u16()).into()),
        }
        let answer: IssuedProviderKeyAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 1 || answer.provider != provider || answer.version == 0 {
            return Err(CloudFailure::InvalidResponse.into());
        }
        let expires_at = OffsetDateTime::parse(&answer.expires_at, &Rfc3339)
            .map_err(|_| CloudFailure::InvalidResponse)?;
        let issuer = request
            .provider
            .issuer(answer.token_id)
            .ok_or(CloudFailure::InvalidResponse)?;
        let access_token = GrantAccessToken::new(answer.value.0.as_bytes())
            .ok_or(CloudFailure::InvalidResponse)?;
        let token = IssuedToken {
            issuer,
            side: answer.side,
            generation: answer.version,
            access_token,
            expires_at,
            refresh_after: Duration::from_secs(answer.refresh_after_seconds),
        };
        if !token
            .side
            .matches(request.side, &token.issuer, &request.provider)
        {
            return Err(CloudFailure::InvalidResponse.into());
        }
        Ok(token)
    }
}

impl AgentLoginCloud for HttpAgentLoginCloud {
    fn status(&self, request: &StatusRequest) -> Result<Vec<ProviderLogin>, CloudFailure> {
        let body = StatusRequestBody {
            schema_version: 2,
            os: request.os,
            providers: request
                .providers
                .iter()
                .map(|&provider| ProviderReportBody {
                    provider,
                    record_schema_versions: provider.record_schema_versions(),
                })
                .collect(),
            installed: request
                .installed
                .iter()
                .map(InstalledReportBody::from)
                .collect(),
        };
        let response = self.post(STATUS_PATH, &body, &[StatusCode::OK])?;
        if response.status != StatusCode::OK {
            return Err(CloudFailure::Status(response.status.as_u16()));
        }
        let answer: StatusAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 2 {
            return Err(CloudFailure::InvalidResponse);
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut logins: Vec<ProviderLogin> = Vec::with_capacity(answer.logins.len());
        for entry in answer.logins {
            let Some(provider) = AgentLoginProvider::installable(&entry.provider) else {
                continue;
            };
            let status = match (
                entry.state.as_str(),
                entry.generation,
                entry.record_schema_version,
            ) {
                ("authorized", Some(generation), Some(record_schema_version))
                    if valid_login_generation(generation) && record_schema_version >= 1 =>
                {
                    LoginStatus::Authorized {
                        generation,
                        record_schema_version,
                    }
                }
                ("revoked", None, None) => LoginStatus::Revoked,
                ("unauthorized", None, None) => LoginStatus::Unauthorized,
                ("unsupported_target", None, None) => LoginStatus::UnsupportedTarget,
                _ => return Err(CloudFailure::InvalidResponse),
            };
            if !useful_support::valid_typed_id(&entry.agent_login_id, "agl_")
                || !ids.insert(entry.agent_login_id.clone())
            {
                return Err(CloudFailure::InvalidResponse);
            }
            logins.push(ProviderLogin {
                provider,
                agent_login_id: entry.agent_login_id,
                status,
            });
        }
        Ok(logins)
    }

    fn delivery(&self, request: &DeliveryRequest) -> Result<Delivery, DeliveryFailure> {
        let body = DeliveryRequestBody {
            schema_version: 1,
            os: request.os,
            provider: request.provider,
            agent_login_id: &request.agent_login_id,
            generation: request.generation,
        };
        let response = self.post(
            DELIVERY_PATH,
            &body,
            &[StatusCode::OK, StatusCode::CONFLICT],
        )?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::CONFLICT => {
                let refusal: RefusalAnswer = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if refusal.schema_version != 1 {
                    return Err(CloudFailure::InvalidResponse.into());
                }
                return Err(DeliveryFailure::Refused(refusal.reason));
            }
            status => {
                return Err(CloudFailure::Status(status.as_u16()).into());
            }
        }
        let answer: DeliveryAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 1
            || answer.provider != request.provider.as_str()
            || answer.agent_login_id != request.agent_login_id
            || answer.generation != request.generation
            || answer.record_schema_version < 1
        {
            return Err(CloudFailure::InvalidResponse.into());
        }
        let material = base64::engine::general_purpose::STANDARD
            .decode(answer.material.0.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| CloudFailure::InvalidResponse)?;
        if material.is_empty() || material.len() > MAXIMUM_MATERIAL_BYTES {
            return Err(CloudFailure::InvalidResponse.into());
        }
        Ok(Delivery {
            provider: request.provider,
            agent_login_id: answer.agent_login_id,
            generation: answer.generation,
            record_schema_version: answer.record_schema_version,
            material: LoginMaterial(material),
        })
    }

    fn grant_token(&self, request: &GrantTokenRequest) -> Result<IssuedToken, GrantTokenFailure> {
        if request.provider.is_token_service() {
            return self.provider_key(request);
        }
        let provider = request.provider.cloud_id();
        let body = GrantTokenRequestBody {
            schema_version: 2,
            boot_id: &request.boot_id,
            assignment_id: &request.assignment_id,
            provider,
            side: request.side,
        };
        let response = self.post(
            GRANT_TOKEN_PATH,
            &body,
            &[StatusCode::OK, StatusCode::CONFLICT],
        )?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::CONFLICT => {
                let refusal: GrantTokenRefusalAnswer = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if refusal.schema_version != 2
                    || refusal.no_member
                        && (request.side != IntegrationAs::Any
                            || refusal.reason == GrantTokenRefusal::NoMember)
                {
                    return Err(CloudFailure::InvalidResponse.into());
                }
                let rejection = match (refusal.reason, refusal.credential_reason) {
                    (GrantTokenRefusal::NeedsAttention, Some(reason)) => {
                        GrantTokenRejection::NeedsAttention(reason)
                    }
                    (GrantTokenRefusal::NeedsAttention, None) | (_, Some(_)) => {
                        return Err(CloudFailure::InvalidResponse.into());
                    }
                    (reason, None) => GrantTokenRejection::Refused(reason),
                };
                return Err(rejection.failure(refusal.no_member));
            }
            StatusCode::NOT_FOUND => return Err(GrantTokenFailure::NoRoute),
            status => return Err(CloudFailure::Status(status.as_u16()).into()),
        }
        let answer: IssuedTokenAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        let expires_at = OffsetDateTime::parse(&answer.expires_at, &Rfc3339)
            .map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 2 || answer.provider != provider || answer.generation < 1 {
            return Err(CloudFailure::InvalidResponse.into());
        }
        let issuer = request
            .provider
            .issuer(answer.grant_id)
            .ok_or(CloudFailure::InvalidResponse)?;
        let access_token = GrantAccessToken::new(answer.access_token.0.as_bytes())
            .ok_or(CloudFailure::InvalidResponse)?;
        let token = IssuedToken {
            issuer,
            side: answer.side,
            generation: answer.generation,
            access_token,
            expires_at,
            refresh_after: std::time::Duration::from_secs(answer.refresh_after_seconds),
        };
        if !token
            .side
            .matches(request.side, &token.issuer, &request.provider)
        {
            return Err(CloudFailure::InvalidResponse.into());
        }
        Ok(token)
    }

    fn secret(&self, request: &SecretRequest) -> Result<IssuedSecret, SecretFailure> {
        let body = SecretRequestBody {
            schema_version: 1,
            boot_id: &request.boot_id,
            assignment_id: &request.assignment_id,
            key: Some(&request.key),
            provider: None,
            side: request.side,
        };
        let response = self.post(SECRET_PATH, &body, &[StatusCode::OK, StatusCode::CONFLICT])?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::CONFLICT => {
                let refusal = secret_route_refusal(&response.body, request.side)?;
                // A secret needs attention only once it has expired.
                if refusal
                    .credential_reason
                    .is_some_and(|reason| reason != CredentialReason::Expired)
                {
                    return Err(CloudFailure::InvalidResponse.into());
                }
                return Err(SecretFailure::Refused {
                    reason: refusal.reason,
                    no_member: refusal.no_member,
                });
            }
            StatusCode::NOT_FOUND => return Err(SecretFailure::NoRoute),
            status => return Err(CloudFailure::Status(status.as_u16()).into()),
        }
        let answer: IssuedSecretAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 1
            || answer.key != request.key
            || !answer.side.matches_request(request.side)
            || !useful_support::valid_typed_id(&answer.secret_id, "itk_")
            || answer.version == 0
        {
            return Err(CloudFailure::InvalidResponse.into());
        }
        let expires_at = OffsetDateTime::parse(&answer.expires_at, &Rfc3339)
            .map_err(|_| CloudFailure::InvalidResponse)?;
        let value = GrantAccessToken::new(answer.value.0.as_bytes())
            .ok_or(CloudFailure::InvalidResponse)?;
        Ok(IssuedSecret {
            key: answer.key,
            side: answer.side,
            secret_id: answer.secret_id,
            version: answer.version,
            value,
            expires_at,
            refresh_after: Duration::from_secs(answer.refresh_after_seconds),
        })
    }

    fn grant_providers(
        &self,
        request: &GrantProvidersRequest,
    ) -> Result<Vec<ListedProvider>, GrantProvidersFailure> {
        self.list(GRANT_PROVIDERS_PATH, request, MAXIMUM_LISTED_PROVIDERS)
    }

    fn credential_providers(
        &self,
        request: &GrantProvidersRequest,
    ) -> Result<Vec<ListedProvider>, GrantProvidersFailure> {
        self.list(
            CREDENTIAL_PROVIDERS_PATH,
            request,
            MAXIMUM_CREDENTIAL_PROVIDERS,
        )
    }

    fn credential_picks(
        &self,
        request: &CredentialPicksRequest,
    ) -> Result<(), CredentialPicksFailure> {
        let body = CredentialPicksRequestBody {
            schema_version: 3,
            boot_id: &request.boot_id,
            assignment_id: &request.assignment_id,
            picks: &request.picks,
        };
        // Cloud's answer carries nothing the runner reads: a refusal's
        // reason is recorded as its status alone.
        let response = self.post(CREDENTIAL_SOURCES_PATH, &body, &[])?;
        match response.status {
            StatusCode::NO_CONTENT => Ok(()),
            StatusCode::NOT_FOUND => Err(CredentialPicksFailure::NoRoute),
            status => Err(CloudFailure::Status(status.as_u16()).into()),
        }
    }

    fn token_failure(
        &self,
        request: &TokenFailureRequest,
    ) -> Result<(), TokenFailureReportFailure> {
        let (outcome, resets_at) = match request.outcome {
            TokenFailureOutcome::Refused => ("refused", None),
            TokenFailureOutcome::Exhausted { resets_at } => {
                let reset = resets_at
                    .and_then(|seconds| i64::try_from(seconds).ok())
                    .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
                    .and_then(|time| time.format(&Rfc3339).ok());
                ("exhausted", reset)
            }
        };
        let body = TokenFailureRequestBody {
            schema_version: 1,
            boot_id: &request.boot_id,
            assignment_id: &request.assignment_id,
            token_id: &request.token_id,
            version: request.version,
            outcome,
            resets_at,
        };
        let response = self.post(TOKEN_FAILURE_PATH, &body, &[StatusCode::CONFLICT])?;
        match response.status {
            StatusCode::NO_CONTENT => Ok(()),
            StatusCode::NOT_FOUND => Err(TokenFailureReportFailure::NoRoute),
            StatusCode::CONFLICT => {
                let refusal: TokenFailureRefusalAnswer = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if refusal.schema_version != 1 {
                    return Err(CloudFailure::InvalidResponse.into());
                }
                Err(TokenFailureReportFailure::Refused(refusal.reason))
            }
            status => Err(CloudFailure::Status(status.as_u16()).into()),
        }
    }

    fn host_declarations(
        &self,
        report: &HostDeclarationReport,
    ) -> Result<Vec<HostDeclaration>, CloudFailure> {
        let body = HostDeclarationRequestBody {
            schema_version: 1,
            selected: &report.selected,
            checks: &report.checks,
        };
        let response = self.post(HOST_DECLARATIONS_PATH, &body, &[StatusCode::OK])?;
        match response.status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Ok(Vec::new()),
            status => return Err(CloudFailure::Status(status.as_u16())),
        }
        let answer: HostDeclarationAnswer =
            serde_json::from_slice(&response.body).map_err(|_| CloudFailure::InvalidResponse)?;
        if answer.schema_version != 1
            || answer.declarations.len() > ClaudeCodeCloudProvider::ALL.len()
        {
            return Err(CloudFailure::InvalidResponse);
        }
        let mut declarations: Vec<HostDeclaration> = Vec::with_capacity(answer.declarations.len());
        for entry in answer.declarations {
            if entry.coding_agent != AgentLoginProvider::ClaudeCode
                || !useful_support::valid_typed_id(&entry.id, "hcd_")
                || declarations.iter().any(|known| {
                    known.id == entry.id || known.cloud_provider == entry.cloud_provider
                })
            {
                return Err(CloudFailure::InvalidResponse);
            }
            declarations.push(HostDeclaration {
                id: entry.id,
                cloud_provider: entry.cloud_provider,
            });
        }
        Ok(declarations)
    }

    fn sign_ins(&self, report: &SignInReport<'_>) -> Result<SignInAnswer, CloudFailure> {
        let response = self.post(SIGN_INS_PATH, report, &[StatusCode::OK])?;
        if response.status != StatusCode::OK {
            return Err(CloudFailure::Status(response.status.as_u16()));
        }
        SignInAnswer::decode(&response.body)
    }

    fn assignment_login(
        &self,
        boot_id: &str,
        assignment_id: &str,
    ) -> Result<AssignmentLoginAnswer, CloudFailure> {
        let request = AssignmentCredentialRequest {
            schema_version: 1,
            boot_id,
            assignment_id,
            provider: AgentLoginProvider::Codex,
        };
        let response = self.post(
            ASSIGNMENT_LOGIN_PATH,
            &request,
            &[StatusCode::OK, StatusCode::CONFLICT],
        )?;
        match response.status {
            StatusCode::OK => {
                let answer: AssignmentLogin = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if answer.schema_version != 1
                    || !useful_support::valid_typed_id(&answer.agent_login_id, "agl_")
                    || !valid_login_generation(answer.generation)
                {
                    return Err(CloudFailure::InvalidResponse);
                }
                Ok(AssignmentLoginAnswer::Connected(answer))
            }
            StatusCode::CONFLICT => {
                let refusal: AssignmentLoginRefusal = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if refusal.schema_version != 1 {
                    return Err(CloudFailure::InvalidResponse);
                }
                match refusal.reason {
                    LoginRefusalReason::AssignmentNotCurrent => Err(CloudFailure::Status(409)),
                    LoginRefusalReason::NoMember => Ok(AssignmentLoginAnswer::NoMember),
                    LoginRefusalReason::Unauthorized | LoginRefusalReason::NotConnected => {
                        Ok(AssignmentLoginAnswer::NotConnected)
                    }
                }
            }
            status => Err(CloudFailure::Status(status.as_u16())),
        }
    }

    fn assignment_sign_in(
        &self,
        boot_id: &str,
        assignment_id: &str,
    ) -> Result<AssignmentSignInAnswer, CloudFailure> {
        let request = AssignmentCredentialRequest {
            schema_version: 1,
            boot_id,
            assignment_id,
            provider: AgentLoginProvider::ClaudeCode,
        };
        let response = self.post(
            ASSIGNMENT_SIGN_IN_PATH,
            &request,
            &[StatusCode::OK, StatusCode::CONFLICT],
        )?;
        match response.status {
            StatusCode::OK => {
                let answer: AssignmentSignIn = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if answer.schema_version != 1
                    || !useful_support::valid_typed_id(&answer.sign_in_id, "rsi_")
                    || !super::sign_in::valid_generation(answer.generation)
                {
                    return Err(CloudFailure::InvalidResponse);
                }
                Ok(AssignmentSignInAnswer::SignedIn(answer))
            }
            StatusCode::CONFLICT => {
                let refusal: AssignmentSignInRefusal = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if refusal.schema_version != 1 {
                    return Err(CloudFailure::InvalidResponse);
                }
                match refusal.reason {
                    SignInRefusalReason::AssignmentNotCurrent => Err(CloudFailure::Status(409)),
                    SignInRefusalReason::NoMember => Ok(AssignmentSignInAnswer::NoMember),
                    SignInRefusalReason::Unauthorized | SignInRefusalReason::NotSignedIn => {
                        Ok(AssignmentSignInAnswer::NotSignedIn)
                    }
                }
            }
            status => Err(CloudFailure::Status(status.as_u16())),
        }
    }

    fn assignment_has_member(
        &self,
        boot_id: &str,
        assignment_id: &str,
    ) -> Result<bool, CloudFailure> {
        let request = RunActorRequest {
            schema_version: 1,
            boot_id,
            assignment_id,
        };
        let response = self.post(
            RUN_ACTOR_PATH,
            &request,
            &[StatusCode::OK, StatusCode::CONFLICT],
        )?;
        match response.status {
            StatusCode::OK => {
                let answer: RunActorAnswer = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if answer.schema_version != 1 {
                    return Err(CloudFailure::InvalidResponse);
                }
                Ok(answer.member)
            }
            StatusCode::CONFLICT => {
                let RunActorRefusal {
                    schema_version,
                    reason: RunActorRefusalReason::AssignmentNotCurrent,
                } = serde_json::from_slice(&response.body)
                    .map_err(|_| CloudFailure::InvalidResponse)?;
                if schema_version != 1 {
                    return Err(CloudFailure::InvalidResponse);
                }
                Err(CloudFailure::Status(409))
            }
            status => Err(CloudFailure::Status(status.as_u16())),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostDeclarationRequestBody<'a> {
    schema_version: u32,
    selected: &'a [ClaudeCodeCloudProvider],
    checks: &'a [HostDeclarationCheck],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostDeclarationAnswer {
    schema_version: u32,
    declarations: Vec<HostDeclarationAnswerEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostDeclarationAnswerEntry {
    id: String,
    coding_agent: AgentLoginProvider,
    cloud_provider: ClaudeCodeCloudProvider,
}

fn serialize_check_time<S: Serializer>(
    value: &OffsetDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_rfc3339(&Some(value.to_offset(time::UtcOffset::UTC)), serializer)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusRequestBody<'a> {
    schema_version: u32,
    os: OperatingSystem,
    providers: Vec<ProviderReportBody>,
    installed: Vec<InstalledReportBody<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderReportBody {
    provider: AgentLoginProvider,
    record_schema_versions: &'static [u32],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstalledReportBody<'a> {
    credential_id: &'a str,
    generation: u64,
    state: AgentLoginState,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_use: Option<UseOutcome>,
    /// Stated exactly with `last_use`, in RFC 3339 as the readiness
    /// document records it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_rfc3339"
    )]
    last_use_at: Option<OffsetDateTime>,
    /// A reported usage-limit reset, in RFC 3339.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_rfc3339"
    )]
    resets_at: Option<OffsetDateTime>,
}

impl<'a> From<&'a InstalledLogin> for InstalledReportBody<'a> {
    fn from(install: &'a InstalledLogin) -> Self {
        let last_use = install
            .last_use
            .filter(|_| install.state == AgentLoginState::Ready);
        Self {
            credential_id: &install.agent_login_id,
            generation: install.generation,
            state: install.state,
            last_use: last_use.map(|used| used.outcome),
            last_use_at: last_use.map(|used| used.at),
            resets_at: last_use
                .filter(|used| used.outcome == UseOutcome::Exhausted)
                .and_then(|used| used.resets_at),
        }
    }
}

fn valid_login_generation(generation: u64) -> bool {
    generation > 0 && i64::try_from(generation).is_ok()
}

/// An RFC 3339 time; one that has no RFC 3339 form fails the body, which is
/// then never sent.
fn serialize_rfc3339<S: Serializer>(
    value: &Option<OffsetDateTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_str(
            &value
                .format(&Rfc3339)
                .map_err(<S::Error as serde::ser::Error>::custom)?,
        ),
        None => serializer.serialize_none(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatusAnswer {
    schema_version: u64,
    #[serde(rename = "credentials")]
    logins: Vec<StatusEntry>,
}

/// One entry of the status answer. The provider and state are read as text
/// so that an entry for a provider this build does not know is dropped
/// rather than refused.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatusEntry {
    provider: String,
    state: String,
    #[serde(rename = "credentialId")]
    agent_login_id: String,
    generation: Option<u64>,
    record_schema_version: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryRequestBody<'a> {
    schema_version: u32,
    os: OperatingSystem,
    provider: AgentLoginProvider,
    #[serde(rename = "credentialId")]
    agent_login_id: &'a str,
    generation: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeliveryAnswer {
    schema_version: u64,
    provider: String,
    #[serde(rename = "credentialId")]
    agent_login_id: String,
    generation: u64,
    record_schema_version: u32,
    material: SensitiveString,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefusalAnswer {
    schema_version: u64,
    reason: DeliveryRefusal,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantTokenRequestBody<'a> {
    schema_version: u32,
    boot_id: &'a str,
    assignment_id: &'a str,
    provider: &'a str,
    side: IntegrationAs,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GrantProvidersRequestBody<'a> {
    schema_version: u32,
    boot_id: &'a str,
    assignment_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantProvidersAnswer {
    schema_version: u64,
    providers: Vec<GrantProvidersEntry>,
}

/// One listed provider. Its id is read as text so the client can refuse an
/// id that is not a provider id.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantProvidersEntry {
    provider: String,
    environment: GrantProvidersEnvironment,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantProvidersEnvironment {
    token: String,
    token_file: String,
}

/// Cloud's one refusal of a provider list; its reason is read as text and
/// compared, since `assignment_not_current` is the only one.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantProvidersRefusalAnswer {
    schema_version: u64,
    reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialPicksRequestBody<'a> {
    schema_version: u32,
    boot_id: &'a str,
    assignment_id: &'a str,
    picks: &'a [CredentialPick],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokenFailureRequestBody<'a> {
    schema_version: u32,
    boot_id: &'a str,
    assignment_id: &'a str,
    token_id: &'a str,
    version: u64,
    outcome: &'static str,
    resets_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenFailureRefusalAnswer {
    schema_version: u64,
    reason: TokenFailureRefusal,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssuedTokenAnswer {
    schema_version: u64,
    provider: String,
    side: IssuedTokenSide,
    #[serde(rename = "issuerId")]
    grant_id: String,
    generation: u64,
    access_token: SensitiveString,
    expires_at: String,
    /// The wait before asking again, a whole number of seconds.
    refresh_after_seconds: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantTokenRefusalAnswer {
    schema_version: u64,
    reason: GrantTokenRefusal,
    #[serde(default, deserialize_with = "present_credential_reason")]
    credential_reason: Option<CredentialReason>,
    #[serde(default, deserialize_with = "present_no_member")]
    no_member: bool,
}

fn present_no_member<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "noMember must be true when present",
        ))
    }
}

fn present_credential_reason<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<CredentialReason>, D::Error> {
    CredentialReason::deserialize(deserializer).map(Some)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretRequestBody<'a> {
    schema_version: u64,
    boot_id: &'a str,
    assignment_id: &'a str,
    /// A required secret's key; exactly one of `key` and `provider` is sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<&'a str>,
    /// A coding agent's key service.
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<&'a str>,
    side: IntegrationAs,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssuedSecretAnswer {
    schema_version: u64,
    key: String,
    side: IssuedTokenSide,
    secret_id: String,
    version: u64,
    value: SensitiveString,
    expires_at: String,
    refresh_after_seconds: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SecretRefusalAnswer {
    schema_version: u64,
    reason: SecretRefusal,
    #[serde(default, deserialize_with = "present_credential_reason")]
    credential_reason: Option<CredentialReason>,
    #[serde(default, deserialize_with = "present_no_member")]
    no_member: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct IssuedProviderKeyAnswer {
    schema_version: u64,
    provider: String,
    side: IssuedTokenSide,
    token_id: String,
    version: u64,
    value: SensitiveString,
    expires_at: String,
    refresh_after_seconds: u64,
}

#[cfg(test)]
mod tests;
