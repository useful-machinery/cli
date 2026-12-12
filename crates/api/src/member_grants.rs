//! The member's OAuth grants under `/v2/me/provider-credentials`.
//!
//! Responses decode leniently into the generated models, which name no material, so nothing
//! a response wrongly adds can reach a caller, and a generated error is never formatted: its
//! body is untrusted text. `GrantApi` makes a provider's consent and reads an OAuth grant's uses.
use std::fmt;

use reqwest::StatusCode;

use super::generated::{apis, models};
use super::http_client::zeroize_generated_bearer_access_token;
use super::organization_provider_rows::ProviderRowRefusal;
use super::resource::{
    ProblemFailure, ProblemRow, ResourceFailure, classify_problem, classify_problem_error,
    confirmed_delete, expect_problem_status, mutation_request, organization, organization_id,
    receive_raw, resource_configuration, validate_json_media_type, validate_mutation_key,
};
use super::runner_sign_ins::RunnerSignInRefusal;
use super::{HttpTransportPolicy, UnreachableCategory, problem};

pub type MemberGrant = models::ProviderCredential;
pub type MemberGrantList = models::ProviderCredentialList;
pub type MemberGrantKind = models::provider_credential::Kind;
pub type MemberGrantState = models::CredentialState;
impl MemberGrantKind {
    /// The kind's wire name.
    pub const fn as_str(self) -> &'static str {
        "oauth"
    }
}

/// A provider this client has a built-in name for: the three OAuth providers it signs in to
/// without asking the deployment, and the coding agents used by runner sign-ins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberGrantProvider {
    GrantProviderGithub,
    GrantProviderGitlabCom,
    GrantProviderLinear,
    GrantProviderClaudeCode,
    GrantProviderCodex,
}

impl MemberGrantProvider {
    const ALL: [Self; 5] = [
        Self::GrantProviderGithub,
        Self::GrantProviderGitlabCom,
        Self::GrantProviderLinear,
        Self::GrantProviderClaudeCode,
        Self::GrantProviderCodex,
    ];

    /// The provider a wire name names, or `None` for a name this client does not know.
    pub fn from_wire(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|provider| provider.as_str() == name)
    }

    /// The provider's wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GrantProviderGithub => "github",
            Self::GrantProviderGitlabCom => "gitlab.com",
            Self::GrantProviderLinear => "linear",
            Self::GrantProviderClaudeCode => "claude_code",
            Self::GrantProviderCodex => "codex",
        }
    }

    fn is_coding_agent(self) -> bool {
        matches!(
            self,
            Self::GrantProviderClaudeCode | Self::GrantProviderCodex
        )
    }
}

impl MemberGrantState {
    /// The state's wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CredentialStateActive => "active",
            Self::CredentialStateNeedsAttention => "needs_attention",
            Self::CredentialStateRevoked => "revoked",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemberGrantFailure {
    Unauthenticated,
    Forbidden,
    InvalidInput,
    IdempotencyConflict,
    ProviderUnavailable,
    GrantNotFound,
    OrganizationNotFound,
    LimitReached,
    RunnerNotFound,
    // The refusals only the integration-token routes answer, which a grant's name
    // would misreport.
    IntegrationTokenInvalid,
    IntegrationTokenExists,
    IntegrationTokenNotFound,
    IntegrationTokenRunnerNotFound,
    OrganizationProviderCredentialMaterialInvalid,
    OrganizationProviderCredentialExists,
    OrganizationProviderClientCredentialsRefused,
    ProviderRowRefused(ProviderRowRefusal),
    RunnerSignInRefused(RunnerSignInRefusal),
    RateLimited { retry_after: Option<u64> },
    Unreachable { category: UnreachableCategory },
    InvalidResponse { credential_rejected: bool },
}

impl MemberGrantFailure {
    pub const fn credential_rejected(&self) -> bool {
        matches!(
            self,
            Self::Unauthenticated
                | Self::InvalidResponse {
                    credential_rejected: true
                }
        )
    }
}

impl From<ResourceFailure> for MemberGrantFailure {
    fn from(failure: ResourceFailure) -> Self {
        failure.into_problem_failure()
    }
}

impl ProblemFailure for MemberGrantFailure {
    fn rate_limited(retry_after: Option<u64>) -> Self {
        Self::RateLimited { retry_after }
    }

    fn unreachable(category: UnreachableCategory) -> Self {
        Self::Unreachable { category }
    }

    fn invalid_response(credential_rejected: bool) -> Self {
        Self::InvalidResponse {
            credential_rejected,
        }
    }
}

pub(crate) const fn invalid() -> MemberGrantFailure {
    MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    }
}

/// The problems every operation on the grants and the integration tokens answers, by status and
/// type. A generic `not-found` is outside the contract here; only an operation that names an
/// organization answers it.
pub(crate) static SHARED_PROBLEMS: [ProblemRow<MemberGrantFailure>; 6] = [
    (
        StatusCode::BAD_REQUEST,
        problem::BAD_REQUEST,
        MemberGrantFailure::InvalidInput,
    ),
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        problem::REQUEST_BODY_TOO_LARGE,
        MemberGrantFailure::InvalidInput,
    ),
    (
        StatusCode::UNAUTHORIZED,
        problem::UNAUTHORIZED,
        MemberGrantFailure::Unauthenticated,
    ),
    (
        StatusCode::FORBIDDEN,
        problem::FORBIDDEN,
        MemberGrantFailure::Forbidden,
    ),
    (
        StatusCode::CONFLICT,
        problem::IDEMPOTENCY_CONFLICT,
        MemberGrantFailure::IdempotencyConflict,
    ),
    (
        StatusCode::SERVICE_UNAVAILABLE,
        problem::PROVIDER_UNAVAILABLE,
        MemberGrantFailure::ProviderUnavailable,
    ),
];

/// The problems every operation on the grants resource answers.
fn problems() -> impl Iterator<Item = &'static ProblemRow<MemberGrantFailure>> {
    SHARED_PROBLEMS.iter().chain(&[(
        StatusCode::NOT_FOUND,
        problem::GRANT_NOT_FOUND,
        MemberGrantFailure::GrantNotFound,
    )])
}

/// The problem operations that name an organization answer.
pub(crate) static ORGANIZATION_PROBLEMS: [ProblemRow<MemberGrantFailure>; 1] = [(
    StatusCode::NOT_FOUND,
    problem::NOT_FOUND,
    MemberGrantFailure::OrganizationNotFound,
)];

fn classify_error<E>(error: apis::Error<E>) -> MemberGrantFailure {
    classify_problem_error(error, problems())
}

/// The largest page the list serves.
pub const MEMBER_GRANT_PAGE: i32 = 200;

/// The provider vocabulary this release decodes: an answer may name a grant of any provider of
/// the deployment's table, which this client shows by its id. It is sent on every operation that
/// takes it, the grant list, a grant, its uses, a consent begun by provider or from an identity,
/// a consent session and the identity list; a deployment that predates the parameter ignores it
/// and names only the built-in providers.
pub(crate) const PROVIDER_VOCABULARY: i32 = 2;

/// Whether `name` has the shape of a provider id: a lowercase letter followed by at most 62
/// lowercase letters, digits, dots and hyphens, the shape the deployment's table admits.
/// Every OAuth provider is named so, and `codex`, but not `claude_code`.
pub fn valid_provider_id(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && name.len() <= 63
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
}

/// Whether an answer may name `name` as an OAuth grant's provider.
pub(crate) fn oauth_provider(name: &str) -> bool {
    valid_provider_id(name)
        && MemberGrantProvider::from_wire(name).is_none_or(|provider| !provider.is_coding_agent())
}

/// The member's active organizations on one page, each as its ID and slug, and the cursor of
/// the next page.
type OrganizationPage = (Vec<(String, String)>, Option<String>);

/// One of the member's active memberships: its organization's ID and slug, and whether the
/// membership's role is `owner`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveMembership {
    pub organization_id: String,
    pub slug: String,
    pub owner: bool,
}

pub struct MemberGrantApi {
    pub(crate) configuration: apis::configuration::Configuration,
}

impl MemberGrantApi {
    pub fn new(
        api_url: &str,
        token: &str,
        policy: HttpTransportPolicy,
    ) -> Result<Self, MemberGrantApiError> {
        let configuration = resource_configuration(
            api_url,
            token,
            policy,
            MemberGrantApiError::InvalidEndpoint,
            MemberGrantApiError::BuildClient,
        )?;
        Ok(Self { configuration })
    }

    /// The URL of the API path `segments` name below `/v1`, each segment encoded.
    pub(crate) fn route<'a>(&self, segments: impl IntoIterator<Item = &'a str>) -> String {
        self.route_with_version("v1", segments)
    }

    pub(crate) fn route_with_version<'a>(
        &self,
        version: &str,
        segments: impl IntoIterator<Item = &'a str>,
    ) -> String {
        let mut endpoint = format!(
            "{}/{version}",
            self.configuration.base_path.trim_end_matches('/')
        );
        for segment in segments {
            endpoint.push('/');
            endpoint.push_str(&apis::urlencode(segment));
        }
        endpoint
    }

    fn endpoint(&self, segments: &[&str]) -> String {
        self.route_with_version(
            "v2",
            ["me", "provider-credentials"]
                .into_iter()
                .chain(segments.iter().copied()),
        )
    }

    /// One page of the member's OAuth grants. Both `all` and `oauth` list OAuth credentials.
    pub fn list(
        &self,
        kind: Option<MemberGrantKind>,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<MemberGrantList, MemberGrantFailure> {
        let filter = kind.map_or("all", MemberGrantKind::as_str);
        let page = apis::principals_api::list_provider_credentials(
            &self.configuration,
            Some(filter),
            limit,
            cursor,
            Some(PROVIDER_VOCABULARY),
        )
        .map_err(classify_error)?;
        if !page.items.iter().all(valid_grant) {
            return Err(invalid());
        }
        Ok(page)
    }

    /// The providers this deployment serves grants for that this release can use, in its order,
    /// or `None` from a deployment that predates the read and answers its route 404, which says
    /// nothing of what it serves. The answer is read as text rather than into the generated
    /// models, so a provider a later deployment serves that this release cannot use is passed
    /// over.
    pub fn served_providers(&self) -> Result<Option<Vec<ServedGrantProvider>>, MemberGrantFailure> {
        self.served_answer()?.map(|body| served(&body)).transpose()
    }

    /// The body of the served-providers answer, or `None` where the deployment predates the read.
    pub(crate) fn served_answer(&self) -> Result<Option<Vec<u8>>, MemberGrantFailure> {
        let endpoint = self.route(["me", "credential-providers"]);
        let response = receive_raw(super::generated_api_request(
            &self.configuration,
            reqwest::Method::GET,
            &endpoint,
        ))?;
        if response.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let response = expect_problem_status(response, StatusCode::OK, problems())?;
        validate_json_media_type(&response.headers)?;
        Ok(Some(response.body))
    }

    /// One of the member's OAuth grants, by its ID.
    pub fn get(&self, grant_id: &str) -> Result<MemberGrant, MemberGrantFailure> {
        let grant = apis::principals_api::get_provider_credential(
            &self.configuration,
            grant_id,
            Some(PROVIDER_VOCABULARY),
        )
        .map_err(classify_error)?;
        if grant.id != grant_id || !valid_grant(&grant) {
            return Err(invalid());
        }
        Ok(grant)
    }

    /// The slug of one of the member's organizations, by its ID.
    pub fn organization_slug(&self, organization_id: &str) -> Result<String, MemberGrantFailure> {
        let organization = organization(
            &self.configuration,
            organization_id,
            problems().chain(&ORGANIZATION_PROBLEMS),
        )?;
        if organization.id != organization_id || organization.slug.is_empty() {
            return Err(invalid());
        }
        Ok(organization.slug)
    }

    /// The ID of one of the member's organizations, by its exact slug.
    pub fn organization_id(&self, slug: &str) -> Result<String, MemberGrantFailure> {
        organization_id(
            &self.configuration,
            slug,
            problems().chain(&ORGANIZATION_PROBLEMS),
        )
    }

    /// One page of the organizations the member is an active member of, each as its ID and
    /// slug, and the cursor of the next page (`GET /v1/me/memberships`), as
    /// [`MemberGrantApi::active_memberships`] reads them.
    pub fn active_organizations(
        &self,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<OrganizationPage, MemberGrantFailure> {
        let (memberships, next_cursor) = self.active_memberships(limit, cursor)?;
        let organizations = memberships
            .into_iter()
            .map(|membership| (membership.organization_id, membership.slug))
            .collect();
        Ok((organizations, next_cursor))
    }

    /// One page of the member's active memberships, each with its organization's ID and slug
    /// and its role, and the cursor of the next page (`GET /v1/me/memberships`). Cloud names an
    /// organization's slug only while the member, the membership and the organization are all
    /// active; the other memberships are left out.
    pub fn active_memberships(
        &self,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<(Vec<ActiveMembership>, Option<String>), MemberGrantFailure> {
        use models::current_principal_membership_entry::{OrganizationState, Role, State};
        let page = apis::principals_api::list_current_principal_memberships(
            &self.configuration,
            limit,
            cursor,
        )
        .map_err(classify_error)?;
        let mut memberships = Vec::new();
        for membership in page.items {
            if !useful_support::valid_typed_id(&membership.organization_id, "org_") {
                return Err(invalid());
            }
            if membership.state == State::Active
                && membership.organization_state == OrganizationState::Active
            {
                let slug = membership
                    .organization_slug
                    .filter(|slug| !slug.is_empty())
                    .ok_or_else(invalid)?;
                memberships.push(ActiveMembership {
                    organization_id: membership.organization_id,
                    slug,
                    owner: membership.role == Role::Owner,
                });
            }
        }
        Ok((memberships, page.next_cursor))
    }

    /// Revokes the grant.
    pub fn revoke(&self, grant_id: &str, key: &str) -> Result<(), MemberGrantFailure> {
        confirmed_delete(
            &self.configuration,
            &self.endpoint(&[grant_id]),
            key,
            problems(),
        )
    }

    // The contract's answer to each mutation echoes this request's key; the generated client
    // drops response headers, so these requests go out under its configured client instead.
    // The copy of the body the client sends is its own and is not zeroized. `expected` holds
    // each status the contract answers the mutation with.
    pub(crate) fn post<'a, T: serde::de::DeserializeOwned>(
        &self,
        endpoint: &str,
        key: &str,
        body: &[u8],
        expected: &[StatusCode],
        problems: impl IntoIterator<Item = &'a ProblemRow<MemberGrantFailure>>,
    ) -> Result<T, MemberGrantFailure> {
        let response = receive_raw(
            mutation_request(&self.configuration, reqwest::Method::POST, endpoint, key)
                .header(reqwest::header::CONTENT_TYPE, problem::JSON_MEDIA_TYPE)
                .body(body.to_vec()),
        )?;
        if !expected.contains(&response.status) {
            return Err(classify_problem(
                response.status,
                &response.body,
                response.retry_after,
                problems,
            ));
        }
        validate_mutation_key(&response.headers, key)?;
        validate_json_media_type(&response.headers)?;
        serde_json::from_slice(&response.body).map_err(|_| invalid())
    }
}

impl Drop for MemberGrantApi {
    fn drop(&mut self) {
        zeroize_generated_bearer_access_token(&mut self.configuration);
    }
}

/// A provider a deployment serves grants for that this release can use: an OAuth provider named
/// by a provider id, or a coding agent, with the name the deployment gives it for people when
/// that name is fit to print.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServedGrantProvider {
    /// The provider's id, as a grant and a consent name it.
    pub name: String,
    pub kind: MemberGrantKind,
    /// The organization that owns this OAuth provider, when it is organization-managed.
    pub organization_id: Option<String>,
    /// Whether this OAuth provider accepts an organization's OAuth client credentials.
    pub client_credentials: bool,
    /// The deployment's name for the provider, kept only when it meets the rule the
    /// deployment's table holds it to.
    pub display_name: Option<String>,
}

/// One entry of the served-providers answer, as the text it carries. The display name is read as
/// any value, since one that is not a printable string is as if absent.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServedEntry {
    pub(crate) provider: String,
    pub(crate) kind: String,
    pub(crate) organization_id: Option<String>,
    #[serde(default)]
    pub(crate) client_credentials: Option<bool>,
    #[serde(default)]
    pub(crate) display_name: serde_json::Value,
}

#[derive(serde::Deserialize)]
pub(crate) struct ServedEntries {
    pub(crate) items: Vec<ServedEntry>,
}

/// The longest display name the deployment's table admits, in bytes.
const DISPLAY_NAME_BYTES: usize = 64;

/// The display name of a served entry when it meets the table's rule: 1 to 64 bytes, with no
/// control character and no surrounding whitespace. It is another party's text bound for a
/// terminal, so anything else is dropped rather than refused.
pub(crate) fn display_name(value: serde_json::Value) -> Option<String> {
    let serde_json::Value::String(name) = value else {
        return None;
    };
    (!name.is_empty()
        && name.len() <= DISPLAY_NAME_BYTES
        && name.trim() == name
        && !name.chars().any(char::is_control))
    .then_some(name)
}

/// The OAuth providers in a served-providers answer, in the order received.
pub(crate) fn served(body: &[u8]) -> Result<Vec<ServedGrantProvider>, MemberGrantFailure> {
    let list: ServedEntries = serde_json::from_slice(body).map_err(|_| invalid())?;
    let mut served: Vec<ServedGrantProvider> = Vec::with_capacity(list.items.len());
    for item in list.items {
        if item.kind != "oauth" {
            continue;
        }
        if MemberGrantProvider::from_wire(&item.provider)
            .is_some_and(MemberGrantProvider::is_coding_agent)
        {
            return Err(invalid());
        }
        if !valid_provider_id(&item.provider) {
            continue;
        }
        if item
            .organization_id
            .as_deref()
            .is_some_and(|id| !useful_support::valid_typed_id(id, "org_"))
            || served.iter().any(|kept| {
                kept.name == item.provider && kept.organization_id == item.organization_id
            })
        {
            return Err(invalid());
        }
        served.push(ServedGrantProvider {
            name: item.provider,
            kind: MemberGrantKind::ProviderCredentialKindOAuth,
            organization_id: item.organization_id,
            client_credentials: item.client_credentials == Some(true),
            display_name: display_name(item.display_name),
        });
    }
    Ok(served)
}

/// The OAuth grant carries the identity it belongs to.
fn valid_grant(value: &MemberGrant) -> bool {
    useful_support::valid_typed_id(&value.id, "pgr_")
        && oauth_provider(&value.provider)
        && value.generation >= 1
        && !value.created_at.is_empty()
        && value
            .identity_id
            .as_deref()
            .is_some_and(|id| useful_support::valid_typed_id(id, "idn_"))
        && [
            &value.last_used_at,
            &value.access_expires_at,
            &value.refresh_expires_at,
        ]
        .iter()
        .all(|time| time.as_deref().is_none_or(|time| !time.is_empty()))
}

#[derive(Debug)]
pub enum MemberGrantApiError {
    InvalidEndpoint,
    BuildClient(reqwest::Error),
}

impl fmt::Display for MemberGrantApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint => write!(
                f,
                "invalid credential API endpoint; check the deployment URL and HTTP policy"
            ),
            Self::BuildClient(error) => write!(f, "prepare credential networking: {error}"),
        }
    }
}

impl std::error::Error for MemberGrantApiError {}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "grant client unit tests use Rust test assertions"
)]
mod tests {
    use super::*;
    use crate::resource::{classify_problem, problem_fixture};

    #[test]
    fn each_grant_refusal_maps_to_one_outcome_and_a_generic_not_found_only_for_an_organization() {
        use MemberGrantFailure as F;
        let grant: Vec<_> = problems().cloned().collect();
        for (status, slug, problems, want) in [
            (
                503,
                "provider-unavailable",
                &grant[..],
                F::ProviderUnavailable,
            ),
            (404, "credential-not-found", &grant[..], F::GrantNotFound),
            (
                409,
                "idempotency-conflict",
                &grant[..],
                F::IdempotencyConflict,
            ),
            (404, "not-found", &grant[..], invalid()),
            (
                404,
                "not-found",
                &ORGANIZATION_PROBLEMS[..],
                F::OrganizationNotFound,
            ),
            (409, "credential-not-found", &grant[..], invalid()),
        ] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(
                classify_problem(
                    status,
                    &problem_fixture(status.as_u16(), slug),
                    None,
                    problems
                ),
                want,
                "{status} {slug}"
            );
        }
    }

    fn grant(members: serde_json::Value) -> MemberGrant {
        let mut grant = serde_json::json!({
            "id": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "kind": "oauth",
            "provider": "github",
            "state": "active",
            "owner": "member",
            "custody": "brokered",
            "audience": "owner_runs",
            "generation": 1,
            "createdAt": "2026-11-01T09:00:00Z",
            "identityId": "idn_01k0z6r1w8f4jy2m7q9v3x5abc"
        });
        for (name, value) in members.as_object().unwrap() {
            grant[name] = value.clone();
        }
        serde_json::from_value(grant).unwrap()
    }

    #[test]
    fn an_oauth_grant_has_a_matching_id_provider_and_identity() {
        for (grant, valid) in [
            (grant(serde_json::json!({})), true),
            (grant(serde_json::json!({"provider": "codex"})), false),
            (grant(serde_json::json!({"identityId": null})), false),
            (grant(serde_json::json!({"generation": 0})), false),
        ] {
            assert_eq!(valid_grant(&grant), valid, "{grant:?}");
        }
    }

    /// What `call` answers when the deployment answers `body`, and the request it sent.
    fn read(
        body: &serde_json::Value,
        call: impl FnOnce(&MemberGrantApi) -> Result<(), MemberGrantFailure>,
    ) -> (Result<(), MemberGrantFailure>, String) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let body = body.to_string();
        let server = useful_test_support::ScriptedHttpServer::respond(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        );
        let api = MemberGrantApi::new(
            &server.api_url,
            "fixture-token",
            HttpTransportPolicy::AllowInsecureHttp,
        )
        .unwrap();
        let result = call(&api);
        (result, server.finish_one())
    }

    #[test]
    fn oauth_grants_are_read_by_provider_and_id() {
        const ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
        let longest = format!("a{}", "b".repeat(62));
        let too_long = format!("a{}", "b".repeat(63));
        for (provider, want) in [
            ("github", Ok(())),
            ("example", Ok(())),
            ("acme-2.example", Ok(())),
            (longest.as_str(), Ok(())),
            (too_long.as_str(), Err(invalid())),
            ("codex", Err(invalid())),
            ("claude_code", Err(invalid())),
            ("Example", Err(invalid())),
            ("exa_mple", Err(invalid())),
            ("1password", Err(invalid())),
            ("", Err(invalid())),
        ] {
            let grant = serde_json::json!({
                "id": ID,
                "kind": "oauth",
                "provider": provider,
                "state": "active",
                "owner": "member",
                "custody": "brokered",
                "audience": "owner_runs",
                "generation": 1,
                "createdAt": "2026-11-01T09:00:00Z",
                "identityId": "idn_01k0z6r1w8f4jy2m7q9v3x5abc"
            });
            let page = serde_json::json!({"items": [grant.clone()], "nextCursor": null});
            let (listed, request) = read(&page, |api| {
                api.list(None, Some(MEMBER_GRANT_PAGE), Some("grants-2"))
                    .map(|_| ())
            });
            assert_eq!(listed, want, "list {provider}");
            assert!(
                request.starts_with(
                    "GET /api/v2/me/provider-credentials?kind=all&limit=200&cursor=grants-2&vocabulary=2 "
                ),
                "{request}"
            );
            let (got, request) = read(&grant, |api| api.get(ID).map(|_| ()));
            assert_eq!(got, want, "get {provider}");
            assert!(
                request.starts_with(&format!(
                    "GET /api/v2/me/provider-credentials/{ID}?vocabulary=2 "
                )),
                "{request}"
            );
        }
    }

    fn served_oauth(name: &str, display_name: Option<&str>) -> ServedGrantProvider {
        ServedGrantProvider {
            name: name.to_owned(),
            kind: MemberGrantKind::ProviderCredentialKindOAuth,
            organization_id: None,
            client_credentials: false,
            display_name: display_name.map(str::to_owned),
        }
    }

    #[test]
    fn served_oauth_provider_ids_are_unique_within_their_organization() {
        let acme = serde_json::json!({
            "provider": "jira", "kind": "oauth", "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc"
        });
        let globex = serde_json::json!({
            "provider": "jira", "kind": "oauth", "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abe"
        });
        let deployment = serde_json::json!({"provider": "jira", "kind": "oauth"});
        let parse = |items| served(serde_json::json!({"items": items}).to_string().as_bytes());

        let providers = parse([acme.clone(), globex.clone()]).unwrap();
        assert_eq!(
            providers
                .iter()
                .map(|provider| provider.organization_id.as_deref())
                .collect::<Vec<_>>(),
            [
                acme["organizationId"].as_str(),
                globex["organizationId"].as_str()
            ]
        );
        for duplicate in [acme, deployment] {
            assert_eq!(parse([duplicate.clone(), duplicate]), Err(invalid()));
        }
    }

    #[test]
    fn a_served_provider_this_release_cannot_use_is_passed_over() {
        // A later deployment may serve a provider of a kind, or named in a shape, this release was
        // built before. It keeps OAuth providers of the id shape.
        let body = serde_json::json!({"items": [
            {"provider": "github", "kind": "oauth", "displayName": "GitHub"},
            {"provider": "example", "kind": "oauth", "displayName": "Example Cloud"},
            {"provider": "acme-2.example", "kind": "oauth"},
            {"provider": "Example", "kind": "oauth"},
            {"provider": "exa_mple", "kind": "oauth"},
            {"provider": "cursor", "kind": "hosted"},
            {"provider": "cursor", "kind": "hosted"},
            {"provider": "aider", "kind": "native"},
            {"provider": "codex", "kind": "native", "displayName": "Codex"},
        ]});
        assert_eq!(
            served(body.to_string().as_bytes()),
            Ok(vec![
                served_oauth("github", Some("GitHub")),
                served_oauth("example", Some("Example Cloud")),
                served_oauth("acme-2.example", None),
            ])
        );
        assert_eq!(served(br#"{"items": []}"#), Ok(Vec::new()));

        // A display name is kept only as the deployment's table holds one, since it is printed;
        // any other is as if absent.
        let longest = "\u{e9}".repeat(32);
        let too_long = "\u{e9}".repeat(33);
        for (display_name, kept) in [
            (serde_json::json!("Example Cloud"), true),
            (serde_json::json!(longest), true),
            (serde_json::json!(too_long), false),
            (serde_json::json!(""), false),
            (serde_json::json!(" Example"), false),
            (serde_json::json!("Example\t"), false),
            (serde_json::json!("Exa\u{1b}[31mmple"), false),
            (serde_json::json!(42), false),
            (serde_json::Value::Null, false),
        ] {
            let body = serde_json::json!({"items": [
                {"provider": "example", "kind": "oauth", "displayName": display_name},
            ]});
            let want = served_oauth("example", display_name.as_str().filter(|_| kept));
            assert_eq!(
                served(body.to_string().as_bytes()),
                Ok(vec![want]),
                "{display_name}"
            );
        }

        // OAuth provider rows are unique, and coding agents cannot serve OAuth credentials.
        for body in [
            serde_json::json!({"items": [
                {"provider": "example", "kind": "oauth"},
                {"provider": "example", "kind": "oauth", "displayName": "Example Cloud"},
            ]}),
            serde_json::json!({"items": [{"provider": "codex", "kind": "oauth"}]}),
            serde_json::json!({"items": [{"provider": "codex"}]}),
            serde_json::json!({"items": [{"kind": "oauth"}]}),
            serde_json::json!({}),
        ] {
            assert_eq!(
                served(body.to_string().as_bytes()),
                Err(invalid()),
                "{body}"
            );
        }
    }
}
