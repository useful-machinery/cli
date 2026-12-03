//! The OAuth grant operations `useful account credential` makes for the signed-in member over the
//! generated principals client: a provider's consent and a grant's uses.
//!
//! Responses decode leniently: an added server member never breaks the CLI, and nothing
//! the models do not name (grant material above all) can reach a caller.
use std::fmt;

use reqwest::StatusCode;

use super::generated::{apis, models};
use super::http_client::zeroize_generated_bearer_access_token;
use super::member_grants::{PROVIDER_VOCABULARY, oauth_provider};
use super::resource::{
    ProblemFailure, ProblemRow, ResourceFailure, classify_problem_error, expect_problem_status,
    receive_raw, resource_configuration, valid_authorization_url, validate_json_media_type,
};
use super::{HttpTransportPolicy, UnreachableCategory, problem};

pub type Grant = models::OAuthCredential;
pub type GrantUse = models::ProviderCredentialUse;
pub type GrantUseList = models::ProviderCredentialUseList;
pub type GrantSession = models::ProviderCredentialSession;
pub type GrantState = models::CredentialState;
pub type GrantSessionStatus = models::provider_credential_session::Status;
pub type GrantSessionReason = models::provider_credential_session::ReasonCode;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GrantFailure {
    Unauthenticated,
    Forbidden,
    InvalidInput,
    NotFound,
    IdempotencyConflict,
    ConsentInProgress,
    ProviderUnavailable,
    RateLimited { retry_after: Option<u64> },
    Unreachable { category: UnreachableCategory },
    InvalidResponse { credential_rejected: bool },
}

impl GrantFailure {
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

impl From<ResourceFailure> for GrantFailure {
    fn from(failure: ResourceFailure) -> Self {
        failure.into_problem_failure()
    }
}

impl ProblemFailure for GrantFailure {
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

const fn invalid() -> GrantFailure {
    GrantFailure::InvalidResponse {
        credential_rejected: false,
    }
}

/// The problems a grant operation answers, by status and type. Anything else is outside
/// the contract.
const PROBLEMS: [ProblemRow<GrantFailure>; 10] = [
    (
        StatusCode::BAD_REQUEST,
        problem::BAD_REQUEST,
        GrantFailure::InvalidInput,
    ),
    (
        StatusCode::UNAUTHORIZED,
        problem::UNAUTHORIZED,
        GrantFailure::Unauthenticated,
    ),
    (
        StatusCode::FORBIDDEN,
        problem::FORBIDDEN,
        GrantFailure::Forbidden,
    ),
    (
        StatusCode::NOT_FOUND,
        problem::NOT_FOUND,
        GrantFailure::NotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        problem::IDENTITY_NOT_FOUND,
        GrantFailure::NotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_NOT_FOUND,
        GrantFailure::NotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_SESSION_NOT_FOUND,
        GrantFailure::NotFound,
    ),
    (
        StatusCode::CONFLICT,
        problem::IDEMPOTENCY_CONFLICT,
        GrantFailure::IdempotencyConflict,
    ),
    (
        StatusCode::CONFLICT,
        problem::GRANT_SESSION_CONFLICT,
        GrantFailure::ConsentInProgress,
    ),
    (
        StatusCode::SERVICE_UNAVAILABLE,
        problem::PROVIDER_UNAVAILABLE,
        GrantFailure::ProviderUnavailable,
    ),
];

fn classify_error<E>(error: apis::Error<E>) -> GrantFailure {
    classify_problem_error(error, &PROBLEMS)
}

pub struct GrantApi {
    configuration: apis::configuration::Configuration,
}

impl GrantApi {
    pub fn new(
        api_url: &str,
        token: &str,
        policy: HttpTransportPolicy,
    ) -> Result<Self, GrantApiError> {
        let configuration = resource_configuration(
            api_url,
            token,
            policy,
            GrantApiError::InvalidEndpoint,
            GrantApiError::BuildClient,
        )?;
        Ok(Self { configuration })
    }

    /// Starts a consent that creates the identity link and the grant together at the provider
    /// its wire name names, within the organization that owns it when scoped.
    pub fn start(
        &self,
        provider: &str,
        organization_id: Option<&str>,
        key: &str,
    ) -> Result<GrantSession, GrantFailure> {
        let mut request = models::CreateProviderCredentialSessionRequest::new(provider.to_owned());
        request.organization = organization_id.map(str::to_owned);
        let session = apis::principals_api::create_provider_credential_session(
            &self.configuration,
            key,
            request,
            Some(PROVIDER_VOCABULARY),
        )
        .map_err(classify_error)?;
        let session = validate_session(session, None)?;
        if session.provider != provider || session.organization_id.as_deref() != organization_id {
            return Err(invalid());
        }
        Ok(session)
    }

    /// Starts an owner's consent to create or replace the organization's OAuth credential.
    pub fn start_designated(
        &self,
        organization: &str,
        provider: &str,
        provider_organization: Option<&str>,
        audience: models::OrganizationProviderCredentialAudience,
        key: &str,
    ) -> Result<GrantSession, GrantFailure> {
        let session = apis::organizations_api::create_organization_provider_credential_session(
            &self.configuration,
            organization,
            key,
            models::CreateOrganizationProviderCredentialSessionRequest::new(
                provider.to_owned(),
                audience,
            ),
        )
        .map_err(classify_error)?;
        if session.provider != provider
            || session.organization_id.as_deref() != provider_organization
            || session.audience != Some(audience)
            || session.designated_organization_id.is_none()
            || (useful_support::valid_typed_id(organization, "org_")
                && session.designated_organization_id.as_deref() != Some(organization))
        {
            return Err(invalid());
        }
        validate_session(session, None)
    }

    // The generated GET discards response headers on errors. Observe the same generated
    // model through its configured client so Retry-After survives rate-limited polling.
    pub fn session(&self, id: &str) -> Result<GrantSession, GrantFailure> {
        let endpoint = format!(
            "{}/v2/me/provider-credential-sessions/{}",
            self.configuration.base_path.trim_end_matches('/'),
            apis::urlencode(id)
        );
        let response = expect_problem_status(
            receive_raw(
                super::generated_api_request(&self.configuration, reqwest::Method::GET, &endpoint)
                    .query(&[("vocabulary", PROVIDER_VOCABULARY)]),
            )?,
            StatusCode::OK,
            &PROBLEMS,
        )?;
        validate_json_media_type(&response.headers)?;
        let session = serde_json::from_slice(&response.body).map_err(|_| invalid())?;
        validate_session(session, Some(id))
    }

    pub fn uses(
        &self,
        grant_id: &str,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<GrantUseList, GrantFailure> {
        let page = apis::principals_api::list_provider_credential_uses(
            &self.configuration,
            grant_id,
            limit,
            cursor,
            Some(PROVIDER_VOCABULARY),
        )
        .map_err(classify_error)?;
        if !page.items.iter().all(|item| valid_use(item, grant_id)) {
            return Err(invalid());
        }
        Ok(page)
    }
}

impl Drop for GrantApi {
    fn drop(&mut self) {
        zeroize_generated_bearer_access_token(&mut self.configuration);
    }
}

pub(crate) fn valid_organization_owner(
    owner: models::CredentialOwner,
    audience: models::CredentialAudience,
    identity_id: Option<&str>,
    connected_by: Option<&str>,
    connected_at: Option<&str>,
    subject: Option<&str>,
) -> bool {
    owner == models::CredentialOwner::CredentialOwnerOrganization
        && matches!(
            audience,
            models::CredentialAudience::CredentialAudienceAppRuns
                | models::CredentialAudience::CredentialAudienceAllRuns
        )
        && identity_id.is_none()
        && connected_by.is_some_and(|id| useful_support::valid_typed_id(id, "prn_"))
        && connected_at.is_some_and(|time| !time.is_empty())
        && subject.is_some_and(|subject| !subject.is_empty())
}

fn valid_grant(value: &Grant, designated: bool) -> bool {
    let matches_owner = if designated {
        valid_organization_owner(
            value.owner,
            value.audience,
            value.identity_id.as_deref(),
            value.connected_by.as_deref(),
            value.connected_at.as_deref(),
            value.subject.as_deref(),
        )
    } else {
        value.owner == models::CredentialOwner::CredentialOwnerMember
            && value
                .identity_id
                .as_deref()
                .is_some_and(|id| useful_support::valid_typed_id(id, "idn_"))
    };
    matches_owner
        && useful_support::valid_typed_id(&value.id, "pgr_")
        && oauth_provider(&value.provider)
        && !value.created_at.is_empty()
        && [
            &value.last_used_at,
            &value.access_expires_at,
            &value.refresh_expires_at,
        ]
        .iter()
        .all(|time| time.as_deref().is_none_or(|time| !time.is_empty()))
}

fn valid_use(value: &GrantUse, grant_id: &str) -> bool {
    useful_support::valid_typed_id(&value.id, "pgu_")
        && value.credential_id == grant_id
        && oauth_provider(&value.provider)
        && !value.run_id.is_empty()
        && !value.assignment_id.is_empty()
        && !value.organization_id.is_empty()
        && !value.issued_at.is_empty()
}

fn validate_session(value: GrantSession, id: Option<&str>) -> Result<GrantSession, GrantFailure> {
    let pending = value.status == GrantSessionStatus::ProviderCredentialSessionStatusPending;
    let completed = value.status == GrantSessionStatus::ProviderCredentialSessionStatusCompleted;
    let designated = match (&value.designated_organization_id, value.audience) {
        (None, None) => false,
        (Some(organization), Some(_))
            if useful_support::valid_typed_id(organization, "org_")
                && value.identity_id.is_none()
                && value
                    .organization_id
                    .as_ref()
                    .is_none_or(|id| id == organization) =>
        {
            true
        }
        _ => return Err(invalid()),
    };
    if !useful_support::valid_typed_id(&value.id, "pgs_")
        || id.is_some_and(|id| value.id != id)
        || !oauth_provider(&value.provider)
        || value
            .organization_id
            .as_deref()
            .is_some_and(|id| !useful_support::valid_typed_id(id, "org_"))
        || value.created_at.is_empty()
        || value.expires_at.is_empty()
        || (!pending && value.authorization_url.is_some())
        || (!completed && value.result_credential.is_some())
        || value
            .authorization_url
            .as_deref()
            .is_some_and(|url| !valid_authorization_url(url))
        || value.result_credential.as_deref().is_some_and(|grant| {
            !valid_grant(grant, designated)
                || grant.organization_id != value.organization_id
                || (designated
                    && (grant.provider != value.provider
                        || value.audience.map(models::CredentialAudience::from)
                            != Some(grant.audience)))
        })
    {
        return Err(invalid());
    }
    Ok(value)
}

#[derive(Debug)]
pub enum GrantApiError {
    InvalidEndpoint,
    BuildClient(reqwest::Error),
}

impl fmt::Display for GrantApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint => write!(
                f,
                "invalid OAuth credential API endpoint; check the deployment URL and HTTP policy"
            ),
            Self::BuildClient(error) => write!(f, "prepare OAuth credential networking: {error}"),
        }
    }
}

impl std::error::Error for GrantApiError {}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "grant client unit tests use Rust test assertions"
)]
mod tests {
    use super::*;
    use crate::resource::classify_problem;
    use useful_test_support::ScriptedHttpServer;

    fn observe(response: &str) -> Result<GrantSession, GrantFailure> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = ScriptedHttpServer::respond(response.as_bytes().to_vec());
        let api = GrantApi::new(
            &server.api_url,
            "fixture-token",
            HttpTransportPolicy::AllowInsecureHttp,
        )
        .unwrap();
        let result = api.session("pgs_01k0z6r1w8f4jy2m7q9v3x5abc");
        let request = server.finish_one();
        assert!(
            request.starts_with(
                "GET /api/v2/me/provider-credential-sessions/pgs_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 "
            ),
            "{request}"
        );
        result
    }

    fn session_response(status: &str, authorization_url: &str) -> String {
        let body = serde_json::json!({
            "id": "pgs_01k0z6r1w8f4jy2m7q9v3x5abc", "provider": "github", "status": status,
            "authorizationUrl": authorization_url,
            "createdAt": "2026-09-05T12:00:00Z", "expiresAt": "2026-09-05T12:15:00Z"
        })
        .to_string();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn a_pending_consent_conflict_is_not_a_reused_key() {
        for (slug, want) in [
            (
                problem::GRANT_SESSION_CONFLICT,
                GrantFailure::ConsentInProgress,
            ),
            (
                problem::IDEMPOTENCY_CONFLICT,
                GrantFailure::IdempotencyConflict,
            ),
        ] {
            let body = serde_json::json!({"type": slug, "title": "Conflict", "status": 409});
            assert_eq!(
                classify_problem(
                    StatusCode::CONFLICT,
                    body.to_string().as_bytes(),
                    None,
                    &PROBLEMS
                ),
                want,
                "{slug}"
            );
        }
    }

    #[test]
    fn session_polling_keeps_retry_after_and_admits_only_a_pending_https_consent_url() {
        let body = r#"{"type":"https://api.usefulmachinery.com/problems/rate-limit-exceeded","title":"Slow down","status":429}"#;
        let limited = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/problem+json\r\nRetry-After: 7\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(
            observe(&limited),
            Err(GrantFailure::RateLimited {
                retry_after: Some(7)
            })
        );
        let consent = "https://github.com/login/oauth/authorize?state=fixture";
        assert!(observe(&session_response("pending", consent)).is_ok());
        for (status, url) in [
            ("pending", "http://github.com/login/oauth/authorize"),
            (
                "pending",
                "https://user:pass@github.com/login/oauth/authorize",
            ),
            ("failed", consent),
        ] {
            assert_eq!(
                observe(&session_response(status, url)),
                Err(invalid()),
                "{status} {url}"
            );
        }
    }
}
