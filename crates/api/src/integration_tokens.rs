//! The stored credentials of the member and of an organization, as operations of the member
//! grant client, whose session and failure the grant commands hold: a token service's token,
//! which is a coding agent's API key, named by its service, and a secret, named by its key.
//! Here too are the token services the deployment serves.
//!
//! A record decodes leniently into the generated models, which name no value, and a generated
//! error is never formatted. The value travels only in a request body built here from the
//! caller's bytes, in storage zeroized once the body is serialized.
use reqwest::StatusCode;
use zeroize::Zeroize as _;

use super::connection_authorizations::{CredentialAuthorizationTarget, valid_target};
use super::generated::{apis, models};
use super::member_grants::{
    MemberGrantApi, MemberGrantFailure, MemberGrantProvider, ORGANIZATION_PROBLEMS,
    SHARED_PROBLEMS, ServedEntries, ServedGrantProvider, display_name, invalid, served,
    valid_provider_id,
};
use super::resource::{ProblemRow, classify_problem_error, confirmed_delete, serialize_body};

pub type IntegrationTokenAuthorization = models::TokenCredentialAuthorization;

/// Which stored credential a record is: a token service's token or a secret. Each has its own
/// routes, and one never answers for the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegrationTokenKind {
    Service,
    Secret,
}

impl IntegrationTokenKind {
    /// The path segment of this kind's routes below its owner.
    const fn segment(self) -> &'static str {
        match self {
            Self::Service => "token-credentials",
            Self::Secret => "secrets",
        }
    }
}

/// What a stored credential is named by: a token service's id, or a secret's key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntegrationTokenName {
    Service(String),
    Key(String),
}

impl IntegrationTokenName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Service(name) | Self::Key(name) => name,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> IntegrationTokenKind {
        match self {
            Self::Service(_) => IntegrationTokenKind::Service,
            Self::Key(_) => IntegrationTokenKind::Secret,
        }
    }
}

/// A stored credential's record, of either kind; it never carries the value. `expires_at` is a
/// secret's alone.
#[derive(Clone, Debug, PartialEq)]
pub struct IntegrationToken {
    pub id: String,
    pub name: IntegrationTokenName,
    pub state: models::CredentialState,
    pub reason: Option<models::CredentialReason>,
    pub owner: models::CredentialOwner,
    pub custody: models::CredentialCustody,
    pub audience: models::CredentialAudience,
    pub organization_id: Option<String>,
    pub version: i64,
    pub connected_by: String,
    pub connected_at: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub authorizations: Vec<IntegrationTokenAuthorization>,
}

impl IntegrationToken {
    #[must_use]
    pub const fn kind(&self) -> IntegrationTokenKind {
        self.name.kind()
    }
}

impl From<models::TokenCredential> for IntegrationToken {
    fn from(record: models::TokenCredential) -> Self {
        Self {
            id: record.id,
            name: IntegrationTokenName::Service(record.provider),
            state: record.state,
            reason: record.reason,
            owner: record.owner,
            custody: record.custody,
            audience: record.audience,
            organization_id: record.organization_id,
            version: record.version,
            connected_by: record.connected_by,
            connected_at: record.connected_at,
            created_at: record.created_at,
            expires_at: None,
            authorizations: record.authorizations,
        }
    }
}

impl From<models::Secret> for IntegrationToken {
    fn from(record: models::Secret) -> Self {
        Self {
            id: record.id,
            name: IntegrationTokenName::Key(record.key),
            state: record.state,
            reason: record.reason,
            owner: record.owner,
            custody: record.custody,
            audience: record.audience,
            organization_id: record.organization_id,
            version: record.version,
            connected_by: record.connected_by,
            connected_at: record.connected_at,
            created_at: record.created_at,
            expires_at: record.expires_at,
            authorizations: record
                .authorizations
                .into_iter()
                .map(secret_authorization)
                .collect(),
        }
    }
}

fn secret_authorization(
    authorization: models::SecretAuthorization,
) -> IntegrationTokenAuthorization {
    IntegrationTokenAuthorization {
        id: authorization.id,
        runner_id: Some(authorization.runner_id),
        runner_name: Some(authorization.runner_name),
        runner_pool_id: None,
        runner_pool_name: None,
        runners: None,
        organization_id: authorization.organization_id,
        created_at: authorization.created_at,
    }
}

/// One page of an owner's unrevoked stored credentials of one kind, oldest first.
#[derive(Clone, Debug, PartialEq)]
pub struct IntegrationTokenList {
    pub items: Vec<IntegrationToken>,
    pub next_cursor: Option<String>,
}

/// Whose integration tokens an operation acts on: the member's own, or the organization's that
/// an ID or a slug names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegrationTokenOwner<'a> {
    Member,
    Organization(&'a str),
}

const TOKEN_INVALID: &str = "https://api.usefulmachinery.com/problems/credential-material-invalid";
const TOKEN_EXISTS: &str = "https://api.usefulmachinery.com/problems/credential-exists";
const TOKEN_NOT_FOUND: &str = "https://api.usefulmachinery.com/problems/credential-not-found";
const TOKEN_RUNNER_NOT_FOUND: &str =
    "https://api.usefulmachinery.com/problems/credential-runner-not-found";
const TOKEN_POOL_NOT_FOUND: &str =
    "https://api.usefulmachinery.com/problems/credential-runner-pool-not-found";
const TOKEN_ALREADY_AUTHORIZED: &str =
    "https://api.usefulmachinery.com/problems/credential-already-authorized";
const TOKEN_AUTHORIZATION_NOT_FOUND: &str =
    "https://api.usefulmachinery.com/problems/credential-authorization-not-found";

/// The problems only the integration-token routes answer.
static TOKEN_PROBLEMS: [ProblemRow<MemberGrantFailure>; 7] = [
    (
        StatusCode::BAD_REQUEST,
        TOKEN_INVALID,
        MemberGrantFailure::IntegrationTokenInvalid,
    ),
    (
        StatusCode::CONFLICT,
        TOKEN_EXISTS,
        MemberGrantFailure::IntegrationTokenExists,
    ),
    (
        StatusCode::NOT_FOUND,
        TOKEN_NOT_FOUND,
        MemberGrantFailure::IntegrationTokenNotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        TOKEN_RUNNER_NOT_FOUND,
        MemberGrantFailure::IntegrationTokenRunnerNotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        TOKEN_POOL_NOT_FOUND,
        MemberGrantFailure::RunnerPoolNotFound,
    ),
    (
        StatusCode::CONFLICT,
        TOKEN_ALREADY_AUTHORIZED,
        MemberGrantFailure::IntegrationTokenAlreadyAuthorized,
    ),
    (
        StatusCode::NOT_FOUND,
        TOKEN_AUTHORIZATION_NOT_FOUND,
        MemberGrantFailure::IntegrationTokenAuthorizationNotFound,
    ),
];

impl IntegrationTokenOwner<'_> {
    /// The reported owner of this token.
    const fn credential_owner(self) -> models::CredentialOwner {
        match self {
            Self::Member => models::CredentialOwner::CredentialOwnerMember,
            Self::Organization(_) => models::CredentialOwner::CredentialOwnerOrganization,
        }
    }

    /// The problems an operation on this owner's tokens answers: a generic `not-found` only on
    /// an organization's route, where it names an organization the member cannot read.
    fn problems(self) -> impl Iterator<Item = &'static ProblemRow<MemberGrantFailure>> {
        let organization: &'static [ProblemRow<MemberGrantFailure>] = match self {
            Self::Member => &[],
            Self::Organization(_) => &ORGANIZATION_PROBLEMS,
        };
        SHARED_PROBLEMS
            .iter()
            .chain(&TOKEN_PROBLEMS)
            .chain(organization)
    }

    /// Whether `organization_id`, as a record names it, is this owner's: none for the member,
    /// and for an organization one, which is the organization asked for where it was named by
    /// ID. A slug is not checked: a record names its organization by ID.
    fn names(self, organization_id: Option<&str>) -> bool {
        match (self, organization_id) {
            (Self::Member, None) => true,
            (Self::Organization(reference), Some(id)) => {
                useful_support::valid_typed_id(id, "org_")
                    && (!useful_support::valid_typed_id(reference, "org_") || id == reference)
            }
            _ => false,
        }
    }
}

/// A token service a deployment serves: a provider of kind `token` named by a provider id that
/// is no built-in provider's, with the name the deployment gives it for people when that name
/// is fit to print.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServedTokenService {
    /// The service's id, as a token and a workflow name it.
    pub name: String,
    /// The deployment's name for the service, kept only when it meets the rule the deployment's
    /// table holds it to.
    pub display_name: Option<String>,
}

/// One served-providers answer read both ways: the providers a grant is made for, exactly as
/// `served_providers` reads them, and the token services.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServedIntegrations {
    pub providers: Vec<ServedGrantProvider>,
    pub token_services: Vec<ServedTokenService>,
}

/// The token services a served-providers answer names, in its order. An entry of kind `token`
/// whose name is outside the provider-id shape, is a built-in provider's or is named again is
/// passed over, so this reading never refuses an answer `served` accepts.
pub(crate) fn served_token_services(
    body: &[u8],
) -> Result<Vec<ServedTokenService>, MemberGrantFailure> {
    let list: ServedEntries = serde_json::from_slice(body).map_err(|_| invalid())?;
    let mut services: Vec<ServedTokenService> = Vec::new();
    for item in list.items {
        if item.kind != "token"
            || item.organization_id.is_some()
            || !token_service_id(&item.provider)
            || services.iter().any(|kept| kept.name == item.provider)
        {
            continue;
        }
        services.push(ServedTokenService {
            name: item.provider,
            display_name: display_name(item.display_name),
        });
    }
    Ok(services)
}

/// Whether `name` can name a token service: a provider id that no built-in provider has.
fn token_service_id(name: &str) -> bool {
    valid_provider_id(name) && MemberGrantProvider::from_wire(name).is_none()
}

/// Whether a key is an ASCII environment variable name of at most 64 bytes.
pub fn valid_secret_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    key.len() <= 64
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

impl MemberGrantApi {
    /// The providers and the token services this deployment serves, from one read of
    /// `GET /v1/me/credential-providers`, or `None` from a deployment that predates the read. A
    /// token service an answer also names as a provider is not one.
    pub fn served_integrations(&self) -> Result<Option<ServedIntegrations>, MemberGrantFailure> {
        let Some(body) = self.served_answer()? else {
            return Ok(None);
        };
        let providers = served(&body)?;
        let token_services = served_token_services(&body)?
            .into_iter()
            .filter(|service| !providers.iter().any(|kept| kept.name == service.name))
            .collect();
        Ok(Some(ServedIntegrations {
            providers,
            token_services,
        }))
    }

    /// The URL of the owner's stored credentials of `kind`, or of what `segments` name below
    /// them.
    fn integration_token_route(
        &self,
        owner: IntegrationTokenOwner<'_>,
        kind: IntegrationTokenKind,
        segments: &[&str],
    ) -> String {
        let mut path = match owner {
            IntegrationTokenOwner::Member => vec!["me"],
            IntegrationTokenOwner::Organization(reference) => vec!["organizations", reference],
        };
        path.push(kind.segment());
        path.extend_from_slice(segments);
        self.route(path)
    }

    /// One page of the owner's unrevoked stored credentials of `kind`, oldest first.
    pub fn integration_tokens(
        &self,
        owner: IntegrationTokenOwner<'_>,
        kind: IntegrationTokenKind,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<IntegrationTokenList, MemberGrantFailure> {
        let configuration = &self.configuration;
        let page = match (owner, kind) {
            (IntegrationTokenOwner::Member, IntegrationTokenKind::Service) => {
                apis::principals_api::list_token_credentials(configuration, limit, cursor)
                    .map(token_page)
                    .map_err(|error| classify_problem_error(error, owner.problems()))
            }
            (IntegrationTokenOwner::Member, IntegrationTokenKind::Secret) => {
                apis::principals_api::list_secrets(configuration, limit, cursor)
                    .map(secret_page)
                    .map_err(|error| classify_problem_error(error, owner.problems()))
            }
            (IntegrationTokenOwner::Organization(reference), IntegrationTokenKind::Service) => {
                apis::organizations_api::list_organization_token_credentials(
                    configuration,
                    reference,
                    limit,
                    cursor,
                )
                .map(token_page)
                .map_err(|error| classify_problem_error(error, owner.problems()))
            }
            (IntegrationTokenOwner::Organization(reference), IntegrationTokenKind::Secret) => {
                apis::organizations_api::list_organization_secrets(
                    configuration,
                    reference,
                    limit,
                    cursor,
                )
                .map(secret_page)
                .map_err(|error| classify_problem_error(error, owner.problems()))
            }
        }?;
        if !page.items.iter().all(|token| valid_token(token, owner)) {
            return Err(invalid());
        }
        Ok(page)
    }

    /// Stores the owner's token of a token service or secret under a key, as `name` says, as
    /// the next version of the one the owner holds when `replace` is set. `expires_at` is a
    /// secret's alone. `token` is read from the caller's zeroizing storage and is sent, never
    /// kept.
    pub fn store_integration_token(
        &self,
        owner: IntegrationTokenOwner<'_>,
        name: &IntegrationTokenName,
        token: &[u8],
        replace: bool,
        expires_at: Option<&str>,
        key: &str,
    ) -> Result<IntegrationToken, MemberGrantFailure> {
        let token = std::str::from_utf8(token).map_err(|_| MemberGrantFailure::InvalidInput)?;
        let route = self.integration_token_route(owner, name.kind(), &[]);
        let statuses = [StatusCode::CREATED, StatusCode::OK];
        let record: IntegrationToken = match name {
            IntegrationTokenName::Service(provider) => {
                if expires_at.is_some() {
                    return Err(MemberGrantFailure::InvalidInput);
                }
                let mut model =
                    models::StoreTokenCredentialRequest::new(provider.clone(), token.to_owned());
                model.replace = replace.then_some(true);
                let body = serialize_body(&model);
                model.token.zeroize();
                self.post::<models::TokenCredential>(
                    &route,
                    key,
                    &body?,
                    &statuses,
                    owner.problems(),
                )?
                .into()
            }
            IntegrationTokenName::Key(secret_key) => {
                let mut model =
                    models::StoreSecretRequest::new(secret_key.clone(), token.to_owned());
                model.replace = replace.then_some(true);
                model.expires_at = expires_at.map(str::to_owned);
                let body = serialize_body(&model);
                model.value.zeroize();
                self.post::<models::Secret>(&route, key, &body?, &statuses, owner.problems())?
                    .into()
            }
        };
        if record.name != *name || !valid_token(&record, owner) {
            return Err(invalid());
        }
        Ok(record)
    }

    /// Authorizes one runner or pool for one of the owner's tokens.
    pub fn authorize_integration_token(
        &self,
        owner: IntegrationTokenOwner<'_>,
        kind: IntegrationTokenKind,
        token_id: &str,
        target: CredentialAuthorizationTarget<'_>,
        key: &str,
    ) -> Result<IntegrationTokenAuthorization, MemberGrantFailure> {
        let (runner_id, runner_pool_id) = target.ids();
        let body = serialize_body(&models::AuthorizeTokenCredentialRunnerRequest {
            runner_id: runner_id.map(str::to_owned),
            runner_pool_id: runner_pool_id.map(str::to_owned),
        })?;
        let authorization: IntegrationTokenAuthorization = self.post(
            &self.integration_token_route(owner, kind, &[token_id, "authorizations"]),
            key,
            &body,
            &[StatusCode::CREATED],
            owner.problems(),
        )?;
        let organization = match owner {
            IntegrationTokenOwner::Member => true,
            IntegrationTokenOwner::Organization(_) => {
                owner.names(Some(&authorization.organization_id))
            }
        };
        if authorization.runner_id.as_deref() != runner_id
            || authorization.runner_pool_id.as_deref() != runner_pool_id
            || !organization
            || !valid_authorization(&authorization)
        {
            return Err(invalid());
        }
        Ok(authorization)
    }

    /// Ends one authorization of one of the owner's tokens.
    pub fn deauthorize_integration_token(
        &self,
        owner: IntegrationTokenOwner<'_>,
        kind: IntegrationTokenKind,
        token_id: &str,
        authorization_id: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        confirmed_delete(
            &self.configuration,
            &self.integration_token_route(
                owner,
                kind,
                &[token_id, "authorizations", authorization_id],
            ),
            key,
            owner.problems(),
        )
    }

    /// Revokes one of the owner's tokens.
    pub fn revoke_integration_token(
        &self,
        owner: IntegrationTokenOwner<'_>,
        kind: IntegrationTokenKind,
        token_id: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        confirmed_delete(
            &self.configuration,
            &self.integration_token_route(owner, kind, &[token_id]),
            key,
            owner.problems(),
        )
    }

    /// One page of the directory of the organization an ID or a slug names, which any of its
    /// members may read (`GET /v1/organizations/{organizationRef}/memberships`): each
    /// membership's principal by ID with the display name the directory gives it, and the cursor
    /// of the next page. Who connected an organization's token is named from it.
    pub fn organization_directory(
        &self,
        organization: &str,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<DirectoryPage, MemberGrantFailure> {
        let page = apis::organizations_api::list_organization_memberships(
            &self.configuration,
            organization,
            limit,
            cursor,
        )
        .map_err(|error| {
            classify_problem_error(
                error,
                IntegrationTokenOwner::Organization(organization).problems(),
            )
        })?;
        let mut names = Vec::with_capacity(page.items.len());
        for entry in page.items {
            if !useful_support::valid_typed_id(&entry.principal_id, "prn_") {
                return Err(invalid());
            }
            let name = entry.display_name.filter(|name| !name.is_empty());
            names.push((entry.principal_id, name));
        }
        Ok((names, page.next_cursor))
    }
}

/// A page of an organization's directory: each principal's ID with its display name where the
/// directory gives one, and the next page's cursor.
type DirectoryPage = (Vec<(String, Option<String>)>, Option<String>);

fn token_page(page: models::TokenCredentialList) -> IntegrationTokenList {
    IntegrationTokenList {
        items: page.items.into_iter().map(Into::into).collect(),
        next_cursor: page.next_cursor,
    }
}

fn secret_page(page: models::SecretList) -> IntegrationTokenList {
    IntegrationTokenList {
        items: page.items.into_iter().map(Into::into).collect(),
        next_cursor: page.next_cursor,
    }
}

/// A record of `owner`: its ID, a token service's name or a secret's key, its owner and
/// organization, a version from 1, who stored it and when, and its authorizations.
fn valid_token(token: &IntegrationToken, owner: IntegrationTokenOwner<'_>) -> bool {
    useful_support::valid_typed_id(&token.id, "itk_")
        && match &token.name {
            IntegrationTokenName::Service(name) => token_service_id(name),
            IntegrationTokenName::Key(key) => valid_secret_key(key),
        }
        && token.owner == owner.credential_owner()
        && owner.names(token.organization_id.as_deref())
        && token.version >= 1
        && useful_support::valid_typed_id(&token.connected_by, "prn_")
        && !token.connected_at.is_empty()
        && !token.created_at.is_empty()
        && token.authorizations.iter().all(valid_authorization)
}

fn valid_authorization(authorization: &IntegrationTokenAuthorization) -> bool {
    useful_support::valid_typed_id(&authorization.id, "ita_")
        && valid_target(
            authorization.runner_id.as_deref(),
            authorization.runner_name.as_deref(),
            authorization.runner_pool_id.as_deref(),
            authorization.runner_pool_name.as_deref(),
            authorization.runners.as_deref(),
        )
        && useful_support::valid_typed_id(&authorization.organization_id, "org_")
        && !authorization.created_at.is_empty()
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "integration token client unit tests use Rust test assertions"
)]
mod tests {
    use super::*;
    use crate::member_grants::served;
    use crate::resource::{classify_problem, problem_fixture};
    use crate::{HttpTransportPolicy, MemberGrantKind, ServedGrantProvider};

    const KEY: &str = "integration-token-unit-test-idempotency-key";
    const TOKEN: &str = "integration-token-unit-test-token-sentinel";
    const ORG_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5abc";
    const OTHER_ORG_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5xyz";
    const TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abc";
    const AUTHORIZATION_ID: &str = "ita_01k0z6r1w8f4jy2m7q9v3x5abc";
    const RUNNER_ID: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";

    fn response(status: &str, content_type: Option<&str>, key: bool, body: &[u8]) -> Vec<u8> {
        let mut response = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
        if let Some(content_type) = content_type {
            response.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        if key {
            response.push_str(&format!("Idempotency-Key: {KEY}\r\n"));
        }
        response.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut response = response.into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn json(status: &str, key: bool, body: &serde_json::Value) -> Vec<u8> {
        response(
            status,
            Some("application/json"),
            key,
            body.to_string().as_bytes(),
        )
    }

    /// What `call` answers when the deployment answers `response`, and the request it sent.
    fn exchange<T>(response: Vec<u8>, call: impl FnOnce(&MemberGrantApi) -> T) -> (T, String) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = useful_test_support::ScriptedHttpServer::respond(response);
        let api = MemberGrantApi::new(
            &server.api_url,
            "fixture-bearer",
            HttpTransportPolicy::AllowInsecureHttp,
        )
        .unwrap();
        let result = call(&api);
        (result, server.finish_one())
    }

    fn body(request: &str) -> serde_json::Value {
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.lines().find_map(|line| {
            let (actual, value) = line.split_once(':')?;
            actual.eq_ignore_ascii_case(name).then_some(value.trim())
        })
    }

    fn record(owner: IntegrationTokenOwner<'_>, members: &serde_json::Value) -> serde_json::Value {
        let mut record = serde_json::json!({
            "id": TOKEN_ID,
            "provider": "anthropic",
            "owner": "member",
            "state": "active",
            "custody": "stored",
            "audience": "owner_runs",
            "version": 1,
            "connectedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
            "connectedAt": "2026-11-18T09:00:00Z",
            "createdAt": "2026-11-18T09:00:00Z",
            "authorizations": [{
                "id": AUTHORIZATION_ID,
                "runnerId": RUNNER_ID,
                "runnerName": "build-host-1",
                "organizationId": ORG_ID,
                "createdAt": "2026-11-18T09:05:00Z"
            }]
        });
        if let IntegrationTokenOwner::Organization(_) = owner {
            record["owner"] = "organization".into();
            record["audience"] = "all_runs".into();
            record["organizationId"] = ORG_ID.into();
        }
        for (name, value) in members.as_object().unwrap() {
            record[name] = value.clone();
        }
        record
    }

    /// The same record as a secret under `DEPLOY_KEY`.
    fn secret_record(
        owner: IntegrationTokenOwner<'_>,
        members: &serde_json::Value,
    ) -> serde_json::Value {
        let mut record = record(owner, members);
        let fields = record.as_object_mut().unwrap();
        fields.remove("provider");
        if !members.as_object().unwrap().contains_key("key") {
            fields.insert("key".to_owned(), "DEPLOY_KEY".into());
        }
        record
    }

    /// The record a token credential answer decodes to.
    fn token(answer: serde_json::Value) -> IntegrationToken {
        serde_json::from_value::<models::TokenCredential>(answer)
            .unwrap()
            .into()
    }

    /// The record a secret answer decodes to.
    fn secret(answer: serde_json::Value) -> IntegrationToken {
        serde_json::from_value::<models::Secret>(answer)
            .unwrap()
            .into()
    }

    fn service() -> IntegrationTokenName {
        IntegrationTokenName::Service("anthropic".to_owned())
    }

    fn secret_key() -> IntegrationTokenName {
        IntegrationTokenName::Key("DEPLOY_KEY".to_owned())
    }

    /// The path, below the fixture's `/api`, of the owner's stored credentials of `kind`.
    fn route(owner: IntegrationTokenOwner<'_>, kind: IntegrationTokenKind) -> String {
        let segment = match kind {
            IntegrationTokenKind::Service => "token-credentials",
            IntegrationTokenKind::Secret => "secrets",
        };
        match owner {
            IntegrationTokenOwner::Member => format!("/api/v1/me/{segment}"),
            IntegrationTokenOwner::Organization(reference) => {
                format!("/api/v1/organizations/{reference}/{segment}")
            }
        }
    }

    const KINDS: [IntegrationTokenKind; 2] =
        [IntegrationTokenKind::Service, IntegrationTokenKind::Secret];

    const OWNERS: [IntegrationTokenOwner<'static>; 3] = [
        IntegrationTokenOwner::Member,
        IntegrationTokenOwner::Organization("acme"),
        IntegrationTokenOwner::Organization(ORG_ID),
    ];

    fn token_service(name: &str, display_name: Option<&str>) -> ServedTokenService {
        ServedTokenService {
            name: name.to_owned(),
            display_name: display_name.map(str::to_owned),
        }
    }

    #[test]
    fn the_served_token_services_are_read_from_the_answer_that_names_the_providers() {
        let answer = serde_json::json!({"items": [
            {"provider": "github", "kind": "oauth", "displayName": "GitHub"},
            {"provider": "codex", "kind": "native", "displayName": "Codex"},
            {"provider": "anthropic", "kind": "token", "displayName": "Anthropic API key"},
            {"provider": "Bad_Name", "kind": "token"},
            {"provider": "linear", "kind": "token"},
            {"provider": "claude_code", "kind": "token"},
            {"provider": "openai", "kind": "token", "displayName": "Open\u{1b}[31mAI"},
        ]});
        let bytes = answer.to_string().into_bytes();
        let providers = vec![
            ServedGrantProvider {
                name: "github".to_owned(),
                kind: MemberGrantKind::ProviderCredentialKindOAuth,
                organization_id: None,
                display_name: Some("GitHub".to_owned()),
            },
            ServedGrantProvider {
                name: "codex".to_owned(),
                kind: MemberGrantKind::ProviderCredentialKindNative,
                organization_id: None,
                display_name: Some("Codex".to_owned()),
            },
        ];
        let token_services = vec![
            token_service("anthropic", Some("Anthropic API key")),
            token_service("openai", None),
        ];
        assert_eq!(served(&bytes), Ok(providers.clone()));
        assert_eq!(served_token_services(&bytes), Ok(token_services.clone()));

        // One request answers both readings.
        let (got, request) = exchange(json("200 OK", false, &answer), |api| {
            api.served_integrations()
        });
        assert_eq!(
            got,
            Ok(Some(ServedIntegrations {
                providers,
                token_services
            }))
        );
        assert!(
            request.starts_with("GET /api/v1/me/credential-providers HTTP/1.1\r\n"),
            "{request}"
        );

        // A deployment that predates the read says nothing of what it serves.
        let not_found = response(
            "404 Not Found",
            Some("application/problem+json"),
            false,
            &problem_fixture(404, "not-found"),
        );
        let (got, _) = exchange(not_found, |api| api.served_integrations());
        assert_eq!(got, Ok(None));
    }

    #[test]
    fn a_store_sends_the_owners_route_key_and_body_and_answers_the_record() {
        for owner in OWNERS {
            for (replace, status) in [(false, "201 Created"), (true, "200 OK")] {
                let answer = record(owner, &serde_json::json!({}));
                let (got, request) = exchange(json(status, true, &answer), |api| {
                    api.store_integration_token(
                        owner,
                        &service(),
                        TOKEN.as_bytes(),
                        replace,
                        None,
                        KEY,
                    )
                });
                assert_eq!(got, Ok(token(answer)), "{owner:?} {status}");
                assert!(
                    request.starts_with(&format!(
                        "POST {} HTTP/1.1\r\n",
                        route(owner, IntegrationTokenKind::Service)
                    )),
                    "{request}"
                );
                assert_eq!(header(&request, "idempotency-key"), Some(KEY));
                let mut want = serde_json::json!({"provider": "anthropic", "token": TOKEN});
                if replace {
                    want["replace"] = true.into();
                }
                assert_eq!(body(&request), want, "{owner:?} {status}");
            }
        }
    }

    #[test]
    fn a_secret_store_sends_its_key_value_and_expiry_to_the_secret_route() {
        for owner in OWNERS {
            for (replace, status, expiry) in [
                (false, "201 Created", None),
                (true, "200 OK", Some("2035-01-01T00:00:00Z")),
            ] {
                let mut answer = secret_record(owner, &serde_json::json!({}));
                if let Some(expiry) = expiry {
                    answer["expiresAt"] = expiry.into();
                }
                let (got, request) = exchange(json(status, true, &answer), |api| {
                    api.store_integration_token(
                        owner,
                        &secret_key(),
                        TOKEN.as_bytes(),
                        replace,
                        expiry,
                        KEY,
                    )
                });
                let stored = got.unwrap();
                assert_eq!(stored, secret(answer), "{owner:?} {status}");
                assert_eq!(stored.expires_at.as_deref(), expiry);
                assert!(
                    request.starts_with(&format!(
                        "POST {} HTTP/1.1\r\n",
                        route(owner, IntegrationTokenKind::Secret)
                    )),
                    "{request}"
                );
                let mut want = serde_json::json!({"key": "DEPLOY_KEY", "value": TOKEN});
                if replace {
                    want["replace"] = true.into();
                }
                if let Some(expiry) = expiry {
                    want["expiresAt"] = expiry.into();
                }
                assert_eq!(body(&request), want, "{owner:?} {status}");
            }
        }
        // A secret answered under another key is not what was stored.
        let other = secret_record(
            IntegrationTokenOwner::Member,
            &serde_json::json!({"key": "OTHER_KEY"}),
        );
        let (got, _) = exchange(json("201 Created", true, &other), |api| {
            api.store_integration_token(
                IntegrationTokenOwner::Member,
                &secret_key(),
                TOKEN.as_bytes(),
                false,
                None,
                KEY,
            )
        });
        assert_eq!(
            got,
            Err(MemberGrantFailure::InvalidResponse {
                credential_rejected: false
            })
        );
    }

    #[test]
    fn a_stored_record_that_is_not_what_was_asked_is_an_invalid_response() {
        let invalid = Err(MemberGrantFailure::InvalidResponse {
            credential_rejected: false,
        });
        let member = IntegrationTokenOwner::Member;
        let by_slug = IntegrationTokenOwner::Organization("acme");
        let by_id = IntegrationTokenOwner::Organization(ORG_ID);
        for (owner, members, valid) in [
            (member, serde_json::json!({"provider": "openai"}), false),
            (
                member,
                serde_json::json!({"owner": "organization", "organizationId": ORG_ID}),
                false,
            ),
            (member, serde_json::json!({"organizationId": ORG_ID}), false),
            (
                member,
                serde_json::json!({"id": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                false,
            ),
            (member, serde_json::json!({"version": 0}), false),
            (by_slug, serde_json::json!({"owner": "member"}), false),
            (by_slug, serde_json::json!({"organizationId": null}), false),
            (
                by_slug,
                serde_json::json!({"organizationId": OTHER_ORG_ID}),
                true,
            ),
            (
                by_id,
                serde_json::json!({"organizationId": OTHER_ORG_ID}),
                false,
            ),
            (by_id, serde_json::json!({"version": 2}), true),
        ] {
            let answer = record(owner, &members);
            let (got, _) = exchange(json("201 Created", true, &answer), |api| {
                api.store_integration_token(owner, &service(), TOKEN.as_bytes(), false, None, KEY)
            });
            if valid {
                assert_eq!(got, Ok(token(answer)), "{members}");
            } else {
                assert_eq!(got, invalid, "{owner:?} {members}");
            }
        }
    }

    #[test]
    fn each_list_sends_its_limit_and_cursor_and_yields_the_page_and_its_next_cursor() {
        for (owner, kind) in OWNERS
            .into_iter()
            .flat_map(|owner| KINDS.map(|kind| (owner, kind)))
        {
            let (item, listed) = match kind {
                IntegrationTokenKind::Service => {
                    let item = record(owner, &serde_json::json!({}));
                    (item.clone(), token(item))
                }
                IntegrationTokenKind::Secret => {
                    let item = secret_record(owner, &serde_json::json!({}));
                    (item.clone(), secret(item))
                }
            };
            let page = serde_json::json!({"items": [item], "nextCursor": "tokens-3"});
            let (got, request) = exchange(json("200 OK", false, &page), |api| {
                api.integration_tokens(owner, kind, Some(200), Some("tokens-2"))
            });
            assert_eq!(
                got,
                Ok(IntegrationTokenList {
                    items: vec![listed],
                    next_cursor: Some("tokens-3".to_owned()),
                }),
                "{owner:?} {kind:?}"
            );
            assert!(
                request.starts_with(&format!(
                    "GET {}?limit=200&cursor=tokens-2 HTTP/1.1\r\n",
                    route(owner, kind)
                )),
                "{request}"
            );
        }
    }

    #[test]
    fn a_listed_token_authorization_requires_exactly_one_target() {
        let owner = IntegrationTokenOwner::Member;
        let token = record(owner, &serde_json::json!({}));
        let mut both = token["authorizations"][0].clone();
        both["runnerPoolId"] = "rpl_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        both["runnerPoolName"] = "builders".into();
        both["runners"] = serde_json::json!([]);
        let mut pool = both.clone();
        pool.as_object_mut().unwrap().remove("runnerId");
        pool.as_object_mut().unwrap().remove("runnerName");
        let mut neither = token["authorizations"][0].clone();
        neither.as_object_mut().unwrap().remove("runnerId");
        neither.as_object_mut().unwrap().remove("runnerName");
        for (authorization, valid) in [(both, false), (neither, false), (pool, true)] {
            let mut token = token.clone();
            token["authorizations"][0] = authorization;
            let page = serde_json::json!({"items": [token]});
            let (got, _) = exchange(json("200 OK", false, &page), |api| {
                api.integration_tokens(owner, IntegrationTokenKind::Service, None, None)
            });
            if valid {
                assert!(got.is_ok(), "{got:?}");
            } else {
                assert_eq!(
                    got,
                    Err(MemberGrantFailure::InvalidResponse {
                        credential_rejected: false
                    })
                );
            }
        }
    }

    #[test]
    fn authorize_deauthorize_and_revoke_send_the_contracts_routes_each_under_its_key() {
        let no_content = || response("204 No Content", None, true, &[]);
        for (owner, kind) in OWNERS
            .into_iter()
            .flat_map(|owner| KINDS.map(|kind| (owner, kind)))
        {
            let tokens = route(owner, kind);
            let authorization = record(owner, &serde_json::json!({}))["authorizations"][0].clone();
            let (got, request) = exchange(json("201 Created", true, &authorization), |api| {
                api.authorize_integration_token(
                    owner,
                    kind,
                    TOKEN_ID,
                    CredentialAuthorizationTarget::Runner(RUNNER_ID),
                    KEY,
                )
            });
            assert_eq!(got, Ok(serde_json::from_value(authorization).unwrap()));
            assert!(
                request.starts_with(&format!(
                    "POST {tokens}/{TOKEN_ID}/authorizations HTTP/1.1\r\n"
                )),
                "{request}"
            );
            assert_eq!(header(&request, "idempotency-key"), Some(KEY));
            assert_eq!(body(&request), serde_json::json!({"runnerId": RUNNER_ID}));

            let (got, request) = exchange(no_content(), |api| {
                api.deauthorize_integration_token(owner, kind, TOKEN_ID, AUTHORIZATION_ID, KEY)
            });
            assert_eq!(got, Ok(()));
            assert!(
                request.starts_with(&format!(
                    "DELETE {tokens}/{TOKEN_ID}/authorizations/{AUTHORIZATION_ID} HTTP/1.1\r\n"
                )),
                "{request}"
            );
            assert_eq!(header(&request, "idempotency-key"), Some(KEY));

            let (got, request) = exchange(no_content(), |api| {
                api.revoke_integration_token(owner, kind, TOKEN_ID, KEY)
            });
            assert_eq!(got, Ok(()));
            assert!(
                request.starts_with(&format!("DELETE {tokens}/{TOKEN_ID} HTTP/1.1\r\n")),
                "{request}"
            );
            assert_eq!(header(&request, "idempotency-key"), Some(KEY));
        }

        // An authorization for another runner than the one asked for is not the answer.
        let other = record(IntegrationTokenOwner::Member, &serde_json::json!({}))["authorizations"]
            [0]
        .clone();
        let (got, _) = exchange(json("201 Created", true, &other), |api| {
            api.authorize_integration_token(
                IntegrationTokenOwner::Member,
                IntegrationTokenKind::Service,
                TOKEN_ID,
                CredentialAuthorizationTarget::Runner("rnr_01k0z6r1w8f4jy2m7q9v3x5xyz"),
                KEY,
            )
        });
        assert_eq!(
            got,
            Err(MemberGrantFailure::InvalidResponse {
                credential_rejected: false
            })
        );
    }

    #[test]
    fn each_contracted_problem_maps_to_one_failure_and_a_generic_not_found_only_for_an_organization()
     {
        use MemberGrantFailure as F;
        let member = IntegrationTokenOwner::Member;
        let organization = IntegrationTokenOwner::Organization("acme");
        let invalid = F::InvalidResponse {
            credential_rejected: false,
        };
        for owner in [member, organization] {
            for (status, slug, want) in [
                (
                    400,
                    "credential-material-invalid",
                    F::IntegrationTokenInvalid,
                ),
                (409, "credential-exists", F::IntegrationTokenExists),
                (404, "credential-not-found", F::IntegrationTokenNotFound),
                (
                    404,
                    "credential-runner-not-found",
                    F::IntegrationTokenRunnerNotFound,
                ),
                (
                    409,
                    "credential-already-authorized",
                    F::IntegrationTokenAlreadyAuthorized,
                ),
                (
                    404,
                    "credential-authorization-not-found",
                    F::IntegrationTokenAuthorizationNotFound,
                ),
                (503, "provider-unavailable", F::ProviderUnavailable),
                (403, "forbidden", F::Forbidden),
                (409, "idempotency-conflict", F::IdempotencyConflict),
                (
                    404,
                    "credential-runner-pool-not-found",
                    F::RunnerPoolNotFound,
                ),
                // Provider-only refusals are outside the token credential routes' contract.
                (409, "credential-kind-mismatch", invalid.clone()),
                (404, "credential-exists", invalid.clone()),
            ] {
                let status = StatusCode::from_u16(status).unwrap();
                assert_eq!(
                    classify_problem(
                        status,
                        &problem_fixture(status.as_u16(), slug),
                        None,
                        owner.problems()
                    ),
                    want,
                    "{owner:?} {status} {slug}"
                );
            }
            let not_found = StatusCode::NOT_FOUND;
            assert_eq!(
                classify_problem(
                    not_found,
                    &problem_fixture(404, "not-found"),
                    None,
                    owner.problems()
                ),
                if owner == member {
                    invalid.clone()
                } else {
                    F::OrganizationNotFound
                },
                "{owner:?}"
            );
        }
    }
}
