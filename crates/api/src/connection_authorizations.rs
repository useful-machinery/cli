//! An organization's connection authorizations: the permission an owner gives one runner to
//! use one of the organization's connections, listed, made and ended as
//! operations of the member grant client, whose session and failure the grant commands hold.
//!
//! A record decodes leniently into the generated models where a later Cloud may say more, and a
//! generated error or a record is never formatted. An authorization holds no credential.
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Deserializer, de::Error as _};

use super::generated::models;
use super::generated_api_request;
use super::member_grants::{
    MemberGrantApi, MemberGrantFailure, ORGANIZATION_PROBLEMS, SHARED_PROBLEMS, invalid,
    valid_provider_id,
};
use super::resource::{
    ProblemRow, confirmed_delete, expect_problem_status, organization, receive_raw, serialize_body,
    validate_json_media_type,
};

pub type ConnectionAuthorization = models::IntegrationAuthorization;
pub type ConnectionAuthorizationList = models::IntegrationAuthorizationList;
pub type ConnectionAuthorizationScope = models::IntegrationAuthorizationScope;
pub type ConnectionAuthorizationState = models::integration_authorization_scope::State;
pub type GitHubInstallationScope = models::GitHubInstallationScope;
pub type GitHubRepositorySelection = models::git_hub_installation_scope::RepositorySelection;
pub type GitHubInstallationPermission = models::GitHubInstallationPermission;

/// A refusal only the connection authorization routes answer, each its own problem type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionAuthorizationRefusal {
    /// The runner is unknown, deleted or another organization's.
    RunnerNotFound,
    /// The pool is absent from the organization.
    RunnerPoolNotFound,
    /// The organization has no such connection at the named provider.
    ConnectionNotFound,
    /// The authorization to end is unknown or another organization's.
    AuthorizationNotFound,
    /// Cloud cannot issue this provider's organization connection to a runner.
    ProviderIneligible,
    /// The organization's connection is not `active`.
    ConnectionInactive,
    /// An authorization is in force for the runner and integration already.
    AlreadyAuthorized,
    /// The organization's connection's authority was never verified.
    ConnectionUnverified,
}

/// The problem row of a refusal only these routes answer.
const fn row(
    status: StatusCode,
    kind: &'static str,
    refusal: ConnectionAuthorizationRefusal,
) -> ProblemRow<MemberGrantFailure> {
    (
        status,
        kind,
        MemberGrantFailure::ConnectionAuthorizationRefused(refusal),
    )
}

/// The problems only the connection authorization routes answer.
static AUTHORIZATION_PROBLEMS: [ProblemRow<MemberGrantFailure>; 8] = {
    use ConnectionAuthorizationRefusal as R;
    use StatusCode as S;
    [
        row(
            S::NOT_FOUND,
            "https://api.usefulmachinery.com/problems/integration-authorization-runner-not-found",
            R::RunnerNotFound,
        ),
        row(
            S::NOT_FOUND,
            "https://api.usefulmachinery.com/problems/integration-authorization-runner-pool-not-found",
            R::RunnerPoolNotFound,
        ),
        row(
            S::NOT_FOUND,
            "https://api.usefulmachinery.com/problems/integration-authorization-integration-not-found",
            R::ConnectionNotFound,
        ),
        row(
            S::NOT_FOUND,
            "https://api.usefulmachinery.com/problems/integration-authorization-not-found",
            R::AuthorizationNotFound,
        ),
        row(
            S::CONFLICT,
            "https://api.usefulmachinery.com/problems/integration-authorization-provider-ineligible",
            R::ProviderIneligible,
        ),
        row(
            S::CONFLICT,
            "https://api.usefulmachinery.com/problems/integration-authorization-integration-inactive",
            R::ConnectionInactive,
        ),
        row(
            S::CONFLICT,
            "https://api.usefulmachinery.com/problems/integration-authorization-already-authorized",
            R::AlreadyAuthorized,
        ),
        row(
            S::CONFLICT,
            "https://api.usefulmachinery.com/problems/integration-authorization-integration-unverified",
            R::ConnectionUnverified,
        ),
    ]
};

/// The problems an operation on an organization's connection authorizations answers. An
/// unrouted path and an unknown organization are both the generic `not-found`.
fn problems() -> impl Iterator<Item = &'static ProblemRow<MemberGrantFailure>> {
    SHARED_PROBLEMS
        .iter()
        .chain(&AUTHORIZATION_PROBLEMS)
        .chain(&ORGANIZATION_PROBLEMS)
}

/// Which of an organization's connection authorizations a list keeps: each member given keeps
/// those that name exactly that value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConnectionAuthorizationFilter<'a> {
    pub runner_id: Option<&'a str>,
    pub runner_pool_id: Option<&'a str>,
    pub provider: Option<&'a str>,
    pub connection_id: Option<&'a str>,
}

impl ConnectionAuthorizationFilter<'_> {
    fn keeps(&self, authorization: &ConnectionAuthorization) -> bool {
        let kept = |wanted: Option<&str>, value: Option<&str>| wanted.is_none() || wanted == value;
        kept(self.runner_id, authorization.runner_id.as_deref())
            && kept(self.runner_pool_id, authorization.runner_pool_id.as_deref())
            && kept(self.provider, Some(&authorization.provider))
            && kept(self.connection_id, Some(&authorization.integration_id))
    }
}

/// Which runs on the runner the authorization covers, fixed when it is made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionAuthorizationRuns {
    /// App runs alone.
    App,
    /// Every run, whoever its actor is.
    All,
}

impl ConnectionAuthorizationRuns {
    /// The value's wire name: `app` or `all`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::All => "all",
        }
    }

    /// The value as an answered authorization carries it.
    pub const fn of(answered: models::integration_authorization::Runs) -> Self {
        use models::integration_authorization::Runs as Answered;
        match answered {
            Answered::IntegrationAuthorizationRunsApp => Self::App,
            Answered::IntegrationAuthorizationRunsAll => Self::All,
        }
    }

    /// The value as the create request sends it.
    const fn requested(self) -> models::create_integration_authorization_request::Runs {
        use models::create_integration_authorization_request::Runs as Requested;
        match self {
            Self::App => Requested::CreateIntegrationAuthorizationRequestRunsApp,
            Self::All => Requested::CreateIntegrationAuthorizationRequestRunsAll,
        }
    }
}

/// The runner or pool that one credential authorization names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialAuthorizationTarget<'a> {
    Runner(&'a str),
    Pool(&'a str),
}

impl<'a> CredentialAuthorizationTarget<'a> {
    pub(crate) const fn ids(self) -> (Option<&'a str>, Option<&'a str>) {
        match self {
            Self::Runner(id) => (Some(id), None),
            Self::Pool(id) => (None, Some(id)),
        }
    }
}

pub type AuthorizedPoolRunner = models::AuthorizedPoolRunner;

/// Verifies that the response describes one runner or one pool with its current runners.
pub(crate) fn valid_target(
    runner_id: Option<&str>,
    runner_name: Option<&str>,
    pool_id: Option<&str>,
    pool_name: Option<&str>,
    runners: Option<&[AuthorizedPoolRunner]>,
) -> bool {
    match (runner_id, runner_name, pool_id, pool_name, runners) {
        (Some(id), Some(_), None, None, None) => useful_support::valid_typed_id(id, "rnr_"),
        (None, None, Some(id), Some(_), Some(runners)) => {
            useful_support::valid_typed_id(id, "rpl_")
                && runners
                    .iter()
                    .all(|runner| useful_support::valid_typed_id(&runner.runner_id, "rnr_"))
        }
        _ => false,
    }
}

/// What an authorization names: the runner or pool, the integration and which runs it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectionAuthorizationRequest<'a> {
    pub target: CredentialAuthorizationTarget<'a>,
    pub provider: &'a str,
    pub connection_id: &'a str,
    pub runs: ConnectionAuthorizationRuns,
}

/// An older deployment returns project-scoped authorizations from this route. Refuse those
/// records so they cannot be mistaken for grants that cover an installation on the runner.
#[derive(Deserialize)]
struct AuthorizationResponse {
    #[serde(flatten)]
    authorization: ConnectionAuthorization,
    #[serde(
        rename = "projectId",
        default,
        deserialize_with = "reject_project_scope"
    )]
    _project_id: (),
    #[serde(
        rename = "projectName",
        default,
        deserialize_with = "reject_project_scope"
    )]
    _project_name: (),
    #[serde(
        default,
        rename = "repository",
        deserialize_with = "reject_project_scope"
    )]
    _repository: (),
}

fn reject_project_scope<'de, D: Deserializer<'de>>(_deserializer: D) -> Result<(), D::Error> {
    Err(D::Error::custom("project-scoped integration authorization"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizationPage {
    items: Vec<AuthorizationResponse>,
    next_cursor: Option<String>,
}

impl MemberGrantApi {
    /// The URL of the organization's connection authorizations, or of the one `authorization`
    /// names.
    fn connection_authorization_route(
        &self,
        organization: &str,
        authorization: Option<&str>,
    ) -> String {
        self.route(
            ["organizations", organization, "integration-authorizations"]
                .into_iter()
                .chain(authorization),
        )
    }

    /// One page of the connection authorizations in force of the organization an ID or a slug
    /// names, oldest first, that `filter` keeps.
    pub fn connection_authorizations(
        &self,
        organization: &str,
        filter: ConnectionAuthorizationFilter<'_>,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<ConnectionAuthorizationList, MemberGrantFailure> {
        let mut request = generated_api_request(
            &self.configuration,
            Method::GET,
            &self.connection_authorization_route(organization, None),
        );
        let limit = limit.map(|limit| limit.to_string());
        for (key, value) in [
            ("limit", limit.as_deref()),
            ("cursor", cursor),
            ("runnerId", filter.runner_id),
            ("runnerPoolId", filter.runner_pool_id),
            ("provider", filter.provider),
            ("integrationId", filter.connection_id),
        ] {
            if let Some(value) = value {
                request = request.query(&[(key, value)]);
            }
        }
        let response = expect_problem_status(receive_raw(request)?, StatusCode::OK, problems())?;
        validate_json_media_type(&response.headers)?;
        let decoded: AuthorizationPage =
            serde_json::from_slice(&response.body).map_err(|_| invalid())?;
        let page = ConnectionAuthorizationList {
            items: decoded
                .items
                .into_iter()
                .map(|item| item.authorization)
                .collect(),
            next_cursor: decoded.next_cursor,
        };
        if !page.items.iter().all(|authorization| {
            filter.keeps(authorization) && valid_authorization(authorization, organization)
        }) {
            return Err(invalid());
        }
        Ok(page)
    }

    /// Authorizes one runner or pool for one of the organization's connections for the
    /// runs `request` names, sent on every request, answering the authorization with its
    /// scope as the provider grants it now. An answer of other runs than asked is not this
    /// request's.
    pub fn authorize_connection(
        &self,
        organization: &str,
        request: &ConnectionAuthorizationRequest<'_>,
        key: &str,
    ) -> Result<ConnectionAuthorization, MemberGrantFailure> {
        let (runner_id, runner_pool_id) = request.target.ids();
        let body = serialize_body(&models::CreateIntegrationAuthorizationRequest {
            runner_id: runner_id.map(str::to_owned),
            runner_pool_id: runner_pool_id.map(str::to_owned),
            provider: request.provider.to_owned(),
            integration_id: request.connection_id.to_owned(),
            runs: Some(request.runs.requested()),
        })?;
        let response: AuthorizationResponse = self.post(
            &self.connection_authorization_route(organization, None),
            key,
            &body,
            &[StatusCode::CREATED],
            problems(),
        )?;
        let authorization = response.authorization;
        let asked = ConnectionAuthorizationFilter {
            runner_id,
            runner_pool_id,
            provider: Some(request.provider),
            connection_id: Some(request.connection_id),
        };
        if !asked.keeps(&authorization)
            || ConnectionAuthorizationRuns::of(authorization.runs) != request.runs
            || !valid_authorization(&authorization, organization)
        {
            return Err(invalid());
        }
        Ok(authorization)
    }

    /// Ends one of the organization's connection authorizations, or answers as it does for one
    /// already ended.
    pub fn end_connection_authorization(
        &self,
        organization: &str,
        authorization_id: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        confirmed_delete(
            &self.configuration,
            &self.connection_authorization_route(organization, Some(authorization_id)),
            key,
            problems(),
        )
    }

    /// Whether the organization an ID or a slug names answers its read, which tells a deployment
    /// that does not route the connection authorizations, whose routes answer the generic
    /// `not-found`, from an organization the member cannot read.
    pub fn organization_answers(&self, reference: &str) -> Result<bool, MemberGrantFailure> {
        match organization(
            &self.configuration,
            reference,
            SHARED_PROBLEMS.iter().chain(&ORGANIZATION_PROBLEMS),
        ) {
            Ok(_) => Ok(true),
            Err(MemberGrantFailure::OrganizationNotFound) => Ok(false),
            Err(failure) => Err(failure),
        }
    }
}

/// An authorization of the organization `reference` names: typed IDs for itself, its
/// organization, runner, connection and maker, a provider id, when it was made, and a
/// scope whose GitHub permissions each have a name and an access. Where `reference` is an ID the
/// record's organization is that one; a slug is not checked, since a record names its
/// organization by ID. The scope of a provider this release does not decode is kept as it is.
fn valid_authorization(authorization: &ConnectionAuthorization, reference: &str) -> bool {
    let organization = &authorization.organization_id;
    useful_support::valid_typed_id(&authorization.id, "cna_")
        && useful_support::valid_typed_id(organization, "org_")
        && (!useful_support::valid_typed_id(reference, "org_") || organization == reference)
        && valid_provider_id(&authorization.provider)
        && valid_target(
            authorization.runner_id.as_deref(),
            authorization.runner_name.as_deref(),
            authorization.runner_pool_id.as_deref(),
            authorization.runner_pool_name.as_deref(),
            authorization.runners.as_deref(),
        )
        && ["ghi_", "lcn_", "glc_"]
            .iter()
            .any(|prefix| useful_support::valid_typed_id(&authorization.integration_id, prefix))
        && useful_support::valid_typed_id(&authorization.authorized_by, "prn_")
        && !authorization.created_at.is_empty()
        && authorization.scope.github.as_deref().is_none_or(|github| {
            github
                .permissions
                .iter()
                .all(|permission| !permission.name.is_empty() && !permission.access.is_empty())
        })
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    clippy::unwrap_used,
    reason = "connection authorization client unit tests use Rust test assertions"
)]
mod tests {
    use super::*;
    use crate::HttpTransportPolicy;
    use crate::resource::{classify_problem, problem_fixture};

    const KEY: &str = "connection-authorization-unit-test-idempotency-key";
    const ORG_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5abc";
    const AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";
    const RUNNER_ID: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";
    const CONNECTION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
    const ROUTE: &str = "/api/v1/organizations/acme/integration-authorizations";

    /// A response of `status` echoing the key where `key` is set, with `body` as JSON or none.
    fn answer(status: &str, key: bool, body: Option<&serde_json::Value>) -> Vec<u8> {
        let mut head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
        if key {
            head.push_str(&format!("Idempotency-Key: {KEY}\r\n"));
        }
        let body = body.map(ToString::to_string).unwrap_or_default();
        if !body.is_empty() {
            head.push_str("Content-Type: application/json\r\n");
        }
        format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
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

    fn sent_body(request: &str) -> serde_json::Value {
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    fn sent_key(request: &str) -> Option<&str> {
        request.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("idempotency-key")
                .then_some(value.trim())
        })
    }

    /// An authorization record with `members` set over the fixture's.
    fn record(members: &serde_json::Value) -> serde_json::Value {
        let mut record = serde_json::json!({
            "id": AUTHORIZATION_ID,
            "organizationId": ORG_ID,
            "provider": "github",
            "runnerId": RUNNER_ID,
            "runnerName": "build-host-1",
            "integrationId": CONNECTION_ID,
            "integrationAccount": "acme-labs",
            "runs": "app",
            "authorizedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
            "createdAt": "2026-11-18T09:00:00Z",
            "scope": {
                "state": "current",
                "github": {
                    "appSlug": "useful-machinery",
                    "repositorySelection": "selected",
                    "permissions": [
                        {"name": "contents", "access": "write"},
                        {"name": "metadata", "access": "read"}
                    ]
                }
            }
        });
        for (name, value) in members.as_object().unwrap() {
            record[name] = value.clone();
        }
        record
    }

    fn page(items: Vec<serde_json::Value>) -> serde_json::Value {
        serde_json::json!({"items": items, "nextCursor": "authorizations-3"})
    }

    const fn request() -> ConnectionAuthorizationRequest<'static> {
        ConnectionAuthorizationRequest {
            target: CredentialAuthorizationTarget::Runner(RUNNER_ID),
            provider: "github",
            connection_id: CONNECTION_ID,
            runs: ConnectionAuthorizationRuns::App,
        }
    }

    const INVALID: MemberGrantFailure = MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    };

    #[test]
    fn the_list_sends_each_filter_it_was_given_and_answers_the_page_and_its_next_cursor() {
        let full = ConnectionAuthorizationFilter {
            runner_id: Some(RUNNER_ID),
            runner_pool_id: None,
            provider: Some("github"),
            connection_id: Some(CONNECTION_ID),
        };
        for (filter, query) in [
            (
                ConnectionAuthorizationFilter::default(),
                "limit=200&cursor=authorizations-2".to_owned(),
            ),
            (
                full,
                format!(
                    "limit=200&cursor=authorizations-2&runnerId={RUNNER_ID}\
                     &provider=github&integrationId={CONNECTION_ID}"
                ),
            ),
        ] {
            let answer_page = page(vec![record(&serde_json::json!({}))]);
            let (got, sent) = exchange(answer("200 OK", false, Some(&answer_page)), |api| {
                api.connection_authorizations("acme", filter, Some(200), Some("authorizations-2"))
            });
            assert_eq!(
                got,
                Ok(serde_json::from_value(answer_page).unwrap()),
                "{query}"
            );
            assert!(
                sent.starts_with(&format!("GET {ROUTE}?{query} HTTP/1.1\r\n")),
                "{sent}"
            );
        }

        // An item the filter does not keep is not this list's answer.
        let other = page(vec![record(
            &serde_json::json!({"integrationId": "ghi_01k0z6r1w8f4jy2m7q9v3x5xyz"}),
        )]);
        let (got, _) = exchange(answer("200 OK", false, Some(&other)), |api| {
            api.connection_authorizations("acme", full, None, None)
        });
        assert_eq!(got, Err(INVALID));
    }

    #[test]
    fn a_listed_record_decodes_each_scope_and_is_refused_where_a_member_is_not_of_its_form() {
        for (members, valid) in [
            (serde_json::json!({}), true),
            (serde_json::json!({"scope": {"state": "unavailable"}}), true),
            (serde_json::json!({"repository": null}), false),
            (serde_json::json!({"projectName": "website"}), false),
            // A later provider's scope is a member this release does not decode.
            (
                serde_json::json!({"scope": {"state": "current", "gitlab": {"level": 30}}}),
                true,
            ),
            (
                serde_json::json!({"integrationId": "lcn_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                true,
            ),
            (serde_json::json!({"provider": "gitlab.com"}), true),
            (
                serde_json::json!({"id": "ita_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                false,
            ),
            (
                serde_json::json!({"projectId": "prj_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                false,
            ),
            (
                serde_json::json!({"runnerId": "prj_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                false,
            ),
            (
                serde_json::json!({"authorizedBy": "org_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                false,
            ),
            (serde_json::json!({"createdAt": ""}), false),
            (
                serde_json::json!({"integrationId": "itk_01k0z6r1w8f4jy2m7q9v3x5abc"}),
                false,
            ),
            (serde_json::json!({"provider": "Bad_Name"}), false),
            (serde_json::json!({"organizationId": "acme"}), false),
            (serde_json::json!({"scope": {"state": "partial"}}), false),
            (
                serde_json::json!({"scope": {"state": "current", "github": {
                    "appSlug": "useful-machinery",
                    "repositorySelection": "all",
                    "permissions": [{"name": "contents", "access": ""}]
                }}}),
                false,
            ),
        ] {
            let answer_page = page(vec![record(&members)]);
            let (got, _) = exchange(answer("200 OK", false, Some(&answer_page)), |api| {
                api.connection_authorizations(
                    "acme",
                    ConnectionAuthorizationFilter::default(),
                    None,
                    None,
                )
            });
            if valid {
                let decoded: ConnectionAuthorizationList =
                    serde_json::from_value(answer_page).unwrap();
                assert_eq!(got, Ok(decoded), "{members}");
            } else {
                assert_eq!(got, Err(INVALID), "{members}");
            }
        }

        // The scopes decode to their states, a GitHub grant with its permissions.
        let (got, _) = exchange(
            answer(
                "200 OK",
                false,
                Some(&page(vec![
                    record(&serde_json::json!({})),
                    record(&serde_json::json!({"scope": {"state": "unavailable"}})),
                ])),
            ),
            |api| {
                api.connection_authorizations(
                    "acme",
                    ConnectionAuthorizationFilter::default(),
                    None,
                    None,
                )
            },
        );
        let got = got.unwrap();
        assert_eq!(got.next_cursor.as_deref(), Some("authorizations-3"));
        let github = got.items[0].scope.github.as_deref().unwrap();
        assert_eq!(
            got.items[0].scope.state,
            ConnectionAuthorizationState::Current
        );
        assert_eq!(
            github.repository_selection,
            GitHubRepositorySelection::GitHubInstallationScopeRepositorySelectionSelected
        );
        assert_eq!(github.app_slug, "useful-machinery");
        assert_eq!(
            github
                .permissions
                .iter()
                .map(|permission| (permission.name.as_str(), permission.access.as_str()))
                .collect::<Vec<_>>(),
            [("contents", "write"), ("metadata", "read")]
        );
        assert_eq!(
            got.items[1].scope.state,
            ConnectionAuthorizationState::Unavailable
        );
        assert_eq!(got.items[1].scope.github, None);
    }

    #[test]
    fn a_listed_authorization_requires_exactly_one_target() {
        let runner = record(&serde_json::json!({}));
        let mut both = runner.clone();
        both["runnerPoolId"] = "rpl_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        both["runnerPoolName"] = "builders".into();
        both["runners"] = serde_json::json!([]);
        let mut pool = both.clone();
        pool.as_object_mut().unwrap().remove("runnerId");
        pool.as_object_mut().unwrap().remove("runnerName");
        let mut neither = runner;
        neither.as_object_mut().unwrap().remove("runnerId");
        neither.as_object_mut().unwrap().remove("runnerName");
        for (record, valid) in [(both, false), (neither, false), (pool, true)] {
            let (got, _) = exchange(answer("200 OK", false, Some(&page(vec![record]))), |api| {
                api.connection_authorizations(
                    "acme",
                    ConnectionAuthorizationFilter::default(),
                    None,
                    None,
                )
            });
            if valid {
                assert!(got.is_ok(), "{got:?}");
            } else {
                assert_eq!(got, Err(INVALID));
            }
        }
    }

    #[test]
    fn an_authorization_sends_its_key_and_exactly_its_four_members_and_answers_the_record() {
        for (runs, wire) in [
            (ConnectionAuthorizationRuns::App, "app"),
            (ConnectionAuthorizationRuns::All, "all"),
        ] {
            let made = record(&serde_json::json!({"runs": wire}));
            let asked = ConnectionAuthorizationRequest { runs, ..request() };
            let (got, sent) = exchange(answer("201 Created", true, Some(&made)), |api| {
                api.authorize_connection("acme", &asked, KEY)
            });
            assert_eq!(got, Ok(serde_json::from_value(made).unwrap()), "{wire}");
            assert!(
                sent.starts_with(&format!("POST {ROUTE} HTTP/1.1\r\n")),
                "{sent}"
            );
            assert_eq!(sent_key(&sent), Some(KEY));
            assert_eq!(
                sent_body(&sent),
                serde_json::json!({
                    "runnerId": RUNNER_ID,
                    "provider": "github",
                    "integrationId": CONNECTION_ID,
                    "runs": wire
                })
            );
        }

        // The answer must echo the key and match the requested runner, provider, integration and
        // runs. A project-scoped answer is also refused.
        let (got, _) = exchange(
            answer("201 Created", false, Some(&record(&serde_json::json!({})))),
            |api| api.authorize_connection("acme", &request(), KEY),
        );
        assert_eq!(got, Err(INVALID));
        for members in [
            serde_json::json!({"projectId": "prj_01k0z6r1w8f4jy2m7q9v3x5xyz"}),
            serde_json::json!({"runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5xyz"}),
            serde_json::json!({"provider": "gitlab.com"}),
            serde_json::json!({"integrationId": "ghi_01k0z6r1w8f4jy2m7q9v3x5xyz"}),
            serde_json::json!({"runs": "all"}),
        ] {
            let (got, _) = exchange(
                answer("201 Created", true, Some(&record(&members))),
                |api| api.authorize_connection("acme", &request(), KEY),
            );
            assert_eq!(got, Err(INVALID), "{members}");
        }
    }

    #[test]
    fn an_end_sends_the_authorizations_route_under_its_key_and_answers_on_no_content() {
        let (got, sent) = exchange(answer("204 No Content", true, None), |api| {
            api.end_connection_authorization("acme", AUTHORIZATION_ID, KEY)
        });
        assert_eq!(got, Ok(()));
        assert!(
            sent.starts_with(&format!("DELETE {ROUTE}/{AUTHORIZATION_ID} HTTP/1.1\r\n")),
            "{sent}"
        );
        assert_eq!(sent_key(&sent), Some(KEY));
    }

    #[test]
    fn the_organization_read_tells_an_unserved_route_from_an_unknown_organization() {
        let organization = serde_json::json!({
            "id": ORG_ID,
            "slug": "acme",
            "displayName": "Acme Labs",
            "state": "active",
            "createdAt": "2026-11-18T09:00:00Z",
            "updatedAt": "2026-11-18T09:00:00Z"
        });
        let (got, sent) = exchange(answer("200 OK", false, Some(&organization)), |api| {
            api.organization_answers("acme")
        });
        assert_eq!(got, Ok(true));
        assert!(
            sent.starts_with("GET /api/v1/organizations/acme HTTP/1.1\r\n"),
            "{sent}"
        );

        let mut not_found = b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\
            Content-Type: application/problem+json\r\n"
            .to_vec();
        let problem = problem_fixture(404, "not-found");
        not_found
            .extend_from_slice(format!("Content-Length: {}\r\n\r\n", problem.len()).as_bytes());
        not_found.extend_from_slice(&problem);
        let (got, _) = exchange(not_found, |api| api.organization_answers("acme"));
        assert_eq!(got, Ok(false));
    }

    #[test]
    fn each_contracted_problem_maps_to_its_own_failure_at_its_status() {
        use ConnectionAuthorizationRefusal as R;
        use MemberGrantFailure as F;
        let refused = F::ConnectionAuthorizationRefused;
        for (status, slug, want) in [
            (
                404,
                "integration-authorization-runner-not-found",
                refused(R::RunnerNotFound),
            ),
            (
                404,
                "integration-authorization-runner-pool-not-found",
                refused(R::RunnerPoolNotFound),
            ),
            (
                404,
                "integration-authorization-integration-not-found",
                refused(R::ConnectionNotFound),
            ),
            (
                404,
                "integration-authorization-not-found",
                refused(R::AuthorizationNotFound),
            ),
            (
                409,
                "integration-authorization-provider-ineligible",
                refused(R::ProviderIneligible),
            ),
            (
                409,
                "integration-authorization-integration-inactive",
                refused(R::ConnectionInactive),
            ),
            (
                409,
                "integration-authorization-already-authorized",
                refused(R::AlreadyAuthorized),
            ),
            (
                409,
                "integration-authorization-integration-unverified",
                refused(R::ConnectionUnverified),
            ),
            (403, "forbidden", F::Forbidden),
            (404, "not-found", F::OrganizationNotFound),
            (409, "idempotency-conflict", F::IdempotencyConflict),
            // A problem at another status than its contract's, or another route's, is outside
            // these routes' contract.
            (409, "integration-authorization-not-found", INVALID),
            (
                404,
                "integration-authorization-integration-unverified",
                INVALID,
            ),
            (404, "integration-authorization-already-authorized", INVALID),
            (404, "credential-not-found", INVALID),
            (409, "credential-already-authorized", INVALID),
        ] {
            let status = StatusCode::from_u16(status).unwrap();
            assert_eq!(
                classify_problem(
                    status,
                    &problem_fixture(status.as_u16(), slug),
                    None,
                    problems()
                ),
                want,
                "{status} {slug}"
            );
        }
    }
}
