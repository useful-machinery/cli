//! Organization provider rows, read and managed under a human owner's session.

use reqwest::StatusCode;

use super::generated::{apis, models};
use super::member_grants::{
    MemberGrantApi, MemberGrantFailure, ORGANIZATION_PROBLEMS, SHARED_PROBLEMS,
};
use super::problem;
use super::resource::{ProblemRow, classify_problem_error};

pub type OrganizationProviderDiscovery = models::OrganizationProviderDiscovery;
pub type OrganizationProviderRow = models::OrganizationProviderRow;
pub type OrganizationProviderRowClientInput = models::OrganizationProviderRowClientInput;
pub type OrganizationProviderRowCreateRequest = models::OrganizationProviderRowCreateRequest;
pub type OrganizationProviderRowList = models::OrganizationProviderRowList;
pub type OrganizationProviderRowUpdateRequest = models::OrganizationProviderRowUpdateRequest;
pub type OrganizationProviderRowLastTest = models::OrganizationProviderRowLastTest;
pub type OrganizationProviderRowTestCustody = models::organization_provider_row_last_test::Custody;
pub type OrganizationProviderRowTestStatus = models::organization_provider_row_last_test::Status;
pub type OrganizationProviderRowTestStart = models::OrganizationProviderRowTestStart;
pub type ProviderRowUntestable = models::organization_provider_row_problem::Untestable;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderRowRefusal {
    CredentialsOff,
    Invalid {
        detail: Option<String>,
    },
    Exists,
    LimitReached,
    RevisionConflict,
    HasCredentials {
        count: Option<i32>,
    },
    Untestable {
        reason: Option<ProviderRowUntestable>,
    },
}

const fn row(
    status: StatusCode,
    kind: &'static str,
    refusal: ProviderRowRefusal,
) -> ProblemRow<MemberGrantFailure> {
    (
        status,
        kind,
        MemberGrantFailure::ProviderRowRefused(refusal),
    )
}

static ROW_PROBLEMS: [ProblemRow<MemberGrantFailure>; 7] = {
    use ProviderRowRefusal as Refusal;
    use StatusCode as Status;
    [
        row(
            Status::CONFLICT,
            problem::PROVIDER_CREDENTIALS_OFF,
            Refusal::CredentialsOff,
        ),
        row(
            Status::BAD_REQUEST,
            problem::PROVIDER_ROW_INVALID,
            Refusal::Invalid { detail: None },
        ),
        row(
            Status::CONFLICT,
            problem::PROVIDER_ROW_EXISTS,
            Refusal::Exists,
        ),
        row(
            Status::CONFLICT,
            problem::QUANTITY_LIMIT_REACHED,
            Refusal::LimitReached,
        ),
        row(
            Status::CONFLICT,
            problem::PROVIDER_ROW_REVISION_CONFLICT,
            Refusal::RevisionConflict,
        ),
        row(
            Status::CONFLICT,
            problem::PROVIDER_ROW_HAS_CREDENTIALS,
            Refusal::HasCredentials { count: None },
        ),
        row(
            Status::CONFLICT,
            problem::PROVIDER_ROW_UNTESTABLE,
            Refusal::Untestable { reason: None },
        ),
    ]
};

fn classify_error<E>(error: apis::Error<E>) -> MemberGrantFailure {
    let body = match &error {
        apis::Error::ResponseError(response)
            if matches!(
                response.status,
                StatusCode::CONFLICT | StatusCode::BAD_REQUEST
            ) =>
        {
            serde_json::from_str::<models::OrganizationProviderRowProblem>(&response.content).ok()
        }
        _ => None,
    };
    let failure = classify_problem_error(
        error,
        SHARED_PROBLEMS
            .iter()
            .chain(&ORGANIZATION_PROBLEMS)
            .chain(&ROW_PROBLEMS),
    );
    let Some(body) = body else {
        return failure;
    };
    use MemberGrantFailure::ProviderRowRefused;
    match failure {
        ProviderRowRefused(ProviderRowRefusal::Invalid { .. }) => {
            ProviderRowRefused(ProviderRowRefusal::Invalid {
                detail: body.detail,
            })
        }
        ProviderRowRefused(ProviderRowRefusal::HasCredentials { .. }) => {
            ProviderRowRefused(ProviderRowRefusal::HasCredentials {
                count: body.unrevoked_credentials,
            })
        }
        ProviderRowRefused(ProviderRowRefusal::Untestable { .. }) => {
            ProviderRowRefused(ProviderRowRefusal::Untestable {
                reason: body.untestable,
            })
        }
        _ => failure,
    }
}

impl MemberGrantApi {
    pub fn list_organization_provider_rows(
        &self,
        organization: &str,
    ) -> Result<OrganizationProviderRowList, MemberGrantFailure> {
        apis::integrations_api::list_organization_provider_rows(&self.configuration, organization)
            .map_err(classify_error)
    }

    pub fn discover_organization_provider(
        &self,
        organization: &str,
        issuer: &str,
    ) -> Result<OrganizationProviderDiscovery, MemberGrantFailure> {
        apis::integrations_api::discover_organization_provider(
            &self.configuration,
            organization,
            models::OrganizationProviderDiscoveryRequest::new(issuer.to_owned()),
        )
        .map_err(classify_error)
    }

    pub fn create_organization_provider_row(
        &self,
        organization: &str,
        request: OrganizationProviderRowCreateRequest,
        key: &str,
    ) -> Result<OrganizationProviderRow, MemberGrantFailure> {
        apis::integrations_api::create_organization_provider_row(
            &self.configuration,
            organization,
            key,
            request,
        )
        .map_err(classify_error)
    }

    pub fn update_organization_provider_row(
        &self,
        organization: &str,
        provider: &str,
        request: OrganizationProviderRowUpdateRequest,
        key: &str,
    ) -> Result<OrganizationProviderRow, MemberGrantFailure> {
        apis::integrations_api::update_organization_provider_row(
            &self.configuration,
            organization,
            provider,
            key,
            request,
        )
        .map_err(classify_error)
    }

    pub fn disable_organization_provider_row(
        &self,
        organization: &str,
        provider: &str,
        key: &str,
    ) -> Result<OrganizationProviderRow, MemberGrantFailure> {
        apis::integrations_api::disable_organization_provider_row(
            &self.configuration,
            organization,
            provider,
            key,
        )
        .map_err(classify_error)
    }

    pub fn delete_organization_provider_row(
        &self,
        organization: &str,
        provider: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        apis::integrations_api::delete_organization_provider_row(
            &self.configuration,
            organization,
            provider,
            key,
        )
        .map_err(classify_error)
    }

    pub fn test_organization_provider_row(
        &self,
        organization: &str,
        provider: &str,
        key: &str,
    ) -> Result<OrganizationProviderRowTestStart, MemberGrantFailure> {
        apis::integrations_api::test_organization_provider_row(
            &self.configuration,
            organization,
            provider,
            key,
        )
        .map_err(classify_error)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    reason = "provider row problem classification tests"
)]
mod tests {
    use super::*;

    #[test]
    fn refusal_kind_and_status_gate_optional_problem_members() {
        let refused = MemberGrantFailure::ProviderRowRefused;
        for (status, kind, added, expected) in [
            (
                StatusCode::CONFLICT,
                problem::PROVIDER_ROW_HAS_CREDENTIALS,
                serde_json::json!({ "unrevokedCredentials": 3 }),
                refused(ProviderRowRefusal::HasCredentials { count: Some(3) }),
            ),
            (
                StatusCode::CONFLICT,
                problem::PROVIDER_ROW_UNTESTABLE,
                serde_json::json!({ "untestable": "client_unavailable" }),
                refused(ProviderRowRefusal::Untestable {
                    reason: Some(ProviderRowUntestable::ClientUnavailable),
                }),
            ),
            (
                StatusCode::BAD_REQUEST,
                problem::PROVIDER_ROW_INVALID,
                serde_json::json!({ "detail": "issuer required" }),
                refused(ProviderRowRefusal::Invalid {
                    detail: Some("issuer required".to_owned()),
                }),
            ),
            (
                StatusCode::FORBIDDEN,
                problem::FORBIDDEN,
                serde_json::json!({ "unrevokedCredentials": 3 }),
                MemberGrantFailure::Forbidden,
            ),
            (
                StatusCode::NOT_FOUND,
                problem::NOT_FOUND,
                serde_json::json!({}),
                MemberGrantFailure::OrganizationNotFound,
            ),
            (
                StatusCode::BAD_REQUEST,
                problem::PROVIDER_ROW_HAS_CREDENTIALS,
                serde_json::json!({ "unrevokedCredentials": 3 }),
                MemberGrantFailure::InvalidResponse {
                    credential_rejected: false,
                },
            ),
        ] {
            let mut content = added;
            content["type"] = kind.into();
            content["title"] = "refused".into();
            content["status"] = status.as_u16().into();
            let error = apis::Error::ResponseError(apis::ResponseContent::<()> {
                status,
                content: content.to_string(),
                entity: None,
            });
            assert_eq!(classify_error(error), expected);
        }
    }
}
