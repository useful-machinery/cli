//! The organization's OAuth credentials, read and managed under a human session.

use reqwest::StatusCode;

use super::generated::{apis, models};
use super::grants::valid_organization_owner;
use super::member_grants::{
    MemberGrant, MemberGrantApi, MemberGrantAuthorization, MemberGrantFailure, MemberGrantKind,
    MemberGrantList, ORGANIZATION_PROBLEMS, SHARED_PROBLEMS, invalid, oauth_provider,
};
use super::problem;
use super::resource::{ProblemRow, classify_problem_error};

pub type OrganizationProviderCredentialAudience = models::OrganizationProviderCredentialAudience;

impl From<OrganizationProviderCredentialAudience> for models::CredentialAudience {
    fn from(audience: OrganizationProviderCredentialAudience) -> Self {
        use OrganizationProviderCredentialAudience as Audience;
        match audience {
            Audience::OrganizationProviderCredentialAudienceAppRuns => {
                Self::CredentialAudienceAppRuns
            }
            Audience::OrganizationProviderCredentialAudienceAllRuns => {
                Self::CredentialAudienceAllRuns
            }
        }
    }
}

static CREDENTIAL_PROBLEMS: [ProblemRow<MemberGrantFailure>; 4] = [
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_NOT_FOUND,
        MemberGrantFailure::GrantNotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_RUNNER_NOT_FOUND,
        MemberGrantFailure::RunnerNotFound,
    ),
    (
        StatusCode::CONFLICT,
        problem::GRANT_ALREADY_AUTHORIZED,
        MemberGrantFailure::AlreadyAuthorized,
    ),
    (
        StatusCode::NOT_FOUND,
        problem::GRANT_AUTHORIZATION_NOT_FOUND,
        MemberGrantFailure::AuthorizationNotFound,
    ),
];

fn classify_error<E>(error: apis::Error<E>) -> MemberGrantFailure {
    classify_problem_error(
        error,
        SHARED_PROBLEMS
            .iter()
            .chain(&ORGANIZATION_PROBLEMS)
            .chain(&CREDENTIAL_PROBLEMS),
    )
}

fn names_organization(reference: &str, id: &str) -> bool {
    useful_support::valid_typed_id(id, "org_")
        && (!useful_support::valid_typed_id(reference, "org_") || reference == id)
}

fn valid_authorization(value: &MemberGrantAuthorization, organization: &str) -> bool {
    useful_support::valid_typed_id(&value.id, "pga_")
        && names_organization(organization, &value.organization_id)
        && value
            .runner_id
            .as_deref()
            .is_some_and(|id| useful_support::valid_typed_id(id, "rnr_"))
        && value.runner_pool_id.is_none()
        && value.runners.is_none()
        && value.report.is_none()
        && value.delivery.is_none()
        && !value.created_at.is_empty()
}

fn valid_credential(value: &MemberGrant, organization: &str) -> bool {
    value.kind == MemberGrantKind::ProviderCredentialKindOAuth
        && useful_support::valid_typed_id(&value.id, "pgr_")
        && oauth_provider(&value.provider)
        && value
            .organization_id
            .as_deref()
            .is_none_or(|id| names_organization(organization, id))
        && !value.created_at.is_empty()
        && value.generation >= 1
        && valid_organization_owner(
            value.owner,
            value.audience,
            value.identity_id.as_deref(),
            value.connected_by.as_deref(),
            value.connected_at.as_deref(),
            value.subject.as_deref(),
        )
        && value
            .authorizations
            .iter()
            .all(|value| valid_authorization(value, organization))
        && [
            &value.last_used_at,
            &value.access_expires_at,
            &value.refresh_expires_at,
        ]
        .iter()
        .all(|time| time.as_deref().is_none_or(|time| !time.is_empty()))
}

impl MemberGrantApi {
    pub fn list_organization_provider_credentials(
        &self,
        organization: &str,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<MemberGrantList, MemberGrantFailure> {
        let page = apis::organizations_api::list_organization_provider_credentials(
            &self.configuration,
            organization,
            limit,
            cursor,
        )
        .map_err(classify_error)?;
        if page
            .items
            .iter()
            .any(|value| !valid_credential(value, organization))
        {
            return Err(invalid());
        }
        Ok(page)
    }

    pub fn get_organization_provider_credential(
        &self,
        organization: &str,
        credential_id: &str,
    ) -> Result<MemberGrant, MemberGrantFailure> {
        let credential = apis::organizations_api::get_organization_provider_credential(
            &self.configuration,
            organization,
            credential_id,
        )
        .map_err(classify_error)?;
        if credential.id != credential_id || !valid_credential(&credential, organization) {
            return Err(invalid());
        }
        Ok(credential)
    }

    pub fn revoke_organization_provider_credential(
        &self,
        organization: &str,
        credential_id: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        apis::organizations_api::revoke_organization_provider_credential(
            &self.configuration,
            organization,
            credential_id,
            key,
        )
        .map_err(classify_error)
    }

    pub fn authorize_organization_provider_credential_runner(
        &self,
        organization: &str,
        credential_id: &str,
        runner_id: &str,
        key: &str,
    ) -> Result<MemberGrantAuthorization, MemberGrantFailure> {
        let authorization =
            apis::organizations_api::authorize_organization_provider_credential_runner(
                &self.configuration,
                organization,
                credential_id,
                key,
                models::AuthorizeOrganizationProviderCredentialRunnerRequest::new(
                    runner_id.to_owned(),
                ),
            )
            .map_err(classify_error)?;
        if authorization.runner_id.as_deref() != Some(runner_id)
            || !valid_authorization(&authorization, organization)
        {
            return Err(invalid());
        }
        Ok(authorization)
    }

    pub fn revoke_organization_provider_credential_authorization(
        &self,
        organization: &str,
        credential_id: &str,
        authorization_id: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        apis::organizations_api::revoke_organization_provider_credential_authorization(
            &self.configuration,
            organization,
            credential_id,
            authorization_id,
            key,
        )
        .map_err(classify_error)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    reason = "organization provider credential client unit tests use Rust test assertions"
)]
mod tests {
    use super::*;

    #[test]
    fn refuses_an_organization_credential_from_another_provider_scope_or_with_a_member_identity() {
        let organization = "org_01k0z6r1w8f4jy2m7q9v3x5abc";
        let mut credential = MemberGrant::new(
            "pgr_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            MemberGrantKind::ProviderCredentialKindOAuth,
            "jira".to_owned(),
            models::CredentialState::CredentialStateActive,
            models::CredentialOwner::CredentialOwnerOrganization,
            models::CredentialCustody::CredentialCustodyStored,
            models::CredentialAudience::CredentialAudienceAllRuns,
            2,
            "2026-11-13T08:00:00Z".to_owned(),
            Vec::new(),
        );
        credential.connected_by = Some("prn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned());
        credential.connected_at = Some("2026-11-13T08:00:00Z".to_owned());
        credential.subject = Some("jira-account".to_owned());
        credential.organization_id = Some(organization.to_owned());
        assert!(valid_credential(&credential, organization));

        credential.organization_id = Some("org_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned());
        assert!(!valid_credential(&credential, organization));

        credential.organization_id = None;
        credential.identity_id = Some("idn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned());
        assert!(!valid_credential(&credential, organization));
    }
}
