//! The organization's OAuth credentials, read and managed under a human session.

use reqwest::StatusCode;
use zeroize::Zeroize as _;

use super::generated::{apis, models};
use super::grants::valid_organization_owner;
use super::member_grants::{
    MemberGrant, MemberGrantApi, MemberGrantFailure, MemberGrantList, ORGANIZATION_PROBLEMS,
    SHARED_PROBLEMS, invalid, oauth_provider,
};
use super::problem;
use super::resource::{ProblemRow, classify_problem_error, serialize_body};

pub type OrganizationProviderCredentialAudience = models::OrganizationProviderCredentialAudience;
pub type ProviderCredentialMethod = models::provider_credential::Method;

impl ProviderCredentialMethod {
    /// The connection method's wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderCredentialMethodConsent => "consent",
            Self::ProviderCredentialMethodClientCredentials => "client_credentials",
        }
    }
}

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

static CREDENTIAL_PROBLEMS: [ProblemRow<MemberGrantFailure>; 1] = [(
    StatusCode::NOT_FOUND,
    problem::GRANT_NOT_FOUND,
    MemberGrantFailure::GrantNotFound,
)];

static STORE_PROBLEMS: [ProblemRow<MemberGrantFailure>; 3] = [
    (
        StatusCode::BAD_REQUEST,
        problem::CREDENTIAL_MATERIAL_INVALID,
        MemberGrantFailure::OrganizationProviderCredentialMaterialInvalid,
    ),
    (
        StatusCode::CONFLICT,
        problem::CREDENTIAL_EXISTS,
        MemberGrantFailure::OrganizationProviderCredentialExists,
    ),
    (
        StatusCode::CONFLICT,
        problem::CLIENT_CREDENTIALS_REFUSED,
        MemberGrantFailure::OrganizationProviderClientCredentialsRefused,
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

fn valid_credential(value: &MemberGrant, organization: &str) -> bool {
    useful_support::valid_typed_id(&value.id, "pgr_")
        && oauth_provider(&value.provider)
        && value.method.is_some()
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
        && [
            &value.last_used_at,
            &value.access_expires_at,
            &value.refresh_expires_at,
        ]
        .iter()
        .all(|time| time.as_deref().is_none_or(|time| !time.is_empty()))
}

impl MemberGrantApi {
    /// Stores an organization's OAuth client credentials, replacing the current credential
    /// for the provider when requested. The secret is read from the caller's zeroizing storage.
    pub fn store_organization_provider_client_credentials(
        &self,
        organization: &str,
        provider: &str,
        audience: OrganizationProviderCredentialAudience,
        (client_id, client_secret): (&str, &[u8]),
        replace: bool,
        key: &str,
    ) -> Result<MemberGrant, MemberGrantFailure> {
        let client_secret =
            std::str::from_utf8(client_secret).map_err(|_| MemberGrantFailure::InvalidInput)?;
        let mut request = models::StoreOrganizationProviderClientCredentialsRequest::new(
            provider.to_owned(),
            audience,
            client_id.to_owned(),
            client_secret.to_owned(),
        );
        request.replace = replace.then_some(true);
        let body = serialize_body(&request);
        request.client_secret.zeroize();
        let credential: MemberGrant = self.post(
            &self.route(["organizations", organization, "provider-client-credentials"]),
            key,
            &body?,
            &[StatusCode::CREATED, StatusCode::OK],
            SHARED_PROBLEMS
                .iter()
                .chain(&ORGANIZATION_PROBLEMS)
                .chain(&STORE_PROBLEMS),
        )?;
        if credential.provider != provider || !valid_credential(&credential, organization) {
            return Err(invalid());
        }
        Ok(credential)
    }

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
}

#[cfg(test)]
#[allow(
    clippy::disallowed_macros,
    reason = "organization provider credential client unit tests use Rust test assertions"
)]
mod tests {
    use super::super::member_grants::MemberGrantKind;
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
        );
        credential.connected_by = Some("prn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned());
        credential.connected_at = Some("2026-11-13T08:00:00Z".to_owned());
        credential.subject = Some("jira-account".to_owned());
        credential.organization_id = Some(organization.to_owned());
        assert!(!valid_credential(&credential, organization));

        credential.method = Some(ProviderCredentialMethod::ProviderCredentialMethodConsent);
        assert!(valid_credential(&credential, organization));

        credential.organization_id = Some("org_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned());
        assert!(!valid_credential(&credential, organization));

        credential.organization_id = None;
        credential.identity_id = Some("idn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned());
        assert!(!valid_credential(&credential, organization));
    }
}
