//! An organization's declarations that runner hosts provide Claude Code credentials.
use reqwest::StatusCode;
use useful_support::valid_typed_id;

use super::generated::{apis, models};
use super::member_grants::{
    MemberGrantApi, MemberGrantFailure, ORGANIZATION_PROBLEMS, SHARED_PROBLEMS, invalid,
};
use super::resource::{ProblemRow, classify_problem_error, confirmed_delete, serialize_body};

pub use models::host_credential_runner_report::{
    LastUse as HostCredentialLastUse, State as HostCredentialReportState,
};
pub use models::{HostCredential, HostCredentialCloudProvider, HostCredentialList};

const DECLARATION_PROBLEMS: [ProblemRow<MemberGrantFailure>; 3] = [
    (
        StatusCode::CONFLICT,
        "https://api.usefulmachinery.com/problems/credential-exists",
        MemberGrantFailure::IntegrationTokenExists,
    ),
    (
        StatusCode::NOT_FOUND,
        "https://api.usefulmachinery.com/problems/credential-runner-not-found",
        MemberGrantFailure::IntegrationTokenRunnerNotFound,
    ),
    (
        StatusCode::NOT_FOUND,
        "https://api.usefulmachinery.com/problems/credential-not-found",
        MemberGrantFailure::IntegrationTokenNotFound,
    ),
];

fn problems() -> impl Iterator<Item = &'static ProblemRow<MemberGrantFailure>> {
    SHARED_PROBLEMS
        .iter()
        .chain(&ORGANIZATION_PROBLEMS)
        .chain(&DECLARATION_PROBLEMS)
}

impl MemberGrantApi {
    /// One page of the organization's active host credential declarations.
    pub fn host_credentials(
        &self,
        organization: &str,
        limit: Option<i32>,
        cursor: Option<&str>,
    ) -> Result<HostCredentialList, MemberGrantFailure> {
        let page = apis::organizations_api::list_organization_host_credentials(
            &self.configuration,
            organization,
            limit,
            cursor,
        )
        .map_err(|error| classify_problem_error(error, problems()))?;
        if !page.items.iter().all(|record| valid(record, organization)) {
            return Err(invalid());
        }
        Ok(page)
    }

    /// Declares a Claude Code host credential on one of the organization's runners.
    pub fn declare_host_credential(
        &self,
        organization: &str,
        cloud_provider: HostCredentialCloudProvider,
        runner: &str,
        key: &str,
    ) -> Result<HostCredential, MemberGrantFailure> {
        let body = serialize_body(&models::DeclareHostCredentialRequest::new(
            models::HostCredentialCodingAgent::ClaudeCode,
            cloud_provider,
            runner.to_owned(),
        ))?;
        let record: HostCredential = self.post(
            &self.route(["organizations", organization, "host-credentials"]),
            key,
            &body,
            &[StatusCode::CREATED],
            problems(),
        )?;
        if record.runner_id != runner
            || record.cloud_provider != cloud_provider
            || !valid(&record, organization)
        {
            return Err(invalid());
        }
        Ok(record)
    }

    /// Ends a host credential declaration.
    pub fn end_host_credential(
        &self,
        organization: &str,
        credential: &str,
        key: &str,
    ) -> Result<(), MemberGrantFailure> {
        confirmed_delete(
            &self.configuration,
            &self.route([
                "organizations",
                organization,
                "host-credentials",
                credential,
            ]),
            key,
            problems(),
        )
    }
}

fn valid(record: &HostCredential, organization: &str) -> bool {
    valid_typed_id(&record.id, "hcd_")
        && valid_typed_id(&record.runner_id, "rnr_")
        && valid_typed_id(&record.organization_id, "org_")
        && (!valid_typed_id(organization, "org_") || record.organization_id == organization)
        && valid_typed_id(&record.declared_by, "prn_")
        && !record.runner_name.is_empty()
        && !record.declared_at.is_empty()
        && !record.created_at.is_empty()
        && record.state == models::CredentialState::CredentialStateActive
        && record.owner == models::CredentialOwner::CredentialOwnerOrganization
        && record.custody == models::CredentialCustody::CredentialCustodyFacilitated
        && record.audience == models::CredentialAudience::CredentialAudienceAllRuns
}
