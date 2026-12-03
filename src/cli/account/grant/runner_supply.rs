//! API keys and host declarations that can supply a coding agent on a named runner.

use useful_api::{
    CredentialOwner, CredentialState, HostCredential, HostCredentialCloudProvider,
    HostCredentialLastUse, HostCredentialReportState, HttpTransportPolicy, IntegrationToken,
    IntegrationTokenOwner, MEMBER_GRANT_PAGE, MemberGrantApi, MemberGrantFailure,
};
use useful_human_auth::Deployment;
use useful_runner::CredentialKind;

use crate::cli::{integration_token, paging::every_page, with_human_session_api};

pub(in crate::cli) struct RunnerSupply {
    member_keys: Vec<IntegrationToken>,
    organization_keys: Vec<IntegrationToken>,
    declarations: Vec<HostCredential>,
}

#[derive(Clone, Copy)]
pub(in crate::cli) struct Key {
    pub(in crate::cli) owner: CredentialOwner,
    pub(in crate::cli) service: &'static str,
}

#[derive(Clone, Copy)]
pub(in crate::cli) enum Source {
    Key(Key),
    Declaration(HostCredentialCloudProvider),
}

pub(in crate::cli) enum Provision {
    Usable(Source),
    NeedsAttention(Source),
    Unauthorized(Key),
}

/// Reads the member's keys, the organization's keys and, when needed, its host declarations.
pub(in crate::cli) fn read(
    deployment: &Deployment,
    policy: HttpTransportPolicy,
    organization: &str,
    include_declarations: bool,
) -> anyhow::Result<Result<RunnerSupply, MemberGrantFailure>> {
    with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
        let member_keys = integration_token::every(api, IntegrationTokenOwner::Member)?;
        let organization_keys = organization_records(integration_token::every(
            api,
            IntegrationTokenOwner::Organization(organization),
        ))?;
        let declarations = if include_declarations {
            organization_records(every_page(
                MemberGrantFailure::InvalidResponse {
                    credential_rejected: false,
                },
                |cursor| {
                    api.host_credentials(organization, Some(MEMBER_GRANT_PAGE), cursor)
                        .map(|page| (page.items, page.next_cursor))
                },
            ))?
        } else {
            Vec::new()
        };
        Ok(RunnerSupply {
            member_keys,
            organization_keys,
            declarations,
        })
    })
}

fn organization_records<T>(
    records: Result<Vec<T>, MemberGrantFailure>,
) -> Result<Vec<T>, MemberGrantFailure> {
    match records {
        Err(MemberGrantFailure::Forbidden) => Ok(Vec::new()),
        result => result,
    }
}

impl RunnerSupply {
    /// The best answer for this kind. Prefer something usable, then something that can be
    /// repaired, then a key to authorize. Within each state, preserve the runner's order.
    pub(in crate::cli) fn on_runner(
        &self,
        kind: CredentialKind,
        runner: &str,
    ) -> Option<Provision> {
        let service = kind.key_service()?;
        let keys = self
            .member_keys
            .iter()
            .chain(&self.organization_keys)
            .filter(|token| token.name.as_str() == service)
            .filter_map(|token| key_provision(token, service, runner));
        let declarations = self
            .declarations
            .iter()
            .filter(|declaration| {
                kind == CredentialKind::ClaudeCode && declaration.runner_id == runner
            })
            .map(declaration_provision);
        keys.chain(declarations)
            .min_by_key(|provision| match provision {
                Provision::Usable(_) => 0,
                Provision::NeedsAttention(_) => 1,
                Provision::Unauthorized(_) => 2,
            })
    }
}

fn key_provision(
    token: &IntegrationToken,
    service: &'static str,
    runner: &str,
) -> Option<Provision> {
    let key = Key {
        owner: token.owner,
        service,
    };
    let authorized = token.authorizations.iter().any(|authorization| {
        authorization.runner_id.as_deref() == Some(runner)
            || authorization
                .runners
                .as_deref()
                .is_some_and(|runners| runners.iter().any(|member| member.runner_id == runner))
    });
    match (token.state, authorized) {
        (CredentialState::CredentialStateRevoked, _) => None,
        (_, false) => Some(Provision::Unauthorized(key)),
        (CredentialState::CredentialStateActive, true) => Some(Provision::Usable(Source::Key(key))),
        (CredentialState::CredentialStateNeedsAttention, true) => {
            Some(Provision::NeedsAttention(Source::Key(key)))
        }
    }
}

fn declaration_provision(declaration: &HostCredential) -> Provision {
    let source = Source::Declaration(declaration.cloud_provider);
    if declaration.runner_report.as_ref().is_none_or(|report| {
        report.state == HostCredentialReportState::Found
            && report.last_use != Some(HostCredentialLastUse::Refused)
    }) {
        Provision::Usable(source)
    } else {
        Provision::NeedsAttention(source)
    }
}
