//! Manage declarations for Claude Code cloud provider credentials held on runners.
use std::io::{self, Write};

use anyhow::{Context as _, anyhow};
use clap::Args;
use useful_api::{
    CredentialState, HostCredential, HostCredentialCloudProvider, HostCredentialLastUse,
    HostCredentialReportState, HttpTransportPolicy, IntegrationCredential, MEMBER_GRANT_PAGE,
    MemberGrantApi, MemberGrantFailure,
};
use useful_human_auth::Deployment;

use super::list::Options;
use super::target;
use super::token::GROUP;
use crate::cli::account::grant::confirmation;
use crate::cli::account::grant::output::{self as grant_output, Family};
use crate::cli::account::grant::{RUNNER_HELP, replayed, runner_choice};
use crate::cli::context::OrgArgs;
use crate::cli::paging::every_page;
use crate::cli::{
    ApiFailureReport, CommandFailure, CommandResult, PrincipalAuthenticationArgs,
    PrincipalAuthenticationKind, with_human_session_api, write_json_line,
};
use crate::exit_code::{ExitCode, OutcomeClass};

pub(super) const ABOUT: &str = "Declare a Claude Code cloud provider credential on a runner";
pub(super) const PROVIDERS: &str = "bedrock, vertex or foundry";

const AUDIENCE: &[&str] = &[
    "runs of the organization on this runner, including app runs, can use the host credential \
     when the workflow declares claude_code with side org or any",
    "the credential stays on the runner host",
];

#[derive(Debug, Args)]
pub(super) struct Command {
    #[arg(value_name = "PROVIDER", value_parser = parse, help = PROVIDERS)]
    provider: HostCredentialCloudProvider,

    #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
    runner: String,

    #[arg(long, help = "Confirm this action")]
    yes: bool,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: Options,
}

pub(super) fn parse(value: &str) -> Result<HostCredentialCloudProvider, String> {
    match value {
        "bedrock" => Ok(HostCredentialCloudProvider::Bedrock),
        "vertex" => Ok(HostCredentialCloudProvider::Vertex),
        "foundry" => Ok(HostCredentialCloudProvider::Foundry),
        _ => Err(format!("host credential provider must be {PROVIDERS}")),
    }
}

pub(super) fn declare_remedy(provider: HostCredentialCloudProvider) -> String {
    format!("{GROUP} declare {provider} --runner RUNNER --yes")
}

pub(super) fn member_session(
    authentication: &PrincipalAuthenticationArgs,
) -> Result<(), CommandFailure> {
    if authentication.kind() == PrincipalAuthenticationKind::ServiceApiKey {
        return Err(CommandFailure::with_exit_code(
            anyhow!(
                "host credential declarations require a member's session\n\nRun the command without --api-key-file."
            ),
            ExitCode::UsageError,
        ));
    }
    Ok(())
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        member_session(&self.options.authentication)?;
        target::execute_in(
            self.org,
            self.options,
            deployment,
            |options, organization| {
                HostCredentials::new(deployment, &options, organization).declare(
                    self.provider,
                    &self.runner,
                    self.yes,
                )
            },
        )
    }
}

pub(super) struct HostCredentials<'a> {
    deployment: &'a Deployment,
    policy: HttpTransportPolicy,
    json: bool,
    organization: &'a str,
}

impl<'a> HostCredentials<'a> {
    pub(super) fn new(
        deployment: &'a Deployment,
        options: &Options,
        organization: &'a str,
    ) -> Self {
        Self {
            deployment,
            policy: options.http.transport_policy(),
            json: options.json,
            organization,
        }
    }

    fn api_url(&self) -> &str {
        self.deployment.fingerprint().api_url()
    }

    fn command_line(
        &self,
        action: &str,
        provider: HostCredentialCloudProvider,
        runner: &str,
    ) -> String {
        format!(
            "{GROUP} {action} {provider} --runner {runner} --org {} --yes",
            self.organization
        )
    }

    fn runner(
        &self,
        action: &str,
        provider: HostCredentialCloudProvider,
        runner: &str,
    ) -> anyhow::Result<Result<runner_choice::Acting, ExitCode>> {
        runner_choice::resolve(
            self.deployment,
            self.json,
            Family::Document,
            runner,
            None,
            || runner_choice::in_organization(self.deployment, self.policy, self.organization),
            |id| self.command_line(action, provider, id),
        )
    }

    fn declare(
        &self,
        provider: HostCredentialCloudProvider,
        runner: &str,
        yes: bool,
    ) -> anyhow::Result<ExitCode> {
        let runner = match self.runner("declare", provider, runner)? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        confirmation::state(
            format_args!(
                "Declaring the {provider} host credential on {}:",
                runner.named
            ),
            AUDIENCE,
        )?;
        if let Err(exit) = confirmation::go_on_or_refuse(
            !yes,
            self.json,
            "To declare the runner's host credential",
            &self.command_line("declare", provider, &runner.id),
        )? {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate host credential declaration request key")?;
        let declared =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                replayed(|| {
                    api.declare_host_credential(self.organization, provider, &runner.id, &key)
                })
            })?;
        match declared {
            Ok(record) => self.write("declared", std::slice::from_ref(&record)),
            Err(failure) => self.write_refusal(&failure, Some(provider), "declare"),
        }
    }

    pub(super) fn listed(&self) -> anyhow::Result<Result<Vec<HostCredential>, MemberGrantFailure>> {
        with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            every_page(
                MemberGrantFailure::InvalidResponse {
                    credential_rejected: false,
                },
                |cursor| {
                    api.host_credentials(self.organization, Some(MEMBER_GRANT_PAGE), cursor)
                        .map(|page| (page.items, page.next_cursor))
                },
            )
        })
    }

    pub(super) fn show(&self, provider: HostCredentialCloudProvider) -> anyhow::Result<ExitCode> {
        let records = match self.listed()? {
            Ok(records) => records,
            Err(failure) => return self.write_refusal(&failure, Some(provider), "show"),
        };
        let matching: Vec<_> = records
            .into_iter()
            .filter(|record| record.cloud_provider == provider)
            .collect();
        if matching.is_empty() {
            return self.write_refusal(
                &MemberGrantFailure::IntegrationTokenNotFound,
                Some(provider),
                "show",
            );
        }
        self.write("shown", &matching)
    }

    pub(super) fn end(
        &self,
        provider: HostCredentialCloudProvider,
        runner: &str,
    ) -> anyhow::Result<ExitCode> {
        let runner = match self.runner("disconnect", provider, runner)? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        let records = match self.listed()? {
            Ok(records) => records,
            Err(failure) => return self.write_refusal(&failure, Some(provider), "disconnect"),
        };
        let Some(mut record) = records
            .into_iter()
            .find(|record| record.runner_id == runner.id && record.cloud_provider == provider)
        else {
            return self.write_refusal(
                &MemberGrantFailure::IntegrationTokenNotFound,
                Some(provider),
                "disconnect",
            );
        };
        let key = useful_support::generate_idempotency_key()
            .context("generate host credential end request key")?;
        let ended =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                replayed(|| api.end_host_credential(self.organization, &record.id, &key))
            })?;
        match ended {
            Ok(()) => {
                record.state = CredentialState::CredentialStateRevoked;
                self.write("ended", std::slice::from_ref(&record))
            }
            Err(failure) => self.write_refusal(&failure, Some(provider), "disconnect"),
        }
    }

    pub(super) fn write_refusal(
        &self,
        failure: &MemberGrantFailure,
        provider: Option<HostCredentialCloudProvider>,
        action: &str,
    ) -> anyhow::Result<ExitCode> {
        let org = self.organization;
        let provider = provider.map_or("PROVIDER".to_owned(), |provider| provider.to_string());
        let report = match failure {
            MemberGrantFailure::Forbidden => {
                let (summary, remedy) = if matches!(action, "declare" | "disconnect") {
                    (
                        format!(
                            "! Only an owner of {org} can manage its host credential declarations."
                        ),
                        format!(
                            "Ask an owner of {org} to run:\n  {GROUP} {action} {provider} --runner RUNNER --org {org} --yes"
                        ),
                    )
                } else {
                    (
                        format!(
                            "! Only an active member of {org} can read its host credential declarations."
                        ),
                        "Sign in as an active member:\n  useful account login".to_owned(),
                    )
                };
                ApiFailureReport::new("forbidden", summary, remedy, OutcomeClass::Forbidden)
            }
            MemberGrantFailure::IntegrationTokenNotFound => ApiFailureReport::new(
                "credential_not_found",
                format!("error: no matching {provider} host credential declaration in {org}"),
                format!(
                    "List the organization's declarations:\n  {GROUP} list --org {org}\n\nDeclare one on a runner:\n  {GROUP} declare {provider} --runner RUNNER --org {org} --yes"
                ),
                OutcomeClass::GeneralFailure,
            ),
            MemberGrantFailure::IntegrationTokenExists => ApiFailureReport::new(
                "credential_exists",
                "error: this runner already has a Claude Code host credential declaration",
                format!(
                    "List the organization's declarations and end the current one before declaring another:\n  {GROUP} list --org {org}"
                ),
                OutcomeClass::GeneralFailure,
            ),
            MemberGrantFailure::IntegrationTokenRunnerNotFound => ApiFailureReport::new(
                "runner_not_found",
                format!("error: no active runner of {org} matches the runner given"),
                format!(
                    "List the organization's runners and use one of their IDs to declare the credential:\n  useful runner list --org {org}"
                ),
                OutcomeClass::GeneralFailure,
            ),
            _ => grant_output::report(self.api_url(), failure),
        };
        report.write(self.api_url(), self.json)
    }

    fn write(&self, outcome: &str, records: &[HostCredential]) -> anyhow::Result<ExitCode> {
        if self.json {
            write_json_line(&serde_json::json!({
                "schemaVersion": 1,
                "deployment": self.api_url(),
                "organizationRef": self.organization,
                "outcome": outcome,
                "hostCredentials": records,
            }))?;
        } else {
            let mut output = io::stdout().lock();
            writeln!(output, "✓ Host credential {outcome}.")?;
            for record in records {
                write_record(&mut output, record)?;
            }
            writeln!(output, "deployment: {}", self.api_url())?;
        }
        Ok(ExitCode::Success)
    }
}

pub(super) fn write_record(output: &mut impl Write, record: &HostCredential) -> io::Result<()> {
    writeln!(
        output,
        "{}  {}  {}",
        record.id, record.cloud_provider, record.coding_agent
    )?;
    writeln!(
        output,
        "runner: {} ({})",
        record.runner_name, record.runner_id
    )?;
    super::write_credential(
        output,
        &IntegrationCredential {
            state: record.state,
            owner: record.owner,
            custody: record.custody,
            audience: record.audience,
            reason: None,
        },
    )?;
    writeln!(output, "declared by: {}", record.declared_by)?;
    writeln!(output, "declared at: {}", record.declared_at)?;
    let Some(report) = &record.runner_report else {
        return writeln!(output, "runner report: pending");
    };
    let state = match report.state {
        HostCredentialReportState::Found => "found",
        HostCredentialReportState::NotFound => "not_found",
    };
    writeln!(output, "runner report: {state} ({})", report.reported_at)?;
    if let Some(last_use) = report.last_use {
        let last_use = match last_use {
            HostCredentialLastUse::Accepted => "accepted",
            HostCredentialLastUse::Refused => "refused",
        };
        write!(output, "last use: {last_use}")?;
        if let Some(at) = &report.last_use_at {
            write!(output, " ({at})")?;
        }
        writeln!(output)?;
    }
    Ok(())
}
