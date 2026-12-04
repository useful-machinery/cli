//! An owner's commands for the OAuth providers of the organization in effect.

mod output;
mod test;
mod writes;

use anyhow::anyhow;
use clap::{Args, Subcommand};
use useful_api::{
    HttpTransportPolicy, MemberGrantApi, MemberGrantFailure, OrganizationProviderRow,
    ProviderRowRefusal,
};
use useful_human_auth::Deployment;

use crate::cli::account::grant::output as grant_output;
use crate::cli::context::OrgArgs;
use crate::cli::{
    ApiFailureReport, CommandFailure, CommandResult, CommonArgs, JsonOutputKind, OrganizationJson,
    PrincipalAuthenticationArgs, PrincipalAuthenticationKind, with_human_session_api,
};
use crate::exit_code::{ExitCode, OutcomeClass};

use test::TestCommand;
use writes::{AddCommand, RemoveCommand, UpdateCommand};

pub(super) const ABOUT: &str = "Manage an organization's OAuth providers";
const GROUP: &str = "useful org provider";

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(subcommand)]
    command: Option<ProviderCommand>,
}

#[derive(Debug, Subcommand)]
enum ProviderCommand {
    #[command(about = "Discover and add an OAuth provider as disabled")]
    Add(AddCommand),
    #[command(about = "Disable an OAuth provider")]
    Disable(ProviderTarget),
    #[command(about = "Discover an OAuth issuer's provider row or proposal")]
    Discover(DiscoverCommand),
    #[command(about = "List the organization's OAuth providers")]
    List(ProviderOptions),
    #[command(about = "Remove an OAuth provider with no unrevoked credentials")]
    Remove(RemoveCommand),
    #[command(about = "Show an OAuth provider and its latest test")]
    Show(ProviderTarget),
    #[command(about = "Test an OAuth provider by completing consent")]
    Test(TestCommand),
    #[command(about = "Replace an OAuth provider row")]
    Update(UpdateCommand),
}

#[derive(Debug, Args)]
struct ProviderOptions<F: JsonOutputKind = OrganizationJson> {
    #[command(flatten)]
    org: OrgArgs,
    #[command(flatten)]
    options: CommonArgs<F, PrincipalAuthenticationArgs>,
}

#[derive(Debug, Args)]
struct DiscoverCommand {
    #[arg(value_name = "ISSUER", help = "OAuth issuer URL")]
    issuer: String,
    #[command(flatten)]
    options: ProviderOptions,
}

#[derive(Debug, Args)]
struct ProviderTarget<F: JsonOutputKind = OrganizationJson> {
    #[arg(value_name = "PROVIDER", help = "Provider ID")]
    provider: String,
    #[command(flatten)]
    options: ProviderOptions<F>,
}

impl Command {
    pub(super) fn execute(self) -> CommandResult {
        crate::cli::execute_deployment_command(
            self.command,
            &[super::NAME, "provider"],
            "configure Useful Machinery organization provider access",
            |command, deployment| match command {
                ProviderCommand::Add(command) => command.execute(deployment),
                ProviderCommand::Disable(ProviderTarget { provider, options }) => {
                    options.execute(deployment, |providers| providers.disable(&provider))
                }
                ProviderCommand::Discover(DiscoverCommand { issuer, options }) => {
                    options.execute(deployment, |providers| providers.discover(&issuer))
                }
                ProviderCommand::List(options) => {
                    options.execute(deployment, |providers| providers.list())
                }
                ProviderCommand::Remove(command) => command.execute(deployment),
                ProviderCommand::Show(ProviderTarget { provider, options }) => {
                    options.execute(deployment, |providers| providers.show(&provider))
                }
                ProviderCommand::Test(command) => command.execute(deployment),
                ProviderCommand::Update(command) => command.execute(deployment),
            },
        )
    }
}

impl ProviderOptions {
    fn execute(
        self,
        deployment: &Deployment,
        run: impl FnOnce(OrgProviders<'_>) -> anyhow::Result<ExitCode>,
    ) -> CommandResult {
        self.require_human_session()?;
        self.options
            .execute_in(self.org, deployment, |options, organization| {
                run(OrgProviders {
                    deployment,
                    organization,
                    policy: options.http.transport_policy(),
                    json: options.json,
                })
            })
    }
}

impl<F: JsonOutputKind> ProviderOptions<F> {
    fn require_human_session(&self) -> Result<(), CommandFailure> {
        if self.options.authentication.kind() == PrincipalAuthenticationKind::ServiceApiKey {
            return Err(CommandFailure::with_exit_code(
                anyhow!(
                    "--api-key-file does not apply to {GROUP}\n\n\
                     Sign in as an organization owner with useful account login."
                ),
                ExitCode::UsageError,
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct OrgProviders<'a> {
    deployment: &'a Deployment,
    organization: &'a str,
    policy: HttpTransportPolicy,
    json: bool,
}

impl OrgProviders<'_> {
    fn api_url(&self) -> &str {
        self.deployment.fingerprint().api_url()
    }

    fn call<T>(
        &self,
        operation: impl FnMut(&MemberGrantApi) -> Result<T, MemberGrantFailure>,
    ) -> anyhow::Result<Result<T, MemberGrantFailure>> {
        with_human_session_api(self.deployment, self.policy, operation)
    }

    fn list(&self) -> anyhow::Result<ExitCode> {
        match self.call(|api| api.list_organization_provider_rows(self.organization))? {
            Ok(list) => output::list(&list, self.json),
            Err(failure) => self.write_failure(&failure),
        }
    }

    fn find_row(
        &self,
        provider: &str,
    ) -> anyhow::Result<Result<Option<OrganizationProviderRow>, MemberGrantFailure>> {
        Ok(self
            .call(|api| api.list_organization_provider_rows(self.organization))?
            .map(|list| list.items.into_iter().find(|row| row.provider == provider)))
    }

    fn show(&self, provider: &str) -> anyhow::Result<ExitCode> {
        match self.find_row(provider)? {
            Ok(Some(row)) => output::show(&row, self.json),
            Ok(None) => self.not_found(provider),
            Err(failure) => self.write_failure(&failure),
        }
    }

    fn discover(&self, issuer: &str) -> anyhow::Result<ExitCode> {
        match self.call(|api| api.discover_organization_provider(self.organization, issuer))? {
            Ok(discovery) => output::discovery(&discovery, self.json),
            Err(failure) => self.write_failure(&failure),
        }
    }

    fn not_found(&self, provider: &str) -> anyhow::Result<ExitCode> {
        let org = self.organization;
        ApiFailureReport::new(
            "not_found",
            format!("error: organization {org} has no provider {provider}"),
            format!("List the organization's providers:\n  {GROUP} list --org {org}"),
            OutcomeClass::GeneralFailure,
        )
        .write(self.api_url(), self.json)
    }

    fn write_failure(&self, failure: &MemberGrantFailure) -> anyhow::Result<ExitCode> {
        failure_report(self.api_url(), self.organization, failure).write(self.api_url(), self.json)
    }
}

fn failure_report(deployment: &str, org: &str, failure: &MemberGrantFailure) -> ApiFailureReport {
    match failure {
        MemberGrantFailure::Forbidden => ApiFailureReport::new(
            "forbidden",
            format!("! Only an owner of the organization {org} can manage its providers."),
            format!("Sign in as an owner of {org}:\n  useful account login"),
            OutcomeClass::Forbidden,
        ),
        MemberGrantFailure::OrganizationNotFound => ApiFailureReport::new(
            "not_found",
            format!("error: the organization or provider was not found in {org}"),
            format!("List the organization's providers:\n  {GROUP} list --org {org}"),
            OutcomeClass::GeneralFailure,
        ),
        MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::CredentialsOff) => {
            ApiFailureReport::new(
                "provider_credentials_off",
                "error: OAuth credentials are off in this deployment",
                "Contact the deployment operator.",
                OutcomeClass::GeneralFailure,
            )
        }
        MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::Invalid { detail }) => {
            ApiFailureReport::new(
                "provider_row_invalid",
                match detail {
                    Some(detail) => format!("error: invalid provider row: {detail}"),
                    None => "error: invalid provider row".to_owned(),
                },
                "Check the issuer and provider row.",
                OutcomeClass::GeneralFailure,
            )
        }
        MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::Exists) => {
            ApiFailureReport::new(
                "provider_row_exists",
                format!("error: the provider row conflicts with an existing provider in {org}"),
                format!("List the organization's providers:\n  {GROUP} list --org {org}"),
                OutcomeClass::GeneralFailure,
            )
        }
        MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::LimitReached) => {
            ApiFailureReport::new(
                "quantity_limit_reached",
                format!("error: organization {org} has reached its provider row limit"),
                format!("List the organization's providers:\n  {GROUP} list --org {org}"),
                OutcomeClass::GeneralFailure,
            )
        }
        failure => grant_output::report(deployment, failure),
    }
}
