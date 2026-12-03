//! `useful org credential show`: one connection with the runners' authorizations in force for
//! it, a Linear or Slack authorization session, a GitHub setup session, or the organization's OAuth
//! or token credential.
use anyhow::Context as _;
use clap::Args;
use useful_api::HostCredentialCloudProvider;
use useful_human_auth::Deployment;

use super::authorization::{self, InForce};
use super::list::{Options, Provider, Record};
use super::target::{self, Integration, Resolved, Target};
use super::token::{OrgTokens, Stored, member_session};
use super::{github, gitlab, host_credential, linear, slack};
use crate::cli::CommandResult;
use crate::cli::context::{self, OrgArgs};
use crate::cli::integration_token::{self, SecretTarget};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str = "Show an organization integration, OAuth or token credential, secret or host credential declaration";
const AFTER_HELP: &str = "CREDENTIAL may also be the ID of a Linear or Slack authorization session or a GitHub setup session that connecting or reconnecting printed; only the owner who started that session can read it.";

#[derive(Debug, Args)]
#[command(after_help = AFTER_HELP)]
pub(super) struct Command {
    #[arg(value_name = Integration::VALUE_NAME, value_parser = parse, help = Integration::HELP, required_unless_present = "secret")]
    connection: Option<Shown>,

    #[arg(long, value_name = "KEY", value_parser = integration_token::parse_key, conflicts_with = "connection", help = integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: Options,
}

/// What `show` reads: a connection, a Linear or Slack authorization session or a GitHub setup session by
/// its ID, the organization's OAuth or token credential, or declarations of a cloud provider.
#[derive(Clone, Debug)]
enum Shown {
    Connection(Target),
    Session(String),
    SlackSession(String),
    SetupSession(String),
    Token(String),
    Secret(SecretTarget),
    HostCredential(HostCredentialCloudProvider),
}

fn parse(value: &str) -> Result<Shown, String> {
    if useful_support::valid_typed_id(value, "las_") {
        return Ok(Shown::Session(value.to_owned()));
    }
    if useful_support::valid_typed_id(value, "sas_") {
        return Ok(Shown::SlackSession(value.to_owned()));
    }
    if useful_support::valid_typed_id(value, "ghs_") {
        return Ok(Shown::SetupSession(value.to_owned()));
    }
    match Integration::parse(value) {
        Ok(Integration::Connection(target)) => Ok(Shown::Connection(target)),
        Ok(Integration::Token(service)) => Ok(Shown::Token(service)),
        Ok(Integration::Secret(secret)) => Ok(Shown::Secret(secret)),
        Ok(Integration::HostCredential(provider)) => Ok(Shown::HostCredential(provider)),
        Err(_) => Err(
            "credential must be an exact ghi_, glc_, lcn_, scn_, las_, sas_, ghs_ or itk_ identifier, github, \
             gitlab, linear, slack, bedrock, vertex, foundry or the name of an OAuth provider or token service"
                .to_owned(),
        ),
    }
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        let Self {
            connection,
            secret,
            org,
            options,
        } = self;
        let connection = secret
            .map(|key| Shown::Secret(SecretTarget::Key(key)))
            .or(connection)
            .context("choose a credential or --secret KEY")?;
        if matches!(connection, Shown::Secret(_)) {
            member_session(&options.authentication, "the organization's secrets")?;
        }
        if let Shown::Token(service) = &connection {
            member_session(
                &options.authentication,
                &format!("the organization's {service} OAuth or token credential"),
            )?;
        }
        if matches!(connection, Shown::HostCredential(_)) {
            host_credential::member_session(&options.authentication)?;
        }
        context::execute_in(
            org,
            options,
            deployment,
            super::super::output::write_context_failure,
            |options, organization| match connection {
                Shown::Session(session) => {
                    linear::show_session(deployment, &options, organization, &session)
                }
                Shown::SlackSession(session) => super::consent::show_session::<
                    useful_api::SlackApi,
                    _,
                >(
                    deployment, &options, organization, &session
                ),
                Shown::SetupSession(session) => {
                    github::show_setup_session(deployment, &options, organization, &session)
                }
                Shown::Token(service) => OrgTokens {
                    deployment,
                    policy: options.http.transport_policy(),
                    json: options.json,
                    organization,
                }
                .show(&Stored::Service(service)),
                Shown::Secret(secret) => OrgTokens {
                    deployment,
                    policy: options.http.transport_policy(),
                    json: options.json,
                    organization,
                }
                .show(&Stored::Secret(secret)),
                Shown::HostCredential(provider) => {
                    host_credential::HostCredentials::new(deployment, &options, organization)
                        .show(provider)
                }
                Shown::Connection(target) => {
                    let resolved =
                        match target::resolve(target, deployment, &options, organization)? {
                            Ok(resolved) => resolved,
                            Err(exit) => return Ok(exit),
                        };
                    let authorizations = if resolved.provider() == Provider::Slack {
                        None
                    } else {
                        match authorization::of_connection(
                            deployment,
                            &options,
                            organization,
                            resolved.id(),
                        )? {
                            Ok(authorizations) => authorizations,
                            Err(exit) => return Ok(exit),
                        }
                    };
                    show(
                        deployment,
                        &options,
                        organization,
                        resolved,
                        authorizations.as_ref(),
                    )
                }
            },
        )
    }
}

fn show(
    deployment: &Deployment,
    options: &Options,
    organization: &str,
    resolved: Resolved,
    authorizations: Option<&InForce>,
) -> anyhow::Result<ExitCode> {
    if let Resolved::Listed(Record::Github(installation)) = resolved {
        return github::show_installation(
            deployment,
            options,
            organization,
            installation,
            authorizations,
        );
    }
    let id = resolved.id();
    match resolved.provider() {
        Provider::Github => {
            github::show_binding(deployment, options, organization, id, authorizations)
        }
        Provider::Gitlab => gitlab::show(deployment, options, organization, id, authorizations),
        Provider::Slack => slack::show(deployment, options, organization, resolved),
        Provider::Linear => linear::show(deployment, options, organization, id, authorizations),
    }
}
