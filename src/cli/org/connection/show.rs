//! `useful org credential show`: one connection with the runners' authorizations in force for
//! it, a Linear or Slack authorization session, a GitHub setup session, or the organization's token of
//! a token service.
use clap::Args;
use useful_api::HostCredentialCloudProvider;
use useful_human_auth::Deployment;

use super::authorization::{self, InForce};
use super::list::{Options, Provider, Record};
use super::target::{self, Integration, Resolved, Target};
use super::token::{OrgTokens, member_session};
use super::{github, gitlab, host_credential, linear, slack};
use crate::cli::CommandResult;
use crate::cli::context::{self, OrgArgs};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str =
    "Show an organization integration, token credential or host credential declaration";
const AFTER_HELP: &str = "CREDENTIAL may also be the ID of a Linear or Slack authorization session or a GitHub setup session that connecting or reconnecting printed; only the owner who started that session can read it.";

#[derive(Debug, Args)]
#[command(after_help = AFTER_HELP)]
pub(super) struct Command {
    #[arg(value_name = Integration::VALUE_NAME, value_parser = parse, help = Integration::HELP)]
    connection: Shown,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: Options,
}

/// What `show` reads: a connection, a Linear or Slack authorization session or a GitHub setup session by
/// its ID, the organization's token of a token service, or declarations of a cloud provider.
#[derive(Clone, Debug)]
enum Shown {
    Connection(Target),
    Session(String),
    SlackSession(String),
    SetupSession(String),
    Token(String),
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
        Ok(Integration::HostCredential(provider)) => Ok(Shown::HostCredential(provider)),
        Err(_) => Err(
            "credential must be an exact ghi_, glc_, lcn_, scn_, las_, sas_ or ghs_ identifier, github, \
             gitlab, linear, slack, bedrock, vertex, foundry or a token service's name"
                .to_owned(),
        ),
    }
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        let Self {
            connection,
            org,
            options,
        } = self;
        if let Shown::Token(service) = &connection {
            member_session(
                &options.authentication,
                &format!(
                    "{service}, which is not github, gitlab, linear or slack and so can only name a token service"
                ),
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
                .show(&service),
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
