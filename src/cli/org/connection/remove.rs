//! `useful org credential disconnect`: disconnects a GitHub binding, a GitLab connection or a
//! Linear connection, or deletes a Linear connection and releases its workspace.
use anyhow::Context as _;
use clap::Args;
use useful_human_auth::Deployment;

use super::list::{Options, Provider};
use super::target::{self, Integration};
use super::token::{OrgTokens, Stored, member_session};
use super::{github, gitlab, host_credential, linear, slack};
use crate::cli::account::grant::RUNNER_HELP;
use crate::cli::context::OrgArgs;
use crate::cli::integration_token;
use crate::cli::{CommandFailure, CommandResult, ConfirmationArgs};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str = "Remove an organization integration, revoke an OAuth credential, erase a token or secret, or end a host credential declaration";
const AFTER_HELP: &str = "Providers:\n  A GitHub binding or a GitLab integration is disconnected. A Linear integration is disconnected\n  and keeps its workspace held, or with --release-workspace is deleted and releases it. Disconnecting a Slack integration releases its workspace.\n  --expected-version, --idempotency-key and --delegator-principal-id belong to a GitLab\n  integration; without --expected-version the command reads the integration's current version.\n\nGitLab setup guide: https://docs.usefulmachinery.com/agent/gitlab-setup.md";

#[derive(Debug, Args)]
#[command(after_help = AFTER_HELP)]
pub(super) struct Command {
    #[arg(value_name = Integration::VALUE_NAME, value_parser = Integration::parse, help = Integration::HELP, required_unless_present = "secret")]
    connection: Option<Integration>,

    #[arg(long, value_name = "KEY", value_parser = integration_token::parse_key, conflicts_with = "connection", help = integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
    runner: Option<String>,

    #[arg(
        long,
        help = "Delete a Linear integration and release its workspace instead of disconnecting it"
    )]
    release_workspace: bool,

    #[command(flatten)]
    mutation: gitlab::Mutation,

    #[command(flatten)]
    confirmation: ConfirmationArgs,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: Options,
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        let Self {
            connection,
            secret,
            runner,
            release_workspace,
            mutation,
            confirmation: _,
            org,
            options,
        } = self;
        let connection = Integration::selected(connection, secret)
            .context("choose a credential or --secret KEY")?;
        if runner.is_some() && !matches!(connection, Integration::HostCredential(_)) {
            return Err(usage(
                "--runner applies only to host credential declarations",
            ));
        }
        let connection = match connection {
            Integration::Connection(connection) => connection,
            Integration::HostCredential(provider) => {
                if let Some(option) = release_workspace
                    .then_some("--release-workspace")
                    .or_else(|| mutation.given())
                {
                    return Err(usage(format!(
                        "{option} does not apply to a host credential declaration"
                    )));
                }
                let Some(runner) = runner else {
                    return Err(usage(format!(
                        "name the runner whose {provider} declaration to end:\n  useful org credential disconnect {provider} --runner RUNNER --yes"
                    )));
                };
                host_credential::member_session(&options.authentication)?;
                return target::execute_in(org, options, deployment, |options, organization| {
                    host_credential::HostCredentials::new(deployment, &options, organization)
                        .end(provider, &runner)
                });
            }
            Integration::Token(service) => {
                let unsuited = release_workspace
                    .then_some("--release-workspace")
                    .or_else(|| mutation.given());
                if let Some(option) = unsuited {
                    return Err(crate::cli::CommandFailure::with_exit_code(
                        anyhow::anyhow!(
                            "{option} does not apply to an OAuth or token credential\n\nRevoke the \
                             organization's {service} credential with:\n  useful org credential disconnect \
                             {service} --yes"
                        ),
                        crate::exit_code::ExitCode::UsageError,
                    ));
                }
                member_session(
                    &options.authentication,
                    &format!("the organization's {service} OAuth or token credential"),
                )?;
                return target::execute_in(org, options, deployment, |options, organization| {
                    OrgTokens {
                        deployment,
                        policy: options.http.transport_policy(),
                        json: options.json,
                        organization,
                    }
                    .disconnect(&Stored::Service(service))
                });
            }
            Integration::Secret(secret) => {
                let argument = secret.argument();
                let unsuited = release_workspace
                    .then_some("--release-workspace")
                    .or_else(|| mutation.given());
                if let Some(option) = unsuited {
                    return Err(usage(format!(
                        "{option} does not apply to a secret\n\nErase the organization's \
                         secret with:\n  useful org credential disconnect \
                         {argument} --yes"
                    )));
                }
                member_session(&options.authentication, "the organization's secrets")?;
                return target::execute_in(org, options, deployment, |options, organization| {
                    OrgTokens {
                        deployment,
                        policy: options.http.transport_policy(),
                        json: options.json,
                        organization,
                    }
                    .disconnect(&Stored::Secret(secret))
                });
            }
        };
        let given = connection.provider();
        if release_workspace && given != Provider::Linear {
            return target::refuse(
                "--release-workspace",
                &[Provider::Linear],
                given,
                "Run the command without --release-workspace.",
            );
        }
        if given != Provider::Gitlab
            && let Some(option) = mutation.given()
        {
            return target::refuse(
                option,
                &[Provider::Gitlab],
                given,
                &format!("Run the command without {option}."),
            );
        }
        match given {
            Provider::Github => target::execute(
                connection,
                org,
                options,
                deployment,
                |options, organization, resolved| {
                    github::remove(deployment, &options, organization, resolved.id())
                },
            ),
            Provider::Gitlab => {
                let mutation = mutation.check()?;
                target::execute(
                    connection,
                    org,
                    options,
                    deployment,
                    |options, organization, resolved| {
                        gitlab::remove(deployment, options, organization, &resolved, mutation)
                    },
                )
            }
            Provider::Slack => target::execute(
                connection,
                org,
                options,
                deployment,
                |options, organization, resolved| {
                    slack::disconnect(deployment, options, organization, resolved.id())
                },
            ),
            Provider::Linear => {
                let action = if release_workspace {
                    linear::Action::Delete
                } else {
                    linear::Action::Disconnect
                };
                target::execute(
                    connection,
                    org,
                    options,
                    deployment,
                    |options, organization, resolved| {
                        linear::remove(
                            deployment.clone(),
                            options,
                            organization.to_owned(),
                            resolved.id().to_owned(),
                            action,
                        )
                    },
                )
            }
        }
    }
}

fn usage(message: impl Into<String>) -> CommandFailure {
    CommandFailure::with_exit_code(anyhow::anyhow!(message.into()), ExitCode::UsageError)
}
