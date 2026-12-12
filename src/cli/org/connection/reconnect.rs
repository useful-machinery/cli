//! `useful org credential reconnect`: renews a connection's access, keeping its ID, a
//! GitHub binding's once its setup session is verified, or stores the next version of the
//! organization's token of a token service, keeping its ID.
use std::path::PathBuf;

use anyhow::{Context as _, anyhow};
use clap::Args;
use useful_human_auth::Deployment;

use super::create::{FROM_FILE_HELP, from_file_refused};
use super::list::Provider;
use super::target::{self, Integration, Target};
use super::token::{OrgTokens, Stored, TokenLookup, member_session};
use super::{Runs, github, gitlab, linear, oauth, slack};
use crate::cli::context::OrgArgs;
use crate::cli::integration_token;
use crate::cli::{CommandFailure, CommandResult, WaitTimeoutArgs};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str = "Renew an integration, or replace the organization's OAuth credential, token credential or secret";
const AFTER_HELP: &str = "Providers:\n  A GitHub binding is renewed for its own installation once you prove at GitHub that you\n  administer it: the command prints the URL to open, opens it where this machine has a\n  browser and waits for the proof unless --no-wait is given. A disconnected binding becomes\n  active again and an active one has its repositories refreshed. When setup completes,\n  --runs sets the installation's audience. A binding GitHub revoked cannot be reconnected;\n  make a new integration instead:\n    useful org credential connect github\n  A GitLab integration is given the token --token-file names: the command stages it, waits\n  for GitLab to verify it, asks for the verified identity to be confirmed and activates it.\n  Without a terminal, confirm it with --expected-provider-user-id and --dedicated-automation.\n  A Linear or Slack integration is reauthorized: the command prints the URL to open and waits for the\n  approval unless --no-wait is given. Show a session it stopped observing:\n    useful org credential show SESSION\n  For a disconnected Slack workspace, run useful org credential connect slack.\n  Reconnecting an OAuth credential starts another consent. At a provider that accepts OAuth\n  client credentials, --client-id ID replaces the credential without consent. Supply the\n  secret with --from-file, standard input or a prompt with echo disabled. Either method\n  keeps the existing audience unless --runs is given.\n\nGitLab setup guide: https://docs.usefulmachinery.com/agent/gitlab-setup.md";

#[derive(Debug, Args)]
#[command(after_help = AFTER_HELP)]
pub(super) struct Command {
    #[arg(value_name = Integration::VALUE_NAME, value_parser = Integration::parse, help = Integration::HELP, required_unless_present = "secret")]
    connection: Option<Integration>,

    #[arg(long, value_name = "KEY", value_parser = integration_token::parse_key, conflicts_with = "connection", help = integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[arg(long, value_name = "TIME", value_parser = integration_token::parse_expiry, help = integration_token::EXPIRES_HELP)]
    expires_at: Option<String>,

    #[arg(long, value_name = "PATH", help = FROM_FILE_HELP)]
    from_file: Option<PathBuf>,

    #[arg(
        long,
        value_name = "ID",
        value_parser = oauth::parse_client_id,
        conflicts_with_all = ["secret", "no_wait", "timeout"],
        help = oauth::CLIENT_ID_HELP
    )]
    client_id: Option<String>,

    #[arg(long, value_enum, value_name = "RUNS", help = oauth::RECONNECT_RUNS_HELP)]
    runs: Option<Runs>,

    #[command(flatten)]
    version: gitlab::ExpectedVersion,

    #[command(flatten)]
    gitlab: gitlab::Credential,

    #[command(flatten)]
    linear: linear::Authorization,

    #[command(flatten)]
    wait: WaitTimeoutArgs,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: linear::Options,
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        let Self {
            connection,
            secret,
            from_file,
            client_id,
            runs,
            expires_at,
            version,
            gitlab,
            linear,
            wait,
            org,
            options,
        } = self;
        let selected = Integration::selected(connection, secret)
            .context("choose a credential or --secret KEY")?;
        if expires_at.is_some() && !matches!(selected, Integration::Secret(_)) {
            return Err(CommandFailure::with_exit_code(
                anyhow!("--expires-at applies only when storing a secret"),
                ExitCode::UsageError,
            ));
        }
        let connection: Target = match selected {
            Integration::Connection(connection) => connection,
            Integration::Secret(secret) => {
                let argument = secret.argument();
                let unsuited = [
                    runs.is_some().then_some("--runs"),
                    version.given(),
                    gitlab.given(),
                    linear.given(),
                    wait.timeout.is_some().then_some("--timeout"),
                ]
                .into_iter()
                .flatten()
                .next();
                if let Some(option) = unsuited {
                    return Err(CommandFailure::with_exit_code(
                        anyhow!(
                            "{option} does not apply to a secret\n\nThe next version of the \
                             organization's secret is read from --from-file PATH, from \
                             standard input or at a prompt:\n  useful org credential reconnect \
                             {argument}"
                        ),
                        ExitCode::UsageError,
                    ));
                }
                member_session(&options.authentication, "the organization's secrets")?;
                return target::execute_in(org, options, deployment, |options, organization| {
                    OrgTokens {
                        deployment,
                        policy: options.http.transport_policy(),
                        json: options.json,
                        organization,
                    }
                    .reconnect_secret(
                        &secret,
                        from_file.as_deref(),
                        expires_at.as_deref(),
                    )
                });
            }
            Integration::HostCredential(provider) => {
                if client_id.is_some() {
                    return Err(oauth::refuse_option("--client-id", &provider.to_string()));
                }
                if runs.is_some() {
                    return Err(oauth::refuse_option("--runs", &provider.to_string()));
                }
                return Err(CommandFailure::with_exit_code(
                    anyhow!(
                        "to replace a host credential declaration, end it with:\n  useful org credential disconnect {provider} --runner RUNNER --yes\n\nThen declare it with:\n  {}",
                        super::host_credential::declare_remedy(provider)
                    ),
                    ExitCode::UsageError,
                ));
            }
            Integration::Token(service) => {
                if let Some(option) = [
                    version.given(),
                    gitlab.given(),
                    linear.state_updates_given(),
                ]
                .into_iter()
                .flatten()
                .next()
                {
                    return Err(oauth::refuse_option(option, &service));
                }
                member_session(&options.authentication, &service)?;
                return target::execute_in(org, options, deployment, |options, organization| {
                    let options =
                        oauth::ConsentOptions::new(options, linear.no_wait(), wait.timeout);
                    let tokens = OrgTokens {
                        deployment,
                        policy: options.http.transport_policy(),
                        json: options.json,
                        organization,
                    };
                    match tokens.lookup(&service)? {
                        Ok(TokenLookup::Held(_) | TokenLookup::Missing) if client_id.is_some() => {
                            Err(oauth::refuse_option("--client-id", &service))
                        }
                        Ok(TokenLookup::Held(_)) => {
                            if let Some(option) = runs
                                .is_some()
                                .then_some("--runs")
                                .or_else(|| linear.given())
                                .or_else(|| wait.timeout.is_some().then_some("--timeout"))
                            {
                                return Err(oauth::refuse_option(option, &service));
                            }
                            tokens.reconnect(&service, from_file.as_deref())
                        }
                        Ok(TokenLookup::Missing | TokenLookup::NotServed) => oauth::reconnect(
                            deployment,
                            organization,
                            &service,
                            runs,
                            from_file.as_deref(),
                            client_id.as_deref(),
                            options,
                        ),
                        Err(failure) => Ok(crate::cli::integration_token::write_refusal(
                            deployment.fingerprint().api_url(),
                            &tokens.report(&failure, &Stored::Service(service.clone())),
                            options.json,
                        )?),
                    }
                });
            }
        };
        let given = connection.provider();
        if client_id.is_some() {
            return Err(oauth::refuse_option("--client-id", given.as_str()));
        }
        if runs.is_some() && given != Provider::Github {
            return Err(oauth::refuse_option("--runs", given.as_str()));
        }
        if from_file.is_some() {
            return Err(from_file_refused(given));
        }
        if let Some(refused) = target::refuse_options(
            given,
            &[
                (version.given(), &[Provider::Gitlab]),
                (gitlab.given(), &[Provider::Gitlab]),
                (linear.state_updates_given(), &[Provider::Linear]),
                (
                    linear.no_wait().then_some("--no-wait"),
                    &[Provider::Github, Provider::Linear, Provider::Slack],
                ),
            ],
        ) {
            return refused;
        }
        match given {
            Provider::Github => {
                let no_wait = linear.no_wait();
                target::execute(
                    connection,
                    org,
                    options,
                    deployment,
                    |options, organization, resolved| {
                        github::reconnect(
                            deployment,
                            options,
                            organization,
                            resolved,
                            runs,
                            (no_wait, wait.timeout),
                        )
                    },
                )
            }
            Provider::Gitlab => {
                let version = version.check()?;
                let staged = gitlab.check(&options)?;
                target::execute(
                    connection,
                    org,
                    options,
                    deployment,
                    |options, organization, resolved| {
                        gitlab::reconnect(
                            deployment,
                            options,
                            organization,
                            &resolved,
                            version,
                            staged,
                            wait.timeout,
                        )
                    },
                )
            }
            Provider::Slack => target::execute(
                connection,
                org,
                options,
                deployment,
                |options, organization, resolved| {
                    slack::reconnect(
                        deployment,
                        options,
                        organization,
                        resolved,
                        linear.no_wait(),
                        wait.timeout,
                    )
                },
            ),
            Provider::Linear => target::execute(
                connection,
                org,
                options,
                deployment,
                |options, organization, resolved| {
                    linear::authorize(
                        deployment.clone(),
                        options,
                        organization.to_owned(),
                        Some(resolved.id().to_owned()),
                        linear,
                        wait.timeout,
                    )
                },
            ),
        }
    }
}
