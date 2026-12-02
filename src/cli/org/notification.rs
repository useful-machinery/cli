use std::io::{self, Write};

use anyhow::Context;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;
use useful_api::SlackFailure;
use useful_human_auth::Deployment;

use super::connection::slack::with_api;
use super::{LeafOptions, output};
use crate::cli::{CommandResult, context::OrgArgs, execute_deployment_command, write_pretty_json};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str = "Manage your organization notification settings";

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(subcommand)]
    command: Option<NotificationCommand>,
}

#[derive(Debug, Subcommand)]
enum NotificationCommand {
    #[command(about = "Show your Slack notification setting")]
    Show(ShowCommand),
    #[command(about = "Update your Slack notification setting")]
    Update(UpdateCommand),
}

#[derive(Debug, Args)]
struct ShowCommand {
    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: LeafOptions,
}

#[derive(Debug, Args)]
struct UpdateCommand {
    #[command(flatten)]
    org: OrgArgs,

    #[arg(
        long,
        value_enum,
        value_name = "STATE",
        help = "Slack notification setting"
    )]
    slack: SlackState,

    #[command(flatten)]
    options: LeafOptions,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SlackState {
    On,
    Off,
}

impl Command {
    pub(super) fn execute(self) -> CommandResult {
        execute_deployment_command(
            self.command,
            &[super::NAME, "notification"],
            "configure Useful Machinery notification access",
            |command, deployment| match command {
                NotificationCommand::Show(command) => command.execute(deployment),
                NotificationCommand::Update(command) => command.execute(deployment),
            },
        )
    }
}

impl ShowCommand {
    fn execute(self, deployment: &Deployment) -> CommandResult {
        self.options
            .execute_in(self.org, deployment, |options, organization| {
                let result = with_api(deployment, &options, |api| {
                    api.notification_setting(organization)
                })?;
                write_result(deployment, organization, &options, "found", result)
            })
    }
}

impl UpdateCommand {
    fn execute(self, deployment: &Deployment) -> CommandResult {
        self.options
            .execute_in(self.org, deployment, |options, organization| {
                let key = useful_support::generate_idempotency_key()
                    .context("generate Slack notification setting request identity")?;
                let enabled = matches!(self.slack, SlackState::On);
                let result = with_api(deployment, &options, |api| {
                    api.set_notification_setting(organization, &key, enabled)
                })?;
                write_result(deployment, organization, &options, "updated", result)
            })
    }
}

fn write_result(
    deployment: &Deployment,
    organization: &str,
    options: &LeafOptions,
    outcome: &'static str,
    result: Result<bool, SlackFailure>,
) -> anyhow::Result<ExitCode> {
    let deployment = deployment.fingerprint().api_url();
    let enabled = match result {
        Ok(enabled) => enabled,
        Err(failure) => {
            return output::write_slack_notification_failure(
                deployment,
                &failure,
                options.authentication.kind(),
                options.json,
            );
        }
    };
    let slack = if enabled { "on" } else { "off" };
    if options.json {
        write_pretty_json(&json!({
            "schemaVersion": 1,
            "deployment": deployment,
            "organizationRef": organization,
            "outcome": outcome,
            "slack": slack,
        }))?;
    } else {
        writeln!(io::stdout().lock(), "Slack notifications: {slack}")?;
    }
    Ok(ExitCode::Success)
}
