use std::io::{self, Write};

use anyhow::Context;
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;
use useful_api::{NotificationSettings, ResourceFailure, SlackFailure};
use useful_human_auth::Deployment;

use crate::cli::org::{connection::slack::with_api, output::write_slack_notification_failure};
use crate::cli::paging::every_page;
use crate::cli::{CloudListResult, CommandResult, OrganizationArg, write_pretty_json};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str = "Manage your notification settings";
const NAME: &str = "notification";

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(subcommand)]
    command: Option<NotificationCommand>,
}

#[derive(Debug, Subcommand)]
enum NotificationCommand {
    #[command(about = "List your Slack notification settings")]
    List(ListCommand),
    #[command(about = "Update your Slack notification setting")]
    Update(UpdateCommand),
}

#[derive(Debug, Args)]
struct ListCommand {
    #[command(flatten)]
    options: super::PrincipalLeafOptions,
}

#[derive(Debug, Args)]
struct UpdateCommand {
    #[arg(value_name = "ORG", help = OrganizationArg::HELP)]
    organization_ref: OrganizationArg,

    #[arg(
        long,
        value_enum,
        value_name = "STATE",
        help = "Slack notification setting"
    )]
    slack: SlackState,

    #[command(flatten)]
    options: super::PrincipalLeafOptions,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SlackState {
    On,
    Off,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NotificationItem {
    organization_id: String,
    organization_slug: String,
    organization_display_name: String,
    slack: &'static str,
}

impl From<NotificationSettings> for NotificationItem {
    fn from(setting: NotificationSettings) -> Self {
        Self {
            organization_id: setting.organization_id,
            organization_slug: setting.organization_slug,
            organization_display_name: setting.organization_display_name,
            slack: slack_state(setting.slack.enabled),
        }
    }
}

impl Command {
    pub(super) fn execute(self) -> CommandResult {
        super::super::execute_deployment_command(
            self.command,
            &[super::NAME, NAME],
            "configure Useful Machinery notification access",
            |command, deployment| match command {
                NotificationCommand::List(command) => Ok(command.execute(deployment)?),
                NotificationCommand::Update(command) => Ok(command.execute(deployment)?),
            },
        )
    }
}

impl ListCommand {
    fn execute(self, deployment: &Deployment) -> anyhow::Result<ExitCode> {
        let settings = with_api(deployment, &self.options, |api| {
            let repeated_cursor = SlackFailure::from(ResourceFailure::InvalidResponse {
                credential_rejected: false,
            });
            every_page(repeated_cursor, |cursor| {
                api.notification_settings(Some(200), cursor)
                    .map(|page| (page.items, page.next_cursor))
            })
        })?;
        let deployment = deployment.fingerprint().api_url();
        let settings = match settings {
            Ok(settings) => settings,
            Err(failure) => {
                return write_slack_notification_failure(
                    deployment,
                    &failure,
                    self.options.authentication.kind(),
                    self.options.json,
                );
            }
        };
        let items = settings
            .into_iter()
            .map(NotificationItem::from)
            .collect::<Vec<_>>();
        if self.options.json {
            write_pretty_json(&CloudListResult::listed(1, deployment, &items, None))?;
        } else {
            write_list(&mut io::stdout().lock(), &items)?;
        }
        Ok(ExitCode::Success)
    }
}

impl UpdateCommand {
    fn execute(self, deployment: &Deployment) -> anyhow::Result<ExitCode> {
        let organization = self.organization_ref.into_string();
        let key = useful_support::generate_idempotency_key()
            .context("generate Slack notification setting request identity")?;
        let enabled = matches!(self.slack, SlackState::On);
        let result = with_api(deployment, &self.options, |api| {
            api.set_notification_setting(&organization, &key, enabled)
        })?;
        let deployment = deployment.fingerprint().api_url();
        let enabled = match result {
            Ok(enabled) => enabled,
            Err(failure) => {
                return write_slack_notification_failure(
                    deployment,
                    &failure,
                    self.options.authentication.kind(),
                    self.options.json,
                );
            }
        };
        let slack = slack_state(enabled);
        if self.options.json {
            write_pretty_json(&json!({
                "schemaVersion": 1,
                "deployment": deployment,
                "organizationRef": organization,
                "outcome": "updated",
                "slack": slack,
            }))?;
        } else {
            writeln!(
                io::stdout().lock(),
                "Slack notifications for {organization}: {slack}"
            )?;
        }
        Ok(ExitCode::Success)
    }
}

fn write_list(output: &mut impl Write, items: &[NotificationItem]) -> io::Result<()> {
    writeln!(output, "✓ Notification settings listed.")?;
    writeln!(output)?;
    if items.is_empty() {
        writeln!(output, "You belong to no organization.")?;
    }
    for item in items {
        writeln!(
            output,
            "organization: {} · name: {} · slack: {}",
            item.organization_slug, item.organization_display_name, item.slack
        )?;
    }
    Ok(())
}

fn slack_state(enabled: bool) -> &'static str {
    if enabled { "on" } else { "off" }
}
