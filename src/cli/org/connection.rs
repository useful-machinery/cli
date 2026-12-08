//! Organization integrations, OAuth credentials, token credentials, stored secrets and host
//! credential declarations under `useful org credential`. Each provider owns its API calls and
//! reports. Stored tokens and secrets use the shared `integration_token` module.
pub(super) mod consent;
mod create;
mod github;
mod gitlab;
mod host_credential;
pub(in crate::cli) mod linear;
pub(in crate::cli) mod list;
mod oauth;
pub(in crate::cli) mod reach;
mod reconnect;
mod remove;
mod repository;
mod show;
pub(in crate::cli) mod slack;
pub(in crate::cli) mod target;
mod team;
mod token;

use std::io::{self, Write};

use clap::{Args, Subcommand, ValueEnum};
use useful_api::IntegrationCredential;

pub(in crate::cli) use oauth::every as every_oauth_credential;

pub(super) const ABOUT: &str = "Manage the organization's integrations, OAuth credentials, tokens, secrets and host credentials";
pub(super) const INTEGRATION_ABOUT: &str =
    "Work with repositories and teams from the organization's integrations";
const CREDENTIAL: &str = "credential";
const NAME: &str = "integration";

/// Which runs can use a credential.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Runs {
    App,
    All,
}

fn write_credential(output: &mut impl Write, credential: &IntegrationCredential) -> io::Result<()> {
    writeln!(output, "credential state: {}", credential.state)?;
    if let Some(reason) = credential.reason {
        writeln!(output, "credential reason: {reason}")?;
    }
    writeln!(output, "owner: {}", credential.owner)?;
    writeln!(output, "custody: {}", credential.custody)?;
    writeln!(output, "audience: {}", credential.audience)
}

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(subcommand)]
    command: Option<ConnectionCommand>,
}

#[derive(Debug, Subcommand)]
enum ConnectionCommand {
    #[command(about = create::ABOUT)]
    Connect(create::Command),
    #[command(about = host_credential::ABOUT)]
    Declare(host_credential::Command),
    #[command(about = remove::ABOUT)]
    Disconnect(remove::Command),
    #[command(about = list::ABOUT)]
    List(list::Command),
    #[command(about = reconnect::ABOUT)]
    Reconnect(reconnect::Command),
    #[command(about = show::ABOUT)]
    Show(show::Command),
}

impl Command {
    pub(super) fn execute(self) -> super::super::CommandResult {
        super::super::execute_deployment_command(
            self.command,
            &[super::NAME, CREDENTIAL],
            "configure Useful Machinery integration access",
            |command, deployment| match command {
                ConnectionCommand::Connect(command) => command.execute(deployment),
                ConnectionCommand::Declare(command) => command.execute(deployment),
                ConnectionCommand::List(command) => command.execute(deployment),
                ConnectionCommand::Reconnect(command) => command.execute(deployment),
                ConnectionCommand::Disconnect(command) => command.execute(deployment),
                ConnectionCommand::Show(command) => command.execute(deployment),
            },
        )
    }
}

#[derive(Debug, Args)]
pub(super) struct IntegrationCommand {
    #[command(subcommand)]
    command: Option<IntegrationSubcommand>,
}

#[derive(Debug, Subcommand)]
enum IntegrationSubcommand {
    #[command(about = repository::ABOUT)]
    Repository(repository::Command),
    #[command(about = team::ABOUT)]
    Team(team::Command),
}

impl IntegrationCommand {
    pub(super) fn execute(self) -> super::super::CommandResult {
        super::super::execute_deployment_command(
            self.command,
            &[super::NAME, NAME],
            "configure Useful Machinery integration access",
            |command, deployment| match command {
                IntegrationSubcommand::Repository(command) => command.execute(deployment),
                IntegrationSubcommand::Team(command) => command.execute(deployment),
            },
        )
    }
}
