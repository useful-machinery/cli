//! `useful org credential connect`: connects a provider to the organization, or stores the
//! organization's token of a token service.
use std::path::PathBuf;

use anyhow::{Context as _, anyhow};
use clap::{Args, ValueEnum};
use useful_api::MemberGrantApi;
use useful_human_auth::Deployment;

use super::list::Provider;
use super::token::{OrgTokens, member_session};
use super::{Runs, github, gitlab, host_credential, linear, oauth, slack, target};
use crate::cli::context::OrgArgs;
use crate::cli::integration_token;
use crate::cli::{CommandFailure, CommandResult, WaitTimeoutArgs, with_human_session_api};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str =
    "Connect an integration or OAuth provider, or store a token credential for the organization";
/// The help of `--from-file`, which `connect` and `reconnect` share.
pub(super) const FROM_FILE_HELP: &str = "Read the organization's token, secret value or OAuth client secret from an owned mode-0600 file, or - for standard input";
const AFTER_HELP: &str = "Providers:\n  github lists the organization's installations, begins a setup session and prints the URL\n  to open to install the GitHub App and the URL to open to prove at GitHub which account you\n  are, opening the latter where this machine has a browser. It then waits for the proof and\n  completes the installation it can, or the one --installation names, unless --no-wait is\n  given. When setup completes, --runs sets the installation's audience.\n  Show the session:\n    useful org credential show SESSION\n  gitlab creates an integration, stages the token --token-file names, waits for GitLab to\n  verify it, asks for the verified identity to be confirmed and activates it. Without a\n  terminal, confirm it with --expected-provider-user-id and --dedicated-automation.\n  linear and slack print the URL to open to approve a workspace and wait for the approval\n  unless --no-wait is given. Show a session it stopped observing:\n    useful org credential show SESSION\n\nAn OAuth provider opens its consent where this machine has a browser and waits unless\n  --no-wait is given. At a provider that accepts OAuth client credentials, --client-id ID\n  stores them without consent. Supply the secret with --from-file, standard input or a\n  prompt with echo disabled. Use --runs to choose the audience for either method.\n\nGitLab setup guide: https://docs.usefulmachinery.com/agent/gitlab-setup.md";

#[derive(Debug, Args)]
#[command(after_help = AFTER_HELP)]
pub(super) struct Command {
    #[arg(
        value_name = "PROVIDER",
        value_parser = Connected::parse,
        required_unless_present = "secret",
        help = "Provider to connect, github, gitlab, linear or slack, or an OAuth provider or token service your deployment serves"
    )]
    provider: Option<Connected>,

    #[arg(long, value_name = "KEY", value_parser = integration_token::parse_key, conflicts_with = "provider", help = integration_token::SECRET_HELP)]
    secret: Option<String>,

    // Clap waives `requires` where the option required conflicts with one given, as `--secret`
    // does with PROVIDER, so that conflict is stated here too.
    #[arg(
        long,
        value_name = "TIME",
        requires = "secret",
        conflicts_with = "provider",
        value_parser = integration_token::parse_expiry,
        help = integration_token::EXPIRES_HELP
    )]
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

    #[arg(long, value_enum, value_name = "RUNS", help = oauth::CONNECT_RUNS_HELP)]
    runs: Option<Runs>,

    #[arg(
        long,
        value_name = "ID",
        value_parser = github::installation_id,
        help = "Complete the GitHub setup for this decimal GitHub installation ID once it is verified"
    )]
    installation: Option<String>,

    #[command(flatten)]
    instance: gitlab::Instance,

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

/// What `connect` connects: an integration or another provider or service by name.
#[derive(Clone, Debug)]
enum Connected {
    Provider(Provider),
    Named(String),
}

impl Connected {
    fn parse(value: &str) -> Result<Self, String> {
        if let Ok(provider) = Provider::from_str(value, false) {
            return Ok(Self::Provider(provider));
        }
        if let Ok(provider) = host_credential::parse(value) {
            return Err(format!(
                "{provider} is a host credential provider. Declare it on a runner with:\n  {}",
                host_credential::declare_remedy(provider)
            ));
        }
        if useful_api::valid_provider_id(value)
            && useful_api::MemberGrantProvider::from_wire(value).is_none()
        {
            return Ok(Self::Named(value.to_owned()));
        }
        Err(
            "provider must be github, gitlab, linear or slack, or an OAuth provider or token service"
                .to_owned(),
        )
    }
}

impl Command {
    pub(super) fn execute(mut self, deployment: &Deployment) -> CommandResult {
        if let Some(key) = self.secret.take() {
            return self.connect_secret(deployment, &key);
        }
        let provider = match self
            .provider
            .take()
            .context("choose a provider or --secret KEY")?
        {
            Connected::Provider(provider) => provider,
            Connected::Named(ref service) => {
                let service = service.clone();
                return self.connect_named(deployment, &service);
            }
        };
        if self.client_id.is_some() {
            return Err(oauth::refuse_option("--client-id", provider.as_str()));
        }
        if self.from_file.is_some() {
            return Err(from_file_refused(provider));
        }
        if self.runs.is_some() && provider != Provider::Github {
            return Err(oauth::refuse_option("--runs", provider.as_str()));
        }
        let Self {
            installation,
            runs,
            instance,
            gitlab,
            linear,
            wait,
            org,
            options,
            ..
        } = self;
        if let Some(refused) = target::refuse_options(
            provider,
            &[
                (
                    installation.is_some().then_some("--installation"),
                    &[Provider::Github],
                ),
                (instance.given(), &[Provider::Gitlab]),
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
        match provider {
            Provider::Github => {
                let no_wait = linear.no_wait();
                target::execute_in(org, options, deployment, |options, organization| {
                    github::connect(
                        deployment,
                        options,
                        organization,
                        installation.as_deref(),
                        runs,
                        (no_wait, wait.timeout),
                    )
                })
            }
            Provider::Gitlab => {
                let staged = gitlab.check(&options)?;
                target::execute_in(org, options, deployment, |options, organization| {
                    gitlab::create(
                        deployment,
                        options,
                        organization,
                        instance,
                        staged,
                        wait.timeout,
                    )
                })
            }
            Provider::Slack => {
                target::execute_in(org, options, deployment, |options, organization| {
                    slack::authorize(
                        deployment,
                        options,
                        organization,
                        None,
                        linear.no_wait(),
                        wait.timeout,
                    )
                })
            }
            Provider::Linear => {
                target::execute_in(org, options, deployment, |options, organization| {
                    linear::authorize(
                        deployment.clone(),
                        options,
                        organization.to_owned(),
                        None,
                        linear,
                        wait.timeout,
                    )
                })
            }
        }
    }
}

impl Command {
    /// Connects a named provider as the kind of credential the deployment serves for it.
    fn connect_named(self, deployment: &Deployment, service: &str) -> CommandResult {
        if let Some(option) = [
            self.installation.is_some().then_some("--installation"),
            self.instance.given(),
            self.gitlab.given(),
            self.linear.state_updates_given(),
        ]
        .into_iter()
        .flatten()
        .next()
        {
            return Err(oauth::refuse_option(option, service));
        }
        member_session(&self.options.authentication, service)?;
        target::execute_in(
            self.org,
            self.options,
            deployment,
            |options, organization| {
                let policy = options.http.transport_policy();
                let serving =
                    with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
                        oauth::Served::read(api, organization, service)
                    })?;
                let served = match serving {
                    Ok(served) => served,
                    Err(failure) => {
                        let api_url = deployment.fingerprint().api_url();
                        return Ok(integration_token::write_refusal(
                            api_url,
                            &crate::cli::account::grant::output::report(api_url, &failure),
                            options.json,
                        )?);
                    }
                };
                if let Some(token) = served
                    .token_services
                    .iter()
                    .find(|token| token.name == service)
                {
                    if let Some(option) = [
                        self.client_id.is_some().then_some("--client-id"),
                        self.runs.is_some().then_some("--runs"),
                        self.linear.given(),
                        self.wait.timeout.is_some().then_some("--timeout"),
                    ]
                    .into_iter()
                    .flatten()
                    .next()
                    {
                        return Err(oauth::refuse_option(option, service));
                    }
                    return OrgTokens {
                        deployment,
                        policy,
                        json: options.json,
                        organization,
                    }
                    .connect(token, self.from_file.as_deref());
                }
                let Some(provider) = served
                    .providers
                    .iter()
                    .find(|provider| provider.name == service)
                else {
                    return Err(served.refuse(service));
                };
                let client = self
                    .client_id
                    .as_deref()
                    .map(|id| oauth::ClientCredentials {
                        id,
                        from_file: self.from_file.as_deref(),
                    });
                if client.is_none() && self.from_file.is_some() {
                    return Err(oauth::refuse_option("--from-file", service));
                }
                oauth::connect(
                    deployment,
                    organization,
                    provider,
                    self.runs.unwrap_or(Runs::App),
                    client,
                    oauth::ConsentOptions::new(options, self.linear.no_wait(), self.wait.timeout),
                )
            },
        )
    }
    /// Stores the organization's first secret under `key`: the options of a connection are
    /// refused with exit 2 before any request.
    fn connect_secret(self, deployment: &Deployment, key: &str) -> CommandResult {
        let unsuited = [
            self.installation.is_some().then_some("--installation"),
            self.instance.given(),
            self.gitlab.given(),
            self.linear.given(),
            self.wait.timeout.is_some().then_some("--timeout"),
        ]
        .into_iter()
        .flatten()
        .next();
        if let Some(option) = unsuited {
            return Err(CommandFailure::with_exit_code(
                anyhow!(
                    "{option} does not apply to a secret\n\nThe organization's {key} \
                     secret is read from --from-file PATH, from standard input or at a prompt:\n  \
                     useful org credential connect --secret {key}"
                ),
                ExitCode::UsageError,
            ));
        }
        member_session(&self.options.authentication, "the organization's secrets")?;
        let from_file = self.from_file;
        let expires_at = self.expires_at;
        target::execute_in(
            self.org,
            self.options,
            deployment,
            |options, organization| {
                OrgTokens {
                    deployment,
                    policy: options.http.transport_policy(),
                    json: options.json,
                    organization,
                }
                .connect_secret(key, from_file.as_deref(), expires_at.as_deref())
            },
        )
    }
}

/// The refusal of `--from-file` for a connection at `provider`, which reads no token from it.
pub(super) fn from_file_refused(provider: Provider) -> CommandFailure {
    CommandFailure::with_exit_code(
        anyhow!(
            "--from-file does not apply to {}\n\n--from-file reads the organization's token of \
             a token service or a secret value. Run the command without it.",
            provider.as_str()
        ),
        ExitCode::UsageError,
    )
}
