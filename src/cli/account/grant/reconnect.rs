//! `useful account credential reconnect CREDENTIAL`: signs in again to a grant the member holds,
//! or stores the next version of the member's token credential or secret, keeping its ID. Naming the grant,
//! the token or the secret is the decision. The command also renews runner sign-ins.

use std::path::PathBuf;

use anyhow::anyhow;
use clap::{ArgGroup, Args};

use crate::cli::integration_token::{self, SecretTarget};
use crate::cli::{CommandFailure, CommandResult};
use crate::exit_code::ExitCode;
use useful_api::{
    IntegrationToken, IntegrationTokenOwner, MemberGrant, MemberGrantFailure, RunnerSignInProvider,
    ServedTokenService,
};
use useful_human_auth::Deployment;

use super::consent::{ConsentProvider, Options, write_not_reconnected, write_refusal};
use super::create::{self, Flow, ProviderArg, first_given};
use super::{CredentialSelection, GRANT_HELP, GrantArg, RUNNER_HELP, Resolved, output, sign_in};

pub(super) const ABOUT: &str = "Sign in again to a credential you hold, or store the next version of your token credential or secret, keeping its ID";
const SIGN_IN_OPTIONS_REMEDY: &str =
    "Use --console or --sso for Claude Code sign-ins and --paste for Codex sign-ins.";

/// What `reconnect` acts on: the member's unrevoked grant, or the member's token with the token
/// service the deployment serves it as.
enum Reconnecting {
    Grant(Box<MemberGrant>),
    Token(Box<IntegrationToken>, ServedTokenService),
}

/// What the name read: a grant, or the several of one provider, or a token.
enum Read {
    Grant(Resolved),
    Token(Box<IntegrationToken>, ServedTokenService),
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("source").multiple(false)))]
pub(super) struct Command {
    #[arg(value_name = "CREDENTIAL", value_parser = super::parse_grant, help = GRANT_HELP, required_unless_present = "secret")]
    grant: Option<GrantArg>,

    #[arg(long, value_name = "KEY", value_parser = integration_token::parse_key, conflicts_with = "grant", help = integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
    runner: Option<String>,

    #[arg(long, value_name = "TIME", value_parser = integration_token::parse_expiry, help = integration_token::EXPIRES_HELP)]
    expires_at: Option<String>,

    #[arg(long, value_name = "PATH", group = "source", help = create::FROM_FILE_HELP)]
    from_file: Option<PathBuf>,

    #[arg(
        long,
        conflicts_with = "secret",
        help = "Sign in to Claude Code with an Anthropic Console account"
    )]
    console: bool,

    #[arg(
        long,
        conflicts_with = "secret",
        help = "Request single sign-on for Claude Code"
    )]
    sso: bool,

    #[arg(long, group = "source", conflicts_with = "secret", help = sign_in::PASTE_HELP)]
    paste: bool,

    #[command(flatten)]
    wait: super::super::super::WaitTimeoutArgs,

    #[arg(long, conflicts_with = "timeout", help = create::NO_WAIT_HELP)]
    no_wait: bool,

    #[command(flatten)]
    org: crate::cli::context::OrgArgs,

    #[command(flatten)]
    options: Options,
}

impl Command {
    /// Finds the credential, checks its options, and renews it.
    pub(super) fn run(self, deployment: &Deployment) -> CommandResult {
        let target = super::selected(self.grant.clone(), self.secret.clone())
            .ok_or_else(|| anyhow!("choose a credential or --secret KEY"))?;
        super::check_sign_in_runner(&target, self.runner.as_deref())?;
        if let Some(agent) = target.agent() {
            self.refuse_sign_in_options(agent)?;
        } else if !target.runner_sign_in() {
            Self::refuse_unsuited(
                "provider",
                [
                    (self.console, "--console"),
                    (self.sso, "--sso"),
                    (self.paste, "--paste"),
                ],
                || SIGN_IN_OPTIONS_REMEDY.to_owned(),
            )?;
        }
        if let GrantArg::Secret(secret) = &target {
            return self.replace_secret(deployment, secret);
        }
        Self::refuse_unsuited(
            "provider",
            [(self.expires_at.is_some(), "--expires-at")],
            || "Use --expires-at when storing a secret.".to_owned(),
        )?;
        if target.runner_sign_in() {
            return self.renew_runner_sign_in(deployment, &target);
        }
        let selection = CredentialSelection::new(&target, &self.org)?;
        let found = match self.read_grant(deployment, &selection)? {
            Ok(found) => found,
            Err(exit) => return Ok(exit),
        };
        match found {
            Reconnecting::Grant(grant) => self.reconsent(deployment, &grant),
            Reconnecting::Token(token, service) => self.replace_token(deployment, &token, &service),
        }
    }

    fn flow(&self) -> Flow<'_> {
        Flow {
            json: self.options.json,
            allow_insecure_http: self.options.http.allow_insecure_http,
            organization: None,
            no_wait: self.no_wait,
            timeout: self.wait.timeout,
            runner: None,
            console: self.console,
            sso: self.sso,
            paste: self.paste,
        }
    }

    fn refuse_sign_in_options(&self, provider: RunnerSignInProvider) -> Result<(), CommandFailure> {
        let claude = provider == RunnerSignInProvider::ClaudeCode;
        Self::refuse_unsuited_to(
            "sign-in",
            &provider.to_string(),
            [
                (self.console && !claude, "--console"),
                (self.sso && !claude, "--sso"),
                (self.paste && claude, "--paste"),
            ],
            || SIGN_IN_OPTIONS_REMEDY.to_owned(),
        )
    }

    fn renew_runner_sign_in(&self, deployment: &Deployment, target: &GrantArg) -> CommandResult {
        Self::refuse_unsuited_to(
            "sign-in",
            "runner",
            [
                (self.from_file.is_some(), "--from-file"),
                (self.no_wait, "--no-wait"),
                (self.wait.timeout.is_some(), "--timeout"),
            ],
            || match (target, target.agent()) {
                (GrantArg::RunnerSignIn(id), _) => {
                    format!("  useful account credential reconnect {id}")
                }
                (_, Some(agent)) => format!(
                    "  useful account credential reconnect {agent} --runner {}",
                    self.runner.as_deref().unwrap_or("RUNNER"),
                ),
                _ => "  useful account credential reconnect SIGN_IN_ID".to_owned(),
            },
        )?;
        let flow = self.flow();
        let sign_in = match super::read_sign_in(
            deployment,
            &self.options,
            target,
            self.runner.as_deref(),
            output::Family::Events,
        )? {
            Ok(sign_in) => sign_in,
            Err(exit) => return Ok(exit),
        };
        self.refuse_sign_in_options(sign_in.provider)?;
        sign_in::reconnect(deployment, &flow, sign_in)
    }

    fn read_grant(
        &self,
        deployment: &Deployment,
        selection: &CredentialSelection<'_>,
    ) -> anyhow::Result<Result<Reconnecting, ExitCode>> {
        let api_url = deployment.fingerprint().api_url();
        let json = self.options.json;
        let target = selection.name;
        let read = super::with_api(deployment, &self.options, |api| {
            let mut token_services = None;
            match (
                super::resolve(
                    api,
                    target,
                    selection.organization.as_deref(),
                    &mut token_services,
                ),
                target.token_service(),
            ) {
                (Ok(Resolved::Grant(grant)), _) if !super::unrevoked(&grant) => {
                    Err(MemberGrantFailure::GrantNotFound)
                }
                // A name that names no grant is looked up among the member's tokens as the other
                // leaves look it up, once the served read names a token service; one the
                // deployment no longer serves is still found, and Cloud answers for it.
                (Err(MemberGrantFailure::GrantNotFound), Some(name)) => {
                    let served =
                        token_services.map_or_else(|| integration_token::served(api), Ok)?;
                    if served.is_empty() {
                        return Err(MemberGrantFailure::GrantNotFound);
                    }
                    let service = served.iter().find(|service| service.name == name).cloned();
                    match integration_token::held(api, IntegrationTokenOwner::Member, name)? {
                        Some(token) => Ok(Read::Token(
                            Box::new(token),
                            service.unwrap_or_else(|| ServedTokenService {
                                name: name.to_owned(),
                                display_name: None,
                            }),
                        )),
                        // `reconnect` never makes a token: a service the member holds none of
                        // is `connect`'s.
                        None if service.is_some() => {
                            Err(MemberGrantFailure::IntegrationTokenNotFound)
                        }
                        None => Err(MemberGrantFailure::GrantNotFound),
                    }
                }
                (resolved, _) => resolved.map(Read::Grant),
            }
        })?;
        Ok(match read {
            Ok(Read::Token(token, service)) => Ok(Reconnecting::Token(token, service)),
            Ok(Read::Grant(Resolved::Grant(grant))) => Ok(Reconnecting::Grant(grant)),
            Ok(Read::Grant(Resolved::Ambiguous { provider, ids })) => Err(output::write_ambiguous(
                api_url,
                &provider,
                &ids,
                |id| format!("useful account credential reconnect {id}"),
                json,
                true,
            )?),
            Err(MemberGrantFailure::IntegrationTokenNotFound) => {
                let service = target.token_service().unwrap_or("SERVICE");
                Err(integration_token::write_refusal(
                    api_url,
                    &integration_token::not_held(
                        &format!("you hold no {service} token credential"),
                        &format!("useful account credential connect {service}"),
                    ),
                    json,
                )?)
            }
            Err(failure) => {
                let report = output::report(api_url, &failure);
                Err(write_refusal(api_url, None, &report, json)?)
            }
        })
    }

    /// Refuses with exit 2 the first option given of `options`, which do not apply to the grant's
    /// provider `name`, with `remedy`.
    fn refuse_unsuited<const N: usize>(
        name: &str,
        options: [(bool, &'static str); N],
        remedy: impl FnOnce() -> String,
    ) -> Result<(), CommandFailure> {
        Self::refuse_unsuited_to("credential", name, options, remedy)
    }

    /// Refuses with exit 2 the first option given of `options`, which do not apply to a `what`,
    /// a grant or a token, of `name`, with `remedy`.
    fn refuse_unsuited_to<const N: usize>(
        what: &str,
        name: &str,
        options: [(bool, &'static str); N],
        remedy: impl FnOnce() -> String,
    ) -> Result<(), CommandFailure> {
        match first_given(options) {
            Some(option) => Err(CommandFailure::with_exit_code(
                anyhow!("{option} does not apply to a {name} {what}\n\n{}", remedy()),
                ExitCode::UsageError,
            )),
            None => Ok(()),
        }
    }

    /// Stores the next version of the member's `token` of `service`: the options of a sign-in
    /// are refused with exit 2, then the token is read from `--from-file`, standard input or a
    /// prompt that does not echo, as `connect` reads one, and stored as the next version, which
    /// keeps the record's ID.
    fn replace_token(
        &self,
        deployment: &Deployment,
        token: &IntegrationToken,
        service: &ServedTokenService,
    ) -> CommandResult {
        let name = token.name.as_str();
        Self::refuse_unsuited_to(
            "token credential",
            name,
            [
                (self.no_wait, "--no-wait"),
                (self.wait.timeout.is_some(), "--timeout"),
            ],
            || {
                format!(
                    "The next version of a {name} token credential is read from --from-file PATH, from standard \
                     input or at a prompt:\n  useful account credential reconnect {name}"
                )
            },
        )?;
        let api_url = deployment.fingerprint().api_url();
        integration_token::Store {
            deployment,
            policy: self.options.http.transport_policy(),
            json: self.options.json,
            owner: IntegrationTokenOwner::Member,
            slug: None,
            stored: integration_token::Stored::Service(service),
            from_file: self.from_file.as_deref(),
        }
        .store(true, |failure| output::token_report(api_url, failure, name))
    }

    /// Finds the secret `target` names before reading and storing its next value: the options
    /// of a sign-in are refused with exit 2, and a secret the member does not hold is
    /// `credential_not_found`, naming `connect`.
    fn replace_secret(&self, deployment: &Deployment, target: &SecretTarget) -> CommandResult {
        let argument = target.argument();
        if let Some(option) = first_given([
            (self.no_wait, "--no-wait"),
            (self.wait.timeout.is_some(), "--timeout"),
        ]) {
            return Err(CommandFailure::with_exit_code(
                anyhow!(
                    "{option} does not apply to a secret.\n\n  useful account credential reconnect {argument}"
                ),
                ExitCode::UsageError,
            ));
        }
        let api_url = deployment.fingerprint().api_url();
        let json = self.options.json;
        let read = super::with_api(deployment, &self.options, |api| {
            integration_token::held_secret(api, IntegrationTokenOwner::Member, target)
        })?;
        let secret = match read {
            Ok(Some(secret)) => secret,
            Ok(None) => {
                let remedy = match target {
                    SecretTarget::Key(key) => {
                        format!("useful account credential connect --secret {key}")
                    }
                    SecretTarget::Id(_) => {
                        "useful account credential connect --secret KEY".to_owned()
                    }
                };
                let report = integration_token::not_held(
                    &format!("you hold no secret named by {argument}"),
                    &remedy,
                );
                return Ok(integration_token::write_refusal(api_url, &report, json)?);
            }
            Err(failure) => {
                return Ok(integration_token::write_refusal(
                    api_url,
                    &output::secret_report(api_url, &failure),
                    json,
                )?);
            }
        };
        let key = secret.name.as_str();
        integration_token::Store {
            deployment,
            policy: self.options.http.transport_policy(),
            json,
            owner: IntegrationTokenOwner::Member,
            slug: None,
            stored: integration_token::Stored::Secret {
                key,
                expires_at: self.expires_at.as_deref(),
            },
            from_file: self.from_file.as_deref(),
        }
        .store(true, |failure| {
            output::secret_store_report(api_url, failure, key)
        })
    }

    /// Runs the consent of the OAuth grant's provider, titled as `create` titles it. When the
    /// consent made a grant other than the one named, it was given as another account: the
    /// named grant is as it was, which is reported, naming the grant made, with exit 1. With
    /// `--no-wait` it ends once the consent started.
    fn reconsent(&self, deployment: &Deployment, grant: &MemberGrant) -> CommandResult {
        let name = grant.provider.as_str();
        Self::refuse_unsuited(name, [(self.from_file.is_some(), "--from-file")], || {
            format!(
                "A {name} credential is signed in to again by the provider's consent:\n  \
                     useful account credential reconnect {}",
                grant.id
            )
        })?;
        let flow = self.flow();
        let organization_id = grant.organization_id.as_deref();
        let title = match ProviderArg::from_name(name).and_then(ProviderArg::consent) {
            Some(consent) => consent.title.to_owned(),
            None => match flow.served_title(deployment, name, organization_id)? {
                Ok(title) => title,
                Err(exit) => return Ok(exit),
            },
        };
        // A consent that does not complete names this command again, not `create`.
        let consent = ConsentProvider {
            name,
            title: &title,
            organization_id,
            reconnects: Some(&grant.id),
        };
        let ended = flow.consent(deployment, consent)?;
        match ended.grant {
            Some(made) if ended.code == ExitCode::Success && made != grant.id => {
                Ok(write_not_reconnected(
                    deployment.fingerprint().api_url(),
                    consent,
                    &grant.id,
                    &made,
                    self.options.json,
                )?)
            }
            _ => Ok(ended.code),
        }
    }
}
