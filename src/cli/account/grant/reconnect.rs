//! `useful account credential reconnect CREDENTIAL`: signs in again to a grant the member holds,
//! which keeps its ID and the runners it is authorized for, or stores the next version of the
//! member's token of a token service or secret, which keeps its ID and authorizations too. Naming the grant,
//! the token or the secret is the decision, so it asks nothing. A coding agent's login is read or signed in
//! to as `create` does and stored as the grant's next generation; an OAuth grant's provider is
//! consented to, and the account the member consents as decides which grant the consent renews; a
//! token is read as `connect` reads one.

use std::path::PathBuf;

use anyhow::anyhow;
use clap::{ArgGroup, Args};
use zeroize::Zeroizing;

use crate::cli::integration_token::{self, SecretTarget};
use crate::cli::{CommandFailure, CommandResult};
use crate::exit_code::ExitCode;
use useful_api::{
    IntegrationToken, IntegrationTokenOwner, MemberGrant, MemberGrantFailure, MemberGrantKind,
    ServedTokenService,
};
use useful_human_auth::Deployment;

use super::super::super::secret_file::FileMode;
use super::consent::{ConsentProvider, Options, write_not_reconnected, write_refusal};
use super::create::{self, Flow, Login, ProviderArg, Store, first_given};
use super::{
    CredentialSelection, GRANT_HELP, GrantArg, RUNNER_HELP, Resolved, material, output, sign_in,
};

pub(super) const ABOUT: &str = "Sign in again to a credential you hold, or store the next version of your token credential or secret, keeping its ID and the runners it is authorized for";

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

    #[arg(long, group = "source", help = create::LOGIN_HELP)]
    login: bool,

    #[arg(long, group = "source", help = create::DEVICE_HELP)]
    device: bool,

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
    /// Reads the file or stream a source option names, before any request, so that an insecurely
    /// held or malformed one is refused with exit 2, where the name can name a coding agent's
    /// grant; then reads the grant or token, refuses an option that does not suit it with exit 2
    /// before any sign-in or token read, and signs in to it again or stores the token's next
    /// version.
    pub(super) fn run(self, deployment: &Deployment) -> CommandResult {
        let target = super::selected(self.grant.clone(), self.secret.clone())
            .ok_or_else(|| anyhow!("choose a credential or --secret KEY"))?;
        super::check_sign_in_runner(&target, self.runner.as_deref())?;
        if !target.runner_sign_in() {
            Self::refuse_unsuited(
                "provider",
                [(self.console, "--console"), (self.sso, "--sso")],
                || "These options apply to Claude Code sign-ins.".to_owned(),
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
        // A provider name that is no coding agent's names an OAuth grant, which takes no source,
        // or a token, whose `--from-file` is read as a token once it is found.
        let read = match &target {
            GrantArg::Provider(_) if !target.native() => None,
            _ => self.read_login()?,
        };
        let selection = CredentialSelection::new(&target, &self.org)?;
        let found = match self.read_grant(deployment, &selection)? {
            Ok(found) => found,
            Err(exit) => return Ok(exit),
        };
        match found {
            Reconnecting::Grant(grant) => match grant.kind {
                MemberGrantKind::ProviderCredentialKindOAuth => self.reconsent(deployment, &grant),
                MemberGrantKind::ProviderCredentialKindNative => {
                    self.renew(deployment, &grant, read)
                }
            },
            Reconnecting::Token(token, service) => self.replace_token(deployment, &token, &service),
        }
    }

    fn flow(&self) -> Flow<'_> {
        Flow {
            json: self.options.json,
            allow_insecure_http: self.options.http.allow_insecure_http,
            organization: None,
            device: self.device,
            no_wait: self.no_wait,
            timeout: self.wait.timeout,
            runner: None,
            sign_in_method: sign_in::method(self.console),
            sso: self.sso,
        }
    }

    fn renew_runner_sign_in(&self, deployment: &Deployment, target: &GrantArg) -> CommandResult {
        Self::refuse_unsuited_to(
            "sign-in",
            "Claude Code",
            [
                (self.from_file.is_some(), "--from-file"),
                (self.login, "--login"),
                (self.device, "--device"),
                (self.no_wait, "--no-wait"),
                (self.wait.timeout.is_some(), "--timeout"),
            ],
            || match target {
                GrantArg::RunnerSignIn(id) => format!("  useful account credential reconnect {id}"),
                _ => format!(
                    "  useful account credential reconnect claude_code --runner {}",
                    self.runner.as_deref().unwrap_or("RUNNER")
                ),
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
        sign_in::reconnect(deployment, &flow, sign_in)
    }

    /// The Codex login `--from-file` names, read and checked before any request.
    fn read_login(&self) -> Result<Option<Zeroizing<Vec<u8>>>, CommandFailure> {
        let Some(path) = &self.from_file else {
            return Ok(None);
        };
        material::read_codex_login(path, FileMode::Private)
            .map(Some)
            .map_err(|error| CommandFailure::with_exit_code(error, ExitCode::UsageError))
    }

    /// The unrevoked grant `CREDENTIAL` names, or where a provider name names none the member's
    /// token of the token service it names, read once the served read names a token service; or
    /// the exit status of the refusal reported in its place: a revoked grant is
    /// `credential_not_found`, and a provider that names several grants is refused with exit 2,
    /// naming them. Before the grant is read its kind is known from its name alone, so a refusal
    /// is reported as the event of a grant of that kind.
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
                Err(if target.native() {
                    output::write_import_refusal(api_url, &report, json)?
                } else {
                    write_refusal(api_url, None, &report, json)?
                })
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
    /// keeps the record's ID and its authorizations.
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
                (self.login, "--login"),
                (self.device, "--device"),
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
            (self.login, "--login"),
            (self.device, "--device"),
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
        Self::refuse_unsuited(
            name,
            [
                (self.login, "--login"),
                (self.device, "--device"),
                (self.from_file.is_some(), "--from-file"),
            ],
            || {
                format!(
                    "A {name} credential is signed in to again by the provider's consent:\n  \
                     useful account credential reconnect {}",
                    grant.id
                )
            },
        )?;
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

    /// Stores a coding agent's login as the native grant's next generation, in the grant's own
    /// organization: the login `read` from the file or stream named, or the coding agent's own
    /// sign-in, run once the checks `create` makes before one pass.
    fn renew(
        &self,
        deployment: &Deployment,
        grant: &MemberGrant,
        read: Option<Zeroizing<Vec<u8>>>,
    ) -> CommandResult {
        let api_url = deployment.fingerprint().api_url();
        let json = self.options.json;
        let name = grant.provider.as_str();
        let Some(provider) = ProviderArg::from_name(name).filter(|provider| provider.native())
        else {
            let report = output::report(api_url, &MemberGrantFailure::ProviderUnavailable);
            return Ok(output::write_import_refusal(api_url, &report, json)?);
        };
        let again = || format!("useful account credential reconnect {}", grant.id);
        if provider == ProviderArg::ClaudeCode {
            return Err(CommandFailure::with_exit_code(
                anyhow!(
                    "Cloud takes no Claude Code token. Sign in on a runner:\n  {}",
                    sign_in::CONNECT
                ),
                ExitCode::UsageError,
            ));
        }
        Self::refuse_unsuited(
            name,
            [
                (self.no_wait, "--no-wait"),
                (self.wait.timeout.is_some(), "--timeout"),
            ],
            || {
                format!(
                    "A {name} credential is signed in to again by the coding agent's own sign-in, \
                     which has no consent to wait for:\n  {}",
                    again()
                )
            },
        )?;
        let flow = self.flow();
        let login = match read {
            Some(material) => Login::Read(material),
            None => flow.codex_sign_in(),
        };
        if !matches!(login, Login::Read(_))
            && let Err(failure) = flow.with_api(deployment, |api| Flow::check_served(api, name))?
        {
            let report = output::report(api_url, &failure);
            return Ok(output::write_import_refusal(api_url, &report, json)?);
        }
        flow.import(deployment, login, Store::Next(grant))
            .map(|imported| imported.ended.code)
    }
}
