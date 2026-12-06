//! Organization token credentials and secrets under `useful org credential`. Owners manage them
//! through their member sessions. A service name that matches no stored token can name an
//! organization OAuth credential.

use std::collections::BTreeMap;

use anyhow::{Context as _, anyhow};
use useful_api::{
    HttpTransportPolicy, IntegrationToken, IntegrationTokenName, IntegrationTokenOwner,
    MemberGrant, MemberGrantApi, MemberGrantFailure, ServedTokenService,
};
use useful_human_auth::Deployment;

use super::oauth;
use crate::cli::account::grant::confirmation::{self, SECRET_REVOKE, TOKEN_REVOKE};
use crate::cli::account::grant::output as grant_output;
use crate::cli::account::grant::{Subject, replayed};
use crate::cli::integration_token::{self, ListedToken, SecretTarget, Tokens};
use crate::cli::{
    ApiFailureReport, CommandFailure, CommandResult, PrincipalAuthenticationArgs,
    PrincipalAuthenticationKind, with_human_session_api,
};
use crate::exit_code::{ExitCode, OutcomeClass};

/// The command group of the organization's integrations, which a remedy names.
pub(super) const GROUP: &str = "useful org credential";

/// What a leaf names of the organization's stored credentials: its token of a token service, or
/// one of its secrets.
#[derive(Clone, Debug)]
pub(super) enum Stored {
    Service(String),
    Secret(SecretTarget),
}

/// Refuses service API keys for organization OAuth credentials, token credentials and secrets.
pub(super) fn member_session(
    authentication: &PrincipalAuthenticationArgs,
    what: &str,
) -> Result<(), CommandFailure> {
    match authentication.kind() {
        PrincipalAuthenticationKind::HumanSession => Ok(()),
        PrincipalAuthenticationKind::ServiceApiKey => Err(CommandFailure::with_exit_code(
            anyhow!(
                "--api-key-file does not apply to {what}\n\nUse your own human session to manage the \
                 organization's OAuth credentials, token credentials and secrets. Run the command \
                 without --api-key-file."
            ),
            ExitCode::UsageError,
        )),
    }
}

/// The organization in effect's tokens, as a leaf acts on them: where, under which session
/// policy, how it prints, and the organization by the reference in effect.
#[derive(Clone, Copy)]
pub(super) struct OrgTokens<'a> {
    pub(super) deployment: &'a Deployment,
    pub(super) policy: HttpTransportPolicy,
    pub(super) json: bool,
    pub(super) organization: &'a str,
}

pub(super) enum TokenLookup {
    Held(Box<IntegrationToken>),
    Missing,
    NotServed,
}

impl OrgTokens<'_> {
    fn owner(&self) -> IntegrationTokenOwner<'_> {
        IntegrationTokenOwner::Organization(self.organization)
    }

    fn api_url(&self) -> &str {
        self.deployment.fingerprint().api_url()
    }

    /// `failure` of an operation on the token of `service` as the member reads it: an
    /// owner's refusal, a token stored meanwhile, a service the organization holds no token
    /// of, each with a remedy that names the organization.
    pub(super) fn report(&self, failure: &MemberGrantFailure, target: &Stored) -> ApiFailureReport {
        match target {
            Stored::Service(service) => self.token_report(failure, service),
            Stored::Secret(secret) => self.secret_report(failure, secret),
        }
    }

    /// [`Self::report`] for a secret.
    fn secret_report(
        &self,
        failure: &MemberGrantFailure,
        target: &SecretTarget,
    ) -> ApiFailureReport {
        let org = self.organization;
        let argument = target.argument();
        let refused = |outcome, summary: String, remedy: String| {
            ApiFailureReport::new(outcome, summary, remedy, OutcomeClass::GeneralFailure)
        };
        match failure {
            MemberGrantFailure::Forbidden => ApiFailureReport::new(
                "forbidden",
                format!("! Only an owner of the organization {org} can manage its secrets."),
                format!(
                    "Ask an owner of {org} to connect it, or connect your own:\n  \
                     useful account credential connect --secret KEY"
                ),
                OutcomeClass::Forbidden,
            ),
            MemberGrantFailure::IntegrationTokenNotFound => refused(
                "credential_not_found",
                format!("error: the organization {org} holds no secret named by {argument}"),
                format!(
                    "List the organization's secrets:\n  \
                     {GROUP} list --org {org}"
                ),
            ),
            MemberGrantFailure::IntegrationTokenExists => refused(
                "credential_exists",
                format!("error: the secret {argument} was connected while this command ran"),
                format!(
                    "Store the next version of the organization's secret instead:\n  \
                     {GROUP} reconnect {argument} --org {org}"
                ),
            ),
            _ => grant_output::secret_report(self.api_url(), failure),
        }
    }

    /// [`Self::report`] for the token of `service`.
    fn token_report(&self, failure: &MemberGrantFailure, service: &str) -> ApiFailureReport {
        let org = self.organization;
        let refused = |outcome, summary: String, remedy: String| {
            ApiFailureReport::new(outcome, summary, remedy, OutcomeClass::GeneralFailure)
        };
        match failure {
            MemberGrantFailure::Forbidden => ApiFailureReport::new(
                "forbidden",
                format!(
                    "! Only an owner of the organization {org} can manage its token credentials."
                ),
                format!(
                    "Ask an owner of {org} to connect it, or connect your own:\n  \
                     useful account credential connect {service}"
                ),
                OutcomeClass::Forbidden,
            ),
            MemberGrantFailure::IntegrationTokenNotFound => refused(
                "credential_not_found",
                format!("error: the organization {org} holds no {service} token credential"),
                format!(
                    "A token credential is named by its service. List the organization's integrations:\n  \
                     {GROUP} list --org {org}"
                ),
            ),
            MemberGrantFailure::IntegrationTokenExists => refused(
                "credential_exists",
                format!("error: a {service} token credential was connected while this command ran"),
                format!(
                    "Store the next version of the organization's token credential instead:\n  \
                     {GROUP} reconnect {service} --org {org}"
                ),
            ),
            _ => grant_output::report(self.api_url(), failure),
        }
    }

    /// What `leaf` acts on, or the exit status of the refusal reported in its place: one of the
    /// organization's secrets, or, for a name, its token of that service and, failing that, its
    /// OAuth credential at that provider.
    fn find(&self, target: &Stored, leaf: &str) -> anyhow::Result<Result<Subject, ExitCode>> {
        match target {
            Stored::Service(service) => self.find_credential(service),
            Stored::Secret(secret) => Ok(self
                .find_secret(secret, leaf)?
                .map(|token| Subject::Token(Box::new(token)))),
        }
    }

    /// The organization token comes first. A miss falls through to the OAuth credential list.
    fn find_credential(&self, service: &str) -> anyhow::Result<Result<Subject, ExitCode>> {
        match self.lookup(service)? {
            Ok(TokenLookup::Held(token)) => return Ok(Ok(Subject::Token(token))),
            Ok(TokenLookup::Missing | TokenLookup::NotServed) => {}
            Err(failure) => {
                return self
                    .token_report(&failure, service)
                    .write(self.api_url(), self.json)
                    .map(Err);
            }
        }
        let credential =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                oauth::held(api, self.organization, service)
            })?;
        match credential {
            Ok(Some(credential)) => Ok(Ok(Subject::Grant(Box::new(credential)))),
            Ok(None) => oauth::not_held(self.organization, service)
                .write(self.api_url(), self.json)
                .map(Err),
            Err(failure) => self.oauth().refuse(service, &failure).map(Err),
        }
    }

    fn oauth(&self) -> oauth::Management<'_> {
        oauth::Management {
            deployment: self.deployment,
            policy: self.policy,
            json: self.json,
            organization: self.organization,
        }
    }

    /// Looks for a token without reporting a miss. A served token service is read as before.
    pub(super) fn lookup(
        &self,
        service: &str,
    ) -> anyhow::Result<Result<TokenLookup, MemberGrantFailure>> {
        with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            let served = integration_token::served(api)?;
            if !served.iter().any(|served| served.name == service) {
                return Ok(TokenLookup::NotServed);
            }
            Ok(integration_token::held(api, self.owner(), service)?
                .map_or(TokenLookup::Missing, |token| {
                    TokenLookup::Held(Box::new(token))
                }))
        })
    }

    /// The organization's secret `target` names, or the exit status of the refusal reported in
    /// its place: one it does not hold is `credential_not_found`, whose remedy for `reconnect`
    /// is `connect`.
    fn find_secret(
        &self,
        target: &SecretTarget,
        leaf: &str,
    ) -> anyhow::Result<Result<IntegrationToken, ExitCode>> {
        let read = with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            integration_token::held_secret(api, self.owner(), target)
        })?;
        match read {
            Ok(Some(token)) => Ok(Ok(token)),
            Ok(None) if leaf == "reconnect" => {
                let secret_key = match target {
                    SecretTarget::Key(key) => key,
                    SecretTarget::Id(_) => "KEY",
                };
                let report = integration_token::not_held(
                    &format!(
                        "the organization {} holds no secret named by {}",
                        self.organization,
                        target.argument()
                    ),
                    &format!(
                        "{GROUP} connect --secret {secret_key} --org {}",
                        self.organization
                    ),
                );
                integration_token::write_refusal(self.api_url(), &report, self.json).map(Err)
            }
            Ok(None) => self
                .secret_report(&MemberGrantFailure::IntegrationTokenNotFound, target)
                .write(self.api_url(), self.json)
                .map(Err),
            Err(failure) => self
                .secret_report(&failure, target)
                .write(self.api_url(), self.json)
                .map(Err),
        }
    }

    /// `show SERVICE`: the organization's token of it, with who connected it named from the
    /// organization's directory, whose failed read names nobody.
    pub(super) fn show(&self, target: &Stored) -> anyhow::Result<ExitCode> {
        let token = match self.find(target, "show")? {
            Ok(Subject::Token(token)) => *token,
            Ok(Subject::Grant(credential)) => return self.oauth().show(&credential),
            Err(exit) => return Ok(exit),
        };
        let names =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                Ok(integration_token::directory(api, self.organization))
            })?
            .unwrap_or_default();
        ListedToken::organization(token, self.organization, &names)
            .write_shown(self.api_url(), self.json)
    }

    /// The organization's tokens, its secrets and its OAuth credentials, which `list` prints
    /// after its connections. Each kind is read only where the deployment serves it. A
    /// deployment without the integration credential key holds no secret, which is no failure
    /// of the list. The organization's directory, which names who connected each, is read only
    /// for an organization that holds one, and once for the three lists. A failed read is the
    /// inner error.
    pub(super) fn listed(&self) -> anyhow::Result<Result<ListedCredentials, MemberGrantFailure>> {
        with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            let served = api.served_integrations()?;
            let tokens = match &served {
                Some(served) if !served.token_services.is_empty() => {
                    integration_token::every(api, self.owner())?
                }
                _ => Vec::new(),
            };
            let secrets = match integration_token::every_secret(api, self.owner()) {
                Err(MemberGrantFailure::ProviderUnavailable) => Vec::new(),
                secrets => secrets?,
            };
            let oauth = match &served {
                Some(served)
                    if !oauth::providers_for_organization(
                        api,
                        self.organization,
                        &served.providers,
                    )?
                    .is_empty() =>
                {
                    oauth::every(api, self.organization)?
                }
                _ => Vec::new(),
            };
            let directory = if tokens.is_empty() && secrets.is_empty() && oauth.is_empty() {
                BTreeMap::new()
            } else {
                integration_token::directory(api, self.organization)
            };
            Ok(ListedCredentials {
                tokens: Tokens::organization(tokens, self.organization, &directory),
                secrets: Tokens::organization(secrets, self.organization, &directory),
                oauth,
                directory,
            })
        })
    }

    /// `connect --secret KEY`: stores the organization's first secret under `name`; one it holds
    /// is refused with exit 2 before any value is read, naming `reconnect`.
    pub(super) fn connect_secret(
        &self,
        name: &str,
        from_file: Option<&std::path::Path>,
        expires_at: Option<&str>,
    ) -> CommandResult {
        let target = SecretTarget::Key(name.to_owned());
        let org = self.organization;
        self.store(
            integration_token::Stored::Secret {
                key: name,
                expires_at,
            },
            from_file,
        )
        .connect(
            |failure| self.secret_report(failure, &target),
            |held| {
                CommandFailure::with_exit_code(
                    anyhow!(
                        "the organization {org} already holds the secret {name}: {}\n\nStore the next \
                         version, keeping its ID:\n  {GROUP} reconnect --secret {name} --org {org}",
                        held.id
                    ),
                    ExitCode::UsageError,
                )
            },
        )
    }

    /// `reconnect --secret KEY`: stores the next version of the organization's secret, which
    /// keeps its ID.
    pub(super) fn reconnect_secret(
        &self,
        target: &SecretTarget,
        from_file: Option<&std::path::Path>,
        expires_at: Option<&str>,
    ) -> CommandResult {
        let secret = match self.find_secret(target, "reconnect")? {
            Ok(secret) => secret,
            Err(exit) => return Ok(exit),
        };
        self.store(
            integration_token::Stored::Secret {
                key: secret.name.as_str(),
                expires_at,
            },
            from_file,
        )
        .store(true, |failure| self.secret_report(failure, target))
    }

    /// `connect SERVICE`: stores the organization's first token of `service`, read from
    /// `from_file`, standard input or a prompt that does not echo; one the organization holds is
    /// refused with exit 2 before any token is read, naming `reconnect`.
    pub(super) fn connect(
        &self,
        service: &ServedTokenService,
        from_file: Option<&std::path::Path>,
    ) -> CommandResult {
        let name = service.name.as_str();
        let org = self.organization;
        self.store(integration_token::Stored::Service(service), from_file).connect(
            |failure| self.token_report(failure, name),
            |held| {
                CommandFailure::with_exit_code(
                    anyhow!(
                        "the organization {org} already holds a {name} token credential: {}\n\nStore a new \
                         token as its next version, which keeps its ID:\n  {GROUP} reconnect {name} --org {org}",
                        held.id
                    ),
                    ExitCode::UsageError,
                )
            },
        )
    }

    /// `reconnect SERVICE`: stores the next version of the organization's token of `service`,
    /// which keeps its ID. The caller has found the held token.
    pub(super) fn reconnect(
        &self,
        service: &str,
        from_file: Option<&std::path::Path>,
    ) -> CommandResult {
        let served = ServedTokenService {
            name: service.to_owned(),
            display_name: None,
        };
        self.store(integration_token::Stored::Service(&served), from_file)
            .store(true, |failure| self.token_report(failure, service))
    }

    fn store<'a>(
        &'a self,
        stored: integration_token::Stored<'a>,
        from_file: Option<&'a std::path::Path>,
    ) -> integration_token::Store<'a> {
        integration_token::Store {
            deployment: self.deployment,
            policy: self.policy,
            json: self.json,
            owner: self.owner(),
            slug: Some(self.organization),
            stored,
            from_file,
        }
    }

    /// `disconnect SERVICE --yes`: states what revoking a token does, then erases the
    /// organization's token of `service` from Cloud; it stays valid at the service.
    pub(super) fn disconnect(&self, target: &Stored) -> anyhow::Result<ExitCode> {
        let token = match self.find(target, "disconnect")? {
            Ok(Subject::Token(token)) => token,
            Ok(Subject::Grant(credential)) => return self.oauth().disconnect(&credential),
            Err(exit) => return Ok(exit),
        };
        match &token.name {
            IntegrationTokenName::Service(service) => confirmation::state(
                format_args!(
                    "Revoking {service} token credential {} of the organization {}:",
                    token.id, self.organization
                ),
                TOKEN_REVOKE,
            )?,
            IntegrationTokenName::Key(key) => confirmation::state(
                format_args!(
                    "Revoking secret {key} ({}) of the organization {}:",
                    token.id, self.organization
                ),
                SECRET_REVOKE,
            )?,
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate token credential revocation request key")?;
        let revoked =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                replayed(|| {
                    api.revoke_integration_token(self.owner(), token.kind(), &token.id, &key)
                })
            })?;
        match revoked {
            Ok(()) => integration_token::write_revoked(
                self.api_url(),
                &token,
                Some(self.organization),
                self.json,
            ),
            Err(failure) => self
                .report(&failure, target)
                .write(self.api_url(), self.json),
        }
    }
}

#[derive(Default)]
pub(super) struct ListedCredentials {
    pub(super) tokens: Tokens,
    pub(super) secrets: Tokens,
    pub(super) oauth: Vec<MemberGrant>,
    pub(super) directory: BTreeMap<String, String>,
}
