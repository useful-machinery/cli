//! The organization's token of a token service and its secrets, as `useful org credential` acts
//! on them, and the fall-through to its OAuth credential for a name that is no token it holds: connected and reconnected through `integration_token`, shown and listed with who
//! connected each named from the organization's directory, authorized for a runner of the
//! organization, alone or with every token credential and secret of the organization, and
//! disconnected. Each is read and sent
//! under the member's session, which Cloud admits for an owner alone; a service API key
//! reaches none of them.

use std::collections::BTreeMap;
use std::io::{self, Write as _};

use anyhow::{Context as _, anyhow};
use useful_api::{
    CredentialAuthorizationTarget, HttpTransportPolicy, IntegrationToken, IntegrationTokenKind,
    IntegrationTokenName, IntegrationTokenOwner, MemberGrant, MemberGrantApi, MemberGrantFailure,
    RunnerPool, ServedTokenService,
};
use useful_human_auth::Deployment;

use super::authorize::{Leaf, POOL_AUTHORIZE, POOL_TOKEN_DEAUTHORIZE, named_pool};
use super::oauth::{self, AuthorizationChange};
use crate::cli::account::grant::authorization::{EndedTarget, Holder, write_deauthorized};
use crate::cli::account::grant::confirmation::{
    self, SECRET_DEAUTHORIZE, SECRET_REVOKE, Stated, TOKEN_DEAUTHORIZE, TOKEN_REVOKE,
};
use crate::cli::account::grant::output::{self as grant_output, Family};
use crate::cli::account::grant::{Subject, authorize, deauthorize, replayed, runner_choice};
use crate::cli::integration_token::{self, ListedToken, SecretTarget, Tokens};
use crate::cli::{
    ApiFailureReport, CommandFailure, CommandResult, PrincipalAuthenticationArgs,
    PrincipalAuthenticationKind, with_human_session_api,
};
use crate::exit_code::{ExitCode, OutcomeClass};

/// The command group of the organization's integrations, which a remedy names.
pub(super) const GROUP: &str = "useful org credential";

/// Who can use the organization's token once a runner is authorized for it.
pub(super) const ORG_TOKEN_AUTHORIZE: &[&str] = &[
    "an eligible run of the organization on the runner can be issued the token when a workflow \
     declares, with side org or any, the service or, for a coding agent's API key, the coding agent",
    "only steps in a workflow that declares the matching service or coding agent receive the \
     organization's token",
];

/// Who can use the organization's secret once a runner is authorized for it.
pub(super) const ORG_SECRET_AUTHORIZE: &[&str] = &[
    "an eligible run of the organization on the runner can be issued the secret when a workflow \
     requires its key with side org or any",
    "only steps in a workflow requiring the key receive the organization's secret",
];

/// What a leaf names of the organization's stored credentials: its token of a token service, or
/// one of its secrets.
#[derive(Clone, Debug)]
pub(super) enum Stored {
    Service(String),
    Secret(SecretTarget),
}

impl Stored {
    /// How a command line names it.
    pub(super) fn argument(&self) -> String {
        match self {
            Self::Service(service) => service.clone(),
            Self::Secret(secret) => secret.argument(),
        }
    }
}

/// Refuses a service API key for what only a member's session reaches: the organization's
/// tokens, its secrets and its connection authorizations, exit 2 before any request.
pub(super) fn member_session(
    authentication: &PrincipalAuthenticationArgs,
    what: &str,
) -> Result<(), CommandFailure> {
    match authentication.kind() {
        PrincipalAuthenticationKind::HumanSession => Ok(()),
        PrincipalAuthenticationKind::ServiceApiKey => Err(CommandFailure::with_exit_code(
            anyhow!(
                "--api-key-file does not apply to {what}\n\nUse your own human session to manage the \
                 organization's OAuth credentials, token credentials, secrets and integration \
                 authorizations. Run the command without --api-key-file."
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
    /// of and the refusals that name the token's authorizations, each with a remedy that
    /// names the organization; any other as a grant's.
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
        let shown =
            format!("Show the secret's authorizations:\n  {GROUP} show {argument} --org {org}");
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
            MemberGrantFailure::IntegrationTokenAlreadyAuthorized => refused(
                "already_authorized",
                "error: this secret is already authorized for that runner".to_owned(),
                shown,
            ),
            MemberGrantFailure::IntegrationTokenAuthorizationNotFound => refused(
                "authorization_not_found",
                "error: that runner holds no authorization of this secret".to_owned(),
                shown,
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
        let shown = format!(
            "Show the token credential's authorizations:\n  {GROUP} show {service} --org {org}"
        );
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
            MemberGrantFailure::RunnerPoolNotFound => refused(
                "runner_pool_not_found",
                format!("error: runner pool not found in the organization {org}"),
                format!("List the organization's pools:\n  useful runner pool list --org {org}"),
            ),
            MemberGrantFailure::IntegrationTokenAlreadyAuthorized => refused(
                "already_authorized",
                "error: this token credential is already authorized for the selected runner or pool".to_owned(),
                shown,
            ),
            MemberGrantFailure::IntegrationTokenAuthorizationNotFound => refused(
                "authorization_not_found",
                "error: there is no authorization of this token credential for the selected runner or pool".to_owned(),
                shown,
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
                         version, keeping its ID and authorizations:\n  {GROUP} reconnect --secret {name} --org {org}",
                        held.id
                    ),
                    ExitCode::UsageError,
                )
            },
        )
    }

    /// `reconnect --secret KEY`: stores the next version of the organization's secret, which
    /// keeps its ID and its authorizations.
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
                         token as its next version, which keeps its ID and the runners it is \
                         authorized for:\n  {GROUP} reconnect {name} --org {org}",
                        held.id
                    ),
                    ExitCode::UsageError,
                )
            },
        )
    }

    /// `reconnect SERVICE`: stores the next version of the organization's token of `service`,
    /// which keeps its ID and its authorizations. The caller has found the held token.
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

    /// Authorizes or deauthorizes the organization's token for the selected pool.
    pub(super) fn act_on_pool(
        &self,
        target: &Stored,
        pool: &RunnerPool,
        leaf: Leaf,
        asks: bool,
    ) -> anyhow::Result<ExitCode> {
        let token = match self.find(target, leaf.name())? {
            Ok(Subject::Token(token)) => token,
            Ok(Subject::Grant(credential)) => {
                writeln!(
                    io::stderr().lock(),
                    "error: an OAuth credential is authorized for a runner, not for a pool\n\nName \
                     the runner:\n  {GROUP} {} {} --runner RUNNER --org {} --yes",
                    leaf.name(),
                    credential.provider,
                    self.organization
                )?;
                return Ok(ExitCode::UsageError);
            }
            Err(exit) => return Ok(exit),
        };
        let named = named_pool(pool);
        let report = |failure: &MemberGrantFailure| {
            self.report(failure, target)
                .write(self.api_url(), self.json)
        };
        let selection = match leaf {
            Leaf::Authorize => {
                confirmation::state(
                    format_args!(
                        "Authorizing pool {named} for {} token credential {} of {}:",
                        token.name.as_str(),
                        token.id,
                        self.organization
                    ),
                    &[
                        POOL_AUTHORIZE,
                        "an eligible run of the organization on a runner in the pool can be issued the token when a workflow declares, with side org or any, the service or, for a coding agent's API key, the coding agent",
                        ORG_TOKEN_AUTHORIZE[1],
                    ],
                )?;
                None
            }
            Leaf::Deauthorize => {
                let Some(authorization) = token.authorizations.iter().find(|authorization| {
                    authorization.runner_pool_id.as_deref() == Some(pool.id.as_str())
                }) else {
                    return report(&MemberGrantFailure::IntegrationTokenAuthorizationNotFound);
                };
                confirmation::state(
                    format_args!(
                        "Ending pool {named}'s authorization for {} token credential {} of {}:",
                        token.name.as_str(),
                        token.id,
                        self.organization
                    ),
                    POOL_TOKEN_DEAUTHORIZE,
                )?;
                Some(authorization.id.as_str())
            }
        };
        if let Err(exit) = confirmation::go_on(asks)? {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate token credential authorization request key")?;
        if let Some(id) = selection {
            let ended =
                with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                    replayed(|| {
                        api.deauthorize_integration_token(
                            self.owner(),
                            token.kind(),
                            &token.id,
                            id,
                            &key,
                        )
                    })
                })?;
            return match ended {
                Ok(()) => write_deauthorized(
                    self.api_url(),
                    Holder::IntegrationToken(&token.id),
                    id,
                    EndedTarget::CredentialPool {
                        runner_pool_id: &pool.id,
                        runner_pool_name: &pool.name,
                    },
                    self.json,
                ),
                Err(failure) => report(&failure),
            };
        }
        let made = with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            replayed(|| {
                api.authorize_integration_token(
                    self.owner(),
                    token.kind(),
                    &token.id,
                    CredentialAuthorizationTarget::Pool(&pool.id),
                    &key,
                )
            })
        })?;
        match made {
            Ok(made) => authorize::write(
                self.api_url(),
                &Subject::Token(token),
                &authorize::Made::Token(made),
                self.json,
            ),
            Err(failure) => report(&failure),
        }
    }

    /// The command line of `leaf` for the token of `service` and `runner`.
    fn command_line(&self, leaf: &str, target: &Stored, runner: &str) -> String {
        format!(
            "{GROUP} {leaf} {} --runner {runner} --org {} --yes",
            target.argument(),
            self.organization
        )
    }

    /// `authorize SERVICE --runner RUNNER`: authorizes the runner `runner` names, an ID or a name
    /// among the organization's runners, for the organization's token of `service`, stating who
    /// can use it and asking first where `asks`. Given no runner it names the organization's
    /// runners the token is not authorized for, and exits 2.
    pub(super) fn authorize<C: Stated>(
        &self,
        target: &Stored,
        runner: Option<&str>,
        asks: bool,
    ) -> anyhow::Result<ExitCode> {
        let subject = match self.find(target, "authorize")? {
            Ok(subject @ Subject::Token(_)) => subject,
            Ok(subject @ Subject::Grant(_)) => {
                return self.oauth().change_authorization(
                    AuthorizationChange::Authorize,
                    subject,
                    runner,
                    asks,
                );
            }
            Err(exit) => return Ok(exit),
        };
        // The caller left a named credential's confirmation until it was read.
        if matches!(target, Stored::Service(_))
            && let Err(exit) = confirmation::asks::<C>(!asks, self.json)?
        {
            return Ok(exit);
        }
        let example = |runner_id: &str| self.command_line("authorize", target, runner_id);
        let holder = Some(subject.holder());
        let Some(named) = runner else {
            let offer = runner_choice::to_authorize(self.deployment, self.policy, &subject)?;
            return runner_choice::refuse(
                self.deployment,
                self.json,
                offer,
                holder,
                GROUP,
                &format!("to authorize for {}", subject.named()),
                example,
            );
        };
        let runner = match runner_choice::resolve(
            self.deployment,
            self.json,
            Family::Document,
            named,
            holder,
            || runner_choice::authorizable(self.deployment, self.policy, &subject),
            example,
        )? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        confirmation::state(
            format_args!(
                "Authorizing runner {} for {}:",
                runner.named,
                subject.named()
            ),
            match subject.token_kind() {
                Some(IntegrationTokenKind::Secret) => ORG_SECRET_AUTHORIZE,
                _ => ORG_TOKEN_AUTHORIZE,
            },
        )?;
        if let Err(exit) = confirmation::go_on(asks)? {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate token credential authorization request key")?;
        let made = with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            authorize::authorize(api, self.owner(), &subject, &runner.id, &key)
        })?;
        match made {
            Ok(made) => authorize::write(self.api_url(), &subject, &made, self.json),
            Err(failure) => self
                .report(&failure, target)
                .write(self.api_url(), self.json),
        }
    }

    /// `authorize --all --runner RUNNER`: authorizes the runner for every token of the
    /// organization, and for no connection. The tokens are read first: an organization that
    /// holds none is `credential_not_found`. Given no runner it names the organization's runners
    /// and exits 2.
    pub(super) fn authorize_all(
        &self,
        runner: Option<&str>,
        asks: bool,
    ) -> anyhow::Result<ExitCode> {
        let org = self.organization;
        let example = |runner_id: &str| {
            format!("{GROUP} authorize --all --runner {runner_id} --org {org} --yes")
        };
        let every = format!("every token credential and secret of the organization {org}");
        // The tokens first: an organization that holds none is told so before any runner is
        // named, stated or asked about.
        let read = with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
            let mut stored = integration_token::every(api, self.owner())?;
            stored.extend(integration_token::every_secret(api, self.owner())?);
            Ok(stored)
        })?;
        let all = Stored::Service("SERVICE".to_owned());
        let subjects: Vec<_> = match read {
            Ok(tokens) if tokens.is_empty() => {
                return ApiFailureReport::new(
                    "credential_not_found",
                    format!("error: the organization {org} holds no token credential or secret"),
                    format!(
                        "Connect one for it first:\n  {GROUP} connect SERVICE --org {org}\n  \
                         {GROUP} connect --secret KEY --org {org}"
                    ),
                    OutcomeClass::GeneralFailure,
                )
                .write(self.api_url(), self.json);
            }
            Ok(tokens) => tokens
                .into_iter()
                .map(|token| Subject::Token(Box::new(token)))
                .collect(),
            Err(failure) => {
                return self.report(&failure, &all).write(self.api_url(), self.json);
            }
        };
        let Some(named) = runner else {
            let offer = runner_choice::to_authorize_all(runner_choice::in_organization(
                self.deployment,
                self.policy,
                org,
            ))?;
            return runner_choice::refuse(
                self.deployment,
                self.json,
                offer,
                None,
                GROUP,
                &format!("to authorize for {every}"),
                example,
            );
        };
        let runner = match runner_choice::resolve(
            self.deployment,
            self.json,
            Family::Document,
            named,
            None,
            || runner_choice::in_organization(self.deployment, self.policy, org),
            example,
        )? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        let holds = |kind| {
            subjects
                .iter()
                .any(|subject: &Subject| subject.token_kind() == Some(kind))
        };
        let mut statement = Vec::new();
        if holds(IntegrationTokenKind::Service) {
            statement.extend_from_slice(ORG_TOKEN_AUTHORIZE);
        }
        if holds(IntegrationTokenKind::Secret) {
            statement.extend_from_slice(ORG_SECRET_AUTHORIZE);
        }
        confirmation::state(
            format_args!("Authorizing runner {} for {every}:", runner.named),
            &statement,
        )?;
        if let Err(exit) = confirmation::go_on(asks)? {
            return Ok(exit);
        }
        authorize::authorize_every(
            self.deployment,
            self.policy,
            self.json,
            self.owner(),
            &subjects,
            &runner.id,
            |failure| self.report(failure, &all),
        )
    }

    /// `deauthorize SERVICE --runner RUNNER`: ends the authorization of the runner `runner`
    /// names, an ID or a name among the runners the token is authorized for, stating that it is
    /// issued the token no more and asking first where `asks`. Given no runner it names those
    /// runners and exits 2.
    pub(super) fn deauthorize(
        &self,
        target: &Stored,
        runner: Option<&str>,
        asks: bool,
    ) -> anyhow::Result<ExitCode> {
        let subject = match self.find(target, "deauthorize")? {
            Ok(subject @ Subject::Token(_)) => subject,
            Ok(subject @ Subject::Grant(_)) => {
                return self.oauth().change_authorization(
                    AuthorizationChange::Deauthorize,
                    subject,
                    runner,
                    asks,
                );
            }
            Err(exit) => return Ok(exit),
        };
        let example = |runner_id: &str| self.command_line("deauthorize", target, runner_id);
        let holder = Some(subject.holder());
        let Some(named) = runner else {
            let offer = runner_choice::to_deauthorize(runner_choice::authorized(
                self.deployment,
                self.policy,
                &subject,
            ))?;
            return runner_choice::refuse(
                self.deployment,
                self.json,
                offer,
                holder,
                GROUP,
                &format!("whose authorization for {} to end", subject.named()),
                example,
            );
        };
        let runner = match runner_choice::resolve(
            self.deployment,
            self.json,
            Family::Document,
            named,
            holder,
            || runner_choice::authorized(self.deployment, self.policy, &subject),
            example,
        )? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        confirmation::state(
            format_args!(
                "Ending runner {}'s authorization for {}:",
                runner.named,
                subject.named()
            ),
            match subject.token_kind() {
                Some(IntegrationTokenKind::Secret) => SECRET_DEAUTHORIZE,
                _ => TOKEN_DEAUTHORIZE,
            },
        )?;
        if let Err(exit) = confirmation::go_on(asks)? {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate token credential deauthorization request key")?;
        let ended =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                deauthorize::deauthorize(api, self.owner(), &subject, &runner.id, &key)
            })?;
        match ended {
            Ok(ended) => deauthorize::write(self.api_url(), &subject, &runner.id, ended, self.json),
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
