//! Organization OAuth credential consent and management.
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use clap::ValueEnum;
use useful_api::{
    CredentialAudience, HttpTransportPolicy, MEMBER_GRANT_PAGE, MemberGrant, MemberGrantApi,
    MemberGrantFailure, MemberGrantKind, MemberGrantProvider,
    OrganizationProviderCredentialAudience, ServedGrantProvider, ServedTokenService,
};
use useful_human_auth::Deployment;

use super::Runs;
use super::list::Provider;
use super::token::GROUP;
use crate::cli::account::grant::{
    Subject, authorize, browser,
    confirmation::{self, Kind, OAUTH_REVOKE, Statement, TOKEN_DEAUTHORIZE},
    consent::{Consent, ConsentProvider, Options, write_refusal},
    deauthorize, output, replayed, runner_choice,
};
use crate::cli::integration_token;
use crate::cli::paging::every_page;
use crate::cli::{
    ApiFailureReport, CommandFailure, CommandResult, HttpOptions, NoAuthenticationArgs,
    with_human_session_api,
};
use crate::exit_code::{ExitCode, OutcomeClass};

pub(super) const CONNECT_RUNS_HELP: &str = "Choose which runs can use the organization's OAuth credential: app for app runs (the default), or all for every run";
pub(super) const RECONNECT_RUNS_HELP: &str = "Choose which runs can use the organization's OAuth credential: app for app runs, or all for every run. Omit to keep its audience";

type Audience = OrganizationProviderCredentialAudience;
impl From<Runs> for Audience {
    fn from(runs: Runs) -> Self {
        match runs {
            Runs::App => Self::OrganizationProviderCredentialAudienceAppRuns,
            Runs::All => Self::OrganizationProviderCredentialAudienceAllRuns,
        }
    }
}

pub(super) fn refuse_option(option: &str, provider: &str) -> CommandFailure {
    CommandFailure::with_exit_code(
        anyhow!("{option} does not apply to {provider}"),
        ExitCode::UsageError,
    )
}

#[derive(Default)]
pub(super) struct Served {
    pub(super) providers: Vec<ServedGrantProvider>,
    pub(super) token_services: Vec<ServedTokenService>,
}

impl Served {
    pub(super) fn read(
        api: &MemberGrantApi,
        organization: &str,
        requested: &str,
    ) -> Result<Self, MemberGrantFailure> {
        let Some(served) = api.served_integrations()? else {
            return Ok(Self::default());
        };
        let providers = if served
            .token_services
            .iter()
            .any(|token| token.name == requested)
        {
            Vec::new()
        } else if let Some(provider) = served.providers.iter().find(|provider| {
            provider.name == requested
                && provider.organization_id.is_none()
                && is_configured_oauth(provider)
        }) {
            vec![provider.clone()]
        } else {
            providers_for_organization(api, organization, &served.providers)?
                .into_iter()
                .cloned()
                .collect()
        };
        Ok(Self {
            providers,
            token_services: served.token_services,
        })
    }

    pub(super) fn refuse(&self, provider: &str) -> CommandFailure {
        let oauth = Provider::ALL
            .iter()
            .map(|provider| provider.as_str())
            .chain(self.providers.iter().map(|served| served.name.as_str()))
            .collect::<Vec<_>>()
            .join(", ");
        let tokens = if self.token_services.is_empty() {
            "none".to_owned()
        } else {
            self.token_services
                .iter()
                .map(|served| served.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        CommandFailure::with_exit_code(
            anyhow!(
                "{provider} is unavailable as an OAuth provider or token service for the organization\n\nOAuth providers and integrations: {oauth}\nToken services: {tokens}"
            ),
            ExitCode::UsageError,
        )
    }
}

fn is_configured_oauth(provider: &ServedGrantProvider) -> bool {
    provider.kind == MemberGrantKind::ProviderCredentialKindOAuth
        && MemberGrantProvider::from_wire(&provider.name).is_none()
        && Provider::from_str(&provider.name, false).is_err()
}

/// The deployment's configured OAuth providers and those this organization owns.
pub(super) fn providers_for_organization<'a>(
    api: &MemberGrantApi,
    organization: &str,
    providers: &'a [ServedGrantProvider],
) -> Result<Vec<&'a ServedGrantProvider>, MemberGrantFailure> {
    let candidates: Vec<_> = providers
        .iter()
        .filter(|provider| is_configured_oauth(provider))
        .collect();
    let organization_id = if useful_support::valid_typed_id(organization, "org_")
        || candidates
            .iter()
            .all(|provider| provider.organization_id.is_none())
    {
        organization.to_owned()
    } else {
        api.organization_id(organization)?
    };
    Ok(candidates
        .into_iter()
        .filter(|provider| {
            provider
                .organization_id
                .as_deref()
                .is_none_or(|id| id == organization_id)
        })
        .collect())
}

pub(super) fn every(
    api: &MemberGrantApi,
    organization: &str,
) -> Result<Vec<MemberGrant>, MemberGrantFailure> {
    every_page(
        MemberGrantFailure::InvalidResponse {
            credential_rejected: false,
        },
        |cursor| {
            api.list_organization_provider_credentials(
                organization,
                Some(MEMBER_GRANT_PAGE),
                cursor,
            )
            .map(|page| (page.items, page.next_cursor))
        },
    )
}

pub(super) fn held(
    api: &MemberGrantApi,
    organization: &str,
    provider: &str,
) -> Result<Option<MemberGrant>, MemberGrantFailure> {
    Ok(every(api, organization)?
        .into_iter()
        .find(|credential| credential.provider == provider))
}

pub(super) fn not_held(organization: &str, provider: &str) -> ApiFailureReport {
    integration_token::not_held(
        &format!(
            "the organization {organization} holds no OAuth or token credential for {provider}"
        ),
        &format!("{GROUP} connect {provider} --org {organization}"),
    )
}

pub(super) fn report(
    api_url: &str,
    organization: &str,
    provider: &str,
    failure: &MemberGrantFailure,
) -> ApiFailureReport {
    match failure {
        MemberGrantFailure::Forbidden => ApiFailureReport::new(
            "forbidden",
            format!("! Only an owner of {organization} can manage its OAuth credentials."),
            format!("Ask an owner of {organization} to manage the {provider} credential."),
            OutcomeClass::Forbidden,
        ),
        MemberGrantFailure::GrantNotFound => not_held(organization, provider),
        MemberGrantFailure::AlreadyAuthorized | MemberGrantFailure::AuthorizationNotFound => {
            let (outcome, summary) = if matches!(failure, MemberGrantFailure::AlreadyAuthorized) {
                (
                    "already_authorized",
                    "This credential is already authorized for that runner.",
                )
            } else {
                (
                    "authorization_not_found",
                    "That runner holds no authorization for this credential.",
                )
            };
            ApiFailureReport::new(
                outcome,
                summary,
                format!(
                    "Show the credential's authorizations:\n  {GROUP} show {provider} --org {organization}"
                ),
                OutcomeClass::GeneralFailure,
            )
        }
        _ => output::report(api_url, failure),
    }
}

pub(super) struct ConsentOptions {
    pub(super) json: bool,
    pub(super) http: HttpOptions,
    pub(super) no_wait: bool,
    timeout: Option<Duration>,
}

impl ConsentOptions {
    pub(super) fn new(
        options: super::linear::Options,
        no_wait: bool,
        timeout: Option<Duration>,
    ) -> Self {
        Self {
            json: options.json,
            http: options.http,
            no_wait,
            timeout,
        }
    }

    fn run(
        self,
        deployment: &Deployment,
        organization: &str,
        provider: ConsentProvider<'_>,
        audience: Audience,
    ) -> CommandResult {
        Consent {
            provider,
            open: browser::available(|name| std::env::var_os(name)),
            no_wait: self.no_wait,
            timeout: self.timeout,
            options: Options::new(self.json, NoAuthenticationArgs::default(), self.http),
        }
        .run_designated(deployment, organization, audience)
    }

    fn held(
        &self,
        deployment: &Deployment,
        organization: &str,
        provider: &str,
    ) -> anyhow::Result<Result<Option<MemberGrant>, MemberGrantFailure>> {
        with_human_session_api(
            deployment,
            self.http.transport_policy(),
            |api: &MemberGrantApi| held(api, organization, provider),
        )
    }

    fn refuse(
        &self,
        deployment: &Deployment,
        organization: &str,
        provider: &str,
        failure: &MemberGrantFailure,
    ) -> CommandResult {
        let api_url = deployment.fingerprint().api_url();
        Ok(write_refusal(
            api_url,
            None,
            &report(api_url, organization, provider, failure),
            self.json,
        )?)
    }
}

pub(super) fn connect(
    deployment: &Deployment,
    organization: &str,
    provider: &ServedGrantProvider,
    runs: Runs,
    options: ConsentOptions,
) -> CommandResult {
    let name = &provider.name;
    match options.held(deployment, organization, name)? {
        Ok(Some(credential)) => {
            return Err(CommandFailure::with_exit_code(
                anyhow!(
                    "the organization {organization} already holds a {name} OAuth credential: {}\n\nReplace it with another consent:\n  {GROUP} reconnect {name} --org {organization}",
                    credential.id
                ),
                ExitCode::UsageError,
            ));
        }
        Ok(None) => {}
        Err(failure) => return options.refuse(deployment, organization, name, &failure),
    }
    options.run(
        deployment,
        organization,
        ConsentProvider {
            name,
            title: provider.display_name.as_deref().unwrap_or(name),
            organization_id: provider.organization_id.as_deref(),
            reconnects: None,
        },
        runs.into(),
    )
}

pub(super) fn reconnect(
    deployment: &Deployment,
    organization: &str,
    provider: &str,
    runs: Option<Runs>,
    from_file: bool,
    options: ConsentOptions,
) -> CommandResult {
    let credential = match options.held(deployment, organization, provider)? {
        Ok(Some(credential)) => credential,
        Ok(None) => {
            return Ok(write_refusal(
                deployment.fingerprint().api_url(),
                None,
                &not_held(organization, provider),
                options.json,
            )?);
        }
        Err(failure) => return options.refuse(deployment, organization, provider, &failure),
    };
    if from_file {
        return Err(refuse_option("--from-file", provider));
    }
    let runs = runs.unwrap_or(match credential.audience {
        CredentialAudience::CredentialAudienceAllRuns => Runs::All,
        _ => Runs::App,
    });
    options.run(
        deployment,
        organization,
        ConsentProvider {
            name: provider,
            title: provider,
            organization_id: credential.organization_id.as_deref(),
            reconnects: Some(&credential.id),
        },
        runs.into(),
    )
}

const AUTHORIZE: Statement = Statement(&[
    (
        Kind::OrgOAuth(CredentialAudience::CredentialAudienceAppRuns),
        &[
            "only assignments on this runner for the organization's app runs can be issued the token",
        ],
    ),
    (
        Kind::OrgOAuth(CredentialAudience::CredentialAudienceAllRuns),
        &[
            "assignments on this runner for the organization's app runs can be issued the token",
            "assignments on this runner for a member's run can also be issued it when the member holds no credential of their own at the provider",
        ],
    ),
]);

pub(super) struct Management<'a> {
    pub(super) deployment: &'a Deployment,
    pub(super) policy: HttpTransportPolicy,
    pub(super) json: bool,
    pub(super) organization: &'a str,
}

#[derive(Clone, Copy)]
pub(super) enum AuthorizationChange {
    Authorize,
    Deauthorize,
}

impl AuthorizationChange {
    fn leaf(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Deauthorize => "deauthorize",
        }
    }
}

impl Management<'_> {
    pub(super) fn show(&self, credential: &MemberGrant) -> anyhow::Result<ExitCode> {
        let directory =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                Ok(integration_token::directory(api, self.organization))
            })?
            .unwrap_or_default();
        output::GrantView::organization(credential, &directory, true)
            .write_shown(self.api_url(), self.json)
    }

    pub(super) fn disconnect(&self, credential: &MemberGrant) -> anyhow::Result<ExitCode> {
        confirmation::state(
            format_args!(
                "Revoking {} OAuth credential {} of the organization {}:",
                credential.provider, credential.id, self.organization
            ),
            OAUTH_REVOKE,
        )?;
        let key = useful_support::generate_idempotency_key()
            .context("generate OAuth credential revocation request key")?;
        let revoked =
            with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                replayed(|| {
                    api.revoke_organization_provider_credential(
                        self.organization,
                        &credential.id,
                        &key,
                    )
                })
            })?;
        match revoked {
            Ok(()) => output::write_revoke(self.api_url(), credential, None, self.json),
            Err(failure) => self.refuse(&credential.provider, &failure),
        }
    }

    pub(super) fn change_authorization(
        &self,
        change: AuthorizationChange,
        subject: Subject,
        named: Option<&str>,
        asks: bool,
    ) -> anyhow::Result<ExitCode> {
        let Subject::Grant(credential) = &subject else {
            return Err(anyhow!("expected an organization OAuth credential grant"));
        };
        let example = |runner: &str| {
            format!(
                "{GROUP} {} {} --runner {runner} --org {} --yes",
                change.leaf(),
                credential.provider,
                self.organization,
            )
        };
        let holder = Some(subject.holder());
        let runners = || match change {
            AuthorizationChange::Authorize => {
                runner_choice::in_organization(self.deployment, self.policy, self.organization)
            }
            AuthorizationChange::Deauthorize => {
                runner_choice::authorized(self.deployment, self.policy, &subject)
            }
        };
        let Some(named) = named else {
            let offer = match change {
                AuthorizationChange::Authorize => runner_choice::unauthorized(runners(), |id| {
                    credential
                        .authorizations
                        .iter()
                        .any(|authorization| authorization.runner_id.as_deref() == Some(id))
                })?,
                AuthorizationChange::Deauthorize => runner_choice::to_deauthorize(runners())?,
            };
            let action = match change {
                AuthorizationChange::Authorize => "to authorize for",
                AuthorizationChange::Deauthorize => "whose authorization to end for",
            };
            return runner_choice::refuse(
                self.deployment,
                self.json,
                offer,
                holder,
                GROUP,
                &format!("{action} {}", subject.named()),
                example,
            );
        };
        let runner = match runner_choice::resolve(
            self.deployment,
            self.json,
            output::Family::Document,
            named,
            holder,
            runners,
            example,
        )? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        match change {
            AuthorizationChange::Authorize => confirmation::state(
                format_args!(
                    "Authorizing runner {} for {}:",
                    runner.named,
                    subject.named()
                ),
                AUTHORIZE.of(Kind::OrgOAuth(credential.audience)),
            )?,
            AuthorizationChange::Deauthorize => confirmation::state(
                format_args!(
                    "Ending runner {}'s authorization for {}:",
                    runner.named,
                    subject.named()
                ),
                TOKEN_DEAUTHORIZE,
            )?,
        }
        let action = match change {
            AuthorizationChange::Authorize => "To authorize the runner",
            AuthorizationChange::Deauthorize => "To end the runner's authorization",
        };
        if let Err(exit) = confirmation::go_on_or_refuse(asks, self.json, action, &example(named))?
        {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate OAuth credential authorization request key")?;
        match change {
            AuthorizationChange::Authorize => {
                let made = with_human_session_api(
                    self.deployment,
                    self.policy,
                    |api: &MemberGrantApi| {
                        replayed(|| {
                            api.authorize_organization_provider_credential_runner(
                                self.organization,
                                &credential.id,
                                &runner.id,
                                &key,
                            )
                        })
                    },
                )?;
                match made {
                    Ok(made) => authorize::write(
                        self.api_url(),
                        &subject,
                        &authorize::Made::Grant(made),
                        self.json,
                    ),
                    Err(failure) => self.refuse(&credential.provider, &failure),
                }
            }
            AuthorizationChange::Deauthorize => {
                let Some(authorization) = credential
                    .authorizations
                    .iter()
                    .find(|authorization| authorization.runner_id.as_deref() == Some(&runner.id))
                else {
                    return self.refuse(
                        &credential.provider,
                        &MemberGrantFailure::AuthorizationNotFound,
                    );
                };
                let ended = with_human_session_api(
                    self.deployment,
                    self.policy,
                    |api: &MemberGrantApi| {
                        replayed(|| {
                            api.revoke_organization_provider_credential_authorization(
                                self.organization,
                                &credential.id,
                                &authorization.id,
                                &key,
                            )
                        })
                    },
                )?;
                match ended {
                    Ok(()) => deauthorize::write(
                        self.api_url(),
                        &subject,
                        &runner.id,
                        (authorization.id.clone(), None),
                        self.json,
                    ),
                    Err(failure) => self.refuse(&credential.provider, &failure),
                }
            }
        }
    }

    fn api_url(&self) -> &str {
        self.deployment.fingerprint().api_url()
    }

    pub(super) fn refuse(
        &self,
        provider: &str,
        failure: &MemberGrantFailure,
    ) -> anyhow::Result<ExitCode> {
        report(self.api_url(), self.organization, provider, failure)
            .write(self.api_url(), self.json)
    }
}
