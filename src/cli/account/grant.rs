//! `useful account credential`: what Useful Machinery may do as the member at other providers, a
//! grant of either kind over the grants resource, and the member's token of a token service or
//! stored secret, which a leaf reaches through `integration_token`. The resources admit only active humans, so
//! every leaf takes a human session only.

mod accounts;
pub(in crate::cli) mod binding;
pub(in crate::cli) mod browser;
pub(super) mod codex_login;
pub(in crate::cli) mod confirmation;
pub(in crate::cli) mod consent;
mod create;
mod list;
pub(super) mod material;
mod organization;
pub(in crate::cli) mod output;
mod program;
pub(in crate::cli) mod projection;
mod reconnect;
mod replacement;
pub(super) mod revoke;
pub(in crate::cli) mod runner_choice;
pub(in crate::cli) mod runner_supply;
mod show;
mod sign_in;

use crate::cli::{
    CommandFailure,
    context::{self, OrgArgs},
};
use clap::{Args, Subcommand};

use super::super::integration_token::{self, SecretTarget};
use crate::exit_code::ExitCode;
use useful_api::{
    CredentialOwner, GrantApi, GrantFailure, IntegrationToken, IntegrationTokenKind,
    IntegrationTokenName, IntegrationTokenOwner, MEMBER_GRANT_PAGE, MemberGrant, MemberGrantApi,
    MemberGrantFailure, MemberGrantKind, MemberGrantProvider, MemberGrantState, RunnerSignIn,
    ServedGrantProvider, ServedTokenService,
};
use useful_human_auth::Deployment;

use confirmation::Stated;

pub(in crate::cli) use create::host_supplies;

pub(super) const ABOUT: &str = "Manage what Useful Machinery may do as you at other providers";

/// An organization owner can widen the GitHub App installation's audience to serve member
/// runs. The consent report, the `connect --workflow` plan and the GitHub sign-in steps
/// offer this choice when the member's sign-in is missing, failed or unavailable.
const ACT_AS_GITHUB_APP: &str = "useful org credential reconnect github --runs all";

/// [`ACT_AS_GITHUB_APP`] where `provider` is `github`, and nothing for any other provider.
fn github_app_alternative(provider: &str) -> Option<&'static str> {
    (provider == "github").then_some(ACT_AS_GITHUB_APP)
}

// The grants resource admits only active humans, so these leaves take no service API key.
type Options =
    super::super::CommonArgs<super::super::GrantJson, super::super::NoAuthenticationArgs>;

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(subcommand)]
    command: Option<GrantCommand>,
}

#[derive(Debug, Subcommand)]
enum GrantCommand {
    #[command(about = create::ABOUT)]
    Connect(create::Command),
    #[command(about = revoke::ABOUT)]
    Disconnect(revoke::Command),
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
            &["account", "credential"],
            "configure Useful Machinery credential access",
            |command, deployment| match command {
                GrantCommand::Connect(command) => command.run(deployment),
                GrantCommand::List(command) => command.run(deployment).map_err(Into::into),
                GrantCommand::Reconnect(command) => command.run(deployment),
                GrantCommand::Disconnect(command) => command.run(deployment),
                GrantCommand::Show(command) => command.run(deployment),
            },
        )
    }
}

impl super::super::HumanSessionApi for MemberGrantApi {
    type Failure = MemberGrantFailure;
    type BuildError = useful_api::MemberGrantApiError;

    fn build(
        api_url: &str,
        token: &str,
        policy: useful_api::HttpTransportPolicy,
    ) -> Result<Self, Self::BuildError> {
        Self::new(api_url, token, policy)
    }

    fn credential_rejected(failure: &MemberGrantFailure) -> bool {
        failure.credential_rejected()
    }

    fn unauthenticated() -> MemberGrantFailure {
        MemberGrantFailure::Unauthenticated
    }

    fn unreachable(category: useful_api::UnreachableCategory) -> MemberGrantFailure {
        MemberGrantFailure::Unreachable { category }
    }
}

// The OAuth grant routes, which the consent and a grant's uses read.
impl super::super::HumanSessionApi for GrantApi {
    type Failure = GrantFailure;
    type BuildError = useful_api::GrantApiError;

    fn build(
        api_url: &str,
        token: &str,
        policy: useful_api::HttpTransportPolicy,
    ) -> Result<Self, Self::BuildError> {
        Self::new(api_url, token, policy)
    }

    fn credential_rejected(failure: &GrantFailure) -> bool {
        failure.credential_rejected()
    }

    fn unauthenticated() -> GrantFailure {
        GrantFailure::Unauthenticated
    }

    fn unreachable(category: useful_api::UnreachableCategory) -> GrantFailure {
        GrantFailure::Unreachable { category }
    }
}

/// Runs `f` against the grants resource with the signed-in human session, refreshing a
/// rejected session once.
fn with_api<T, F: super::super::JsonOutputKind>(
    deployment: &Deployment,
    options: &super::super::CommonArgs<F, super::super::NoAuthenticationArgs>,
    f: impl FnMut(&MemberGrantApi) -> Result<T, MemberGrantFailure>,
) -> anyhow::Result<Result<T, MemberGrantFailure>> {
    super::super::with_human_session_api(deployment, options.http.transport_policy(), f)
}

const CLAUDE_CODE: &str = MemberGrantProvider::GrantProviderClaudeCode.as_str();
const CODEX: &str = MemberGrantProvider::GrantProviderCodex.as_str();

const GRANT_HELP: &str = "Provider you hold one credential of, a credential's ID including itk_ for secrets and rsi_ for runner sign-ins, or a token service you hold a credential for";
// As the `useful runner` commands word a runner they take by ID or name.
pub(in crate::cli) const RUNNER_HELP: &str = "Runner ID or exact name";

/// A grant as a command names it: its ID, `pgr_` for an OAuth grant and `agl_` for a native
/// one, or the wire name of a provider the member holds one grant of, which is any provider
/// id or `claude_code`.
#[derive(Clone, Debug)]
enum GrantArg {
    Id(String),
    Provider(String),
    Secret(SecretTarget),
    RunnerSignIn(String),
}

impl GrantArg {
    fn claude_code(&self) -> bool {
        matches!(self, Self::Provider(provider) if provider == CLAUDE_CODE)
    }

    fn runner_sign_in(&self) -> bool {
        self.claude_code() || matches!(self, Self::RunnerSignIn(_))
    }

    /// The token service the name can name: a provider name that is no built-in provider's,
    /// which a token service's never is.
    fn token_service(&self) -> Option<&str> {
        match self {
            Self::Provider(name) if MemberGrantProvider::from_wire(name).is_none() => Some(name),
            Self::Id(_) | Self::Provider(_) | Self::Secret(_) | Self::RunnerSignIn(_) => None,
        }
    }

    /// Whether the grant named is a native one, as its name alone tells: an `agl_` ID, or a
    /// coding agent's provider.
    fn native(&self) -> bool {
        match self {
            Self::Id(id) => id.starts_with("agl_"),
            Self::Secret(_) | Self::RunnerSignIn(_) => false,
            Self::Provider(provider) => {
                MemberGrantProvider::from_wire(provider).is_some_and(|provider| {
                    provider.kind() == MemberGrantKind::ProviderCredentialKindNative
                })
            }
        }
    }
}

/// The argument a leaf looks up, with a named organization only for a provider name other
/// than Claude Code's, whose sign-ins belong to runners.
struct CredentialSelection<'a> {
    name: &'a GrantArg,
    organization: Option<String>,
}

impl<'a> CredentialSelection<'a> {
    fn new(name: &'a GrantArg, org: &OrgArgs) -> Result<Self, CommandFailure> {
        let organization = if matches!(name, GrantArg::Provider(_)) && !name.claude_code() {
            org.named_in_process()?.map(|named| named.organization)
        } else {
            None
        };
        Ok(Self { name, organization })
    }
}

fn parse_grant(value: &str) -> Result<GrantArg, String> {
    if useful_support::valid_typed_id(value, "itk_") {
        return Ok(GrantArg::Secret(SecretTarget::Id(value.to_owned())));
    }
    if useful_support::valid_typed_id(value, "rsi_") {
        return Ok(GrantArg::RunnerSignIn(value.to_owned()));
    }
    if useful_support::valid_typed_id(value, "pgr_")
        || useful_support::valid_typed_id(value, "agl_")
    {
        return Ok(GrantArg::Id(value.to_owned()));
    }
    if useful_api::valid_provider_id(value) || value == CLAUDE_CODE {
        return Ok(GrantArg::Provider(value.to_owned()));
    }
    Err(
        "credential must be an exact pgr_, agl_, itk_ or rsi_ identifier, as useful account credential list prints it, or a \
         provider name: claude_code, or a lowercase letter followed by at most 62 lowercase \
         letters, digits, dots and hyphens, such as github"
            .to_owned(),
    )
}

/// What a command acts on: the secret `--secret KEY` names where given, else `CREDENTIAL`.
fn selected(grant: Option<GrantArg>, secret: Option<String>) -> Option<GrantArg> {
    secret
        .map(|key| GrantArg::Secret(SecretTarget::Key(key)))
        .or(grant)
}

fn check_sign_in_runner(name: &GrantArg, runner: Option<&str>) -> Result<(), CommandFailure> {
    if runner.is_some() && !name.claude_code() {
        return Err(CommandFailure::with_exit_code(
            anyhow::anyhow!("--runner applies only when the credential is named as claude_code"),
            ExitCode::UsageError,
        ));
    }
    Ok(())
}

/// A sign-in ID names the record directly, including after it ends. The provider name selects
/// from the member's sign-ins, optionally on one runner. A current sign-in takes precedence over
/// ended records, on its runner or another. The command refuses to choose among the remaining
/// records.
fn read_sign_in<F: super::super::JsonOutputKind>(
    deployment: &Deployment,
    options: &super::super::CommonArgs<F, super::super::NoAuthenticationArgs>,
    target: &GrantArg,
    runner: Option<&str>,
    family: output::Family,
) -> anyhow::Result<Result<RunnerSignIn, ExitCode>> {
    let read = with_api(deployment, options, |api| {
        if let GrantArg::RunnerSignIn(id) = target {
            return api.get_runner_sign_in(id).map(|sign_in| vec![sign_in]);
        }
        let mut sign_ins: Vec<_> = sign_in::every_sign_in(api)?
            .into_iter()
            .filter(|sign_in| {
                runner.is_none_or(|runner| {
                    if useful_support::valid_typed_id(runner, "rnr_") {
                        sign_in.runner_id == runner
                    } else {
                        sign_in.runner_name == runner
                    }
                })
            })
            .collect();
        if sign_ins.iter().any(|sign_in| sign_in.ended_at.is_none()) {
            sign_ins.retain(|sign_in| sign_in.ended_at.is_none());
        }
        Ok(sign_ins)
    })?;
    let api_url = deployment.fingerprint().api_url();
    Ok(match read {
        Ok(mut candidates) if candidates.len() == 1 => Ok(candidates.remove(0)),
        Ok(candidates) if !candidates.is_empty() => Err(output::write_ambiguous_sign_ins(
            api_url,
            &candidates,
            family,
            options.json,
        )?),
        Ok(_) | Err(MemberGrantFailure::GrantNotFound) => Err(output::write_missing_sign_in(
            api_url,
            runner,
            family,
            options.json,
        )?),
        Err(failure) => {
            Err(family.write(api_url, &output::report(api_url, &failure), options.json)?)
        }
    })
}

/// The grant a `GrantArg` names, or the IDs of the several unrevoked grants of the provider it
/// names, which a command refuses to choose between.
enum Resolved {
    Grant(Box<MemberGrant>),
    Ambiguous { provider: String, ids: Vec<String> },
}

/// Reads the grant `grant` names: by its ID, or among the member's unrevoked grants of the
/// provider it names, scoped to the provider's row when an organization is named.
/// A served read also supplies token services for a fallback lookup of the same name.
fn resolve(
    api: &MemberGrantApi,
    grant: &GrantArg,
    organization: Option<&str>,
    token_services: &mut Option<Vec<ServedTokenService>>,
) -> Result<Resolved, MemberGrantFailure> {
    let provider = match grant {
        GrantArg::Id(id) => return api.get(id).map(|grant| Resolved::Grant(Box::new(grant))),
        GrantArg::Provider(provider) if !grant.claude_code() => provider.as_str(),
        GrantArg::Provider(_) => return Err(MemberGrantFailure::GrantNotFound),
        GrantArg::Secret(_) | GrantArg::RunnerSignIn(_) => {
            return Err(MemberGrantFailure::GrantNotFound);
        }
    };
    let mut held: Vec<_> = every_grant(api)?
        .into_iter()
        .filter(|grant| unrevoked(grant) && grant.provider.as_str() == provider)
        .collect();
    if let Some(named) = organization.filter(|_| !held.is_empty()) {
        let organization = organization::named(api, named)?;
        let id = Some(organization.id.as_str());
        let row = if held
            .iter()
            .any(|grant| grant.kind == MemberGrantKind::ProviderCredentialKindOAuth)
        {
            let served = api.served_integrations()?;
            let replaces = served
                .as_ref()
                .is_some_and(|served| serves_row(&served.providers, provider, &organization.id));
            *token_services = Some(
                served
                    .map(|served| served.token_services)
                    .unwrap_or_default(),
            );
            replaces.then_some(organization.id.as_str())
        } else {
            None
        };
        held.retain(|grant| {
            let expected = match grant.kind {
                MemberGrantKind::ProviderCredentialKindOAuth => row,
                MemberGrantKind::ProviderCredentialKindNative => id,
            };
            grant.organization_id.as_deref() == expected
        });
    }
    match held.len() {
        0 => Err(MemberGrantFailure::GrantNotFound),
        1 => Ok(Resolved::Grant(Box::new(held.remove(0)))),
        _ => Ok(Resolved::Ambiguous {
            provider: provider.to_owned(),
            ids: held.into_iter().map(|grant| grant.id).collect(),
        }),
    }
}

/// Whether `served` names an OAuth row of `provider` that the organization `organization_id`
/// owns.
fn serves_row(served: &[ServedGrantProvider], provider: &str, organization_id: &str) -> bool {
    served.iter().any(|row| {
        row.name == provider
            && row.kind == MemberGrantKind::ProviderCredentialKindOAuth
            && row.organization_id.as_deref() == Some(organization_id)
    })
}

pub(in crate::cli) struct HeldCredentials {
    pub(in crate::cli) grants: Vec<MemberGrant>,
    pub(in crate::cli) sign_ins: Vec<RunnerSignIn>,
    pub(in crate::cli) github_organization: Option<context::Organization>,
}

/// The member's unrevoked grants and, when requested, their sign-ins. Read native and
/// organization-managed GitHub grants in the organization in effect, and any Codex login
/// on the selected runner. Read the GitHub provider rows only when the workflow calls for it.
pub(in crate::cli) fn held(
    deployment: &Deployment,
    policy: useful_api::HttpTransportPolicy,
    organization: Option<&str>,
    runner: Option<&str>,
    read_sign_ins: bool,
    needs_github: bool,
) -> anyhow::Result<Result<HeldCredentials, MemberGrantFailure>> {
    super::super::with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
        let organization = organization
            .map(|named| organization::named(api, named))
            .transpose()?;
        let grants = every_grant(api)?
            .into_iter()
            .filter(unrevoked)
            .filter(|grant| match grant.kind {
                MemberGrantKind::ProviderCredentialKindNative
                    if grant.provider == CODEX
                        && runner
                            .is_some_and(|runner| grant.runner_id.as_deref() == Some(runner)) =>
                {
                    true
                }
                MemberGrantKind::ProviderCredentialKindOAuth
                    if grant.provider.as_str() != "github" || grant.organization_id.is_none() =>
                {
                    true
                }
                _ => organization.as_ref().is_none_or(|organization| {
                    grant.organization_id.as_deref() == Some(organization.id.as_str())
                }),
            })
            .collect();
        let sign_ins = if read_sign_ins {
            sign_in::every_sign_in(api)?
        } else {
            Vec::new()
        };
        let github_organization = if needs_github {
            let served = api.served_providers()?.unwrap_or_default();
            organization.filter(|organization| serves_row(&served, "github", &organization.id))
        } else {
            None
        };
        Ok(HeldCredentials {
            grants,
            sign_ins,
            github_organization,
        })
    })
}

fn unrevoked(grant: &MemberGrant) -> bool {
    grant.state != MemberGrantState::CredentialStateRevoked
}

/// Every grant of the member, of both kinds, OAuth grants first.
fn every_grant(api: &MemberGrantApi) -> Result<Vec<MemberGrant>, MemberGrantFailure> {
    let invalid = MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    };
    super::super::paging::every_page(invalid, |cursor| {
        api.list(None, Some(MEMBER_GRANT_PAGE), cursor)
            .map(|page| (page.items, page.next_cursor))
    })
}

/// What a name finds: a grant, or the several unrevoked grants of the provider it names, as
/// [`resolve`] answers; or the member's token of the token service it names, or the secret.
enum Found {
    Grant(Resolved),
    Token(Box<IntegrationToken>),
}

/// Finds what `name` names: among the member's grants first, so a name that names a grant sends
/// what it sent before tokens were in reach, and a name that names none and can name a token
/// service among the member's tokens, once the served read names a token service, so that
/// against a deployment that serves none no token list is read. Not found is `credential_not_found`.
fn lookup(
    api: &MemberGrantApi,
    name: &GrantArg,
    organization: Option<&str>,
) -> Result<Found, MemberGrantFailure> {
    if let GrantArg::Secret(target) = name {
        return integration_token::held_secret(api, IntegrationTokenOwner::Member, target)?
            .map(|secret| Found::Token(Box::new(secret)))
            .ok_or(MemberGrantFailure::IntegrationTokenNotFound);
    }
    let mut token_services = None;
    match (
        resolve(api, name, organization, &mut token_services),
        name.token_service(),
    ) {
        (Err(MemberGrantFailure::GrantNotFound), Some(service)) => {
            if token_services
                .map_or_else(|| integration_token::served(api), Ok)?
                .is_empty()
            {
                return Err(MemberGrantFailure::GrantNotFound);
            }
            integration_token::held(api, IntegrationTokenOwner::Member, service)?
                .map(|token| Found::Token(Box::new(token)))
                .ok_or(MemberGrantFailure::GrantNotFound)
        }
        (resolved, _) => resolved.map(Found::Grant),
    }
}

/// Sends a mutation, and once more under the same key when its answer was lost: the first may
/// have taken effect. Provider and token credential mutations are sent this way.
pub(in crate::cli) fn replayed<T>(
    mut send: impl FnMut() -> Result<T, MemberGrantFailure>,
) -> Result<T, MemberGrantFailure> {
    match send() {
        Err(MemberGrantFailure::Unreachable { .. }) => send(),
        result => result,
    }
}

/// What a mutating leaf acts on: a grant of either kind, or the member's token of a token
/// service or secret.
pub(in crate::cli) enum Subject {
    Grant(Box<MemberGrant>),
    Token(Box<IntegrationToken>),
}

impl Subject {
    /// The kind of the stored record, for a token or a secret.
    pub(in crate::cli) fn token_kind(&self) -> Option<IntegrationTokenKind> {
        match self {
            Self::Grant(_) => None,
            Self::Token(token) => Some(token.kind()),
        }
    }

    /// What the statement of acting on it depends on.
    pub(in crate::cli) const fn kind(&self) -> confirmation::Kind {
        match self {
            Self::Grant(grant) => confirmation::Kind::Grant(grant.kind),
            Self::Token(token) => match (token.kind(), token.owner) {
                (IntegrationTokenKind::Service, CredentialOwner::CredentialOwnerMember) => {
                    confirmation::Kind::Token
                }
                (IntegrationTokenKind::Service, CredentialOwner::CredentialOwnerOrganization) => {
                    confirmation::Kind::OrgToken
                }
                (IntegrationTokenKind::Secret, CredentialOwner::CredentialOwnerMember) => {
                    confirmation::Kind::Secret
                }
                (IntegrationTokenKind::Secret, CredentialOwner::CredentialOwnerOrganization) => {
                    confirmation::Kind::OrgSecret
                }
            },
        }
    }

    /// How a statement's heading names it: a grant by its ID, a token by its service and ID.
    pub(in crate::cli) fn named(&self) -> String {
        match self {
            Self::Grant(grant) => format!("credential {}", grant.id),
            Self::Token(token) => match &token.name {
                IntegrationTokenName::Service(service) => {
                    format!("{service} token credential {}", token.id)
                }
                IntegrationTokenName::Key(key) => format!("secret {key} ({})", token.id),
            },
        }
    }
}

/// Reads what `name` names, or reports why the leaf has nothing to act on: a provider name that
/// names several grants is refused, naming them with `example`, the leaf's command line for one
/// grant ID, and a failure is reported with its remedy.
fn read_subject(
    deployment: &Deployment,
    options: &Options,
    selection: &CredentialSelection<'_>,
    example: impl FnOnce(&str) -> String,
) -> anyhow::Result<Result<Subject, ExitCode>> {
    let api_url = deployment.fingerprint().api_url();
    let json = options.json;
    Ok(
        match with_api(deployment, options, |api| {
            lookup(api, selection.name, selection.organization.as_deref())
        })? {
            Ok(Found::Grant(Resolved::Grant(grant))) => Ok(Subject::Grant(grant)),
            Ok(Found::Grant(Resolved::Ambiguous { provider, ids })) => Err(
                output::write_ambiguous(api_url, &provider, &ids, example, json, false)?,
            ),
            Ok(Found::Token(token)) => Ok(Subject::Token(token)),
            Err(failure) if matches!(selection.name, GrantArg::Secret(_)) => {
                Err(output::secret_failure(api_url, &failure, json)?)
            }
            Err(failure) => Err(output::failure(api_url, &failure, json)?),
        },
    )
}

/// Runs the mutating leaf `C` on what `name` names: reads it, states on standard error what
/// acting on a subject of its kind does, then acts and reports the result, or the failure. A
/// provider name that names several grants is refused, naming them, before anything is stated
/// or sent.
fn act_on<C: Stated, T>(
    deployment: &Deployment,
    options: &Options,
    selection: &CredentialSelection<'_>,
    heading: impl FnOnce(&Subject) -> String,
    act: impl FnMut(&MemberGrantApi, &Subject) -> Result<T, MemberGrantFailure>,
    write: impl FnOnce(&str, &Subject, T, bool) -> anyhow::Result<ExitCode>,
    // The leaf's command line for one grant ID, which an ambiguous provider name is refused
    // with.
    example: impl FnOnce(&str) -> String,
) -> anyhow::Result<ExitCode> {
    let subject = match read_subject(deployment, options, selection, example)? {
        Ok(subject) => subject,
        Err(exit) => return Ok(exit),
    };
    state_then_act::<C, _>(
        deployment,
        options,
        &subject,
        &heading(&subject),
        act,
        write,
    )
}

/// States what the leaf `C` does to `subject` on standard error, then acts and reports the result.
fn state_then_act<C: Stated, T>(
    deployment: &Deployment,
    options: &Options,
    subject: &Subject,
    heading: &str,
    mut act: impl FnMut(&MemberGrantApi, &Subject) -> Result<T, MemberGrantFailure>,
    write: impl FnOnce(&str, &Subject, T, bool) -> anyhow::Result<ExitCode>,
) -> anyhow::Result<ExitCode> {
    let api_url = deployment.fingerprint().api_url();
    let json = options.json;
    confirmation::state(format_args!("{heading}"), C::STATEMENT.of(subject.kind()))?;
    match with_api(deployment, options, |api| act(api, subject))? {
        Ok(value) => write(api_url, subject, value, json),
        Err(failure) if subject.token_kind() == Some(IntegrationTokenKind::Secret) => {
            output::secret_failure(api_url, &failure, json)
        }
        Err(failure) => output::failure(api_url, &failure, json),
    }
}
