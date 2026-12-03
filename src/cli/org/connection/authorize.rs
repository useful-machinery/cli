//! Authorizes or deauthorizes an organization's token credential, OAuth credential, secret or
//! integration for a runner, and a token credential or integration for a pool.
//! For GitHub installations, authorization can guide the owner through setup first.

use anyhow::{Context as _, anyhow};
use clap::Args;
use useful_api::{
    ConnectionAuthorizationRuns, CredentialAuthorizationTarget, MemberGrantApi, RunnerPool,
};
use useful_human_auth::Deployment;

use super::Runs;
use super::authorization::{self, CONNECTION_DEAUTHORIZE, Reaching, RouteFailure, Scope, Unready};
use super::list::{Options, Provider, Record};
use super::target::{self, Integration, Target};
use super::token::{
    GROUP, ORG_SECRET_AUTHORIZE, ORG_TOKEN_AUTHORIZE, OrgTokens, Stored, member_session,
};
use crate::cli::account::grant::authorization::Holder;
use crate::cli::account::grant::confirmation::{
    self, Confirmation, Kind, SECRET_DEAUTHORIZE, Stated, Statement, TOKEN_DEAUTHORIZE,
};
use crate::cli::account::grant::output::Family;
use crate::cli::account::grant::{InForce, RUNNER_HELP, runner_choice};
use crate::cli::context::OrgArgs;
use crate::cli::entity::PoolArg;
use crate::cli::integration_token;
use crate::cli::{CommandFailure, CommandResult, with_human_session_api};
use crate::exit_code::ExitCode;
use useful_api::{ConnectionAuthorizationRefusal, MemberGrantFailure};
use useful_execution::visible_text;

pub(super) const ABOUT: &str = "Authorize a runner or pool to use the organization's token credential or integration, or a runner to use its OAuth credential or one of its secrets";

pub(super) const POOL_AUTHORIZE: &str =
    "every runner the pool holds now or later can use the credential without further approval";
/// What ending a pool's authorization for an integration does.
pub(super) const POOL_DEAUTHORIZE: &[&str] = &[
    "no runner is issued the credential through the pool again",
    "each runner's own authorization stays in force",
    "a token already issued stays valid until it expires",
    "no run is asked to stop",
];
/// What ending a pool's authorization for the organization's token does.
pub(super) const POOL_TOKEN_DEAUTHORIZE: &[&str] = &[
    "no runner is issued the token through the pool again; a running assignment relying on this \
     authorization loses it at its next refresh, within five minutes",
    "each runner's own authorization stays in force",
];
#[derive(Debug, Args)]
#[group(id = "target", args = ["integration", "all", "secret"], required = true, multiple = false)]
pub(super) struct Command {
    #[arg(value_name = Integration::VALUE_NAME, value_parser = Integration::parse, help = Integration::HELP)]
    integration: Option<Integration>,

    #[arg(long, value_name = "KEY", value_parser = integration_token::parse_key, conflicts_with = "integration", help = integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[arg(
        long,
        conflicts_with = "runs",
        help = "Authorize the runner for every token credential and secret of the organization, in place of CREDENTIAL"
    )]
    all: bool,

    #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
    runner: Option<String>,

    #[arg(long, value_name = PoolArg::VALUE_NAME, help = PoolArg::HELP, conflicts_with_all = ["runner", "all"])]
    pool: Option<PoolArg>,

    #[arg(
        long,
        value_enum,
        value_name = "RUNS",
        help = "Which runs on the runner are eligible for the integration: app for app runs (the default), or all for every run. GitHub attributes actions taken with the installation token to the GitHub App"
    )]
    runs: Option<Runs>,

    #[command(flatten)]
    confirmation: Confirmation<Self>,

    #[command(flatten)]
    org: OrgArgs,

    #[command(flatten)]
    options: Options,
}

impl From<Runs> for ConnectionAuthorizationRuns {
    fn from(runs: Runs) -> Self {
        match runs {
            Runs::App => Self::App,
            Runs::All => Self::All,
        }
    }
}

/// Who can use the organization's token once the runner is authorized for it. What
/// authorizing a runner for a connection reaches is stated once the command
/// has read it.
impl Stated for Command {
    const COMMAND: &'static str = "useful org credential authorize";
    const STATEMENT: Statement = Statement(&[
        (Kind::OrgToken, ORG_TOKEN_AUTHORIZE),
        (Kind::OrgSecret, ORG_SECRET_AUTHORIZE),
    ]);
    const ACTION: &'static str = "to authorize the runner";
    const ASKS: bool = true;
}

impl Command {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        let target = if self.all {
            None
        } else {
            Integration::selected(self.integration, self.secret)
        };
        run::<Self>(
            Leaf::Authorize,
            Arguments {
                target,
                runner: self.runner,
                pool: self.pool,
                runs: self.runs,
                yes: self.confirmation.yes,
                org: self.org,
                options: self.options,
            },
            deployment,
        )
    }
}

/// `useful org credential deauthorize`: ends a runner's authorization for the organization's
/// token of a token service or for one of its connections.
pub(super) mod deauthorize {
    use super::{
        Arguments, CONNECTION_DEAUTHORIZE, CommandResult, Confirmation, Deployment, Integration,
        Kind, Leaf, Options, OrgArgs, PoolArg, RUNNER_HELP, SECRET_DEAUTHORIZE, Stated, Statement,
        TOKEN_DEAUTHORIZE, run,
    };
    use anyhow::Context as _;
    use clap::Args;

    pub(in crate::cli::org::connection) const ABOUT: &str = "End a runner's or pool's authorization for the organization's token credential or integration, or a runner's for its OAuth credential";

    #[derive(Debug, Args)]
    pub(in crate::cli::org::connection) struct Command {
        #[arg(value_name = Integration::VALUE_NAME, value_parser = Integration::parse, help = Integration::HELP, required_unless_present = "secret")]
        integration: Option<Integration>,

        #[arg(long, value_name = "KEY", value_parser = super::integration_token::parse_key, conflicts_with = "integration", help = super::integration_token::SECRET_HELP)]
        secret: Option<String>,

        #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
        runner: Option<String>,

        #[arg(long, value_name = PoolArg::VALUE_NAME, help = PoolArg::HELP, conflicts_with = "runner")]
        pool: Option<PoolArg>,

        #[command(flatten)]
        confirmation: Confirmation<Self>,

        #[command(flatten)]
        org: OrgArgs,

        #[command(flatten)]
        options: Options,
    }

    /// What ending the authorization does: the token is issued to the runner no more,
    /// and the connection's permission ends.
    impl Stated for Command {
        const COMMAND: &'static str = "useful org credential deauthorize";
        const STATEMENT: Statement = Statement(&[
            (Kind::OrgToken, TOKEN_DEAUTHORIZE),
            (Kind::OrgSecret, SECRET_DEAUTHORIZE),
            (Kind::Connection, CONNECTION_DEAUTHORIZE),
        ]);
        const ACTION: &'static str = "to end the runner's authorization";
        const ASKS: bool = true;
    }

    impl Command {
        pub(in crate::cli::org::connection) fn execute(
            self,
            deployment: &Deployment,
        ) -> CommandResult {
            run::<Self>(
                Leaf::Deauthorize,
                Arguments {
                    target: Some(
                        Integration::selected(self.integration, self.secret)
                            .context("choose a credential or --secret KEY")?,
                    ),
                    runner: self.runner,
                    pool: self.pool,
                    runs: None,
                    yes: self.confirmation.yes,
                    org: self.org,
                    options: self.options,
                },
                deployment,
            )
        }
    }
}

/// Which of the two leaves runs.
#[derive(Clone, Copy)]
pub(super) enum Leaf {
    Authorize,
    Deauthorize,
}

impl Leaf {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Deauthorize => "deauthorize",
        }
    }

    const fn pool_action(self) -> &'static str {
        match self {
            Self::Authorize => "to authorize the pool",
            Self::Deauthorize => "to end the pool's authorization",
        }
    }

    /// What acting on a pool does, for the organization's token or for an integration.
    const fn pool_lines(self, token: bool) -> &'static [&'static str] {
        match (self, token) {
            (Self::Authorize, _) => &[POOL_AUTHORIZE],
            (Self::Deauthorize, true) => POOL_TOKEN_DEAUTHORIZE,
            (Self::Deauthorize, false) => POOL_DEAUTHORIZE,
        }
    }
}

pub(super) fn named_pool(pool: &RunnerPool) -> String {
    format!("{} ({})", visible_text(&pool.name), pool.id)
}

/// What the command line of either leaf gave: the integration, or none for `authorize --all`.
struct Arguments {
    target: Option<Integration>,
    runner: Option<String>,
    pool: Option<PoolArg>,
    runs: Option<Runs>,
    yes: bool,
    org: OrgArgs,
    options: Options,
}

/// Checks the command line, asks for confirmation where needed, and acts in the organization
/// in effect. Authorizing an integration states what it reaches after resolving it.
fn run<C: Stated>(leaf: Leaf, arguments: Arguments, deployment: &Deployment) -> CommandResult {
    let Arguments {
        target,
        runner,
        pool,
        runs,
        yes,
        org,
        options,
    } = arguments;
    let usage = |message: String| {
        Err(CommandFailure::with_exit_code(
            anyhow!(message),
            ExitCode::UsageError,
        ))
    };
    let name = leaf.name();
    if let Some(Integration::Connection(connection)) = &target
        && connection.provider() == Provider::Slack
    {
        return target::refuse(
            name,
            &[Provider::Github, Provider::Gitlab, Provider::Linear],
            Provider::Slack,
            target::NAME_ANOTHER,
        );
    }
    let acting = match target {
        Some(Integration::HostCredential(provider)) => {
            let command = match leaf {
                Leaf::Authorize => super::host_credential::declare_remedy(provider),
                Leaf::Deauthorize => format!("{GROUP} disconnect {provider} --runner RUNNER --yes"),
            };
            return usage(format!(
                "{name} applies to integrations, OAuth or token credentials and secrets. For a host credential declaration, run:\n  {command}"
            ));
        }
        Some(Integration::Token(service)) if runs.is_some() => {
            return usage(format!(
                "--runs applies to integrations. Authorize a runner for the organization's {service} credential with:\n  {GROUP} {name} {service} --runner RUNNER --yes"
            ));
        }
        Some(Integration::Secret(secret)) if runs.is_some() => {
            let argument = secret.argument();
            return usage(format!(
                "--runs applies to integrations. Authorize a runner for the organization's secret with:\n  {GROUP} {name} {argument} --runner RUNNER --yes"
            ));
        }
        Some(Integration::Secret(secret)) if pool.is_some() => {
            let argument = secret.argument();
            return usage(format!(
                "a secret is authorized for a runner, not for a pool\n\nName the runner:\n  {GROUP} {name} {argument} --runner RUNNER --yes"
            ));
        }
        Some(Integration::Token(service)) => Acting::Stored(Stored::Service(service)),
        Some(Integration::Secret(secret)) => Acting::Stored(Stored::Secret(secret)),
        Some(Integration::Connection(target)) => Acting::Connection(target),
        None => Acting::EveryToken,
    };
    member_session(
        &options.authentication,
        "the organization's OAuth or token credentials, secrets or integration authorizations",
    )?;
    if let Some(pool) = &pool
        && !yes
        && (options.json || !confirmation::can_ask())
    {
        confirmation::state(
            format_args!("Runner pool {}:", visible_text(pool)),
            leaf.pool_lines(matches!(acting, Acting::Stored(_))),
        )
        .context("write pool authorization statement")?;
        let line = format!("{} CREDENTIAL --pool POOL --yes", C::COMMAND);
        if let Err(exit) =
            confirmation::go_on_or_refuse(true, options.json, leaf.pool_action(), &line)?
        {
            return Ok(exit);
        }
    }
    // For a connection, an explicit runner's statement follows the installation read. A name
    // that may be an OAuth or a token credential is stated once it has been read.
    let deferred = matches!(
        (leaf, &acting),
        (
            Leaf::Authorize,
            Acting::Connection(_) | Acting::Stored(Stored::Service(_))
        )
    );
    let asks = match runner {
        Some(_) if deferred => !yes,
        Some(_) => match confirmation::asks::<C>(yes, options.json)? {
            Ok(asks) => asks,
            Err(exit) => return Ok(exit),
        },
        None => pool.is_some() && !yes,
    };
    let runner = runner.as_deref();
    target::execute_in(org, options, deployment, |options, organization| {
        let policy = options.http.transport_policy();
        let pool = if let Some(pool) = &pool {
            // Get the record once, like PoolArg::resolve_id, and keep its name for confirmation.
            match crate::cli::runner::with_api(
                deployment,
                policy,
                &options.authentication,
                |api| api.get_pool(organization, pool),
            )? {
                Ok(pool) => Some(pool),
                Err(failure) => {
                    return crate::cli::runner::write_failure(
                        deployment,
                        &failure,
                        &options.authentication,
                        options.json,
                    )
                    .map_err(Into::into);
                }
            }
        } else {
            None
        };
        let tokens = OrgTokens {
            deployment,
            policy,
            json: options.json,
            organization,
        };
        match acting {
            Acting::Connection(target) => {
                let scope = Scope {
                    command: C::COMMAND,
                    organization,
                    target: &target,
                    runs: runs.map_or(ConnectionAuthorizationRuns::App, Into::into),
                    pool: pool.as_ref(),
                };
                match leaf {
                    Leaf::Authorize => authorize_connection(
                        deployment,
                        &options,
                        &scope,
                        (runner, asks),
                        if pool.is_some() {
                            leaf.pool_action()
                        } else {
                            C::ACTION
                        },
                    ),
                    Leaf::Deauthorize => {
                        end_connection_authorization(deployment, &options, &scope, runner, asks)
                            .map_err(Into::into)
                    }
                }
            }
            Acting::Stored(stored) => match (leaf, &pool) {
                (_, Some(pool)) => tokens
                    .act_on_pool(&stored, pool, leaf, asks)
                    .map_err(Into::into),
                (Leaf::Authorize, None) => tokens
                    .authorize::<C>(&stored, runner, asks)
                    .map_err(Into::into),
                (Leaf::Deauthorize, None) => tokens
                    .deauthorize(&stored, runner, asks)
                    .map_err(Into::into),
            },
            Acting::EveryToken => tokens.authorize_all(runner, asks).map_err(Into::into),
        }
    })
}

/// What a leaf acts on once its command line is checked.
enum Acting {
    /// A runner's authorization for a connection of the organization.
    Connection(Target),
    /// The organization's token of a token service, or one of its secrets.
    Stored(Stored),
    /// Every token and secret of the organization: `authorize --all`.
    EveryToken,
}

/// Resolves the integration in the organization and authorizes the runner for it.
fn authorize_connection(
    deployment: &Deployment,
    options: &Options,
    scope: &Scope<'_>,
    runner: (Option<&str>, bool),
    action: &str,
) -> CommandResult {
    let api_url = deployment.fingerprint().api_url();
    let json = options.json;
    let reached = match scope.reached(deployment, options, runner.0)? {
        Reaching::Reached(reached) => reached,
        Reaching::Ended(exit) => return Ok(exit),
        Reaching::Unready(unready) => {
            // Offered whatever `--yes` says: it confirms the authorization, and the setup needs
            // the member at GitHub anyway.
            if !unready.can_set_up()
                || json
                || !confirmation::can_ask()
                || !offer_setup(scope, &unready)?
            {
                return Ok(scope.unready(&unready).write(api_url, json)?);
            }
            match scope.set_up(deployment, options, unready)? {
                Ok(reached) => reached,
                Err(exit) => return Ok(exit),
            }
        }
    };
    Ok(authorize_reached(
        deployment, options, scope, &reached, runner, action,
    )?)
}

/// Says that the installation `unready` names is not ready and what setting it up does, then
/// asks whether to set it up now: whether the answer is yes.
fn offer_setup(scope: &Scope<'_>, unready: &Unready) -> anyhow::Result<bool> {
    let offer = scope.setup_offer(unready);
    confirmation::state(format_args!("{}", offer.finding), &offer.lines)?;
    Ok(confirmation::ask(format_args!("{}", offer.question))?)
}

/// Authorizes the runner for `reached`, the connection [`authorize_connection`] read: the runner
/// `--runner` names, an ID or a name among the organization's runners; given none, names those
/// that hold no authorization in force for the integration and exits 2. It states
/// what the authorization reaches, asks where `asks` on a terminal and without `--json` and
/// refuses with exit 2 elsewhere, and sends the authorization under one key, once more under it
/// when the answer was lost.
fn authorize_reached(
    deployment: &Deployment,
    options: &Options,
    scope: &Scope<'_>,
    connection: &Record,
    (runner, asks): (Option<&str>, bool),
    action: &str,
) -> anyhow::Result<ExitCode> {
    let api_url = deployment.fingerprint().api_url();
    let json = options.json;
    let policy = options.http.transport_policy();
    let holder = Some(Holder::Connection(connection.id()));
    let example = |runner_id: &str| scope.command_line(runner_id, Some(connection.id()));
    let in_organization = || runner_choice::in_organization(deployment, policy, scope.organization);
    let resolved;
    let (target, named, id) = if let Some(pool) = scope.pool {
        let id = pool.id.as_str();
        (
            CredentialAuthorizationTarget::Pool(id),
            named_pool(pool),
            id,
        )
    } else {
        let Some(named) = runner else {
            let read = with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
                scope.in_force(api, None, connection.id())
            })?;
            let in_force: Vec<_> = match RouteFailure::answered(read) {
                Ok(in_force) => in_force
                    .into_iter()
                    .filter_map(|authorization| authorization.runner_id)
                    .collect(),
                Err(failure) => return scope.report(api_url, &failure).write(api_url, json),
            };
            let offer = runner_choice::unauthorized(in_organization(), |runner_id| {
                in_force.iter().any(|authorized| authorized == runner_id)
            })?;
            return runner_choice::refuse(
                deployment,
                json,
                offer,
                holder,
                GROUP,
                &format!(
                    "to authorize for the {} integration {}",
                    connection.provider().as_str(),
                    connection.id()
                ),
                example,
            );
        };
        resolved = match runner_choice::resolve(
            deployment,
            json,
            Family::Document,
            named,
            holder,
            in_organization,
            example,
        )? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };

        let id = resolved.id.as_str();
        (
            CredentialAuthorizationTarget::Runner(id),
            resolved.named,
            id,
        )
    };
    confirmation::state(
        format_args!("{}", scope.heading(&named, connection)),
        &scope.statement(connection),
    )?;
    if let Err(exit) =
        confirmation::go_on_or_refuse(asks, json, action, &scope.command_line(id, None))?
    {
        return Ok(exit);
    }
    let key = useful_support::generate_idempotency_key()
        .context("generate integration authorization request key")?;
    let made = with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
        scope.authorize(api, connection.id(), target, &key)
    })?;
    match RouteFailure::answered(made) {
        Ok(made) => authorization::write_authorized(api_url, &made, json),
        Err(failure) => scope
            .refused_authorization(api_url, &failure, connection.id())
            .write(api_url, json),
    }
}

/// Finds the runner's authorization for the selected integration and ends it after
/// confirmation. Without a runner, names the runners that hold one. With no matching
/// authorization, reports `authorization_not_found`.
fn end_connection_authorization(
    deployment: &Deployment,
    options: &Options,
    scope: &Scope<'_>,
    runner: Option<&str>,
    asks: bool,
) -> anyhow::Result<ExitCode> {
    let api_url = deployment.fingerprint().api_url();
    let json = options.json;
    let policy = options.http.transport_policy();
    let report = |failure: &RouteFailure| scope.report(api_url, failure);
    let not_found = || {
        report(&RouteFailure::Failed(
            MemberGrantFailure::ConnectionAuthorizationRefused(
                ConnectionAuthorizationRefusal::AuthorizationNotFound,
            ),
        ))
        .write(api_url, json)
    };
    let connection_id = match scope.ending_connection(deployment, options, runner)? {
        Ok(connection_id) => connection_id,
        Err(exit) => return Ok(exit),
    };
    // A runner named by ID filters the read. A name is looked up among runners with a grant.
    let runner_id = runner.filter(|runner| useful_support::valid_typed_id(runner, "rnr_"));
    let read = with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
        scope.in_force(api, runner_id, &connection_id)
    })?;
    let in_force = match RouteFailure::answered(read) {
        Ok(in_force) if in_force.is_empty() => return not_found(),
        Ok(in_force) => in_force,
        Err(failure) => return report(&failure).write(api_url, json),
    };
    let (named, authorization, lines) = if let Some(pool) = scope.pool {
        let Some(authorization) = in_force
            .iter()
            .find(|authorization| authorization.runner_pool_id.as_deref() == Some(&pool.id))
        else {
            return not_found();
        };
        (named_pool(pool), authorization, POOL_DEAUTHORIZE)
    } else {
        let holder = Some(Holder::Connection(&connection_id));
        let example = |runner_id: &str| scope.command_line(runner_id, Some(&connection_id));
        let holding = || {
            let in_force: Vec<_> = in_force
                .iter()
                .filter_map(|authorization| {
                    Some(InForce {
                        id: &authorization.id,
                        runner_id: authorization.runner_id.as_deref()?,
                        organization_id: &authorization.organization_id,
                    })
                })
                .collect();
            runner_choice::holding(deployment, policy, &in_force)
        };
        let Some(named) = runner else {
            let offer = runner_choice::to_deauthorize(holding())?;
            return runner_choice::refuse(
                deployment,
                json,
                offer,
                holder,
                GROUP,
                "whose authorization for the integration to end",
                example,
            );
        };
        let runner = match runner_choice::resolve(
            deployment,
            json,
            Family::Document,
            named,
            holder,
            holding,
            example,
        )? {
            Ok(runner) => runner,
            Err(exit) => return Ok(exit),
        };
        // Cloud holds at most one authorization in force per runner and integration.
        let Some(authorization) = in_force
            .iter()
            .find(|authorization| authorization.runner_id.as_deref() == Some(&runner.id))
        else {
            return not_found();
        };

        (runner.named, authorization, CONNECTION_DEAUTHORIZE)
    };
    confirmation::state(
        format_args!("{}", scope.ending_heading(&named, authorization)),
        lines,
    )?;
    if let Err(exit) = confirmation::go_on(asks)? {
        return Ok(exit);
    }
    let key = useful_support::generate_idempotency_key()
        .context("generate integration deauthorization request key")?;
    let ended = with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
        scope.end(api, &authorization.id, &key)
    })?;
    match RouteFailure::answered(ended) {
        Ok(()) => authorization::write_deauthorized(api_url, authorization, json),
        Err(failure) => report(&failure).write(api_url, json),
    }
}
