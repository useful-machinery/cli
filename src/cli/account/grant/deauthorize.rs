use anyhow::Context;
use clap::Args;

use crate::{cli::entity::PoolArg, exit_code::ExitCode};
use useful_api::{
    IntegrationToken, IntegrationTokenOwner, MemberGrant, MemberGrantApi, MemberGrantFailure,
    MemberGrantKind,
};
use useful_human_auth::Deployment;

use super::authorization::{EndedTarget, ended_authorization_views, write_deauthorized};
use super::confirmation::{
    AuthorizationAction, Confirmation, Kind, NATIVE_DEAUTHORIZE, SECRET_DEAUTHORIZE, Stated,
    Statement, TOKEN_DEAUTHORIZE,
};
use super::{
    CredentialSelection, GRANT_HELP, GrantArg, Options, POOL_HELP, PoolSelection, PoolTarget,
    RUNNER_HELP, RunnerArgs, Subject, output, replayed, runner_choice, state_then_act,
    subject_and_runner,
};

pub(super) const ABOUT: &str = "End a runner or pool authorization for a credential";

/// End a runner or pool authorization of a credential.
#[derive(Debug, Args)]
pub(in crate::cli) struct Command {
    #[arg(value_name = "CREDENTIAL", value_parser = super::parse_grant, help = GRANT_HELP, required_unless_present = "secret")]
    grant: Option<GrantArg>,

    #[arg(long, value_name = "KEY", value_parser = crate::cli::integration_token::parse_key, conflicts_with = "grant", help = crate::cli::integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
    runner: Option<String>,

    #[arg(long, value_name = "POOL", conflicts_with_all = ["runner", "personal_pool", "secret"],
        help = POOL_HELP)]
    pool: Option<PoolArg>,

    #[arg(
        long,
        conflicts_with_all = ["runner", "secret"],
        help = "Select your personal runner pool"
    )]
    personal_pool: bool,

    #[command(flatten)]
    org: crate::cli::context::OrgArgs,

    #[command(flatten)]
    confirmation: Confirmation<Self>,

    #[command(flatten)]
    options: Options,
}

/// What ending the authorization does: for a native grant, the stop Cloud requests of the
/// runner's run; for an OAuth grant, no further token, and no stop; for a token, no
/// further delivery of it.
impl Stated for Command {
    const COMMAND: &'static str = "useful account credential deauthorize";
    const STATEMENT: Statement = Statement(&[
        (
            Kind::Grant(MemberGrantKind::ProviderCredentialKindOAuth),
            &[
                "no run on the runner can be issued a token from the credential again; a token \
                 already issued expires on its own lifetime",
            ],
        ),
        (
            Kind::Grant(MemberGrantKind::ProviderCredentialKindNative),
            NATIVE_DEAUTHORIZE,
        ),
        (Kind::Token, TOKEN_DEAUTHORIZE),
        (Kind::Secret, SECRET_DEAUTHORIZE),
    ]);
    const ACTION: &'static str = "to end the runner's authorization";
    const ASKS: bool = true;
}

impl Command {
    pub(super) fn run(self, deployment: &Deployment) -> crate::cli::CommandResult {
        let pool = PoolTarget::from_args(self.pool.as_ref(), self.personal_pool);
        super::check_pool_org(&self.org, pool, self.grant.as_ref())?;
        if let Some(pool) = pool {
            return self.run_pool(deployment, pool);
        }
        self.run_runner(deployment)
    }

    fn run_pool(
        &self,
        deployment: &Deployment,
        target: PoolTarget<'_>,
    ) -> crate::cli::CommandResult {
        let grant = super::selected(self.grant.clone(), self.secret.clone())
            .context("choose a credential or --secret KEY")?;
        let options = &self.options;
        let selection = match PoolSelection::read::<Self>(
            AuthorizationAction::Deauthorize,
            deployment,
            options,
            &grant,
            &self.org,
            target,
            self.confirmation.yes,
        )? {
            Ok(selection) => selection,
            Err(exit) => return Ok(exit),
        };
        match &selection.subject {
            Subject::Grant(grant) => self.end_pool_grant(deployment, &selection, grant),
            Subject::Token(token) => self.end_pool_token(deployment, &selection, token),
        }
    }

    fn end_pool_grant(
        &self,
        deployment: &Deployment,
        selection: &PoolSelection<'_>,
        before: &MemberGrant,
    ) -> crate::cli::CommandResult {
        let options = &self.options;
        let pool = match selection.pool_id(deployment, options)? {
            Ok(pool) => pool,
            Err(exit) => return Ok(exit),
        };
        let api_url = deployment.fingerprint().api_url();
        let Some(authorization) = before.authorizations.iter().find(|authorization| {
            authorization.runner_pool_id.as_deref() == Some(&pool)
                && authorization.organization_id == selection.organization
        }) else {
            return output::pool_report(api_url, &MemberGrantFailure::AuthorizationNotFound)
                .write(api_url, options.json)
                .map_err(Into::into);
        };
        if let Err(exit) = confirm_pool_end(selection, &pool)? {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate credential deauthorization request key")?;
        let after = match super::with_api(deployment, options, |api| {
            end_grant_authorization(api, before, &authorization.id, &key)
        })? {
            Ok(after) => after,
            Err(failure) => {
                return output::pool_report(api_url, &failure)
                    .write(api_url, options.json)
                    .map_err(Into::into);
            }
        };
        let ended = after.as_ref().map(|after| {
            let previously_ended = before.ended_authorizations.as_deref().unwrap_or_default();
            let covered = authorization.runners.as_deref().unwrap_or_default();
            ended_authorization_views(after.ended_authorizations.as_deref().unwrap_or_default())
                .into_iter()
                .filter(|ended| {
                    covered
                        .iter()
                        .any(|runner| runner.runner_id == ended.authorization.runner_id)
                        && !previously_ended
                            .iter()
                            .any(|old| old.id == ended.authorization.id)
                })
                .collect()
        });
        write_deauthorized(
            api_url,
            super::Holder::Grant(&before.id),
            &authorization.id,
            EndedTarget::pool(&pool, ended),
            options.json,
        )
        .map_err(Into::into)
    }

    fn end_pool_token(
        &self,
        deployment: &Deployment,
        selection: &PoolSelection<'_>,
        token: &IntegrationToken,
    ) -> crate::cli::CommandResult {
        let options = &self.options;
        let pool = match selection.pool_id(deployment, options)? {
            Ok(pool) => pool,
            Err(exit) => return Ok(exit),
        };
        let api_url = deployment.fingerprint().api_url();
        let Some(authorization) = token.authorizations.iter().find(|authorization| {
            authorization.runner_pool_id.as_deref() == Some(&pool)
                && authorization.organization_id == selection.organization
        }) else {
            return output::pool_report(
                api_url,
                &MemberGrantFailure::IntegrationTokenAuthorizationNotFound,
            )
            .write(api_url, options.json)
            .map_err(Into::into);
        };
        let pool_name = authorization
            .runner_pool_name
            .as_deref()
            .context("token pool authorization omitted runnerPoolName")?;
        if let Err(exit) = confirm_pool_end(selection, &pool)? {
            return Ok(exit);
        }
        let key = useful_support::generate_idempotency_key()
            .context("generate credential deauthorization request key")?;
        match super::with_api(deployment, options, |api| {
            end_token_authorization(
                api,
                IntegrationTokenOwner::Member,
                token,
                &authorization.id,
                &key,
            )
        })? {
            Ok(()) => write_deauthorized(
                api_url,
                selection.subject.holder(),
                &authorization.id,
                EndedTarget::CredentialPool {
                    runner_pool_id: &pool,
                    runner_pool_name: pool_name,
                },
                options.json,
            ),
            Err(failure) => output::pool_report(api_url, &failure).write(api_url, options.json),
        }
        .map_err(Into::into)
    }

    fn run_runner(self, deployment: &Deployment) -> crate::cli::CommandResult {
        let grant = super::selected(self.grant.clone(), self.secret.clone())
            .context("choose a credential or --secret KEY")?;
        let selection = CredentialSelection::new(&grant, &self.org)?;
        let options = &self.options;
        let runner = RunnerArgs {
            named: self.runner.as_deref(),
            yes: self.confirmation.yes,
            action: AuthorizationAction::Deauthorize,
        };
        let target = match subject_and_runner::<Self>(
            deployment,
            options,
            &selection,
            &runner,
            |subject| {
                runner_choice::to_deauthorize(runner_choice::authorized(
                    deployment,
                    options.http.transport_policy(),
                    subject,
                ))
            },
            |subject| {
                runner_choice::authorized(deployment, options.http.transport_policy(), subject)
            },
            |subject| format!("whose authorization for {} to end", subject.named()),
        )? {
            Ok(target) => target,
            Err(exit) => return Ok(exit),
        };
        let runner_id = target.runner.id.as_str();
        let key = useful_support::generate_idempotency_key()
            .context("generate credential deauthorization request key")?;
        state_then_act::<Self, _>(
            deployment,
            options,
            &target.subject,
            &format!(
                "Ending runner {}'s authorization for {}:",
                target.runner.named,
                target.subject.named()
            ),
            target.asks,
            |api, subject| {
                deauthorize(api, IntegrationTokenOwner::Member, subject, runner_id, &key)
            },
            |api_url, subject, ended, json| write(api_url, subject, runner_id, ended, json),
        )
        .map_err(Into::into)
    }
}

fn confirm_pool_end(
    selection: &PoolSelection<'_>,
    pool: &str,
) -> anyhow::Result<Result<(), ExitCode>> {
    selection.confirm::<Command>(
        AuthorizationAction::Deauthorize,
        format_args!(
            "Ending {} {pool}'s authorization for {}:",
            selection.target.description(),
            selection.subject.named(),
        ),
    )
}

/// The ended authorization's ID and, for a native grant, the grant read after it ended, or
/// `None` when that read failed or there was none to read.
pub(in crate::cli) type Ended = (String, Option<MemberGrant>);

/// Ends `runner_id`'s authorization of `subject` under `key`, the refusal that the runner holds
/// none in force when the subject lists none for it; for a native grant, then reads the grant
/// once more for the ended authorization's removal state and stop.
pub(in crate::cli) fn deauthorize(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
    subject: &Subject,
    runner_id: &str,
    key: &str,
) -> Result<Ended, MemberGrantFailure> {
    // A grant lists only its authorizations in force, and so does a token.
    let authorization_id = subject
        .in_force()
        .iter()
        .find(|authorization| authorization.runner_id == runner_id)
        .map(|authorization| authorization.id.to_owned());
    match subject {
        Subject::Grant(grant) => {
            let authorization_id =
                authorization_id.ok_or(MemberGrantFailure::AuthorizationNotFound)?;
            let after = end_grant_authorization(api, grant, &authorization_id, key)?;
            Ok((authorization_id, after))
        }
        Subject::Token(token) => {
            let authorization_id = authorization_id
                .ok_or(MemberGrantFailure::IntegrationTokenAuthorizationNotFound)?;
            end_token_authorization(api, owner, token, &authorization_id, key)?;
            // A token's runner reports nothing back, so nothing is read after.
            Ok((authorization_id, None))
        }
    }
}

fn end_token_authorization(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
    token: &IntegrationToken,
    id: &str,
    key: &str,
) -> Result<(), MemberGrantFailure> {
    replayed(|| api.deauthorize_integration_token(owner, token.kind(), &token.id, id, key))
}

fn end_grant_authorization(
    api: &MemberGrantApi,
    grant: &MemberGrant,
    id: &str,
    key: &str,
) -> Result<Option<MemberGrant>, MemberGrantFailure> {
    replayed(|| api.deauthorize(&grant.id, id, key))?;
    // A failure to read the removal and stop leaves the authorization ended.
    Ok(
        (grant.kind == MemberGrantKind::ProviderCredentialKindNative)
            .then(|| api.get(&grant.id).ok())
            .flatten(),
    )
}

/// Reports `runner_id`'s ended authorization of `subject`.
pub(in crate::cli) fn write(
    api_url: &str,
    subject: &Subject,
    runner_id: &str,
    (authorization_id, after): Ended,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let ended = after
        .as_ref()
        .and_then(|after| after.ended_authorizations.as_deref())
        .map(ended_authorization_views)
        .into_iter()
        .flatten()
        .find(|ended| ended.authorization.id == authorization_id);
    write_deauthorized(
        api_url,
        subject.holder(),
        &authorization_id,
        super::authorization::EndedTarget::runner(runner_id, ended),
        json,
    )
}
