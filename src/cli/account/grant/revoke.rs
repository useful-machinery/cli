use anyhow::Context;
use clap::Args;

use super::super::super::integration_token;
use crate::cli::CommandResult;
use crate::exit_code::ExitCode;
use useful_api::{IntegrationTokenOwner, MemberGrantKind};
use useful_human_auth::Deployment;

use super::confirmation::{
    self, Confirmation, Kind, NATIVE_REVOKE, SECRET_REVOKE, Stated, Statement, TOKEN_REVOKE,
};
use super::{
    CredentialSelection, GRANT_HELP, GrantArg, Options, RUNNER_HELP, Subject, act_on, output,
    replayed,
};

pub(super) const ABOUT: &str = "Revoke one of your credentials or end a runner sign-in";

#[derive(Debug, Args)]
pub(in crate::cli) struct Command {
    #[arg(value_name = "CREDENTIAL", value_parser = super::parse_grant, help = GRANT_HELP, required_unless_present = "secret")]
    grant: Option<GrantArg>,

    #[arg(long, value_name = "KEY", value_parser = crate::cli::integration_token::parse_key, conflicts_with = "grant", help = crate::cli::integration_token::SECRET_HELP)]
    secret: Option<String>,

    #[arg(long, value_name = "RUNNER", help = RUNNER_HELP)]
    runner: Option<String>,

    #[command(flatten)]
    org: crate::cli::context::OrgArgs,

    #[command(flatten)]
    confirmation: Confirmation<Self>,

    #[command(flatten)]
    options: Options,
}

/// What revoking does: an OAuth grant is erased and revoked at the provider, a native grant's
/// runners' runs are asked to stop, and a token is erased from Cloud alone.
impl Stated for Command {
    const COMMAND: &'static str = "useful account credential disconnect";
    const STATEMENT: Statement = Statement(&[
        (
            Kind::Grant(MemberGrantKind::ProviderCredentialKindOAuth),
            &[
                "the credential is erased, and revoked at the provider where the provider offers it; \
                 no run can be issued a token from it again",
            ],
        ),
        (
            Kind::Grant(MemberGrantKind::ProviderCredentialKindNative),
            NATIVE_REVOKE,
        ),
        (
            Kind::RunnerSignIn,
            &[
                "the runner signs out and removes the sign-in",
                "your runs on that runner then wait for a sign-in or use another credential their workflow admits",
            ],
        ),
        (Kind::Token, TOKEN_REVOKE),
        (Kind::Secret, SECRET_REVOKE),
    ]);
    const ACTION: &'static str = "to revoke the credential";
}

impl Command {
    /// Revokes what `CREDENTIAL` names: a grant, or the member's token of a token
    /// service.
    pub(super) fn run(self, deployment: &Deployment) -> CommandResult {
        let grant = super::selected(self.grant.clone(), self.secret.clone())
            .context("choose a credential or --secret KEY")?;
        super::check_sign_in_runner(&grant, self.runner.as_deref())?;
        let key = useful_support::generate_idempotency_key()
            .context("generate credential revocation request key")?;
        if grant.runner_sign_in() {
            return Ok(self.end_sign_in(deployment, &grant, &key)?);
        }
        let selection = CredentialSelection::new(&grant, &self.org)?;
        act_on::<Self, _>(
            deployment,
            &self.options,
            &selection,
            |subject| format!("Revoking {}:", subject.named()),
            |api, subject| match subject {
                Subject::Grant(grant) => {
                    replayed(|| api.revoke(&grant.id, &key))?;
                    // A revoked native grant is still read back. The read only reports each
                    // runner's removal and stop; its failure leaves the revocation done. An
                    // OAuth grant's runners kept no copy.
                    Ok(
                        (grant.kind == MemberGrantKind::ProviderCredentialKindNative)
                            .then(|| api.get(&grant.id).ok()),
                    )
                }
                // A token's runners are issued it no more; nothing is read after.
                Subject::Token(token) => {
                    replayed(|| {
                        api.revoke_integration_token(
                            IntegrationTokenOwner::Member,
                            token.kind(),
                            &token.id,
                            &key,
                        )
                    })?;
                    Ok(None)
                }
            },
            |api_url, subject, after, json| match subject {
                Subject::Grant(grant) => {
                    output::write_revoke(api_url, grant, after.as_ref().map(Option::as_ref), json)
                }
                Subject::Token(token) => {
                    integration_token::write_revoked(api_url, token, None, json)
                }
            },
            |id| format!("useful account credential disconnect {id} --yes"),
        )
        .map_err(Into::into)
    }

    fn end_sign_in(
        &self,
        deployment: &Deployment,
        target: &GrantArg,
        key: &str,
    ) -> anyhow::Result<ExitCode> {
        let sign_in = match super::read_sign_in(
            deployment,
            &self.options,
            target,
            self.runner.as_deref(),
            output::Family::Document,
        )? {
            Ok(sign_in) => sign_in,
            Err(exit) => return Ok(exit),
        };
        confirmation::state(
            format_args!(
                "Disconnecting sign-in {} on {}:",
                sign_in.id, sign_in.runner_name
            ),
            Self::STATEMENT.of(Kind::RunnerSignIn),
        )?;
        let api_url = deployment.fingerprint().api_url();
        let after = super::with_api(deployment, &self.options, |api| {
            replayed(|| api.end_runner_sign_in(&sign_in.id, key))?;
            api.get_runner_sign_in(&sign_in.id)
        })?;
        match after {
            Ok(sign_in) => output::write_sign_in(
                api_url,
                &sign_in,
                "revoked",
                "Sign-in disconnected.",
                self.options.json,
            ),
            Err(failure) => output::failure(api_url, &failure, self.options.json),
        }
    }
}
