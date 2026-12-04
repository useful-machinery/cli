use clap::Args;

use super::super::super::integration_token::{self, Tokens};
use crate::exit_code::ExitCode;
use useful_api::{IntegrationTokenOwner, MemberGrantKind};
use useful_human_auth::Deployment;

use super::{Options, accounts, every_grant, output, projection, sign_in, unrevoked};

pub(super) const ABOUT: &str =
    "List your provider credentials, token credentials, secrets and runner sign-ins";

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(flatten)]
    options: Options,
}

impl Command {
    /// Reads every grant of the member and then the providers the deployment serves, to name
    /// the other OAuth providers they hold nothing of, and, where that read names a token
    /// service, the member's tokens: against a deployment that serves none no token list is
    /// read. A deployment that predates the served read names none, and a read that fails
    /// otherwise fails the command as a failed grant read does. The member's secrets are read
    /// every time, followed by the member's sign-ins. It reads the slug of each organization named by a grant or a served
    /// provider, and nothing else of an organization's.
    pub(super) fn run(self, deployment: &Deployment) -> anyhow::Result<ExitCode> {
        let json = self.options.json;
        let read = super::with_api(deployment, &self.options, |api| {
            let mut grants: Vec<_> = every_grant(api)?.into_iter().filter(unrevoked).collect();
            // Cloud lists OAuth grants first; the order is kept whatever it sends.
            grants.sort_by_key(|grant| grant.kind != MemberGrantKind::ProviderCredentialKindOAuth);
            // One read names both the providers and the token services served.
            let served = api.served_integrations()?;
            let tokens = match &served {
                Some(served) if !served.token_services.is_empty() => {
                    integration_token::every(api, IntegrationTokenOwner::Member)?
                }
                _ => Vec::new(),
            };
            let providers = served.map(|served| served.providers).unwrap_or_default();
            let secrets = integration_token::every_secret(api, IntegrationTokenOwner::Member)?;
            let mut sign_ins = sign_in::every_sign_in(api)?;
            sign_ins.retain(projection::listed_sign_in);
            let organizations = accounts::organization_slugs(
                api,
                grants
                    .iter()
                    .filter_map(|grant| grant.organization_id.as_deref())
                    .chain(
                        providers
                            .iter()
                            .filter_map(|provider| provider.organization_id.as_deref()),
                    ),
            );
            Ok((
                grants,
                providers,
                Tokens::member(tokens),
                Tokens::member(secrets),
                sign_ins,
                organizations,
            ))
        })?;
        let api_url = deployment.fingerprint().api_url();
        let (grants, served, tokens, secrets, sign_ins, organizations) = match read {
            Ok(read) => read,
            Err(failure) => return output::failure(api_url, &failure, json),
        };
        let accounts = accounts::named(
            deployment,
            self.options.http.transport_policy(),
            &grants,
            organizations,
        )?;
        output::write_list(
            api_url,
            output::Listed {
                grants: &grants,
                tokens: &tokens,
                secrets: &secrets,
                sign_ins: &sign_ins,
                providers: &projection::providers(&served),
                accounts: &accounts,
            },
            json,
        )
    }
}
