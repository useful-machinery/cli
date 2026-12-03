//! A token service's token and a secret, as both `integration` groups act on them:
//! `useful account credential` on the member's and `useful org credential` on the organization's.
//! Here are the reads of an owner's records and of the token services the deployment serves, the
//! value read from a file, standard input or a prompt that does not echo and stored under one
//! request key, and the views and documents of a record in `output`. The value stays in zeroizing
//! storage from the read to the request body and is dropped once sent; no view names it.

mod output;

use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::path::Path;

use anyhow::Context as _;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

use super::account::grant::replayed;
use super::paging::every_page;
use super::secret_file::{SecretInput, one_line, prompt_without_echo};
use super::{ApiFailureReport, CommandFailure, CommandResult};
use crate::exit_code::ExitCode;
use useful_api::{
    HttpTransportPolicy, IntegrationToken, IntegrationTokenKind, IntegrationTokenName,
    IntegrationTokenOwner, MEMBER_GRANT_PAGE, MemberGrantApi, MemberGrantFailure,
    ServedTokenService,
};
use useful_human_auth::Deployment;
use useful_support::utc_now;

pub(in crate::cli) use output::{ListedToken, Tokens, write_refusal, write_revoked};

/// The most bytes of a token or a secret value.
const MAX_TOKEN: usize = 4096;

/// A token read from a file or standard input: at most [`MAX_TOKEN`] bytes, and one trailing LF
/// or CRLF, which is trimmed after reading.
const TOKEN_INPUT: SecretInput = SecretInput {
    name: "token credential",
    max_bytes: MAX_TOKEN as u64 + 2,
    max_text: "4 KiB",
};

/// A secret value read from a file or standard input, under [`TOKEN_INPUT`]'s limits.
const SECRET_INPUT: SecretInput = SecretInput {
    name: "secret value",
    ..TOKEN_INPUT
};

/// Every unrevoked token of `owner`, read to the last page.
pub(in crate::cli) fn every(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
) -> Result<Vec<IntegrationToken>, MemberGrantFailure> {
    every_of(api, owner, IntegrationTokenKind::Service)
}

/// Every unrevoked secret of `owner`, read to the last page.
pub(in crate::cli) fn every_secret(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
) -> Result<Vec<IntegrationToken>, MemberGrantFailure> {
    every_of(api, owner, IntegrationTokenKind::Secret)
}

fn every_of(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
    kind: IntegrationTokenKind,
) -> Result<Vec<IntegrationToken>, MemberGrantFailure> {
    let invalid = MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    };
    every_page(invalid, |cursor| {
        api.integration_tokens(owner, kind, Some(MEMBER_GRANT_PAGE), cursor)
            .map(|page| (page.items, page.next_cursor))
    })
}

/// The owner's unrevoked token of `service`, read from every page of the owner's tokens.
pub(in crate::cli) fn held(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
    service: &str,
) -> Result<Option<IntegrationToken>, MemberGrantFailure> {
    Ok(every(api, owner)?
        .into_iter()
        .find(|token| token.name.as_str() == service))
}

pub(in crate::cli) const SECRET_HELP: &str = "Name a stored secret by its environment variable key";
pub(in crate::cli) const EXPIRES_HELP: &str =
    "Expire this secret version at a future RFC 3339 timestamp";

pub(in crate::cli) fn parse_key(key: &str) -> Result<String, String> {
    if useful_api::valid_secret_key(key) {
        Ok(key.to_owned())
    } else {
        Err("secret key must be 1 to 64 ASCII letters, digits or underscores and start with a letter or underscore".to_owned())
    }
}

pub(in crate::cli) fn parse_expiry(value: &str) -> Result<String, String> {
    let expiry = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| "expiry must be an RFC 3339 timestamp".to_owned())?;
    if expiry <= utc_now() {
        return Err("expiry must be in the future".to_owned());
    }
    // The parser admits spellings Cloud's decoder refuses, so the canonical form is what is sent.
    expiry
        .format(&Rfc3339)
        .map_err(|_| "expiry must be an RFC 3339 timestamp".to_owned())
}

/// A secret a command names: by its key, or by its `itk_` ID.
#[derive(Clone, Debug)]
pub(in crate::cli) enum SecretTarget {
    Key(String),
    Id(String),
}

impl SecretTarget {
    pub(in crate::cli) fn argument(&self) -> String {
        match self {
            Self::Key(key) => format!("--secret {key}"),
            Self::Id(id) => id.clone(),
        }
    }
}

/// The owner's unrevoked secret `target` names, read from every page of the owner's secrets.
pub(in crate::cli) fn held_secret(
    api: &MemberGrantApi,
    owner: IntegrationTokenOwner<'_>,
    target: &SecretTarget,
) -> Result<Option<IntegrationToken>, MemberGrantFailure> {
    Ok(every_secret(api, owner)?
        .into_iter()
        .find(|secret| match target {
            SecretTarget::Key(key) => secret.name.as_str() == key,
            SecretTarget::Id(id) => &secret.id == id,
        }))
}

/// The token services the deployment serves: none from one that serves none or predates the
/// served read, which is then asked for no token list.
pub(in crate::cli) fn served(
    api: &MemberGrantApi,
) -> Result<Vec<ServedTokenService>, MemberGrantFailure> {
    Ok(api
        .served_integrations()?
        .map(|served| served.token_services)
        .unwrap_or_default())
}

/// The display name the directory of the organization `reference` names, an ID or a slug, gives
/// each principal, by ID, read to the last page. A read that fails names nobody, so each
/// principal is shown by ID.
pub(in crate::cli) fn directory(api: &MemberGrantApi, reference: &str) -> BTreeMap<String, String> {
    let invalid = MemberGrantFailure::InvalidResponse {
        credential_rejected: false,
    };
    every_page(invalid, |cursor| {
        api.organization_directory(reference, Some(MEMBER_GRANT_PAGE), cursor)
    })
    .map(|entries| {
        entries
            .into_iter()
            .filter_map(|(principal, name)| Some((principal, name?)))
            .collect()
    })
    .unwrap_or_default()
}

/// The refusal of `reconnect` for a service whose token is not held, `credential_not_found` with
/// exit 1: `reconnect` never makes a token, and `connect`, the command that does, is the
/// remedy.
pub(in crate::cli) fn not_held(held: &str, connect: &str) -> ApiFailureReport {
    ApiFailureReport::new(
        "credential_not_found",
        format!("error: {held}"),
        format!("Connect it first:\n  {connect}"),
        crate::exit_code::OutcomeClass::GeneralFailure,
    )
}

/// What a token service is called for people: the name the deployment gives it, else its id.
fn title(service: &ServedTokenService) -> &str {
    service.display_name.as_deref().unwrap_or(&service.name)
}

/// What a store stores: a token of a token service, or a secret under a key with the expiry of
/// the version stored.
#[derive(Clone, Copy)]
pub(in crate::cli) enum Stored<'a> {
    Service(&'a ServedTokenService),
    Secret {
        key: &'a str,
        expires_at: Option<&'a str>,
    },
}

impl Stored<'_> {
    fn name(&self) -> IntegrationTokenName {
        match self {
            Self::Service(service) => IntegrationTokenName::Service(service.name.clone()),
            Self::Secret { key, .. } => IntegrationTokenName::Key((*key).to_owned()),
        }
    }
}

/// Storing an owner's token of one service or secret under one key: where, as whom, how its
/// result is printed and where the value is read from.
pub(in crate::cli) struct Store<'a> {
    pub(in crate::cli) deployment: &'a Deployment,
    pub(in crate::cli) policy: HttpTransportPolicy,
    pub(in crate::cli) json: bool,
    pub(in crate::cli) owner: IntegrationTokenOwner<'a>,
    /// The slug the command named the owner organization by, which the record's view states
    /// beside its ID; none for the member's token.
    pub(in crate::cli) slug: Option<&'a str>,
    pub(in crate::cli) stored: Stored<'a>,
    /// `--from-file`: a private file, or `-` for standard input.
    pub(in crate::cli) from_file: Option<&'a Path>,
}

impl Store<'_> {
    /// Connects the owner's first token of the service: reads the owner's tokens, and where
    /// one of the service is held refuses with `refuse_held`, exit 2, before any token is
    /// read; otherwise reads the token and stores it. A failure is reported with `report`'s
    /// remedy and status.
    pub(in crate::cli) fn connect(
        &self,
        report: impl Fn(&MemberGrantFailure) -> ApiFailureReport,
        refuse_held: impl FnOnce(&IntegrationToken) -> CommandFailure,
    ) -> CommandResult {
        let api_url = self.deployment.fingerprint().api_url();
        let held =
            super::with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                match self.stored {
                    Stored::Service(service) => held(api, self.owner, &service.name),
                    Stored::Secret { key, .. } => {
                        held_secret(api, self.owner, &SecretTarget::Key(key.to_owned()))
                    }
                }
            })?;
        match held {
            Ok(None) => self.store(false, report),
            Ok(Some(token)) => Err(refuse_held(&token)),
            Err(failure) => Ok(write_refusal(api_url, &report(&failure), self.json)?),
        }
    }

    /// Reads the token and stores it once, again under the same key when the answer was lost:
    /// with `replace` as the next version of the token the owner holds, which keeps its ID and
    /// its authorizations. A failure is reported with `report`'s remedy and status; a token
    /// that cannot be read or is not 1 to [`MAX_TOKEN`] printable ASCII characters without a
    /// space is exit 2 with nothing sent.
    pub(in crate::cli) fn store(
        &self,
        replace: bool,
        report: impl Fn(&MemberGrantFailure) -> ApiFailureReport,
    ) -> CommandResult {
        let api_url = self.deployment.fingerprint().api_url();
        let token = self.read()?;
        let key = useful_support::generate_idempotency_key()
            .context("generate stored credential request key")?;
        let name = self.stored.name();
        let expires_at = match self.stored {
            Stored::Service(_) => None,
            Stored::Secret { expires_at, .. } => expires_at,
        };
        let stored =
            super::with_human_session_api(self.deployment, self.policy, |api: &MemberGrantApi| {
                replayed(|| {
                    api.store_integration_token(
                        self.owner, &name, &token, replace, expires_at, &key,
                    )
                })
            })?;
        drop(token);
        Ok(match stored {
            Ok(record) => output::write_connected(api_url, &record, self.slug, replace, self.json)?,
            Err(failure) => {
                let exit = write_refusal(api_url, &report(&failure), self.json)?;
                // A secret stored by another command since the read is the usage error the
                // read would have refused.
                if matches!(self.stored, Stored::Secret { .. })
                    && !replace
                    && failure == MemberGrantFailure::IntegrationTokenExists
                {
                    ExitCode::UsageError
                } else {
                    exit
                }
            }
        })
    }

    /// Reads the token: from `--from-file`, a private file or `-` for standard input; without it
    /// from standard input when that is no terminal, and otherwise at a prompt on the terminal
    /// that does not echo. One trailing line ending is trimmed, and a read that fails or a token
    /// that is not 1 to [`MAX_TOKEN`] printable ASCII characters without a space is exit 2,
    /// whose message never quotes the input.
    fn read(&self) -> Result<Zeroizing<Vec<u8>>, CommandFailure> {
        let (input, what) = match self.stored {
            Stored::Service(service) => (TOKEN_INPUT, format!("{} token", title(service))),
            Stored::Secret { key, .. } => (SECRET_INPUT, format!("{key} secret")),
        };
        let read = match self.from_file {
            Some(path) => input.read(path),
            None if !io::stdin().is_terminal() => input.read(Path::new("-")),
            None => prompt_without_echo(&format!("Paste the {what} (input is hidden): ")),
        };
        read.and_then(|bytes| one_line(&what, MAX_TOKEN, bytes))
            .map_err(|error| CommandFailure::with_exit_code(error, ExitCode::UsageError))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn secret_keys_are_exact_environment_variable_names() {
        for accepted in ["DEPLOY_KEY", "github", "_private2", &"x".repeat(64)] {
            assert_eq!(super::parse_key(accepted).as_deref(), Ok(accepted));
        }
        for rejected in [
            "",
            "2first",
            "has-dash",
            "has space",
            "náme",
            &"x".repeat(65),
        ] {
            assert!(super::parse_key(rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn an_expiry_is_sent_in_the_form_cloud_reads() {
        // RFC 3339 admits a lowercase or blank separator, which Cloud's decoder refuses.
        for loose in ["2999-01-01t00:00:00z", "2999-01-01 00:00:00Z"] {
            assert_eq!(
                super::parse_expiry(loose).as_deref(),
                Ok("2999-01-01T00:00:00Z"),
                "{loose}"
            );
        }
        assert_eq!(
            super::parse_expiry("2999-01-01T02:00:00+02:00").as_deref(),
            Ok("2999-01-01T02:00:00+02:00")
        );
    }
}
