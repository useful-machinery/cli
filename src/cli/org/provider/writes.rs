use std::collections::HashMap;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::Args;
use serde_json::Value;
use useful_api::{
    MemberGrantApi, MemberGrantFailure, OrganizationProviderRowClientInput,
    OrganizationProviderRowCreateRequest, OrganizationProviderRowUpdateRequest, ProviderRowRefusal,
};
use useful_human_auth::Deployment;
use zeroize::Zeroizing;

use crate::cli::account::grant::replayed;
use crate::cli::secret_file::{SecretInput, one_line, prompt_without_echo};
use crate::cli::{ApiFailureReport, CommandFailure, CommandResult, ConfirmationArgs};
use crate::exit_code::{ExitCode, OutcomeClass};

use super::{GROUP, OrgProviders, ProviderOptions, ProviderTarget, output};

const MAX_ROW: u64 = 16 * 1024;
const MAX_SECRET: usize = 4096;
const CLIENT_SECRET: SecretInput = SecretInput {
    name: "OAuth client secret",
    max_bytes: MAX_SECRET as u64 + 2,
    max_text: "4 KiB",
};

type Row = HashMap<String, Value>;

#[derive(Debug, Args)]
pub(super) struct AddCommand {
    #[arg(value_name = "ISSUER", help = "OAuth issuer URL")]
    issuer: String,
    #[arg(
        long,
        value_name = "FILE",
        help = "JSON provider row file (required when discovery returns only a proposal)"
    )]
    row: Option<PathBuf>,
    #[command(flatten)]
    client: ClientArgs,
    #[command(flatten)]
    options: ProviderOptions,
}

#[derive(Debug, Args)]
pub(super) struct UpdateCommand {
    #[command(flatten)]
    target: ProviderTarget,
    #[arg(long, value_name = "FILE", help = "JSON provider row file")]
    row: PathBuf,
    #[command(flatten)]
    client: ClientArgs,
    #[arg(
        long,
        value_name = "REVISION",
        value_parser = clap::value_parser!(i64).range(1..),
        help = "Revision to edit (defaults to the current revision)"
    )]
    revision: Option<i64>,
}

#[derive(Debug, Args)]
pub(super) struct RemoveCommand {
    #[command(flatten)]
    target: ProviderTarget,
    #[command(flatten)]
    confirmation: ConfirmationArgs,
}

#[derive(Debug, Args)]
struct ClientArgs {
    #[arg(
        long,
        value_name = "ID",
        requires = "client_secret_file",
        help = "Configured OAuth client ID"
    )]
    client_id: Option<String>,
    #[arg(
        long,
        value_name = "PATH|-",
        requires = "client_id",
        help = "Read the configured OAuth client secret from a private file or standard input"
    )]
    client_secret_file: Option<PathBuf>,
}

struct ConfiguredClient {
    id: String,
    secret: Zeroizing<String>,
}

impl ConfiguredClient {
    fn request(&self) -> Box<OrganizationProviderRowClientInput> {
        Box::new(OrganizationProviderRowClientInput::new(
            self.id.clone(),
            self.secret.to_string(),
        ))
    }
}

fn read_row(path: &Path) -> anyhow::Result<Row> {
    let file =
        File::open(path).with_context(|| format!("open provider row file {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_ROW + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read provider row file {}", path.display()))?;
    if bytes.len() as u64 > MAX_ROW {
        bail!("provider row file exceeds 16 KiB");
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        anyhow::anyhow!(
            "provider row file must be one JSON object (line {}, column {})",
            error.line(),
            error.column()
        )
    })
}

impl ClientArgs {
    fn read_client(self) -> anyhow::Result<Option<ConfiguredClient>> {
        let (Some(id), Some(path)) = (self.client_id, self.client_secret_file) else {
            return Ok(None);
        };
        let bytes = if path == Path::new("-") && io::stdin().is_terminal() {
            prompt_without_echo("Paste the OAuth client secret (input is hidden): ")
        } else {
            CLIENT_SECRET.read(&path)
        }?;
        let bytes = one_line(CLIENT_SECRET.name, MAX_SECRET, bytes)?;
        let secret = std::str::from_utf8(&bytes).context("read OAuth client secret")?;
        Ok(Some(ConfiguredClient {
            id,
            secret: Zeroizing::new(secret.to_owned()),
        }))
    }
}

impl AddCommand {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        // Refused before the row file or the client secret is read.
        self.options.require_human_session()?;
        let row = self
            .row
            .as_deref()
            .map(read_row)
            .transpose()
            .map_err(usage)?;
        if row
            .as_ref()
            .and_then(|row| row.get("issuer"))
            .is_some_and(|value| value.as_str() != Some(self.issuer.as_str()))
        {
            return Err(usage(anyhow::anyhow!(
                "the provider row issuer must match ISSUER"
            )));
        }
        let client = self.client.read_client().map_err(usage)?;
        self.options.execute(deployment, |providers| {
            providers.add(&self.issuer, row, client)
        })
    }
}

impl UpdateCommand {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        self.target.options.require_human_session()?;
        let row = read_row(&self.row).map_err(usage)?;
        let client = self.client.read_client().map_err(usage)?;
        self.target.options.execute(deployment, |providers| {
            providers.update(&self.target.provider, self.revision, row, client)
        })
    }
}

impl RemoveCommand {
    pub(super) fn execute(self, deployment: &Deployment) -> CommandResult {
        self.target.options.execute(deployment, |providers| {
            providers.remove(&self.target.provider)
        })
    }
}

fn usage(error: anyhow::Error) -> CommandFailure {
    CommandFailure::with_exit_code(error, ExitCode::UsageError)
}

impl OrgProviders<'_> {
    pub(super) fn mutation<T>(
        &self,
        mut operation: impl FnMut(&MemberGrantApi, &str) -> Result<T, MemberGrantFailure>,
    ) -> anyhow::Result<Result<T, MemberGrantFailure>> {
        let key =
            useful_support::generate_idempotency_key().context("generate provider request key")?;
        self.call(|api| replayed(|| operation(api, &key)))
    }

    fn add(
        &self,
        issuer: &str,
        row: Option<Row>,
        client: Option<ConfiguredClient>,
    ) -> anyhow::Result<ExitCode> {
        let discovery =
            match self.call(|api| api.discover_organization_provider(self.organization, issuer))? {
                Ok(discovery) => discovery,
                Err(failure) => return self.write_failure(&failure),
            };
        let mut merged = if let Some(discovered) = discovery.row {
            discovered
        } else if let Some(proposal) = discovery.proposal {
            if row.is_none() {
                writeln!(
                    io::stderr().lock(),
                    "error: --row is required when discovery returns only a proposal"
                )?;
                return Ok(ExitCode::UsageError);
            }
            serde_json::from_value(serde_json::to_value(proposal)?)?
        } else {
            return output::discovery(&discovery, self.json);
        };
        if let Some(row) = row {
            merged.extend(row);
        }
        let result = self.mutation(|api, key| {
            let mut request = OrganizationProviderRowCreateRequest::new(merged.clone());
            request.client = client.as_ref().map(ConfiguredClient::request);
            api.create_organization_provider_row(self.organization, request, key)
        })?;
        drop(client);
        match result {
            Ok(row) => output::added(&row, self.organization, self.json),
            Err(failure) => self.write_failure(&failure),
        }
    }

    fn update(
        &self,
        provider: &str,
        revision: Option<i64>,
        row: Row,
        client: Option<ConfiguredClient>,
    ) -> anyhow::Result<ExitCode> {
        let revision = match revision {
            Some(revision) => revision,
            None => match self.find_row(provider)? {
                Ok(Some(current)) => current.revision,
                Ok(None) => return self.not_found(provider),
                Err(failure) => return self.write_failure(&failure),
            },
        };
        let result = self.mutation(|api, key| {
            let mut request = OrganizationProviderRowUpdateRequest::new(revision, row.clone());
            request.client = client.as_ref().map(ConfiguredClient::request);
            api.update_organization_provider_row(self.organization, provider, request, key)
        })?;
        drop(client);
        match result {
            Ok(row) => output::show(&row, self.json),
            Err(MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::RevisionConflict)) => {
                let org = self.organization;
                ApiFailureReport::new(
                    "provider_row_revision_conflict",
                    format!("error: provider {provider} has changed since revision {revision}"),
                    format!(
                        "Show the current provider row:\n  {GROUP} show {provider} --org {org}"
                    ),
                    OutcomeClass::GeneralFailure,
                )
                .write(self.api_url(), self.json)
            }
            Err(failure) => self.write_failure(&failure),
        }
    }

    pub(super) fn disable(&self, provider: &str) -> anyhow::Result<ExitCode> {
        match self.mutation(|api, key| {
            api.disable_organization_provider_row(self.organization, provider, key)
        })? {
            Ok(row) => output::show(&row, self.json),
            Err(failure) => self.write_failure(&failure),
        }
    }

    fn remove(&self, provider: &str) -> anyhow::Result<ExitCode> {
        match self.mutation(|api, key| {
            api.delete_organization_provider_row(self.organization, provider, key)
        })? {
            Ok(()) => output::removed(provider, self.json),
            Err(MemberGrantFailure::ProviderRowRefused(ProviderRowRefusal::HasCredentials {
                count,
            })) => {
                let credentials = match count {
                    Some(1) => "1 unrevoked credential".to_owned(),
                    Some(count) => format!("{count} unrevoked credentials"),
                    None => "unrevoked credentials".to_owned(),
                };
                ApiFailureReport::new(
                    "provider_row_has_credentials",
                    format!("error: provider {provider} still has {credentials}"),
                    "Revoke the remaining credentials before removing the provider.",
                    OutcomeClass::GeneralFailure,
                )
                .write(self.api_url(), self.json)
            }
            Err(failure) => self.write_failure(&failure),
        }
    }
}
