use std::io::{self, Write};

use anyhow::Context as _;
use serde::Serialize;
use serde_json::Value;
use useful_api::{
    OrganizationProviderDiscovery, OrganizationProviderRow, OrganizationProviderRowLastTest,
    OrganizationProviderRowList, OrganizationProviderRowTestCustody,
    OrganizationProviderRowTestStatus,
};

use crate::cli::write_pretty_json;
use crate::exit_code::{ExitCode, OutcomeClass};

use super::GROUP;

pub(super) fn added(
    row: &OrganizationProviderRow,
    organization: &str,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_pretty_json(row)?;
    } else {
        let mut out = io::stdout().lock();
        write_summary(&mut out, row)?;
        writeln!(
            out,
            "Next, test the provider:\n  {GROUP} test {} --org {organization}",
            row.provider
        )?;
    }
    Ok(ExitCode::Success)
}

pub(super) fn removed(provider: &str, json: bool) -> anyhow::Result<ExitCode> {
    if json {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Removed<'a> {
            outcome: &'static str,
            provider: &'a str,
            revoked_at_provider: bool,
        }
        write_pretty_json(&Removed {
            outcome: "removed",
            provider,
            revoked_at_provider: false,
        })?;
    } else {
        writeln!(
            io::stdout().lock(),
            "Removed provider {provider}. Removing a provider revokes nothing at the provider."
        )?;
    }
    Ok(ExitCode::Success)
}

pub(super) fn list(list: &OrganizationProviderRowList, json: bool) -> anyhow::Result<ExitCode> {
    if json {
        write_pretty_json(list)?;
    } else {
        let mut out = io::stdout().lock();
        if list.items.is_empty() {
            writeln!(out, "No organization providers.")?;
        }
        for row in &list.items {
            write_summary(&mut out, row)?;
        }
    }
    Ok(ExitCode::Success)
}

pub(super) fn show(row: &OrganizationProviderRow, json: bool) -> anyhow::Result<ExitCode> {
    if json {
        write_pretty_json(row)?;
    } else {
        let mut out = io::stdout().lock();
        write_summary(&mut out, row)?;
        for (field, label) in [("displayName", "display name"), ("issuer", "issuer")] {
            if let Some(value) = row.row.get(field).and_then(Value::as_str) {
                writeln!(out, "{label}: {value}")?;
            }
        }
        if let Some(setup) = row.client_setup {
            writeln!(out, "client setup: {}", label(setup)?)?;
        }
        writeln!(out, "client stored: {}", row.client.stored)?;
        if let Some(id) = &row.client.client_id {
            writeln!(out, "client ID: {id}")?;
        }
        if let Some(test) = &row.last_test {
            write_test(&mut out, test)?;
        } else {
            writeln!(out, "last test: none")?;
        }
    }
    Ok(ExitCode::Success)
}

fn write_summary(out: &mut impl Write, row: &OrganizationProviderRow) -> anyhow::Result<()> {
    write!(
        out,
        "{} · state: {} · revision: {}",
        row.provider,
        label(row.state)?,
        row.revision
    )?;
    if let Some(conflict) = &row.conflict {
        write!(out, " · conflict: {}", label(conflict.kind)?)?;
        if let Some(with) = &conflict.with {
            write!(out, " with {with}")?;
        }
        if let Some(detail) = &conflict.detail {
            write!(out, " ({detail})")?;
        }
    }
    writeln!(out)?;
    Ok(())
}

pub(super) fn write_test(
    out: &mut impl Write,
    test: &OrganizationProviderRowLastTest,
) -> anyhow::Result<()> {
    writeln!(
        out,
        "last test: {} · status: {} · revision: {}",
        test.id,
        label(test.status)?,
        test.revision
    )?;
    if let Some(reason) = test.reason {
        writeln!(out, "reason: {}", label(reason)?)?;
    }
    if let Some(custody) = test.custody {
        writeln!(out, "custody: {}", label(custody)?)?;
    }
    if let Some(lifetime) = test.access_token_lifetime_seconds {
        writeln!(out, "access token lifetime: {lifetime}s")?;
    }
    if let Some(issued) = test.refresh_token_issued {
        writeln!(out, "refresh token issued: {issued}")?;
    }
    if let Some(revocation) = test.revocation {
        writeln!(out, "test token revocation: {}", label(revocation)?)?;
    }
    if test.status == OrganizationProviderRowTestStatus::Passed
        && test.custody == Some(OrganizationProviderRowTestCustody::Stored)
    {
        writeln!(
            out,
            "A runner receives a durable token. Revoking it in Cloud revokes it at the provider \
             only where the provider supports revocation."
        )?;
    }
    Ok(())
}

pub(super) fn discovery(
    discovery: &OrganizationProviderDiscovery,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_pretty_json(discovery)?;
    } else {
        let mut out = io::stdout().lock();
        writeln!(out, "issuer: {}", discovery.issuer)?;
        if let Some(metadata) = &discovery.metadata {
            writeln!(out, "discovered metadata:")?;
            serde_json::to_writer_pretty(&mut out, metadata)?;
            writeln!(out)?;
        }
        if let Some(row) = &discovery.row {
            writeln!(out, "discovered row:")?;
            serde_json::to_writer_pretty(&mut out, row)?;
            writeln!(out)?;
        } else if let Some(proposal) = &discovery.proposal {
            writeln!(out, "proposed row:")?;
            serde_json::to_writer_pretty(&mut out, proposal)?;
            writeln!(out)?;
        } else if let Some(reason) = discovery.reason {
            writeln!(out, "no proposal: {}", label(reason)?)?;
        } else {
            writeln!(out, "no proposal")?;
        }
    }
    Ok(if discovery.row.is_some() || discovery.proposal.is_some() {
        ExitCode::Success
    } else {
        OutcomeClass::GeneralFailure.exit_code()
    })
}

/// The generated enums carry their wire name as a JSON string.
pub(super) fn label(value: impl Serialize) -> anyhow::Result<String> {
    useful_support::wire_name(value).context("invalid provider metadata label")
}
