//! The organization's GitHub integration authorizations on the selected runner. The doctor
//! shows them beside the GitHub requirement without changing its state, code or metBy.

use std::io::{self, Write};

use serde::{Serialize, Serializer};
use useful_api::{
    ConnectionAuthorization, ConnectionAuthorizationFilter, ConnectionAuthorizationRuns,
    MemberGrantApi, MemberGrantFailure,
};

use useful_execution::visible_text;

use super::readiness::{Ending, FamilyFailure, Session};
use crate::cli::paging::every_page;

/// The provider whose authorizations are read: Cloud issues only the GitHub App installation
/// to a runner through one.
const PROVIDER: &str = "github";

/// The largest page the integration authorization list serves.
const PAGE_LIMIT: i32 = 200;

/// The runner's integration authorizations in force.
pub(super) struct Authorization<'a> {
    runner: &'a str,
    in_force: Vec<InForce>,
}

/// An authorization in force, as the doctor shows it.
#[derive(Serialize)]
pub(super) struct InForce {
    id: String,
    #[serde(serialize_with = "runs_name")]
    runs: ConnectionAuthorizationRuns,
    #[serde(rename = "integrationAccount")]
    integration_account: String,
}

fn runs_name<S: Serializer>(
    runs: &ConnectionAuthorizationRuns,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(runs.name())
}

/// Reads every GitHub integration authorization in force on the runner. The result is absent
/// if Cloud refuses this optional read or cannot serve it.
pub(super) fn read<'a>(
    session: &Session<'_>,
    runner: &'a str,
) -> anyhow::Result<Result<Option<Authorization<'a>>, Ending>> {
    let filter = ConnectionAuthorizationFilter {
        provider: Some(PROVIDER),
        ..ConnectionAuthorizationFilter::default()
    };
    let listed = session.call(
        MemberGrantApi::new,
        "prepare integration authorization networking",
        |api, organization| {
            every_page(
                MemberGrantFailure::InvalidResponse {
                    credential_rejected: false,
                },
                |cursor| {
                    api.connection_authorizations(organization, filter, Some(PAGE_LIMIT), cursor)
                        .map(|page| (page.items, page.next_cursor))
                },
            )
        },
    )?;
    let items = match listed {
        Ok(items) => items,
        Err(failure) => return Ok(failure.ending().map_or(Ok(None), Err)),
    };
    Ok(Ok(Some(Authorization {
        runner,
        in_force: items
            .into_iter()
            .filter(|authorization| {
                authorization.runner_id.as_deref() == Some(runner)
                    || authorization.runners.as_deref().is_some_and(|runners| {
                        runners.iter().any(|member| member.runner_id == runner)
                    })
            })
            .map(InForce::from)
            .collect(),
    })))
}

impl From<ConnectionAuthorization> for InForce {
    fn from(authorization: ConnectionAuthorization) -> Self {
        Self {
            runs: ConnectionAuthorizationRuns::of(authorization.runs),
            id: authorization.id,
            integration_account: authorization.integration_account,
        }
    }
}

impl Authorization<'_> {
    pub(super) fn in_force(&self) -> &[InForce] {
        &self.in_force
    }

    /// Writes the lines beside the GitHub requirement.
    pub(super) fn write_human(&self, output: &mut impl Write) -> io::Result<()> {
        if self.in_force.is_empty() {
            return writeln!(
                output,
                "  authorization: none in force on runner {}",
                self.runner
            );
        }
        for item in &self.in_force {
            writeln!(
                output,
                "  authorization: {} · runs {} · installation account {}",
                item.id,
                item.runs.name(),
                visible_text(&item.integration_account)
            )?;
        }
        Ok(())
    }
}
