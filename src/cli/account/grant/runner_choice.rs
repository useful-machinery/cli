//! Runner names and IDs used by credential commands and workflow doctor.

use std::collections::BTreeSet;

use anyhow::Context;

use crate::exit_code::ExitCode;
use useful_api::{
    HttpTransportPolicy, MemberGrantApi, MemberGrantFailure, RunnerFailure, RunnerRegistration,
};
use useful_human_auth::Deployment;

use super::super::super::PrincipalAuthenticationArgs;
use super::super::super::paging::every_page;
use super::output::Family;
use super::{organization, output};

// The largest page the runner registration list serves.
const PAGE: u16 = 200;

/// A runner read from an organization's registrations.
pub(in crate::cli) struct Runner {
    pub(super) id: String,
    pub(super) organization_id: String,
    pub(super) registration: Registration,
}

/// What a runner's registration says of it, each state by its wire name.
pub(super) struct Registration {
    pub(super) name: String,
    pub(super) pool: String,
    /// `online` or `unreachable`.
    pub(super) connectivity: String,
    /// `enabled`, `draining` or `disabled`.
    pub(super) mode: String,
}

impl Runner {
    fn registered(registration: RunnerRegistration) -> anyhow::Result<Self> {
        // Each state by its wire name, as the runner registrations carry it.
        let state = |name: Option<String>| name.context("runner state is not a contracted string");
        Ok(Self {
            registration: Registration {
                connectivity: state(useful_support::wire_name(&registration.connectivity.state))?,
                mode: state(useful_support::wire_name(&registration.administration.mode))?,
                name: registration.name,
                pool: registration.runner_pool.name,
            },
            id: registration.id,
            organization_id: registration.organization_id,
        })
    }

    /// The runner as a command names it among its choices.
    pub(super) fn line(&self) -> String {
        let registration = &self.registration;
        [
            Some(registration.name.as_str()),
            Some(registration.pool.as_str()),
            Some(registration.connectivity.as_str()),
            (registration.mode != "enabled").then_some(registration.mode.as_str()),
            Some(self.id.as_str()),
            Some(self.organization_id.as_str()),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
    }

    fn named(&self) -> String {
        format!("{} ({})", self.registration.name, self.id)
    }

    /// Whether the runner is online and enabled, which a command names first.
    fn ready(&self) -> bool {
        self.registration.connectivity == "online" && self.registration.mode == "enabled"
    }
}

/// Why a command could not read the runners: the read of the member's organizations failed,
/// or the read of their runners.
pub(in crate::cli) enum Unread {
    Grant(MemberGrantFailure),
    Runner(RunnerFailure),
}

/// The runners a command read, or why it could not.
pub(in crate::cli) type Read = anyhow::Result<Result<Vec<Runner>, Unread>>;

/// The runners of every organization the member is an active member of.
pub(in crate::cli) fn in_active_organizations(
    deployment: &Deployment,
    policy: HttpTransportPolicy,
) -> Read {
    match active_organizations(deployment, policy)? {
        Ok(organizations) => registered(deployment, policy, &organizations),
        Err(failure) => Ok(Err(Unread::Grant(failure))),
    }
}

/// The runners of the organization `organization` names, by ID or slug, which a command acting
/// in that organization can name with `--runner`.
pub(in crate::cli) fn in_organization(
    deployment: &Deployment,
    policy: HttpTransportPolicy,
    organization: &str,
) -> Read {
    registered(
        deployment,
        policy,
        &BTreeSet::from([organization.to_owned()]),
    )
}

pub(in crate::cli) struct Acting {
    pub(in crate::cli) id: String,
    /// The runner as the statement names it: by its ID, or, named by its name, by its name and
    /// ID.
    pub(in crate::cli) named: String,
}

/// The runner `runner`, the value of `--runner`, names. An exact `rnr_` ID is taken as given and
/// nothing is read. Any other value is a name, as the `useful runner` commands take it, looked up
/// once among the runners `read` reads, before anything is sent: the one runner of that name; none
/// is reported `runner_not_found` with exit 1, and several, which runners of different
/// organizations can be, are refused with exit 2, each named with its ID and organization, ending
/// with the command line `example` makes for one runner ID (`runner_required` under `--json`).
/// A failed read is reported as the read's failure. The report uses the format set by `family`.
pub(in crate::cli) fn resolve(
    deployment: &Deployment,
    json: bool,
    family: Family,
    runner: &str,
    read: impl FnOnce() -> Read,
    example: impl FnOnce(&str) -> String,
) -> anyhow::Result<Result<Acting, ExitCode>> {
    if useful_support::valid_typed_id(runner, "rnr_") {
        return Ok(Ok(Acting {
            id: runner.to_owned(),
            named: runner.to_owned(),
        }));
    }
    let api_url = deployment.fingerprint().api_url();
    let mut named = match read()? {
        Ok(runners) => runners
            .into_iter()
            .filter(|candidate| candidate.registration.name == runner)
            .collect::<Vec<_>>(),
        Err(unread) => return report_unread(deployment, json, family, unread).map(Err),
    };
    match named.len() {
        0 => family
            .write(
                api_url,
                &output::report(api_url, &MemberGrantFailure::RunnerNotFound),
                json,
            )
            .map(Err),
        1 => {
            let runner = named.remove(0);
            Ok(Ok(Acting {
                named: runner.named(),
                id: runner.id,
            }))
        }
        count => {
            in_order(&mut named);
            let example = example(named.first().map_or("RUNNER", |runner| &runner.id));
            let diagnostic = format!("{count} runners are named {runner}:");
            match family {
                Family::Document => {
                    output::write_runner_required(api_url, &named, &diagnostic, &example, json)
                }
                Family::Events => output::write_create_runner_required(
                    api_url,
                    &named,
                    &diagnostic,
                    &example,
                    json,
                ),
            }
            .map(Err)
        }
    }
}

/// Reports the failure of a read of the runners, with its remedy, as `family` prints a refusal.
fn report_unread(
    deployment: &Deployment,
    json: bool,
    family: Family,
    unread: Unread,
) -> anyhow::Result<ExitCode> {
    let api_url = deployment.fingerprint().api_url();
    match (unread, family) {
        (Unread::Grant(failure), family) => {
            family.write(api_url, &output::report(api_url, &failure), json)
        }
        (Unread::Runner(failure), Family::Document) => super::super::super::runner::write_failure(
            deployment,
            &failure,
            &PrincipalAuthenticationArgs::default(),
            json,
        ),
        (Unread::Runner(failure), Family::Events) => {
            family.write(api_url, &output::runner_report(api_url, &failure), json)
        }
    }
}

/// Puts `runners` in the order a command names them: the runners online and enabled first,
/// then the rest, each group by name, then ID.
fn in_order(runners: &mut [Runner]) {
    runners.sort_by_cached_key(|runner| {
        (
            !runner.ready(),
            runner.registration.name.clone(),
            runner.id.clone(),
        )
    });
}

/// The organizations the member is an active member of, by ID.
fn active_organizations(
    deployment: &Deployment,
    policy: HttpTransportPolicy,
) -> anyhow::Result<Result<BTreeSet<String>, MemberGrantFailure>> {
    super::super::super::with_human_session_api(deployment, policy, |api: &MemberGrantApi| {
        let organizations = organization::active(api)?;
        Ok(organizations.into_iter().map(|(id, _)| id).collect())
    })
}

fn registered(
    deployment: &Deployment,
    policy: HttpTransportPolicy,
    organizations: &BTreeSet<String>,
) -> Read {
    let read = super::super::super::runner::with_api(
        deployment,
        policy,
        &PrincipalAuthenticationArgs::default(),
        |api| {
            let mut registrations = Vec::new();
            for organization in organizations {
                registrations.extend(every_page(RunnerFailure::Protocol, |cursor| {
                    api.list_registrations(organization, Some(PAGE), cursor)
                        .map(|page| (page.items, page.next_cursor))
                })?);
            }
            Ok(registrations)
        },
    )?;
    match read {
        Ok(registrations) => registrations
            .into_iter()
            .map(Runner::registered)
            .collect::<anyhow::Result<_>>()
            .map(Ok),
        Err(failure) => Ok(Err(Unread::Runner(failure))),
    }
}
