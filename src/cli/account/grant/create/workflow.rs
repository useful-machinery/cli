//! The plan `useful account credential connect --workflow` prints before any sign-in: the
//! providers a workflow tree calls for, derived by `useful workflow doctor`'s grouping
//! ([`Roots`](crate::cli::workflow::doctor::roots::Roots)).

use std::io::{self, Write};

use anyhow::Context;
use serde::Serialize;

use crate::cli::workflow::doctor::report::{
    self as doctor, JsonDeclaration, describe, group_label,
};
use useful_runner::{CredentialRequirement, Declaration, WorkflowCredentials};

/// A provider the tree calls for: what the run does about it, and the requirement whose origins
/// call for it.
pub(super) struct Planned<'a> {
    pub(super) provider: &'a str,
    pub(super) state: State,
    pub(super) requirement: &'a CredentialRequirement,
}

impl Planned<'_> {
    /// Acting as the GitHub App, for `github` selected for a sign-in or needing reconnecting: the
    /// other choice than the member's own sign-in.
    fn alternative(&self) -> Option<&'static str> {
        match self.state {
            State::SignIn | State::Reconnect => super::super::github_app_alternative(self.provider),
            State::Held | State::Served | State::RunnerRequired | State::Unserved => None,
        }
    }
}

/// What the run does about a provider the tree calls for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    /// Selected for OAuth consent or a sign-in on the runner, since the member lacks it.
    SignIn,
    /// A sign-in on the selected runner or every grant held for this provider needs reconnecting.
    Reconnect,
    /// Passed over because the member holds the OAuth credential or the runner sign-in.
    Held,
    /// Passed over because an API key or a declaration serves it on the named runner.
    Served,
    /// Passed over because the sign-in needs a runner.
    RunnerRequired,
    /// Passed over because neither the deployment nor the organization in effect serves it.
    Unserved,
}

impl State {
    const fn label(self) -> &'static str {
        match self {
            Self::SignIn => "sign in",
            Self::Reconnect => "needs reconnecting",
            Self::Held => "held",
            Self::Served => "served",
            Self::RunnerRequired => "runner required",
            Self::Unserved => "not served",
        }
    }
}

/// Prints, before any sign-in, the workflow files covered, each provider selected, each passed
/// over as needing reconnecting, held, or unserved, and those served by an API key or a
/// cloud provider declaration. It includes the origins that call for each provider and what the
/// workflow declarations cannot show, in the first JSON event or on standard output. Without
/// `--runner`, the event's `served` is empty.
pub(super) fn write_plan(
    deployment: &str,
    credentials: &WorkflowCredentials,
    planned: &[Planned<'_>],
    json: bool,
) -> anyhow::Result<()> {
    if json {
        let providers = |state: State| {
            planned
                .iter()
                .filter(|entry| entry.state == state)
                .map(|entry| JsonProvider {
                    provider: entry.provider,
                    alternative: entry.alternative(),
                    origins: entry
                        .requirement
                        .origins
                        .iter()
                        .map(JsonDeclaration::from_declaration)
                        .collect(),
                })
                .collect()
        };
        return crate::cli::write_json_line(&JsonPlan {
            schema_version: 1,
            event: "workflow_requirements",
            deployment,
            workflows: &credentials.workflows,
            selected: providers(State::SignIn),
            reconnect: providers(State::Reconnect),
            held: providers(State::Held),
            served: providers(State::Served),
            runner_required: providers(State::RunnerRequired),
            unserved: providers(State::Unserved),
            unknown: credentials
                .unknown
                .iter()
                .map(JsonDeclaration::from_declaration)
                .collect(),
        })
        .context("write JSON credential event");
    }
    let mut stdout = io::stdout().lock();
    write_human_plan_to(&mut stdout, credentials, planned)?;
    stdout.flush()?;
    Ok(())
}

fn write_human_plan_to(
    output: &mut impl Write,
    credentials: &WorkflowCredentials,
    planned: &[Planned<'_>],
) -> io::Result<()> {
    for workflow in &credentials.workflows {
        writeln!(output, "workflow: {workflow}")?;
    }
    writeln!(output)?;
    for entry in planned {
        writeln!(output, "{}: {}", entry.state.label(), entry.provider)?;
        for origin in &entry.requirement.origins {
            write_declaration(output, "  needed by", origin)?;
        }
        if let Some(command) = entry.alternative() {
            writeln!(
                output,
                "  an organization owner can enable the GitHub App for member runs with {command}"
            )?;
        }
    }
    if !planned.is_empty() {
        writeln!(output)?;
    }
    if !credentials.unknown.is_empty() {
        writeln!(
            output,
            "These declarations may use credentials the workflows do not name, and no sign-in is run for them:"
        )?;
        for entry in &credentials.unknown {
            write_declaration(output, "unknown", entry)?;
        }
        writeln!(output)?;
    }
    Ok(())
}

/// `<key>: <workflow file> · <node> · <declaration> [<name>]`, as the doctor names a declaration.
fn write_declaration<K: useful_runner::DeclarationKind + doctor::HumanLabel>(
    output: &mut impl Write,
    key: &str,
    entry: &Declaration<K>,
) -> io::Result<()> {
    writeln!(
        output,
        "{key}: {} · {}",
        group_label(entry),
        describe(entry)
    )
}

/// The first event of `useful account credential connect --workflow --json`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonPlan<'a> {
    schema_version: u8,
    event: &'static str,
    deployment: &'a str,
    workflows: &'a [String],
    selected: Vec<JsonProvider<'a>>,
    reconnect: Vec<JsonProvider<'a>>,
    held: Vec<JsonProvider<'a>>,
    served: Vec<JsonProvider<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    runner_required: Vec<JsonProvider<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unserved: Vec<JsonProvider<'a>>,
    unknown: Vec<JsonDeclaration<'a>>,
}

#[derive(Serialize)]
struct JsonProvider<'a> {
    provider: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    alternative: Option<&'static str>,
    origins: Vec<JsonDeclaration<'a>>,
}
