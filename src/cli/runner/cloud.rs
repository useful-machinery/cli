use std::io::{self, Write};

use anyhow::{Context, anyhow};
use serde::Serialize;

use crate::exit_code::{ExitCode, OutcomeClass};
use useful_api::{
    HttpTransportPolicy, RunnerApi, RunnerDeletionBlocker, RunnerFailure, RunnerPool,
    RunnerPoolList, RunnerRegistration, RunnerRegistrationList,
};
use useful_human_auth::Deployment;

pub(super) fn with_api<T>(
    deployment: &Deployment,
    transport_policy: HttpTransportPolicy,
    authentication: &super::super::PrincipalAuthenticationArgs,
    operation: impl FnMut(&RunnerApi) -> Result<T, RunnerFailure>,
) -> anyhow::Result<Result<T, RunnerFailure>> {
    with_api_retrying_rejected_result(
        deployment,
        transport_policy,
        authentication,
        operation,
        |_| false,
    )
}

pub(super) fn with_api_retrying_rejected_result<T>(
    deployment: &Deployment,
    transport_policy: HttpTransportPolicy,
    authentication: &super::super::PrincipalAuthenticationArgs,
    mut operation: impl FnMut(&RunnerApi) -> Result<T, RunnerFailure>,
    result_credential_rejected: impl Fn(&T) -> bool,
) -> anyhow::Result<Result<T, RunnerFailure>> {
    let client = useful_api::HttpClient::new(transport_policy)
        .map_err(|error| anyhow!(error))
        .context("prepare human session networking")?;
    super::super::execute_selected_api_operation_retrying_result(
        super::super::principal_api_context(
            &client,
            deployment,
            authentication,
            "acquire human session",
        ),
        |access_token| {
            let api = RunnerApi::new(
                deployment.fingerprint().api_url(),
                access_token,
                transport_policy,
            )
            .map_err(|error| anyhow!(error))
            .context("prepare runner administration networking")?;
            Ok(operation(&api))
        },
        |operation| {
            operation
                .as_ref()
                .is_err_and(RunnerFailure::credential_rejected)
                || operation.as_ref().is_ok_and(&result_credential_rejected)
        },
        || RunnerFailure::Unauthenticated,
        RunnerFailure::Unreachable,
    )
}

pub(super) fn write_pool_create(
    deployment: &str,
    result: &Result<RunnerPool, RunnerFailure>,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_pool(
        deployment,
        result.as_ref().map(|pool| (pool, NO_STATUS)),
        "created",
        "✓ Runner pool created.",
        authentication,
        json,
    )
}

/// A pool's waiting runs, runner counts and held runs as `useful runner pool show` reports
/// them. useful-api does not name its pool-status model, so the JSON document borrows it
/// generically and the report takes its counts.
pub(super) struct PoolStatus<'a, S> {
    pub(super) document: &'a S,
    pub(super) queued_runs: i32,
    pub(super) online: i32,
    pub(super) busy: i32,
    pub(super) idle: i32,
    pub(super) unreachable: i32,
    /// The runs the pool's runners hold as (working, waiting), absent from a Cloud that does
    /// not report them.
    pub(super) held_runs: Option<(i32, i32)>,
}

// Only `show` reads a pool's status; creating and renaming a pool report its identity alone.
const NO_STATUS: Option<PoolStatus<'static, ()>> = None;

// Pool operations intentionally bind each stable machine outcome to its own command heading.
pub(super) fn write_pool_show<S: Serialize>(
    deployment: &str,
    result: Result<(&RunnerPool, Option<PoolStatus<'_, S>>), &RunnerFailure>,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_pool(
        deployment,
        result,
        "found",
        "✓ Runner pool found.",
        authentication,
        json,
    )
}

// Each command wrapper binds one stable machine outcome to its human verdict;
// spelling out that binding is clearer than a second layer of callback indirection.
pub(super) fn write_pool_rename(
    deployment: &str,
    result: &Result<RunnerPool, RunnerFailure>,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_pool(
        deployment,
        result.as_ref().map(|pool| (pool, NO_STATUS)),
        "renamed",
        "✓ Runner pool renamed.",
        authentication,
        json,
    )
}

fn write_pool<S: Serialize>(
    deployment: &str,
    result: Result<(&RunnerPool, Option<PoolStatus<'_, S>>), &RunnerFailure>,
    outcome: &'static str,
    heading: &'static str,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    match result {
        Ok((pool, status)) => {
            if json {
                write_json(&PoolResult {
                    schema_version: 1,
                    deployment,
                    outcome,
                    pool,
                    status: status.as_ref().map(|status| status.document),
                })?;
            } else {
                let stdout = io::stdout();
                let mut stdout = stdout.lock();
                writeln!(stdout, "{heading}\n")?;
                writeln!(stdout, "  Pool:         {}", pool.id)?;
                writeln!(stdout, "  Name:         {}", pool.name)?;
                writeln!(stdout, "  Organization: {}", pool.organization_id)?;
                if let Some(member) = &pool.member {
                    match &member.display_name {
                        Some(name) => writeln!(stdout, "  Member:       {} ({name})", member.id)?,
                        None => writeln!(stdout, "  Member:       {}", member.id)?,
                    }
                }
                if let Some(status) = &status {
                    writeln!(stdout, "  Waiting runs: {}", status.queued_runs)?;
                    writeln!(
                        stdout,
                        "  Runners:      {} online · {} busy · {} idle · {} unreachable",
                        status.online, status.busy, status.idle, status.unreachable
                    )?;
                    if let Some((working, waiting)) = status.held_runs {
                        writeln!(
                            stdout,
                            "  Held runs:    {working} working · {waiting} in a wait"
                        )?;
                    }
                }
                writeln!(stdout, "  Deployment:   {deployment}")?;
            }
            Ok(ExitCode::Success)
        }
        Err(failure) => write_failure(deployment, failure, authentication, json),
    }
}

// Pool pages have a deliberately compact presentation and a pool-specific JSON
// envelope; sharing organization or runner row rendering would couple output contracts.
pub(super) fn write_pool_list(
    deployment: &str,
    result: &Result<RunnerPoolList, RunnerFailure>,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    match result {
        Ok(page) => {
            if json {
                write_json(&PoolListResult {
                    schema_version: 1,
                    deployment,
                    outcome: "listed",
                    items: &page.items,
                    next_cursor: page.next_cursor.as_deref(),
                })?;
            } else {
                let stdout = io::stdout();
                let mut stdout = stdout.lock();
                writeln!(stdout, "✓ Runner pools listed.\n")?;
                for pool in &page.items {
                    writeln!(stdout, "  Pool: {}  Name: {}", pool.id, pool.name)?;
                }
                if !page.items.is_empty() {
                    writeln!(stdout)?;
                }
                if let Some(cursor) = &page.next_cursor {
                    writeln!(stdout, "  Next cursor: {cursor}")?;
                }
                writeln!(stdout, "  Deployment: {deployment}")?;
            }
            Ok(ExitCode::Success)
        }
        Err(failure) => write_failure(deployment, failure, authentication, json),
    }
}

// Registration rows own the independent projection summary and JSON envelope;
// a generic page renderer would hide that product-specific field contract.
pub(super) fn write_runner_list(
    deployment: &str,
    result: &Result<RunnerRegistrationList, RunnerFailure>,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    match result {
        Ok(page) => {
            if json {
                write_json(&RunnerListResult {
                    schema_version: 1,
                    deployment,
                    outcome: "listed",
                    items: &page.items,
                    next_cursor: page.next_cursor.as_deref(),
                })?;
            } else {
                write_runner_list_human_to(&mut io::stdout().lock(), deployment, page)?;
            }
            Ok(ExitCode::Success)
        }
        Err(failure) => write_failure(deployment, failure, authentication, json),
    }
}

fn write_runner_list_human_to(
    output: &mut impl Write,
    deployment: &str,
    page: &RunnerRegistrationList,
) -> anyhow::Result<()> {
    writeln!(output, "✓ Runners listed.\n")?;
    for runner in &page.items {
        let connectivity = enum_text(&runner.connectivity.state)?;
        let connectivity = match &runner.connectivity.unreachable_since {
            Some(since) => format!("{connectivity} since {since}"),
            None => connectivity,
        };
        writeln!(
            output,
            "  Runner: {}  Name: {}  Pool: {}  Mode: {}  Minimum priority: {}  Credential mode: {}  Enrollment: {}  Connectivity: {connectivity}  Activity: {}",
            runner.id,
            runner.name,
            runner.runner_pool.name,
            enum_text(&runner.administration.mode)?,
            minimum_priority_text(runner),
            credential_mode_text(runner)?,
            enum_text(&runner.enrollment.state)?,
            enum_text(&runner.activity.state)?,
        )?;
        match &runner.activity.assignments {
            Some(held) => write_held_assignments_to(output, held, "    ")?,
            // A Cloud that does not report every held run names the current one alone.
            None => {
                if let Some(assignment) = &runner.activity.current_assignment {
                    write_assignment_to(output, assignment, "    ")?;
                }
            }
        }
    }
    if !page.items.is_empty() {
        writeln!(output)?;
    }
    if let Some(cursor) = &page.next_cursor {
        writeln!(output, "  Next cursor: {cursor}")?;
    }
    writeln!(output, "  Deployment: {deployment}")?;
    Ok(())
}

pub(super) fn write_runner_show(
    deployment: &str,
    result: &Result<RunnerRegistration, RunnerFailure>,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_runner(
        deployment,
        result,
        "found",
        "✓ Runner found.",
        authentication,
        json,
    )
}

/// The runner `useful runner update` changed, with `applied`, the names of what it sent, in
/// order.
pub(super) fn write_runner_update(
    deployment: &str,
    applied: &[&'static str],
    runner: &RunnerRegistration,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        write_json(&RunnerResult {
            schema_version: 1,
            deployment,
            outcome: "updated",
            applied: Some(applied),
            runner,
        })?;
    } else {
        write_runner_human(deployment, "✓ Runner updated.", runner)?;
    }
    Ok(ExitCode::Success)
}

// Transition headings are caller-owned so mode, move, and future concrete transitions cannot
// silently inherit a read-command outcome.
pub(super) fn write_runner_transition(
    deployment: &str,
    result: &Result<RunnerRegistration, RunnerFailure>,
    outcome: &'static str,
    heading: &'static str,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_runner(deployment, result, outcome, heading, authentication, json)
}

fn write_runner(
    deployment: &str,
    result: &Result<RunnerRegistration, RunnerFailure>,
    outcome: &'static str,
    heading: &'static str,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    match result {
        Ok(runner) => {
            if json {
                write_json(&RunnerResult {
                    schema_version: 1,
                    deployment,
                    outcome,
                    applied: None,
                    runner,
                })?;
            } else {
                write_runner_human(deployment, heading, runner)?;
            }
            Ok(ExitCode::Success)
        }
        Err(failure) => write_failure(deployment, failure, authentication, json),
    }
}

fn write_runner_human(
    deployment: &str,
    heading: &str,
    runner: &RunnerRegistration,
) -> anyhow::Result<()> {
    let stdout = io::stdout();
    write_runner_human_to(&mut stdout.lock(), deployment, heading, runner)
}

fn write_runner_human_to(
    output: &mut impl Write,
    deployment: &str,
    heading: &str,
    runner: &RunnerRegistration,
) -> anyhow::Result<()> {
    writeln!(output, "{heading}\n")?;
    writeln!(output, "  Runner:       {}", runner.id)?;
    writeln!(output, "  Name:         {}", runner.name)?;
    writeln!(output, "  Organization: {}", runner.organization_id)?;
    writeln!(
        output,
        "  Pool:         {} ({})",
        runner.runner_pool.name, runner.runner_pool.id
    )?;
    if let Some(join_key) = &runner.join_key {
        writeln!(output, "  Join key:     {}", join_key.id)?;
    }
    writeln!(output, "\n  Administration")?;
    writeln!(
        output,
        "    Mode:       {}",
        enum_text(&runner.administration.mode)?
    )?;
    writeln!(
        output,
        "    Minimum priority: {}",
        minimum_priority_text(runner)
    )?;
    writeln!(
        output,
        "    Credential mode: {}",
        credential_mode_text(runner)?
    )?;
    if let Some(note) = credential_mode_note(runner) {
        writeln!(output, "      {note}")?;
    }
    writeln!(
        output,
        "    Created:    {}",
        runner.administration.created_at
    )?;
    writeln!(
        output,
        "    Updated:    {}",
        runner.administration.updated_at
    )?;
    writeln!(output, "\n  Enrollment")?;
    writeln!(
        output,
        "    State:      {}",
        enum_text(&runner.enrollment.state)?
    )?;
    writeln!(
        output,
        "    Credentials: {} valid",
        runner.enrollment.valid_credential_count
    )?;
    if let Some(first_enrolled_at) = &runner.enrollment.first_enrolled_at {
        writeln!(output, "    First:      {first_enrolled_at}")?;
    }
    writeln!(output, "\n  Connectivity")?;
    writeln!(
        output,
        "    State:      {}",
        enum_text(&runner.connectivity.state)?
    )?;
    if let Some(connected_at) = &runner.connectivity.connected_at {
        writeln!(output, "    Connected:  {connected_at}")?;
    }
    if let Some(unreachable_since) = &runner.connectivity.unreachable_since {
        writeln!(output, "    Unreachable since: {unreachable_since}")?;
    }
    writeln!(output, "\n  Activity")?;
    writeln!(
        output,
        "    State:      {}",
        enum_text(&runner.activity.state)?
    )?;
    match &runner.activity.assignments {
        Some(held) => {
            writeln!(
                output,
                "    Runs held:  {}",
                runner.activity.current_assignment_count
            )?;
            write_held_assignments_to(output, held, "    ")?;
        }
        // A Cloud that does not report every held run gives the count and current run alone.
        None => {
            writeln!(
                output,
                "    Assignments: {} current",
                runner.activity.current_assignment_count
            )?;
            if let Some(assignment) = &runner.activity.current_assignment {
                write_assignment_to(output, assignment, "    ")?;
            } else {
                writeln!(output, "    Current assignment: none")?;
            }
        }
    }
    writeln!(output, "\n  Advertised metadata (informational)")?;
    if let Some(metadata) = &runner.advertised_metadata {
        writeln!(output, "    Runner version: {}", metadata.runner_version)?;
        writeln!(output, "    Protocol:       {}", metadata.protocol_version)?;
    } else {
        writeln!(output, "    Not reported")?;
    }
    writeln!(output, "\n  Deployment: {deployment}")?;
    Ok(())
}

fn write_assignment_to(
    output: &mut impl Write,
    assignment: &useful_api::RunnerCurrentAssignment,
    indent: &str,
) -> anyhow::Result<()> {
    write_assigned_run_to(
        output,
        indent,
        &assignment.run_id,
        assignment.run_display_name.as_deref(),
        &assignment.project_id,
        &assignment.assigned_at,
    )
}

/// Every run a registration holds, in the Cloud's order, each with whether it is working or
/// waiting.
fn write_held_assignments_to(
    output: &mut impl Write,
    held: &[useful_api::RunnerHeldAssignment],
    indent: &str,
) -> anyhow::Result<()> {
    for run in held {
        write_assigned_run_to(
            output,
            indent,
            &run.run_id,
            run.run_display_name.as_deref(),
            &run.project_id,
            &run.assigned_at,
        )?;
        writeln!(output, "{indent}Run state:   {}", enum_text(&run.state)?)?;
    }
    Ok(())
}

fn write_assigned_run_to(
    output: &mut impl Write,
    indent: &str,
    run_id: &str,
    run_display_name: Option<&str>,
    project_id: &str,
    assigned_at: &str,
) -> anyhow::Result<()> {
    writeln!(output, "{indent}Run:         {run_id}")?;
    if let Some(name) = run_display_name {
        writeln!(output, "{indent}Run name:    {name}")?;
    }
    writeln!(output, "{indent}Project:     {project_id}")?;
    writeln!(output, "{indent}Assigned at: {assigned_at}")?;
    Ok(())
}

fn minimum_priority_text(runner: &RunnerRegistration) -> String {
    match runner.administration.minimum_priority {
        Some(priority) => priority.to_string(),
        None => "none".to_owned(),
    }
}

// A registration with an unset or omitted credential mode uses the cloud-first default.
fn credential_mode_text(runner: &RunnerRegistration) -> anyhow::Result<String> {
    match &runner.administration.credential_mode {
        Some(mode) => enum_text(mode),
        None => Ok("cloud first".to_owned()),
    }
}

// Cloud reports advertised metadata only once the runner has said hello, so its absence means
// the runner has not connected rather than that its release ignores the mode.
fn credential_mode_note(runner: &RunnerRegistration) -> Option<&'static str> {
    runner.administration.credential_mode.as_ref()?;
    match &runner.advertised_metadata {
        Some(metadata) if metadata.credential_mode == Some(true) => None,
        Some(_) => {
            Some("The runner's release does not apply this mode; the runner stays host first.")
        }
        None => {
            Some("The runner has not connected yet; whether it applies this mode is not known.")
        }
    }
}

pub(super) fn enum_text(value: &impl Serialize) -> anyhow::Result<String> {
    match serde_json::to_value(value).context("serialize runner state")? {
        serde_json::Value::String(value) => Ok(value),
        _ => Err(anyhow!("runner state is not a contracted string")),
    }
}

#[derive(Clone, Copy)]
pub(super) enum DeletionTarget<'a> {
    Runner(&'a str),
    Pool(&'a str),
}

pub(super) fn warn_before_removing_runner(runner: &RunnerRegistration) {
    if runner.activity.current_assignment_count > 0
        && useful_support::wire_name(runner.connectivity.state).as_deref() == Some("unreachable")
    {
        let since = runner
            .connectivity
            .unreachable_since
            .as_deref()
            .map_or_else(String::new, |since| {
                format!(" since {}", useful_execution::visible_text(since))
            });
        let _ = writeln!(
            io::stderr().lock(),
            "Runner {} ({}) reads unreachable{since} and may still be working. Cloud can end its runs without its confirmation.",
            useful_execution::visible_text(&runner.name),
            useful_execution::visible_text(&runner.id),
        );
    }
}

pub(super) fn write_deletion_success(
    deployment: &str,
    target: DeletionTarget<'_>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    if json {
        match target {
            DeletionTarget::Runner(runner_id) => write_json(&RunnerDeletionSuccess {
                schema_version: 1,
                deployment,
                outcome: "deleted",
                runner_id,
                deleted: true,
            })?,
            DeletionTarget::Pool(runner_pool_id) => write_json(&PoolDeletionSuccess {
                schema_version: 1,
                deployment,
                outcome: "deleted",
                runner_pool_id,
                deleted: true,
            })?,
        }
    } else {
        let (heading, label, id) = match target {
            DeletionTarget::Runner(id) => ("✓ Runner deleted.", "Runner", id),
            DeletionTarget::Pool(id) => ("✓ Runner pool deleted.", "Pool", id),
        };
        writeln!(
            io::stdout().lock(),
            "{heading}\n\n  {label}:       {id}\n  Deployment: {deployment}"
        )?;
    }
    Ok(ExitCode::Success)
}

pub(super) fn write_deletion_unknown(
    deployment: &str,
    target: DeletionTarget<'_>,
    json: bool,
    exit_code: ExitCode,
) -> anyhow::Result<ExitCode> {
    if json {
        match target {
            DeletionTarget::Runner(runner_id) => write_json(&RunnerDeletionUnknown {
                schema_version: 1,
                deployment,
                outcome: "unknown",
                runner_id,
                commitment: "unknown",
            })?,
            DeletionTarget::Pool(runner_pool_id) => write_json(&PoolDeletionUnknown {
                schema_version: 1,
                deployment,
                outcome: "unknown",
                runner_pool_id,
                commitment: "unknown",
            })?,
        }
    } else {
        let (noun, field, id) = match target {
            DeletionTarget::Runner(id) => ("runner", "runner", id),
            DeletionTarget::Pool(id) => ("runner pool", "runner pool", id),
        };
        writeln!(
            io::stderr().lock(),
            "error: {noun} deletion commitment is unknown\n\n{field}: {id}\ncommitment: unknown\n\nRun a later owner-directed deletion for this ID. The new invocation uses a new request identity and may observe deletion completion or a privacy-safe not-found result."
        )?;
    }
    Ok(exit_code)
}

pub(super) fn write_deletion_failure(
    deployment: &str,
    target: DeletionTarget<'_>,
    failure: &RunnerFailure,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_failure_with_context(
        deployment,
        failure,
        authentication,
        json,
        Some(target),
        None,
    )
}

pub(super) fn write_failure(
    deployment: &str,
    failure: &RunnerFailure,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_failure_with_context(deployment, failure, authentication, json, None, None)
}

/// A refused read of the memberships that name the organization in effect, written with
/// the closed outcome a runner command reports for the same refusal.
pub(super) fn write_context_failure(
    deployment: &str,
    failure: &useful_api::CommonOrganizationFailure,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_failure(deployment, &context_failure(failure), authentication, json)
}

/// The closed outcome a runner command reports for a refused read of the memberships that
/// name the organization in effect.
pub(super) const fn context_failure(
    failure: &useful_api::CommonOrganizationFailure,
) -> RunnerFailure {
    use useful_api::CommonOrganizationFailure;
    match failure {
        CommonOrganizationFailure::Unauthenticated => RunnerFailure::Unauthenticated,
        CommonOrganizationFailure::Forbidden => RunnerFailure::Forbidden,
        CommonOrganizationFailure::InvalidInput => RunnerFailure::InvalidInput,
        CommonOrganizationFailure::Unreachable(category) => RunnerFailure::Unreachable(*category),
    }
}

/// A request of `useful runner update` that failed after an earlier one succeeded, whose
/// change stays: the command exits with the failure's code. Under `--json` the result is the
/// failure's document with `applied`, what was sent and succeeded, and `runner`, the runner as
/// the last successful request returned it; in human output the failure's diagnostic and
/// remedy are followed by `kept`, what stays and how to finish.
pub(super) fn write_partial_failure(
    deployment: &str,
    failure: &RunnerFailure,
    applied: &[&'static str],
    runner: &RunnerRegistration,
    kept: &str,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let presentation = FailurePresentation::of(deployment, failure, authentication, false);
    if json {
        write_json(&PartialFailureResult {
            failure: presentation.result(deployment, None, None, None),
            applied,
            runner,
        })?;
    } else {
        writeln!(io::stderr().lock(), "{}\n\n{kept}", presentation.human)
            .context("write runner failure")?;
    }
    Ok(presentation.class.exit_code())
}

/// A single-runner key that failed after `useful runner join-key issue --runner` registered
/// `runner_id`; `organization` is the `--org` value, when one was named.
pub(super) fn write_activation_failure(
    deployment: &str,
    failure: &RunnerFailure,
    organization: Option<&str>,
    runner_id: &str,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
) -> anyhow::Result<ExitCode> {
    write_failure_with_context(
        deployment,
        failure,
        authentication,
        json,
        None,
        Some(FollowUp::Created {
            organization,
            runner_id,
        }),
    )
}

/// A failure of the human API during `useful runner serve`'s signed-in
/// registration: the closed outcome as a `code:` line, the sign-in advice of
/// a runner start, and `progress`, what the start left and how to go on.
pub(super) fn write_registration_failure(
    deployment: &str,
    failure: &RunnerFailure,
    progress: &str,
) -> anyhow::Result<ExitCode> {
    write_failure_with_context(
        deployment,
        failure,
        super::super::PrincipalAuthenticationKind::HumanSession,
        false,
        None,
        Some(FollowUp::Registration { progress }),
    )
}

/// What the command that failed adds after the closed outcome's remedy.
#[derive(Clone, Copy)]
enum FollowUp<'a> {
    /// `useful runner join-key issue --runner` registered `runner_id` and issued no key; the
    /// remedy names `--org` when `organization` is given.
    Created {
        organization: Option<&'a str>,
        runner_id: &'a str,
    },
    /// `useful runner serve` stopped registering the host.
    Registration { progress: &'a str },
}

const SIGN_IN_TO_ADMINISTER: &str =
    "error: runner administration requires sign-in\n\nSign in first:\n  useful account login";
const SIGN_IN_TO_REGISTER: &str = "error: runner registration requires sign-in\n\nSign in, then start the runner again with the same options:\n  useful account login\n\nOn a host with no sign-in, start the runner with a join key instead of --personal or --pool: --join-key-file PATH|-, --join-key or USEFUL_RUNNER_JOIN_KEY.";

fn write_failure_with_context(
    deployment: &str,
    failure: &RunnerFailure,
    authentication: super::super::PrincipalAuthenticationKind,
    json: bool,
    target: Option<DeletionTarget<'_>>,
    follow_up: Option<FollowUp<'_>>,
) -> anyhow::Result<ExitCode> {
    let registration = matches!(follow_up, Some(FollowUp::Registration { .. }));
    let presentation = FailurePresentation::of(deployment, failure, authentication, registration);
    let (outcome, human) = (presentation.outcome, &presentation.human);
    // Runner failures own a closed machine vocabulary distinct from organization
    // failures, so the small stream-selection adapter remains domain-local.
    let (runner_id, runner_pool_id) = match target {
        Some(DeletionTarget::Runner(id)) => (Some(id), None),
        Some(DeletionTarget::Pool(id)) => (None, Some(id)),
        None => match follow_up {
            Some(FollowUp::Created { runner_id, .. }) => (Some(runner_id), None),
            Some(FollowUp::Registration { .. }) | None => (None, None),
        },
    };
    let blockers = match failure {
        RunnerFailure::DeletionUnavailable(blockers) => Some(blockers.as_slice()),
        _ => None,
    };
    if json {
        write_json(&presentation.result(deployment, runner_id, runner_pool_id, blockers))?;
    } else if let Some(target) = target {
        let (diagnostic, remedy) = human.split_once("\n\n").unwrap_or((
            human.as_str(),
            "Run the deletion again after correcting the reported condition.",
        ));
        let (field, id) = match target {
            DeletionTarget::Runner(id) => ("runner", id),
            DeletionTarget::Pool(id) => ("runner pool", id),
        };
        writeln!(
            io::stderr().lock(),
            "{diagnostic}\n\n{field}: {id}\n\n{remedy}"
        )?;
    } else {
        let stderr = io::stderr();
        let mut stderr = stderr.lock();
        match follow_up {
            None => writeln!(stderr, "{human}")?,
            Some(FollowUp::Created {
                organization,
                runner_id,
            }) => {
                let org = organization.map_or_else(String::new, |org| format!(" --org {org}"));
                writeln!(
                    stderr,
                    "{human}\n\nRunner {runner_id} was registered without a single-runner key. Issue its key without registering another runner:\n  useful runner join-key issue --runner {runner_id} --key-file <PATH>{org}"
                )?;
            }
            Some(FollowUp::Registration { progress }) => {
                let (diagnostic, remedy) = human.split_once("\n\n").unwrap_or((human, ""));
                writeln!(
                    stderr,
                    "{diagnostic}\ncode: {outcome}\n\n{remedy}\n\n{progress}"
                )?;
            }
        }
    }
    Ok(presentation.class.exit_code())
}

/// A runner failure as its closed outcome, its category, its human diagnostic and remedy, and
/// its outcome class; `registration` holds for `useful runner serve`'s signed-in registration.
struct FailurePresentation {
    outcome: &'static str,
    category: Option<&'static str>,
    human: String,
    class: OutcomeClass,
}

impl FailurePresentation {
    fn of(
        deployment: &str,
        failure: &RunnerFailure,
        authentication: super::super::PrincipalAuthenticationKind,
        registration: bool,
    ) -> Self {
        let (outcome, category, human, class) = match failure {
            RunnerFailure::Unauthenticated => (
                "unauthenticated",
                None,
                authentication
                    .rejected_error(if registration {
                        SIGN_IN_TO_REGISTER
                    } else {
                        SIGN_IN_TO_ADMINISTER
                    })
                    .to_owned(),
                OutcomeClass::Unauthenticated,
            ),
            RunnerFailure::Forbidden => (
                "forbidden",
                None,
                "error: runner operation is not permitted for this account\n\nAsk an organization owner to perform this operation.".to_owned(),
                OutcomeClass::Forbidden,
            ),
            RunnerFailure::InvalidInput => (
                "invalid_input",
                None,
                format!("error: runner input rejected by {deployment}\n\nCheck the organization, resource identifier, and name, then try again."),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::NotFound => (
                "not_found",
                None,
                "error: runner resource not found or unavailable\n\nCheck the organization and resource reference, then try again.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::LookupLimitReached => (
                "lookup_limit_reached",
                None,
                "error: runner name lookup reached its page limit\n\nUse the resource ID instead.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::NameUnavailable => (
                "name_unavailable",
                None,
                "error: runner resource name unavailable\n\nChoose another name and try again.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::QuantityLimitReached => (
                "quantity_limit_reached",
                None,
                "error: runner resource quantity limit reached\n\nRemove an unused resource or ask the deployment operator to raise the limit.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::RateLimited => (
                "rate_limited",
                None,
                "error: runner resource creation rate limited\n\nTry again later.".to_owned(),
                OutcomeClass::RateLimited,
            ),
            RunnerFailure::IdempotencyConflict => (
                "idempotency_conflict",
                None,
                "error: runner request identity conflicted with another request\n\nRun the command again to use a new request identity.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::CredentialLimit => (
                "credential_limit_reached",
                None,
                "error: runner credential limit reached\n\nRevoke a credential or wait for retirement before issuing another single-runner key.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::ActivationUnavailable => (
                "activation_unavailable",
                None,
                "error: single-runner key is no longer available\n\nList the runner's keys with useful runner join-key list --runner RUNNER and issue a replacement when needed.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::CredentialTransitionUnavailable => (
                "credential_transition_unavailable",
                None,
                "error: runner credential transition is unavailable\n\nList credentials and choose an active or retiring credential.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::PoolMoveUnavailable => (
                "pool_move_unavailable",
                None,
                "error: runner cannot move while it has active work\n\nDrain or disable the runner, then wait for its reservation and assignments to finish.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::PoolPersonal => (
                "pool_personal",
                None,
                "error: runner pool is a member's personal pool, which Cloud protects; nothing was renamed or deleted\n\nAn organization owner can delete this pool once its member has left the organization. Use another runner pool until then.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::PoolPersonalUnavailable if !registration => (
                "pool_personal_unavailable",
                None,
                "error: this account has no personal runner pool\n\nName a runner pool with --pool, or a member with --member.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            // `useful runner serve` names no member, so its remedy is a pool alone.
            RunnerFailure::PoolPersonalUnavailable | RunnerFailure::PersonalPoolNotFound => (
                "pool_personal_unavailable",
                None,
                "error: this account has no personal runner pool in this organization\n\nName a runner pool with --pool.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::DeletionUnavailable(_) => (
                "delete_unavailable",
                None,
                "error: runner resource deletion has active blockers\n\nWait for every reported blocker to clear, then run the deletion again.".to_owned(),
                OutcomeClass::GeneralFailure,
            ),
            RunnerFailure::Unreachable(category) => (
                "unreachable",
                Some(category.as_str()),
                format!(
                    "error: contact runner API at {deployment}: {}\n\nCheck network access to the deployment and try again.",
                    category.as_str()
                ),
                super::super::unreachable_outcome_class(*category),
            ),
            RunnerFailure::Protocol => (
                "invalid_response",
                None,
                "error: runner API response does not match the public contract\n\nTry again later.".to_owned(),
                OutcomeClass::Protocol,
            ),
        };
        Self {
            outcome,
            category,
            human,
            class,
        }
    }

    const fn result<'a>(
        &self,
        deployment: &'a str,
        runner_id: Option<&'a str>,
        runner_pool_id: Option<&'a str>,
        blockers: Option<&'a [RunnerDeletionBlocker]>,
    ) -> FailureResult<'a> {
        FailureResult {
            schema_version: 1,
            deployment,
            outcome: self.outcome,
            runner_id,
            runner_pool_id,
            category: self.category,
            blockers,
        }
    }
}

pub(super) fn write_json(value: &impl Serialize) -> anyhow::Result<()> {
    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer_pretty(&mut stdout, value).context("serialize JSON runner result")?;
    writeln!(stdout).context("write runner result")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolResult<'a, S> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    pool: &'a RunnerPool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a S>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolListResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    items: &'a [RunnerPool],
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    applied: Option<&'a [&'static str]>,
    runner: &'a RunnerRegistration,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PartialFailureResult<'a> {
    #[serde(flatten)]
    failure: FailureResult<'a>,
    applied: &'a [&'static str],
    runner: &'a RunnerRegistration,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerListResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    items: &'a [RunnerRegistration],
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<&'a str>,
}

// This schema intentionally excludes organization-only retry metadata and must
// remain an independently reviewable machine contract.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FailureResult<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_pool_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blockers: Option<&'a [RunnerDeletionBlocker]>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerDeletionSuccess<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    runner_id: &'a str,
    deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolDeletionSuccess<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    runner_pool_id: &'a str,
    deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunnerDeletionUnknown<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    runner_id: &'a str,
    commitment: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PoolDeletionUnknown<'a> {
    schema_version: u8,
    deployment: &'a str,
    outcome: &'static str,
    runner_pool_id: &'a str,
    commitment: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_show_keeps_cloud_projections_separate_from_advertised_metadata() {
        let runner: RunnerRegistration = serde_json::from_str(
            r#"{
            "id": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerPool": {
                "id": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc",
                "name": "builders"
            },
            "name": "builder-one",
            "administration": {
                "mode": "draining",
                "createdAt": "2026-08-09T12:00:00Z",
                "updatedAt": "2026-08-09T12:01:00Z"
            },
            "enrollment": {
                "state": "credentialed",
                "firstEnrolledAt": "2026-08-09T12:02:00Z",
                "validCredentialCount": 1
            },
            "connectivity": {
                "state": "online",
                "connectedAt": "2026-08-09T12:03:00Z"
            },
            "activity": {"state": "assigned", "currentAssignmentCount": 1,
                "currentAssignment": {
                    "runId": "run_01k0z6r1w8f4jy2m7q9v3x5abc",
                    "runDisplayName": "Production release",
                    "projectId": "prj_01k0z6r1w8f4jy2m7q9v3x5abc",
                    "assignedAt": "2026-08-09T12:05:00Z"
                }
            },
            "advertisedMetadata": {
                "runnerVersion": "1.2.3",
                "protocolVersion": 1
            }
        }"#,
        )
        .expect("runner fixture should match the generated API model");

        let page = RunnerRegistrationList {
            items: vec![runner.clone()],
            next_cursor: None,
        };
        let mut list_output = Vec::new();
        write_runner_list_human_to(&mut list_output, "https://api.usefulmachinery.com", &page)
            .expect("runner list should render");
        let list_output = String::from_utf8(list_output).expect("runner list should be UTF-8");
        for expected in [
            "Activity: assigned",
            "Run:         run_01k0z6r1w8f4jy2m7q9v3x5abc",
            "Run name:    Production release",
            "Project:     prj_01k0z6r1w8f4jy2m7q9v3x5abc",
            "Assigned at: 2026-08-09T12:05:00Z",
        ] {
            assert!(
                list_output.contains(expected),
                "missing {expected:?} in runner list"
            );
        }
        let json = serde_json::to_value(&page).expect("runner list JSON");
        assert_eq!(
            json["items"][0]["activity"]["currentAssignment"]["runId"],
            "run_01k0z6r1w8f4jy2m7q9v3x5abc"
        );
        let mut output = Vec::new();
        write_runner_human_to(
            &mut output,
            "https://api.usefulmachinery.com",
            "✓ Runner found.",
            &runner,
        )
        .expect("runner presentation should render");
        let output = String::from_utf8(output).expect("runner presentation should be UTF-8");

        for expected in [
            "  Administration\n    Mode:       draining",
            "  Enrollment\n    State:      credentialed",
            "  Connectivity\n    State:      online",
            "  Activity\n    State:      assigned",
            "    Run:         run_01k0z6r1w8f4jy2m7q9v3x5abc",
            "    Run name:    Production release",
            "    Project:     prj_01k0z6r1w8f4jy2m7q9v3x5abc",
            "    Assigned at: 2026-08-09T12:05:00Z",
            "  Advertised metadata (informational)\n    Runner version: 1.2.3",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in {output:?}"
            );
        }
        assert!(
            !output.contains("Status:"),
            "runner output must not overload status"
        );
        let mut idle = runner;
        idle.activity.state = serde_json::from_str("\"idle\"").expect("idle state");
        idle.activity.current_assignment_count = 0;
        idle.activity.current_assignment = None;
        let mut idle_output = Vec::new();
        write_runner_human_to(
            &mut idle_output,
            "https://api.usefulmachinery.com",
            "Idle",
            &idle,
        )
        .expect("idle runner should render");
        assert!(
            String::from_utf8(idle_output)
                .unwrap()
                .contains("Current assignment: none")
        );
        assert!(
            serde_json::to_value(&idle).unwrap()["activity"]
                .get("currentAssignment")
                .is_none()
        );
    }
}
