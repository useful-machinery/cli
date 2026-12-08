use std::io::{self, Write};

use anyhow::Context;
use serde::Serialize;
use serde_json::Value;
use useful_api::{
    ProjectReadinessBlocker, Publication, PublicationState, Run, RunArtifactDelivery,
    RunCancellationReceipt, RunHeldRunState, RunObservation, RunPublicationHandoffState,
    RunRouting,
};
use useful_execution::{
    CredentialFacts, CredentialRepairer, CredentialWaitReason, credential_wait_summary,
    visible_text,
};

use crate::exit_code::ExitCode;

#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::cli) struct CloudSnapshot {
    pub run_id: Option<String>,
    pub run: Option<Box<Run>>,
    pub publication: Option<Box<Publication>>,
    pub cancellation_request: Option<Box<RunCancellationReceipt>>,
    pub replayed: Option<bool>,
}

impl CloudSnapshot {
    pub(in crate::cli) fn for_run(run_id: impl Into<String>) -> Self {
        Self {
            run_id: Some(run_id.into()),
            ..Self::default()
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CloudResult<'a> {
    schema_version: u8,
    operation: &'static str,
    deployment: &'a str,
    organization_ref: &'a str,
    run_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    input_set_id: Option<&'a str>,
    outcome: &'static str,
    run: Option<&'a Run>,
    publication: Option<&'a Publication>,
    cancellation_request: Option<&'a RunCancellationReceipt>,
    replayed: Option<bool>,
    error: Option<CloudError<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CloudError<'a> {
    code: &'static str,
    idempotency_key: Option<&'a str>,
    requested_mode: Option<&'a str>,
    request_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic: Option<InputAdmissionDiagnostic<'a>>,
    /// The rejected response's `X-Request-ID`; `request_id` names a cancellation request.
    #[serde(skip_serializing_if = "Option::is_none")]
    correlation_id: Option<&'a str>,
    /// A `project-not-ready` rejection's readiness blockers, by wire name.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    blockers: &'a [ProjectReadinessBlocker],
    #[serde(skip_serializing_if = "Option::is_none")]
    routing: Option<&'a RunRouting>,
}

#[derive(Serialize)]
struct InputAdmissionDiagnostic<'a> {
    code: &'a str,
    input: &'a str,
}

/// Reviewed create-admission fields, excluding the server's title and detail.
pub(in crate::cli) struct AdmissionProblem<'a> {
    pub code: &'static str,
    pub status: u16,
    pub problem_type: &'a str,
    pub diagnostic: Option<(&'a str, &'a str)>,
    pub correlation_id: Option<&'a str>,
    pub blockers: &'a [ProjectReadinessBlocker],
    pub routing: Option<&'a RunRouting>,
}

pub(in crate::cli) fn write_admission_failure(
    deployment: &str,
    organization: &str,
    input_set_id: Option<&str>,
    key: Option<&str>,
    problem: AdmissionProblem<'_>,
) -> anyhow::Result<()> {
    let result = CloudResult {
        schema_version: 1,
        operation: "create",
        deployment,
        organization_ref: organization,
        run_id: None,
        input_set_id,
        outcome: "error",
        run: None,
        publication: None,
        cancellation_request: None,
        replayed: None,
        error: Some(CloudError {
            code: problem.code,
            idempotency_key: key,
            requested_mode: None,
            request_id: None,
            http_status: Some(problem.status),
            problem_type: Some(format!(
                "https://api.usefulmachinery.com/problems/{}",
                problem.problem_type
            )),
            diagnostic: problem
                .diagnostic
                .map(|(code, input)| InputAdmissionDiagnostic { code, input }),
            correlation_id: problem.correlation_id,
            blockers: problem.blockers,
            routing: problem.routing,
        }),
    };
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &result)?;
    writeln!(stdout)?;
    Ok(())
}

pub(in crate::cli) struct CloudOutput<'a> {
    pub operation: &'static str,
    pub deployment: &'a str,
    pub organization: &'a str,
    pub snapshot: &'a CloudSnapshot,
    pub json: bool,
}

pub(in crate::cli) fn write_cloud(
    output: CloudOutput<'_>,
    outcome: &'static str,
    error_code: Option<&'static str>,
    key: Option<&str>,
    mode: Option<&str>,
    exit: ExitCode,
) -> anyhow::Result<ExitCode> {
    let CloudOutput {
        operation,
        deployment,
        organization,
        snapshot,
        json,
    } = output;
    if json {
        let result = CloudResult {
            schema_version: 1,
            operation,
            deployment,
            organization_ref: organization,
            run_id: snapshot.run_id.as_deref(),
            input_set_id: None,
            outcome,
            run: snapshot.run.as_deref(),
            publication: snapshot.publication.as_deref(),
            cancellation_request: snapshot.cancellation_request.as_deref(),
            replayed: snapshot.replayed,
            error: error_code.map(|code| CloudError {
                code,
                idempotency_key: key,
                requested_mode: mode,
                request_id: snapshot
                    .cancellation_request
                    .as_deref()
                    .map(|request| request.id.as_str()),
                http_status: None,
                problem_type: None,
                diagnostic: None,
                correlation_id: None,
                blockers: &[],
                routing: None,
            }),
        };
        let stdout = io::stdout();
        let mut stdout = stdout.lock();
        serde_json::to_writer(&mut stdout, &result).context("serialize Cloud run result")?;
        writeln!(stdout).context("write Cloud run result")?;
    } else if let Some(code) = error_code {
        let mut stderr = io::stderr().lock();
        writeln!(
            stderr,
            "error: Cloud run {operation}: {code}\n\nrun: {}\norganization: {organization}\nidempotency key: {}",
            snapshot.run_id.as_deref().unwrap_or("not established"),
            key.unwrap_or("none"),
        )?;
        if operation == "cancel" {
            write_cancel_context(&mut stderr, snapshot, mode)?;
        } else {
            if let Some(run) = snapshot.run.as_deref() {
                writeln!(
                    stderr,
                    "last observed run state: {}",
                    super::enum_text(&run.state)?
                )?;
                if let Some(handoff) = run.publication.as_deref() {
                    writeln!(
                        stderr,
                        "last observed handoff: {} · publication: {}",
                        super::enum_text(&handoff.state)?,
                        handoff.publication_id.as_deref().unwrap_or("none")
                    )?;
                }
            }
            if let Some(publication) = snapshot.publication.as_deref() {
                writeln!(
                    stderr,
                    "last observed publication: {} · state: {}",
                    publication.id,
                    super::enum_text(&publication.state)?
                )?;
            }
        }
        writeln!(
            stderr,
            "\n{}",
            if key.is_some() {
                "Inspect the run and reconcile this key with the same requested mode before retrying if acceptance is uncertain."
            } else {
                "Inspect the run and resolve the error before retrying."
            },
        )?;
    } else {
        if let Some(run) = snapshot.run.as_deref() {
            let publication_failed = run.publication.as_deref().is_some_and(|handoff| {
                handoff.state == useful_api::RunPublicationHandoffState::Failed
            }) || snapshot.publication.as_deref().is_some_and(
                |publication| publication.state == useful_api::PublicationState::Failed,
            );
            super::write_run_human(
                deployment,
                if publication_failed {
                    "✗ Automatic publication failed."
                } else {
                    "✓ Run observed."
                },
                run,
            )?;
        } else {
            writeln!(
                io::stdout().lock(),
                "✓ Run {outcome}.\n\nrun: {}\norganization: {organization}\ndeployment: {deployment}",
                snapshot.run_id.as_deref().unwrap_or("not established")
            )?;
        }
        write_automatic_publication(
            &mut io::stdout().lock(),
            snapshot.run.as_deref(),
            snapshot.publication.as_deref(),
        )?;
        if let Some(replayed) = snapshot.replayed {
            writeln!(
                io::stdout().lock(),
                "replayed: {}",
                if replayed { "yes" } else { "no" }
            )?;
        }
        if let Some(receipt) = snapshot.cancellation_request.as_deref() {
            let mode = if receipt.mode == useful_api::RunCancellationReceiptMode::Force {
                "force"
            } else {
                "graceful"
            };
            write_cancel_receipt(&mut io::stdout().lock(), snapshot, receipt, mode)?;
        }
    }
    Ok(exit)
}

/// The automatic Publication a run's hand-off started, as `publication` was read, and after a
/// failed Publication or a failed hand-off what to do next.
pub(in crate::cli) fn write_automatic_publication(
    out: &mut impl Write,
    run: Option<&Run>,
    publication: Option<&Publication>,
) -> anyhow::Result<()> {
    if let Some(publication) = publication {
        writeln!(out, "\nautomatic publication:")?;
        writeln!(out, "  publication: {}", publication.id)?;
        writeln!(
            out,
            "  export: {}",
            useful_execution::visible_text(&publication.export_name)
        )?;
        writeln!(out, "  state: {}", super::enum_text(&publication.state)?)?;
        if let Some(branch) = publication.branch.as_deref() {
            writeln!(out, "  branch: {}", super::enum_text(&branch.disposition)?)?;
        }
        if let Some(pull_request) = publication.pull_request.as_ref().and_then(Option::as_deref) {
            writeln!(
                out,
                "  pull request: {} ({}, {})",
                pull_request.number,
                super::enum_text(&pull_request.disposition)?,
                super::enum_text(&pull_request.state)?
            )?;
            let url = redacted_human_url(&pull_request.url)?;
            writeln!(out, "  pull request url: {}", url.escape_default())?;
        }
        if let Some(mr) = publication
            .merge_request
            .as_ref()
            .and_then(Option::as_deref)
        {
            writeln!(out, "  merge request: !{}", mr.iid)?;
            let url = redacted_human_url(&mr.url)?;
            writeln!(out, "  merge request url: {}", url.escape_default())?;
        }
        if let Some(outcome) = publication.outcome {
            writeln!(out, "  outcome: {}", super::enum_text(&outcome)?)?;
        }
        if let Some(failure) = publication.failure.as_deref() {
            writeln!(out, "  failure: {}", super::enum_text(&failure.code)?)?;
            writeln!(out, "  phase: {}", super::enum_text(&failure.phase)?)?;
            writeln!(out, "  retryable: {}", failure.retryable)?;
            if let Some(diagnostic) = failure.diagnostic.as_deref() {
                crate::cli::write_publication_diagnostic(out, diagnostic, "    ")?;
            }
        }
    }
    if let Some(failed) =
        publication.filter(|publication| publication.state == PublicationState::Failed)
    {
        writeln!(
            out,
            "\nInspect the failed attempt with useful workflow run publication show {} --run {}. After resolving the failure, review provider effects before creating another publication for this Run and export.",
            failed.id, failed.run_id
        )?;
    } else if let Some(run) = run.filter(|run| {
        run.publication
            .as_deref()
            .is_some_and(|handoff| handoff.state == RunPublicationHandoffState::Failed)
    }) {
        writeln!(
            out,
            "\nInspect the failed automatic publication handoff. After resolving the failure, check for an existing attempt before using useful workflow run publication create --run {} for this Run and export.",
            run.id
        )?;
    }
    Ok(())
}

/// A provider URL as a person reads it, without credentials, query or fragment.
pub(in crate::cli) fn redacted_human_url(value: &str) -> anyhow::Result<String> {
    let mut url = url::Url::parse(value).context("parse validated Cloud publication URL")?;
    url.set_password(None)
        .map_err(|()| anyhow::anyhow!("redact Cloud publication URL password"))?;
    url.set_username("")
        .map_err(|()| anyhow::anyhow!("redact Cloud publication URL username"))?;
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.into())
}

fn write_cancel_receipt(
    out: &mut impl Write,
    snapshot: &CloudSnapshot,
    receipt: &RunCancellationReceipt,
    mode: &str,
) -> anyhow::Result<()> {
    writeln!(out, "request: {}", receipt.id)?;
    writeln!(out, "requested mode: {mode}")?;
    writeln!(out, "request state: {}", super::enum_text(&receipt.state)?)?;
    writeln!(
        out,
        "effective mode: {}",
        snapshot
            .run
            .as_deref()
            .and_then(|run| run.cancellation.as_deref())
            .map(|cancellation| super::enum_text(&cancellation.mode))
            .transpose()?
            .as_deref()
            .unwrap_or("not applied")
    )?;
    Ok(())
}

fn write_cancel_context(
    out: &mut impl Write,
    snapshot: &CloudSnapshot,
    mode: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(receipt) = snapshot.cancellation_request.as_deref() {
        let requested_mode = mode.unwrap_or_else(|| {
            if receipt.mode == useful_api::RunCancellationReceiptMode::Force {
                "force"
            } else {
                "graceful"
            }
        });
        write_cancel_receipt(out, snapshot, receipt, requested_mode)?;
    } else {
        if let Some(mode) = mode {
            writeln!(out, "requested mode: {mode}")?;
        }
        writeln!(out, "request: not observed")?;
    }
    if let Some(run) = snapshot.run.as_deref() {
        writeln!(out, "run state: {}", super::enum_text(&run.state)?)?;
        if let Some(interruption) = run.interruption.as_deref() {
            writeln!(
                out,
                "interruption phase: {}",
                super::enum_text(&interruption.phase)?
            )?;
            writeln!(
                out,
                "interruption cause: {}",
                super::enum_text(&interruption.cause)?
            )?;
            if let Some(fault) = interruption.executor_fault.as_ref() {
                writeln!(out, "executor fault: {}", super::enum_text(fault)?)?;
            }
            writeln!(
                out,
                "stop confirmed: {}",
                if interruption.stop_confirmed {
                    "yes"
                } else {
                    "no"
                }
            )?;
        }
        if !super::is_definition_run(run)
            && let Some(delivery) = run.artifact_delivery.as_deref()
        {
            match delivery {
                RunArtifactDelivery::RunArtifactDeliverySucceeded(delivery) => {
                    writeln!(
                        out,
                        "artifact delivery: succeeded ({})",
                        delivery.artifact_set_id
                    )?;
                }
                RunArtifactDelivery::RunArtifactDeliveryRegistrationFailed(delivery) => {
                    write_delivery_failure(out, &delivery.phase, &delivery.code)?;
                }
                RunArtifactDelivery::RunArtifactDeliveryUploadFailed(delivery) => {
                    write_delivery_failure(out, &delivery.phase, &delivery.code)?;
                }
                RunArtifactDelivery::RunArtifactDeliveryPreparationFailed(delivery) => {
                    write_delivery_failure(out, &delivery.phase, &delivery.code)?;
                }
            }
        }
    } else {
        writeln!(out, "run state: not observed")?;
    }
    Ok(())
}

fn write_delivery_failure(
    out: &mut impl Write,
    phase: &impl Serialize,
    code: &impl Serialize,
) -> anyhow::Result<()> {
    writeln!(
        out,
        "artifact delivery: failed ({}: {})",
        super::enum_text(phase)?,
        super::enum_text(code)?
    )?;
    Ok(())
}

/// The lines naming a Cloud run's owner, or that it has none, the rule that routed it and
/// the pools it may use. A field a Cloud does not send prints no line.
pub(crate) fn write_route(out: &mut impl Write, run: &Run) -> io::Result<()> {
    match &run.owner {
        Some(Some(owner)) => writeln!(out, "owner: {}", visible_text(owner))?,
        Some(None) => writeln!(out, "owner: none")?,
        None => {}
    }
    match &run.routing {
        Some(Some(routing)) => write_routing(out, routing)?,
        Some(None) => writeln!(out, "routing: none")?,
        None => {}
    }
    Ok(())
}

pub(crate) fn write_routing(out: &mut impl Write, routing: &RunRouting) -> io::Result<()> {
    writeln!(
        out,
        "routing: {} · policy {}",
        visible_text(&routing.rule),
        routing.policy_version
    )?;
    let pools = routing
        .pools
        .iter()
        .map(|pool| match pool.name.as_deref() {
            Some(name) => format!("{} ({})", visible_text(name), visible_text(&pool.id)),
            None => visible_text(&pool.id),
        })
        .collect::<Vec<_>>();
    if pools.is_empty() {
        writeln!(out, "pools: none")
    } else {
        writeln!(out, "pools: {}", pools.join(", "))
    }
}

const ORG_CONNECTION_WORDS: &str = "the organization's GitHub App installation";

/// The run's first credential picks and subsequent changes, in Cloud's order.
pub(super) fn write_credential_picks(out: &mut impl Write, run: &Run) -> anyhow::Result<()> {
    let Some(picks) = &run.credential_picks else {
        return Ok(());
    };
    for pick in picks {
        write!(out, "credential")?;
        if let Some(path) = &pick.workflow_path {
            write!(out, " {}", visible_text(path))?;
        }
        if super::enum_text(&pick.kind)? == "secret" {
            write!(out, " secret")?;
        }
        write!(out, " {}", visible_text(&pick.integration))?;
        if let Some(requirement) = &pick.requirement {
            write!(out, " {}", super::enum_text(requirement)?)?;
        }

        write!(out, ": ")?;
        if let Some(step) = &pick.step {
            write!(out, "at step {}, ", visible_text(step))?;
        }

        let source = super::enum_text(&pick.source)?;
        let side = pick.side.as_ref().map(super::enum_text).transpose()?;
        let what = match (
            source.as_str(),
            pick.principal_id.as_deref(),
            pick.connected_by.as_deref(),
        ) {
            ("host", _, _) => "host".to_owned(),
            ("none", _, _) => "not provided".to_owned(),
            ("credential", _, connected_by) if side.as_deref() == Some("org") => {
                let label = "the organization's credential";
                match connected_by {
                    Some(principal) => format!("{label}, connected by {}", visible_text(principal)),
                    None => label.to_owned(),
                }
            }
            ("credential", Some(principal), _) => {
                format!("member credential of {}", visible_text(principal))
            }
            ("credential", None, _) => "member credential".to_owned(),
            ("org_integration", _, Some(principal)) => format!(
                "{ORG_CONNECTION_WORDS}, authorized by {}",
                visible_text(principal)
            ),
            ("org_integration", _, None) => ORG_CONNECTION_WORDS.to_owned(),
            ("declared_host", _, declarer) => {
                let mut label = "the organization's declared host credential".to_owned();
                if let Some(provider) = &pick.cloud_provider {
                    let provider = super::enum_text(provider)?;
                    label.push_str(&format!(" ({})", visible_text(&provider)));
                }
                if let Some(principal) = declarer {
                    label.push_str(&format!(", declared by {}", visible_text(principal)));
                }
                label
            }
            // A token service has a token on each side, so the line says whose answered.
            ("token", _, connected_by) => {
                let whose = match side.as_deref() {
                    Some("org") => "the organization's token",
                    Some("member") => "member token",
                    _ => "token credential",
                };
                match connected_by {
                    Some(principal) => {
                        format!("{whose}, connected by {}", visible_text(principal))
                    }
                    None => whose.to_owned(),
                }
            }
            ("secret", _, _) => match side.as_deref() {
                Some("org") => "the organization's secret",
                Some("member") => "member secret",
                _ => "secret",
            }
            .to_owned(),
            _ => visible_text(&source),
        };
        write!(out, "{what}")?;
        if source != "secret"
            && let Some(version) = pick.token_version
        {
            write!(out, ", token v{version}")?;
        }
        if source == "secret" {
            if let Some(version) = pick.token_version {
                write!(out, ", version {version}")?;
            }
            if let Some(principal) = &pick.connected_by {
                write!(out, ", stored by {}", visible_text(principal))?;
            }
            if let Some(provider) = &pick.replaced_integration {
                write!(out, " in place of {}", visible_text(provider))?;
            }
        }
        if let Some(reason) = &pick.reason {
            write!(out, " ({})", super::enum_text(reason)?)?;
        }
        writeln!(out)?;
    }
    Ok(())
}

/// The line saying what a queued run waits for, its reason in words and an unrecognized
/// reason as given; nothing when it waits for nothing.
pub(crate) fn write_waiting(out: &mut impl Write, observation: &RunObservation) -> io::Result<()> {
    let Some(Some(waiting)) = &observation.waiting else {
        return Ok(());
    };
    let reason = match waiting.reason.as_str() {
        "owner_inactive" => "owner is not an active member".to_owned(),
        "no_runner" => "no runner in its pools".to_owned(),
        "no_fitting_runner" => "no runner in its pools fits the run".to_owned(),
        "runners_offline" => "runners offline".to_owned(),
        "runners_busy" => "runners busy".to_owned(),
        "cloud_busy" => "Cloud busy".to_owned(),
        other => visible_text(other),
    };
    match waiting.since.as_deref() {
        Some(since) => writeln!(out, "waiting: {reason} since {}", visible_text(since)),
        None => writeln!(out, "waiting: {reason}"),
    }
}

/// The other runs the run's runner holds, in Cloud's order, each with whether it is working or
/// waiting; nothing when the runner holds no other run or Cloud does not say.
pub(crate) fn write_held_with(
    out: &mut impl Write,
    observation: &RunObservation,
) -> io::Result<()> {
    let Some(held) = observation
        .held_with
        .as_deref()
        .filter(|held| !held.is_empty())
    else {
        return Ok(());
    };
    writeln!(out, "runner also holds:")?;
    for run in held {
        let state = match run.state {
            RunHeldRunState::Working => "working",
            RunHeldRunState::Waiting => "waiting",
        };
        writeln!(out, "  {}: {state}", visible_text(&run.run_id))?;
    }
    Ok(())
}

/// The block saying why Cloud rejected a run, nothing when it did not: its reason, under it
/// each validation fact its runner diagnostic holds, in the order code, location, path and
/// step, then each provider it names in its order with the command that connects it. It
/// prints no other diagnostic member and escapes every value because the facts come from
/// the runner. Codex and Claude Code commands use the placeholder `RUNNER` because a
/// rejected run names no runner.
pub(crate) fn write_rejection(out: &mut impl Write, run: &Run) -> io::Result<()> {
    let Some(rejection) = run.rejection.as_deref() else {
        return Ok(());
    };
    writeln!(out, "rejection:")?;
    let reason = useful_support::wire_name(rejection.reason)
        .ok_or_else(|| io::Error::other("Cloud run rejection reason is not a contracted string"))?;
    writeln!(out, "  reason: {}", visible_text(&reason))?;
    if let Some(diagnostic) = rejection.diagnostic.as_deref() {
        for (label, fact) in [
            ("validation code", &diagnostic.validation_code),
            ("validation location", &diagnostic.validation_location),
            ("validation path", &diagnostic.validation_path),
            ("validation step", &diagnostic.validation_step),
        ] {
            if let Some(fact) = fact {
                writeln!(out, "  {label}: {}", visible_text(fact))?;
            }
        }
        for provider in diagnostic.providers.iter().flatten() {
            let runner_argument = if matches!(provider.as_str(), "claude_code" | "codex") {
                " --runner RUNNER"
            } else {
                ""
            };
            let provider = visible_text(provider);
            writeln!(out, "  missing provider: {provider}")?;
            writeln!(
                out,
                "    useful account credential connect {provider}{runner_argument}"
            )?;
        }
    }
    Ok(())
}

/// The credential facts and repair actions under the local or Cloud run's wait line.
pub(crate) fn write_credential_wait(
    out: &mut impl Write,
    requirements: &[CredentialFacts],
    provided: impl Fn(&CredentialFacts) -> bool,
    member: Option<&str>,
    runner: Option<&str>,
    run: &str,
    local: bool,
) -> io::Result<()> {
    let summary_requirements: Vec<_> = requirements
        .iter()
        .filter(|facts| !provided(facts))
        .cloned()
        .collect();
    let summary = credential_wait_summary(&summary_requirements, member);
    // Hold the shared summary's placeholder retry until after the repair actions.
    let summary = summary
        .strip_suffix("Run `useful workflow run retry RUN` to retry now.")
        .unwrap_or(&summary)
        .trim_end();
    if summary.is_empty() {
        writeln!(out, "  credential:")?;
    } else {
        writeln!(out, "  credential: {}", visible_text(summary))?;
    }
    let runner = runner.map(visible_text);
    if let Some(runner) = &runner {
        writeln!(out, "    reported by runner: {runner}")?;
    }

    let mut has_reset = false;
    for facts in requirements {
        let state = if facts.met {
            CredentialWaitDisplayState::Met
        } else if provided(facts) {
            CredentialWaitDisplayState::Provided
        } else if let Some(reason) = facts.reason {
            CredentialWaitDisplayState::Unmet(reason)
        } else {
            continue;
        };
        match state {
            CredentialWaitDisplayState::Met => {
                writeln!(out, "    {} met.", visible_text(&facts.subject_name()))?;
            }
            CredentialWaitDisplayState::Provided => {
                writeln!(out, "    {} provided.", visible_text(&facts.subject_name()))?;
            }
            CredentialWaitDisplayState::Unmet(reason) => {
                write_credential_wait_actions(out, facts, reason, runner.as_deref())?;
                has_reset |= reason == CredentialWaitReason::Exhausted && facts.resets_at.is_some();
            }
        }
    }
    let run = visible_text(run);
    if has_reset {
        if local {
            let when = if requirements.len() == 1 {
                "After the reset"
            } else {
                "After the resets and any remaining repairs"
            };
            writeln!(
                out,
                "    {when}, continue with `useful workflow run resume {run}`."
            )?;
        } else if requirements.len() == 1 {
            writeln!(out, "    The run resumes automatically at that time.")?;
        } else {
            writeln!(
                out,
                "    The run resumes automatically once its remaining credentials are provided or reset."
            )?;
        }
    }
    writeln!(
        out,
        "    Rerun the step now with `useful workflow run retry {run}`."
    )
}

enum CredentialWaitDisplayState {
    Met,
    Provided,
    Unmet(CredentialWaitReason),
}

fn write_credential_wait_actions(
    out: &mut impl Write,
    facts: &CredentialFacts,
    reason: CredentialWaitReason,
    runner: Option<&str>,
) -> io::Result<()> {
    use CredentialRepairer::{Host, Member, Org};
    use CredentialWaitReason::{Exhausted, Missing};

    if let Some(secret) = facts.secret.as_deref() {
        let secret = visible_text(secret);
        let verb = if reason == Missing {
            "connect"
        } else {
            "reconnect"
        };
        for repairer in &facts.repairers {
            match repairer {
                Member => writeln!(
                    out,
                    "    useful account credential {verb} --secret {secret}"
                )?,
                Org => writeln!(
                    out,
                    "    An organization owner can run `useful org credential {verb} --secret {secret}`."
                )?,
                Host => {}
            }
        }
    } else if let Some(provider) = facts.provider {
        let provider_name = provider.as_str();
        let provider = visible_text(provider_name);
        let runner = runner.unwrap_or("RUNNER");
        for repairer in &facts.repairers {
            match (repairer, reason) {
                (Member, Missing) if matches!(provider_name, "claude_code" | "codex") => writeln!(
                    out,
                    "    useful account credential connect {provider} --runner {runner}"
                )?,
                (Member, Missing) => {
                    writeln!(out, "    useful account credential connect {provider}")?
                }
                // The organization connects GitLab as `gitlab`, and nothing it connects is a
                // coding agent's login, so no command is printed for one.
                (Org, Missing) => match provider_name {
                    "claude_code" | "codex" => {}
                    "gitlab.com" => writeln!(
                        out,
                        "    An organization owner can run `useful org credential connect gitlab`."
                    )?,
                    _ => writeln!(
                        out,
                        "    An organization owner can run `useful org credential connect {provider}`."
                    )?,
                },
                (Host, _) => writeln!(out, "    Sign in to {provider} on the runner's host.")?,
                (Member | Org, Exhausted) => {}
                (Member, _) if matches!(provider_name, "claude_code" | "codex") => writeln!(
                    out,
                    "    useful account credential reconnect {provider} --runner {runner}"
                )?,
                (Member, _) => writeln!(out, "    useful account credential reconnect {provider}")?,
                (Org, _) => writeln!(
                    out,
                    "    An organization owner can run `useful org credential reconnect CREDENTIAL`."
                )?,
            }
        }
    }
    Ok(())
}

/// A runner-reported scalar as the run commands print it, normalized for the terminal so a
/// control character prints as an escape.
pub(crate) fn reported_text(value: &str) -> String {
    useful_execution::normalize_terminal_scalar(value.as_bytes())
}

/// The string at `key` of `object` as `reported_text` prints it, or `-` when it is absent,
/// null or not a string.
pub(crate) fn reported_field(object: &Value, key: &str) -> String {
    object[key]
        .as_str()
        .map_or_else(|| "-".to_owned(), reported_text)
}

/// A position or wait step path as its elements joined by `.`, an item by its number.
pub(crate) fn step_path(elements: &Value) -> String {
    elements.as_array().map_or_else(
        || "-".to_owned(),
        |elements| {
            elements
                .iter()
                .map(|element| match element {
                    Value::String(step) => reported_text(step),
                    other => other["item"]
                        .as_i64()
                        .map_or_else(|| "?".to_owned(), |item| item.to_string()),
                })
                .collect::<Vec<_>>()
                .join(".")
        },
    )
}

/// A workflow wait's wire document as `<kind> at <step> since <since>`, the one rendering that
/// `useful workflow run show` of a Cloud run, `useful workflow run list` of a Cloud run and the
/// `--wait` observation line share.
pub(crate) fn wait_phrase(wait: &Value) -> String {
    format!(
        "{} at {} since {}",
        reported_field(wait, "kind"),
        step_path(&wait["step"]),
        reported_field(wait, "since")
    )
}

/// A run read's typed wait, as `wait_phrase` renders its wire document.
pub(super) fn typed_wait_phrase(wait: &impl Serialize) -> io::Result<String> {
    serde_json::to_value(wait)
        .map(|wait| wait_phrase(&wait))
        .map_err(io::Error::other)
}

/// What a run read says its workflow waits for: `None` unless its workflow state is
/// `waiting`, and then the wait's phrase, or `None` within when its progress carries no wait.
pub(super) fn read_wait(run: &Run) -> io::Result<Option<Option<String>>> {
    let state = run
        .workflow_state
        .flatten()
        .and_then(useful_support::wire_name);
    if state.as_deref() != Some("waiting") {
        return Ok(None);
    }
    run.workflow_progress
        .as_ref()
        .and_then(Option::as_deref)
        .and_then(|progress| progress.wait.as_deref())
        .map(typed_wait_phrase)
        .transpose()
        .map(Some)
}

/// The line naming a run's workflow state, nothing when its read carries none, and under it
/// while it waits the wait's kind, step and since.
pub(in crate::cli) fn write_workflow_state(out: &mut impl Write, run: &Run) -> io::Result<()> {
    let Some(state) = run.workflow_state.flatten() else {
        return Ok(());
    };
    let state = useful_support::wire_name(state)
        .ok_or_else(|| io::Error::other("Cloud run workflow state is not a contracted string"))?;
    writeln!(out, "workflow state: {state}")?;
    if let Some(Some(wait)) = read_wait(run)? {
        writeln!(out, "workflow wait: {wait}")?;
    }
    Ok(())
}
