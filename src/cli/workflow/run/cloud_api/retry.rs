use crate::cli::ObservationControl;
use std::io::{self, Write};
use std::time::Duration;

use anyhow::Context;
use serde::Serialize;
use useful_api::{
    RetryConflict, RunFailure, RunRetryFailureCode, RunRetryReceipt, RunRetryRejection,
    RunRetryState, UnreachableCategory,
};
use useful_human_auth::Deployment;

use crate::exit_code::ExitCode;

use super::{
    Missed, RunOptions, RunReference, failure_code, finish_operation, start_cloud_observation,
};

/// A Cloud retry request, a new attempt of every step of the run, with how it is followed
/// until it resolves and reported: what `useful workflow run retry --all` of a Cloud run
/// submits through [`Request::execute`].
pub(in crate::cli) struct Request {
    run: RunReference,
    expected_version: Option<i64>,
    timeout: Option<Duration>,
    options: RunOptions,
}

#[derive(Clone)]
struct Recovery {
    key: String,
    receipt: Option<RunRetryReceipt>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultDocument<'a> {
    schema_version: u8,
    operation: &'static str,
    deployment: &'a str,
    organization_ref: &'a str,
    run_id: &'a str,
    outcome: &'a str,
    request_id: Option<&'a str>,
    idempotency_key: Option<&'a str>,
    receipt: Option<&'a RunRetryReceipt>,
    code: Option<&'a str>,
    /// The run holding the subject, present only for a subject refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    holder_run_id: Option<&'a str>,
}

impl Request {
    /// The retry of run `run_id` of `organization`, requiring `expected_version` when given and
    /// followed within `timeout`.
    pub(in crate::cli) fn new(
        (organization, run_id): (String, String),
        expected_version: Option<i64>,
        timeout: Option<Duration>,
        options: RunOptions,
    ) -> Self {
        Self {
            run: RunReference {
                organization,
                run_id,
            },
            expected_version,
            timeout,
            options,
        }
    }

    /// Sends the request under one fresh key and follows it; `missed` is the lookup's miss a
    /// failure of the request stands for.
    pub(in crate::cli) fn execute(
        self,
        deployment: Deployment,
        missed: Missed,
    ) -> crate::cli::CommandResult {
        let key = useful_support::generate_idempotency_key()
            .context("generate Cloud run retry request identity")?;
        let signal_deployment = deployment.clone();
        let timeout_deployment = deployment.clone();
        let signal_org = self.run.organization.clone();
        let timeout_org = signal_org.clone();
        let signal_run = self.run.run_id.clone();
        let timeout_run = signal_run.clone();
        let json = self.options.json;
        crate::cli::execute_mutation_with_signals_and_deferred_timeout(
            "Cloud run retry",
            Recovery { key, receipt: None },
            self.timeout,
            move |control, timer| self.execute_blocking(&deployment, control, timer, missed),
            move |signal, snapshot| {
                let recovery = snapshot.recovery;
                render(
                    (&signal_deployment, &signal_org, &signal_run, json),
                    &recovery,
                    if recovery.receipt.is_some() {
                        "observation_stopped"
                    } else {
                        "acceptance_unknown"
                    },
                    None,
                    signal,
                )
                .map_err(Into::into)
            },
            move |snapshot| {
                render(
                    (&timeout_deployment, &timeout_org, &timeout_run, json),
                    &snapshot.recovery,
                    "timed_out",
                    None,
                    ExitCode::GeneralFailure,
                )
                .map_err(Into::into)
            },
        )
    }

    fn execute_blocking(
        self,
        deployment: &Deployment,
        control: &crate::cli::OperationControl<Recovery>,
        timer: &crate::cli::DeferredObservationTimeoutStart,
        missed: Missed,
    ) -> crate::cli::CommandResult {
        let mut recovery = control.recovery();
        let submit = pinned_submission(deployment, &self, control, &recovery.key);
        let receipt = match submit {
            Ok(Ok(receipt)) => receipt,
            Ok(Err(failure)) => {
                if let Some(write) = missed(&failure, &self.options)? {
                    return crate::cli::complete_operation(control, write);
                }
                let (outcome, code, exit) = submission_failure(
                    &failure,
                    control.dispatched(),
                    self.options.authentication.kind(),
                );
                return finish_operation(control, || {
                    render_with_holder(
                        (
                            deployment,
                            &self.run.organization,
                            &self.run.run_id,
                            self.options.json,
                        ),
                        &recovery,
                        (outcome, Some(code), subject_holder(&failure)),
                        exit,
                    )
                });
            }
            Err(_) => {
                let dispatched = control.dispatched();
                return self.finish_result(
                    deployment,
                    control,
                    &recovery,
                    if dispatched {
                        "acceptance_unknown"
                    } else {
                        "error"
                    },
                    Some(if dispatched {
                        "acceptance_unknown"
                    } else {
                        "submission_failed"
                    }),
                    if dispatched {
                        ExitCode::Unavailable
                    } else {
                        ExitCode::GeneralFailure
                    },
                );
            }
        };
        recovery.receipt = Some(receipt);
        if !control.update_recovery(recovery.clone()) {
            return Ok(ExitCode::GeneralFailure);
        }
        let (clock, started) = start_cloud_observation(timer);
        let deadline = self
            .timeout
            .map(|timeout| started.checked_add(timeout).unwrap_or(started));
        let mut consecutive_failures = 0;
        loop {
            let remaining = crate::cli::remaining_observation_wait(
                self.timeout,
                started,
                crate::cli::ObservationClock::now(&clock),
            );
            let Some(remaining) = remaining else {
                return finish_operation(control, || {
                    render(
                        (
                            deployment,
                            &self.run.organization,
                            &self.run.run_id,
                            self.options.json,
                        ),
                        &recovery,
                        "timed_out",
                        None,
                        ExitCode::GeneralFailure,
                    )
                });
            };
            if !control.admit_read() {
                return Ok(ExitCode::GeneralFailure);
            };
            let request_id = recovery
                .receipt
                .as_ref()
                .map(|receipt| receipt.id.as_str())
                .unwrap_or_default();
            let observation = super::with_api_until(
                deployment,
                self.options.http.transport_policy(),
                &self.options.authentication,
                deadline,
                |api, budget| {
                    api.get_retry(&self.run.organization, &self.run.run_id, request_id, budget)
                },
            );
            let delay = match observation {
                Ok(Ok(receipt)) => {
                    let state = receipt.state;
                    recovery.receipt = Some(receipt);
                    if !control.update_recovery(recovery.clone()) {
                        return Ok(ExitCode::GeneralFailure);
                    }
                    consecutive_failures = 0;
                    match state {
                        RunRetryState::Applied => {
                            return finish_operation(control, || {
                                render(
                                    (
                                        deployment,
                                        &self.run.organization,
                                        &self.run.run_id,
                                        self.options.json,
                                    ),
                                    &recovery,
                                    "applied",
                                    None,
                                    ExitCode::Success,
                                )
                            });
                        }
                        RunRetryState::Rejected => {
                            return finish_operation(control, || {
                                let code = recovery
                                    .receipt
                                    .as_ref()
                                    .and_then(|receipt| receipt.rejection)
                                    .map(rejection_code)
                                    .unwrap_or("protocol_error");
                                render(
                                    (
                                        deployment,
                                        &self.run.organization,
                                        &self.run.run_id,
                                        self.options.json,
                                    ),
                                    &recovery,
                                    "rejected",
                                    Some(code),
                                    ExitCode::GeneralFailure,
                                )
                            });
                        }
                        RunRetryState::Failed => {
                            return finish_operation(control, || {
                                let code = recovery
                                    .receipt
                                    .as_ref()
                                    .and_then(|receipt| receipt.failure.as_ref())
                                    .map(|failure| match failure.code {
                                        RunRetryFailureCode::CoordinatorRejected => {
                                            "coordinator_rejected"
                                        }
                                    })
                                    .unwrap_or("protocol_error");
                                render(
                                    (
                                        deployment,
                                        &self.run.organization,
                                        &self.run.run_id,
                                        self.options.json,
                                    ),
                                    &recovery,
                                    "failed",
                                    Some(code),
                                    ExitCode::GeneralFailure,
                                )
                            });
                        }
                        RunRetryState::Pending => crate::cli::observation_poll_interval(),
                    }
                }
                Ok(Err(RunFailure::Unreachable(UnreachableCategory::Timeout)))
                    if self.timeout.is_some()
                        && crate::cli::remaining_observation_wait(
                            self.timeout,
                            started,
                            crate::cli::ObservationClock::now(&clock),
                        )
                        .is_none() =>
                {
                    return finish_operation(control, || {
                        render(
                            (
                                deployment,
                                &self.run.organization,
                                &self.run.run_id,
                                self.options.json,
                            ),
                            &recovery,
                            "timed_out",
                            None,
                            ExitCode::GeneralFailure,
                        )
                    });
                }
                Ok(Err(RunFailure::RetryAfter(delay))) => delay,
                Ok(Err(failure))
                    if failure.retryable_observation() && consecutive_failures == 0 =>
                {
                    consecutive_failures += 1;
                    crate::cli::observation_poll_interval()
                }
                Ok(Err(failure)) => {
                    let (code, exit) = failure_code(&failure, self.options.authentication.kind());
                    return self.finish_error(deployment, control, &recovery, code, exit);
                }
                Err(_) => {
                    return self.finish_error(
                        deployment,
                        control,
                        &recovery,
                        "observation_failed",
                        ExitCode::GeneralFailure,
                    );
                }
            };
            // Check ownership between short blocking-worker sleeps. A long Retry-After
            // cannot delay process shutdown after a signal or timeout.
            let mut remaining_delay = bounded_poll_delay(delay, self.timeout.map(|_| remaining));
            while !control.is_stopped() && !remaining_delay.is_zero() {
                let slice = remaining_delay.min(Duration::from_millis(100));
                crate::cli::ObservationClock::sleep(&clock, slice);
                remaining_delay = remaining_delay.saturating_sub(slice);
            }
        }
    }

    fn finish_error(
        &self,
        deployment: &Deployment,
        control: &crate::cli::OperationControl<Recovery>,
        recovery: &Recovery,
        code: &str,
        exit: ExitCode,
    ) -> crate::cli::CommandResult {
        self.finish_result(deployment, control, recovery, "error", Some(code), exit)
    }

    fn finish_result(
        &self,
        deployment: &Deployment,
        control: &crate::cli::OperationControl<Recovery>,
        recovery: &Recovery,
        outcome: &str,
        code: Option<&str>,
        exit: ExitCode,
    ) -> crate::cli::CommandResult {
        finish_operation(control, || {
            render(
                (
                    deployment,
                    &self.run.organization,
                    &self.run.run_id,
                    self.options.json,
                ),
                recovery,
                outcome,
                code,
                exit,
            )
        })
    }
}

fn bounded_poll_delay(delay: Duration, deadline_remaining: Option<Duration>) -> Duration {
    deadline_remaining.map_or(delay, |remaining| delay.min(remaining))
}

fn pinned_submission(
    deployment: &Deployment,
    command: &Request,
    control: &crate::cli::OperationControl<Recovery>,
    key: &str,
) -> anyhow::Result<Result<RunRetryReceipt, RunFailure>> {
    super::with_pinned_run_mutation(
        deployment,
        &command.options,
        "acquire human session for Cloud run retry",
        |api| {
            if !control.dispatched() && control.admit_read() {
                super::warn_before_take(api, &command.run.organization, &command.run.run_id);
            }
            api.request_retry(
                &command.run.organization,
                &command.run.run_id,
                key,
                command.expected_version,
                || control.begin_dispatch(),
            )
        },
    )
}

fn rejection_code(rejection: RunRetryRejection) -> &'static str {
    match rejection {
        RunRetryRejection::RunNotFound => "run_not_found",
        RunRetryRejection::IdempotencyConflict => "idempotency_conflict",
        RunRetryRejection::ExpectedRunVersionConflict => "expected_run_version_conflict",
        RunRetryRejection::AttemptActive => "attempt_active",
        RunRetryRejection::LatestAttemptSucceeded => "latest_attempt_succeeded",
        RunRetryRejection::SourceUnavailable => "source_unavailable",
        RunRetryRejection::LatestAttemptRejected => "latest_attempt_rejected",
        RunRetryRejection::RunInputRetryUnavailable => "run_input_retry_unavailable",
    }
}

fn submission_failure(
    failure: &RunFailure,
    dispatched: bool,
    auth: crate::cli::PrincipalAuthenticationKind,
) -> (&'static str, &'static str, ExitCode) {
    match failure {
        // A state conflict is its own outcome; a key conflict is an error.
        RunFailure::RetryConflict(conflict) => {
            let (code, exit) = failure_code(failure, auth);
            let outcome = if *conflict == RetryConflict::Idempotency {
                "error"
            } else {
                code
            };
            (outcome, code, exit)
        }
        RunFailure::Unreachable(UnreachableCategory::RateLimited) => {
            ("error", "rate_limited", ExitCode::Unavailable)
        }
        RunFailure::RetryAmbiguousRateLimited | RunFailure::RetryAmbiguousAuthentication => (
            "acceptance_unknown",
            "acceptance_unknown",
            ExitCode::Unavailable,
        ),
        RunFailure::Unreachable(_)
        | RunFailure::Protocol {
            credential_rejected: false,
        }
        | RunFailure::RetryAfter(_)
            if dispatched =>
        {
            (
                "acceptance_unknown",
                "acceptance_unknown",
                ExitCode::Unavailable,
            )
        }
        _ => {
            let (code, exit) = failure_code(failure, auth);
            ("error", code, exit)
        }
    }
}

/// The run a subject refusal names as holding the subject.
fn subject_holder(failure: &RunFailure) -> Option<&str> {
    match failure {
        RunFailure::RetryConflict(
            RetryConflict::SubjectBusy { holder_run_id }
            | RetryConflict::SubjectSettled { holder_run_id },
        ) => Some(holder_run_id),
        _ => None,
    }
}

fn render(
    target: (&Deployment, &str, &str, bool),
    recovery: &Recovery,
    outcome: &str,
    code: Option<&str>,
    exit: ExitCode,
) -> anyhow::Result<ExitCode> {
    render_with_holder(target, recovery, (outcome, code, None), exit)
}

fn render_with_holder(
    (deployment, org, run, json): (&Deployment, &str, &str, bool),
    recovery: &Recovery,
    (outcome, code, holder_run_id): (&str, Option<&str>, Option<&str>),
    exit: ExitCode,
) -> anyhow::Result<ExitCode> {
    let receipt = recovery.receipt.as_ref();
    let request_id = receipt.map(|receipt| receipt.id.as_str());
    if json {
        let document = ResultDocument {
            schema_version: 1,
            operation: "retry",
            deployment: deployment.fingerprint().api_url(),
            organization_ref: org,
            run_id: run,
            outcome,
            request_id,
            idempotency_key: (receipt.is_none() || outcome == "acceptance_unknown")
                .then_some(recovery.key.as_str()),
            receipt,
            code,
            holder_run_id,
        };
        let mut stdout = io::stdout().lock();
        serde_json::to_writer(&mut stdout, &document)
            .context("serialize Cloud run retry result")?;
        writeln!(stdout).context("write Cloud run retry result")?;
    } else if outcome == "applied" {
        writeln!(
            io::stdout().lock(),
            "✓ Run retry applied.\n\nrun: {run}\nrequest: {}",
            request_id.unwrap_or("not established")
        )?;
    } else {
        let mut stderr = io::stderr().lock();
        let diagnostic = match outcome {
            "rejected" => "run retry rejected",
            "failed" => "run retry command failed",
            "retry_pending" => "run retry conflicts with current state",
            "subject_busy" | "subject_settled" => {
                "run retry refused: another run holds the subject"
            }
            "timed_out" => "run retry observation timed out",
            "observation_stopped" => "run retry observation stopped",
            "acceptance_unknown" => "run retry acceptance unconfirmed",
            _ => "run retry not confirmed",
        };
        writeln!(
            stderr,
            "error: {diagnostic}\n\nrun: {run}\norganization: {org}\ncode: {}",
            code.unwrap_or(outcome)
        )?;
        if let Some(id) = request_id {
            writeln!(stderr, "request: {id}")?;
        } else {
            writeln!(stderr, "idempotency key: {}", recovery.key)?;
        }
        if let Some(holder) = holder_run_id {
            writeln!(stderr, "holding run: {holder}")?;
        }
        if let Some(error_type) = receipt
            .and_then(|receipt| receipt.failure.as_ref())
            .and_then(|failure| failure.diagnostic.error_type.as_deref())
        {
            writeln!(stderr, "error type: {error_type}")?;
        }
        writeln!(
            stderr,
            "\n{}",
            match code {
                Some("authentication_required") => "Sign in first, then show the run and request.",
                Some("forbidden") => "Ask an organization owner to check access to this run.",
                Some("path_run_retired") => super::PATH_RUN_RETIRED_GUIDANCE,
                Some("subject_busy") =>
                    "Wait for the holding run to finish, then request the retry again.",
                Some("subject_settled") => {
                    "Release the holding run with `useful workflow run release RUN`, then request the retry again."
                }
                _ => "Show the run and known request before requesting another retry.",
            }
        )?;
    }
    Ok(exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_is_only_capped_by_an_actual_deadline() {
        let retry_after = Duration::from_secs(60);
        assert_eq!(bounded_poll_delay(retry_after, None), retry_after);
        assert_eq!(
            bounded_poll_delay(retry_after, Some(Duration::from_secs(3))),
            Duration::from_secs(3)
        );
    }
}
