// Runner execution and artifact delivery intentionally own separate broker fixtures;
// their matching imports keep each test module independently readable.
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use super::*;
use crate::service::assignment::test_support::{
    accepted_roots, align_fixture_capacity, finished_reports, prepare_offered,
    queued_assignment_reports, start_offered, wait_for_reports, wait_for_terminal,
};
use crate::service::assignment::{AssignmentCancel, AssignmentObservation};
use crate::service::source::test_support::fixture_source_broker;
use crate::service::test_support::{
    fixture_run_view, require_internal_worker_executable, run_fixture_git,
    step_execution_transition, tree_fixture, with_watchdog,
};
use crate::service::{Sleeper, TokioSleeper};
use useful_execution::{
    CommitFailure, CommitFailureClass, ExecutionSettlement, ObservedExecutions,
    RecoveryFailureKind, SettledExecution, StartGateReading, StartedExecution, StepFailureKind,
    StepFence, StepStartGate,
};
use useful_runner_protocol::{
    AssignmentAnswer, AssignmentAnswerAnswer, HeldAssignmentState, MAXIMUM_ORDINARY_FRAME_BYTES,
    RunnerEnvelope,
};

#[test]
fn git_capture_diagnostic_is_sibling_only_for_the_matching_failed_node() {
    let diagnostics = StepDiagnosticLog::default();
    diagnostics.record_git_capture_failure(
        "capture",
        &useful_execution::GitCaptureFailure::RequiredObjectsUnavailable,
    );
    let detail = json!({"phase": "output_capture", "code": "git_required_objects_unavailable", "output": "bundle"});
    let diagnostic = git_capture_diagnostic("capture", &detail, &diagnostics).unwrap();
    assert_eq!(diagnostic, json!({"stage": "git_capture"}));
    assert!(git_capture_diagnostic("other", &detail, &diagnostics).is_none());
    assert!(
        git_capture_diagnostic(
            "capture",
            &json!({
                "phase": "execution", "code": "command_exit",
            }),
            &diagnostics
        )
        .is_none()
    );
    let report = ExecutionReport::Finished {
        final_execution_event_sequence: 1,
        outcome: json!({"outcome":"failed", "primaryIssue": {
            "node": {"id":"capture", "role":"step"}, "state":"failed", "detail": detail,
        }, "forceAbort":null}),
        artifact_delivery: json!({"outcome":"prepared", "artifactSetId":"ats_01k0z6r1w8f4jy2m7q9v3x5abc"}),
        diagnostic: Some(diagnostic),
    };
    let frame = report.runner_frame(
        RunnerEnvelope {
            message_id: "rmsg_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
            runner_id: "rnr_01k0z6r1w8f4jy2m7q9v3x5abd".to_owned(),
            boot_id: "rbt_01k0z6r1w8f4jy2m7q9v3x5abe".to_owned(),
            sequence: 1,
            sent_at: "2026-07-23T00:00:00Z".to_owned(),
        },
        "asn_01k0z6r1w8f4jy2m7q9v3x5abh".to_owned(),
        "atm_01k0z6r1w8f4jy2m7q9v3x5abk".to_owned(),
        "2026-07-23T00:00:00Z",
    );
    let bytes = useful_runner_protocol::encode_runner_frame(&frame).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["payload"]["diagnostic"]["stage"], "git_capture");
    assert!(
        value["payload"]["outcome"]["primaryIssue"]
            .get("diagnostic")
            .is_none()
    );
}

#[test]
fn upload_failure_diagnostic_is_sent_as_artifact_delivery_sibling() {
    let outcome = ArtifactDeliveryOutcome::Failed(
        crate::service::artifact_delivery::ClosedArtifactDeliveryFailure {
            phase: "upload".to_owned(),
            code: "result_upload_failed".to_owned(),
            diagnostic: Some(json!({"stage":"artifact_upload", "httpStatus":503})),
        },
    );
    assert_eq!(
        artifact_delivery_result(&outcome),
        json!({
            "outcome": "failed", "phase": "upload", "code": "result_upload_failed",
            "diagnostic": {"stage":"artifact_upload", "httpStatus":503},
        })
    );
}

#[test]
fn typed_outbox_and_staging_causes_keep_the_failure_identity() {
    for (error, suffix) in [
        (OutboxFailure::Encoding, "encoding_failed"),
        (OutboxFailure::Capacity, "capacity_exceeded"),
        (OutboxFailure::Sequence, "sequence_exhausted"),
    ] {
        assert_eq!(
            outbox_cause(error, false),
            format!("start_observation_{suffix}")
        );
        assert_eq!(
            outbox_cause(error, true),
            format!("terminal_observation_{suffix}")
        );
    }
    assert_eq!(
        artifact_staging_cause(ArtifactStagingFailure::StagingParentExposed),
        "artifact_staging_parent_exposed"
    );
    assert_eq!(
        input_staging_cause(InputStagingFailure::IdentityUnavailable),
        "input_staging_identity_unavailable"
    );
    assert_eq!(
        agent_input_staging_cause(AgentInputStagingFailure::ExecutionRootUnavailable),
        "agent_input_execution_root_unavailable"
    );
    let sentinel = "/private/sentinel/SECRET";
    let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, sentinel);
    assert_eq!(
        diagnostic_open_cause(&error),
        "diagnostic_directory_permission_denied"
    );
}

#[test]
fn collapse_causes_are_variant_based_and_ignore_error_text() {
    let sentinel = "/private/sentinel/runner secret ERROR TEXT";
    for (kind, expected) in [
        (
            std::io::ErrorKind::NotFound,
            "agent_dispatcher_resource_missing",
        ),
        (
            std::io::ErrorKind::PermissionDenied,
            "agent_dispatcher_permission_denied",
        ),
        (std::io::ErrorKind::Other, "agent_dispatcher_io_failure"),
    ] {
        let error = std::io::Error::new(kind, sentinel);
        let cause = dispatcher_cause(&error);
        assert_eq!(cause, expected);
        assert!(!cause.contains(sentinel));
    }
    let cases = [
        (
            CoordinationError::ArtifactStagingMismatch,
            "artifact_staging_mismatch",
        ),
        (
            CoordinationError::InputStagingMismatch,
            "input_staging_mismatch",
        ),
        (
            CoordinationError::AgentInputStagingMismatch,
            "agent_input_staging_mismatch",
        ),
        (
            CoordinationError::AgentRuntimeUnavailable,
            "agent_runtime_unavailable",
        ),
        (
            CoordinationError::CommitFailed(CommitFailure {
                class: CommitFailureClass::StorageFull,
                operation: Some("write temporary state"),
                os_error: Some(28),
            }),
            "coordination_commit_failed",
        ),
        (
            CoordinationError::OccurrenceChannelClosed,
            "occurrence_channel_closed",
        ),
        (CoordinationError::OccurrenceConflict, "occurrence_conflict"),
        (
            CoordinationError::OccurrenceIdentityCapacityExceeded,
            "occurrence_identity_capacity_exceeded",
        ),
        (
            CoordinationError::OccurrenceOrdinalExhausted,
            "occurrence_ordinal_exhausted",
        ),
        (
            CoordinationError::ReducerStateUnavailable,
            "reducer_state_unavailable",
        ),
        (
            CoordinationError::TransitionCapacityExceeded,
            "transition_capacity_exceeded",
        ),
    ];
    let (recorder, capture) = telemetry::test_recorder("rbt_fixture");
    let event = recorder.start("runner.run", []);
    event.set(KeyValue::new(
        telemetry::attribute::FAILURE_CAUSE_TYPE,
        dispatcher_cause(&std::io::Error::new(std::io::ErrorKind::NotFound, sentinel)),
    ));
    event.finish(telemetry::Outcome::Failure);
    let encoded = serde_json::to_string(&capture.event("runner.run")).unwrap();
    assert!(!encoded.contains(sentinel));
    let span = capture
        .spans()
        .into_iter()
        .find(|span| span.name == "runner.run")
        .unwrap();
    assert_eq!(
        span.attributes
            .iter()
            .find(|attribute| attribute.key.as_str() == telemetry::attribute::FAILURE_CAUSE_TYPE)
            .unwrap()
            .value
            .to_string(),
        "agent_dispatcher_resource_missing"
    );

    let mut slugs = BTreeSet::new();
    for (error, expected) in cases {
        assert_eq!(coordination_cause(error), expected);
        assert!(slugs.insert(expected));
    }
}

#[test]
fn recovery_agent_allocation_failure_retains_harness_stderr_without_native_session() {
    let observer = RunnerExecutionObserver::new(
        "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        4,
        ObservationOutbox::new(),
        CaptureCancellation::default(),
        CancellationSource::new(),
        RunnerInvocationEvidence {
            recovery_agent_steps: BTreeSet::from(["verify".to_owned()]),
            ..RunnerInvocationEvidence::default()
        },
        RunEvent::default(),
    );
    let diagnostic = StepDiagnostic::from_streams(
        useful_execution::CapturedDiagnosticStream::from_parts(b"".as_slice(), 0, true),
        useful_execution::CapturedDiagnosticStream::from_parts(
            b"allocation failed".as_slice(),
            0,
            true,
        ),
    );
    let now = RunnerExecutionClock.now();
    let handler = RunnerActiveInvocation {
        id: ActionId {
            transition_sequence: TransitionSequence(2),
        },
        role: ActiveStepInvocation::RecoveryHandler {
            round: RecoveryRoundNumber::fixture(1),
        },
        started_at: now,
    };
    let result = observer
        .invocation_evidence_with_diagnostic(
            "verify",
            handler,
            now,
            false,
            Some(diagnostic.clone()),
        )
        .expect("handler evidence");
    assert!(result.diagnostic_reference.is_none());
    assert_eq!(result.diagnostics.len(), 2);
    assert_eq!(
        result.diagnostics[1].kind,
        RecoveryDiagnosticKindV1::AgentHarnessStderr
    );
    assert_eq!(
        serde_json::to_value(&result.diagnostics[1]).unwrap()["stream"]["data"],
        BASE64_STANDARD.encode(b"allocation failed")
    );
    assert_eq!(
        result.diagnostics[1].reference,
        "runner/invocations/2/stderr"
    );

    let command = observer
        .invocation_evidence_with_diagnostic("other", handler, now, false, Some(diagnostic))
        .expect("command evidence");
    assert_eq!(
        command.diagnostics[1].kind,
        RecoveryDiagnosticKindV1::CommandStderr
    );
}

#[tokio::test]
async fn recovery_cancellation_preserves_bounded_invocation_evidence() {
    let outbox = ObservationOutbox::new();
    let observer = RunnerExecutionObserver::new(
        "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        4,
        outbox.clone(),
        CaptureCancellation::default(),
        CancellationSource::new(),
        RunnerInvocationEvidence::default(),
        RunEvent::default(),
    );
    let target = ActionId {
        transition_sequence: TransitionSequence(1),
    };
    let handler = ActionId {
        transition_sequence: TransitionSequence(2),
    };
    observer
        .observe(ExecutionObservation::Transition(Box::new(
            TransitionObservation {
                event: TransitionEvent::Step {
                    sequence: TransitionSequence(1),
                    step: "verify".to_owned(),
                    role: WorkflowNodeRole::Step,
                    failure_policy: FailurePolicy::Required,
                    from: StepStateKind::Pending,
                    to: StepStateKind::Starting,
                },
                step: None,
                executions: ObservedExecutions::default(),
            },
        )))
        .await;
    observer
        .observe(ExecutionObservation::Transition(Box::new(
            TransitionObservation {
                event: TransitionEvent::Step {
                    sequence: TransitionSequence(2),
                    step: "verify".to_owned(),
                    role: WorkflowNodeRole::Step,
                    failure_policy: FailurePolicy::Required,
                    from: StepStateKind::Running,
                    to: StepStateKind::Recovering,
                },
                step: Some(ObservedStepTransition::Recovery {
                    active: ActiveStepInvocation::RecoveryHandler {
                        round: RecoveryRoundNumber::fixture(1),
                    },
                    active_invocation_id: handler,
                    settled_invocation: Some((
                        target,
                        ActiveStepInvocation::Target {
                            execution_number: TargetExecutionNumber::fixture(1),
                        },
                    )),
                    configured_rounds: 1,
                    handler_kind: Some(RecoveryHandlerKind::Command),
                    handler_state: Some(RecoveryHandlerActivity::Starting),
                    decision: None,
                }),
                executions: ObservedExecutions::default(),
            },
        )))
        .await;

    let observations = outbox.pending(&BTreeSet::new(), 4);
    let AssignmentObservation::Execution {
        report: ExecutionReport::Transition { workflow_event, .. },
        ..
    } = &observations[1].observation
    else {
        panic!("recovery transition was not enqueued");
    };
    assert_eq!(
        workflow_event["recoveryProgress"]["activeRole"],
        "recovery_handler"
    );
    assert_eq!(workflow_event["invocationEvidence"]["invocationId"], 1);
    assert_eq!(workflow_event["invocationEvidence"]["role"], "target");
    assert!(serde_json::to_vec(workflow_event).unwrap().len() <= MAXIMUM_ORDINARY_FRAME_BYTES);

    let detail = serde_json::from_value(json!({"code": "user_request"})).unwrap();
    for (sequence, from, to, step) in [
        (
            3,
            StepStateKind::Recovering,
            StepStateKind::Cancelling,
            ObservedStepTransition::Cancelling { detail },
        ),
        (
            4,
            StepStateKind::Cancelling,
            StepStateKind::Cancelled,
            ObservedStepTransition::Cancelled { detail },
        ),
    ] {
        observer
            .observe(ExecutionObservation::Transition(Box::new(
                TransitionObservation {
                    event: TransitionEvent::Step {
                        sequence: TransitionSequence(sequence),
                        step: "verify".to_owned(),
                        role: WorkflowNodeRole::Step,
                        failure_policy: FailurePolicy::Required,
                        from,
                        to,
                    },
                    step: Some(step),
                    executions: ObservedExecutions::default(),
                },
            )))
            .await;
    }
    assert_eq!(observer.fault(), None);
    let observations = outbox.pending(&BTreeSet::new(), 4);
    assert_eq!(observations.len(), 4);
    let AssignmentObservation::Execution {
        report: ExecutionReport::Transition { workflow_event, .. },
        ..
    } = &observations[3].observation
    else {
        panic!("cancelled transition was not enqueued");
    };
    assert_eq!(workflow_event["to"], "cancelled");
    assert_eq!(workflow_event["detail"]["code"], "user_request");
    assert_eq!(workflow_event["invocationEvidence"]["invocationId"], 2);
    assert_eq!(
        workflow_event["invocationEvidence"]["role"],
        "recovery_handler"
    );
    assert_eq!(workflow_event["invocationEvidence"]["state"], "cancelled");
    assert_eq!(workflow_event["invocationEvidence"]["recoveryRound"], 1);
}

#[tokio::test]
async fn observer_retains_encoding_fault_and_stops_emitting_transitions() {
    let outbox = ObservationOutbox::new();
    let observer = RunnerExecutionObserver::new(
        "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        2,
        outbox.clone(),
        CaptureCancellation::default(),
        CancellationSource::new(),
        RunnerInvocationEvidence::default(),
        RunEvent::default(),
    );
    for sequence in [0, 1] {
        observer
            .observe(ExecutionObservation::Transition(Box::new(
                TransitionObservation {
                    event: TransitionEvent::Step {
                        sequence: TransitionSequence(sequence),
                        step: "prepare".to_owned(),
                        role: WorkflowNodeRole::Step,
                        failure_policy: FailurePolicy::Required,
                        from: StepStateKind::Pending,
                        to: StepStateKind::Starting,
                    },
                    step: None,
                    executions: ObservedExecutions::default(),
                },
            )))
            .await;
    }
    assert_eq!(
        observer.fault(),
        Some(ObserverFault::Outbox(OutboxFailure::Encoding))
    );
    assert_eq!(
        observer.fault().unwrap().cause(),
        "transition_observation_encoding_failed"
    );
    assert_eq!(observer.last_sequence(), 0);
    assert!(outbox.pending(&BTreeSet::new(), 2).is_empty());
}

#[test]
fn assignment_supervisor_registers_before_release_and_closes_on_containment() {
    let guards = AssignmentProcessGuards::new();
    let registry = guards.registry(true);
    let identity = AuthenticatedProcessGroup::new(
        rustix::process::Pid::from_raw(41).unwrap(),
        "fixture-start".to_owned(),
    )
    .unwrap();
    let mut registration = registry.register("step", 9, &identity).unwrap();

    registration.mark_released().unwrap();
    guards.begin_forced_containment();
    assert!(guards.forced_containment_started());
    assert!(registry.register("later", 10, &identity).is_err());
    registration.mark_quiesced().unwrap();
    assert!(guards.is_quiescent());
}

#[test]
fn advisory_step_transition_preserves_policy_and_raw_disposition() {
    let transition = TransitionObservation::<RunnerExecutionInstant> {
        event: TransitionEvent::Step {
            sequence: TransitionSequence::default(),
            step: "lint".to_owned(),
            role: WorkflowNodeRole::Step,
            failure_policy: FailurePolicy::Advisory,
            from: StepStateKind::Pending,
            to: StepStateKind::Blocked,
        },
        step: Some(ObservedStepTransition::Blocked {
            detail: BlockedDetail::new([Prerequisite::control("analyze").unwrap()]).unwrap(),
        }),
        executions: ObservedExecutions::default(),
    };

    assert_eq!(
        workflow_event(&transition, None, None),
        json!({
            "eventVersion": 1,
            "eventType": "step_state_changed",
            "transitionSequence": 0,
            "stepId": "lint",
            "role": "step",
            "failurePolicy": "advisory",
            "from": "pending",
            "to": "blocked",
            "detail": {
                "code": "prerequisites_unsatisfied",
                "prerequisites": [{"kind": "control", "node": "analyze"}]
            },
        })
    );
}

#[test]
fn invalid_result_publication_retains_the_original_command_failure() {
    use std::os::unix::fs::PermissionsExt as _;

    let private_root = tempfile::tempdir().unwrap();
    let issue: PrimaryIssue = serde_json::from_value(json!({
        "node": {"id": "finish", "role": "step"},
        "state": "failed",
        "detail": {
            "phase": "execution",
            "code": "command_exit",
            "exitCode": 42,
        },
    }))
    .unwrap();
    let detail = serde_json::from_value(workflow_issue(&issue)["detail"].clone()).unwrap();
    let diagnostic = StepDiagnostic::from_streams(
        useful_execution::CapturedDiagnosticStream::from_parts(b"".as_slice(), 0, true),
        useful_execution::CapturedDiagnosticStream::from_parts(
            b"publication failed".as_slice(),
            0,
            true,
        ),
    );
    let step = WorkflowRunStep {
        id: "finish".to_owned(),
        role: WorkflowNodeRole::Step,
        kind: WorkflowRunStepKind::Command,
        failure_policy: FailurePolicy::Required,
        state: StepState::Failed { detail },
        timing: Some(WorkflowStepTiming {
            started_at: OffsetDateTime::UNIX_EPOCH,
            duration: Duration::from_millis(1),
        }),
        command_output: Some(diagnostic),
        recovery: None,
        invocations: Vec::new(),
        failed_child: None,
        failure_class: None,
        input_sources: Vec::new(),
    };
    retain_result_publication_failure(
        private_root.path(),
        &RunOutcome::Failed {
            primary_issue: issue,
            later_cancellation: None,
        },
        &[step],
        None,
        ("serialization", "invalid_run_result", Some("step_metadata")),
    )
    .unwrap();

    let path = private_root.path().join("result-publication-failure.json");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record["primaryIssue"]["node"]["id"], "finish");
    assert_eq!(record["primaryIssue"]["detail"]["exitCode"], 42);
    assert_eq!(record["publicationFailure"]["invariant"], "step_metadata");
    assert_eq!(record["stepMetadata"][0]["state"], "failed");
    let stderr = record["failedCommandOutput"]["stderr"]["data"]
        .as_str()
        .unwrap();
    assert_eq!(
        BASE64_STANDARD.decode(stderr).unwrap(),
        b"publication failed"
    );
}

fn step_execution_observer(
    run_event: RunEvent,
    outbox: ObservationOutbox,
) -> RunnerExecutionObserver {
    RunnerExecutionObserver::new(
        "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
        32,
        outbox,
        CaptureCancellation::default(),
        CancellationSource::new(),
        RunnerInvocationEvidence::default(),
        run_event,
    )
}

fn step_execution_run_event() -> (RunEvent, crate::telemetry::TestCapture) {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let run_event = RunEvent::started_fixture(
        &recorder,
        "run_01k0z6r1w8f4jy2m7q9v3x5abc",
        "asn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "atm_01k0z6r1w8f4jy2m7q9v3x5abc",
    );
    (run_event, capture)
}

fn invocation(sequence: u64) -> ActionId {
    ActionId {
        transition_sequence: TransitionSequence(sequence),
    }
}

fn target(execution_number: u8) -> ActiveStepInvocation {
    ActiveStepInvocation::Target {
        execution_number: TargetExecutionNumber::fixture(execution_number),
    }
}

fn handler(round: u8) -> ActiveStepInvocation {
    ActiveStepInvocation::RecoveryHandler {
        round: RecoveryRoundNumber::fixture(round),
    }
}

fn started_execution(
    sequence: u64,
    role: ActiveStepInvocation,
    recovery_failure_kind: Option<RecoveryFailureKind>,
) -> Option<StartedExecution> {
    Some(StartedExecution {
        invocation: invocation(sequence),
        role,
        recovery_failure_kind,
    })
}

fn settled_execution(
    sequence: u64,
    role: ActiveStepInvocation,
    settlement: ExecutionSettlement,
) -> Option<SettledExecution> {
    Some(SettledExecution {
        invocation: invocation(sequence),
        role,
        settlement,
    })
}

fn recovery_progress(
    active: (u64, ActiveStepInvocation),
    settled: (u64, ActiveStepInvocation),
    decision: Option<RecoveryDecisionKind>,
) -> Option<ObservedStepTransition> {
    Some(ObservedStepTransition::Recovery {
        active: active.1,
        active_invocation_id: invocation(active.0),
        settled_invocation: Some((invocation(settled.0), settled.1)),
        configured_rounds: 1,
        handler_kind: Some(RecoveryHandlerKind::Command),
        handler_state: decision
            .is_none()
            .then_some(RecoveryHandlerActivity::Starting),
        decision,
    })
}

async fn observe_all(
    observer: &impl ExecutionObserver<RunnerExecutionInstant>,
    transitions: &[TransitionObservation<RunnerExecutionInstant>],
) {
    for transition in transitions {
        observer
            .observe(ExecutionObservation::Transition(Box::new(
                transition.clone(),
            )))
            .await;
    }
}

fn step_execution_records(
    capture: &crate::telemetry::TestCapture,
) -> Vec<serde_json::Map<String, Value>> {
    capture
        .events()
        .into_iter()
        .filter(|event| event["event.name"] == "runner.step_execution")
        .collect()
}

// The enqueued workflow events, without the wall-clock times of their
// invocation evidence.
fn enqueued_workflow_events(outbox: &ObservationOutbox) -> Vec<Value> {
    outbox
        .pending(&BTreeSet::new(), 64)
        .into_iter()
        .map(|entry| match entry.observation {
            AssignmentObservation::Execution {
                report:
                    ExecutionReport::Transition {
                        mut workflow_event, ..
                    },
                ..
            } => {
                if let Some(evidence) = workflow_event
                    .get_mut("invocationEvidence")
                    .and_then(Value::as_object_mut)
                {
                    for key in ["startedAt", "finishedAt", "durationMilliseconds"] {
                        evidence.remove(key);
                    }
                }
                workflow_event
            }
            _ => panic!("expected a transition observation"),
        })
        .collect()
}

// A finalizer `wrap` that succeeds, then a step `implement` whose first target
// fails its command, whose recovery handler succeeds and whose recheck succeeds.
fn finalizer_and_recovered_step() -> Vec<TransitionObservation<RunnerExecutionInstant>> {
    use StepStateKind::{CapturingOutputs, Pending, Recovering, Running, Starting, Succeeded};
    let wrap = ("wrap", WorkflowNodeRole::Finalizer);
    let implement = ("implement", WorkflowNodeRole::Step);
    vec![
        step_execution_transition(
            1,
            wrap,
            (Pending, Starting),
            None,
            None,
            started_execution(1, target(1), None),
        ),
        step_execution_transition(
            2,
            wrap,
            (CapturingOutputs, Succeeded),
            None,
            settled_execution(1, target(1), ExecutionSettlement::Succeeded),
            None,
        ),
        step_execution_transition(
            3,
            implement,
            (Pending, Starting),
            None,
            None,
            started_execution(3, target(1), None),
        ),
        step_execution_transition(
            4,
            implement,
            (Running, Recovering),
            recovery_progress((4, handler(1)), (3, target(1)), None),
            settled_execution(
                3,
                target(1),
                ExecutionSettlement::Failed(StepFailureKind::Command),
            ),
            started_execution(4, handler(1), None),
        ),
        step_execution_transition(
            5,
            implement,
            (Recovering, Starting),
            recovery_progress(
                (5, target(2)),
                (4, handler(1)),
                Some(RecoveryDecisionKind::Recheck),
            ),
            settled_execution(4, handler(1), ExecutionSettlement::Succeeded),
            started_execution(5, target(2), Some(RecoveryFailureKind::CommandExit)),
        ),
        step_execution_transition(
            6,
            implement,
            (CapturingOutputs, Succeeded),
            None,
            settled_execution(5, target(2), ExecutionSettlement::Succeeded),
            None,
        ),
    ]
}

fn span_attribute_json(value: &opentelemetry::Value) -> Value {
    match value {
        opentelemetry::Value::Bool(value) => json!(value),
        opentelemetry::Value::I64(value) => json!(value),
        opentelemetry::Value::String(value) => json!(value.as_str()),
        other => panic!("unexpected span attribute {other:?}"),
    }
}

fn is_step_execution_attribute(key: &str) -> bool {
    key.starts_with("um.") || key == "error.type"
}

#[tokio::test]
async fn settled_step_executions_are_root_records_on_both_sinks() {
    let (run_event, capture) = step_execution_run_event();
    let observer = step_execution_observer(run_event, ObservationOutbox::new());
    observe_all(&observer, &finalizer_and_recovered_step()).await;
    assert_eq!(observer.fault(), None);
    assert_eq!(observer.last_sequence(), 6);

    let records = step_execution_records(&capture);
    assert_eq!(records.len(), 4);
    let expected = [
        ("wrap", "finalizer", 1, None, None, "success", None),
        (
            "implement",
            "ordinary",
            1,
            None,
            None,
            "failure",
            Some("step_command_failed"),
        ),
        (
            "implement",
            "recovery_handler",
            1,
            Some(1),
            None,
            "success",
            None,
        ),
        (
            "implement",
            "ordinary",
            2,
            None,
            Some("command_exit"),
            "success",
            None,
        ),
    ];
    for (record, (step, role, execution_number, round, failure_kind, outcome, error_type)) in
        records.iter().zip(expected)
    {
        assert_eq!(record["um.run.id"], "run_01k0z6r1w8f4jy2m7q9v3x5abc");
        assert_eq!(record["um.assignment.id"], "asn_01k0z6r1w8f4jy2m7q9v3x5abc");
        assert_eq!(record["um.attempt.id"], "atm_01k0z6r1w8f4jy2m7q9v3x5abc");
        assert_eq!(record["um.step.id"], step);
        assert_eq!(record["um.step.role"], role);
        assert_eq!(record["um.step.execution_number"], execution_number);
        assert_eq!(
            record.get("um.step.recovery_round").and_then(Value::as_i64),
            round
        );
        assert_eq!(
            record
                .get("um.step.recovery_failure_kind")
                .and_then(Value::as_str),
            failure_kind
        );
        assert_eq!(record["um.outcome"], outcome);
        assert_eq!(record.get("error.type").and_then(Value::as_str), error_type);
        assert!(record.get("parent_span_id").is_none());
        assert!(record.get("um.runner.id").is_none());
    }

    let spans = capture
        .spans()
        .into_iter()
        .filter(|span| span.name == "runner.step_execution")
        .collect::<Vec<_>>();
    assert_eq!(spans.len(), 4);
    for record in &records {
        let span = spans
            .iter()
            .find(|span| {
                span.span_context.span_id().to_string() == record["span_id"].as_str().unwrap()
            })
            .expect("each record has its span");
        assert_eq!(
            span.span_context.trace_id().to_string(),
            record["trace_id"].as_str().unwrap()
        );
        assert_eq!(span.parent_span_id, opentelemetry::trace::SpanId::INVALID);
        let span_attributes = span
            .attributes
            .iter()
            .filter(|attribute| is_step_execution_attribute(attribute.key.as_str()))
            .map(|attribute| {
                (
                    attribute.key.as_str().to_owned(),
                    span_attribute_json(&attribute.value),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let record_attributes = record
            .iter()
            .filter(|(key, _)| is_step_execution_attribute(key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(span_attributes, record_attributes);
    }

    let first_implement = records
        .iter()
        .filter(|record| {
            record["um.step.role"] == "ordinary"
                && record["um.step.id"] == "implement"
                && record["um.step.execution_number"] == 1
        })
        .collect::<Vec<_>>();
    assert_eq!(first_implement.len(), 1);
    assert_eq!(first_implement[0]["um.outcome"], "failure");
}

#[tokio::test]
async fn unexecuted_steps_and_starts_without_an_execution_write_nothing() {
    use StepStateKind::{Blocked, NotRun, Pending, Skipped, Starting};
    let (run_event, capture) = step_execution_run_event();
    let observer = step_execution_observer(run_event, ObservationOutbox::new());
    let step = WorkflowNodeRole::Step;
    let transitions = [
        step_execution_transition(
            1,
            ("blocked", step),
            (Pending, Blocked),
            Some(ObservedStepTransition::Blocked {
                detail: BlockedDetail::new([Prerequisite::control("analyze").unwrap()]).unwrap(),
            }),
            None,
            None,
        ),
        step_execution_transition(
            2,
            ("not_run", step),
            (Pending, NotRun),
            Some(ObservedStepTransition::NotRun {
                detail: serde_json::from_value(json!({"code": "failure_stop"})).unwrap(),
            }),
            None,
            None,
        ),
        step_execution_transition(
            3,
            ("skipped", step),
            (Pending, Skipped),
            Some(ObservedStepTransition::Skipped {
                detail: serde_json::from_value(json!({
                    "code": "condition_false",
                    "evaluatedPredicates": [{"path": "", "result": false}],
                }))
                .unwrap(),
            }),
            None,
            None,
        ),
        step_execution_transition(4, ("starting", step), (Pending, Starting), None, None, None),
    ];
    observe_all(&observer, &transitions).await;
    assert_eq!(observer.fault(), None);
    assert_eq!(observer.last_sequence(), 4);
    assert!(step_execution_records(&capture).is_empty());
    assert_eq!(capture.span_count("runner.step_execution"), 0);
}

#[tokio::test]
async fn step_execution_outcome_follows_the_settlement_kind() {
    let cancelled = |code| {
        Some(ObservedStepTransition::Cancelled {
            detail: serde_json::from_value(json!({"code": code})).unwrap(),
        })
    };
    for (role, (from, to), observed, settlement, outcome, error_type) in [
        (
            target(1),
            (StepStateKind::Cancelling, StepStateKind::Cancelled),
            cancelled("user_request"),
            ExecutionSettlement::Cancelled(CancellationReason::UserRequest),
            "cancelled",
            None,
        ),
        (
            handler(1),
            (StepStateKind::Running, StepStateKind::Failed),
            Some(ObservedStepTransition::Failed {
                detail: serde_json::from_value(json!({
                    "phase": "execution", "code": "command_exit", "exitCode": 1,
                }))
                .unwrap(),
                failure_class: None,
            }),
            ExecutionSettlement::Failed(StepFailureKind::RecoveryHandler),
            "failure",
            Some("step_recovery_handler_failed"),
        ),
    ] {
        let (run_event, capture) = step_execution_run_event();
        let observer = step_execution_observer(run_event, ObservationOutbox::new());
        let verify = ("verify", WorkflowNodeRole::Step);
        observe_all(
            &observer,
            &[
                step_execution_transition(
                    1,
                    verify,
                    (StepStateKind::Pending, StepStateKind::Starting),
                    None,
                    None,
                    started_execution(1, role, None),
                ),
                step_execution_transition(
                    2,
                    verify,
                    (from, to),
                    observed,
                    settled_execution(1, role, settlement),
                    None,
                ),
            ],
        )
        .await;
        assert_eq!(observer.fault(), None, "{settlement:?}");
        assert_eq!(observer.last_sequence(), 2, "{settlement:?}");
        let records = step_execution_records(&capture);
        assert_eq!(records.len(), 1, "{settlement:?}");
        assert_eq!(records[0]["um.outcome"], outcome, "{settlement:?}");
        assert_eq!(
            records[0].get("error.type").and_then(Value::as_str),
            error_type,
            "{settlement:?}"
        );
    }
}

#[tokio::test]
async fn step_executions_without_a_recorder_leave_the_transition_stream_unchanged() {
    let transitions = finalizer_and_recovered_step();
    let (run_event, _capture) = step_execution_run_event();
    let recorded_outbox = ObservationOutbox::new();
    let recorded = step_execution_observer(run_event, recorded_outbox.clone());
    observe_all(&recorded, &transitions).await;

    let outbox = ObservationOutbox::new();
    let observer = step_execution_observer(RunEvent::default(), outbox.clone());
    observe_all(&observer, &transitions).await;

    assert_eq!(observer.fault(), None);
    assert_eq!(observer.last_sequence(), 6);
    let events = enqueued_workflow_events(&outbox);
    assert_eq!(events.len(), 6);
    assert_eq!(events, enqueued_workflow_events(&recorded_outbox));
}

/// A workflow of the step `implement` and the finalizer `wrap` that
/// `finalizer_and_recovered_step` moves.
const IMPLEMENT_AND_WRAP: &str = "schemaVersion: 1\nsteps:\n  implement:\n    kind: cmd\n    command:\n      argv: [\"true\"]\nfinalizers:\n  wrap:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n";

// The attributes of the `runner.step_execution` records, which carry no time or span.
fn step_execution_attributes_written(
    capture: &crate::telemetry::TestCapture,
) -> Vec<BTreeMap<String, Value>> {
    step_execution_records(capture)
        .into_iter()
        .map(|record| {
            record
                .into_iter()
                .filter(|(key, _)| is_step_execution_attribute(key))
                .collect()
        })
        .collect()
}

// The transitions fed to the runner's observer through the pair over a run's view queue
// exactly the workflow events, and write exactly the step execution records, that they do
// fed to the runner's observer alone; and the view sees them.
#[tokio::test]
async fn a_viewed_runs_observer_queues_and_records_what_it_does_alone() {
    let transitions = finalizer_and_recovered_step();
    let (alone_event, alone_capture) = step_execution_run_event();
    let alone_outbox = ObservationOutbox::new();
    let alone = step_execution_observer(alone_event, alone_outbox.clone());
    observe_all(&alone, &transitions).await;

    let (run_event, capture) = step_execution_run_event();
    let outbox = ObservationOutbox::new();
    let observer = step_execution_observer(run_event, outbox.clone());
    let view = fixture_run_view(IMPLEMENT_AND_WRAP);
    observe_all(
        &ObserverThenView::new(observer.clone(), view.clone()),
        &transitions,
    )
    .await;

    assert_eq!(observer.fault(), None);
    assert_eq!(observer.last_sequence(), 6);
    let events = enqueued_workflow_events(&outbox);
    assert_eq!(events.len(), 6);
    assert_eq!(events, enqueued_workflow_events(&alone_outbox));
    let records = step_execution_attributes_written(&capture);
    assert_eq!(records.len(), 4);
    assert_eq!(records, step_execution_attributes_written(&alone_capture));

    let run = view.run(&useful_execution::LiveRunViewRequest {
        step: None,
        maximum_steps: 8,
        maximum_output_bytes: 0,
    });
    let states: Vec<_> = run
        .steps
        .iter()
        .map(|step| (step.id.as_str(), step.state.as_str()))
        .collect();
    assert_eq!(states, [("implement", "succeeded"), ("wrap", "succeeded")]);
}

/// A second observer that records, as it is called, the runner observer's last sequence.
#[derive(Clone)]
struct CountedSequences {
    runner: RunnerExecutionObserver,
    seen: Arc<Mutex<Vec<u64>>>,
}

impl ExecutionObserver<RunnerExecutionInstant> for CountedSequences {
    fn observe(
        &self,
        _observation: ExecutionObservation<RunnerExecutionInstant>,
    ) -> impl Future<Output = ()> + Send {
        self.seen.lock().unwrap().push(self.runner.last_sequence());
        std::future::ready(())
    }
}

// The pair calls its second observer with each transition only after the runner's
// observer has counted it.
#[tokio::test]
async fn the_pairs_second_observer_sees_a_transition_after_the_runners_counted_it() {
    let observer = step_execution_observer(RunEvent::default(), ObservationOutbox::new());
    let second = CountedSequences {
        runner: observer.clone(),
        seen: Arc::default(),
    };
    observe_all(
        &ObserverThenView::new(observer.clone(), second.clone()),
        &finalizer_and_recovered_step(),
    )
    .await;

    assert_eq!(observer.last_sequence(), 6);
    assert_eq!(*second.seen.lock().unwrap(), [1, 2, 3, 4, 5, 6]);
}

/// A start gate with a fixed reading that tells the test of each read.
struct ReportingStartGate {
    reading: StartGateReading,
    reads: tokio::sync::mpsc::UnboundedSender<()>,
}

impl StepStartGate for ReportingStartGate {
    fn read(&self) -> StartGateReading {
        let _ = self.reads.send(());
        self.reading
    }
}

/// The tree fixture's manager offered a single-workflow run of `workflow` instead: the
/// fixture repository commits it as `workflow.yaml` and the offer names that commit and
/// carries the capacity it resolves to.
fn single_workflow_fixture(workflow: &str) -> tree_fixture::Fixture {
    single_workflow_fixture_with_recorder(workflow, None)
}

fn single_workflow_fixture_with_recorder(
    workflow: &str,
    recorder: Option<Arc<crate::telemetry::Recorder>>,
) -> tree_fixture::Fixture {
    require_internal_worker_executable();
    let mut fixture = tree_fixture::fixture_sourced(
        tree_fixture::TREE_DIGEST,
        "exited",
        "null",
        &[],
        recorder,
        |dependencies| dependencies,
        fixture_source_broker,
        tree_fixture::TREE_FILES,
    );
    std::fs::write(fixture.source.join("workflow.yaml"), workflow).unwrap();
    run_fixture_git(&fixture.source, &["add", "workflow.yaml"]);
    run_fixture_git(&fixture.source, &["commit", "--quiet", "-m", "workflow"]);
    let commit = run_fixture_git(&fixture.source, &["rev-parse", "HEAD"]);
    let spec = &mut fixture.offer.execution_spec;
    spec.workflow_tree = None;
    spec.source
        .as_mut()
        .unwrap()
        .workflow_definition_source
        .workflow_path = "workflow.yaml".to_owned();
    spec.source
        .as_mut()
        .unwrap()
        .workflow_definition_source
        .commit_oid
        .clone_from(&commit);
    spec.source
        .as_mut()
        .unwrap()
        .primary_workspace_source
        .commit_oid = commit;
    let resolved = useful_execution::resolve(&fixture.source, Path::new("workflow.yaml")).unwrap();
    align_fixture_capacity(spec, &resolved);
    fixture
}

// The engine of a single-workflow assignment consults the gate its job carries; while the
// gate finds the disk low the first step stays `starting` with its command not run, and
// cancelling the assignment ends it without the step ever having started.
#[tokio::test]
async fn a_single_workflow_runs_first_step_waits_at_a_low_disk_gate_until_cancelled() {
    let mut fixture = single_workflow_fixture(
        "schemaVersion: 1\nsteps:\n  task:\n    kind: cmd\n    command:\n      argv: [touch, marker]\n",
    );
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let marker = accepted_roots(&fixture.manager).0.join("marker");
    let (reads, mut read) = tokio::sync::mpsc::unbounded_channel();
    start_offered(&mut fixture.manager, &fixture.offer)
        .with_start_gate(Arc::new(ReportingStartGate {
            reading: StartGateReading::DiskLow {
                available_bytes: 1024 * 1024 * 1024,
                minimum_free_bytes: 5 * 1024 * 1024 * 1024,
            },
            reads,
        }))
        .spawn();

    with_watchdog(read.recv())
        .await
        .expect("the gate was not read")
        .expect("the gate was dropped unread");
    assert!(!marker.exists(), "the held step's command ran");
    fixture
        .manager
        .handle_cancel(AssignmentCancel {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            assignment_id: fixture.offer.assignment_id.clone(),
            run_id: fixture.offer.run_id.clone(),
            attempt_id: fixture.offer.attempt_id.clone(),
            request_id: "cmd_01k0z6r1w8f4jy2m7q9v3x5abm".to_owned(),
            mode: useful_runner_protocol::CancellationMode::Graceful,
        })
        .unwrap();
    let run_cancelled = |reports: &[ExecutionReport]| {
        reports.iter().any(|report| {
            matches!(
                report,
                ExecutionReport::Transition { workflow_event, .. }
                    if workflow_event["eventType"] == "workflow_state_changed"
                        && workflow_event["to"]["state"] == "cancelled"
            )
        })
    };
    wait_for_reports(&mut fixture.manager, run_cancelled).await;

    let reports = queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id);
    let task: Vec<_> = reports
        .iter()
        .filter_map(|report| match report {
            ExecutionReport::Transition { workflow_event, .. }
                if workflow_event["eventType"] == "step_state_changed"
                    && workflow_event["stepId"] == "task" =>
            {
                workflow_event["to"].as_str()
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        task,
        ["starting", "cancelling", "cancelled"],
        "{reports:#?}"
    );
    assert!(!marker.exists(), "the held step's command ran");
}

async fn step_fence_fixture(
    recorder: Option<Arc<crate::telemetry::Recorder>>,
) -> (tree_fixture::Fixture, Arc<StepFence>, PathBuf) {
    let mut fixture = single_workflow_fixture_with_recorder(
        "schemaVersion: 1\nsteps:\n  task:\n    kind: cmd\n    command:\n      argv: [sh, -c, 'touch started; while [ ! -f release ]; do sleep 0.01; done']\n",
        recorder,
    );
    let fence_path = fixture._temporary.path().join("step-fence");
    std::fs::File::create(&fence_path).unwrap();
    let fence = Arc::new(StepFence::open(fence_path).unwrap());
    assert_eq!(
        prepare_offered(&mut fixture.manager, &fixture.offer).await,
        None
    );
    let workspace = accepted_roots(&fixture.manager).0;
    (fixture, fence, workspace)
}

async fn wait_for_file(path: &Path) {
    while !path.is_file() {
        TokioSleeper.sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_running_workflow_completes_offline_and_reports_success_on_reconnect() {
    let (mut fixture, _) = finish_workflow_offline(None).await;
    let held = fixture.manager.held_assignments();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].state, HeldAssignmentState::Finishing);
    fixture
        .manager
        .accept_welcome(
            &held,
            &[AssignmentAnswer {
                assignment_id: fixture.offer.assignment_id.clone(),
                answer: AssignmentAnswerAnswer::Continue,
            }],
        )
        .unwrap();
    let reports = with_watchdog(finished_reports(&mut fixture.manager))
        .await
        .expect("the runner did not report the workflow outcome on reconnect");
    assert!(reports.iter().any(|report| {
        matches!(report, ExecutionReport::Finished { outcome, .. } if outcome["outcome"] == "succeeded")
    }), "{reports:#?}");
}

#[tokio::test]
async fn a_cloud_stop_retires_the_finished_workflows_report_once() {
    let (recorder, capture) = crate::telemetry::test_recorder("rbt_fixture");
    let (mut fixture, workspace) = finish_workflow_offline(Some(recorder)).await;
    let held = fixture.manager.held_assignments();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].state, HeldAssignmentState::Finishing);
    let stop = [AssignmentAnswer {
        assignment_id: fixture.offer.assignment_id.clone(),
        answer: AssignmentAnswerAnswer::Stop,
    }];
    assert!(
        !capture
            .events()
            .iter()
            .any(|event| event["event.name"] == "runner.run")
    );
    fixture.manager.accept_welcome(&held, &stop).unwrap();
    // A replayed welcome must not close the event a second time.
    fixture.manager.accept_welcome(&held, &stop).unwrap();
    wait_for_assignment_cleanup(&mut fixture).await;
    assert!(workspace.is_dir());
    assert!(
        queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id).is_empty()
    );
    assert_eq!(
        capture
            .events()
            .iter()
            .filter(|event| event["event.name"] == "runner.run")
            .count(),
        1
    );
}

#[tokio::test]
async fn a_cloud_drop_removes_the_finished_workflows_workspace_and_report() {
    let (mut fixture, workspace) = finish_workflow_offline(None).await;
    assert!(workspace.is_dir());
    assert!(
        queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id)
            .iter()
            .any(|report| matches!(report, ExecutionReport::Finished { .. }))
    );
    let held = fixture.manager.held_assignments();
    assert_eq!(held[0].state, HeldAssignmentState::Finishing);
    drop_workflow_on_welcome(&mut fixture, &held);
    wait_for_assignment_cleanup(&mut fixture).await;
    assert!(!workspace.exists());
    assert!(
        queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id).is_empty()
    );
}

#[tokio::test]
async fn a_cloud_drop_removes_the_running_workflows_workspace_after_its_job_ends() {
    let (mut fixture, fence, workspace) = step_fence_fixture(None).await;
    start_offered(&mut fixture.manager, &fixture.offer)
        .with_step_fence(Some(fence))
        .spawn();
    with_watchdog(wait_for_file(&workspace.join("started")))
        .await
        .expect("the command did not start");
    fixture.manager.finish_transport();

    let held = fixture.manager.held_assignments();
    assert_eq!(held[0].state, HeldAssignmentState::Running);
    drop_workflow_on_welcome(&mut fixture, &held);
    wait_for_assignment_cleanup(&mut fixture).await;
    assert!(!workspace.exists());
    assert!(
        queued_assignment_reports(&mut fixture.manager, &fixture.offer.assignment_id).is_empty()
    );
}

fn drop_workflow_on_welcome(
    fixture: &mut tree_fixture::Fixture,
    held: &[useful_runner_protocol::HeldAssignmentEntry],
) {
    fixture
        .manager
        .accept_welcome(
            held,
            &[AssignmentAnswer {
                assignment_id: fixture.offer.assignment_id.clone(),
                answer: AssignmentAnswerAnswer::Drop,
            }],
        )
        .unwrap();
}

async fn wait_for_assignment_cleanup(fixture: &mut tree_fixture::Fixture) {
    with_watchdog(async {
        while !fixture.manager.held_assignments().is_empty() {
            TokioSleeper.sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the assignment did not release its slot");
}

async fn finish_workflow_offline(
    recorder: Option<Arc<crate::telemetry::Recorder>>,
) -> (tree_fixture::Fixture, PathBuf) {
    let (mut fixture, fence, workspace) = step_fence_fixture(recorder).await;
    start_offered(&mut fixture.manager, &fixture.offer)
        .with_step_fence(Some(fence))
        .spawn();

    with_watchdog(wait_for_file(&workspace.join("started")))
        .await
        .expect("the command did not start");
    fixture.manager.finish_transport();
    assert_eq!(fixture.manager.held_assignments().len(), 1);
    release_fenced_command(&mut fixture, &workspace).await;
    // Close the fixture's separate artifact registration without consuming its final report.
    with_watchdog(wait_for_terminal(&mut fixture.manager))
        .await
        .expect("the terminal report was not queued");
    with_watchdog(async {
        while fixture
            .manager
            .held_assignments()
            .first()
            .map(|held| held.state)
            != Some(HeldAssignmentState::Finishing)
        {
            TokioSleeper.sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the workflow did not finish while offline");
    // The old grace abandoned the report after five seconds.
    TokioSleeper.sleep(Duration::from_millis(5250)).await;
    (fixture, workspace)
}

async fn release_fenced_command(fixture: &mut tree_fixture::Fixture, workspace: &Path) {
    std::fs::write(workspace.join("release"), b"").unwrap();
    wait_for_reports(&mut fixture.manager, |reports| {
        reports.iter().any(|report| {
            matches!(
                report,
                ExecutionReport::Transition { workflow_event, .. }
                    if workflow_event["eventType"] == "step_state_changed"
                        && workflow_event["stepId"] == "task"
                        && workflow_event["to"] == "succeeded"
            )
        })
    })
    .await;
}

#[tokio::test]
async fn a_single_workflow_holds_the_step_fence_while_its_command_runs() {
    let (mut fixture, fence, workspace) = step_fence_fixture(None).await;
    start_offered(&mut fixture.manager, &fixture.offer)
        .with_step_fence(Some(Arc::clone(&fence)))
        .spawn();

    with_watchdog(wait_for_file(&workspace.join("started")))
        .await
        .expect("the command did not start");
    let excluded = fence.try_exclude().unwrap().is_some();
    release_fenced_command(&mut fixture, &workspace).await;
    assert!(
        !excluded,
        "the step fence was available while the command ran"
    );
}

#[tokio::test]
async fn a_single_workflow_waits_for_the_step_fence_before_starting_its_command() {
    let (mut fixture, fence, workspace) = step_fence_fixture(None).await;
    let exclusion = fence.try_exclude().unwrap().unwrap();
    let started = workspace.join("started");
    let (reads, mut read) = tokio::sync::mpsc::unbounded_channel();
    start_offered(&mut fixture.manager, &fixture.offer)
        .with_step_fence(Some(fence))
        .with_start_gate(Arc::new(ReportingStartGate {
            reading: StartGateReading::Open,
            reads,
        }))
        .spawn();

    let retried = with_watchdog(async {
        tokio::select! {
            _ = wait_for_file(&started) => false,
            () = async {
                read.recv().await.expect("the start gate was dropped unread");
                read.recv().await.expect("the start gate was not read again");
            } => !started.exists(),
        }
    })
    .await
    .expect("the step did not attempt to start");
    drop(exclusion);
    with_watchdog(wait_for_file(&started))
        .await
        .expect("the command did not start after the exclusion ended");
    release_fenced_command(&mut fixture, &workspace).await;
    assert!(retried, "the command started before the exclusion ended");
}
