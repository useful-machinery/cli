use crate::runner_http::ServingTarget;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use opentelemetry::KeyValue;
use serde_json::Value;
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant as TokioInstant;

use super::Sleeper;
use super::artifact_delivery::{
    ArtifactCloudResponse, ArtifactDeliveryBroker, ArtifactDeliveryProtocolFailure,
};
use super::command_fence::CommandFence;
use super::config::Config;
use super::disk::DiskReadingHandle;
use super::execution::{
    AssignmentProcessGuards, AssignmentRunView, ExecutionAuthority, ExecutionJob,
    InfrastructureInterruption,
};
use super::history::{EventLog, LoggedEvent, RECENT_ASSIGNMENTS, Ring};
use super::run_inputs::{HttpRunInputBroker, PreparationDeadline, RunInputBroker, RunInputFailure};
use super::source::{HttpSourceCredentialBroker, MaterializationFailure, SourceCredentialBroker};
use super::tree_run::{
    HeldRuns, HttpRecordBroker, HttpTreeBroker, RunActivity, TreeRunDependencies,
};
use super::workflow_git::{WorkflowGitAuthority, WorkflowGitInstall};
use super::workspace::{
    AssignmentRoot, AssignmentRootCreationError, CleanupResult, ProcessQuiescence, RetentionReason,
    WorkRootLease, WorkspaceDisposition,
};
use crate::agent_login::grant_token::{AssignmentGrantTokens, CloudWaits};
use crate::control_protocol::{AssignmentCounts, CredentialMode, OverviewRecentAssignment};
use crate::telemetry::{Event as TelemetryEvent, Outcome as TelemetryOutcome};
#[cfg(test)]
use useful_execution::RUNNER_TERMINAL_FRAME_BYTES;
use useful_execution::{
    AdmissionFailure, AdmissionFailureKind, AdmittedWorkflow, CancellationPolicy,
    CancellationReason, CancellationSource, CaptureCancellation, CloudGitCaptureProjection,
    ConditionCapacityBounds, EnvironmentSnapshot, ExecutionContext, MAXIMUM_CANCELLATION_GRACE,
    MAXIMUM_PARALLEL_STEPS, MINIMUM_CANCELLATION_GRACE, OrdinaryCancellationRequestResult,
    ResolvedInputs, ResolvedWorkflow, RunnerDiskGate, SourceRevisionProvenance, StepViewRoot,
    ValidatedClaudeCodeInstallation, ValidatedCodexInstallation, ValidatedPiInstallation,
    WorkflowCapacityBudget, admit_runner_workflow, default_execution_policy_limits,
    valid_condition_capacity,
};
use useful_runner_protocol::{
    AssignmentDecline, CancellationApplicationDisposition, CancellationMode, ContinuationOffer,
    ExecutionSpecInvalidReason, ExecutionSpecV1RunnerProjection,
    MAXIMUM_CONDITION_TRANSITION_FRAME_BYTES, MAXIMUM_ORDINARY_FRAME_BYTES,
    MAXIMUM_TERMINAL_FRAME_BYTES, PrimaryWorkspaceSourceV1RunnerProjection, RunnerEnvelope,
    RunnerFrame, RunnerUnableReason, SourceDisplaySnapshotV1RunnerProjection,
    WorkflowDefinitionSourceV1RunnerProjection, encode_runner_frame,
    is_condition_evidence_workflow_event,
};

mod admission;
mod commands;
mod events;
mod finalization;
mod observation;
mod outbox;
mod overview;
mod root_preparation;
mod spec_validation;

pub(super) use commands::*;
pub(super) use observation::*;
pub(super) use outbox::*;
use overview::OfferFacts;
pub(super) use overview::{AssignmentOverview, AssignmentRead};
use root_preparation::*;
use spec_validation::*;
const MAXIMUM_RETAINED_DECISIONS: usize = 256;
/// The most assignments the runner holds at once; an offer past it is declined
/// `capacity_unavailable`. Half the retained decisions, so each held assignment's decision
/// is kept with room for as many settled ones.
pub(super) const MAXIMUM_HELD_ASSIGNMENTS: usize = MAXIMUM_RETAINED_DECISIONS / 2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AssignmentOffer {
    pub(super) effect_id: String,
    pub(super) assignment_id: String,
    pub(super) run_id: String,
    pub(super) project_id: String,
    pub(super) attempt_id: String,
    pub(super) attempt_number: u64,
    /// The run's actor as each delivery names it. Not compared by
    /// `same_assignment`: a member's display name may change between deliveries.
    pub(super) actor: useful_execution::RunActor,
    pub(super) execution_spec: ExecutionSpecV1RunnerProjection,
    pub(super) continuation: Option<Box<ContinuationOffer>>,
    pub(super) handover: Option<Box<useful_runner_protocol::HandoverOffer>>,
    /// The credential mode the offer names. Not compared by
    /// `same_assignment`: Cloud names the mode as it stands at each delivery, so a
    /// redelivery that names another is still the same assignment.
    pub(super) credential_mode: Option<CredentialMode>,
}

impl AssignmentOffer {
    pub(super) fn decode_actor(
        actor: useful_runner_protocol::RunActor,
    ) -> Result<useful_execution::RunActor, useful_execution::RunActorError> {
        match actor {
            useful_runner_protocol::RunActor::App => Ok(useful_execution::RunActor::App),
            useful_runner_protocol::RunActor::Member {
                principal_id,
                display_name,
            } => useful_execution::RunActor::member(&principal_id, display_name.as_deref()),
        }
    }
}

pub(super) trait AssignmentRootPreparer: Send + Sync {
    fn prepare(
        &self,
        offer: &AssignmentOffer,
        recorder: Option<Arc<crate::telemetry::Recorder>>,
    ) -> Result<AssignmentRoot, AssignmentRootCreationError>;
}

impl AssignmentRootPreparer for WorkRootLease {
    fn prepare(
        &self,
        offer: &AssignmentOffer,
        recorder: Option<Arc<crate::telemetry::Recorder>>,
    ) -> Result<AssignmentRoot, AssignmentRootCreationError> {
        // An offer only allocates the new assignment's private directory.
        // A retained root may be inspected and claimed only after the bounded
        // assignment-prepare command, never merely upon receiving an offer.
        self.create_assignment_for_attempt(
            &offer.assignment_id,
            &offer.run_id,
            &offer.attempt_id,
            recorder,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WelcomePolicyFailure {
    InvalidAssignmentAnswers,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AssignmentManagerFailure {
    ConflictingOffer,
    DecisionCapacity,
}

struct RetainedDecision {
    offer: AssignmentOffer,
    response: AssignmentDecision,
    response_observation_id: Option<u64>,
    start: Option<AssignmentStart>,
    start_authorization: Option<AssignmentStartAuthorization>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AssignmentIdentity {
    assignment_id: String,
    run_id: String,
    project_id: String,
    attempt_id: String,
    execution_spec_id: String,
    source_display_snapshot: Option<SourceDisplaySnapshotV1RunnerProjection>,
    primary_source: Option<useful_runner_protocol::PrimaryWorkspaceSourceV1RunnerProjection>,
}

impl AssignmentIdentity {
    fn from_offer(offer: &AssignmentOffer) -> Self {
        Self {
            assignment_id: offer.assignment_id.clone(),
            run_id: offer.run_id.clone(),
            project_id: offer.project_id.clone(),
            attempt_id: offer.attempt_id.clone(),
            execution_spec_id: offer.execution_spec.execution_spec_id.clone(),
            source_display_snapshot: offer.execution_spec.source_display_snapshot.clone(),
            primary_source: offer
                .execution_spec
                .source
                .as_ref()
                .map(|source| source.primary_workspace_source.clone()),
        }
    }
}

pub(super) struct AcceptedAssignment {
    identity: AssignmentIdentity,
    pub(super) attempt_number: u64,
    pub(super) continuation: Option<Box<ContinuationOffer>>,
    pub(super) root: AssignmentRoot,
    pub(super) execution: AcceptedExecution,
    pub(super) transition_budget: usize,
    pub(super) execution_version: Arc<str>,
    pub(super) process_guards: AssignmentProcessGuards,
    pub(super) guard_processes: bool,
    /// The runner's Git relay for the workspace; a tree run on a GitLab project uses the
    /// host's own Git access and has none.
    pub(super) workflow_git: Option<WorkflowGitAuthority>,
    /// The assignment's grant token files, which the manager holds with the
    /// assignment until it ends, their only holder once the admission's worker
    /// handed them over.
    pub(super) grant_tokens: Option<AssignmentGrantTokens>,
}

/// What an accepted assignment executes: an admitted workflow on the embedded engine,
/// or a published tree through the `useful` commands.
#[derive(Clone)]
pub(super) enum AcceptedExecution {
    Engine(Box<AdmittedWorkflow>),
    Tree(Arc<super::tree_run::TreeRun>),
}

impl AcceptedExecution {
    pub(super) fn cancellation(&self) -> &CancellationPolicy {
        match self {
            Self::Engine(admitted) => admitted.execution().cancellation(),
            Self::Tree(tree) => tree.cancellation(),
        }
    }
}

impl AcceptedAssignment {
    pub(super) fn assignment_id(&self) -> &str {
        &self.identity.assignment_id
    }

    pub(super) fn attempt_id(&self) -> &str {
        &self.identity.attempt_id
    }

    pub(super) fn run_id(&self) -> &str {
        &self.identity.run_id
    }

    pub(super) fn project_id(&self) -> &str {
        &self.identity.project_id
    }

    pub(super) fn primary_source(
        &self,
    ) -> Option<&useful_runner_protocol::PrimaryWorkspaceSourceV1RunnerProjection> {
        self.identity.primary_source.as_ref()
    }

    pub(super) fn source_display_snapshot(
        &self,
    ) -> Option<&SourceDisplaySnapshotV1RunnerProjection> {
        self.identity.source_display_snapshot.as_ref()
    }
}

// Shared with the execution job: the manager owns completion at the durable
// acknowledgement/fence boundary, not at the end of the engine future.
#[derive(Clone, Default)]
pub(super) struct RunEvent(Arc<Mutex<RunEventState>>);

#[derive(Default)]
struct RunEventState {
    event: Option<TelemetryEvent>,
    offer: Option<RunOfferTelemetry>,
    result: Option<&'static str>,
    // What the run's end gives beside its result, kept where each is set on `event`, and
    // whether or not `event` was started.
    failure_code: Option<String>,
    interruption_cause: Option<String>,
    chosen_outcome: Option<String>,
    // Attributes shared by the run and its phase and step records.
    ids: Vec<KeyValue>,
    // The open phase child of `event`; at most one at a time.
    phase: Option<TelemetryEvent>,
    // The recorder `event` was started with, which starts the run's
    // `runner.step_execution` records.
    recorder: Option<Arc<crate::telemetry::Recorder>>,
}

#[derive(Clone, Copy)]
struct RunOfferTelemetry {
    ordinal: u64,
    uptime_ms: Option<i64>,
}

// The phases of a run, each recorded as a child of
// `runner.run`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RunPhase {
    Checkout,
    Preparation,
    Execution,
    Upload,
    Teardown,
}

impl RunPhase {
    const fn event_name(self) -> &'static str {
        match self {
            Self::Checkout => "runner.run.checkout",
            Self::Preparation => "runner.run.preparation",
            Self::Execution => "runner.run.execution",
            Self::Upload => "runner.run.upload",
            Self::Teardown => "runner.run.teardown",
        }
    }
}

// How a run phase ended, as its record states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PhaseEnd {
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
}

impl PhaseEnd {
    fn outcome(self) -> TelemetryOutcome {
        match self {
            Self::Succeeded => TelemetryOutcome::Success,
            Self::Failed => TelemetryOutcome::Failure,
            Self::Cancelled => TelemetryOutcome::Cancelled,
            Self::TimedOut => TelemetryOutcome::Timeout,
        }
    }

    fn error_type(self) -> Option<&'static str> {
        match self {
            Self::Succeeded | Self::Cancelled => None,
            Self::Failed => Some("runner_phase_failed"),
            Self::TimedOut => Some("runner_phase_timeout"),
        }
    }
}

impl RunEvent {
    fn for_offer(ordinal: u64, uptime_ms: Option<i64>) -> Self {
        Self(Arc::new(Mutex::new(RunEventState {
            offer: Some(RunOfferTelemetry { ordinal, uptime_ms }),
            ..RunEventState::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, RunEventState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // Whether `other` is this same handle rather than another run's.
    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn start(
        &self,
        recorder: &Arc<crate::telemetry::Recorder>,
        identity: &AssignmentIdentity,
        runner_id: &str,
    ) {
        let mut state = self.state();
        if state.event.is_none() {
            state.ids = vec![
                KeyValue::new(crate::telemetry::attribute::RUN_ID, identity.run_id.clone()),
                KeyValue::new(
                    crate::telemetry::attribute::ASSIGNMENT_ID,
                    identity.assignment_id.clone(),
                ),
                KeyValue::new(
                    crate::telemetry::attribute::ATTEMPT_ID,
                    identity.attempt_id.clone(),
                ),
            ];
            if let Some(offer) = state.offer {
                state.ids.push(KeyValue::new(
                    crate::telemetry::attribute::RUNNER_ASSIGNMENT_ORDINAL,
                    crate::telemetry::integer(offer.ordinal),
                ));
                if let Some(uptime_ms) = offer.uptime_ms {
                    state.ids.push(KeyValue::new(
                        crate::telemetry::attribute::HOST_UPTIME_MS,
                        uptime_ms,
                    ));
                }
            }
            let attributes = state.ids.iter().cloned().chain([
                KeyValue::new(crate::telemetry::attribute::RUNNER_ID, runner_id.to_owned()),
                KeyValue::new(
                    crate::telemetry::attribute::RUNNER_BOOT_ID,
                    recorder.boot_id().to_owned(),
                ),
            ]);
            state.event = Some(recorder.start("runner.run", attributes));
            state.recorder = Some(Arc::clone(recorder));
        }
    }

    // A run event started for the given IDs, for tests outside this module.
    #[cfg(test)]
    pub(super) fn started_fixture(
        recorder: &Arc<crate::telemetry::Recorder>,
        run_id: &str,
        assignment_id: &str,
        attempt_id: &str,
    ) -> Self {
        let event = Self::default();
        let identity = AssignmentIdentity {
            assignment_id: assignment_id.to_owned(),
            run_id: run_id.to_owned(),
            project_id: String::new(),
            attempt_id: attempt_id.to_owned(),
            execution_spec_id: String::new(),
            source_display_snapshot: None,
            primary_source: None,
        };
        event.start(recorder, &identity, "rnr_fixture");
        event
    }

    // Starts one root `runner.step_execution` record carrying the run's IDs
    // and `attributes`; `None` when the run never began or has ended.
    pub(super) fn step_execution(
        &self,
        attributes: impl IntoIterator<Item = KeyValue>,
    ) -> Option<TelemetryEvent> {
        let state = self.state();
        state.event.as_ref()?;
        let recorder = state.recorder.as_ref()?;
        Some(recorder.start(
            "runner.step_execution",
            state.ids.iter().cloned().chain(attributes),
        ))
    }

    pub(super) fn tree_step(
        &self,
        started: SystemTime,
        settled: SystemTime,
        attributes: impl IntoIterator<Item = KeyValue>,
        outcome: TelemetryOutcome,
    ) {
        let state = self.state();
        if let Some(event) = &state.event {
            event.child_interval(
                "runner.tree_step",
                started,
                settled,
                state.ids.iter().cloned().chain(attributes),
                outcome,
            );
        }
    }

    pub(super) fn set(&self, attribute: KeyValue) {
        if let Some(event) = &self.state().event {
            event.set(attribute);
        }
    }

    pub(super) fn set_shared(&self, attribute: KeyValue) {
        let mut state = self.state();
        let Some(event) = &state.event else {
            return;
        };
        event.set(attribute.clone());
        if let Some(phase) = &state.phase {
            phase.set(attribute.clone());
        }
        state.ids.push(attribute);
    }

    pub(super) fn set_phase(&self, attribute: KeyValue) {
        if let Some(phase) = &self.state().phase {
            phase.set(attribute);
        }
    }

    // Opens `phase` as a child of the run, closing an open phase as
    // `success`. Does nothing once the run has ended or when it never began.
    pub(super) fn enter(&self, phase: RunPhase) {
        let mut state = self.state();
        let Some(run) = state.event.clone() else {
            return;
        };
        if let Some(open) = state.phase.take() {
            open.finish(TelemetryOutcome::Success);
        }
        state.phase = Some(run.child(phase.event_name(), state.ids.clone()));
    }

    // Closes the open phase; does nothing when none is open.
    pub(super) fn leave(&self, end: PhaseEnd) {
        let open = self.state().phase.take();
        if let Some(event) = open {
            if let Some(error_type) = end.error_type() {
                event.set(KeyValue::new(
                    crate::telemetry::attribute::ERROR_TYPE,
                    error_type,
                ));
            }
            event.finish(end.outcome());
        }
    }

    fn decline(&self, decline: &AssignmentDecline) {
        use crate::telemetry::attribute;
        let (decline_type, reason) = decline.protocol_type_and_reason();
        self.set(KeyValue::new(
            attribute::PROTOCOL_DECLINE_TYPE,
            decline_type,
        ));
        if let Some(reason) = reason {
            self.set(KeyValue::new(attribute::PROTOCOL_DECLINE_REASON, reason));
        }
        if let Some((stage, cause)) = decline.diagnostic_stage_and_cause() {
            self.set(KeyValue::new(attribute::DIAGNOSTIC_STAGE, stage.to_owned()));
            self.set(KeyValue::new(
                attribute::PROTOCOL_DECLINE_CAUSE,
                cause.to_owned(),
            ));
        }
        if let Some(facts) = decline.validation_facts() {
            self.set(KeyValue::new(
                attribute::WORKFLOW_VALIDATION_CODE,
                facts.code().to_owned(),
            ));
            if let Some(location) = facts.location() {
                self.set(KeyValue::new(
                    attribute::WORKFLOW_VALIDATION_LOCATION,
                    location.to_owned(),
                ));
            }
        }
    }

    /// Sets the run's failure code on its record and keeps it for its end.
    pub(super) fn failure_code(&self, code: &str) {
        self.set(KeyValue::new(
            crate::telemetry::attribute::FAILURE_CODE,
            code.to_owned(),
        ));
        self.state().failure_code = Some(code.to_owned());
    }

    /// Sets the cause of the run's interruption on its record and keeps it for its end.
    pub(super) fn interruption_cause(&self, cause: &str) {
        self.set(KeyValue::new(
            crate::telemetry::attribute::INTERRUPTION_CAUSE,
            cause.to_owned(),
        ));
        self.state().interruption_cause = Some(cause.to_owned());
    }

    /// Sets the outcome the run's tree chose on its record and on its open phase, and keeps
    /// it for its end. The phase open at a tree's finish is its teardown, whose record starts
    /// when the run's work ends; the run's own record starts when the run does.
    pub(super) fn chosen_outcome(&self, outcome: Option<String>) {
        let mut state = self.state();
        if let Some(outcome) = &outcome {
            let attribute = KeyValue::new(
                crate::telemetry::attribute::RUN_CHOSEN_OUTCOME,
                outcome.clone(),
            );
            if let Some(phase) = &state.phase {
                phase.set(attribute.clone());
            }
            if let Some(event) = &state.event {
                event.set(attribute);
            }
        }
        state.chosen_outcome = outcome;
    }

    pub(super) fn result(&self, result: &'static str) {
        let mut state = self.state();
        state.result = Some(result);
        if let Some(event) = &state.event {
            event.set(KeyValue::new(
                crate::telemetry::attribute::RUN_RESULT,
                result,
            ));
        }
    }

    /// Ends the record with `override_result`, else the result set, else `aborted`, and
    /// answers that end; a later call ends nothing and answers the same.
    fn finish(&self, override_result: Option<&'static str>) -> RunEnd {
        let mut state = self.state();
        let result = override_result.or(state.result).unwrap_or("aborted");
        let outcome = match result {
            "succeeded" => TelemetryOutcome::Success,
            "cancelled" | "interrupted" => TelemetryOutcome::Cancelled,
            "rejected" => TelemetryOutcome::Rejected,
            _ => TelemetryOutcome::Failure,
        };
        // A phase still open when the run ends closes with the run's outcome.
        if let Some(phase) = state.phase.take() {
            phase.finish(outcome);
        }
        if let Some(event) = state.event.take() {
            event.set(KeyValue::new(
                crate::telemetry::attribute::RUN_RESULT,
                result,
            ));
            event.finish(outcome);
        }
        RunEnd {
            result,
            failure_code: state.failure_code.clone(),
            interruption_cause: state.interruption_cause.clone(),
            chosen_outcome: state.chosen_outcome.clone(),
        }
    }
}

/// How a `runner.run` record ended: its result and the texts kept beside it.
pub(super) struct RunEnd {
    pub(super) result: &'static str,
    pub(super) failure_code: Option<String>,
    pub(super) interruption_cause: Option<String>,
    pub(super) chosen_outcome: Option<String>,
}

struct RunningAssignment {
    identity: AssignmentIdentity,
    cancellation: CancellationSource,
    assignment_stop: CaptureCancellation,
    /// Stops the tree subprocess independently of its cancellation phase.
    tree_shutdown: Option<CaptureCancellation>,
    start_authority: tokio::sync::watch::Sender<bool>,
    infrastructure_interruption: tokio::sync::watch::Sender<Option<InfrastructureInterruption>>,
    record_shutdown_deadline: Option<tokio::sync::watch::Sender<Option<TokioInstant>>>,
    workflow_git: Option<WorkflowGitAuthority>,
    engine_terminal: Arc<AtomicBool>,
    workspace_release: Option<CleanupResult>,
    run_event: RunEvent,
    /// The assignment's grant token files, removed when the manager lets go
    /// of the running assignment, whatever ends it.
    grant_tokens: Option<AssignmentGrantTokens>,
    cloud_waits: CloudWaits,
    /// Whether a tree run is working, as its loop tracks reports and continuations. Agent-login
    /// setup and the offer rule read it. A run on the embedded engine always works.
    activity: Option<Arc<RunActivity>>,
    /// The view of a run on the embedded engine, which the manager's reads take its steps
    /// in flight from and hand to the control socket; none for a tree run.
    view: Option<AssignmentRunView>,
}

impl RunningAssignment {
    fn interrupt_for_shutdown(&self, interruption: InfrastructureInterruption) {
        self.infrastructure_interruption.send_modify(|current| {
            if *current != Some(InfrastructureInterruption::AuthorityWithdrawn) {
                *current = Some(interruption);
            }
        });
        if let Some(shutdown) = &self.tree_shutdown {
            shutdown.cancel();
        }
        if let Some(tokens) = &self.grant_tokens {
            tokens.stop_waiting();
        }
    }

    /// Whether the run reported a wait, which its end carries on; never for a run on the
    /// embedded engine.
    fn reported_wait(&self) -> bool {
        self.activity
            .as_ref()
            .is_some_and(|activity| activity.has_reported_wait())
    }
}

struct PreparingAssignment {
    offer: AssignmentOffer,
    cancellation: CaptureCancellation,
    root_preparation: Option<Arc<AssignmentRootPreparationHandoff>>,
    root: Option<AssignmentRoot>,
    prepare_effect_id: Option<String>,
    preparation_event: Option<TelemetryEvent>,
    run_event: RunEvent,
}

struct PreparationFence {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl PreparationFence {
    fn arm(
        deadline: PreparationDeadline,
        cancellation: CaptureCancellation,
        sleeper: Arc<dyn Sleeper>,
    ) -> Result<Self, ()> {
        let remaining = deadline.remaining_at(sleeper.now()).ok_or(())?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|_| ())?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (ready, readiness) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("runner-preparation-deadline".to_owned())
            .spawn(move || {
                runtime.block_on(async move {
                    let sleep = sleeper.sleep(remaining);
                    tokio::pin!(sleep);
                    let pending = std::future::poll_fn(|context| {
                        std::task::Poll::Ready(
                            std::future::Future::poll(sleep.as_mut(), context)
                                == std::task::Poll::Pending,
                        )
                    })
                    .await;
                    let _ = ready.send(());
                    if pending {
                        tokio::select! {
                            () = &mut sleep => cancellation.cancel(),
                            _ = stopped => {}
                        }
                    } else {
                        cancellation.cancel();
                    }
                });
            })
            .map_err(|_| ())?;
        readiness.recv().map_err(|_| ())?;
        Ok(Self {
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}

impl Drop for PreparationFence {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct FinishingAssignment {
    identity: AssignmentIdentity,
    final_observation_id: u64,
    root: Option<AssignmentRoot>,
    workspace_disposition: WorkspaceDisposition,
    /// Whether the assignment's run reported a wait before it ended.
    reported_wait: bool,
}

/// An ended assignment that reports until Cloud acknowledges its last report.
struct ReportingAssignment {
    identity: AssignmentIdentity,
    /// Whether the assignment's run reported a wait before it ended, so that a successor's
    /// offer does not prove Cloud has settled it.
    reported_wait: bool,
}

// A successor has fenced the predecessor's terminal report, but its grace timer
// may still deliver an event. Keep these obligations separate from the held assignments.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct FencedFinalGrace {
    assignment_id: String,
    final_observation_id: u64,
}

enum ReleaseAfter {
    Idle,
    Reporting(Box<ReportingAssignment>),
    PreExecutionCancellation(Box<AssignmentIdentity>),
}

struct ReleasingAssignment {
    assignment_id: String,
    after: ReleaseAfter,
    retention_report: Option<(String, String, String, String, Option<serde_json::Value>)>,
}

/// An assignment the runner holds, in the state it has reached; the manager keys each by
/// its assignment ID.
enum HeldAssignment {
    Preparing(Box<PreparingAssignment>),
    Accepted(Box<AcceptedAssignment>),
    Running(Box<RunningAssignment>),
    Finishing(Box<FinishingAssignment>),
    Releasing(Box<ReleasingAssignment>),
}

impl HeldAssignment {
    fn assignment_id(&self) -> &str {
        match self {
            Self::Preparing(preparing) => &preparing.offer.assignment_id,
            Self::Accepted(accepted) => &accepted.identity.assignment_id,
            Self::Running(running) => &running.identity.assignment_id,
            Self::Finishing(finishing) => &finishing.identity.assignment_id,
            Self::Releasing(releasing) => &releasing.assignment_id,
        }
    }

    fn preparing(self) -> Result<Box<PreparingAssignment>, Self> {
        match self {
            Self::Preparing(preparing) => Ok(preparing),
            held => Err(held),
        }
    }

    fn accepted(self) -> Result<Box<AcceptedAssignment>, Self> {
        match self {
            Self::Accepted(accepted) => Ok(accepted),
            held => Err(held),
        }
    }

    fn running(self) -> Result<Box<RunningAssignment>, Self> {
        match self {
            Self::Running(running) => Ok(running),
            held => Err(held),
        }
    }

    fn finishing(self) -> Result<Box<FinishingAssignment>, Self> {
        match self {
            Self::Finishing(finishing) => Ok(finishing),
            held => Err(held),
        }
    }

    fn releasing(self) -> Result<Box<ReleasingAssignment>, Self> {
        match self {
            Self::Releasing(releasing) => Ok(releasing),
            held => Err(held),
        }
    }

    /// Whether the assignment is working, which keeps the runner from taking another offer:
    /// it is being prepared or is accepted, or it runs on the embedded engine or as a tree
    /// run whose activity reads working. One that is finishing or releasing has ended.
    fn is_working(&self) -> bool {
        match self {
            Self::Preparing(_) | Self::Accepted(_) => true,
            Self::Running(running) => running
                .activity
                .as_ref()
                .is_none_or(|activity| !activity.is_waiting()),
            Self::Finishing(_) | Self::Releasing(_) => false,
        }
    }
}

pub(super) enum ManagerEvent {
    WorkspacePrepared {
        assignment_id: String,
        root: Result<Box<AssignmentRoot>, AssignmentRootCreationError>,
    },
    Prepared {
        offer: Box<AssignmentOffer>,
        prepare_effect_id: String,
        deadline: PreparationDeadline,
        admission: Box<Result<AcceptedAssignment, Box<(AssignmentRoot, AssignmentDecline)>>>,
    },
    WorkspaceReleased {
        assignment_id: String,
        result: CleanupResult,
    },
    Finished {
        assignment_id: String,
        final_observation_id: Option<u64>,
        fenced: bool,
        retained_root: Option<Box<AssignmentRoot>>,
        quiescence: ProcessQuiescence,
        quiescence_failure: Option<Vec<String>>,
        workspace_disposition: WorkspaceDisposition,
    },
    FinalGraceElapsed {
        assignment_id: String,
        final_observation_id: u64,
        continue_reporting: bool,
    },
    CleanupFinished {
        assignment_id: String,
        result: CleanupResult,
    },
}

#[derive(Clone, Copy)]
struct PreparationAuthority<'a> {
    deadline: PreparationDeadline,
    cancellation: &'a CaptureCancellation,
    monotonic_now: Instant,
}

impl PreparationAuthority<'_> {
    fn ensure_current(self) -> Result<(), AssignmentDecline> {
        if self.cancellation.is_cancelled()
            || self.deadline.remaining_at(self.monotonic_now).is_none()
        {
            Err(AssignmentDecline::RunnerUnable(
                RunnerUnableReason::InputServiceUnavailable,
            ))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone)]
struct AdmissionRuntime {
    pi_installation: Option<ValidatedPiInstallation>,
    claude_code_installation: Option<ValidatedClaudeCodeInstallation>,
    codex_installation: Option<ValidatedCodexInstallation>,
    environment: EnvironmentSnapshot,
    /// What each `useful` command of the admission's tree run builds its environment from
    /// when it starts: the process environment until the admission's offer replaces it.
    command_environment: crate::agent_login::CommandEnvironment,
    step_view_roots: Vec<StepViewRoot>,
    execution_version: Arc<str>,
    outbox: ObservationOutbox,
    guard_processes: bool,
    recorder: Option<Arc<crate::telemetry::Recorder>>,
    preparation_event: Option<TelemetryEvent>,
    run_event: RunEvent,
    work_root: Arc<WorkRootLease>,
}

impl AdmissionRuntime {
    // preparation_failure records which reviewed preparation operation failed
    // before a generic decline. Operation and failure are closed vocabularies;
    // never pass paths, peer text, or credentials.
    fn preparation_failure(
        &self,
        offer: &AssignmentOffer,
        operation: &'static str,
        failure: &'static str,
    ) {
        if let Some(recorder) = &self.recorder {
            recorder.record(
                "runner.assignment_preparation_failure",
                [
                    opentelemetry::KeyValue::new(
                        crate::telemetry::attribute::ASSIGNMENT_ID,
                        offer.assignment_id.clone(),
                    ),
                    opentelemetry::KeyValue::new(
                        crate::telemetry::attribute::RUN_ID,
                        offer.run_id.clone(),
                    ),
                    opentelemetry::KeyValue::new("um.preparation.operation", operation),
                    opentelemetry::KeyValue::new("um.preparation.failure", failure),
                ],
            );
        }
    }

    fn progress(
        &self,
        offer: &AssignmentOffer,
        preparation_sequence: u64,
        phase: &str,
    ) -> Result<(), AssignmentDecline> {
        if let Some(event) = &self.preparation_event {
            event.set(opentelemetry::KeyValue::new(
                crate::telemetry::attribute::ASSIGNMENT_PREPARATION_PHASE,
                phase.to_owned(),
            ));
        }
        self.outbox
            .enqueue(AssignmentObservation::PreparationProgress {
                assignment_id: offer.assignment_id.clone(),
                attempt_id: offer.attempt_id.clone(),
                preparation_sequence,
                phase: phase.to_owned(),
            })
            .map(|_| ())
            .map_err(|_| environment_unavailable())
    }

    fn finish(
        &self,
        offer: &AssignmentOffer,
        root: AssignmentRoot,
        workflow: ResolvedWorkflow,
        inputs: ResolvedInputs,
        git_capture: Option<CloudGitCaptureProjection>,
        authority: PreparationAuthority<'_>,
    ) -> Result<AcceptedAssignment, Box<(AssignmentRoot, AssignmentDecline)>> {
        let prepared = (|| {
            authority.ensure_current()?;
            validate_carried_capacity(&offer.execution_spec, &workflow)?;
            let cloud_git_capture = git_capture.is_some();
            let context = build_execution_context(
                offer,
                &root.execution,
                git_capture,
                &self.environment,
                self.pi_installation.as_ref(),
                self.claude_code_installation.as_ref(),
                self.codex_installation.as_ref(),
            )?
            .with_step_view_roots(self.step_view_roots.clone());
            let context = match self.command_environment.step_resolver() {
                Some(resolver) => context.with_step_credentials(resolver),
                None => context,
            };
            let carried = &offer.execution_spec.capacity;
            let transition_budget = self.outbox.reserve(
                usize::try_from(carried.selected_maximum_transitions)
                    .map_err(|_| environment_unavailable())?,
            );
            let admitted = admit_runner_workflow(workflow, inputs, context)
                .map_err(|failure| admission_decline(failure, cloud_git_capture))?;
            authority.ensure_current()?;
            if admitted.capacity().maximum_transitions != carried.selected_maximum_transitions {
                return Err(capacity_binding_invalid());
            }
            Ok((admitted, transition_budget))
        })();
        let (admitted, transition_budget) = match prepared {
            Ok(prepared) => prepared,
            Err(decline) => return Err(Box::new((root, decline))),
        };
        let Some(workflow_git) = root.workflow_git() else {
            return Err(Box::new((root, environment_unavailable())));
        };
        self.accept(
            offer,
            root,
            AcceptedExecution::Engine(Box::new(admitted)),
            transition_budget,
            Some(workflow_git),
        )
    }

    /// Accepts a prepared tree run: no workflow admission, the outbox reserved as for any
    /// run of the spec's capacity, and the Git relay preparation installed, of which a tree
    /// run on a GitLab project has none.
    fn finish_tree(
        &self,
        offer: &AssignmentOffer,
        root: AssignmentRoot,
        tree: super::tree_run::TreeRun,
        authority: PreparationAuthority<'_>,
    ) -> Result<AcceptedAssignment, Box<(AssignmentRoot, AssignmentDecline)>> {
        let carried = &offer.execution_spec.capacity;
        let transition_budget = authority.ensure_current().and_then(|()| {
            usize::try_from(carried.selected_maximum_transitions)
                .map(|transitions| self.outbox.reserve(transitions))
                .map_err(|_| environment_unavailable())
        });
        let transition_budget = match transition_budget {
            Ok(budget) => budget,
            Err(decline) => return Err(Box::new((root, decline))),
        };
        if let Some(resolver) = self.command_environment.step_resolver() {
            tree.activity().track_step_credentials(resolver);
        }
        let workflow_git = root.workflow_git();
        self.accept(
            offer,
            root,
            AcceptedExecution::Tree(Arc::new(tree)),
            transition_budget,
            workflow_git,
        )
    }

    fn accept(
        &self,
        offer: &AssignmentOffer,
        root: AssignmentRoot,
        execution: AcceptedExecution,
        transition_budget: usize,
        workflow_git: Option<WorkflowGitAuthority>,
    ) -> Result<AcceptedAssignment, Box<(AssignmentRoot, AssignmentDecline)>> {
        let process_guards = if self.guard_processes {
            match AssignmentProcessGuards::durable(&root.private) {
                Ok(guards) => guards,
                Err(_) => return Err(Box::new((root, environment_unavailable()))),
            }
        } else {
            AssignmentProcessGuards::new()
        };
        Ok(AcceptedAssignment {
            identity: AssignmentIdentity::from_offer(offer),
            attempt_number: offer.attempt_number,
            continuation: offer.continuation.clone(),
            root,
            execution,
            transition_budget,
            execution_version: Arc::clone(&self.execution_version),
            process_guards,
            guard_processes: self.guard_processes,
            workflow_git,
            // The admission's worker hands its hold over as it publishes
            // the outcome.
            grant_tokens: None,
        })
    }
}

type ProductionBrokers = (Arc<dyn SourceCredentialBroker>, Arc<dyn RunInputBroker>);

pub(super) struct AssignmentDependencies {
    work_root: Arc<WorkRootLease>,
    root_preparer: Arc<dyn AssignmentRootPreparer>,
    sleeper: Arc<dyn Sleeper>,
    source_broker: Option<Arc<dyn SourceCredentialBroker>>,
    input_broker: Option<Arc<dyn RunInputBroker>>,
    tree_run: TreeRunDependencies,
    execution_version: Arc<str>,
    recorder: Option<Arc<crate::telemetry::Recorder>>,
    guard_processes: bool,
    /// The log the manager and its outbox record the runner's events
    /// in.
    events: Arc<EventLog>,
    /// The disk monitor's published reading, which the offer rule declines a new run on
    /// while it is low; empty, and so never low, without a monitor.
    disk: DiskReadingHandle,
}

impl AssignmentDependencies {
    pub(super) fn new(
        work_root: Arc<WorkRootLease>,
        sleeper: Arc<dyn Sleeper>,
        source_broker: Option<Arc<dyn SourceCredentialBroker>>,
        input_broker: Option<Arc<dyn RunInputBroker>>,
        execution_version: Arc<str>,
        recorder: Option<Arc<crate::telemetry::Recorder>>,
        guard_processes: bool,
    ) -> Self {
        let root_preparer: Arc<dyn AssignmentRootPreparer> = work_root.clone();
        Self {
            work_root,
            root_preparer,
            sleeper,
            source_broker,
            input_broker,
            tree_run: TreeRunDependencies::new(None),
            execution_version,
            recorder,
            guard_processes,
            events: Arc::new(EventLog::new()),
            disk: DiskReadingHandle::new(),
        }
    }

    /// Records the runner's events in `events`, the log the live status
    /// lists.
    pub(super) fn with_events(mut self, events: Arc<EventLog>) -> Self {
        self.events = events;
        self
    }

    pub(super) fn with_step_view_roots(mut self, roots: Vec<StepViewRoot>) -> Self {
        self.tree_run = self.tree_run.with_step_view_roots(roots);
        self
    }

    /// Declines offers of new runs while the reading `disk` publishes is low, and holds a
    /// running run's next step while it is: a single-workflow run's engine consults `disk`,
    /// and a tree run's `useful` commands are given `tree_gate`, the same disk and minimum,
    /// which they read themselves; none, when the minimum is 0, gives them nothing to hold
    /// by. The enabled gate also gives both execution paths the work root's step fence.
    /// Call it after `with_tree_run`, whose dependencies carry the gate and fence.
    pub(super) fn with_disk(
        mut self,
        disk: DiskReadingHandle,
        tree_gate: Option<RunnerDiskGate>,
    ) -> Result<Self, super::workspace::WorkRootError> {
        self.disk = disk;
        if let Some(gate) = tree_gate {
            self.tree_run = self
                .tree_run
                .with_disk_gate(gate, self.work_root.step_fence_path())
                .map_err(|_| super::workspace::WorkRootError::UnsafeWorkRoot)?;
        }
        Ok(self)
    }

    /// Executes published trees with `tree_run`.
    pub(super) fn with_tree_run(mut self, tree_run: TreeRunDependencies) -> Self {
        self.tree_run = tree_run;
        self
    }

    pub(super) fn production(
        target: ServingTarget,
        repository_url_policy: super::config::RepositoryUrlPolicy,
        boot_id: &str,
        sleeper: Arc<dyn Sleeper>,
        work_root: Arc<WorkRootLease>,
        recorder: Arc<crate::telemetry::Recorder>,
        source_override: Option<Arc<dyn SourceCredentialBroker>>,
    ) -> Self {
        let (source_broker, input_broker) = Self::production_brokers(
            target.clone(),
            boot_id,
            repository_url_policy,
            recorder.clone(),
            source_override,
        );
        let tree_broker = HttpTreeBroker::new(target.clone(), boot_id);
        let record_broker = HttpRecordBroker::new(target, boot_id);
        let tree_run = TreeRunDependencies::new(Some(Arc::new(tree_broker)))
            .with_record_broker(Arc::new(record_broker))
            .with_children_lock(work_root.children_lock_path());
        Self::new(
            work_root,
            sleeper,
            Some(source_broker),
            Some(input_broker),
            Arc::from(recorder.service_version()),
            Some(recorder),
            true,
        )
        .with_tree_run(tree_run)
    }

    fn production_brokers(
        target: ServingTarget,
        boot_id: &str,
        repository_url_policy: super::config::RepositoryUrlPolicy,
        recorder: Arc<crate::telemetry::Recorder>,
        source_override: Option<Arc<dyn SourceCredentialBroker>>,
    ) -> ProductionBrokers {
        let source_broker = match source_override {
            Some(source) => source,
            None => Arc::new(
                HttpSourceCredentialBroker::new(target.clone(), boot_id, repository_url_policy)
                    .with_recorder(recorder),
            ),
        };
        let input_broker = Arc::new(HttpRunInputBroker::new(target, boot_id));
        (source_broker, input_broker)
    }
}

pub(super) struct AssignmentManager {
    work_root: Arc<WorkRootLease>,
    root_preparer: Arc<dyn AssignmentRootPreparer>,
    root_preparation_worker: AssignmentRootPreparationWorker,
    pi_installation: Option<ValidatedPiInstallation>,
    claude_code_installation: Option<ValidatedClaudeCodeInstallation>,
    codex_installation: Option<ValidatedCodexInstallation>,
    /// The process environment, taken once when the manager is built.
    environment: EnvironmentSnapshot,
    /// Where the runner keeps the agent logins it is delivered, which each
    /// admission offers to the environment its steps draw from; `None` for
    /// a runner without protected state.
    agent_login_directory: Option<crate::agent_login::directory::LoginDirectory>,
    /// The agent-login setup each admission makes for itself before it
    /// offers the runner's logins; given once the setup exists, and
    /// `None` for a runner without protected state.
    agent_login_setup: Option<super::control::AdmissionAgentLogins>,
    /// What each admission keeps its grant token files current with while
    /// its assignment runs; given with the setup, and `None` for a runner
    /// without protected state.
    grant_token_refresh: Option<GrantTokenRefreshing>,
    execution_version: Arc<str>,
    sleeper: Arc<dyn Sleeper>,
    source_broker: Option<Arc<dyn SourceCredentialBroker>>,
    input_broker: Option<Arc<dyn RunInputBroker>>,
    tree_run: TreeRunDependencies,
    recorder: Option<Arc<crate::telemetry::Recorder>>,
    /// The log of the runner's own events, including accepted continuations and outbox refusals.
    pub(in crate::service) runner_events: Arc<EventLog>,
    runner_id: String,
    /// Counts offers taken during this runner boot, including later preparation declines.
    assignment_ordinal: u64,
    /// The disk monitor's published reading, copied by the offer rule and never read from
    /// the filesystem under the manager's lock.
    disk_reading: DiskReadingHandle,
    run_events: BTreeMap<String, RunEvent>,
    /// What each held or reporting assignment's offer said, by assignment ID, which the
    /// overview gives.
    offer_facts: BTreeMap<String, OfferFacts>,
    /// The assignments whose `runner.run` record ended most recently, which the overview
    /// lists once they are held no longer.
    recent_assignments: Ring<OverviewRecentAssignment>,
    /// The assignments the runner holds, by assignment ID.
    held: BTreeMap<String, HeldAssignment>,
    holds: u64,
    /// The assignments that have ended and whose last report Cloud has yet to acknowledge,
    /// by assignment ID; an assignment is held or reporting, never both.
    reporting: BTreeMap<String, ReportingAssignment>,
    decisions: VecDeque<RetainedDecision>,
    cancellations: VecDeque<RetainedCancellation>,
    releases: VecDeque<AssignmentRelease>,
    outbox: ObservationOutbox,
    artifact_delivery: ArtifactDeliveryBroker,
    events: mpsc::UnboundedReceiver<ManagerEvent>,
    event_sender: mpsc::UnboundedSender<ManagerEvent>,
    shutting_down: bool,
    authority_shutdown: bool,
    stop_within: Duration,
    stop_at: Option<Instant>,
    stopping_notice_pending: bool,
    shutdown_cleanup_deadline: Option<TokioInstant>,
    cleanup_failed: bool,
    cleanup_failure_reports: BTreeMap<u64, String>,
    quiescence_failure: Option<Vec<String>>,
    deferred_successor: Option<AssignmentOffer>,
    deferred_offer_failure: Option<AssignmentManagerFailure>,
    fenced_final_graces: BTreeSet<FencedFinalGrace>,
    guard_processes: bool,
    /// Notified, keeping one notice for the next waiter, whenever an assignment stops being
    /// held or reporting, which is when a run may have stopped working; the kept-run
    /// schedule waits on it.
    run_ended: Arc<Notify>,
    /// A separate permit for the idle watcher, since the kept-run schedule consumes its own.
    idle_run_ended: Arc<Notify>,
    /// The drain watcher consumes its own run-ended permit.
    drain_run_ended: Arc<Notify>,
}

/// The time an admission's grant-token refresh task waits on, and the live
/// status it publishes each readiness a refresh or the assignment's end
/// records in, as an admission's setup publishes its own.
#[derive(Clone)]
struct GrantTokenRefreshing {
    sleeper: Arc<dyn Sleeper>,
    status: Arc<super::control::LiveStatus>,
}

impl GrantTokenRefreshing {
    /// Publishes in the live status each readiness `tokens` records, its
    /// end's included whether or not it holds a token, and starts keeping
    /// the token files it holds current.
    fn start(&self, tokens: &mut AssignmentGrantTokens) {
        let status = Arc::clone(&self.status);
        tokens.publish_with(Arc::new(move |document| {
            if let Some(readiness) = document.reported() {
                status.agent_logins_recorded(readiness);
            }
        }));
        tokens.keep_current(Arc::clone(&self.sleeper));
    }
}

impl AssignmentManager {
    /// The work-root lease the manager's assignment roots are made in, whose kept
    /// directories the kept-run pass prunes.
    pub(in crate::service) fn work_root(&self) -> Arc<WorkRootLease> {
        Arc::clone(&self.work_root)
    }

    /// The command fence every `useful` command of the manager's tree runs, and every
    /// single-workflow execution it starts, enters.
    pub(in crate::service) fn command_fence(&self) -> Arc<CommandFence> {
        Arc::clone(self.tree_run.fence())
    }

    /// What is notified, with `notify_one`, whenever an assignment stops being held or
    /// reporting.
    pub(in crate::service) fn run_ended(&self) -> Arc<Notify> {
        Arc::clone(&self.run_ended)
    }

    pub(in crate::service) fn idle_run_ended(&self) -> Arc<Notify> {
        Arc::clone(&self.idle_run_ended)
    }

    pub(in crate::service) fn drain_run_ended(&self) -> Arc<Notify> {
        Arc::clone(&self.drain_run_ended)
    }

    fn notify_run_ended(&self) {
        self.run_ended.notify_one();
        self.idle_run_ended.notify_one();
        self.drain_run_ended.notify_one();
    }

    /// Holds `assignment` under its assignment ID.
    fn hold(&mut self, assignment: HeldAssignment) {
        self.holds = self.holds.wrapping_add(1);
        self.held
            .insert(assignment.assignment_id().to_owned(), assignment);
    }

    /// Takes the assignment held under `assignment_id` out of the manager when it is in the
    /// state `state` takes, and leaves it held otherwise.
    fn take_held<T>(
        &mut self,
        assignment_id: &str,
        state: impl FnOnce(HeldAssignment) -> Result<T, HeldAssignment>,
    ) -> Option<T> {
        let held = self.held.remove(assignment_id)?;
        state(held)
            .map_err(|held| {
                self.held.insert(assignment_id.to_owned(), held);
            })
            .ok()
    }

    fn preparing(&self, assignment_id: &str) -> Option<&PreparingAssignment> {
        match self.held.get(assignment_id) {
            Some(HeldAssignment::Preparing(preparing)) => Some(preparing),
            _ => None,
        }
    }

    fn preparing_mut(&mut self, assignment_id: &str) -> Option<&mut PreparingAssignment> {
        match self.held.get_mut(assignment_id) {
            Some(HeldAssignment::Preparing(preparing)) => Some(preparing),
            _ => None,
        }
    }

    fn running(&self, assignment_id: &str) -> Option<&RunningAssignment> {
        match self.held.get(assignment_id) {
            Some(HeldAssignment::Running(running)) => Some(running),
            _ => None,
        }
    }

    fn running_mut(&mut self, assignment_id: &str) -> Option<&mut RunningAssignment> {
        match self.held.get_mut(assignment_id) {
            Some(HeldAssignment::Running(running)) => Some(running),
            _ => None,
        }
    }

    /// Whether an assignment the runner holds is releasing its workspace.
    fn releasing_any(&self) -> bool {
        self.held
            .values()
            .any(|held| matches!(held, HeldAssignment::Releasing(_)))
    }

    /// Notes that `ended`'s assignment, no longer held, reports until Cloud acknowledges its
    /// last report.
    fn report(&mut self, ended: ReportingAssignment) {
        self.reporting
            .insert(ended.identity.assignment_id.clone(), ended);
    }
}

impl Drop for AssignmentManager {
    fn drop(&mut self) {
        for event in self.run_events.values() {
            // The process is going: no overview lists what ends here.
            event.finish(Some("aborted"));
        }
    }
}

#[cfg(test)]
pub(super) mod test_support {
    pub(in crate::service) use super::tests::wait_for_terminal;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    use super::super::source::{
        CommitAvailability, CredentialBrokerFailure, ProviderCredential, ProviderSecret,
        WorkflowGitRevocation,
    };
    use super::*;

    pub(in crate::service) fn manager(config: &Config, boot_id: String) -> AssignmentManager {
        manager_with_dependencies(
            config,
            boot_id,
            super::super::test_support::fixture_sleeper(),
            None,
            None,
            false,
        )
    }

    pub(in crate::service) fn manager_with_dependencies(
        config: &Config,
        boot_id: String,
        sleeper: Arc<dyn Sleeper>,
        recorder: Option<Arc<crate::telemetry::Recorder>>,
        source_broker: Option<Arc<dyn SourceCredentialBroker>>,
        guard_processes: bool,
    ) -> AssignmentManager {
        let work_root = WorkRootLease::acquire_for_test(config.assignment().work_root(), &boot_id)
            .unwrap_or_else(|error| panic!("acquire isolated test work root: {error}"));
        let target = super::super::serving_target(config).unwrap();
        let source_broker = source_broker.unwrap_or_else(|| {
            let broker = HttpSourceCredentialBroker::new(
                target.clone(),
                &boot_id,
                config.repository_url_policy(),
            );
            Arc::new(match &recorder {
                Some(recorder) => broker.with_recorder(Arc::clone(recorder)),
                None => broker,
            })
        });
        let input_broker = HttpRunInputBroker::new(target, &boot_id);
        let dependencies = AssignmentDependencies::new(
            work_root,
            sleeper,
            Some(source_broker),
            Some(Arc::new(input_broker)),
            Arc::from(crate::telemetry::TEST_SERVICE_VERSION),
            recorder,
            guard_processes,
        );
        AssignmentManager::new(config, dependencies)
    }

    /// Installs a running assignment without spawning a job.
    pub(in crate::service) fn install_running_fixture(
        manager: &mut AssignmentManager,
        offer: AssignmentOffer,
    ) -> CancellationSource {
        let identity = AssignmentIdentity::from_offer(&offer);
        manager.keep_offer_facts(&offer);
        let response = AssignmentDecision::Accepted {
            effect_id: offer.effect_id.clone(),
            assignment_id: offer.assignment_id.clone(),
            offered_execution_spec_id: offer.execution_spec.execution_spec_id.clone(),
        };
        let start = AssignmentStart {
            effect_id: "eff_01k0z6r1w8f4jy2m7q9v3x5aby".to_owned(),
            assignment_id: offer.assignment_id.clone(),
            run_id: offer.run_id.clone(),
            attempt_id: offer.attempt_id.clone(),
            execution_spec_id: offer.execution_spec.execution_spec_id.clone(),
        };
        manager.decisions.push_back(RetainedDecision {
            offer,
            response,
            response_observation_id: None,
            start: Some(start),
            start_authorization: None,
        });
        let cancellation = CancellationSource::new();
        let run_event = RunEvent::default();
        let (start_authority, _start_authority) = tokio::sync::watch::channel(true);
        let (infrastructure_interruption, _infrastructure_interruption) =
            tokio::sync::watch::channel(None);
        manager.hold(HeldAssignment::Running(Box::new(RunningAssignment {
            identity,
            cancellation: cancellation.clone(),
            assignment_stop: CaptureCancellation::default(),
            tree_shutdown: None,
            start_authority,
            infrastructure_interruption,
            record_shutdown_deadline: None,
            workflow_git: None,
            engine_terminal: Arc::new(AtomicBool::new(false)),
            workspace_release: None,
            run_event,
            grant_tokens: None,
            cloud_waits: CloudWaits::default(),
            activity: None,
            view: None,
        })));
        cancellation
    }

    /// Gives the installed running assignment `assignment_id` the activity of a tree run,
    /// which its loop would share with the manager.
    pub(in crate::service) fn install_run_activity(
        manager: &mut AssignmentManager,
        assignment_id: &str,
        activity: Arc<RunActivity>,
    ) {
        manager
            .running_mut(assignment_id)
            .expect("the installed assignment runs")
            .activity = Some(activity);
    }

    /// Gives the installed running assignment `assignment_id` the view of a run on the
    /// embedded engine, which its start would share with the run's observer.
    pub(in crate::service) fn install_run_view(
        manager: &mut AssignmentManager,
        assignment_id: &str,
        view: AssignmentRunView,
    ) {
        manager
            .running_mut(assignment_id)
            .expect("the installed assignment runs")
            .view = Some(view);
    }

    pub(in crate::service) fn install_root_preparer(
        manager: &mut AssignmentManager,
        root_preparer: Arc<dyn AssignmentRootPreparer>,
    ) {
        manager.root_preparer = root_preparer;
    }

    pub(in crate::service) fn observation_retained(manager: &AssignmentManager, id: u64) -> bool {
        manager.outbox.contains(id)
    }

    pub(in crate::service) fn artifact_delivery(
        manager: &AssignmentManager,
    ) -> ArtifactDeliveryBroker {
        manager.artifact_delivery.clone()
    }

    pub(in crate::service) fn cleanup_complete(manager: &mut AssignmentManager) -> bool {
        manager.drain_events();
        !manager.releasing_any()
    }

    pub(in crate::service) fn enqueue_transitions(manager: &AssignmentManager, count: u64) {
        for sequence in 1..=count {
            manager
                .outbox
                .enqueue(AssignmentObservation::Execution {
                    assignment_id: "asn_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                    attempt_id: "atm_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                    occurred_at: "2026-07-23T00:00:00Z".to_owned(),
                    report: ExecutionReport::Transition {
                        diagnostic: None,
                        execution_event_sequence: sequence,
                        workflow_event: serde_json::json!({
                            "eventVersion": 1,
                            "eventType": "step_state_changed",
                            "transitionSequence": sequence,
                            "stepId": "fixture",
                            "role": "step",
                            "failurePolicy": "required",
                            "from": "pending",
                            "to": "starting",
                        }),
                    },
                })
                .unwrap();
        }
    }

    pub(in crate::service) fn enqueue_finalization_terminal(manager: &AssignmentManager) {
        enqueue_fixture_terminal(
            manager,
            "asn_01k0z6r1w8f4jy2m7q9v3x5abc",
            "atm_01k0z6r1w8f4jy2m7q9v3x5abc",
        );
    }

    pub(in crate::service) fn report_fixture_terminal(
        manager: &mut AssignmentManager,
        offer: &AssignmentOffer,
    ) {
        enqueue_fixture_terminal(manager, &offer.assignment_id, &offer.attempt_id);
        manager.report(ReportingAssignment {
            identity: AssignmentIdentity::from_offer(offer),
            reported_wait: true,
        });
    }

    fn enqueue_fixture_terminal(
        manager: &AssignmentManager,
        assignment_id: &str,
        attempt_id: &str,
    ) {
        manager
            .outbox
            .enqueue(AssignmentObservation::Execution {
                assignment_id: assignment_id.to_owned(),
                attempt_id: attempt_id.to_owned(),
                occurred_at: "2026-07-23T00:00:00Z".to_owned(),
                report: ExecutionReport::Finished {
                    diagnostic: None,
                    final_execution_event_sequence: 1,
                    outcome: serde_json::json!({
                        "outcome": "succeeded",
                        "forceAbort": null,
                        "finalization": {
                            "trigger": "succeeded",
                            "finalizers": [{
                                "id": "cleanup",
                                "role": "finalizer",
                                "failurePolicy": "required",
                                "state": "succeeded",
                            }],
                            "issues": [],
                            "forceAbort": false,
                        },
                    }),
                    artifact_delivery: serde_json::json!({
                        "outcome": "prepared",
                        "artifactSetId": "ats_01k0z6r1w8f4jy2m7q9v3x5abc",
                    }),
                },
            })
            .unwrap();
    }

    pub(super) use super::held_assignment;

    /// Takes the one assignment `manager` holds out of it.
    pub(super) fn take_held_assignment(manager: &mut AssignmentManager) -> Option<HeldAssignment> {
        let assignment_id = held_assignment(manager)?.assignment_id().to_owned();
        manager.held.remove(&assignment_id)
    }

    /// Has `manager` hold `assignment` beside whatever it holds.
    pub(super) fn hold_assignment(manager: &mut AssignmentManager, assignment: HeldAssignment) {
        manager.hold(assignment);
    }

    /// The one assignment `manager` notes as still reporting, or none.
    pub(super) fn reporting_assignment(manager: &AssignmentManager) -> Option<&AssignmentIdentity> {
        assert!(
            manager.reporting.len() <= 1,
            "more than one assignment is reporting"
        );
        manager
            .reporting
            .values()
            .next()
            .map(|reporting| &reporting.identity)
    }

    pub(in crate::service) fn active_step_count(manager: &AssignmentManager) -> Option<usize> {
        match held_assignment(manager) {
            Some(HeldAssignment::Accepted(accepted)) => match &accepted.execution {
                AcceptedExecution::Engine(admitted) => {
                    Some(admitted.workflow().definition.steps.len())
                }
                AcceptedExecution::Tree(_) => None,
            },
            _ => None,
        }
    }

    pub(in crate::service) fn align_fixture_capacity(
        execution_spec: &mut ExecutionSpecV1RunnerProjection,
        workflow: &ResolvedWorkflow,
    ) {
        let digest = &workflow.capacity.source_closure_digest;
        let requirements = workflow.capacity.requirements;
        let projected_digest =
            useful_runner_protocol::WorkflowSourceClosureDigestV1RunnerProjection {
                algorithm: digest.algorithm.as_str().to_owned(),
                value: digest.value.clone(),
            };
        if let Some(source) = &mut execution_spec.source {
            source
                .workflow_definition_source
                .workflow_source_closure_digest = projected_digest.clone();
        }
        execution_spec.capacity = useful_runner_protocol::ExecutionCapacityV1RunnerProjection {
            execution_contract: "workflow_v1_cloud_inputs_artifacts@1".to_owned(),
            source_closure_digest: projected_digest,
            general_maximum_transitions: requirements.general_maximum_transitions,
            selected_maximum_transitions: requirements.cloud_maximum_transitions,
            maximum_invocations: requirements.maximum_invocations,
            maximum_retained_bytes_per_invocation: requirements
                .maximum_retained_bytes_per_invocation,
            diagnostic_retention_bytes: requirements.diagnostic_retention_bytes,
            native_session_retention_bytes: requirements.native_session_retention_bytes,
            aggregate_retention_bytes: requirements.aggregate_retention_bytes,
            condition_transition_count: requirements.condition_transition_count,
            aggregate_condition_transition_bytes: requirements.aggregate_condition_transition_bytes,
            terminal_result_structure_bytes: requirements.terminal_result_structure_bytes,
            presentation_result_bytes: requirements.presentation_result_bytes,
            portable_result_bytes: requirements.portable_result_bytes,
            encoded_outbox_bytes: requirements.encoded_outbox_bytes,
        };
    }

    /// The canonical repository URL `GitLabGrantBroker`'s grants name.
    pub(in crate::service) const GITLAB_CANONICAL_URL: &str =
        "https://gitlab.com/group/sub/project.git";

    /// A Cloud GitLab read-grant broker over the local repository at `source`: each
    /// grant names that repository as its relay URL and `GITLAB_CANONICAL_URL` as the
    /// canonical one, the first expiring in five seconds so that preparation renews
    /// it at the 30-second margin. It counts the preparation grants it issued and revoked
    /// and the execution grants it issued.
    pub(in crate::service) struct GitLabGrantBroker {
        read_url: Arc<str>,
        issued_preparation: AtomicUsize,
        revoked_preparation: AtomicUsize,
        issued_workflow_git: AtomicUsize,
    }

    impl GitLabGrantBroker {
        pub(in crate::service) fn new(source: &Path) -> Self {
            Self {
                read_url: Arc::from(url::Url::from_file_path(source).unwrap().to_string()),
                issued_preparation: AtomicUsize::new(0),
                revoked_preparation: AtomicUsize::new(0),
                issued_workflow_git: AtomicUsize::new(0),
            }
        }

        /// The relay URL its grants name.
        pub(in crate::service) fn read_url(&self) -> &str {
            &self.read_url
        }

        pub(in crate::service) fn issued_preparation(&self) -> usize {
            self.issued_preparation.load(Ordering::SeqCst)
        }

        pub(in crate::service) fn revoked_preparation(&self) -> usize {
            self.revoked_preparation.load(Ordering::SeqCst)
        }

        pub(in crate::service) fn issued_workflow_git(&self) -> usize {
            self.issued_workflow_git.load(Ordering::SeqCst)
        }

        fn grant(&self, sequence: usize) -> ProviderCredential {
            ProviderCredential {
                repository_url: Arc::clone(&self.read_url),
                canonical_repository_url: Some(Arc::from(GITLAB_CANONICAL_URL)),
                token: ProviderSecret(format!("grg_fixture-grant-{sequence}").into_bytes()),
                expires_at: useful_support::utc_now() + time::Duration::hours(1),
            }
        }
    }

    impl SourceCredentialBroker for GitLabGrantBroker {
        fn issue(
            &self,
            _: &str,
            cancellation: &CaptureCancellation,
        ) -> Result<ProviderCredential, CredentialBrokerFailure> {
            if cancellation.is_cancelled() {
                return Err(CredentialBrokerFailure::Fenced);
            }
            let sequence = self.issued_preparation.fetch_add(1, Ordering::SeqCst);
            let mut credential = self.grant(sequence);
            if sequence == 0 {
                credential.expires_at = useful_support::utc_now() + time::Duration::seconds(5);
            }
            Ok(credential)
        }

        fn revoke_preparation(&self, _: &str, _: &[u8]) -> Result<(), CredentialBrokerFailure> {
            self.revoked_preparation.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn commit_availability(
            &self,
            _: &str,
            _: &CaptureCancellation,
        ) -> Result<CommitAvailability, CredentialBrokerFailure> {
            panic!("GitLab cannot prove a pinned commit is absent")
        }

        fn issue_workflow_git(
            &self,
            _: &str,
            _: &CaptureCancellation,
        ) -> Result<ProviderCredential, CredentialBrokerFailure> {
            self.issued_workflow_git.fetch_add(1, Ordering::SeqCst);
            Ok(self.grant(1000))
        }

        fn revoke_workflow_git(
            &self,
            _: &str,
            _: &[u8],
        ) -> Result<WorkflowGitRevocation, CredentialBrokerFailure> {
            Ok(WorkflowGitRevocation::GitLabRevoked)
        }
    }

    /// The workspace and private roots of the assignment `manager` has accepted.
    pub(in crate::service) fn accepted_roots(manager: &AssignmentManager) -> (PathBuf, PathBuf) {
        let accepted = accepted_assignment(manager);
        (
            accepted.root.workspace.path().to_owned(),
            accepted.root.private.path().to_owned(),
        )
    }

    pub(in crate::service) fn accepted_assignment(
        manager: &AssignmentManager,
    ) -> &AcceptedAssignment {
        match held_assignment(manager) {
            Some(HeldAssignment::Accepted(accepted)) => accepted,
            _ => panic!("the manager holds no accepted assignment"),
        }
    }

    /// Asserts that the runner left no Git wiring of its own: no workflow Git
    /// credential or source askpass helper in `private`, and no `credential.*`
    /// configuration in the repository at `workspace`.
    pub(in crate::service) fn assert_no_runner_git_wiring(workspace: &Path, private: &Path) {
        assert!(!private.join("workflow-git-credential").exists());
        assert!(fs::read_dir(private).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("source-askpass-")
        }));
        let credential_config = useful_test_support::fixture_git_command("git")
            .current_dir(workspace)
            .args(["config", "--local", "--get-regexp", "^credential\\."])
            .output()
            .unwrap();
        assert!(!credential_config.status.success());
    }

    /// A manager executing published trees with `tree_run`: its sources come from
    /// `source_broker`, `environment` stands for the daemon's, and it guards each
    /// assignment's processes in a durable journal as the production runner does, which
    /// a continuation's retained claim recovers.
    pub(in crate::service) fn tree_run_manager(
        config: &Config,
        source_broker: Arc<dyn SourceCredentialBroker>,
        tree_run: TreeRunDependencies,
        environment: EnvironmentSnapshot,
        recorder: Option<Arc<crate::telemetry::Recorder>>,
    ) -> AssignmentManager {
        let work_root = WorkRootLease::acquire_for_test(
            config.assignment().work_root(),
            "rbt_01k0z6r1w8f4jy2m7q9v3x5abe",
        )
        .unwrap_or_else(|error| panic!("acquire isolated test work root: {error}"));
        let dependencies = AssignmentDependencies::new(
            work_root,
            Arc::new(super::super::TokioSleeper),
            Some(source_broker),
            None,
            Arc::from(crate::telemetry::TEST_SERVICE_VERSION),
            recorder,
            true,
        )
        .with_tree_run(tree_run);
        let mut manager = AssignmentManager::new(config, dependencies);
        manager.environment = environment;
        manager
    }

    pub(in crate::service) fn use_fixture_sleeper(manager: &mut AssignmentManager) {
        manager.sleeper = super::super::test_support::fixture_sleeper();
    }

    /// Has `manager` keep its agent logins in `directory`, as a runner with
    /// protected state does.
    pub(in crate::service) fn keep_agent_logins_in(
        manager: &mut AssignmentManager,
        directory: crate::agent_login::directory::LoginDirectory,
    ) {
        manager.agent_login_directory = Some(directory);
    }

    async fn wait_until(
        manager: &mut AssignmentManager,
        mut reached: impl FnMut(&mut AssignmentManager) -> bool,
    ) {
        let notification = manager.notification();
        super::super::test_support::with_watchdog(async {
            loop {
                let notified = notification.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if reached(manager) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("assignment state was not reached");
    }

    /// Offers and prepares `offer` as Cloud does, returning the preparation's decline,
    /// or `None` once the assignment is accepted.
    pub(in crate::service) async fn prepare_offered(
        manager: &mut AssignmentManager,
        offer: &AssignmentOffer,
    ) -> Option<AssignmentDecline> {
        prepare_with(manager, offer, "eff_01k0z6r1w8f4jy2m7q9v3x5acz")
            .await
            .0
    }

    /// Offers and prepares the continuation `offer` under the prepare effect `effect_id`,
    /// acknowledging its `continuation_ready` as Cloud does. Returns the preparation's
    /// decline, or `None` once the assignment is accepted, and whether the runner sent
    /// `continuation_ready` while it still held the assignment in preparation.
    pub(in crate::service) async fn prepare_continued(
        manager: &mut AssignmentManager,
        offer: &AssignmentOffer,
        effect_id: &str,
    ) -> (Option<AssignmentDecline>, bool) {
        prepare_with(manager, offer, effect_id).await
    }

    async fn prepare_with(
        manager: &mut AssignmentManager,
        offer: &AssignmentOffer,
        effect_id: &str,
    ) -> (Option<AssignmentDecline>, bool) {
        manager.handle_offer(offer.clone()).unwrap();
        let mut preparing = None;
        let mut rejected = None;
        wait_until(manager, |manager| {
            for pending in manager.pending_observations(&BTreeSet::new(), 100) {
                match pending.observation {
                    AssignmentObservation::Preparing { .. } => preparing = Some(pending.id),
                    AssignmentObservation::Decision(AssignmentDecision::Rejected {
                        assignment_id,
                        decline,
                        ..
                    }) if assignment_id == offer.assignment_id => rejected = Some(decline),
                    _ => {}
                }
            }
            preparing.is_some() || rejected.is_some()
        })
        .await;
        let Some(preparing) = preparing else {
            return (rejected, false);
        };
        manager.acknowledge_observation(preparing);
        let preparation_expires_at = preparation_expires_at(manager);
        manager
            .handle_prepare(AssignmentPrepare {
                effect_id: effect_id.to_owned(),
                assignment_id: offer.assignment_id.clone(),
                run_id: offer.run_id.clone(),
                attempt_id: offer.attempt_id.clone(),
                execution_spec_id: offer.execution_spec.execution_spec_id.clone(),
                preparation_expires_at,
            })
            .unwrap();
        let mut ready_while_preparing = false;
        wait_until(manager, |manager| {
            manager.drain_events();
            let preparing = matches!(
                manager.held.get(&offer.assignment_id),
                Some(HeldAssignment::Preparing(_))
            );
            if let Some(ready) = manager
                .pending_observations(&BTreeSet::new(), 100)
                .into_iter()
                .find(|pending| {
                    matches!(
                        pending.observation,
                        AssignmentObservation::ContinuationReady { .. }
                    )
                })
            {
                ready_while_preparing = preparing;
                manager.acknowledge_observation(ready.id);
                return false;
            }
            !preparing
        })
        .await;
        let mut decline = None;
        for pending in manager.pending_observations(&BTreeSet::new(), 100) {
            match pending.observation {
                AssignmentObservation::PreparationProgress { .. } => {
                    manager.acknowledge_observation(pending.id);
                }
                AssignmentObservation::Decision(AssignmentDecision::Rejected {
                    decline: rejected,
                    ..
                }) => decline = Some(rejected),
                _ => {}
            }
        }
        (decline, ready_while_preparing)
    }

    /// When a preparation Cloud asks of `manager` now expires, as Cloud sets it: 15 minutes
    /// on, by the manager's own clock.
    pub(in crate::service) fn preparation_expires_at(manager: &AssignmentManager) -> String {
        (manager.sleeper.utc_now() + time::Duration::minutes(15))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    }

    /// Starts the accepted `offer` and authorizes execution.
    pub(in crate::service) fn start_offered(
        manager: &mut AssignmentManager,
        offer: &AssignmentOffer,
    ) -> ExecutionJob {
        start_offered_with(
            manager,
            offer,
            [
                "eff_01k0z6r1w8f4jy2m7q9v3x5abh",
                "eff_01k0z6r1w8f4jy2m7q9v3x5abk",
            ],
        )
    }

    /// `start_offered`, the start and its authorization under the effects `effect_ids`.
    pub(in crate::service) fn start_offered_with(
        manager: &mut AssignmentManager,
        offer: &AssignmentOffer,
        effect_ids: [&str; 2],
    ) -> ExecutionJob {
        let [start, authorization] = effect_ids;
        let job = manager
            .handle_start(AssignmentStart {
                effect_id: start.to_owned(),
                assignment_id: offer.assignment_id.clone(),
                run_id: offer.run_id.clone(),
                attempt_id: offer.attempt_id.clone(),
                execution_spec_id: offer.execution_spec.execution_spec_id.clone(),
            })
            .unwrap()
            .expect("a valid start dispatches execution");
        manager
            .handle_start_authorized(AssignmentStartAuthorization {
                effect_id: authorization.to_owned(),
                assignment_id: offer.assignment_id.clone(),
                run_id: offer.run_id.clone(),
                attempt_id: offer.attempt_id.clone(),
            })
            .expect("a valid start authorization is accepted");
        job
    }

    /// Waits until the manager holds no assignment, its last root released or retained,
    /// and returns the observations still queued, as the next session would replay them.
    pub(in crate::service) async fn settled_observations(
        manager: &mut AssignmentManager,
    ) -> Vec<AssignmentObservation> {
        wait_until(manager, |manager| {
            manager.drain_events();
            manager.held.is_empty()
        })
        .await;
        manager
            .pending_observations(&BTreeSet::new(), 100)
            .into_iter()
            .map(|pending| pending.observation)
            .collect()
    }

    /// Waits for one assignment's root to be released or retained.
    pub(in crate::service) async fn wait_for_assignment_settled(
        manager: &mut AssignmentManager,
        assignment_id: &str,
    ) {
        wait_until(manager, |manager| {
            manager.drain_events();
            !manager.held.contains_key(assignment_id)
        })
        .await;
    }

    /// Whether a root cleanup failed, fencing this boot from further offers.
    pub(in crate::service) fn cleanup_failed(manager: &mut AssignmentManager) -> bool {
        manager.drain_events();
        manager.cleanup_failed
    }

    fn queued_reports(
        manager: &mut AssignmentManager,
        assignment_id: Option<&str>,
        limit: usize,
    ) -> Vec<(u64, ExecutionReport)> {
        manager
            .pending_observations(&BTreeSet::new(), limit)
            .into_iter()
            .filter_map(|pending| match pending.observation {
                AssignmentObservation::Execution {
                    assignment_id: reported,
                    report,
                    ..
                } if assignment_id.is_none_or(|assignment_id| reported == assignment_id) => {
                    Some((pending.id, report))
                }
                _ => None,
            })
            .collect()
    }

    /// The execution reports of the assignment `assignment_id` queued now, in order, left
    /// queued.
    pub(in crate::service) fn queued_assignment_reports(
        manager: &mut AssignmentManager,
        assignment_id: &str,
    ) -> Vec<ExecutionReport> {
        manager.drain_events();
        queued_reports(manager, Some(assignment_id), usize::MAX)
            .into_iter()
            .map(|(_, report)| report)
            .collect()
    }

    /// Waits for the running job's terminal report and teardown, acknowledges the
    /// report, and returns the execution reports in order.
    pub(in crate::service) async fn finished_reports(
        manager: &mut AssignmentManager,
    ) -> Vec<ExecutionReport> {
        finished_reports_of(manager, None).await
    }

    /// `finished_reports` for the assignment `assignment_id` alone, whatever else the
    /// manager holds: waits until it no longer runs and its terminal report is queued,
    /// acknowledges that report, and returns its execution reports in order.
    pub(in crate::service) async fn finished_assignment_reports(
        manager: &mut AssignmentManager,
        assignment_id: &str,
    ) -> Vec<ExecutionReport> {
        finished_reports_of(manager, Some(assignment_id)).await
    }

    /// Waits until the assignment `assignment_id` no longer runs and its terminal report is
    /// queued, and returns its execution reports in order, the terminal one left
    /// unacknowledged, as while Cloud has yet to read it.
    pub(in crate::service) async fn ended_assignment_reports(
        manager: &mut AssignmentManager,
        assignment_id: &str,
    ) -> Vec<ExecutionReport> {
        wait_until_ended(manager, Some(assignment_id)).await;
        queued_assignment_reports(manager, assignment_id)
    }

    async fn finished_reports_of(
        manager: &mut AssignmentManager,
        assignment_id: Option<&str>,
    ) -> Vec<ExecutionReport> {
        wait_until_ended(manager, assignment_id).await;
        let mut reports = Vec::new();
        for (id, report) in queued_reports(manager, assignment_id, usize::MAX) {
            if report.is_terminal() {
                manager.acknowledge_observation(id);
            }
            reports.push(report);
        }
        reports
    }

    /// Waits until no assignment runs, or with `assignment_id` until that one does not, and
    /// its terminal report is queued.
    async fn wait_until_ended(manager: &mut AssignmentManager, assignment_id: Option<&str>) {
        wait_until(manager, |manager| {
            manager.drain_events();
            !manager.held.iter().any(|(held_id, held)| {
                matches!(held, HeldAssignment::Running(_))
                    && assignment_id.is_none_or(|assignment_id| held_id == assignment_id)
            }) && queued_reports(manager, assignment_id, usize::MAX)
                .iter()
                .any(|(_, report)| report.is_terminal())
        })
        .await;
    }

    /// Waits until the queued execution reports, in order, satisfy `reached`, leaving
    /// them queued.
    pub(in crate::service) async fn wait_for_reports(
        manager: &mut AssignmentManager,
        reached: impl Fn(&[ExecutionReport]) -> bool,
    ) {
        wait_for_reports_of(manager, None, reached).await;
    }

    /// `wait_for_reports` over the execution reports of the assignment `assignment_id`
    /// alone.
    pub(in crate::service) async fn wait_for_assignment_reports(
        manager: &mut AssignmentManager,
        assignment_id: &str,
        reached: impl Fn(&[ExecutionReport]) -> bool,
    ) {
        wait_for_reports_of(manager, Some(assignment_id), reached).await;
    }

    async fn wait_for_reports_of(
        manager: &mut AssignmentManager,
        assignment_id: Option<&str>,
        reached: impl Fn(&[ExecutionReport]) -> bool,
    ) {
        wait_until(manager, |manager| {
            manager.drain_events();
            let reports = queued_reports(manager, assignment_id, 100)
                .into_iter()
                .map(|(_, report)| report)
                .collect::<Vec<_>>();
            reached(&reports)
        })
        .await;
    }
}

fn validate_carried_capacity(
    execution_spec: &ExecutionSpecV1RunnerProjection,
    workflow: &ResolvedWorkflow,
) -> Result<(), AssignmentDecline> {
    let carried = &execution_spec.capacity;
    let resolved = workflow.capacity.requirements;
    let digest = &workflow.capacity.source_closure_digest;
    if carried.source_closure_digest.algorithm != digest.algorithm.as_str()
        || carried.source_closure_digest.value != digest.value
        || execution_spec.source.as_ref().is_none_or(|source| {
            carried.source_closure_digest
                != source
                    .workflow_definition_source
                    .workflow_source_closure_digest
        })
    {
        return Err(AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch,
        ));
    }
    if carried.execution_contract != "workflow_v1_cloud_inputs_artifacts@1"
        || carried.general_maximum_transitions != resolved.general_maximum_transitions
        || carried.selected_maximum_transitions != resolved.cloud_maximum_transitions
        || carried.maximum_invocations != resolved.maximum_invocations
        || carried.maximum_retained_bytes_per_invocation
            != resolved.maximum_retained_bytes_per_invocation
        || carried.diagnostic_retention_bytes != resolved.diagnostic_retention_bytes
        || carried.native_session_retention_bytes != resolved.native_session_retention_bytes
        || carried.aggregate_retention_bytes != resolved.aggregate_retention_bytes
        || carried.condition_transition_count != resolved.condition_transition_count
        || carried.aggregate_condition_transition_bytes
            != resolved.aggregate_condition_transition_bytes
        || carried.terminal_result_structure_bytes != resolved.terminal_result_structure_bytes
        || carried.presentation_result_bytes != resolved.presentation_result_bytes
        || carried.portable_result_bytes != resolved.portable_result_bytes
        || carried.encoded_outbox_bytes != resolved.encoded_outbox_bytes
    {
        return Err(capacity_binding_invalid());
    }
    Ok(())
}

fn capacity_binding_invalid() -> AssignmentDecline {
    AssignmentDecline::ExecutionSpecInvalid(ExecutionSpecInvalidReason::WorkflowAdmissionInvalid)
}

/// The pinned workspace revision a Cloud run's steps see, for the engine's context and a
/// tree run's `create` alike. Schema 3 uses the selected workspace branch, when present.
/// Other schemas use the source branch.
pub(super) fn source_revision(
    execution_spec: &ExecutionSpecV1RunnerProjection,
) -> Option<SourceRevisionProvenance> {
    let source = execution_spec.source.as_ref()?;
    let branch = if execution_spec.schema_version == 3 {
        execution_spec.workspace_branch.as_deref()
    } else {
        Some(source.source_branch.as_str())
    };
    Some(SourceRevisionProvenance::from_parts(
        source.primary_workspace_source.commit_oid.as_str(),
        branch,
        None::<(&str, &str)>,
    ))
}

fn build_execution_context(
    offer: &AssignmentOffer,
    root: &Path,
    git_capture: Option<CloudGitCaptureProjection>,
    environment: &EnvironmentSnapshot,
    pi_installation: Option<&ValidatedPiInstallation>,
    claude_code_installation: Option<&ValidatedClaudeCodeInstallation>,
    codex_installation: Option<&ValidatedCodexInstallation>,
) -> Result<ExecutionContext, AssignmentDecline> {
    let execution_spec = &offer.execution_spec;
    let maximum_parallel_steps =
        usize::try_from(execution_spec.execution_limits.maximum_parallel_steps)
            .map_err(|_| invalid_execution_limits())?;
    let cancellation_grace =
        Duration::from_secs(execution_spec.execution_limits.cancellation_grace_seconds);
    let capacity = &execution_spec.capacity;
    let context = ExecutionContext::new(
        root.to_owned(),
        default_execution_policy_limits(maximum_parallel_steps),
        environment.without_managed_runner_credentials_and_helpers(),
        CancellationPolicy::new(CancellationSource::new(), cancellation_grace),
    )
    .with_capacity_budget(WorkflowCapacityBudget {
        maximum_invocations: capacity.maximum_invocations,
        diagnostic_retention_bytes: capacity.diagnostic_retention_bytes,
        native_session_retention_bytes: capacity.native_session_retention_bytes,
        aggregate_retention_bytes: capacity.aggregate_retention_bytes,
        encoded_outbox_bytes: capacity.encoded_outbox_bytes,
    })
    .with_run_actor(offer.actor.clone());
    let context = match source_revision(execution_spec) {
        Some(source) => context.with_source_revision(source),
        None => context,
    };
    let context = match git_capture {
        Some(projection) => context.with_cloud_git_capture(projection),
        None => context,
    };
    let context = match pi_installation {
        Some(installation) => context.with_pi_installation(installation.clone()),
        None => context,
    };
    let context = match claude_code_installation {
        Some(installation) => context.with_claude_code_installation(installation.clone()),
        None => context,
    };
    Ok(match codex_installation {
        Some(installation) => context.with_codex_installation(installation.clone()),
        None => context,
    })
}

fn disable_workflow_git_off_thread(workflow_git: &WorkflowGitAuthority) {
    if workflow_git.fence_without_wake() {
        let workflow_git = workflow_git.clone();
        tokio::task::spawn_blocking(move || workflow_git.wake());
    }
}

fn run_input_decline(failure: RunInputFailure) -> AssignmentDecline {
    let cause = match failure {
        RunInputFailure::AssignmentFenced => "assignment_fenced",
        RunInputFailure::ServiceUnavailable => "input_service_unavailable",
        RunInputFailure::EnvironmentUnavailable => "execution_root_unavailable",
        _ => "admission_invalid",
    };
    run_input_decline_code(failure).diagnosed("input_materialization", cause)
}

fn run_input_decline_code(failure: RunInputFailure) -> AssignmentDecline {
    match failure {
        RunInputFailure::ServiceUnavailable => {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::InputServiceUnavailable)
        }
        RunInputFailure::AssignmentFenced => {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::InputServiceUnavailable)
        }
        RunInputFailure::EnvironmentUnavailable => environment_unavailable(),
        RunInputFailure::InvalidProjection => AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::InvalidInputProjection,
        ),
        RunInputFailure::ManifestMismatch => AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::InputManifestMismatch,
        ),
        RunInputFailure::ContentUnavailable => AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::InputContentUnavailable,
        ),
        RunInputFailure::ContentMismatch => AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::InputContentMismatch,
        ),
        RunInputFailure::TextInvalid => {
            AssignmentDecline::ExecutionSpecInvalid(ExecutionSpecInvalidReason::InputTextInvalid)
        }
        RunInputFailure::JsonInvalid => {
            AssignmentDecline::ExecutionSpecInvalid(ExecutionSpecInvalidReason::InputJsonInvalid)
        }
    }
}

fn materialization_decline(failure: MaterializationFailure) -> AssignmentDecline {
    let cause = match failure {
        MaterializationFailure::ProviderUnavailable => "source_provider_unavailable",
        MaterializationFailure::RepositoryUnavailable => "source_repository_unavailable",
        MaterializationFailure::AssignmentFenced => "assignment_fenced",
        MaterializationFailure::WorkflowUnavailable
        | MaterializationFailure::WorkflowDigestMismatch => "workflow_source_unavailable",
        MaterializationFailure::EnvironmentUnavailable => "execution_root_unavailable",
        _ => "admission_invalid",
    };
    materialization_decline_code(failure).diagnosed("source_materialization", cause)
}

fn materialization_decline_code(failure: MaterializationFailure) -> AssignmentDecline {
    let reason = match failure {
        MaterializationFailure::UnsupportedObjectFormat => {
            return AssignmentDecline::ExecutionSpecInvalid(
                ExecutionSpecInvalidReason::UnsupportedSourceObjectFormat,
            );
        }
        MaterializationFailure::CommitUnavailable => {
            ExecutionSpecInvalidReason::SourceCommitUnavailable
        }
        MaterializationFailure::CommitMismatch => ExecutionSpecInvalidReason::SourceCommitMismatch,
        MaterializationFailure::DirtyCheckout => ExecutionSpecInvalidReason::SourceCheckoutDirty,
        MaterializationFailure::WorkflowUnavailable => {
            ExecutionSpecInvalidReason::WorkflowSourceInvalid
        }
        MaterializationFailure::WorkflowDigestMismatch => {
            ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch
        }
        MaterializationFailure::ProviderUnavailable
        | MaterializationFailure::RepositoryUnavailable
        | MaterializationFailure::AssignmentFenced => {
            return AssignmentDecline::RunnerUnable(RunnerUnableReason::SourceServiceUnavailable);
        }
        MaterializationFailure::EnvironmentUnavailable => return environment_unavailable(),
    };
    AssignmentDecline::ExecutionSpecInvalid(reason)
}

fn invalid_execution_limits() -> AssignmentDecline {
    AssignmentDecline::ExecutionSpecInvalid(ExecutionSpecInvalidReason::InvalidExecutionLimits)
}

fn admission_decline(failure: AdmissionFailure, cloud_git_capture: bool) -> AssignmentDecline {
    let kind = failure.kind();
    let (stage, cause) = admission_diagnostic(kind);
    admission_decline_code(failure, cloud_git_capture).diagnosed(stage, cause)
}

fn admission_diagnostic(kind: AdmissionFailureKind) -> (&'static str, &'static str) {
    match kind {
        AdmissionFailureKind::GitContextUnavailable => ("admission", "git_context_unavailable"),
        AdmissionFailureKind::GitContextNotRepository => ("admission", "git_context_invalid"),
        AdmissionFailureKind::GitContextExecutionRootMismatch => {
            ("execution_root", "execution_root_unavailable")
        }
        _ if kind.is_execution_root_failure() => ("execution_root", "execution_root_unavailable"),
        _ => ("admission", "admission_invalid"),
    }
}

fn admission_decline_code(failure: AdmissionFailure, cloud_git_capture: bool) -> AssignmentDecline {
    let kind = failure.kind();
    if cloud_git_capture {
        match kind {
            AdmissionFailureKind::GitObjectFormatUnsupported => {
                return AssignmentDecline::ExecutionSpecInvalid(
                    ExecutionSpecInvalidReason::UnsupportedSourceObjectFormat,
                );
            }
            AdmissionFailureKind::GitBaselineUnavailable => {
                return AssignmentDecline::ExecutionSpecInvalid(
                    ExecutionSpecInvalidReason::SourceCommitMismatch,
                );
            }
            AdmissionFailureKind::GitInitialWorkspaceDirty => {
                return AssignmentDecline::ExecutionSpecInvalid(
                    ExecutionSpecInvalidReason::SourceCheckoutDirty,
                );
            }
            AdmissionFailureKind::GitWorkflowDigestMismatch => {
                return AssignmentDecline::ExecutionSpecInvalid(
                    ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch,
                );
            }
            AdmissionFailureKind::GitContextUnavailable
            | AdmissionFailureKind::GitContextNotRepository
            | AdmissionFailureKind::GitContextExecutionRootMismatch => {
                return environment_unavailable();
            }
            _ => {}
        }
    }
    if kind.is_execution_root_failure() {
        environment_unavailable()
    } else if kind.is_projected_execution_limit_failure() {
        invalid_execution_limits()
    } else if kind == AdmissionFailureKind::AgentStepRuntimeUnsupported {
        AssignmentDecline::RunnerUnable(RunnerUnableReason::WorkflowEnvironmentUnsupported)
    } else {
        AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::WorkflowAdmissionInvalid,
        )
    }
}

fn release_unclaimed_assignment_root(root: AssignmentRoot) {
    tokio::task::spawn_blocking(move || {
        let _ = root
            .release_pending(
                ProcessQuiescence::Proven,
                WorkspaceDisposition::Retain(RetentionReason::Failed),
            )
            .wait();
    });
}

fn environment_unavailable() -> AssignmentDecline {
    AssignmentDecline::RunnerUnable(RunnerUnableReason::ExecutionEnvironmentUnavailable)
}

/// The decline of an offer of a new run while the work root's disk is low.
fn disk_space_low() -> AssignmentDecline {
    AssignmentDecline::CapacityUnavailable.diagnosed("host_disk", "disk_space_low")
}

fn cancellation_application(
    cancel: &AssignmentCancel,
    effective_mode: CancellationMode,
    disposition: CancellationApplicationDisposition,
) -> AssignmentCancellationApplication {
    AssignmentCancellationApplication {
        effect_id: cancel.effect_id.clone(),
        request_id: cancel.request_id.clone(),
        assignment_id: cancel.assignment_id.clone(),
        attempt_id: cancel.attempt_id.clone(),
        mode: cancel.mode,
        effective_mode,
        disposition,
    }
}

fn cancellation_disposition(
    requested_mode: CancellationMode,
    effective_mode: CancellationMode,
    terminal: bool,
) -> CancellationApplicationDisposition {
    if requested_mode == CancellationMode::Graceful && effective_mode == CancellationMode::Force {
        CancellationApplicationDisposition::Superseded
    } else if terminal {
        CancellationApplicationDisposition::ExecutionTerminal
    } else {
        CancellationApplicationDisposition::PreExecutionStopped
    }
}

fn rejected(offer: &AssignmentOffer, decline: AssignmentDecline) -> AssignmentDecision {
    AssignmentDecision::Rejected {
        effect_id: offer.effect_id.clone(),
        assignment_id: offer.assignment_id.clone(),
        decline,
    }
}

fn same_assignment(left: &AssignmentOffer, right: &AssignmentOffer) -> bool {
    left.assignment_id == right.assignment_id
        && left.run_id == right.run_id
        && left.project_id == right.project_id
        && left.attempt_id == right.attempt_id
        && left.attempt_number == right.attempt_number
        && left.execution_spec == right.execution_spec
        && left.continuation == right.continuation
        && left.handover == right.handover
}

fn start_matches_offer(start: &AssignmentStart, offer: &AssignmentOffer) -> bool {
    start.assignment_id == offer.assignment_id
        && start.run_id == offer.run_id
        && start.attempt_id == offer.attempt_id
        && start.execution_spec_id == offer.execution_spec.execution_spec_id
}

/// The one assignment `manager` holds, or none; a test that holds more than one names each
/// by its assignment ID instead, and a unit test that asks here fails.
#[cfg(any(test, feature = "test-fixtures"))]
fn held_assignment(manager: &AssignmentManager) -> Option<&HeldAssignment> {
    #[cfg(test)]
    assert!(
        manager.held.len() <= 1,
        "the manager holds more than one assignment"
    );
    manager.held.values().next()
}

#[cfg(feature = "test-fixtures")]
#[path = "../../tests/support/nested_workflow_scenario.rs"]
mod nested_workflow_scenario;
#[cfg(feature = "test-fixtures")]
pub(crate) use nested_workflow_scenario::run_nested_workflow_delivery_failure_scenario;

#[cfg(test)]
mod tests;

fn io_error_kind(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::AlreadyExists => "already_exists",
        std::io::ErrorKind::ReadOnlyFilesystem => "read_only_filesystem",
        std::io::ErrorKind::StorageFull => "storage_full",
        _ => "other",
    }
}

pub(super) fn materialization_failure_name(failure: MaterializationFailure) -> &'static str {
    match failure {
        MaterializationFailure::ProviderUnavailable => "provider_unavailable",
        MaterializationFailure::RepositoryUnavailable => "repository_unavailable",
        MaterializationFailure::AssignmentFenced => "assignment_fenced",
        MaterializationFailure::EnvironmentUnavailable => "environment_unavailable",
        MaterializationFailure::CommitUnavailable => "commit_unavailable",
        MaterializationFailure::CommitMismatch => "commit_mismatch",
        MaterializationFailure::UnsupportedObjectFormat => "unsupported_object_format",
        MaterializationFailure::DirtyCheckout => "dirty_checkout",
        MaterializationFailure::WorkflowUnavailable => "workflow_unavailable",
        MaterializationFailure::WorkflowDigestMismatch => "workflow_digest_mismatch",
    }
}
