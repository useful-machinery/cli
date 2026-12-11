//! The tree-run job: an offer whose spec carries `workflowTree` runs the published tree with this
//! runner's own `useful` release. Preparation downloads and verifies the tree's files, publishes
//! them with the revision's bindings into a run-scoped home under the assignment's private
//! directory, checks the digest the local publish reports against the spec's and writes the
//! revision's resolution record beside the published snapshot; execution runs
//! `useful workflow run create` while the assignment is held, resumes the run through its waits and
//! attempts (`resume_loop`), reporting its root progress and the step states of the run and its
//! child runs (`steps`), and reports the record's exit once, with the root's text exports its
//! current attempt published (`exports`). It applies each trigger delivery for the assignment with
//! `useful workflow run event`, those the offer carries before the run's first step, and each
//! authorized Cloud control with the `useful workflow run` control command it names. A continuation
//! attempt adopts the run an earlier attempt created instead (`adopt`): it downloads and publishes
//! nothing, keeps the resolution record the first attempt wrote and drives the run directory the
//! retained home holds, applying its deliveries and controls in the same loop. A handover
//! downloads the tree in preparation and fetches the kept record while the started assignment is held.
//! It publishes the record's definition and restores the run into a new home.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::DirBuilder;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::Instant as TokioInstant;
use useful_execution::{
    CancellationPolicy, CancellationSource, CaptureCancellation, EnvironmentSnapshot,
    ResolvedInput, ResolvedInputs, RunActor, RunnerDiskGate, StepFence, StepViewRoot,
};
use useful_runner_protocol::{
    AssignmentDecline, ExecutionSpecInvalidReason, ExecutionSpecV1RunnerProjection, RunControl,
    RunWaitEvent, RunnerUnableReason, TriggerDelivery, ValidationFacts,
    WorkflowTreeV1RunnerProjection,
};

use super::Sleeper;
use super::assignment::{RunEvent, materialization_failure_name};
use super::command_fence::CommandFence;
use super::run_inputs::PreparationDeadline;
use super::source::{self, MaterializationRequest, SourceCredentialBroker};
use super::step_credentials::StepCredentialSocket;
use super::workflow_git::WorkflowGitAuthority;
use super::workspace::WorkspaceReplay;
use crate::agent_login::CommandEnvironment;

mod activity;
mod command;
mod download;
mod exports;
mod record_delivery;
mod record_restore;
mod records;
mod resume_loop;
mod steps;
#[cfg(test)]
mod tests;

pub(super) use activity::{HeldRuns, RunActivity, RunPaths, RunRead};
pub(super) use download::{HttpTreeBroker, TreeBroker, is_safe_tree_path};
pub(super) use record_delivery::HttpRecordBroker;
use record_delivery::{Delivery, RecordBroker, Scope};
pub(super) use records::{TransportResult, TreeConclusion, published_path};
pub(super) use resume_loop::{DriveFailure, ReportSink, TreeEnd};

use command::{PublishFailure, RunLog, UsefulCommand};
use download::{TreeDownloadFailure, TreeRequest};
use resume_loop::ResumeIntervals;

const ROOT_WORKFLOW_FILE: &str = "workflow.yaml";
const RESOLUTION_FILE: &str = "resolution.json";
/// The flat binding kinds whose resolved provider ids the mirror uses.
const RESOLVED_KINDS: [&str; 2] = ["linear.team", "linear.state"];
/// The kinds of the `linear` integration's bindings whose resolved provider ids the mirror
/// uses, recorded under the member `linear`.
const RESOLVED_LINEAR_KINDS: [&str; 2] = ["team", "state"];

/// The executable a tree run supervises, or the one its workflow-Git helper runs: this
/// runner's own `useful` release.
pub(super) type UsefulExecutable = Arc<dyn Fn() -> std::io::Result<PathBuf> + Send + Sync>;

type RetainedWorkspaceCheck =
    Arc<dyn Fn(&Path, &Path, &[String]) -> useful_execution::RetainedWorkspace + Send + Sync>;

/// The disk a tree command reads and the work root's fence shared by both engines.
#[derive(Clone)]
pub(in crate::service) struct DiskStepGate {
    disk: RunnerDiskGate,
    step_fence_path: PathBuf,
    step_fence: Arc<StepFence>,
}

/// What the runner needs to execute published trees.
#[derive(Clone)]
pub(super) struct TreeRunDependencies {
    broker: Option<Arc<dyn TreeBroker>>,
    record_broker: Option<Arc<dyn RecordBroker>>,
    executable: UsefulExecutable,
    helper_executable: UsefulExecutable,
    retained_workspace_check: RetainedWorkspaceCheck,
    intervals: ResumeIntervals,
    command_bound: Duration,
    deliveries: Inbox<TriggerDelivery>,
    controls: Inbox<RunControl>,
    wait_events: Inbox<RunWaitEvent>,
    /// The fence each `useful` command of a run enters, which the clones
    /// share.
    fence: Arc<CommandFence>,
    /// The disk gate and step fence each `useful` command receives; none when the service
    /// runs no disk monitor or its minimum is 0.
    disk_gate: Option<DiskStepGate>,
    children_lock_path: Option<PathBuf>,
    step_view_roots: Vec<StepViewRoot>,
}

impl TreeRunDependencies {
    pub(super) fn new(broker: Option<Arc<dyn TreeBroker>>) -> Self {
        Self::with_retained_workspace_check(broker, Arc::new(retained_workspace_on_disk))
    }

    pub(super) fn with_retained_workspace_check(
        broker: Option<Arc<dyn TreeBroker>>,
        checker: RetainedWorkspaceCheck,
    ) -> Self {
        Self {
            broker,
            record_broker: None,
            executable: Arc::new(std::env::current_exe),
            helper_executable: Arc::new(std::env::current_exe),
            retained_workspace_check: checker,
            intervals: ResumeIntervals::default(),
            command_bound: command::SHORT_COMMAND_BOUND,
            deliveries: Inbox::default(),
            controls: Inbox::default(),
            wait_events: Inbox::default(),
            fence: CommandFence::new(),
            disk_gate: None,
            children_lock_path: None,
            step_view_roots: Vec::new(),
        }
    }

    pub(super) fn retained_workspace(
        &self,
        home: &Path,
        root: &Path,
        from: &[String],
    ) -> useful_execution::RetainedWorkspace {
        (self.retained_workspace_check)(home, root, from)
    }

    pub(super) fn with_record_broker(mut self, broker: Arc<dyn RecordBroker>) -> Self {
        self.record_broker = Some(broker);
        self
    }

    pub(super) fn with_children_lock(mut self, path: &Path) -> Self {
        self.children_lock_path = Some(path.to_owned());
        self
    }

    pub(super) fn with_step_view_roots(mut self, roots: Vec<StepViewRoot>) -> Self {
        self.step_view_roots = roots;
        self
    }

    pub(super) fn step_view_roots(&self) -> &[StepViewRoot] {
        &self.step_view_roots
    }

    /// The fence each `useful` command of a run, and each single-workflow execution,
    /// enters.
    pub(super) fn fence(&self) -> &Arc<CommandFence> {
        &self.fence
    }

    /// Gives each `useful` command the disk gate and the work root's step fence.
    pub(super) fn with_disk_gate(
        mut self,
        disk: RunnerDiskGate,
        step_fence_path: &Path,
    ) -> std::io::Result<Self> {
        self.disk_gate = Some(DiskStepGate {
            disk,
            step_fence_path: step_fence_path.to_owned(),
            step_fence: Arc::new(StepFence::open(step_fence_path)?),
        });
        Ok(self)
    }

    pub(super) fn step_fence(&self) -> Option<Arc<StepFence>> {
        self.disk_gate
            .as_ref()
            .map(|gate| Arc::clone(&gate.step_fence))
    }

    /// Queues `delivery` for the tree run of `assignment_id`, which applies it
    /// once.
    pub(super) fn deliver(&self, assignment_id: &str, delivery: TriggerDelivery) {
        self.deliveries.push(assignment_id, delivery);
    }

    /// Queues `control` for the tree run of `assignment_id`, which applies it
    /// once.
    pub(super) fn control(&self, assignment_id: &str, control: RunControl) {
        self.controls.push(assignment_id, control);
    }

    /// Queues a Cloud event for the wait of the assignment's tree run.
    pub(super) fn deliver_wait_event(&self, assignment_id: &str, event: RunWaitEvent) {
        self.wait_events.push(assignment_id, event);
    }

    /// Drops the deliveries and controls still queued for `assignment_id`, which has ended,
    /// so the runner keeps nothing of an ended assignment's for the life of its boot.
    pub(super) fn forget(&self, assignment_id: &str) {
        self.deliveries.forget(assignment_id);
        self.controls.forget(assignment_id);
        self.wait_events.forget(assignment_id);
    }

    /// The executable the workspace's workflow-Git helper runs in its internal helper
    /// mode.
    pub(super) fn helper_executable(&self) -> std::io::Result<PathBuf> {
        (self.helper_executable)()
    }

    /// Supervises `executable` in place of the running `useful` executable.
    #[cfg(test)]
    pub(super) fn with_executable(mut self, executable: PathBuf) -> Self {
        self.executable = Arc::new(move || Ok(executable.clone()));
        self
    }

    /// Runs the workflow-Git helper with `executable` in place of the running `useful`
    /// executable.
    #[cfg(test)]
    pub(super) fn with_helper_executable(mut self, executable: PathBuf) -> Self {
        self.helper_executable = Arc::new(move || Ok(executable.clone()));
        self
    }

    /// Re-evaluates held waits, and reads the record, at these intervals.
    #[cfg(test)]
    pub(super) fn with_resume_intervals(mut self, intervals: ResumeIntervals) -> Self {
        self.intervals = intervals;
        self
    }

    /// Abandons each short `useful` command once `bound` passes.
    #[cfg(test)]
    pub(super) fn with_command_bound(mut self, bound: Duration) -> Self {
        self.command_bound = bound;
        self
    }
}

fn retained_workspace_on_disk(
    home: &Path,
    root: &Path,
    from: &[String],
) -> useful_execution::RetainedWorkspace {
    command::only_entry(&home.join("workflows"))
        .and_then(|definition| command::only_entry(&definition.join("runs")))
        .and_then(|run| useful_execution::retained_tree_workspace(&run, root, from).ok())
        .unwrap_or(useful_execution::RetainedWorkspace::Unavailable)
}

/// An item the connection hands a tree run, by the id Cloud redelivers it under.
trait Inbound {
    fn id(&self) -> &str;
}

impl Inbound for TriggerDelivery {
    fn id(&self) -> &str {
        &self.delivery_id
    }
}

impl Inbound for RunWaitEvent {
    fn id(&self) -> &str {
        &self.delivery
    }
}

impl Inbound for RunControl {
    fn id(&self) -> &str {
        &self.control_id
    }
}

/// The trigger deliveries, or the controls, the connection received for each assignment the
/// runner holds and its tree run has not yet taken. Each assignment has a queue of its own,
/// so an item for one neither drops nor wakes another's.
#[derive(Clone)]
struct Inbox<T> {
    queues: Arc<Mutex<BTreeMap<String, Arc<AssignmentInbox<T>>>>>,
}

impl<T> Default for Inbox<T> {
    fn default() -> Self {
        Self {
            queues: Arc::default(),
        }
    }
}

impl<T: Inbound> Inbox<T> {
    fn push(&self, assignment_id: &str, item: T) {
        self.of(assignment_id).push(item);
    }

    /// The queue of `assignment_id`, made empty when it has none: an item can arrive
    /// before the assignment's tree run exists, and it is kept for that run.
    fn of(&self, assignment_id: &str) -> Arc<AssignmentInbox<T>> {
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(queues.entry(assignment_id.to_owned()).or_default())
    }

    /// Drops the queue of `assignment_id`, which has ended.
    fn forget(&self, assignment_id: &str) {
        self.queues
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(assignment_id);
    }
}

/// One assignment's trigger deliveries, or its controls, in arrival order and each id once.
struct AssignmentInbox<T> {
    queued: Mutex<VecDeque<T>>,
    arrived: Notify,
}

impl<T> Default for AssignmentInbox<T> {
    fn default() -> Self {
        Self {
            queued: Mutex::default(),
            arrived: Notify::new(),
        }
    }
}

impl<T: Inbound> AssignmentInbox<T> {
    fn push(&self, item: T) {
        {
            let mut queued = self.queued.lock().unwrap_or_else(PoisonError::into_inner);
            if queued.iter().any(|queued| queued.id() == item.id()) {
                return;
            }
            queued.push_back(item);
        }
        self.arrived.notify_one();
    }

    /// Takes the oldest item, leaving the rest queued if this item resumes the run.
    fn pop(&self) -> Option<T> {
        self.queued
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
    }

    /// Removes and returns the items queued.
    fn take(&self) -> Vec<T> {
        std::mem::take(&mut *self.queued.lock().unwrap_or_else(PoisonError::into_inner)).into()
    }

    /// Completes once an item has been queued since the last completion.
    async fn arrived(&self) {
        self.arrived.notified().await;
    }
}

/// How a created run meets the pending deliveries its offer carries.
enum PendingStop {
    /// The root is edge-scheduled, so its first step is a `workflow` step the runtime holds
    /// before: the run is created with a stop of the runner's own before that step in place
    /// of the start's own stop step `start`, which the runner puts back when it lifts its own.
    Held { start: Option<String> },
    /// The root is not edge-scheduled, so the runtime holds before none of its steps: the
    /// run is created with the start's own stop as named, which `create` refuses
    /// `step_not_holdable`, and no stop of the runner's, and the deliveries are applied once
    /// `create` returns, with no `stop`, `lift` or `resume`.
    Unheld,
}

/// The assignment's tree-run files, all under its private directory.
struct TreeLayout {
    record_files: PathBuf,
    tree: PathBuf,
    home: PathBuf,
    bindings: PathBuf,
    /// The origin a GitHub project's workspace checkout cloned, recorded when the runner
    /// installs its Git relay for it, which a continuation reinstalls for the same
    /// origin.
    origin: PathBuf,
    inputs: PathBuf,
    log: PathBuf,
    documents: PathBuf,
}

impl TreeLayout {
    fn under(private: &Path) -> Self {
        Self {
            record_files: private.join("tree-record-files"),
            tree: private.join("tree"),
            home: private.join("home"),
            bindings: private.join("bindings.json"),
            origin: private.join("tree-origin"),
            inputs: private.join("tree-inputs"),
            log: private.join("tree-run.log"),
            documents: private.join("tree-run.json"),
        }
    }
}

/// A run's activity, which publishes `log` as where the run's log is.
fn activity_logging_to(log: &Path) -> Arc<RunActivity> {
    let activity = RunActivity::new();
    activity.publish_log(log.to_owned());
    activity
}

/// The run-scoped home a tree run's assignment creates under its private directory: the
/// home an adopting attempt looks for in each earlier attempt of the run.
pub(super) fn tree_home(private: &Path) -> PathBuf {
    TreeLayout::under(private).home
}

/// Records in the assignment's private directory, beside the run-scoped home, the origin
/// its workspace checkout cloned and its Git relay serves: an attempt that adopts the run
/// clones nothing, and reinstalls the relay for this origin.
pub(super) fn record_origin(private: &Path, origin: &str) -> std::io::Result<()> {
    write_private(&TreeLayout::under(private).origin, origin.as_bytes())
}

/// The origin the attempt whose private directory is `private` recorded, or none when it
/// recorded none: its project is on GitLab, or an earlier release created the run.
pub(super) fn recorded_origin(private: &Path) -> std::io::Result<Option<Arc<str>>> {
    match std::fs::read_to_string(TreeLayout::under(private).origin) {
        Ok(origin) => Ok(Some(Arc::from(origin))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// How a tree run's first command starts it.
enum TreeStart {
    /// `useful workflow run create` with these arguments, the root workflow's first step,
    /// and, when the offer carries pending deliveries, how they meet the run: before that
    /// step, behind a stop of the runner's own, on an edge-scheduled root, or once `create`
    /// returns on any other.
    Create {
        arguments: Vec<OsString>,
        first: String,
        pending_stop: Option<PendingStop>,
    },
    /// The home's run, resumed from these steps, or, with none, from where its record
    /// stands.
    Adopt(Vec<String>),
    /// The record is fetched after Cloud starts the assignment and authorizes downloads.
    Handover {
        steps: Vec<String>,
        private: PathBuf,
        execution_root: PathBuf,
        tree: Box<WorkflowTreeV1RunnerProjection>,
    },
}

/// What a tree run takes from its assignment's offer: the assignment, under which the connection
/// queues its trigger deliveries and controls, the spec, for its cancellation grace, and the
/// deliveries the offer carried.
struct TreeOffer<'a> {
    attempt_id: &'a str,
    assignment_id: &'a str,
    execution_spec: &'a ExecutionSpecV1RunnerProjection,
    pending: &'a [TriggerDelivery],
}

/// A prepared tree run: published into its home and ready to `create`, or adopted from
/// the home an earlier attempt created.
pub(super) struct TreeRun {
    delivery: Option<Delivery>,
    cancellation: CancellationPolicy,
    assignment_stop: CaptureCancellation,
    shutdown: CaptureCancellation,
    sleeper: Arc<dyn Sleeper>,
    useful: UsefulCommand,
    start: TreeStart,
    runs: Option<PathBuf>,
    documents: PathBuf,
    intervals: ResumeIntervals,
    /// The trigger deliveries for the run's assignment.
    deliveries: Arc<AssignmentInbox<TriggerDelivery>>,
    /// The Cloud controls for the run's assignment; a wait whose rule source is `um` is
    /// evaluated again only once one is applied.
    controls: Arc<AssignmentInbox<RunControl>>,
    wait_events: Arc<AssignmentInbox<RunWaitEvent>>,
    /// The deliveries the offer carried, applied before the run's first step: after
    /// `create`, or before an adopted run's first command.
    pending: Vec<TriggerDelivery>,
    repair_workspace: Option<RepairWorkspace>,
}

pub(super) struct RepairSource {
    pub(super) broker: Arc<dyn SourceCredentialBroker>,
    pub(super) environment: EnvironmentSnapshot,
    pub(super) assignment_id: String,
    pub(super) request: MaterializationRequest,
    pub(super) relay: Option<WorkflowGitAuthority>,
}

#[derive(Clone)]
struct RepairWorkspace {
    workspace: WorkspaceReplay,
    source: Option<Arc<RepairSource>>,
}

impl RepairWorkspace {
    async fn replace(&self, signal: &CancellationSource) -> Result<PathBuf, &'static str> {
        struct CancelOnDrop(CaptureCancellation);

        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.cancel();
            }
        }

        let cancellation = CancelOnDrop(CaptureCancellation::default());
        let worker_cancellation = cancellation.0.clone();
        let replay = self.clone();
        let mut replaced = tokio::task::spawn_blocking(move || {
            replay
                .workspace
                .replace(&worker_cancellation, |checkout_root, private| {
                    let Some(source) = replay.source else {
                        return Ok(());
                    };
                    let checkout = source::checkout_for_repair(
                        source.broker.as_ref(),
                        &source.environment,
                        &source.assignment_id,
                        &source.request,
                        &worker_cancellation,
                        checkout_root,
                        private,
                    )
                    .map_err(materialization_failure_name)?;
                    match (&source.relay, checkout.relay_origin()) {
                        (Some(relay), Some(origin)) => relay
                            .configure_replacement(checkout_root, &origin, &worker_cancellation)
                            .map_err(|_| "repair_workflow_git_configuration_failed"),
                        (None, None) => Ok(()),
                        _ => Err("repair_source_origin_changed"),
                    }
                })?;
            Ok(replay.workspace.path())
        });
        tokio::select! {
            biased;
            _ = signal.wait_for_cancellation() => {
                cancellation.0.cancel();
                let _ = replaced.await;
                Err("repair_workspace_cancelled")
            }
            result = &mut replaced => result.map_err(|_| "repair_workspace_worker_failed")?,
        }
    }
}

impl TreeRun {
    /// The run `start` begins for `offer` in the home `useful` names, its runs under `runs`
    /// and the assignment's documents in `documents`.
    fn new(
        dependencies: &TreeRunDependencies,
        offer: &TreeOffer<'_>,
        sleeper: &Arc<dyn Sleeper>,
        useful: UsefulCommand,
        start: TreeStart,
        runs: Option<PathBuf>,
        layout: TreeLayout,
    ) -> Self {
        Self {
            assignment_stop: CaptureCancellation::default(),
            shutdown: CaptureCancellation::default(),
            cancellation: CancellationPolicy::new(
                CancellationSource::new(),
                Duration::from_secs(
                    offer
                        .execution_spec
                        .execution_limits
                        .cancellation_grace_seconds,
                ),
            ),
            delivery: dependencies.record_broker.as_ref().map(|broker| {
                Delivery::new(
                    Arc::clone(broker),
                    Scope::new(offer.assignment_id, offer.attempt_id),
                    layout.record_files,
                )
            }),
            sleeper: Arc::clone(sleeper),
            useful,
            start,
            runs,
            documents: layout.documents,
            intervals: dependencies.intervals,
            deliveries: dependencies.deliveries.of(offer.assignment_id),
            controls: dependencies.controls.of(offer.assignment_id),
            wait_events: dependencies.wait_events.of(offer.assignment_id),
            pending: offer.pending.to_vec(),
            repair_workspace: None,
        }
    }

    pub(super) fn with_repair_workspace(
        mut self,
        workspace: WorkspaceReplay,
        source: Option<RepairSource>,
    ) -> Self {
        self.repair_workspace = Some(RepairWorkspace {
            workspace,
            source: source.map(Arc::new),
        });
        self
    }

    pub(super) fn record_delivery(&self) -> record_delivery::Summary {
        self.delivery
            .as_ref()
            .map(Delivery::summary)
            .unwrap_or_default()
    }

    pub(super) fn record_shutdown_deadline(&self) -> Option<watch::Sender<Option<TokioInstant>>> {
        self.delivery
            .as_ref()
            .map(|delivery| delivery.shutdown_deadline.clone())
    }

    pub(super) fn assignment_stop(&self) -> &CaptureCancellation {
        &self.assignment_stop
    }

    pub(super) fn shutdown(&self) -> &CaptureCancellation {
        &self.shutdown
    }

    pub(super) fn cancellation(&self) -> &CancellationPolicy {
        &self.cancellation
    }

    /// Whether the run is working, which the assignment manager shares with it so
    /// agent-login setup and the offer rule can read it.
    pub(super) fn activity(&self) -> &Arc<RunActivity> {
        &self.useful.activity
    }

    /// Runs `useful workflow run create`, or adopts the home's run, and resumes the run until its
    /// record reads `exited` or the assignment's cancellation ends it, applying the cancellation
    /// to each process and each trigger delivery and control to the run, and queuing each new
    /// root progress and step report and each application through `reports`. The loop's future is
    /// boxed so it does not enlarge the job's stack frame, which in a debug build holds the tree
    /// job's future before boxing it. The run is working again once the loop returns or is
    /// dropped, whatever ended it, so its release and report count as work.
    pub(super) async fn drive(
        &self,
        run_event: &RunEvent,
        reports: ReportSink<'_>,
    ) -> Result<TreeEnd, DriveFailure> {
        let _working = self.activity().working_at_end();
        Box::pin(resume_loop::drive(self, run_event, reports)).await
    }
}

/// The identity a tree run's preparation acts for.
pub(super) struct TreePreparation<'a> {
    pub(super) attempt_id: &'a str,
    pub(super) assignment_id: &'a str,
    pub(super) actor: &'a RunActor,
    pub(super) execution_spec: &'a ExecutionSpecV1RunnerProjection,
    pub(super) tree: &'a WorkflowTreeV1RunnerProjection,
    pub(super) private: &'a Path,
    pub(super) workspace: &'a Path,
    pub(super) environment: &'a CommandEnvironment,
    pub(super) deadline: PreparationDeadline,
    pub(super) cancellation: &'a CaptureCancellation,
    pub(super) sleeper: Arc<dyn Sleeper>,
}

pub(super) enum PreparationStart<'a> {
    Create(ResolvedInputs),
    Handover(&'a [String]),
}

/// Downloads and verifies the tree and stages its bindings on the calling blocking
/// worker. A handover publishes after its record arrives. A fresh run also stages
/// its inputs and publishes here. A publish that refuses the tree declines the assignment
/// `workflow_source_invalid` (cause `workflow_tree_publication_refused`) with the validation
/// facts its report gives, the path only when it is one of the offered tree's files; a
/// published digest other than the spec's declines it `workflow_source_digest_mismatch`
/// (cause `workflow_tree_digest_mismatch`). Once the digest is verified, a fresh run's
/// assignment admitted in `cloud` is checked against the providers the published files call
/// for, and declined as the check says before anything is created. A handover is not
/// checked: it publishes once it has started, when nothing can decline it.
pub(super) fn prepare(
    dependencies: &TreeRunDependencies,
    preparation: &TreePreparation<'_>,
    start: PreparationStart<'_>,
) -> Result<TreeRun, AssignmentDecline> {
    let layout = TreeLayout::under(preparation.private);
    let broker = dependencies.broker.as_deref().ok_or_else(|| {
        AssignmentDecline::RunnerUnable(RunnerUnableReason::SourceServiceUnavailable).diagnosed(
            "workflow_tree_download",
            "workflow_tree_service_unavailable",
        )
    })?;
    download::download_tree(
        broker,
        TreeRequest {
            assignment_id: preparation.assignment_id,
            execution_spec_id: &preparation.execution_spec.execution_spec_id,
            digest: &preparation.tree.digest,
        },
        preparation.tree,
        &layout.tree,
        preparation.cancellation,
        preparation.deadline,
    )
    .map_err(download_decline)?;
    (|| {
        DirBuilder::new().mode(0o700).create(&layout.home)?;
        write_private(
            &layout.bindings,
            &serde_json::to_vec(&preparation.tree.bindings).map_err(std::io::Error::other)?,
        )
    })()
    .map_err(|_| environment_decline("workflow_tree_publication"))?;
    let useful = UsefulCommand {
        executable: (dependencies.executable)()
            .map_err(|_| environment_decline("workflow_tree_publication"))?,
        environment: preparation.environment.for_runner_workflow(),
        step_credentials: bind_step_credentials(preparation.private, preparation.environment)?,
        step_view_roots: dependencies.step_view_roots.clone(),
        activity: activity_logging_to(&layout.log),
        home: layout.home.clone(),
        log: RunLog::new(layout.log.clone()),
        sleeper: Arc::clone(&preparation.sleeper),
        bound: dependencies.command_bound,
        fence: Arc::clone(&dependencies.fence),
        disk_gate: dependencies.disk_gate.clone(),
        children_lock_path: dependencies.children_lock_path.clone(),
    };
    let (start, runs) = match start {
        PreparationStart::Create(inputs) => {
            let staged = stage_inputs(&layout.inputs, &inputs)
                .map_err(|_| environment_decline("workflow_tree_publication"))?;
            let (start, runs) = prepare_create(preparation, &useful, &layout, staged)?;
            (start, Some(runs))
        }
        PreparationStart::Handover(steps) => (
            TreeStart::Handover {
                steps: steps.to_vec(),
                private: preparation.private.to_owned(),
                execution_root: preparation.workspace.to_owned(),
                tree: Box::new(preparation.tree.clone()),
            },
            None,
        ),
    };
    Ok(TreeRun::new(
        dependencies,
        &TreeOffer {
            attempt_id: preparation.attempt_id,
            assignment_id: preparation.assignment_id,
            execution_spec: preparation.execution_spec,
            pending: &preparation.tree.pending_deliveries,
        },
        &preparation.sleeper,
        useful,
        start,
        runs,
        layout,
    ))
}

fn prepare_create(
    preparation: &TreePreparation<'_>,
    useful: &UsefulCommand,
    layout: &TreeLayout,
    staged: Vec<OsString>,
) -> Result<(TreeStart, PathBuf), AssignmentDecline> {
    let fenced = || {
        AssignmentDecline::RunnerUnable(RunnerUnableReason::SourceServiceUnavailable)
            .diagnosed("workflow_tree_publication", "assignment_fenced")
    };
    if preparation.cancellation.is_cancelled() {
        return Err(fenced());
    }
    let published = command::publish(
        useful,
        &layout.tree,
        &layout.bindings,
        preparation.cancellation,
        preparation.deadline,
    )
    .map_err(|failure| match failure {
        PublishFailure::Launch => environment_decline("workflow_tree_publication"),
        PublishFailure::Refused(report) => {
            let path = report
                .path
                .as_deref()
                .filter(|path| preparation.tree.files.iter().any(|file| file.path == *path));
            AssignmentDecline::ExecutionSpecInvalid(
                ExecutionSpecInvalidReason::WorkflowSourceInvalid,
            )
            .diagnosed(
                "workflow_tree_publication",
                "workflow_tree_publication_refused",
            )
            .with_validation_facts(ValidationFacts::new(
                report.code.as_deref(),
                report.location.as_deref(),
                path,
                report.step.as_deref(),
            ))
        }
        PublishFailure::Abandoned if preparation.cancellation.is_cancelled() => fenced(),
        PublishFailure::Abandoned => {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::ExecutionEnvironmentUnavailable)
                .diagnosed(
                    "workflow_tree_publication",
                    "workflow_tree_publication_abandoned",
                )
        }
    })?;
    if published.digest != preparation.tree.digest {
        return Err(AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch,
        )
        .diagnosed("workflow_tree_publication", "workflow_tree_digest_mismatch"));
    }
    let definition = layout.home.join("workflows").join(&published.definition);
    write_resolution(
        &definition,
        published.revision,
        &preparation.tree.resolution,
    )
    .map_err(|_| environment_decline("workflow_tree_publication"))?;
    let runs = definition.join("runs");
    let FirstStep {
        step: first,
        edge_scheduled,
    } = first_step(&layout.tree, &preparation.tree.workflow_path)?;
    let pending_stop = (!preparation.tree.pending_deliveries.is_empty()).then(|| {
        if edge_scheduled {
            PendingStop::Held {
                start: preparation.tree.stop_before.clone(),
            }
        } else {
            PendingStop::Unheld
        }
    });
    let stop_before = match pending_stop {
        Some(PendingStop::Held { .. }) => Some(&first),
        Some(PendingStop::Unheld) | None => preparation.tree.stop_before.as_ref(),
    };
    let create_arguments = create_arguments(
        &published.definition,
        preparation.execution_spec,
        preparation.tree,
        preparation.actor,
        preparation.workspace,
        staged,
        stop_before,
    );
    Ok((
        TreeStart::Create {
            arguments: create_arguments,
            first,
            pending_stop,
        },
        runs,
    ))
}

/// What a tree run's adoption acts for: the run-scoped home the attempt that created the
/// run left, and the adopting assignment's own id, private directory, environment, spec,
/// sleeper, named steps and the trigger deliveries its offer carried.
pub(super) struct TreeAdoption<'a> {
    pub(super) attempt_id: &'a str,
    pub(super) assignment_id: &'a str,
    pub(super) home: &'a Path,
    pub(super) private: &'a Path,
    pub(super) environment: &'a CommandEnvironment,
    pub(super) execution_spec: &'a ExecutionSpecV1RunnerProjection,
    pub(super) sleeper: Arc<dyn Sleeper>,
    pub(super) steps: &'a [String],
    pub(super) pending_deliveries: &'a [TriggerDelivery],
}

/// Adopts the run in `adoption.home`, on the calling blocking worker: its runs are those
/// of the home's only definition, which must hold exactly one run, or the offer is
/// declined `retained_workspace_unavailable`. Its commands run with the environment the
/// adopting attempt's offer builds when each starts and that home as `USEFUL_HOME`, their
/// output in the adopting assignment's own log and documents; the runner itself writes
/// nothing in the home.
pub(super) fn adopt(
    dependencies: &TreeRunDependencies,
    adoption: &TreeAdoption<'_>,
) -> Result<TreeRun, AssignmentDecline> {
    let runs = command::only_entry(&adoption.home.join("workflows"))
        .map(|definition| definition.join("runs"))
        .filter(|runs| command::only_entry(runs).is_some())
        .ok_or_else(|| {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::RetainedWorkspaceUnavailable)
                .diagnosed("workflow_tree_adoption", "tree_run_directory_unavailable")
        })?;
    let layout = TreeLayout::under(adoption.private);
    let useful = UsefulCommand {
        executable: (dependencies.executable)()
            .map_err(|_| environment_decline("workflow_tree_adoption"))?,
        environment: adoption.environment.for_runner_workflow(),
        step_credentials: bind_step_credentials(adoption.private, adoption.environment)?,
        step_view_roots: dependencies.step_view_roots.clone(),
        activity: activity_logging_to(&layout.log),
        home: adoption.home.to_owned(),
        log: RunLog::new(layout.log.clone()),
        sleeper: Arc::clone(&adoption.sleeper),
        bound: dependencies.command_bound,
        fence: Arc::clone(&dependencies.fence),
        disk_gate: dependencies.disk_gate.clone(),
        children_lock_path: dependencies.children_lock_path.clone(),
    };
    Ok(TreeRun::new(
        dependencies,
        &TreeOffer {
            attempt_id: adoption.attempt_id,
            assignment_id: adoption.assignment_id,
            execution_spec: adoption.execution_spec,
            pending: adoption.pending_deliveries,
        },
        &adoption.sleeper,
        useful,
        TreeStart::Adopt(adoption.steps.to_vec()),
        Some(runs),
        layout,
    ))
}

fn bind_step_credentials(
    private: &Path,
    environment: &CommandEnvironment,
) -> Result<Option<Arc<StepCredentialSocket>>, AssignmentDecline> {
    environment
        .step_resolver()
        .map(|resolver| StepCredentialSocket::bind(private, resolver).map(Arc::new))
        .transpose()
        .map_err(|_| {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::ExecutionEnvironmentUnavailable)
                .diagnosed("step_credentials", "step_credentials_socket_unavailable")
        })
}

/// The first step, in document order, of a tree's root workflow, and whether the root is
/// edge-scheduled.
struct FirstStep {
    step: String,
    /// The root's steps are `workflow` steps, the only steps the runtime holds
    /// before; a root is all `workflow` steps or has none.
    edge_scheduled: bool,
}

/// The first step of the tree's workflow at `workflow_path`: on an edge-scheduled root a run
/// with pending deliveries stops before it, earlier than any step the start names, and a
/// refused `create` names it as the step that did not start.
fn first_step(tree: &Path, workflow_path: &str) -> Result<FirstStep, AssignmentDecline> {
    useful_execution::resolve_workflow_file(tree, &tree.join(workflow_path))
        .ok()
        .and_then(|workflow| {
            Some(FirstStep {
                step: workflow.definition.source_order.first().cloned()?,
                edge_scheduled: matches!(
                    workflow.definition.scheduling,
                    useful_execution::Scheduling::Edges { .. }
                ),
            })
        })
        .ok_or_else(|| {
            AssignmentDecline::ExecutionSpecInvalid(
                ExecutionSpecInvalidReason::WorkflowSourceInvalid,
            )
            .diagnosed(
                "workflow_tree_publication",
                "workflow_tree_first_step_unavailable",
            )
        })
}

/// The revision's `resolution.json`: each flat `linear.team` and `linear.state` key the
/// spec's resolution gives an id and, under the member `linear`, each `team` and `state`
/// binding of the `linear` integration's entry it gives one, each as exactly `{id, name}`. A
/// member of the resolution is a flat entry exactly when its `kind` is a string; any other
/// is an integration's entry keyed by its id. A binding resolved without a display name is
/// named by its bound value; one without an id is left out, so the mirror reports it
/// `mirror_state_unknown` when it writes that state. An integration's `account`, and every
/// other integration's entry, are not written: the store refuses a record holding anything
/// but these.
fn resolution_record(resolution: &serde_json::Value) -> serde_json::Value {
    let linear = useful_execution::IntegrationProvider::Linear.as_str();
    let mut record = serde_json::Map::new();
    for (key, resolved) in resolution.as_object().into_iter().flatten() {
        let entry = match resolved["kind"].as_str() {
            Some(kind) if RESOLVED_KINDS.contains(&kind) => resolved_entry(resolved),
            Some(_) => None,
            None if key == linear => linear_bindings(resolved),
            None => None,
        };
        if let Some(entry) = entry {
            record.insert(key.clone(), entry);
        }
    }
    serde_json::Value::Object(record)
}

/// The `linear` integration entry's `team` and `state` bindings that have an id, as name to
/// `{id, name}`, or none when no binding has one.
fn linear_bindings(entry: &serde_json::Value) -> Option<serde_json::Value> {
    let bindings: serde_json::Map<_, _> = entry["bindings"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, binding)| {
            binding["kind"]
                .as_str()
                .is_some_and(|kind| RESOLVED_LINEAR_KINDS.contains(&kind))
        })
        .filter_map(|(name, binding)| Some((name.clone(), resolved_entry(binding)?)))
        .collect();
    (!bindings.is_empty()).then_some(serde_json::Value::Object(bindings))
}

/// A resolved binding's `{id, name}`, named by its bound value when it has no display name,
/// or none when it has no id.
fn resolved_entry(resolved: &serde_json::Value) -> Option<serde_json::Value> {
    let id = resolved["id"].as_str().filter(|id| !id.is_empty())?;
    let name = [&resolved["name"], &resolved["value"]]
        .into_iter()
        .find_map(|name| name.as_str().filter(|name| !name.is_empty()))?;
    Some(serde_json::json!({ "id": id, "name": name }))
}

/// `useful workflow run create` for the run: the run inputs, actor, start's owner, stop step,
/// Cloud run page as `external.url`, and pinned source as the engine path derives it.
/// The stop step is the start's own as named, which the runtime refuses when it cannot hold
/// before it, or, on an edge-scheduled root with pending deliveries, the runner's own before
/// the first step.
fn create_arguments(
    definition: &str,
    execution_spec: &ExecutionSpecV1RunnerProjection,
    tree: &WorkflowTreeV1RunnerProjection,
    actor: &RunActor,
    workspace: &Path,
    inputs: Vec<OsString>,
    stop_before: Option<&String>,
) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = vec![
        "workflow".into(),
        "run".into(),
        "create".into(),
        definition.into(),
        "--execution-root".into(),
        workspace.into(),
        "--max-parallel".into(),
        execution_spec
            .execution_limits
            .maximum_parallel_steps
            .to_string()
            .into(),
    ];
    if tree.workflow_path != ROOT_WORKFLOW_FILE {
        arguments.extend(["--workflow".into(), tree.workflow_path.clone().into()]);
    }
    arguments.extend(inputs);
    // One argument, so an owner whose name begins with `-` is not read as a flag.
    if let Some(owner) = &tree.owner {
        arguments.push(format!("--owner={owner}").into());
    }
    match actor {
        RunActor::None => {}
        RunActor::App => arguments.extend(["--actor".into(), "kind=app".into()]),
        RunActor::Member { id, name, .. } => {
            arguments.extend([
                "--actor".into(),
                "kind=member".into(),
                "--actor".into(),
                format!("id={id}").into(),
            ]);
            if let Some(name) = name {
                arguments.extend(["--actor".into(), format!("name={name}").into()]);
            }
        }
    }
    if let Some(url) = &tree.run_url {
        arguments.extend(["--external".into(), format!("url={url}").into()]);
    }
    // Each value inside its name's argument, so a branch that begins with `-` is not read
    // as a flag.
    if let Some(source) = super::assignment::source_revision(execution_spec) {
        let mut names = vec![("commit", source.commit_oid())];
        names.extend(source.branch().map(|branch| ("branch", branch)));
        for (name, value) in names {
            arguments.extend(["--source-revision".into(), format!("{name}={value}").into()]);
        }
    }
    if let Some(step) = stop_before {
        arguments.extend(["--pause-before".into(), step.into()]);
    }
    arguments.push("--json".into());
    arguments
}

/// Writes each materialized run input to a private file and returns the `--input-*`
/// arguments that supply it.
fn stage_inputs(directory: &Path, inputs: &ResolvedInputs) -> std::io::Result<Vec<OsString>> {
    DirBuilder::new().mode(0o700).create(directory)?;
    let mut arguments = Vec::new();
    for (index, (name, input)) in inputs.values().iter().enumerate() {
        let file = |member: usize, bytes: &[u8]| -> std::io::Result<OsString> {
            let path = directory.join(format!("{index:03}-{member:03}"));
            write_private(&path, bytes)?;
            Ok(path.into_os_string())
        };
        match input {
            ResolvedInput::Text(text) => arguments.extend([
                "--input-text-file".into(),
                name.into(),
                file(0, text.as_bytes())?,
            ]),
            ResolvedInput::Json(json) => arguments.extend([
                "--input-json-file".into(),
                name.into(),
                file(0, json.source())?,
            ]),
            ResolvedInput::File(value) => arguments.extend([
                "--input-file".into(),
                name.into(),
                value.media_type().into(),
                file(0, value.bytes())?,
            ]),
            ResolvedInput::Attachments(members) if members.is_empty() => {
                arguments.extend(["--input-attachments-empty".into(), name.into()]);
            }
            ResolvedInput::Attachments(members) => {
                for (member, attachment) in members.iter().enumerate() {
                    arguments.extend([
                        "--input-attachment".into(),
                        name.into(),
                        attachment.media_type().into(),
                        file(member, attachment.bytes())?,
                    ]);
                }
            }
        }
    }
    Ok(arguments)
}

fn write_resolution(
    definition: &Path,
    revision: u64,
    resolution: &serde_json::Value,
) -> std::io::Result<()> {
    write_private(
        &definition
            .join("revisions")
            .join(revision.to_string())
            .join(RESOLUTION_FILE),
        &serde_json::to_vec(&resolution_record(resolution))?,
    )
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = crate::enrollment::create_new_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn environment_decline(stage: &'static str) -> AssignmentDecline {
    AssignmentDecline::RunnerUnable(RunnerUnableReason::ExecutionEnvironmentUnavailable)
        .diagnosed(stage, "execution_root_unavailable")
}

fn download_decline(failure: TreeDownloadFailure) -> AssignmentDecline {
    let decline = match failure {
        TreeDownloadFailure::Unavailable
        | TreeDownloadFailure::Fenced
        | TreeDownloadFailure::InvalidResponse => {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::SourceServiceUnavailable)
        }
        TreeDownloadFailure::ContentMismatch => AssignmentDecline::ExecutionSpecInvalid(
            ExecutionSpecInvalidReason::WorkflowSourceDigestMismatch,
        ),
        TreeDownloadFailure::Environment => {
            AssignmentDecline::RunnerUnable(RunnerUnableReason::ExecutionEnvironmentUnavailable)
        }
    };
    decline.diagnosed("workflow_tree_download", failure.cause())
}
