//! The `useful` commands a tree run supervises: `useful workflow definition publish` into the
//! run-scoped home, `useful workflow run create` and `useful workflow run resume` under the
//! assignment, `useful workflow run cancel` when the assignment is cancelled, and
//! `useful workflow run event` for each trigger delivery, with `useful workflow run pause` and
//! `unpause` once the offer's deliveries are applied, and the `useful workflow run` control
//! command each Cloud control names. Each runs with the daemon's environment whole, with the
//! agent logins the runner holds when the command starts and the grant token variables of the
//! assignment's admission, and `USEFUL_HOME` set to the run-scoped home; the runtime's own
//! admission applies the root's passthrough to each step, so no step sees a runner-private
//! name.
//!
//! Each starts a new session with its own process group, killed when the runner abandons the
//! command or dies. Its stderr, with the stdout the runner reads back, goes to the run's log, which
//! keeps at most `MAXIMUM_LOG_BYTES` and then ends with one `LOG_TRUNCATED` line. Every command but
//! `create`, `resume` and `retry`, which run the workflow, is short: it is abandoned once
//! `SHORT_COMMAND_BOUND` passes, an `event` or a control command also at the assignment's
//! cancellation, and the publication at the preparation's cancellation or deadline.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process_group};
use tokio::io::AsyncReadExt as _;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use super::super::Sleeper;
use super::super::command_fence::{CommandFence, FenceEntry};
use super::super::run_inputs::PreparationDeadline;
use super::DiskStepGate;
use super::activity::{CommandInFlight, RunActivity};
use super::records::{RecordState, read_record};
use crate::agent_login::CommandEnvironment;
use serde_json::Value;
use useful_execution::{
    CONTROL_ANSWER, CONTROL_APPROVE, CONTROL_HAND_BACK, CONTROL_LIFT, CONTROL_RETRY,
    CancellationReason, CancellationSource, CaptureCancellation, ControlEvent,
    LocalRunDirectoryError, RUNNER_CHILDREN_LOCK_ENVIRONMENT, RUNNER_DISK_GATE_ENVIRONMENT,
    RUNNER_STEP_FENCE_ENVIRONMENT, StepViewRoot, StoppedChildGuard, WITHDRAWN_OUTCOME,
    mark_owner_liveness_pipe, start_in_new_session, wait_identity,
};
use useful_runner_protocol::{
    RunControlAction, RunControlAnswer, RunControlOutcome, RunWaitEvent, RunWaitEventOutcome,
    TriggerDelivery, TriggerDeliveryAction, TriggerDeliveryApplication, TriggerDeliveryOutcome,
    TriggerIssueObservation,
};
use useful_support::is_diagnostic_slug;

/// The longest a short `useful` command (the publication, an `event`, a control command, the
/// start's stop and lift, or `cancel`) may run before the runner abandons it and kills its
/// process group. Each records one thing and returns, so a minute is ample.
pub(super) const SHORT_COMMAND_BOUND: Duration = Duration::from_secs(60);
/// The most command output the run's log keeps.
pub(super) const MAXIMUM_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// The line that ends a log that reached `MAXIMUM_LOG_BYTES`; later output is dropped.
pub(super) const LOG_TRUNCATED: &[u8] =
    b"\n[tree-run.log reached 64 MiB; later output is dropped]\n";
/// How long a command's stderr is still copied to the log after the command ends, for a
/// descendant that holds it open.
const LOG_DRAIN: Duration = Duration::from_secs(1);
/// The most of a command's stderr copied to the log in one write.
const LOG_CHUNK_BYTES: usize = 64 * 1024;
/// The most of a supervised command's stdout read back for its last document.
const MAXIMUM_CAPTURED_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;
const PUBLISH_OUTPUT_LIMIT: u64 = 1024 * 1024;
const RUN_DIRECTORY_POLL: Duration = Duration::from_millis(50);
/// The code an application reports when `useful workflow run event` could not be run or
/// answered with no document it could report.
const EVENT_COMMAND_FAILED: &str = "event_command_failed";
const DELIVER_COMMAND_FAILED: &str = "deliver_command_failed";
/// The reason the start's own stop is recorded with when the runner puts it back.
const START_STOP_REASON: &str = "The start trigger's stopBefore";
/// The reason a Cloud `stop` that gives none is recorded with; the local command needs one.
const CLOUD_STOP_REASON: &str = "Stopped by a Cloud control";
/// The code a control's application reports when its command could not be run or answered
/// with no document it could report.
const CONTROL_COMMAND_FAILED: &str = "control_command_failed";
/// The cause a tree run ends with when the start's own stop or the runner's lift was not
/// recorded, and the code the run's log names beside its class.
pub(in crate::service) const PENDING_STOP_UNLIFTED: &str = "tree_run_pending_stop_unlifted";
/// The outcome of a control recorded for the run: what a `retry` that printed no outcome
/// reports once its control is recorded, and what a withdrawal of a run a live process holds
/// answers.
pub(in crate::service) const RECORDED: &str = "recorded";
/// The code the run's log names when the runner's second withdrawal of a run left waiting
/// did not end it.
const WITHDRAWAL_UNFINISHED: &str = "tree_run_withdrawal_unfinished";
/// The most of a control command's stdout read back for its last document.
const CONTROL_OUTPUT_LIMIT: u64 = 1024 * 1024;
/// The longest `actionOutcome` the protocol carries, in characters.
const MAXIMUM_ACTION_OUTCOME_CHARACTERS: usize = 64;
/// The longest provider value an observation reports, as the protocol bounds it.
const MAXIMUM_OBSERVED_ID_BYTES: usize = 255;
const MAXIMUM_OBSERVED_TIME_BYTES: usize = 64;

/// A `useful` command line in the run-scoped home, its output appended to the run's log, each
/// short one abandoned once `bound` passes on `sleeper`.
#[derive(Clone)]
pub(in crate::service) struct UsefulCommand {
    pub(in crate::service) executable: PathBuf,
    /// What each command's environment is built from when it starts.
    pub(in crate::service) environment: CommandEnvironment,
    /// The private resolver held for this tree run.
    pub(in crate::service) step_credentials: Option<Arc<super::StepCredentialSocket>>,
    /// The runner-private directories that the tree runtime covers for each step.
    pub(in crate::service) step_view_roots: Vec<StepViewRoot>,
    /// The run's activity, which counts each command in flight and which a setup's install
    /// or removal holds, so no command starts during one.
    pub(in crate::service) activity: Arc<RunActivity>,
    /// The runner's command fence, which each command enters once its run's activity lets it
    /// start, so none starts while a holder holds it.
    pub(in crate::service) fence: Arc<CommandFence>,
    pub(in crate::service) home: PathBuf,
    pub(in crate::service) log: RunLog,
    pub(in crate::service) sleeper: Arc<dyn Sleeper>,
    pub(in crate::service) bound: Duration,
    /// The disk gate and step fence each command is given; with none both variables are
    /// removed from what the environment offers.
    pub(in crate::service) disk_gate: Option<DiskStepGate>,
    pub(in crate::service) children_lock_path: Option<PathBuf>,
}

impl UsefulCommand {
    /// Spawns `arguments` in its own process group, stdout to `stdout` and stderr copied to
    /// the log, with the environment built now: once no agent-login install or removal holds
    /// the run's activity, which then counts the command in flight until its child is
    /// dropped, and then once it has entered the runner's command fence, in which it stays
    /// until its child is dropped. The group is killed if the child is dropped before it is
    /// reaped.
    async fn spawn(
        &self,
        arguments: impl IntoIterator<Item = impl AsRef<OsStr>>,
        stdout: Stdio,
    ) -> io::Result<(SupervisedChild, LogPump)> {
        let arguments = arguments
            .into_iter()
            .map(|argument| argument.as_ref().to_owned())
            .collect::<Vec<_>>();
        let useful = self.clone();
        // The activity and command fences travel with the blocking launch. If the caller is
        // cancelled before launch returns, dropping the result also drops its supervision.
        let mut child = tokio::task::spawn_blocking(move || {
            let in_flight = useful.activity.start_command();
            let entry = useful.fence.enter();
            // The log exists once a command has run, whether or not it wrote anything.
            drop(useful.log.open()?);
            let process = useful.spawn_process(&arguments, stdout)?;
            Ok::<_, io::Error>(SupervisedChild {
                process,
                _in_flight: in_flight,
                _entry: entry,
            })
        })
        .await
        .map_err(io::Error::other)??;
        let pump = LogPump::start(child.process.take_stderr(), self.log.clone());
        Ok((child, pump))
    }

    fn spawn_process(
        &self,
        arguments: &[OsString],
        stdout: Stdio,
    ) -> io::Result<SupervisedProcess> {
        let mut variables = self.environment.build().variables().clone();
        // The daemon's environment is offered whole, so clear both variables when the
        // service runs without a gate.
        if let Some(gate) = &self.disk_gate {
            variables.insert(
                RUNNER_DISK_GATE_ENVIRONMENT.into(),
                gate.disk.environment_value(),
            );
            variables.insert(
                RUNNER_STEP_FENCE_ENVIRONMENT.into(),
                gate.step_fence_path.clone().into_os_string(),
            );
        } else {
            variables.remove(OsStr::new(RUNNER_DISK_GATE_ENVIRONMENT));
            variables.remove(OsStr::new(RUNNER_STEP_FENCE_ENVIRONMENT));
        }
        let socket_name = super::super::step_credentials::SOCKET_ENVIRONMENT;
        if let Some(socket) = &self.step_credentials {
            variables.insert(socket_name.into(), socket.address().into());
        } else {
            variables.remove(OsStr::new(socket_name));
        }
        let view_name = useful_execution::STEP_VIEW_ROOTS_ENVIRONMENT;
        if self.step_view_roots.is_empty() {
            variables.remove(OsStr::new(view_name));
        } else {
            let roots = serde_json::to_string(&self.step_view_roots).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("encode step view roots: {error}"),
                )
            })?;
            variables.insert(view_name.into(), roots.into());
        }
        variables.insert("USEFUL_HOME".into(), self.home.clone().into_os_string());

        if let Some(path) = &self.children_lock_path {
            variables.insert(
                RUNNER_CHILDREN_LOCK_ENVIRONMENT.into(),
                path.clone().into_os_string(),
            );
            let environment = variables.into_iter().collect::<Vec<_>>();
            StoppedChildGuard::spawn_released_command(
                &self.executable,
                arguments,
                &environment,
                path,
                stdout,
            )
            .map(SupervisedProcess::Guarded)
        } else {
            variables.remove(OsStr::new(RUNNER_CHILDREN_LOCK_ENVIRONMENT));
            DirectChild::spawn(&self.executable, arguments, variables, stdout)
                .map(SupervisedProcess::Direct)
        }
    }
}

/// The run's log, `tree-run.log`: each command's stderr as it writes it and the stdout the
/// runner reads back, kept up to `MAXIMUM_LOG_BYTES` and then ended with one `LOG_TRUNCATED`
/// line, after which output is dropped.
#[derive(Clone)]
pub(in crate::service) struct RunLog {
    path: PathBuf,
    /// Serializes appends, so commands running beside each other end the log once.
    gate: Arc<Mutex<()>>,
    /// Set once the log has ended, so later output is dropped without opening it.
    ended: Arc<AtomicBool>,
}

impl RunLog {
    pub(in crate::service) fn new(path: PathBuf) -> Self {
        Self {
            path,
            gate: Arc::default(),
            ended: Arc::default(),
        }
    }

    fn open(&self) -> io::Result<File> {
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
    }

    fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// Appends `bytes` while the log is under its cap, ending it with `LOG_TRUNCATED` at the
    /// first byte past the cap; on the calling blocking worker.
    fn append(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() || self.has_ended() {
            return Ok(());
        }
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let mut file = self.open()?;
        let length = file.metadata()?.len();
        // Past the cap, the log already ends with its truncation line.
        if length > MAXIMUM_LOG_BYTES {
            self.ended.store(true, Ordering::Release);
            return Ok(());
        }
        let room = usize::try_from(MAXIMUM_LOG_BYTES - length).unwrap_or(usize::MAX);
        match bytes.get(..room) {
            Some(kept) if kept.len() < bytes.len() => {
                file.write_all(kept)?;
                file.write_all(LOG_TRUNCATED)?;
                self.ended.store(true, Ordering::Release);
                Ok(())
            }
            _ => file.write_all(bytes),
        }
    }
}

/// The task copying a command's stderr into the run's log until it closes, reading on past
/// the cap so the command never blocks on a full pipe; aborted when dropped.
struct LogPump(tokio::task::JoinHandle<()>);

impl LogPump {
    fn start(stderr: Option<ChildStderr>, log: RunLog) -> Self {
        Self(tokio::spawn(async move {
            let Some(mut stderr) = stderr else {
                return;
            };
            let mut buffer = vec![0; LOG_CHUNK_BYTES];
            loop {
                let read = match stderr.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                if log.has_ended() {
                    continue;
                }
                let (chunk, log) = (buffer[..read].to_vec(), log.clone());
                // A log that cannot be written loses this output; the command goes on.
                let _ = tokio::task::spawn_blocking(move || log.append(&chunk)).await;
            }
        }))
    }

    /// Waits for the copy to reach the end of what the ended command wrote, at most
    /// `LOG_DRAIN`: a descendant can hold its stderr open past it.
    async fn drain(mut self, sleeper: &dyn Sleeper) {
        tokio::select! {
            _ = &mut self.0 => {}
            () = sleeper.sleep(LOG_DRAIN) => {}
        }
    }
}

impl Drop for LogPump {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Where a short command's stdout goes: a documents file, or a pipe of which at most this
/// many bytes are read back.
enum ShortOutput {
    File(File),
    Captured(u64),
}

/// How a short command ended.
enum ShortEnd {
    /// It exited with `status`, having printed `captured` to a captured stdout.
    Exited {
        status: ExitStatus,
        captured: Vec<u8>,
    },
    /// Its bound passed first; its process group was killed.
    TimedOut,
    /// The cancellation it ran under came first; its process group was killed.
    Abandoned,
}

/// Runs one short `useful` command line in its own process group until it exits, `bound`
/// passes or `abandon` completes; in the last two cases its group is killed.
async fn run_short(
    useful: &UsefulCommand,
    arguments: Vec<OsString>,
    output: ShortOutput,
    bound: Duration,
    abandon: impl Future<Output = ()>,
) -> io::Result<ShortEnd> {
    let (stdout, limit) = match output {
        ShortOutput::File(file) => (Stdio::from(file), None),
        ShortOutput::Captured(limit) => (Stdio::piped(), Some(limit)),
    };
    let (mut child, pump) = useful.spawn(&arguments, stdout).await?;
    let exited = async {
        let mut captured = Vec::new();
        // The pipe closes once the limit is read, so a command printing more cannot block
        // on it.
        if let (Some(limit), Some(stdout)) = (limit, child.process.take_stdout()) {
            stdout.take(limit).read_to_end(&mut captured).await?;
        }
        let status = child.process.wait().await?;
        Ok::<_, io::Error>(ShortEnd::Exited { status, captured })
    };
    let end = tokio::select! {
        biased;
        exited = exited => exited?,
        () = abandon => ShortEnd::Abandoned,
        () = useful.sleeper.sleep(bound) => ShortEnd::TimedOut,
    };
    if matches!(end, ShortEnd::Exited { .. }) {
        pump.drain(useful.sleeper.as_ref()).await;
    } else {
        child.process.kill_group();
    }
    Ok(end)
}

/// Completes once `cancellation` is requested, for any reason.
async fn cancelled(cancellation: &CancellationSource) {
    cancellation.wait_for_cancellation().await;
}

/// What `useful workflow definition publish --json` reports.
#[derive(Debug, Eq, PartialEq)]
pub(in crate::service) struct Published {
    /// The definition the run-scoped home created for the tree.
    pub(in crate::service) definition: String,
    /// The revision the local publish recorded.
    pub(in crate::service) revision: u64,
    /// The tree digest the local publish computed, `sha256:<hex>`.
    pub(in crate::service) digest: String,
}

#[derive(Debug, Eq, PartialEq)]
pub(in crate::service) enum PublishFailure {
    /// The `useful` executable could not be started or its output read.
    Launch,
    /// The command refused the tree or printed no publication, with what its report said
    /// of the first failure it lists.
    Refused(RefusalReport),
    /// The command outlived its bound or the preparation's deadline, or the preparation was
    /// cancelled; its process group was killed.
    Abandoned,
}

/// What a refused publish's report says of the first failure it lists, each value read
/// raw as the report printed it: none when the report cannot be read, has an `outcome`
/// other than `invalid` or lists no failure with a string `code`.
#[derive(Debug, Default, Eq, PartialEq)]
pub(in crate::service) struct RefusalReport {
    /// The failure's `code`.
    pub(in crate::service) code: Option<String>,
    /// The kind of its `workflowLocation`, or of its `location` when it has none.
    pub(in crate::service) location: Option<String>,
    /// Its `location.path`.
    pub(in crate::service) path: Option<String>,
    /// The step of its `workflowLocation`, or of its `location` when it has none.
    pub(in crate::service) step: Option<String>,
}

impl RefusalReport {
    /// Reads the `invalid` report an unsuccessful publish printed as one JSON document.
    fn read(stdout: &[u8]) -> Self {
        let Ok(document) = serde_json::from_slice::<Value>(stdout) else {
            return Self::default();
        };
        if document["outcome"].as_str() != Some("invalid") {
            return Self::default();
        }
        let failure = &document["diagnostics"][0];
        let Some(code) = failure["code"].as_str() else {
            return Self::default();
        };
        let location = &failure["location"];
        let located = match failure.get("workflowLocation") {
            Some(workflow_location) if !workflow_location.is_null() => workflow_location,
            _ => location,
        };
        let text = |value: &Value| value.as_str().map(str::to_owned);
        Self {
            code: Some(code.to_owned()),
            location: text(&located["kind"]),
            path: text(&location["path"]),
            step: text(&located["step"]),
        }
    }
}

/// Publishes the downloaded tree with the spec's bindings snapshot into the run-scoped
/// home, on the calling blocking worker, abandoning it at the short-command bound, the
/// preparation's deadline or its cancellation.
pub(in crate::service) fn publish(
    useful: &UsefulCommand,
    tree: &Path,
    bindings: &Path,
    cancellation: &CaptureCancellation,
    deadline: PreparationDeadline,
) -> Result<Published, PublishFailure> {
    let bound = deadline
        .remaining()
        .ok_or(PublishFailure::Abandoned)?
        .min(useful.bound);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| PublishFailure::Launch)?;
    runtime.block_on(publish_as(
        useful,
        tree,
        bindings,
        None,
        bound,
        cancellation.cancelled(),
    ))
}

pub(super) async fn publish_as(
    useful: &UsefulCommand,
    tree: &Path,
    bindings: &Path,
    definition: Option<&str>,
    bound: Duration,
    abandon: impl Future<Output = ()>,
) -> Result<Published, PublishFailure> {
    let mut arguments = vec![
        OsString::from("workflow"),
        "definition".into(),
        "publish".into(),
        tree.into(),
        "--bindings".into(),
        bindings.into(),
        "--json".into(),
    ];
    if let Some(id) = definition {
        arguments.extend(["--id".into(), id.into()]);
    }
    let end = run_short(
        useful,
        arguments,
        ShortOutput::Captured(PUBLISH_OUTPUT_LIMIT),
        bound,
        abandon,
    )
    .await
    .map_err(|_| PublishFailure::Launch)?;
    let ShortEnd::Exited {
        status,
        captured: stdout,
    } = end
    else {
        return Err(PublishFailure::Abandoned);
    };
    if !status.success() {
        return Err(PublishFailure::Refused(RefusalReport::read(&stdout)));
    }
    let document: Value = serde_json::from_slice(&stdout)
        .map_err(|_| PublishFailure::Refused(RefusalReport::default()))?;
    match (
        document["definition"]["id"].as_str(),
        document["revision"]["n"].as_u64(),
        document["revision"]["tree"].as_str(),
    ) {
        (Some(definition), Some(revision), Some(digest)) => Ok(Published {
            definition: definition.to_owned(),
            revision,
            digest: digest.to_owned(),
        }),
        _ => Err(PublishFailure::Refused(RefusalReport::default())),
    }
}

/// Restore the verified portable record into the assignment's useful home.
pub(super) async fn restore_record(
    useful: &UsefulCommand,
    directory: &Path,
    cancellation: &CancellationSource,
) -> Result<PathBuf, &'static str> {
    let arguments = vec![
        "workflow".into(),
        "run".into(),
        "record".into(),
        "restore".into(),
        directory.into(),
        "--json".into(),
    ];
    let end = run_short(
        useful,
        arguments,
        ShortOutput::Captured(PUBLISH_OUTPUT_LIMIT),
        useful.bound,
        cancelled(cancellation),
    )
    .await
    .map_err(|_| "tree_run_launch_failed")?;
    if let ShortEnd::Exited { status, captured } = end
        && status.success()
        && let Ok(document) = serde_json::from_slice::<Value>(&captured)
        && let Some(directory) = document["runDirectory"].as_str()
    {
        return Ok(PathBuf::from(directory));
    }
    Err("record_restore_refused")
}

/// How a supervised `create` or `resume` ended.
#[derive(Debug)]
pub(in crate::service) struct CommandExit {
    /// The last document the command's `--json` printed, when it printed one.
    pub(in crate::service) document: Option<Value>,
    /// The cancellation the runner applied to the run, if any.
    pub(in crate::service) cancellation: Option<CancellationReason>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum CommandFailure {
    Launch,
    Wait,
}

impl CommandFailure {
    pub(in crate::service) const fn cause(self) -> &'static str {
        match self {
            Self::Launch => "tree_run_launch_failed",
            Self::Wait => "tree_run_wait_failed",
        }
    }
}

/// A supervised process, its group killed if the supervision is dropped first, as when
/// the runner checks process containment before releasing the workspace.
struct SupervisedChild {
    process: SupervisedProcess,
    /// Counts the command in flight in its run's activity while the child is held.
    _in_flight: CommandInFlight,
    /// Keeps the command in the runner's command fence while the child is held.
    _entry: FenceEntry,
}

enum SupervisedProcess {
    Guarded(StoppedChildGuard),
    Direct(DirectChild),
}

impl SupervisedProcess {
    fn take_stdout(&mut self) -> Option<ChildStdout> {
        match self {
            Self::Guarded(guard) => guard.take_stdout(),
            Self::Direct(child) => child.child.stdout.take(),
        }
    }

    fn take_stderr(&mut self) -> Option<ChildStderr> {
        match self {
            Self::Guarded(guard) => guard.take_stderr(),
            Self::Direct(child) => child.child.stderr.take(),
        }
    }

    async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Guarded(guard) => guard.wait().await,
            Self::Direct(child) => child.child.wait().await,
        }
    }

    fn kill_group(&mut self) {
        match self {
            Self::Guarded(guard) => guard.kill_group(),
            Self::Direct(child) => child.kill_group(),
        }
    }
}

struct DirectChild {
    child: tokio::process::Child,
    group: Option<Pid>,
    /// Keeps the command's owner pipe open across `Child::wait`, which closes its own stdin.
    _owner_liveness: ChildStdin,
}

impl DirectChild {
    fn spawn(
        executable: &Path,
        arguments: &[OsString],
        environment: impl IntoIterator<Item = (OsString, OsString)>,
        stdout: Stdio,
    ) -> io::Result<Self> {
        let mut command = tokio::process::Command::new(executable);
        command
            .args(arguments)
            .env_clear()
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(stdout)
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        mark_owner_liveness_pipe(command.as_std_mut());
        start_in_new_session(command.as_std_mut());
        let mut child = command.spawn()?;
        let owner_liveness = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("tree-run owner pipe was not created"))?;
        let group = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(Pid::from_raw);
        Ok(Self {
            child,
            group,
            _owner_liveness: owner_liveness,
        })
    }

    fn kill_group(&mut self) {
        // The leader is unreaped while `child` has an id, so the group id is still its.
        if self.child.id().is_some()
            && let Some(group) = self.group
        {
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

impl Drop for DirectChild {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.kill_group();
        }
    }
}

/// `useful workflow run resume RUN --json`: continues a resolved wait, an abandoned attempt
/// or an unchained `continued` edge, and reports a held wait unchanged.
pub(in crate::service) fn resume_arguments(run_directory: &Path) -> Vec<OsString> {
    resume_from_arguments(run_directory, &[], None)
}

/// `useful workflow run retry RUN --from STEP... --json`, one `--from` per step in order:
/// starts the next attempt of a finished run from the named steps and inherits the rest;
/// with no step, `useful workflow run resume RUN --json`, as `resume_arguments` builds
/// it.
pub(in crate::service) fn resume_from_arguments(
    run_directory: &Path,
    steps: &[String],
    handover_root: Option<&Path>,
) -> Vec<OsString> {
    let leaf = if steps.is_empty() { "resume" } else { "retry" };
    let mut arguments: Vec<OsString> = vec![
        "workflow".into(),
        "run".into(),
        leaf.into(),
        run_directory.into(),
    ];
    for step in steps {
        arguments.extend(["--from".into(), step.into()]);
    }
    continuation_options(arguments, handover_root)
}

/// Continue the restored attempt in the replacement assignment's execution root.
fn continuation_options(
    mut arguments: Vec<OsString>,
    handover_root: Option<&Path>,
) -> Vec<OsString> {
    if let Some(root) = handover_root {
        arguments.extend(["--execution-root".into(), root.into(), "--handover".into()]);
    }
    arguments.push("--json".into());
    arguments
}

/// Whether the runner stops a run for `reason` without ending its record: its shutdown
/// interrupts the attempt and leave the record as it stands, for a later
/// attempt to continue, while a cancellation of the assignment ends the run with
/// `useful workflow run cancel`.
pub(in crate::service) const fn leaves_record(reason: CancellationReason) -> bool {
    matches!(reason, CancellationReason::RunnerShutdown)
}

/// Runs a `useful workflow run create` or `resume` command line in its own process group
/// until it exits, its stdout in `documents`. A requested cancellation runs
/// `useful workflow run cancel` for the run, which signals a live process to cancel ordinary
/// work. At `grace`, the runner kills the group only when the run has yet to record acceptance
/// or start finalization. A force abort kills the group immediately. After either kill,
/// `cancel` ends the abandoned record. The runner's shutdown kills the group and leaves the
/// record as the process left it (`leaves_record`).
pub(in crate::service) async fn supervise(
    useful: &UsefulCommand,
    arguments: Vec<OsString>,
    runs: PathBuf,
    documents: &Path,
    cancellation: &CancellationSource,
    shutdown: &CaptureCancellation,
    grace: Duration,
) -> Result<CommandExit, CommandFailure> {
    // The documents go to a file, not a pipe: a descendant that inherited a pipe would
    // hold it open past the process's exit.
    let stdout = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(documents)
        .map_err(|_| CommandFailure::Launch)?;
    let (mut child, pump) = useful
        .spawn(&arguments, Stdio::from(stdout))
        .await
        .map_err(|_| CommandFailure::Launch)?;
    let sleeper = &useful.sleeper;

    let mut applied = None;
    let mut canceller = None;
    let mut kill_at = None;
    let mut killed = false;
    let status = loop {
        let grace_remaining = kill_at
            .map(|deadline: std::time::Instant| deadline.saturating_duration_since(sleeper.now()));
        tokio::select! {
            biased;
            () = shutdown.cancelled(), if applied != Some(CancellationReason::RunnerShutdown) => {
                applied = Some(CancellationReason::RunnerShutdown);
                if !killed {
                    child.process.kill_group();
                    killed = true;
                }
            }
            status = child.process.wait() => break status,
            () = cancellation.wait_for_force_abort(), if !killed => {
                applied = Some(CancellationReason::ForceAbort);
                child.process.kill_group();
                killed = true;
            }
            reason = cancellation.wait_for_cancellation(), if applied.is_none() => {
                applied = Some(reason);
                if leaves_record(reason) {
                    child.process.kill_group();
                    killed = true;
                } else {
                    kill_at = Some(sleeper.now() + grace);
                    canceller = Some(tokio::spawn(cancel_when_created(useful.clone(), runs.clone())));
                }
            }
            accepted = async {
                sleep_or_pending(sleeper.as_ref(), grace_remaining).await;
                let runs = runs.clone();
                tokio::task::spawn_blocking(move || {
                    only_entry(&runs)
                        .as_deref()
                        .is_some_and(super::steps::cancellation_accepted)
                })
                .await
                .unwrap_or(false)
            }, if !killed => {
                if accepted {
                    kill_at = None;
                } else {
                    child.process.kill_group();
                    killed = true;
                }
            }
        }
    };
    let status = status.map_err(|_| CommandFailure::Wait);
    pump.drain(sleeper.as_ref()).await;
    if let Some(canceller) = canceller {
        // The process is gone: a `cancel` still waiting for its run directory waits for
        // nothing, and one that signalled has done its part; aborting it kills its group.
        canceller.abort();
        let _ = canceller.await;
    }
    if applied.is_some_and(|reason| !leaves_record(reason)) {
        // A process that exited before honoring the cancellation, or was killed, leaves its
        // record `running`; `cancel` ends that abandoned record `canceled` and refuses an
        // exited one. A shutdown during reaping or cleanup leaves the record as it stands.
        tokio::select! {
            biased;
            () = shutdown.cancelled() => applied = Some(CancellationReason::RunnerShutdown),
            _ = cancel_run(useful, &runs) => {}
        }
    }
    let documents = documents.to_owned();
    let log = useful.log.clone();
    let document = tokio::task::spawn_blocking(move || last_document(&documents, &log))
        .await
        .ok()
        .flatten();
    status?;
    Ok(CommandExit {
        document,
        cancellation: applied,
    })
}

/// Appends the command's stdout to the log and returns the last JSON document it printed.
fn last_document(documents: &Path, log: &RunLog) -> Option<Value> {
    let mut captured = Vec::new();
    File::open(documents)
        .ok()?
        .take(MAXIMUM_CAPTURED_DOCUMENT_BYTES)
        .read_to_end(&mut captured)
        .ok()?;
    logged_last_document(&captured, log)
}

/// Appends `captured` stdout to the log and returns the last JSON document it holds.
fn logged_last_document(captured: &[u8], log: &RunLog) -> Option<Value> {
    // A log that cannot be written loses this output; the document is still read.
    let _ = log.append(captured);
    serde_json::Deserializer::from_slice(captured)
        .into_iter::<Value>()
        .map_while(Result::ok)
        .last()
}

/// The only entry of `directory`, `None` unless it holds exactly one: the run-scoped
/// home's only run once `create` made it, or its only definition.
pub(in crate::service) fn only_entry(directory: &Path) -> Option<PathBuf> {
    let mut entries = fs::read_dir(directory).ok()?.filter_map(Result::ok);
    let only = entries.next()?;
    entries.next().is_none().then(|| only.path())
}

async fn sleep_or_pending(sleeper: &dyn Sleeper, duration: Option<Duration>) {
    match duration {
        Some(duration) => sleeper.sleep(duration).await,
        None => std::future::pending().await,
    }
}

async fn cancel_when_created(useful: UsefulCommand, runs: PathBuf) {
    loop {
        let found = {
            let runs = runs.clone();
            tokio::task::spawn_blocking(move || only_entry(&runs))
                .await
                .ok()
                .flatten()
        };
        if found.is_some() {
            let _ = cancel_run(&useful, &runs).await;
            return;
        }
        useful.sleeper.sleep(RUN_DIRECTORY_POLL).await;
    }
}

/// Runs `useful workflow run cancel RUN --control=cancel --json` for the home's run, output to
/// the log. A live process takes this as an ordinary-phase cancellation and a waiting run
/// ends `canceled`. It is the cancellation's own command, so only its bound abandons it.
pub(in crate::service) async fn cancel_run(useful: &UsefulCommand, runs: &Path) -> io::Result<()> {
    let directory = {
        let runs = runs.to_owned();
        tokio::task::spawn_blocking(move || only_entry(&runs))
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
    };
    let arguments = vec![
        OsString::from("workflow"),
        "run".into(),
        "cancel".into(),
        directory.into(),
        "--control=cancel".into(),
        "--json".into(),
    ];
    let end = run_short(
        useful,
        arguments,
        ShortOutput::Captured(CONTROL_OUTPUT_LIMIT),
        useful.bound,
        std::future::pending(),
    )
    .await?;
    if let ShortEnd::Exited { captured, .. } = end {
        let log = useful.log.clone();
        tokio::task::spawn_blocking(move || log.append(&captured))
            .await
            .map_err(io::Error::other)??;
    }
    Ok(())
}

/// Applies `deliveries` in order to the run at `run_directory`, each with
/// `useful workflow run event RUN --event FILE --claim FILE --json` over its event and claim
/// written under the home's `deliveries/<deliveryId>/`. The command's `applied` document gives
/// the action and its `refused` one the code, each with the fresh read it reports; a command
/// that cannot be launched, prints neither or outlives its bound is reported refused
/// `event_command_failed`, the run's log naming its `Unanswered` class. The assignment's
/// `cancellation` abandons the command running and those after it, which are reported as
/// nothing.
pub(in crate::service) async fn apply_deliveries(
    useful: &UsefulCommand,
    run_directory: PathBuf,
    deliveries: Vec<TriggerDelivery>,
    cancellation: &CancellationSource,
) -> Vec<TriggerDeliveryApplication> {
    let mut applications = Vec::with_capacity(deliveries.len());
    for delivery in deliveries {
        let document = match run_event(useful, &run_directory, &delivery, cancellation).await {
            Answered::Abandoned => break,
            Answered::Ended { document, .. } => document,
        };
        let (outcome, observation) = match document.as_ref().ok().and_then(application) {
            Some(reported) => reported,
            None => {
                log_failure(&useful.log, EVENT_COMMAND_FAILED, unanswered(&document)).await;
                let code = EVENT_COMMAND_FAILED.to_owned();
                (TriggerDeliveryOutcome::Refused { code }, None)
            }
        };
        applications.push(TriggerDeliveryApplication {
            delivery_id: delivery.delivery_id,
            outcome,
            observation,
        });
    }
    applications
}

/// Why a short command left no document to report: the closed class the run's log names
/// beside the code its application is refused with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Unanswered {
    /// It could not be launched, or what it printed could not be read back, failing with
    /// an I/O error of this kind.
    Launch(io::ErrorKind),
    /// It outlived its bound; its process group was killed.
    Timeout,
    /// It exited and printed no document the runner could report.
    NoDocument,
}

impl Unanswered {
    const fn class(self) -> &'static str {
        match self {
            Self::Launch(_) => "launch_error",
            Self::Timeout => "timeout",
            Self::NoDocument => "no_document",
        }
    }
}

/// The class of a command that ended with `document`, which left nothing it could report: a
/// document it printed was not one.
fn unanswered(document: &Result<Value, Unanswered>) -> Unanswered {
    document
        .as_ref()
        .err()
        .copied()
        .unwrap_or(Unanswered::NoDocument)
}

/// The log's fields for this class: `class=CLASS`, and for a launch error ` kind=KIND`, the
/// kind of the I/O error it failed with.
impl fmt::Display for Unanswered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "class={}", self.class())?;
        match self {
            Self::Launch(kind) => write!(formatter, " kind={kind:?}"),
            Self::Timeout | Self::NoDocument => Ok(()),
        }
    }
}

/// Appends the line naming why a command failed with `code`, `[tree-run: CODE FIELDS]`,
/// `fields` its class as `Unanswered` writes it, followed for a control whose run's controls
/// could not be read by that read's class as `ControlsUnread` writes it, to the run's log on
/// a blocking worker; never the command's arguments or output, which the log already holds.
async fn log_failure(log: &RunLog, code: &str, fields: impl fmt::Display) {
    let (log, line) = (log.clone(), format!("\n[tree-run: {code} {fields}]\n"));
    // A log that cannot be written loses this line; the application is still reported.
    let _ = tokio::task::spawn_blocking(move || log.append(line.as_bytes())).await;
}

/// What a short command left to report.
enum Answered {
    /// It exited or outlived its bound: `success` when it exited 0, and the last JSON
    /// document it printed or why there is none.
    Ended {
        success: bool,
        document: Result<Value, Unanswered>,
    },
    /// The assignment's cancellation abandoned it.
    Abandoned,
}

impl Answered {
    /// A command that could not be launched or whose output could not be read back, failing
    /// with an I/O error of `kind`.
    const fn launch(kind: io::ErrorKind) -> Self {
        Self::Ended {
            success: false,
            document: Err(Unanswered::Launch(kind)),
        }
    }

    /// How a command that ended as `end`, its last document `document`, is reported.
    fn of(end: &ShortEnd, document: Option<Value>) -> Self {
        let (success, document) = match end {
            ShortEnd::Exited { status, .. } => {
                (status.success(), document.ok_or(Unanswered::NoDocument))
            }
            ShortEnd::TimedOut => (false, Err(Unanswered::Timeout)),
            ShortEnd::Abandoned => return Self::Abandoned,
        };
        Self::Ended { success, document }
    }
}

/// Runs `useful workflow run event` for `delivery`, `Answered::launch` with the I/O error's kind
/// when its files could not be written, it could not be launched or its output could not be
/// read back.
async fn run_event(
    useful: &UsefulCommand,
    run_directory: &Path,
    delivery: &TriggerDelivery,
    cancellation: &CancellationSource,
) -> Answered {
    event_command(useful, run_directory, delivery, cancellation)
        .await
        .unwrap_or_else(|error| Answered::launch(error.kind()))
}

async fn event_command(
    useful: &UsefulCommand,
    run_directory: &Path,
    delivery: &TriggerDelivery,
    cancellation: &CancellationSource,
) -> io::Result<Answered> {
    let directory = useful.home.join("deliveries").join(&delivery.delivery_id);
    let (event, claim, output) = (
        directory.join("event.json"),
        directory.join("claim.json"),
        directory.join("event-output.json"),
    );
    let files = [
        (event.clone(), serde_json::to_vec(&delivery.event)?),
        (claim.clone(), serde_json::to_vec(&delivery.claim)?),
    ];
    let documents = output.clone();
    let stdout = tokio::task::spawn_blocking(move || {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        files
            .iter()
            .try_for_each(|(path, bytes)| write_synced(path, bytes))?;
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&documents)
    })
    .await
    .map_err(io::Error::other)??;
    let arguments = vec![
        OsString::from("workflow"),
        "run".into(),
        "event".into(),
        run_directory.into(),
        "--event".into(),
        event.into(),
        "--claim".into(),
        claim.into(),
        "--json".into(),
    ];
    let end = run_short(
        useful,
        arguments,
        ShortOutput::File(stdout),
        useful.bound,
        cancelled(cancellation),
    )
    .await?;
    let log = useful.log.clone();
    let document = tokio::task::spawn_blocking(move || last_document(&output, &log))
        .await
        .map_err(io::Error::other)?;
    Ok(Answered::of(&end, document))
}

/// Records one Cloud event without resuming the run. Cancellation leaves it unreported.
pub(super) async fn deliver_event(
    useful: &UsefulCommand,
    run_directory: &Path,
    event: &RunWaitEvent,
    cancellation: &CancellationSource,
) -> Option<RunWaitEventOutcome> {
    let directory = useful.home.join("deliveries").join(&event.delivery);
    let event_path = directory.join("run-event.json");
    let path = event_path.clone();
    let bytes = serde_json::to_vec(event);
    let staged = tokio::task::spawn_blocking(move || {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        write_synced(&path, &bytes?)
    })
    .await
    .map_err(io::Error::other)
    .and_then(|result| result);
    let answer = match staged {
        Ok(()) => {
            short_document(
                useful,
                vec![
                    "workflow".into(),
                    "run".into(),
                    "deliver".into(),
                    run_directory.into(),
                    "--event".into(),
                    event_path.into(),
                    "--json".into(),
                ],
                cancellation,
            )
            .await
        }
        Err(error) => Answered::launch(error.kind()),
    };
    let Answered::Ended { document, .. } = answer else {
        return None;
    };
    if let Ok(reply) = &document {
        match (
            reply["outcome"].as_str(),
            reply["diagnostics"][0]["code"].as_str(),
        ) {
            (Some("recorded" | "unchanged"), _) => return Some(RunWaitEventOutcome::Applied),
            (Some("refused"), Some("wait_not_current")) => {
                return Some(RunWaitEventOutcome::Skipped);
            }
            (Some("refused"), Some(code)) if is_diagnostic_slug(code) => {
                return Some(RunWaitEventOutcome::Refused {
                    code: code.to_owned(),
                });
            }
            _ => {}
        }
    }
    log_failure(&useful.log, DELIVER_COMMAND_FAILED, unanswered(&document)).await;
    Some(RunWaitEventOutcome::Refused {
        code: DELIVER_COMMAND_FAILED.to_owned(),
    })
}

/// The outcome and observation `document`, the event command's last JSON document, reports;
/// `None` when it reports neither an action nor a refusal. An `applied` one reports the
/// action its `actionOutcome` says was taken: `canceled` a cancel, and `withdrawn`, or
/// `recorded` for a live run's withdrawal that its process ends `withdrawn`, a withdrawal;
/// never the `action` alone.
fn application(
    document: &Value,
) -> Option<(TriggerDeliveryOutcome, Option<TriggerIssueObservation>)> {
    let outcome = match document["outcome"].as_str()? {
        "applied" => TriggerDeliveryOutcome::Applied(match document["actionOutcome"].as_str()? {
            "canceled" => TriggerDeliveryAction::Cancel,
            "withdrawn" | RECORDED => TriggerDeliveryAction::Withdraw,
            _ => return None,
        }),
        "refused" => document["diagnostics"][0]["code"]
            .as_str()
            .filter(|code| is_diagnostic_slug(code))
            .map(|code| TriggerDeliveryOutcome::Refused {
                code: code.to_owned(),
            })?,
        _ => return None,
    };
    Some((outcome, observation(&document["observation"])))
}

/// The document's `{team, state, updatedAt}`, when it has the shape and bounds the protocol
/// carries.
fn observation(value: &Value) -> Option<TriggerIssueObservation> {
    let text = |value: &Value, limit: usize| {
        value
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= limit)
            .map(str::to_owned)
    };
    let nullable = |value: &Value, limit: usize| match value {
        Value::Null => Some(None),
        value => text(value, limit).map(Some),
    };
    value.as_object()?;
    Some(TriggerIssueObservation {
        team: nullable(&value["team"], MAXIMUM_OBSERVED_ID_BYTES)?,
        state: text(&value["state"], MAXIMUM_OBSERVED_ID_BYTES)?,
        updated_at: nullable(&value["updatedAt"], MAXIMUM_OBSERVED_TIME_BYTES)?,
    })
}

fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// `useful workflow run pause RUN --before STEP --reason TEXT --json`: puts back the start's own
/// stop once the runner lifts the one it created the run with. True when the stop was
/// recorded; false when it was not, as `start_control` logs, or the command was abandoned.
pub(in crate::service) async fn stop_before(
    useful: &UsefulCommand,
    run_directory: &Path,
    step: &str,
    cancellation: &CancellationSource,
) -> bool {
    let arguments = stop_arguments(run_directory, step, START_STOP_REASON);
    start_control(useful, arguments, cancellation).await
}

/// `useful workflow run unpause RUN --before STEP --json`: lifts the stop before the first step
/// the runner created the run with. True when the lift was recorded; false when it was not, as
/// `start_control` logs, or the command was abandoned.
pub(in crate::service) async fn lift(
    useful: &UsefulCommand,
    run_directory: &Path,
    step: &str,
    cancellation: &CancellationSource,
) -> bool {
    start_control(
        useful,
        lift_arguments(run_directory, Some(step)),
        cancellation,
    )
    .await
}

/// Runs the start's own stop or the runner's lift, true when it exited 0. One that ended
/// otherwise and was not abandoned has the run's log name `PENDING_STOP_UNLIFTED` with its
/// class: its `Unanswered` class, or `exit_status` when it exited unsuccessfully having
/// printed a document.
async fn start_control(
    useful: &UsefulCommand,
    arguments: Vec<OsString>,
    cancellation: &CancellationSource,
) -> bool {
    let document = match short_document(useful, arguments, cancellation).await {
        Answered::Ended { success: true, .. } => return true,
        Answered::Abandoned => return false,
        Answered::Ended { document, .. } => document,
    };
    match document {
        Err(class) => log_failure(&useful.log, PENDING_STOP_UNLIFTED, class).await,
        Ok(_) => log_failure(&useful.log, PENDING_STOP_UNLIFTED, "class=exit_status").await,
    }
    false
}

/// Applies a Cloud control's `action` to the run at `run_directory` with the
/// `useful workflow run` command it names: `answer --question ID --text TEXT`, once per
/// answer in order and ending at the first that is not applied, `approve`,
/// `hand-back --notes TEXT`, each of these three with `--record-only` so that the command
/// records the control and the loop resumes the run itself, `unpause [--before STEP]` for a
/// `lift`, `pause --before STEP --reason TEXT` for a `stop`, or `cancel --control=withdraw`
/// for a `withdraw`, each reported as `control_outcome` says. A `retry` continues the run, so
/// the resume loop supervises it instead (`retry_arguments`). `None` when the assignment's
/// `cancellation` abandoned a command, which leaves nothing to report.
pub(in crate::service) async fn apply_control(
    useful: &UsefulCommand,
    run_directory: &Path,
    action: &RunControlAction,
    cancellation: &CancellationSource,
) -> Option<RunControlOutcome> {
    let mut outcome = command_failed();
    for (index, arguments) in control_arguments(run_directory, action)
        .into_iter()
        .enumerate()
    {
        let document = match short_document(useful, arguments, cancellation).await {
            Answered::Abandoned => return None,
            Answered::Ended { document, .. } => document,
        };
        let evidence = Evidence::of(action, index);
        outcome = control_outcome(&useful.log, document, run_directory, evidence).await;
        if !matches!(outcome, RunControlOutcome::Applied { .. }) {
            break;
        }
    }
    Some(outcome)
}

/// `useful workflow run cancel RUN --control=withdraw --json` once more on the run at
/// `run_directory`, for a withdrawal applied `recorded` that the process holding the run
/// ended without honoring, leaving the run waiting. It reports no application: one that
/// did not end the run has the run's log name `WITHDRAWAL_UNFINISHED` with the application
/// it would have reported, and the run waits on.
pub(in crate::service) async fn finish_withdrawal(
    useful: &UsefulCommand,
    run_directory: &Path,
    cancellation: &CancellationSource,
) {
    let fields = match apply_control(
        useful,
        run_directory,
        &RunControlAction::Withdraw,
        cancellation,
    )
    .await
    {
        None => return,
        Some(RunControlOutcome::Applied { action_outcome })
            if action_outcome == WITHDRAWN_OUTCOME =>
        {
            return;
        }
        Some(RunControlOutcome::Applied { action_outcome }) => format!("outcome={action_outcome}"),
        Some(RunControlOutcome::Refused { code }) => format!("refusal={code}"),
        Some(RunControlOutcome::Skipped(_)) => "outcome=skipped".to_owned(),
    };
    log_failure(&useful.log, WITHDRAWAL_UNFINISHED, fields).await;
}

/// What tells whether a control command that printed no outcome applied its control: the
/// control it records for the wait it names, read from the run's controls, or, for a
/// `withdraw`, the run's record reading `exited` `withdrawn`.
enum Evidence {
    Controls(Recorded),
    Withdrawn,
}

impl Evidence {
    /// The evidence for the command of `action`'s `index`-th line; `None` for a control that
    /// names no wait and records nothing a later read could tell from the run.
    fn of(action: &RunControlAction, index: usize) -> Option<Self> {
        match action {
            RunControlAction::Withdraw => Some(Self::Withdrawn),
            _ => Recorded::of(action, index).map(Self::Controls),
        }
    }

    /// The outcome the control applied with, read on a blocking worker, `None` when the run
    /// does not show it applied, or why the run's controls could not be read to tell. A
    /// command that could not be `launched` recorded no control, but a run it ended still
    /// reads `exited`.
    async fn applied(
        self,
        run_directory: &Path,
        launched: bool,
    ) -> Result<Option<&'static str>, ControlsUnread> {
        match self {
            Self::Controls(recorded) if launched => {
                Ok(recorded.held_by(run_directory).await?.then_some(RECORDED))
            }
            Self::Controls(_) => Ok(None),
            Self::Withdrawn => {
                let run_directory = run_directory.to_owned();
                let withdrawn = tokio::task::spawn_blocking(move || {
                    read_record(&run_directory).is_some_and(|record| {
                        record.state == RecordState::Exited
                            && record.outcome.as_deref() == Some(WITHDRAWN_OUTCOME)
                    })
                })
                .await
                // A worker that did not return read nothing: the record does not show it.
                .unwrap_or(false);
                Ok(withdrawn.then_some(WITHDRAWN_OUTCOME))
            }
        }
    }
}

/// The control a command records for the wait its Cloud control names, as the run's
/// controls hold it: its event, the wait's identity and, for an answer, its question and
/// text.
struct Recorded {
    event: &'static str,
    wait: String,
    answer: Option<RunControlAnswer>,
}

impl Recorded {
    /// The control the command for `action`'s `index`-th line records; `None` for a control
    /// that names no wait.
    fn of(action: &RunControlAction, index: usize) -> Option<Self> {
        let (event, wait, answer) = match action {
            RunControlAction::Answer { wait, answers } => {
                (CONTROL_ANSWER, wait, answers.get(index))
            }
            RunControlAction::Approve { wait } => (CONTROL_APPROVE, wait, None),
            RunControlAction::HandBack { wait, .. } => (CONTROL_HAND_BACK, wait, None),
            RunControlAction::Lift {
                wait: Some(wait), ..
            } => (CONTROL_LIFT, wait, None),
            RunControlAction::Retry { wait } => (CONTROL_RETRY, wait, None),
            RunControlAction::Lift { wait: None, .. }
            | RunControlAction::Stop { .. }
            | RunControlAction::Withdraw => {
                return None;
            }
        };
        Some(Self {
            event,
            wait: wait_identity(&wait.kind, &wait.since),
            answer: answer.cloned(),
        })
    }

    /// A `retry` of the wait whose identity is `wait`.
    const fn retry(wait: String) -> Self {
        Self {
            event: CONTROL_RETRY,
            wait,
            answer: None,
        }
    }

    fn holds(&self, control: &ControlEvent) -> bool {
        let text = |name: &str| {
            control
                .payload
                .as_ref()
                .and_then(|payload| payload.get(name))
                .and_then(Value::as_str)
        };
        control.event == self.event
            && control.wait.as_deref() == Some(self.wait.as_str())
            && self.answer.as_ref().is_none_or(|answer| {
                text("question") == Some(answer.question.as_str())
                    && text("text") == Some(answer.text.as_str())
            })
    }

    /// Whether the controls of the run at `run_directory`, read on a blocking worker, hold
    /// this control, or why they could not be read.
    async fn held_by(self, run_directory: &Path) -> Result<bool, ControlsUnread> {
        let run_directory = run_directory.to_owned();
        tokio::task::spawn_blocking(move || {
            useful_execution::read_controls(&run_directory)
                .map(|controls| controls.iter().any(|control| self.holds(control)))
                .map_err(ControlsUnread::Read)
        })
        .await
        .map_err(ControlsUnread::ReaderLost)?
    }
}

/// Why the run's controls could not be read to tell whether a control command recorded its
/// control.
#[derive(Debug)]
enum ControlsUnread {
    /// The engine's reader refused the run directory or its `controls/`.
    Read(LocalRunDirectoryError),
    /// The blocking worker reading them did not return.
    ReaderLost(tokio::task::JoinError),
}

impl ControlsUnread {
    /// The closed class of the failed read: a file under `controls/` that is not a control
    /// event for its name, or a repeated ordinal; a `controls/` or a file in it of the wrong
    /// kind or size; a file operation that failed; any other refusal of the run directory;
    /// or a worker that did not return.
    fn class(&self) -> &'static str {
        match self {
            Self::Read(LocalRunDirectoryError::StateFile { source, .. }) => match **source {
                LocalRunDirectoryError::ControlEventInvalid => "control_event_invalid",
                _ => "controls_layout_invalid",
            },
            Self::Read(LocalRunDirectoryError::File { .. }) => "controls_file_unavailable",
            Self::Read(_) => "controls_directory_unavailable",
            Self::ReaderLost(_) => "controls_reader_lost",
        }
    }
}

/// The log's fields for the failed read: `controls_read=CLASS`, and for a failed file
/// operation ` controls_read_kind=KIND`, the kind of its I/O error; never the error's path
/// or text.
impl fmt::Display for ControlsUnread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "controls_read={}", self.class())?;
        match self {
            Self::Read(LocalRunDirectoryError::File { source, .. }) => {
                write!(formatter, " controls_read_kind={:?}", source.kind())
            }
            Self::Read(_) | Self::ReaderLost(_) => Ok(()),
        }
    }
}

impl std::error::Error for ControlsUnread {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::ReaderLost(error) => Some(error),
        }
    }
}

/// The command lines `action` runs, in order; none for `retry`.
fn control_arguments(run_directory: &Path, action: &RunControlAction) -> Vec<Vec<OsString>> {
    let command = |name: &str, options: Vec<OsString>| {
        let mut arguments: Vec<OsString> = vec![
            "workflow".into(),
            "run".into(),
            name.into(),
            run_directory.into(),
        ];
        arguments.extend(options);
        arguments.push("--json".into());
        arguments
    };
    // `answer`, `approve` and `hand-back` would continue the run themselves; the loop resumes
    // it, so each records its control alone.
    let record_only = || OsString::from("--record-only");
    match action {
        RunControlAction::Answer { answers, .. } => answers
            .iter()
            .map(|answer| {
                command(
                    "answer",
                    vec![
                        option("--question", &answer.question),
                        option("--text", &answer.text),
                        record_only(),
                    ],
                )
            })
            .collect(),
        RunControlAction::Approve { .. } => vec![command("approve", vec![record_only()])],
        RunControlAction::HandBack { notes, .. } => {
            vec![command(
                "hand-back",
                vec![option("--notes", notes), record_only()],
            )]
        }
        RunControlAction::Lift { before, .. } => {
            vec![lift_arguments(run_directory, before.as_deref())]
        }
        RunControlAction::Stop { before, reason } => vec![stop_arguments(
            run_directory,
            before,
            reason.as_deref().unwrap_or(CLOUD_STOP_REASON),
        )],
        RunControlAction::Retry { .. } => Vec::new(),
        RunControlAction::Withdraw => vec![command("cancel", vec!["--control=withdraw".into()])],
    }
}

/// One `--name=value` argument. A control's text is a person's (an answer, hand-back notes, a
/// reason), so it never travels as an argument of its own, where text that begins with a
/// hyphen would be read as another option and the command refused before it ran.
fn option(name: &str, value: &str) -> OsString {
    format!("{name}={value}").into()
}

/// `useful workflow run retry RUN --json` records the retry on a `repair`, `host` or
/// `credential` wait and continues the run as `resume` does.
pub(in crate::service) fn retry_arguments(
    run_directory: &Path,
    handover_root: Option<&Path>,
) -> Vec<OsString> {
    continuation_options(
        vec![
            "workflow".into(),
            "run".into(),
            "retry".into(),
            run_directory.into(),
        ],
        handover_root,
    )
}

fn stop_arguments(run_directory: &Path, step: &str, reason: &str) -> Vec<OsString> {
    vec![
        "workflow".into(),
        "run".into(),
        "pause".into(),
        run_directory.into(),
        option("--before", step),
        option("--reason", reason),
        "--json".into(),
    ]
}

fn lift_arguments(run_directory: &Path, step: Option<&str>) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = vec![
        "workflow".into(),
        "run".into(),
        "unpause".into(),
        run_directory.into(),
    ];
    if let Some(step) = step {
        arguments.push(option("--before", step));
    }
    arguments.push("--json".into());
    arguments
}

/// The application a control command's last JSON document reports. A `refused` or `rejected`
/// outcome needs a first diagnostic with a valid code to report `refused`. Any other outcome
/// the protocol carries (1 to 64 characters) is `applied`. Otherwise this returns `None`.
fn reported(document: &Value) -> Option<RunControlOutcome> {
    match document["outcome"].as_str()? {
        "refused" | "rejected" => document["diagnostics"][0]["code"]
            .as_str()
            .filter(|code| is_diagnostic_slug(code))
            .map(|code| RunControlOutcome::Refused {
                code: code.to_owned(),
            }),
        outcome
            if !outcome.is_empty()
                && outcome.chars().count() <= MAXIMUM_ACTION_OUTCOME_CHARACTERS =>
        {
            Some(RunControlOutcome::Applied {
                action_outcome: outcome.to_owned(),
            })
        }
        _ => None,
    }
}

/// The application of a control command that ended with `document` on the run at
/// `run_directory`: as `reported` reads a document it printed; for a command that printed
/// no `outcome` or outlived its bound, as its `evidence` reads the run: `applied`
/// `recorded` once the run's controls hold `recorded`, the control a launched command
/// records for the wait it names, or `applied` `withdrawn` once the run's record reads
/// `exited` `withdrawn` after a `withdraw`; and otherwise `refused`
/// `control_command_failed`, the run's log naming the failure's class and, when the run's
/// controls could not be read to tell, the failed read's class beside it.
async fn control_outcome(
    log: &RunLog,
    document: Result<Value, Unanswered>,
    run_directory: &Path,
    evidence: Option<Evidence>,
) -> RunControlOutcome {
    if let Some(outcome) = document.as_ref().ok().and_then(reported) {
        return outcome;
    }
    let printed_outcome = document
        .as_ref()
        .is_ok_and(|document| document["outcome"].is_string());
    let mut unread = None;
    if !printed_outcome && let Some(evidence) = evidence {
        let launched = !matches!(document, Err(Unanswered::Launch(_)));
        match evidence.applied(run_directory, launched).await {
            Ok(Some(action_outcome)) => {
                return RunControlOutcome::Applied {
                    action_outcome: action_outcome.to_owned(),
                };
            }
            Ok(None) => {}
            Err(error) => unread = Some(error),
        }
    }
    let read = unread
        .map(|unread| format!(" {unread}"))
        .unwrap_or_default();
    let class = unanswered(&document);
    log_failure(log, CONTROL_COMMAND_FAILED, format!("{class}{read}")).await;
    command_failed()
}

/// The application of a supervised `retry` that ended with `document` on the run at
/// `run_directory`, as `control_outcome` reads it for the `control.retry` naming `wait`, the
/// identity of the wait it resolves.
pub(in crate::service) async fn retry_outcome(
    useful: &UsefulCommand,
    document: Option<Value>,
    run_directory: &Path,
    wait: String,
) -> RunControlOutcome {
    let document = document.ok_or(Unanswered::NoDocument);
    control_outcome(
        &useful.log,
        document,
        run_directory,
        Some(Evidence::Controls(Recorded::retry(wait))),
    )
    .await
}

fn command_failed() -> RunControlOutcome {
    RunControlOutcome::Refused {
        code: CONTROL_COMMAND_FAILED.to_owned(),
    }
}

/// Runs one short command, its stdout read back, at most `CONTROL_OUTPUT_LIMIT`, and
/// appended to the log: `Answered::launch` with the I/O error's kind when it could not be
/// launched or its output could not be read back.
async fn short_document(
    useful: &UsefulCommand,
    arguments: Vec<OsString>,
    cancellation: &CancellationSource,
) -> Answered {
    let mut end = match run_short(
        useful,
        arguments,
        ShortOutput::Captured(CONTROL_OUTPUT_LIMIT),
        useful.bound,
        cancelled(cancellation),
    )
    .await
    {
        Ok(end) => end,
        Err(error) => return Answered::launch(error.kind()),
    };
    let captured = match &mut end {
        ShortEnd::Exited { captured, .. } => std::mem::take(captured),
        ShortEnd::TimedOut | ShortEnd::Abandoned => Vec::new(),
    };
    let log = useful.log.clone();
    match tokio::task::spawn_blocking(move || logged_last_document(&captured, &log)).await {
        Ok(document) => Answered::of(&end, document),
        // The worker reading it back did not finish; there is no I/O error to name.
        Err(_) => Answered::launch(io::ErrorKind::Other),
    }
}
