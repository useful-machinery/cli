use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, ready};
use std::io;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::agent::{AgentFailureCause, AgentInvocationIdentity};
use super::coordinator::CoordinatorClock;
use super::evidence::FailurePhase;
use super::observation::{
    CommandOutputClosedObservation, CommandOutputObservation, CommandOutputSource,
    ExecutionObservation, ExecutionObserver, SourceSequence,
};
use super::runtime::{ActionId, StepState};

const READ_BUFFER_BYTES: usize = 8 * 1024;
const DIAGNOSTIC_DRAIN_GRACE: Duration = Duration::from_secs(1);
const POST_RELEASE_DRAIN_LIMIT_BYTES: usize = 1024 * 1024;

pub(super) async fn wait_for_diagnostic_grace(clock: &impl CoordinatorClock) {
    let mut clock = clock.clone();
    let deadline = clock.now() + DIAGNOSTIC_DRAIN_GRACE;
    clock.wait_until(deadline).await;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessSpawnDiagnostic {
    schema_version: u8,
    stage: &'static str,
    error_category: String,
    raw_os_error: Option<i32>,
    message: String,
}

impl ProcessSpawnDiagnostic {
    fn from_error(error: &io::Error) -> Self {
        Self {
            schema_version: 1,
            stage: "process_spawn",
            error_category: format!("{:?}", error.kind()),
            raw_os_error: error.raw_os_error(),
            message: error.to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DiagnosticTruncation {
    discarded_bytes: u64,
}

impl DiagnosticTruncation {
    pub(crate) fn discarded_bytes(self) -> u64 {
        self.discarded_bytes
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturedDiagnosticStream {
    bytes: Arc<[u8]>,
    truncation: Option<DiagnosticTruncation>,
    fully_drained: bool,
}

impl CapturedDiagnosticStream {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn truncation(&self) -> Option<DiagnosticTruncation> {
        self.truncation
    }

    pub(crate) fn fully_drained(&self) -> bool {
        self.fully_drained
    }

    fn reader_unavailable() -> Self {
        Self {
            bytes: Arc::from([]),
            truncation: None,
            fully_drained: false,
        }
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn from_parts(
        bytes: impl Into<Arc<[u8]>>,
        discarded_bytes: u64,
        fully_drained: bool,
    ) -> Self {
        Self {
            bytes: bytes.into(),
            truncation: (discarded_bytes != 0).then_some(DiagnosticTruncation { discarded_bytes }),
            fully_drained,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepDiagnostic {
    standard_output: CapturedDiagnosticStream,
    standard_error: CapturedDiagnosticStream,
}

impl StepDiagnostic {
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn from_streams(
        standard_output: CapturedDiagnosticStream,
        standard_error: CapturedDiagnosticStream,
    ) -> Self {
        Self {
            standard_output,
            standard_error,
        }
    }

    pub(crate) fn standard_output(&self) -> &CapturedDiagnosticStream {
        &self.standard_output
    }

    pub(crate) fn standard_error(&self) -> &CapturedDiagnosticStream {
        &self.standard_error
    }
}

#[derive(Clone, Default)]
pub struct StepDiagnosticLog {
    entries: Arc<Mutex<BTreeMap<(String, ActionId), StepDiagnostic>>>,
    recovery_handlers: Arc<Mutex<BTreeSet<(String, ActionId)>>>,
    git_capture_failures: Arc<Mutex<BTreeMap<String, serde_json::Value>>>,
}

impl StepDiagnosticLog {
    pub fn record_git_capture_failure(
        &self,
        step: &str,
        failure: &super::git_capture::GitCaptureFailure,
    ) {
        self.git_capture_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(step.to_owned(), failure.capture_diagnostic());
    }

    pub(crate) fn clear_git_capture_failure(&self, step: &str) {
        self.git_capture_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(step);
    }

    pub fn git_capture_failure(&self, step: &str) -> Option<serde_json::Value> {
        self.git_capture_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(step)
            .cloned()
    }

    /// Captured output for a command node in its terminal state: its own command's, or its
    /// workspace checkpoint's when the node failed at `checkpoint` and the checkpoint launched.
    pub fn command_output_for_state<Output>(
        &self,
        step: &str,
        state: &StepState<Output>,
    ) -> Option<StepDiagnostic> {
        let failed_at = match state {
            StepState::Failed { detail } => Some(detail.phase),
            _ => None,
        };
        match failed_at {
            Some(FailurePhase::Start | FailurePhase::Condition) => None,
            Some(FailurePhase::Checkpoint) => self.latest(step, true).or_else(|| self.get(step)),
            Some(FailurePhase::Execution | FailurePhase::OutputCapture) | None => self.get(step),
        }
    }

    /// The output of the node's latest target execution, never a recovery handler's or a
    /// workspace checkpoint's.
    pub(crate) fn get(&self, step: &str) -> Option<StepDiagnostic> {
        self.latest(step, false)
    }

    fn latest(&self, step: &str, checkpoint: bool) -> Option<StepDiagnostic> {
        let recovery_handlers = lock_recovery_handlers(&self.recovery_handlers).clone();
        lock_entries(&self.entries).iter().rev().find_map(
            |((entry_step, invocation), diagnostic)| {
                (entry_step == step
                    && invocation.is_workspace_checkpoint() == checkpoint
                    && !recovery_handlers.contains(&(entry_step.clone(), *invocation)))
                .then(|| diagnostic.clone())
            },
        )
    }

    pub(crate) fn mark_recovery_handler(&self, step: &str, invocation: ActionId) {
        lock_recovery_handlers(&self.recovery_handlers).insert((step.to_owned(), invocation));
    }

    pub(crate) fn is_recovery_handler(&self, step: &str, invocation: ActionId) -> bool {
        lock_recovery_handlers(&self.recovery_handlers).contains(&(step.to_owned(), invocation))
    }

    pub fn get_invocation(&self, step: &str, invocation: ActionId) -> Option<StepDiagnostic> {
        lock_entries(&self.entries)
            .get(&(step.to_owned(), invocation))
            .cloned()
    }

    pub fn invocation_ids(&self, step: &str) -> Vec<ActionId> {
        lock_entries(&self.entries)
            .keys()
            .filter_map(|(entry_step, invocation)| (entry_step == step).then_some(*invocation))
            .collect()
    }

    pub(super) fn start_capture<Deadline, Observer, StandardOutput, StandardError>(
        &self,
        step: String,
        invocation: ActionId,
        maximum_stream_bytes: NonZeroU64,
        standard_output: StandardOutput,
        standard_error: StandardError,
        observer: Observer,
    ) -> PendingStepDiagnostic
    where
        Deadline: Send + 'static,
        Observer: ExecutionObserver<Deadline>,
        StandardOutput: AsyncRead + Unpin + Send + 'static,
        StandardError: AsyncRead + Unpin + Send + 'static,
    {
        let (release, released) = watch::channel(());
        PendingStepDiagnostic {
            log: self.clone(),
            step: step.clone(),
            invocation,
            release,
            standard_output: tokio::spawn(drain_stream(
                standard_output,
                maximum_stream_bytes,
                step.clone(),
                invocation,
                CommandOutputSource::StandardOutput,
                observer.clone(),
                released.clone(),
            )),
            standard_error: tokio::spawn(drain_stream(
                standard_error,
                maximum_stream_bytes,
                step,
                invocation,
                CommandOutputSource::StandardError,
                observer,
                released,
            )),
        }
    }

    pub(super) fn start_standard_error_capture<Deadline, Observer, StandardError>(
        &self,
        step: String,
        invocation: ActionId,
        maximum_stream_bytes: NonZeroU64,
        standard_error: StandardError,
        observer: Observer,
    ) -> PendingStepDiagnostic
    where
        Deadline: Send + 'static,
        Observer: ExecutionObserver<Deadline>,
        StandardError: AsyncRead + Unpin + Send + 'static,
    {
        self.start_capture::<Deadline, _, _, _>(
            step,
            invocation,
            maximum_stream_bytes,
            tokio::io::empty(),
            standard_error,
            observer,
        )
    }

    pub(super) fn record_process_spawn_failure(
        &self,
        step: String,
        invocation: ActionId,
        maximum_stream_bytes: NonZeroU64,
        error: &io::Error,
    ) -> Result<(), serde_json::Error> {
        let mut bytes = serde_json::to_vec(&ProcessSpawnDiagnostic::from_error(error))?;
        bytes.push(b'\n');
        let standard_output = DiagnosticStreamCapture::new(maximum_stream_bytes).finish(true);
        let mut standard_error = DiagnosticStreamCapture::new(maximum_stream_bytes);
        standard_error.capture(&bytes);
        self.record(
            step,
            invocation,
            standard_output,
            standard_error.finish(true),
        );
        Ok(())
    }

    pub(super) fn record_agent_start_failure(
        &self,
        identity: &AgentInvocationIdentity,
        maximum_stream_bytes: NonZeroU64,
        cause: &AgentFailureCause,
    ) {
        if let AgentFailureCause::HarnessStartFailed { stage, error } = cause
            && (*stage != "process spawn"
                || self
                    .get_invocation(identity.step(), identity.invocation())
                    .is_none())
        {
            self.record_adapter_error(
                identity.step().to_owned(),
                identity.invocation(),
                maximum_stream_bytes,
                stage,
                error,
            );
        }
    }

    pub(super) fn record_adapter_error(
        &self,
        step: String,
        invocation: ActionId,
        maximum_stream_bytes: NonZeroU64,
        stage: &str,
        error: &impl std::fmt::Display,
    ) {
        let existing = self.get_invocation(&step, invocation);
        let message = format!("{stage}: {error}\n");
        let mut stderr = DiagnosticStreamCapture::new(maximum_stream_bytes);
        if let Some(existing) = &existing {
            let previous = existing.standard_error();
            let reserved = usize::try_from(maximum_stream_bytes.get())
                .unwrap_or(usize::MAX)
                .saturating_sub(message.len());
            let retained = previous.bytes().len().min(reserved);
            stderr.capture(&previous.bytes()[..retained]);
            stderr.discarded_bytes = previous
                .truncation()
                .map_or(0, |t| t.discarded_bytes())
                .saturating_add(
                    u64::try_from(previous.bytes().len() - retained).unwrap_or(u64::MAX),
                );
        }
        stderr.capture(message.as_bytes());
        let stdout = existing.as_ref().map_or_else(
            || DiagnosticStreamCapture::new(maximum_stream_bytes).finish(true),
            |existing| existing.standard_output().clone(),
        );
        let fully_drained = existing
            .as_ref()
            .is_none_or(|existing| existing.standard_error().fully_drained());
        self.record(step, invocation, stdout, stderr.finish(fully_drained));
    }

    pub(super) fn record(
        &self,
        step: String,
        invocation: ActionId,
        standard_output: CapturedDiagnosticStream,
        standard_error: CapturedDiagnosticStream,
    ) {
        lock_entries(&self.entries).insert(
            (step, invocation),
            StepDiagnostic {
                standard_output,
                standard_error,
            },
        );
    }
}

pub(super) struct DiagnosticStreamCapture {
    maximum_bytes: NonZeroU64,
    retained: Vec<u8>,
    discarded_bytes: u64,
}

impl DiagnosticStreamCapture {
    pub(super) fn new(maximum_bytes: NonZeroU64) -> Self {
        Self {
            maximum_bytes,
            retained: Vec::new(),
            discarded_bytes: 0,
        }
    }

    pub(super) fn capture(&mut self, bytes: &[u8]) {
        let retained_bytes = u64::try_from(self.retained.len()).unwrap_or(u64::MAX);
        let admitted = self.maximum_bytes.get().saturating_sub(retained_bytes);
        let admitted = usize::try_from(admitted)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        self.retained.extend_from_slice(&bytes[..admitted]);
        self.discarded_bytes = self.discarded_bytes.saturating_add(
            u64::try_from(bytes.len().saturating_sub(admitted)).unwrap_or(u64::MAX),
        );
    }

    pub(super) fn finish(self, fully_drained: bool) -> CapturedDiagnosticStream {
        CapturedDiagnosticStream {
            bytes: Arc::from(self.retained),
            truncation: (self.discarded_bytes > 0).then_some(DiagnosticTruncation {
                discarded_bytes: self.discarded_bytes,
            }),
            fully_drained,
        }
    }
}

pub(super) struct PendingStepDiagnostic {
    log: StepDiagnosticLog,
    step: String,
    invocation: ActionId,
    release: watch::Sender<()>,
    standard_output: JoinHandle<CapturedDiagnosticStream>,
    standard_error: JoinHandle<CapturedDiagnosticStream>,
}

impl PendingStepDiagnostic {
    pub(super) fn abort(&self) {
        self.standard_output.abort();
        self.standard_error.abort();
    }

    pub(super) async fn finish(self, grace: impl Future<Output = ()>) {
        let joined = async { tokio::join!(self.standard_output, self.standard_error) };
        tokio::pin!(joined);
        let (standard_output, standard_error) = tokio::select! {
            biased;
            streams = &mut joined => streams,
            () = grace => {
                let _ = self.release.send(());
                joined.await
            }
        };
        self.log.record(
            self.step,
            self.invocation,
            standard_output.unwrap_or_else(|_| CapturedDiagnosticStream::reader_unavailable()),
            standard_error.unwrap_or_else(|_| CapturedDiagnosticStream::reader_unavailable()),
        );
    }
}

async fn drain_stream<Deadline, Observer>(
    mut reader: impl AsyncRead + Unpin,
    maximum_bytes: NonZeroU64,
    step: String,
    invocation: ActionId,
    source: CommandOutputSource,
    observer: Observer,
    mut released: watch::Receiver<()>,
) -> CapturedDiagnosticStream
where
    Deadline: Send + 'static,
    Observer: ExecutionObserver<Deadline>,
{
    let mut capture = DiagnosticStreamCapture::new(maximum_bytes);
    let mut sequence = SourceSequence::first();
    let mut buffer = [0_u8; READ_BUFFER_BYTES];
    let mut remaining_after_release = None;

    let fully_drained = loop {
        let read = if let Some(remaining) = remaining_after_release {
            let length = buffer.len().min(remaining);
            tokio::select! {
                biased;
                // A cooperative scheduler yield can happen even while the pipe has data.
                read = tokio::task::unconstrained(reader.read(&mut buffer[..length])) => read,
                () = ready(()) => break true,
            }
        } else {
            tokio::select! {
                biased;
                _ = released.changed() => {
                    remaining_after_release = Some(POST_RELEASE_DRAIN_LIMIT_BYTES);
                    continue;
                }
                read = reader.read(&mut buffer) => read,
            }
        };
        let read = match read {
            Ok(0) => break true,
            Ok(read) => read,
            Err(failure) if failure.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break false,
        };
        let bytes = Arc::<[u8]>::from(&buffer[..read]);
        capture.capture(&bytes);
        observer
            .observe(ExecutionObservation::CommandOutput(
                CommandOutputObservation {
                    step: step.clone(),
                    invocation,
                    source,
                    sequence,
                    bytes,
                },
            ))
            .await;
        sequence = sequence.next();
        if let Some(remaining) = &mut remaining_after_release {
            *remaining -= read;
            if *remaining == 0 {
                break false;
            }
        }
    };

    observer
        .observe(ExecutionObservation::CommandOutputClosed(
            CommandOutputClosedObservation {
                step,
                invocation,
                source,
                sequence,
            },
        ))
        .await;
    capture.finish(fully_drained)
}

fn lock_entries(
    entries: &Mutex<BTreeMap<(String, ActionId), StepDiagnostic>>,
) -> MutexGuard<'_, BTreeMap<(String, ActionId), StepDiagnostic>> {
    match entries.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn lock_recovery_handlers(
    entries: &Mutex<BTreeSet<(String, ActionId)>>,
) -> MutexGuard<'_, BTreeSet<(String, ActionId)>> {
    match entries.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests;
