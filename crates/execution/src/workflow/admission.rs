use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::future::{Future as _, poll_fn};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;

use super::agent::{AgentCompatibilityProfile, AgentInvocationLimits, PositiveDuration};
use super::artifact::CaptureCancellation;
use super::cancellation::{MAXIMUM_CANCELLATION_GRACE, MINIMUM_CANCELLATION_GRACE};
use super::capacity::WorkflowCapacity;
use super::claude_code::ClaudeCodeConfig;
use super::claude_code::ClaudeCodeStreamJsonV1ProtocolLimits;
use super::codex::CodexAppServerV1ProtocolLimits;
use super::codex::CodexConfig;
use super::document::{
    ClaudeCodeCloudProvider, IntegrationAs, IntegrationProvider, IntegrationRequirement, WaitRule,
    effective_integration_requirement, effective_secret_requirement,
};
use super::execution_root::{AdmittedExecutionRoot, ExecutionRootAdmissionFailure};
use super::git_capture::{
    CloudGitCaptureProjection, GitCaptureContext, GitWorkspaceAdmissionFailure, LocalGitBaseline,
};
use super::pi::PiConfig;
use super::pi::PiJsonV1ProtocolLimits;
use super::resolution::{ResolvedWorkflow, WorkflowContentDigest};
use super::schema_common::is_prefixed_ulid;
use super::step_view::{StepView, StepViewRoot};
use super::step_workspace::{ChildWorkspace, ResolvedWorkspaceCheckpoint, StepWorkspaces};
use super::tree::{TreeFile, ValidatedTree};
use super::validated::{
    ValidatedEdgeTarget, ValidatedHarness, ValidatedRecoveryHandler, ValidatedStep,
};
use super::wait::CredentialWaitReason;
use crate::claude_code::ValidatedClaudeCodeInstallation;
use crate::codex::ValidatedCodexInstallation;
use crate::harness_installation::UntestedHarnessAdvisory;
use crate::harness_installation::is_executable_file;
use crate::pi::ValidatedPiInstallation;

const MAXIMUM_CAPTURED_FILES: usize = 1024;
const MAXIMUM_CAPTURED_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_TOTAL_CAPTURED_BYTES: u64 = 256 * 1024 * 1024;
const MAXIMUM_CAPTURED_GIT_CARRIERS: usize = 1024;
const MAXIMUM_CAPTURED_GIT_CARRIER_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_TOTAL_CAPTURED_GIT_CARRIER_BYTES: u64 = 256 * 1024 * 1024;
const MAXIMUM_INPUT_VALUES: usize = 1024;
const MAXIMUM_INPUT_VALUE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_TOTAL_INPUT_BYTES: u64 = 256 * 1024 * 1024;
const MAXIMUM_LIVE_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAXIMUM_AGENT_PROMPT_BYTES: u64 = 1024 * 1024;
const MAXIMUM_AGENT_ATTACHMENTS: usize = 256;
const MAXIMUM_AGENT_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAXIMUM_AGENT_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
pub(crate) const MAXIMUM_AGENT_RESULT_BYTES: u64 = 8 * 1024 * 1024;
const MAXIMUM_AGENT_RESULT_REJECTION_FEEDBACK_BYTES: u64 = 8 * 1024;
const AGENT_RESULT_VALIDATION_DEADLINE: Duration = Duration::from_secs(60);
const AGENT_RESULT_SETTLEMENT_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancellationReason {
    UserRequest,
    TerminationRequest,
    CallerOutputFailure,
    RunnerShutdown,
    ForceAbort,
}

impl CancellationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserRequest => "user_request",
            Self::TerminationRequest => "termination_request",
            Self::CallerOutputFailure => "caller_output_failure",
            Self::RunnerShutdown => "runner_shutdown",
            Self::ForceAbort => "force_abort",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct CancellationOperationId(u64);

impl CancellationOperationId {
    pub(crate) const fn get(self) -> u64 {
        self.0
    }

    #[cfg(test)]
    pub(crate) const fn fixture(value: u64) -> Self {
        Self(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CancellationOperation {
    Graceful {
        id: CancellationOperationId,
        reason: CancellationReason,
    },
    OrdinaryOnly {
        id: CancellationOperationId,
        reason: CancellationReason,
    },
    /// A graceful stop that settles the stopped ordinary steps `failed` with `interrupted`
    /// instead of `cancelled`.
    Interruption {
        id: CancellationOperationId,
        reason: CancellationReason,
    },
    ForceAbort {
        id: CancellationOperationId,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrdinaryCancellationRequestResult {
    Applied,
    AlreadyRequested,
    FinalizersPreserved,
}

#[derive(Debug)]
struct CancellationOperationState {
    operations: Vec<CancellationOperation>,
    next_id: u64,
    finalization_arming: bool,
    finalization_armed: bool,
    pending_finalization_reason: Option<CancellationReason>,
    pending_force_abort: bool,
    phase_reason: Option<CancellationReason>,
    force_abort_requested: bool,
    /// The ordinary-phase cancellation was requested as a withdrawal.
    withdrawal: bool,
    interruption_requested: bool,
    ordinary_cancellation_requested: bool,
}

impl Default for CancellationOperationState {
    fn default() -> Self {
        Self {
            operations: Vec::with_capacity(3),
            next_id: 1,
            finalization_arming: false,
            finalization_armed: false,
            pending_finalization_reason: None,
            pending_force_abort: false,
            phase_reason: None,
            force_abort_requested: false,
            withdrawal: false,
            interruption_requested: false,
            ordinary_cancellation_requested: false,
        }
    }
}

type PendingPollObserver = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
pub struct CancellationSource {
    reason: watch::Sender<Option<CancellationReason>>,
    operation_version: watch::Sender<u64>,
    operations: Arc<Mutex<CancellationOperationState>>,
    pending_poll_observer: Option<PendingPollObserver>,
}

impl fmt::Debug for CancellationSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CancellationSource")
            .finish_non_exhaustive()
    }
}

impl Default for CancellationSource {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationSource {
    pub fn new() -> Self {
        let (reason, _) = watch::channel(None);
        let (operation_version, _) = watch::channel(0);
        Self {
            reason,
            operation_version,
            operations: Arc::new(Mutex::new(CancellationOperationState::default())),
            pending_poll_observer: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_pending_poll_observer(observer: impl Fn() + Send + Sync + 'static) -> Self {
        let mut source = Self::new();
        source.pending_poll_observer = Some(Arc::new(observer));
        source
    }

    pub fn request_cancellation(&self, reason: CancellationReason) -> bool {
        self.request_graceful(reason, false)
    }

    /// Requests the graceful `user_request` cancellation a withdrawal honored at a `workflow`
    /// step boundary ends the attempt with, and marks it a withdrawal when it is the one the
    /// ordinary phase accepts; false when another cancellation came first or the ordinary
    /// phase has ended.
    pub fn request_withdrawal(&self) -> bool {
        self.request_graceful(CancellationReason::UserRequest, true)
    }

    /// Whether the ordinary-phase cancellation was requested by `request_withdrawal`.
    pub fn withdrawal_requested(&self) -> bool {
        lock_cancellation_operations(&self.operations).withdrawal
    }

    fn request_graceful(&self, reason: CancellationReason, withdrawal: bool) -> bool {
        if reason == CancellationReason::ForceAbort {
            return false;
        }
        let version = {
            let mut state = lock_cancellation_operations(&self.operations);
            if state.finalization_arming || (withdrawal && state.finalization_armed) {
                if withdrawal
                    || state.pending_finalization_reason.is_some()
                    || state.pending_force_abort
                {
                    return false;
                }
                state.pending_finalization_reason = Some(reason);
                None
            } else {
                if state.phase_reason.is_some() || state.force_abort_requested {
                    return false;
                }
                let id = CancellationOperationId(state.next_id);
                state.next_id = state.next_id.saturating_add(1);
                state.phase_reason = Some(reason);
                state.withdrawal = withdrawal;
                state
                    .operations
                    .push(CancellationOperation::Graceful { id, reason });
                Some(u64::try_from(state.operations.len()).unwrap_or(u64::MAX))
            }
        };
        if let Some(version) = version {
            self.reason.send_replace(Some(reason));
            self.operation_version.send_replace(version);
        }
        true
    }

    /// Requests an interruption: the local CLI's stop for a signal or the terminal interface.
    /// Only `UserRequest` and `TerminationRequest` are accepted. While finalization is armed
    /// or being armed, or once a stop was requested, it is exactly
    /// `request_cancellation(reason)`. The runner never makes it.
    pub fn request_interruption(&self, reason: CancellationReason) -> bool {
        if !matches!(
            reason,
            CancellationReason::UserRequest | CancellationReason::TerminationRequest
        ) {
            return false;
        }
        let version = {
            let mut state = lock_cancellation_operations(&self.operations);
            if state.finalization_arming
                || state.finalization_armed
                || state.phase_reason.is_some()
                || state.force_abort_requested
            {
                None
            } else {
                let id = CancellationOperationId(state.next_id);
                state.next_id = state.next_id.saturating_add(1);
                state.phase_reason = Some(reason);
                state.interruption_requested = true;
                state
                    .operations
                    .push(CancellationOperation::Interruption { id, reason });
                Some(u64::try_from(state.operations.len()).unwrap_or(u64::MAX))
            }
        };
        let Some(version) = version else {
            return self.request_cancellation(reason);
        };
        self.reason.send_replace(Some(reason));
        self.operation_version.send_replace(version);
        true
    }

    /// Whether an interruption, rather than a cancellation, stopped ordinary execution.
    pub fn interruption_requested(&self) -> bool {
        lock_cancellation_operations(&self.operations).interruption_requested
    }

    /// Whether ordinary execution accepted a cancellation that preserves finalizers.
    pub fn ordinary_cancellation_requested(&self) -> bool {
        lock_cancellation_operations(&self.operations).ordinary_cancellation_requested
    }

    pub fn request_ordinary_cancellation(
        &self,
        reason: CancellationReason,
    ) -> OrdinaryCancellationRequestResult {
        if reason == CancellationReason::ForceAbort {
            return OrdinaryCancellationRequestResult::AlreadyRequested;
        }
        let version = {
            let mut state = lock_cancellation_operations(&self.operations);
            if state.finalization_arming || state.finalization_armed {
                return OrdinaryCancellationRequestResult::FinalizersPreserved;
            }
            if state.phase_reason.is_some() || state.force_abort_requested {
                return OrdinaryCancellationRequestResult::AlreadyRequested;
            }
            let id = CancellationOperationId(state.next_id);
            state.next_id = state.next_id.saturating_add(1);
            state.phase_reason = Some(reason);
            state.ordinary_cancellation_requested = true;
            state
                .operations
                .push(CancellationOperation::OrdinaryOnly { id, reason });
            u64::try_from(state.operations.len()).unwrap_or(u64::MAX)
        };
        self.reason.send_replace(Some(reason));
        self.operation_version.send_replace(version);
        OrdinaryCancellationRequestResult::Applied
    }

    pub fn request_force_abort(&self) -> bool {
        let admission = {
            let mut state = lock_cancellation_operations(&self.operations);
            if state.finalization_arming {
                if state.force_abort_requested || state.pending_force_abort {
                    return false;
                }
                state.pending_force_abort = true;
                None
            } else {
                if state.force_abort_requested {
                    return false;
                }
                let id = CancellationOperationId(state.next_id);
                state.next_id = state.next_id.saturating_add(1);
                state.force_abort_requested = true;
                let closed_open_gate = state.phase_reason.is_none();
                if closed_open_gate {
                    state.phase_reason = Some(CancellationReason::ForceAbort);
                }
                state
                    .operations
                    .push(CancellationOperation::ForceAbort { id });
                Some((
                    u64::try_from(state.operations.len()).unwrap_or(u64::MAX),
                    closed_open_gate,
                ))
            }
        };
        if let Some((version, closed_open_gate)) = admission {
            if closed_open_gate {
                self.reason
                    .send_replace(Some(CancellationReason::ForceAbort));
            }
            self.operation_version.send_replace(version);
        }
        true
    }

    pub fn cancellation_reason(&self) -> Option<CancellationReason> {
        *self.reason.borrow()
    }

    pub fn finalization_cancellation_requested(&self) -> bool {
        let state = lock_cancellation_operations(&self.operations);
        state.finalization_armed && state.phase_reason.is_some()
            || state.finalization_arming && state.pending_finalization_reason.is_some()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancellation_reason().is_some()
    }

    pub async fn wait_for_cancellation(&self) -> CancellationReason {
        let mut subscription = self.subscribe();
        loop {
            if let Some(reason) = *subscription.borrow_and_update() {
                return reason;
            }
            let _ = subscription.changed().await;
        }
    }

    /// Resolves once a force abort has been requested, even when a graceful cancellation
    /// preceded it and so remains the source's reason.
    pub async fn wait_for_force_abort(&self) {
        let mut operations = self.subscribe_operations();
        loop {
            while let Some(operation) = operations.next_operation() {
                if matches!(operation, CancellationOperation::ForceAbort { .. }) {
                    return;
                }
            }
            let _ = operations.changed().await;
        }
    }

    pub(super) fn subscribe(&self) -> CancellationSubscription {
        CancellationSubscription {
            receiver: self.reason.subscribe(),
            pending_poll_observer: self.pending_poll_observer.clone(),
        }
    }

    pub(super) fn subscribe_operations(&self) -> CancellationOperationSubscription {
        CancellationOperationSubscription {
            source: self.clone(),
            receiver: self.operation_version.subscribe(),
            next_index: 0,
            pending_poll_observer: self.pending_poll_observer.clone(),
        }
    }

    pub(super) fn begin_finalization_arm(&self) -> bool {
        let mut state = lock_cancellation_operations(&self.operations);
        if state.finalization_arming || state.finalization_armed {
            return false;
        }
        state.finalization_arming = true;
        true
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn fixture_begin_finalization_arm(&self) -> bool {
        self.begin_finalization_arm()
    }

    pub(super) fn complete_finalization_arm(&self) -> bool {
        let (reason, version) = {
            let mut state = lock_cancellation_operations(&self.operations);
            if !state.finalization_arming || state.finalization_armed {
                return false;
            }
            state.finalization_arming = false;
            state.finalization_armed = true;
            state.phase_reason = None;
            let previous_operations = state.operations.len();
            let reason = state.pending_finalization_reason.take();
            if let Some(reason) = reason {
                let id = CancellationOperationId(state.next_id);
                state.next_id = state.next_id.saturating_add(1);
                state.phase_reason = Some(reason);
                state
                    .operations
                    .push(CancellationOperation::Graceful { id, reason });
            }
            if state.pending_force_abort && !state.force_abort_requested {
                state.pending_force_abort = false;
                let id = CancellationOperationId(state.next_id);
                state.next_id = state.next_id.saturating_add(1);
                state.force_abort_requested = true;
                if state.phase_reason.is_none() {
                    state.phase_reason = Some(CancellationReason::ForceAbort);
                }
                state
                    .operations
                    .push(CancellationOperation::ForceAbort { id });
            }
            let version = (state.operations.len() > previous_operations)
                .then(|| u64::try_from(state.operations.len()).unwrap_or(u64::MAX));
            (state.phase_reason, version)
        };
        self.reason.send_replace(reason);
        if let Some(version) = version {
            self.operation_version.send_replace(version);
        }
        true
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn fixture_complete_finalization_arm(&self) -> bool {
        self.complete_finalization_arm()
    }

    pub(super) fn abort_finalization_arm(&self) -> bool {
        let mut state = lock_cancellation_operations(&self.operations);
        if !state.finalization_arming || state.finalization_armed {
            return false;
        }
        state.finalization_arming = false;
        state.pending_finalization_reason = None;
        state.pending_force_abort = false;
        true
    }
}

fn lock_cancellation_operations(
    operations: &Mutex<CancellationOperationState>,
) -> MutexGuard<'_, CancellationOperationState> {
    operations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) struct CancellationSubscription {
    receiver: watch::Receiver<Option<CancellationReason>>,
    pending_poll_observer: Option<PendingPollObserver>,
}

impl CancellationSubscription {
    pub(super) async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        wait_for_watch_change(&mut self.receiver, &mut self.pending_poll_observer).await
    }

    pub(super) fn borrow_and_update(&mut self) -> watch::Ref<'_, Option<CancellationReason>> {
        self.receiver.borrow_and_update()
    }

    #[cfg(test)]
    pub(super) fn has_changed(&self) -> Result<bool, watch::error::RecvError> {
        self.receiver.has_changed()
    }
}

pub(super) struct CancellationOperationSubscription {
    source: CancellationSource,
    receiver: watch::Receiver<u64>,
    next_index: usize,
    pending_poll_observer: Option<PendingPollObserver>,
}

impl CancellationOperationSubscription {
    pub(super) fn next_operation(&mut self) -> Option<CancellationOperation> {
        let operation = lock_cancellation_operations(&self.source.operations)
            .operations
            .get(self.next_index)
            .copied();
        if operation.is_some() {
            self.next_index = self.next_index.saturating_add(1);
            self.receiver.borrow_and_update();
        }
        operation
    }

    pub(super) async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
        if self.next_operation_available() {
            return Ok(());
        }
        wait_for_watch_change(&mut self.receiver, &mut self.pending_poll_observer).await
    }

    fn next_operation_available(&self) -> bool {
        lock_cancellation_operations(&self.source.operations)
            .operations
            .len()
            > self.next_index
    }
}

async fn wait_for_watch_change<T: Clone>(
    receiver: &mut watch::Receiver<T>,
    pending_poll_observer: &mut Option<PendingPollObserver>,
) -> Result<(), watch::error::RecvError> {
    let mut observer = pending_poll_observer.take();
    let changed = receiver.changed();
    tokio::pin!(changed);
    poll_fn(|context| {
        let result = changed.as_mut().poll(context);
        if result.is_pending()
            && let Some(observer) = observer.take()
        {
            observer();
        }
        result
    })
    .await
}

#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedFile {
    media_type: Arc<str>,
    bytes: Arc<[u8]>,
}

impl std::fmt::Debug for ResolvedFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResolvedFile(<redacted>)")
    }
}

impl ResolvedFile {
    // A singular File deliberately remains a distinct value type from attachment members.
    pub fn new(media_type: Arc<str>, bytes: Arc<[u8]>) -> Self {
        Self { media_type, bytes }
    }

    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedAttachment {
    media_type: Arc<str>,
    bytes: Arc<[u8]>,
    diagnostic_source_name: Option<Arc<str>>,
}

impl std::fmt::Debug for ResolvedAttachment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResolvedAttachment(<redacted>)")
    }
}

impl ResolvedAttachment {
    pub fn new(media_type: Arc<str>, bytes: Arc<[u8]>) -> Self {
        Self {
            media_type,
            bytes,
            diagnostic_source_name: None,
        }
    }

    pub fn with_diagnostic_source_name(mut self, name: Arc<str>) -> Self {
        self.diagnostic_source_name = Some(name);
        self
    }

    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn diagnostic_source_name(&self) -> Option<&str> {
        self.diagnostic_source_name.as_deref()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedJsonInput {
    source: Arc<[u8]>,
    value: Arc<Value>,
    canonical: Arc<[u8]>,
}

#[derive(Debug)]
pub enum ResolvedJsonInputError {
    InvalidSource(serde_json::Error),
    Canonicalization(super::canonical_json::CanonicalJsonError),
}

impl fmt::Display for ResolvedJsonInputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidSource(_) => "named JSON source is invalid",
            Self::Canonicalization(error) => match error {
                super::canonical_json::CanonicalJsonError::SizeLimitExceeded => {
                    "named JSON canonicalization exceeded its limit"
                }
                super::canonical_json::CanonicalJsonError::SerializationFailed => {
                    "named JSON canonicalization failed"
                }
            },
        })
    }
}

impl std::error::Error for ResolvedJsonInputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSource(error) => Some(error),
            Self::Canonicalization(_) => None,
        }
    }
}

impl ResolvedJsonInput {
    pub fn from_source(source: Arc<[u8]>) -> Result<Self, ResolvedJsonInputError> {
        let value = Arc::new(
            useful_support::strict_json_from_slice(&source)
                .map_err(ResolvedJsonInputError::InvalidSource)?,
        );
        let canonical = super::canonical_json::to_bounded_bytes(&value, u64::MAX)
            .map_err(ResolvedJsonInputError::Canonicalization)?;
        Ok(Self {
            source,
            value,
            canonical,
        })
    }

    /// JSON `null`, the value an omitted optional JSON input receives.
    fn null() -> Self {
        Self {
            source: Arc::from(&b"null"[..]),
            value: Arc::new(Value::Null),
            canonical: Arc::from(&b"null"[..]),
        }
    }

    pub fn source(&self) -> &[u8] {
        &self.source
    }

    pub fn value(&self) -> &Value {
        &self.value
    }

    pub(crate) fn value_arc(&self) -> Arc<Value> {
        Arc::clone(&self.value)
    }

    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
}

impl std::fmt::Debug for ResolvedJsonInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResolvedJsonInput(<redacted>)")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum ResolvedInput {
    Text(Arc<str>),
    Json(ResolvedJsonInput),
    File(ResolvedFile),
    Attachments(Arc<[ResolvedAttachment]>),
}

impl std::fmt::Debug for ResolvedInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResolvedInput(<redacted>)")
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct ResolvedInputs {
    values: BTreeMap<String, ResolvedInput>,
}

impl std::fmt::Debug for ResolvedInputs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ResolvedInputs(<redacted>)")
    }
}

impl ResolvedInputs {
    pub fn new(values: BTreeMap<String, ResolvedInput>) -> Self {
        Self { values }
    }

    /// The inputs by name; a Cloud tree run hands each to `useful workflow run create`.
    pub fn values(&self) -> &BTreeMap<String, ResolvedInput> {
        &self.values
    }

    pub fn get(&self, name: &str) -> Option<&ResolvedInput> {
        self.values.get(name)
    }

    /// Sets the input `name` to `value`, replacing any value it had: a successor's
    /// `--input-text` on top of the projected inputs.
    pub fn insert(&mut self, name: String, value: ResolvedInput) {
        self.values.insert(name, value);
    }
}

#[derive(Clone, Debug)]
pub struct CancellationPolicy {
    source: CancellationSource,
    grace: Duration,
}

impl CancellationPolicy {
    pub fn new(source: CancellationSource, grace: Duration) -> Self {
        Self { source, grace }
    }

    pub fn source(&self) -> &CancellationSource {
        &self.source
    }

    pub fn grace(&self) -> Duration {
        self.grace
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EnvironmentSnapshot {
    variables: Arc<BTreeMap<OsString, OsString>>,
    step_credential_request: Option<Arc<StepCredentialRequest>>,
    step_view: Option<Arc<StepView>>,
}

impl EnvironmentSnapshot {
    pub fn new<I, Name, Value>(variables: I) -> Self
    where
        I: IntoIterator<Item = (Name, Value)>,
        Name: Into<OsString>,
        Value: Into<OsString>,
    {
        Self {
            variables: Arc::new(
                variables
                    .into_iter()
                    .map(|(name, value)| (name.into(), value.into()))
                    .collect(),
            ),
            step_credential_request: None,
            step_view: None,
        }
    }

    pub fn variables(&self) -> &BTreeMap<OsString, OsString> {
        &self.variables
    }

    pub fn variable(&self, name: &OsStr) -> Option<&OsStr> {
        self.variables.get(name).map(OsString::as_os_str)
    }

    pub(super) fn step_credential_request(&self) -> Option<&Arc<StepCredentialRequest>> {
        self.step_credential_request.as_ref()
    }

    pub(crate) fn step_view(&self) -> Option<&StepView> {
        self.step_view.as_deref()
    }

    /// Cover runner-private roots whenever a program starts with this environment.
    pub fn with_step_view_roots(self, hidden: Vec<StepViewRoot>) -> Self {
        self.with_step_view((!hidden.is_empty()).then(|| StepView::with_hidden(hidden)))
    }

    pub fn with_step_view(mut self, view: Option<StepView>) -> Self {
        self.step_view = view.map(Arc::new);
        self
    }

    pub(super) fn with_variable(&self, name: OsString, value: OsString) -> Self {
        let mut variables = self.variables.as_ref().clone();
        variables.insert(name, value);
        Self {
            variables: Arc::new(variables),
            step_credential_request: self.step_credential_request.clone(),
            step_view: self.step_view.clone(),
        }
    }

    /// `PATH` led by `<copy_root>/<program>` for each of `programs` in declared order, ahead
    /// of this environment's value, and `USEFUL_WORKFLOW_ROOT` naming `copy_root`. A copy
    /// root that cannot be a `PATH` entry, one containing `:`, fails with the cause.
    pub(crate) fn with_tree_copy(
        &self,
        copy_root: &Path,
        programs: &[String],
    ) -> Result<Self, env::JoinPathsError> {
        let mut environment = self.with_variable(
            "USEFUL_WORKFLOW_ROOT".into(),
            copy_root.as_os_str().to_owned(),
        );
        if !programs.is_empty() {
            let mut path = env::join_paths(program_directories(programs, copy_root))?;
            if let Some(inherited) = self.variable(OsStr::new("PATH")) {
                path.push(":");
                path.push(inherited);
            }
            environment = environment.with_variable("PATH".into(), path);
        }
        Ok(environment)
    }

    /// Excludes runner-private names from the launching environment. Keeps fixed inherited
    /// names, the file's `environmentPassthrough` and required integration and secret names.
    pub(crate) fn for_workflow_children(
        &self,
        passthrough: &BTreeSet<String>,
        integrations: &BTreeSet<&'static str>,
        secrets: &BTreeSet<String>,
    ) -> Self {
        self.without_variables_matching(|name| {
            let Some(name_string) = name.to_str() else {
                return true;
            };
            is_managed_runner_private_environment_name(name)
                || !(is_base_workflow_environment_name(name)
                    || passthrough.contains(name_string)
                    || integrations.contains(name_string)
                    || secrets.contains(name_string))
        })
    }

    /// Removes the file-declared passthrough names a node omits, keeping fixed inherited
    /// names, required integration and secret names, and engine variables.
    fn narrowed_for_node(
        &self,
        root: &BTreeSet<String>,
        kept: &BTreeSet<String>,
        integrations: &BTreeSet<&'static str>,
        secrets: &BTreeSet<String>,
    ) -> Self {
        self.without_variables_matching(|name| {
            !is_base_workflow_environment_name(name)
                && name.to_str().is_some_and(|name| {
                    root.contains(name)
                        && !kept.contains(name)
                        && !integrations.contains(name)
                        && !secrets.contains(name)
                })
        })
    }

    pub fn without_managed_runner_credentials_and_helpers(&self) -> Self {
        self.without_variables_matching(is_managed_runner_private_environment_name)
    }

    fn without_variables_matching(&self, excluded: impl Fn(&OsStr) -> bool) -> Self {
        Self {
            variables: Arc::new(
                self.variables
                    .iter()
                    .filter(|(name, _)| !excluded(name))
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect(),
            ),
            step_credential_request: None,
            step_view: self.step_view.clone(),
        }
    }
}

fn is_base_workflow_environment_name(name: &OsStr) -> bool {
    matches!(
        name.as_encoded_bytes(),
        b"PATH"
            | b"HOME"
            | b"USER"
            | b"LOGNAME"
            | b"LANG"
            | b"LC_ALL"
            | b"LC_CTYPE"
            | b"TERM"
            | b"TMPDIR"
    )
}

/// The grant token names: a workflow may declare them in `environmentPassthrough`
/// although `GH_TOKEN` is a GitHub credential name and the Linear names start with
/// `USEFUL_`. On a runner a step that declares one receives the service's own value
/// where the service environment sets the provider's names, and otherwise the run's
/// grant token.
pub fn grant_token_environment_names() -> [&'static str; 3] {
    [
        "GH_TOKEN",
        "USEFUL_LINEAR_ACCESS_TOKEN",
        "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
    ]
}

/// The names a step receives only because its workflow lists them in
/// `environmentPassthrough`: a name of the passthrough grammar that is neither reserved
/// nor one every step inherits. A workflow may still list an inherited name; this
/// predicate refuses it because declaring it adds nothing.
pub fn is_declared_only_environment_name(name: &str) -> bool {
    let name_os = OsStr::new(name);
    is_environment_passthrough_name(name)
        && !is_managed_runner_private_environment_name(name_os)
        && !is_base_workflow_environment_name(name_os)
}

/// The `environmentPassthrough` name grammar: an ASCII letter or `_`, then ASCII
/// letters, digits and `_`.
pub fn is_environment_passthrough_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn is_grant_token_environment_name(name: &OsStr) -> bool {
    grant_token_environment_names()
        .iter()
        .any(|grant| name.as_encoded_bytes() == grant.as_bytes())
}

fn is_engine_reserved_environment_name(name: &OsStr) -> bool {
    (name.as_encoded_bytes().starts_with(b"USEFUL_") && !is_grant_token_environment_name(name))
        || name.as_encoded_bytes() == b"SCHERZO_CONTINUATION_CONTEXT"
}

/// Whether a name is reserved for the engine or the runner's services.
pub fn is_managed_runner_private_environment_name(name: &OsStr) -> bool {
    if is_engine_reserved_environment_name(name) {
        return true;
    }
    let name = name.as_encoded_bytes();
    matches!(
        name,
        b"GIT_ASKPASS"
            | b"GIT_ASKPASS_REQUIRE"
            | b"GIT_TERMINAL_PROMPT"
            | b"GIT_CURL_VERBOSE"
            | b"GIT_CONFIG"
            | b"GIT_CONFIG_COUNT"
            | b"GIT_CONFIG_PARAMETERS"
            | b"GIT_CONFIG_GLOBAL"
            | b"GIT_CONFIG_NOSYSTEM"
            | b"GIT_CONFIG_SYSTEM"
            | b"GIT_SSH"
            | b"GIT_SSH_COMMAND"
            | b"SSH_ASKPASS"
            | b"SSH_ASKPASS_REQUIRE"
            | b"SSH_AUTH_SOCK"
            | b"SSH_AGENT_PID"
            | b"GITHUB_TOKEN"
    ) || name.starts_with(b"GIT_CONFIG_KEY_")
        || name.starts_with(b"GIT_CONFIG_VALUE_")
        || name.starts_with(b"GIT_TRACE")
}

pub(super) fn is_protected_secret_environment_name(name: &str) -> bool {
    let name_os = OsStr::new(name);
    // The private-name check also covers the reserved USEFUL_ names.
    name.starts_with("SCHERZO_")
        || is_base_workflow_environment_name(name_os)
        || (name != "GITHUB_TOKEN" && is_managed_runner_private_environment_name(name_os))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CaptureLimits {
    maximum_files: usize,
    maximum_file_bytes: u64,
    maximum_total_bytes: u64,
    maximum_git_carriers: usize,
    maximum_git_carrier_bytes: u64,
    maximum_total_git_carrier_bytes: u64,
}

impl CaptureLimits {
    pub(crate) fn new(
        maximum_files: usize,
        maximum_file_bytes: u64,
        maximum_total_bytes: u64,
    ) -> Self {
        Self {
            maximum_files,
            maximum_file_bytes,
            maximum_total_bytes,
            maximum_git_carriers: MAXIMUM_CAPTURED_GIT_CARRIERS,
            maximum_git_carrier_bytes: MAXIMUM_CAPTURED_GIT_CARRIER_BYTES,
            maximum_total_git_carrier_bytes: MAXIMUM_TOTAL_CAPTURED_GIT_CARRIER_BYTES,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_git_carrier_limits(
        mut self,
        maximum_git_carriers: usize,
        maximum_git_carrier_bytes: u64,
        maximum_total_git_carrier_bytes: u64,
    ) -> Self {
        self.maximum_git_carriers = maximum_git_carriers;
        self.maximum_git_carrier_bytes = maximum_git_carrier_bytes;
        self.maximum_total_git_carrier_bytes = maximum_total_git_carrier_bytes;
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct InputLimits {
    maximum_values: usize,
    maximum_value_bytes: u64,
    maximum_total_bytes: u64,
    maximum_live_bytes: u64,
}

impl InputLimits {
    pub(crate) fn new(
        maximum_values: usize,
        maximum_value_bytes: u64,
        maximum_total_bytes: u64,
        maximum_live_bytes: u64,
    ) -> Self {
        Self {
            maximum_values,
            maximum_value_bytes,
            maximum_total_bytes,
            maximum_live_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionPolicyLimits {
    maximum_parallel_steps: usize,
    capture: CaptureLimits,
    input: InputLimits,
    maximum_step_log_bytes: u64,
}

impl ExecutionPolicyLimits {
    pub(crate) fn new(
        maximum_parallel_steps: usize,
        capture: CaptureLimits,
        input: InputLimits,
        maximum_step_log_bytes: u64,
    ) -> Self {
        Self {
            maximum_parallel_steps,
            capture,
            input,
            maximum_step_log_bytes,
        }
    }
}

pub fn default_execution_policy_limits(maximum_parallel_steps: usize) -> ExecutionPolicyLimits {
    ExecutionPolicyLimits::new(
        maximum_parallel_steps,
        CaptureLimits::new(
            MAXIMUM_CAPTURED_FILES,
            MAXIMUM_CAPTURED_FILE_BYTES,
            MAXIMUM_TOTAL_CAPTURED_BYTES,
        ),
        InputLimits::new(
            MAXIMUM_INPUT_VALUES,
            MAXIMUM_INPUT_VALUE_BYTES,
            MAXIMUM_TOTAL_INPUT_BYTES,
            MAXIMUM_LIVE_INPUT_BYTES,
        ),
        super::MAXIMUM_RETAINED_BYTES_PER_STREAM,
    )
}

#[derive(Clone, Debug)]
enum GitCaptureAdmission {
    None,
    Local,
    LocalBaseline(LocalGitBaseline),
    LocalBaselineUnavailable,
    Cloud(CloudGitCaptureProjection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkflowCapacityBudget {
    pub maximum_invocations: u64,
    pub diagnostic_retention_bytes: u64,
    pub native_session_retention_bytes: u64,
    pub aggregate_retention_bytes: u64,
    pub encoded_outbox_bytes: u64,
}

impl WorkflowCapacityBudget {
    pub(crate) const fn supported_maximum() -> Self {
        Self {
            maximum_invocations: 488,
            diagnostic_retention_bytes: 134_217_728,
            native_session_retention_bytes: 67_108_864,
            aggregate_retention_bytes: 201_326_592,
            encoded_outbox_bytes: 1_024_720_896,
        }
    }

    #[cfg(test)]
    pub(crate) fn exact(capacity: &WorkflowCapacity) -> Self {
        let requirements = capacity.requirements;
        Self {
            maximum_invocations: requirements.maximum_invocations,
            diagnostic_retention_bytes: requirements.diagnostic_retention_bytes,
            native_session_retention_bytes: requirements.native_session_retention_bytes,
            aggregate_retention_bytes: requirements.aggregate_retention_bytes,
            encoded_outbox_bytes: requirements.encoded_outbox_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkflowExecutionContract {
    General,
    WorkflowV1CloudInputsArtifactsV1,
}

impl WorkflowExecutionContract {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::General => "workflow_v1_general@1",
            Self::WorkflowV1CloudInputsArtifactsV1 => "workflow_v1_cloud_inputs_artifacts@1",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedWorkflowCapacity {
    pub resolved: WorkflowCapacity,
    pub execution_contract: WorkflowExecutionContract,
    pub maximum_transitions: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceRevisionProvenance {
    branch: Option<Arc<str>>,
    commit_oid: Arc<str>,
    definition: Option<(Arc<str>, Arc<str>)>,
}

impl SourceRevisionProvenance {
    /// A source revision: the commit the execution root is checked out at, its branch when
    /// one applies, and the branch and commit the workflow was pinned at when they are
    /// known. A Cloud run's comes from its execution spec and a local run's from
    /// `--source-revision` and its manifest.
    pub fn from_parts(
        commit_oid: impl Into<Arc<str>>,
        branch: Option<impl Into<Arc<str>>>,
        definition: Option<(impl Into<Arc<str>>, impl Into<Arc<str>>)>,
    ) -> Self {
        Self {
            branch: branch.map(Into::into),
            commit_oid: commit_oid.into(),
            definition: definition.map(|(branch, commit_oid)| (branch.into(), commit_oid.into())),
        }
    }

    /// The commit the execution root is checked out at (`USEFUL_SOURCE_COMMIT_OID`).
    pub fn commit_oid(&self) -> &str {
        &self.commit_oid
    }

    /// The workspace branch (`USEFUL_SOURCE_BRANCH`), when one applies.
    pub fn branch(&self) -> Option<&str> {
        self.branch.as_deref()
    }

    /// The branch and commit the workflow was pinned at (`USEFUL_WORKFLOW_SOURCE_BRANCH`
    /// and `USEFUL_WORKFLOW_SOURCE_COMMIT_OID`), when given.
    pub fn definition(&self) -> Option<(&str, &str)> {
        self.definition
            .as_ref()
            .map(|(branch, commit_oid)| (branch.as_ref(), commit_oid.as_ref()))
    }
}

/// The actor named by the host for a run and made available to its steps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum RunActor {
    #[default]
    None,
    App,
    #[non_exhaustive]
    Member {
        id: Arc<str>,
        name: Option<Arc<str>>,
    },
}

impl RunActor {
    /// Names a member by principal id, with an optional display name.
    pub fn member(id: &str, name: Option<&str>) -> Result<Self, RunActorError> {
        if !is_prefixed_ulid(id, "prn_") {
            return Err(RunActorError::InvalidPrincipalId);
        }
        if name.is_some_and(|name| {
            name.is_empty() || name.chars().count() > 255 || name.chars().any(char::is_control)
        }) {
            return Err(RunActorError::InvalidName);
        }
        Ok(Self::Member {
            id: Arc::from(id),
            name: name.map(Arc::from),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunActorError {
    InvalidPrincipalId,
    InvalidName,
}

impl fmt::Display for RunActorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPrincipalId => "actor id must be a principal id",
            Self::InvalidName => {
                "actor name must be 1 to 255 characters without control characters"
            }
        })
    }
}

impl std::error::Error for RunActorError {}

/// The variable that carries a Codex login to its harness: the runner offers a member's
/// login through it and the Codex adapter reads its home from it.
pub const CODEX_LOGIN_VARIABLE: &str = "CODEX_HOME";

/// The variable that carries a Claude Code login to its harness.
pub const CLAUDE_CODE_LOGIN_VARIABLE: &str = "CLAUDE_CONFIG_DIR";
/// The OAuth token a host or legacy login check can supply to Claude Code.
pub const CLAUDE_CODE_OAUTH_TOKEN_VARIABLE: &str = "CLAUDE_CODE_OAUTH_TOKEN";

/// The variable that carries an Anthropic API key to Claude Code.
pub const CLAUDE_CODE_API_KEY_VARIABLE: &str = "ANTHROPIC_API_KEY";

/// The variable a runner sets to `cloud` in the environment of each `useful` command it
/// starts for an assignment admitted in `cloud` mode, and removes from every other: such a
/// command makes its own provider calls with the names the runner offered alone. It is a `USEFUL_` name, so no step receives it and no workflow can
/// forward it.
pub const USEFUL_RUNNER_CREDENTIAL_MODE: &str = "USEFUL_RUNNER_CREDENTIAL_MODE";

/// The runner sets this to `1` for its tree run commands so the engine uses the runner's
/// workspace entry and replay policy. Workflow steps cannot inherit or forward it.
pub const USEFUL_RUNNER_MANAGED_WORKFLOW: &str = "USEFUL_RUNNER_MANAGED_WORKFLOW";

/// How the harness of one agent invocation that received its login variable answered it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessLoginOutcome {
    /// The invocation succeeded.
    Accepted,
    /// The invocation failed with the harness error `unauthorized`.
    Refused,
    /// The invocation reached a provider usage limit, with the reset in Unix
    /// seconds when the harness reported one.
    Exhausted { resets_at: Option<u64> },
}

/// One provider the step can receive, including the names that reach it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepCredentialRequirement {
    pub provider: IntegrationProvider,
    pub side: IntegrationAs,
    pub declared: bool,
    pub names: Vec<String>,
}

/// The workflow file, node ID, and provider requirements of one step about to start.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepCredentialRequest {
    pub workflow_path: String,
    pub step: String,
    pub requirements: Vec<StepCredentialRequirement>,
    /// Listed providers the tree root requires and this file omits.
    pub withheld: Vec<IntegrationProvider>,
    /// The file's required secret keys and sides.
    pub secrets: Vec<(String, IntegrationAs)>,
    /// This start continues a credential wait resolved by a retry control.
    pub retrying_credential_wait: bool,
    /// The coding agent the step runs, when it has a credential provider.
    /// The socket requires this field even when it is null.
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    pub agent: Option<IntegrationProvider>,
}

/// Nonsecret identity of a coding-agent credential the runner offered to a step.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StepCredentialIdentity {
    NativeLogin {
        id: String,
        generation: u64,
    },
    Key {
        id: String,
        version: u64,
    },
    HostDeclaration {
        id: String,
    },
    /// The runner could identify no credential for this provider.
    Unidentified,
}

/// The credential pick of a failed harness invocation and when it failed.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FailedStepCredential {
    pub identity: StepCredentialIdentity,
    /// The failure time in RFC 3339.
    pub failed_at: String,
}

/// How one agent invocation's harness answered the credential requested for it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepCredentialObservation {
    pub workflow_path: String,
    pub step: String,
    pub provider: IntegrationProvider,
    pub identity: Option<StepCredentialIdentity>,
    pub outcome: HarnessLoginOutcome,
}

/// The credential variable names and values offered to a step.
pub type StepCredentialEnvironment = BTreeMap<OsString, OsString>;

/// How the resolver answered one provider's requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepCredentialOutcome {
    Met,
    Unmet {
        reason: CredentialWaitReason,
        /// The reported reset of an exhausted credential, in Unix seconds.
        resets_at: Option<u64>,
        /// There is no member who can repair this requirement.
        no_member: bool,
    },
    /// The run acts as no member, and only a member's credential can meet the requirement.
    Unavailable,
    Unanswered,
}

impl StepCredentialOutcome {
    pub const fn unmet(reason: CredentialWaitReason) -> Self {
        Self::Unmet {
            reason,
            resets_at: None,
            no_member: false,
        }
    }
}

/// A runner-held credential used under one variable for a single step.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct StepCredentialLease {
    pub id: String,
    pub variable: String,
}

/// The environment and the resolution of each required provider and secret. An
/// optional passthrough provider also has an outcome when a credential is offered.
#[derive(Default, Eq, PartialEq)]
pub struct StepCredentialAnswer {
    pub environment: StepCredentialEnvironment,
    /// Environment names of requested or withheld listed providers the resolver knows.
    pub provider_names: BTreeMap<IntegrationProvider, Vec<String>>,
    pub outcomes: BTreeMap<IntegrationProvider, StepCredentialOutcome>,
    /// Secret outcomes are Met or Unmet. A key can have no outcome.
    pub secret_outcomes: BTreeMap<String, StepCredentialOutcome>,
    pub leases: Vec<StepCredentialLease>,
    pub identities: BTreeMap<IntegrationProvider, StepCredentialIdentity>,
    pub private_directories: Vec<PathBuf>,
}

impl fmt::Debug for StepCredentialAnswer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StepCredentialAnswer")
            .field("outcomes", &self.outcomes)
            .field("secret_outcomes", &self.secret_outcomes)
            .finish_non_exhaustive()
    }
}

/// The host's credential resolver. Calls run on blocking workers.
pub trait StepCredentialResolver: Send + Sync {
    /// Called before a step starts. On failure the step receives none of the requested
    /// providers' variables and each declared provider is unanswered.
    fn resolve(&self, request: StepCredentialRequest) -> std::io::Result<StepCredentialAnswer>;

    /// End a step's use of the credential, optionally recording the harness result.
    fn release(
        &self,
        _lease: StepCredentialLease,
        _outcome: Option<HarnessLoginOutcome>,
    ) -> std::io::Result<()> {
        Ok(())
    }

    /// Check whether a credential would be offered without recording a step's pick.
    fn probe(&self, _requirement: &StepCredentialRequirement) -> std::io::Result<bool> {
        Ok(false)
    }

    /// Check whether a required secret would be offered without recording a step's pick.
    fn probe_secret(&self, _key: &str, _side: IntegrationAs) -> std::io::Result<bool> {
        Ok(false)
    }

    /// Check whether Cloud has confirmed that the run has no member actor.
    fn run_has_no_member(&self) -> std::io::Result<bool> {
        Ok(false)
    }

    /// Check whether the credential that would be offered is different or has been repaired.
    fn probe_repair(
        &self,
        _requirement: &StepCredentialRequirement,
        _failed: &FailedStepCredential,
    ) -> std::io::Result<bool> {
        Ok(false)
    }

    /// Called when the harness settles with an answer about its credential. Returns
    /// whether this resolver supplied an API key to that harness.
    fn observe(&self, _observation: StepCredentialObservation) -> bool {
        false
    }
}

#[derive(Clone)]
struct SharedStepCredentialResolver(Arc<dyn StepCredentialResolver>);

impl fmt::Debug for SharedStepCredentialResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StepCredentialResolver")
    }
}

pub(crate) struct ResolvedStepEnvironment {
    pub(crate) environment: EnvironmentSnapshot,
    pub(crate) leases: StepCredentialLeases,
}

#[derive(Default)]
pub(crate) struct ResolvedCredentialOutcomes {
    pub(crate) providers: BTreeMap<IntegrationProvider, StepCredentialOutcome>,
    pub(crate) secrets: BTreeMap<String, StepCredentialOutcome>,
}

#[derive(Default)]
pub(crate) struct StepCredentialLeases {
    resolver: Option<SharedStepCredentialResolver>,
    leases: Vec<StepCredentialLease>,
    identities: BTreeMap<IntegrationProvider, StepCredentialIdentity>,
}

impl StepCredentialLeases {
    pub(crate) fn identity(
        &self,
        provider: IntegrationProvider,
    ) -> Option<&StepCredentialIdentity> {
        self.identities.get(&provider)
    }

    /// Carry the outcome only for the variable that the harness actually used.
    pub(crate) async fn release(&mut self, outcome: Option<(&'static str, HarnessLoginOutcome)>) {
        if !self.leases.is_empty() {
            let _ = tokio::task::spawn_blocking(self.take_release(outcome)).await;
        }
    }

    fn take_release(
        &mut self,
        outcome: Option<(&'static str, HarnessLoginOutcome)>,
    ) -> impl FnOnce() + use<> {
        let resolver = self.resolver.take();
        let leases = std::mem::take(&mut self.leases);
        move || {
            if let Some(resolver) = resolver {
                for lease in leases {
                    let outcome = outcome
                        .filter(|(variable, _)| *variable == lease.variable)
                        .map(|(_, outcome)| outcome);
                    let _ = resolver.0.release(lease, outcome);
                }
            }
        }
    }

    pub(crate) fn release_blocking(&mut self) {
        self.take_release(None)();
    }
}

impl Drop for StepCredentialLeases {
    fn drop(&mut self) {
        if self.leases.is_empty() {
            return;
        }
        // A cancelled resolver worker can still return leases after its caller moved on.
        let release = self.take_release(None);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(release)),
            Err(_) => release(),
        }
    }
}

#[derive(Clone, Debug)]
enum ExecutionRootRequest {
    Path(PathBuf),
    Bound(ChildWorkspace),
}

#[derive(Clone, Debug)]
pub struct ExecutionContext {
    root: ExecutionRootRequest,
    limits: ExecutionPolicyLimits,
    environment: EnvironmentSnapshot,
    step_credentials: Option<SharedStepCredentialResolver>,
    cancellation: CancellationPolicy,
    source_revision: Option<SourceRevisionProvenance>,
    run_actor: RunActor,
    parent_integration_requirement: Option<IntegrationRequirement>,
    parent_forwarded_integration_names: BTreeSet<&'static str>,
    parent_secret_requirement: Option<BTreeMap<String, IntegrationAs>>,
    pi_installation: Option<ValidatedPiInstallation>,
    claude_code_installation: Option<ValidatedClaudeCodeInstallation>,
    codex_installation: Option<ValidatedCodexInstallation>,
    git_capture: GitCaptureAdmission,
    continuation_reexecuted: Option<BTreeSet<String>>,
    capacity_budget: WorkflowCapacityBudget,
    tree: Option<ValidatedTree>,
    conditions: BTreeSet<(String, String)>,
}

impl ExecutionContext {
    pub fn new(
        root: PathBuf,
        limits: ExecutionPolicyLimits,
        environment: EnvironmentSnapshot,
        cancellation: CancellationPolicy,
    ) -> Self {
        Self {
            root: ExecutionRootRequest::Path(root),
            limits,
            environment,
            step_credentials: None,
            cancellation,
            source_revision: None,
            run_actor: RunActor::default(),
            parent_integration_requirement: None,
            parent_forwarded_integration_names: BTreeSet::new(),
            parent_secret_requirement: None,
            pi_installation: None,
            claude_code_installation: None,
            codex_installation: None,
            git_capture: GitCaptureAdmission::None,
            continuation_reexecuted: None,
            capacity_budget: WorkflowCapacityBudget::supported_maximum(),
            tree: None,
            conditions: BTreeSet::new(),
        }
    }

    /// Asks the host for the step's credentials when it starts.
    pub fn with_step_credentials(mut self, resolver: Arc<dyn StepCredentialResolver>) -> Self {
        self.step_credentials = Some(SharedStepCredentialResolver(resolver));
        self
    }

    /// Cover runner-private roots whenever a program starts for a step.
    pub fn with_step_view_roots(mut self, hidden: Vec<StepViewRoot>) -> Self {
        self.environment = self.environment.with_step_view_roots(hidden);
        self
    }

    /// The `(source, event)` pairs the caller's condition sources evaluate, against which
    /// admission checks each `external` wait's rule; none unless given.
    pub fn with_conditions<'a>(
        mut self,
        supported: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        self.conditions = supported
            .into_iter()
            .map(|(source, event)| (source.to_owned(), event.to_owned()))
            .collect();
        self
    }

    /// Admission from a tree: probe its `requires.tools` and record it for the run
    /// copy.
    pub fn with_tree(mut self, tree: ValidatedTree) -> Self {
        self.tree = Some(tree);
        self
    }

    pub fn with_source_revision(mut self, source_revision: SourceRevisionProvenance) -> Self {
        self.source_revision = Some(source_revision);
        self
    }

    pub fn with_run_actor(mut self, run_actor: RunActor) -> Self {
        self.run_actor = run_actor;
        self
    }

    /// The effective integration requirement of the workflow that runs this child, and
    /// the integration names that workflow forwards through `environmentPassthrough`
    /// (`AdmittedExecutionContext::forwarded_integration_names`).
    pub fn with_parent_integration_requirement(
        mut self,
        requirement: IntegrationRequirement,
        forwarded_names: BTreeSet<&'static str>,
    ) -> Self {
        self.parent_integration_requirement = Some(requirement);
        self.parent_forwarded_integration_names = forwarded_names;
        self
    }

    /// The effective secret requirement of the workflow that runs this child.
    pub fn with_parent_secret_requirement(
        mut self,
        requirement: BTreeMap<String, IntegrationAs>,
    ) -> Self {
        self.parent_secret_requirement = Some(requirement);
        self
    }

    pub fn with_child_workspace(mut self, workspace: ChildWorkspace) -> Self {
        self.root = ExecutionRootRequest::Bound(workspace);
        self
    }

    pub fn with_local_git_capture(mut self) -> Self {
        self.git_capture = GitCaptureAdmission::Local;
        self
    }

    pub fn with_local_git_baseline(mut self, baseline: Option<LocalGitBaseline>) -> Self {
        self.git_capture = baseline.map_or(
            GitCaptureAdmission::LocalBaselineUnavailable,
            GitCaptureAdmission::LocalBaseline,
        );
        self
    }

    pub fn with_cloud_git_capture(mut self, projection: CloudGitCaptureProjection) -> Self {
        self.git_capture = GitCaptureAdmission::Cloud(projection);
        self
    }

    /// Continuation alone can avoid re-admitting Git outputs that are inherited.
    /// The locked claim independently verifies the exact reexecution partition.
    pub fn with_continuation_reexecuted_steps(mut self, steps: &[String]) -> Self {
        self.continuation_reexecuted = Some(steps.iter().cloned().collect());
        self
    }

    pub fn with_capacity_budget(mut self, budget: WorkflowCapacityBudget) -> Self {
        self.capacity_budget = budget;
        self
    }

    pub fn with_pi_installation(mut self, installation: ValidatedPiInstallation) -> Self {
        self.pi_installation = Some(installation);
        self
    }

    pub fn with_claude_code_installation(
        mut self,
        installation: ValidatedClaudeCodeInstallation,
    ) -> Self {
        self.claude_code_installation = Some(installation);
        self
    }

    pub fn with_codex_installation(mut self, installation: ValidatedCodexInstallation) -> Self {
        self.codex_installation = Some(installation);
        self
    }

    /// One advisory per validated installation admitted as untested, in Pi, Claude Code,
    /// Codex order. The context holds one installation per selected harness.
    pub fn untested_harness_advisories(&self) -> Vec<UntestedHarnessAdvisory> {
        untested_harness_advisories(
            self.pi_installation.as_ref(),
            self.claude_code_installation.as_ref(),
            self.codex_installation.as_ref(),
        )
    }
}

/// The advisories of the installations a local run's context or a runner's configuration
/// keeps, in Pi, Claude Code, Codex order; an installation in its qualified range yields
/// none.
pub fn untested_harness_advisories(
    pi: Option<&ValidatedPiInstallation>,
    claude_code: Option<&ValidatedClaudeCodeInstallation>,
    codex: Option<&ValidatedCodexInstallation>,
) -> Vec<UntestedHarnessAdvisory> {
    [
        pi.and_then(ValidatedPiInstallation::untested_advisory),
        claude_code.and_then(ValidatedClaudeCodeInstallation::untested_advisory),
        codex.and_then(ValidatedCodexInstallation::untested_advisory),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionLimits {
    maximum_parallel_steps: NonZeroUsize,
    maximum_captured_files: NonZeroUsize,
    maximum_captured_file_bytes: NonZeroU64,
    maximum_total_captured_bytes: NonZeroU64,
    maximum_captured_git_carriers: NonZeroUsize,
    maximum_captured_git_carrier_bytes: NonZeroU64,
    maximum_total_captured_git_carrier_bytes: NonZeroU64,
    maximum_input_values: NonZeroUsize,
    maximum_input_value_bytes: NonZeroU64,
    maximum_total_input_bytes: NonZeroU64,
    maximum_live_input_bytes: NonZeroU64,
    maximum_step_log_bytes: NonZeroU64,
}

impl ExecutionLimits {
    pub fn maximum_parallel_steps(self) -> NonZeroUsize {
        self.maximum_parallel_steps
    }

    pub(crate) fn maximum_captured_files(self) -> NonZeroUsize {
        self.maximum_captured_files
    }

    pub(crate) fn maximum_captured_file_bytes(self) -> NonZeroU64 {
        self.maximum_captured_file_bytes
    }

    pub(crate) fn maximum_total_captured_bytes(self) -> NonZeroU64 {
        self.maximum_total_captured_bytes
    }

    pub(crate) fn maximum_captured_git_carriers(self) -> NonZeroUsize {
        self.maximum_captured_git_carriers
    }

    pub(crate) fn maximum_captured_git_carrier_bytes(self) -> NonZeroU64 {
        self.maximum_captured_git_carrier_bytes
    }

    pub(crate) fn maximum_total_captured_git_carrier_bytes(self) -> NonZeroU64 {
        self.maximum_total_captured_git_carrier_bytes
    }

    pub(crate) fn maximum_input_values(self) -> NonZeroUsize {
        self.maximum_input_values
    }

    pub(crate) fn maximum_input_value_bytes(self) -> NonZeroU64 {
        self.maximum_input_value_bytes
    }

    pub(crate) fn maximum_total_input_bytes(self) -> NonZeroU64 {
        self.maximum_total_input_bytes
    }

    pub(crate) fn maximum_live_input_bytes(self) -> NonZeroU64 {
        self.maximum_live_input_bytes
    }

    pub fn maximum_step_log_bytes(self) -> NonZeroU64 {
        self.maximum_step_log_bytes
    }
}

#[derive(Clone, Debug)]
pub struct AdmittedExecutionContext {
    root: AdmittedExecutionRoot,
    limits: ExecutionLimits,
    environment: EnvironmentSnapshot,
    integration_requirement: IntegrationRequirement,
    /// The environment names of the run's declared integrations, which no node's own
    /// `environmentPassthrough` removes.
    integration_environment_names: BTreeSet<&'static str>,
    /// The integration names this run's file and every file on the way to it list in
    /// `environmentPassthrough`, less those of a tree-declared integration the run drops.
    forwarded_integration_names: BTreeSet<&'static str>,
    withheld_integrations: Vec<IntegrationProvider>,
    secret_requirement: BTreeMap<String, IntegrationAs>,
    /// The required keys and their file partners, kept regardless of a node's passthrough.
    secret_environment_names: BTreeSet<String>,
    step_credentials: Option<SharedStepCredentialResolver>,
    cancellation: CancellationPolicy,
    source_revision: Option<SourceRevisionProvenance>,
    run_actor: RunActor,
}

impl AdmittedExecutionContext {
    pub fn root(&self) -> &Path {
        self.root.provenance_path()
    }

    pub(super) fn root_identity(&self) -> &AdmittedExecutionRoot {
        &self.root
    }

    pub fn limits(&self) -> ExecutionLimits {
        self.limits
    }

    pub fn environment(&self) -> &EnvironmentSnapshot {
        &self.environment
    }

    /// The effective integration requirement that admission delivers to this run's steps
    /// and that child admissions inherit or narrow.
    pub fn integration_requirement(&self) -> &IntegrationRequirement {
        &self.integration_requirement
    }

    /// Whether admitted steps resolve their credentials when they start.
    pub fn has_step_credential_resolver(&self) -> bool {
        self.step_credentials.is_some()
    }

    /// Whether the step credential resolver confirms that the run has no member actor.
    pub async fn run_has_no_member(&self) -> bool {
        let Some(resolver) = &self.step_credentials else {
            return false;
        };
        let resolver = Arc::clone(&resolver.0);
        matches!(
            tokio::task::spawn_blocking(move || resolver.run_has_no_member()).await,
            Ok(Ok(true))
        )
    }

    /// The integration names a step credential resolver may fill beyond the requirement's:
    /// those every file from the root to this run lists in `environmentPassthrough`. A
    /// child admission narrows them by its own list.
    pub fn forwarded_integration_names(&self) -> &BTreeSet<&'static str> {
        &self.forwarded_integration_names
    }

    /// The effective secret requirement that child admissions inherit or narrow.
    pub fn secret_requirement(&self) -> &BTreeMap<String, IntegrationAs> {
        &self.secret_requirement
    }

    pub fn cancellation(&self) -> &CancellationPolicy {
        &self.cancellation
    }

    /// The source revision whose variables the admission set, which a local run records
    /// in its manifest and hands to its child runs.
    pub fn source_revision(&self) -> Option<&SourceRevisionProvenance> {
        self.source_revision.as_ref()
    }

    /// The actor whose variables the admission set for the run's steps.
    pub fn run_actor(&self) -> &RunActor {
        &self.run_actor
    }

    pub(super) async fn observe_step_credentials(
        &self,
        observation: StepCredentialObservation,
    ) -> bool {
        let Some(resolver) = &self.step_credentials else {
            return false;
        };
        let resolver = Arc::clone(&resolver.0);
        tokio::task::spawn_blocking(move || resolver.observe(observation))
            .await
            .unwrap_or(false)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiJsonV1Admission {
    installation: Arc<ValidatedPiInstallation>,
    configuration: PiConfig,
    limits: AgentInvocationLimits<PiJsonV1ProtocolLimits>,
}

impl PiJsonV1Admission {
    pub(crate) fn installation(&self) -> &ValidatedPiInstallation {
        &self.installation
    }

    pub(crate) fn configuration(&self) -> &PiConfig {
        &self.configuration
    }

    pub(crate) fn limits(&self) -> &AgentInvocationLimits<PiJsonV1ProtocolLimits> {
        &self.limits
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaudeCodeStreamJsonV1Admission {
    installation: Arc<ValidatedClaudeCodeInstallation>,
    configuration: ClaudeCodeConfig,
    limits: AgentInvocationLimits<ClaudeCodeStreamJsonV1ProtocolLimits>,
}

impl ClaudeCodeStreamJsonV1Admission {
    pub(crate) fn installation(&self) -> &ValidatedClaudeCodeInstallation {
        &self.installation
    }

    pub(crate) fn configuration(&self) -> &ClaudeCodeConfig {
        &self.configuration
    }

    pub(crate) fn limits(&self) -> &AgentInvocationLimits<ClaudeCodeStreamJsonV1ProtocolLimits> {
        &self.limits
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodexAppServerV1Admission {
    installation: Arc<ValidatedCodexInstallation>,
    configuration: CodexConfig,
    limits: AgentInvocationLimits<CodexAppServerV1ProtocolLimits>,
}

impl CodexAppServerV1Admission {
    pub(crate) fn installation(&self) -> &ValidatedCodexInstallation {
        &self.installation
    }

    pub(crate) fn configuration(&self) -> &CodexConfig {
        &self.configuration
    }

    pub(crate) fn limits(&self) -> &AgentInvocationLimits<CodexAppServerV1ProtocolLimits> {
        &self.limits
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdmittedHarness {
    Pi(PiJsonV1Admission),
    ClaudeCode(ClaudeCodeStreamJsonV1Admission),
    Codex(CodexAppServerV1Admission),
}

impl AdmittedHarness {
    pub(crate) const fn profile(&self) -> AgentCompatibilityProfile {
        match self {
            Self::Pi(_) => AgentCompatibilityProfile::PiJsonV1,
            Self::ClaudeCode(_) => AgentCompatibilityProfile::ClaudeCodeStreamJsonV1,
            Self::Codex(_) => AgentCompatibilityProfile::CodexAppServerV1,
        }
    }

    /// The variable that carries this harness's coding-agent login; Pi takes none.
    pub(crate) const fn login_variable(&self) -> Option<&'static str> {
        match self {
            Self::Pi(_) => None,
            Self::ClaudeCode(_) => Some(CLAUDE_CODE_LOGIN_VARIABLE),
            Self::Codex(_) => Some(CODEX_LOGIN_VARIABLE),
        }
    }

    pub(crate) fn maximum_attachments(&self) -> NonZeroUsize {
        match self {
            Self::Pi(admission) => admission.limits().maximum_attachments(),
            Self::ClaudeCode(admission) => admission.limits().maximum_attachments(),
            Self::Codex(admission) => admission.limits().maximum_attachments(),
        }
    }

    pub(crate) fn maximum_attachment_bytes(&self) -> NonZeroU64 {
        match self {
            Self::Pi(admission) => admission.limits().maximum_attachment_bytes(),
            Self::ClaudeCode(admission) => admission.limits().maximum_attachment_bytes(),
            Self::Codex(admission) => admission.limits().maximum_attachment_bytes(),
        }
    }
}

/// The tree a run was admitted from: what its run copy is written from and what
/// `AdmittedWorkflow::with_tree_copy` binds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedTree {
    root: PathBuf,
    digest: WorkflowContentDigest,
    programs: Vec<String>,
    required_tools: Vec<String>,
    files: BTreeMap<String, TreeFile>,
}

impl AdmittedTree {
    fn new(tree: ValidatedTree) -> Self {
        Self {
            root: tree.root,
            digest: tree.digest,
            programs: tree.programs,
            required_tools: tree.required_tools,
            files: tree.files,
        }
    }

    /// The canonical source tree root admission validated and probed.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn digest(&self) -> &WorkflowContentDigest {
        &self.digest
    }

    /// The root's `programs` directories, tree-relative, in declared order.
    pub fn programs(&self) -> &[String] {
        &self.programs
    }

    pub fn required_tools(&self) -> &[String] {
        &self.required_tools
    }

    /// Every kept file by tree-relative `/` path, `workflow.yaml` included.
    pub fn files(&self) -> &BTreeMap<String, TreeFile> {
        &self.files
    }

    /// Each required tool is looked up in the source tree's `programs` directories
    /// and on the inherited `PATH` (`unavailable_required_tool`).
    fn probe_required_tools(
        &self,
        environment: &EnvironmentSnapshot,
        execution_root: &Path,
    ) -> Result<(), AdmissionFailure> {
        match unavailable_required_tool(
            program_directories(&self.programs, &self.root),
            &self.required_tools,
            environment,
            execution_root,
        ) {
            Some(tool) => Err(AdmissionFailure::new(
                AdmissionFailureKind::RequiredToolUnavailable,
                AdmissionLocation::RequiredTool { name: tool.clone() },
            )),
            None => Ok(()),
        }
    }
}

/// Each `programs` directory under `root`, in declared order.
pub(crate) fn program_directories<'a>(
    programs: &'a [String],
    root: &'a Path,
) -> impl Iterator<Item = PathBuf> + 'a {
    programs
        .iter()
        .map(move |program| root.join(program.trim_end_matches('/')))
}

/// Where a bare program name is looked up, as a step looks one up: each of
/// `program_directories` in order, then each entry of `environment`'s `PATH`, a relative
/// entry taken from the execution root, a step's default working directory.
pub(crate) fn program_search_directories(
    program_directories: impl Iterator<Item = PathBuf>,
    environment: &EnvironmentSnapshot,
    execution_root: &Path,
) -> Vec<PathBuf> {
    program_directories
        .chain(
            environment
                .variable(OsStr::new("PATH"))
                .into_iter()
                .flat_map(env::split_paths),
        )
        .map(|directory| execution_root.join(directory))
        .collect()
}

/// The first of `directories` holding `program` as an executable regular file, joined.
pub(crate) fn find_program(directories: &[PathBuf], program: &str) -> Option<PathBuf> {
    directories
        .iter()
        .map(|directory| directory.join(program))
        .find(|candidate| is_executable_file(candidate))
}

/// The first of `tools` that is no executable regular file in a
/// `program_directories` directory or on `environment`'s `PATH`, looked up as
/// `program_search_directories` states. Admission asks it over the source tree's
/// directories, the host condition over the run's copy of them.
pub(crate) fn unavailable_required_tool<'a>(
    program_directories: impl Iterator<Item = PathBuf>,
    tools: &'a [String],
    environment: &EnvironmentSnapshot,
    execution_root: &Path,
) -> Option<&'a String> {
    let directories = program_search_directories(program_directories, environment, execution_root);
    tools
        .iter()
        .find(|tool| find_program(&directories, tool).is_none())
}

#[derive(Clone, Debug)]
pub struct AdmittedWorkflow {
    workflow: Arc<ResolvedWorkflow>,
    inputs: ResolvedInputs,
    execution: AdmittedExecutionContext,
    agent_steps: Arc<BTreeMap<String, AdmittedHarness>>,
    recovery_handlers: Arc<BTreeMap<String, AdmittedHarness>>,
    capacity: AdmittedWorkflowCapacity,
    git_capture: Option<Arc<GitCaptureContext>>,
    tree: Option<Arc<AdmittedTree>>,
    step_workspaces: Option<StepWorkspaces>,
    starting_checkpoint: Option<Result<Arc<ResolvedWorkspaceCheckpoint>, String>>,
}

impl AdmittedWorkflow {
    pub fn workflow(&self) -> &ResolvedWorkflow {
        &self.workflow
    }

    pub fn inputs(&self) -> &ResolvedInputs {
        &self.inputs
    }

    pub fn execution(&self) -> &AdmittedExecutionContext {
        &self.execution
    }

    #[cfg(test)]
    pub(crate) fn node_environment(&self, node: &str) -> EnvironmentSnapshot {
        self.resolve_node_environment(node, false).0.environment
    }

    /// The environment and the resolver's answers for one start of a step or finalizer.
    pub(crate) fn resolve_node_environment(
        &self,
        node: &str,
        retrying_credential_wait: bool,
    ) -> (ResolvedStepEnvironment, ResolvedCredentialOutcomes) {
        self.environment_for_step(
            node,
            self.workflow.definition.node_passthrough(node),
            retrying_credential_wait,
            self.agent_steps
                .get(node)
                .and_then(|harness| harness.profile().credential_provider()),
        )
    }

    /// The same credential requirement the resolver sees before this node starts.
    pub fn node_credential_requirement(
        &self,
        node: &str,
        provider: IntegrationProvider,
    ) -> Option<StepCredentialRequirement> {
        self.step_credential_requirement(provider, self.workflow.definition.node_passthrough(node))
    }

    /// The environment of a recovery handler, narrowed by its own passthrough or its step's.
    pub(crate) fn recovery_handler_environment(&self, step: &str) -> ResolvedStepEnvironment {
        self.environment_for_step(
            step,
            self.workflow.definition.recovery_handler_passthrough(step),
            false,
            None,
        )
        .0
    }

    pub(super) fn workspace_rebuild_environment(
        &self,
        step: &str,
    ) -> (
        ResolvedStepEnvironment,
        BTreeMap<IntegrationProvider, StepCredentialOutcome>,
    ) {
        let (environment, outcomes) = self.environment_for_step(
            step,
            self.workflow.definition.workspace_rebuild_passthrough(step),
            false,
            None,
        );
        (environment, outcomes.providers)
    }

    pub(super) fn workspace_checkpoint_environment(
        &self,
        creator: &str,
    ) -> (
        ResolvedStepEnvironment,
        BTreeMap<IntegrationProvider, StepCredentialOutcome>,
    ) {
        let (environment, outcomes) = self.environment_for_step(
            creator,
            self.workflow
                .definition
                .workspace_checkpoint_passthrough(creator),
            false,
            None,
        );
        (environment, outcomes.providers)
    }

    fn step_credential_requirement(
        &self,
        provider: IntegrationProvider,
        passthrough: &BTreeSet<String>,
    ) -> Option<StepCredentialRequirement> {
        let side = self
            .execution
            .integration_requirement()
            .get(&provider)
            .copied();
        let names: Vec<_> = provider
            .step_credential_names()
            .iter()
            .copied()
            .filter(|name| {
                side.is_some()
                    || (passthrough.contains(*name)
                        && self.execution.forwarded_integration_names.contains(name))
            })
            .map(str::to_owned)
            .collect();
        (side.is_some() || !names.is_empty()).then_some(StepCredentialRequirement {
            provider,
            side: side.unwrap_or(IntegrationAs::Any),
            declared: side.is_some(),
            names,
        })
    }

    fn environment_for_step(
        &self,
        step: &str,
        passthrough: &BTreeSet<String>,
        retrying_credential_wait: bool,
        agent: Option<IntegrationProvider>,
    ) -> (ResolvedStepEnvironment, ResolvedCredentialOutcomes) {
        let root = self.workflow.definition.environment_passthrough();
        let mut environment = if passthrough == root {
            self.execution.environment.clone()
        } else {
            self.execution.environment.narrowed_for_node(
                root,
                passthrough,
                &self.execution.integration_environment_names,
                &self.execution.secret_environment_names,
            )
        };
        let unchanged = || ResolvedStepEnvironment {
            environment: environment.clone(),
            leases: StepCredentialLeases::default(),
        };
        let Some(resolver) = &self.execution.step_credentials else {
            return (unchanged(), ResolvedCredentialOutcomes::default());
        };
        let declared = self.execution.integration_requirement();
        let listed = declared
            .keys()
            .copied()
            .filter(|provider| matches!(provider, IntegrationProvider::Listed(_)));
        let requirements: Vec<_> = IntegrationProvider::ALL
            .into_iter()
            .chain(listed)
            .filter_map(|provider| self.step_credential_requirement(provider, passthrough))
            .collect();
        let secrets = self.execution.secret_requirement();
        let withheld = &self.execution.withheld_integrations;
        if requirements.is_empty() && secrets.is_empty() && withheld.is_empty() {
            return (unchanged(), ResolvedCredentialOutcomes::default());
        }

        let request = StepCredentialRequest {
            workflow_path: self.workflow.source.workflow_path.clone(),
            step: step.to_owned(),
            requirements,
            withheld: withheld.clone(),
            secrets: secrets
                .iter()
                .map(|(key, side)| (key.clone(), *side))
                .collect(),
            retrying_credential_wait,
            agent,
        };
        let names: BTreeSet<_> = request
            .requirements
            .iter()
            .flat_map(|requirement| requirement.names.iter().map(String::as_str))
            .collect();
        let is_requested_name = |name: &OsStr| {
            name.to_str().is_some_and(|name| {
                names.contains(name) || self.execution.secret_environment_names.contains(name)
            })
        };
        let answer = resolver.0.resolve(request.clone()).unwrap_or_default();
        let listed_names_for = |provider: &IntegrationProvider| {
            answer
                .provider_names
                .get(provider)
                .into_iter()
                .flatten()
                .map(String::as_str)
                .filter(|name| {
                    is_declared_only_environment_name(name)
                        && !IntegrationProvider::ALL
                            .into_iter()
                            .any(|provider| provider.step_credential_names().contains(name))
                })
        };
        let listed_names: BTreeSet<_> = request
            .requirements
            .iter()
            .filter(|requirement| matches!(requirement.provider, IntegrationProvider::Listed(_)))
            .flat_map(|requirement| listed_names_for(&requirement.provider))
            .collect();
        let withheld_names: BTreeSet<_> = withheld.iter().flat_map(listed_names_for).collect();
        let variables = Arc::make_mut(&mut environment.variables);
        // A resolver can name a provider even when it supplies no credential. Its
        // names cannot fall back to passthrough values in the launching environment.
        variables.retain(|name, _| {
            !is_requested_name(name)
                && !name.to_str().is_some_and(|name| {
                    listed_names.contains(name) || withheld_names.contains(name)
                })
        });
        if names.contains(CODEX_LOGIN_VARIABLE)
            && answer
                .environment
                .contains_key(OsStr::new(CODEX_LOGIN_VARIABLE))
        {
            variables.remove(OsStr::new("OPENAI_API_KEY"));
        }
        variables.extend(answer.environment.into_iter().filter(|(name, _)| {
            is_requested_name(name)
                || name.to_str().is_some_and(|name| {
                    !withheld_names.contains(name)
                        && (listed_names.contains(name)
                            || (declared.contains_key(&IntegrationProvider::ClaudeCode)
                                && ClaudeCodeCloudProvider::ALL
                                    .into_iter()
                                    .any(|provider| provider.configures(name))))
                })
        }));
        // A declared provider the resolver did not answer is unanswered; an optional
        // passthrough provider has an outcome only when the resolver gave one.
        let provider_outcomes = request
            .requirements
            .iter()
            .filter_map(|requirement| {
                let outcome = answer
                    .outcomes
                    .get(&requirement.provider)
                    .copied()
                    .or_else(|| {
                        requirement
                            .declared
                            .then_some(StepCredentialOutcome::Unanswered)
                    });
                outcome.map(|outcome| (requirement.provider, outcome))
            })
            .collect();
        let secret_outcomes = answer
            .secret_outcomes
            .into_iter()
            .filter(|(key, outcome)| {
                secrets.contains_key(key)
                    && matches!(
                        outcome,
                        StepCredentialOutcome::Met | StepCredentialOutcome::Unmet { .. }
                    )
            })
            .collect();
        environment.step_credential_request = Some(Arc::new(request));
        if let Some(view) = &mut environment.step_view
            && !answer.private_directories.is_empty()
        {
            Arc::make_mut(view).visible = answer.private_directories;
        }
        (
            ResolvedStepEnvironment {
                environment,
                leases: StepCredentialLeases {
                    resolver: Some(resolver.clone()),
                    leases: answer.leases,
                    identities: answer.identities,
                },
            },
            ResolvedCredentialOutcomes {
                providers: provider_outcomes,
                secrets: secret_outcomes,
            },
        )
    }

    /// Engine-only binding after the continuation claim, never from caller-supplied
    /// environment (which admission strips as an engine-reserved variable).
    pub(crate) fn with_continuation_context(mut self, path: &Path) -> Self {
        self.execution.environment = self
            .execution
            .environment
            .with_variable(
                "USEFUL_CONTINUATION_CONTEXT".into(),
                path.as_os_str().to_owned(),
            )
            .with_variable(
                "SCHERZO_CONTINUATION_CONTEXT".into(),
                path.as_os_str().to_owned(),
            );
        self
    }

    /// The same admission observing `source` for cancellation and force abort: a child
    /// continuation admitted before its parent's attempt begins observes the cancellation of
    /// the step that dispatches it.
    pub fn with_cancellation_source(mut self, source: CancellationSource) -> Self {
        self.execution.cancellation =
            CancellationPolicy::new(source, self.execution.cancellation.grace());
        self
    }

    pub fn starting_workspace(&self) -> ChildWorkspace {
        ChildWorkspace {
            root: self.execution.root.clone(),
            checkpoint: self.starting_checkpoint.clone(),
        }
    }

    pub(super) fn starting_checkpoint(&self) -> Option<Result<&ResolvedWorkspaceCheckpoint, &str>> {
        self.starting_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.as_deref().map_err(String::as_str))
    }

    /// A prior child can establish the checkout after a continued child was prepared.
    pub fn with_child_workspace(mut self, workspace: ChildWorkspace) -> Self {
        self.execution.root = workspace.root;
        self.starting_checkpoint = workspace.checkpoint;
        self
    }

    /// The tree this run was admitted from, when it was.
    pub fn tree(&self) -> Option<&AdmittedTree> {
        self.tree.as_deref()
    }

    /// Binds the run's copy of the admitted tree once it exists: `PATH` is led by
    /// `<copy_root>/<program>` for each `programs` directory in declared order, ahead of
    /// the inherited value, and `USEFUL_WORKFLOW_ROOT` names `copy_root`. Every command,
    /// recovery handler and agent child reads this environment. A run admitted without a
    /// tree is returned unchanged. A copy root that cannot be a `PATH` entry, one
    /// containing `:`, fails with the cause.
    pub fn with_tree_copy(mut self, copy_root: &Path) -> Result<Self, env::JoinPathsError> {
        let Some(tree) = self.tree.clone() else {
            return Ok(self);
        };
        self.execution.environment = self
            .execution
            .environment
            .with_tree_copy(copy_root, &tree.programs)?;
        Ok(self)
    }

    /// Binds the run directory that owns the workspaces established by this run's steps.
    pub fn with_step_workspaces(
        mut self,
        workspaces: StepWorkspaces,
    ) -> Result<Self, super::local_run::LocalRunDirectoryError> {
        workspaces.validate(self.execution.root_identity())?;
        self.step_workspaces = Some(workspaces);
        Ok(self)
    }

    pub(super) fn step_workspaces(&self) -> Option<&StepWorkspaces> {
        self.step_workspaces.as_ref()
    }

    pub(crate) fn agent_step(&self, step: &str) -> Option<&AdmittedHarness> {
        self.agent_steps.get(step)
    }

    pub fn agent_steps(&self) -> &BTreeMap<String, AdmittedHarness> {
        &self.agent_steps
    }

    /// Whether execution needs the agent runtime: admission admitted a harness for an agent
    /// step, an agent finalizer or an agent recovery handler. Hosts prepare agent staging,
    /// and the engine refuses `AgentExecution::Disabled`, by this predicate.
    pub fn requires_agent_runtime(&self) -> bool {
        !self.agent_steps().is_empty() || !self.recovery_handlers().is_empty()
    }

    pub(crate) fn recovery_handler(&self, step: &str) -> Option<&AdmittedHarness> {
        self.recovery_handlers.get(step)
    }

    pub(crate) fn recovery_handlers(&self) -> &BTreeMap<String, AdmittedHarness> {
        &self.recovery_handlers
    }

    pub fn capacity(&self) -> &AdmittedWorkflowCapacity {
        &self.capacity
    }

    #[cfg(test)]
    pub(crate) fn set_transition_ceiling(&mut self, maximum_transitions: u64) {
        self.capacity.maximum_transitions = maximum_transitions;
    }

    pub fn git_capture(&self) -> Option<&GitCaptureContext> {
        self.git_capture.as_deref()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionFailureKind {
    MissingRequiredInput,
    UnexpectedInput,
    InputKindMismatch,
    InputSchemaMismatch,
    InvalidFileMediaType,
    InvalidAttachmentMediaType,
    InputMediaTypeMismatch,
    AgentStepRuntimeUnsupported,
    ExecutionRootUnavailable,
    ExecutionRootNotDirectory,
    GitContextRequired,
    GitContextUnavailable,
    GitContextNotRepository,
    GitContextExecutionRootMismatch,
    GitObjectFormatUnsupported,
    GitBaselineUnavailable,
    GitInitialWorkspaceDirty,
    GitWorkflowDigestMismatch,
    NonPositiveParallelism,
    NonPositiveCapturedFiles,
    NonPositiveCapturedFileBytes,
    NonPositiveTotalCapturedBytes,
    NonPositiveCapturedGitCarriers,
    NonPositiveCapturedGitCarrierBytes,
    NonPositiveTotalCapturedGitCarrierBytes,
    NonPositiveInputValues,
    NonPositiveInputValueBytes,
    NonPositiveTotalInputBytes,
    NonPositiveLiveInputBytes,
    NonPositiveStepLogBytes,
    CancellationGraceTooShort,
    CancellationGraceTooLong,
    CapacitySourceBindingMismatch,
    InvocationCapacityUnavailable,
    DiagnosticRetentionCapacityUnavailable,
    NativeSessionRetentionCapacityUnavailable,
    AggregateRetentionCapacityUnavailable,
    EncodedOutboxCapacityUnavailable,
    RequiredToolUnavailable,
    /// An edge of a `workflow` step targets a wait whose `then` is an exit, which this
    /// release does not run.
    WaitTargetUnsupported,
    /// An edge of a `workflow` step targets an `external` wait whose rule names a `source`
    /// and `event` pair no condition source of the caller evaluates.
    WaitConditionUnsupported,
    /// A workflow with `workflow` steps was not admitted from a tree.
    WorkflowStepRequiresTree,
    /// Cloud runs no `workflow` step.
    WorkflowStepUnsupported,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AdmissionLocation {
    Input { name: String },
    AttachmentInput { name: String, index: usize },
    Step { step: String },
    RecoveryHandler { step: String },
    ExecutionRoot,
    GitContext,
    MaximumParallelSteps,
    MaximumCapturedFiles,
    MaximumCapturedFileBytes,
    MaximumTotalCapturedBytes,
    MaximumCapturedGitCarriers,
    MaximumCapturedGitCarrierBytes,
    MaximumTotalCapturedGitCarrierBytes,
    MaximumInputValues,
    MaximumInputValueBytes,
    MaximumTotalInputBytes,
    MaximumLiveInputBytes,
    MaximumStepLogBytes,
    CancellationPolicy,
    CapacitySourceBinding,
    MaximumInvocations,
    DiagnosticRetention,
    NativeSessionRetention,
    AggregateRetention,
    EncodedOutbox,
    RequiredTool { name: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionFailure {
    kind: AdmissionFailureKind,
    location: AdmissionLocation,
}

impl AdmissionFailureKind {
    pub const fn is_execution_root_failure(self) -> bool {
        matches!(
            self,
            Self::ExecutionRootUnavailable | Self::ExecutionRootNotDirectory
        )
    }

    pub const fn is_projected_execution_limit_failure(self) -> bool {
        matches!(
            self,
            Self::NonPositiveParallelism
                | Self::CancellationGraceTooShort
                | Self::CancellationGraceTooLong
        )
    }
}

impl AdmissionFailure {
    pub fn kind(&self) -> AdmissionFailureKind {
        self.kind
    }

    pub(crate) fn location(&self) -> &AdmissionLocation {
        &self.location
    }

    fn new(kind: AdmissionFailureKind, location: AdmissionLocation) -> Self {
        Self { kind, location }
    }
}

impl fmt::Display for AdmissionFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "workflow admission failure at {:?}: {:?}",
            self.location, self.kind
        )
    }
}

impl std::error::Error for AdmissionFailure {}

/// Admits a local run: a workflow with `workflow` steps runs only from a tree, since its
/// children read the run's tree copy.
pub fn admit_local_workflow(
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    context: ExecutionContext,
) -> Result<AdmittedWorkflow, AdmissionFailure> {
    if context.tree.is_none()
        && let Some(step) = first_workflow_step(&workflow)
    {
        return Err(AdmissionFailure::new(
            AdmissionFailureKind::WorkflowStepRequiresTree,
            AdmissionLocation::Step {
                step: step.to_owned(),
            },
        ));
    }
    admit_local_workflow_for(workflow, inputs, context)
}

fn first_workflow_step(workflow: &ResolvedWorkflow) -> Option<&str> {
    workflow
        .definition
        .source_order
        .iter()
        .find(|step| {
            matches!(
                workflow.definition.steps.get(step.as_str()),
                Some(ValidatedStep::Workflow(_))
            )
        })
        .map(String::as_str)
}

/// The refusals every admission applies to `workflow` steps: Cloud runs none, and no
/// admission runs an edge whose target is a wait whose `then` is an exit, or an
/// `external` wait whose rule names a `source` and `event` pair outside `conditions`, at
/// any depth of a wait's `then` or a limited edge's or a host wait's `else`.
fn admit_workflow_steps(
    workflow: &ResolvedWorkflow,
    execution_contract: WorkflowExecutionContract,
    conditions: &BTreeSet<(String, String)>,
) -> Result<(), AdmissionFailure> {
    fn waits(target: &ValidatedEdgeTarget) -> bool {
        match target {
            // A local wait continues at a step: its published record's `then` is a step.
            ValidatedEdgeTarget::Wait { then, .. }
                if matches!(then.as_ref(), ValidatedEdgeTarget::Exit(_)) =>
            {
                true
            }
            ValidatedEdgeTarget::Wait { then, .. } => waits(then),
            ValidatedEdgeTarget::Limited { else_, .. }
            | ValidatedEdgeTarget::HostWait { else_, .. } => waits(else_),
            ValidatedEdgeTarget::Step(_) | ValidatedEdgeTarget::Exit(_) => false,
        }
    }
    fn rules<'a>(target: &'a ValidatedEdgeTarget, found: &mut Vec<&'a WaitRule>) {
        match target {
            ValidatedEdgeTarget::Wait { then, rule, .. } => {
                found.extend(rule);
                rules(then, found);
            }
            ValidatedEdgeTarget::Limited { else_, .. }
            | ValidatedEdgeTarget::HostWait { else_, .. } => rules(else_, found),
            ValidatedEdgeTarget::Step(_) | ValidatedEdgeTarget::Exit(_) => {}
        }
    }
    let unsupported = |target: &ValidatedEdgeTarget| {
        let mut found = Vec::new();
        rules(target, &mut found);
        found.iter().any(|rule| {
            rule.event
                .iter()
                .any(|event| !conditions.contains(&(rule.source.clone(), event.clone())))
        })
    };
    for step in &workflow.definition.source_order {
        let Some(ValidatedStep::Workflow(child)) = workflow.definition.steps.get(step.as_str())
        else {
            continue;
        };
        let location = || AdmissionLocation::Step { step: step.clone() };
        if execution_contract == WorkflowExecutionContract::WorkflowV1CloudInputsArtifactsV1 {
            return Err(AdmissionFailure::new(
                AdmissionFailureKind::WorkflowStepUnsupported,
                location(),
            ));
        }
        if child.edges.values().any(waits) {
            return Err(AdmissionFailure::new(
                AdmissionFailureKind::WaitTargetUnsupported,
                location(),
            ));
        }
        if child.edges.values().any(unsupported) {
            return Err(AdmissionFailure::new(
                AdmissionFailureKind::WaitConditionUnsupported,
                location(),
            ));
        }
    }
    Ok(())
}

/// Continuation discovery already reports missing harness installations separately.
/// Admit the independently checkable execution-root and Git context first so those
/// diagnostics are not hidden by an unavailable harness.
pub fn local_continuation_input_failures(
    workflow: &ResolvedWorkflow,
    inputs: &ResolvedInputs,
) -> Vec<AdmissionFailure> {
    collect_input_admission_failures(workflow, inputs)
}

/// Whether `supplied`, a child's mapped inputs, are the inputs its run retained, once admission
/// completes each omitted optional or defaulted input of `workflow` as it did for the retained
/// ones: the same names, the same text and the same canonical JSON.
pub fn completed_inputs_match(
    workflow: &ResolvedWorkflow,
    supplied: ResolvedInputs,
    retained: &ResolvedInputs,
) -> bool {
    let completed = complete_inputs(workflow, supplied);
    completed.values.len() == retained.values.len()
        && completed
            .values
            .iter()
            .all(|(name, value)| match (value, retained.get(name)) {
                (ResolvedInput::Text(supplied), Some(ResolvedInput::Text(retained))) => {
                    supplied == retained
                }
                (ResolvedInput::Json(supplied), Some(ResolvedInput::Json(retained))) => {
                    supplied.canonical() == retained.canonical()
                }
                _ => false,
            })
}

pub fn admit_local_continuation_workflow(
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    context: ExecutionContext,
) -> Result<AdmittedWorkflow, Vec<AdmissionFailure>> {
    let mut failures = collect_input_admission_failures(&workflow, &inputs);
    let admission = admit_workflow_for(
        workflow,
        inputs,
        context,
        WorkflowExecutionContract::General,
        false,
        false,
    );
    match (admission, failures.is_empty()) {
        (Ok(admitted), true) => Ok(admitted),
        (Ok(_), false) => Err(failures),
        (Err(failure), _) => {
            failures.push(failure);
            Err(failures)
        }
    }
}

fn admit_local_workflow_for(
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    context: ExecutionContext,
) -> Result<AdmittedWorkflow, AdmissionFailure> {
    admit_workflow_for(
        workflow,
        inputs,
        context,
        WorkflowExecutionContract::General,
        true,
        true,
    )
}

pub fn admit_runner_workflow(
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    context: ExecutionContext,
) -> Result<AdmittedWorkflow, AdmissionFailure> {
    admit_workflow_for(
        workflow,
        inputs,
        context,
        WorkflowExecutionContract::WorkflowV1CloudInputsArtifactsV1,
        true,
        true,
    )
}

/// Admits a workflow as a local run does, without the local requirement that a workflow
/// with `workflow` steps comes from a tree.
#[cfg(any(test, feature = "test-fixtures"))]
pub fn admit_workflow(
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    context: ExecutionContext,
) -> Result<AdmittedWorkflow, AdmissionFailure> {
    admit_local_workflow_for(workflow, inputs, context)
}

/// The environment names of the tree root's declaration, or of the file's declaration
/// without a tree. Admission with a parent instead uses the file's effective requirement.
pub(crate) fn declared_integration_environment_names(
    tree: Option<&ValidatedTree>,
    workflow: &ResolvedWorkflow,
) -> BTreeSet<&'static str> {
    integration_environment_names(run_integration_requirement(tree, None, workflow).into_keys())
}

fn integration_environment_names(
    providers: impl Iterator<Item = IntegrationProvider>,
) -> BTreeSet<&'static str> {
    providers
        .flat_map(|provider| provider.environment_names().iter().copied())
        .collect()
}

fn run_integration_requirement(
    tree: Option<&ValidatedTree>,
    parent: Option<&IntegrationRequirement>,
    workflow: &ResolvedWorkflow,
) -> IntegrationRequirement {
    let file_requires = workflow
        .definition
        .root
        .as_ref()
        .and_then(|root| root.requires.as_ref());
    match (tree, parent) {
        (Some(_), Some(parent)) => effective_integration_requirement(Some(parent), file_requires).0,
        (Some(tree), None) => tree
            .required_integrations
            .iter()
            .map(|(&provider, entry)| (provider, entry.acting_as.unwrap_or(IntegrationAs::Any)))
            .collect(),
        (None, _) => effective_integration_requirement(None, file_requires).0,
    }
}

/// The secret keys and file partners declared by a root workflow.
pub(crate) fn declared_secret_environment_names(workflow: &ResolvedWorkflow) -> BTreeSet<String> {
    secret_environment_names(&run_secret_requirement(None, None, workflow))
}

fn secret_environment_names(requirement: &BTreeMap<String, IntegrationAs>) -> BTreeSet<String> {
    requirement
        .keys()
        .flat_map(|key| [key.clone(), format!("{key}_FILE")])
        .collect()
}

fn run_secret_requirement(
    tree: Option<&ValidatedTree>,
    parent: Option<&BTreeMap<String, IntegrationAs>>,
    workflow: &ResolvedWorkflow,
) -> BTreeMap<String, IntegrationAs> {
    let file_requires = workflow
        .definition
        .root
        .as_ref()
        .and_then(|root| root.requires.as_ref());
    match (tree, parent) {
        (Some(_), Some(parent)) => effective_secret_requirement(Some(parent), file_requires).0,
        (Some(tree), None) => tree.required_secrets.clone(),
        (None, _) => effective_secret_requirement(None, file_requires).0,
    }
}

fn collect_input_admission_failures(
    workflow: &ResolvedWorkflow,
    inputs: &ResolvedInputs,
) -> Vec<AdmissionFailure> {
    let declared = workflow.declared_inputs();
    let mut failures = Vec::new();
    for name in declared
        .keys()
        .chain(inputs.values().keys())
        .collect::<BTreeSet<_>>()
    {
        let declaration = declared.get(name.as_str());
        let supplied = inputs.get(name);
        match (declaration, supplied) {
            (Some(_), None) if workflow.definition.input_may_be_omitted(name) => {}
            (Some(_), None) => failures.push(AdmissionFailure::new(
                AdmissionFailureKind::MissingRequiredInput,
                AdmissionLocation::Input { name: name.clone() },
            )),
            (None, Some(_)) => failures.push(AdmissionFailure::new(
                AdmissionFailureKind::UnexpectedInput,
                AdmissionLocation::Input { name: name.clone() },
            )),
            (Some(super::validated::WorkflowValueType::Text), Some(ResolvedInput::Text(_))) => {}
            (Some(super::validated::WorkflowValueType::Json), Some(ResolvedInput::Json(json))) => {
                if workflow
                    .input_json_schema(name)
                    .is_some_and(|schema| !schema.is_valid(json.value()))
                {
                    failures.push(AdmissionFailure::new(
                        AdmissionFailureKind::InputSchemaMismatch,
                        AdmissionLocation::Input { name: name.clone() },
                    ));
                }
            }
            (Some(super::validated::WorkflowValueType::File), Some(ResolvedInput::File(file))) => {
                if !super::is_valid_media_type(file.media_type()) {
                    failures.push(AdmissionFailure::new(
                        AdmissionFailureKind::InvalidFileMediaType,
                        AdmissionLocation::Input { name: name.clone() },
                    ));
                }
                if workflow
                    .definition
                    .input_file_media_types
                    .get(name)
                    .is_some_and(|required| required != file.media_type())
                {
                    failures.push(AdmissionFailure::new(
                        AdmissionFailureKind::InputMediaTypeMismatch,
                        AdmissionLocation::Input { name: name.clone() },
                    ));
                }
            }
            (
                Some(super::validated::WorkflowValueType::AttachmentCollection),
                Some(ResolvedInput::Attachments(attachments)),
            ) => {
                failures.extend(
                    attachments
                        .iter()
                        .enumerate()
                        .filter(|(_, attachment)| {
                            !super::is_valid_media_type(attachment.media_type())
                        })
                        .map(|(index, _)| {
                            AdmissionFailure::new(
                                AdmissionFailureKind::InvalidAttachmentMediaType,
                                AdmissionLocation::AttachmentInput {
                                    name: name.clone(),
                                    index,
                                },
                            )
                        }),
                );
            }
            (Some(_), Some(_)) => failures.push(AdmissionFailure::new(
                AdmissionFailureKind::InputKindMismatch,
                AdmissionLocation::Input { name: name.clone() },
            )),
            (None, None) => {}
        }
    }
    failures
}

/// Completes the supplied inputs with every omitted optional or defaulted one, after the
/// input check, so no schema applies to an engine-supplied empty value.
pub(super) fn complete_inputs(
    workflow: &ResolvedWorkflow,
    inputs: ResolvedInputs,
) -> ResolvedInputs {
    let mut values = inputs.values;
    for (name, kind) in workflow.declared_inputs() {
        if values.contains_key(name) || !workflow.definition.input_may_be_omitted(name) {
            continue;
        }
        let value = if let Some(default) = workflow.json_input_default(name) {
            ResolvedInput::Json(default.clone())
        } else if let Some(super::validated::ValidatedInputDefault::Text(text)) =
            workflow.definition.input_defaults.get(name)
        {
            ResolvedInput::Text(Arc::from(text.as_str()))
        } else {
            match kind {
                super::validated::WorkflowValueType::Text => ResolvedInput::Text(Arc::from("")),
                super::validated::WorkflowValueType::Json => {
                    ResolvedInput::Json(ResolvedJsonInput::null())
                }
                super::validated::WorkflowValueType::AttachmentCollection => {
                    ResolvedInput::Attachments(Arc::from(Vec::new()))
                }
                // The format admits neither `optional` nor `default` on these kinds.
                super::validated::WorkflowValueType::File
                | super::validated::WorkflowValueType::GitBranch => continue,
            }
        };
        values.insert(name.clone(), value);
    }
    ResolvedInputs::new(values)
}

fn admit_workflow_for(
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    context: ExecutionContext,
    execution_contract: WorkflowExecutionContract,
    admit_harnesses_first: bool,
    validate_inputs: bool,
) -> Result<AdmittedWorkflow, AdmissionFailure> {
    admit_workflow_steps(&workflow, execution_contract, &context.conditions)?;
    let capacity = admit_capacity(&workflow, context.capacity_budget, execution_contract)?;
    if validate_inputs
        && let Some(failure) = collect_input_admission_failures(&workflow, &inputs)
            .into_iter()
            .next()
    {
        return Err(failure);
    }
    let inputs = complete_inputs(&workflow, inputs);
    let admitted_harnesses = if admit_harnesses_first {
        let available_harnesses = AvailableHarnesses::new(
            context.pi_installation.as_ref(),
            context.claude_code_installation.as_ref(),
            context.codex_installation.as_ref(),
        );
        Some((
            admit_agent_steps(&workflow, &available_harnesses)?,
            admit_recovery_handlers(&workflow, &available_harnesses)?,
        ))
    } else {
        None
    };

    let maximum_parallel_steps = NonZeroUsize::new(context.limits.maximum_parallel_steps)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveParallelism,
                AdmissionLocation::MaximumParallelSteps,
            )
        })?;
    let maximum_captured_files = NonZeroUsize::new(context.limits.capture.maximum_files)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveCapturedFiles,
                AdmissionLocation::MaximumCapturedFiles,
            )
        })?;
    let maximum_captured_file_bytes = NonZeroU64::new(context.limits.capture.maximum_file_bytes)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveCapturedFileBytes,
                AdmissionLocation::MaximumCapturedFileBytes,
            )
        })?;
    let maximum_total_captured_bytes = NonZeroU64::new(context.limits.capture.maximum_total_bytes)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveTotalCapturedBytes,
                AdmissionLocation::MaximumTotalCapturedBytes,
            )
        })?;
    let maximum_captured_git_carriers =
        NonZeroUsize::new(context.limits.capture.maximum_git_carriers).ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveCapturedGitCarriers,
                AdmissionLocation::MaximumCapturedGitCarriers,
            )
        })?;
    let maximum_captured_git_carrier_bytes =
        NonZeroU64::new(context.limits.capture.maximum_git_carrier_bytes).ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveCapturedGitCarrierBytes,
                AdmissionLocation::MaximumCapturedGitCarrierBytes,
            )
        })?;
    let maximum_total_captured_git_carrier_bytes = NonZeroU64::new(
        context.limits.capture.maximum_total_git_carrier_bytes,
    )
    .ok_or_else(|| {
        AdmissionFailure::new(
            AdmissionFailureKind::NonPositiveTotalCapturedGitCarrierBytes,
            AdmissionLocation::MaximumTotalCapturedGitCarrierBytes,
        )
    })?;
    let maximum_input_values =
        NonZeroUsize::new(context.limits.input.maximum_values).ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveInputValues,
                AdmissionLocation::MaximumInputValues,
            )
        })?;
    let maximum_input_value_bytes = NonZeroU64::new(context.limits.input.maximum_value_bytes)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveInputValueBytes,
                AdmissionLocation::MaximumInputValueBytes,
            )
        })?;
    let maximum_total_input_bytes = NonZeroU64::new(context.limits.input.maximum_total_bytes)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveTotalInputBytes,
                AdmissionLocation::MaximumTotalInputBytes,
            )
        })?;
    let maximum_live_input_bytes = NonZeroU64::new(context.limits.input.maximum_live_bytes)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveLiveInputBytes,
                AdmissionLocation::MaximumLiveInputBytes,
            )
        })?;
    let configured_maximum_step_log_bytes = NonZeroU64::new(context.limits.maximum_step_log_bytes)
        .ok_or_else(|| {
            AdmissionFailure::new(
                AdmissionFailureKind::NonPositiveStepLogBytes,
                AdmissionLocation::MaximumStepLogBytes,
            )
        })?;
    let maximum_step_log_bytes = NonZeroU64::new(
        configured_maximum_step_log_bytes.get().min(
            capacity
                .resolved
                .requirements
                .maximum_retained_bytes_per_invocation,
        ),
    )
    .ok_or_else(|| {
        AdmissionFailure::new(
            AdmissionFailureKind::NonPositiveStepLogBytes,
            AdmissionLocation::MaximumStepLogBytes,
        )
    })?;
    if context.cancellation.grace() < MINIMUM_CANCELLATION_GRACE {
        return Err(AdmissionFailure::new(
            AdmissionFailureKind::CancellationGraceTooShort,
            AdmissionLocation::CancellationPolicy,
        ));
    }
    if context.cancellation.grace() > MAXIMUM_CANCELLATION_GRACE {
        return Err(AdmissionFailure::new(
            AdmissionFailureKind::CancellationGraceTooLong,
            AdmissionLocation::CancellationPolicy,
        ));
    }

    let (root, starting_checkpoint) = match &context.root {
        ExecutionRootRequest::Path(path) => (canonical_execution_root(path)?, None),
        ExecutionRootRequest::Bound(workspace) => {
            (workspace.root.clone(), workspace.checkpoint.clone())
        }
    };
    let integration_requirement = run_integration_requirement(
        context.tree.as_ref(),
        context.parent_integration_requirement.as_ref(),
        &workflow,
    );
    let integration_environment_names =
        integration_environment_names(integration_requirement.keys().copied());
    let secret_requirement = run_secret_requirement(
        context.tree.as_ref(),
        context.parent_secret_requirement.as_ref(),
        &workflow,
    );
    let required_secret_names = secret_environment_names(&secret_requirement);
    let mut environment = context.environment.for_workflow_children(
        &workflow.definition.environment_passthrough,
        &integration_environment_names,
        &required_secret_names,
    );
    let mut dropped_integration_environment_names = BTreeSet::new();
    let mut withheld_integrations = Vec::new();
    if let (Some(tree), Some(_)) = (&context.tree, &context.parent_integration_requirement) {
        for provider in run_integration_requirement(Some(tree), None, &workflow)
            .into_keys()
            .filter(|provider| !integration_requirement.contains_key(provider))
        {
            if matches!(provider, IntegrationProvider::Listed(_)) {
                withheld_integrations.push(provider);
            } else {
                dropped_integration_environment_names
                    .extend(provider.step_credential_names().iter().copied());
            }
        }
        // A name the run still requires as a secret stays, whichever integration it dropped.
        environment = environment.without_variables_matching(|name| {
            name.to_str().is_some_and(|name| {
                dropped_integration_environment_names.contains(name)
                    && !required_secret_names.contains(name)
            })
        });
    }
    let mut dropped_secret_environment_names = BTreeSet::new();
    if let (Some(tree), Some(_)) = (&context.tree, &context.parent_secret_requirement) {
        let root_secret_names = secret_environment_names(&tree.required_secrets);
        // A name of an integration the run still requires stays, whichever secret it dropped.
        dropped_secret_environment_names.extend(root_secret_names.into_iter().filter(|name| {
            !required_secret_names.contains(name)
                && !integration_environment_names.contains(name.as_str())
        }));
        environment = environment.without_variables_matching(|name| {
            name.to_str()
                .is_some_and(|name| dropped_secret_environment_names.contains(name))
        });
    }
    // A child's launching environment is what its parent admitted, so a name its parent
    // did not forward cannot reach it, whatever its own list says.
    let forwarded_integration_names = IntegrationProvider::ALL
        .into_iter()
        .flat_map(|provider| provider.step_credential_names().iter().copied())
        .filter(|name| {
            workflow.definition.environment_passthrough.contains(*name)
                && !dropped_integration_environment_names.contains(name)
                && !dropped_secret_environment_names.contains(*name)
                && (context.parent_integration_requirement.is_none()
                    || context.parent_forwarded_integration_names.contains(name))
        })
        .collect();
    if let Some(source_revision) = &context.source_revision {
        environment = environment.with_variable(
            OsString::from("USEFUL_SOURCE_COMMIT_OID"),
            OsString::from(source_revision.commit_oid()),
        );
        if let Some(branch) = source_revision.branch() {
            environment = environment.with_variable(
                OsString::from("USEFUL_SOURCE_BRANCH"),
                OsString::from(branch),
            );
        }
        if let Some((branch, commit_oid)) = source_revision.definition() {
            environment = environment
                .with_variable(
                    OsString::from("USEFUL_WORKFLOW_SOURCE_BRANCH"),
                    OsString::from(branch),
                )
                .with_variable(
                    OsString::from("USEFUL_WORKFLOW_SOURCE_COMMIT_OID"),
                    OsString::from(commit_oid),
                );
        }
    }
    let actor_kind = match &context.run_actor {
        RunActor::None => "none",
        RunActor::App => "app",
        RunActor::Member { id, name } => {
            environment =
                environment.with_variable("USEFUL_RUN_ACTOR_ID".into(), id.as_ref().into());
            if let Some(name) = name {
                environment =
                    environment.with_variable("USEFUL_RUN_ACTOR_NAME".into(), name.as_ref().into());
            }
            "member"
        }
    };
    environment = environment.with_variable("USEFUL_RUN_ACTOR".into(), actor_kind.into());
    let tree = context.tree.map(AdmittedTree::new).map(Arc::new);
    if let Some(tree) = &tree {
        tree.probe_required_tools(&environment, root.provenance_path())?;
    }
    let execution = AdmittedExecutionContext {
        root,
        limits: ExecutionLimits {
            maximum_parallel_steps,
            maximum_captured_files,
            maximum_captured_file_bytes,
            maximum_total_captured_bytes,
            maximum_captured_git_carriers,
            maximum_captured_git_carrier_bytes,
            maximum_total_captured_git_carrier_bytes,
            maximum_input_values,
            maximum_input_value_bytes,
            maximum_total_input_bytes,
            maximum_live_input_bytes,
            maximum_step_log_bytes,
        },
        environment,
        integration_requirement,
        integration_environment_names,
        forwarded_integration_names,
        withheld_integrations,
        secret_requirement,
        secret_environment_names: required_secret_names,
        step_credentials: context.step_credentials,
        cancellation: context.cancellation,
        source_revision: context.source_revision,
        run_actor: context.run_actor,
    };
    let needs_git_capture = context.continuation_reexecuted.as_ref().map_or_else(
        || workflow.requires_git_capture(),
        |steps| super::continuation::uses_git_capture(&workflow.definition, steps),
    );
    let git_capture = if needs_git_capture {
        if let GitCaptureAdmission::Cloud(projection) = &context.git_capture
            && projection.workflow_digest() != workflow.content_digest.value
        {
            return Err(AdmissionFailure::new(
                AdmissionFailureKind::GitWorkflowDigestMismatch,
                AdmissionLocation::GitContext,
            ));
        }
        let capture = match &context.git_capture {
            GitCaptureAdmission::None => {
                return Err(AdmissionFailure::new(
                    AdmissionFailureKind::GitContextRequired,
                    AdmissionLocation::GitContext,
                ));
            }
            GitCaptureAdmission::Local => {
                GitCaptureContext::admit_local(&execution, &CaptureCancellation::default())
            }
            GitCaptureAdmission::LocalBaseline(baseline) => {
                GitCaptureContext::admit_local_with_baseline(
                    &execution,
                    baseline,
                    &CaptureCancellation::default(),
                )
            }
            GitCaptureAdmission::LocalBaselineUnavailable => {
                return Err(AdmissionFailure::new(
                    AdmissionFailureKind::GitBaselineUnavailable,
                    AdmissionLocation::GitContext,
                ));
            }
            GitCaptureAdmission::Cloud(projection) => {
                GitCaptureContext::admit_cloud(&execution, projection)
            }
        }
        .map_err(git_admission_failure)?;
        Some(Arc::new(capture))
    } else {
        None
    };
    let (agent_steps, recovery_handlers) = match admitted_harnesses {
        Some(admitted) => admitted,
        None => {
            let available_harnesses = AvailableHarnesses::new(
                context.pi_installation.as_ref(),
                context.claude_code_installation.as_ref(),
                context.codex_installation.as_ref(),
            );
            (
                admit_agent_steps(&workflow, &available_harnesses)?,
                admit_recovery_handlers(&workflow, &available_harnesses)?,
            )
        }
    };
    Ok(AdmittedWorkflow {
        workflow: Arc::new(workflow),
        inputs,
        execution,
        agent_steps: Arc::new(agent_steps),
        recovery_handlers: Arc::new(recovery_handlers),
        capacity,
        git_capture,
        tree,
        step_workspaces: None,
        starting_checkpoint,
    })
}

fn admit_capacity(
    workflow: &ResolvedWorkflow,
    budget: WorkflowCapacityBudget,
    execution_contract: WorkflowExecutionContract,
) -> Result<AdmittedWorkflowCapacity, AdmissionFailure> {
    if !workflow.capacity_is_bound_to_source_closure() {
        return Err(AdmissionFailure::new(
            AdmissionFailureKind::CapacitySourceBindingMismatch,
            AdmissionLocation::CapacitySourceBinding,
        ));
    }
    let requirements = workflow.capacity.requirements;
    for (available, required, kind, location) in [
        (
            budget.maximum_invocations,
            requirements.maximum_invocations,
            AdmissionFailureKind::InvocationCapacityUnavailable,
            AdmissionLocation::MaximumInvocations,
        ),
        (
            budget.diagnostic_retention_bytes,
            requirements.diagnostic_retention_bytes,
            AdmissionFailureKind::DiagnosticRetentionCapacityUnavailable,
            AdmissionLocation::DiagnosticRetention,
        ),
        (
            budget.native_session_retention_bytes,
            requirements.native_session_retention_bytes,
            AdmissionFailureKind::NativeSessionRetentionCapacityUnavailable,
            AdmissionLocation::NativeSessionRetention,
        ),
        (
            budget.aggregate_retention_bytes,
            requirements.aggregate_retention_bytes,
            AdmissionFailureKind::AggregateRetentionCapacityUnavailable,
            AdmissionLocation::AggregateRetention,
        ),
    ] {
        if available < required {
            return Err(AdmissionFailure::new(kind, location));
        }
    }
    if execution_contract == WorkflowExecutionContract::WorkflowV1CloudInputsArtifactsV1
        && budget.encoded_outbox_bytes < requirements.encoded_outbox_bytes
    {
        return Err(AdmissionFailure::new(
            AdmissionFailureKind::EncodedOutboxCapacityUnavailable,
            AdmissionLocation::EncodedOutbox,
        ));
    }
    let maximum_transitions = match execution_contract {
        WorkflowExecutionContract::General => requirements.general_maximum_transitions,
        WorkflowExecutionContract::WorkflowV1CloudInputsArtifactsV1 => {
            requirements.cloud_maximum_transitions
        }
    };
    Ok(AdmittedWorkflowCapacity {
        resolved: workflow.capacity.clone(),
        execution_contract,
        maximum_transitions,
    })
}

pub(crate) fn has_git_output(step: &ValidatedStep) -> bool {
    step.common().outputs.values().any(|output| {
        matches!(
            output.definition,
            super::document::Output::GitBranchWorkspace
        )
    })
}

fn git_admission_failure(failure: GitWorkspaceAdmissionFailure) -> AdmissionFailure {
    let kind = match failure {
        GitWorkspaceAdmissionFailure::Cancelled
        | GitWorkspaceAdmissionFailure::GitUnavailable
        | GitWorkspaceAdmissionFailure::GitTimedOut
        | GitWorkspaceAdmissionFailure::GitOutputLimitExceeded => {
            AdmissionFailureKind::GitContextUnavailable
        }
        GitWorkspaceAdmissionFailure::NotWorkTree => AdmissionFailureKind::GitContextNotRepository,
        GitWorkspaceAdmissionFailure::ExecutionRootRebound
        | GitWorkspaceAdmissionFailure::ExecutionRootNotWorkTreeRoot => {
            AdmissionFailureKind::GitContextExecutionRootMismatch
        }
        GitWorkspaceAdmissionFailure::UnsupportedObjectFormat => {
            AdmissionFailureKind::GitObjectFormatUnsupported
        }
        GitWorkspaceAdmissionFailure::BaselineUnavailable => {
            AdmissionFailureKind::GitBaselineUnavailable
        }
        GitWorkspaceAdmissionFailure::InitialWorkspaceDirty => {
            AdmissionFailureKind::GitInitialWorkspaceDirty
        }
    };
    AdmissionFailure::new(kind, AdmissionLocation::GitContext)
}

struct AvailableHarnesses {
    pi: Option<Arc<ValidatedPiInstallation>>,
    claude_code: Option<Arc<ValidatedClaudeCodeInstallation>>,
    codex: Option<Arc<ValidatedCodexInstallation>>,
}

impl AvailableHarnesses {
    fn new(
        pi: Option<&ValidatedPiInstallation>,
        claude_code: Option<&ValidatedClaudeCodeInstallation>,
        codex: Option<&ValidatedCodexInstallation>,
    ) -> Self {
        Self {
            pi: pi.cloned().map(Arc::new),
            claude_code: claude_code.cloned().map(Arc::new),
            codex: codex.cloned().map(Arc::new),
        }
    }
}

fn admit_agent_steps(
    workflow: &ResolvedWorkflow,
    available: &AvailableHarnesses,
) -> Result<BTreeMap<String, AdmittedHarness>, AdmissionFailure> {
    let requests = workflow
        .definition
        .steps
        .iter()
        .chain(
            workflow
                .definition
                .finalizers
                .iter()
                .map(|(name, finalizer)| (name, &finalizer.body)),
        )
        .filter_map(|(step_name, step)| {
            let ValidatedStep::Agent(step) = step else {
                return None;
            };
            Some((
                step_name.clone(),
                &step.agent.harness,
                AdmissionLocation::Step {
                    step: step_name.clone(),
                },
            ))
        });
    admit_harness_requests(requests, available)
}

fn admit_recovery_handlers(
    workflow: &ResolvedWorkflow,
    available: &AvailableHarnesses,
) -> Result<BTreeMap<String, AdmittedHarness>, AdmissionFailure> {
    let requests = workflow
        .definition
        .recoveries
        .iter()
        .filter_map(|(step_name, recovery)| {
            let Some(super::validated::ValidatedStepRecovery {
                handler: Some(ValidatedRecoveryHandler::Agent { harness, .. }),
                ..
            }) = recovery
            else {
                return None;
            };
            Some((
                step_name.clone(),
                harness,
                AdmissionLocation::RecoveryHandler {
                    step: step_name.clone(),
                },
            ))
        });
    admit_harness_requests(requests, available)
}

fn admit_harness_requests<'a>(
    requests: impl IntoIterator<Item = (String, &'a ValidatedHarness, AdmissionLocation)>,
    available: &AvailableHarnesses,
) -> Result<BTreeMap<String, AdmittedHarness>, AdmissionFailure> {
    requests
        .into_iter()
        .map(|(name, harness, location)| {
            admit_harness(harness, available, location).map(|admitted| (name, admitted))
        })
        .collect()
}

fn admit_harness(
    harness: &ValidatedHarness,
    available: &AvailableHarnesses,
    location: AdmissionLocation,
) -> Result<AdmittedHarness, AdmissionFailure> {
    let missing_installation = || {
        AdmissionFailure::new(
            AdmissionFailureKind::AgentStepRuntimeUnsupported,
            location.clone(),
        )
    };
    match harness {
        ValidatedHarness::Pi(configuration) => {
            let installation = available.pi.as_ref().ok_or_else(missing_installation)?;
            Ok(AdmittedHarness::Pi(PiJsonV1Admission {
                installation: Arc::clone(installation),
                configuration: configuration.clone(),
                limits: pi_json_v1_limits(),
            }))
        }
        ValidatedHarness::ClaudeCode(configuration) => {
            let installation = available
                .claude_code
                .as_ref()
                .ok_or_else(missing_installation)?;
            Ok(AdmittedHarness::ClaudeCode(
                ClaudeCodeStreamJsonV1Admission {
                    installation: Arc::clone(installation),
                    configuration: configuration.clone(),
                    limits: claude_code_stream_json_v1_limits(),
                },
            ))
        }
        ValidatedHarness::Codex(configuration) => {
            let installation = available.codex.as_ref().ok_or_else(missing_installation)?;
            Ok(AdmittedHarness::Codex(CodexAppServerV1Admission {
                installation: Arc::clone(installation),
                configuration: configuration.clone(),
                limits: codex_app_server_v1_limits(),
            }))
        }
    }
}

fn pi_json_v1_limits() -> AgentInvocationLimits<PiJsonV1ProtocolLimits> {
    agent_invocation_limits(PiJsonV1ProtocolLimits::profile())
}

pub(super) fn claude_code_stream_json_v1_limits()
-> AgentInvocationLimits<ClaudeCodeStreamJsonV1ProtocolLimits> {
    agent_invocation_limits(ClaudeCodeStreamJsonV1ProtocolLimits::profile())
}

pub(super) fn codex_app_server_v1_limits() -> AgentInvocationLimits<CodexAppServerV1ProtocolLimits>
{
    agent_invocation_limits(CodexAppServerV1ProtocolLimits::profile())
}

fn agent_invocation_limits<ProtocolLimits>(
    protocol: ProtocolLimits,
) -> AgentInvocationLimits<ProtocolLimits> {
    AgentInvocationLimits::new(
        positive_u64(MAXIMUM_AGENT_PROMPT_BYTES),
        positive_u64(MAXIMUM_AGENT_PROMPT_BYTES),
        positive_usize(MAXIMUM_AGENT_ATTACHMENTS),
        positive_u64(MAXIMUM_AGENT_ATTACHMENT_BYTES),
        positive_u64(MAXIMUM_AGENT_RESPONSE_BYTES),
        positive_u64(MAXIMUM_AGENT_RESULT_BYTES),
        positive_u64(MAXIMUM_AGENT_RESULT_REJECTION_FEEDBACK_BYTES),
        positive_duration(AGENT_RESULT_VALIDATION_DEADLINE),
        positive_duration(AGENT_RESULT_SETTLEMENT_GRACE),
        protocol,
    )
}

fn positive_u64(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap_or(NonZeroU64::MIN)
}

fn positive_usize(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap_or(NonZeroUsize::MIN)
}

fn positive_duration(value: Duration) -> PositiveDuration {
    PositiveDuration::new(value).unwrap_or(PositiveDuration::MIN)
}

fn canonical_execution_root(root: &Path) -> Result<AdmittedExecutionRoot, AdmissionFailure> {
    AdmittedExecutionRoot::admit(root).map_err(|failure| {
        let kind = match failure {
            ExecutionRootAdmissionFailure::Unavailable => {
                AdmissionFailureKind::ExecutionRootUnavailable
            }
            ExecutionRootAdmissionFailure::NotDirectory => {
                AdmissionFailureKind::ExecutionRootNotDirectory
            }
        };
        AdmissionFailure::new(kind, AdmissionLocation::ExecutionRoot)
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod untested_advisory_tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{
        CancellationPolicy, CancellationSource, EnvironmentSnapshot, ExecutionContext,
        default_execution_policy_limits,
    };
    use crate::claude_code::ValidatedClaudeCodeInstallation;
    use crate::codex::ValidatedCodexInstallation;
    use crate::pi::ValidatedPiInstallation;

    fn context() -> ExecutionContext {
        ExecutionContext::new(
            PathBuf::from("/execution-root"),
            default_execution_policy_limits(1),
            EnvironmentSnapshot::new(std::iter::empty::<(String, String)>()),
            CancellationPolicy::new(CancellationSource::new(), Duration::from_secs(1)),
        )
    }

    #[test]
    fn untested_harness_advisories_name_each_untested_installation_once() {
        let anchors = context()
            .with_pi_installation(ValidatedPiInstallation::fixture(PathBuf::from("/bin/pi")))
            .with_claude_code_installation(ValidatedClaudeCodeInstallation::fixture(PathBuf::from(
                "/bin/claude",
            )))
            .with_codex_installation(ValidatedCodexInstallation::fixture(PathBuf::from(
                "/bin/codex",
            )));
        assert_eq!(anchors.untested_harness_advisories(), []);

        let untested = context()
            .with_codex_installation(ValidatedCodexInstallation::fixture_with_version(
                PathBuf::from("/bin/codex"),
                (0, 180, 0),
                "0.180.0",
            ))
            .with_claude_code_installation(ValidatedClaudeCodeInstallation::fixture(PathBuf::from(
                "/bin/claude",
            )))
            .with_pi_installation(ValidatedPiInstallation::fixture_with_version(
                PathBuf::from("/bin/pi"),
                (1, 12, 0),
                "1.12.0",
            ));
        let advisories = untested.untested_harness_advisories();
        let named = advisories
            .iter()
            .map(|advisory| {
                (
                    advisory.harness(),
                    advisory.version(),
                    advisory.qualification_version(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            named,
            [("Pi", "1.12.0", "1.11.0"), ("Codex", "0.180.0", "0.179.0")]
        );
    }
}
