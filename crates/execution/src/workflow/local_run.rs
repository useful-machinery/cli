mod cloud_retained;
mod stage_walk;
pub(super) use stage_walk::current_stage_workspace;
pub use stage_walk::{
    CheckpointRunAdmission, InheritedWorkspace, StageWorkspaceCreator, WorkspaceOrigin,
    dispatched_child_run, last_adopted_workspace_point,
};
use stage_walk::{StageReplayEntry, StageWalk, stage_history};
mod workspace_replay;
pub(crate) use cloud_retained::retain_cloud_completed_steps;
#[cfg(any(test, feature = "test-fixtures"))]
pub use cloud_retained::retain_cloud_workflow_evidence;
pub use cloud_retained::{
    bind_cloud_continuation_context, load_cloud_continuation_seed,
    retain_cloud_continuation_evidence,
};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use ring::digest::{Context as DigestContext, SHA256, digest};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags, fchmod, fcntl_lock, flock, fstat,
    linkat, mkdirat, openat, renameat_with, statat, unlinkat,
};
use rustix::io::{Errno, dup};
use rustix::process::{Flock, FlockOffsetType, FlockType, fcntl_getlk};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::admission::{
    AdmittedTree, AdmittedWorkflow, CancellationReason, ResolvedAttachment, ResolvedFile,
    ResolvedInput, ResolvedInputs, ResolvedJsonInput, RunActor, SourceRevisionProvenance,
};
use super::agent::AgentCompatibilityProfile;
use super::agent_diagnostics::AgentDiagnosticSessionStore;
use super::archived_presentation::safe_path;
use super::artifact::{
    ArtifactStaging, CaptureCancellation, CaptureCandidateDeclaration, CarrierDestination,
    CarrierProducer, GitBranchCaptureDeclaration, GitBranchMetadata, GitObjectFormat,
    RetainedFileCaptureDeclaration,
};
use super::cancellation::MAXIMUM_CANCELLATION_GRACE;
use super::continuation::{
    StepStart, StepStartHistory, StepTiming, VisitEntry, WorkspaceEntry, wrote_workspace,
};
use super::coordinator::{
    ClassifiedCommitError, CommitFailure, CommitFailureClass, CommitPort, CommittedActionKind,
    CommittedReduction, CoordinationDiagnostic,
};
use super::definition_store::WorkflowHome;
use super::diagnostic::{StepDiagnostic, StepDiagnosticLog};
use super::document::{DeclaredWorkspace, FailurePolicy};
use super::evidence::{FailurePhase, NodeDetail, NonExecutionCode};
use super::execution_root::AdmittedExecutionRoot;
use super::force_abort_evidence::{
    FirstForceAbortPhase, finalization_cancellation_matches_force_phase,
    finalization_node_cancellation_matches, ordinary_node_cancellation_matches,
};
use super::git_capture::{GitCaptureContext, GitWorkspaceAdmissionFailure, LocalGitBaseline};
use super::input::InputValue;
use super::invocation_accounting::InvocationAccountingLog;
use super::private_staging::{
    create_staging_root, directory_entry_names, open_directory_path, remove_staging_root, same_file,
};
use super::process_group::{
    AuthenticatedProcessGroup, AuthenticatedSignalResult, DurableProcessGuardStore,
    ProcessGuardRegistry, ProcessGuardStoreError, ProcessIdentityObservation,
    system_process_identity_observation, terminate_authenticated_process_group,
};
use super::profile_replacement::{
    AgentProfileReplacementDocument, MAXIMUM_AGENT_PROFILE_REPLACEMENT_BYTES,
};
use super::publication::{
    CancellationReasonV1, ContinuationReasonV1, ContinuationWorkspaceRebuildOutcomeV1,
    ContinuationWorkspaceRebuildV1, FailureCauseV1, FailureCodeV1, FailureDiagnosticV1,
    FinalizationTriggerV1, RunResultInvariant, cancellation_reason, finalization_trigger,
};
use super::resolution::{ResolvedWorkflow, resolve_retained};
use super::run_record::{RunState, WorkflowRunRecord};
use super::runtime::{
    ActionId, ActiveStepInvocation, EnteredWait, ExecutionSeed, FinalizationSummary,
    InheritedDisposition, InheritedStepSeed, ReplayedOrdinaryDisposition, ReplayedOrdinaryFailure,
    RevalidatedStepSeed, StepState, TargetExecutionNumber, WorkflowState,
};
use super::schema_common::{
    is_canonical_absolute_path, is_canonical_relative_path, is_lowercase_hex, lowercase_hex,
    parse_canonical_utc_timestamp, utc_timestamp,
};
use super::step_runtime::StepFailureCause;
use super::step_workspace::{StepWorkspaces, WORKSPACES_DIRECTORY, remove_workspace_parent};
use super::tree::{ValidatedTree, validate_workflow_tree};
use super::tree_copy::{self, FileOperationError, TreeCopyError, file_locator, write_tree_copy};
use super::validated::{
    ResolvedValueSource, StepWorkspace, ValidatedStep, ValidatedWorkspaceRebuild,
};
use super::value::CapturedValue;
use super::wait::{
    ControlEvent, ExternalEvent, RuleError, RunEvent, WaitKind, WaitRecord, fan_out_element,
};
use super::workspace_point;
use super::workspace_rebuild::{
    WorkspaceRebuildOutcome, WorkspaceRebuildRefusal, run_workspace_rebuild,
};
use super::workspace_snapshot::{
    WorkspaceSnapshotSettlementV1, WorkspaceSnapshotV1, capture_settlement_snapshot,
    capture_start_snapshot, compare_continuation_snapshots,
};

const LOCAL_RUN_FILE: &str = "local-run.json";
const RUN_RECORD_FILE: &str = "run.json";
const RUN_RECORD_TEMPORARY_FILE: &str = "run.json.tmp";
const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "run.lock";
const WORKFLOW_DIRECTORY: &str = "workflow";
const WORKFLOW_FILES_DIRECTORY: &str = "files";
const WORKFLOW_MANIFEST_FILE: &str = "manifest.json";
const WORKFLOW_TREE_DIRECTORY: &str = "tree";
const ATTEMPTS_DIRECTORY: &str = "attempts";
const INVOCATIONS_DIRECTORY: &str = "invocations";
const VALUES_DIRECTORY: &str = "values";
pub(super) const PRIVATE_DIRECTORY: &str = ".private";
const RETAINED_CHECKOUTS_DIRECTORY: &str = "retained-checkouts";
const CHILDREN_DIRECTORY: &str = "children";
/// The wait record of a waiting run, at the root and under the attempt.
const WAIT_RECORD_FILE: &str = "wait.json";
const WAIT_RECORD_TEMPORARY_FILE: &str = "wait.json.tmp";
/// The run record's outcome for a run that a withdrawal ended at its wait.
pub const WITHDRAWN_OUTCOME: &str = "withdrawn";
/// The run record's outcome for a run canceled while it waits.
pub const CANCELED_OUTCOME: &str = "canceled";
/// The run record's outcome for a run its successor superseded.
pub const SUPERSEDED_OUTCOME: &str = "superseded";
/// The prefix of a run record's id.
const RUN_ID_PREFIX: &str = "run_";
/// The controls appended to the run, written by `wait::append_control`.
pub(super) const CONTROLS_DIRECTORY: &str = "controls";
pub(super) const EVENTS_DIRECTORY: &str = "events";
/// The mirror writes of the run, written by `mirror::append_write`.
pub(super) const MIRROR_DIRECTORY: &str = "mirror";
const INITIAL_ATTEMPT_NUMBER: u64 = 1;
const INITIAL_ATTEMPT_DIRECTORY: &str = "000001";
const STAGING_ATTEMPTS: usize = 16;
const PRIVATE_STAGING_ATTEMPTS: usize = 16;
const STATUS_SNAPSHOT_ATTEMPTS: usize = 8;
pub(super) const MAXIMUM_DURABLE_JSON_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_RETAINED_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_RETAINED_OUTPUTS: usize = 4_096;
const MAXIMUM_RETAINED_OUTPUT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAXIMUM_RETAINED_SOURCE_CLOSURE_BYTES: u64 = 64 * 1024 * 1024;
const MAXIMUM_RETAINED_TEXT_BYTES: u64 = 1024 * 1024;
const MAXIMUM_RETAINED_INPUT_BYTES: u64 = 256 * 1024 * 1024;
const MAXIMUM_RETAINED_CAPTURED_FILE_BYTES: u64 =
    MAXIMUM_RETAINED_SOURCE_CLOSURE_BYTES + MAXIMUM_RETAINED_INPUT_BYTES;
const MAXIMUM_RETAINED_RUN_JSON_BYTES: u64 =
    3 * MAXIMUM_DURABLE_JSON_BYTES + super::result_metadata::MAXIMUM_RESULT_JSON_BYTES;
// An archived-attempt read covers the immutable workflow/import captures, the base64
// representation of both bounded diagnostic streams, and the run, state, manifest,
// and result JSON envelopes. The complete result allowance already includes both
// diagnostic streams; do not add them a second time. Each term is independently
// enforced while it is read.
const MAXIMUM_RETAINED_TOTAL_BYTES: u64 =
    MAXIMUM_RETAINED_CAPTURED_FILE_BYTES + MAXIMUM_RETAINED_RUN_JSON_BYTES;
const MAXIMUM_DIAGNOSTICS: usize = 256;
const QUIESCENCE_POLL_INTERVAL: Duration = Duration::from_millis(5);
const QUIESCENCE_POLL_ATTEMPTS: usize =
    (MAXIMUM_CANCELLATION_GRACE.as_millis() / QUIESCENCE_POLL_INTERVAL.as_millis()) as usize;
const SHA256_ALGORITHM: &str = "sha256";

#[derive(Debug)]
pub enum LocalRunDirectoryError {
    InvalidPath,
    ParentUnavailable,
    DestinationExists,
    ExecutionRootOverlap,
    StagingUnavailable,
    IdentityUnavailable,
    HostIdentityUnavailable,
    SerializationUnavailable,
    StateInvalid,
    DocumentFramingInvalid,
    DocumentNullInvalid,
    RecoverySchemaUnsupported,
    StateConflict,
    StateWriteUnavailable,
    PublicationUnavailable,
    File {
        path: PathBuf,
        operation: &'static str,
        source: io::Error,
    },
    StateFile {
        path: PathBuf,
        operation: &'static str,
        source: Box<Self>,
    },
    Json {
        operation: &'static str,
        source: serde_json::Error,
    },
    Artifact {
        path: PathBuf,
        operation: &'static str,
        source: super::artifact::ArtifactReadFailure,
    },
    AttemptNumberInvalid,
    AttemptTriggerInvalid,
    AttemptIdentityInvalid,
    AttemptExecutionRootInvalid,
    AttemptCreatedAtInvalid,
    AttemptStartedAtInvalid,
    AttemptSettledAtInvalid,
    AttemptSettlementInvalid,
    AttemptDefinitionInvalid,
    AttemptSnapshotInvalid,
    AttemptOwnerInvalid,
    AttemptStepsEmpty,
    AttemptStartInvalid,
    AttemptCancellationRecordInvalid,
    AttemptForceAbortInvalid,
    AttemptCancellationMissing,
    AttemptCancellationConfirmationInvalid,
    AttemptInterruptionCancellationInvalid,
    AttemptInterruptionInvalid,
    AttemptRejectionInvalid,
    AttemptStepIdInvalid,
    AttemptStepRoleInvalid,
    AttemptStepDuplicate,
    AttemptStepDetailInvalid,
    AttemptStepOutputsInvalid,
    AttemptStepRecoveryInvalid,
    AttemptStepCancellationInvalid,
    AttemptActionIdInvalid,
    AttemptActionTargetInvalid,
    AttemptActionNodeInvalid,
    AttemptActionInvocationInvalid,
    AttemptTerminalActionsInvalid,
    AttemptGuardIdInvalid,
    AttemptGuardActionInvalid,
    AttemptGuardStepInvalid,
    AttemptGuardHostInvalid,
    AttemptGuardProcessInvalid,
    AttemptContinuationInvalid,
    AttemptInheritedStepInvalid,
    AttemptInheritedOutputInvalid,
    AttemptRecoveryAccountingInvalid,
    AttemptRecoveryInvocationInvalid,
    AttemptRecoveryDiagnosticInvalid,
    AttemptRecoveryRoundInvalid,
    AttemptRecoveryActiveInvalid,
    AttemptFinalizationForceAbortInvalid,
    AttemptFinalizationProgressInvalid,
    AttemptFinalizationCompleteInvalid,
    AttemptFinalizationIssuesInvalid,
    AttemptFinalizationInterruptionInvalid,
    AttemptResultInvalid,
    ManifestDigestInvalid,
    RegularFileInvalid,
    FileSizeInvalid,
    CarrierInvalid,
    StateSchemaInvalid,
    StateIdentityInvalid,
    StateRevisionInvalid,
    StateCurrentAttemptInvalid,
    StateAttemptsEmpty,
    StateAttemptIndexInvalid,
    StateDiagnosticsLimitInvalid,
    WaitRecordInvalid,
    ControlEventInvalid,
    RunEventInvalid,
    MirrorWriteInvalid,
    SuccessorChildImport(Box<PortableRecordError>),
    /// No run under the `useful` home has the id: `run_not_found`.
    RunNotFound,
    /// A parent's commit refused because one of its child runs failed to commit its own
    /// state; it classifies as the child's failure and reads as the child's own error.
    ChildCommitFailed(ChildCommitFailure),
}

/// A child run's failed state commit as its parent's [`LocalRunCommitPort`] latches it:
/// the classified failure and, beside it, the text of the child's own error, which names
/// the child's file, for the root command to print.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChildCommitFailure {
    pub failure: CommitFailure,
    pub text: Option<String>,
}

impl PartialEq for LocalRunDirectoryError {
    fn eq(&self, other: &Self) -> bool {
        use LocalRunDirectoryError::{Artifact, ChildCommitFailed, File, Json, StateFile};
        match (self, other) {
            (
                File {
                    path: a,
                    operation: op_a,
                    source: a_source,
                },
                File {
                    path: b,
                    operation: op_b,
                    source: b_source,
                },
            ) => {
                a == b
                    && op_a == op_b
                    && a_source.kind() == b_source.kind()
                    && a_source.raw_os_error() == b_source.raw_os_error()
            }
            (
                StateFile {
                    path: a,
                    operation: op_a,
                    source: a_source,
                },
                StateFile {
                    path: b,
                    operation: op_b,
                    source: b_source,
                },
            ) => a == b && op_a == op_b && a_source == b_source,
            (
                Artifact {
                    path: a,
                    operation: op_a,
                    source: a_source,
                },
                Artifact {
                    path: b,
                    operation: op_b,
                    source: b_source,
                },
            ) => a == b && op_a == op_b && a_source == b_source,
            (
                Json {
                    operation: op_a,
                    source: a,
                },
                Json {
                    operation: op_b,
                    source: b,
                },
            ) => {
                op_a == op_b
                    && a.classify() == b.classify()
                    && a.line() == b.line()
                    && a.column() == b.column()
            }
            (ChildCommitFailed(a), ChildCommitFailed(b)) => a == b,
            _ => std::mem::discriminant(self) == std::mem::discriminant(other),
        }
    }
}

impl Eq for LocalRunDirectoryError {}

/// A failed state write keeps its class, operation and OS error number, never its path
/// or the operating system's message.
impl ClassifiedCommitError for LocalRunDirectoryError {
    fn commit_failure(&self) -> CommitFailure {
        match self {
            Self::File {
                operation, source, ..
            } => CommitFailure {
                class: match source.kind() {
                    io::ErrorKind::StorageFull => CommitFailureClass::StorageFull,
                    io::ErrorKind::QuotaExceeded => CommitFailureClass::QuotaExceeded,
                    io::ErrorKind::PermissionDenied => CommitFailureClass::PermissionDenied,
                    io::ErrorKind::ReadOnlyFilesystem => CommitFailureClass::ReadOnlyFilesystem,
                    io::ErrorKind::NotFound => CommitFailureClass::NotFound,
                    _ => CommitFailureClass::IoFailure,
                },
                operation: Some(operation),
                os_error: source.raw_os_error(),
            },
            Self::StateFile { source, .. } => source.commit_failure(),
            Self::StateConflict => CommitFailure::of_class(CommitFailureClass::StateConflict),
            Self::StateInvalid => CommitFailure::of_class(CommitFailureClass::StateInvalid),
            Self::ChildCommitFailed(child) => child.failure,
            _ => CommitFailure::of_class(CommitFailureClass::Unclassified),
        }
    }
}

impl fmt::Display for LocalRunDirectoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File {
                path,
                operation,
                source,
            } => write!(formatter, "{operation} {}: {source}", safe_path(path)),
            Self::StateFile {
                path,
                operation,
                source,
            } => write!(formatter, "{operation} {}: {source}", safe_path(path)),
            Self::Json { operation, source } => write!(formatter, "{operation}: {source}"),
            Self::Artifact {
                path,
                operation,
                source,
            } => write!(formatter, "{operation} {}: {source}", safe_path(path)),
            Self::SuccessorChildImport(source) => {
                write!(formatter, "import successor child runs: {source}")
            }
            Self::ChildCommitFailed(ChildCommitFailure {
                text: Some(text), ..
            }) => formatter.write_str(text),
            Self::ChildCommitFailed(ChildCommitFailure { failure, .. }) => {
                write!(formatter, "child run state commit failed: {failure}")
            }
            // Variant names are stable, narrow invariant identifiers; split words for CLI prose.
            other => {
                let name = format!("{other:?}");
                let mut previous_lowercase = false;
                for character in name.chars() {
                    if character.is_uppercase() && previous_lowercase {
                        write!(formatter, " ")?;
                    }
                    write!(formatter, "{}", character.to_ascii_lowercase())?;
                    previous_lowercase = character.is_lowercase();
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for LocalRunDirectoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::File { source, .. } => Some(source),
            Self::StateFile { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::SuccessorChildImport(source) => Some(source),
            Self::Artifact { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(super) fn file_error(
    parent: &OwnedFd,
    name: impl AsRef<std::ffi::OsStr>,
    operation: &'static str,
    source: impl Into<io::Error>,
) -> LocalRunDirectoryError {
    path_error(file_locator(parent, name), operation, source)
}

fn file_operation_error(error: FileOperationError) -> LocalRunDirectoryError {
    path_error(error.path, error.operation, error.source)
}

pub(super) fn path_error(
    path: PathBuf,
    operation: &'static str,
    source: impl Into<io::Error>,
) -> LocalRunDirectoryError {
    LocalRunDirectoryError::File {
        path,
        operation,
        source: source.into(),
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DigestV1 {
    pub(super) algorithm: String,
    pub(super) value: String,
}

impl DigestV1 {
    fn sha256(bytes: &[u8]) -> Self {
        Self {
            algorithm: SHA256_ALGORITHM.to_owned(),
            value: lowercase_hex(digest(&SHA256, bytes).as_ref()),
        }
    }

    fn validate(&self) -> bool {
        self.algorithm == SHA256_ALGORITHM && is_lowercase_hex(&self.value, 64)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LocalRunV1 {
    pub(super) schema_version: u8,
    pub(super) local_run_id: String,
    pub(super) created_at: String,
    pub(super) workflow_digest: DigestV1,
    pub(super) workflow_manifest_digest: DigestV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_baseline: Option<GitBaselineV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum GitBaselineV1 {
    Available {
        #[serde(rename = "objectFormat")]
        object_format: String,
        #[serde(rename = "commitOid")]
        commit_oid: String,
    },
    Unavailable {
        reason: GitBaselineUnavailableReasonV1,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum GitBaselineUnavailableReasonV1 {
    Cancelled,
    ExecutionRootRebound,
    GitUnavailable,
    GitTimedOut,
    GitOutputLimitExceeded,
    NotWorkTree,
    ExecutionRootNotWorkTreeRoot,
    UnsupportedObjectFormat,
    BaselineUnavailable,
    InitialWorkspaceDirty,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AttemptDefinitionV1 {
    digest: DigestV1,
    manifest_digest: DigestV1,
    locator: AttemptDefinitionLocatorV1,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum AttemptDefinitionLocatorV1 {
    Run,
    Attempt {
        #[serde(rename = "attemptNumber")]
        attempt_number: u64,
    },
    PriorAttempt {
        #[serde(rename = "attemptNumber")]
        attempt_number: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkflowManifestV1 {
    schema_version: u8,
    workflow_path: String,
    source_root: String,
    maximum_parallel_steps: usize,
    source_files: Vec<ManifestSourceFileV1>,
    inputs: BTreeMap<String, ManifestInputV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_profile_replacement: Option<ManifestFileV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree: Option<ManifestTreeV1>,
    /// Written only for a run created with `--source-revision`, so the manifest of a run
    /// given none keeps its bytes and digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_revision: Option<ManifestSourceRevisionV1>,
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    run_actor: Option<ManifestRunActorV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum ManifestRunActorV1 {
    App {},
    Member {
        id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
}

impl ManifestRunActorV1 {
    fn recorded(actor: &RunActor) -> Option<Self> {
        match actor {
            RunActor::None => None,
            RunActor::App => Some(Self::App {}),
            RunActor::Member { id, name, .. } => Some(Self::Member {
                id: id.to_string(),
                name: name.as_deref().map(str::to_owned),
            }),
        }
    }
}

/// The source revision a run was created with, whose variables every admission of the run
/// and of its child runs sets: `commit`, and `branch` and the workflow pair
/// `workflowBranch` and `workflowCommit` when given.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManifestSourceRevisionV1 {
    commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workflow_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workflow_commit: Option<String>,
}

impl ManifestSourceRevisionV1 {
    fn recorded(revision: &SourceRevisionProvenance) -> Self {
        let (workflow_branch, workflow_commit) = revision
            .definition()
            .map(|(branch, commit)| (branch.to_owned(), commit.to_owned()))
            .unzip();
        Self {
            commit: revision.commit_oid().to_owned(),
            branch: revision.branch().map(str::to_owned),
            workflow_branch,
            workflow_commit,
        }
    }

    fn provenance(&self) -> SourceRevisionProvenance {
        SourceRevisionProvenance::from_parts(
            self.commit.as_str(),
            self.branch.as_deref(),
            self.workflow_branch
                .as_deref()
                .zip(self.workflow_commit.as_deref()),
        )
    }

    fn is_valid(&self) -> bool {
        let is_commit = |value: &str| is_lowercase_hex(value, 40) || is_lowercase_hex(value, 64);
        is_commit(&self.commit)
            && self
                .branch
                .as_deref()
                .is_none_or(|branch| !branch.is_empty())
            && match (&self.workflow_branch, &self.workflow_commit) {
                (Some(branch), Some(commit)) => !branch.is_empty() && is_commit(commit),
                (None, None) => true,
                _ => false,
            }
    }
}

/// The run's read-only copy of the tree it was admitted from: the copy's directory
/// under `workflow/`, the tree digest and the root's `programs` and
/// `requires.tools`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestTreeV1 {
    digest: DigestV1,
    relative_directory: String,
    programs: Vec<String>,
    required_tools: Vec<String>,
}

impl ManifestTreeV1 {
    /// The tree digest recorded when the run was created, lowercase hex.
    pub fn digest(&self) -> &str {
        &self.digest.value
    }
}

/// A retained tree copy whose recomputed digest differs from the manifest's; a
/// copy that no longer validates as a tree has no digest.
#[derive(Debug)]
pub struct TreeCopyMismatch {
    expected: String,
    actual: Option<String>,
}

impl TreeCopyMismatch {
    pub fn expected_digest(&self) -> &str {
        &self.expected
    }

    /// The copy's digest now, or `None` when the copy no longer validates.
    pub fn actual_digest(&self) -> Option<&str> {
        self.actual.as_deref()
    }
}

/// Re-validates the run's tree copy (`<run>/workflow/tree`) and compares its digest
/// with the manifest's record. Run, retry and continue share it.
pub(crate) fn verify_tree_copy(
    run_directory: &Path,
    record: &ManifestTreeV1,
) -> Result<ValidatedTree, TreeCopyMismatch> {
    let copy = tree_copy_directory(run_directory, record);
    let mismatch = |actual| TreeCopyMismatch {
        expected: record.digest.value.clone(),
        actual,
    };
    match validate_workflow_tree(&copy) {
        Ok(tree)
            if tree.digest.algorithm.as_str() == record.digest.algorithm
                && tree.digest.value == record.digest.value =>
        {
            Ok(tree)
        }
        Ok(tree) => Err(mismatch(Some(tree.digest.value))),
        Err(_) => Err(mismatch(None)),
    }
}

fn tree_copy_directory(run_directory: &Path, record: &ManifestTreeV1) -> PathBuf {
    run_directory
        .join(WORKFLOW_DIRECTORY)
        .join(&record.relative_directory)
}

fn retained_tree_copy<'a>(
    run_directory: &Path,
    record: Option<&'a ManifestTreeV1>,
) -> Option<(PathBuf, &'a ManifestTreeV1)> {
    record.map(|record| (tree_copy_directory(run_directory, record), record))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManifestSourceFileV1 {
    path: String,
    #[serde(flatten)]
    file: ManifestFileV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManifestFileV1 {
    ordinal: u64,
    relative_file: String,
    size_bytes: u64,
    digest: DigestV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ManifestInputV1 {
    Text {
        #[serde(flatten)]
        file: ManifestFileV1,
    },
    Json {
        #[serde(flatten)]
        file: ManifestFileV1,
    },
    File {
        #[serde(rename = "mediaType")]
        media_type: String,
        #[serde(flatten)]
        file: ManifestFileV1,
    },
    Attachments {
        items: Vec<ManifestAttachmentV1>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ManifestAttachmentV1 {
    media_type: String,
    #[serde(flatten)]
    file: ManifestFileV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LocalRunStateV2 {
    pub(super) schema_version: u8,
    pub(super) local_run_id: String,
    pub(super) revision: u64,
    pub(super) current_attempt_number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stage_walk: Option<StageWalk>,
    pub(super) attempts: Vec<LocalAttemptV1>,
    diagnostics: Vec<LocalDiagnosticV1>,
}

impl LocalRunStateV2 {
    fn recorded_attempt(&self, attempt_number: u64) -> Option<&LocalAttemptV1> {
        self.attempts.get(state_attempt_index(attempt_number)?)
    }

    /// A full retry starts every step afresh. Only that attempt and its continuations
    /// describe the execution whose workspace and step results can be replayed.
    fn replay_attempts(&self) -> &[LocalAttemptV1] {
        let start = self
            .attempts
            .iter()
            .rposition(|attempt| attempt.trigger == AttemptTriggerV1::ExplicitRetry)
            .unwrap_or(0);
        &self.attempts[start..]
    }
    fn workspace_source_attempt(&self) -> Result<&LocalAttemptV1, LocalRunDirectoryError> {
        let attempts = self.replay_attempts();
        attempts
            .iter()
            .rev()
            .find(|attempt| attempt.supplied_workspace)
            .or_else(|| attempts.first())
            .ok_or(LocalRunDirectoryError::StateInvalid)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LocalAttemptV1 {
    attempt_id: String,
    /// An explicitly supplied checkout starts here, independently of workspace creators from earlier visits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    supplied_workspace: bool,
    pub(super) attempt_number: u64,
    pub(super) trigger: AttemptTriggerV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) prior_attempt_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) definition: Option<AttemptDefinitionV1>,
    pub(super) state: AttemptStateV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) continuation: Option<super::publication::ContinuationRecordV1>,
    /// Limited routing counts to clear before a rebuilding attempt starts.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    edge_counts_to_reset: BTreeSet<String>,
    /// The backward or limited edge a `continued` attempt took; no other
    /// attempt has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) taken_edge: Option<super::publication::ContinuationEdgeV1>,
    /// The run a successor imported this attempt from; an attempt the run made itself
    /// has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) imported: Option<ImportedAttemptV1>,
    pub(super) execution_root: String,
    pub(super) created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) settled_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) settlement_snapshot: Option<WorkspaceSnapshotV1>,
    owner: AttemptOwnerV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cancellation: Option<AttemptCancellationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) force_abort: Option<super::runtime::ForceAbortEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interruption: Option<AttemptInterruptionV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rejection: Option<AttemptRejectionV1>,
    pub(super) progress: AttemptProgressV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) finalization: Option<AttemptFinalizationV1>,
    process_guards: Vec<ProcessGuardV1>,
    pub(super) result: AttemptResultV1,
}

/// Where a successor's imported attempt came from: the predecessor's run id.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ImportedAttemptV1 {
    pub(super) run: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AttemptTriggerV1 {
    Initial,
    ExplicitRetry,
    Continuation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AttemptStateV1 {
    Created,
    Running,
    Cancelling,
    Succeeded,
    WorkflowFailed,
    Cancelled,
    Interrupted,
    Rejected,
    /// The attempt ended on a wait the run continues from.
    Waiting,
    /// The attempt took a backward or limited edge the run continues from.
    Continued,
}

impl AttemptStateV1 {
    pub(super) fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::WorkflowFailed
                | Self::Cancelled
                | Self::Interrupted
                | Self::Rejected
                | Self::Waiting
                | Self::Continued
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttemptOwnerV1 {
    owner_nonce: String,
    execution_host: ExecutionHostV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExecutionHostV1 {
    kind: ExecutionHostKindV1,
    value: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ExecutionHostKindV1 {
    HostBoot,
    IsolationInstance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AttemptCancellationV1 {
    pub(super) reason: CancellationReasonV1,
    pub(super) requested_at: String,
    pub(super) force_stop_deadline: String,
    workflow_confirmed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttemptInterruptionV1 {
    cause: InterruptionCauseV1,
    execution_may_have_started: bool,
    cancellation_requested: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum InterruptionCauseV1 {
    ExecutorShutdown,
    ExecutionLeaseExpired,
    ExecutionOwnerLost,
    ExecutorFault,
    StatePersistenceFailure,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AttemptRejectionV1 {
    code: RejectionCodeV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RejectionCodeV1 {
    ImmutableSpecificationUnusable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AttemptProgressV1 {
    accepted_occurrence_ordinal: u64,
    last_transition_sequence: u64,
    pub(super) steps: Vec<AttemptStepV1>,
    outstanding_actions: Vec<OutstandingActionV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) invocations: Vec<DurableInvocationV1>,
    pub(super) accounting: DurableInvocationAccountingV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AttemptStepV1 {
    pub(super) id: String,
    pub(super) role: AttemptNodeRoleV1,
    pub(super) failure_policy: FailurePolicy,
    pub(super) state: AttemptStepStateV1,
    /// The completed writer execution's workspace point, carried through inheritance.
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) point: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) outputs: Option<Vec<RetainedOutputV1>>,
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) detail: Option<NodeDetail>,
    /// A failed node's classified facts, recorded when it failed.
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) diagnostic: Option<FailureDiagnosticV1>,
    /// The failed child of a `succeeded` `workflow` step.
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) failed_child: Option<super::evidence::FailedChild>,
    /// The class of a `failed` node's failure.
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) failure_class: Option<super::evidence::FailureClass>,
    /// The source each `firstOf` of a step that started took, kept through recovery
    /// executions and whatever state the step then reaches; absent from a state an earlier
    /// `useful` wrote.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) input_sources: Vec<super::evidence::InputSource>,
    /// The time of the commit that first moved the node out of `pending` in this attempt,
    /// kept through recovery executions and after the node ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) started_at: Option<String>,
    /// The commit that settled an execution or verified an inherited result in this attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settled_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) recovery: Option<DurableStepRecoveryV1>,
}

impl AttemptStepV1 {
    pub(super) fn replays_failure_from(&self, previous: &Self, definition: &ValidatedStep) -> bool {
        self.id == previous.id
            && self.started_at.is_none()
            && self.state == AttemptStepStateV1::Failed
            && previous.state == AttemptStepStateV1::Failed
            && self.detail == previous.detail
            && self.failure_class == previous.failure_class
            && !previous.wrote_starting_workspace(definition)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RetainedCarrierV1 {
    relative_path: String,
    media_type: String,
    size_bytes: u64,
    digest: DigestV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum RetainedOutputV1 {
    Text {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        producer: Option<super::runtime::OutputProducer>,
        carrier: RetainedCarrierV1,
    },
    Json {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        producer: Option<super::runtime::OutputProducer>,
        carrier: RetainedCarrierV1,
    },
    File {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        producer: Option<super::runtime::OutputProducer>,
        #[serde(rename = "mediaType")]
        media_type: String,
        carrier: RetainedCarrierV1,
    },
    GitBranch {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        producer: Option<super::runtime::OutputProducer>,
        #[serde(rename = "artifactVersion")]
        artifact_version: u8,
        #[serde(rename = "objectFormat")]
        object_format: String,
        #[serde(rename = "baseOid")]
        base_oid: String,
        #[serde(rename = "headOid")]
        head_oid: String,
        #[serde(rename = "treeOid")]
        tree_oid: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        carrier: Option<RetainedCarrierV1>,
    },
}

impl RetainedOutputV1 {
    pub(super) fn name(&self) -> &str {
        match self {
            Self::Text { name, .. }
            | Self::Json { name, .. }
            | Self::File { name, .. }
            | Self::GitBranch { name, .. } => name,
        }
    }

    pub(super) fn producer(&self) -> Option<&super::runtime::OutputProducer> {
        match self {
            Self::Text { producer, .. }
            | Self::Json { producer, .. }
            | Self::File { producer, .. }
            | Self::GitBranch { producer, .. } => producer.as_ref(),
        }
    }

    fn set_producer(&mut self, value: super::runtime::OutputProducer) {
        match self {
            Self::Text { producer, .. }
            | Self::Json { producer, .. }
            | Self::File { producer, .. }
            | Self::GitBranch { producer, .. } => *producer = Some(value),
        }
    }

    fn carrier(&self) -> Option<&RetainedCarrierV1> {
        match self {
            Self::Text { carrier, .. }
            | Self::Json { carrier, .. }
            | Self::File { carrier, .. } => Some(carrier),
            Self::GitBranch { carrier, .. } => carrier.as_ref(),
        }
    }

    fn matches_export(&self, export: &super::publication::ExportV1) -> bool {
        match (self, export) {
            (Self::Text { carrier, .. }, export) => retained_carrier_matches_available_export(
                carrier,
                "text",
                "text/plain; charset=utf-8",
                export,
            ),
            (Self::Json { carrier, .. }, export) => retained_carrier_matches_available_export(
                carrier,
                "json",
                "application/json",
                export,
            ),
            (
                Self::File {
                    media_type,
                    carrier,
                    ..
                },
                export,
            ) => retained_carrier_matches_available_export(carrier, "file", media_type, export),
            (
                Self::GitBranch {
                    artifact_version,
                    object_format,
                    base_oid,
                    head_oid,
                    tree_oid,
                    carrier,
                    ..
                },
                super::publication::ExportV1::GitBranch {
                    artifact_version: export_artifact_version,
                    object_format: export_object_format,
                    base_oid: export_base_oid,
                    head_oid: export_head_oid,
                    tree_oid: export_tree_oid,
                    carrier: export_carrier,
                    ..
                },
            ) => {
                artifact_version == export_artifact_version
                    && object_format == export_object_format
                    && base_oid == export_base_oid
                    && head_oid == export_head_oid
                    && tree_oid == export_tree_oid
                    && match (carrier, export_carrier) {
                        (None, None) => true,
                        (Some(retained), Some(export)) => retained_carrier_matches_metadata(
                            retained,
                            &export.media_type,
                            export.size_bytes,
                            &export.digest,
                        ),
                        (None, Some(_)) | (Some(_), None) => false,
                    }
            }
            (
                Self::GitBranch { .. },
                super::publication::ExportV1::Available { .. }
                | super::publication::ExportV1::Unavailable { .. },
            ) => false,
        }
    }
}

fn retained_carrier_matches_available_export(
    retained: &RetainedCarrierV1,
    expected_kind: &str,
    expected_media_type: &str,
    export: &super::publication::ExportV1,
) -> bool {
    let super::publication::ExportV1::Available {
        kind,
        media_type,
        size_bytes,
        digest,
        ..
    } = export
    else {
        return false;
    };
    kind == expected_kind
        && media_type == expected_media_type
        && retained_carrier_matches_metadata(retained, media_type, *size_bytes, digest)
}

fn retained_carrier_matches_metadata(
    retained: &RetainedCarrierV1,
    media_type: &str,
    size_bytes: u64,
    digest: &super::publication::DigestV1,
) -> bool {
    retained.media_type == media_type
        && retained.size_bytes == size_bytes
        && retained.digest.algorithm == digest.algorithm
        && retained.digest.value == digest.value
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableStepRecoveryV1 {
    pub(super) schema_version: u8,
    pub(super) configured_retries: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) handler_kind: Option<DurableRecoveryHandlerKindV1>,
    pub(super) rounds: Vec<DurableRecoveryRoundV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) active: Option<DurableRecoveryActiveV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) termination: Option<super::publication::RecoveryTerminationV1>,
}

impl AttemptStepV1 {
    fn wrote_starting_workspace(&self, step: &ValidatedStep) -> bool {
        self.used_starting_workspace(step, false)
    }

    fn used_starting_workspace(&self, step: &ValidatedStep, include_readers: bool) -> bool {
        self.started_at.is_some()
            && uses_starting_workspace(step, self.ran_recovery_handler(), include_readers)
    }

    fn ran_recovery_handler(&self) -> bool {
        self.recovery.as_ref().is_some_and(|recovery| {
            recovery.rounds.iter().any(|round| round.handler.is_some())
                || recovery.active.as_ref().is_some_and(|active| {
                    active.role == super::publication::RecoveryInvocationRoleV1::RecoveryHandler
                })
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DurableRecoveryHandlerKindV1 {
    Cmd,
    Agent,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableRecoveryRoundV1 {
    pub(super) number: u8,
    pub(super) failed_execution: super::publication::RecoveryFailedExecutionV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) handler: Option<super::publication::RecoveryHandlerSummaryV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableRecoveryActiveV1 {
    pub(super) role: super::publication::RecoveryInvocationRoleV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) target_execution: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) recovery_round: Option<u8>,
    pub(super) invocation_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) handler_state: Option<DurableRecoveryHandlerStateV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) decision: Option<super::publication::RecoveryHandlerOutcomeV1>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DurableRecoveryHandlerStateV1 {
    Starting,
    Running,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DurableInvocationV1 {
    pub invocation_id: u64,
    pub step_id: String,
    pub(crate) node_role: AttemptNodeRoleV1,
    pub role: super::publication::RecoveryInvocationRoleV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_execution: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_round: Option<u8>,
    pub state: DurableInvocationStateV1,
    pub started_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub usage: super::publication::RecoveryInvocationUsageV1,
    pub diagnostics: Vec<DurableInvocationDiagnosticV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic_reference: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableInvocationStateV1 {
    Active,
    Settled,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DurableInvocationDiagnosticV1 {
    pub kind: super::publication::RecoveryDiagnosticKindV1,
    pub reference: String,
    pub retained_bytes: u64,
    pub discarded_bytes: u64,
    pub truncated: bool,
    pub fully_drained: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableInvocationAccountingV1 {
    pub(super) maximum_invocations: u64,
    pub(super) observed_invocations: u64,
    pub(super) settled_invocations: u64,
    pub(super) input_tokens: u64,
    pub(super) output_tokens: u64,
    pub(super) retained_diagnostic_bytes: u64,
    pub(super) discarded_diagnostic_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AttemptNodeRoleV1 {
    Step,
    Finalizer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum AttemptFinalizationV1 {
    Progress(AttemptFinalizationProgressV1),
    Complete(AttemptFinalizationCompleteV1),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AttemptFinalizationProgressV1 {
    complete: bool,
    trigger: FinalizationTriggerV1,
    finalizers: Vec<AttemptStepV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cancellation: Option<DurableFinalizationCancellationV1>,
    force_abort: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct AttemptFinalizationCompleteV1 {
    pub(super) complete: bool,
    pub(super) trigger: FinalizationTriggerV1,
    pub(super) finalizers: Vec<DurableFinalizerV1>,
    pub(super) issues: Vec<DurableFinalizationIssueV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cancellation: Option<DurableFinalizationCancellationV1>,
    pub(super) force_abort: bool,
}

// Completed finalizers and live attempt nodes remain distinct durable envelopes even
// though both carry the same canonical detail union.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableFinalizerV1 {
    pub(super) id: String,
    pub(super) role: AttemptNodeRoleV1,
    pub(super) failure_policy: FailurePolicy,
    pub(super) state: AttemptStepStateV1,
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) point: Option<String>,
    /// Whether the finalizer started. Earlier records do not distinguish the two kinds of cancellation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settled_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) outputs: Option<Vec<RetainedOutputV1>>,
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) detail: Option<NodeDetail>,
    /// A failed node's classified facts, recorded when it failed.
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) diagnostic: Option<FailureDiagnosticV1>,
    #[serde(
        default,
        deserialize_with = "super::evidence::deserialize_non_null_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) failure_class: Option<super::evidence::FailureClass>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableFinalizationIssueV1 {
    pub(super) finalizer_id: String,
    pub(super) impact: FailurePolicy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DurableFinalizationCancellationV1 {
    pub(super) reason: CancellationReasonV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) force_stop_deadline: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum AttemptStepStateV1 {
    Pending,
    Starting,
    Running,
    CapturingOutputs,
    Cancelling,
    Succeeded,
    Inherited,
    Failed,
    Blocked,
    Skipped,
    NotRun,
    Cancelled,
}

impl AttemptStepStateV1 {
    /// Whether a node in this state has started and not ended: the states that record a
    /// node's `startedAt` and that `useful workflow run show` reports as a running child's
    /// in-flight nodes.
    pub(super) const fn is_in_flight(self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Running | Self::CapturingOutputs | Self::Cancelling
        )
    }

    const fn can_settle_after_start(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OutstandingActionV1 {
    action_id: u64,
    kind: OutstandingActionKindV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_role: Option<AttemptNodeRoleV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_execution: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_round: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OutstandingActionKindV1 {
    StartStep,
    StartRecoveryHandler,
    CaptureOutputs,
    CancelStep,
    FinishRun,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcessGuardV1 {
    guard_id: String,
    action_id: u64,
    step_id: String,
    node_role: AttemptNodeRoleV1,
    state: ProcessGuardStateV1,
    execution_host: ExecutionHostV1,
    process_group_id: i64,
    liveness: ProcessLivenessV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProcessGuardStateV1 {
    Prepared,
    Released,
    Quiesced,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcessLivenessV1 {
    kind: ProcessLivenessKindV1,
    value: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProcessLivenessKindV1 {
    LeaderStartIdentity,
    GuardHandleIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum AttemptResultV1 {
    NotPublished {
        reason: ResultAbsentReasonV1,
    },
    Published {
        #[serde(rename = "relativeDirectory")]
        relative_directory: String,
    },
    PublicationFailed {
        phase: PublicationFailurePhaseV1,
        #[serde(rename = "resultInvariant", skip_serializing_if = "Option::is_none")]
        result_invariant: Option<RunResultInvariant>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ResultAbsentReasonV1 {
    AttemptNonterminal,
    PublicationPending,
    Interrupted,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationFailurePhaseV1 {
    ExportCopy,
    Serialization,
    Close,
    Verification,
    Rename,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LocalDiagnosticV1 {
    sequence: u64,
    attempt_number: u64,
    code: DiagnosticCodeV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guard_id: Option<String>,
    /// A `state_persistence_failure`'s class.
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<CommitFailureClass>,
    /// A `state_persistence_failure`'s operating-system error number.
    #[serde(skip_serializing_if = "Option::is_none")]
    os_error: Option<i32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DiagnosticCodeV1 {
    StaleOccurrence,
    StatePersistenceFailure,
    TransitionCapacityExceeded,
    ResultPublicationFailure,
    PrivateCleanupFailure,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalStatusErrorCode {
    RunDirectoryUnavailable,
    RunDirectoryInvalid,
    RecoverySchemaUnsupported,
    LockQueryFailed,
    StatusSnapshotUnstable,
}

impl LocalStatusErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunDirectoryUnavailable => "run_directory_unavailable",
            Self::RunDirectoryInvalid => "run_directory_invalid",
            Self::RecoverySchemaUnsupported => "recovery_schema_unsupported",
            Self::LockQueryFailed => "lock_query_failed",
            Self::StatusSnapshotUnstable => "status_snapshot_unstable",
        }
    }

    pub const fn message(self) -> &'static str {
        match self {
            Self::RunDirectoryUnavailable => "The run directory is unavailable.",
            Self::RunDirectoryInvalid => {
                "The run directory does not contain state this release of useful can read."
            }
            Self::RecoverySchemaUnsupported => {
                "The run uses an unsupported recovery summary schema version."
            }
            Self::LockQueryFailed => "The run lock could not be inspected.",
            Self::StatusSnapshotUnstable => {
                "The run state changed too quickly to obtain a stable snapshot."
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalStatusError {
    pub code: LocalStatusErrorCode,
    pub run_directory: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnershipUnprovenReason {
    ExecutionHostIdentityUnavailable,
    ProcessIdentityInspectionUnavailable,
}

impl OwnershipUnprovenReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExecutionHostIdentityUnavailable => "execution_host_identity_unavailable",
            Self::ProcessIdentityInspectionUnavailable => "process_identity_inspection_unavailable",
        }
    }

    pub const fn remedy(self) -> &'static str {
        match self {
            Self::ExecutionHostIdentityUnavailable => {
                "restore execution-host identity inspection or restart the host boundary"
            }
            Self::ProcessIdentityInspectionUnavailable => {
                "restore process identity inspection or restart the host boundary"
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalRecoveryStatus {
    Active,
    Settled,
    Abandoned,
    OwnershipUnproven {
        guard_ids: Vec<String>,
        reason: OwnershipUnprovenReason,
    },
}

impl LocalRecoveryStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Settled => "settled",
            Self::Abandoned => "abandoned",
            Self::OwnershipUnproven { .. } => "ownership_unproven",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryIneligibilityReason {
    RunLocked,
    LatestAttemptSucceeded,
    LatestAttemptRejected,
    OwnershipUnproven,
    /// The run record carries `successor`: a restart superseded the run, whose last attempt
    /// may still read `waiting`. Published as the continuation code
    /// `continuation_disposition_ineligible`.
    RunSuperseded,
}

impl RetryIneligibilityReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunLocked => "run_locked",
            Self::LatestAttemptSucceeded => "latest_attempt_succeeded",
            Self::LatestAttemptRejected => "latest_attempt_rejected",
            Self::OwnershipUnproven => "ownership_unproven",
            Self::RunSuperseded => "continuation_disposition_ineligible",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalRetryEligibility {
    Eligible,
    Ineligible(RetryIneligibilityReason),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalRetryRejection {
    run_directory: PathBuf,
    attempt_number: u64,
    reason: RetryIneligibilityReason,
    guard_ids: Vec<String>,
    ownership_reason: Option<OwnershipUnprovenReason>,
    successor: Option<String>,
}

impl LocalRetryRejection {
    pub fn run_directory(&self) -> &Path {
        &self.run_directory
    }

    pub(crate) const fn attempt_number(&self) -> u64 {
        self.attempt_number
    }

    pub const fn reason(&self) -> RetryIneligibilityReason {
        self.reason
    }

    pub(crate) fn guard_ids(&self) -> &[String] {
        &self.guard_ids
    }

    pub(crate) const fn ownership_reason(&self) -> Option<OwnershipUnprovenReason> {
        self.ownership_reason
    }

    /// The successor's run id when the run record carries one.
    pub fn successor(&self) -> Option<&str> {
        self.successor.as_deref()
    }
}

pub enum LocalRetryOpen {
    Acquired(Box<PendingLocalRetry>),
    Rejected(LocalRetryRejection),
}

pub struct PendingLocalRetry {
    normalized: PathBuf,
    root: Arc<OwnedFd>,
    lock: File,
    state: Arc<StateStore>,
    workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    maximum_parallel_steps: usize,
    definition: AttemptDefinitionV1,
    git_baseline: Option<LocalGitBaseline>,
    tree: Option<ManifestTreeV1>,
    source_revision: Option<SourceRevisionProvenance>,
    run_actor: RunActor,
}

impl PendingLocalRetry {
    pub fn run_directory(&self) -> &Path {
        &self.normalized
    }

    /// `LocalAttemptOwner::update_run_record` under the retry's run lock.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn update_run_record(
        &self,
        state: RunState,
        attempts: u64,
        outcome: Option<&str>,
    ) -> Result<(), LocalRunDirectoryError> {
        update_run_record(&self.root, state, attempts, outcome)
    }

    /// The run's tree copy and its manifest record, for a run admitted from a
    /// tree.
    pub fn tree_copy(&self) -> Option<(PathBuf, &ManifestTreeV1)> {
        retained_tree_copy(&self.normalized, self.tree.as_ref())
    }

    /// `verify_tree_copy` for a run admitted from a tree.
    pub fn verify_tree_copy(&self) -> Option<Result<ValidatedTree, TreeCopyMismatch>> {
        self.tree
            .as_ref()
            .map(|record| verify_tree_copy(&self.normalized, record))
    }

    pub fn execution_specification(&self) -> (&ResolvedWorkflow, &ResolvedInputs, usize) {
        (&self.workflow, &self.inputs, self.maximum_parallel_steps)
    }

    /// The source revision the run was created with, which the retry's admission
    /// sets; none for a run created without one.
    pub fn source_revision(&self) -> Option<&SourceRevisionProvenance> {
        self.source_revision.as_ref()
    }

    pub fn run_actor(&self) -> &RunActor {
        &self.run_actor
    }

    pub fn git_baseline(&self) -> Option<&LocalGitBaseline> {
        self.git_baseline.as_ref()
    }

    pub fn reused_execution_root_attempts(
        &self,
        admitted: &AdmittedWorkflow,
    ) -> Result<Vec<u64>, LocalRunDirectoryError> {
        let execution_root = admitted
            .execution()
            .root()
            .to_str()
            .ok_or(LocalRunDirectoryError::InvalidPath)?;
        let state = lock_state(&self.state.current)?;
        Ok(state
            .attempts
            .iter()
            .filter(|attempt| attempt.execution_root == execution_root)
            .map(|attempt| attempt.attempt_number)
            .collect())
    }

    /// The number of the run's latest attempt, the one a retry follows.
    pub fn prior_attempt_number(&self) -> Result<u64, LocalRunDirectoryError> {
        Ok(current_attempt(&*lock_state(&self.state.current)?)?.attempt_number)
    }

    /// The execution root of the run's latest attempt, where a retry given none
    /// runs.
    pub fn prior_execution_root(&self) -> Result<PathBuf, LocalRunDirectoryError> {
        Ok(PathBuf::from(
            &current_attempt(&*lock_state(&self.state.current)?)?.execution_root,
        ))
    }

    /// Whether a withdrawal is unhonored over the run this retry holds before its attempt
    /// begins (`withdrawal_unhonored_in`), read under the run lock.
    pub fn withdrawal_unhonored(&self) -> Result<bool, LocalRunDirectoryError> {
        withdrawal_unhonored_in(
            &self.normalized,
            &self.root,
            &*lock_state(&self.state.current)?,
        )
    }

    /// Takes the run's controls lock (`ControlsLock`), waiting while a withdrawal holds it, so
    /// the retry asks `withdrawal_unhonored` again and begins its attempt without a withdrawal
    /// being appended in between; it is held until the returned value is dropped.
    /// `end_running` takes it itself, so it must be dropped before that.
    pub fn lock_controls(&self) -> Result<ControlsLock, LocalRunDirectoryError> {
        ControlsLock::take(&self.root)
    }

    /// Ends the `running` run this retry holds with `outcome` without an attempt, as
    /// `PendingLocalContinuation::end_running` does (`end_running_run`), once the latest
    /// attempt's processes are quiesced as `begin` quiesces them: a process whose ownership
    /// cannot be proven refuses it `OwnershipUnproven` with the run unchanged. The caller holds
    /// no controls lock.
    pub fn end_running(self, outcome: &str) -> Result<(), LocalRetryBeginError> {
        let state = lock_state(&self.state.current)?.clone();
        quiesce_retried_attempt(
            &self.normalized,
            current_attempt(&state)?,
            &SystemLocalRecoveryAuthority,
        )?;
        Ok(end_running_run(
            &self.normalized,
            &self.root,
            self.lock,
            &state,
            outcome,
        )?)
    }

    pub fn begin(
        self,
        admitted: &AdmittedWorkflow,
    ) -> Result<LocalAttemptOwner, LocalRetryBeginError> {
        begin_local_retry(self, admitted, &SystemLocalRecoveryAuthority, false)
    }

    /// A full retry on a local host can retain its own reproducible starting source.
    pub fn begin_with_workspace_source(
        self,
        admitted: &AdmittedWorkflow,
    ) -> Result<LocalAttemptOwner, LocalRetryBeginError> {
        begin_local_retry(self, admitted, &SystemLocalRecoveryAuthority, true)
    }
}

pub enum LocalContinuationOpen {
    Acquired(Box<PendingLocalContinuation>),
    Rejected(LocalRetryRejection),
}

/// The definition a continuation's attempt runs under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContinuationDefinitionMode {
    /// The definition that governed the prior attempt, which the attempt points at.
    Inherited,
    /// A replacement named for this attempt alone, retained under the attempt's directory.
    Replaced,
    /// The run's own definition: a successor's restart continuation, whose prior attempt is
    /// imported and ran under its predecessor's definition.
    Run,
}

/// What a successor carries from its predecessor beyond the imported attempts and
/// controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuccessorCarry {
    /// Nothing more: the successor's record reads `running` and its first own attempt
    /// begins at once (`useful workflow run upgrade --from`).
    Continue,
    /// The predecessor's root wait record, copied as the successor's own: the successor's
    /// record reads `waiting` and its first own attempt is the continuation a control
    /// recorded on it admits (`useful workflow run upgrade`).
    Wait,
}

/// One piece of a waiting run's state that does not resolve for a successor. The message
/// names the position, wait target, outcome, element, workspace or child layout in conflict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CarryMiss {
    pub code: &'static str,
    pub message: String,
}

/// What `PendingLocalContinuation::failed_attempt_restart` finds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FailedAttemptRestart {
    /// The latest attempt did not end `failed`.
    NotFailed,
    /// The ordinary steps the failed attempt left unfinished, in presentation order.
    Steps(Vec<String>),
    /// The failed attempt finished every ordinary step; only a finalizer failed.
    FinalizerOnly,
}

/// Where a continuation can run with the workspaces its selected steps use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetainedWorkspace {
    Ready,
    NeedsExecutionRoot { needs_starting_source: bool },
    Unavailable,
}

#[derive(Debug)]
pub enum LocalWorkspaceRebuild {
    Ready,
    Interrupted,
    Refused {
        step: String,
        cause: WorkspaceRebuildRefusal,
    },
}

#[derive(Debug)]
pub enum LocalStageWorkspaceRebuild {
    NotRun,
    Rebuilt,
    Replay,
    Interrupted,
    Refused(WorkspaceRebuildRefusal),
}

/// A creating child's rebuild result held until the parent records it.
pub struct StageWorkspaceRebuild {
    outcome: WorkspaceRebuildOutcome,
    rollback: Option<WorkspaceRebuildRollback>,
    point: Option<String>,
}

pub struct PendingLocalContinuation {
    // Remove restored workspaces before releasing the run lock if no attempt begins.
    workspace_rebuild_rollbacks: Vec<WorkspaceRebuildRollback>,
    normalized: PathBuf,
    root: OwnedFd,
    lock: File,
    run: LocalRunV1,
    state: LocalRunStateV2,
    missing_workspaces: BTreeSet<String>,
    restored_workspaces: BTreeSet<String>,
    workspace_rebuilds: Vec<ContinuationWorkspaceRebuildV1>,
    starting_workspace_rebuilt: bool,
    stage_workspace_rebuilt: bool,
    step_starts: StepStartHistory,
    prior_execution_root: PathBuf,
    prior_workflow: ResolvedWorkflow,
    initial_workflow: ResolvedWorkflow,
    inputs: ResolvedInputs,
    maximum_parallel_steps: usize,
    quiescence: super::publication::ContinuationQuiescenceV1,
    tree: Option<ManifestTreeV1>,
    source_revision: Option<SourceRevisionProvenance>,
    run_actor: RunActor,
    /// The effective workspace selection, prepared from the requested steps before admission.
    workspace_entry: WorkspaceEntry,
    supplied_workspace: bool,
    edge_replay_entry: Option<StageReplayEntry>,
    /// Stages affected when the walk moves back, used to reset the routing budget and
    /// select unfinished steps when inheriting from the latest attempt.
    restarted_stages: BTreeSet<String>,
    /// A completed child opened solely to reconstruct inherited workspace effects.
    completed_child_replay: bool,
    visit_entry: VisitEntry,
    /// Whether `begin` keeps the root wait record it removes (`keep_resolved_wait`).
    keep_resolved_wait: bool,
}

struct WorkspaceRebuildRollback {
    root: Arc<OwnedFd>,
    created_parent: bool,
    restored: BTreeSet<String>,
}

impl Drop for WorkspaceRebuildRollback {
    fn drop(&mut self) {
        if self.restored.is_empty() {
            return;
        }
        let directory = match open_directory_at(&self.root, WORKSPACES_DIRECTORY) {
            Ok(directory) => directory,
            Err(error) => {
                tracing::warn!(failure = %error, "open workspace rebuild parent for rollback");
                return;
            }
        };
        for step in &self.restored {
            if let Err(error) = crate::owned_tree::remove_tree_at(&directory, step) {
                tracing::warn!(step, failure = ?error, "roll back rebuilt workspace");
            }
        }
        if self.created_parent
            && let Err(error) = remove_workspace_parent(&self.root)
        {
            tracing::warn!(
                os_error = error.raw_os_error(),
                "roll back workspace rebuild parent"
            );
        }
    }
}

pub(super) enum WorkspaceRebuildInput {
    Workflow(ResolvedInput),
    Text(String),
    Json(Vec<u8>),
    File(ResolvedFile),
}

impl WorkspaceRebuildInput {
    pub(super) fn value(&self) -> InputValue<'_> {
        match self {
            Self::Workflow(ResolvedInput::Text(text)) => InputValue::Text(text),
            Self::Workflow(ResolvedInput::Json(json)) => {
                InputValue::CanonicalJson(json.canonical())
            }
            Self::Workflow(ResolvedInput::File(file)) | Self::File(file) => InputValue::File(file),
            Self::Workflow(ResolvedInput::Attachments(attachments)) => {
                InputValue::Attachments(attachments)
            }
            Self::Text(text) => InputValue::Text(text),
            Self::Json(bytes) => InputValue::CanonicalJson(bytes),
        }
    }
}

fn workspace_rebuild_input(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    admitted: &AdmittedWorkflow,
    prior: &LocalAttemptV1,
    source: &ResolvedValueSource,
    point: Option<&str>,
) -> Result<Option<WorkspaceRebuildInput>, LocalRunDirectoryError> {
    let output = match source {
        ResolvedValueSource::Input(name) => {
            return Ok(admitted
                .inputs()
                .get(name)
                .cloned()
                .map(WorkspaceRebuildInput::Workflow));
        }
        ResolvedValueSource::WorkspacePoint => {
            return Ok(point.map(|point| WorkspaceRebuildInput::Text(point.to_owned())));
        }
        ResolvedValueSource::Output(output) => output,
        _ => return Ok(None),
    };
    let Some(retained) = prior
        .progress
        .steps
        .iter()
        .find(|step| step.id == output.node.id)
        .and_then(|step| completed_step_output(prior, step, &output.output))
    else {
        return Ok(None);
    };
    let value = match &retained {
        RetainedOutputV1::Text { .. } => {
            let bytes = read_retained_carrier(root, state, &retained)?;
            WorkspaceRebuildInput::Text(
                String::from_utf8(bytes).map_err(|_| LocalRunDirectoryError::StateInvalid)?,
            )
        }
        RetainedOutputV1::Json { .. } => {
            WorkspaceRebuildInput::Json(read_retained_carrier(root, state, &retained)?)
        }
        RetainedOutputV1::File { media_type, .. } => {
            let bytes = read_retained_carrier(root, state, &retained)?;
            WorkspaceRebuildInput::File(ResolvedFile::new(
                Arc::from(media_type.as_str()),
                Arc::from(bytes),
            ))
        }
        RetainedOutputV1::GitBranch { .. } => return Ok(None),
    };
    Ok(Some(value))
}

impl PendingLocalContinuation {
    pub fn run_directory(&self) -> &Path {
        &self.normalized
    }

    /// Claims a completed stage to replay effects in the parent's reconstructed checkout.
    /// The caller must also verify that the parent selected and owns this child.
    pub fn acquire_completed_child_replay(
        requested: &Path,
    ) -> Result<LocalContinuationOpen, LocalRunDirectoryError> {
        acquire_local_continuation_inner(requested, None, true)
    }

    /// After handover selection, only work that may run in the replay can require
    /// restoring the original files. Recorded values can populate new workspaces.
    pub fn replay_needs_starting_source(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> bool {
        let Ok(partition) = self.graph_partition(workflow, from, &BTreeSet::new()) else {
            return false;
        };
        let copy_root = self.tree_copy().map(|(root, _)| root);
        if matches!(
            workflow.definition.scheduling,
            super::validated::Scheduling::Edges { .. }
        ) && let [entry] = self.effective_from_steps(from)
            && workflow.definition.steps.contains_key(entry)
        {
            return !self.starting_workspace_rebuilt
                && super::continuation::stage_needs_incoming(
                    &workflow.definition,
                    entry,
                    copy_root.as_deref(),
                );
        }
        let selected = super::continuation::replay_steps(
            &workflow.definition,
            &partition,
            self.effective_from_steps(from),
        );
        workspace_replay::needs_source(workflow, selected.iter(), copy_root.as_deref())
    }

    /// Materializes a private execution root for replay. If the workflow needs shared
    /// files, reads the pinned Git objects without modifying the operator checkout.
    pub fn materialize_workspace_replay(
        &self,
        needs_starting_source: bool,
    ) -> Result<Option<PathBuf>, LocalRunDirectoryError> {
        workspace_replay::materialize(self, needs_starting_source)
    }

    /// Declares that the attempt `begin` starts continues from the run's wait, which a control
    /// or an external event resolved: `begin` reads the root wait record before removing it,
    /// the returned owner holds it (`LocalAttemptOwner::resumed_wait_record`) and the
    /// attempt's execution seed carries it, so an interruption before any step of the attempt
    /// has started keeps that wait. `begin` then refuses a run without a root wait record.
    pub fn keep_resolved_wait(&mut self) {
        self.keep_resolved_wait = true;
    }

    /// `LocalAttemptOwner::update_run_record` under the continuation's run lock.
    pub fn update_run_record(
        &self,
        state: RunState,
        attempts: u64,
        outcome: Option<&str>,
    ) -> Result<(), LocalRunDirectoryError> {
        update_run_record(&self.root, state, attempts, outcome)
    }

    /// The run's root wait record, or `None` when the run does not wait.
    pub fn wait(&self) -> Result<Option<WaitRecord>, LocalRunDirectoryError> {
        read_optional_wait_record(&self.root)
    }

    /// The first control, in ordinal order, that resolves `wait` for this run, read under the
    /// run lock: a command that inspected the run before locking it asks again here, since a
    /// control recorded in between resolves nothing once copied to a successor. The controls
    /// are read by `controls_rule`, so a `control.retry` naming a `host` wait resolves it.
    /// `None` when no control does, for a wait no control resolves (an external wait), as for a
    /// rule outside the matcher's grammar, and for a run without a record.
    pub fn resolving_control(
        &self,
        wait: &WaitRecord,
    ) -> Result<Option<ControlEvent>, LocalRunDirectoryError> {
        let Some(record) = read_optional_run_record(&self.root)? else {
            return Ok(None);
        };
        Ok(control_resolution(&self.normalized, &record.id, wait)?
            .ok()
            .flatten())
    }

    /// Whether a withdrawal is unhonored over the run this continuation holds before its attempt
    /// begins (`withdrawal_unhonored_in`), read under the run lock.
    pub fn withdrawal_unhonored(&self) -> Result<bool, LocalRunDirectoryError> {
        withdrawal_unhonored_in(&self.normalized, &self.root, &self.state)
    }

    /// Takes the run's controls lock (`ControlsLock`), waiting while a withdrawal holds it, so
    /// the continuation asks `withdrawal_unhonored` again and begins its attempt without a
    /// withdrawal being appended in between; it is held until the returned value is dropped.
    /// Drop it before calling `end_running` or `end_waiting`, which take it themselves.
    pub fn lock_controls(&self) -> Result<ControlsLock, LocalRunDirectoryError> {
        ControlsLock::take(&self.root)
    }

    /// The nested run a wait the root carries waits in when its payload names no child, as a
    /// `stop` entered before the nested step started does: the latest child of the wait's root
    /// step at the element its `step` names, with that element, or `None` when the latest
    /// child is at another element or there is none.
    pub fn nested_run_at_element(
        &self,
        wait: &WaitRecord,
    ) -> Result<Option<(PathBuf, Option<u64>)>, LocalRunDirectoryError> {
        let Some(step) = wait.step.first().and_then(Value::as_str) else {
            return Ok(None);
        };
        let element = wait.fan_out_element().map(|(_, item)| item);
        Ok(dispatched_child_run(&self.normalized, step)?
            .filter(|(_, _, item)| *item == element)
            .map(|(directory, _, item)| (directory, item)))
    }

    /// `end_waiting(WITHDRAWN_OUTCOME)`.
    pub fn withdraw(self) -> Result<(), LocalRunDirectoryError> {
        self.end_waiting(WITHDRAWN_OUTCOME)
    }

    /// Ends a waiting run without another attempt: the run record reads `exited` with
    /// `outcome` (`withdrawn` or `canceled`) and its attempt count unchanged, the root wait
    /// record is removed, and the run lock is released. Under the controls lock, before the
    /// record changes, the withdrawals later than the waiting attempt's `settledAt` are spent;
    /// the run lock is released before the controls lock. A run that does not wait is
    /// `StateConflict` and left as it is. The caller holds no controls lock.
    pub fn end_waiting(mut self, outcome: &str) -> Result<(), LocalRunDirectoryError> {
        self.workspace_rebuild_rollbacks.clear();
        verify_retry_lock_identity(&self.root, &self.lock)?;
        let Some(wait) = read_optional_wait_record(&self.root)? else {
            return Err(LocalRunDirectoryError::StateConflict);
        };
        // A wait the root carries from a nested run ends that nested run's wait first, under
        // the root's lock and then the nested run's; a carried `stop` names no child, so its
        // nested run is the one at the wait's element. A successor that imported the wait
        // holds no nested run: the record's `payload.child` names its predecessor's.
        let nested = match wait_child(&wait) {
            _ if self.imported_prior().is_some() => None,
            WaitChild::Carried { locator, .. } => Some(self.normalized.join(locator)),
            WaitChild::Absent if wait.is_carried() => self
                .nested_run_at_element(&wait)?
                .map(|(directory, _)| directory),
            _ => None,
        };
        if let Some(nested) = nested {
            end_carried_wait(&nested, &wait, outcome)?;
        }
        end_under_controls(&self.root, self.lock, || {
            let store = store_from_locked_snapshot(&self.root, &self.state)?;
            spend_withdrawals_in(&self.normalized, &store)?;
            if let Some(record) = read_optional_run_record(&self.root)? {
                update_run_record(&self.root, RunState::Exited, record.attempts, Some(outcome))?;
            }
            remove_root_wait_record(&self.root)
        })
    }

    /// Ends a run whose record reads `running` and whose process is gone without another
    /// attempt: under the controls lock the run record reads `exited` with `outcome`
    /// (`withdrawn` or `canceled`) and its attempt count unchanged, then an unsettled latest
    /// attempt is settled as interrupted and a terminal one, such as one that ended
    /// `continued`, takes its `settledAt` again when a withdrawal is later than it, so no later
    /// attempt is withdrawn by a withdrawal recorded before; the run lock is released before
    /// the controls lock. The caller holds no controls lock.
    pub fn end_running(mut self, outcome: &str) -> Result<(), LocalRunDirectoryError> {
        self.workspace_rebuild_rollbacks.clear();
        end_running_run(
            &self.normalized,
            &self.root,
            self.lock,
            &self.state,
            outcome,
        )
    }

    /// Supersedes this waiting run by `successor`, a run that already exists: the run record
    /// reads `exited` with the outcome `superseded`, `successor` set, its attempt count
    /// unchanged and its `position` cleared, the root wait record is removed, and the run
    /// lock is released. No attempt, control or mirror record is written. A run that does not
    /// wait, or has no run record, is `StateConflict` and left as it is.
    pub fn supersede(self, successor: &str) -> Result<(), LocalRunDirectoryError> {
        verify_retry_lock_identity(&self.root, &self.lock)?;
        if !is_run_id(successor) {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        if read_optional_wait_record(&self.root)?.is_none()
            || read_optional_run_record(&self.root)?.is_none()
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        rewrite_run_record(&self.root, |record| {
            record.state = RunState::Exited;
            record.outcome = Some(SUPERSEDED_OUTCOME.to_owned());
            record.successor = Some(successor.to_owned());
            record.position = Vec::new();
            Ok(())
        })?;
        remove_root_wait_record(&self.root)
    }

    /// The run record, or `None` for a run admitted from a workflow file's closure.
    pub fn record(&self) -> Result<Option<WorkflowRunRecord>, LocalRunDirectoryError> {
        read_optional_run_record(&self.root)
    }

    /// Ends this run without an attempt because its predecessor continued or exited without
    /// being superseded by it: the run record reads `exited` `withdrawn` with its attempt
    /// count unchanged, the root wait record is removed when present, and the run lock is
    /// released. No attempt, control or mirror record is written.
    pub fn abandon(self) -> Result<(), LocalRunDirectoryError> {
        verify_retry_lock_identity(&self.root, &self.lock)?;
        if let Some(record) = read_optional_run_record(&self.root)? {
            update_run_record(
                &self.root,
                RunState::Exited,
                record.attempts,
                Some(WITHDRAWN_OUTCOME),
            )?;
        }
        remove_root_wait_record(&self.root)
    }

    /// The run the prior attempt was recorded under when this run is a successor whose first
    /// own attempt has yet to begin; `None` otherwise.
    pub fn imported_prior(&self) -> Option<&str> {
        self.state
            .attempts
            .last()
            .and_then(|prior| prior.imported.as_ref())
            .map(|imported| imported.run.as_str())
    }

    /// The retained child outcome of each `workflow` step the source attempt succeeded or
    /// inherited, by step: its `text` output `CHILD_OUTCOME_OUTPUT`, read through its
    /// carrier and checked against it. A step that retained no outcome is absent. Nothing
    /// is written.
    pub fn inherited_child_outcomes(
        &self,
    ) -> Result<BTreeMap<String, String>, LocalRunDirectoryError> {
        let mut outcomes = BTreeMap::new();
        let Some(source) = self.inheritance_attempt() else {
            return Ok(outcomes);
        };
        for step in &source.progress.steps {
            let Some(output) =
                completed_step_output(source, step, super::validation::CHILD_OUTCOME_OUTPUT)
                    .filter(|output| matches!(output, RetainedOutputV1::Text { .. }))
            else {
                continue;
            };
            let bytes = read_retained_carrier(&self.root, &self.state, &output)?;
            let outcome =
                String::from_utf8(bytes).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            outcomes.insert(step.id.clone(), outcome);
        }
        Ok(outcomes)
    }

    /// The length of the list the `forEach` step `step` of `workflow` fans out over, as this
    /// run would read it: a `json` root input from `inputs`, or a `json` export of an
    /// earlier `workflow` step retained by the source attempt, read through its carrier.
    /// `None` when `step` is not a `forEach` step, or its list is absent or not an array.
    /// Nothing is written.
    pub fn inherited_items_length(
        &self,
        workflow: &ResolvedWorkflow,
        step: &str,
        inputs: &ResolvedInputs,
    ) -> Result<Option<u64>, LocalRunDirectoryError> {
        let Some(super::validated::ValidatedStep::Workflow(
            super::validated::ValidatedWorkflowStep {
                for_each: Some(for_each),
                ..
            },
        )) = workflow.definition.steps.get(step)
        else {
            return Ok(None);
        };
        let length = match &for_each.items.source {
            super::validated::ResolvedValueSource::Input(name) => match inputs.get(name) {
                Some(ResolvedInput::Json(json)) => json.value().as_array().map(Vec::len),
                _ => None,
            },
            super::validated::ResolvedValueSource::Output(source) => {
                let output = self.inheritance_attempt().and_then(|attempt| {
                    attempt
                        .progress
                        .steps
                        .iter()
                        .find(|producer| producer.id == source.node.id)
                        .and_then(|producer| {
                            completed_step_output(attempt, producer, &source.output)
                        })
                        .filter(|output| matches!(output, RetainedOutputV1::Json { .. }))
                });
                match output {
                    Some(output) => {
                        let bytes = read_retained_carrier(&self.root, &self.state, &output)?;
                        serde_json::from_slice::<Value>(&bytes)
                            .map_err(|_| LocalRunDirectoryError::StateInvalid)?
                            .as_array()
                            .map(Vec::len)
                    }
                    None => None,
                }
            }
            _ => None,
        };
        length
            .map(u64::try_from)
            .transpose()
            .map_err(|_| LocalRunDirectoryError::StateInvalid)
    }

    /// What of this waiting run's carried state does not resolve against `workflow`, another
    /// revision's, with `inputs` the run's inputs projected onto it. First comes a record
    /// `position` naming no `workflow` step, or an element of a step that is not `forEach`
    /// (`position_unresolved`). Next is a root wait record's `then` or `onHandBack` naming no
    /// step, or a carried wait's waiting or continuation step failing to resolve to a
    /// `workflow` step of the nested workflow its root step names (`wait_target_unresolved`).
    /// For a credential wait directly in that nested workflow, any defined waiting step
    /// resolves. Next is an inherited outcome of a `workflow` step the continuation from
    /// either target would keep that is not a key of its `on` edges (`outcome_unrouted`).
    /// Last is a fan-out wait's element beyond the list its step now reads, or under a step
    /// that is not `forEach` (`items_unresolved`). There is one miss per code and step.
    /// A run without a root wait record is `StateConflict`. Nothing is written.
    pub fn resolve_carry(
        &self,
        workflow: &ResolvedWorkflow,
        inputs: &ResolvedInputs,
    ) -> Result<Vec<CarryMiss>, LocalRunDirectoryError> {
        let wait = self.wait()?.ok_or(LocalRunDirectoryError::StateConflict)?;
        let record = read_run_record(&self.root)?;
        let steps = &workflow.definition.steps;
        let workflow_step = |id: &str| match steps.get(id) {
            Some(super::validated::ValidatedStep::Workflow(step)) => Some(step),
            _ => None,
        };
        let mut found = BTreeSet::new();
        let mut misses = Vec::new();
        let mut miss = |code: &'static str, step: &str, message: String| {
            if found.insert((code, step.to_owned())) {
                misses.push(CarryMiss { code, message });
            }
        };
        if let Some(step) = record.position.first() {
            let step = step.as_str().unwrap_or_default();
            let element = record
                .position
                .get(1)
                .and_then(|element| element.get("item"))
                .and_then(Value::as_u64);
            match (workflow_step(step), element) {
                (None, _) => miss(
                    "position_unresolved",
                    step,
                    format!(
                        "The run's position names step `{step}`, which is not a workflow step of the current revision."
                    ),
                ),
                (Some(defined), Some(item)) if defined.for_each.is_none() => miss(
                    "position_unresolved",
                    step,
                    format!(
                        "The run's position names element {item} of step `{step}`, which no longer fans out in the current revision."
                    ),
                ),
                _ => {}
            }
        }
        let targets = std::iter::once(&wait.then)
            .chain(wait.on_hand_back.as_ref())
            .collect::<Vec<_>>();
        for target in &targets {
            if !steps.contains_key(target.as_str()) {
                miss(
                    "wait_target_unresolved",
                    target,
                    format!(
                        "The wait continues at step `{target}`, which the current revision does not define."
                    ),
                );
            }
        }
        // The nested targets must be workflow steps. A credential wait directly in the
        // nested workflow can wait on a step of any kind.
        if let (Some(step), Some(position)) = (
            wait.step.first().and_then(Value::as_str),
            wait.nested_position(),
        ) && let Some(waiting) = position.first().and_then(Value::as_str)
            && let Some(defined) = workflow_step(step)
        {
            let credential_leaf = wait.kind == WaitKind::Credential && position.len() == 1;
            let root = &workflow.source.source_root;
            let child =
                super::resolution::resolve_workflow_file(root, &root.join(&defined.workflow));
            let continuation = wait
                .nested_continuation_step()
                .filter(|target| *target != waiting);
            for target in std::iter::once(waiting).chain(continuation) {
                let defines = child.as_ref().is_ok_and(|child| {
                    child.definition.steps.get(target).is_some_and(|step| {
                        (credential_leaf && target == waiting)
                            || matches!(step, super::validated::ValidatedStep::Workflow(_))
                    })
                });
                if !defines {
                    miss(
                        "wait_target_unresolved",
                        target,
                        format!(
                            "The wait continues at nested step `{target}` of step `{step}`, which the current revision does not define."
                        ),
                    );
                }
            }
        }
        let outcomes = self.inherited_child_outcomes()?;
        for target in &targets {
            let Some(reexecuted) =
                self.candidate_reexecuted_steps(workflow, std::slice::from_ref(*target))
            else {
                continue;
            };
            for (step, outcome) in &outcomes {
                if reexecuted.contains(step) {
                    continue;
                }
                if workflow_step(step).is_some_and(|defined| !defined.edges.contains_key(outcome)) {
                    miss(
                        "outcome_unrouted",
                        step,
                        format!(
                            "Inherited step `{step}` ended `{outcome}`, which the step's edges in the current revision do not route."
                        ),
                    );
                }
            }
        }
        if let Some((step, item)) = wait.fan_out_element()
            && self
                .inherited_items_length(workflow, step, inputs)?
                .is_none_or(|length| length < item)
        {
            miss(
                "items_unresolved",
                step,
                format!(
                    "The wait is at element {item} of step `{step}`, which the current revision does not fan out over that many elements."
                ),
            );
        }
        Ok(misses)
    }

    /// A successor copies plain child runs into the same directories that a fan-out stage
    /// uses for its elements. Check the directories directly to include children that no
    /// completed visit recorded.
    pub fn successor_child_layout_misses(
        &self,
        workflow: &ResolvedWorkflow,
    ) -> Result<Vec<CarryMiss>, LocalRunDirectoryError> {
        let Some(children) = open_optional_directory(&self.root, CHILDREN_DIRECTORY)? else {
            return Ok(Vec::new());
        };
        let mut misses = Vec::new();
        for (id, step) in &workflow.definition.steps {
            if !matches!(step, super::validated::ValidatedStep::Workflow(step) if step.for_each.is_some())
            {
                continue;
            }
            let Some(directory) = open_optional_directory(&children, id)? else {
                continue;
            };
            if step_child_entries(&directory, |_| Ok(()))?
                .into_iter()
                .any(|(_, _, entry)| matches!(entry, StepChildEntry::Child(())))
            {
                misses.push(CarryMiss {
                    code: "child_layout_conflict",
                    message: format!(
                        "Step `{id}` would place fan-out items in directories occupied by copied child runs. Give the fan-out stage a distinct id."
                    ),
                });
            }
        }
        Ok(misses)
    }

    /// The edge the prior attempt took when it ended `continued`; `None` for any
    /// other prior attempt.
    pub fn continued_edge(&self) -> Option<&super::publication::ContinuationEdgeV1> {
        self.state
            .attempts
            .last()
            .filter(|prior| prior.state == AttemptStateV1::Continued)
            .and_then(|prior| prior.taken_edge.as_ref())
    }

    /// A settled replay that has yet to start its continuation. The attempt's copy is
    /// enough to recover the selection when the original command was interrupted.
    pub fn replayed_wait(
        &self,
    ) -> Result<Option<(String, ContinuationReasonV1)>, LocalRunDirectoryError> {
        let Some(record) = read_optional_run_record(&self.root)? else {
            return Ok(None);
        };
        let number = self.prior_attempt_number();
        if record.state != RunState::Running
            || !self.state.attempts.last().is_some_and(|attempt| {
                matches!(
                    attempt.state,
                    AttemptStateV1::Waiting | AttemptStateV1::Continued
                ) && continuation_changed_entry(attempt)
            })
            || self.wait()?.is_some()
        {
            return Ok(None);
        }
        let resolved = resolved_attempt_waits(
            &self.normalized,
            &record,
            &self.root,
            Some(&self.state),
            number.saturating_add(1),
            None,
            None,
        )?;
        Ok(match (resolved.latest_replay, resolved.waits.last()) {
            (Some(reason), Some((attempt, wait, _))) if *attempt == number => {
                Some((wait.then.clone(), reason))
            }
            _ => None,
        })
    }

    /// The steps the prior attempt left starting, running or capturing outputs when its
    /// process died, in the prior attempt's order; none when the prior attempt is
    /// terminal.
    pub fn abandoned_steps(&self) -> Vec<String> {
        self.state
            .attempts
            .last()
            .filter(|prior| !prior.state.is_terminal())
            .into_iter()
            .flat_map(|prior| &prior.progress.steps)
            .filter(|step| {
                matches!(
                    step.state,
                    AttemptStepStateV1::Starting
                        | AttemptStepStateV1::Running
                        | AttemptStepStateV1::CapturingOutputs
                )
            })
            .map(|step| step.id.clone())
            .collect()
    }

    /// The ordinary steps a stage must execute when its parent resumes an abandoned attempt.
    /// An unstarted step still needs to run, and completed steps can supply inherited outputs.
    /// If only finalization remained, select the whole stage, as a stage retry would.
    pub fn abandoned_stage_restart(&self) -> Vec<String> {
        let unfinished = self
            .state
            .attempts
            .last()
            .map_or_else(Vec::new, |prior| self.unfinished_ordinary_steps(prior));
        if unfinished.is_empty() {
            self.prior_workflow.definition.presentation_order.clone()
        } else {
            unfinished
        }
    }

    /// The run's tree copy and its manifest record, for a run admitted from a
    /// tree.
    pub fn tree_copy(&self) -> Option<(PathBuf, &ManifestTreeV1)> {
        retained_tree_copy(&self.normalized, self.tree.as_ref())
    }

    /// `verify_tree_copy` for a run admitted from a tree.
    pub fn verify_tree_copy(&self) -> Option<Result<ValidatedTree, TreeCopyMismatch>> {
        self.tree
            .as_ref()
            .map(|record| verify_tree_copy(&self.normalized, record))
    }

    pub fn prior_attempt_number(&self) -> u64 {
        self.state.current_attempt_number
    }

    pub fn prior_execution_root(&self) -> &Path {
        &self.prior_execution_root
    }

    pub fn maximum_parallel_steps(&self) -> usize {
        self.maximum_parallel_steps
    }

    /// The source revision the run was created with, which every attempt's admission
    /// sets; none for a run created without one.
    pub fn source_revision(&self) -> Option<&SourceRevisionProvenance> {
        self.source_revision.as_ref()
    }

    pub fn run_actor(&self) -> &RunActor {
        &self.run_actor
    }

    pub fn git_baseline(&self) -> Option<LocalGitBaseline> {
        self.run.git_baseline.as_ref().and_then(local_git_baseline)
    }

    pub fn previous_definition(&self) -> &ResolvedWorkflow {
        &self.prior_workflow
    }

    /// The run's initial workflow and its resolved inputs, which the root's `mirror` block
    /// and its issue input are read from before `end_waiting` or `withdraw` consume the
    /// continuation.
    pub fn root_specification(&self) -> (&ResolvedWorkflow, &ResolvedInputs) {
        (&self.initial_workflow, &self.inputs)
    }

    pub fn definition_changes(
        &self,
        workflow: &ResolvedWorkflow,
        inherited: &[String],
    ) -> BTreeMap<String, bool> {
        inherited
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    super::continuation::definition_changed(workflow, &self.prior_workflow, id),
                )
            })
            .collect()
    }

    pub fn projected_inputs(
        &self,
        workflow: &ResolvedWorkflow,
    ) -> Result<ResolvedInputs, Vec<String>> {
        super::continuation::project_inputs(
            &workflow.definition,
            &self.initial_workflow.definition,
            &self.inputs,
        )
    }

    pub fn candidate_inputs(&self, workflow: &ResolvedWorkflow) -> ResolvedInputs {
        super::continuation::project_input_candidates(
            &workflow.definition,
            &self.initial_workflow.definition,
            &self.continuation_input_values(workflow),
        )
        .0
    }

    /// An optional null rejected by its original schema can only be the empty value
    /// admission supplied after checking inputs. Preserve that omission for an unchanged
    /// optional contract, so admission completes it again without validating the sentinel.
    fn continuation_input_values(&self, workflow: &ResolvedWorkflow) -> ResolvedInputs {
        let prior = &self.initial_workflow;
        let mut values = self.inputs.values().clone();
        values.retain(|name, value| {
            let ResolvedInput::Json(json) = value else {
                return true;
            };
            !(json.value().is_null()
                && prior.definition.optional_inputs.contains(name)
                && workflow.definition.optional_inputs.contains(name)
                && !prior.definition.input_defaults.contains_key(name)
                && !workflow.definition.input_defaults.contains_key(name)
                && prior.input_json_schema(name).is_some_and(|schema| {
                    !schema.is_valid(json.value())
                        && Some(schema) == workflow.input_json_schema(name)
                }))
        });
        ResolvedInputs::new(values)
    }

    fn state_store(&self) -> Result<Arc<StateStore>, LocalRunDirectoryError> {
        store_from_locked_snapshot(&self.root, &self.state)
    }

    pub fn validate_execution_root(
        &self,
        admitted: &AdmittedWorkflow,
    ) -> Result<(), LocalRunDirectoryError> {
        if paths_overlap(&self.normalized, admitted.execution().root())
            || admitted
                .execution()
                .root_identity()
                .contains_directory(&self.root)
                .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?
        {
            return Err(LocalRunDirectoryError::ExecutionRootOverlap);
        }
        Ok(())
    }

    /// Only the original run on this host has this attempt's directory binding.
    /// Files inside the directory can change freely.
    pub fn retained_execution_root_available(&self) -> bool {
        let Ok(private) = open_directory_at(&self.root, PRIVATE_DIRECTORY) else {
            return false;
        };
        let Ok(attempt) = current_attempt(&self.state) else {
            return false;
        };
        let Ok(checkouts) = open_directory_at(&private, RETAINED_CHECKOUTS_DIRECTORY) else {
            return false;
        };
        let Some(expected) = read_regular_file_bounded(&checkouts, &attempt.attempt_id, 256)
            .ok()
            .and_then(|bytes| {
                serde_json::from_slice::<super::execution_root::DirectoryIdentity>(&bytes).ok()
            })
        else {
            return false;
        };
        open_directory_path(self.prior_execution_root())
            .and_then(|root| super::execution_root::directory_identity(&root))
            .is_ok_and(|actual| actual == expected)
    }

    /// A stage can inherit a checkout created inside an earlier sibling run.
    pub fn retained_workspace(
        &mut self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> RetainedWorkspace {
        let original = self.retained_execution_root_available();
        let (Some(range), [step]) = (self.visit_range(from), from) else {
            if original {
                return RetainedWorkspace::Ready;
            }
            if let WorkspaceEntry::Retained(available) = &mut self.workspace_entry
                && available
                    .iter()
                    .any(|workspace| matches!(workspace, StepWorkspace::Established { .. }))
            {
                available.remove(&StepWorkspace::Starting);
                return RetainedWorkspace::NeedsExecutionRoot {
                    needs_starting_source: self.replay_needs_starting_source(workflow, from),
                };
            }
            return RetainedWorkspace::Unavailable;
        };
        if self.stage_needs_incoming_workspace(workflow, step) {
            match self.checkout_at(Some(range.boundary), self.prior_execution_root()) {
                Ok(Some(path)) if path != self.prior_execution_root() => (),
                Ok(Some(_)) if original => (),
                _ => return RetainedWorkspace::Unavailable,
            }
        }
        if original {
            RetainedWorkspace::Ready
        } else {
            RetainedWorkspace::NeedsExecutionRoot {
                needs_starting_source: false,
            }
        }
    }

    fn stage_needs_incoming_workspace(&self, workflow: &ResolvedWorkflow, step: &str) -> bool {
        let tree = self.tree_copy().map(|(path, _)| path);
        super::continuation::stage_needs_incoming(&workflow.definition, step, tree.as_deref())
    }

    /// A changed definition can remove an earlier writer from the selected workspace.
    pub fn replacement_displaces_start(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> bool {
        self.edge_replay_entry.is_some()
            || self
                .graph_partition(workflow, from, &BTreeSet::new())
                .is_ok_and(|plan| plan.shared_root_displaced)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn quiescence_counts(&self) -> (u64, u64, u64) {
        (
            self.quiescence.groups_recorded,
            self.quiescence.groups_terminated,
            self.quiescence.groups_absent,
        )
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn verify_locked_history(&self) -> Result<(), LocalRunDirectoryError> {
        verify_retry_lock_identity(&self.root, &self.lock)?;
        validate_run_state_pair(&self.run, &self.state)
    }

    /// Graph-only selection remains available when inherited-state admission fails,
    /// so the caller can still collect independent candidate-admission diagnostics.
    pub fn candidate_reexecuted_steps(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Option<Vec<String>> {
        self.graph_partition(workflow, from, &BTreeSet::new())
            .ok()
            .map(|partition| partition.reexecuted)
    }

    /// The mapped inputs this run's continuation, admitted as `admitted`, would give the
    /// child of its `workflow` step `step` for element `item` under `controls`, read before
    /// the continuation begins: the same mapper the step runs, with every referenced output
    /// read from the source attempt's retained carrier as the continuation would inherit it.
    /// `None` when the step forms no request for that element.
    pub fn child_request_inputs(
        &self,
        admitted: &AdmittedWorkflow,
        step: &str,
        item: Option<u64>,
        controls: &super::step_runtime::ControlContext,
    ) -> Result<
        Option<BTreeMap<String, super::step_runtime::ChildInputValue>>,
        LocalRunDirectoryError,
    > {
        super::step_runtime::child_preflight_inputs(admitted, step, item, controls, |source| {
            self.retained_output_value(&source.node.id, &source.output)
        })
    }

    /// The `text` or `json` value of `producer`'s output `output` the source attempt
    /// succeeded or inherited, read through its carrier and checked against it; `None` for
    /// any other output.
    fn retained_output_value(
        &self,
        producer: &str,
        output: &str,
    ) -> Result<Option<super::value::CapturedValue>, LocalRunDirectoryError> {
        let Some(source) = self.inheritance_attempt() else {
            return Ok(None);
        };
        let Some(retained) = source
            .progress
            .steps
            .iter()
            .find(|step| step.id == producer)
            .and_then(|step| completed_step_output(source, step, output))
        else {
            return Ok(None);
        };
        match &retained {
            RetainedOutputV1::Text { .. } => {
                let bytes = read_retained_carrier(&self.root, &self.state, &retained)?;
                let text =
                    String::from_utf8(bytes).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
                Ok(Some(super::value::CapturedValue::text(Arc::from(text))))
            }
            RetainedOutputV1::Json { .. } => {
                let bytes = read_retained_carrier(&self.root, &self.state, &retained)?;
                let value = serde_json::from_slice::<Value>(&bytes)
                    .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
                super::value::CapturedJson::unconstrained(Arc::new(value), Arc::from(bytes))
                    .map(super::value::CapturedValue::json)
                    .map(Some)
                    .ok_or(LocalRunDirectoryError::StateInvalid)
            }
            _ => Ok(None),
        }
    }

    /// What a repair continuation of this run would restart: when the latest attempt ended
    /// `failed`, every ordinary step of its definition, in presentation order, it left other
    /// than `succeeded`, `skipped` or `inherited`. A latest attempt that did not fail during
    /// execution, such as one that succeeded with a declared outcome, is `NotFailed`; a
    /// failed attempt that left no such step, whose failure was a finalizer's, is
    /// `FinalizerOnly`, which names no step to continue from.
    pub fn failed_attempt_restart(&self) -> FailedAttemptRestart {
        let Some(prior) = self
            .state
            .attempts
            .last()
            .filter(|prior| prior.state == AttemptStateV1::WorkflowFailed)
        else {
            return FailedAttemptRestart::NotFailed;
        };
        let steps = self.unfinished_ordinary_steps(prior);
        if steps.is_empty() {
            FailedAttemptRestart::FinalizerOnly
        } else {
            FailedAttemptRestart::Steps(steps)
        }
    }

    /// The steps `useful workflow run retry` with neither `--from` nor `--all` continues this
    /// ended run from: for an edge-scheduled workflow the ordinary step the latest attempt
    /// started last, the stage the run's `position` named until the run exited; otherwise the
    /// steps `failed_attempt_restart` names for a failed attempt, read as well for a latest
    /// attempt that was cancelled or interrupted. None when the run names none: an
    /// edge-scheduled run none of whose ordinary steps started, and otherwise an attempt that
    /// ended any other way or one whose failure was a finalizer's alone.
    pub fn ended_attempt_restart(&self) -> Vec<String> {
        let Some(prior) = self.state.attempts.last() else {
            return Vec::new();
        };
        let definition = &self.prior_workflow.definition;
        if matches!(
            definition.scheduling,
            super::validated::Scheduling::Edges { .. }
        ) {
            return prior
                .progress
                .steps
                .iter()
                .filter(|step| definition.presentation_order.contains(&step.id))
                .filter_map(|step| {
                    let started = step.started_at.as_deref()?;
                    let started = OffsetDateTime::parse(started, &Rfc3339).ok()?;
                    Some((started, &step.id))
                })
                .max_by_key(|(started, _)| *started)
                .map(|(_, step)| step.clone())
                .into_iter()
                .collect();
        }
        if matches!(
            prior.state,
            AttemptStateV1::WorkflowFailed
                | AttemptStateV1::Cancelled
                | AttemptStateV1::Interrupted
        ) {
            self.unfinished_ordinary_steps(prior)
        } else {
            Vec::new()
        }
    }

    /// The steps a continuation of this waiting run starts from once its wait, which
    /// continues at `then`, is resolved. An edge-scheduled continuation names `then` alone
    /// and re-executes every unfinished step with it. A dataflow run waits at a failed step,
    /// and the steps the wait left unstarted are not all its dependents, so its continuation
    /// names `then` with every other ordinary step the waiting attempt left other than
    /// `succeeded`, `skipped` or `inherited`: none of them has a result to inherit.
    pub fn wait_restart(&self, then: &str) -> Vec<String> {
        let mut steps = match (
            &self.prior_workflow.definition.scheduling,
            self.state.attempts.last(),
        ) {
            (super::validated::Scheduling::Dataflow, Some(prior)) => {
                self.unfinished_ordinary_steps(prior)
            }
            _ => Vec::new(),
        };
        if !steps.iter().any(|step| step == then) {
            steps.insert(0, then.to_owned());
        }
        steps
    }

    /// Every ordinary step of the definition that governed `prior`, in presentation order,
    /// that `prior` left other than `succeeded`, `skipped` or `inherited`.
    fn unfinished_ordinary_steps(&self, prior: &LocalAttemptV1) -> Vec<String> {
        self.prior_workflow
            .definition
            .presentation_order
            .iter()
            .filter(|id| {
                !prior.progress.steps.iter().any(|step| {
                    step.id == **id
                        && matches!(
                            step.state,
                            AttemptStepStateV1::Succeeded
                                | AttemptStepStateV1::Skipped
                                | AttemptStepStateV1::Inherited
                        )
                })
            })
            .cloned()
            .collect()
    }

    fn inheritance_attempt(&self) -> Option<&LocalAttemptV1> {
        self.replay_inheritance()
            .map(|(attempt, _)| attempt)
            .or_else(|| self.state.attempts.last())
    }

    /// The steps the source attempt left neither succeeded nor inherited, together with
    /// started edge stages that the selected entry needs to rerun.
    fn unfinished_steps(&self) -> BTreeSet<String> {
        let mut unfinished = Self::attempt_unfinished_steps(self.inheritance_attempt());
        if let Some((_, replayed)) = self.replay_inheritance() {
            unfinished.extend(replayed.cloned());
        } else {
            unfinished.extend(self.restarted_stages.iter().cloned());
        }
        unfinished
    }

    /// The steps the prior attempt left neither succeeded nor inherited.
    fn prior_unfinished_steps(&self) -> BTreeSet<String> {
        Self::attempt_unfinished_steps(self.state.attempts.last())
    }

    /// The steps `attempt` left neither succeeded nor inherited.
    fn attempt_unfinished_steps(attempt: Option<&LocalAttemptV1>) -> BTreeSet<String> {
        attempt
            .into_iter()
            .flat_map(|attempt| &attempt.progress.steps)
            .filter(|step| {
                !matches!(
                    step.state,
                    AttemptStepStateV1::Succeeded | AttemptStepStateV1::Inherited
                )
            })
            .map(|step| step.id.clone())
            .collect()
    }

    /// Prepare the effective selection before admission. An invalid request still
    /// receives the usual admission diagnostics. Return whether to start a fresh child.
    pub async fn select_handover(
        &mut self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Result<bool, LocalRunDirectoryError> {
        if matches!(
            workflow.definition.scheduling,
            super::validated::Scheduling::Dataflow
        ) {
            self.workspace_entry = WorkspaceEntry::RebuildDataflow {
                starting_workspace_supplied: self.starting_workspace_rebuilt,
            };
            return Ok(false);
        }
        let [requested] = from else {
            return Ok(false);
        };
        if !workflow.definition.steps.contains_key(requested) {
            return Ok(false);
        }
        let boundary = self.visit_range(from).map_or(0, |range| range.boundary);
        let copy_root = self.tree_copy().map(|(root, _)| root);
        let run_directory = self.normalized.clone();
        let definition = workflow.definition.clone();
        let digest = workflow.content_digest.value.clone();
        let step = requested.clone();
        let starting_workspace_supplied = self.starting_workspace_rebuilt;
        let creator_workspace_supplied = self.stage_workspace_rebuilt;
        let selection = tokio::task::spawn_blocking(move || {
            let history = stage_history(&run_directory, false, Some(&digest))?;
            Ok(super::continuation::edge_handover(
                &definition,
                &step,
                &history,
                boundary,
                copy_root.as_deref(),
                starting_workspace_supplied,
                creator_workspace_supplied,
            ))
        })
        .await
        .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)??;
        let moved = selection.entry != *requested;
        self.edge_replay_entry = Some(StageReplayEntry {
            start: selection.start,
            boundary,
            moved,
        });
        let fresh_child = selection.requested_uses_execution_root || moved;
        self.starting_workspace_rebuilt = selection.workspace_supplied;
        self.workspace_entry = WorkspaceEntry::Stages(vec![selection.entry]);
        self.restarted_stages = selection.restarted;
        Ok(fresh_child)
    }

    /// Select the contributing visits of a completed child. Its ordinary loop
    /// decides which completed results apply when it reaches their entry.
    pub async fn select_completed_child_replay(
        &mut self,
    ) -> Result<Option<Vec<String>>, LocalRunDirectoryError> {
        if !self.completed_child_replay {
            return Ok(None);
        }
        let workflow = &self.prior_workflow.definition;
        if matches!(workflow.scheduling, super::validated::Scheduling::Dataflow) {
            let exit = stage_walk::own_workspace_exit(workflow, &self.state)?;
            let from = if let Some(creator) = exit {
                checkout_replay_entry(workflow, creator).to_vec()
            } else {
                let readers = self.step_starts.starting_workspace_readers(workflow);
                let writers = workflow.steps.iter().filter_map(|(id, node)| {
                    (node.common().workspace == StepWorkspace::Starting
                        && self.step_starts.wrote_workspace(id, node))
                    .then_some(id)
                });
                let contributors = readers.chain(writers).collect::<BTreeSet<_>>();
                workflow
                    .presentation_order
                    .iter()
                    .filter(|id| contributors.contains(id))
                    .cloned()
                    .collect()
            };
            if from.is_empty()
                && exit.is_none()
                && !self.completed_attempt_has_workspace_finalizers()
            {
                return Ok(None);
            }
            self.workspace_entry = WorkspaceEntry::RebuildDataflow {
                starting_workspace_supplied: self.starting_workspace_rebuilt,
            };
            return Ok(Some(from));
        }
        let directory = self.normalized.clone();
        let history = tokio::task::spawn_blocking(move || stage_history(&directory, true, None))
            .await
            .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)??;
        let mut contributing = history
            .contributors(history.0.len(), |_| true)
            .filter(|(_, id)| workflow.steps.contains_key(*id));
        let from = match contributing.next() {
            Some((index, first)) => {
                let from = vec![first.to_owned()];
                self.edge_replay_entry = Some(StageReplayEntry {
                    start: index,
                    boundary: self
                        .visit_range(&from)
                        .map_or(index, |range| range.boundary),
                    moved: false,
                });
                self.restarted_stages.insert(first.to_owned());
                self.restarted_stages
                    .extend(contributing.map(|(_, id)| id.to_owned()));
                from
            }
            None if self.completed_attempt_has_workspace_finalizers()
                || stage_walk::own_workspace_exit(workflow, &self.state)?.is_some() =>
            {
                Vec::new()
            }
            None => return Ok(None),
        };
        self.workspace_entry = WorkspaceEntry::Stages(from.clone());
        Ok(Some(from))
    }

    /// A fresh child visit represents the same work only if the seed contributes
    /// neither completed steps nor a settled failure or exit to its execution.
    pub fn completed_replay_runs_every_step(&self, from: &[String]) -> bool {
        !from.is_empty()
            && self
                .state
                .attempts
                .last()
                .is_some_and(|attempt| attempt.state != AttemptStateV1::WorkflowFailed)
            && self
                .partition(&self.prior_workflow, from)
                .is_ok_and(|plan| {
                    plan.reexecuted.len() == self.prior_workflow.definition.steps.len()
                })
    }

    fn completed_attempt_has_workspace_finalizers(&self) -> bool {
        self.state.attempts.last().is_some_and(|prior| {
            finalizers_used_current_workspace(prior, &self.prior_workflow.definition, true)
        })
    }

    fn graph_partition(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        reusable: &BTreeSet<String>,
    ) -> Result<super::continuation::Partition, Vec<String>> {
        self.graph_partition_exempt(workflow, from, reusable, &self.restored_workspaces)
    }

    fn graph_partition_exempt(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        reusable: &BTreeSet<String>,
        exempt: &BTreeSet<String>,
    ) -> Result<super::continuation::Partition, Vec<String>> {
        ReplayGraph {
            prior: self.state.attempts.last(),
            step_starts: &self.step_starts,
            unfinished: self.unfinished_steps(),
            completed_child_replay: self.completed_child_replay,
            serial: self.maximum_parallel_steps == 1,
        }
        .partition(
            workflow,
            self.effective_from_steps(from),
            &self.workspace_entry,
            &self.missing_workspaces,
            reusable,
            exempt,
        )
    }
}

/// A new checkout consumes recorded inputs. An ordinary creator is an explicit
/// replay root; a finalizer runs even when all ordinary results are inherited.
fn checkout_replay_entry<'a>(
    workflow: &'a super::validated::ValidatedWorkflow,
    creator: &str,
) -> &'a [String] {
    workflow
        .steps
        .get_key_value(creator)
        .map_or(&[], |(id, _)| std::slice::from_ref(id))
}

/// The same replay graph selects work at entry and tells a parent whether that
/// work will consume its incoming files.
struct ReplayGraph<'a> {
    prior: Option<&'a LocalAttemptV1>,
    step_starts: &'a StepStartHistory,
    unfinished: BTreeSet<String>,
    completed_child_replay: bool,
    serial: bool,
}

impl ReplayGraph<'_> {
    fn partition(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        workspace_entry: &WorkspaceEntry,
        missing: &BTreeSet<String>,
        reusable: &BTreeSet<String>,
        exempt: &BTreeSet<String>,
    ) -> Result<super::continuation::Partition, Vec<String>> {
        let mut entry = from.to_vec();
        let mut unavailable = if matches!(workspace_entry, WorkspaceEntry::RebuildDataflow { .. }) {
            workflow
                .definition
                .steps
                .iter()
                .filter(|(id, step)| {
                    step.common().workspace_use == DeclaredWorkspace::New && !exempt.contains(*id)
                })
                .map(|(id, _)| id.clone())
                .collect()
        } else {
            missing.difference(exempt).cloned().collect()
        };
        let dataflow = matches!(
            workflow.definition.scheduling,
            super::validated::Scheduling::Dataflow
        );
        let mut reconsidered = BTreeSet::new();
        let mut shared_root_displaced = false;
        loop {
            let mut plan =
                self.partition_at(workflow, &entry, &unavailable, reusable, &reconsidered)?;
            if !dataflow {
                return Ok(plan);
            }
            let previous_count = unavailable.len();
            let previous_reconsidered = reconsidered.len();
            let replay = self.step_starts.dataflow_workspace_replay(
                workflow,
                &plan,
                &unavailable,
                workspace_entry,
                self.serial,
            );
            for workspace in replay.displaced {
                match workspace {
                    StepWorkspace::Starting => shared_root_displaced = true,
                    StepWorkspace::Established { by } => {
                        unavailable.insert(by);
                    }
                }
            }
            reconsidered.extend(replay.consumers);
            if entry == replay.roots
                && previous_count == unavailable.len()
                && previous_reconsidered == reconsidered.len()
            {
                plan.shared_root_displaced = shared_root_displaced;
                return Ok(plan);
            }
            entry = replay.roots;
        }
    }

    fn partition_at(
        &self,
        workflow: &ResolvedWorkflow,
        effective: &[String],
        unavailable: &BTreeSet<String>,
        reusable: &BTreeSet<String>,
        reconsidered: &BTreeSet<String>,
    ) -> Result<super::continuation::Partition, Vec<String>> {
        let prior = self.prior;
        let settled_failures = self.completed_child_replay
            && prior.is_some_and(|attempt| attempt.state == AttemptStateV1::WorkflowFailed)
            && (effective.is_empty()
                || matches!(
                    workflow.definition.scheduling,
                    super::validated::Scheduling::Dataflow
                ));
        let mut partition =
            if self.completed_child_replay && effective.is_empty() && reconsidered.is_empty() {
                let not_reached = prior
                    .into_iter()
                    .flat_map(|prior| &prior.progress.steps)
                    .filter(|step| step_was_not_reached(step))
                    .map(|step| step.id.as_str())
                    .collect();
                super::continuation::Partition::finalizers_only(&workflow.definition, &not_reached)
            } else {
                super::continuation::partition(
                    &workflow.definition,
                    effective,
                    &self.unfinished,
                    unavailable,
                    reusable,
                    &self.step_starts.recovery_writers(&workflow.definition),
                    reconsidered,
                )?
            };
        if settled_failures {
            let non_inheritable = prior
                .into_iter()
                .flat_map(|attempt| &attempt.progress.steps)
                .filter(|step| {
                    !matches!(
                        step.state,
                        AttemptStepStateV1::Succeeded
                            | AttemptStepStateV1::Inherited
                            | AttemptStepStateV1::Skipped
                    )
                })
                .map(|step| step.id.as_str())
                .collect();
            partition.replay_uninherited(&workflow.definition, &non_inheritable);
        }
        Ok(partition)
    }
}

impl PendingLocalContinuation {
    /// The edge walk's selected entry, or the requested roots of the dataflow plan.
    pub fn effective_from_steps<'a>(&'a self, from: &'a [String]) -> &'a [String] {
        match &self.workspace_entry {
            WorkspaceEntry::Stages(steps) => steps,
            _ => from,
        }
    }

    pub fn workspace_rebuilds(&self) -> &[ContinuationWorkspaceRebuildV1] {
        &self.workspace_rebuilds
    }

    /// Whether a rebuild supplied the starting workspace the selection receives.
    pub fn starting_workspace_rebuilt(&self) -> bool {
        self.starting_workspace_rebuilt
    }

    /// Supplies the starting workspace to this continuation's handover selection.
    pub fn mark_starting_workspace_rebuilt(&mut self) {
        self.starting_workspace_rebuilt = true;
        if let WorkspaceEntry::Retained(available) = &mut self.workspace_entry {
            available.insert(StepWorkspace::Starting);
        }
    }

    pub fn mark_stage_workspace_rebuilt(&mut self) {
        self.stage_workspace_rebuilt = true;
    }

    pub fn clear_stage_workspace_rebuilt(&mut self) {
        self.stage_workspace_rebuilt = false;
    }

    pub fn stage_workspace_rebuilt(&self) -> bool {
        self.stage_workspace_rebuilt
    }

    pub fn workspace_rebuild_binds_point(&self, step: &str) -> bool {
        self.prior_workflow
            .definition
            .workspace_rebuilds
            .get(step)
            .is_some_and(rebuild_binds_workspace_point)
    }

    /// Runs one declared rebuild in the completed creator's run directory.
    /// The caller runs this on a blocking thread and transfers the result to the parent.
    pub fn rebuild_stage_workspace(
        &self,
        admitted: &AdmittedWorkflow,
        step: &str,
        selected_point: Option<&str>,
        interrupted: impl Fn() -> bool,
    ) -> Result<Option<StageWorkspaceRebuild>, LocalRunDirectoryError> {
        let _controls = self.lock_controls()?;
        if interrupted() {
            return Ok(Some(StageWorkspaceRebuild {
                outcome: WorkspaceRebuildOutcome::Interrupted,
                rollback: None,
                point: None,
            }));
        }
        if matches!(self.withdrawal_unhonored(), Ok(true)) {
            return Ok(None);
        }
        let prior = current_attempt(&self.state)?;
        let rebuild = admitted
            .workflow()
            .definition
            .workspace_rebuilds
            .get(step)
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let root = Arc::new(open_directory_at(&self.root, ".")?);
        let admitted = admitted
            .clone()
            .with_step_workspaces(StepWorkspaces::new(root.clone(), self.normalized.clone()))?;
        let created_parent = open_optional_directory(&self.root, WORKSPACES_DIRECTORY)?.is_none();
        let mut point = None;
        let outcome = self.run_bound_workspace_rebuild(
            &admitted,
            prior,
            rebuild,
            selected_point,
            |values| {
                if rebuild_binds_workspace_point(rebuild) {
                    point = selected_point.map(str::to_owned);
                }
                run_workspace_rebuild(&admitted, step, rebuild, values, interrupted)
            },
        )?;
        let rollback =
            matches!(outcome, WorkspaceRebuildOutcome::Rebuilt).then(|| WorkspaceRebuildRollback {
                root,
                created_parent,
                restored: BTreeSet::from([step.to_owned()]),
            });
        Ok(Some(StageWorkspaceRebuild {
            outcome,
            rollback,
            point,
        }))
    }

    /// Records a stage workspace rebuild and keeps its cleanup armed until this attempt begins.
    pub fn record_stage_workspace_rebuild(
        &mut self,
        creator: StageWorkspaceCreator,
        rebuild: Option<StageWorkspaceRebuild>,
    ) -> LocalStageWorkspaceRebuild {
        let Some(StageWorkspaceRebuild {
            outcome,
            rollback,
            point,
        }) = rebuild
        else {
            return LocalStageWorkspaceRebuild::NotRun;
        };
        let (result, outcome, failure, diagnostic) = match outcome {
            WorkspaceRebuildOutcome::Rebuilt => {
                self.workspace_rebuild_rollbacks.extend(rollback);
                (
                    LocalStageWorkspaceRebuild::Rebuilt,
                    ContinuationWorkspaceRebuildOutcomeV1::Rebuilt,
                    None,
                    None,
                )
            }
            WorkspaceRebuildOutcome::Failed(failure) => (
                LocalStageWorkspaceRebuild::Replay,
                ContinuationWorkspaceRebuildOutcomeV1::Replayed,
                Some(failure.cause),
                failure.diagnostic,
            ),
            WorkspaceRebuildOutcome::Refused(cause) => {
                return LocalStageWorkspaceRebuild::Refused(cause);
            }
            WorkspaceRebuildOutcome::Interrupted => {
                return LocalStageWorkspaceRebuild::Interrupted;
            }
        };
        self.workspace_rebuilds
            .push(ContinuationWorkspaceRebuildV1 {
                stage: Some(creator.child.step),
                step: creator.step,
                outcome,
                point,
                failure,
                diagnostic,
            });
        result
    }

    /// The last write to the starting workspace this continuation inherits.
    /// A writer from an older record may have no point.
    pub fn last_inherited_starting_workspace_point(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Result<Option<Option<String>>, LocalRunDirectoryError> {
        if matches!(
            workflow.definition.scheduling,
            super::validated::Scheduling::Edges { .. }
        ) {
            return self.last_inherited_stage_starting_workspace_point(from);
        }
        let prior = current_attempt(&self.state)?;
        let index = LocalRunStateIndex::new(&self.state)?;
        let candidates = self.workspace_rebuild_candidates(workflow, from, prior, &index)?;
        let partition = self.workspace_rebuild_partition(workflow, from, &candidates)?;
        Ok(index
            .last_workspace_write(
                workflow,
                prior,
                &StepWorkspace::Starting,
                None,
                &partition.inherited,
            )
            .map(|execution| execution.point.clone()))
    }

    fn workspace_rebuild_candidates(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        prior: &LocalAttemptV1,
        index: &LocalRunStateIndex<'_>,
    ) -> Result<BTreeSet<String>, LocalRunDirectoryError> {
        if workflow.definition.workspace_rebuilds.is_empty() {
            return Ok(BTreeSet::new());
        }
        let missing = self
            .graph_partition(workflow, from, &BTreeSet::new())
            .map_err(|_| LocalRunDirectoryError::StateConflict)?;
        let mut candidates: BTreeSet<_> = missing
            .rebuilt
            .into_iter()
            .filter(|id| {
                workflow.definition.workspace_rebuilds.contains_key(id)
                    && index.disposition(prior.attempt_number, id)
                        == Some(InheritedDisposition::Succeeded)
                    && !super::continuation::definition_changed(workflow, &self.prior_workflow, id)
            })
            .collect();
        if !candidates.is_empty() {
            self.retain_inheritable_rebuilds(workflow, from, &mut candidates)?;
        }
        Ok(candidates)
    }

    /// Rebuilds eligible workspace directories under the run lock before claiming an
    /// attempt. The caller runs this on a blocking thread.
    pub fn rebuild_missing_workspaces(
        &mut self,
        admitted: &AdmittedWorkflow,
        from: &[String],
        interrupted: impl Fn() -> bool,
    ) -> Result<LocalWorkspaceRebuild, LocalRunDirectoryError> {
        let workflow = admitted.workflow();
        if workflow.definition.workspace_rebuilds.is_empty() {
            return Ok(LocalWorkspaceRebuild::Ready);
        }
        let prior = current_attempt(&self.state)?;
        let index = LocalRunStateIndex::new(&self.state)?;
        let mut candidates = self.workspace_rebuild_candidates(workflow, from, prior, &index)?;
        if candidates.is_empty() {
            return Ok(LocalWorkspaceRebuild::Ready);
        }

        let _controls = self.lock_controls()?;
        if interrupted() {
            return Ok(LocalWorkspaceRebuild::Interrupted);
        }
        if matches!(self.withdrawal_unhonored(), Ok(true)) {
            return Ok(LocalWorkspaceRebuild::Ready);
        }
        let root = Arc::new(open_directory_at(&self.root, ".")?);
        let workspaces = StepWorkspaces::new(root.clone(), self.normalized.clone());
        let admitted = admitted.clone().with_step_workspaces(workspaces)?;
        let mut rollback = WorkspaceRebuildRollback {
            root,
            created_parent: open_optional_directory(&self.root, WORKSPACES_DIRECTORY)?.is_none(),
            restored: BTreeSet::new(),
        };
        for id in &workflow.definition.presentation_order {
            if !candidates.contains(id) {
                continue;
            }
            let rebuild = &workflow.definition.workspace_rebuilds[id];
            let selected_point = if rebuild_binds_workspace_point(rebuild) {
                let partition = self.workspace_rebuild_partition(workflow, from, &candidates)?;
                index.last_inherited_workspace_point(workflow, prior, id, &partition.inherited)
            } else {
                None
            };
            candidates.remove(id);
            let mut point = None;
            let outcome = self.run_bound_workspace_rebuild(
                &admitted,
                prior,
                rebuild,
                selected_point,
                |values| {
                    point = selected_point.map(str::to_owned);
                    run_workspace_rebuild(&admitted, id, rebuild, values, &interrupted)
                },
            )?;
            let (outcome, failure, diagnostic) = match outcome {
                WorkspaceRebuildOutcome::Rebuilt => {
                    rollback.restored.insert(id.clone());
                    self.restored_workspaces.insert(id.clone());
                    self.missing_workspaces.remove(id);
                    if let WorkspaceEntry::Retained(available) = &mut self.workspace_entry {
                        available.insert(StepWorkspace::Established { by: id.clone() });
                    }
                    (ContinuationWorkspaceRebuildOutcomeV1::Rebuilt, None, None)
                }
                WorkspaceRebuildOutcome::Failed(failure) => {
                    // The replayed creator re-executes its dependents, so a later
                    // workspace built on them is replayed too and its rebuild is not tried.
                    self.retain_inheritable_rebuilds(workflow, from, &mut candidates)?;
                    (
                        ContinuationWorkspaceRebuildOutcomeV1::Replayed,
                        Some(failure.cause),
                        failure.diagnostic,
                    )
                }
                WorkspaceRebuildOutcome::Refused(cause) => {
                    return Ok(LocalWorkspaceRebuild::Refused {
                        step: id.clone(),
                        cause,
                    });
                }
                WorkspaceRebuildOutcome::Interrupted => {
                    return Ok(LocalWorkspaceRebuild::Interrupted);
                }
            };
            self.workspace_rebuilds
                .push(ContinuationWorkspaceRebuildV1 {
                    stage: None,
                    step: id.clone(),
                    outcome,
                    point,
                    failure,
                    diagnostic,
                });
        }
        self.workspace_rebuild_rollbacks.push(rollback);
        Ok(LocalWorkspaceRebuild::Ready)
    }

    /// Keeps the candidates whose creators the partition inherits once every kept
    /// candidate and every restored workspace counts as present. Dropping one replays its
    /// creator, which can re-execute another candidate's, so this repeats until none drops.
    fn retain_inheritable_rebuilds(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        candidates: &mut BTreeSet<String>,
    ) -> Result<(), LocalRunDirectoryError> {
        loop {
            let partition = self.workspace_rebuild_partition(workflow, from, candidates)?;
            let kept = candidates.len();
            for id in &partition.reexecuted {
                candidates.remove(id);
            }
            if candidates.len() == kept {
                return Ok(());
            }
        }
    }

    fn workspace_rebuild_partition(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        candidates: &BTreeSet<String>,
    ) -> Result<super::continuation::Partition, LocalRunDirectoryError> {
        let exempt = candidates
            .union(&self.restored_workspaces)
            .cloned()
            .collect();
        self.graph_partition_exempt(workflow, from, &BTreeSet::new(), &exempt)
            .map_err(|_| LocalRunDirectoryError::StateConflict)
    }

    fn run_bound_workspace_rebuild(
        &self,
        admitted: &AdmittedWorkflow,
        prior: &LocalAttemptV1,
        rebuild: &ValidatedWorkspaceRebuild,
        point: Option<&str>,
        run: impl FnOnce(&BTreeMap<String, InputValue<'_>>) -> WorkspaceRebuildOutcome,
    ) -> Result<WorkspaceRebuildOutcome, LocalRunDirectoryError> {
        let mut inputs = BTreeMap::new();
        for (binding, reference) in &rebuild.inputs {
            let Some(value) = workspace_rebuild_input(
                &self.root,
                &self.state,
                admitted,
                prior,
                &reference.source,
                point,
            )?
            else {
                let mut failure = FailureCauseV1::code(FailureCodeV1::InputSourceUnavailable);
                failure.input = Some(binding.clone());
                return Ok(WorkspaceRebuildOutcome::failed(failure, None));
            };
            inputs.insert(binding.clone(), value);
        }
        let values = inputs
            .iter()
            .map(|(name, value)| (name.clone(), value.value()))
            .collect();
        Ok(run(&values))
    }

    pub fn partition(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Result<super::continuation::Partition, Vec<super::continuation::AdmissionViolation>> {
        let Some(inheritance_attempt) = self.inheritance_attempt() else {
            return Err(vec![super::continuation::AdmissionViolation::InvalidFrom {
                id: String::new(),
            }]);
        };
        let mut reusable = BTreeSet::new();
        if self.imported_prior().is_none()
            && let Ok(index) = LocalRunStateIndex::new(&self.state)
        {
            reusable.extend(
                workflow
                    .definition
                    .steps
                    .keys()
                    .filter(|id| {
                        index.disposition(inheritance_attempt.attempt_number, id)
                            == Some(InheritedDisposition::Succeeded)
                            && !super::continuation::definition_changed(
                                workflow,
                                &self.prior_workflow,
                                id,
                            )
                    })
                    .cloned(),
            );
        }
        let partition = self
            .graph_partition(workflow, from, &reusable)
            .map_err(|invalid| {
                let mut violations = if invalid.is_empty() {
                    vec![super::continuation::AdmissionViolation::InvalidFrom { id: String::new() }]
                } else {
                    invalid
                        .into_iter()
                        .map(|id| super::continuation::AdmissionViolation::InvalidFrom { id })
                        .collect::<Vec<_>>()
                };
                super::continuation::sort_violations(&mut violations, &workflow.definition);
                violations.dedup();
                violations
            })?;
        let states: BTreeMap<String, super::continuation::PriorState> = inheritance_attempt
            .progress
            .steps
            .iter()
            .map(|step| {
                let state = match step.state {
                    AttemptStepStateV1::Succeeded => super::continuation::PriorState::Succeeded,
                    AttemptStepStateV1::Skipped => super::continuation::PriorState::Skipped,
                    AttemptStepStateV1::Inherited => super::continuation::PriorState::Inherited,
                    _ => super::continuation::PriorState::Unsatisfied,
                };
                (step.id.clone(), state)
            })
            .collect();
        let (effectively_skipped, disposition_failures) = effective_skipped_sources(
            &self.state,
            inheritance_attempt.attempt_number,
            &partition.inherited,
            &states,
        );
        let mut failures = super::continuation::check_inheritance(
            &workflow.definition,
            &self.prior_workflow.definition,
            &partition,
            &states,
            &effectively_skipped,
        );
        let inherited = partition
            .inherited
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        for source in super::continuation::referenced_outputs(
            &workflow.definition,
            partition.reexecuted.iter().chain(&partition.revalidated),
        ) {
            if source.node.role != super::validated::WorkflowNodeRole::Step
                || !inherited.contains(source.node.id.as_str())
                || effectively_skipped.contains(&source.node.id)
            {
                continue;
            }
            let retained = inheritance_attempt
                .progress
                .steps
                .iter()
                .find(|step| step.id == source.node.id)
                .and_then(|step| step.outputs.as_deref())
                .and_then(|outputs| outputs.iter().find(|output| output.name() == source.output));
            let declaration = step_output_declaration(workflow, &source.node.id, &source.output);
            if !matches!((retained, declaration), (Some(retained), Some(declaration)) if retained_output_matches_declaration(retained, declaration))
            {
                failures.push(super::continuation::AdmissionViolation::Reference {
                    reference: source.reference(),
                });
            }
        }
        for violation in disposition_failures {
            if !failures.contains(&violation) {
                failures.push(violation);
            }
        }
        super::continuation::sort_violations(&mut failures, &workflow.definition);
        failures.dedup();
        if !failures.is_empty() {
            return Err(failures);
        }
        Ok(partition)
    }

    /// Claim only after the caller has admitted the projected inputs and every profile. The
    /// admitted inputs must equal the projection completed as admission completes it: an
    /// optional or defaulted input the run lacks holds its default or empty value, and every
    /// other input is the run's own. Staging is non-authoritative until the single locked
    /// state replacement succeeds. An `edge` continuation records the edge it took and, when
    /// the edge is counted, first rewrites `run.json` with the new attempt count and the
    /// edge's count incremented, so a process that ends before the attempt exists has still
    /// taken the count once.
    /// A handover that rebuilds the execution root claims its attempt before clearing the
    /// reachable limited-edge counts. Its state records the reset for recovery before any
    /// step can run.
    ///
    /// `mode` names the attempt's definition: `Inherited` requires `admitted` to be the prior
    /// attempt's, `Replaced` retains `admitted` under the new attempt's directory, and `Run`
    /// requires `admitted` to be the run's own and records `definitionSource` `replaced` when
    /// it differs from the prior attempt's.
    pub fn begin(
        mut self,
        admitted: &AdmittedWorkflow,
        from: Vec<String>,
        mode: ContinuationDefinitionMode,
        mut reason: super::publication::ContinuationReasonV1,
        mut edge: Option<super::publication::ContinuationEdgeV1>,
    ) -> Result<LocalAttemptOwner, LocalRunDirectoryError> {
        verify_retry_lock_identity(&self.root, &self.lock)?;
        // The wait the attempt continues from, read before anything changes and before
        // `remove_root_wait_record` removes it.
        let resumed_wait = if self.keep_resolved_wait {
            Some(
                read_optional_wait_record(&self.root)?
                    .ok_or(LocalRunDirectoryError::StateConflict)?,
            )
        } else {
            None
        };
        if admitted.workflow().source.source_root != self.initial_workflow.source.source_root
            || admitted.execution().limits().maximum_parallel_steps().get()
                != self.maximum_parallel_steps
            || (mode == ContinuationDefinitionMode::Run
                && admitted_workflow_digest(admitted) != self.run.workflow_digest)
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let replacement_path = if mode == ContinuationDefinitionMode::Replaced {
            Some(
                admitted
                    .workflow()
                    .source
                    .source_root
                    .join(&admitted.workflow().source.workflow_path)
                    .to_str()
                    .ok_or(LocalRunDirectoryError::InvalidPath)?
                    .to_owned(),
            )
        } else {
            None
        };
        let super::continuation::Partition {
            from_steps,
            reexecuted,
            revalidated,
            inherited,
            rebuilt,
            ..
        } = self
            .partition(admitted.workflow(), &from)
            .map_err(|_| LocalRunDirectoryError::StateConflict)?;
        if self.workspace_rebuilds.iter().any(|rebuild| {
            match (rebuild.stage(), rebuild.step(), rebuild.outcome()) {
                (Some(stage), step, ContinuationWorkspaceRebuildOutcomeV1::Rebuilt) => {
                    !inherited.iter().any(|step| step == stage)
                        && !(self.starting_workspace_rebuilt
                            && is_inherited_stage_workspace_path(
                                admitted.execution().root(),
                                stage,
                                step,
                            ))
                }
                (Some(stage), _, ContinuationWorkspaceRebuildOutcomeV1::Replayed) => {
                    !reexecuted.iter().any(|step| step == stage)
                }
                (None, step, ContinuationWorkspaceRebuildOutcomeV1::Rebuilt) => {
                    !inherited.iter().any(|id| id == step)
                }
                (None, step, ContinuationWorkspaceRebuildOutcomeV1::Replayed) => {
                    !rebuilt.iter().any(|id| id == step)
                }
            }
        }) {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let workspace_replay_after =
            self.workspace_replay_order(admitted, &reexecuted, &revalidated);
        // Admission completed each optional or defaulted input the run lacks; complete the
        // projection the same way, so only that completion and the run's own values match.
        let projected = self
            .projected_inputs(admitted.workflow())
            .map_err(|_| LocalRunDirectoryError::StateConflict)?;
        if super::admission::complete_inputs(admitted.workflow(), projected) != *admitted.inputs() {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let executed_git = super::continuation::uses_git_capture(
            &admitted.workflow().definition,
            reexecuted.iter().chain(&revalidated),
        );
        match (executed_git, self.git_baseline(), admitted.git_capture()) {
            (true, Some(baseline), Some(capture)) if capture.uses_local_baseline(&baseline) => {}
            (true, _, _) => return Err(LocalRunDirectoryError::StateConflict),
            (false, _, None) => {}
            (false, _, Some(_)) => return Err(LocalRunDirectoryError::StateConflict),
        }
        self.validate_execution_root(admitted)?;
        let prior = self
            .state
            .attempts
            .last()
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        // Borrow only the state, so the recorded workspace rebuilds can move into the record.
        let inheritance_attempt = self
            .inheritance_attempt()
            .and_then(|attempt| self.state.recorded_attempt(attempt.attempt_number))
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        // The next attempt clears run.json's outcome before it binds the seed.
        let completed_edge_exit = if self.completed_child_replay
            && from.is_empty()
            && matches!(
                admitted.workflow().definition.scheduling,
                super::validated::Scheduling::Edges { .. }
            ) {
            Some(
                read_run_record(&self.root)?
                    .outcome
                    .ok_or(LocalRunDirectoryError::StateInvalid)?,
            )
        } else {
            None
        };
        let replayed_ordinary_failure = if self.completed_child_replay
            && prior.state == AttemptStateV1::WorkflowFailed
            && (from.is_empty()
                || matches!(
                    admitted.workflow().definition.scheduling,
                    super::validated::Scheduling::Dataflow
                )) {
            Some(self.replayed_ordinary_failure(prior, admitted.workflow())?)
        } else {
            None
        };
        let mut reset_edge_counts = BTreeSet::new();
        if !self.restarted_stages.is_empty()
            && let [entry] = self.effective_from_steps(&from)
        {
            reset_edge_counts = super::continuation::reachable_limited_edges(
                &admitted.workflow().definition,
                entry,
            );
            // A pending edge belongs to the previous walk. Reentering it early
            // starts with a fresh routing budget.
            if edge.take().is_some() {
                reason = super::publication::ContinuationReasonV1::Resume;
            }
        }
        let next = prior
            .attempt_number
            .checked_add(1)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let prior_definition = prior
            .definition
            .clone()
            .unwrap_or_else(|| attempt_definition_for_run(&self.run));
        let attempt_directory = create_or_verify_attempt_directory(&self.root, next)?;
        let definition = match mode {
            ContinuationDefinitionMode::Replaced => {
                mkdir(&attempt_directory, WORKFLOW_DIRECTORY)?;
                let workflow_directory = open_directory_at(&attempt_directory, WORKFLOW_DIRECTORY)?;
                mkdir(&workflow_directory, WORKFLOW_FILES_DIRECTORY)?;
                let files = open_directory_at(&workflow_directory, WORKFLOW_FILES_DIRECTORY)?;
                let manifest = retain_execution_specification(&files, admitted)?;
                let bytes = encode_json(&manifest)?;
                write_new_immutable_file(&workflow_directory, WORKFLOW_MANIFEST_FILE, &bytes)?;
                sync_directory(&files)?;
                sync_directory(&workflow_directory)?;
                sync_directory(&attempt_directory)?;
                AttemptDefinitionV1 {
                    digest: admitted_workflow_digest(admitted),
                    manifest_digest: DigestV1::sha256(&bytes),
                    locator: AttemptDefinitionLocatorV1::Attempt {
                        attempt_number: next,
                    },
                }
            }
            ContinuationDefinitionMode::Inherited => {
                if admitted.workflow().content_digest != self.prior_workflow.content_digest {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
                AttemptDefinitionV1 {
                    digest: prior_definition.digest.clone(),
                    manifest_digest: prior_definition.manifest_digest.clone(),
                    locator: AttemptDefinitionLocatorV1::PriorAttempt {
                        attempt_number: prior.attempt_number,
                    },
                }
            }
            // A restart continuation runs under the run's own definition, already retained
            // as its `workflow/`.
            ContinuationDefinitionMode::Run => attempt_definition_for_run(&self.run),
        };
        let abandoned = !prior.state.is_terminal();
        let abandonment = abandoned.then(|| {
            capture_settlement_snapshot(
                Path::new(&prior.execution_root),
                WorkspaceSnapshotSettlementV1::AbandonmentRecovery,
            )
        });
        let prior_settlement = abandonment
            .clone()
            .or_else(|| prior.settlement_snapshot.clone());
        let start = capture_start_snapshot(admitted.execution().root());
        let changes = self.definition_changes(admitted.workflow(), &inherited);
        let inherited_steps = inherited
            .iter()
            .map(|id| {
                let step = inheritance_attempt
                    .progress
                    .steps
                    .iter()
                    .find(|step| &step.id == id)
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
                let prior_state = match step.state {
                    AttemptStepStateV1::Succeeded => {
                        super::evidence::InheritedPriorState::Succeeded
                    }
                    AttemptStepStateV1::Skipped => super::evidence::InheritedPriorState::Skipped,
                    AttemptStepStateV1::Inherited => {
                        super::evidence::InheritedPriorState::Inherited
                    }
                    _ => return Err(LocalRunDirectoryError::StateInvalid),
                };
                let changed = changes
                    .get(id)
                    .copied()
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
                Ok((
                    super::publication::ContinuationInheritedStepV1 {
                        id: id.clone(),
                        prior_state,
                        definition_changed: changed,
                    },
                    step,
                ))
            })
            .collect::<Result<Vec<_>, LocalRunDirectoryError>>()?;
        let portable_digest = |digest: &DigestV1| super::publication::DigestV1 {
            algorithm: digest.algorithm.clone(),
            value: digest.value.clone(),
        };
        let replaced = match mode {
            ContinuationDefinitionMode::Inherited => false,
            ContinuationDefinitionMode::Replaced => true,
            ContinuationDefinitionMode::Run => {
                definition.digest != prior_definition.digest
                    || definition.manifest_digest != prior_definition.manifest_digest
            }
        };
        let source = if replaced {
            super::publication::ContinuationDefinitionSourceV1::Replaced {
                manifest_digest: portable_digest(&definition.manifest_digest),
                prior_manifest_digest: portable_digest(&prior_definition.manifest_digest),
            }
        } else {
            super::publication::ContinuationDefinitionSourceV1::Inherited {
                manifest_digest: portable_digest(&definition.manifest_digest),
                prior_manifest_digest: portable_digest(&prior_definition.manifest_digest),
            }
        };
        // A run-definition continuation that resolves no root wait is a restart's first own attempt
        // whichever command begins it: `upgrade --from`, or `retry --from` after an
        // `upgrade --from` interrupted before that attempt. The continuation of an upgrade's
        // carried wait keeps the reason its control gave it.
        let reason = if mode == ContinuationDefinitionMode::Run
            && read_optional_wait_record(&self.root)?.is_none()
        {
            super::publication::ContinuationReasonV1::Restart
        } else {
            reason
        };
        let record = super::publication::ContinuationRecordV1 {
            request: super::publication::ContinuationRequestV1 {
                from_steps: from,
                definition: match replacement_path {
                    Some(path) => super::publication::ContinuationRequestedDefinitionV1::Replaced {
                        replaced:
                            super::publication::ContinuationReplacementDefinitionSourceV1::Local(
                                super::publication::ContinuationLocalDefinitionSourceV1 { path },
                            ),
                    },
                    None => super::publication::ContinuationRequestedDefinitionV1::Inherited(
                        super::publication::ContinuationInheritedDefinitionV1::Inherited,
                    ),
                },
                execution_root: (admitted.execution().root() != Path::new(&prior.execution_root))
                    .then(|| admitted.execution().root().to_string_lossy().into_owned()),
                expected_run_version: None,
            },
            from_steps,
            reexecuted_steps: reexecuted,
            inherited_steps: inherited_steps
                .iter()
                .map(|(entry, _)| entry.clone())
                .collect(),
            definition_source: source,
            workspace: super::publication::ContinuationWorkspaceV1 {
                execution_root: admitted
                    .execution()
                    .root()
                    .to_str()
                    .ok_or(LocalRunDirectoryError::InvalidPath)?
                    .to_owned(),
                prior_execution_root: prior.execution_root.clone(),
                preparation: super::publication::ContinuationPreparationV1::Ready,
                modified: compare_continuation_snapshots(
                    admitted.execution().root(),
                    Path::new(&prior.execution_root),
                    &start,
                    prior_settlement.as_ref(),
                ),
                start_snapshot: Some(start),
                prior_settlement_snapshot: prior_settlement,
                quiescence: Some(self.quiescence.clone()),
            },
            reason: Some(reason),
            edge: edge.clone(),
            inherited_from_attempt: (inheritance_attempt.attempt_number != prior.attempt_number)
                .then_some(inheritance_attempt.attempt_number),
            rebuilt_workspaces: rebuilt,
            workspace_rebuilds: std::mem::take(&mut self.workspace_rebuilds),
            revalidated_steps: revalidated,
        };
        let mut attempt = fresh_attempt(
            admitted,
            next,
            AttemptTriggerV1::Continuation,
            Some(prior.attempt_number),
            definition,
            timestamp(useful_support::utc_now())?,
        )?;
        let stage_walk = self.continued_walk(admitted.workflow(), &record.request.from_steps);
        attempt.continuation = Some(record);
        attempt.supplied_workspace = self.supplied_workspace;
        attempt.edge_counts_to_reset.clone_from(&reset_edge_counts);
        for (entry, original) in inherited_steps {
            let step = attempt
                .progress
                .steps
                .iter_mut()
                .find(|step| step.id == entry.id)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            step.state = AttemptStepStateV1::Inherited;
            step.point.clone_from(&original.point);
            step.detail = Some(NodeDetail::Inherited(super::evidence::InheritedDetail {
                prior_attempt_id: inheritance_attempt.attempt_id.clone(),
                prior_attempt_number: inheritance_attempt.attempt_number,
                prior_state: entry.prior_state,
                definition_changed: entry.definition_changed,
            }));
            let mut outputs = original
                .outputs
                .clone()
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            if original.state == AttemptStepStateV1::Succeeded {
                for output in &mut outputs {
                    output.set_producer(own_output_producer(
                        inheritance_attempt,
                        &step.id,
                        output.name(),
                    ));
                }
            }
            step.outputs = Some(outputs);
        }
        // A process can stop after claiming a handover but before applying the reset.
        // An attempt that never started has spent none of the replacement budget.
        reset_run_record_edges(&self.root, &prior.edge_counts_to_reset)?;
        if let Some(edge) = edge.as_ref().filter(|edge| edge.counted) {
            count_run_record_edge(&self.root, next, &edge.key())?;
        }
        let store = self.state_store()?;
        bind_attempt_checkout(&store.private, &attempt, admitted)?;
        store.update(|state| {
            let cause = abandoned_attempt_cause(state, next - 1);
            let previous = current_attempt_mut(state)?;
            if previous.attempt_number != next - 1 {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            previous.edge_counts_to_reset.clear();
            if abandoned {
                for guard in &mut previous.process_guards {
                    guard.state = ProcessGuardStateV1::Quiesced;
                }
                let started = previous.started_at.is_some();
                settle_interrupted_attempt(previous, cause, started, abandonment)?;
            }
            state.current_attempt_number = next;
            state.stage_walk = stage_walk;
            state.attempts.push(attempt);
            Ok(())
        })?;
        for rollback in &mut self.workspace_rebuild_rollbacks {
            rollback.restored.clear();
        }
        reset_run_record_edges(&self.root, &reset_edge_counts)?;
        remove_root_wait_record(&self.root)?;
        let name = attempt_directory_name(next).ok_or(LocalRunDirectoryError::StateInvalid)?;
        let finalizers = Arc::from(fresh_finalizer_progress(admitted)?);
        Ok(LocalAttemptOwner {
            normalized: self.normalized.clone(),
            lock: Some(self.lock),
            private_directory: self.normalized.join(PRIVATE_DIRECTORY),
            result_directory: self
                .normalized
                .join(ATTEMPTS_DIRECTORY)
                .join(name)
                .join("result"),
            attempt_directory,
            attempt_number: next,
            finalizers,
            workspace_writers: Arc::new(WorkspacePointWriters::from_admitted(admitted)),
            state: store,
            resumed_wait,
            workspace_replay_after,
            completed_edge_exit,
            replayed_ordinary_failure,
        })
    }

    fn replayed_ordinary_failure(
        &self,
        prior: &LocalAttemptV1,
        workflow: &ResolvedWorkflow,
    ) -> Result<ReplayedOrdinaryFailure, LocalRunDirectoryError> {
        use super::validated::WorkflowNodeRole;

        let archive = super::archived_attempt::load_local_archived_attempt(&self.normalized, None)
            .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        let states = prior
            .progress
            .steps
            .iter()
            .filter(|step| {
                !workflow
                    .definition
                    .steps
                    .get(&step.id)
                    .is_some_and(|node| step.wrote_starting_workspace(node))
            })
            .filter_map(|step| {
                let state = match step.detail.as_ref()? {
                    NodeDetail::Failed(detail) => ReplayedOrdinaryDisposition::Failed {
                        detail: detail.clone(),
                        class: step.failure_class,
                    },
                    NodeDetail::Blocked(detail) => {
                        ReplayedOrdinaryDisposition::Blocked(detail.clone())
                    }
                    NodeDetail::NotRun(detail) => ReplayedOrdinaryDisposition::NotRun(*detail),
                    _ => return None,
                };
                Some((step.id.clone(), state))
            })
            .collect::<BTreeMap<_, _>>();
        let primary_issue = archive.projection.primary_issue.filter(|issue| {
            issue.node.role == WorkflowNodeRole::Step && states.contains_key(&issue.node.id)
        });
        Ok(ReplayedOrdinaryFailure {
            states,
            primary_issue,
        })
    }

    fn workspace_replay_order(
        &self,
        admitted: &AdmittedWorkflow,
        reexecuted: &[String],
        revalidated: &[String],
    ) -> BTreeMap<String, Vec<String>> {
        let workflow = &admitted.workflow().definition;
        if !matches!(workflow.scheduling, super::validated::Scheduling::Dataflow) {
            return BTreeMap::new();
        }
        let selected: BTreeSet<_> = reexecuted
            .iter()
            .chain(revalidated)
            .map(String::as_str)
            .collect();
        self.step_starts.workspace_replay_order(
            workflow,
            &selected,
            self.maximum_parallel_steps == 1,
        )
    }
}

fn rebuild_binds_workspace_point(rebuild: &ValidatedWorkspaceRebuild) -> bool {
    rebuild
        .inputs
        .values()
        .any(|reference| reference.source == ResolvedValueSource::WorkspacePoint)
}

fn store_from_locked_snapshot(
    root: &OwnedFd,
    state: &LocalRunStateV2,
) -> Result<Arc<StateStore>, LocalRunDirectoryError> {
    let root = Arc::new(dup(root).map_err(|_| LocalRunDirectoryError::StateInvalid)?);
    let private = Arc::new(open_directory_at(&root, PRIVATE_DIRECTORY)?);
    Ok(Arc::new(StateStore {
        root,
        private,
        current: Mutex::new(state.clone()),
        pending_recovery_invocations: Mutex::new(BTreeMap::new()),
    }))
}

/// Settles `prior`, the unsettled latest attempt of the locked `state`, as interrupted by its
/// process's abandonment, with `settledAt` now and its process guards quiesced.
fn settle_unsettled_attempt(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    prior: &LocalAttemptV1,
) -> Result<(), LocalRunDirectoryError> {
    let snapshot = capture_settlement_snapshot(
        Path::new(&prior.execution_root),
        WorkspaceSnapshotSettlementV1::AbandonmentRecovery,
    );
    store_from_locked_snapshot(root, state)?.update(|state| {
        let cause = abandoned_attempt_cause(state, state.current_attempt_number);
        let prior = current_attempt_mut(state)?;
        for guard in &mut prior.process_guards {
            guard.state = ProcessGuardStateV1::Quiesced;
        }
        let started = prior.started_at.is_some();
        settle_interrupted_attempt(prior, cause, started, Some(snapshot))
    })
}

fn effective_skipped_sources(
    state: &LocalRunStateV2,
    prior_attempt_number: u64,
    inherited: &[String],
    states: &BTreeMap<String, super::continuation::PriorState>,
) -> (
    BTreeSet<String>,
    Vec<super::continuation::AdmissionViolation>,
) {
    let mut skipped = BTreeSet::new();
    let mut violations = Vec::new();
    let index = LocalRunStateIndex::new(state).ok();
    for id in inherited {
        if matches!(
            states.get(id),
            Some(
                super::continuation::PriorState::Skipped
                    | super::continuation::PriorState::Inherited
            )
        ) {
            match index
                .as_ref()
                .and_then(|index| index.disposition(prior_attempt_number, id))
            {
                Some(InheritedDisposition::Skipped) => {
                    skipped.insert(id.clone());
                }
                Some(InheritedDisposition::Succeeded) => {}
                None => violations.push(super::continuation::AdmissionViolation::Node {
                    id: id.clone(),
                    prior: states.get(id).copied(),
                }),
            }
        }
    }
    (skipped, violations)
}

pub enum LocalRetryBeginError {
    Rejected(LocalRetryRejection),
    Operational(LocalRunDirectoryError),
}

impl From<LocalRunDirectoryError> for LocalRetryBeginError {
    fn from(error: LocalRunDirectoryError) -> Self {
        Self::Operational(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalStatusAttempt {
    pub attempt_number: u64,
    pub trigger: &'static str,
    pub state: &'static str,
    pub result: LocalStatusResult,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalStatusResult {
    NotPublished { reason: &'static str },
    Published { relative_directory: String },
    PublicationFailed { phase: &'static str },
}

mod portable_record;
pub use portable_record::{
    CapturedPortableRecord, CreatedPortableRecord, OpenedPortableRecord, PortableRecordCapture,
    PortableRecordError, PortableRecordFiles, assemble_portable_record, create_portable_record,
    open_portable_record, portable_record_files, restore_portable_record,
};

mod run_view;
pub use run_view::{
    LiveRunViewRequest, LiveRunningStep, LiveRunningSteps, RunView, RunViewChildRun, RunViewError,
    RunViewObservedOutput, RunViewOutput, RunViewPathElement, RunViewRecord, RunViewRequest,
    RunViewRetainedOutput, RunViewStage, RunViewStep, RunViewStepOutput, RunViewStream,
    RunViewWait, RunViewWork, live_run_view, live_running_steps, read_run_view,
};
mod status_state;
pub use status_state::{
    LocalStatusNode, LocalStatusProgress, LocalStatusStart, LocalStatusStateView,
};

#[derive(Clone, Debug, PartialEq)]
pub struct LocalRunStatusSnapshot {
    pub status_state: LocalStatusStateView,
    pub run_directory: PathBuf,
    pub run: Value,
    /// The run record `run.json`, or `None` for a run without one.
    pub record: Option<Value>,
    /// The root wait record `wait.json` while the run waits.
    pub wait: Option<WaitRecord>,
    pub state: Value,
    pub current_attempt_number: u64,
    pub current_attempt_state: &'static str,
    pub current_result: LocalStatusResult,
    pub attempts: Vec<LocalStatusAttempt>,
    pub recovery: LocalRecoveryStatus,
    pub retry: LocalRetryEligibility,
    pub continuation: LocalRetryEligibility,
}

impl LocalRunStatusSnapshot {
    /// Where the run keeps the copy of the tree it was admitted from,
    /// `<run directory>/workflow/tree`, as `LocalAttemptOwner::tree_copy_directory` names it;
    /// a run admitted from a workflow file's closure, which has no run record, keeps none.
    pub fn tree_copy_directory(&self) -> PathBuf {
        run_tree_copy_directory(&self.run_directory)
    }
}

/// The tree copy directory of the run at `run_directory`.
fn run_tree_copy_directory(run_directory: &Path) -> PathBuf {
    run_directory
        .join(WORKFLOW_DIRECTORY)
        .join(WORKFLOW_TREE_DIRECTORY)
}

pub trait DurableDeadline {
    fn deadline_utc(&self) -> OffsetDateTime;
}

enum WorkspaceWriter {
    Always,
    AfterRecovery,
}

struct WorkspacePointWriters(BTreeMap<(AttemptNodeRoleV1, String), WorkspaceWriter>);

impl WorkspacePointWriters {
    fn from_admitted(admitted: &AdmittedWorkflow) -> Self {
        let definition = &admitted.workflow().definition;
        let steps = definition
            .steps
            .iter()
            .map(|(id, step)| (AttemptNodeRoleV1::Step, id, step));
        let finalizers = definition
            .finalizers
            .iter()
            .map(|(id, finalizer)| (AttemptNodeRoleV1::Finalizer, id, &finalizer.body));
        Self(
            steps
                .chain(finalizers)
                .filter_map(|(role, id, step)| {
                    let writer = if wrote_workspace(step, false) {
                        WorkspaceWriter::Always
                    } else if wrote_workspace(step, true) {
                        WorkspaceWriter::AfterRecovery
                    } else {
                        return None;
                    };
                    Some(((role, id.clone()), writer))
                })
                .collect(),
        )
    }

    fn record_successes(&self, local_run_id: &str, attempt: &mut LocalAttemptV1) {
        let attempt_id = &attempt.attempt_id;
        let record = |role, id: &str, state, ran_handler, point: &mut Option<String>| {
            if state != AttemptStepStateV1::Succeeded || point.is_some() {
                return;
            }
            let writes = match self.0.get(&(role, id.to_owned())) {
                Some(WorkspaceWriter::Always) => true,
                Some(WorkspaceWriter::AfterRecovery) => ran_handler,
                None => false,
            };
            if writes {
                let role = match role {
                    AttemptNodeRoleV1::Step => "step",
                    AttemptNodeRoleV1::Finalizer => "finalizer",
                };
                *point = Some(workspace_point(local_run_id, attempt_id, role, id));
            }
        };
        let record_progress_node = |node: &mut AttemptStepV1| {
            let ran_handler = node.ran_recovery_handler();
            record(
                node.role,
                &node.id,
                node.state,
                ran_handler,
                &mut node.point,
            );
        };
        for step in &mut attempt.progress.steps {
            record_progress_node(step);
        }
        match &mut attempt.finalization {
            Some(AttemptFinalizationV1::Progress(progress)) => {
                for finalizer in &mut progress.finalizers {
                    record_progress_node(finalizer);
                }
            }
            Some(AttemptFinalizationV1::Complete(complete)) => {
                for finalizer in &mut complete.finalizers {
                    record(
                        finalizer.role,
                        &finalizer.id,
                        finalizer.state,
                        false,
                        &mut finalizer.point,
                    );
                }
            }
            None => {}
        }
    }
}

/// The points the prior attempt holds for the steps the current one revalidates. Such a
/// step's entry starts `pending` and reads `inherited` only once the runtime keeps its
/// result, so `PendingLocalContinuation::begin` cannot carry its point.
fn revalidated_workspace_points(state: &LocalRunStateV2) -> BTreeMap<String, String> {
    let Some(attempt) = state.attempts.last() else {
        return BTreeMap::new();
    };
    let revalidated = attempt
        .continuation
        .as_ref()
        .map_or(&[][..], |record| &record.revalidated_steps);
    attempt
        .prior_attempt_number
        .filter(|_| !revalidated.is_empty())
        .and_then(state_attempt_index)
        .and_then(|index| state.attempts.get(index))
        .into_iter()
        .flat_map(|prior| &prior.progress.steps)
        .filter(|step| revalidated.contains(&step.id))
        .filter_map(|step| Some((step.id.clone(), step.point.clone()?)))
        .collect()
}

pub struct LocalAttemptOwner {
    normalized: PathBuf,
    lock: Option<File>,
    private_directory: PathBuf,
    attempt_directory: OwnedFd,
    result_directory: PathBuf,
    attempt_number: u64,
    finalizers: Arc<[AttemptStepV1]>,
    workspace_writers: Arc<WorkspacePointWriters>,
    state: Arc<StateStore>,
    /// The root wait record `begin` removed for a continuation that keeps it
    /// (`PendingLocalContinuation::keep_resolved_wait`); `None` otherwise.
    resumed_wait: Option<WaitRecord>,
    workspace_replay_after: BTreeMap<String, Vec<String>>,
    completed_edge_exit: Option<String>,
    replayed_ordinary_failure: Option<ReplayedOrdinaryFailure>,
}

pub type InitialLocalRun = LocalAttemptOwner;

pub struct LocalAttemptOwnershipReleased {
    _private: (),
}

impl LocalAttemptOwner {
    /// The step's failure comes from the preceding attempt, without a new invocation.
    pub fn replays_ordinary_failure(&self, id: &str) -> bool {
        self.replayed_ordinary_failure
            .as_ref()
            .is_some_and(|failure| {
                matches!(
                    failure.states.get(id),
                    Some(ReplayedOrdinaryDisposition::Failed { .. })
                )
            })
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn create(
        requested: &Path,
        admitted: &AdmittedWorkflow,
    ) -> Result<Self, LocalRunDirectoryError> {
        Self::create_with_record(requested, admitted, None)
    }

    /// `create`, writing `record` as the run directory's `run.json` into the staging
    /// root, so the directory holds it when it appears.
    pub fn create_with_record(
        requested: &Path,
        admitted: &AdmittedWorkflow,
        record: Option<&WorkflowRunRecord>,
    ) -> Result<Self, LocalRunDirectoryError> {
        create_with_observer(
            requested,
            admitted,
            record,
            false,
            &mut NoopInitialPublicationObserver,
        )
    }

    /// Creates a local run, recording a reproducible starting root. Child runs record
    /// only an empty start. Runner-owned runs use `create_with_record`.
    pub fn create_with_workspace_source(
        requested: &Path,
        admitted: &AdmittedWorkflow,
        record: Option<&WorkflowRunRecord>,
    ) -> Result<Self, LocalRunDirectoryError> {
        create_with_observer(
            requested,
            admitted,
            record,
            true,
            &mut NoopInitialPublicationObserver,
        )
    }

    /// Rewrites the run record's `state`, `attempts` and `outcome`: the attempt's chosen
    /// outcome once it exits, `None` while it is live. A run without a record is left as
    /// it is.
    pub fn update_run_record(
        &self,
        state: RunState,
        attempts: u64,
        outcome: Option<&str>,
    ) -> Result<(), LocalRunDirectoryError> {
        update_run_record(&self.state.root, state, attempts, outcome)
    }

    /// Rewrites the run record for an attempt that ended on a recorded wait: `waiting`,
    /// `attempts` and no `outcome`, as `update_run_record`, and, for a counted wait (a host
    /// wait under its limit, `EnteredWait::counted_edge`), its edge's count in `edges`
    /// incremented, in the same write.
    pub fn record_waiting(
        &self,
        attempts: u64,
        counted_edge: Option<&str>,
    ) -> Result<(), LocalRunDirectoryError> {
        rewrite_run_record(&self.state.root, |record| {
            record.state = RunState::Waiting;
            record.attempts = attempts;
            record.outcome = None;
            if let Some(key) = counted_edge {
                increment_edge(record, key)?;
            }
            Ok(())
        })
    }

    /// Creates `requested` as a successor of the waiting run `predecessor` holds and returns
    /// its directory, its lock released: as `create_with_record`, with `admitted`'s
    /// `workflow/` and `record` as its `run.json`, but carrying the predecessor's Git baseline
    /// and importing its attempts and controls rather than staging a first attempt. The
    /// successor's first own attempt is a continuation of the last imported one. `record` must
    /// name the predecessor's run as `predecessor` and count its attempts; the predecessor is
    /// left as it is, for `supersede`.
    ///
    /// `carry` says what else the successor holds: with `Continue` its record reads `running`
    /// and it holds no wait; with `Wait` its record reads `waiting` and the predecessor's root
    /// wait record is copied as its own. A record whose state disagrees, or `Wait` for a
    /// predecessor without a root wait record, is `StateInvalid` before anything is staged.
    /// The record's `position`, `edges` and `external` are the caller's.
    pub fn create_successor(
        requested: &Path,
        admitted: &AdmittedWorkflow,
        record: &WorkflowRunRecord,
        predecessor: &PendingLocalContinuation,
        carry: SuccessorCarry,
    ) -> Result<PathBuf, LocalRunDirectoryError> {
        verify_retry_lock_identity(&predecessor.root, &predecessor.lock)?;
        let predecessor_id = read_run_record(&predecessor.root)?.id;
        let carried = match carry {
            SuccessorCarry::Continue => record.state == RunState::Running,
            SuccessorCarry::Wait => {
                record.state == RunState::Waiting
                    && read_optional_wait_record(&predecessor.root)?.is_some()
            }
        };
        if !carried
            || record.predecessor.as_deref() != Some(predecessor_id.as_str())
            || u64::try_from(predecessor.state.attempts.len()).ok() != Some(record.attempts)
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        if !predecessor
            .state
            .attempts
            .last()
            .is_some_and(|prior| prior.state.is_terminal())
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        publish_run_directory(
            requested,
            admitted,
            Some(record),
            || predecessor.run.git_baseline.clone(),
            |staging| {
                if predecessor.prior_execution_root() == admitted.execution().root()
                    && predecessor.retained_execution_root_available()
                {
                    bind_attempt_checkout(
                        staging.private,
                        current_attempt(&predecessor.state)?,
                        admitted,
                    )?;
                }
                stage_successor_import(
                    predecessor,
                    &predecessor_id,
                    &record.id,
                    carry == SuccessorCarry::Wait,
                    &staging,
                )
            },
            &mut NoopInitialPublicationObserver,
        )
        .map(|published| published.normalized)
    }

    /// Writes the wait record of the wait this attempt ended on: `attempts/<NNNNNN>/wait.json`
    /// and then, through `.private/wait.json.tmp` and a rename, the identical `wait.json` at
    /// the run root, both owner-only and read-only. The caller writes it before the run record
    /// reads `waiting`. A wait the root carries from a nested run (`WaitRecord::is_carried`)
    /// first moves the run record's `position` to the wait's `step`, the same path.
    pub fn record_wait(&self, record: &WaitRecord) -> Result<(), LocalRunDirectoryError> {
        if !record.is_valid() {
            return Err(LocalRunDirectoryError::WaitRecordInvalid);
        }
        if record.is_carried() {
            rewrite_run_record(&self.state.root, |run| {
                run.position.clone_from(&record.step);
                Ok(())
            })?;
        }
        let bytes = encode_json(record)?;
        self.write_wait_copy(&bytes)?;
        write_through_private(
            &self.state.private,
            WAIT_RECORD_TEMPORARY_FILE,
            &self.state.root,
            WAIT_RECORD_FILE,
            &bytes,
            Mode::RUSR,
            RenameFlags::empty(),
        )?;
        sync_directory(&self.state.root)
    }

    /// Records a replayed wait in the attempt's directory alone and settles it as continued.
    pub fn record_replayed_wait(&self, record: &WaitRecord) -> Result<(), LocalRunDirectoryError> {
        if !record.is_valid() {
            return Err(LocalRunDirectoryError::WaitRecordInvalid);
        }
        self.write_wait_copy(&encode_json(record)?)?;
        self.state.update(|state| {
            let attempt = current_attempt_mut(state)?;
            if attempt.state != AttemptStateV1::Waiting {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            attempt.state = AttemptStateV1::Continued;
            Ok(())
        })
    }

    fn write_wait_copy(&self, bytes: &[u8]) -> Result<(), LocalRunDirectoryError> {
        write_new_immutable_file(&self.attempt_directory, WAIT_RECORD_FILE, bytes)?;
        sync_directory(&self.attempt_directory)
    }

    /// Whether the live attempt's root wait replays an earlier resolution, before it
    /// writes either the attempt copy or a root wait record.
    pub fn replay_wait(
        &self,
        wait: &WaitRecord,
    ) -> Result<Option<ContinuationReasonV1>, LocalRunDirectoryError> {
        let Some(record) = read_optional_run_record(&self.state.root)? else {
            return Ok(None);
        };
        let state = read_state(&self.state.root)?;
        if wait.is_carried()
            || !state
                .attempts
                .last()
                .is_some_and(continuation_changed_entry)
        {
            return Ok(None);
        }
        let resolved = resolved_attempt_waits(
            &self.normalized,
            &record,
            &self.state.root,
            Some(&state),
            self.attempt_number(),
            None,
            Some(wait),
        )?;
        Ok(resolved.latest_replay)
    }

    /// The record of the wait this attempt continues from, as `begin` removed it, when the
    /// continuation kept it (`PendingLocalContinuation::keep_resolved_wait`). An attempt that
    /// ends on that wait kept (`EnteredWait::kept`) writes this record back unchanged with
    /// `record_wait`.
    pub fn resumed_wait_record(&self) -> Option<&WaitRecord> {
        self.resumed_wait.as_ref()
    }

    pub fn run_directory(&self) -> &Path {
        &self.normalized
    }

    /// Where `create` wrote the run's tree copy for a run admitted from a
    /// tree: `<run directory>/workflow/tree`, the root
    /// `AdmittedWorkflow::with_tree_copy` binds.
    pub fn tree_copy_directory(&self) -> PathBuf {
        run_tree_copy_directory(&self.normalized)
    }

    /// The stage visits that determine where a released wait can resume.
    pub async fn stage_history(
        &self,
    ) -> Result<super::continuation::StageHistory, LocalRunDirectoryError> {
        let directory = self.normalized.clone();
        tokio::task::spawn_blocking(move || stage_history(&directory, false, None))
            .await
            .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?
    }

    pub fn private_directory(&self) -> &Path {
        &self.private_directory
    }

    pub fn result_directory(&self) -> &Path {
        &self.result_directory
    }

    pub fn attempt_directory_handle(&self) -> &OwnedFd {
        &self.attempt_directory
    }

    pub fn private_directory_handle(&self) -> &OwnedFd {
        &self.state.private
    }

    pub fn step_workspaces(&self) -> StepWorkspaces {
        StepWorkspaces::new(Arc::clone(&self.state.root), self.normalized.clone())
    }

    pub fn create_agent_diagnostic_sessions(
        &self,
    ) -> Result<AgentDiagnosticSessionStore, LocalRunDirectoryError> {
        let state = lock_state(&self.state.current)?;
        if state.current_attempt_number != self.attempt_number {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let local_run_id = Arc::<str>::from(state.local_run_id.as_str());
        drop(state);
        let attempt_name = attempt_directory_name(self.attempt_number)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let attempt_path = self.normalized.join(ATTEMPTS_DIRECTORY).join(attempt_name);
        AgentDiagnosticSessionStore::create(
            &self.attempt_directory,
            &attempt_path,
            local_run_id,
            self.attempt_number,
        )
        .map_err(|_| LocalRunDirectoryError::StagingUnavailable)
    }

    pub fn create_private_staging(&self) -> Result<AttemptPrivateStaging, LocalRunDirectoryError> {
        let (identity, root) =
            create_staging_root(&self.state.private, "workflow", PRIVATE_STAGING_ATTEMPTS)
                .map_err(|()| LocalRunDirectoryError::StagingUnavailable)?;
        Ok(AttemptPrivateStaging {
            parent: Arc::clone(&self.state.private),
            path: self.private_directory.join(identity.as_ref()),
            identity,
            root,
            released: false,
        })
    }

    pub const fn attempt_number(&self) -> u64 {
        self.attempt_number
    }

    pub fn finalization_identity(&self) -> Result<(String, String), LocalRunDirectoryError> {
        let state = lock_state(&self.state.current)?;
        let attempt = state
            .attempts
            .iter()
            .find(|attempt| attempt.attempt_number == self.attempt_number)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        Ok((state.local_run_id.clone(), attempt.attempt_id.clone()))
    }

    pub fn continuation_record(
        &self,
    ) -> Result<Option<super::publication::ContinuationRecordV1>, LocalRunDirectoryError> {
        let state = lock_state(&self.state.current)?;
        let attempt = state
            .attempts
            .iter()
            .find(|attempt| attempt.attempt_number == self.attempt_number)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        Ok(attempt.continuation.clone())
    }

    pub fn bind_continuation_context(
        &self,
        admitted: AdmittedWorkflow,
    ) -> Result<AdmittedWorkflow, LocalRunDirectoryError> {
        let state = lock_state(&self.state.current)?;
        let attempt = current_attempt(&state)?;
        if attempt.attempt_number != self.attempt_number
            || attempt.trigger != AttemptTriggerV1::Continuation
            || admitted.execution().root().to_str() != Some(attempt.execution_root.as_str())
            || attempt.definition.as_ref().is_none_or(|definition| {
                definition.digest.value != admitted.workflow().content_digest.value
            })
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let record = attempt
            .continuation
            .as_ref()
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let inherited = attempt
            .progress
            .steps
            .iter()
            .filter(|step| step.state == AttemptStepStateV1::Inherited)
            .map(|step| {
                (
                    step.id.as_str(),
                    step.outputs.as_deref().unwrap_or_default(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let bytes = encode_json(&serde_json::json!({
            "continuation": record,
            "inheritedOutputs": inherited,
        }))?;
        const CONTEXT: &str = "continuation-context.json";
        write_new_immutable_file(&self.attempt_directory, CONTEXT, &bytes)?;
        sync_directory(&self.attempt_directory)?;
        let name = attempt_directory_name(self.attempt_number)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let context_path = self
            .normalized
            .join(ATTEMPTS_DIRECTORY)
            .join(name)
            .join(CONTEXT);
        super::recovery::verify_regular_path_binding(
            &context_path,
            &self.attempt_directory,
            CONTEXT,
        )
        .map_err(|()| LocalRunDirectoryError::StateInvalid)?;
        Ok(admitted.with_continuation_context(&context_path))
    }

    pub fn release(mut self) -> LocalAttemptOwnershipReleased {
        self.release_lock();
        LocalAttemptOwnershipReleased { _private: () }
    }

    pub fn commit_port(
        &self,
        diagnostics: StepDiagnosticLog,
        accounting: InvocationAccountingLog,
        artifacts: ArtifactStaging,
    ) -> LocalRunCommitPort {
        LocalRunCommitPort {
            state: Arc::clone(&self.state),
            finalizers: Arc::clone(&self.finalizers),
            workspace_writers: Arc::clone(&self.workspace_writers),
            diagnostics,
            accounting,
            artifacts,
            child_failure: Arc::new(OnceLock::new()),
            failure_text: Arc::new(OnceLock::new()),
        }
    }

    pub fn durable_invocations(&self) -> Result<Vec<DurableInvocationV1>, LocalRunDirectoryError> {
        let state = lock_state(&self.state.current)?;
        let attempt = state
            .attempts
            .iter()
            .find(|attempt| attempt.attempt_number == self.attempt_number)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        Ok(attempt.progress.invocations.clone())
    }

    pub fn process_guard_registry(&self) -> ProcessGuardRegistry {
        let state: Arc<dyn DurableProcessGuardStore> = self.state.clone();
        let registry = ProcessGuardRegistry::durable(state);
        match std::env::var_os(super::child_guard::RUNNER_CHILDREN_LOCK_ENVIRONMENT) {
            Some(path) => registry.with_children_lock(PathBuf::from(path)),
            None => registry,
        }
    }

    pub async fn execution_seed(
        &self,
        admitted: AdmittedWorkflow,
        artifacts: ArtifactStaging,
    ) -> Result<ExecutionSeed<CapturedValue>, LocalRunDirectoryError> {
        let state = Arc::clone(&self.state);
        let attempt_number = self.attempt_number;
        let resumed_wait = self.resumed_wait.clone();
        let workspace_replay_after = self.workspace_replay_after.clone();
        let completed_edge_exit = self.completed_edge_exit.clone();
        let replayed_ordinary_failure = self.replayed_ordinary_failure.clone();
        tokio::task::spawn_blocking(move || {
            let seed = load_execution_seed(
                &state.root,
                &state.current,
                attempt_number,
                &admitted,
                &artifacts,
            )?
            .with_workspace_replay_order(workspace_replay_after)
            .with_completed_edge_exit(completed_edge_exit)
            .with_replayed_ordinary_failure(replayed_ordinary_failure);
            // A continuation of a resolved wait carries it, so an interruption before any
            // step has started keeps it.
            Ok(match resumed_wait {
                Some(record) => seed.with_resumed_wait(resumed_entered_wait(&record)?),
                None => seed,
            })
        })
        .await
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?
    }

    pub fn record_result_published(&self) -> Result<(), LocalRunDirectoryError> {
        self.state.update(|state| {
            let attempt = current_attempt_mut(state)?;
            if !attempt.state.is_terminal() {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            attempt.result = AttemptResultV1::Published {
                relative_directory: attempt_result_relative_path(attempt.attempt_number),
            };
            Ok(())
        })
    }

    pub fn record_result_publication_failed(
        &self,
        phase: PublicationFailurePhaseV1,
        invariant: Option<RunResultInvariant>,
    ) -> Result<(), LocalRunDirectoryError> {
        self.state.update(|state| {
            let attempt_number = state.current_attempt_number;
            let attempt = current_attempt_mut(state)?;
            if !attempt.state.is_terminal() {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            attempt.result = AttemptResultV1::PublicationFailed {
                phase,
                result_invariant: invariant,
            };
            append_diagnostic(
                state,
                attempt_number,
                DiagnosticCodeV1::ResultPublicationFailure,
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn record_executor_fault_before_execution(
        &self,
    ) -> Result<(), LocalRunDirectoryError> {
        record_executor_fault_before_execution(&self.state)
    }

    pub async fn record_executor_fault_before_execution_async(
        &self,
    ) -> Result<(), LocalRunDirectoryError> {
        let state = Arc::clone(&self.state);
        tokio::task::spawn_blocking(move || record_executor_fault_before_execution(&state))
            .await
            .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?
    }

    /// Appends the `state_persistence_failure` diagnostic of `failure` for the current
    /// attempt and settles nothing: the attempt stays the abandoned attempt the next retry
    /// or continuation settles.
    pub async fn record_state_persistence_failure_async(
        &self,
        failure: CommitFailure,
    ) -> Result<(), LocalRunDirectoryError> {
        let state = Arc::clone(&self.state);
        tokio::task::spawn_blocking(move || record_state_persistence_failure(&state, failure))
            .await
            .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?
    }

    /// Whether the attempt reads settled in the last state this owner
    /// committed. A state write that failed did not advance it.
    pub fn attempt_settled(&self) -> bool {
        lock_state(&self.state.current).is_ok_and(|state| {
            current_attempt(&state).is_ok_and(|attempt| attempt.state.is_terminal())
        })
    }

    pub fn record_private_cleanup_failure(&self) -> Result<(), LocalRunDirectoryError> {
        self.state.update(|state| {
            append_diagnostic(
                state,
                state.current_attempt_number,
                DiagnosticCodeV1::PrivateCleanupFailure,
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn root_handle(&self) -> &OwnedFd {
        &self.state.root
    }

    fn release_lock(&mut self) {
        if let Some(lock) = self.lock.take() {
            // Closing normally releases the process-associated lock. Unlock explicitly so
            // an orderly owner release is immediately visible to status and retry queries.
            let _ = fcntl_lock(&lock, FlockOperation::Unlock);
        }
    }
}

fn record_executor_fault_before_execution(
    state: &StateStore,
) -> Result<(), LocalRunDirectoryError> {
    let snapshot = settlement_snapshot(state, WorkspaceSnapshotSettlementV1::Engine)?;
    state.update(|state| {
        let attempt = current_attempt_mut(state)?;
        if attempt.state != AttemptStateV1::Created {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        settle_interrupted_attempt(
            attempt,
            InterruptionCauseV1::ExecutorFault,
            false,
            Some(snapshot),
        )
    })
}

fn record_state_persistence_failure(
    state: &StateStore,
    failure: CommitFailure,
) -> Result<(), LocalRunDirectoryError> {
    state.update(|state| {
        append_diagnostic_of(
            state,
            state.current_attempt_number,
            DiagnosticCodeV1::StatePersistenceFailure,
            Some(failure),
        )
    })
}

/// The cause an unsettled `attempt_number` is settled `interrupted` with: the state
/// persistence failure its owner recorded before it stopped, or the owner's loss.
fn abandoned_attempt_cause(state: &LocalRunStateV2, attempt_number: u64) -> InterruptionCauseV1 {
    if state.diagnostics.iter().any(|diagnostic| {
        diagnostic.attempt_number == attempt_number
            && diagnostic.code == DiagnosticCodeV1::StatePersistenceFailure
    }) {
        InterruptionCauseV1::StatePersistenceFailure
    } else {
        InterruptionCauseV1::ExecutionOwnerLost
    }
}

fn settlement_snapshot(
    state: &StateStore,
    settled_by: WorkspaceSnapshotSettlementV1,
) -> Result<WorkspaceSnapshotV1, LocalRunDirectoryError> {
    let current = lock_state(&state.current)?;
    let attempt = current_attempt(&current)?;
    Ok(capture_settlement_snapshot(
        Path::new(&attempt.execution_root),
        settled_by,
    ))
}

pub struct AttemptPrivateStaging {
    parent: Arc<OwnedFd>,
    path: PathBuf,
    identity: Arc<str>,
    root: OwnedFd,
    released: bool,
}

impl AttemptPrivateStaging {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn root_handle(&self) -> &OwnedFd {
        &self.root
    }

    pub fn release(mut self) -> Result<(), LocalRunDirectoryError> {
        remove_staging_root(&self.parent, &self.identity, &self.root)
            .map_err(|_| LocalRunDirectoryError::StagingUnavailable)?;
        self.released = true;
        Ok(())
    }
}

impl Drop for AttemptPrivateStaging {
    fn drop(&mut self) {
        if !self.released {
            let _ = remove_staging_root(&self.parent, &self.identity, &self.root);
        }
    }
}

impl Drop for LocalAttemptOwner {
    fn drop(&mut self) {
        self.release_lock();
    }
}

pub struct LocalRunCommitPort {
    state: Arc<StateStore>,
    finalizers: Arc<[AttemptStepV1]>,
    workspace_writers: Arc<WorkspacePointWriters>,
    diagnostics: StepDiagnosticLog,
    accounting: InvocationAccountingLog,
    artifacts: ArtifactStaging,
    /// Set by a child run whose own state commit failed; once set, every commit is refused
    /// with it and writes nothing.
    child_failure: Arc<OnceLock<ChildCommitFailure>>,
    /// The text of the error the first failed commit returned: its write, path and OS
    /// message, which the classified failure never holds.
    failure_text: Arc<OnceLock<String>>,
}

impl LocalRunCommitPort {
    /// The latch a child run's failed state commit sets, after which this port refuses
    /// every commit with that failure.
    pub fn child_failure_latch(&self) -> Arc<OnceLock<ChildCommitFailure>> {
        Arc::clone(&self.child_failure)
    }

    /// The cell this port sets to the text of its first failed commit's error, for the
    /// command to print once the engine has consumed the port.
    pub fn failure_text(&self) -> Arc<OnceLock<String>> {
        Arc::clone(&self.failure_text)
    }
}

impl<Deadline>
    CommitPort<CommittedReduction<StepFailureCause, super::value::CapturedValue, Deadline>>
    for LocalRunCommitPort
where
    Deadline: DurableDeadline + Send + 'static,
{
    type Error = LocalRunDirectoryError;

    fn commit(
        &mut self,
        commit: CommittedReduction<StepFailureCause, super::value::CapturedValue, Deadline>,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        let state = Arc::clone(&self.state);
        let finalizers = Arc::clone(&self.finalizers);
        let workspace_writers = Arc::clone(&self.workspace_writers);
        let diagnostics = self.diagnostics.clone();
        let accounting = self.accounting.clone();
        let artifacts = self.artifacts.clone();
        let child_failure = Arc::clone(&self.child_failure);
        let failure_text = Arc::clone(&self.failure_text);
        async move {
            let result = match child_failure.get() {
                Some(child) => Err(LocalRunDirectoryError::ChildCommitFailed(child.clone())),
                None => tokio::task::spawn_blocking(move || {
                    state.commit_runtime(
                        &commit,
                        &finalizers,
                        &workspace_writers,
                        &diagnostics,
                        &accounting,
                        &artifacts,
                    )
                })
                .await
                .unwrap_or(Err(LocalRunDirectoryError::StateWriteUnavailable)),
            };
            if let Err(error) = &result {
                failure_text.get_or_init(|| error.to_string());
            }
            result
        }
    }
}

type PendingRecoveryInvocationKey = (u64, String, u8);
type PendingRecoveryInvocation = (u64, String);

struct StateStore {
    root: Arc<OwnedFd>,
    private: Arc<OwnedFd>,
    current: Mutex<LocalRunStateV2>,
    pending_recovery_invocations:
        Mutex<BTreeMap<PendingRecoveryInvocationKey, PendingRecoveryInvocation>>,
}

impl StateStore {
    fn commit_runtime<Deadline>(
        &self,
        commit: &CommittedReduction<StepFailureCause, super::value::CapturedValue, Deadline>,
        finalizers: &[AttemptStepV1],
        workspace_writers: &WorkspacePointWriters,
        diagnostics: &StepDiagnosticLog,
        accounting: &InvocationAccountingLog,
        artifacts: &ArtifactStaging,
    ) -> Result<(), LocalRunDirectoryError>
    where
        Deadline: DurableDeadline,
    {
        let retained_outputs = self.retain_outputs(&commit.state, finalizers, artifacts)?;
        let settlement_snapshot = (commit.diagnostic.is_some()
            || matches!(
                &commit.state.workflow,
                WorkflowState::Succeeded
                    | WorkflowState::Failed { .. }
                    | WorkflowState::Cancelled { .. }
                    | WorkflowState::Waiting { .. }
                    | WorkflowState::Continued { .. }
            ))
        .then(|| {
            let state = lock_state(&self.current)?;
            let attempt = current_attempt(&state)?;
            Ok(capture_settlement_snapshot(
                Path::new(&attempt.execution_root),
                WorkspaceSnapshotSettlementV1::Engine,
            ))
        })
        .transpose()?;
        self.update(|state| {
            let now = timestamp(useful_support::utc_now())?;
            let attempt_number = state.current_attempt_number;
            {
                let attempt = current_attempt_mut(state)?;
                if attempt.state.is_terminal() {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
                attempt.started_at.get_or_insert_with(|| now.clone());
                attempt.edge_counts_to_reset.clear();
                if let Some(diagnostic) = commit.diagnostic {
                    let code = match diagnostic {
                        CoordinationDiagnostic::TransitionCapacityExceeded => {
                            DiagnosticCodeV1::TransitionCapacityExceeded
                        }
                    };
                    settle_interrupted_attempt(
                        attempt,
                        InterruptionCauseV1::ExecutorFault,
                        true,
                        settlement_snapshot.clone(),
                    )?;
                    append_diagnostic(state, attempt_number, code)?;
                    return Ok(());
                }
            }
            if let Some(walk) = &mut state.stage_walk {
                let attempt = state
                    .attempts
                    .last()
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
                for action in &commit.actions {
                    if action.kind == CommittedActionKind::StartStep
                        && let Some(id) = &action.step
                        && attempt
                            .progress
                            .steps
                            .iter()
                            .any(|step| step.id == *id && step.started_at.is_none())
                    {
                        walk.start(id, attempt_number);
                    }
                }
            }
            let local_run_id = state.local_run_id.clone();
            let revalidated_points = revalidated_workspace_points(state);
            let attempt = current_attempt_mut(state)?;
            if commit.occurrence_accepted {
                attempt.progress.accepted_occurrence_ordinal = commit.occurrence_ordinal.get();
            }
            attempt.progress.last_transition_sequence = commit.state.last_transition_sequence.get();
            update_step_progress(attempt, &commit.state, finalizers, &retained_outputs, &now)?;
            update_invocation_ledger(self, attempt, commit, diagnostics, accounting, &now)?;
            update_recovery_progress(
                &mut attempt.progress.steps,
                &attempt.progress.invocations,
                &commit.state.steps,
            )?;
            workspace_writers.record_successes(&local_run_id, attempt);
            for step in &mut attempt.progress.steps {
                if step.state == AttemptStepStateV1::Inherited && step.point.is_none() {
                    step.point = revalidated_points.get(&step.id).cloned();
                }
            }
            attempt.progress.outstanding_actions =
                outstanding_actions(attempt, &commit.state.steps)?;
            for requested in &commit.actions {
                if !matches!(requested.kind, CommittedActionKind::FinishRun)
                    && !attempt.progress.outstanding_actions.iter().any(|action| {
                        action.action_id == requested.id.transition_sequence.get()
                            && action.step_id == requested.step
                            && action.node_role
                                == requested
                                    .step
                                    .as_deref()
                                    .and_then(|id| attempt_node_role(attempt, id))
                    })
                {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
            }
            for event in &commit.events {
                if let super::runtime::TransitionEvent::CancellationAccepted {
                    reason,
                    deadline,
                    ..
                } = event
                {
                    attempt.cancellation = Some(AttemptCancellationV1 {
                        reason: cancellation_reason(*reason),
                        requested_at: now.clone(),
                        force_stop_deadline: timestamp(deadline.deadline_utc())?,
                        workflow_confirmed: false,
                    });
                }
            }
            attempt.state = attempt_state_of(&commit.state.workflow);
            // A continued attempt keeps the edge it took, so a run whose next attempt never
            // began continues from it.
            if let WorkflowState::Continued { edge } = &commit.state.workflow {
                attempt.taken_edge = Some(edge.clone().into());
            }
            if attempt.state.is_terminal() {
                attempt.settled_at = Some(now);
                attempt.settlement_snapshot = settlement_snapshot.clone();
                attempt.progress.outstanding_actions.clear();
                attempt.result = AttemptResultV1::NotPublished {
                    reason: ResultAbsentReasonV1::PublicationPending,
                };
                if let Some(cancellation) = &mut attempt.cancellation
                    && matches!(attempt.state, AttemptStateV1::Cancelled)
                {
                    cancellation.workflow_confirmed = true;
                }
            }
            if !commit.occurrence_accepted {
                let attempt_number = attempt.attempt_number;
                append_diagnostic(state, attempt_number, DiagnosticCodeV1::StaleOccurrence)?;
            }
            Ok(())
        })
    }

    fn update(
        &self,
        mutate: impl FnOnce(&mut LocalRunStateV2) -> Result<(), LocalRunDirectoryError>,
    ) -> Result<(), LocalRunDirectoryError> {
        self.update_with_observer(mutate, &mut NoopStateCommitObserver)
    }

    fn update_with_observer(
        &self,
        mutate: impl FnOnce(&mut LocalRunStateV2) -> Result<(), LocalRunDirectoryError>,
        observer: &mut impl StateCommitObserver,
    ) -> Result<(), LocalRunDirectoryError> {
        let mut current = lock_state(&self.current)?;
        // The exclusive run lock and this mutex serialize writers. Disk is decoded
        // when ownership is acquired, not on every commit.
        let mut next = current.clone();
        mutate(&mut next)?;
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        validate_state(&next)?;
        replace_state(&self.root, &self.private, &mut current, next, observer)
    }
}

/// The entry to keep for `step`, which starts in `attempt` without entering the shared root
/// anew: the one recorded at its latest earlier start, `None` inside when that start
/// recorded none. A child continued in another root was rebuilt there to the step's entry,
/// so the outer `None` leaves that start to be observed as any other.
impl DurableProcessGuardStore for StateStore {
    fn register(
        &self,
        step: &str,
        action_id: u64,
        identity: &AuthenticatedProcessGroup,
    ) -> Result<String, ProcessGuardStoreError> {
        let guard_id = generate_uuid().map_err(|_| ProcessGuardStoreError)?;
        let invocation = ActionId {
            transition_sequence: super::runtime::TransitionSequence(action_id),
        };
        self.update(|state| {
            let attempt = current_attempt_mut(state)?;
            let registered_action = attempt
                .progress
                .outstanding_actions
                .iter()
                .find(|action| {
                    action.action_id == action_id
                        && (matches!(
                            action.kind,
                            OutstandingActionKindV1::StartStep
                                | OutstandingActionKindV1::StartRecoveryHandler
                        ) || (action.kind == OutstandingActionKindV1::CaptureOutputs
                            && invocation.is_workspace_checkpoint()))
                        && action.step_id.as_deref() == Some(step)
                })
                .and_then(|action| action.node_role)
                .ok_or(LocalRunDirectoryError::StateConflict)?;
            if attempt
                .process_guards
                .iter()
                .any(|guard| guard.action_id == action_id || guard.guard_id == guard_id)
            {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            attempt.process_guards.push(ProcessGuardV1 {
                guard_id: guard_id.clone(),
                action_id,
                step_id: step.to_owned(),
                node_role: registered_action,
                state: ProcessGuardStateV1::Prepared,
                execution_host: attempt.owner.execution_host.clone(),
                process_group_id: i64::from(identity.process_group().as_raw_pid()),
                liveness: ProcessLivenessV1 {
                    kind: ProcessLivenessKindV1::LeaderStartIdentity,
                    value: identity.leader_start_identity().to_owned(),
                },
            });
            Ok(())
        })
        .map_err(|_| ProcessGuardStoreError)?;
        Ok(guard_id)
    }

    fn mark_released(&self, _guard_id: &str) -> Result<(), ProcessGuardStoreError> {
        // Prepared was durably committed before continuation. Until quiescence,
        // recovery treats it exactly like released: the child may have run.
        // The quiesced commit folds both later transitions into one write.
        Ok(())
    }

    fn mark_quiesced(&self, guard_id: &str) -> Result<(), ProcessGuardStoreError> {
        self.update(|state| {
            let guard = current_attempt_mut(state)?
                .process_guards
                .iter_mut()
                .find(|guard| guard.guard_id == guard_id)
                .ok_or(LocalRunDirectoryError::StateConflict)?;
            guard.state = ProcessGuardStateV1::Quiesced;
            Ok(())
        })
        .map_err(|_| ProcessGuardStoreError)
    }
}

fn lock_state(
    state: &Mutex<LocalRunStateV2>,
) -> Result<MutexGuard<'_, LocalRunStateV2>, LocalRunDirectoryError> {
    state
        .lock()
        .map_err(|_| LocalRunDirectoryError::StateConflict)
}

trait InitialPublicationObserver {
    fn published(&mut self, _path: &Path, _lock: &File) -> Result<(), LocalRunDirectoryError> {
        Ok(())
    }
}

struct NoopInitialPublicationObserver;

impl InitialPublicationObserver for NoopInitialPublicationObserver {}

fn create_with_observer(
    requested: &Path,
    admitted: &AdmittedWorkflow,
    record: Option<&WorkflowRunRecord>,
    retain_workspace_source: bool,
    observer: &mut impl InitialPublicationObserver,
) -> Result<InitialLocalRun, LocalRunDirectoryError> {
    let published = publish_run_directory(
        requested,
        admitted,
        record,
        || Some(capture_initial_git_baseline(admitted)),
        |staging| {
            mkdir(staging.attempts, INITIAL_ATTEMPT_DIRECTORY)?;
            let attempt_directory = open_directory_at(staging.attempts, INITIAL_ATTEMPT_DIRECTORY)?;
            let state = initial_state(
                admitted,
                staging.run,
                staging.run.local_run_id.clone(),
                staging.run.created_at.clone(),
            )?;
            bind_attempt_checkout(staging.private, current_attempt(&state)?, admitted)?;
            if retain_workspace_source {
                let child = record.is_some_and(|record| record.parent.is_some());
                workspace_replay::retain_source(
                    staging.root,
                    staging.private,
                    admitted,
                    child,
                    current_attempt(&state)?,
                )?;
            }
            Ok(StagedRunContent {
                state,
                children: false,
                controls: false,
                events: false,
                wait: false,
                kept: attempt_directory,
            })
        },
        observer,
    )?;
    let root = Arc::new(published.root);
    let private = Arc::new(published.private);
    let state = Arc::new(StateStore {
        root: Arc::clone(&root),
        private,
        current: Mutex::new(published.state),
        pending_recovery_invocations: Mutex::new(BTreeMap::new()),
    });
    let private_directory = published.normalized.join(PRIVATE_DIRECTORY);
    let result_directory = published
        .normalized
        .join(ATTEMPTS_DIRECTORY)
        .join(INITIAL_ATTEMPT_DIRECTORY)
        .join("result");
    Ok(LocalAttemptOwner {
        normalized: published.normalized,
        lock: Some(published.lock),
        private_directory,
        attempt_directory: published.kept,
        result_directory,
        attempt_number: INITIAL_ATTEMPT_NUMBER,
        finalizers: Arc::from(fresh_finalizer_progress(admitted)?),
        workspace_writers: Arc::new(WorkspacePointWriters::from_admitted(admitted)),
        state,
        resumed_wait: None,
        workspace_replay_after: BTreeMap::new(),
        completed_edge_exit: None,
        replayed_ordinary_failure: None,
    })
}

/// The staging handles and the `local-run.json` a run's own content is staged against.
struct RunStaging<'a> {
    root: &'a OwnedFd,
    attempts: &'a OwnedFd,
    private: &'a OwnedFd,
    run: &'a LocalRunV1,
}

/// What one kind of run stages beyond the shared layout: its `state.json`, whether it holds
/// `children/`, `controls/`, `events/` and a root `wait.json`, and what its creator keeps.
struct StagedRunContent<Kept> {
    state: LocalRunStateV2,
    children: bool,
    controls: bool,
    events: bool,
    wait: bool,
    kept: Kept,
}

/// A run directory `publish_run_directory` published, its lock still held.
struct PublishedRunDirectory<Kept> {
    normalized: PathBuf,
    root: OwnedFd,
    private: OwnedFd,
    lock: File,
    state: LocalRunStateV2,
    kept: Kept,
}

/// Stages a run directory under a sibling `.run-*` root and publishes it with one no-replace
/// rename, so it appears complete or not at all: `run.lock` held, `workflow/` retained from
/// `admitted`, `attempts/`, `.private/`, `local-run.json` with `git_baseline`'s answer,
/// `run.json` when `record` is given, then what `stage` writes and the `state.json` it
/// answers, the whole verified before the rename. `create` stages a first attempt and
/// `create_successor` imports a predecessor's.
fn publish_run_directory<Kept>(
    requested: &Path,
    admitted: &AdmittedWorkflow,
    record: Option<&WorkflowRunRecord>,
    git_baseline: impl FnOnce() -> Option<GitBaselineV1>,
    stage: impl FnOnce(RunStaging<'_>) -> Result<StagedRunContent<Kept>, LocalRunDirectoryError>,
    observer: &mut impl InitialPublicationObserver,
) -> Result<PublishedRunDirectory<Kept>, LocalRunDirectoryError> {
    if record.is_some_and(|record| !record.is_valid()) {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    let target = RunDirectoryTarget::validate(requested, admitted)?;
    let (staging_name, staging_root) =
        create_staging_root(&target.parent, ".run", STAGING_ATTEMPTS)
            .map_err(|()| LocalRunDirectoryError::StagingUnavailable)?;
    let mut staging = InitialStaging {
        parent: &target.parent,
        name: staging_name,
        root: staging_root,
        committed: false,
    };
    let run_staging = create_run_staging(&staging.root, &target.suffix)?;

    let lock = create_file(&run_staging, LOCK_FILE, Mode::RUSR | Mode::WUSR)?;
    fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive)
        .map_err(|source| file_error(&run_staging, LOCK_FILE, "lock", source))?;

    mkdir(&run_staging, WORKFLOW_DIRECTORY)?;
    let workflow_directory = open_directory_at(&run_staging, WORKFLOW_DIRECTORY)?;
    mkdir(&workflow_directory, WORKFLOW_FILES_DIRECTORY)?;
    let workflow_files = open_directory_at(&workflow_directory, WORKFLOW_FILES_DIRECTORY)?;
    mkdir(&run_staging, ATTEMPTS_DIRECTORY)?;
    let attempts = open_directory_at(&run_staging, ATTEMPTS_DIRECTORY)?;
    mkdir(&run_staging, PRIVATE_DIRECTORY)?;
    let private = open_directory_at(&run_staging, PRIVATE_DIRECTORY)?;

    let mut manifest = retain_execution_specification(&workflow_files, admitted)?;
    manifest.tree = admitted
        .tree()
        .map(|tree| retain_tree_copy(&workflow_directory, tree))
        .transpose()?;
    let manifest_bytes = encode_json(&manifest)?;
    write_new_immutable_file(&workflow_directory, WORKFLOW_MANIFEST_FILE, &manifest_bytes)?;

    let run = LocalRunV1 {
        schema_version: 1,
        local_run_id: generate_uuid()?,
        created_at: timestamp(useful_support::utc_now())?,
        workflow_digest: admitted_workflow_digest(admitted),
        workflow_manifest_digest: DigestV1::sha256(&manifest_bytes),
        git_baseline: git_baseline(),
    };
    validate_run(&run)?;
    let run_bytes = encode_json(&run)?;
    write_new_immutable_file(&run_staging, LOCAL_RUN_FILE, &run_bytes)?;
    if let Some(record) = record {
        // Rewritten as attempts start and settle, so not immutable.
        tree_copy::write_new_file_with_final_mode(
            &run_staging,
            RUN_RECORD_FILE,
            &encode_json(record)?,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(file_operation_error)?;
    }

    let content = stage(RunStaging {
        root: &run_staging,
        attempts: &attempts,
        private: &private,
        run: &run,
    })?;
    validate_state(&content.state)?;
    let state_bytes = encode_json(&content.state)?;
    decode_state(&state_bytes)?;
    write_new_state_file(&run_staging, &state_bytes)?;
    sync_directory(&workflow_files)?;
    sync_directory(&workflow_directory)?;
    sync_directory(&attempts)?;
    sync_directory(&private)?;
    sync_directory(&run_staging)?;
    sync_directory(&staging.root)?;
    verify_initial_staging(&run_staging, &run, &content, record)?;
    let retained_root =
        dup(&run_staging).map_err(|_| LocalRunDirectoryError::PublicationUnavailable)?;

    target.verify_parent_and_absence()?;
    renameat_with(
        &target.parent,
        staging.name.as_ref(),
        &target.parent,
        &target.name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|failure| match failure {
        Errno::EXIST | Errno::NOTEMPTY => LocalRunDirectoryError::DestinationExists,
        _ => LocalRunDirectoryError::PublicationUnavailable,
    })?;
    staging.committed = true;
    // Process-termination recovery relies on atomic visibility, not host-power-loss
    // durability; a post-rename directory sync cannot revoke the published commit.
    let _ = sync_directory(&target.parent);
    observer.published(&target.normalized, &lock)?;
    Ok(PublishedRunDirectory {
        normalized: target.normalized,
        root: retained_root,
        private,
        lock,
        state: content.state,
        kept: content.kept,
    })
}

/// Stages a successor's import of the waiting run `predecessor` holds: its `attempts/` copied
/// entire, its root `workflow/` copied under the first attempt that ran under it, its
/// `controls/` and `events/` copied when present, its root `wait.json` copied when `wait` carries
/// it, and its durable child records copied with the stage children relinked to `successor_id`.
/// The state of its attempts is re-located and marked imported from `predecessor_id` under a fresh
/// state identity.
fn stage_successor_import(
    predecessor: &PendingLocalContinuation,
    predecessor_id: &str,
    successor_id: &str,
    wait: bool,
    staging: &RunStaging<'_>,
) -> Result<StagedRunContent<()>, LocalRunDirectoryError> {
    copy_directory_contents(
        &open_directory_at(&predecessor.root, ATTEMPTS_DIRECTORY)?,
        staging.attempts,
    )?;
    let (attempts, holder) =
        relocate_run_definitions(&predecessor.run, &predecessor.state, predecessor_id)?;
    if let Some(holder) = holder {
        let name = attempt_directory_name(holder).ok_or(LocalRunDirectoryError::StateInvalid)?;
        let attempt = open_directory_at(staging.attempts, &name)?;
        copy_entry(&predecessor.root, WORKFLOW_DIRECTORY, &attempt)?;
        sync_directory(&attempt)?;
    }
    let copy_if_present = |name| {
        read_if_present(&predecessor.root, name, |root| {
            copy_entry(root, name, staging.root)
        })
        .map(|copied| copied.is_some())
    };
    let controls = copy_if_present(CONTROLS_DIRECTORY)?;
    let events = copy_if_present(EVENTS_DIRECTORY)?;
    if wait {
        copy_entry(&predecessor.root, WAIT_RECORD_FILE, staging.root)?;
    }
    let children = portable_record::stage_successor_children(
        &predecessor.root,
        staging.root,
        predecessor_id,
        successor_id,
    )
    .map_err(|source| LocalRunDirectoryError::SuccessorChildImport(Box::new(source)))?;
    Ok(StagedRunContent {
        state: LocalRunStateV2 {
            schema_version: 2,
            stage_walk: predecessor
                .state
                .stage_walk
                .as_ref()
                .map(StageWalk::imported),
            local_run_id: staging.run.local_run_id.clone(),
            revision: 1,
            current_attempt_number: predecessor.state.current_attempt_number,
            attempts,
            diagnostics: predecessor.state.diagnostics.clone(),
        },
        children,
        controls,
        events,
        wait,
        kept: (),
    })
}

/// The predecessor's attempts as a successor imports them, each marked imported from
/// `predecessor_id` unless it already carries the mark of the run it was recorded under, and
/// the first attempt that ran under the predecessor's own definition: that attempt's
/// definition is re-located to `attempt` itself, where the successor keeps the predecessor's
/// `workflow/`, and each later one that ran under it to `prior_attempt` naming it, both with
/// the predecessor's digests. An attempt that ran under a replacement keeps its own locator.
fn relocate_run_definitions(
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    predecessor_id: &str,
) -> Result<(Vec<LocalAttemptV1>, Option<u64>), LocalRunDirectoryError> {
    let mut holder = None;
    let mut attempts = Vec::with_capacity(state.attempts.len());
    for attempt in &state.attempts {
        let mut imported = attempt.clone();
        if resolved_attempt_definition(run, state, attempt)?.locator
            == AttemptDefinitionLocatorV1::Run
        {
            let attempt_number = *holder.get_or_insert(attempt.attempt_number);
            imported.definition = Some(AttemptDefinitionV1 {
                locator: if attempt_number == attempt.attempt_number {
                    AttemptDefinitionLocatorV1::Attempt { attempt_number }
                } else {
                    AttemptDefinitionLocatorV1::PriorAttempt { attempt_number }
                },
                ..attempt_definition_for_run(run)
            });
        }
        imported.imported.get_or_insert_with(|| ImportedAttemptV1 {
            run: predecessor_id.to_owned(),
        });
        attempts.push(imported);
    }
    Ok((attempts, holder))
}

/// Copies every entry of `from` into the directory `to` as `copy_entry` copies one, then
/// syncs `to`.
fn copy_directory_contents(from: &OwnedFd, to: &OwnedFd) -> Result<(), LocalRunDirectoryError> {
    for name in directory_entries(from)? {
        let name = std::str::from_utf8(&name).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        copy_entry(from, name, to)?;
    }
    sync_directory(to)
}

/// Copies the entry `name` of `from` into `to` under the same name and mode: a regular file's
/// bytes, or a directory and everything under it, its mode set once its contents are written,
/// since a read-only directory refuses new entries. Any other kind of entry is
/// `StateInvalid`.
fn copy_entry(from: &OwnedFd, name: &str, to: &OwnedFd) -> Result<(), LocalRunDirectoryError> {
    let stat = statat(from, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|source| file_error(from, name, "stat", source))?;
    let mode = Mode::from_raw_mode(stat.st_mode);
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Directory => {
            mkdir(to, name)?;
            let source = open_directory_at(from, name)?;
            let copy = open_directory_at(to, name)?;
            copy_directory_contents(&source, &copy)?;
            fchmod(&copy, mode)
                .map_err(|source| file_error(to, name, "set permissions", source))?;
            sync_directory(&copy)
        }
        FileType::RegularFile => {
            let source = openat(
                from,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|source| file_error(from, name, "open", source))?;
            copy_run_file(source, to, name, mode)
        }
        _ => Err(LocalRunDirectoryError::StateInvalid),
    }
}

fn copy_run_file(
    mut source: File,
    to: &OwnedFd,
    name: &str,
    mode: Mode,
) -> Result<(), LocalRunDirectoryError> {
    let mut copy = create_file(to, name, Mode::RUSR | Mode::WUSR)?;
    io::copy(&mut source, &mut copy)
        .and_then(|_| copy.sync_all())
        .map_err(|source| file_error(to, name, "copy", source))?;
    fchmod(&copy, mode).map_err(|source| file_error(to, name, "set permissions", source))?;
    copy.sync_all()
        .map_err(|source| file_error(to, name, "sync", source))
}

/// Creates the child run directory `children/<step>/<NNNNNN>/`, or for fan-out element
/// `item` `children/<step>/<n>/<NNNNNN>/`, under `parent`'s run directory with the next
/// ordinal there, as `create_with_record` creates a run: the tests' entry point to what
/// `ChildRunParent::create_child` does for the CLI's dispatcher. `admitted` is the child's
/// admission from the parent's tree copy, so the child's `workflow/tree/` is written from
/// the pinned bytes with the parent's digest; `record` is `WorkflowRunRecord::child_of` the
/// parent's record for `step` and `item`. A record that does not descend from the parent's
/// `run.json` for `step` and `item`, or whose tree is not the admitted one, is refused
/// before anything is written.
#[cfg(test)]
pub(crate) fn create_child(
    parent: &LocalAttemptOwner,
    step: &str,
    item: Option<u64>,
    admitted: &AdmittedWorkflow,
    record: &WorkflowRunRecord,
) -> Result<InitialLocalRun, LocalRunDirectoryError> {
    create_child_under(
        &parent.state.root,
        &parent.normalized,
        step,
        item,
        admitted,
        record,
        false,
    )
}

/// What a running parent attempt lends the child runs its `workflow` steps start: its
/// run directory and record, without the attempt's ownership, so a dispatcher can
/// create `children/<step>/<NNNNNN>/` while the attempt runs.
#[derive(Clone)]
pub struct ChildRunParent {
    state: Arc<StateStore>,
    attempt_number: u64,
    root: Arc<OwnedFd>,
    normalized: PathBuf,
    record: WorkflowRunRecord,
}

impl ChildRunParent {
    /// The directory in which this parent records its run and creates its children.
    pub fn run_directory(&self) -> &Path {
        &self.normalized
    }

    /// The parent's `run.json`, which a child's record descends from.
    pub fn record(&self) -> &WorkflowRunRecord {
        &self.record
    }

    /// `create_child` under this parent: the child of `step`, or of its fan-out element
    /// `item`, counted from 1. A local child can record a reproducible empty start.
    pub fn create_child(
        &self,
        step: &str,
        item: Option<u64>,
        admitted: &AdmittedWorkflow,
        record: &WorkflowRunRecord,
        retain_workspace_source: bool,
    ) -> Result<InitialLocalRun, LocalRunDirectoryError> {
        create_child_under(
            &self.root,
            &self.normalized,
            step,
            item,
            admitted,
            record,
            retain_workspace_source,
        )
    }

    /// Whether a withdrawal recorded for this run is pending, read under the run lock its
    /// attempt holds.
    pub fn withdrawal_pending(&self) -> Result<bool, LocalRunDirectoryError> {
        read_withdrawal_pending(&self.normalized, &self.root)
    }

    /// Rewrites this run's `run.json` `position` to `position`, under the run lock its
    /// attempt holds: a root's to the full path of the stage its nested run is about to
    /// create, `[<step>, <nested>]` or `[<step>, {"item": n}, <nested>]`. A position that
    /// is not a step path is `StateInvalid` and changes nothing.
    pub fn rewrite_position(&self, position: Vec<Value>) -> Result<(), LocalRunDirectoryError> {
        let valid = position
            .first()
            .and_then(Value::as_str)
            .is_some_and(super::schema_common::is_identifier)
            && position.iter().all(super::run_record::is_position_element);
        if !valid {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        rewrite_run_record(&self.root, |record| {
            record.position = position;
            Ok(())
        })
    }
}

impl LocalAttemptOwner {
    /// The handle a child-run dispatcher creates this run's children through; a run that
    /// holds no `run.json` has none.
    pub fn child_run_parent(&self) -> Result<ChildRunParent, LocalRunDirectoryError> {
        Ok(ChildRunParent {
            state: Arc::clone(&self.state),
            attempt_number: self.attempt_number,
            root: Arc::clone(&self.state.root),
            normalized: self.normalized.clone(),
            record: read_run_record(&self.state.root)?,
        })
    }

    /// Whether a withdrawal recorded for this run is pending, read under the run lock this
    /// attempt holds, whether or not the run has `workflow` steps.
    pub fn withdrawal_pending(&self) -> Result<bool, LocalRunDirectoryError> {
        read_withdrawal_pending(&self.normalized, &self.state.root)
    }

    /// Takes the run's controls lock (`ControlsLock`) for the attempt's last read of the
    /// withdrawals, waiting while a withdrawal holds it; it is held until the returned value
    /// is dropped, after the run lock is released.
    pub fn lock_controls(&self) -> Result<ControlsLock, LocalRunDirectoryError> {
        ControlsLock::take(&self.state.root)
    }

    /// Spends the withdrawals recorded before this settled attempt ends the run, honored or
    /// not: when one naming no wait is later than its `settledAt`
    /// (`withdrawn_after_settlement`), that is taken again now, so every withdrawal recorded
    /// before it reads spent to the next attempt (`withdrawal_pending_in`). Called under the
    /// controls lock after the attempt's last read, so a withdrawal appended after it finds the
    /// run released. An unsettled attempt, one no withdrawal is later than and unreadable
    /// controls leave the state as it is.
    pub fn spend_withdrawals(&self) -> Result<(), LocalRunDirectoryError> {
        spend_withdrawals_in(&self.normalized, &self.state)
    }

    /// Removes the run's root `wait.json` this attempt wrote with `record_wait`, when present,
    /// for an attempt that ends `withdrawn` after writing it. The attempt's copy stays as
    /// history.
    pub fn remove_wait_record(&self) -> Result<(), LocalRunDirectoryError> {
        remove_root_wait_record(&self.state.root)
    }
}

/// Creates the child as `create_child` describes. Before the child's directory exists it
/// rewrites the parent's `run.json` `position` to `[<step>]`, or `[<step>, {"item": n}]` for
/// a fan-out element, so the position never trails a child that exists; the parent attempt
/// holds the run lock, which serializes the rewrite as it does `count_run_record_edge`.
fn create_child_under(
    parent_root: &OwnedFd,
    parent_directory: &Path,
    step: &str,
    item: Option<u64>,
    admitted: &AdmittedWorkflow,
    record: &WorkflowRunRecord,
    retain_workspace_source: bool,
) -> Result<InitialLocalRun, LocalRunDirectoryError> {
    let parent_record = read_run_record(parent_root)?;
    let tree = admitted
        .tree()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let admitted_tree = format!(
        "{}:{}",
        tree.digest().algorithm.as_str(),
        tree.digest().value
    );
    let descends = record.parent.as_ref().is_some_and(|named| {
        named.run == parent_record.id && named.step == step && named.item == item
    }) && record.definition == parent_record.definition
        && record.revision == parent_record.revision
        && record.owner == parent_record.owner
        && record.tree == parent_record.tree
        && record.tree == admitted_tree;
    let element = item
        .map(|item| attempt_directory_name(item).ok_or(LocalRunDirectoryError::StateInvalid))
        .transpose()?;
    if !descends || !record.is_valid() {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    let position = std::iter::once(Value::String(step.to_owned()))
        .chain(item.map(super::run_record::item_position_element))
        .collect::<Vec<_>>();
    rewrite_run_record(parent_root, |record| {
        record.position = position;
        Ok(())
    })?;
    let mut child_directory = parent_directory.join(CHILDREN_DIRECTORY).join(step);
    let mut directory = create_or_open_directory(parent_root, CHILDREN_DIRECTORY)
        .and_then(|children| create_or_open_directory(&children, step))?;
    if let Some(element) = element {
        directory = create_or_open_directory(&directory, &element)?;
        child_directory.push(element);
    }
    let name = attempt_directory_name(next_ordinal_in(&directory)?)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let requested = child_directory.join(name);
    if retain_workspace_source {
        InitialLocalRun::create_with_workspace_source(&requested, admitted, Some(record))
    } else {
        InitialLocalRun::create_with_record(&requested, admitted, Some(record))
    }
}

/// The ordinal `create_child` gives `step`'s next child run: one past the highest ordinal
/// under `children/<step>/`, read from the directory rather than kept in a counter, so
/// `1` before the step has run. The tests' view of `next_ordinal_in`.
#[cfg(test)]
pub(crate) fn next_child_ordinal(
    parent: &LocalAttemptOwner,
    step: &str,
) -> Result<u64, LocalRunDirectoryError> {
    if !super::schema_common::is_identifier(step) {
        return Err(LocalRunDirectoryError::InvalidPath);
    }
    let Some(children) = open_optional_directory(&parent.state.root, CHILDREN_DIRECTORY)? else {
        return Ok(1);
    };
    match open_optional_directory(&children, step)? {
        Some(step_directory) => next_ordinal_in(&step_directory),
        None => Ok(1),
    }
}

/// One past the highest six-digit ordinal entry, ignoring anything else, such as the
/// staging root an interrupted creation left.
fn next_ordinal_in(directory: &OwnedFd) -> Result<u64, LocalRunDirectoryError> {
    ordinals_in(directory)?
        .last()
        .copied()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(LocalRunDirectoryError::StateInvalid)
}

/// The six-digit ordinal entries of `directory` in ascending order, ignoring anything else.
fn ordinals_in(directory: &OwnedFd) -> Result<Vec<u64>, LocalRunDirectoryError> {
    let mut ordinals = directory_entries(directory)?
        .iter()
        .filter_map(|name| {
            let name = std::str::from_utf8(name).ok()?;
            let ordinal = name
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| name.parse::<u64>().ok())??;
            (attempt_directory_name(ordinal).as_deref() == Some(name)).then_some(ordinal)
        })
        .collect::<Vec<_>>();
    ordinals.sort_unstable();
    Ok(ordinals)
}

/// One six-digit entry of `children/<step>/`: a plain child run, which holds `run.json`,
/// as what was read of it, or the directory of a fan-out element's child runs, which does
/// not.
enum StepChildEntry<T> {
    Child(T),
    Element(OwnedFd),
}

/// The entries of `children/<step>/` in ordinal order with their names, `read` giving what
/// a child run's entry holds.
fn step_child_entries<T>(
    step_directory: &OwnedFd,
    read: impl Fn(&OwnedFd) -> Result<T, LocalRunDirectoryError>,
) -> Result<Vec<(u64, String, StepChildEntry<T>)>, LocalRunDirectoryError> {
    ordinals_in(step_directory)?
        .into_iter()
        .map(|ordinal| {
            let name =
                attempt_directory_name(ordinal).ok_or(LocalRunDirectoryError::StateInvalid)?;
            let entry = open_directory_at(step_directory, &name)?;
            let entry = match read_if_present(&entry, RUN_RECORD_FILE, &read)? {
                Some(child) => StepChildEntry::Child(child),
                None => StepChildEntry::Element(entry),
            };
            Ok((ordinal, name, entry))
        })
        .collect()
}

/// The highest-ordinal child run in `directory`, its name and record, or `None` when it
/// holds none.
fn latest_child_in(
    directory: &OwnedFd,
) -> Result<Option<(String, WorkflowRunRecord)>, LocalRunDirectoryError> {
    let Some(ordinal) = ordinals_in(directory)?.last().copied() else {
        return Ok(None);
    };
    let name = attempt_directory_name(ordinal).ok_or(LocalRunDirectoryError::StateInvalid)?;
    let record = read_run_record(&open_directory_at(directory, &name)?)?;
    Ok(Some((name, record)))
}

fn open_optional_directory(
    parent: &OwnedFd,
    name: &str,
) -> Result<Option<OwnedFd>, LocalRunDirectoryError> {
    read_if_present(parent, name, |parent| open_directory_at(parent, name))
}

/// `read(parent)` when `name` exists in `parent` and `None` when it does not; a `stat`
/// failing otherwise is the file's error.
fn read_if_present<T>(
    parent: &OwnedFd,
    name: &str,
    read: impl FnOnce(&OwnedFd) -> Result<T, LocalRunDirectoryError>,
) -> Result<Option<T>, LocalRunDirectoryError> {
    match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => read(parent).map(Some),
        Err(Errno::NOENT) => Ok(None),
        Err(source) => Err(file_error(parent, name, "stat", source)),
    }
}

struct RunDirectoryTarget {
    supplied_parent: PathBuf,
    parent: OwnedFd,
    name: OsString,
    suffix: Vec<OsString>,
    normalized: PathBuf,
    execution_root: AdmittedExecutionRoot,
}

impl RunDirectoryTarget {
    fn validate(
        requested: &Path,
        admitted: &AdmittedWorkflow,
    ) -> Result<Self, LocalRunDirectoryError> {
        let requested = if requested.is_absolute() {
            requested.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|source| {
                    path_error(requested.to_owned(), "resolve run directory", source)
                })?
                .join(requested)
        };
        let (supplied_parent, suffix) = nearest_existing_parent(&requested)?;
        let canonical_parent = std::fs::canonicalize(&supplied_parent)
            .map_err(|source| path_error(supplied_parent.clone(), "resolve run parent", source))?;
        let parent = open_directory_path(&canonical_parent)
            .map_err(|source| path_error(canonical_parent.clone(), "open run parent", source))?;
        let name = suffix
            .first()
            .ok_or(LocalRunDirectoryError::DestinationExists)?
            .clone();
        ensure_absent(&parent, &name)?;
        let normalized = suffix
            .iter()
            .fold(canonical_parent, |path, component| path.join(component));
        if normalized.to_str().is_none() {
            return Err(LocalRunDirectoryError::InvalidPath);
        }
        // The tree copy's `programs` directories lead `PATH`, and a `PATH` entry cannot
        // contain `:`; refuse before anything is written.
        if admitted
            .tree()
            .is_some_and(|tree| !tree.programs().is_empty())
            && normalized.as_os_str().as_encoded_bytes().contains(&b':')
        {
            return Err(LocalRunDirectoryError::InvalidPath);
        }
        let execution_root = admitted.execution().root_identity().clone();
        if run_directory_overlaps_execution_root(
            &normalized,
            admitted.execution().root(),
            &execution_root,
            &parent,
        )? {
            return Err(LocalRunDirectoryError::ExecutionRootOverlap);
        }
        Ok(Self {
            supplied_parent,
            parent,
            name,
            suffix,
            normalized,
            execution_root,
        })
    }

    fn verify_parent_and_absence(&self) -> Result<(), LocalRunDirectoryError> {
        let rebound = std::fs::canonicalize(&self.supplied_parent)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?;
        let rebound =
            open_directory_path(&rebound).map_err(|_| LocalRunDirectoryError::ParentUnavailable)?;
        if !same_file(&self.parent, &rebound)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?
        {
            return Err(LocalRunDirectoryError::ParentUnavailable);
        }
        if run_directory_overlaps_execution_root(
            &self.normalized,
            self.execution_root.provenance_path(),
            &self.execution_root,
            &self.parent,
        )? {
            return Err(LocalRunDirectoryError::ExecutionRootOverlap);
        }
        ensure_absent(&self.parent, &self.name)
    }
}

fn nearest_existing_parent(
    requested: &Path,
) -> Result<(PathBuf, Vec<OsString>), LocalRunDirectoryError> {
    let mut candidate = requested.to_owned();
    let mut suffix = VecDeque::new();
    loop {
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) if suffix.is_empty() => {
                return Err(LocalRunDirectoryError::DestinationExists);
            }
            Ok(_) => break,
            Err(failure) if failure.kind() == io::ErrorKind::NotFound => {
                let component = candidate
                    .file_name()
                    .filter(|component| *component != "." && *component != "..")
                    .ok_or(LocalRunDirectoryError::InvalidPath)?;
                if component.to_str().is_none() {
                    return Err(LocalRunDirectoryError::InvalidPath);
                }
                suffix.push_front(component.to_owned());
                if !candidate.pop() {
                    return Err(LocalRunDirectoryError::ParentUnavailable);
                }
            }
            Err(_) => return Err(LocalRunDirectoryError::ParentUnavailable),
        }
    }
    if suffix.is_empty() {
        return Err(LocalRunDirectoryError::DestinationExists);
    }
    Ok((candidate, suffix.into_iter().collect()))
}

fn create_run_staging(
    staging_root: &OwnedFd,
    suffix: &[OsString],
) -> Result<OwnedFd, LocalRunDirectoryError> {
    let mut current = dup(staging_root).map_err(|_| LocalRunDirectoryError::StagingUnavailable)?;
    for component in suffix.iter().skip(1) {
        mkdir(&current, component)?;
        current = open_directory_at(&current, component)?;
    }
    Ok(current)
}

struct InitialStaging<'a> {
    parent: &'a OwnedFd,
    name: Arc<str>,
    root: OwnedFd,
    committed: bool,
}

impl Drop for InitialStaging<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = remove_staging_root(self.parent, &self.name, &self.root);
        }
    }
}

fn retain_execution_specification(
    files: &OwnedFd,
    admitted: &AdmittedWorkflow,
) -> Result<WorkflowManifestV1, LocalRunDirectoryError> {
    let source_root = admitted
        .workflow()
        .source
        .source_root
        .to_str()
        .ok_or(LocalRunDirectoryError::InvalidPath)?
        .to_owned();
    let mut ordinal = 0_u64;
    let mut source_files = Vec::with_capacity(admitted.workflow().source_closure.len());
    for (path, bytes) in &admitted.workflow().source_closure {
        ordinal = ordinal
            .checked_add(1)
            .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
        let file = retain_file(files, ordinal, bytes)?;
        source_files.push(ManifestSourceFileV1 {
            path: path.clone(),
            file,
        });
    }
    let mut inputs = BTreeMap::new();
    for (name, input) in admitted.inputs().values() {
        let retained = match input {
            ResolvedInput::Text(text) => {
                ordinal = ordinal
                    .checked_add(1)
                    .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
                ManifestInputV1::Text {
                    file: retain_file(files, ordinal, text.as_bytes())?,
                }
            }
            ResolvedInput::Json(json) => {
                ordinal = ordinal
                    .checked_add(1)
                    .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
                ManifestInputV1::Json {
                    file: retain_file(files, ordinal, json.source())?,
                }
            }
            ResolvedInput::File(value) => {
                ordinal = ordinal
                    .checked_add(1)
                    .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
                ManifestInputV1::File {
                    media_type: value.media_type().to_owned(),
                    file: retain_file(files, ordinal, value.bytes())?,
                }
            }
            ResolvedInput::Attachments(attachments) => {
                let mut items = Vec::with_capacity(attachments.len());
                for attachment in attachments.iter() {
                    ordinal = ordinal
                        .checked_add(1)
                        .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
                    items.push(ManifestAttachmentV1 {
                        media_type: attachment.media_type().to_owned(),
                        file: retain_file(files, ordinal, attachment.bytes())?,
                    });
                }
                ManifestInputV1::Attachments { items }
            }
        };
        inputs.insert(name.clone(), retained);
    }
    let agent_profile_replacement = admitted
        .workflow()
        .agent_profile_replacement
        .as_ref()
        .map(|replacement| {
            ordinal = ordinal
                .checked_add(1)
                .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
            retain_file(files, ordinal, replacement.document.bytes())
        })
        .transpose()?;
    let manifest = WorkflowManifestV1 {
        schema_version: 1,
        workflow_path: admitted.workflow().source.workflow_path.clone(),
        source_root,
        maximum_parallel_steps: admitted.execution().limits().maximum_parallel_steps().get(),
        source_files,
        inputs,
        agent_profile_replacement,
        tree: None,
        source_revision: admitted
            .execution()
            .source_revision()
            .map(ManifestSourceRevisionV1::recorded),
        run_actor: ManifestRunActorV1::recorded(admitted.execution().run_actor()),
    };
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Copies the admitted tree read-only under `workflow/tree/`, as
/// `tree_copy::write_tree_copy` writes it.
fn retain_tree_copy(
    workflow_directory: &OwnedFd,
    tree: &AdmittedTree,
) -> Result<ManifestTreeV1, LocalRunDirectoryError> {
    mkdir(workflow_directory, WORKFLOW_TREE_DIRECTORY)?;
    let copy = open_directory_at(workflow_directory, WORKFLOW_TREE_DIRECTORY)?;
    write_tree_copy(
        &copy,
        tree.files()
            .iter()
            .map(|(path, file)| (path.as_str(), file)),
        tree.programs(),
    )
    .map_err(|error| match error {
        TreeCopyError::Layout => LocalRunDirectoryError::SerializationUnavailable,
        TreeCopyError::File(error) => file_operation_error(error),
    })?;
    let record = ManifestTreeV1 {
        digest: DigestV1 {
            algorithm: tree.digest().algorithm.as_str().to_owned(),
            value: tree.digest().value.clone(),
        },
        relative_directory: WORKFLOW_TREE_DIRECTORY.to_owned(),
        programs: tree.programs().to_vec(),
        required_tools: tree.required_tools().to_vec(),
    };
    validate_manifest_tree(&record)?;
    Ok(record)
}

fn retain_file(
    directory: &OwnedFd,
    ordinal: u64,
    bytes: &[u8],
) -> Result<ManifestFileV1, LocalRunDirectoryError> {
    let name = retained_file_name(ordinal)?;
    write_new_immutable_file(directory, &name, bytes)?;
    Ok(ManifestFileV1 {
        ordinal,
        relative_file: format!("{WORKFLOW_FILES_DIRECTORY}/{name}"),
        size_bytes: u64::try_from(bytes.len())
            .map_err(|_| LocalRunDirectoryError::SerializationUnavailable)?,
        digest: DigestV1::sha256(bytes),
    })
}

fn capture_initial_git_baseline(admitted: &AdmittedWorkflow) -> GitBaselineV1 {
    let admitted_baseline = admitted.git_capture().map(GitCaptureContext::baseline);
    let baseline = admitted_baseline.map_or_else(
        || {
            GitCaptureContext::admit_local(
                admitted.execution(),
                &super::artifact::CaptureCancellation::default(),
            )
            .map(|context| context.baseline())
        },
        Ok,
    );
    match baseline {
        Ok(baseline) => GitBaselineV1::Available {
            object_format: baseline.object_format().as_str().to_owned(),
            commit_oid: baseline.commit_oid().to_owned(),
        },
        Err(failure) => GitBaselineV1::Unavailable {
            reason: git_baseline_unavailable_reason(failure),
        },
    }
}

const fn git_baseline_unavailable_reason(
    failure: GitWorkspaceAdmissionFailure,
) -> GitBaselineUnavailableReasonV1 {
    match failure {
        GitWorkspaceAdmissionFailure::Cancelled => GitBaselineUnavailableReasonV1::Cancelled,
        GitWorkspaceAdmissionFailure::ExecutionRootRebound => {
            GitBaselineUnavailableReasonV1::ExecutionRootRebound
        }
        GitWorkspaceAdmissionFailure::GitUnavailable => {
            GitBaselineUnavailableReasonV1::GitUnavailable
        }
        GitWorkspaceAdmissionFailure::GitTimedOut => GitBaselineUnavailableReasonV1::GitTimedOut,
        GitWorkspaceAdmissionFailure::GitOutputLimitExceeded => {
            GitBaselineUnavailableReasonV1::GitOutputLimitExceeded
        }
        GitWorkspaceAdmissionFailure::NotWorkTree => GitBaselineUnavailableReasonV1::NotWorkTree,
        GitWorkspaceAdmissionFailure::ExecutionRootNotWorkTreeRoot => {
            GitBaselineUnavailableReasonV1::ExecutionRootNotWorkTreeRoot
        }
        GitWorkspaceAdmissionFailure::UnsupportedObjectFormat => {
            GitBaselineUnavailableReasonV1::UnsupportedObjectFormat
        }
        GitWorkspaceAdmissionFailure::BaselineUnavailable => {
            GitBaselineUnavailableReasonV1::BaselineUnavailable
        }
        GitWorkspaceAdmissionFailure::InitialWorkspaceDirty => {
            GitBaselineUnavailableReasonV1::InitialWorkspaceDirty
        }
    }
}

/// The admitted workflow's content digest as the run's documents record it.
fn admitted_workflow_digest(admitted: &AdmittedWorkflow) -> DigestV1 {
    DigestV1 {
        algorithm: admitted
            .workflow()
            .content_digest
            .algorithm
            .as_str()
            .to_owned(),
        value: admitted.workflow().content_digest.value.clone(),
    }
}

fn attempt_definition_for_run(run: &LocalRunV1) -> AttemptDefinitionV1 {
    AttemptDefinitionV1 {
        digest: run.workflow_digest.clone(),
        manifest_digest: run.workflow_manifest_digest.clone(),
        locator: AttemptDefinitionLocatorV1::Run,
    }
}

fn initial_state(
    admitted: &AdmittedWorkflow,
    run: &LocalRunV1,
    local_run_id: String,
    created_at: String,
) -> Result<LocalRunStateV2, LocalRunDirectoryError> {
    let attempt = fresh_attempt(
        admitted,
        INITIAL_ATTEMPT_NUMBER,
        AttemptTriggerV1::Initial,
        None,
        attempt_definition_for_run(run),
        created_at,
    )?;
    Ok(LocalRunStateV2 {
        schema_version: 2,
        stage_walk: StageWalk::for_workflow(admitted.workflow()),
        local_run_id,
        revision: 1,
        current_attempt_number: INITIAL_ATTEMPT_NUMBER,
        attempts: vec![attempt],
        diagnostics: Vec::new(),
    })
}

type RetainedOutputSets = BTreeMap<(AttemptNodeRoleV1, String), Vec<RetainedOutputV1>>;

impl StateStore {
    fn retain_outputs<Deadline>(
        &self,
        runtime: &super::runtime::RuntimeState<
            StepFailureCause,
            super::value::CapturedValue,
            Deadline,
        >,
        finalizers: &[AttemptStepV1],
        artifacts: &ArtifactStaging,
    ) -> Result<RetainedOutputSets, LocalRunDirectoryError> {
        let (attempt_number, durable_state) = {
            let state = lock_state(&self.current)?;
            let attempt = current_attempt(&state)?;
            (attempt.attempt_number, state.clone())
        };
        let attempts = open_directory_at(&self.root, ATTEMPTS_DIRECTORY)?;
        let attempt_name =
            attempt_directory_name(attempt_number).ok_or(LocalRunDirectoryError::StateInvalid)?;
        let attempt = open_directory_at(&attempts, &attempt_name)?;
        let values = create_or_open_directory(&attempt, VALUES_DIRECTORY)?;
        let mut retained = BTreeMap::new();
        for (node, node_runtime) in &runtime.steps {
            let role = if finalizers.iter().any(|finalizer| finalizer.id == *node) {
                AttemptNodeRoleV1::Finalizer
            } else {
                AttemptNodeRoleV1::Step
            };
            let outputs = match &node_runtime.state {
                StepState::Succeeded { outputs } => outputs,
                StepState::Inherited {
                    disposition: super::runtime::InheritedDisposition::Succeeded,
                    outputs,
                    ..
                } => {
                    let descriptors = inherited_retained_outputs(
                        &durable_state,
                        attempt_number,
                        node,
                        outputs,
                        &runtime.output_producers,
                    )?;
                    retained.insert((role, node.clone()), descriptors);
                    continue;
                }
                StepState::Inherited {
                    disposition: super::runtime::InheritedDisposition::Skipped,
                    ..
                } => {
                    retained.insert((role, node.clone()), Vec::new());
                    continue;
                }
                _ => continue,
            };
            let role_directory = create_or_open_directory(&values, retained_role_name(role))?;
            let node_directory = create_or_open_directory(&role_directory, node)?;
            let mut descriptors = Vec::with_capacity(outputs.len());
            for (name, value) in outputs {
                descriptors.push(retain_output_value_with_producer(
                    artifacts,
                    &node_directory,
                    role,
                    node,
                    name,
                    value,
                    None,
                )?);
            }
            sync_directory(&node_directory)?;
            sync_directory(&role_directory)?;
            retained.insert((role, node.clone()), descriptors);
        }
        sync_directory(&values)?;
        sync_directory(&attempt)?;
        Ok(retained)
    }
}

fn inherited_retained_outputs<Output>(
    state: &LocalRunStateV2,
    current_attempt_number: u64,
    node: &str,
    outputs: &super::runtime::OutputSet<Output>,
    producers: &BTreeMap<(String, String), super::runtime::OutputProducer>,
) -> Result<Vec<RetainedOutputV1>, LocalRunDirectoryError> {
    let mut retained = Vec::with_capacity(outputs.len());
    for name in outputs.keys() {
        let producer = producers
            .get(&(node.to_owned(), name.clone()))
            .filter(|producer| {
                producer.node == node
                    && producer.output == *name
                    && producer.attempt_number < current_attempt_number
            })
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let source_attempt = state
            .attempts
            .iter()
            .find(|attempt| {
                attempt.attempt_number == producer.attempt_number
                    && attempt.attempt_id == producer.attempt_id
            })
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let source_step = source_attempt
            .progress
            .steps
            .iter()
            .find(|step| step.id == node && step.state == AttemptStepStateV1::Succeeded)
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let mut descriptor = source_step
            .outputs
            .iter()
            .flatten()
            .find(|output| output.name() == name)
            .cloned()
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        if descriptor
            .producer()
            .is_some_and(|retained_producer| retained_producer != producer)
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        descriptor.set_producer(producer.clone());
        retained.push(descriptor);
    }
    Ok(retained)
}

#[cfg(test)]
fn retain_output_value(
    artifacts: &ArtifactStaging,
    directory: &OwnedFd,
    role: AttemptNodeRoleV1,
    node: &str,
    name: &str,
    value: &super::value::CapturedValue,
) -> Result<RetainedOutputV1, LocalRunDirectoryError> {
    retain_output_value_with_producer(artifacts, directory, role, node, name, value, None)
}

fn retain_output_value_with_producer(
    artifacts: &ArtifactStaging,
    directory: &OwnedFd,
    role: AttemptNodeRoleV1,
    node: &str,
    name: &str,
    value: &super::value::CapturedValue,
    producer: Option<super::runtime::OutputProducer>,
) -> Result<RetainedOutputV1, LocalRunDirectoryError> {
    let relative_path = retained_value_relative_path(role, node, name);
    match value {
        super::value::CapturedValue::Text(text) => {
            let carrier = retain_bytes_carrier(
                directory,
                name,
                &relative_path,
                "text/plain; charset=utf-8",
                text.carrier(),
            )?;
            Ok(RetainedOutputV1::Text {
                name: name.to_owned(),
                producer,
                carrier,
            })
        }
        super::value::CapturedValue::Json(json) => {
            let carrier = retain_bytes_carrier(
                directory,
                name,
                &relative_path,
                "application/json",
                json.carrier(),
            )?;
            Ok(RetainedOutputV1::Json {
                name: name.to_owned(),
                producer,
                carrier,
            })
        }
        super::value::CapturedValue::File(file) => {
            if file.output_identity() != name {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            let carrier =
                retain_staged_carrier(artifacts, directory, name, &relative_path, file.carrier())?;
            Ok(RetainedOutputV1::File {
                name: name.to_owned(),
                producer,
                media_type: file.media_type().to_owned(),
                carrier,
            })
        }
        super::value::CapturedValue::GitBranch(branch) => {
            if branch.output_identity() != name {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            let metadata = branch.metadata();
            let carrier = branch
                .carrier()
                .map(|carrier| {
                    retain_staged_carrier(
                        artifacts,
                        directory,
                        name,
                        &relative_path,
                        carrier.staged(),
                    )
                })
                .transpose()?;
            Ok(RetainedOutputV1::GitBranch {
                name: name.to_owned(),
                producer,
                artifact_version: metadata.artifact_version(),
                object_format: metadata.object_format().as_str().to_owned(),
                base_oid: metadata.base_oid().to_owned(),
                head_oid: metadata.head_oid().to_owned(),
                tree_oid: metadata.tree_oid().to_owned(),
                carrier,
            })
        }
    }
}

fn retain_bytes_carrier(
    directory: &OwnedFd,
    name: &str,
    relative_path: &str,
    media_type: &str,
    bytes: &[u8],
) -> Result<RetainedCarrierV1, LocalRunDirectoryError> {
    write_or_verify_immutable_file(directory, name, bytes)?;
    let size_bytes =
        u64::try_from(bytes.len()).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    let carrier = RetainedCarrierV1 {
        relative_path: relative_path.to_owned(),
        media_type: media_type.to_owned(),
        size_bytes,
        digest: DigestV1::sha256(bytes),
    };
    verify_retained_carrier(directory, name, &carrier)?;
    Ok(carrier)
}

fn retain_staged_carrier(
    artifacts: &ArtifactStaging,
    directory: &OwnedFd,
    name: &str,
    relative_path: &str,
    staged: &super::artifact::StagedCarrier,
) -> Result<RetainedCarrierV1, LocalRunDirectoryError> {
    match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => {
            let mut destination = create_file(directory, name, Mode::RUSR | Mode::WUSR)?;
            let copied = artifacts
                .copy_to(staged.handle(), &mut destination)
                .map_err(|source| LocalRunDirectoryError::Artifact {
                    path: file_locator(directory, name),
                    operation: "copy staged carrier",
                    source,
                })?;
            if copied != staged.size() {
                return Err(LocalRunDirectoryError::StateWriteUnavailable);
            }
            destination
                .flush()
                .and_then(|()| destination.sync_all())
                .map_err(|source| file_error(directory, name, "sync staged carrier", source))?;
            fchmod(destination.as_fd(), Mode::RUSR)
                .map_err(|source| file_error(directory, name, "set carrier permissions", source))?;
            destination
                .sync_all()
                .map_err(|source| file_error(directory, name, "sync staged carrier", source))?;
        }
        Ok(metadata) if FileType::from_raw_mode(metadata.st_mode) == FileType::RegularFile => {}
        Ok(_) | Err(_) => return Err(LocalRunDirectoryError::StateConflict),
    }
    let carrier = RetainedCarrierV1 {
        relative_path: relative_path.to_owned(),
        media_type: staged.media_type().to_owned(),
        size_bytes: staged.size(),
        digest: DigestV1 {
            algorithm: SHA256_ALGORITHM.to_owned(),
            value: staged.sha256().to_owned(),
        },
    };
    verify_retained_carrier(directory, name, &carrier)?;
    Ok(carrier)
}

fn verify_retained_carrier(
    directory: &OwnedFd,
    name: &str,
    carrier: &RetainedCarrierV1,
) -> Result<(), LocalRunDirectoryError> {
    verify_retained_carrier_with_sync(directory, name, carrier, true)
}

fn verify_retained_carrier_with_sync(
    directory: &OwnedFd,
    name: &str,
    carrier: &RetainedCarrierV1,
    synchronize: bool,
) -> Result<(), LocalRunDirectoryError> {
    let descriptor = openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| file_error(directory, name, "open carrier", source))?;
    let opened =
        fstat(&descriptor).map_err(|source| file_error(directory, name, "stat carrier", source))?;
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        || u64::try_from(opened.st_size) != Ok(carrier.size_bytes)
    {
        return Err(LocalRunDirectoryError::StateFile {
            path: file_locator(directory, name),
            operation: "verify carrier",
            source: Box::new(LocalRunDirectoryError::CarrierInvalid),
        });
    }
    let mut file = File::from(descriptor);
    if synchronize {
        file.sync_all()
            .map_err(|source| file_error(directory, name, "sync carrier", source))?;
    }
    let mut context = DigestContext::new(&SHA256);
    let mut observed = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| file_error(directory, name, "read carrier", source))?;
        if read == 0 {
            break;
        }
        observed = observed
            .checked_add(u64::try_from(read).map_err(|_| LocalRunDirectoryError::StateInvalid)?)
            .filter(|bytes| *bytes <= carrier.size_bytes)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        context.update(&buffer[..read]);
    }
    let after =
        fstat(&file).map_err(|source| file_error(directory, name, "stat carrier", source))?;
    let named = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|source| file_error(directory, name, "stat carrier", source))?;
    if observed != carrier.size_bytes
        || lowercase_hex(context.finish().as_ref()) != carrier.digest.value
        || opened.st_dev != after.st_dev
        || opened.st_ino != after.st_ino
        || opened.st_size != after.st_size
        || opened.st_dev != named.st_dev
        || opened.st_ino != named.st_ino
        || FileType::from_raw_mode(named.st_mode) != FileType::RegularFile
    {
        return Err(LocalRunDirectoryError::StateFile {
            path: file_locator(directory, name),
            operation: "verify carrier",
            source: Box::new(LocalRunDirectoryError::CarrierInvalid),
        });
    }
    Ok(())
}

const fn retained_role_name(role: AttemptNodeRoleV1) -> &'static str {
    match role {
        AttemptNodeRoleV1::Step => "steps",
        AttemptNodeRoleV1::Finalizer => "finalizers",
    }
}

fn update_invocation_ledger<Deadline>(
    store: &StateStore,
    attempt: &mut LocalAttemptV1,
    commit: &CommittedReduction<StepFailureCause, super::value::CapturedValue, Deadline>,
    diagnostics: &StepDiagnosticLog,
    accounting: &InvocationAccountingLog,
    now: &str,
) -> Result<(), LocalRunDirectoryError> {
    for (step_id, runtime) in &commit.state.steps {
        let Some(recovery) = runtime
            .recovery
            .as_ref()
            .filter(|recovery| !recovery.rounds.is_empty())
        else {
            continue;
        };
        for round in &recovery.rounds {
            let invocation_id = round.failed_execution.invocation.transition_sequence.get();
            if attempt
                .progress
                .invocations
                .iter()
                .any(|invocation| invocation.invocation_id == invocation_id)
            {
                continue;
            }
            let execution_number = round.failed_execution.execution_number.get();
            let pending = store
                .pending_recovery_invocations
                .lock()
                .map_err(|_| LocalRunDirectoryError::StateConflict)?
                .remove(&(attempt.attempt_number, step_id.clone(), execution_number));
            let started_at = match pending {
                Some((pending_invocation, started_at)) if pending_invocation == invocation_id => {
                    started_at
                }
                Some(_) => return Err(LocalRunDirectoryError::StateConflict),
                None => attempt.started_at.clone().unwrap_or_else(|| now.to_owned()),
            };
            attempt.progress.invocations.push(DurableInvocationV1 {
                invocation_id,
                step_id: step_id.clone(),
                node_role: AttemptNodeRoleV1::Step,
                role: super::publication::RecoveryInvocationRoleV1::Target,
                target_execution: Some(execution_number),
                recovery_round: None,
                state: DurableInvocationStateV1::Active,
                started_at,
                finished_at: None,
                usage: super::publication::RecoveryInvocationUsageV1::default(),
                diagnostics: Vec::new(),
                diagnostic_reference: None,
            });
        }
    }
    // Ordinary agents have no durable invocation until their result is known. An
    // interrupted attempt must not leave an Active invocation in terminal state.
    // Keep the launch identity in memory, as with a target awaiting recovery.
    let pending_agents = {
        let mut pending = store
            .pending_recovery_invocations
            .lock()
            .map_err(|_| LocalRunDirectoryError::StateConflict)?;
        let ready = pending
            .iter()
            .filter(|((number, step_id, execution_number), _)| {
                *number == attempt.attempt_number
                    && commit.state.invocation_is_agent(step_id, false)
                    && !commit.state.steps.get(step_id).is_some_and(|runtime| {
                        matches!(runtime.active_invocation, Some(ActiveStepInvocation::Target {
                            execution_number: active,
                        }) if active.get() == *execution_number)
                    })
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<Vec<_>>();
        for (key, _) in &ready {
            pending.remove(key);
        }
        ready
    };
    for ((_, step_id, execution_number), (invocation_id, started_at)) in pending_agents {
        if attempt
            .progress
            .invocations
            .iter()
            .any(|invocation| invocation.invocation_id == invocation_id)
        {
            continue;
        }
        ensure_invocation_capacity(attempt)?;
        attempt.progress.invocations.push(DurableInvocationV1 {
            invocation_id,
            node_role: attempt_node_role(attempt, &step_id)
                .ok_or(LocalRunDirectoryError::StateConflict)?,
            step_id,
            role: super::publication::RecoveryInvocationRoleV1::Target,
            target_execution: Some(execution_number),
            recovery_round: None,
            state: DurableInvocationStateV1::Active,
            started_at,
            finished_at: None,
            usage: super::publication::RecoveryInvocationUsageV1::default(),
            diagnostics: Vec::new(),
            diagnostic_reference: None,
        });
    }
    for action in &commit.actions {
        let (role, target_execution, recovery_round) = match action.kind {
            CommittedActionKind::StartStep => (
                super::publication::RecoveryInvocationRoleV1::Target,
                action.execution_number.map(TargetExecutionNumber::get),
                None,
            ),
            CommittedActionKind::StartRecoveryHandler => (
                super::publication::RecoveryInvocationRoleV1::RecoveryHandler,
                None,
                action
                    .recovery_round
                    .map(super::runtime::RecoveryRoundNumber::get),
            ),
            CommittedActionKind::CaptureOutputs
            | CommittedActionKind::RunCheckpoint
            | CommittedActionKind::CancelStep
            | CommittedActionKind::ForceAbortStep
            | CommittedActionKind::FinishRun => continue,
        };
        let step_id = action
            .step
            .as_ref()
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let runtime_recovery = commit
            .state
            .steps
            .get(step_id)
            .and_then(|runtime| runtime.recovery.as_ref());
        let recovery_active = runtime_recovery.is_some_and(|recovery| !recovery.rounds.is_empty());
        let invocation_id = action.id.transition_sequence.get();
        if !recovery_active
            || (matches!(action.kind, CommittedActionKind::StartStep)
                && commit.state.invocation_is_agent(step_id, false))
        {
            if (runtime_recovery.is_some() || commit.state.invocation_is_agent(step_id, false))
                && let Some(execution_number) = action.execution_number
            {
                let key = (
                    attempt.attempt_number,
                    step_id.clone(),
                    execution_number.get(),
                );
                let mut pending = store
                    .pending_recovery_invocations
                    .lock()
                    .map_err(|_| LocalRunDirectoryError::StateConflict)?;
                if let Some(retained) = pending.get(&key) {
                    if retained.0 != invocation_id {
                        return Err(LocalRunDirectoryError::StateConflict);
                    }
                } else {
                    pending.insert(key, (invocation_id, now.to_owned()));
                }
            }
            continue;
        }
        let node_role =
            attempt_node_role(attempt, step_id).ok_or(LocalRunDirectoryError::StateConflict)?;
        if let Some(existing) = attempt
            .progress
            .invocations
            .iter()
            .find(|invocation| invocation.invocation_id == invocation_id)
        {
            if existing.step_id != *step_id
                || existing.node_role != node_role
                || existing.role != role
                || existing.target_execution != target_execution
                || existing.recovery_round != recovery_round
            {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            continue;
        }
        ensure_invocation_capacity(attempt)?;
        attempt.progress.invocations.push(DurableInvocationV1 {
            invocation_id,
            step_id: step_id.clone(),
            node_role,
            role,
            target_execution,
            recovery_round,
            state: DurableInvocationStateV1::Active,
            started_at: now.to_owned(),
            finished_at: None,
            usage: super::publication::RecoveryInvocationUsageV1::default(),
            diagnostics: Vec::new(),
            diagnostic_reference: None,
        });
    }

    for index in 0..attempt.progress.invocations.len() {
        let should_settle = {
            let invocation = &attempt.progress.invocations[index];
            invocation.state == DurableInvocationStateV1::Active
                && !durable_invocation_is_active(invocation, &commit.state.steps)
        };
        if !should_settle {
            continue;
        }
        let (step_id, invocation_id, role) = {
            let invocation = &attempt.progress.invocations[index];
            (
                invocation.step_id.clone(),
                invocation.invocation_id,
                invocation.role,
            )
        };
        let action = super::runtime::ActionId {
            transition_sequence: super::runtime::TransitionSequence(invocation_id),
        };
        let diagnostic = diagnostics.get_invocation(&step_id, action);
        let agent = accounting.native_session(action);
        let is_agent = commit.state.invocation_is_agent(
            &step_id,
            role == super::publication::RecoveryInvocationRoleV1::RecoveryHandler,
        );
        let retained = diagnostic
            .as_ref()
            .map(|diagnostic| {
                store.retain_invocation_diagnostics(
                    attempt.attempt_number,
                    invocation_id,
                    diagnostic,
                    is_agent,
                )
            })
            .transpose()?;
        let usage = accounting.usage(action).unwrap_or_default();
        let diagnostic_reference = agent.map(|session| {
            format!(
                "diagnostics/{}/{}",
                match session.profile {
                    AgentCompatibilityProfile::PiJsonV1 => "pi-json-v1",
                    AgentCompatibilityProfile::ClaudeCodeStreamJsonV1 => {
                        "claude-code-stream-json-v1"
                    }
                    AgentCompatibilityProfile::CodexAppServerV1 => "codex-app-server-v1",
                },
                session.diagnostic_identity
            )
        });
        // An interrupted step was stopped as a cancellation stops it.
        let cancelled = commit.state.steps.get(&step_id).is_some_and(|runtime| {
            matches!(runtime.state, StepState::Cancelled { .. })
                || matches!(&runtime.state, StepState::Failed { detail } if detail.is_interrupted())
        });
        let invocation = &mut attempt.progress.invocations[index];
        invocation.state = if cancelled {
            DurableInvocationStateV1::Cancelled
        } else {
            DurableInvocationStateV1::Settled
        };
        invocation.finished_at = Some(now.to_owned());
        invocation.usage = super::publication::RecoveryInvocationUsageV1 {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
        };
        invocation.diagnostics = retained.unwrap_or_default();
        invocation.diagnostic_reference = diagnostic_reference;
        if role == super::publication::RecoveryInvocationRoleV1::RecoveryHandler
            && !diagnostics.is_recovery_handler(&step_id, action)
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
    }
    attempt
        .progress
        .invocations
        .sort_by_key(|invocation| invocation.invocation_id);
    recalculate_invocation_accounting(&mut attempt.progress)
}

fn ensure_invocation_capacity(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    if u64::try_from(attempt.progress.invocations.len())
        .ok()
        .is_none_or(|count| count >= attempt.progress.accounting.maximum_invocations)
    {
        Err(LocalRunDirectoryError::StateConflict)
    } else {
        Ok(())
    }
}

fn durable_invocation_is_active<Cause, Output>(
    invocation: &DurableInvocationV1,
    runtime_steps: &BTreeMap<String, super::runtime::StepRuntimeState<Cause, Output>>,
) -> bool {
    let Some(active) = runtime_steps
        .get(&invocation.step_id)
        .and_then(|runtime| runtime.active_invocation)
    else {
        return false;
    };
    match (invocation.role, active) {
        (
            super::publication::RecoveryInvocationRoleV1::Target,
            ActiveStepInvocation::Target { execution_number },
        ) => invocation.target_execution == Some(execution_number.get()),
        (
            super::publication::RecoveryInvocationRoleV1::RecoveryHandler,
            ActiveStepInvocation::RecoveryHandler { round },
        ) => invocation.recovery_round == Some(round.get()),
        _ => false,
    }
}

fn recalculate_invocation_accounting(
    progress: &mut AttemptProgressV1,
) -> Result<(), LocalRunDirectoryError> {
    let mut settled = 0_u64;
    let mut input_tokens = 0_u64;
    let mut output_tokens = 0_u64;
    let mut retained_diagnostic_bytes = 0_u64;
    let mut discarded_diagnostic_bytes = 0_u64;
    for invocation in &progress.invocations {
        if invocation.state != DurableInvocationStateV1::Active {
            settled = settled
                .checked_add(1)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
        }
        input_tokens = input_tokens
            .checked_add(invocation.usage.input_tokens)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        output_tokens = output_tokens
            .checked_add(invocation.usage.output_tokens)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        for diagnostic in &invocation.diagnostics {
            retained_diagnostic_bytes = retained_diagnostic_bytes
                .checked_add(diagnostic.retained_bytes)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            discarded_diagnostic_bytes = discarded_diagnostic_bytes
                .checked_add(diagnostic.discarded_bytes)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
        }
    }
    let observed_invocations = u64::try_from(progress.invocations.len())
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    if observed_invocations > progress.accounting.maximum_invocations {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    progress.accounting.observed_invocations = observed_invocations;
    progress.accounting.settled_invocations = settled;
    progress.accounting.input_tokens = input_tokens;
    progress.accounting.output_tokens = output_tokens;
    progress.accounting.retained_diagnostic_bytes = retained_diagnostic_bytes;
    progress.accounting.discarded_diagnostic_bytes = discarded_diagnostic_bytes;
    Ok(())
}

impl StateStore {
    fn retain_invocation_diagnostics(
        &self,
        attempt_number: u64,
        invocation_id: u64,
        diagnostic: &StepDiagnostic,
        agent: bool,
    ) -> Result<Vec<DurableInvocationDiagnosticV1>, LocalRunDirectoryError> {
        let attempts = open_directory_at(&self.root, ATTEMPTS_DIRECTORY)?;
        let attempt_name =
            attempt_directory_name(attempt_number).ok_or(LocalRunDirectoryError::StateInvalid)?;
        let attempt = open_directory_at(&attempts, &attempt_name)?;
        let invocations = create_or_open_directory(&attempt, INVOCATIONS_DIRECTORY)?;
        let invocation_name = format!("{invocation_id:020}");
        let invocation = create_or_open_directory(&invocations, &invocation_name)?;
        let (stdout_kind, stderr_kind) = if agent {
            (
                super::publication::RecoveryDiagnosticKindV1::AgentHarnessStdout,
                super::publication::RecoveryDiagnosticKindV1::AgentHarnessStderr,
            )
        } else {
            (
                super::publication::RecoveryDiagnosticKindV1::CommandStdout,
                super::publication::RecoveryDiagnosticKindV1::CommandStderr,
            )
        };
        let mut retained = Vec::with_capacity(2);
        for (name, kind, stream) in [
            ("stdout.bin", stdout_kind, diagnostic.standard_output()),
            ("stderr.bin", stderr_kind, diagnostic.standard_error()),
        ] {
            write_or_verify_immutable_file(&invocation, name, stream.bytes())?;
            let discarded_bytes = stream
                .truncation()
                .map_or(0, |truncation| truncation.discarded_bytes());
            retained.push(DurableInvocationDiagnosticV1 {
                kind,
                reference: format!(
                    "{ATTEMPTS_DIRECTORY}/{attempt_name}/{INVOCATIONS_DIRECTORY}/{invocation_name}/{name}"
                ),
                retained_bytes: u64::try_from(stream.bytes().len())
                    .map_err(|_| LocalRunDirectoryError::StateInvalid)?,
                discarded_bytes,
                truncated: discarded_bytes != 0,
                fully_drained: stream.fully_drained(),
            });
        }
        sync_directory(&invocation)?;
        sync_directory(&invocations)?;
        sync_directory(&attempt)?;
        Ok(retained)
    }
}

pub(super) fn create_or_open_directory(
    parent: &OwnedFd,
    name: &str,
) -> Result<OwnedFd, LocalRunDirectoryError> {
    match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => open_directory_at(parent, name),
        Err(_) => Err(LocalRunDirectoryError::StagingUnavailable),
    }
}

fn write_or_verify_immutable_file(
    directory: &OwnedFd,
    name: &str,
    bytes: &[u8],
) -> Result<(), LocalRunDirectoryError> {
    match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => write_new_immutable_file(directory, name, bytes),
        Ok(metadata) if FileType::from_raw_mode(metadata.st_mode) == FileType::RegularFile => {
            let retained = read_regular_file(directory, name)?;
            if retained == bytes {
                Ok(())
            } else {
                Err(LocalRunDirectoryError::StateConflict)
            }
        }
        Ok(_) | Err(_) => Err(LocalRunDirectoryError::StateConflict),
    }
}

fn update_step_progress<Deadline>(
    attempt: &mut LocalAttemptV1,
    runtime: &super::runtime::RuntimeState<StepFailureCause, super::value::CapturedValue, Deadline>,
    finalizers: &[AttemptStepV1],
    retained_outputs: &RetainedOutputSets,
    now: &str,
) -> Result<(), LocalRunDirectoryError>
where
    Deadline: DurableDeadline,
{
    if attempt.progress.steps.len() + finalizers.len() != runtime.steps.len() {
        return Err(LocalRunDirectoryError::StateConflict);
    }
    if let (Some(retained), Some(observed)) = (attempt.force_abort, runtime.force_abort)
        && retained != observed
    {
        return Err(LocalRunDirectoryError::StateConflict);
    }
    attempt.force_abort = runtime.force_abort;
    update_progress_nodes(
        &mut attempt.progress.steps,
        attempt
            .continuation
            .as_ref()
            .map_or(&[][..], |record| &record.revalidated_steps),
        &runtime.steps,
        retained_outputs,
        now,
    )?;

    if let Some(summary) = &runtime.finalization_summary {
        if finalizers.is_empty() {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let mut complete = durable_finalization_summary(summary)?;
        let finalizer_count = complete.finalizers.len();
        let mut retained = complete
            .finalizers
            .into_iter()
            .map(|finalizer| (finalizer.id.clone(), finalizer))
            .collect::<BTreeMap<_, _>>();
        if retained.len() != finalizer_count || retained.len() != finalizers.len() {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let previous = match &mut attempt.finalization {
            Some(AttemptFinalizationV1::Progress(progress)) => {
                update_progress_nodes(
                    &mut progress.finalizers,
                    &[],
                    &runtime.steps,
                    retained_outputs,
                    now,
                )?;
                progress
                    .finalizers
                    .iter()
                    .map(|node| {
                        (
                            node.id.as_str(),
                            (
                                Some(node.started_at.is_some()),
                                &node.started_at,
                                &node.settled_at,
                                &node.point,
                            ),
                        )
                    })
                    .collect()
            }
            Some(AttemptFinalizationV1::Complete(complete)) => complete
                .finalizers
                .iter()
                .map(|node| {
                    (
                        node.id.as_str(),
                        (
                            node.started,
                            &node.started_at,
                            &node.settled_at,
                            &node.point,
                        ),
                    )
                })
                .collect(),
            None => BTreeMap::new(),
        };
        complete.finalizers = finalizers
            .iter()
            .map(|expected| {
                let mut finalizer = retained
                    .remove(&expected.id)
                    .ok_or(LocalRunDirectoryError::StateConflict)?;
                if finalizer.role != expected.role
                    || finalizer.failure_policy != expected.failure_policy
                {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
                let (started, started_at, settled_at, point) = previous
                    .get(expected.id.as_str())
                    .copied()
                    .unwrap_or((Some(false), &None, &None, &None));
                finalizer.started = started;
                finalizer.started_at.clone_from(started_at);
                finalizer.settled_at.clone_from(settled_at);
                finalizer.point.clone_from(point);
                finalizer.failure_class = runtime
                    .steps
                    .get(&expected.id)
                    .ok_or(LocalRunDirectoryError::StateConflict)?
                    .failure_class;
                finalizer.outputs = retained_outputs
                    .get(&(AttemptNodeRoleV1::Finalizer, finalizer.id.clone()))
                    .cloned()
                    .or_else(|| (finalizer.state != AttemptStepStateV1::Succeeded).then(Vec::new));
                if finalizer.outputs.is_none() {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
                Ok(finalizer)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !retained.is_empty() {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        complete.issues = durable_finalization_issues(&complete.finalizers);
        attempt.finalization = Some(AttemptFinalizationV1::Complete(complete));
        return Ok(());
    }

    let WorkflowState::Finalizing { trigger, gate, .. } = &runtime.workflow else {
        if attempt.finalization.is_some()
            || (!finalizers.is_empty()
                && matches!(
                    runtime.workflow,
                    WorkflowState::Succeeded
                        | WorkflowState::Failed { .. }
                        | WorkflowState::Cancelled { .. }
                ))
        {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        return Ok(());
    };

    if finalizers.is_empty() {
        return Err(LocalRunDirectoryError::StateConflict);
    }
    if attempt.finalization.is_none() {
        attempt.finalization = Some(AttemptFinalizationV1::Progress(
            AttemptFinalizationProgressV1 {
                complete: false,
                trigger: finalization_trigger(*trigger),
                finalizers: finalizers.to_vec(),
                cancellation: None,
                force_abort: false,
            },
        ));
    }
    let Some(AttemptFinalizationV1::Progress(progress)) = &mut attempt.finalization else {
        return Err(LocalRunDirectoryError::StateConflict);
    };
    progress.trigger = finalization_trigger(*trigger);
    match gate {
        super::runtime::FinalizationGate::Open => {
            progress.cancellation = None;
            progress.force_abort = false;
        }
        super::runtime::FinalizationGate::Cancelling {
            reason,
            deadline,
            force_abort,
        } => {
            progress.cancellation = Some(DurableFinalizationCancellationV1 {
                reason: cancellation_reason(*reason),
                force_stop_deadline: deadline
                    .as_ref()
                    .map(|deadline| timestamp(deadline.deadline_utc()))
                    .transpose()?,
            });
            progress.force_abort = *force_abort;
        }
    }
    update_progress_nodes(
        &mut progress.finalizers,
        &[],
        &runtime.steps,
        retained_outputs,
        now,
    )
}

/// Projects the runtime state onto the durable nodes, recording the commit times when a
/// node first becomes active and when it settles after starting.
fn update_progress_nodes<Cause, Output>(
    nodes: &mut [AttemptStepV1],
    revalidated: &[String],
    runtime_steps: &BTreeMap<String, super::runtime::StepRuntimeState<Cause, Output>>,
    retained_outputs: &RetainedOutputSets,
    now: &str,
) -> Result<(), LocalRunDirectoryError> {
    for node in nodes {
        let runtime = runtime_steps
            .get(&node.id)
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let next_state = attempt_step_state(&runtime.state);
        let retained = retained_outputs.get(&(node.role, node.id.clone()));
        node.outputs = match &runtime.state {
            StepState::Inherited {
                disposition: InheritedDisposition::Succeeded,
                ..
            } if node.state == AttemptStepStateV1::Pending && revalidated.contains(&node.id) => {
                node.settled_at = Some(now.to_owned());
                Some(
                    retained
                        .ok_or(LocalRunDirectoryError::StateConflict)?
                        .clone(),
                )
            }
            StepState::Inherited { disposition, .. } => {
                let durable = node
                    .outputs
                    .as_deref()
                    .ok_or(LocalRunDirectoryError::StateConflict)?;
                let loaded = retained.ok_or(LocalRunDirectoryError::StateConflict)?;
                if node.state != AttemptStepStateV1::Inherited
                    || (*disposition == InheritedDisposition::Skipped
                        && (!durable.is_empty() || !loaded.is_empty()))
                    || loaded.iter().any(|output| !durable.contains(output))
                {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
                Some(durable.to_vec())
            }
            _ => retained
                .cloned()
                .or_else(|| (next_state != AttemptStepStateV1::Succeeded).then(Vec::new)),
        };
        if next_state.is_in_flight() {
            node.started_at.get_or_insert_with(|| now.to_owned());
        } else if node.state.is_in_flight()
            && next_state.can_settle_after_start()
            && node.started_at.is_some()
        {
            node.settled_at = Some(now.to_owned());
        }
        node.state = next_state;
        if node.outputs.is_none() {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        node.detail = attempt_step_detail(&runtime.state);
        node.diagnostic = attempt_step_diagnostic(&runtime.state)?;
        // Only a `succeeded` entry carries its failed child.
        node.failed_child = match &runtime.state {
            StepState::Succeeded { .. } => runtime.failed_child.clone(),
            _ => None,
        };
        // Only a `failed` entry carries its failure's class.
        node.failure_class = match &runtime.state {
            StepState::Failed { .. } => runtime.failure_class,
            _ => None,
        };
        node.input_sources.clone_from(&runtime.input_sources);
    }
    Ok(())
}

fn update_recovery_progress(
    nodes: &mut [AttemptStepV1],
    invocations: &[DurableInvocationV1],
    runtime_steps: &BTreeMap<
        String,
        super::runtime::StepRuntimeState<StepFailureCause, super::value::CapturedValue>,
    >,
) -> Result<(), LocalRunDirectoryError> {
    for node in nodes {
        let runtime = runtime_steps
            .get(&node.id)
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        let Some(recovery) = runtime
            .recovery
            .as_ref()
            .filter(|recovery| !recovery.rounds.is_empty())
        else {
            node.recovery = None;
            continue;
        };
        let termination = if recovery.terminal_disposition.is_some() {
            super::publication::step_recovery_summary_v1(Some(recovery))
                .map_err(|_| LocalRunDirectoryError::SerializationUnavailable)?
                .map(|summary| summary.termination)
        } else {
            None
        };
        let rounds = super::publication::recovery_round_summaries_v1(recovery, false)
            .map_err(|_| LocalRunDirectoryError::SerializationUnavailable)?
            .into_iter()
            .map(|round| DurableRecoveryRoundV1 {
                number: round.number,
                failed_execution: round.failed_execution,
                handler: round.handler,
            })
            .collect();
        let active = runtime.active_invocation.and_then(|active| {
            let (role, target_execution, recovery_round) = match active {
                ActiveStepInvocation::Target { execution_number } => (
                    super::publication::RecoveryInvocationRoleV1::Target,
                    Some(execution_number.get()),
                    None,
                ),
                ActiveStepInvocation::RecoveryHandler { round } => (
                    super::publication::RecoveryInvocationRoleV1::RecoveryHandler,
                    None,
                    Some(round.get()),
                ),
            };
            let invocation = invocations.iter().find(|invocation| {
                invocation.step_id == node.id
                    && invocation.role == role
                    && invocation.target_execution == target_execution
                    && invocation.recovery_round == recovery_round
                    && invocation.state == DurableInvocationStateV1::Active
            })?;
            let (handler_state, decision) = match (&runtime.state, recovery.rounds.last()) {
                (StepState::Recovering { handler, .. }, _) => (
                    Some(match handler {
                        super::runtime::RecoveryHandlerActivity::Starting => {
                            DurableRecoveryHandlerStateV1::Starting
                        }
                        super::runtime::RecoveryHandlerActivity::Running => {
                            DurableRecoveryHandlerStateV1::Running
                        }
                    }),
                    None,
                ),
                (_, Some(round)) => (
                    None,
                    round
                        .handler
                        .as_ref()
                        .and_then(|handler| match handler.outcome {
                            super::runtime::RecoveryHandlerOutcome::Recheck { .. } => {
                                Some(super::publication::RecoveryHandlerOutcomeV1::Recheck)
                            }
                            super::runtime::RecoveryHandlerOutcome::GaveUp { .. } => {
                                Some(super::publication::RecoveryHandlerOutcomeV1::GaveUp)
                            }
                            super::runtime::RecoveryHandlerOutcome::Infrastructure { .. } => {
                                Some(super::publication::RecoveryHandlerOutcomeV1::Infrastructure)
                            }
                            super::runtime::RecoveryHandlerOutcome::Failed { .. } => {
                                Some(super::publication::RecoveryHandlerOutcomeV1::Failed)
                            }
                            super::runtime::RecoveryHandlerOutcome::Cancelled => {
                                Some(super::publication::RecoveryHandlerOutcomeV1::Cancelled)
                            }
                            super::runtime::RecoveryHandlerOutcome::Starting
                            | super::runtime::RecoveryHandlerOutcome::Running => None,
                        }),
                ),
                (_, None) => (None, None),
            };
            Some(DurableRecoveryActiveV1 {
                role,
                target_execution,
                recovery_round,
                invocation_id: invocation.invocation_id,
                handler_state,
                decision,
            })
        });
        node.recovery = Some(DurableStepRecoveryV1 {
            schema_version: 1,
            configured_retries: recovery.configured_rounds,
            handler_kind: recovery.handler_kind.map(|kind| match kind {
                super::runtime::RecoveryHandlerKind::Command => DurableRecoveryHandlerKindV1::Cmd,
                super::runtime::RecoveryHandlerKind::Agent => DurableRecoveryHandlerKindV1::Agent,
            }),
            rounds,
            active,
            termination,
        });
    }
    Ok(())
}

fn attempt_step_state<Output>(state: &StepState<Output>) -> AttemptStepStateV1 {
    match state {
        StepState::Pending => AttemptStepStateV1::Pending,
        StepState::Starting => AttemptStepStateV1::Starting,
        StepState::Running => AttemptStepStateV1::Running,
        StepState::CapturingOutputs => AttemptStepStateV1::CapturingOutputs,
        StepState::Recovering { .. } => AttemptStepStateV1::Running,
        StepState::Cancelling { .. } => AttemptStepStateV1::Cancelling,
        StepState::Succeeded { .. } => AttemptStepStateV1::Succeeded,
        StepState::Inherited { .. } => AttemptStepStateV1::Inherited,
        StepState::Failed { .. } => AttemptStepStateV1::Failed,
        StepState::Blocked { .. } => AttemptStepStateV1::Blocked,
        StepState::Skipped { .. } => AttemptStepStateV1::Skipped,
        StepState::NotRun { .. } => AttemptStepStateV1::NotRun,
        StepState::Cancelled { .. } => AttemptStepStateV1::Cancelled,
    }
}

// Durable state copies detail while the live view model copies it into observation
// facts; keeping both projections explicit avoids coupling persistence to presentation.
fn attempt_step_detail<Output>(state: &StepState<Output>) -> Option<NodeDetail> {
    match state {
        StepState::Inherited { detail, .. } => Some(NodeDetail::Inherited(detail.clone())),
        StepState::Failed { detail } => Some(NodeDetail::Failed(detail.clone())),
        StepState::Blocked { detail } => Some(NodeDetail::Blocked(detail.clone())),
        StepState::Skipped { detail } => Some(NodeDetail::Skipped(detail.clone())),
        StepState::NotRun { detail } => Some(NodeDetail::NotRun(*detail)),
        StepState::Cancelling { detail } | StepState::Cancelled { detail } => {
            Some(NodeDetail::Cancellation(*detail))
        }
        StepState::Pending
        | StepState::Starting
        | StepState::Running
        | StepState::CapturingOutputs
        | StepState::Recovering { .. }
        | StepState::Succeeded { .. } => None,
    }
}

/// A failed node's classified facts, projected while its failure detail is still in
/// memory; an inherited node of a later attempt carries none.
fn attempt_step_diagnostic<Output>(
    state: &StepState<Output>,
) -> Result<Option<FailureDiagnosticV1>, LocalRunDirectoryError> {
    match state {
        StepState::Failed { detail } => FailureDiagnosticV1::project(detail)
            .map_err(|_| LocalRunDirectoryError::SerializationUnavailable),
        _ => Ok(None),
    }
}

fn durable_finalization_summary<Deadline>(
    summary: &FinalizationSummary<Deadline>,
) -> Result<AttemptFinalizationCompleteV1, LocalRunDirectoryError>
where
    Deadline: DurableDeadline,
{
    let finalizers = summary
        .finalizers
        .iter()
        .map(|finalizer| {
            let (state, detail) = match &finalizer.disposition {
                StepState::Succeeded { .. } => (AttemptStepStateV1::Succeeded, None),
                StepState::Inherited { .. } => {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
                StepState::Failed { detail } => (
                    AttemptStepStateV1::Failed,
                    Some(NodeDetail::Failed(detail.clone())),
                ),
                StepState::Blocked { detail } => (
                    AttemptStepStateV1::Blocked,
                    Some(NodeDetail::Blocked(detail.clone())),
                ),
                StepState::Skipped { detail } => (
                    AttemptStepStateV1::Skipped,
                    Some(NodeDetail::Skipped(detail.clone())),
                ),
                StepState::NotRun { detail }
                    if detail.code == NonExecutionCode::FinalizerTriggerNotSelected =>
                {
                    (
                        AttemptStepStateV1::NotRun,
                        Some(NodeDetail::NotRun(*detail)),
                    )
                }
                StepState::Cancelled { detail } => (
                    AttemptStepStateV1::Cancelled,
                    Some(NodeDetail::Cancellation(*detail)),
                ),
                StepState::Pending
                | StepState::Starting
                | StepState::Running
                | StepState::CapturingOutputs
                | StepState::Recovering { .. }
                | StepState::Cancelling { .. }
                | StepState::NotRun { .. } => {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
            };
            Ok(DurableFinalizerV1 {
                id: finalizer.finalizer.clone(),
                role: AttemptNodeRoleV1::Finalizer,
                failure_policy: finalizer.failure_policy,
                state,
                point: None,
                started: None,
                started_at: None,
                settled_at: None,
                outputs: Some(Vec::new()),
                detail,
                diagnostic: attempt_step_diagnostic(&finalizer.disposition)?,
                failure_class: None,
            })
        })
        .collect::<Result<Vec<_>, LocalRunDirectoryError>>()?;
    let issues = durable_finalization_issues(&finalizers);
    let cancellation = summary
        .cancellation
        .as_ref()
        .map(|cancellation| {
            Ok(DurableFinalizationCancellationV1 {
                reason: cancellation_reason(cancellation.reason),
                force_stop_deadline: cancellation
                    .deadline
                    .as_ref()
                    .map(|deadline| timestamp(deadline.deadline_utc()))
                    .transpose()?,
            })
        })
        .transpose()?;
    Ok(AttemptFinalizationCompleteV1 {
        complete: true,
        trigger: finalization_trigger(summary.trigger),
        finalizers,
        issues,
        cancellation,
        force_abort: summary.force_abort,
    })
}

fn durable_finalization_issues(
    finalizers: &[DurableFinalizerV1],
) -> Vec<DurableFinalizationIssueV1> {
    finalizers
        .iter()
        .filter(|finalizer| {
            matches!(
                finalizer.state,
                AttemptStepStateV1::Failed | AttemptStepStateV1::Blocked
            )
        })
        .map(|finalizer| DurableFinalizationIssueV1 {
            finalizer_id: finalizer.id.clone(),
            impact: finalizer.failure_policy,
        })
        .collect()
}

fn outstanding_actions<Cause, Output>(
    attempt: &LocalAttemptV1,
    runtime_steps: &BTreeMap<String, super::runtime::StepRuntimeState<Cause, Output>>,
) -> Result<Vec<OutstandingActionV1>, LocalRunDirectoryError> {
    let ordered_nodes = attempt.progress.steps.iter().chain(
        attempt
            .finalization
            .iter()
            .filter_map(|finalization| match finalization {
                AttemptFinalizationV1::Progress(progress) => Some(progress.finalizers.as_slice()),
                AttemptFinalizationV1::Complete(_) => None,
            })
            .flatten(),
    );
    let mut actions = ordered_nodes
        .filter_map(|node| {
            let runtime = match runtime_steps.get(&node.id) {
                Some(runtime) => runtime,
                None => return Some(Err(LocalRunDirectoryError::StateConflict)),
            };
            let action = runtime.current_action?;
            let kind = match runtime.state {
                StepState::Starting | StepState::Running => OutstandingActionKindV1::StartStep,
                StepState::Recovering { .. } => OutstandingActionKindV1::StartRecoveryHandler,
                StepState::CapturingOutputs => OutstandingActionKindV1::CaptureOutputs,
                StepState::Cancelling { .. } => OutstandingActionKindV1::CancelStep,
                StepState::Pending
                | StepState::Inherited { .. }
                | StepState::Succeeded { .. }
                | StepState::Failed { .. }
                | StepState::Blocked { .. }
                | StepState::Skipped { .. }
                | StepState::NotRun { .. }
                | StepState::Cancelled { .. } => {
                    return Some(Err(LocalRunDirectoryError::StateConflict));
                }
            };
            let (target_execution, recovery_round) = match runtime.active_invocation {
                Some(ActiveStepInvocation::Target { execution_number }) => {
                    (Some(execution_number.get()), None)
                }
                Some(ActiveStepInvocation::RecoveryHandler { round }) => (None, Some(round.get())),
                None => (None, None),
            };
            Some(Ok(OutstandingActionV1 {
                action_id: action.transition_sequence.get(),
                kind,
                step_id: Some(node.id.clone()),
                node_role: Some(node.role),
                target_execution,
                recovery_round,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    actions.sort_unstable_by_key(|action| action.action_id);
    Ok(actions)
}

fn attempt_node_role(attempt: &LocalAttemptV1, id: &str) -> Option<AttemptNodeRoleV1> {
    if attempt.progress.steps.iter().any(|node| node.id == id) {
        return Some(AttemptNodeRoleV1::Step);
    }
    attempt
        .finalization
        .as_ref()
        .and_then(|finalization| match finalization {
            AttemptFinalizationV1::Progress(progress) => progress
                .finalizers
                .iter()
                .find(|node| node.id == id)
                .map(|node| node.role),
            AttemptFinalizationV1::Complete(complete) => complete
                .finalizers
                .iter()
                .find(|node| node.id == id)
                .map(|node| node.role),
        })
}

fn settle_interrupted_attempt(
    attempt: &mut LocalAttemptV1,
    cause: InterruptionCauseV1,
    execution_may_have_started: bool,
    settlement_snapshot: Option<WorkspaceSnapshotV1>,
) -> Result<(), LocalRunDirectoryError> {
    let cancellation_requested = attempt.cancellation.is_some()
        || attempt.force_abort.is_some()
        || attempt
            .finalization
            .as_ref()
            .is_some_and(|finalization| match finalization {
                AttemptFinalizationV1::Progress(progress) => progress.cancellation.is_some(),
                AttemptFinalizationV1::Complete(complete) => complete.cancellation.is_some(),
            });
    attempt.state = AttemptStateV1::Interrupted;
    attempt.settled_at = Some(timestamp(useful_support::utc_now())?);
    attempt.settlement_snapshot = settlement_snapshot;
    attempt.interruption = Some(AttemptInterruptionV1 {
        cause,
        execution_may_have_started,
        cancellation_requested,
    });
    attempt.result = AttemptResultV1::NotPublished {
        reason: ResultAbsentReasonV1::Interrupted,
    };
    attempt.progress.outstanding_actions.clear();
    Ok(())
}

fn append_diagnostic(
    state: &mut LocalRunStateV2,
    attempt_number: u64,
    code: DiagnosticCodeV1,
) -> Result<(), LocalRunDirectoryError> {
    append_diagnostic_of(state, attempt_number, code, None)
}

/// Appends a `code` diagnostic for `attempt_number`, carrying the class and OS error number
/// of the commit `failure` a `state_persistence_failure` names.
fn append_diagnostic_of(
    state: &mut LocalRunStateV2,
    attempt_number: u64,
    code: DiagnosticCodeV1,
    failure: Option<CommitFailure>,
) -> Result<(), LocalRunDirectoryError> {
    let sequence = state
        .diagnostics
        .last()
        .map_or(Some(1), |diagnostic| diagnostic.sequence.checked_add(1))
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    state.diagnostics.push(LocalDiagnosticV1 {
        sequence,
        attempt_number,
        code,
        step_id: None,
        action_id: None,
        guard_id: None,
        cause: failure.map(|failure| failure.class),
        os_error: failure
            .and_then(|failure| failure.os_error)
            .filter(|number| *number > 0),
    });
    if state.diagnostics.len() > MAXIMUM_DIAGNOSTICS {
        state.diagnostics.remove(0);
    }
    Ok(())
}

fn current_attempt(state: &LocalRunStateV2) -> Result<&LocalAttemptV1, LocalRunDirectoryError> {
    let attempt = state
        .attempts
        .last()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    if attempt.attempt_number != state.current_attempt_number {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(attempt)
}

fn current_attempt_mut(
    state: &mut LocalRunStateV2,
) -> Result<&mut LocalAttemptV1, LocalRunDirectoryError> {
    let attempt = state
        .attempts
        .last_mut()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    if attempt.attempt_number != state.current_attempt_number {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(attempt)
}

pub(super) fn attempt_result_relative_path(attempt_number: u64) -> String {
    format!(
        "{ATTEMPTS_DIRECTORY}/{}/result",
        attempt_directory_name(attempt_number).unwrap_or_else(|| attempt_number.to_string())
    )
}

pub(crate) fn attempt_directory_name(attempt_number: u64) -> Option<String> {
    if attempt_number == 0 {
        None
    } else if attempt_number < 1_000_000 {
        Some(format!("{attempt_number:06}"))
    } else {
        Some(attempt_number.to_string())
    }
}

fn retained_file_name(ordinal: u64) -> Result<String, LocalRunDirectoryError> {
    if ordinal == 0 {
        Err(LocalRunDirectoryError::SerializationUnavailable)
    } else if ordinal < 10_000 {
        Ok(format!("{ordinal:04}"))
    } else {
        Ok(ordinal.to_string())
    }
}

fn replace_state(
    root: &OwnedFd,
    private: &OwnedFd,
    current: &mut LocalRunStateV2,
    next: LocalRunStateV2,
    observer: &mut impl StateCommitObserver,
) -> Result<(), LocalRunDirectoryError> {
    let bytes = encode_json(&next)?;
    if u64::try_from(bytes.len())
        .ok()
        .is_none_or(|size| size > MAXIMUM_DURABLE_JSON_BYTES)
    {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    let (temporary_name, mut temporary) = create_state_temporary(private)?;
    let _cleanup = StateTemporary {
        parent: private,
        name: temporary_name.clone(),
    };
    observer
        .write_temporary(&mut temporary, &bytes)
        .map_err(|source| file_error(private, &temporary_name, "write temporary state", source))?;
    temporary
        .flush()
        .and_then(|()| temporary.sync_all())
        .map_err(|source| file_error(private, &temporary_name, "sync temporary state", source))?;
    drop(temporary);
    observer.temporary_complete()?;
    observer
        .exchange(private, &temporary_name, root)
        .map_err(|source| file_error(root, STATE_FILE, "exchange state", source))?;
    // An error after exchange cannot undo the commit. Keep memory aligned with
    // the visible snapshot even when directory sync or the observer fails.
    *current = next;
    sync_directory(root)?;
    observer.replaced()?;
    Ok(())
}

trait StateCommitObserver {
    fn exchange(
        &mut self,
        private: &OwnedFd,
        temporary_name: &str,
        root: &OwnedFd,
    ) -> rustix::io::Result<()> {
        renameat_with(
            private,
            temporary_name,
            root,
            STATE_FILE,
            RenameFlags::EXCHANGE,
        )
    }

    fn write_temporary(&mut self, file: &mut File, bytes: &[u8]) -> io::Result<()> {
        file.write_all(bytes)
    }

    fn temporary_complete(&mut self) -> Result<(), LocalRunDirectoryError> {
        Ok(())
    }

    fn replaced(&mut self) -> Result<(), LocalRunDirectoryError> {
        Ok(())
    }
}

struct NoopStateCommitObserver;

impl StateCommitObserver for NoopStateCommitObserver {}

struct StateTemporary<'a> {
    parent: &'a OwnedFd,
    name: String,
}

impl Drop for StateTemporary<'_> {
    fn drop(&mut self) {
        let _ = unlinkat(self.parent, &self.name, AtFlags::empty());
    }
}

fn create_state_temporary(parent: &OwnedFd) -> Result<(String, File), LocalRunDirectoryError> {
    for _ in 0..STAGING_ATTEMPTS {
        let name = format!(".state-{}", generate_uuid()?);
        match openat(
            parent,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(file) => return Ok((name, File::from(file))),
            Err(Errno::EXIST) => {}
            Err(source) => return Err(file_error(parent, &name, "create temporary state", source)),
        }
    }
    Err(LocalRunDirectoryError::StateWriteUnavailable)
}

fn verify_initial_staging<Kept>(
    root: &OwnedFd,
    expected_run: &LocalRunV1,
    content: &StagedRunContent<Kept>,
    expected_record: Option<&WorkflowRunRecord>,
) -> Result<(), LocalRunDirectoryError> {
    let mut expected_entries = run_root_entries();
    if expected_record.is_some() {
        expected_entries.insert(RUN_RECORD_FILE.as_bytes().to_vec());
    }
    if content.children {
        expected_entries.insert(CHILDREN_DIRECTORY.as_bytes().to_vec());
    }
    if content.controls {
        expected_entries.insert(CONTROLS_DIRECTORY.as_bytes().to_vec());
    }
    if content.events {
        expected_entries.insert(EVENTS_DIRECTORY.as_bytes().to_vec());
    }
    if content.wait {
        expected_entries.insert(WAIT_RECORD_FILE.as_bytes().to_vec());
    }
    if directory_entries(root)? != expected_entries
        || read_run(root)? != *expected_run
        || read_state(root)? != content.state
        || expected_record
            .map(|record| read_run_record(root).map(|retained| retained != *record))
            .transpose()?
            .unwrap_or(false)
    {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(())
}

/// The run's `run.json`, refused at its path when it does not parse or validate.
pub(super) fn read_run_record(root: &OwnedFd) -> Result<WorkflowRunRecord, LocalRunDirectoryError> {
    let bytes = read_regular_file(root, RUN_RECORD_FILE)?;
    serde_json::from_slice::<WorkflowRunRecord>(&bytes)
        .ok()
        .filter(WorkflowRunRecord::is_valid)
        .ok_or_else(|| LocalRunDirectoryError::StateFile {
            path: file_locator(root, RUN_RECORD_FILE),
            operation: "validate",
            source: Box::new(LocalRunDirectoryError::StateInvalid),
        })
}

/// The run's `run.json` as `read_run_record` reads it, or `None` for a run without one.
fn read_optional_run_record(
    root: &OwnedFd,
) -> Result<Option<WorkflowRunRecord>, LocalRunDirectoryError> {
    read_if_present(root, RUN_RECORD_FILE, read_run_record)
}

/// The run's `state.json`, or `None` for a run root without one.
fn read_optional_state(root: &OwnedFd) -> Result<Option<LocalRunStateV2>, LocalRunDirectoryError> {
    read_if_present(root, STATE_FILE, read_state)
}

/// Sets the run record's `state`, `attempts` and `outcome` through `.private/run.json.tmp`
/// and a rename over `run.json`, so an interrupted rewrite leaves no entry in the run root,
/// and clears its `position` once the run is `exited`. The caller holds the run lock. A run
/// without `run.json` is left as it is.
fn update_run_record(
    root: &OwnedFd,
    state: RunState,
    attempts: u64,
    outcome: Option<&str>,
) -> Result<(), LocalRunDirectoryError> {
    rewrite_run_record(root, |record| {
        record.state = state;
        record.attempts = attempts;
        record.outcome = outcome.map(str::to_owned);
        if state == RunState::Exited {
            record.position = Vec::new();
        }
        Ok(())
    })
}

/// Applies `change` to the run record and writes it back as `update_run_record` describes.
fn rewrite_run_record(
    root: &OwnedFd,
    change: impl FnOnce(&mut WorkflowRunRecord) -> Result<(), LocalRunDirectoryError>,
) -> Result<(), LocalRunDirectoryError> {
    let Some(mut record) = read_optional_run_record(root)? else {
        return Ok(());
    };
    change(&mut record)?;
    write_run_record(root, &record)
}

fn write_run_record(
    root: &OwnedFd,
    record: &WorkflowRunRecord,
) -> Result<(), LocalRunDirectoryError> {
    if !record.is_valid() {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    let bytes = encode_json(record)?;
    let private = open_directory_at(root, PRIVATE_DIRECTORY)?;
    write_through_private(
        &private,
        RUN_RECORD_TEMPORARY_FILE,
        root,
        RUN_RECORD_FILE,
        &bytes,
        Mode::RUSR | Mode::WUSR,
        RenameFlags::empty(),
    )?;
    sync_directory(root)
}

fn reset_run_record_edges(
    root: &OwnedFd,
    keys: &BTreeSet<String>,
) -> Result<(), LocalRunDirectoryError> {
    if keys.is_empty() {
        return Ok(());
    }
    let Some(mut record) = read_optional_run_record(root)? else {
        return Ok(());
    };
    let prior_len = record.edges.len();
    record.edges.retain(|key, _| !keys.contains(key));
    if record.edges.len() == prior_len {
        return Ok(());
    }
    write_run_record(root, &record)
}

/// Rewrites the run record for the attempt a counted edge starts: `running`, `attempts` the
/// new attempt's number and the edge's count in `edges` incremented, in one write under the
/// run lock. A run without `run.json` is left as it is.
fn count_run_record_edge(
    root: &OwnedFd,
    attempts: u64,
    key: &str,
) -> Result<(), LocalRunDirectoryError> {
    rewrite_run_record(root, |record| {
        record.state = RunState::Running;
        record.attempts = attempts;
        record.outcome = None;
        increment_edge(record, key)
    })
}

/// Increments the count `record` holds for the edge `key`.
fn increment_edge(record: &mut WorkflowRunRecord, key: &str) -> Result<(), LocalRunDirectoryError> {
    let count = record.edges.entry(key.to_owned()).or_insert(0);
    *count = count
        .checked_add(1)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    Ok(())
}

/// Writes `bytes` whole as `.private/<temporary>` with `mode` and renames it to `name` in
/// `directory` with `flags`, so an interrupted write leaves no entry there; a stale
/// temporary is replaced and a failed one removed. The caller serializes writers and syncs
/// `directory`.
pub(super) fn write_through_private(
    private: &OwnedFd,
    temporary: &str,
    directory: &OwnedFd,
    name: &str,
    bytes: &[u8],
    mode: Mode,
    flags: RenameFlags,
) -> Result<(), LocalRunDirectoryError> {
    match unlinkat(private, temporary, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(source) => {
            return Err(file_error(
                private,
                temporary,
                "remove stale temporary",
                source,
            ));
        }
    }
    let replaced = tree_copy::write_new_file_with_final_mode(private, temporary, bytes, mode)
        .map_err(file_operation_error)
        .and_then(|()| {
            renameat_with(private, temporary, directory, name, flags)
                .map_err(|source| file_error(directory, name, "replace", source))
        });
    if replaced.is_err() {
        let _ = unlinkat(private, temporary, AtFlags::empty());
    }
    replaced
}

/// The run's root `wait.json`, or `None` while the run does not wait; a record that does
/// not parse or validate is refused at its path.
fn read_optional_wait_record(root: &OwnedFd) -> Result<Option<WaitRecord>, LocalRunDirectoryError> {
    read_if_present(root, WAIT_RECORD_FILE, |root| {
        let bytes = read_regular_file(root, WAIT_RECORD_FILE)?;
        serde_json::from_slice::<WaitRecord>(&bytes)
            .ok()
            .filter(WaitRecord::is_valid)
            .ok_or_else(|| LocalRunDirectoryError::StateFile {
                path: file_locator(root, WAIT_RECORD_FILE),
                operation: "validate",
                source: Box::new(LocalRunDirectoryError::WaitRecordInvalid),
            })
    })
}

/// The wait copy `attempts/<N>/wait.json` of the attempt `attempt_number` of the run whose
/// directory is `root`, or `None` for an attempt that entered no wait.
pub(super) fn read_attempt_wait_record(
    root: &OwnedFd,
    attempt_number: u64,
) -> Result<Option<WaitRecord>, LocalRunDirectoryError> {
    let Some(name) = attempt_directory_name(attempt_number) else {
        return Ok(None);
    };
    let Some(attempts) = open_optional_directory(root, ATTEMPTS_DIRECTORY)? else {
        return Ok(None);
    };
    match open_optional_directory(&attempts, &name)? {
        Some(directory) => read_optional_wait_record(&directory),
        None => Ok(None),
    }
}

/// What `useful workflow run resume RUN_DIR` without `--from` finds before it takes the run
/// lock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WaitInspection {
    /// A live process holds the run lock.
    Locked(LocalRetryRejection),
    /// The run waits and no control, delivery or observed event resolves the wait.
    Held { wait: WaitRecord },
    /// `by` is the first matching control or Cloud delivery in ordinal order, or the first
    /// matching event observed by a live condition source.
    Satisfied { wait: WaitRecord, by: ResolvedBy },
    /// The wait's rule is outside the matcher's grammar (`wait_rule_invalid`).
    RuleInvalid { wait: WaitRecord, error: RuleError },
    /// The condition source could not read the condition an `external` wait's rule names
    /// (`wait_condition_unavailable`); the wait neither holds nor resolves.
    ConditionUnavailable {
        wait: WaitRecord,
        error: super::wait::ConditionError,
    },
    /// The run reads `running`, no process holds its lock and its latest attempt ended
    /// `continued` on `edge`: the process ended before the next attempt began, so the run
    /// continues from the edge's target, uncounted.
    Continued {
        edge: super::publication::ContinuationEdgeV1,
    },
    /// The run does not wait: `state` is its record's, or `None` for a run without a
    /// record; a record that reads `waiting` without a root wait record is one too.
    /// `successor` is the record's: set once a restart superseded the run, so the
    /// refusal can name it.
    NoWait {
        state: Option<RunState>,
        successor: Option<String>,
    },
}

/// What resolved a wait: a control under `controls/` for a rule on source `um`, a delivery under
/// `events/` on `cloud`, or an event observed by a condition source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResolvedBy {
    Control(ControlEvent),
    External(super::wait::ExternalEvent),
}

/// A `WaitInspection` with the run's directory and latest attempt number.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WaitProbe {
    pub run_directory: PathBuf,
    pub attempt_number: u64,
    pub inspection: WaitInspection,
}

impl WaitProbe {
    /// Whether a withdrawal recorded for the probed run is pending, read without the run lock
    /// a live process holds: the reader's read (`withdrawal_pending_for_reader`), since the
    /// holder may be a command that has not begun its attempt yet.
    pub fn withdrawal_pending(&self) -> Result<bool, LocalRunDirectoryError> {
        let (normalized, root) = open_run_root(&self.run_directory)?;
        let Some(state) = read_optional_state(&root)? else {
            return Ok(false);
        };
        Ok(withdrawal_pending_for_reader(
            &state.attempts,
            &super::wait::read_controls(&normalized)?,
            record_exited(&root)?,
        ))
    }

    /// Takes the probed run's controls lock (`ControlsLock`), waiting while another holds it;
    /// it is held until the returned value is dropped.
    pub fn lock_controls(&self) -> Result<ControlsLock, LocalRunDirectoryError> {
        let (_, root) = open_run_root(&self.run_directory)?;
        ControlsLock::take(&root)
    }
}

/// What the host condition reads of the run at `requested`: the run's id, its latest
/// attempt's execution root and its tree copy, `<run>/workflow/tree`.
pub(crate) struct HostConditionRun {
    pub(crate) run_id: String,
    pub(crate) execution_root: PathBuf,
    pub(crate) tree_copy: PathBuf,
}

/// Reads `HostConditionRun` for the run at `requested` without taking its lock; a run
/// without a run record or an attempt is `StateInvalid`.
pub(crate) fn host_condition_run(
    requested: &Path,
) -> Result<HostConditionRun, LocalRunDirectoryError> {
    let (normalized, root) = open_run_root(requested)?;
    let record = read_optional_run_record(&root)?.ok_or(LocalRunDirectoryError::StateInvalid)?;
    let state = read_state(&root)?;
    let latest = state
        .attempts
        .last()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    Ok(HostConditionRun {
        run_id: record.id,
        execution_root: PathBuf::from(&latest.execution_root),
        tree_copy: run_tree_copy_directory(&normalized),
    })
}

/// The first control under `run_directory`'s `controls/`, in ordinal order, that the rule
/// `wait`'s controls are read by (`controls_rule`) matches for the run `run_id`, `Ok(None)`
/// when none does and `Ok(None)` without reading the controls for a wait no control
/// resolves; a rule outside the grammar is `Err(RuleError)`.
fn control_resolution(
    run_directory: &Path,
    run_id: &str,
    wait: &WaitRecord,
) -> Result<Result<Option<ControlEvent>, RuleError>, LocalRunDirectoryError> {
    let Some(rule) = super::wait::controls_rule(wait) else {
        return Ok(Ok(None));
    };
    let controls = super::wait::read_controls(run_directory)?;
    Ok(super::wait::evaluate(&rule, run_id, wait, &controls).map(|control| control.cloned()))
}

/// The first matching delivery addressed to this wait, in recorded order.
fn recorded_event_resolution(
    deliveries: &[RunEvent],
    run_id: &str,
    wait: &WaitRecord,
) -> Result<Option<ExternalEvent>, RuleError> {
    let identity = wait.id();
    let events: Vec<_> = deliveries
        .iter()
        .filter(|event| event.wait == identity)
        .cloned()
        .map(RunEvent::into_external_event)
        .collect();
    super::wait::evaluate(&wait.rule, run_id, wait, &events).map(|event| event.cloned())
}

/// Probes the run at `requested` without taking its lock: a lock a live process holds is
/// `Locked`; otherwise the run record, the root wait record and the events decide: the
/// controls for a rule on source `um`; for a `host` or `credential` wait the controls a
/// `repair` wait is read by and, only when none resolves it, its observed condition;
/// for a `cloud` rule the deliveries recorded for this wait under `events/`; and
/// for a rule on any other source the events `conditions` observes now, never the controls.
/// Nothing is written.
pub fn inspect_wait(
    requested: &Path,
    conditions: &dyn super::wait::ConditionSource,
) -> Result<WaitProbe, LocalRunDirectoryError> {
    let (normalized, root) = open_run_root(requested)?;
    if query_run_lock(&root)?.is_some() {
        let snapshot =
            read_local_run_status(requested).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        return Ok(WaitProbe {
            run_directory: normalized,
            attempt_number: snapshot.current_attempt_number,
            inspection: WaitInspection::Locked(retry_rejection_from_snapshot(
                &snapshot,
                RetryIneligibilityReason::RunLocked,
            )),
        });
    }
    let Some(record) = read_optional_run_record(&root)? else {
        let state = read_state(&root)?;
        return Ok(WaitProbe {
            run_directory: normalized,
            attempt_number: state.current_attempt_number,
            inspection: WaitInspection::NoWait {
                state: None,
                successor: None,
            },
        });
    };
    let probe = |inspection| WaitProbe {
        run_directory: normalized.clone(),
        attempt_number: record.attempts,
        inspection,
    };
    if record.state == RunState::Running
        && let Some(edge) = read_state(&root)?
            .attempts
            .last()
            .filter(|attempt| attempt.state == AttemptStateV1::Continued)
            .and_then(|attempt| attempt.taken_edge.clone())
    {
        return Ok(probe(WaitInspection::Continued {
            edge: super::publication::ContinuationEdgeV1 {
                counted: false,
                ..edge
            },
        }));
    }
    if record.state != RunState::Waiting {
        return Ok(probe(WaitInspection::NoWait {
            state: Some(record.state),
            successor: record.successor.clone(),
        }));
    }
    let Some(wait) = read_optional_wait_record(&root)? else {
        return Ok(probe(WaitInspection::NoWait {
            state: Some(RunState::Waiting),
            successor: record.successor.clone(),
        }));
    };
    let resolved = if matches!(wait.kind, WaitKind::Host | WaitKind::Credential) {
        // A `control.retry` or `control.withdraw` naming the wait resolves it before
        // the condition is asked.
        match control_resolution(&normalized, &record.id, &wait)? {
            Ok(None) => {
                let events = if wait.kind == WaitKind::Host {
                    conditions.observe_host(&normalized, &wait)?
                } else {
                    conditions.observe_credential(&record.id, &wait)
                };
                super::wait::evaluate(&wait.rule, &record.id, &wait, &events)
                    .map(|event| event.cloned().map(ResolvedBy::External))
            }
            resolved => resolved.map(|control| control.map(ResolvedBy::Control)),
        }
    } else if wait.rule.source == super::wait::SOURCE {
        control_resolution(&normalized, &record.id, &wait)?
            .map(|control| control.map(ResolvedBy::Control))
    } else if wait.rule.source == super::wait::CLOUD_SOURCE {
        let deliveries = super::wait::read_run_events(&normalized)?;
        recorded_event_resolution(&deliveries, &record.id, &wait)
            .map(|event| event.map(ResolvedBy::External))
    } else {
        let events = match conditions.observe(&wait) {
            Ok(events) => events,
            Err(error) => {
                return Ok(probe(WaitInspection::ConditionUnavailable { wait, error }));
            }
        };
        super::wait::evaluate(&wait.rule, &record.id, &wait, &events)
            .map(|event| event.cloned().map(ResolvedBy::External))
    };
    let inspection = match resolved {
        Ok(None) => WaitInspection::Held { wait },
        Ok(Some(by)) => WaitInspection::Satisfied { wait, by },
        Err(error) => WaitInspection::RuleInvalid { wait, error },
    };
    Ok(probe(inspection))
}

/// Result of recording a delivery against a run's current wait.
pub enum RunEventDelivery {
    Recorded { ordinal: u64, path: PathBuf },
    Unchanged,
    RunLocked,
    WaitNotCurrent,
    EventNotAccepted,
}

/// Rechecks the wait under the run lock and holds that lock through the append, so a
/// concurrent resume or upgrade cannot consume the wait between these operations.
pub fn deliver_run_event(
    requested: &Path,
    event: &super::wait::RunEvent,
) -> Result<RunEventDelivery, LocalRunDirectoryError> {
    let (normalized, root) = open_run_root(requested)?;
    let lock = open_retry_lock(&root)?;
    match fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(Errno::AGAIN | Errno::ACCESS) => return Ok(RunEventDelivery::RunLocked),
        Err(source) => return Err(file_error(&root, LOCK_FILE, "lock", source)),
    }
    verify_retry_lock_identity(&root, &lock)?;
    let record = read_run_record(&root)?;
    if record.state != RunState::Waiting || record.successor.is_some() {
        return Ok(RunEventDelivery::WaitNotCurrent);
    }
    let Some(wait) = read_optional_wait_record(&root)?.filter(|wait| wait.id() == event.wait)
    else {
        return Ok(RunEventDelivery::WaitNotCurrent);
    };
    if wait.rule.source != super::wait::CLOUD_SOURCE || !wait.rule.event.contains(&event.event) {
        return Ok(RunEventDelivery::EventNotAccepted);
    }
    Ok(match super::wait::append_run_event(&normalized, event)? {
        Some((ordinal, path)) => RunEventDelivery::Recorded { ordinal, path },
        None => RunEventDelivery::Unchanged,
    })
}

/// Whether `controls` hold a `control.withdraw` naming no wait that no attempt of `attempts` has
/// honored: one recorded after the attempt before the current process's attempts settled. The
/// current process's attempts are the latest and, when backward or limited edges chained it to
/// earlier ones in the same process, those; a run with no earlier attempt has every such control
/// pending. So a withdrawal an earlier attempt ended on, outlived or honored as it settled
/// (whose `settledAt` `LocalAttemptOwner::spend_withdrawals` took after that read) is spent, and
/// one recorded while a `retry` or resume held the lock before creating its attempt is not. This
/// is the owner's read (`LocalAttemptOwner::withdrawal_pending`,
/// `ChildRunParent::withdrawal_pending`): an attempt in its cleanup is already terminal, and its
/// last read still sees a withdrawal recorded before its own `settledAt`. A reader that does not
/// own the latest attempt reads through `withdrawal_pending_for_reader`.
fn withdrawal_pending_in(attempts: &[LocalAttemptV1], controls: &[ControlEvent]) -> bool {
    let mut first = attempts.len();
    while let Some(attempt) = first.checked_sub(1).and_then(|index| attempts.get(index)) {
        first -= 1;
        let chained = attempt
            .continuation
            .as_ref()
            .and_then(|continuation| continuation.reason)
            == Some(super::publication::ContinuationReasonV1::Edge);
        if !chained {
            break;
        }
    }
    match first.checked_sub(1).and_then(|index| attempts.get(index)) {
        None => withdrawn_since(controls, None),
        Some(earlier) => {
            settled_at(earlier).is_some_and(|since| withdrawn_since(controls, Some(since)))
        }
    }
}

/// Whether `controls` hold a `control.withdraw` naming no wait that the attempt a reader that
/// does not own the latest of `attempts` finds next would honor: a withdrawal
/// (`WaitProbe::withdrawal_pending`), which may find the run held by a `retry` or `resume` that
/// has not begun its attempt. While the latest attempt's span is open, because it is unsettled
/// or ended `continued` while the run record does not read `exited` (`exited` false), the
/// reader answers as its owner does (`withdrawal_pending_in`); otherwise only one later than
/// the latest attempt's `settledAt` is pending, so one that attempt honored, or the run's
/// ending spent, is not. A command that holds the run asks `withdrawal_unhonored_in`, the same
/// rule over an open span.
fn withdrawal_pending_for_reader(
    attempts: &[LocalAttemptV1],
    controls: &[ControlEvent],
    exited: bool,
) -> bool {
    match attempts.last() {
        Some(latest)
            if latest.state.is_terminal()
                && (latest.state != AttemptStateV1::Continued || exited) =>
        {
            withdrawn_after_settlement(latest, controls)
        }
        _ => withdrawal_pending_in(attempts, controls),
    }
}

/// Whether a withdrawal is unhonored over the run at `normalized`, whose root is `root` and whose
/// locked state is `state`: the run record reads `running`, the latest attempt is unsettled or
/// ended `continued`, so no process honored or spent what was recorded over its span, and the
/// owner's read (`withdrawal_pending_in`) finds a `control.withdraw` naming no wait. A run
/// without a record has no unhonored withdrawal.
fn withdrawal_unhonored_in(
    normalized: &Path,
    root: &OwnedFd,
    state: &LocalRunStateV2,
) -> Result<bool, LocalRunDirectoryError> {
    let open = state.attempts.last().is_some_and(|latest| {
        !latest.state.is_terminal() || latest.state == AttemptStateV1::Continued
    });
    if !open
        || !read_optional_run_record(root)?.is_some_and(|record| record.state == RunState::Running)
    {
        return Ok(false);
    }
    Ok(withdrawal_pending_in(
        &state.attempts,
        &super::wait::read_controls(normalized)?,
    ))
}

/// Whether the run whose root is `root` reads `exited`; a run without a record does not.
fn record_exited(root: &OwnedFd) -> Result<bool, LocalRunDirectoryError> {
    Ok(read_optional_run_record(root)?.is_some_and(|record| record.state == RunState::Exited))
}

/// Takes the `settledAt` of the latest attempt in `store`, the state of the run at `normalized`,
/// again now when `withdrawn_after_settlement` holds for it, so every withdrawal recorded before
/// reads spent to the next attempt (`withdrawal_pending_in`). The caller holds the run lock and
/// the controls lock. An unsettled attempt, one no withdrawal is later than and unreadable
/// controls leave the state as it is.
fn spend_withdrawals_in(
    normalized: &Path,
    store: &StateStore,
) -> Result<(), LocalRunDirectoryError> {
    let Ok(controls) = super::wait::read_controls(normalized) else {
        return Ok(());
    };
    // The guard is released before the update below takes the state again.
    let later = {
        let state = lock_state(&store.current)?;
        withdrawn_after_settlement(current_attempt(&state)?, &controls)
    };
    if !later {
        return Ok(());
    }
    let now = timestamp(useful_support::utc_now())?;
    store.update(|state| {
        current_attempt_mut(state)?.settled_at = Some(now);
        Ok(())
    })
}

/// Runs `end` under the run's controls lock (`ControlsLock`) and releases the run lock `lock`,
/// which the caller verified, before the controls lock, also when `end` fails: a withdrawal
/// waiting for the controls lock then finds the run released. No caller may hold the controls
/// lock already.
fn end_under_controls(
    root: &OwnedFd,
    lock: File,
    end: impl FnOnce() -> Result<(), LocalRunDirectoryError>,
) -> Result<(), LocalRunDirectoryError> {
    let controls = ControlsLock::take(root)?;
    let ended = end();
    drop(lock);
    drop(controls);
    ended
}

/// Ends the `running` run at `normalized`, whose root is `root` and whose locked state is
/// `state`, with `outcome` once its process is gone: under the controls lock it marks the record
/// `exited` with `outcome` and the attempt count unchanged, then settles the latest attempt as
/// interrupted when it is unsettled, or spends the withdrawals later than its `settledAt` when
/// it is terminal (`spend_withdrawals_in`), and releases the run lock `lock` before the controls
/// lock.
fn end_running_run(
    normalized: &Path,
    root: &OwnedFd,
    lock: File,
    state: &LocalRunStateV2,
    outcome: &str,
) -> Result<(), LocalRunDirectoryError> {
    verify_retry_lock_identity(root, &lock)?;
    end_under_controls(root, lock, || {
        if let Some(record) = read_optional_run_record(root)? {
            update_run_record(root, RunState::Exited, record.attempts, Some(outcome))?;
        }
        let latest = state
            .attempts
            .last()
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        if latest.state.is_terminal() {
            let store = store_from_locked_snapshot(root, state)?;
            spend_withdrawals_in(normalized, &store)
        } else {
            settle_unsettled_attempt(root, state, latest)
        }
    })
}

/// Whether `attempt` is settled and `controls` hold a `control.withdraw` naming no wait later
/// than its `settledAt`: one its spend has not covered, which a later attempt would read as
/// pending (`withdrawal_pending_in`).
fn withdrawn_after_settlement(attempt: &LocalAttemptV1, controls: &[ControlEvent]) -> bool {
    attempt.state.is_terminal()
        && settled_at(attempt).is_some_and(|since| withdrawn_since(controls, Some(since)))
}

/// The time `attempt` settled, its creation when it records none; `None` when unreadable.
fn settled_at(attempt: &LocalAttemptV1) -> Option<OffsetDateTime> {
    let settled = attempt.settled_at.as_deref().unwrap_or(&attempt.created_at);
    OffsetDateTime::parse(settled, &Rfc3339).ok()
}

/// Whether `controls` hold a `control.withdraw` naming no wait recorded after `since`, or at
/// all when `since` is `None`.
fn withdrawn_since(controls: &[ControlEvent], since: Option<OffsetDateTime>) -> bool {
    controls.iter().any(|control| {
        control.event == super::wait::CONTROL_WITHDRAW
            && control.wait.is_none()
            && OffsetDateTime::parse(&control.at, &Rfc3339)
                .is_ok_and(|at| since.is_none_or(|since| at > since))
    })
}

/// A run's controls lock: an exclusive `flock` on the run directory itself, which nothing else
/// locks. A withdrawal holds it from its check that a live process holds the run through its
/// append, and that process holds it from its last read of the withdrawals through the release
/// of the run lock, so a withdrawal is appended only while the process will still read it, or
/// finds the run released. A process that chains attempts carries it from before the release of
/// one attempt's run lock into `acquire_local_continuation_bridged`, which drops it once the
/// next attempt's try of the run lock answered. Opaque; released when dropped.
pub struct ControlsLock {
    _directory: OwnedFd,
}

impl ControlsLock {
    /// Takes the lock of the run whose root is `root` on a description of its own, so it
    /// excludes another holder in this process too.
    fn take(root: &OwnedFd) -> Result<Self, LocalRunDirectoryError> {
        let directory = openat(
            root,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|source| file_error(root, ".", "open", source))?;
        flock(&directory, FlockOperation::LockExclusive)
            .map_err(|source| file_error(root, ".", "lock controls", source))?;
        Ok(Self {
            _directory: directory,
        })
    }
}

/// `withdrawal_pending_in`, the owner's read, for the run whose root is `root`, read from its
/// `state.json` and controls; a run without `state.json` has none pending.
fn read_withdrawal_pending(
    normalized: &Path,
    root: &OwnedFd,
) -> Result<bool, LocalRunDirectoryError> {
    let Some(state) = read_optional_state(root)? else {
        return Ok(false);
    };
    Ok(withdrawal_pending_in(
        &state.attempts,
        &super::wait::read_controls(normalized)?,
    ))
}

/// An earlier visit that supplies the restarted stage's control inputs during replay.
#[derive(Clone, Debug)]
pub struct ReplayControlSource {
    attempt_number: u64,
    step: String,
}

/// The control values an attempt of the run at `requested` starts with, read from the wait
/// copies of the attempts before `attempt_number` and the run's controls. An imported attempt's
/// copy is resolved by a control naming any run of the lineage: the run it was recorded under,
/// copied with it, a successor that carried the wait and recorded the control, or this run. A
/// `host` wait copy no control resolves was resolved by the host condition when the attempt
/// after it records continuation reason `host`; `reason` is the continuation reason of attempt
/// `attempt_number` while `state.json` does not record it yet. `pending_replay` names the
/// original visit when that unrecorded attempt restarts an earlier stage.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AttemptControls {
    /// `wait` and `resume_item` from the attempt immediately before, when it entered a wait
    /// a control or recorded event resolved, so only the attempt that continues the wait reads its
    /// fields; `answers` from every resolved `answer` wait, the latest per `then` step.
    /// A restarted stage reads its original visit's answers and wait fields.
    pub controls: super::step_runtime::ControlContext,
    /// The step a `control.retry` continues at and its `payload.agentProfiles`, the
    /// agent-profile replacement that step's child resolves with, from the latest earlier
    /// resolved wait however many attempts back.
    pub replacement: Option<(String, Value)>,
    /// The step this attempt continues after a credential wait was resolved by a retry.
    pub retried_credential_step: Option<String>,
}

pub fn attempt_controls(
    requested: &Path,
    attempt_number: u64,
    reason: Option<super::publication::ContinuationReasonV1>,
    pending_replay: Option<&ReplayControlSource>,
) -> Result<AttemptControls, LocalRunDirectoryError> {
    let (normalized, root) = open_run_root(requested)?;
    let mut resolved = AttemptControls::default();
    let Some(record) = read_optional_run_record(&root)? else {
        return Ok(resolved);
    };
    let state = read_optional_state(&root)?;
    let waits = resolved_attempt_waits(
        &normalized,
        &record,
        &root,
        state.as_ref(),
        attempt_number,
        reason,
        None,
    )?
    .waits;
    for (_, wait, resolution) in &waits {
        resolved.record_answers(&wait.then, wait, resolution.as_ref());
    }
    let recorded = state
        .as_ref()
        .and_then(|state| state.recorded_attempt(attempt_number));
    let source_controls = |source| attempt_controls(requested, source, None, None);
    resolved.continue_latest(
        &waits,
        attempt_number,
        recorded.is_some_and(continuation_changed_entry),
        state.as_ref(),
        &source_controls,
    )?;
    resolved.replay_stage_controls(recorded, pending_replay, &source_controls)?;
    Ok(resolved)
}

/// The earlier attempt and the stage whose visit there the recorded `attempt` restarted.
fn replayed_stage_source(attempt: &LocalAttemptV1) -> Option<(u64, &str)> {
    attempt
        .continuation
        .as_ref()?
        .control_replay_source(attempt.attempt_number.checked_sub(1)?)
        .filter(|(source, _)| *source < attempt.attempt_number)
}

fn continuation_changed_entry(attempt: &LocalAttemptV1) -> bool {
    attempt
        .continuation
        .as_ref()
        .is_some_and(super::publication::ContinuationRecordV1::changed_entry)
}

/// Whether the latest attempt of `nested` entered a wait that replays a resolution from
/// the running `root` at `prefix`, and the reason its next attempt would record.
pub fn replayed_nested_wait(
    root: &Path,
    nested: &Path,
    prefix: &[Value],
) -> Result<Option<ContinuationReasonV1>, LocalRunDirectoryError> {
    let (_, nested_handle) = open_run_root(nested)?;
    let Some(nested_record) = read_optional_run_record(&nested_handle)? else {
        return Ok(None);
    };
    let carried = read_carried_attempt_waits(root, None)?;
    let state = read_optional_state(&nested_handle)?;
    let (_, replay) = pair_nested_waits(
        &carried,
        &nested_handle,
        state.as_ref(),
        nested_record.attempts,
        prefix,
    )?;
    Ok(replay)
}

impl AttemptControls {
    /// The control values attempt `attempt_number` of the nested run at `nested` starts with.
    /// Controls are recorded on the root at `root` alone, the nested run being at the root's
    /// path `prefix` (each step and its item, when it fans out): the wait copies of the nested
    /// run's earlier attempts are paired with the root's wait copies by identity and full path
    /// or by replay. A carried wait that continues at its own step supplies `answers` at
    /// that step, even in a fresh nested run. A wait that continues at another step
    /// supplies answers there only after the nested run pairs with the carried wait. The
    /// nested run's own paired waits are read last, in its attempt order, so the latest per
    /// step is the latest the run itself was given. `reason` is the continuation reason of
    /// the root's attempt after its last recorded one, read for a carried copy that attempt
    /// continues while the root's `state.json` does not record it yet, as `attempt_controls`
    /// reads it. `pending_replay` describes the nested attempt's selected replay entry while
    /// its own `state.json` does not record that attempt.
    pub fn nested(
        root: &Path,
        nested: &Path,
        attempt_number: u64,
        prefix: &[Value],
        reason: Option<super::publication::ContinuationReasonV1>,
        pending_replay: Option<&ReplayControlSource>,
    ) -> Result<Self, LocalRunDirectoryError> {
        let carried = read_carried_attempt_waits(root, reason)?;
        let mut resolved = Self::default();
        for (_, wait, resolution) in &carried.waits {
            if wait.nested_then.is_none()
                && let Some([Value::String(step)]) = wait.step.strip_prefix(prefix)
            {
                resolved.record_answers(step, wait, resolution.as_ref());
            }
        }
        let (_, nested_handle) = open_run_root(nested)?;
        let state = read_optional_state(&nested_handle)?;
        let (waits, _) = pair_nested_waits(
            &carried,
            &nested_handle,
            state.as_ref(),
            attempt_number.saturating_sub(1),
            prefix,
        )?;
        // In the nested run's attempt order, so a step that received another step's answers
        // and then asked at its own step keeps the later answers.
        for (_, wait, resolution) in &waits {
            resolved.record_answers(&wait.then, wait, resolution.as_ref());
        }
        let source_controls = |source| Self::nested(root, nested, source, prefix, None, None);
        resolved.continue_latest(
            &waits,
            attempt_number,
            false,
            state.as_ref(),
            &source_controls,
        )?;
        let recorded = state
            .as_ref()
            .and_then(|state| state.recorded_attempt(attempt_number));
        resolved.replay_stage_controls(recorded, pending_replay, &source_controls)?;
        Ok(resolved)
    }

    /// Replace just the restarted stage's mapped controls. A recorded continuation names
    /// the visit it used, and a continuation about to begin supplies its selection.
    fn replay_stage_controls(
        &mut self,
        recorded: Option<&LocalAttemptV1>,
        pending_replay: Option<&ReplayControlSource>,
        source_controls: &impl Fn(u64) -> Result<Self, LocalRunDirectoryError>,
    ) -> Result<(), LocalRunDirectoryError> {
        let replay = match recorded {
            Some(attempt) => replayed_stage_source(attempt),
            None => pending_replay.map(|replay| (replay.attempt_number, replay.step.as_str())),
        };
        if let Some((attempt_number, step)) = replay {
            let mut source = source_controls(attempt_number)?.controls;
            self.controls.answers.remove(step);
            self.controls
                .answers
                .extend(source.answers.remove_entry(step));
            self.controls.wait.remove(step);
            self.controls.wait.extend(source.wait.remove_entry(step));
        }
        Ok(())
    }

    /// Keeps the answers of `wait` for `step` when `resolution` is the `control.answer` that
    /// resolved it, the latest per step.
    fn record_answers(
        &mut self,
        step: &str,
        wait: &WaitRecord,
        resolution: Option<&WaitResolution>,
    ) {
        if let Some(WaitResolution::Control(control)) = resolution
            && wait.kind == super::wait::WaitKind::Answer
            && control.event == super::wait::CONTROL_ANSWER
            && let Some(answers) = control
                .payload
                .as_ref()
                .and_then(|payload| payload.get("answers"))
        {
            self.controls
                .answers
                .insert(step.to_owned(), Arc::new(answers.clone()));
        }
    }

    /// Reads the latest of the earlier attempts' `waits`, in attempt order, and what resolved
    /// it, if anything: the agent-profile replacement of a `control.retry`, of which the host
    /// condition carries none, and, for the attempt `attempt_number` immediately after it, the
    /// `wait.<field>` values `continued_wait_fields` derives and the element it resumes at.
    /// `state` records which attempts restarted a stage from an earlier visit, and
    /// `source_controls` gives the control values of the attempt that ran such a visit.
    fn continue_latest(
        &mut self,
        waits: &[ResolvedAttemptWait],
        attempt_number: u64,
        changed_entry: bool,
        state: Option<&LocalRunStateV2>,
        source_controls: &impl Fn(u64) -> Result<Self, LocalRunDirectoryError>,
    ) -> Result<(), LocalRunDirectoryError> {
        let Some((number, wait, Some(resolution))) = waits.last() else {
            return Ok(());
        };
        let target = continued_step(wait, resolution).to_owned();
        if let WaitResolution::Control(control) = resolution
            && control.event == super::wait::CONTROL_RETRY
            && let Some(profiles) = control
                .payload
                .as_ref()
                .and_then(|payload| payload.get("agentProfiles"))
        {
            self.replacement = Some((target.clone(), profiles.clone()));
        }
        // Only the attempt continuing the wait reads its resolution's fields. If workspace
        // replay starts earlier, an operator retry returning to the same step still gives it
        // its fields. It reruns prior fan-out elements to reconstruct their writes.
        let replays_retry = matches!(resolution, WaitResolution::Control(_))
            && retried_in_place(wait, resolution, &target);
        if number + 1 != attempt_number || (changed_entry && !replays_retry) {
            return Ok(());
        }
        if wait.kind == WaitKind::Credential && replays_retry {
            self.retried_credential_step = Some(target.clone());
        }
        if !changed_entry
            && let Some((step, item)) = fan_out_element(&wait.step)
            && step == target
        {
            self.controls.resume_item = Some((target.clone(), item));
        }
        let (restarted_from, retried) = continued_wait_fields(waits, |entered, step| {
            replayed_stage_source(state?.recorded_attempt(entered)?)
                .filter(|(_, restarted)| *restarted == step)
                .map(|(source, _)| source)
        });
        let mut fields = match restarted_from {
            Some(source) => source_controls(source)?
                .controls
                .wait
                .remove(&target)
                .unwrap_or_default(),
            None => BTreeMap::new(),
        };
        fields.extend(retried);
        self.controls.wait.insert(target, fields);
        Ok(())
    }
}

/// What resolved an earlier attempt's wait copy.
#[derive(Clone, Debug)]
enum WaitResolution {
    /// The control that resolved it.
    Control(ControlEvent),
    /// The Cloud event delivered for this external wait.
    Event(ExternalEvent),
    /// A `host` or `credential` condition. It carries no payload.
    Condition,
}

impl WaitResolution {
    /// The text fields of the control or recorded event payload.
    fn fields(&self) -> impl Iterator<Item = (String, String)> + '_ {
        let payload = match self {
            Self::Control(control) => control.payload.as_ref(),
            Self::Event(event) => Some(&event.payload),
            Self::Condition => None,
        };
        payload
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
    }
}

/// An earlier attempt's number, its wait copy and what resolved the wait, if anything.
type ResolvedAttemptWait = (u64, WaitRecord, Option<WaitResolution>);

#[derive(Default)]
struct ResolvedRootWaits {
    waits: Vec<ResolvedAttemptWait>,
    latest_replay: Option<ContinuationReasonV1>,
}

fn can_skip_attempt_without_wait(attempt: &LocalAttemptV1) -> bool {
    matches!(
        attempt.state,
        AttemptStateV1::Interrupted | AttemptStateV1::Cancelled | AttemptStateV1::WorkflowFailed
    )
}

#[derive(Default)]
struct CarriedAttemptWaits {
    root_attempt: u64,
    waits: Vec<ResolvedAttemptWait>,
    skippable_attempts: BTreeSet<u64>,
}

/// Reads all the root's wait copies for exact pairing and answer history. While a nested
/// run executes, the recorded attempt count includes the live root attempt. Earlier failed,
/// cancelled and interrupted attempts can be skipped during replay when they have no copy.
fn read_carried_attempt_waits(
    root: &Path,
    reason: Option<ContinuationReasonV1>,
) -> Result<CarriedAttemptWaits, LocalRunDirectoryError> {
    let (normalized, root) = open_run_root(root)?;
    let Some(record) = read_optional_run_record(&root)? else {
        return Ok(CarriedAttemptWaits::default());
    };
    let root_attempt = record.attempts;
    let state = read_optional_state(&root)?;
    let waits = resolved_attempt_waits(
        &normalized,
        &record,
        &root,
        state.as_ref(),
        root_attempt.saturating_add(1),
        reason,
        None,
    )?
    .waits;
    let skippable_attempts = state
        .iter()
        .flat_map(|state| &state.attempts)
        .filter(|attempt| can_skip_attempt_without_wait(attempt))
        .map(|attempt| attempt.attempt_number)
        .collect();
    Ok(CarriedAttemptWaits {
        root_attempt,
        waits,
        skippable_attempts,
    })
}

/// Pairs each nested wait with the root copy that carried or replayed it. Replays can only
/// read the chain of resolved waits immediately before the running root attempt, passing
/// over failed, cancelled or interrupted root attempts without a wait copy. A carrier can
/// replay once per nested run. After pairing by identity, it can only replay when a moved
/// entry reruns the waiting step. Reports a replay reason only if the requested latest
/// attempt entered a wait and paired by replay.
fn pair_nested_waits(
    carried: &CarriedAttemptWaits,
    nested: &OwnedFd,
    state: Option<&LocalRunStateV2>,
    through_attempt: u64,
    prefix: &[Value],
) -> Result<(Vec<ResolvedAttemptWait>, Option<ContinuationReasonV1>), LocalRunDirectoryError> {
    let mut copies = carried
        .waits
        .iter()
        .rev()
        .skip_while(|(number, _, _)| *number >= carried.root_attempt)
        .peekable();
    let mut chain = Vec::new();
    for number in (1..carried.root_attempt).rev() {
        if let Some(copy) = copies.next_if(|(attempt, _, _)| *attempt == number) {
            if copy.2.is_none() {
                break;
            }
            chain.push(copy);
        } else if !carried.skippable_attempts.contains(&number) {
            break;
        }
    }

    #[derive(Clone, Copy)]
    enum Pairing {
        Identity {
            root_attempt: u64,
            nested_attempt: u64,
        },
        Replay,
    }
    let recorded = |number| state?.recorded_attempt(number);
    let mut paired = BTreeMap::new();
    let mut waits = Vec::new();
    let mut replay = None;
    for number in 1..=through_attempt {
        let Some(wait) = read_attempt_wait_record(nested, number)? else {
            continue;
        };
        let same_step = |carrier: &WaitRecord| {
            carrier.kind == wait.kind
                && carrier.step.strip_prefix(prefix) == Some(wait.step.as_slice())
        };
        let exact = carried
            .waits
            .iter()
            .find(|(_, carrier, _)| same_step(carrier) && carrier.since == wait.since);
        let resolution = if let Some((root_attempt, carrier, resolution)) = exact {
            let identity = Pairing::Identity {
                root_attempt: *root_attempt,
                nested_attempt: number,
            };
            let pairing = paired.entry(carrier.id()).or_insert(identity);
            if matches!(pairing, Pairing::Identity { .. }) {
                *pairing = identity;
            }
            resolution.clone()
        } else if matches!(wait.step.as_slice(), [Value::String(_)])
            && let Some((carrier_attempt, carrier, resolution, reason)) =
                chain
                    .iter()
                    .find_map(|(carrier_attempt, carrier, resolution)| {
                        if !same_step(carrier)
                            || carrier.nested_then.as_deref() != Some(wait.then.as_str())
                        {
                            return None;
                        }
                        let Some(resolution @ WaitResolution::Control(control)) = resolution else {
                            return None;
                        };
                        let reason = match (wait.kind, control.event.as_str()) {
                            (super::wait::WaitKind::Answer, super::wait::CONTROL_ANSWER)
                                if super::wait::wait_questions(&carrier.payload)
                                    == super::wait::wait_questions(&wait.payload) =>
                            {
                                ContinuationReasonV1::Resume
                            }
                            (super::wait::WaitKind::Repair, super::wait::CONTROL_RETRY) => {
                                ContinuationReasonV1::Retry
                            }
                            _ => return None,
                        };
                        Some((*carrier_attempt, carrier, resolution, reason))
                    })
        {
            let id = carrier.id();
            let can_replay = match paired.get(&id).copied() {
                None => true,
                Some(Pairing::Replay) => false,
                Some(Pairing::Identity {
                    root_attempt,
                    nested_attempt,
                }) => {
                    let after_identity = nested_attempt + 1;
                    root_attempt == carrier_attempt
                        && matches!(waits.last(), Some((last, _, Some(_))) if *last == nested_attempt)
                        && recorded(after_identity).is_some_and(continuation_changed_entry)
                        && (after_identity..number).all(|skipped| {
                            recorded(skipped).is_some_and(can_skip_attempt_without_wait)
                        })
                }
            };
            if can_replay {
                paired.insert(id, Pairing::Replay);
                if number == through_attempt {
                    replay = Some(reason);
                }
                Some(resolution.clone())
            } else {
                None
            }
        } else {
            None
        };
        waits.push((number, wait, resolution));
    }
    Ok((waits, replay))
}

/// The step a wait `resolution` resolved continues at: its `onHandBack` for a
/// `control.hand_back`, else its `then`.
fn continued_step<'a>(wait: &'a WaitRecord, resolution: &WaitResolution) -> &'a str {
    match (resolution, &wait.on_hand_back) {
        (WaitResolution::Control(control), Some(step))
            if control.event == super::wait::CONTROL_HAND_BACK =>
        {
            step
        }
        _ => &wait.then,
    }
}

/// Whether `resolution` retries `wait` in place at `step`, the step it continues at: a
/// `control.retry` of a `repair`, `host` or `credential` wait entered at that step, or
/// its resolved condition.
fn retried_in_place(wait: &WaitRecord, resolution: &WaitResolution, step: &str) -> bool {
    let retried = match resolution {
        WaitResolution::Control(control) => {
            control.event == super::wait::CONTROL_RETRY
                && matches!(
                    wait.kind,
                    WaitKind::Repair | WaitKind::Host | WaitKind::Credential
                )
        }
        WaitResolution::Condition => true,
        WaitResolution::Event(_) => false,
    };
    retried && wait.step.first().and_then(Value::as_str) == Some(step)
}

/// The `wait.<field>` values the attempt continuing the last of `waits`, the earlier attempts'
/// resolved wait copies in attempt order, starts with at the step that wait continues at: the
/// string fields of the control or recorded event that resolved it. When it was retried in place
/// (`retried_in_place`), the fields are laid over the
/// ones the attempt that entered the wait had there, found the same way from the copy of the
/// attempt immediately before it, resolved and continuing at the same step, and so on back; a
/// retried step thus keeps the fields of the control that first started it, under each retry's
/// own, through successive retries. Any other wait or control keeps nothing
/// earlier. An attempt that entered a retried wait at the stage it restarted from an earlier
/// visit started that stage with the visit's fields, which no wait copy before it holds:
/// `replay_source` names the attempt that ran the visit, the search ends there, and the caller
/// lays the returned fields over the ones that attempt gave the step.
fn continued_wait_fields(
    waits: &[ResolvedAttemptWait],
    replay_source: impl Fn(u64, &str) -> Option<u64>,
) -> (Option<u64>, BTreeMap<String, String>) {
    let mut layers = Vec::new();
    let mut entries = waits.iter().rev().peekable();
    let mut target = None;
    let mut restarted_from = None;
    while let Some((number, wait, Some(resolution))) = entries.next() {
        let step = continued_step(wait, resolution);
        if target.is_some_and(|target| target != step) {
            break;
        }
        target = Some(step);
        layers.push(resolution);
        if !retried_in_place(wait, resolution, step) {
            break;
        }
        restarted_from = replay_source(*number, step);
        if restarted_from.is_some()
            || entries
                .peek()
                .is_none_or(|(previous, _, _)| previous.checked_add(1) != Some(*number))
        {
            break;
        }
    }
    let mut fields = BTreeMap::new();
    for resolution in layers.into_iter().rev() {
        fields.extend(resolution.fields());
    }
    (restarted_from, fields)
}

/// The resolutions a handover can replay for an equivalent root wait.
fn root_wait_replay_reason(
    wait: &WaitRecord,
    prior: &WaitRecord,
    resolution: &WaitResolution,
) -> Option<ContinuationReasonV1> {
    if wait.is_carried()
        || prior.is_carried()
        || wait.kind != prior.kind
        || wait.step != prior.step
        || wait.then != prior.then
        || wait.on_hand_back != prior.on_hand_back
    {
        return None;
    }
    let elsewhere = wait.step.first().and_then(Value::as_str) != Some(&wait.then);
    match (wait.kind, resolution) {
        (super::wait::WaitKind::Answer, WaitResolution::Control(control))
            if elsewhere
                && control.event == super::wait::CONTROL_ANSWER
                && super::wait::wait_questions(&wait.payload)
                    == super::wait::wait_questions(&prior.payload) =>
        {
            Some(ContinuationReasonV1::Resume)
        }
        (super::wait::WaitKind::Repair, WaitResolution::Control(control))
            if elsewhere && control.event == super::wait::CONTROL_RETRY =>
        {
            Some(ContinuationReasonV1::Retry)
        }
        (_, WaitResolution::Event(_)) if wait.rule == prior.rule => {
            Some(ContinuationReasonV1::Resume)
        }
        _ => None,
    }
}

/// Each wait copy of the attempts before `attempt_number` of the run at `root`, in attempt
/// order, with what resolved it: the control read by `controls_rule`, the first matching
/// event delivered to a Cloud wait's identity, or, for a `host` or `credential` wait copy,
/// the condition when the next attempt's reason is `host` or `resume` respectively. Read
/// that reason from `state.json` or from `reason` for the attempt about to begin. An
/// imported attempt's copy is resolved by a control naming any run of the
/// lineage: the run it was recorded under, copied with it, a successor that carried the wait
/// and recorded the control, or this run. A moved-entry attempt can also replay the most
/// recent resolution once. `entered` is a candidate copy of `attempt_number` not yet written.
fn resolved_attempt_waits(
    normalized: &Path,
    record: &WorkflowRunRecord,
    root: &OwnedFd,
    state: Option<&LocalRunStateV2>,
    attempt_number: u64,
    reason: Option<super::publication::ContinuationReasonV1>,
    entered: Option<&WaitRecord>,
) -> Result<ResolvedRootWaits, LocalRunDirectoryError> {
    let controls = super::wait::read_controls(normalized)?;
    let deliveries = super::wait::read_run_events(normalized)?;
    let recorded = |number: u64| state?.recorded_attempt(number);
    let imported = |number: u64| recorded(number).is_some_and(|attempt| attempt.imported.is_some());
    // The continuation reason of attempt `number`: recorded, or the caller's for the attempt
    // not yet begun.
    let reason_of = |number: u64| match recorded(number) {
        Some(attempt) => attempt
            .continuation
            .as_ref()
            .and_then(super::publication::ContinuationRecordV1::reason),
        None if number == attempt_number => reason,
        None => None,
    };
    let mut history = ResolvedRootWaits::default();
    for number in 1..=attempt_number {
        let copy = if number == attempt_number {
            entered.cloned()
        } else {
            read_attempt_wait_record(root, number)?
        };
        let Some(wait) = copy else {
            continue;
        };
        // The copy of a wait an imported attempt entered was resolved under some run of the
        // lineage: the run the attempt was recorded under, or a successor that carried the
        // wait. Every control here was recorded on this run or copied along the lineage, so
        // each is read as its own run's; a wait this run itself entered is resolved by a
        // control naming this run alone.
        let control = super::wait::controls_rule(&wait).and_then(|rule| {
            if imported(number) {
                controls.iter().find(|control| {
                    super::wait::evaluate(
                        &rule,
                        &control.run,
                        &wait,
                        std::slice::from_ref(*control),
                    )
                    .ok()
                    .flatten()
                    .is_some()
                })
            } else {
                super::wait::evaluate(&rule, &record.id, &wait, &controls)
                    .ok()
                    .flatten()
            }
            .cloned()
        });
        let mut resolution = match control {
            Some(control) => Some(WaitResolution::Control(control)),
            None if wait.rule.source == super::wait::CLOUD_SOURCE => {
                recorded_event_resolution(&deliveries, &record.id, &wait)
                    .ok()
                    .flatten()
                    .map(WaitResolution::Event)
            }
            None if matches!(
                (wait.kind, reason_of(number.saturating_add(1))),
                (WaitKind::Host, Some(ContinuationReasonV1::Host))
                    | (WaitKind::Credential, Some(ContinuationReasonV1::Resume))
            ) =>
            {
                Some(WaitResolution::Condition)
            }
            None => None,
        };
        let replay = if resolution.is_none()
            && history.latest_replay.is_none()
            && recorded(number).is_some_and(continuation_changed_entry)
            && let Some((previous, prior, Some(resolved))) = history.waits.last()
            && (previous + 1..number)
                .all(|skipped| recorded(skipped).is_some_and(can_skip_attempt_without_wait))
            && let Some(reason) = root_wait_replay_reason(&wait, prior, resolved)
        {
            resolution = Some(resolved.clone());
            Some(reason)
        } else {
            None
        };
        history.latest_replay = replay;
        history.waits.push((number, wait, resolution));
    }
    Ok(history)
}

/// Ends the nested run at `nested` with `outcome` as `end_waiting` ends a waiting run, when it
/// still waits on the wait its root carries as `wait`; a nested run that waits on no such wait
/// is left as it is. A nested run another process holds is `StateConflict`.
fn end_carried_wait(
    nested: &Path,
    wait: &WaitRecord,
    outcome: &str,
) -> Result<(), LocalRunDirectoryError> {
    let LocalContinuationOpen::Acquired(pending) = acquire_local_continuation(nested)? else {
        return Err(LocalRunDirectoryError::StateConflict);
    };
    match pending.wait()? {
        Some(nested_wait) if nested_wait.id() == wait.id() => pending.end_waiting(outcome),
        _ => Ok(()),
    }
}

/// What a wait record's `payload.child` names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WaitChild {
    /// The payload names no child.
    Absent,
    /// The waiting step's own child: the canonical `children/<step>/<NNNNNN>` or, for a
    /// fan-out waiting at element n, `children/<step>/<n>/<NNNNNN>`, relative to the run
    /// directory.
    Owned { locator: PathBuf, item: Option<u64> },
    /// A wait carried from a nested run: `locator` names the immediate nested run in
    /// `Owned`'s canonical form, and `step` and `child` are the remaining waiting position
    /// and child path relative to that nested run.
    Carried {
        locator: PathBuf,
        item: Option<u64>,
        step: Vec<Value>,
        child: PathBuf,
    },
    /// Anything else: another step's or element's child, a path that is not canonical, or a
    /// value that is not a path.
    Unowned,
}

/// Reads the child `wait`'s payload names against the waiting step and element the record
/// itself holds. The locator is evidence to check, never a path to follow: nothing is opened,
/// and only the exact canonical form of the waiting step's child is `Owned`, or `Carried`
/// under the waiting element's nested run for a carried wait.
pub fn wait_child(wait: &WaitRecord) -> WaitChild {
    let Some(locator) = wait.payload.get("child") else {
        return WaitChild::Absent;
    };
    let Some(locator) = locator.as_str() else {
        return WaitChild::Unowned;
    };
    let segments = locator.split('/').collect::<Vec<_>>();
    let Some((taken, item, nested_position)) = canonical_child_at(&wait.step, &segments) else {
        return WaitChild::Unowned;
    };
    let (head, rest) = segments.split_at(taken);
    let mut position = nested_position;
    let mut segments = rest;
    while !position.is_empty() {
        let Some((taken, _, nested)) = canonical_child_at(position, segments) else {
            return WaitChild::Unowned;
        };
        position = nested;
        segments = &segments[taken..];
    }
    if !segments.is_empty() {
        return WaitChild::Unowned;
    }
    if nested_position.is_empty() {
        WaitChild::Owned {
            locator: PathBuf::from(locator),
            item,
        }
    } else if wait.is_carried() {
        WaitChild::Carried {
            locator: PathBuf::from(head.join("/")),
            item,
            step: nested_position.to_vec(),
            child: PathBuf::from(rest.join("/")),
        }
    } else {
        WaitChild::Unowned
    }
}

/// Consumes the first step and its optional fan-out item and checks its child locator.
fn canonical_child_at<'a>(
    position: &'a [Value],
    segments: &[&str],
) -> Option<(usize, Option<u64>, &'a [Value])> {
    let [Value::String(step), rest @ ..] = position else {
        return None;
    };
    let item = fan_out_element(position).map(|(_, item)| item);
    let nested = &rest[usize::from(item.is_some())..];
    Some((canonical_child(step, item, segments)?, item, nested))
}

/// How many of `segments` the canonical child locator of `step`, at fan-out element
/// `element`, takes from their start: `children/<step>/<NNNNNN>` or
/// `children/<step>/<n>/<NNNNNN>`; `None` when they do not start with it.
fn canonical_child(step: &str, element: Option<u64>, segments: &[&str]) -> Option<usize> {
    if !super::schema_common::is_identifier(step) {
        return None;
    }
    let expected_element = match element {
        Some(item) => Some(attempt_directory_name(item)?),
        None => None,
    };
    let (ordinal, taken) = match (segments, expected_element.as_deref()) {
        ([CHILDREN_DIRECTORY, named, ordinal, ..], None) if *named == step => (*ordinal, 3),
        ([CHILDREN_DIRECTORY, named, named_element, ordinal, ..], Some(expected))
            if *named == step && *named_element == expected =>
        {
            (*ordinal, 4)
        }
        _ => return None,
    };
    let canonical = ordinal
        .parse::<u64>()
        .ok()
        .filter(|ordinal| *ordinal < 1_000_000)
        .and_then(attempt_directory_name);
    (canonical.as_deref() == Some(ordinal)).then_some(taken)
}

/// A directly continued child can record a rebuild from a stage outside its own
/// partition. Its execution root names the creating step below that stage.
pub(super) fn is_inherited_stage_workspace_path(
    execution_root: &Path,
    stage: &str,
    step: &str,
) -> bool {
    if !execution_root.ends_with(Path::new(WORKSPACES_DIRECTORY).join(step)) {
        return false;
    }
    let is_ordinal = |directory: &Path| {
        directory
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.parse()
                    .ok()
                    .and_then(attempt_directory_name)
                    .as_deref()
                    == Some(name)
            })
    };
    let mut run = execution_root.ancestors().nth(2);
    while let Some(parent) = run
        .filter(|directory| is_ordinal(directory))
        .and_then(Path::parent)
    {
        let stage_directory = if is_ordinal(parent) {
            parent.parent()
        } else {
            Some(parent)
        };
        let Some((stage_directory, children)) =
            stage_directory.and_then(|directory| Some((directory, directory.parent()?)))
        else {
            return false;
        };
        if children.file_name() != Some(CHILDREN_DIRECTORY.as_ref()) {
            return false;
        }
        let Some(name) = stage_directory
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| super::schema_common::is_identifier(name))
        else {
            return false;
        };
        if name == stage {
            return true;
        }
        run = children.parent();
    }
    false
}

/// Whether the latest attempt of the run at `requested` ended `failed`, read without the run
/// lock: the evidence that selects a repair continuation over a fresh child, which the
/// continuation reads again under the lock.
pub fn latest_attempt_failed(requested: &Path) -> Result<bool, LocalRunDirectoryError> {
    let (_, root) = open_run_root(requested)?;
    let state = read_state(&root)?;
    Ok(state
        .attempts
        .last()
        .is_some_and(|attempt| attempt.state == AttemptStateV1::WorkflowFailed))
}

/// Validates the run's immutable metadata and current state before result reconciliation.
/// Acquisition reads and validates both records again under the run lock.
pub fn validate_local_run_records(requested: &Path) -> Result<(), LocalRunDirectoryError> {
    let (_, root) = open_run_root(requested)?;
    let run = read_run(&root)?;
    let state = read_state(&root)?;
    validate_run_state_pair(&run, &state)
}

/// The latest child run of `step` under the run at `requested`, its run record's state and
/// its fan-out element, or `None` before the step, or the element, has run a child. When
/// the run record's `position` is `[<step>, {"item": n}]` it is the highest ordinal under
/// `children/<step>/<n>/`; otherwise the highest ordinal under the highest element's
/// directory, or under `children/<step>/` for a plain step.
pub fn latest_child_run(
    requested: &Path,
    step: &str,
) -> Result<Option<(PathBuf, RunState, Option<u64>)>, LocalRunDirectoryError> {
    if !super::schema_common::is_identifier(step) {
        return Err(LocalRunDirectoryError::InvalidPath);
    }
    let (normalized, root) = open_run_root(requested)?;
    let named = position_element(&root, step)?;
    let Some(children) = open_optional_directory(&root, CHILDREN_DIRECTORY)? else {
        return Ok(None);
    };
    let Some(step_directory) = open_optional_directory(&children, step)? else {
        return Ok(None);
    };
    let step_path = normalized.join(CHILDREN_DIRECTORY).join(step);
    let (element_path, element, item) = match named {
        Some(item) => {
            let name = attempt_directory_name(item).ok_or(LocalRunDirectoryError::StateInvalid)?;
            let Some(element) = open_optional_directory(&step_directory, &name)? else {
                return Ok(None);
            };
            (step_path.join(name), element, item)
        }
        None => match step_child_entries(&step_directory, read_run_record)?.pop() {
            None => return Ok(None),
            Some((_, name, StepChildEntry::Child(record))) => {
                return Ok(Some((step_path.join(name), record.state, None)));
            }
            Some((item, name, StepChildEntry::Element(element))) => {
                (step_path.join(name), element, item)
            }
        },
    };
    Ok(latest_child_in(&element)?
        .map(|(name, record)| (element_path.join(name), record.state, Some(item))))
}

/// The fan-out element of `step` the run record's `position` names, the element an
/// abandoned fan-out resumes at even before its child exists, or `None` when the position
/// names no element of `step`.
pub fn positioned_element(
    requested: &Path,
    step: &str,
) -> Result<Option<u64>, LocalRunDirectoryError> {
    let (_, root) = open_run_root(requested)?;
    position_element(&root, step)
}

fn position_element(root: &OwnedFd, step: &str) -> Result<Option<u64>, LocalRunDirectoryError> {
    Ok(read_optional_run_record(root)?.and_then(|record| {
        fan_out_element(&record.position).and_then(|(named, item)| (named == step).then_some(item))
    }))
}

/// The lock a live process holds on the run whose root is `root`, read without taking it.
fn query_run_lock(root: &OwnedFd) -> Result<Option<Flock>, LocalRunDirectoryError> {
    let lock = openat(
        root,
        LOCK_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|source| file_error(root, LOCK_FILE, "open", source))?;
    verify_retry_lock_identity(root, &lock)?;
    query_status_lock(&lock).map_err(|source| file_error(root, LOCK_FILE, "query lock", source))
}

/// The process that holds the lock of the run at `requested`, or `None` while no other
/// process does; the lock is only queried, never taken.
pub fn lock_holder(
    requested: &Path,
) -> Result<Option<rustix::process::Pid>, LocalRunDirectoryError> {
    let (_, root) = open_run_root(requested)?;
    Ok(query_run_lock(&root)?.and_then(|lock| lock.pid))
}

/// Whether `value` has the form of a run record's id: `run_` and a lowercase ULID.
pub fn is_run_id(value: &str) -> bool {
    super::schema_common::is_prefixed_ulid(value, RUN_ID_PREFIX)
}

/// The canonical directory of the run `id` under `home` whose `run.json` carries `id`: the
/// one `workflows/<definition id>/runs/<id>/`, then the home's own `runs/<id>/`, then any
/// entry of the home's `runs/`, which a caller may have named with `--run-dir`. A value
/// that is not a run id is `InvalidPath`, and an id no run under the home has is
/// `RunNotFound`.
pub fn locate_run(home: &WorkflowHome, id: &str) -> Result<PathBuf, LocalRunDirectoryError> {
    if !is_run_id(id) {
        return Err(LocalRunDirectoryError::InvalidPath);
    }
    let carrying = |candidate: &Path| {
        let (normalized, root) = open_run_root(candidate).ok()?;
        read_run_record(&root)
            .is_ok_and(|record| record.id == id)
            .then_some(normalized)
    };
    let home_runs = home.home_runs_directory();
    if let Some(found) = home_definitions(home)?
        .into_iter()
        .map(|definition| home.runs_directory(&definition).join(id))
        .chain([home_runs.join(id)])
        .find_map(|candidate| carrying(&candidate))
    {
        return Ok(found);
    }
    sorted_entries(&home_runs)?
        .into_iter()
        .find_map(|entry| carrying(&home_runs.join(entry)))
        .ok_or(LocalRunDirectoryError::RunNotFound)
}

/// One root run under the `useful` home, as `list_runs` reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListedRun {
    pub directory: PathBuf,
    pub record: WorkflowRunRecord,
    pub wait: Option<WaitRecord>,
}

impl ListedRun {
    /// Whether the run is drifted: its record reads `running` or `waiting` and its
    /// revision is below `current`, its definition's current revision. A run with no
    /// revision and an exited run never drift.
    pub fn drifted(&self, current: u64) -> bool {
        matches!(self.record.state, RunState::Running | RunState::Waiting)
            && self
                .record
                .revision
                .is_some_and(|revision| revision < current)
    }
}

/// Every root run under the `useful` home in `id` order, and each `runs/` entry that is not a
/// readable run directory with the reason.
#[derive(Debug)]
pub struct RunListing {
    pub runs: Vec<ListedRun>,
    pub unreadable: Vec<(PathBuf, LocalRunDirectoryError)>,
}

/// Lists every `workflows/<definition id>/runs/<run id>/` under `home` and every entry of
/// the home's own `runs/` that holds a `run.json`, with its root wait record, taking no
/// lock and writing nothing. A replay checkout beside a run is passed by. A missing `workflows/` or `runs/` directory lists nothing. An
/// entry of the home's `runs/` with no `run.json` is a run with no record, which a caller
/// named with `--run-dir`, and is passed by.
pub fn list_runs(home: &WorkflowHome) -> Result<RunListing, LocalRunDirectoryError> {
    let mut listing = RunListing {
        runs: Vec::new(),
        unreadable: Vec::new(),
    };
    let mut read = |path: PathBuf| match read_listed_run(&path) {
        Ok(run) => listing.runs.push(run),
        Err(error) => listing.unreadable.push((path, error)),
    };
    for definition in home_definitions(home)? {
        let runs = home.runs_directory(&definition);
        for entry in sorted_entries(&runs)? {
            if !workspace_replay::is_replay_checkout(&entry) {
                read(runs.join(entry));
            }
        }
    }
    let home_runs = home.home_runs_directory();
    for entry in sorted_entries(&home_runs)? {
        let path = home_runs.join(entry);
        match std::fs::symlink_metadata(path.join(RUN_RECORD_FILE)) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            _ => read(path),
        }
    }
    listing
        .runs
        .sort_by(|left, right| left.record.id.cmp(&right.record.id));
    Ok(listing)
}

fn read_listed_run(path: &Path) -> Result<ListedRun, LocalRunDirectoryError> {
    let (directory, root) = open_run_root(path)?;
    Ok(ListedRun {
        record: read_run_record(&root)?,
        wait: read_optional_wait_record(&root)?,
        directory,
    })
}

/// The definition directories under the home's `workflows/`, in name order.
pub(super) fn home_definitions(home: &WorkflowHome) -> Result<Vec<String>, LocalRunDirectoryError> {
    let workflows = home.workflows_directory();
    Ok(sorted_entries(&workflows)?
        .into_iter()
        .filter(|name| {
            std::fs::symlink_metadata(workflows.join(name)).is_ok_and(|entry| entry.is_dir())
        })
        .filter_map(|name| name.into_string().ok())
        .collect())
}

/// The names in `directory` in order, or none when it does not exist.
fn sorted_entries(directory: &Path) -> Result<Vec<OsString>, LocalRunDirectoryError> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(path_error(directory.to_owned(), "list directory", source)),
    };
    let mut names = entries
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| path_error(directory.to_owned(), "list directory", source))?;
    names.sort();
    Ok(names)
}

/// Where one child run lies under a run's `children/`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChildRunDirectory {
    pub step: String,
    /// The one-based fan-out element the child ran for, `None` for a plain step's child.
    pub item: Option<u64>,
    pub ordinal: u64,
    pub directory: PathBuf,
}

/// One child run under a run's `children/`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChildRun {
    pub step: String,
    /// The one-based fan-out element the child ran for, `None` for a plain step's child.
    pub item: Option<u64>,
    pub ordinal: u64,
    pub directory: PathBuf,
    pub record: WorkflowRunRecord,
}

/// Every child run `children/<step>/<NNNNNN>/` and `children/<step>/<n>/<NNNNNN>/` of the
/// run at `requested`, in step, then element, then ordinal order, each with its run record;
/// none before a step has run a child.
pub fn child_runs(requested: &Path) -> Result<Vec<ChildRun>, LocalRunDirectoryError> {
    Ok(child_runs_reading(requested, read_run_record)?
        .into_iter()
        .map(|(child, record)| ChildRun {
            step: child.step,
            item: child.item,
            ordinal: child.ordinal,
            directory: child.directory,
            record,
        })
        .collect())
}

/// Where each child run of the run at `requested` lies, in `child_runs`' order, for a
/// reader that takes no run record: an entry of `children/<step>/` is a child run when it
/// holds `run.json`, whatever the record reads, and a fan-out element's directory when it
/// does not.
pub fn child_run_directories(
    requested: &Path,
) -> Result<Vec<ChildRunDirectory>, LocalRunDirectoryError> {
    Ok(child_runs_reading(requested, |_| Ok(()))?
        .into_iter()
        .map(|(child, ())| child)
        .collect())
}

/// Every child run of the run at `requested` in step, then element, then ordinal order,
/// each with what `read` gives of its run directory.
fn child_runs_reading<T>(
    requested: &Path,
    read: impl Fn(&OwnedFd) -> Result<T, LocalRunDirectoryError>,
) -> Result<Vec<(ChildRunDirectory, T)>, LocalRunDirectoryError> {
    let (normalized, root) = open_run_root(requested)?;
    let Some(children) = open_optional_directory(&root, CHILDREN_DIRECTORY)? else {
        return Ok(Vec::new());
    };
    let mut runs = Vec::new();
    for step in directory_entries(&children)? {
        let Some(step) = String::from_utf8(step)
            .ok()
            .filter(|step| super::schema_common::is_identifier(step))
        else {
            continue;
        };
        let Some(step_directory) = open_optional_directory(&children, &step)? else {
            continue;
        };
        let step_path = normalized.join(CHILDREN_DIRECTORY).join(&step);
        for (number, name, entry) in step_child_entries(&step_directory, &read)? {
            match entry {
                StepChildEntry::Child(child) => runs.push((
                    ChildRunDirectory {
                        step: step.clone(),
                        item: None,
                        ordinal: number,
                        directory: step_path.join(&name),
                    },
                    child,
                )),
                StepChildEntry::Element(element) => {
                    for ordinal in ordinals_in(&element)? {
                        let child = attempt_directory_name(ordinal)
                            .ok_or(LocalRunDirectoryError::StateInvalid)?;
                        runs.push((
                            ChildRunDirectory {
                                step: step.clone(),
                                item: Some(number),
                                ordinal,
                                directory: step_path.join(&name).join(&child),
                            },
                            read(&open_directory_at(&element, &child)?)?,
                        ));
                    }
                }
            }
        }
    }
    Ok(runs)
}

/// Removes the run's root `wait.json` when present: a later attempt begins or the run
/// is withdrawn. The attempt copies stay as history.
fn remove_root_wait_record(root: &OwnedFd) -> Result<(), LocalRunDirectoryError> {
    match unlinkat(root, WAIT_RECORD_FILE, AtFlags::empty()) {
        Ok(()) => sync_directory(root),
        Err(Errno::NOENT) => Ok(()),
        Err(source) => Err(file_error(root, WAIT_RECORD_FILE, "remove", source)),
    }
}

/// The canonical path of a run directory and its root handle.
/// The most bytes a durable JSON record of a run (`run.json`, `wait.json`, `state.json`)
/// holds; the engine refuses a larger one unread and writes none.
pub const MAXIMUM_DURABLE_RECORD_BYTES: u64 = MAXIMUM_DURABLE_JSON_BYTES;

/// Reads the bytes of the durable record `name` of the run at `requested` as the engine
/// reads its own records: a regular file opened without following a symbolic link and
/// without waiting on a FIFO, of at most `MAXIMUM_DURABLE_RECORD_BYTES`. `name` may be a
/// path beneath the run directory, such as an attempt's `result/result.json`: each
/// directory on the way to the file is opened from the run directory without following a
/// symbolic link, as the file is, so no component is followed and the read cannot leave
/// the run directory; a name with any component other than a plain name is refused. A reader
/// outside the engine, such as the runner observing a tree run whose steps can replace the
/// file, reads a record through this one reader, never through one of its own.
pub fn read_durable_record(
    requested: &Path,
    name: &str,
) -> Result<Vec<u8>, LocalRunDirectoryError> {
    read_run_file_bounded(requested, name, MAXIMUM_DURABLE_RECORD_BYTES)
}

/// Reads the bytes of the file `name` of the run at `requested` as `read_durable_record`
/// reads a record, walking the same path beneath the run directory without following a
/// link, but of at most `maximum_bytes`: a larger file is refused from its size before any
/// of it is read. The runner reads an exported text's carrier, which a step can make as
/// large as a set admits, through this reader with the bound the runner protocol puts on a
/// carried text.
pub fn read_run_file_bounded(
    requested: &Path,
    name: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>, LocalRunDirectoryError> {
    let (parent, file) = open_run_file_parent(requested, name)?;
    read_regular_file_bounded(&parent, file, maximum_bytes)
}

/// The end of a file: at most the bytes asked for, and the bytes of the file before them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileTail {
    pub bytes: Vec<u8>,
    pub omitted_bytes: u64,
}

/// Reads the last `maximum_bytes` of the file `name` beneath the directory at `requested`,
/// walking the path as `read_run_file_bounded` does, without following a symbolic link or
/// waiting on a FIFO, and answers them with the number of bytes of the file before them. A
/// file of any size is read only from its window: a step's retained output and a run log
/// can be far larger than a reader wants of them.
pub fn read_run_file_tail(
    requested: &Path,
    name: &str,
    maximum_bytes: u64,
) -> Result<FileTail, LocalRunDirectoryError> {
    use std::io::{Seek as _, SeekFrom};

    let (parent, name) = open_run_file_parent(requested, name)?;
    let (mut file, size) = open_regular_file(&parent, name)?;
    let omitted_bytes = size.saturating_sub(maximum_bytes);
    file.seek(SeekFrom::Start(omitted_bytes))
        .map_err(|source| file_error(&parent, name, "seek", source))?;
    let mut bytes = Vec::new();
    file.take(maximum_bytes)
        .read_to_end(&mut bytes)
        .map_err(|source| file_error(&parent, name, "read", source))?;
    Ok(FileTail {
        bytes,
        omitted_bytes,
    })
}

/// The directory holding the file `name` beneath the directory at `requested`, each
/// directory on the way opened without following a symbolic link, and the file's own name;
/// a name with any component other than a plain name is refused.
fn open_run_file_parent<'name>(
    requested: &Path,
    name: &'name str,
) -> Result<(OwnedFd, &'name str), LocalRunDirectoryError> {
    let (_, mut parent) = open_run_root(requested)?;
    let mut components = Path::new(name).components();
    let file = match components.next_back() {
        Some(std::path::Component::Normal(file)) => file.to_str(),
        _ => None,
    };
    let Some(file) = file.filter(|_| {
        components
            .clone()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
    }) else {
        return Err(LocalRunDirectoryError::StateFile {
            path: file_locator(&parent, name),
            operation: "resolve",
            source: Box::new(LocalRunDirectoryError::InvalidPath),
        });
    };
    for directory in components {
        parent = open_directory_at(&parent, directory)?;
    }
    Ok((parent, file))
}

pub(super) fn open_run_root(
    requested: &Path,
) -> Result<(PathBuf, OwnedFd), LocalRunDirectoryError> {
    let normalized = std::fs::canonicalize(requested)
        .map_err(|source| path_error(requested.to_owned(), "resolve run directory", source))?;
    let root = open_directory_path(&normalized)
        .map_err(|source| path_error(normalized.clone(), "open run directory", source))?;
    Ok((normalized, root))
}

fn read_run(root: &OwnedFd) -> Result<LocalRunV1, LocalRunDirectoryError> {
    read_run_with_size(root).map(|(run, _)| run)
}

fn read_run_with_size(root: &OwnedFd) -> Result<(LocalRunV1, u64), LocalRunDirectoryError> {
    let bytes = read_regular_file(root, LOCAL_RUN_FILE)?;
    let size = u64::try_from(bytes.len()).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    Ok((
        decode_run(&bytes).map_err(|source| LocalRunDirectoryError::StateFile {
            path: file_locator(root, LOCAL_RUN_FILE),
            operation: "validate",
            source: Box::new(source),
        })?,
        size,
    ))
}

fn read_state(root: &OwnedFd) -> Result<LocalRunStateV2, LocalRunDirectoryError> {
    read_state_with_size(root).map(|(state, _)| state)
}

fn recorded_step_start(attempt_number: u64, step: &AttemptStepV1) -> Option<StepStart> {
    let started = OffsetDateTime::parse(step.started_at.as_deref()?, &Rfc3339).ok()?;
    Some((attempt_number, started))
}

fn recorded_step_timing(attempt_number: u64, step: &AttemptStepV1) -> Option<StepTiming> {
    let settled_at = step
        .settled_at
        .as_deref()
        .and_then(|settled| OffsetDateTime::parse(settled, &Rfc3339).ok());
    let start = if step.state == AttemptStepStateV1::Inherited {
        (attempt_number, settled_at?)
    } else {
        recorded_step_start(attempt_number, step)?
    };
    Some(StepTiming {
        verified: step.state == AttemptStepStateV1::Inherited,
        start,
        settled_at,
    })
}

/// Consecutive attempts with the same recorded checkout and run lineage share
/// one starting workspace. A changed checkout begins a separate history.
fn starting_root_generations(state: &LocalRunStateV2) -> BTreeMap<u64, u64> {
    let mut current = None;
    state
        .attempts
        .iter()
        .map(|attempt| {
            let root = (
                &attempt.execution_root,
                attempt.imported.as_ref().map(|imported| &imported.run),
            );
            let generation = match current {
                Some((previous, generation)) if previous == root && !attempt.supplied_workspace => {
                    generation
                }
                _ => attempt.attempt_number,
            };
            current = Some((root, generation));
            (attempt.attempt_number, generation)
        })
        .collect()
}

fn child_wrote_execution_root(
    directory: PathBuf,
    budget: &mut RetainedReadBudget,
) -> Result<bool, LocalRunDirectoryError> {
    child_used_execution_root(directory, budget, false, None)
}

fn child_used_execution_root(
    directory: PathBuf,
    budget: &mut RetainedReadBudget,
    include_readers: bool,
    execution_root: Option<&Path>,
) -> Result<bool, LocalRunDirectoryError> {
    let mut pending = vec![directory];
    while let Some(directory) = pending.pop() {
        let (_, root) = open_run_root(&directory)?;
        let run = read_run(&root)?;
        let state = read_state(&root)?;
        validate_run_state_pair(&run, &state)?;
        let mut workflows = BTreeMap::new();
        let mut definitions = BTreeMap::new();
        let source = state.workspace_source_attempt()?.attempt_number;
        for attempt in state
            .replay_attempts()
            .iter()
            .filter(|attempt| attempt.attempt_number >= source)
        {
            let definition = resolve_attempt_definition(&run, &state, attempt, &definitions)?;
            definitions.insert(attempt.attempt_number, definition.clone());
            if attempt.imported.is_some()
                || execution_root.is_some_and(|root| root != Path::new(&attempt.execution_root))
            {
                continue;
            }
            let workflow = cached_attempt_workflow(&mut workflows, definition, || {
                load_attempt_retained_execution_with_budget(&root, &run, &state, attempt, budget)
                    .map(|(workflow, _, _)| workflow)
            })?;
            if attempt.progress.steps.iter().any(|step| {
                workflow.definition.steps.get(&step.id).is_some_and(|node| {
                    !matches!(node, ValidatedStep::Workflow(_))
                        && step.used_starting_workspace(node, include_readers)
                })
            }) || (finalizers_used_current_workspace(
                attempt,
                &workflow.definition,
                include_readers,
            ) && state
                .finalizer_stage_workspace(&directory, attempt.attempt_number, budget)?
                .is_none())
            {
                return Ok(true);
            }
        }
        pending.extend(
            state
                .stage_children(&directory, source)?
                .into_iter()
                .map(|child| child.directory),
        );
    }
    Ok(false)
}

fn uses_starting_workspace(step: &ValidatedStep, ran_handler: bool, include_readers: bool) -> bool {
    let common = step.common();
    common.workspace == StepWorkspace::Starting
        && (wrote_workspace(step, ran_handler)
            || (include_readers && common.workspace_use == DeclaredWorkspace::Read))
}

fn finalizers_used_current_workspace(
    attempt: &LocalAttemptV1,
    workflow: &super::validated::ValidatedWorkflow,
    include_readers: bool,
) -> bool {
    finalizers_that_could_have_run(attempt)
        .into_iter()
        .any(|id| {
            workflow.finalizers.get(id).is_some_and(|finalizer| {
                uses_starting_workspace(&finalizer.body, false, include_readers)
            })
        })
}

fn finalizers_that_could_have_run(attempt: &LocalAttemptV1) -> Vec<&str> {
    match &attempt.finalization {
        Some(AttemptFinalizationV1::Progress(progress)) => progress
            .finalizers
            .iter()
            .filter(|node| {
                node.started_at.is_some()
                    && !matches!(&node.detail, Some(NodeDetail::Failed(detail))
                        if matches!(detail.phase, FailurePhase::Start | FailurePhase::Condition))
            })
            .map(|node| node.id.as_str())
            .collect(),
        Some(AttemptFinalizationV1::Complete(complete)) => complete
            .finalizers
            .iter()
            .filter(|node| match (&node.state, &node.detail) {
                (AttemptStepStateV1::Succeeded, _) => true,
                // An older cancellation without start evidence may have left writes.
                (AttemptStepStateV1::Cancelled, _) => node.started.unwrap_or(true),
                (AttemptStepStateV1::Failed, Some(NodeDetail::Failed(detail))) => {
                    matches!(
                        detail.phase,
                        FailurePhase::Execution
                            | FailurePhase::OutputCapture
                            | FailurePhase::Checkpoint
                    )
                }
                _ => false,
            })
            .map(|node| node.id.as_str())
            .collect(),
        None => Vec::new(),
    }
}

fn read_state_with_size(root: &OwnedFd) -> Result<(LocalRunStateV2, u64), LocalRunDirectoryError> {
    let bytes = read_regular_file(root, STATE_FILE)?;
    let size = u64::try_from(bytes.len()).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    Ok((
        decode_state(&bytes).map_err(|source| LocalRunDirectoryError::StateFile {
            path: file_locator(root, STATE_FILE),
            operation: "validate",
            source: Box::new(source),
        })?,
        size,
    ))
}

pub(super) fn mark_validated_result_published(
    requested: &Path,
    attempt_number: u64,
) -> Result<bool, LocalRunDirectoryError> {
    mark_validated_result_published_with(requested, attempt_number, sync_directory)
}

fn mark_validated_result_published_with(
    requested: &Path,
    attempt_number: u64,
    sync: impl Fn(&OwnedFd) -> Result<(), LocalRunDirectoryError>,
) -> Result<bool, LocalRunDirectoryError> {
    let (_, root) = open_run_root(requested)?;
    let lock = open_retry_lock(&root)?;
    match fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(Errno::AGAIN | Errno::ACCESS) => return Ok(false),
        Err(source) => return Err(file_error(&root, LOCK_FILE, "lock", source)),
    }
    verify_retry_lock_identity(&root, &lock)?;
    verify_existing_run_layout(&root)?;
    let run = read_run(&root)?;
    let state = read_state(&root)?;
    validate_run_state_pair(&run, &state)?;
    let expected = attempt_result_relative_path(attempt_number);
    let attempt = state
        .attempts
        .iter()
        .find(|attempt| attempt.attempt_number == attempt_number)
        .ok_or(LocalRunDirectoryError::StateConflict)?;
    match &attempt.result {
        AttemptResultV1::Published { relative_directory } if *relative_directory == expected => {
            return Ok(true);
        }
        AttemptResultV1::NotPublished {
            reason: ResultAbsentReasonV1::PublicationPending,
        } if attempt.state.is_terminal() => {}
        _ => return Err(LocalRunDirectoryError::StateConflict),
    }

    let attempts = open_directory_at(&root, ATTEMPTS_DIRECTORY)?;
    let attempt_name =
        attempt_directory_name(attempt_number).ok_or(LocalRunDirectoryError::StateInvalid)?;
    let attempt_directory = open_directory_at(&attempts, &attempt_name)?;
    let result = open_directory_at(&attempt_directory, "result")?;
    let private = Arc::new(open_directory_at(&root, PRIVATE_DIRECTORY)?);
    // Publication synced the files and staged directories before the rename.
    // A failed post-rename sync leaves the result visible but not yet durable;
    // persist Published only after both sides of the rename are synced.
    sync(&result)?;
    sync(&attempt_directory)?;
    sync(&private)?;
    let root = Arc::new(root);
    let store = StateStore {
        root,
        private,
        current: Mutex::new(state),
        pending_recovery_invocations: Mutex::new(BTreeMap::new()),
    };
    store.update(|state| {
        let attempt = state
            .attempts
            .iter_mut()
            .find(|attempt| attempt.attempt_number == attempt_number)
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        match attempt.result {
            AttemptResultV1::NotPublished {
                reason: ResultAbsentReasonV1::PublicationPending,
            } if attempt.state.is_terminal() => {
                attempt.result = AttemptResultV1::Published {
                    relative_directory: expected,
                };
                Ok(())
            }
            _ => Err(LocalRunDirectoryError::StateConflict),
        }
    })?;
    Ok(true)
}

pub fn acquire_local_retry(requested: &Path) -> Result<LocalRetryOpen, LocalRunDirectoryError> {
    for _ in 0..STATUS_SNAPSHOT_ATTEMPTS {
        let (normalized, root) = open_run_root(requested)?;
        if normalized.to_str().is_none() {
            return Err(LocalRunDirectoryError::InvalidPath);
        }
        let lock = open_retry_lock(&root)?;
        match fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                verify_retry_lock_identity(&root, &lock)?;
                return open_locked_retry(normalized, root, lock);
            }
            Err(Errno::AGAIN | Errno::ACCESS) => {
                let snapshot = read_local_run_status(requested)
                    .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
                if snapshot.retry
                    == LocalRetryEligibility::Ineligible(RetryIneligibilityReason::RunLocked)
                {
                    return Ok(LocalRetryOpen::Rejected(retry_rejection_from_snapshot(
                        &snapshot,
                        RetryIneligibilityReason::RunLocked,
                    )));
                }
            }
            Err(source) => return Err(file_error(&root, LOCK_FILE, "lock", source)),
        }
    }
    Err(LocalRunDirectoryError::StateConflict)
}

/// A seam for the end-to-end tests of a command that inspects a run and then takes its lock
/// (feature `test-fixtures`): when `USEFUL_TEST_RUN_LOCK_GATE` names a path, the command calls
/// this before the lock, which writes `<path>.inspected` and returns once `<path>` exists,
/// so a test can act on the run between the inspection and the lock; a gate not opened within
/// `TEST_GATE_TIMEOUT` is a `File` error, never a hung command. Without the feature, or
/// the variable, it returns at once.
pub fn await_run_lock_gate() -> Result<(), LocalRunDirectoryError> {
    #[cfg(feature = "test-fixtures")]
    await_test_gate(
        RUN_LOCK_GATE,
        "inspected",
        "the run lock gate was not opened in time",
    )?;
    Ok(())
}

/// A seam for the end-to-end tests of an attempt interrupted before its stage's child is prepared
/// (feature `test-fixtures`): when `USEFUL_TEST_CHILD_START_GATE` names a path, the child
/// dispatcher calls this before it prepares a child, which writes `<path>.starting` and returns
/// once `<path>` exists, with `await_run_lock_gate`'s timeout. Without the feature, or the
/// variable, it returns at once.
pub fn await_child_start_gate() -> Result<(), LocalRunDirectoryError> {
    #[cfg(feature = "test-fixtures")]
    await_test_gate(
        CHILD_START_GATE,
        "starting",
        "the child start gate was not opened in time",
    )?;
    Ok(())
}

/// A seam for the end-to-end tests of a withdrawal recorded while a settled attempt finishes
/// (feature `test-fixtures`): when `USEFUL_TEST_SETTLED_GATE` names a path, an attempt that is
/// not a quiet child calls this once its execution returned and before its first read of the
/// withdrawals, which writes `<path>.settled` and returns once `<path>` exists, with
/// `await_run_lock_gate`'s timeout. Without the feature, or the variable, it returns at once.
pub fn await_settled_gate() -> Result<(), LocalRunDirectoryError> {
    #[cfg(feature = "test-fixtures")]
    await_test_gate(
        SETTLED_GATE,
        "settled",
        "the settled gate was not opened in time",
    )?;
    Ok(())
}

/// A seam for the end-to-end tests of a withdrawal that meets an attempt ending its run (feature
/// `test-fixtures`): when `USEFUL_TEST_RELEASE_GATE` names a path, an attempt that ends the run
/// calls this while it holds the run's controls lock, after its last read and its spend and
/// before its final record, which writes `<path>.releasing` and returns once `<path>` exists,
/// with `await_run_lock_gate`'s timeout. Without the feature, or the variable, it returns at
/// once.
pub fn await_release_gate() -> Result<(), LocalRunDirectoryError> {
    #[cfg(feature = "test-fixtures")]
    await_test_gate(
        RELEASE_GATE,
        "releasing",
        "the release gate was not opened in time",
    )?;
    Ok(())
}

/// A seam for the end-to-end tests of a withdrawal recorded while a `retry` or `resume` holds a
/// run before its attempt begins (feature `test-fixtures`): when `USEFUL_TEST_BEGIN_GATE` names a
/// path, a command that begins an attempt not continuing an edge calls this on its blocking
/// thread before it takes the controls lock to ask again for an unhonored withdrawal and begin,
/// which writes `<path>.beginning` and returns once `<path>` exists, with `await_run_lock_gate`'s
/// timeout. Without the feature, or the variable, it returns at once.
pub fn await_begin_gate() -> Result<(), LocalRunDirectoryError> {
    #[cfg(feature = "test-fixtures")]
    await_test_gate(
        BEGIN_GATE,
        "beginning",
        "the begin gate was not opened in time",
    )?;
    Ok(())
}

/// Holds named test runs until the driver's release path exists, without changing the runs.
pub fn hold_test_runs() -> Option<crate::ExecutionOutcome> {
    #[cfg(feature = "test-fixtures")]
    if let Some(runs) = std::env::var_os(HOLD_RUNS) {
        return Some(match hold_runs_until_released(&runs) {
            Ok(()) => crate::ExecutionOutcome::Succeeded,
            Err(_) => crate::ExecutionOutcome::Failed,
        });
    }
    None
}

#[cfg(feature = "test-fixtures")]
fn hold_runs_until_released(runs: &std::ffi::OsStr) -> Result<(), LocalRunDirectoryError> {
    let release = std::env::var_os(HOLD_RUNS_RELEASE)
        .map(PathBuf::from)
        .ok_or(LocalRunDirectoryError::InvalidPath)?;
    let mut locks = BTreeMap::new();
    for path in std::env::split_paths(runs) {
        let (normalized, root) = open_run_root(&path)?;
        // Reopening a run would let a second descriptor's close release its process lock.
        let std::collections::btree_map::Entry::Vacant(entry) = locks.entry(normalized) else {
            continue;
        };
        let lock = open_retry_lock(&root)?;
        fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive)
            .map_err(|source| file_error(&root, LOCK_FILE, "lock", source))?;
        verify_retry_lock_identity(&root, &lock)?;
        entry.insert(lock);
    }
    await_test_gate_path(release, "held", "the test runs were not released in time")
}

/// The gate the test seams share: when `variable` names a path, writes the marker beside it
/// with `extension` and returns once the path exists, or a `File` error after
/// `TEST_GATE_TIMEOUT`.
#[cfg(feature = "test-fixtures")]
fn await_test_gate(
    variable: &str,
    extension: &str,
    timed_out: &'static str,
) -> Result<(), LocalRunDirectoryError> {
    let Some(gate) = std::env::var_os(variable).map(PathBuf::from) else {
        return Ok(());
    };
    await_test_gate_path(gate, extension, timed_out)
}

#[cfg(feature = "test-fixtures")]
fn await_test_gate_path(
    gate: PathBuf,
    extension: &str,
    timed_out: &'static str,
) -> Result<(), LocalRunDirectoryError> {
    let marker = gate.with_extension(extension);
    std::fs::write(&marker, b"").map_err(|source| LocalRunDirectoryError::File {
        path: marker,
        operation: "write",
        source,
    })?;
    let deadline = useful_support::monotonic_now() + TEST_GATE_TIMEOUT;
    while !gate.exists() {
        if useful_support::monotonic_now() >= deadline {
            return Err(LocalRunDirectoryError::File {
                path: gate,
                operation: "await",
                source: io::Error::new(io::ErrorKind::TimedOut, timed_out),
            });
        }
        useful_support::sleep(TEST_GATE_POLL_INTERVAL);
    }
    Ok(())
}

#[cfg(feature = "test-fixtures")]
const RUN_LOCK_GATE: &str = "USEFUL_TEST_RUN_LOCK_GATE";
#[cfg(feature = "test-fixtures")]
const CHILD_START_GATE: &str = "USEFUL_TEST_CHILD_START_GATE";
#[cfg(feature = "test-fixtures")]
const SETTLED_GATE: &str = "USEFUL_TEST_SETTLED_GATE";
#[cfg(feature = "test-fixtures")]
const RELEASE_GATE: &str = "USEFUL_TEST_RELEASE_GATE";
#[cfg(feature = "test-fixtures")]
const BEGIN_GATE: &str = "USEFUL_TEST_BEGIN_GATE";
#[cfg(feature = "test-fixtures")]
const HOLD_RUNS: &str = "USEFUL_TEST_HOLD_RUNS";
#[cfg(feature = "test-fixtures")]
const HOLD_RUNS_RELEASE: &str = "USEFUL_TEST_HOLD_RUNS_RELEASE";
#[cfg(feature = "test-fixtures")]
const TEST_GATE_POLL_INTERVAL: Duration = Duration::from_millis(10);
#[cfg(feature = "test-fixtures")]
const TEST_GATE_TIMEOUT: Duration = Duration::from_secs(30);

pub fn acquire_local_continuation(
    requested: &Path,
) -> Result<LocalContinuationOpen, LocalRunDirectoryError> {
    acquire_local_continuation_bridged(requested, None)
}

/// Inspect the selected checkout before the retaining runner accepts a continuation.
pub fn retained_tree_workspace(
    run_directory: &Path,
    root: &Path,
    requested: &[String],
) -> Result<RetainedWorkspace, LocalRunDirectoryError> {
    let mut pending = match acquire_local_continuation(run_directory)? {
        LocalContinuationOpen::Acquired(pending) => pending,
        LocalContinuationOpen::Rejected(rejection) => {
            // The regular command diagnoses settled eligibility or applies pending controls.
            return Ok(match rejection.reason() {
                RetryIneligibilityReason::RunLocked
                | RetryIneligibilityReason::OwnershipUnproven => RetainedWorkspace::Unavailable,
                _ => RetainedWorkspace::Ready,
            });
        }
    };
    if root != pending.prior_execution_root() {
        return Ok(RetainedWorkspace::Unavailable);
    }
    let from = if requested.is_empty() {
        pending
            .wait()?
            .map_or_else(|| pending.abandoned_steps(), |wait| vec![wait.then])
    } else {
        requested.to_vec()
    };
    let definition = pending.previous_definition().clone();
    let workspace = pending.retained_workspace(&definition, &from);
    // Local replay may rebuild a missing named checkout in place. The retaining
    // runner is preferred only when it can still supply the selected checkout.
    if (matches!(workspace, RetainedWorkspace::NeedsExecutionRoot { .. })
        || !pending.missing_workspaces.is_empty())
        && !pending
            .graph_partition(&definition, &from, &BTreeSet::new())
            .is_ok_and(|plan| plan.rebuilt.is_empty())
    {
        return Ok(RetainedWorkspace::Unavailable);
    }
    Ok(workspace)
}

/// `acquire_local_continuation` for a process that chains attempts: `bridge` is the run's
/// controls lock the attempt that ended `continued` took before it released the run lock, so a
/// withdrawal that arrives in between waits for this acquisition. It is dropped as soon as the
/// one non-blocking try of the run lock answers, whether taken or contended.
pub fn acquire_local_continuation_bridged(
    requested: &Path,
    bridge: Option<ControlsLock>,
) -> Result<LocalContinuationOpen, LocalRunDirectoryError> {
    acquire_local_continuation_inner(requested, bridge, false)
}

fn acquire_local_continuation_inner(
    requested: &Path,
    bridge: Option<ControlsLock>,
    completed_child_replay: bool,
) -> Result<LocalContinuationOpen, LocalRunDirectoryError> {
    // Unlike retry's status-retry loop, continuation fails closed on lock contention.
    let (normalized, root) = open_run_root(requested)?;
    let lock = open_retry_lock(&root)?;
    let locked = fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive);
    drop(bridge);
    match locked {
        Ok(()) => {}
        Err(Errno::AGAIN | Errno::ACCESS) => {
            let snapshot = read_local_run_status(requested)
                .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            return Ok(LocalContinuationOpen::Rejected(
                retry_rejection_from_snapshot(&snapshot, RetryIneligibilityReason::RunLocked),
            ));
        }
        Err(source) => return Err(file_error(&root, LOCK_FILE, "lock", source)),
    }
    verify_retry_lock_identity(&root, &lock)?;
    verify_existing_run_layout(&root)?;
    let run = read_run(&root)?;
    let state = read_state(&root)?;
    validate_run_state_pair(&run, &state)?;
    let prior = state
        .attempts
        .last()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let prior_execution_root = PathBuf::from(&prior.execution_root);
    let recovery = recovery_status(prior, false);
    let successor = run_successor(&root)?;
    if completed_child_replay
        && (!child_attempt_can_replay(prior)
            || successor.is_some()
            || read_optional_run_record(&root)?.is_none_or(|record| {
                record.state != RunState::Exited
                    || record.attempts != prior.attempt_number
                    || record.parent.is_none()
            }))
    {
        return Err(LocalRunDirectoryError::StateConflict);
    }
    if let LocalRetryEligibility::Ineligible(reason) =
        retry_eligibility(prior.state, &recovery, false, successor.is_some())
        && !(completed_child_replay && reason == RetryIneligibilityReason::LatestAttemptSucceeded)
    {
        return Ok(LocalContinuationOpen::Rejected(retry_rejection(
            normalized,
            prior.attempt_number,
            reason,
            &recovery,
            successor,
        )));
    }
    // Process ownership must be settled before reading retained workspace evidence.
    let quiescence = match quiesce_run(&state, &SystemLocalRecoveryAuthority) {
        Ok(proof) => proof,
        Err((guard_ids, reason)) => {
            return Ok(LocalContinuationOpen::Rejected(LocalRetryRejection {
                run_directory: normalized,
                attempt_number: prior.attempt_number,
                reason: RetryIneligibilityReason::OwnershipUnproven,
                guard_ids,
                ownership_reason: Some(reason),
                successor: None,
            }));
        }
    };
    // The state claim is authoritative. A crash may have left only a prepared
    // next-attempt directory; remove that orphan under the lock after quiescence.
    cleanup_unclaimed_attempt_directory(&root, &state)?;
    let mut retained_read_budget = RetainedReadBudget::default();
    let initial_definition = attempt_definition_for_run(&run);
    let prior_definition = resolved_attempt_definition(&run, &state, prior)?;
    let (initial_workflow, inputs, maximum_parallel_steps, tree, source_revision, run_actor) =
        load_retained_execution_with_budget(&root, &run, &mut retained_read_budget)?;
    let prior_workflow = if prior_definition == initial_definition {
        initial_workflow.clone()
    } else {
        load_attempt_retained_execution_with_budget(
            &root,
            &run,
            &state,
            prior,
            &mut retained_read_budget,
        )?
        .0
    };
    let workspaces = open_optional_directory(&root, WORKSPACES_DIRECTORY)?;
    let mut available = BTreeSet::from([StepWorkspace::Starting]);
    let mut missing_workspaces = BTreeSet::new();
    let index = LocalRunStateIndex::new(&state)?;
    for (id, step) in &prior_workflow.definition.steps {
        if step.common().workspace_use != DeclaredWorkspace::New {
            continue;
        }
        if index.disposition(prior.attempt_number, id) == Some(InheritedDisposition::Succeeded)
            && workspaces
                .as_ref()
                .is_some_and(|dir| open_directory_at(dir, id).is_ok())
        {
            available.insert(StepWorkspace::Established { by: id.clone() });
        } else {
            missing_workspaces.insert(id.clone());
        }
    }
    let mut workflows = BTreeMap::from([
        (initial_definition, Arc::new(initial_workflow.clone())),
        (prior_definition, Arc::new(prior_workflow.clone())),
    ]);
    validate_retained_outputs_against_definition(prior, &prior_workflow)?;
    verify_retained_output_evidence(&root, &state, prior.attempt_number)?;
    authenticate_retained_output_producers(
        &root,
        &run,
        &state,
        prior,
        &mut workflows,
        &mut retained_read_budget,
    )?;
    let step_starts = workspace_visit_history(
        &root,
        &run,
        &state,
        &mut workflows,
        &mut retained_read_budget,
    )?;
    Ok(LocalContinuationOpen::Acquired(Box::new(
        PendingLocalContinuation {
            workspace_rebuild_rollbacks: Vec::new(),
            normalized,
            root,
            lock,
            run,
            state,
            prior_execution_root,
            prior_workflow,
            missing_workspaces,
            restored_workspaces: BTreeSet::new(),
            workspace_rebuilds: Vec::new(),
            starting_workspace_rebuilt: false,
            stage_workspace_rebuilt: false,
            step_starts,
            initial_workflow,
            inputs,
            maximum_parallel_steps,
            quiescence,
            tree,
            source_revision,
            run_actor,
            workspace_entry: WorkspaceEntry::Retained(available),
            supplied_workspace: false,
            edge_replay_entry: None,
            restarted_stages: BTreeSet::new(),
            completed_child_replay,
            visit_entry: VisitEntry::default(),
            keep_resolved_wait: false,
        },
    )))
}

/// Bind each visit to the workspace its own definition resolved. An interrupted visit
/// can leave writes, and replacement definitions can move a step to another workspace.
fn workspace_visit_history(
    root: &OwnedFd,
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    workflows: &mut RetainedWorkflows,
    budget: &mut RetainedReadBudget,
) -> Result<StepStartHistory, LocalRunDirectoryError> {
    let mut definitions = BTreeMap::new();
    let starting_generations = starting_root_generations(state);
    let mut history = StepStartHistory::on_starting_root(
        starting_generations[&current_attempt(state)?.attempt_number],
    );
    for attempt in state.replay_attempts() {
        let definition = resolve_attempt_definition(run, state, attempt, &definitions)?;
        definitions.insert(attempt.attempt_number, definition.clone());
        let mut starts = attempt
            .progress
            .steps
            .iter()
            .filter_map(|step| Some((step, recorded_step_timing(attempt.attempt_number, step)?)))
            .collect::<Vec<_>>();
        starts.sort_by_key(|(_, timing)| timing.order());
        if starts.is_empty() {
            continue;
        }
        let workflow = cached_attempt_workflow(workflows, definition, || {
            load_attempt_retained_execution_with_budget(root, run, state, attempt, budget)
                .map(|(workflow, _, _)| workflow)
        })?;
        history.record_definition(attempt.attempt_number, workflow);
        for (step, timing) in starts {
            let Some(node) = workflow.definition.steps.get(&step.id) else {
                continue;
            };
            // An inherited reader actually verified its files here. An inherited
            // workspace creator or writer did not perform its recorded effect again.
            if step.state == AttemptStepStateV1::Inherited
                && node.common().workspace_use != DeclaredWorkspace::Read
            {
                continue;
            }
            let ran_handler = step.ran_recovery_handler();
            history.record(
                &step.id,
                timing,
                node,
                starting_generations[&attempt.attempt_number],
                ran_handler,
            );
        }
    }
    Ok(history)
}

fn open_retry_lock(root: &OwnedFd) -> Result<File, LocalRunDirectoryError> {
    let lock = openat(
        root,
        LOCK_FILE,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|source| file_error(root, LOCK_FILE, "open", source))?;
    verify_retry_lock_identity(root, &lock)?;
    Ok(lock)
}

fn verify_retry_lock_identity(root: &OwnedFd, lock: &File) -> Result<(), LocalRunDirectoryError> {
    let opened = fstat(lock).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    let current = statat(root, LOCK_FILE, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        || FileType::from_raw_mode(current.st_mode) != FileType::RegularFile
        || opened.st_dev != current.st_dev
        || opened.st_ino != current.st_ino
    {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(())
}

fn open_locked_retry(
    normalized: PathBuf,
    root: OwnedFd,
    lock: File,
) -> Result<LocalRetryOpen, LocalRunDirectoryError> {
    verify_existing_run_layout(&root)?;
    let run = read_run(&root)?;
    let state = read_state(&root)?;
    validate_run_state_pair(&run, &state)?;
    let current = state
        .attempts
        .last()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let recovery = recovery_status(current, false);
    let successor = run_successor(&root)?;
    if let LocalRetryEligibility::Ineligible(reason) =
        retry_eligibility(current.state, &recovery, false, successor.is_some())
    {
        return Ok(LocalRetryOpen::Rejected(retry_rejection(
            normalized,
            current.attempt_number,
            reason,
            &recovery,
            successor,
        )));
    }

    let mut retained_read_budget = RetainedReadBudget::default();
    let (current_workflow, _, _) = load_attempt_retained_execution_with_budget(
        &root,
        &run,
        &state,
        current,
        &mut retained_read_budget,
    )?;
    validate_retained_outputs_against_definition(current, &current_workflow)?;
    let (workflow, inputs, maximum_parallel_steps, tree, source_revision, run_actor) =
        load_retained_execution_with_budget(&root, &run, &mut retained_read_budget)?;
    verify_retained_output_evidence(&root, &state, current.attempt_number)?;
    cleanup_unreferenced_retained_values(&root, &state, current.attempt_number)?;
    let private = Arc::new(open_directory_at(&root, PRIVATE_DIRECTORY)?);
    let root = Arc::new(root);
    let state = Arc::new(StateStore {
        root: Arc::clone(&root),
        private,
        current: Mutex::new(state),
        pending_recovery_invocations: Mutex::new(BTreeMap::new()),
    });
    Ok(LocalRetryOpen::Acquired(Box::new(PendingLocalRetry {
        normalized,
        root,
        lock,
        state,
        workflow,
        inputs,
        maximum_parallel_steps,
        definition: attempt_definition_for_run(&run),
        git_baseline: run.git_baseline.as_ref().and_then(local_git_baseline),
        tree,
        source_revision,
        run_actor,
    })))
}

type RetainedWorkflows = BTreeMap<AttemptDefinitionV1, Arc<ResolvedWorkflow>>;

fn cached_attempt_workflow(
    workflows: &mut RetainedWorkflows,
    definition: AttemptDefinitionV1,
    load: impl FnOnce() -> Result<ResolvedWorkflow, LocalRunDirectoryError>,
) -> Result<&Arc<ResolvedWorkflow>, LocalRunDirectoryError> {
    Ok(match workflows.entry(definition) {
        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::btree_map::Entry::Vacant(entry) => entry.insert(Arc::new(load()?)),
    })
}

fn authenticate_retained_output_producers(
    root: &OwnedFd,
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    attempt: &LocalAttemptV1,
    workflows: &mut RetainedWorkflows,
    budget: &mut RetainedReadBudget,
) -> Result<(), LocalRunDirectoryError> {
    let index = LocalRunStateIndex::new(state)?;
    let mut verified_attempts = BTreeSet::new();
    for output in attempt_retained_outputs(attempt) {
        let Some(producer) = output.producer() else {
            continue;
        };
        let producer_attempt = index
            .attempt(producer.attempt_number)
            .filter(|candidate| candidate.attempt_id == producer.attempt_id)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        if producer_attempt
            .progress
            .steps
            .iter()
            .find(|step| step.id == producer.node && step.state == AttemptStepStateV1::Succeeded)
            .and_then(|step| step.outputs.as_deref())
            .and_then(|outputs| {
                outputs
                    .iter()
                    .find(|candidate| candidate.name() == producer.output)
            })
            .is_none_or(|source| !retained_output_payload_matches(source, output, producer))
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        let definition = resolved_attempt_definition(run, state, producer_attempt)?;
        let workflow = cached_attempt_workflow(workflows, definition, || {
            load_attempt_retained_execution_with_budget(root, run, state, producer_attempt, budget)
                .map(|(workflow, _, _)| workflow)
        })?;
        validate_retained_outputs_against_definition(producer_attempt, workflow)?;
        if verified_attempts.insert(producer.attempt_number) {
            verify_retained_output_evidence(root, state, producer.attempt_number)?;
        }
        if matches!(output, RetainedOutputV1::Json { .. }) {
            let schema = workflow
                .json_schema(&producer.node, output.name())
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let carrier = open_retained_carrier(root, state, output)?;
            let name = carrier
                .name
                .to_str()
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let bytes =
                read_regular_file_bounded(&carrier.parent, name, MAXIMUM_RETAINED_FILE_BYTES)?;
            let value = useful_support::strict_json_from_slice(&bytes)
                .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            if !schema.is_valid(&value) {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
        }
    }
    Ok(())
}

fn attempt_retained_outputs(attempt: &LocalAttemptV1) -> Vec<&RetainedOutputV1> {
    let mut outputs = attempt
        .progress
        .steps
        .iter()
        .flat_map(|step| step.outputs.iter().flatten())
        .collect::<Vec<_>>();
    if let Some(finalization) = &attempt.finalization {
        match finalization {
            AttemptFinalizationV1::Progress(progress) => outputs.extend(
                progress
                    .finalizers
                    .iter()
                    .flat_map(|finalizer| finalizer.outputs.iter().flatten()),
            ),
            AttemptFinalizationV1::Complete(complete) => outputs.extend(
                complete
                    .finalizers
                    .iter()
                    .flat_map(|finalizer| finalizer.outputs.iter().flatten()),
            ),
        }
    }
    outputs
}

fn cleanup_unreferenced_retained_values(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    attempt_number: u64,
) -> Result<(), LocalRunDirectoryError> {
    let attempts = open_directory_at(root, ATTEMPTS_DIRECTORY)?;
    let mut found = false;
    for attempt in state
        .attempts
        .iter()
        .filter(|attempt| attempt.attempt_number == attempt_number)
    {
        found = true;
        let expected = attempt_retained_outputs(attempt)
            .into_iter()
            .filter(|output| {
                output.producer().is_none_or(|producer| {
                    producer.attempt_id == attempt.attempt_id
                        && producer.attempt_number == attempt.attempt_number
                })
            })
            .filter_map(RetainedOutputV1::carrier)
            .map(|carrier| carrier.relative_path.clone())
            .collect::<BTreeSet<_>>();
        let attempt_name = attempt_directory_name(attempt.attempt_number)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let attempt_directory = open_directory_at(&attempts, &attempt_name)?;
        let values = match openat(
            &attempt_directory,
            VALUES_DIRECTORY,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(values) => values,
            Err(Errno::NOENT) => continue,
            Err(_) => return Err(LocalRunDirectoryError::StateInvalid),
        };
        cleanup_unreferenced_tree(&values, VALUES_DIRECTORY, &expected, 0)?;
        sync_directory(&values)?;
        sync_directory(&attempt_directory)?;
    }
    found
        .then_some(())
        .ok_or(LocalRunDirectoryError::StateInvalid)
}

fn cleanup_unreferenced_tree(
    directory: &OwnedFd,
    relative: &str,
    expected: &BTreeSet<String>,
    depth: usize,
) -> Result<(), LocalRunDirectoryError> {
    if depth > 3 {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    for name in directory_entries(directory)? {
        let name_string = std::str::from_utf8(&name).ok();
        let child = name_string.map(|name| format!("{relative}/{name}"));
        let metadata = statat(directory, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        let kind = FileType::from_raw_mode(metadata.st_mode);
        if kind == FileType::RegularFile {
            if child.as_ref().is_some_and(|path| expected.contains(path)) {
                continue;
            }
            unlinkat(directory, name.as_slice(), AtFlags::empty())
                .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?;
            continue;
        }
        if kind == FileType::Directory {
            let child_directory = openat(
                directory,
                name.as_slice(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            let child_relative = child.as_deref().unwrap_or("");
            cleanup_unreferenced_tree(&child_directory, child_relative, expected, depth + 1)?;
            if directory_entries(&child_directory)?.is_empty() {
                drop(child_directory);
                unlinkat(directory, name.as_slice(), AtFlags::REMOVEDIR)
                    .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?;
            }
            continue;
        }
        if child.as_ref().is_some_and(|path| expected.contains(path)) {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        unlinkat(directory, name.as_slice(), AtFlags::empty())
            .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?;
    }
    Ok(())
}

pub(super) fn required_inherited_outputs(
    attempt: &LocalAttemptV1,
    workflow: &ResolvedWorkflow,
) -> Result<BTreeSet<(String, String)>, LocalRunDirectoryError> {
    let inherited = attempt
        .progress
        .steps
        .iter()
        .filter(|step| step.state == AttemptStepStateV1::Inherited)
        .map(|step| (step.id.as_str(), step))
        .collect::<BTreeMap<_, _>>();
    // A revalidated step reads its inputs whether it then runs or keeps its result, so the
    // set is the same before and after the reducer decides it.
    let revalidated = attempt
        .continuation
        .as_ref()
        .map_or(&[][..], |record| &record.revalidated_steps);
    let reexecuted = attempt
        .progress
        .steps
        .iter()
        .filter(|step| {
            step.state != AttemptStepStateV1::Inherited || revalidated.contains(&step.id)
        })
        .map(|step| step.id.clone())
        .collect::<Vec<_>>();
    let mut required = super::continuation::referenced_outputs(&workflow.definition, &reexecuted)
        .into_iter()
        .filter(|source| inherited.contains_key(source.node.id.as_str()))
        .map(|source| (source.node.id, source.output))
        .collect::<BTreeSet<_>>();
    // Materialize checkpoint-only bindings when they were retained. A missing binding
    // is a failure of the checkpoint, so it cannot refuse the continuation at admission.
    required.extend(
        super::continuation::checkpoint_output_references(&workflow.definition, &reexecuted)
            .into_iter()
            .filter(|source| {
                inherited.get(source.node.id.as_str()).is_some_and(|step| {
                    step.outputs
                        .iter()
                        .flatten()
                        .any(|output| output.name() == source.output)
                })
            })
            .map(|source| (source.node.id, source.output)),
    );
    // A step kept mid-attempt carries every output it retained.
    required.extend(
        attempt
            .progress
            .steps
            .iter()
            .filter(|step| {
                step.state == AttemptStepStateV1::Inherited && revalidated.contains(&step.id)
            })
            .flat_map(|step| {
                step.outputs
                    .iter()
                    .flatten()
                    .map(|output| (step.id.clone(), output.name().to_owned()))
            }),
    );
    // An inherited `workflow` step routes the continuation from its retained
    // outcome, which a step that inherited a skip does not have.
    required.extend(
        attempt
            .progress
            .steps
            .iter()
            .filter(|step| {
                step.state == AttemptStepStateV1::Inherited
                    && step
                        .outputs
                        .iter()
                        .flatten()
                        .any(|output| output.name() == super::validation::CHILD_OUTCOME_OUTPUT)
                    && matches!(
                        workflow.definition.steps.get(&step.id),
                        Some(super::validated::ValidatedStep::Workflow(_))
                    )
            })
            .map(|step| {
                (
                    step.id.clone(),
                    super::validation::CHILD_OUTCOME_OUTPUT.to_owned(),
                )
            }),
    );
    Ok(required)
}

fn load_execution_seed(
    root: &OwnedFd,
    current: &Mutex<LocalRunStateV2>,
    attempt_number: u64,
    admitted: &AdmittedWorkflow,
    artifacts: &ArtifactStaging,
) -> Result<ExecutionSeed<CapturedValue>, LocalRunDirectoryError> {
    let state = lock_state(current)?;
    let run = read_run(root)?;
    let index = LocalRunStateIndex::new(&state)?;
    let mut producer_workflows = BTreeMap::new();
    let mut retained_read_budget = RetainedReadBudget::default();
    let attempt = index
        .attempt(attempt_number)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    validate_retained_outputs_against_definition(attempt, admitted.workflow())?;
    verify_retained_output_evidence(root, &state, attempt_number)?;
    let required_outputs = required_inherited_outputs(attempt, admitted.workflow())?;
    let mut values = BTreeMap::new();
    let mut load = |retained: &RetainedOutputV1| {
        let producer = retained
            .producer()
            .cloned()
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let key = (
            producer.attempt_number,
            producer.node.clone(),
            producer.output.clone(),
        );
        if let Some(value) = values.get(&key) {
            return Ok((producer, CapturedValue::clone(value)));
        }
        let producer_attempt = index
            .attempt(producer.attempt_number)
            .filter(|attempt| attempt.attempt_id == producer.attempt_id)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let definition = resolved_attempt_definition(&run, &state, producer_attempt)?;
        let producer_workflow =
            cached_attempt_workflow(&mut producer_workflows, definition, || {
                load_attempt_retained_execution_with_budget(
                    root,
                    &run,
                    &state,
                    producer_attempt,
                    &mut retained_read_budget,
                )
                .map(|(workflow, _, _)| workflow)
            })?;
        if let Some(carrier) = retained.carrier() {
            retained_read_budget.account_size(carrier.size_bytes)?;
        }
        let value = load_retained_value(
            root,
            &state,
            producer_workflow,
            artifacts,
            &producer.node,
            retained,
        )?;
        values.insert(key, value.clone());
        Ok((producer, value))
    };
    let mut inherited_steps = BTreeMap::new();
    for step in &attempt.progress.steps {
        if step.state != AttemptStepStateV1::Inherited {
            continue;
        }
        let Some(NodeDetail::Inherited(detail)) = &step.detail else {
            return Err(LocalRunDirectoryError::StateInvalid);
        };
        let disposition = index
            .disposition(attempt_number, &step.id)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let retained_outputs = step.outputs.iter().flatten().collect::<Vec<_>>();
        if disposition == InheritedDisposition::Skipped && !retained_outputs.is_empty() {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        let mut outputs = BTreeMap::new();
        let mut producers = BTreeMap::new();
        for retained in retained_outputs.into_iter().filter(|retained| {
            required_outputs.contains(&(step.id.clone(), retained.name().to_owned()))
        }) {
            let declaration =
                step_output_declaration(admitted.workflow(), &step.id, retained.name())
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
            if !retained_output_matches_declaration(retained, declaration) {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
            let name = retained.name().to_owned();
            let (producer, value) = load(retained)?;
            if outputs.insert(name.clone(), value).is_some()
                || producers.insert(name, producer).is_some()
            {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
        }
        // A child export the inherited `workflow` step left out stays absent, as it was
        // when the step first succeeded.
        if disposition == InheritedDisposition::Succeeded
            && required_outputs.iter().any(|(node, output)| {
                node == &step.id
                    && !outputs.contains_key(output)
                    && !matches!(
                        step_output_declaration(admitted.workflow(), node, output),
                        Some(super::document::Output::ChildExport { .. })
                    )
            })
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        inherited_steps.insert(
            step.id.clone(),
            InheritedStepSeed {
                detail: detail.clone(),
                disposition,
                outputs,
                producers,
            },
        );
    }
    let revalidated = load_revalidated_steps(attempt, &index, admitted, load)?;
    let seed = ExecutionSeed::new_with_revalidated(admitted, inherited_steps, revalidated)
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    let super::validated::Scheduling::Edges { .. } = &admitted.workflow().definition.scheduling
    else {
        return Ok(seed);
    };
    // An edge-scheduled walk decides each limited edge from the run record's
    // counts; a run without a record has none.
    let seed = match read_optional_run_record(root)? {
        Some(record) => seed.with_edge_counts(record.edges),
        None => seed,
    };
    // An edge-scheduled continuation starts the one step it names.
    Ok(
        match attempt
            .continuation
            .as_ref()
            .map(|record| record.from_steps.as_slice())
        {
            Some([from]) => seed.with_entry(from.clone()),
            _ => seed,
        },
    )
}

/// Gather the prior results and the evidence for the reducer's keep-or-run decision.
fn load_revalidated_steps(
    attempt: &LocalAttemptV1,
    index: &LocalRunStateIndex<'_>,
    admitted: &AdmittedWorkflow,
    mut load: impl FnMut(
        &RetainedOutputV1,
    ) -> Result<
        (super::runtime::OutputProducer, CapturedValue),
        LocalRunDirectoryError,
    >,
) -> Result<BTreeMap<String, RevalidatedStepSeed<CapturedValue>>, LocalRunDirectoryError> {
    let mut seeds = BTreeMap::new();
    let Some(record) = attempt
        .continuation
        .as_ref()
        .filter(|record| !record.revalidated_steps.is_empty())
    else {
        return Ok(seeds);
    };
    let prior = attempt
        .prior_attempt_number
        .and_then(|number| index.attempt(number))
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    for id in &record.revalidated_steps {
        let previous = index
            .step(prior.attempt_number, id)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        let prior_state = match previous.state {
            AttemptStepStateV1::Succeeded => super::evidence::InheritedPriorState::Succeeded,
            AttemptStepStateV1::Inherited
                if index.disposition(prior.attempt_number, id)
                    == Some(InheritedDisposition::Succeeded) =>
            {
                super::evidence::InheritedPriorState::Inherited
            }
            _ => return Err(LocalRunDirectoryError::StateInvalid),
        };
        let mut kept = InheritedStepSeed {
            detail: super::evidence::InheritedDetail {
                prior_attempt_id: prior.attempt_id.clone(),
                prior_attempt_number: prior.attempt_number,
                prior_state,
                definition_changed: false,
            },
            disposition: InheritedDisposition::Succeeded,
            outputs: BTreeMap::new(),
            producers: BTreeMap::new(),
        };
        for retained in previous.outputs.iter().flatten() {
            let name = retained.name();
            let output = completed_step_output(prior, previous, name)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let (producer, value) = load(&output)?;
            kept.outputs.insert(name.to_owned(), value);
            kept.producers.insert(name.to_owned(), producer);
        }
        let node = &admitted.workflow().definition.steps[id];
        let mut visited = previous;
        let mut observed_at = prior;
        let mut same_definition = true;
        while let Some(NodeDetail::Inherited(detail)) = &visited.detail {
            same_definition &= !detail.definition_changed;
            observed_at = index
                .attempt(detail.prior_attempt_number)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            visited = index
                .step(observed_at.attempt_number, id)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
        }
        let mut references = BTreeSet::new();
        super::continuation::check_body_references(node, &mut references);
        let mut inputs = BTreeMap::new();
        for source in references {
            let value = index
                .step(observed_at.attempt_number, &source.node.id)
                .and_then(|producer| completed_step_output(observed_at, producer, &source.output));
            if let Some(retained) = value {
                let (_, value) = load(&retained)?;
                inputs.insert(source, value);
            }
        }
        if !same_definition {
            continue;
        }
        seeds.insert(
            id.clone(),
            RevalidatedStepSeed {
                kept,
                inputs,
                input_sources: visited.input_sources.clone(),
            },
        );
    }
    Ok(seeds)
}

/// The wait `record` names as the engine holds it: its kind, its waiting step, `then`,
/// `onHandBack` and the `payload.outcome` it was entered on when that is a string. The record
/// itself, not this, is what a kept wait writes back.
fn resumed_entered_wait(record: &WaitRecord) -> Result<EnteredWait, LocalRunDirectoryError> {
    let step = record
        .step
        .first()
        .and_then(Value::as_str)
        .ok_or(LocalRunDirectoryError::WaitRecordInvalid)?;
    Ok(EnteredWait {
        step: step.to_owned(),
        outcome: record
            .payload
            .get("outcome")
            .and_then(Value::as_str)
            .map(str::to_owned),
        kind: record.kind,
        runner: super::document::WaitRunner::Keep,
        then: record.then.clone(),
        on_hand_back: record.on_hand_back.clone(),
        rule: None,
        interrupted: None,
        credential: None,
        kept: None,
        counted: false,
    })
}

fn step_output_declaration<'a>(
    workflow: &'a ResolvedWorkflow,
    node: &str,
    output: &str,
) -> Option<&'a super::document::Output> {
    let step = workflow.definition.steps.get(node)?;
    step.common()
        .outputs
        .get(output)
        .map(|output| &output.definition)
}

struct LocalRunStateIndex<'a> {
    attempts: &'a [LocalAttemptV1],
    steps: Vec<BTreeMap<&'a str, &'a AttemptStepV1>>,
    dispositions: Vec<BTreeMap<&'a str, InheritedDisposition>>,
}

impl<'a> LocalRunStateIndex<'a> {
    fn new(state: &'a LocalRunStateV2) -> Result<Self, LocalRunDirectoryError> {
        let mut steps = Vec::with_capacity(state.attempts.len());
        let mut dispositions = Vec::with_capacity(state.attempts.len());
        for (index, attempt) in state.attempts.iter().enumerate() {
            let expected_number = u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_add(1))
                .ok_or(LocalRunDirectoryError::AttemptNumberInvalid)?;
            if attempt.attempt_number != expected_number {
                return Err(LocalRunDirectoryError::AttemptNumberInvalid);
            }
            let mut attempt_steps = BTreeMap::new();
            for step in &attempt.progress.steps {
                if attempt_steps.insert(step.id.as_str(), step).is_some() {
                    return Err(LocalRunDirectoryError::AttemptStepDuplicate);
                }
            }
            let mut attempt_dispositions = BTreeMap::new();
            for step in &attempt.progress.steps {
                let disposition = match step.state {
                    AttemptStepStateV1::Succeeded => Some(InheritedDisposition::Succeeded),
                    AttemptStepStateV1::Skipped => Some(InheritedDisposition::Skipped),
                    AttemptStepStateV1::Inherited => {
                        let Some(NodeDetail::Inherited(detail)) = &step.detail else {
                            return Err(LocalRunDirectoryError::AttemptInheritedStepInvalid);
                        };
                        let prior_index = state_attempt_index(detail.prior_attempt_number)
                            .filter(|prior_index| *prior_index < index)
                            .ok_or(LocalRunDirectoryError::AttemptInheritedStepInvalid)?;
                        Some(
                            dispositions
                                .get(prior_index)
                                .and_then(|prior: &BTreeMap<&str, InheritedDisposition>| {
                                    prior.get(step.id.as_str())
                                })
                                .copied()
                                .ok_or(LocalRunDirectoryError::AttemptInheritedStepInvalid)?,
                        )
                    }
                    AttemptStepStateV1::Pending
                    | AttemptStepStateV1::Starting
                    | AttemptStepStateV1::Running
                    | AttemptStepStateV1::CapturingOutputs
                    | AttemptStepStateV1::Cancelling
                    | AttemptStepStateV1::Failed
                    | AttemptStepStateV1::Blocked
                    | AttemptStepStateV1::NotRun
                    | AttemptStepStateV1::Cancelled => None,
                };
                if let Some(disposition) = disposition {
                    attempt_dispositions.insert(step.id.as_str(), disposition);
                }
            }
            steps.push(attempt_steps);
            dispositions.push(attempt_dispositions);
        }
        Ok(Self {
            attempts: &state.attempts,
            steps,
            dispositions,
        })
    }

    fn attempt(&self, attempt_number: u64) -> Option<&'a LocalAttemptV1> {
        let index = state_attempt_index(attempt_number)?;
        self.attempts
            .get(index)
            .filter(|attempt| attempt.attempt_number == attempt_number)
    }

    fn step(&self, attempt_number: u64, node: &str) -> Option<&'a AttemptStepV1> {
        self.steps
            .get(state_attempt_index(attempt_number)?)?
            .get(node)
            .copied()
    }

    fn disposition(&self, attempt_number: u64, node: &str) -> Option<InheritedDisposition> {
        self.dispositions
            .get(state_attempt_index(attempt_number)?)?
            .get(node)
            .copied()
    }

    fn succeeded_step_execution(
        &self,
        mut attempt_number: u64,
        id: &str,
    ) -> Option<(u64, &'a AttemptStepV1)> {
        loop {
            let step = self.step(attempt_number, id)?;
            if step.state == AttemptStepStateV1::Succeeded {
                return Some((attempt_number, step));
            }
            let Some(NodeDetail::Inherited(detail)) = &step.detail else {
                return None;
            };
            attempt_number = detail.prior_attempt_number;
        }
    }

    fn last_inherited_workspace_point(
        &self,
        workflow: &ResolvedWorkflow,
        prior: &LocalAttemptV1,
        creator: &str,
        inherited: &[String],
    ) -> Option<&'a str> {
        let workspace = StepWorkspace::Established {
            by: creator.to_owned(),
        };
        self.last_workspace_write(workflow, prior, &workspace, Some(creator), inherited)
            .and_then(|execution| execution.point.as_deref())
    }

    fn last_workspace_write(
        &self,
        workflow: &ResolvedWorkflow,
        prior: &LocalAttemptV1,
        workspace: &StepWorkspace,
        creator: Option<&str>,
        inherited: &[String],
    ) -> Option<&'a AttemptStepV1> {
        inherited
            .iter()
            .enumerate() // The partition lists inherited steps in presentation order.
            .filter_map(|(position, id)| {
                let step = &workflow.definition.steps[id];
                let creates_workspace = creator == Some(id.as_str());
                if !creates_workspace && &step.common().workspace != workspace {
                    return None;
                }
                let (attempt_number, execution) =
                    self.succeeded_step_execution(prior.attempt_number, id)?;
                if !creates_workspace && !wrote_workspace(step, execution.ran_recovery_handler()) {
                    return None;
                }
                let settled_at = execution
                    .settled_at
                    .as_deref()
                    .and_then(parse_canonical_utc_timestamp);
                Some(((attempt_number, settled_at, position), execution))
            })
            .max_by_key(|(order, _)| *order)
            .map(|(_, execution)| execution)
    }
}

fn state_attempt_index(attempt_number: u64) -> Option<usize> {
    usize::try_from(attempt_number.checked_sub(1)?).ok()
}

fn load_retained_value(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    producer_workflow: &ResolvedWorkflow,
    artifacts: &ArtifactStaging,
    node: &str,
    retained: &RetainedOutputV1,
) -> Result<CapturedValue, LocalRunDirectoryError> {
    load_retained_value_from(producer_workflow, artifacts, node, retained, |retained| {
        open_retained_carrier(root, state, retained)
    })
}

fn load_retained_value_from(
    producer_workflow: &ResolvedWorkflow,
    artifacts: &ArtifactStaging,
    node: &str,
    retained: &RetainedOutputV1,
    mut open: impl FnMut(&RetainedOutputV1) -> Result<RetainedCarrierProducer, LocalRunDirectoryError>,
) -> Result<CapturedValue, LocalRunDirectoryError> {
    match retained {
        RetainedOutputV1::Text { carrier, .. } => {
            let mut producer = open(retained)?;
            let value = capture_retained_candidate(
                artifacts,
                retained.name(),
                CaptureCandidateDeclaration::RetainedFile(RetainedFileCaptureDeclaration::text(
                    retained.name(),
                    &mut producer,
                )),
            )?;
            let CapturedValue::Text(text) = &value else {
                return Err(LocalRunDirectoryError::StateInvalid);
            };
            retained_semantic_carrier_matches(text.carrier(), carrier)?;
            Ok(value)
        }
        RetainedOutputV1::Json { carrier, .. } => {
            let schema = producer_workflow
                .json_schema(node, retained.name())
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let mut producer = open(retained)?;
            let value = capture_retained_candidate(
                artifacts,
                retained.name(),
                CaptureCandidateDeclaration::RetainedFile(RetainedFileCaptureDeclaration::json(
                    retained.name(),
                    schema,
                    &mut producer,
                )),
            )?;
            let CapturedValue::Json(json) = &value else {
                return Err(LocalRunDirectoryError::StateInvalid);
            };
            retained_semantic_carrier_matches(json.carrier(), carrier)?;
            Ok(value)
        }
        RetainedOutputV1::File {
            media_type,
            carrier,
            ..
        } => {
            let mut producer = open(retained)?;
            let value = capture_retained_candidate(
                artifacts,
                retained.name(),
                CaptureCandidateDeclaration::RetainedFile(RetainedFileCaptureDeclaration::new(
                    retained.name(),
                    media_type,
                    &mut producer,
                )),
            )?;
            let CapturedValue::File(file) = &value else {
                return Err(LocalRunDirectoryError::StateInvalid);
            };
            if file.size() != carrier.size_bytes || file.sha256() != carrier.digest.value {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
            Ok(value)
        }
        RetainedOutputV1::GitBranch {
            artifact_version,
            object_format,
            base_oid,
            head_oid,
            tree_oid,
            carrier,
            ..
        } => {
            if *artifact_version != 1 || object_format != "sha1" {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
            let metadata = GitBranchMetadata::new(
                Arc::from(base_oid.as_str()),
                Arc::from(head_oid.as_str()),
                Arc::from(tree_oid.as_str()),
            );
            let branch = match carrier {
                None => super::artifact::CapturedGitBranch::from_retained(
                    Arc::from(retained.name()),
                    metadata,
                    None,
                ),
                Some(carrier) => {
                    let mut producer = open(retained)?;
                    let mut declarations = [CaptureCandidateDeclaration::GitBranch(
                        GitBranchCaptureDeclaration::new(
                            retained.name(),
                            metadata,
                            Some(&mut producer),
                        ),
                    )];
                    let mut captured = artifacts
                        .capture_candidates(&mut declarations, &CaptureCancellation::default())
                        .map_err(|_| LocalRunDirectoryError::StateInvalid)?
                        .commit();
                    let value = captured
                        .remove(retained.name())
                        .ok_or(LocalRunDirectoryError::StateInvalid)?;
                    let CapturedValue::GitBranch(branch) = &value else {
                        return Err(LocalRunDirectoryError::StateInvalid);
                    };
                    let staged = branch
                        .carrier()
                        .ok_or(LocalRunDirectoryError::StateInvalid)?;
                    if staged.size() != carrier.size_bytes
                        || staged.sha256() != carrier.digest.value
                    {
                        return Err(LocalRunDirectoryError::StateInvalid);
                    }
                    return Ok(value);
                }
            };
            Ok(CapturedValue::GitBranch(branch))
        }
    }
}

struct RetainedCarrierProducer {
    source: File,
    parent: OwnedFd,
    name: OsString,
}

impl CarrierProducer for RetainedCarrierProducer {
    fn stream_to(&mut self, destination: &mut CarrierDestination<'_>) -> io::Result<()> {
        io::copy(&mut self.source, destination).map(|_| ())
    }

    fn supports_hard_links(&self) -> bool {
        true
    }

    fn hard_link_to(&mut self, destination: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<()> {
        linkat(
            &self.parent,
            &self.name,
            destination,
            name,
            AtFlags::empty(),
        )
        .map_err(std::io::Error::from)?;
        let identity_matches = fstat(&self.source)
            .and_then(|source| {
                statat(destination, name, AtFlags::SYMLINK_NOFOLLOW).map(|linked| {
                    FileType::from_raw_mode(linked.st_mode) == FileType::RegularFile
                        && source.st_dev == linked.st_dev
                        && source.st_ino == linked.st_ino
                })
            })
            .unwrap_or(false);
        if identity_matches {
            Ok(())
        } else {
            let _ = unlinkat(destination, name, AtFlags::empty());
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "retained carrier identity changed",
            ))
        }
    }
}

fn capture_retained_candidate(
    artifacts: &ArtifactStaging,
    name: &str,
    declaration: CaptureCandidateDeclaration<'_>,
) -> Result<CapturedValue, LocalRunDirectoryError> {
    let mut declarations = [declaration];
    artifacts
        .capture_candidates(&mut declarations, &CaptureCancellation::default())
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?
        .commit()
        .remove(name)
        .ok_or(LocalRunDirectoryError::StateInvalid)
}

fn retained_semantic_carrier_matches(
    bytes: &[u8],
    carrier: &RetainedCarrierV1,
) -> Result<(), LocalRunDirectoryError> {
    (u64::try_from(bytes.len()) == Ok(carrier.size_bytes)
        && lowercase_hex(digest(&SHA256, bytes).as_ref()) == carrier.digest.value)
        .then_some(())
        .ok_or(LocalRunDirectoryError::StateInvalid)
}

/// The retained output `name` of `step`, a step of `attempt` that succeeded or inherited,
/// with its producer: an inherited output names the attempt that produced it, and a
/// succeeded step's is `attempt` itself. `None` for another state or an output not retained.
fn completed_step_output(
    attempt: &LocalAttemptV1,
    step: &AttemptStepV1,
    name: &str,
) -> Option<RetainedOutputV1> {
    if !matches!(
        step.state,
        AttemptStepStateV1::Succeeded | AttemptStepStateV1::Inherited
    ) {
        return None;
    }
    let mut output = step
        .outputs
        .iter()
        .flatten()
        .find(|output| output.name() == name)?
        .clone();
    if output.producer().is_none() && step.state == AttemptStepStateV1::Succeeded {
        output.set_producer(own_output_producer(attempt, &step.id, name));
    }
    Some(output)
}

/// The producer of the output `output` of `node`, a step `attempt` ran
/// itself: the attempt's ids, the node and the output's name.
fn own_output_producer(
    attempt: &LocalAttemptV1,
    node: &str,
    output: &str,
) -> super::runtime::OutputProducer {
    super::runtime::OutputProducer {
        attempt_id: attempt.attempt_id.clone(),
        attempt_number: attempt.attempt_number,
        node: node.to_owned(),
        output: output.to_owned(),
    }
}

/// The bytes of `output`'s carrier, read through `open_retained_carrier` and checked against
/// the carrier's size and digest; a carrier that does not match is `StateInvalid`.
fn read_retained_carrier(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    output: &RetainedOutputV1,
) -> Result<Vec<u8>, LocalRunDirectoryError> {
    let carrier = output
        .carrier()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let producer = open_retained_carrier(root, state, output)?;
    let mut bytes = Vec::new();
    // One byte past the recorded size, so a longer carrier fails the size check.
    producer
        .source
        .take(carrier.size_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    retained_semantic_carrier_matches(&bytes, carrier)?;
    Ok(bytes)
}

fn open_retained_carrier(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    output: &RetainedOutputV1,
) -> Result<RetainedCarrierProducer, LocalRunDirectoryError> {
    let producer = output
        .producer()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let owner = state
        .attempts
        .iter()
        .find(|attempt| {
            attempt.attempt_number == producer.attempt_number
                && attempt.attempt_id == producer.attempt_id
        })
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let carrier = output
        .carrier()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let attempts = open_directory_at(root, ATTEMPTS_DIRECTORY)?;
    let owner_name =
        attempt_directory_name(owner.attempt_number).ok_or(LocalRunDirectoryError::StateInvalid)?;
    let owner = open_directory_at(&attempts, &owner_name)?;
    let path = Path::new(&carrier.relative_path);
    let name = path
        .file_name()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let mut parent = owner;
    for component in path
        .parent()
        .ok_or(LocalRunDirectoryError::StateInvalid)?
        .components()
    {
        let std::path::Component::Normal(component) = component else {
            return Err(LocalRunDirectoryError::StateInvalid);
        };
        parent = open_directory_at(&parent, component)?;
    }
    let source = openat(
        &parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    Ok(RetainedCarrierProducer {
        source,
        parent,
        name: name.to_owned(),
    })
}

pub(super) fn verify_retained_output_evidence(
    root: &OwnedFd,
    state: &LocalRunStateV2,
    attempt_number: u64,
) -> Result<(), LocalRunDirectoryError> {
    let attempts = open_directory_at(root, ATTEMPTS_DIRECTORY)?;
    let mut found = false;
    let mut output_count = 0_usize;
    let mut output_bytes = 0_u64;
    for attempt in state
        .attempts
        .iter()
        .filter(|attempt| attempt.attempt_number == attempt_number)
    {
        found = true;
        for output in attempt_retained_outputs(attempt) {
            output_count = output_count
                .checked_add(1)
                .filter(|count| *count <= MAXIMUM_RETAINED_OUTPUTS)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            if let Some(carrier) = output.carrier() {
                output_bytes = output_bytes
                    .checked_add(carrier.size_bytes)
                    .filter(|bytes| *bytes <= MAXIMUM_RETAINED_OUTPUT_BYTES)
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
            }
            let owner = match output.producer() {
                Some(producer) => state
                    .attempts
                    .iter()
                    .find(|candidate| {
                        candidate.attempt_number == producer.attempt_number
                            && candidate.attempt_id == producer.attempt_id
                    })
                    .ok_or(LocalRunDirectoryError::StateInvalid)?,
                None => attempt,
            };
            let owner_name = attempt_directory_name(owner.attempt_number)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let owner_directory = open_directory_at(&attempts, &owner_name)?;
            verify_retained_output(&owner_directory, output)?;
        }
    }
    if !found {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(())
}

fn verify_retained_output(
    attempt: &OwnedFd,
    output: &RetainedOutputV1,
) -> Result<(), LocalRunDirectoryError> {
    let Some(carrier) = output.carrier() else {
        return Ok(());
    };
    let path = Path::new(&carrier.relative_path);
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let parent_path = path.parent().ok_or(LocalRunDirectoryError::StateInvalid)?;
    let mut parent = dup(attempt).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    for component in parent_path.components() {
        let std::path::Component::Normal(component) = component else {
            return Err(LocalRunDirectoryError::StateInvalid);
        };
        parent = open_directory_at(&parent, component)?;
    }
    verify_retained_carrier_with_sync(&parent, name, carrier, false)?;
    let bytes = match output {
        RetainedOutputV1::Text { .. } | RetainedOutputV1::Json { .. } => Some(
            read_regular_file_bounded(&parent, name, MAXIMUM_RETAINED_FILE_BYTES)?,
        ),
        RetainedOutputV1::File { .. } | RetainedOutputV1::GitBranch { .. } => None,
    };
    match (output, bytes) {
        (RetainedOutputV1::Text { .. }, Some(bytes)) => {
            std::str::from_utf8(&bytes).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        }
        (RetainedOutputV1::Json { .. }, Some(bytes)) => {
            let value = useful_support::strict_json_from_slice(&bytes)
                .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            let canonical = super::canonical_json::to_bounded_bytes(&value, carrier.size_bytes)
                .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            if canonical.as_ref() != bytes {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
        }
        (
            RetainedOutputV1::GitBranch {
                base_oid,
                head_oid,
                tree_oid,
                carrier: Some(_),
                ..
            },
            None,
        ) => {
            use std::sync::atomic::AtomicBool;
            let descriptor = openat(
                &parent,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            let mut descriptor = descriptor;
            super::git_artifact::validate_git_bundle(
                &mut descriptor,
                super::git_artifact::GitArtifactDescriptor {
                    base_oid,
                    head_oid,
                    tree_oid,
                },
                &mut super::git_artifact::GitArtifactValidationBudget::default(),
                &AtomicBool::new(false),
            )
            .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        }
        (RetainedOutputV1::File { .. }, None)
        | (RetainedOutputV1::GitBranch { carrier: None, .. }, None) => {}
        _ => return Err(LocalRunDirectoryError::StateInvalid),
    }
    Ok(())
}

/// The run root holds exactly the entries of `run_root_entries`, with or without the run
/// record `run.json`, the directory `children/`, the directory `workspaces/`, the wait record
/// `wait.json` as a regular file and `controls/`, `events/` and `mirror/` as directories.
fn verify_existing_run_layout(root: &OwnedFd) -> Result<(), LocalRunDirectoryError> {
    let mut entries = directory_entries(root)?;
    for name in [
        LOCAL_RUN_FILE,
        STATE_FILE,
        LOCK_FILE,
        WORKFLOW_DIRECTORY,
        ATTEMPTS_DIRECTORY,
        PRIVATE_DIRECTORY,
    ] {
        if !entries.contains(name.as_bytes()) {
            return Err(LocalRunDirectoryError::StateFile {
                path: file_locator(root, name),
                operation: "validate layout",
                source: Box::new(LocalRunDirectoryError::StateInvalid),
            });
        }
    }
    entries.remove(RUN_RECORD_FILE.as_bytes());
    let optional_entries_typed = [
        (CHILDREN_DIRECTORY, FileType::Directory),
        (WORKSPACES_DIRECTORY, FileType::Directory),
        (CONTROLS_DIRECTORY, FileType::Directory),
        (EVENTS_DIRECTORY, FileType::Directory),
        (MIRROR_DIRECTORY, FileType::Directory),
        (WAIT_RECORD_FILE, FileType::RegularFile),
    ]
    .into_iter()
    .all(|(name, expected)| {
        !entries.remove(name.as_bytes())
            || statat(root, name, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == expected)
    });
    if entries != run_root_entries() || !optional_entries_typed {
        return Err(LocalRunDirectoryError::StateFile {
            path: file_locator(root, "."),
            operation: "validate layout",
            source: Box::new(LocalRunDirectoryError::StateInvalid),
        });
    }
    open_directory_at(root, ATTEMPTS_DIRECTORY)?;
    Ok(())
}

fn run_root_entries() -> BTreeSet<Vec<u8>> {
    BTreeSet::from([
        LOCAL_RUN_FILE.as_bytes().to_vec(),
        STATE_FILE.as_bytes().to_vec(),
        LOCK_FILE.as_bytes().to_vec(),
        WORKFLOW_DIRECTORY.as_bytes().to_vec(),
        ATTEMPTS_DIRECTORY.as_bytes().to_vec(),
        PRIVATE_DIRECTORY.as_bytes().to_vec(),
    ])
}

/// A run's retained definition, inputs and parallelism, its tree record when the run was
/// admitted from a tree, its source revision and its actor.
type RetainedExecution = (
    ResolvedWorkflow,
    ResolvedInputs,
    usize,
    Option<ManifestTreeV1>,
    Option<SourceRevisionProvenance>,
    RunActor,
);

/// The run's `RetainedExecution`, read from its manifest.
pub(super) fn load_retained_execution_with_budget(
    root: &OwnedFd,
    run: &LocalRunV1,
    budget: &mut RetainedReadBudget,
) -> Result<RetainedExecution, LocalRunDirectoryError> {
    let workflow_directory = open_directory_at(root, WORKFLOW_DIRECTORY)?;
    load_retained_execution_directory(
        workflow_directory,
        &run.workflow_digest,
        &run.workflow_manifest_digest,
        budget,
    )
}

pub(super) fn load_attempt_retained_execution_with_budget(
    root: &OwnedFd,
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    selected: &LocalAttemptV1,
    budget: &mut RetainedReadBudget,
) -> Result<(ResolvedWorkflow, ResolvedInputs, usize), LocalRunDirectoryError> {
    load_attempt_retained_execution_full(root, run, state, selected, budget).map(
        |(workflow, inputs, maximum_parallel_steps, _, _, _)| {
            (workflow, inputs, maximum_parallel_steps)
        },
    )
}

fn load_attempt_retained_execution_full(
    root: &OwnedFd,
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    selected: &LocalAttemptV1,
    budget: &mut RetainedReadBudget,
) -> Result<RetainedExecution, LocalRunDirectoryError> {
    let definition = resolved_attempt_definition(run, state, selected)?;
    let workflow_directory = match definition.locator {
        AttemptDefinitionLocatorV1::Run => open_directory_at(root, WORKFLOW_DIRECTORY)?,
        AttemptDefinitionLocatorV1::Attempt { attempt_number } => {
            let attempts = open_directory_at(root, ATTEMPTS_DIRECTORY)?;
            let name = attempt_directory_name(attempt_number)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let attempt = open_directory_at(&attempts, &name)?;
            open_directory_at(&attempt, WORKFLOW_DIRECTORY)?
        }
        AttemptDefinitionLocatorV1::PriorAttempt { .. } => {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
    };
    load_retained_execution_directory(
        workflow_directory,
        &definition.digest,
        &definition.manifest_digest,
        budget,
    )
}

fn resolved_attempt_definition(
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    selected: &LocalAttemptV1,
) -> Result<AttemptDefinitionV1, LocalRunDirectoryError> {
    resolve_attempt_definition(run, state, selected, &BTreeMap::new())
}

fn resolve_attempt_definition(
    run: &LocalRunV1,
    state: &LocalRunStateV2,
    selected: &LocalAttemptV1,
    resolved: &BTreeMap<u64, AttemptDefinitionV1>,
) -> Result<AttemptDefinitionV1, LocalRunDirectoryError> {
    let Some(mut definition) = selected.definition.as_ref() else {
        return Ok(attempt_definition_for_run(run));
    };
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(definition.locator.clone()) {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        match definition.locator {
            AttemptDefinitionLocatorV1::Run | AttemptDefinitionLocatorV1::Attempt { .. } => {
                return Ok(definition.clone());
            }
            AttemptDefinitionLocatorV1::PriorAttempt { attempt_number } => {
                if let Some(prior) = resolved.get(&attempt_number) {
                    if definition.digest != prior.digest
                        || definition.manifest_digest != prior.manifest_digest
                    {
                        return Err(LocalRunDirectoryError::StateInvalid);
                    }
                    return Ok(prior.clone());
                }
                let prior = state
                    .attempts
                    .iter()
                    .find(|attempt| attempt.attempt_number == attempt_number)
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
                let Some(prior_definition) = prior.definition.as_ref() else {
                    if definition.digest != run.workflow_digest
                        || definition.manifest_digest != run.workflow_manifest_digest
                    {
                        return Err(LocalRunDirectoryError::StateInvalid);
                    }
                    return Ok(attempt_definition_for_run(run));
                };
                if definition.digest != prior_definition.digest
                    || definition.manifest_digest != prior_definition.manifest_digest
                {
                    return Err(LocalRunDirectoryError::StateInvalid);
                }
                definition = prior_definition;
            }
        }
    }
}

fn load_retained_execution_directory(
    workflow_directory: OwnedFd,
    expected_workflow_digest: &DigestV1,
    expected_manifest_digest: &DigestV1,
    budget: &mut RetainedReadBudget,
) -> Result<RetainedExecution, LocalRunDirectoryError> {
    let manifest_bytes = read_regular_file(&workflow_directory, WORKFLOW_MANIFEST_FILE)?;
    budget.account(&manifest_bytes)?;
    if DigestV1::sha256(&manifest_bytes) != *expected_manifest_digest {
        return Err(LocalRunDirectoryError::StateFile {
            path: file_locator(&workflow_directory, WORKFLOW_MANIFEST_FILE),
            operation: "validate manifest",
            source: Box::new(LocalRunDirectoryError::ManifestDigestInvalid),
        });
    }
    let manifest: WorkflowManifestV1 = decode_schema_one(&manifest_bytes)?;
    let run_actor =
        validate_manifest(&manifest).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    // The tree copy is an entry only when the manifest, authenticated by its digest,
    // declares it; `verify_tree_copy` judges the copy's contents.
    let mut expected_workflow_entries = BTreeSet::from([
        WORKFLOW_MANIFEST_FILE.as_bytes().to_vec(),
        WORKFLOW_FILES_DIRECTORY.as_bytes().to_vec(),
    ]);
    if manifest.tree.is_some() {
        expected_workflow_entries.insert(WORKFLOW_TREE_DIRECTORY.as_bytes().to_vec());
        open_directory_at(&workflow_directory, WORKFLOW_TREE_DIRECTORY)?;
    }
    if directory_entries(&workflow_directory)? != expected_workflow_entries {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    let files = open_directory_at(&workflow_directory, WORKFLOW_FILES_DIRECTORY)?;
    let expected_entries = (1..retained_manifest_file_count(&manifest)?)
        .map(retained_file_name)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(String::into_bytes)
        .collect::<BTreeSet<_>>();
    if directory_entries(&files)? != expected_entries {
        return Err(LocalRunDirectoryError::StateInvalid);
    }

    let mut captured_file_bytes = 0;
    let mut read_file = |file: &ManifestFileV1| {
        let name = retained_file_name(file.ordinal)?;
        let bytes = read_retained_file(&files, &name)?;
        let size = u64::try_from(bytes.len()).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        account_retained_bytes(
            &mut captured_file_bytes,
            size,
            MAXIMUM_RETAINED_CAPTURED_FILE_BYTES,
        )?;
        budget.account(&bytes)?;
        if size != file.size_bytes || DigestV1::sha256(&bytes) != file.digest {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        Ok(bytes)
    };

    let mut source_closure = BTreeMap::new();
    for source in &manifest.source_files {
        if source_closure
            .insert(
                source.path.clone(),
                Arc::<[u8]>::from(read_file(&source.file)?),
            )
            .is_some()
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
    }
    let mut input_bytes = 0_u64;
    let mut attachment_count = 0_usize;
    let mut inputs = BTreeMap::new();
    for (name, input) in &manifest.inputs {
        let value = match input {
            ManifestInputV1::Text { file } | ManifestInputV1::Json { file } => {
                let bytes = read_file(file)?;
                if file.size_bytes > MAXIMUM_RETAINED_TEXT_BYTES {
                    return Err(LocalRunDirectoryError::StateInvalid);
                }
                account_retained_bytes(
                    &mut input_bytes,
                    file.size_bytes,
                    MAXIMUM_RETAINED_INPUT_BYTES,
                )?;
                if matches!(input, ManifestInputV1::Json { .. }) {
                    ResolvedInput::Json(
                        ResolvedJsonInput::from_source(Arc::from(bytes))
                            .map_err(|_| LocalRunDirectoryError::StateInvalid)?,
                    )
                } else {
                    let text = String::from_utf8(bytes)
                        .map(Arc::<str>::from)
                        .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
                    ResolvedInput::Text(text)
                }
            }
            ManifestInputV1::File { media_type, file } => {
                if file.size_bytes > MAXIMUM_RETAINED_FILE_BYTES
                    || !super::is_valid_media_type(media_type)
                {
                    return Err(LocalRunDirectoryError::StateInvalid);
                }
                account_retained_bytes(
                    &mut input_bytes,
                    file.size_bytes,
                    MAXIMUM_RETAINED_INPUT_BYTES,
                )?;
                ResolvedInput::File(super::admission::ResolvedFile::new(
                    Arc::<str>::from(media_type.as_str()),
                    Arc::<[u8]>::from(read_file(file)?),
                ))
            }
            ManifestInputV1::Attachments { items } => {
                attachment_count = attachment_count
                    .checked_add(items.len())
                    .filter(|count| *count <= 256)
                    .ok_or(LocalRunDirectoryError::StateInvalid)?;
                let mut attachments = Vec::with_capacity(items.len());
                for attachment in items {
                    if attachment.file.size_bytes > MAXIMUM_RETAINED_FILE_BYTES {
                        return Err(LocalRunDirectoryError::StateInvalid);
                    }
                    account_retained_bytes(
                        &mut input_bytes,
                        attachment.file.size_bytes,
                        MAXIMUM_RETAINED_INPUT_BYTES,
                    )?;
                    attachments.push(ResolvedAttachment::new(
                        Arc::<str>::from(attachment.media_type.as_str()),
                        Arc::<[u8]>::from(read_file(&attachment.file)?),
                    ));
                }
                ResolvedInput::Attachments(Arc::from(attachments))
            }
        };
        inputs.insert(name.clone(), value);
    }
    let replacement = manifest
        .agent_profile_replacement
        .as_ref()
        .map(|file| {
            if file.size_bytes > MAXIMUM_AGENT_PROFILE_REPLACEMENT_BYTES {
                return Err(LocalRunDirectoryError::StateInvalid);
            }
            read_file(file).map(AgentProfileReplacementDocument::new)
        })
        .transpose()?;
    let workflow = resolve_retained(
        PathBuf::from(&manifest.source_root),
        &manifest.workflow_path,
        source_closure,
        replacement.as_ref(),
    )
    .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
    if workflow.content_digest.algorithm.as_str() != expected_workflow_digest.algorithm
        || workflow.content_digest.value != expected_workflow_digest.value
        || workflow.declared_inputs().len() != inputs.len()
        || workflow.declared_inputs().iter().any(|(name, kind)| {
            !matches!(
                (kind, inputs.get(name)),
                (
                    super::validated::WorkflowValueType::Text,
                    Some(ResolvedInput::Text(_))
                ) | (
                    super::validated::WorkflowValueType::Json,
                    Some(ResolvedInput::Json(_))
                ) | (
                    super::validated::WorkflowValueType::File,
                    Some(ResolvedInput::File(_))
                ) | (
                    super::validated::WorkflowValueType::AttachmentCollection,
                    Some(ResolvedInput::Attachments(_))
                )
            )
        })
    {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok((
        workflow,
        ResolvedInputs::new(inputs),
        manifest.maximum_parallel_steps,
        manifest.tree,
        manifest
            .source_revision
            .as_ref()
            .map(ManifestSourceRevisionV1::provenance),
        run_actor,
    ))
}

fn retained_manifest_file_count(
    manifest: &WorkflowManifestV1,
) -> Result<u64, LocalRunDirectoryError> {
    let input_files = manifest.inputs.values().try_fold(0_usize, |count, input| {
        count.checked_add(match input {
            ManifestInputV1::Text { .. }
            | ManifestInputV1::Json { .. }
            | ManifestInputV1::File { .. } => 1,
            ManifestInputV1::Attachments { items } => items.len(),
        })
    });
    let count = manifest
        .source_files
        .len()
        .checked_add(input_files.ok_or(LocalRunDirectoryError::StateInvalid)?)
        .and_then(|count| {
            count.checked_add(usize::from(manifest.agent_profile_replacement.is_some()))
        })
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    u64::try_from(count)
        .ok()
        .and_then(|count| count.checked_add(1))
        .ok_or(LocalRunDirectoryError::StateInvalid)
}

fn read_retained_file(parent: &OwnedFd, name: &str) -> Result<Vec<u8>, LocalRunDirectoryError> {
    read_regular_file_bounded(parent, name, MAXIMUM_RETAINED_FILE_BYTES)
}

fn retry_rejection_from_snapshot(
    snapshot: &LocalRunStatusSnapshot,
    reason: RetryIneligibilityReason,
) -> LocalRetryRejection {
    retry_rejection(
        snapshot.run_directory.clone(),
        snapshot.current_attempt_number,
        reason,
        &snapshot.recovery,
        snapshot.record.as_ref().and_then(record_value_successor),
    )
}

fn retry_rejection(
    run_directory: PathBuf,
    attempt_number: u64,
    reason: RetryIneligibilityReason,
    recovery: &LocalRecoveryStatus,
    successor: Option<String>,
) -> LocalRetryRejection {
    let (guard_ids, ownership_reason) = match recovery {
        LocalRecoveryStatus::OwnershipUnproven { guard_ids, reason } => {
            (guard_ids.clone(), Some(*reason))
        }
        LocalRecoveryStatus::Active
        | LocalRecoveryStatus::Settled
        | LocalRecoveryStatus::Abandoned => (Vec::new(), None),
    };
    LocalRetryRejection {
        run_directory,
        attempt_number,
        reason,
        guard_ids,
        ownership_reason,
        successor,
    }
}

/// The successor named by the run's `run.json`, or `None` for a run without one or one no
/// restart superseded.
fn run_successor(root: &OwnedFd) -> Result<Option<String>, LocalRunDirectoryError> {
    Ok(read_optional_run_record(root)?.and_then(|record| record.successor))
}

/// The `successor` member of a run record read as a status value.
fn record_value_successor(record: &Value) -> Option<String> {
    record
        .get("successor")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[derive(Default)]
pub(super) struct RetainedReadBudget {
    total_bytes: u64,
}

impl RetainedReadBudget {
    pub(super) fn with_bytes(total_bytes: u64) -> Result<Self, LocalRunDirectoryError> {
        (total_bytes <= MAXIMUM_RETAINED_TOTAL_BYTES)
            .then_some(Self { total_bytes })
            .ok_or(LocalRunDirectoryError::StateInvalid)
    }

    pub(super) fn account(&mut self, bytes: &[u8]) -> Result<(), LocalRunDirectoryError> {
        let size = u64::try_from(bytes.len()).map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        self.account_size(size)
    }

    pub(super) fn account_size(&mut self, size: u64) -> Result<(), LocalRunDirectoryError> {
        account_retained_bytes(&mut self.total_bytes, size, MAXIMUM_RETAINED_TOTAL_BYTES)
    }
}

fn account_retained_bytes(
    total_bytes: &mut u64,
    size: u64,
    maximum_bytes: u64,
) -> Result<(), LocalRunDirectoryError> {
    *total_bytes = total_bytes
        .checked_add(size)
        .filter(|total| *total <= maximum_bytes)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    Ok(())
}

pub(super) struct StableLocalRunSnapshot {
    pub(super) run_directory: PathBuf,
    pub(super) root: OwnedFd,
    pub(super) run: LocalRunV1,
    pub(super) state: LocalRunStateV2,
    pub(super) retained_json_bytes: u64,
    pub(super) lock_held: bool,
}

pub(super) fn read_stable_local_run_snapshot(
    requested: &Path,
) -> Result<StableLocalRunSnapshot, LocalStatusError> {
    let normalized = std::fs::canonicalize(requested).map_err(|_| LocalStatusError {
        code: LocalStatusErrorCode::RunDirectoryUnavailable,
        run_directory: None,
    })?;
    let reported_directory = normalized.to_str().map(|_| normalized.clone());
    if reported_directory.is_none() {
        return Err(LocalStatusError {
            code: LocalStatusErrorCode::RunDirectoryUnavailable,
            run_directory: None,
        });
    }
    let root = open_directory_path(&normalized).map_err(|_| LocalStatusError {
        code: LocalStatusErrorCode::RunDirectoryUnavailable,
        run_directory: reported_directory.clone(),
    })?;
    let (run, run_bytes) =
        read_run_with_size(&root).map_err(|_| invalid_status_error(&reported_directory))?;
    let lock = open_status_lock(&root, &reported_directory)?;

    for _ in 0..STATUS_SNAPSHOT_ATTEMPTS {
        let (before, _) = read_state_with_size(&root)
            .map_err(|error| status_state_error(error, &reported_directory))?;
        if validate_run_state_pair(&run, &before).is_err() {
            return Err(invalid_status_error(&reported_directory));
        }
        let lock_held = query_status_lock(&lock)
            .map_err(|_| LocalStatusError {
                code: LocalStatusErrorCode::LockQueryFailed,
                run_directory: reported_directory.clone(),
            })?
            .is_some();
        let (after, state_bytes) = read_state_with_size(&root)
            .map_err(|error| status_state_error(error, &reported_directory))?;
        if validate_run_state_pair(&run, &after).is_err() {
            return Err(invalid_status_error(&reported_directory));
        }
        verify_status_lock_identity(&root, &lock, &reported_directory)?;
        if before.revision != after.revision {
            continue;
        }
        let retained_json_bytes = run_bytes
            .checked_add(state_bytes)
            .ok_or_else(|| invalid_status_error(&reported_directory))?;
        RetainedReadBudget::with_bytes(retained_json_bytes)
            .map_err(|_| invalid_status_error(&reported_directory))?;
        return Ok(StableLocalRunSnapshot {
            run_directory: normalized,
            root,
            run,
            state: after,
            retained_json_bytes,
            lock_held,
        });
    }

    Err(LocalStatusError {
        code: LocalStatusErrorCode::StatusSnapshotUnstable,
        run_directory: reported_directory,
    })
}

pub fn read_local_run_status(requested: &Path) -> Result<LocalRunStatusSnapshot, LocalStatusError> {
    let snapshot = read_stable_local_run_snapshot(requested)?;
    let reported_directory = Some(snapshot.run_directory.clone());
    let run_value = serde_json::to_value(&snapshot.run)
        .map_err(|_| invalid_status_error(&reported_directory))?;
    // The run record: only a run admitted from a tree holds one.
    let record = read_optional_run_record(&snapshot.root)
        .map_err(|_| invalid_status_error(&reported_directory))?
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| invalid_status_error(&reported_directory))?;
    let wait = read_optional_wait_record(&snapshot.root)
        .map_err(|_| invalid_status_error(&reported_directory))?;
    let mut status = status_snapshot(
        snapshot.run_directory,
        run_value,
        record,
        snapshot.state,
        snapshot.lock_held,
    )
    .map_err(|_| invalid_status_error(&reported_directory))?;
    status.wait = wait;
    Ok(status)
}

fn invalid_status_error(run_directory: &Option<PathBuf>) -> LocalStatusError {
    LocalStatusError {
        code: LocalStatusErrorCode::RunDirectoryInvalid,
        run_directory: run_directory.clone(),
    }
}

fn status_state_error(
    error: LocalRunDirectoryError,
    run_directory: &Option<PathBuf>,
) -> LocalStatusError {
    let mut cause = &error;
    while let LocalRunDirectoryError::StateFile { source, .. } = cause {
        cause = source;
    }
    LocalStatusError {
        code: if *cause == LocalRunDirectoryError::RecoverySchemaUnsupported {
            LocalStatusErrorCode::RecoverySchemaUnsupported
        } else {
            LocalStatusErrorCode::RunDirectoryInvalid
        },
        run_directory: run_directory.clone(),
    }
}

fn open_status_lock(
    root: &OwnedFd,
    run_directory: &Option<PathBuf>,
) -> Result<File, LocalStatusError> {
    let metadata = statat(root, LOCK_FILE, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| invalid_status_error(run_directory))?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
        return Err(invalid_status_error(run_directory));
    }
    let lock = openat(
        root,
        LOCK_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| LocalStatusError {
        code: LocalStatusErrorCode::LockQueryFailed,
        run_directory: run_directory.clone(),
    })?;
    verify_status_lock_identity(root, &lock, run_directory)?;
    Ok(lock)
}

fn verify_status_lock_identity(
    root: &OwnedFd,
    lock: &File,
    run_directory: &Option<PathBuf>,
) -> Result<(), LocalStatusError> {
    let opened = fstat(lock).map_err(|_| invalid_status_error(run_directory))?;
    let current = statat(root, LOCK_FILE, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| invalid_status_error(run_directory))?;
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        || FileType::from_raw_mode(current.st_mode) != FileType::RegularFile
        || opened.st_dev != current.st_dev
        || opened.st_ino != current.st_ino
    {
        return Err(invalid_status_error(run_directory));
    }
    Ok(())
}

/// The lock another process holds on the run lock, if any: an `fcntl` query that takes
/// nothing. A process's own lock never blocks its query.
fn query_status_lock(lock: &File) -> Result<Option<Flock>, Errno> {
    let requested = Flock {
        start: 0,
        length: 0,
        pid: None,
        typ: FlockType::WriteLock,
        offset_type: FlockOffsetType::Set,
    };
    fcntl_getlk(lock, &requested)
}

fn status_snapshot(
    run_directory: PathBuf,
    run: Value,
    record: Option<Value>,
    state: LocalRunStateV2,
    lock_held: bool,
) -> Result<LocalRunStatusSnapshot, ()> {
    let current = state.attempts.last().ok_or(())?;
    let recovery = recovery_status(current, lock_held);
    let superseded = record.as_ref().and_then(record_value_successor).is_some();
    let retry = retry_eligibility(current.state, &recovery, lock_held, superseded);
    let current_result = status_result(&current.result);
    let attempts = state
        .attempts
        .iter()
        .map(|attempt| LocalStatusAttempt {
            attempt_number: attempt.attempt_number,
            trigger: attempt_trigger_name(attempt.trigger),
            state: attempt_state_name(attempt.state),
            result: status_result(&attempt.result),
        })
        .collect();
    let mut state_value = serde_json::to_value(&state).map_err(|_| ())?;
    state_value.as_object_mut().ok_or(())?.remove("stageWalk");
    for attempt in state_value
        .get_mut("attempts")
        .and_then(Value::as_array_mut)
        .ok_or(())?
    {
        let attempt_fields = attempt.as_object_mut().ok_or(())?;
        attempt_fields.entry("forceAbort").or_insert(Value::Null);
        attempt_fields.remove("suppliedWorkspace");
        for step in attempt["progress"]["steps"].as_array_mut().ok_or(())? {
            let step = step.as_object_mut().ok_or(())?;
            step.remove("settledAt");
        }
        if let Some(finalization) = attempt.get_mut("finalization") {
            let complete = finalization["complete"] == true;
            for finalizer in finalization["finalizers"].as_array_mut().ok_or(())? {
                let finalizer = finalizer.as_object_mut().ok_or(())?;
                finalizer.remove("settledAt");
                if complete {
                    finalizer.remove("startedAt");
                }
            }
        }
    }
    Ok(LocalRunStatusSnapshot {
        run_directory,
        run,
        record,
        wait: None,
        state: state_value,
        current_attempt_number: current.attempt_number,
        current_attempt_state: attempt_state_name(current.state),
        current_result,
        attempts,
        recovery,
        retry,
        continuation: retry,
        status_state: LocalStatusStateView { state },
    })
}

trait LocalRecoveryAuthority {
    fn execution_host(&self) -> Result<ExecutionHostV1, ()>;

    fn observe_process(&self, guard: &ProcessGuardV1) -> ProcessIdentityObservation;
}

struct SystemLocalRecoveryAuthority;

impl LocalRecoveryAuthority for SystemLocalRecoveryAuthority {
    fn execution_host(&self) -> Result<ExecutionHostV1, ()> {
        execution_host().map_err(|_| ())
    }

    fn observe_process(&self, guard: &ProcessGuardV1) -> ProcessIdentityObservation {
        process_identity_observation(guard)
    }
}

trait LocalQuiescenceAuthority: LocalRecoveryAuthority {
    fn terminate_process(&self, guard: &ProcessGuardV1) -> AuthenticatedSignalResult;

    fn wait_for_process_change(&self);
}

impl LocalQuiescenceAuthority for SystemLocalRecoveryAuthority {
    fn terminate_process(&self, guard: &ProcessGuardV1) -> AuthenticatedSignalResult {
        authenticated_process_group(guard)
            .map_or(AuthenticatedSignalResult::Unavailable, |identity| {
                terminate_authenticated_process_group(&identity)
            })
    }

    fn wait_for_process_change(&self) {
        useful_support::sleep(QUIESCENCE_POLL_INTERVAL);
    }
}

fn begin_local_retry(
    pending: PendingLocalRetry,
    admitted: &AdmittedWorkflow,
    authority: &impl LocalQuiescenceAuthority,
    retain_workspace_source: bool,
) -> Result<LocalAttemptOwner, LocalRetryBeginError> {
    verify_retry_lock_identity(&pending.root, &pending.lock)?;
    if admitted.workflow().content_digest.algorithm.as_str()
        != pending.workflow.content_digest.algorithm.as_str()
        || admitted.workflow().content_digest.value != pending.workflow.content_digest.value
    {
        return Err(LocalRunDirectoryError::StateConflict.into());
    }
    if existing_run_overlaps_execution_root(&pending, admitted)? {
        return Err(LocalRunDirectoryError::ExecutionRootOverlap.into());
    }

    let current = lock_state(&pending.state.current)?.clone();
    let prior = current
        .attempts
        .last()
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let recovery = recovery_status_with(prior, false, authority);
    let successor = run_successor(&pending.root)?;
    if let LocalRetryEligibility::Ineligible(reason) =
        retry_eligibility(prior.state, &recovery, false, successor.is_some())
    {
        return Err(LocalRetryBeginError::Rejected(retry_rejection(
            pending.normalized.clone(),
            prior.attempt_number,
            reason,
            &recovery,
            successor,
        )));
    }

    let next_attempt_number = prior
        .attempt_number
        .checked_add(1)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let next_attempt = retry_attempt(
        admitted,
        next_attempt_number,
        prior.attempt_number,
        pending.definition.clone(),
    )?;
    quiesce_retried_attempt(&pending.normalized, prior, authority)?;
    reset_run_record_edges(&pending.root, &prior.edge_counts_to_reset)?;
    let abandonment_snapshot = (!prior.state.is_terminal()).then(|| {
        capture_settlement_snapshot(
            Path::new(&prior.execution_root),
            WorkspaceSnapshotSettlementV1::AbandonmentRecovery,
        )
    });

    cleanup_unclaimed_attempt_directory(&pending.root, &current)?;
    let attempt_directory = create_or_verify_attempt_directory(&pending.root, next_attempt_number)?;
    bind_attempt_checkout(&pending.state.private, &next_attempt, admitted)?;
    if retain_workspace_source {
        let child =
            read_optional_run_record(&pending.root)?.is_some_and(|run| run.parent.is_some());
        workspace_replay::retain_source(
            &pending.root,
            &pending.state.private,
            admitted,
            child,
            &next_attempt,
        )?;
    }
    pending.state.update(|state| {
        if state.current_attempt_number != prior.attempt_number {
            return Err(LocalRunDirectoryError::StateConflict);
        }
        let cause = abandoned_attempt_cause(state, prior.attempt_number);
        let current_attempt = current_attempt_mut(state)?;
        current_attempt.edge_counts_to_reset.clear();
        if !current_attempt.state.is_terminal() {
            for guard in &mut current_attempt.process_guards {
                guard.state = ProcessGuardStateV1::Quiesced;
            }
            let execution_may_have_started = current_attempt.started_at.is_some();
            settle_interrupted_attempt(
                current_attempt,
                cause,
                execution_may_have_started,
                abandonment_snapshot.clone(),
            )?;
        }
        state.stage_walk = StageWalk::for_workflow(admitted.workflow());
        state.current_attempt_number = next_attempt_number;
        state.attempts.push(next_attempt.clone());
        Ok(())
    })?;
    remove_root_wait_record(&pending.root)?;

    let attempt_directory_name =
        attempt_directory_name(next_attempt_number).ok_or(LocalRunDirectoryError::StateInvalid)?;
    let private_directory = pending.normalized.join(PRIVATE_DIRECTORY);
    let result_directory = pending
        .normalized
        .join(ATTEMPTS_DIRECTORY)
        .join(attempt_directory_name)
        .join("result");
    Ok(LocalAttemptOwner {
        normalized: pending.normalized,
        lock: Some(pending.lock),
        private_directory,
        attempt_directory,
        result_directory,
        attempt_number: next_attempt_number,
        finalizers: Arc::from(fresh_finalizer_progress(admitted)?),
        workspace_writers: Arc::new(WorkspacePointWriters::from_admitted(admitted)),
        state: pending.state,
        resumed_wait: None,
        workspace_replay_after: BTreeMap::new(),
        completed_edge_exit: None,
        replayed_ordinary_failure: None,
    })
}

/// Quiesces `prior`, the latest attempt of the run at `normalized`, for a retry that settles it
/// (`quiesce_attempt`): a process whose ownership cannot be proven refuses the retry
/// `OwnershipUnproven`, with the run unchanged.
fn quiesce_retried_attempt(
    normalized: &Path,
    prior: &LocalAttemptV1,
    authority: &impl LocalQuiescenceAuthority,
) -> Result<(), LocalRetryBeginError> {
    quiesce_attempt(prior, authority).map_err(|(guard_ids, ownership_reason)| {
        LocalRetryBeginError::Rejected(LocalRetryRejection {
            run_directory: normalized.to_owned(),
            attempt_number: prior.attempt_number,
            reason: RetryIneligibilityReason::OwnershipUnproven,
            guard_ids,
            ownership_reason: Some(ownership_reason),
            successor: None,
        })
    })
}

fn existing_run_overlaps_execution_root(
    pending: &PendingLocalRetry,
    admitted: &AdmittedWorkflow,
) -> Result<bool, LocalRunDirectoryError> {
    Ok(
        paths_overlap(&pending.normalized, admitted.execution().root())
            || admitted
                .execution()
                .root_identity()
                .contains_directory(&pending.root)
                .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?,
    )
}

fn retry_attempt(
    admitted: &AdmittedWorkflow,
    attempt_number: u64,
    prior_attempt_number: u64,
    definition: AttemptDefinitionV1,
) -> Result<LocalAttemptV1, LocalRunDirectoryError> {
    fresh_attempt(
        admitted,
        attempt_number,
        AttemptTriggerV1::ExplicitRetry,
        Some(prior_attempt_number),
        definition,
        timestamp(useful_support::utc_now())?,
    )
}

fn bind_attempt_checkout(
    private: &OwnedFd,
    attempt: &LocalAttemptV1,
    admitted: &AdmittedWorkflow,
) -> Result<(), LocalRunDirectoryError> {
    let root = admitted.execution().root_identity().directory();
    let identity = super::execution_root::directory_identity(root)
        .map_err(|error| file_error(root, ".", "identify retained checkout", error))?;
    let checkouts = create_or_open_directory(private, RETAINED_CHECKOUTS_DIRECTORY)?;
    write_or_verify_immutable_file(&checkouts, &attempt.attempt_id, &encode_json(&identity)?)?;
    sync_directory(&checkouts)?;
    sync_directory(private)
}

fn fresh_attempt(
    admitted: &AdmittedWorkflow,
    attempt_number: u64,
    trigger: AttemptTriggerV1,
    prior_attempt_number: Option<u64>,
    definition: AttemptDefinitionV1,
    created_at: String,
) -> Result<LocalAttemptV1, LocalRunDirectoryError> {
    let execution_root = admitted
        .execution()
        .root()
        .to_str()
        .ok_or(LocalRunDirectoryError::InvalidPath)?
        .to_owned();
    let steps = admitted
        .workflow()
        .definition
        .presentation_order
        .iter()
        .map(|id| {
            let node = admitted
                .workflow()
                .definition
                .steps
                .get(id)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            fresh_progress_node(id, AttemptNodeRoleV1::Step, node)
        })
        .collect::<Result<Vec<_>, LocalRunDirectoryError>>()?;
    Ok(LocalAttemptV1 {
        supplied_workspace: false,
        attempt_id: generate_uuid()?,
        attempt_number,
        trigger,
        prior_attempt_number,
        definition: Some(definition),
        state: AttemptStateV1::Created,
        continuation: None,
        edge_counts_to_reset: BTreeSet::new(),
        taken_edge: None,
        imported: None,
        execution_root,
        created_at,
        started_at: None,
        settled_at: None,
        settlement_snapshot: None,
        owner: AttemptOwnerV1 {
            owner_nonce: generate_uuid()?,
            execution_host: execution_host()?,
        },
        cancellation: None,
        force_abort: None,
        interruption: None,
        rejection: None,
        progress: AttemptProgressV1 {
            accepted_occurrence_ordinal: 0,
            last_transition_sequence: 0,
            steps,
            outstanding_actions: Vec::new(),
            invocations: Vec::new(),
            accounting: DurableInvocationAccountingV1 {
                maximum_invocations: admitted
                    .capacity()
                    .resolved
                    .requirements
                    .maximum_invocations,
                observed_invocations: 0,
                settled_invocations: 0,
                input_tokens: 0,
                output_tokens: 0,
                retained_diagnostic_bytes: 0,
                discarded_diagnostic_bytes: 0,
            },
        },
        finalization: None,
        process_guards: Vec::new(),
        result: AttemptResultV1::NotPublished {
            reason: ResultAbsentReasonV1::AttemptNonterminal,
        },
    })
}

fn fresh_finalizer_progress(
    admitted: &AdmittedWorkflow,
) -> Result<Vec<AttemptStepV1>, LocalRunDirectoryError> {
    admitted
        .workflow()
        .definition
        .finalizer_presentation_order
        .iter()
        .map(|id| {
            let node = &admitted
                .workflow()
                .definition
                .finalizers
                .get(id)
                .ok_or(LocalRunDirectoryError::StateInvalid)?
                .body;
            fresh_progress_node(id, AttemptNodeRoleV1::Finalizer, node)
        })
        .collect()
}

fn fresh_progress_node(
    id: &str,
    role: AttemptNodeRoleV1,
    node: &super::validated::ValidatedStep,
) -> Result<AttemptStepV1, LocalRunDirectoryError> {
    let failure_policy = node.common().failure_policy;
    Ok(AttemptStepV1 {
        id: id.to_owned(),
        role,
        failure_policy,
        state: AttemptStepStateV1::Pending,
        point: None,
        outputs: Some(Vec::new()),
        detail: None,
        diagnostic: None,
        failed_child: None,
        failure_class: None,
        input_sources: Vec::new(),
        started_at: None,
        settled_at: None,
        recovery: None,
    })
}

// Continue must inspect the entire retained history, not just the latest attempt.
// No signal is issued until every same-host identity has been classified.
fn quiesce_run(
    state: &LocalRunStateV2,
    authority: &impl LocalQuiescenceAuthority,
) -> Result<super::publication::ContinuationQuiescenceV1, (Vec<String>, OwnershipUnprovenReason)> {
    let guards = state
        .attempts
        .iter()
        .flat_map(|attempt| &attempt.process_guards)
        .collect::<Vec<_>>();
    let recorded =
        u64::try_from(guards.len()).map_err(|_| process_inspection_unproven(Vec::new()))?;
    if guards.is_empty() {
        let proven_at = timestamp(useful_support::utc_now())
            .map_err(|_| process_inspection_unproven(Vec::new()))?;
        return Ok(super::publication::ContinuationQuiescenceV1 {
            groups_recorded: 0,
            groups_terminated: 0,
            groups_absent: 0,
            proven_at,
        });
    }
    let current_host = quiescence_host(&guards, authority)?;
    let mut absent = 0_u64;
    let mut exact = Vec::new();
    let mut unproven = Vec::new();
    for guard in guards {
        if guard.execution_host != current_host {
            absent += 1;
        } else {
            match authority.observe_process(guard) {
                ProcessIdentityObservation::Exact { .. } => exact.push(guard),
                ProcessIdentityObservation::Absent => absent += 1,
                ProcessIdentityObservation::Unavailable => unproven.push(guard.guard_id.clone()),
            }
        }
    }
    if !unproven.is_empty() {
        return Err(process_inspection_unproven(unproven));
    }
    let mut terminated = Vec::new();
    for guard in exact {
        match authority.terminate_process(guard) {
            AuthenticatedSignalResult::Signalled => terminated.push(guard),
            AuthenticatedSignalResult::Absent => absent += 1,
            AuthenticatedSignalResult::Unavailable => unproven.push(guard.guard_id.clone()),
        }
    }
    if !unproven.is_empty() {
        return Err(process_inspection_unproven(unproven));
    }
    prove_groups_absent(&terminated, authority)?;
    let proven_at = timestamp(useful_support::utc_now())
        .map_err(|_| process_inspection_unproven(Vec::new()))?;
    Ok(super::publication::ContinuationQuiescenceV1 {
        groups_recorded: recorded,
        groups_terminated: u64::try_from(terminated.len())
            .map_err(|_| process_inspection_unproven(Vec::new()))?,
        groups_absent: absent,
        proven_at,
    })
}

fn quiesce_attempt(
    attempt: &LocalAttemptV1,
    authority: &impl LocalQuiescenceAuthority,
) -> Result<(), (Vec<String>, OwnershipUnprovenReason)> {
    let guards = attempt
        .process_guards
        .iter()
        .filter(|guard| !matches!(guard.state, ProcessGuardStateV1::Quiesced))
        .collect::<Vec<_>>();
    if guards.is_empty() {
        return Ok(());
    }
    let current_host = quiescence_host(&guards, authority)?;
    let matching = guards
        .iter()
        .copied()
        .filter(|guard| guard.execution_host == current_host)
        .collect::<Vec<_>>();
    let mut exact = Vec::new();
    let mut unproven = Vec::new();
    for guard in matching {
        match authority.observe_process(guard) {
            ProcessIdentityObservation::Exact { .. } => exact.push(guard),
            ProcessIdentityObservation::Absent => {}
            ProcessIdentityObservation::Unavailable => unproven.push(guard.guard_id.clone()),
        }
    }
    if !unproven.is_empty() {
        return Err(process_inspection_unproven(unproven));
    }
    for guard in &exact {
        match authority.terminate_process(guard) {
            AuthenticatedSignalResult::Signalled | AuthenticatedSignalResult::Absent => {}
            AuthenticatedSignalResult::Unavailable => unproven.push(guard.guard_id.clone()),
        }
    }
    if !unproven.is_empty() {
        return Err(process_inspection_unproven(unproven));
    }
    prove_groups_absent(&exact, authority)
}

fn quiescence_host(
    guards: &[&ProcessGuardV1],
    authority: &impl LocalQuiescenceAuthority,
) -> Result<ExecutionHostV1, (Vec<String>, OwnershipUnprovenReason)> {
    authority.execution_host().map_err(|()| {
        (
            guards.iter().map(|guard| guard.guard_id.clone()).collect(),
            OwnershipUnprovenReason::ExecutionHostIdentityUnavailable,
        )
    })
}

fn prove_groups_absent(
    guards: &[&ProcessGuardV1],
    authority: &impl LocalQuiescenceAuthority,
) -> Result<(), (Vec<String>, OwnershipUnprovenReason)> {
    for _ in 0..QUIESCENCE_POLL_ATTEMPTS {
        let mut surviving = Vec::new();
        let mut unavailable = Vec::new();
        for guard in guards {
            match authority.observe_process(guard) {
                ProcessIdentityObservation::Absent => {}
                ProcessIdentityObservation::Exact { .. } => surviving.push(guard.guard_id.clone()),
                ProcessIdentityObservation::Unavailable => unavailable.push(guard.guard_id.clone()),
            }
        }
        if !unavailable.is_empty() {
            return Err(process_inspection_unproven(unavailable));
        }
        if surviving.is_empty() {
            return Ok(());
        }
        authority.wait_for_process_change();
    }
    Err(process_inspection_unproven(
        guards.iter().map(|guard| guard.guard_id.clone()).collect(),
    ))
}

fn process_inspection_unproven(guard_ids: Vec<String>) -> (Vec<String>, OwnershipUnprovenReason) {
    (
        guard_ids,
        OwnershipUnprovenReason::ProcessIdentityInspectionUnavailable,
    )
}

fn cleanup_unclaimed_attempt_directory(
    root: &OwnedFd,
    state: &LocalRunStateV2,
) -> Result<(), LocalRunDirectoryError> {
    let next = state
        .current_attempt_number
        .checked_add(1)
        .ok_or(LocalRunDirectoryError::StateInvalid)?;
    let name = attempt_directory_name(next).ok_or(LocalRunDirectoryError::StateInvalid)?;
    let attempts = open_directory_at(root, ATTEMPTS_DIRECTORY)?;
    match openat(
        &attempts,
        &name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(directory) => {
            crate::owned_tree::remove_open_tree_at(&attempts, &name, &directory)
                .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
            sync_directory(&attempts)?;
        }
        Err(Errno::NOENT) => {}
        Err(_) => return Err(LocalRunDirectoryError::StateInvalid),
    }
    Ok(())
}

fn create_or_verify_attempt_directory(
    root: &OwnedFd,
    attempt_number: u64,
) -> Result<OwnedFd, LocalRunDirectoryError> {
    let attempts = open_directory_at(root, ATTEMPTS_DIRECTORY)?;
    let name =
        attempt_directory_name(attempt_number).ok_or(LocalRunDirectoryError::StateInvalid)?;
    match mkdirat(&attempts, &name, Mode::RWXU) {
        Ok(()) => {
            sync_directory(&attempts)?;
            open_directory_at(&attempts, &name)
        }
        Err(Errno::EXIST) => {
            let attempt = open_directory_at(&attempts, &name)?;
            if directory_entries(&attempt)?.is_empty() {
                Ok(attempt)
            } else {
                Err(LocalRunDirectoryError::StateConflict)
            }
        }
        Err(_) => Err(LocalRunDirectoryError::StagingUnavailable),
    }
}

fn recovery_status(attempt: &LocalAttemptV1, lock_held: bool) -> LocalRecoveryStatus {
    recovery_status_with(attempt, lock_held, &SystemLocalRecoveryAuthority)
}

fn recovery_status_with(
    attempt: &LocalAttemptV1,
    lock_held: bool,
    authority: &impl LocalRecoveryAuthority,
) -> LocalRecoveryStatus {
    if lock_held {
        return LocalRecoveryStatus::Active;
    }
    if attempt.state.is_terminal() {
        return LocalRecoveryStatus::Settled;
    }
    let guards = attempt
        .process_guards
        .iter()
        .filter(|guard| !matches!(guard.state, ProcessGuardStateV1::Quiesced))
        .collect::<Vec<_>>();
    if guards.is_empty() {
        return LocalRecoveryStatus::Abandoned;
    }
    let current_host = match authority.execution_host() {
        Ok(host) => host,
        Err(()) => {
            return LocalRecoveryStatus::OwnershipUnproven {
                guard_ids: guards.iter().map(|guard| guard.guard_id.clone()).collect(),
                reason: OwnershipUnprovenReason::ExecutionHostIdentityUnavailable,
            };
        }
    };
    let guard_ids = guards
        .iter()
        .filter(|guard| guard.execution_host == current_host)
        .filter(|guard| {
            matches!(
                authority.observe_process(guard),
                ProcessIdentityObservation::Unavailable
            )
        })
        .map(|guard| guard.guard_id.clone())
        .collect::<Vec<_>>();
    if guard_ids.is_empty() {
        LocalRecoveryStatus::Abandoned
    } else {
        LocalRecoveryStatus::OwnershipUnproven {
            guard_ids,
            reason: OwnershipUnprovenReason::ProcessIdentityInspectionUnavailable,
        }
    }
}

/// Retry and continuation eligibility in its closed precedence order: the lock, unproven
/// ownership, a superseded run record (`superseded`: the record carries `successor`, whose
/// last attempt may still read `waiting`), then the last attempt's state.
fn retry_eligibility(
    state: AttemptStateV1,
    recovery: &LocalRecoveryStatus,
    lock_held: bool,
    superseded: bool,
) -> LocalRetryEligibility {
    let reason = if lock_held {
        Some(RetryIneligibilityReason::RunLocked)
    } else if matches!(recovery, LocalRecoveryStatus::OwnershipUnproven { .. }) {
        Some(RetryIneligibilityReason::OwnershipUnproven)
    } else if superseded {
        Some(RetryIneligibilityReason::RunSuperseded)
    } else if matches!(state, AttemptStateV1::Succeeded) {
        Some(RetryIneligibilityReason::LatestAttemptSucceeded)
    } else if matches!(state, AttemptStateV1::Rejected) {
        Some(RetryIneligibilityReason::LatestAttemptRejected)
    } else {
        None
    };
    reason.map_or(
        LocalRetryEligibility::Eligible,
        LocalRetryEligibility::Ineligible,
    )
}

fn status_result(result: &AttemptResultV1) -> LocalStatusResult {
    match result {
        AttemptResultV1::NotPublished { reason } => LocalStatusResult::NotPublished {
            reason: result_absent_reason_name(*reason),
        },
        AttemptResultV1::Published { relative_directory } => LocalStatusResult::Published {
            relative_directory: relative_directory.clone(),
        },
        AttemptResultV1::PublicationFailed { phase, .. } => LocalStatusResult::PublicationFailed {
            phase: publication_failure_phase_name(*phase),
        },
    }
}

pub(super) const fn attempt_trigger_name(trigger: AttemptTriggerV1) -> &'static str {
    match trigger {
        AttemptTriggerV1::Initial => "initial",
        AttemptTriggerV1::ExplicitRetry => "explicit_retry",
        AttemptTriggerV1::Continuation => "continuation",
    }
}

/// The attempt state the engine's workflow state is recorded as.
const fn attempt_state_of<Deadline>(workflow: &WorkflowState<Deadline>) -> AttemptStateV1 {
    match workflow {
        WorkflowState::Executing {
            gate: super::runtime::SchedulingGate::Cancelling { .. },
        }
        | WorkflowState::Finalizing {
            gate: super::runtime::FinalizationGate::Cancelling { .. },
            ..
        } => AttemptStateV1::Cancelling,
        WorkflowState::Executing { .. }
        | WorkflowState::Finalizing {
            gate: super::runtime::FinalizationGate::Open,
            ..
        } => AttemptStateV1::Running,
        WorkflowState::Succeeded => AttemptStateV1::Succeeded,
        WorkflowState::Failed { .. } => AttemptStateV1::WorkflowFailed,
        WorkflowState::Cancelled { .. } => AttemptStateV1::Cancelled,
        WorkflowState::Waiting { .. } => AttemptStateV1::Waiting,
        WorkflowState::Continued { .. } => AttemptStateV1::Continued,
    }
}

const fn attempt_state_name(state: AttemptStateV1) -> &'static str {
    match state {
        AttemptStateV1::Created => "created",
        AttemptStateV1::Running => "running",
        AttemptStateV1::Cancelling => "cancelling",
        AttemptStateV1::Succeeded => "succeeded",
        AttemptStateV1::WorkflowFailed => "workflow_failed",
        AttemptStateV1::Cancelled => "cancelled",
        AttemptStateV1::Interrupted => "interrupted",
        AttemptStateV1::Rejected => "rejected",
        AttemptStateV1::Waiting => "waiting",
        AttemptStateV1::Continued => "continued",
    }
}

const fn result_absent_reason_name(reason: ResultAbsentReasonV1) -> &'static str {
    match reason {
        ResultAbsentReasonV1::AttemptNonterminal => "attempt_nonterminal",
        ResultAbsentReasonV1::PublicationPending => "publication_pending",
        ResultAbsentReasonV1::Interrupted => "interrupted",
        ResultAbsentReasonV1::Rejected => "rejected",
    }
}

const fn publication_failure_phase_name(phase: PublicationFailurePhaseV1) -> &'static str {
    match phase {
        PublicationFailurePhaseV1::ExportCopy => "export_copy",
        PublicationFailurePhaseV1::Serialization => "serialization",
        PublicationFailurePhaseV1::Close => "close",
        PublicationFailurePhaseV1::Verification => "verification",
        PublicationFailurePhaseV1::Rename => "rename",
    }
}

fn process_identity_observation(guard: &ProcessGuardV1) -> ProcessIdentityObservation {
    authenticated_process_group(guard).map_or(ProcessIdentityObservation::Unavailable, |identity| {
        system_process_identity_observation(&identity)
    })
}

fn authenticated_process_group(guard: &ProcessGuardV1) -> Option<AuthenticatedProcessGroup> {
    if !matches!(
        guard.liveness.kind,
        ProcessLivenessKindV1::LeaderStartIdentity
    ) {
        return None;
    }
    let process_group = i32::try_from(guard.process_group_id)
        .ok()
        .and_then(rustix::process::Pid::from_raw)?;
    AuthenticatedProcessGroup::new(process_group, guard.liveness.value.clone())
}

fn decode_run(bytes: &[u8]) -> Result<LocalRunV1, LocalRunDirectoryError> {
    let run: LocalRunV1 = decode_schema_one(bytes)?;
    validate_run(&run)?;
    Ok(run)
}

fn decode_state(bytes: &[u8]) -> Result<LocalRunStateV2, LocalRunDirectoryError> {
    let document = decode_schema_value(bytes, 2)?;
    dispatch_durable_recovery_versions(&document)?;
    let state =
        serde_json::from_value(document).map_err(|source| LocalRunDirectoryError::Json {
            operation: "decode state",
            source,
        })?;
    validate_state(&state)?;
    Ok(state)
}

fn dispatch_durable_recovery_versions(document: &Value) -> Result<(), LocalRunDirectoryError> {
    let Some(attempts) = document.get("attempts").and_then(Value::as_array) else {
        return Ok(());
    };
    for attempt in attempts {
        let ordinary = attempt
            .get("progress")
            .and_then(|progress| progress.get("steps"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        let finalizers = attempt
            .get("finalization")
            .and_then(|finalization| finalization.get("finalizers"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        for recovery in ordinary
            .chain(finalizers)
            .filter_map(|step| step.get("recovery"))
        {
            if recovery
                .get("schemaVersion")
                .is_some_and(|version| version.as_u64() != Some(1))
            {
                return Err(LocalRunDirectoryError::RecoverySchemaUnsupported);
            }
        }
    }
    Ok(())
}

fn decode_schema_one<Document>(bytes: &[u8]) -> Result<Document, LocalRunDirectoryError>
where
    Document: for<'de> Deserialize<'de>,
{
    serde_json::from_value(decode_schema_value(bytes, 1)?).map_err(|source| {
        LocalRunDirectoryError::Json {
            operation: "decode document",
            source,
        }
    })
}

fn decode_schema_value(
    bytes: &[u8],
    expected_version: u64,
) -> Result<Value, LocalRunDirectoryError> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) || !bytes.ends_with(b"\n") {
        return Err(LocalRunDirectoryError::DocumentFramingInvalid);
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = DuplicateFreeValue::deserialize(&mut deserializer)
        .and_then(|value| deserializer.end().map(|()| value.0))
        .map_err(|source| LocalRunDirectoryError::Json {
            operation: "decode document",
            source,
        })?;
    if contains_null(&value) {
        return Err(LocalRunDirectoryError::DocumentNullInvalid);
    }
    if value
        .get("schemaVersion")
        .and_then(Value::as_u64)
        .is_none_or(|version| version != expected_version)
    {
        return Err(LocalRunDirectoryError::StateSchemaInvalid);
    }
    Ok(value)
}

struct DuplicateFreeValue(Value);

impl<'de> Deserialize<'de> for DuplicateFreeValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(DuplicateFreeValueVisitor)
    }
}

struct DuplicateFreeValueVisitor;

impl<'de> Visitor<'de> for DuplicateFreeValueVisitor {
    type Value = DuplicateFreeValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a duplicate-free JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(DuplicateFreeValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(DuplicateFreeValue(Value::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(DuplicateFreeValue(Value::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .map(DuplicateFreeValue)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(DuplicateFreeValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(DuplicateFreeValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(DuplicateFreeValue(Value::Null))
    }

    fn visit_seq<A>(self, mut values: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut sequence = Vec::new();
        while let Some(value) = values.next_element::<DuplicateFreeValue>()? {
            sequence.push(value.0);
        }
        Ok(DuplicateFreeValue(Value::Array(sequence)))
    }

    fn visit_map<A>(self, mut values: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut object = serde_json::Map::new();
        while let Some(key) = values.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object member"));
            }
            let value = values.next_value::<DuplicateFreeValue>()?;
            object.insert(key, value.0);
        }
        Ok(DuplicateFreeValue(Value::Object(object)))
    }
}

fn contains_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(values) => values.iter().any(contains_null),
        Value::Object(properties) => properties.values().any(contains_null),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

fn validate_run(run: &LocalRunV1) -> Result<(), LocalRunDirectoryError> {
    if run.schema_version != 1
        || !is_canonical_uuid(&run.local_run_id)
        || !valid_timestamp(&run.created_at)
        || !run.workflow_digest.validate()
        || !run.workflow_manifest_digest.validate()
        || run
            .git_baseline
            .as_ref()
            .is_some_and(|baseline| match baseline {
                GitBaselineV1::Available {
                    object_format,
                    commit_oid,
                } => object_format != "sha1" || !is_lowercase_hex(commit_oid, 40),
                GitBaselineV1::Unavailable { .. } => false,
            })
    {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(())
}

fn local_git_baseline(baseline: &GitBaselineV1) -> Option<LocalGitBaseline> {
    let GitBaselineV1::Available {
        object_format,
        commit_oid,
    } = baseline
    else {
        return None;
    };
    let format = match object_format.as_str() {
        "sha1" => GitObjectFormat::Sha1,
        _ => return None,
    };
    LocalGitBaseline::new(format, Arc::from(commit_oid.as_str()))
}

fn validate_run_state_pair(
    run: &LocalRunV1,
    state: &LocalRunStateV2,
) -> Result<(), LocalRunDirectoryError> {
    if state.local_run_id != run.local_run_id {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    // An imported attempt's definition is re-located to the attempt that holds the
    // predecessor's copy, so it is not the run's own.
    for attempt in state
        .attempts
        .iter()
        .filter(|attempt| attempt.imported.is_none())
    {
        let Some(definition) = &attempt.definition else {
            continue;
        };
        if matches!(
            attempt.trigger,
            AttemptTriggerV1::Initial | AttemptTriggerV1::ExplicitRetry
        ) && (definition.digest != run.workflow_digest
            || definition.manifest_digest != run.workflow_manifest_digest
            || definition.locator != AttemptDefinitionLocatorV1::Run)
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
    }
    Ok(())
}

fn validate_manifest(manifest: &WorkflowManifestV1) -> Result<RunActor, LocalRunDirectoryError> {
    if manifest.schema_version != 1
        || !is_canonical_relative_path(&manifest.workflow_path)
        || !is_canonical_absolute_path(&manifest.source_root)
        || !(1..=256).contains(&manifest.maximum_parallel_steps)
        || manifest.source_files.is_empty()
        || manifest.inputs.len() > 256
        || manifest
            .inputs
            .keys()
            .any(|name| !super::is_input_name(name))
    {
        return Err(LocalRunDirectoryError::SerializationUnavailable);
    }
    let mut source_paths = BTreeSet::new();
    let mut previous_source_path: Option<&[u8]> = None;
    for source in &manifest.source_files {
        if !is_canonical_relative_path(&source.path) {
            return Err(LocalRunDirectoryError::SerializationUnavailable);
        }
        if !source_paths.insert(source.path.as_str()) {
            return Err(LocalRunDirectoryError::SerializationUnavailable);
        }
        if previous_source_path.is_some_and(|path| path >= source.path.as_bytes()) {
            return Err(LocalRunDirectoryError::SerializationUnavailable);
        }
        previous_source_path = Some(source.path.as_bytes());
    }
    if !source_paths.contains(manifest.workflow_path.as_str()) {
        return Err(LocalRunDirectoryError::SerializationUnavailable);
    }
    let mut retained_files = manifest
        .source_files
        .iter()
        .map(|source| &source.file)
        .collect::<Vec<_>>();
    let mut input_bytes = 0_u64;
    let mut attachment_count = 0_usize;
    for input in manifest.inputs.values() {
        match input {
            ManifestInputV1::Text { file } | ManifestInputV1::Json { file } => {
                if file.size_bytes > MAXIMUM_RETAINED_TEXT_BYTES {
                    return Err(LocalRunDirectoryError::SerializationUnavailable);
                }
                account_retained_bytes(
                    &mut input_bytes,
                    file.size_bytes,
                    MAXIMUM_RETAINED_INPUT_BYTES,
                )?;
                retained_files.push(file);
            }
            ManifestInputV1::File { media_type, file } => {
                if file.size_bytes > MAXIMUM_RETAINED_FILE_BYTES
                    || !super::is_valid_media_type(media_type)
                {
                    return Err(LocalRunDirectoryError::SerializationUnavailable);
                }
                account_retained_bytes(
                    &mut input_bytes,
                    file.size_bytes,
                    MAXIMUM_RETAINED_INPUT_BYTES,
                )?;
                retained_files.push(file);
            }
            ManifestInputV1::Attachments { items } => {
                attachment_count = attachment_count
                    .checked_add(items.len())
                    .filter(|count| *count <= 256)
                    .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
                for attachment in items {
                    if attachment.file.size_bytes > MAXIMUM_RETAINED_FILE_BYTES
                        || !super::is_valid_media_type(&attachment.media_type)
                    {
                        return Err(LocalRunDirectoryError::SerializationUnavailable);
                    }
                    account_retained_bytes(
                        &mut input_bytes,
                        attachment.file.size_bytes,
                        MAXIMUM_RETAINED_INPUT_BYTES,
                    )?;
                    retained_files.push(&attachment.file);
                }
            }
        }
    }
    if let Some(file) = &manifest.agent_profile_replacement {
        if file.size_bytes > MAXIMUM_AGENT_PROFILE_REPLACEMENT_BYTES {
            return Err(LocalRunDirectoryError::SerializationUnavailable);
        }
        retained_files.push(file);
    }
    if let Some(tree) = &manifest.tree {
        validate_manifest_tree(tree)?;
    }
    if manifest
        .source_revision
        .as_ref()
        .is_some_and(|revision| !revision.is_valid())
    {
        return Err(LocalRunDirectoryError::SerializationUnavailable);
    }
    let mut expected_ordinal = 1_u64;
    for file in retained_files {
        if file.ordinal != expected_ordinal
            || file.relative_file
                != format!(
                    "{WORKFLOW_FILES_DIRECTORY}/{}",
                    retained_file_name(expected_ordinal)?
                )
            || !file.digest.validate()
        {
            return Err(LocalRunDirectoryError::SerializationUnavailable);
        }
        expected_ordinal = expected_ordinal
            .checked_add(1)
            .ok_or(LocalRunDirectoryError::SerializationUnavailable)?;
    }
    match &manifest.run_actor {
        None => Ok(RunActor::None),
        Some(ManifestRunActorV1::App {}) => Ok(RunActor::App),
        Some(ManifestRunActorV1::Member { id, name }) => RunActor::member(id, name.as_deref())
            .map_err(|_| LocalRunDirectoryError::SerializationUnavailable),
    }
}

fn validate_manifest_tree(tree: &ManifestTreeV1) -> Result<(), LocalRunDirectoryError> {
    if tree.relative_directory != WORKFLOW_TREE_DIRECTORY
        || !tree.digest.validate()
        || tree
            .programs
            .iter()
            .any(|program| !is_canonical_relative_path(program.trim_end_matches('/')))
        || tree.required_tools.iter().any(String::is_empty)
    {
        return Err(LocalRunDirectoryError::SerializationUnavailable);
    }
    Ok(())
}

fn validate_state(state: &LocalRunStateV2) -> Result<(), LocalRunDirectoryError> {
    if state.schema_version != 2 {
        return Err(LocalRunDirectoryError::StateSchemaInvalid);
    }
    if !is_canonical_uuid(&state.local_run_id) {
        return Err(LocalRunDirectoryError::StateIdentityInvalid);
    }
    if state.revision == 0 {
        return Err(LocalRunDirectoryError::StateRevisionInvalid);
    }
    if state.current_attempt_number == 0 {
        return Err(LocalRunDirectoryError::StateCurrentAttemptInvalid);
    }
    if state.attempts.is_empty() {
        return Err(LocalRunDirectoryError::StateAttemptsEmpty);
    }
    if state.attempts.last().map(|attempt| attempt.attempt_number)
        != Some(state.current_attempt_number)
    {
        return Err(LocalRunDirectoryError::StateAttemptIndexInvalid);
    }
    if let Some(walk) = &state.stage_walk {
        walk.validate(state)?;
    }
    if state.diagnostics.len() > MAXIMUM_DIAGNOSTICS {
        return Err(LocalRunDirectoryError::StateDiagnosticsLimitInvalid);
    }
    let state_index = LocalRunStateIndex::new(state)?;
    for (index, attempt) in state.attempts.iter().enumerate() {
        let number = u64::try_from(index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        validate_attempt(&state_index, attempt, number)?;
    }
    let mut prior_sequence = 0;
    for diagnostic in &state.diagnostics {
        if diagnostic.sequence == 0
            || diagnostic.sequence <= prior_sequence
            || diagnostic.attempt_number == 0
            || diagnostic.attempt_number > state.current_attempt_number
            || diagnostic.action_id == Some(0)
            || diagnostic
                .guard_id
                .as_deref()
                .is_some_and(|guard| !is_canonical_uuid(guard))
            || diagnostic.os_error.is_some_and(|number| number < 1)
            || ((diagnostic.cause.is_some() || diagnostic.os_error.is_some())
                && diagnostic.code != DiagnosticCodeV1::StatePersistenceFailure)
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        prior_sequence = diagnostic.sequence;
    }
    Ok(())
}

fn validate_attempt_identity(
    attempt: &LocalAttemptV1,
    expected_number: u64,
) -> Result<(), LocalRunDirectoryError> {
    if attempt.attempt_number != expected_number {
        return Err(LocalRunDirectoryError::AttemptNumberInvalid);
    }
    let valid_trigger = match attempt.trigger {
        AttemptTriggerV1::Initial => expected_number == 1 && attempt.prior_attempt_number.is_none(),
        AttemptTriggerV1::ExplicitRetry | AttemptTriggerV1::Continuation => {
            attempt.prior_attempt_number == Some(expected_number - 1)
        }
    };
    if !valid_trigger {
        return Err(LocalRunDirectoryError::AttemptTriggerInvalid);
    }
    if !is_canonical_uuid(&attempt.attempt_id)
        || attempt
            .imported
            .as_ref()
            .is_some_and(|imported| !is_run_id(&imported.run))
    {
        return Err(LocalRunDirectoryError::AttemptIdentityInvalid);
    }
    if !is_canonical_absolute_path(&attempt.execution_root) {
        return Err(LocalRunDirectoryError::AttemptExecutionRootInvalid);
    }
    Ok(())
}

fn validate_attempt_timeline(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    if !valid_timestamp(&attempt.created_at) {
        return Err(LocalRunDirectoryError::AttemptCreatedAtInvalid);
    }
    if attempt
        .started_at
        .as_deref()
        .is_some_and(|value| !valid_timestamp(value))
    {
        return Err(LocalRunDirectoryError::AttemptStartedAtInvalid);
    }
    if attempt
        .settled_at
        .as_deref()
        .is_some_and(|value| !valid_timestamp(value))
    {
        return Err(LocalRunDirectoryError::AttemptSettledAtInvalid);
    }
    if attempt.state.is_terminal() != attempt.settled_at.is_some() {
        return Err(LocalRunDirectoryError::AttemptSettlementInvalid);
    }
    Ok(())
}

fn validate_attempt_definition(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    if attempt.definition.as_ref().is_some_and(|definition| {
        !definition.digest.validate()
            || !definition.manifest_digest.validate()
            || match definition.locator {
                AttemptDefinitionLocatorV1::Run => false,
                AttemptDefinitionLocatorV1::Attempt { attempt_number } => {
                    attempt_number == 0 || attempt_number > attempt.attempt_number
                }
                AttemptDefinitionLocatorV1::PriorAttempt { attempt_number } => {
                    attempt_number == 0 || attempt_number >= attempt.attempt_number
                }
            }
    }) {
        return Err(LocalRunDirectoryError::AttemptDefinitionInvalid);
    }
    if attempt
        .settlement_snapshot
        .as_ref()
        .is_some_and(|snapshot| !attempt.state.is_terminal() || !snapshot.validate(true))
        || (attempt.definition.is_some()
            && attempt.state.is_terminal()
            && attempt.settlement_snapshot.is_none())
    {
        return Err(LocalRunDirectoryError::AttemptSnapshotInvalid);
    }
    if !validate_owner(&attempt.owner) {
        return Err(LocalRunDirectoryError::AttemptOwnerInvalid);
    }
    if attempt.progress.steps.is_empty() {
        return Err(LocalRunDirectoryError::AttemptStepsEmpty);
    }
    Ok(())
}

fn validate_attempt_start(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    if matches!(attempt.state, AttemptStateV1::Created) && attempt.started_at.is_some() {
        return Err(LocalRunDirectoryError::AttemptStartInvalid);
    }
    if !matches!(
        attempt.state,
        AttemptStateV1::Created | AttemptStateV1::Rejected
    ) && attempt.started_at.is_none()
        && !matches!(
            attempt.interruption,
            Some(AttemptInterruptionV1 {
                execution_may_have_started: false,
                ..
            })
        )
    {
        return Err(LocalRunDirectoryError::AttemptStartInvalid);
    }
    Ok(())
}

fn validate_attempt(
    state_index: &LocalRunStateIndex<'_>,
    attempt: &LocalAttemptV1,
    expected_number: u64,
) -> Result<(), LocalRunDirectoryError> {
    validate_attempt_identity(attempt, expected_number)?;
    validate_attempt_timeline(attempt)?;
    validate_attempt_definition(attempt)?;
    validate_attempt_start(attempt)?;
    validate_attempt_cancellation(attempt)?;
    validate_attempt_outcome(attempt)?;
    let mut step_ids = BTreeSet::new();
    for step in &attempt.progress.steps {
        validate_attempt_step(attempt, step, &mut step_ids)?;
    }
    validate_attempt_continuation(state_index, attempt)?;
    validate_attempt_finalization(attempt, &mut step_ids)?;
    validate_attempt_recovery(attempt, &step_ids)?;
    validate_attempt_actions(attempt)?;
    validate_attempt_guards(attempt, &step_ids)?;
    validate_attempt_result(attempt)
}

fn validate_attempt_step<'a>(
    attempt: &LocalAttemptV1,
    step: &'a AttemptStepV1,
    step_ids: &mut BTreeSet<&'a str>,
) -> Result<(), LocalRunDirectoryError> {
    if step.id.is_empty() {
        return Err(LocalRunDirectoryError::AttemptStepIdInvalid);
    }
    if step.role != AttemptNodeRoleV1::Step {
        return Err(LocalRunDirectoryError::AttemptStepRoleInvalid);
    }
    if !step_ids.insert(step.id.as_str()) {
        return Err(LocalRunDirectoryError::AttemptStepDuplicate);
    }
    if !attempt_step_detail_valid(step.role, step.state, step.detail.as_ref())
        || !attempt_step_diagnostic_valid(step.state, step.diagnostic.as_ref())
        || !attempt_step_timing_valid(
            step.state,
            step.started_at.as_deref(),
            step.settled_at.as_deref(),
        )
        || !attempt_step_input_sources_valid(step.state, &step.input_sources)
        || !attempt_workspace_point_valid(step.state, step.point.as_deref())
    {
        return Err(LocalRunDirectoryError::AttemptStepDetailInvalid);
    }
    if !retained_output_set_valid(
        step.role,
        &step.id,
        step.state,
        step.outputs.as_deref(),
        attempt.definition.is_some(),
    ) {
        return Err(LocalRunDirectoryError::AttemptStepOutputsInvalid);
    }
    if step.state == AttemptStepStateV1::Inherited && step.recovery.is_some() {
        return Err(LocalRunDirectoryError::AttemptStepRecoveryInvalid);
    }
    let ordinary_cancellation = attempt
        .cancellation
        .as_ref()
        .map(|cancellation| cancellation.reason);
    let first_force_abort_phase = attempt
        .force_abort
        .map(|force_abort| force_abort.phase.into());
    if step.detail.as_ref().is_some_and(|detail| {
        let NodeDetail::Cancellation(detail) = detail else {
            return false;
        };
        !ordinary_node_cancellation_matches(
            detail.code,
            ordinary_cancellation,
            CancellationReasonV1::ForceAbort,
            first_force_abort_phase,
        )
    }) {
        return Err(LocalRunDirectoryError::AttemptStepCancellationInvalid);
    }
    Ok(())
}

fn validate_attempt_cancellation(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    let finalization_cancelled =
        attempt
            .finalization
            .as_ref()
            .is_some_and(|finalization| match finalization {
                AttemptFinalizationV1::Progress(progress) => progress.cancellation.is_some(),
                AttemptFinalizationV1::Complete(complete) => complete.cancellation.is_some(),
            });
    if attempt.cancellation.as_ref().is_some_and(|cancellation| {
        cancellation.reason == CancellationReasonV1::ForceAbort
            || !valid_timestamp(&cancellation.requested_at)
            || !valid_timestamp(&cancellation.force_stop_deadline)
    }) {
        return Err(LocalRunDirectoryError::AttemptCancellationRecordInvalid);
    }
    if attempt.force_abort.is_some_and(|force_abort| {
        force_abort.reason != CancellationReason::ForceAbort
            || matches!(
                attempt.state,
                AttemptStateV1::Created | AttemptStateV1::Rejected | AttemptStateV1::Succeeded
            )
            || (force_abort.phase == super::runtime::RunCancellationPhase::Finalization
                && attempt.finalization.is_none())
    }) {
        return Err(LocalRunDirectoryError::AttemptForceAbortInvalid);
    }
    if matches!(
        attempt.state,
        AttemptStateV1::Cancelling | AttemptStateV1::Cancelled
    ) && attempt.cancellation.is_none()
        && attempt.force_abort.is_none()
        && !finalization_cancelled
    {
        return Err(LocalRunDirectoryError::AttemptCancellationMissing);
    }
    if attempt.cancellation.as_ref().is_some_and(|cancellation| {
        cancellation.workflow_confirmed != matches!(attempt.state, AttemptStateV1::Cancelled)
    }) {
        return Err(LocalRunDirectoryError::AttemptCancellationConfirmationInvalid);
    }
    if attempt.interruption.as_ref().is_some_and(|interruption| {
        interruption.cancellation_requested
            != (attempt.cancellation.is_some()
                || attempt.force_abort.is_some()
                || finalization_cancelled)
    }) {
        return Err(LocalRunDirectoryError::AttemptInterruptionCancellationInvalid);
    }
    Ok(())
}

fn validate_attempt_outcome(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    if matches!(attempt.state, AttemptStateV1::Interrupted) != attempt.interruption.is_some() {
        return Err(LocalRunDirectoryError::AttemptInterruptionInvalid);
    }
    if matches!(attempt.state, AttemptStateV1::Rejected) != attempt.rejection.is_some() {
        return Err(LocalRunDirectoryError::AttemptRejectionInvalid);
    }
    Ok(())
}

fn validate_attempt_actions(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    let mut action_ids = BTreeSet::new();
    let mut prior_action_id = 0;
    for action in &attempt.progress.outstanding_actions {
        let requires_step = !matches!(action.kind, OutstandingActionKindV1::FinishRun);
        if action.action_id == 0
            || action.action_id <= prior_action_id
            || !action_ids.insert(action.action_id)
        {
            return Err(LocalRunDirectoryError::AttemptActionIdInvalid);
        }
        if requires_step != action.step_id.is_some() || requires_step != action.node_role.is_some()
        {
            return Err(LocalRunDirectoryError::AttemptActionTargetInvalid);
        }
        if action
            .step_id
            .as_deref()
            .is_some_and(|id| attempt_node_role(attempt, id) != action.node_role)
        {
            return Err(LocalRunDirectoryError::AttemptActionNodeInvalid);
        }
        if (requires_step && action.target_execution.is_some() == action.recovery_round.is_some())
            || (!requires_step
                && (action.target_execution.is_some() || action.recovery_round.is_some()))
            || (matches!(action.kind, OutstandingActionKindV1::StartRecoveryHandler)
                && action.recovery_round.is_none())
            || (matches!(action.kind, OutstandingActionKindV1::StartStep)
                && action.target_execution.is_none())
        {
            return Err(LocalRunDirectoryError::AttemptActionInvocationInvalid);
        }
        prior_action_id = action.action_id;
    }
    if attempt.state.is_terminal() && !attempt.progress.outstanding_actions.is_empty() {
        return Err(LocalRunDirectoryError::AttemptTerminalActionsInvalid);
    }
    Ok(())
}

fn validate_attempt_guards(
    attempt: &LocalAttemptV1,
    step_ids: &BTreeSet<&str>,
) -> Result<(), LocalRunDirectoryError> {
    let mut guard_ids = BTreeSet::new();
    for guard in &attempt.process_guards {
        if !is_canonical_uuid(&guard.guard_id) || !guard_ids.insert(guard.guard_id.as_str()) {
            return Err(LocalRunDirectoryError::AttemptGuardIdInvalid);
        }
        if guard.action_id == 0 {
            return Err(LocalRunDirectoryError::AttemptGuardActionInvalid);
        }
        if !step_ids.contains(guard.step_id.as_str())
            || attempt_node_role(attempt, &guard.step_id) != Some(guard.node_role)
        {
            return Err(LocalRunDirectoryError::AttemptGuardStepInvalid);
        }
        if !validate_execution_host(&guard.execution_host) {
            return Err(LocalRunDirectoryError::AttemptGuardHostInvalid);
        }
        if guard.process_group_id <= 0
            || guard.liveness.value.is_empty()
            || guard.liveness.value.len() > 256
        {
            return Err(LocalRunDirectoryError::AttemptGuardProcessInvalid);
        }
    }
    Ok(())
}

fn validate_attempt_continuation(
    state_index: &LocalRunStateIndex<'_>,
    attempt: &LocalAttemptV1,
) -> Result<(), LocalRunDirectoryError> {
    let inherited = attempt
        .progress
        .steps
        .iter()
        .filter(|step| step.state == AttemptStepStateV1::Inherited)
        .collect::<Vec<_>>();
    let Some(continuation) = &attempt.continuation else {
        return (attempt.trigger != AttemptTriggerV1::Continuation
            && !attempt.supplied_workspace
            && inherited.is_empty()
            && attempt.edge_counts_to_reset.is_empty())
        .then_some(())
        .ok_or(LocalRunDirectoryError::AttemptContinuationInvalid);
    };
    if attempt.trigger != AttemptTriggerV1::Continuation
        || continuation.workspace.preparation
            != super::publication::ContinuationPreparationV1::Ready
        || !super::result_metadata::validate_continuation_record(continuation)
        || continuation.workspace.execution_root != attempt.execution_root
        || (!attempt.edge_counts_to_reset.is_empty()
            && (attempt.started_at.is_some()
                || continuation.edge.is_some()
                || continuation.from_steps.len() != 1))
        || attempt.progress.steps.iter().any(|step| {
            step.state == AttemptStepStateV1::Inherited
                && step.settled_at.is_some()
                && !continuation.revalidated_steps.contains(&step.id)
        })
        || !super::result_metadata::matches_partition_steps(
            continuation,
            attempt.progress.steps.iter().map(|step| {
                (
                    step.id.as_str(),
                    step.state == AttemptStepStateV1::Inherited,
                )
            }),
        )
    {
        return Err(LocalRunDirectoryError::AttemptContinuationInvalid);
    }
    let prior = state_index
        .attempt(
            attempt
                .prior_attempt_number
                .ok_or(LocalRunDirectoryError::AttemptContinuationInvalid)?,
        )
        .ok_or(LocalRunDirectoryError::AttemptContinuationInvalid)?;
    let requested_execution_root = continuation
        .request
        .execution_root
        .as_deref()
        .unwrap_or(&prior.execution_root);
    if requested_execution_root != continuation.workspace.execution_root
        || continuation.workspace.prior_execution_root != prior.execution_root
        || continuation.workspace.prior_settlement_snapshot != prior.settlement_snapshot
        || (continuation.request.from_steps.is_empty()
            && (!child_attempt_can_replay(prior)
                || (continuation.revalidated_steps.is_empty()
                    && continuation.reexecuted_steps.iter().any(|id| {
                        !state_index
                            .step(prior.attempt_number, id)
                            .is_some_and(|step| {
                                step_was_not_reached(step)
                                    || (prior.state == AttemptStateV1::WorkflowFailed
                                        && matches!(
                                            step.state,
                                            AttemptStepStateV1::Failed
                                                | AttemptStepStateV1::Blocked
                                                | AttemptStepStateV1::NotRun
                                        ))
                            })
                    }))))
    {
        return Err(LocalRunDirectoryError::AttemptContinuationInvalid);
    }
    let inheritance_source = continuation
        .inheritance_source_attempt_number(prior.attempt_number)
        .and_then(|number| state_index.attempt(number))
        .ok_or(LocalRunDirectoryError::AttemptContinuationInvalid)?;
    for step in inherited {
        let Some(NodeDetail::Inherited(detail)) = &step.detail else {
            return Err(LocalRunDirectoryError::AttemptInheritedStepInvalid);
        };
        let disposition = state_index
            .disposition(attempt.attempt_number, &step.id)
            .ok_or(LocalRunDirectoryError::AttemptInheritedStepInvalid)?;
        let source_step = state_index
            .step(inheritance_source.attempt_number, &step.id)
            .ok_or(LocalRunDirectoryError::AttemptInheritedStepInvalid)?;
        let source_state = match source_step.state {
            AttemptStepStateV1::Succeeded => super::evidence::InheritedPriorState::Succeeded,
            AttemptStepStateV1::Skipped => super::evidence::InheritedPriorState::Skipped,
            AttemptStepStateV1::Inherited => super::evidence::InheritedPriorState::Inherited,
            AttemptStepStateV1::Pending
            | AttemptStepStateV1::Starting
            | AttemptStepStateV1::Running
            | AttemptStepStateV1::CapturingOutputs
            | AttemptStepStateV1::Failed
            | AttemptStepStateV1::Blocked
            | AttemptStepStateV1::NotRun
            | AttemptStepStateV1::Cancelling
            | AttemptStepStateV1::Cancelled => {
                return Err(LocalRunDirectoryError::AttemptInheritedStepInvalid);
            }
        };
        let outputs = step
            .outputs
            .as_deref()
            .ok_or(LocalRunDirectoryError::AttemptInheritedStepInvalid)?;
        let source_outputs = source_step
            .outputs
            .as_deref()
            .ok_or(LocalRunDirectoryError::AttemptInheritedStepInvalid)?;
        if detail.prior_attempt_id != inheritance_source.attempt_id
            || detail.prior_attempt_number != inheritance_source.attempt_number
            || detail.prior_state != source_state
            || !super::result_metadata::matches_partition_inheritance(
                continuation,
                &step.id,
                detail,
            )
            || (continuation.revalidated_steps.contains(&step.id)
                && disposition != InheritedDisposition::Succeeded)
            || outputs.len() != source_outputs.len()
            || (disposition == InheritedDisposition::Skipped && !outputs.is_empty())
        {
            return Err(LocalRunDirectoryError::AttemptInheritedStepInvalid);
        }
        for output in outputs {
            let source_output = source_outputs
                .iter()
                .find(|candidate| candidate.name() == output.name())
                .ok_or(LocalRunDirectoryError::AttemptInheritedOutputInvalid)?;
            let expected_producer = match source_step.state {
                AttemptStepStateV1::Succeeded => {
                    own_output_producer(inheritance_source, &step.id, output.name())
                }
                AttemptStepStateV1::Inherited => source_output
                    .producer()
                    .cloned()
                    .ok_or(LocalRunDirectoryError::AttemptInheritedOutputInvalid)?,
                AttemptStepStateV1::Skipped
                | AttemptStepStateV1::Pending
                | AttemptStepStateV1::Starting
                | AttemptStepStateV1::Running
                | AttemptStepStateV1::CapturingOutputs
                | AttemptStepStateV1::Failed
                | AttemptStepStateV1::Blocked
                | AttemptStepStateV1::NotRun
                | AttemptStepStateV1::Cancelling
                | AttemptStepStateV1::Cancelled => {
                    return Err(LocalRunDirectoryError::AttemptInheritedOutputInvalid);
                }
            };
            if output.producer() != Some(&expected_producer)
                || !retained_output_payload_matches(source_output, output, &expected_producer)
            {
                return Err(LocalRunDirectoryError::AttemptInheritedOutputInvalid);
            }
            let producer_attempt = state_index
                .attempt(expected_producer.attempt_number)
                .filter(|candidate| candidate.attempt_id == expected_producer.attempt_id)
                .ok_or(LocalRunDirectoryError::AttemptInheritedOutputInvalid)?;
            let source = state_index
                .step(producer_attempt.attempt_number, &step.id)
                .filter(|candidate| candidate.state == AttemptStepStateV1::Succeeded)
                .and_then(|source| source.outputs.as_deref())
                .and_then(|outputs| {
                    outputs
                        .iter()
                        .find(|candidate| candidate.name() == output.name())
                })
                .ok_or(LocalRunDirectoryError::AttemptInheritedOutputInvalid)?;
            if !retained_output_payload_matches(source, output, &expected_producer) {
                return Err(LocalRunDirectoryError::AttemptInheritedOutputInvalid);
            }
        }
    }
    for step in attempt
        .progress
        .steps
        .iter()
        .filter(|step| step.state == AttemptStepStateV1::Succeeded)
    {
        if step.outputs.iter().flatten().any(|output| {
            output.producer().is_some_and(|producer| {
                producer.attempt_id != attempt.attempt_id
                    || producer.attempt_number != attempt.attempt_number
                    || producer.node != step.id
                    || producer.output != output.name()
            })
        }) {
            return Err(LocalRunDirectoryError::AttemptContinuationInvalid);
        }
    }
    Ok(())
}

fn child_attempt_can_replay(attempt: &LocalAttemptV1) -> bool {
    matches!(
        attempt.state,
        AttemptStateV1::Succeeded | AttemptStateV1::WorkflowFailed
    )
}

fn step_was_not_reached(step: &AttemptStepV1) -> bool {
    matches!(&step.detail, Some(NodeDetail::NotRun(detail)) if detail.code == NonExecutionCode::NotReached)
}

fn retained_output_payload_matches(
    source: &RetainedOutputV1,
    inherited: &RetainedOutputV1,
    producer: &super::runtime::OutputProducer,
) -> bool {
    let mut source = source.clone();
    let mut inherited = inherited.clone();
    source.set_producer(producer.clone());
    inherited.set_producer(producer.clone());
    source == inherited
}

fn validate_attempt_recovery(
    attempt: &LocalAttemptV1,
    step_ids: &BTreeSet<&str>,
) -> Result<(), LocalRunDirectoryError> {
    if attempt.progress.accounting.maximum_invocations == 0
        || u64::try_from(attempt.progress.invocations.len())
            .ok()
            .is_none_or(|count| count > attempt.progress.accounting.maximum_invocations)
    {
        return Err(LocalRunDirectoryError::AttemptRecoveryAccountingInvalid);
    }
    let mut invocation_ids = BTreeSet::new();
    let mut previous_invocation_id = 0_u64;
    for invocation in &attempt.progress.invocations {
        if invocation.invocation_id == 0
            || invocation.invocation_id <= previous_invocation_id
            || !invocation_ids.insert(invocation.invocation_id)
            || !step_ids.contains(invocation.step_id.as_str())
            || attempt_node_role(attempt, &invocation.step_id) != Some(invocation.node_role)
            || invocation.target_execution.is_some() == invocation.recovery_round.is_some()
            || (invocation.role == super::publication::RecoveryInvocationRoleV1::Target)
                != invocation.target_execution.is_some()
            || !valid_timestamp(&invocation.started_at)
            || invocation
                .finished_at
                .as_deref()
                .is_some_and(|finished| !valid_timestamp(finished))
            || (invocation.state == DurableInvocationStateV1::Active)
                != invocation.finished_at.is_none()
            || invocation
                .diagnostic_reference
                .as_deref()
                .is_some_and(|path| {
                    !is_canonical_relative_path(path) || path.split('/').any(str::is_empty)
                })
        {
            return Err(LocalRunDirectoryError::AttemptRecoveryInvocationInvalid);
        }
        for diagnostic in &invocation.diagnostics {
            if !is_canonical_relative_path(&diagnostic.reference)
                || diagnostic.truncated != (diagnostic.discarded_bytes != 0)
            {
                return Err(LocalRunDirectoryError::AttemptRecoveryDiagnosticInvalid);
            }
        }
        previous_invocation_id = invocation.invocation_id;
    }
    if attempt.state.is_terminal()
        && attempt
            .progress
            .invocations
            .iter()
            .any(|invocation| invocation.state == DurableInvocationStateV1::Active)
    {
        return Err(LocalRunDirectoryError::AttemptRecoveryInvocationInvalid);
    }
    let mut projected = attempt.progress.clone();
    recalculate_invocation_accounting(&mut projected)?;
    if projected.accounting != attempt.progress.accounting {
        return Err(LocalRunDirectoryError::AttemptRecoveryAccountingInvalid);
    }
    for step in &attempt.progress.steps {
        let classified = step.failure_class.is_some();
        let exit_status_classifies = matches!(
            &step.detail,
            Some(NodeDetail::Failed(detail))
                if super::result_metadata::exit_status_classifiable(detail)
        );
        let checkpoint_exit =
            super::result_metadata::checkpoint_exit_status_classifiable(step.detail.as_ref());
        let classification_admitted = match step
            .recovery
            .as_ref()
            .and_then(|recovery| recovery.termination.as_ref())
        {
            Some(termination) => super::result_metadata::recovery_classification_valid(
                termination,
                classified,
                checkpoint_exit,
            ),
            None => !classified || exit_status_classifies || checkpoint_exit,
        };
        if !classification_admitted || (classified && step.state != AttemptStepStateV1::Failed) {
            return Err(LocalRunDirectoryError::AttemptRecoveryRoundInvalid);
        }
        let Some(recovery) = &step.recovery else {
            continue;
        };
        let checkpoint_failed = matches!(
            step.detail.as_ref(),
            Some(NodeDetail::Failed(detail)) if detail.phase == FailurePhase::Checkpoint
        );
        if recovery.schema_version != 1
            || !(1..=10).contains(&recovery.configured_retries)
            || recovery.rounds.is_empty()
            || recovery.rounds.len() > usize::from(recovery.configured_retries)
            || recovery
                .rounds
                .iter()
                .enumerate()
                .any(|(index, round)| round.number != u8::try_from(index + 1).unwrap_or(u8::MAX))
            || recovery.termination.is_some()
                != matches!(
                    step.state,
                    AttemptStepStateV1::Succeeded
                        | AttemptStepStateV1::Failed
                        | AttemptStepStateV1::Cancelled
                )
            || checkpoint_failed
                != matches!(
                    recovery.termination,
                    Some(super::publication::RecoveryTerminationV1::CheckpointFailed { .. })
                )
            // A handler's decision names its round and no execution; the step's exit
            // status names the execution after the last round and no round.
            || match recovery.termination {
                Some(super::publication::RecoveryTerminationV1::Infrastructure {
                    round: Some(_),
                    execution_number: None,
                }) => false,
                Some(super::publication::RecoveryTerminationV1::Infrastructure {
                    round: None,
                    execution_number: Some(execution_number),
                }) => {
                    !exit_status_classifies
                        || usize::from(execution_number) != recovery.rounds.len() + 1
                }
                Some(super::publication::RecoveryTerminationV1::Infrastructure { .. }) => true,
                Some(super::publication::RecoveryTerminationV1::CheckpointFailed {
                    execution_number,
                }) => usize::from(execution_number) != recovery.rounds.len() + 1,
                _ => false,
            }
        {
            return Err(LocalRunDirectoryError::AttemptRecoveryRoundInvalid);
        }
        if let Some(active) = &recovery.active
            && !attempt.progress.invocations.iter().any(|invocation| {
                invocation.invocation_id == active.invocation_id
                    && invocation.step_id == step.id
                    && invocation.role == active.role
                    && invocation.target_execution == active.target_execution
                    && invocation.recovery_round == active.recovery_round
                    && invocation.state == DurableInvocationStateV1::Active
            })
        {
            return Err(LocalRunDirectoryError::AttemptRecoveryActiveInvalid);
        }
    }
    Ok(())
}

fn validate_attempt_finalization<'a>(
    attempt: &'a LocalAttemptV1,
    node_ids: &mut BTreeSet<&'a str>,
) -> Result<(), LocalRunDirectoryError> {
    let Some(finalization) = &attempt.finalization else {
        return Ok(());
    };
    let force_abort = match finalization {
        AttemptFinalizationV1::Progress(progress) => progress.force_abort,
        AttemptFinalizationV1::Complete(complete) => complete.force_abort,
    };
    if force_abort != attempt.force_abort.is_some() {
        return Err(LocalRunDirectoryError::AttemptFinalizationForceAbortInvalid);
    }
    match finalization {
        AttemptFinalizationV1::Progress(progress) => {
            if progress.complete
                || progress.finalizers.is_empty()
                || progress.finalizers.iter().any(|finalizer| {
                    finalizer.role != AttemptNodeRoleV1::Finalizer
                        || finalizer.id.is_empty()
                        || !node_ids.insert(finalizer.id.as_str())
                        || !attempt_step_detail_valid(
                            finalizer.role,
                            finalizer.state,
                            finalizer.detail.as_ref(),
                        )
                        || !attempt_step_diagnostic_valid(
                            finalizer.state,
                            finalizer.diagnostic.as_ref(),
                        )
                        || !attempt_step_timing_valid(
                            finalizer.state,
                            finalizer.started_at.as_deref(),
                            finalizer.settled_at.as_deref(),
                        )
                        // A finalizer's body takes no `firstOf`.
                        || !finalizer.input_sources.is_empty()
                        || !finalizer_failure_class_valid(
                            finalizer.state,
                            finalizer.detail.as_ref(),
                            finalizer.failure_class,
                        )
                        || !attempt_workspace_point_valid(finalizer.state, finalizer.point.as_deref())
                        || !retained_output_set_valid(
                            finalizer.role,
                            &finalizer.id,
                            finalizer.state,
                            finalizer.outputs.as_deref(),
                            attempt.definition.is_some(),
                        )
                        || !retained_finalization_cancellation_detail_valid(
                            finalizer.detail.as_ref(),
                            progress.cancellation.as_ref(),
                            progress.force_abort,
                        )
                })
            {
                return Err(LocalRunDirectoryError::AttemptFinalizationProgressInvalid);
            }
            if matches!(
                attempt.state,
                AttemptStateV1::Created | AttemptStateV1::Rejected
            ) {
                return Err(LocalRunDirectoryError::AttemptFinalizationProgressInvalid);
            }
            if !valid_finalization_interruption(
                progress.cancellation.as_ref(),
                progress.force_abort,
                attempt
                    .force_abort
                    .map(|force_abort| force_abort.phase.into()),
            ) {
                return Err(LocalRunDirectoryError::AttemptFinalizationInterruptionInvalid);
            }
            if matches!(
                attempt.state,
                AttemptStateV1::Succeeded
                    | AttemptStateV1::WorkflowFailed
                    | AttemptStateV1::Cancelled
                    | AttemptStateV1::Waiting
                    | AttemptStateV1::Continued
            ) {
                return Err(LocalRunDirectoryError::AttemptFinalizationProgressInvalid);
            }
        }
        AttemptFinalizationV1::Complete(complete) => {
            if !complete.complete
                || complete.finalizers.is_empty()
                || !matches!(
                    attempt.state,
                    AttemptStateV1::Succeeded
                        | AttemptStateV1::WorkflowFailed
                        | AttemptStateV1::Cancelled
                )
                // Progress and complete finalizers have distinct durable types and phase
                // invariants, so keeping their local validation explicit is clearer.
                || complete.finalizers.iter().any(|finalizer| {
                    finalizer.role != AttemptNodeRoleV1::Finalizer
                        || finalizer.id.is_empty()
                        || !node_ids.insert(finalizer.id.as_str())
                        || !durable_finalizer_valid(finalizer)
                        || !retained_output_set_valid(
                            finalizer.role,
                            &finalizer.id,
                            finalizer.state,
                            finalizer.outputs.as_deref(),
                            attempt.definition.is_some(),
                        )
                        || !retained_finalization_cancellation_detail_valid(
                            finalizer.detail.as_ref(),
                            complete.cancellation.as_ref(),
                            complete.force_abort,
                        )
                })
            {
                return Err(LocalRunDirectoryError::AttemptFinalizationCompleteInvalid);
            }
            let expected_issues = complete
                .finalizers
                .iter()
                .filter(|finalizer| {
                    matches!(
                        finalizer.state,
                        AttemptStepStateV1::Failed | AttemptStepStateV1::Blocked
                    )
                })
                .map(|finalizer| (finalizer.id.as_str(), finalizer.failure_policy))
                .collect::<Vec<_>>();
            if complete.issues.len() != expected_issues.len()
                || complete
                    .issues
                    .iter()
                    .zip(expected_issues)
                    .any(|(issue, (id, impact))| issue.finalizer_id != id || issue.impact != impact)
            {
                return Err(LocalRunDirectoryError::AttemptFinalizationIssuesInvalid);
            }
            if !valid_finalization_interruption(
                complete.cancellation.as_ref(),
                complete.force_abort,
                attempt
                    .force_abort
                    .map(|force_abort| force_abort.phase.into()),
            ) {
                return Err(LocalRunDirectoryError::AttemptFinalizationInterruptionInvalid);
            }
        }
    }
    Ok(())
}

fn retained_finalization_cancellation_detail_valid(
    detail: Option<&NodeDetail>,
    cancellation: Option<&DurableFinalizationCancellationV1>,
    force_abort: bool,
) -> bool {
    let Some(NodeDetail::Cancellation(detail)) = detail else {
        return true;
    };
    finalization_node_cancellation_matches(
        detail.code,
        cancellation.map(|cancellation| cancellation.reason),
        CancellationReasonV1::ForceAbort,
        force_abort,
    )
}

fn valid_finalization_interruption(
    cancellation: Option<&DurableFinalizationCancellationV1>,
    force_abort: bool,
    first_force_abort_phase: Option<FirstForceAbortPhase>,
) -> bool {
    if !finalization_cancellation_matches_force_phase(
        cancellation.map(|cancellation| cancellation.reason),
        CancellationReasonV1::ForceAbort,
        first_force_abort_phase,
    ) {
        return false;
    }
    match (cancellation, force_abort) {
        (None, false) => true,
        (Some(cancellation), false) => {
            cancellation.reason != CancellationReasonV1::ForceAbort
                && cancellation
                    .force_stop_deadline
                    .as_deref()
                    .is_some_and(valid_timestamp)
        }
        (Some(cancellation), true) => {
            (cancellation.reason == CancellationReasonV1::ForceAbort
                && cancellation.force_stop_deadline.is_none())
                || (cancellation.reason != CancellationReasonV1::ForceAbort
                    && cancellation
                        .force_stop_deadline
                        .as_deref()
                        .is_some_and(valid_timestamp))
        }
        (None, true) => false,
    }
}

struct RetainedNodeOutputs<'a> {
    id: &'a str,
    role: AttemptNodeRoleV1,
    state: AttemptStepStateV1,
    outputs: Option<&'a [RetainedOutputV1]>,
}

impl<'a> From<&'a AttemptStepV1> for RetainedNodeOutputs<'a> {
    fn from(node: &'a AttemptStepV1) -> Self {
        Self {
            id: &node.id,
            role: node.role,
            state: node.state,
            outputs: node.outputs.as_deref(),
        }
    }
}

impl<'a> From<&'a DurableFinalizerV1> for RetainedNodeOutputs<'a> {
    fn from(node: &'a DurableFinalizerV1) -> Self {
        Self {
            id: &node.id,
            role: node.role,
            state: node.state,
            outputs: node.outputs.as_deref(),
        }
    }
}

pub(super) fn validate_retained_outputs_against_definition(
    attempt: &LocalAttemptV1,
    workflow: &ResolvedWorkflow,
) -> Result<(), LocalRunDirectoryError> {
    if !attempt.edge_counts_to_reset.is_empty() {
        let Some([entry]) = attempt
            .continuation
            .as_ref()
            .map(|continuation| continuation.from_steps.as_slice())
        else {
            return Err(LocalRunDirectoryError::StateInvalid);
        };
        if !workflow.definition.steps.contains_key(entry)
            || super::continuation::reachable_limited_edges(&workflow.definition, entry)
                != attempt.edge_counts_to_reset
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
    }
    if attempt.definition.is_none() {
        return Ok(());
    }
    if attempt.progress.steps.len() != workflow.definition.presentation_order.len() {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    for (step, expected_id) in attempt
        .progress
        .steps
        .iter()
        .zip(&workflow.definition.presentation_order)
    {
        let definition = workflow
            .definition
            .steps
            .get(expected_id)
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        if step.id != *expected_id
            || step.role != AttemptNodeRoleV1::Step
            || !retained_outputs_match_declarations(step.state, step.outputs.as_deref(), definition)
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
    }

    let finalizers = match &attempt.finalization {
        None => return Ok(()),
        Some(AttemptFinalizationV1::Progress(progress)) => progress
            .finalizers
            .iter()
            .map(RetainedNodeOutputs::from)
            .collect::<Vec<_>>(),
        Some(AttemptFinalizationV1::Complete(complete)) => complete
            .finalizers
            .iter()
            .map(RetainedNodeOutputs::from)
            .collect::<Vec<_>>(),
    };
    if finalizers.len() != workflow.definition.finalizer_presentation_order.len() {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    for (finalizer, expected_id) in finalizers
        .into_iter()
        .zip(&workflow.definition.finalizer_presentation_order)
    {
        let definition = &workflow
            .definition
            .finalizers
            .get(expected_id)
            .ok_or(LocalRunDirectoryError::StateInvalid)?
            .body;
        if finalizer.id != expected_id
            || finalizer.role != AttemptNodeRoleV1::Finalizer
            || !retained_outputs_match_declarations(finalizer.state, finalizer.outputs, definition)
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
    }
    Ok(())
}

fn retained_outputs_match_declarations(
    state: AttemptStepStateV1,
    retained: Option<&[RetainedOutputV1]>,
    definition: &super::validated::ValidatedStep,
) -> bool {
    let Some(retained) = retained else {
        return false;
    };
    if state == AttemptStepStateV1::Inherited {
        return true;
    }
    if state != AttemptStepStateV1::Succeeded {
        return retained.is_empty();
    }
    let declared = &definition.common().outputs;
    // A `workflow` step commits its `outcome` and only the child exports that were
    // available, so a child export it left out is absent.
    let optional = |declaration: &super::document::Output| {
        matches!(declaration, super::document::Output::ChildExport { .. })
    };
    let mut names = BTreeSet::new();
    retained.iter().all(|output| {
        names.insert(output.name())
            && declared.get(output.name()).is_some_and(|declaration| {
                retained_output_matches_declaration(output, &declaration.definition)
            })
    }) && declared.iter().all(|(name, declaration)| {
        optional(&declaration.definition) || names.contains(name.as_str())
    })
}

fn retained_output_matches_declaration(
    retained: &RetainedOutputV1,
    declared: &super::document::Output,
) -> bool {
    matches!(
        (retained, declared),
        (
            RetainedOutputV1::Text { .. },
            super::document::Output::TextPath { .. }
                | super::document::Output::TextAgentResponse
                | super::document::Output::ChildOutcome
                | super::document::Output::ChildExport {
                    value_type: super::validated::WorkflowValueType::Text
                }
        ) | (
            RetainedOutputV1::Json { .. },
            super::document::Output::JsonPath { .. }
                | super::document::Output::JsonAgentResult { .. }
                | super::document::Output::ChildExport {
                    value_type: super::validated::WorkflowValueType::Json
                }
        ) | (
            RetainedOutputV1::GitBranch { .. },
            super::document::Output::GitBranchWorkspace
        )
    ) || matches!(
        (retained, declared),
        (
            RetainedOutputV1::File { media_type, .. },
            super::document::Output::FilePath {
                media_type: declared_media_type,
                ..
            }
        ) if media_type == declared_media_type
    )
}

pub(super) fn retained_output_matches_export(
    attempt: &LocalAttemptV1,
    role: AttemptNodeRoleV1,
    node: &str,
    output_name: &str,
    export: &super::publication::ExportV1,
) -> bool {
    retained_node_output(attempt, role, node, output_name)
        .is_some_and(|output| output.matches_export(export))
}

pub(super) fn retained_output_present(
    attempt: &LocalAttemptV1,
    role: AttemptNodeRoleV1,
    node: &str,
    output_name: &str,
) -> bool {
    retained_node_output(attempt, role, node, output_name).is_some()
}

fn retained_node_output<'a>(
    attempt: &'a LocalAttemptV1,
    role: AttemptNodeRoleV1,
    node: &str,
    output_name: &str,
) -> Option<&'a RetainedOutputV1> {
    let outputs = match role {
        AttemptNodeRoleV1::Step => attempt
            .progress
            .steps
            .iter()
            .find(|step| step.id == node)
            .and_then(|step| step.outputs.as_deref()),
        AttemptNodeRoleV1::Finalizer => {
            attempt
                .finalization
                .as_ref()
                .and_then(|finalization| match finalization {
                    AttemptFinalizationV1::Progress(progress) => progress
                        .finalizers
                        .iter()
                        .find(|finalizer| finalizer.id == node)
                        .and_then(|finalizer| finalizer.outputs.as_deref()),
                    AttemptFinalizationV1::Complete(complete) => complete
                        .finalizers
                        .iter()
                        .find(|finalizer| finalizer.id == node)
                        .and_then(|finalizer| finalizer.outputs.as_deref()),
                })
        }
    };
    outputs.and_then(|outputs| outputs.iter().find(|output| output.name() == output_name))
}

fn retained_output_set_valid(
    role: AttemptNodeRoleV1,
    node: &str,
    state: AttemptStepStateV1,
    outputs: Option<&[RetainedOutputV1]>,
    required: bool,
) -> bool {
    let Some(outputs) = outputs else {
        return !required;
    };
    if !matches!(
        state,
        AttemptStepStateV1::Succeeded | AttemptStepStateV1::Inherited
    ) && !outputs.is_empty()
    {
        return false;
    }
    let mut names = BTreeSet::new();
    outputs.iter().all(|output| {
        let name = output.name();
        useful_support::is_identifier(name)
            && names.insert(name)
            && retained_output_valid(role, node, output)
    })
}

fn retained_output_valid(role: AttemptNodeRoleV1, node: &str, output: &RetainedOutputV1) -> bool {
    let expected_path = retained_value_relative_path(role, node, output.name());
    if output.producer().is_some_and(|producer| {
        !is_canonical_uuid(&producer.attempt_id)
            || producer.attempt_number == 0
            || producer.node != node
            || producer.output != output.name()
    }) {
        return false;
    }
    let carrier_valid = |carrier: &RetainedCarrierV1, media_type: &str| {
        carrier.relative_path == expected_path
            && carrier.media_type == media_type
            && carrier.size_bytes <= MAXIMUM_RETAINED_FILE_BYTES
            && carrier.digest.validate()
    };
    match output {
        RetainedOutputV1::Text { carrier, .. } => {
            carrier_valid(carrier, "text/plain; charset=utf-8")
        }
        RetainedOutputV1::Json { carrier, .. } => carrier_valid(carrier, "application/json"),
        RetainedOutputV1::File {
            media_type,
            carrier,
            ..
        } => super::is_valid_media_type(media_type) && carrier_valid(carrier, media_type),
        RetainedOutputV1::GitBranch {
            artifact_version,
            object_format,
            base_oid,
            head_oid,
            tree_oid,
            carrier,
            ..
        } => {
            *artifact_version == 1
                && object_format == "sha1"
                && is_lowercase_hex(base_oid, 40)
                && is_lowercase_hex(head_oid, 40)
                && is_lowercase_hex(tree_oid, 40)
                && ((base_oid == head_oid && carrier.is_none())
                    || (base_oid != head_oid
                        && carrier.as_ref().is_some_and(|carrier| {
                            carrier_valid(carrier, "application/vnd.git.bundle")
                        })))
        }
    }
}

fn retained_value_relative_path(role: AttemptNodeRoleV1, node: &str, output: &str) -> String {
    let role = match role {
        AttemptNodeRoleV1::Step => "steps",
        AttemptNodeRoleV1::Finalizer => "finalizers",
    };
    format!("{VALUES_DIRECTORY}/{role}/{node}/{output}")
}

fn durable_finalizer_valid(finalizer: &DurableFinalizerV1) -> bool {
    attempt_step_detail_valid(finalizer.role, finalizer.state, finalizer.detail.as_ref())
        && attempt_step_diagnostic_valid(finalizer.state, finalizer.diagnostic.as_ref())
        && finalizer_failure_class_valid(
            finalizer.state,
            finalizer.detail.as_ref(),
            finalizer.failure_class,
        )
        && attempt_workspace_point_valid(finalizer.state, finalizer.point.as_deref())
        && (finalizer.started_at.is_none() || finalizer.started == Some(true))
        && attempt_step_timing_valid(
            finalizer.state,
            finalizer.started_at.as_deref(),
            finalizer.settled_at.as_deref(),
        )
        && matches!(
            finalizer.state,
            AttemptStepStateV1::Succeeded
                | AttemptStepStateV1::Failed
                | AttemptStepStateV1::Blocked
                | AttemptStepStateV1::Skipped
                | AttemptStepStateV1::NotRun
                | AttemptStepStateV1::Cancelled
        )
}

fn finalizer_failure_class_valid(
    state: AttemptStepStateV1,
    detail: Option<&NodeDetail>,
    class: Option<super::evidence::FailureClass>,
) -> bool {
    class.is_none()
        || (state == AttemptStepStateV1::Failed
            && super::result_metadata::checkpoint_exit_status_classifiable(detail))
}

/// Only a failed node carries a classified diagnostic, and never an empty
/// one.
fn attempt_step_diagnostic_valid(
    state: AttemptStepStateV1,
    diagnostic: Option<&FailureDiagnosticV1>,
) -> bool {
    diagnostic.is_none_or(|diagnostic| {
        state == AttemptStepStateV1::Failed
            && super::result_metadata::valid_failure_diagnostic(diagnostic)
    })
}

/// An inherited result may settle at revalidation without starting a command.
fn attempt_step_timing_valid(
    state: AttemptStepStateV1,
    started_at: Option<&str>,
    settled_at: Option<&str>,
) -> bool {
    started_at.is_none_or(|started_at| {
        !matches!(
            state,
            AttemptStepStateV1::Pending | AttemptStepStateV1::Inherited
        ) && valid_timestamp(started_at)
    }) && settled_at.is_none_or(|settled_at| {
        (state == AttemptStepStateV1::Inherited
            || started_at.is_some() && state.can_settle_after_start())
            && valid_timestamp(settled_at)
    })
}

/// A step that started in its attempt may carry the well-formed sources its `firstOf`s
/// took; a pending, blocked, skipped, not-run or inherited step never does.
fn attempt_step_input_sources_valid(
    state: AttemptStepStateV1,
    sources: &[super::evidence::InputSource],
) -> bool {
    sources.is_empty()
        || (!matches!(
            state,
            AttemptStepStateV1::Pending
                | AttemptStepStateV1::Blocked
                | AttemptStepStateV1::Skipped
                | AttemptStepStateV1::NotRun
                | AttemptStepStateV1::Inherited
        ) && super::evidence::valid_input_sources(sources))
}

fn attempt_workspace_point_valid(state: AttemptStepStateV1, point: Option<&str>) -> bool {
    point.is_none_or(|point| {
        matches!(
            state,
            AttemptStepStateV1::Succeeded | AttemptStepStateV1::Inherited
        ) && is_lowercase_hex(point, 64)
    })
}

fn attempt_step_detail_valid(
    role: AttemptNodeRoleV1,
    state: AttemptStepStateV1,
    detail: Option<&NodeDetail>,
) -> bool {
    match (role, state, detail) {
        (
            _,
            AttemptStepStateV1::Pending
            | AttemptStepStateV1::Starting
            | AttemptStepStateV1::Running
            | AttemptStepStateV1::CapturingOutputs
            | AttemptStepStateV1::Succeeded,
            None,
        ) => true,
        (
            AttemptNodeRoleV1::Step,
            AttemptStepStateV1::Inherited,
            Some(NodeDetail::Inherited(detail)),
        ) => detail.prior_attempt_number > 0 && is_canonical_uuid(&detail.prior_attempt_id),
        (_, AttemptStepStateV1::Failed, Some(NodeDetail::Failed(_))) => true,
        (_, AttemptStepStateV1::Blocked, Some(NodeDetail::Blocked(_))) => true,
        (_, AttemptStepStateV1::Skipped, Some(NodeDetail::Skipped(_))) => true,
        (AttemptNodeRoleV1::Step, AttemptStepStateV1::NotRun, Some(NodeDetail::NotRun(detail))) => {
            matches!(
                detail.code,
                NonExecutionCode::FailureStop | NonExecutionCode::NotReached
            )
        }
        (
            AttemptNodeRoleV1::Finalizer,
            AttemptStepStateV1::NotRun,
            Some(NodeDetail::NotRun(detail)),
        ) => detail.code == NonExecutionCode::FinalizerTriggerNotSelected,
        (
            AttemptNodeRoleV1::Step | AttemptNodeRoleV1::Finalizer,
            AttemptStepStateV1::Cancelling | AttemptStepStateV1::Cancelled,
            Some(NodeDetail::Cancellation(_)),
        ) => true,
        _ => false,
    }
}

fn validate_attempt_result(attempt: &LocalAttemptV1) -> Result<(), LocalRunDirectoryError> {
    let valid = match (&attempt.state, &attempt.result) {
        (
            AttemptStateV1::Created | AttemptStateV1::Running | AttemptStateV1::Cancelling,
            AttemptResultV1::NotPublished {
                reason: ResultAbsentReasonV1::AttemptNonterminal,
            },
        ) => true,
        (
            AttemptStateV1::Succeeded
            | AttemptStateV1::WorkflowFailed
            | AttemptStateV1::Cancelled
            | AttemptStateV1::Waiting
            | AttemptStateV1::Continued,
            AttemptResultV1::NotPublished {
                reason: ResultAbsentReasonV1::PublicationPending,
            },
        ) => true,
        (
            AttemptStateV1::Succeeded
            | AttemptStateV1::WorkflowFailed
            | AttemptStateV1::Cancelled
            | AttemptStateV1::Waiting
            | AttemptStateV1::Continued,
            AttemptResultV1::PublicationFailed {
                phase,
                result_invariant,
            },
        ) => result_invariant.is_none() || *phase == PublicationFailurePhaseV1::Serialization,
        (
            AttemptStateV1::Interrupted,
            AttemptResultV1::NotPublished {
                reason: ResultAbsentReasonV1::Interrupted,
            },
        ) => true,
        (
            AttemptStateV1::Rejected,
            AttemptResultV1::NotPublished {
                reason: ResultAbsentReasonV1::Rejected,
            },
        ) => true,
        (_, AttemptResultV1::Published { relative_directory }) => {
            *relative_directory == attempt_result_relative_path(attempt.attempt_number)
                && matches!(
                    attempt.state,
                    AttemptStateV1::Succeeded
                        | AttemptStateV1::WorkflowFailed
                        | AttemptStateV1::Cancelled
                        | AttemptStateV1::Waiting
                        | AttemptStateV1::Continued
                )
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(LocalRunDirectoryError::AttemptResultInvalid)
    }
}

fn validate_owner(owner: &AttemptOwnerV1) -> bool {
    is_canonical_uuid(&owner.owner_nonce) && validate_execution_host(&owner.execution_host)
}

fn validate_execution_host(host: &ExecutionHostV1) -> bool {
    !host.value.is_empty() && host.value.len() <= 256
}

pub(super) fn read_regular_file(
    parent: &OwnedFd,
    name: &str,
) -> Result<Vec<u8>, LocalRunDirectoryError> {
    read_regular_file_bounded(parent, name, MAXIMUM_DURABLE_JSON_BYTES)
}

fn read_regular_file_bounded(
    parent: &OwnedFd,
    name: &str,
    maximum_bytes: u64,
) -> Result<Vec<u8>, LocalRunDirectoryError> {
    let (mut file, size) = open_regular_file(parent, name)?;
    if size > maximum_bytes {
        return Err(invalid_file_size(parent, name));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| file_error(parent, name, "read", source))?;
    if u64::try_from(bytes.len())
        .ok()
        .is_none_or(|size| size > maximum_bytes)
    {
        return Err(invalid_file_size(parent, name));
    }
    Ok(bytes)
}

/// The regular file `name` of `parent` opened without following a symbolic link or waiting
/// on a FIFO, and its size.
fn open_regular_file(parent: &OwnedFd, name: &str) -> Result<(File, u64), LocalRunDirectoryError> {
    let file = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|source| file_error(parent, name, "open", source))?;
    let metadata = fstat(&file).map_err(|source| file_error(parent, name, "stat", source))?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
        return Err(LocalRunDirectoryError::StateFile {
            path: file_locator(parent, name),
            operation: "validate",
            source: Box::new(LocalRunDirectoryError::RegularFileInvalid),
        });
    }
    let size = u64::try_from(metadata.st_size).map_err(|_| invalid_file_size(parent, name))?;
    Ok((File::from(file), size))
}

fn invalid_file_size(parent: &OwnedFd, name: &str) -> LocalRunDirectoryError {
    LocalRunDirectoryError::StateFile {
        path: file_locator(parent, name),
        operation: "validate",
        source: Box::new(LocalRunDirectoryError::FileSizeInvalid),
    }
}

pub(super) fn encode_json(document: &impl Serialize) -> Result<Vec<u8>, LocalRunDirectoryError> {
    let mut bytes = serde_json::to_vec_pretty(document)
        .map_err(|_| LocalRunDirectoryError::SerializationUnavailable)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn write_new_immutable_file(
    parent: &OwnedFd,
    name: &str,
    bytes: &[u8],
) -> Result<(), LocalRunDirectoryError> {
    tree_copy::write_new_file_with_final_mode(parent, name, bytes, Mode::RUSR)
        .map_err(file_operation_error)
}

fn write_new_state_file(parent: &OwnedFd, bytes: &[u8]) -> Result<(), LocalRunDirectoryError> {
    let mut file = create_file(parent, STATE_FILE, Mode::RUSR | Mode::WUSR)?;
    file.write_all(bytes)
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
        .map_err(|source| file_error(parent, STATE_FILE, "write and sync", source))
}

fn create_file(parent: &OwnedFd, name: &str, mode: Mode) -> Result<File, LocalRunDirectoryError> {
    tree_copy::create_file(parent, name, mode).map_err(file_operation_error)
}

fn mkdir(
    parent: &OwnedFd,
    name: impl AsRef<std::ffi::OsStr>,
) -> Result<(), LocalRunDirectoryError> {
    tree_copy::mkdir(parent, name).map_err(file_operation_error)
}

pub(super) fn open_directory_at(
    parent: &OwnedFd,
    name: impl AsRef<std::ffi::OsStr>,
) -> Result<OwnedFd, LocalRunDirectoryError> {
    tree_copy::open_directory_at(parent, name).map_err(file_operation_error)
}

pub(super) fn sync_directory(directory: &OwnedFd) -> Result<(), LocalRunDirectoryError> {
    tree_copy::sync_directory(directory).map_err(file_operation_error)
}

fn ensure_absent(parent: &OwnedFd, name: &std::ffi::OsStr) -> Result<(), LocalRunDirectoryError> {
    match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Err(LocalRunDirectoryError::DestinationExists),
        Err(Errno::NOENT) => Ok(()),
        Err(_) => Err(LocalRunDirectoryError::ParentUnavailable),
    }
}

fn run_directory_overlaps_execution_root(
    run_directory: &Path,
    execution_path: &Path,
    execution_root: &AdmittedExecutionRoot,
    run_parent: &OwnedFd,
) -> Result<bool, LocalRunDirectoryError> {
    Ok(paths_overlap(run_directory, execution_path)
        || execution_root
            .contains_directory(run_parent)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)?)
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

pub(super) fn directory_entries(
    directory: &OwnedFd,
) -> Result<BTreeSet<Vec<u8>>, LocalRunDirectoryError> {
    directory_entry_names(directory)
        .map_err(|source| file_error(directory, ".", "list directory", source))
}

fn timestamp(value: OffsetDateTime) -> Result<String, LocalRunDirectoryError> {
    utc_timestamp(value).map_err(|_| LocalRunDirectoryError::SerializationUnavailable)
}

fn valid_timestamp(value: &str) -> bool {
    value.ends_with('Z') && OffsetDateTime::parse(value, &Rfc3339).is_ok()
}

fn generate_uuid() -> Result<String, LocalRunDirectoryError> {
    super::identity::random_uuid_v4().map_err(|_| LocalRunDirectoryError::IdentityUnavailable)
}

pub(super) fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn execution_host() -> Result<ExecutionHostV1, LocalRunDirectoryError> {
    let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| LocalRunDirectoryError::HostIdentityUnavailable)?;
    let value = value.trim_end_matches(['\r', '\n']).to_ascii_lowercase();
    validated_execution_host(value)
}

#[cfg(target_vendor = "apple")]
#[allow(
    unsafe_code,
    reason = "the host-boot identity boundary reads the fixed kern.bootsessionuuid sysctl"
)]
fn execution_host() -> Result<ExecutionHostV1, LocalRunDirectoryError> {
    let mut length = 0_usize;
    // SAFETY: the fixed C string is valid and the null output pointer requests only the size.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            std::ptr::null_mut(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 || length == 0 || length > 257 {
        return Err(LocalRunDirectoryError::HostIdentityUnavailable);
    }
    let mut bytes = vec![0_u8; length];
    // SAFETY: sysctl writes at most the reported length into the allocated byte buffer.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(LocalRunDirectoryError::HostIdentityUnavailable);
    }
    bytes.truncate(length);
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    let value = String::from_utf8(bytes)
        .map_err(|_| LocalRunDirectoryError::HostIdentityUnavailable)?
        .to_ascii_lowercase();
    validated_execution_host(value)
}

fn validated_execution_host(value: String) -> Result<ExecutionHostV1, LocalRunDirectoryError> {
    if !is_canonical_uuid(&value) {
        return Err(LocalRunDirectoryError::HostIdentityUnavailable);
    }
    Ok(ExecutionHostV1 {
        kind: ExecutionHostKindV1::HostBoot,
        value,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn execution_host() -> Result<ExecutionHostV1, LocalRunDirectoryError> {
    Err(LocalRunDirectoryError::HostIdentityUnavailable)
}

#[cfg(test)]
mod tests;
