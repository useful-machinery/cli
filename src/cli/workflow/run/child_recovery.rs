//! The repair continuation of a parent's failed child: a `control.retry` that resolves a repair
//! wait back to the waiting step, or the host condition or a `control.retry` that resolves a
//! `host` wait there, continues the child the wait names in its own run directory rather than
//! starting the stage afresh. `prepare` verifies and admits that continuation under the
//! parent's and the child's locks before the parent's wait is consumed; `begin` starts the
//! child's next attempt once the parent's dispatcher requests the step.
//!
//! `prepare_wait` continues a carried wait one level at a time. It verifies the waiting
//! element's nested run under the parent's lock and then its own, admits its next attempt
//! from the nested wait's `then` and prepares recovery for that step from the nested run's
//! records and the root's controls.
//!
//! `prepare_abandoned` uses the abandoned parent's child's record to carry a nested wait or
//! admit continuation from the recorded work under the child's lock.

use std::io;
use std::path::{Path, PathBuf};

use useful_execution::{
    AdmittedWorkflow, AttemptControls, CancellationSource, ChildRunDirectory, ChildRunRequest,
    ContinuationDefinitionMode, ContinuationEdgeV1, ContinuationReasonV1, ControlContext,
    ControlEvent, FailedAttemptRestart, InheritedWorkspace, LocalAttemptOwner,
    LocalContinuationOpen, LocalRetryRejection, LocalRunDirectoryError, LocalStageWorkspaceRebuild,
    LocalWorkspaceRebuild, PendingLocalContinuation, ReplayControlSource, ResolutionFailure,
    ResolvedWorkflow, RunState, StageWorkspaceCreator, TreeCopyMismatch, ValidatedStep,
    ValidatedTree, WaitChild, WaitKind, WaitRecord, WorkflowRunPresentationResult,
    acquire_local_continuation, attempt_controls, completed_inputs_match, dispatched_child_run,
    last_adopted_workspace_point, latest_attempt_failed, resolve_workflow_file,
    resolve_workflow_file_with_agent_profiles, wait_child,
};

use super::create::{
    BlockingOperationError, ChildLaunchEnvironment, ChildRecoveries, ChildRecovery,
    ChildReplayVisits, ExecutionLeaf, blocking_operation,
};
use super::resume::{
    ContinuationCandidate, Unadmitted, admit_continuation_in, continuation_output,
    workspace_rebuild_refusal,
};

/// The code every ownership or selection refusal of a repair continuation reports: automatic
/// selection found no child it may continue, so the operator names the steps.
pub(super) const REFUSAL_CODE: &str = "continuation_definition_invalid";
/// The code of a child whose mapped inputs are not its retained ones.
const INPUTS_UNSATISFIED: &str = "continuation_inputs_unsatisfied";
const UNOWNED: &str = "The repair wait names no failed child this run holds for the waiting step and element; continue the run with --from STEP.";
const CHANGED: &str =
    "The failed child changed while the command inspected it; run the command again.";
const FINALIZER_ONLY: &str = "The failed child finished every ordinary step and only a finalizer failed; continue the child or the run with --from STEP.";
const INPUTS_CHANGED: &str = "The waiting step would give the failed child other inputs than its run retained; restore them or continue the run with --from STEP.";
const ROOT_CHANGED: &str = "The execution root no longer resolves to the directory the failed child ran in; name the root to use with --execution-root to run the stage afresh there.";
const NESTED_UNOWNED: &str = "The wait names no waiting nested run this run holds for the waiting step and element; continue the run with --from STEP.";
const NESTED_ROOT_CHANGED: &str = "The execution root no longer resolves to the directory the nested run ran in; name the root to use with --execution-root to run it afresh there.";
const NESTED_ABANDONED: &str = "The abandoned nested run left no single running step to continue from; continue the run with --from STEP.";
const REPLAY_UNOWNED: &str =
    "The recorded completed child does not belong to the stage being replayed.";
const ABANDONED_CHANGED: &str =
    "The abandoned child run changed while the command inspected it; run the command again.";

/// A child's continuation, verified and admitted before its parent starts another attempt.
/// It holds the child's run lock until `begin` starts the attempt or it is dropped.
pub(super) struct ChildContinuation {
    pending: PendingLocalContinuation,
    workflow: ResolvedWorkflow,
    admitted: AdmittedWorkflow,
    from: Vec<String>,
    mode: ContinuationDefinitionMode,
    /// `retry` for a failed stage, or `host` for one a host wait the condition resolved
    /// continues; for a nested run, `retry`, `host` or `resume` as the root's continuation, or
    /// for an abandoned one `resume`, or `edge` from the edge its latest attempt took.
    reason: ContinuationReasonV1,
    /// The edge an abandoned nested run's latest attempt ended `continued` on,
    /// uncounted; none otherwise.
    edge: Option<ContinuationEdgeV1>,
}

impl ChildContinuation {
    pub(super) fn workflow(&self) -> &ResolvedWorkflow {
        &self.workflow
    }

    pub(super) fn reason(&self) -> ContinuationReasonV1 {
        self.reason
    }
}

/// Rebuilds the missing files of held children before the root claims its attempt.
pub(super) fn rebuild_missing_workspaces(
    recoveries: &mut ChildRecoveries,
    interrupted: impl Fn() -> bool,
    failures: &mut Vec<(String, String)>,
) -> Result<LocalWorkspaceRebuild, LocalRunDirectoryError> {
    rebuild_held_workspaces(
        recoveries.primary.as_mut(),
        &mut recoveries.replayed,
        "",
        &interrupted,
        failures,
    )
}

fn rebuild_held_workspaces(
    primary: Option<&mut ChildRecovery>,
    replayed: &mut ChildReplayVisits,
    prefix: &str,
    interrupted: &impl Fn() -> bool,
    failures: &mut Vec<(String, String)>,
) -> Result<LocalWorkspaceRebuild, LocalRunDirectoryError> {
    for child in primary
        .into_iter()
        .chain(replayed.iter_mut().flat_map(|(_, visit)| visit))
    {
        let (step, continuation, descendants) = match child {
            ChildRecovery::Continue {
                step, continuation, ..
            } => (step, continuation, None),
            ChildRecovery::Replay {
                step,
                continuation,
                stages,
                ..
            } => (step, continuation, Some((None, stages))),
            ChildRecovery::Nested {
                step,
                continuation,
                recoveries,
                ..
            } => (
                step,
                continuation,
                Some((recoveries.primary.as_mut(), &mut recoveries.replayed)),
            ),
            ChildRecovery::Fresh { .. }
            | ChildRecovery::Adopt { .. }
            | ChildRecovery::Retry { .. }
            | ChildRecovery::Waiting { .. } => continue,
        };
        let path = format!("{prefix}{step}/");
        // A root attempt can chain and keep a child it did not dispatch.
        if continuation.pending.workspace_rebuilds().is_empty() {
            // The child-run loop binds its own admission when the attempt starts.
            let admitted = continuation.admitted.clone();
            let admitted = match continuation.pending.tree_copy() {
                Some((copy_root, _)) => admitted.with_tree_copy(&copy_root).map_err(|source| {
                    LocalRunDirectoryError::File {
                        path: copy_root,
                        operation: "bind workflow tree copy",
                        source: io::Error::new(io::ErrorKind::InvalidInput, source),
                    }
                })?,
                None => admitted,
            };
            match continuation.pending.rebuild_missing_workspaces(
                &admitted,
                &continuation.from,
                interrupted,
            )? {
                LocalWorkspaceRebuild::Ready => {}
                LocalWorkspaceRebuild::Interrupted => {
                    return Ok(LocalWorkspaceRebuild::Interrupted);
                }
                LocalWorkspaceRebuild::Refused { step, cause } => {
                    return Ok(LocalWorkspaceRebuild::Refused {
                        step: format!("{path}{step}"),
                        cause,
                    });
                }
            }
            failures.extend(
                continuation
                    .pending
                    .workspace_rebuilds()
                    .iter()
                    .filter_map(|entry| {
                        Some((format!("{path}{}", entry.step()), entry.failure_code()?))
                    }),
            );
        }
        if let Some((primary, replayed)) = descendants {
            let outcome = rebuild_held_workspaces(primary, replayed, &path, interrupted, failures)?;
            if !matches!(outcome, LocalWorkspaceRebuild::Ready) {
                return Ok(outcome);
            }
        }
    }
    Ok(LocalWorkspaceRebuild::Ready)
}

/// A parent's continuation of a repair or host wait at `target`, admitted in `admitted`'s
/// execution root. Workspace replay can continue a verified leaf in rebuilt files.
pub(super) struct Repair<'a> {
    pub(super) parent: &'a PendingLocalContinuation,
    pub(super) admitted: &'a AdmittedWorkflow,
    pub(super) target: &'a str,
    pub(super) explicit_root: bool,
    pub(super) replaying_workspace: bool,
    pub(super) starting_workspace_rebuilt: bool,
    /// Earlier stages can reproduce different inputs, which dispatch checks as it runs.
    pub(super) deferred_inputs: bool,
}

/// The root a nested parent belongs to and the nested run's path from it, whose controls are
/// the nested run's.
#[derive(Clone)]
struct NestedRoot {
    directory: PathBuf,
    prefix: Vec<serde_json::Value>,
}

/// Why a repair continuation was not prepared: its rendered refusal, an operational failure,
/// or a retained-record failure the caller diagnoses after settling the parent.
pub(super) enum Unprepared {
    Rejected(WorkflowRunPresentationResult),
    InvalidDispatchedChild,
    Failed(&'static str),
    Diagnosed(LocalRunDirectoryError),
    Operational(anyhow::Error),
    UnavailableRoot,
    RebuildRoot,
}

/// A standalone stage's held checkout, before admitting the parent in it.
pub(super) struct AdoptedWorkspace {
    pub(super) child: Box<PendingLocalContinuation>,
    step: String,
    reason: ContinuationReasonV1,
}

impl AdoptedWorkspace {
    pub(super) fn prepare(
        self,
        parent: &PendingLocalContinuation,
        admitted: &AdmittedWorkflow,
        output: (&useful_execution::PresentationConfig, ExecutionLeaf),
    ) -> Result<ChildRecovery, Unprepared> {
        let Some(ValidatedStep::Workflow(stage)) =
            admitted.workflow().definition.steps.get(&self.step)
        else {
            return Err(Unprepared::UnavailableRoot);
        };
        let mut controls = attempt_controls(
            parent.run_directory(),
            parent.prior_attempt_number().saturating_add(1),
            Some(self.reason),
            parent.replay_control_source().as_ref(),
        )
        .map_err(Unprepared::Diagnosed)?
        .controls;
        check_mapped_inputs(
            Mapped {
                parent,
                admitted,
                target: &self.step,
                item: None,
                workflow: &stage.workflow,
            },
            &self.child,
            &mut controls,
            output,
            REPLAY_UNOWNED,
        )?;
        Ok(ChildRecovery::Adopt {
            step: self.step,
            item: None,
            directory: self.child.run_directory().to_owned(),
            verified: Some(self.child),
            replay: false,
        })
    }
}

pub(super) async fn adopts_separate_shared_root(
    parent: &PendingLocalContinuation,
    recovery: &ChildRecovery,
    execution_root: &Path,
) -> Result<bool, Unprepared> {
    let ChildRecovery::Adopt {
        step, directory, ..
    } = recovery
    else {
        return Ok(false);
    };
    let directory = directory.clone();
    let parent = parent.run_directory().to_owned();
    let step = step.clone();
    let execution_root = execution_root.to_owned();
    match blocking_operation(move || {
        PendingLocalContinuation::child_has_separate_shared_root(
            &parent,
            &step,
            &directory,
            &execution_root,
        )
    })
    .await
    {
        Ok(separate) => Ok(separate),
        Err(BlockingOperationError::Operation(error)) => Err(Unprepared::Diagnosed(error)),
        Err(BlockingOperationError::WorkerUnavailable) => {
            Err(Unprepared::Failed("inspect the adopted child's checkout"))
        }
    }
}

pub(super) async fn prepare_adopted_workspace(
    parent: &PendingLocalContinuation,
    workflow: &ResolvedWorkflow,
    recovery: ChildRecovery,
    reason: ContinuationReasonV1,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<AdoptedWorkspace>, Unprepared> {
    if !adopts_separate_shared_root(parent, &recovery, parent.prior_execution_root()).await? {
        return Ok(None);
    }
    let ChildRecovery::Adopt {
        directory,
        step,
        item,
        ..
    } = recovery
    else {
        return Ok(None);
    };
    let Some(ValidatedStep::Workflow(stage)) = workflow.definition.steps.get(&step) else {
        return Err(Unprepared::UnavailableRoot);
    };
    if item.is_some() {
        return Err(Unprepared::UnavailableRoot);
    }
    let record = parent
        .record()
        .map_err(Unprepared::Diagnosed)?
        .ok_or(Unprepared::UnavailableRoot)?;
    let expected = Expected {
        directory,
        parent_directory: parent.run_directory().to_owned(),
        root: None,
        next_attempt: parent.prior_attempt_number().saturating_add(1),
        replay_control_source: parent.replay_control_source(),
        reason,
        parent_run: record.id,
        step: step.clone(),
        item,
        workflow: stage.workflow.clone(),
        tree: record.tree,
        tree_digest: parent.tree_copy().map(|(_, tree)| tree.digest().to_owned()),
        definition: record.definition,
        revision: record.revision,
    };
    let opened = blocking_operation(move || {
        let (child, _) = open_replayed_child(&expected)?;
        Ok::<_, Box<Refusal>>(
            (!super::create::has_workflow_steps(child.previous_definition())
                && child.retained_execution_root_available())
            .then_some(child),
        )
    })
    .await;
    match opened {
        Ok(Some(child)) => Ok(Some(AdoptedWorkspace {
            child,
            step,
            reason,
        })),
        Ok(None) => Err(Unprepared::UnavailableRoot),
        Err(BlockingOperationError::Operation(refusal)) => match *refusal {
            Refusal::Directory(LocalRunDirectoryError::StateConflict) => {
                Err(Unprepared::UnavailableRoot)
            }
            refusal => Err(rendered_refusal(
                refusal,
                &|message| {
                    Unprepared::Rejected(
                        continuation_output(output.0.clone(), output.1, parent.run_directory())
                            .render_continuation_refusal(
                                parent.run_directory(),
                                parent.prior_attempt_number(),
                                REFUSAL_CODE,
                                message,
                            ),
                    )
                },
                output,
            )),
        },
        Err(BlockingOperationError::WorkerUnavailable) => {
            Err(Unprepared::Failed("verify the adopted child's checkout"))
        }
    }
}

/// What the parent's own records require of the child the wait names.
struct Expected {
    directory: PathBuf,
    parent_directory: PathBuf,
    /// For a nested parent, the root whose controls it reads.
    root: Option<NestedRoot>,
    next_attempt: u64,
    replay_control_source: Option<ReplayControlSource>,
    /// The continuation reason of the parent's next attempt, or for a nested parent its
    /// root's, which no `state.json` records yet.
    reason: ContinuationReasonV1,
    parent_run: String,
    step: String,
    item: Option<u64>,
    workflow: String,
    tree: String,
    tree_digest: Option<String>,
    definition: Option<String>,
    revision: Option<u64>,
}

/// The child's continuation as the blocking preflight leaves it: a fresh stage, or the
/// locked child with its restart steps, verified tree and definition.
enum Opened {
    Fresh,
    Child(Box<Verified>),
}

struct Verified {
    pending: PendingLocalContinuation,
    controls: ControlContext,
    tree: ValidatedTree,
    from: Vec<String>,
    workflow: ResolvedWorkflow,
    mode: ContinuationDefinitionMode,
}

enum Refusal {
    Unowned(&'static str),
    Locked(LocalRetryRejection),
    TreeChanged {
        directory: PathBuf,
        workflow_path: String,
        mismatch: TreeCopyMismatch,
    },
    Unresolved {
        directory: PathBuf,
        attempt_number: u64,
        failure: ResolutionFailure,
    },
    Replacement,
    Directory(LocalRunDirectoryError),
}

/// The repair continuation of the child the parent's wait names, started with `reason`, or
/// `None` for a fresh stage: a successor's imported wait, another wait kind or step, a wait
/// without a child, an explicitly different execution root that the child uses, or a child
/// whose latest attempt did not fail during execution, such as one that exited with a
/// declared outcome. Workspace replay can continue a verified leaf from a rebuilt entry.
async fn prepare(
    repair: Repair<'_>,
    reason: ContinuationReasonV1,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    prepare_stage(repair, reason, None, cancellation, output).await
}

/// Whether a wait of `kind` resolved with `reason` continues its failed child in place: a
/// `repair` wait by `control.retry`, and a `host` wait by `control.retry` or by the host
/// condition.
fn continues_in_place(kind: WaitKind, reason: ContinuationReasonV1) -> bool {
    matches!(
        (kind, reason),
        (WaitKind::Repair, ContinuationReasonV1::Retry)
            | (
                WaitKind::Host,
                ContinuationReasonV1::Retry | ContinuationReasonV1::Host
            )
    )
}

/// `prepare` for a parent that is the run itself or, with `root`, a nested run whose controls
/// are its root's.
async fn prepare_stage(
    repair: Repair<'_>,
    reason: ContinuationReasonV1,
    root: Option<NestedRoot>,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    let Repair {
        parent,
        admitted,
        target,
        explicit_root,
        replaying_workspace,
        starting_workspace_rebuilt,
        deferred_inputs,
    } = repair;
    let refuse = |message: &'static str| {
        Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, parent.run_directory())
                .render_continuation_refusal(
                    parent.run_directory(),
                    parent.prior_attempt_number(),
                    REFUSAL_CODE,
                    message,
                ),
        )
    };
    // A successor's carried wait keeps its fresh-stage path.
    if parent.imported_prior().is_some() {
        return Ok(None);
    }
    let wait = match parent.wait() {
        Ok(Some(wait)) => wait,
        Ok(None) => return Ok(None),
        Err(error) => return Err(Unprepared::Diagnosed(error)),
    };
    if !continues_in_place(wait.kind, reason)
        || wait.step.first().and_then(serde_json::Value::as_str) != Some(target)
    {
        return Ok(None);
    }
    let (locator, item) = match wait_child(&wait) {
        WaitChild::Absent => return Ok(None),
        WaitChild::Unowned | WaitChild::Carried { .. } => return Err(refuse(UNOWNED)),
        WaitChild::Owned { locator, item } => (locator, item),
    };
    let step = admitted.workflow().definition.steps.get(target);
    // Check the parent's tree before opening the failed child. Its established workspaces
    // belong to the child run itself and can be rebuilt there after a restore.
    let execution_root = admitted.execution().root().to_owned();
    if explicit_root
        && !replaying_workspace
        && execution_root != parent.prior_execution_root()
        && child_uses_execution_root(parent, step).await?
    {
        return Ok(None);
    }
    let Some(ValidatedStep::Workflow(step)) = step else {
        return Ok(None);
    };
    let record = match parent.record() {
        Ok(Some(record)) => record,
        Ok(None) => return Err(refuse(UNOWNED)),
        Err(error) => return Err(Unprepared::Diagnosed(error)),
    };
    let direct_stage = root.is_none();
    let expected = Expected {
        directory: parent.run_directory().join(locator),
        parent_directory: parent.run_directory().to_owned(),
        root,
        next_attempt: parent.prior_attempt_number().saturating_add(1),
        replay_control_source: parent.replay_control_source(),
        reason,
        parent_run: record.id,
        step: target.to_owned(),
        item,
        workflow: step.workflow.clone(),
        tree: record.tree,
        tree_digest: parent.tree_copy().map(|(_, tree)| tree.digest().to_owned()),
        definition: record.definition,
        revision: record.revision,
    };
    let verified = match blocking_operation(move || open_failed_child(&expected)).await {
        Ok(Opened::Fresh) => return Ok(None),
        Ok(Opened::Child(verified)) => *verified,
        Err(BlockingOperationError::Operation(refusal)) => {
            return Err(rendered_refusal(*refusal, &refuse, output));
        }
        Err(BlockingOperationError::WorkerUnavailable) => {
            return Err(Unprepared::Failed("verify the failed child run"));
        }
    };
    let Verified {
        mut pending,
        mut controls,
        tree,
        from,
        workflow,
        mode,
    } = verified;
    let execution_root = parent
        .stage_execution_root(
            target,
            &execution_root,
            &workflow,
            !explicit_root && !replaying_workspace,
        )
        .map_err(Unprepared::Diagnosed)?
        .ok_or(Unprepared::RebuildRoot)?;
    if replaying_workspace {
        if mode != ContinuationDefinitionMode::Inherited
            || super::create::has_workflow_steps(&workflow)
        {
            return Ok(None);
        }
        if starting_workspace_rebuilt {
            pending.mark_starting_workspace_rebuilt();
        }
        pending
            .select_handover(&workflow, &from)
            .await
            .map_err(Unprepared::Diagnosed)?;
    }
    // The inputs the step will map for the child, from the run's admitted inputs, the
    // outputs it inherits and the attempt's `wait.<field>` values, must be the child's
    // retained ones before the wait is consumed.
    let mapped = Mapped {
        parent,
        admitted,
        target,
        item,
        workflow: &step.workflow,
    };
    if !deferred_inputs {
        check_mapped_inputs(mapped, &pending, &mut controls, output, UNOWNED)?;
    }
    if !replaying_workspace
        && pending.prior_execution_root() != execution_root
        && pending
            .previous_definition()
            .definition
            .runs_steps_in_execution_root()
    {
        // A failed standalone attempt may belong to a different checkout. The parent
        // retries in its selected workspace by starting a fresh visit there.
        if explicit_root
            || (direct_stage
                && reason == ContinuationReasonV1::Retry
                && !super::create::is_runner_managed())
        {
            return Ok(None);
        }
        return Err(refuse(ROOT_CHANGED));
    }
    // The partition, retained inputs and inherited outputs are admitted as for any
    // continuation, launched from the parent's admitted environment.
    let candidate = ContinuationCandidate {
        inputs: pending.candidate_inputs(&workflow),
        workflow: &workflow,
        from: &from,
        execution_root,
        tree: Some(tree),
    };
    let environment = ChildLaunchEnvironment::from_parent(admitted);
    let (child_admitted, _) =
        match admit_continuation_in(&pending, candidate, Some(environment), cancellation, output)
            .await
        {
            Ok(admitted) => admitted,
            Err(Unadmitted::Rejected(result)) => return Err(Unprepared::Rejected(result)),
            Err(Unadmitted::Failed(message)) => return Err(Unprepared::Failed(message)),
        };
    if let Err(error) = pending.validate_execution_root(&child_admitted) {
        return Err(Unprepared::Diagnosed(error));
    }
    let continuation = Box::new(ChildContinuation {
        pending,
        workflow,
        admitted: child_admitted,
        from,
        mode,
        reason,
        edge: None,
    });
    let step = target.to_owned();
    Ok(Some(if deferred_inputs {
        ChildRecovery::Replay {
            step,
            item,
            continuation,
            stages: ChildReplayVisits::new(),
        }
    } else {
        ChildRecovery::Continue {
            step,
            item,
            continuation,
        }
    }))
}

pub(super) async fn prepare_replay_visits(
    parent: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    from: &[String],
    repair_target: Option<&str>,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<ChildReplayVisits, Unprepared> {
    let recorded = parent
        .completed_handover_children(admitted.workflow(), from, repair_target)
        .await
        .map_err(Unprepared::Diagnosed)?;
    let mut replayed = ChildReplayVisits::new();
    for (step, visit) in recorded {
        let mut children = Vec::new();
        for child in visit {
            children.extend(
                Box::pin(prepare_replay(
                    parent,
                    admitted,
                    child,
                    cancellation,
                    output,
                ))
                .await?,
            );
        }
        replayed.push_back((step, children));
    }
    Ok(replayed)
}

/// Prepare a recorded completed child for a replay. Dispatch checks its actual mapped
/// inputs because a preceding stage in the rebuilt walk can change them.
pub(super) async fn prepare_replay(
    parent: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    child: ChildRunDirectory,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    let Some((mut pending, tree)) =
        open_recorded_replay_child(parent, admitted, &child, output).await?
    else {
        return Ok(None);
    };
    let workflow = pending.previous_definition().clone();
    let Some(from) = pending
        .select_completed_child_replay()
        .await
        .map_err(Unprepared::Diagnosed)?
    else {
        return Ok(Some(ChildRecovery::Adopt {
            step: child.step,
            item: child.item,
            directory: pending.run_directory().to_owned(),
            verified: Some(pending),
            replay: true,
        }));
    };
    let child_admitted =
        admit_replay_child(&pending, admitted, &from, tree, cancellation, output).await?;
    let stages = if super::create::has_workflow_steps(&workflow) {
        prepare_replay_visits(&pending, &child_admitted, &from, None, cancellation, output).await?
    } else {
        ChildReplayVisits::new()
    };
    if stages.iter().all(|(_, visit)| visit.is_empty())
        && pending.completed_replay_runs_every_step(&from)
    {
        return Ok(None);
    }
    Ok(Some(ChildRecovery::Replay {
        step: child.step,
        item: child.item,
        stages,
        continuation: Box::new(ChildContinuation {
            pending: *pending,
            workflow,
            admitted: child_admitted,
            from,
            mode: ContinuationDefinitionMode::Inherited,
            reason: ContinuationReasonV1::Resume,
            edge: None,
        }),
    }))
}

/// Follow the continued or adopted child at the boundary to find its last carried write.
fn continued_workspace_point(
    recoveries: &ChildRecoveries,
) -> Result<Option<Option<String>>, Unprepared> {
    let continuation_point = |continuation: &ChildContinuation| {
        continuation
            .pending
            .last_inherited_starting_workspace_point(&continuation.workflow, &continuation.from)
            .map_err(Unprepared::Diagnosed)
    };
    match &recoveries.primary {
        Some(ChildRecovery::Continue { continuation, .. }) => continuation_point(continuation),
        Some(ChildRecovery::Adopt { directory, .. }) => {
            last_adopted_workspace_point(directory).map_err(Unprepared::Diagnosed)
        }
        Some(ChildRecovery::Nested {
            continuation,
            recoveries,
            ..
        }) => {
            let point = continuation_point(continuation)?;
            if continuation.pending.stage_workspace_rebuilt() {
                // The nested child receives a workspace created inside its parent.
                return Ok(point);
            }
            Ok(continued_workspace_point(recoveries)?.or(point))
        }
        _ => Ok(None),
    }
}

pub(super) async fn rebuild_stage_workspace(
    parent: &mut PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    creator: StageWorkspaceCreator,
    from: &[String],
    recoveries: &ChildRecoveries,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<(String, LocalStageWorkspaceRebuild), Unprepared> {
    let workspace = format!("{}/{}", creator.child.step, creator.step);
    let imported = parent.stage_workspace_creator_is_imported(&creator, from);
    let prepared = if imported {
        prepare_retained_workspace_rebuild(
            &creator,
            admitted.execution().root(),
            cancellation,
            output,
            |pending| parent.owns_stage_workspace_creator(&creator, pending),
        )
        .await?
    } else {
        prepare_stage_workspace_rebuild(parent, admitted, &creator.child, cancellation, output)
            .await?
    };
    let Some((mut pending, mut child_admitted)) = prepared else {
        return Ok((workspace, LocalStageWorkspaceRebuild::NotRun));
    };
    let mut ancestors = Vec::new();
    if !imported {
        for child in &creator.nested {
            let Some((next, next_admitted)) = prepare_stage_workspace_rebuild(
                &pending,
                &child_admitted,
                child,
                cancellation,
                output,
            )
            .await?
            else {
                return Ok((workspace, LocalStageWorkspaceRebuild::NotRun));
            };
            ancestors.push(std::mem::replace(&mut pending, next));
            child_admitted = next_admitted;
        }
    }
    let point = if pending.workspace_rebuild_binds_point(&creator.step) {
        let settled = parent
            .last_settled_stage_workspace_point(&creator, from)
            .map_err(Unprepared::Diagnosed)?;
        continued_workspace_point(recoveries)?.or(settled).flatten()
    } else {
        None
    };
    let result = run_stage_workspace_rebuild(
        parent,
        creator,
        pending,
        child_admitted,
        point,
        cancellation,
    )
    .await?;
    drop(ancestors);
    Ok((workspace, result))
}

/// Rebuilds the starting workspace of a child entered directly by its directory.
pub(super) async fn rebuild_inherited_workspace(
    child: &mut PendingLocalContinuation,
    inherited: &InheritedWorkspace,
    creator: StageWorkspaceCreator,
    selection: (&ResolvedWorkflow, &[String]),
    execution_root: &Path,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<(String, LocalStageWorkspaceRebuild), Unprepared> {
    let workspace = format!("{}/{}", creator.child.step, creator.step);
    let Some((pending, admitted)) = prepare_retained_workspace_rebuild(
        &creator,
        execution_root,
        cancellation,
        output,
        |pending| inherited.owns_rebuild_creator(&creator, pending),
    )
    .await?
    else {
        return Ok((workspace, LocalStageWorkspaceRebuild::NotRun));
    };
    let point = if pending.workspace_rebuild_binds_point(&creator.step) {
        match child
            .last_inherited_starting_workspace_point(selection.0, selection.1)
            .map_err(Unprepared::Diagnosed)?
        {
            Some(point) => point,
            None => inherited
                .last_preceding_workspace_point(&creator)
                .map_err(Unprepared::Diagnosed)?
                .flatten(),
        }
    } else {
        None
    };
    let result =
        run_stage_workspace_rebuild(child, creator, pending, admitted, point, cancellation).await?;
    Ok((workspace, result))
}

/// Rebuilds a successor's incoming workspace from the copied creator's own definition.
pub(super) async fn rebuild_imported_stage_workspace(
    parent: &mut PendingLocalContinuation,
    creator: StageWorkspaceCreator,
    from: &[String],
    execution_root: &Path,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<(String, LocalStageWorkspaceRebuild), Unprepared> {
    let workspace = format!("{}/{}", creator.child.step, creator.step);
    let Some((pending, admitted)) = prepare_retained_workspace_rebuild(
        &creator,
        execution_root,
        cancellation,
        output,
        |pending| parent.owns_stage_workspace_creator(&creator, pending),
    )
    .await?
    else {
        return Ok((workspace, LocalStageWorkspaceRebuild::NotRun));
    };
    let point = if pending.workspace_rebuild_binds_point(&creator.step) {
        parent
            .last_settled_stage_workspace_point(&creator, from)
            .map_err(Unprepared::Diagnosed)?
            .flatten()
    } else {
        None
    };
    let result =
        run_stage_workspace_rebuild(parent, creator, pending, admitted, point, cancellation)
            .await?;
    Ok((workspace, result))
}

async fn prepare_retained_workspace_rebuild(
    creator: &StageWorkspaceCreator,
    execution_root: &Path,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
    owns_creator: impl FnOnce(&PendingLocalContinuation) -> Result<bool, LocalRunDirectoryError>,
) -> Result<Option<(Box<PendingLocalContinuation>, AdmittedWorkflow)>, Unprepared> {
    let directory = creator.creating_directory().to_owned();
    let mut pending = match blocking_operation(move || {
        PendingLocalContinuation::acquire_completed_child_replay(&directory)
    })
    .await
    {
        Ok(LocalContinuationOpen::Acquired(pending)) => pending,
        Ok(LocalContinuationOpen::Rejected(_)) => return Ok(None),
        Err(BlockingOperationError::Operation(error)) => return Err(Unprepared::Diagnosed(error)),
        Err(BlockingOperationError::WorkerUnavailable) => {
            return Err(Unprepared::Failed("open the workspace creator's run"));
        }
    };
    if !owns_creator(&pending).map_err(Unprepared::Diagnosed)? {
        return Ok(None);
    }
    let Some(from) = pending
        .select_completed_child_replay()
        .await
        .map_err(Unprepared::Diagnosed)?
    else {
        return Ok(None);
    };
    let Some(verified) = pending.verify_tree_copy() else {
        return Ok(None);
    };
    let tree = match verified {
        Ok(tree) => tree,
        Err(mismatch) => {
            return Err(Unprepared::Rejected(
                continuation_output(output.0.clone(), output.1, pending.run_directory())
                    .render_tree_copy_rejection(
                        &pending.previous_definition().source.workflow_path,
                        &mismatch,
                    ),
            ));
        }
    };
    let admitted = admit_replay_child_in(
        &pending,
        execution_root,
        None,
        &from,
        tree,
        cancellation,
        output,
    )
    .await?;
    Ok(Some((pending, admitted)))
}

async fn run_stage_workspace_rebuild(
    continuing: &mut PendingLocalContinuation,
    creator: StageWorkspaceCreator,
    pending: Box<PendingLocalContinuation>,
    admitted: AdmittedWorkflow,
    point: Option<String>,
    cancellation: &CancellationSource,
) -> Result<LocalStageWorkspaceRebuild, Unprepared> {
    let step = creator.step.clone();
    let cancellation = cancellation.clone();
    let admitted = match pending.tree_copy() {
        Some((copy_root, _)) => {
            super::create::bind_tree_copy(admitted, &copy_root).map_err(Unprepared::Operational)?
        }
        None => admitted,
    };
    let (pending, rebuild) = blocking_operation(move || {
        let rebuild =
            pending.rebuild_stage_workspace(&admitted, &step, point.as_deref(), || {
                cancellation.interruption_requested()
            })?;
        Ok::<_, LocalRunDirectoryError>((pending, rebuild))
    })
    .await
    .map_err(|error| match error {
        BlockingOperationError::Operation(error) => Unprepared::Diagnosed(error),
        BlockingOperationError::WorkerUnavailable => {
            Unprepared::Failed("rebuild the stage workspace")
        }
    })?;
    let result = continuing.record_stage_workspace_rebuild(creator, rebuild);
    // A fallback replay can reopen these runs as soon as the result is recorded.
    drop(pending);
    Ok(result)
}

async fn prepare_stage_workspace_rebuild(
    parent: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    child: &ChildRunDirectory,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<(Box<PendingLocalContinuation>, AdmittedWorkflow)>, Unprepared> {
    let Some((mut pending, tree)) =
        open_recorded_replay_child(parent, admitted, child, output).await?
    else {
        return Ok(None);
    };
    let Some(from) = pending
        .select_completed_child_replay()
        .await
        .map_err(Unprepared::Diagnosed)?
    else {
        return Ok(None);
    };
    let child_admitted =
        admit_replay_child(&pending, admitted, &from, tree, cancellation, output).await?;
    Ok(Some((pending, child_admitted)))
}

async fn open_recorded_replay_child(
    parent: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    child: &ChildRunDirectory,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<(Box<PendingLocalContinuation>, ValidatedTree)>, Unprepared> {
    let refuse = |message| {
        Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, parent.run_directory())
                .render_continuation_refusal(
                    parent.run_directory(),
                    parent.prior_attempt_number(),
                    REFUSAL_CODE,
                    message,
                ),
        )
    };
    let Some(ValidatedStep::Workflow(step)) = admitted.workflow().definition.steps.get(&child.step)
    else {
        return Ok(None);
    };
    let record = parent
        .record()
        .map_err(Unprepared::Diagnosed)?
        .ok_or_else(|| refuse(REPLAY_UNOWNED))?;
    let expected = Expected {
        directory: child.directory.clone(),
        parent_directory: parent.run_directory().to_owned(),
        root: None,
        next_attempt: parent.prior_attempt_number().saturating_add(1),
        replay_control_source: parent.replay_control_source(),
        reason: ContinuationReasonV1::Resume,
        parent_run: record.id,
        step: child.step.clone(),
        item: child.item,
        workflow: step.workflow.clone(),
        tree: record.tree,
        tree_digest: parent.tree_copy().map(|(_, tree)| tree.digest().to_owned()),
        definition: record.definition,
        revision: record.revision,
    };
    match blocking_operation(move || open_replayed_child(&expected)).await {
        Ok(verified) => Ok(Some(verified)),
        Err(BlockingOperationError::Operation(refusal)) => {
            Err(rendered_refusal(*refusal, &refuse, output))
        }
        Err(BlockingOperationError::WorkerUnavailable) => {
            Err(Unprepared::Failed("verify the completed child run"))
        }
    }
}

async fn admit_replay_child(
    pending: &PendingLocalContinuation,
    parent: &AdmittedWorkflow,
    from: &[String],
    tree: ValidatedTree,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<AdmittedWorkflow, Unprepared> {
    admit_replay_child_in(
        pending,
        parent.execution().root(),
        Some(ChildLaunchEnvironment::from_parent(parent)),
        from,
        tree,
        cancellation,
        output,
    )
    .await
}

async fn admit_replay_child_in(
    pending: &PendingLocalContinuation,
    execution_root: &Path,
    environment: Option<ChildLaunchEnvironment>,
    from: &[String],
    tree: ValidatedTree,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<AdmittedWorkflow, Unprepared> {
    let workflow = pending.previous_definition();
    let candidate = ContinuationCandidate {
        inputs: pending.candidate_inputs(workflow),
        workflow,
        from,
        execution_root: execution_root.to_owned(),
        tree: Some(tree),
    };
    let (admitted, _) =
        match admit_continuation_in(pending, candidate, environment, cancellation, output).await {
            Ok(admitted) => admitted,
            Err(Unadmitted::Rejected(result)) => return Err(Unprepared::Rejected(result)),
            Err(Unadmitted::Failed(message)) => return Err(Unprepared::Failed(message)),
        };
    pending
        .validate_execution_root(&admitted)
        .map_err(Unprepared::Diagnosed)?;
    Ok(admitted)
}

pub(super) fn replays_wait(kind: WaitKind, reason: ContinuationReasonV1) -> bool {
    matches!(
        (kind, reason),
        (
            WaitKind::Repair | WaitKind::Host,
            ContinuationReasonV1::Retry
        ) | (WaitKind::Answer, ContinuationReasonV1::Resume)
    )
}

/// The child recovery of a continuation that a resolved wait starts at `target` with
/// `reason`: for a wait the root carries from a nested run, the continuation of that nested
/// run in place; for a `control.retry` of the run's own repair or host wait, or the host
/// condition resolving its host wait, the failed child's (`prepare`); otherwise none.
pub(super) async fn prepare_wait(
    repair: Repair<'_>,
    reason: ContinuationReasonV1,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    let wait = match repair.parent.wait() {
        Ok(wait) => wait,
        Err(error) => return Err(Unprepared::Diagnosed(error)),
    };
    match wait {
        Some(wait) if wait.is_carried() => {
            prepare_nested(repair, wait, reason, None, None, cancellation, output).await
        }
        Some(wait) if continues_in_place(wait.kind, reason) => {
            prepare(repair, reason, cancellation, output).await
        }
        _ => Ok(None),
    }
}

/// The nested run a verified carried wait continues: its run, locked, and the nested wait it
/// waits on.
struct VerifiedNested {
    pending: PendingLocalContinuation,
    wait: WaitRecord,
    tree: ValidatedTree,
}

/// Whether the child of `step`, read from the file the parent's tree copy holds for it, runs
/// an ordinary step in the execution root. A step that is not a `workflow` step, a parent
/// without a tree copy and a file that does not resolve all answer that it does, which keeps
/// the child bound to the root it ran in.
async fn child_uses_execution_root(
    parent: &PendingLocalContinuation,
    step: Option<&ValidatedStep>,
) -> Result<bool, Unprepared> {
    let (Some((copy_root, _)), Some(ValidatedStep::Workflow(step))) = (parent.tree_copy(), step)
    else {
        return Ok(true);
    };
    let file = copy_root.join(&step.workflow);
    match blocking_operation(move || {
        resolve_workflow_file(&copy_root, &file)
            .map(|child| child.definition.runs_steps_in_execution_root())
    })
    .await
    {
        Ok(uses_root) => Ok(uses_root),
        Err(BlockingOperationError::Operation(_)) => Ok(true),
        Err(BlockingOperationError::WorkerUnavailable) => {
            Err(Unprepared::Failed("resolve the failed child's workflow"))
        }
    }
}

/// The continuation of the nested run that entered the root's carried `wait`, or `None` for a
/// fresh nested run: a successor's imported wait, a target that is not the waiting step's
/// `workflow` step, or an explicitly different execution root without replay. Before the root's wait is
/// consumed, under the root's lock and then the nested run's, the wait's `payload.child` must
/// lie under the waiting element's nested run, which must name the root, the step and the
/// element, keep its tree copy and wait on the root wait's kind and `since` at the nested step;
/// anything else is refused, as for a failed child whose relationship to its wait does not
/// verify. The nested run's next attempt is admitted from the nested wait's `then` with `reason`.
/// Workspace replay selects the earlier nested stages needed to rebuild the execution root.
/// When a repair or host wait continues at the step that waited, its stage is adopted, continued
/// or started afresh as the run's own would be, with the nested run as its parent and the root's
/// resolving control, if any.
async fn prepare_nested(
    repair: Repair<'_>,
    wait: WaitRecord,
    reason: ContinuationReasonV1,
    root: Option<NestedRoot>,
    control: Option<ControlEvent>,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    let Repair {
        parent,
        admitted,
        target,
        explicit_root,
        replaying_workspace,
        starting_workspace_rebuilt,
        deferred_inputs,
    } = repair;
    let refuse = |message: &'static str| {
        Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, parent.run_directory())
                .render_continuation_refusal(
                    parent.run_directory(),
                    parent.prior_attempt_number(),
                    REFUSAL_CODE,
                    message,
                ),
        )
    };
    // A carried position starts at the run holding it. Older root-relative positions
    // cannot identify a child of this parent.
    if wait.step.first().and_then(serde_json::Value::as_str) != Some(wait.then.as_str()) {
        return Err(refuse(NESTED_UNOWNED));
    }
    if parent.imported_prior().is_some()
        || wait.then != target
        || (replaying_workspace && !replays_wait(wait.kind, reason))
    {
        return Ok(None);
    }
    let Some(ValidatedStep::Workflow(step)) = admitted.workflow().definition.steps.get(target)
    else {
        return Ok(None);
    };
    let execution_root = admitted.execution().root().to_owned();
    if explicit_root && !replaying_workspace && execution_root != parent.prior_execution_root() {
        return Ok(None);
    }
    let (directory, item, nested_step, child) = match wait_child(&wait) {
        WaitChild::Carried {
            locator,
            item,
            step,
            child,
        } => (
            parent.run_directory().join(locator),
            item,
            step,
            Some(child),
        ),
        // A wait without a child, a `stop` entered before the nested step started, names its
        // nested run by the element it waits at.
        WaitChild::Absent => match parent.nested_run_at_element(&wait) {
            Ok(Some((directory, item))) => {
                let Some(nested) = wait.nested_position() else {
                    return Err(refuse(NESTED_UNOWNED));
                };
                (directory, item, nested.to_vec(), None)
            }
            Ok(None) => return Err(refuse(NESTED_UNOWNED)),
            Err(error) => return Err(Unprepared::Diagnosed(error)),
        },
        WaitChild::Owned { .. } | WaitChild::Unowned => return Err(refuse(NESTED_UNOWNED)),
    };
    let record = match parent.record() {
        Ok(Some(record)) => record,
        Ok(None) => return Err(refuse(NESTED_UNOWNED)),
        Err(error) => return Err(Unprepared::Diagnosed(error)),
    };
    let control = if root.is_none() {
        parent
            .resolving_control(&wait)
            .map_err(Unprepared::Diagnosed)?
    } else {
        control
    };
    let mut nested_root = root.clone().unwrap_or_else(|| NestedRoot {
        directory: parent.run_directory().to_owned(),
        prefix: Vec::new(),
    });
    let prefix_len = wait.step.len() - nested_step.len();
    nested_root
        .prefix
        .extend_from_slice(&wait.step[..prefix_len]);
    let expected = Expected {
        directory,
        parent_directory: parent.run_directory().to_owned(),
        root,
        next_attempt: parent.prior_attempt_number().saturating_add(1),
        replay_control_source: parent.replay_control_source(),
        reason,
        parent_run: record.id,
        step: target.to_owned(),
        item,
        workflow: step.workflow.clone(),
        tree: record.tree,
        tree_digest: parent.tree_copy().map(|(_, tree)| tree.digest().to_owned()),
        definition: record.definition,
        revision: record.revision,
    };
    let carried = (wait, nested_step, child);
    let opened = blocking_operation(move || {
        let verified = open_waiting_nested(&expected, &carried)?;
        let controls = parent_controls(&expected).map_err(Refusal::Directory)?;
        Ok::<_, Box<Refusal>>((verified, controls))
    })
    .await;
    let (verified, controls) = match opened {
        Ok(opened) => opened,
        Err(BlockingOperationError::Operation(refusal)) => {
            return Err(rendered_refusal(*refusal, &refuse, output));
        }
        Err(BlockingOperationError::WorkerUnavailable) => {
            return Err(Unprepared::Failed("verify the waiting nested run"));
        }
    };
    let VerifiedNested {
        mut pending,
        wait: nested_wait,
        tree,
    } = *verified;
    let mut controls = controls.controls;
    let mapped = Mapped {
        parent,
        admitted,
        target,
        item,
        workflow: &step.workflow,
    };
    if !deferred_inputs {
        check_mapped_inputs(mapped, &pending, &mut controls, output, NESTED_UNOWNED)?;
    }
    // The nested run's next attempt starts at the nested wait's `then`, with the steps a
    // dataflow run's wait left unfinished, under its own definition and retained inputs,
    // launched from the root's admitted environment.
    let workflow = pending.previous_definition().clone();
    pending.follow_stage_wait(&nested_wait, &nested_wait.then);
    let from = pending.wait_restart(&nested_wait.then);
    let execution_root = parent
        .stage_execution_root(
            target,
            &execution_root,
            &workflow,
            !explicit_root && !replaying_workspace,
        )
        .map_err(Unprepared::Diagnosed)?
        .ok_or(Unprepared::RebuildRoot)?;
    if !replaying_workspace
        && pending.prior_execution_root() != execution_root
        && workflow.needs_incoming_workspace(parent.tree_copy().as_ref().map(|(p, _)| p.as_path()))
    {
        if explicit_root {
            return Ok(None);
        }
        return Err(refuse(NESTED_ROOT_CHANGED));
    }
    if replaying_workspace {
        if starting_workspace_rebuilt {
            pending.mark_starting_workspace_rebuilt();
        }
        pending
            .select_handover(&workflow, &from)
            .await
            .map_err(Unprepared::Diagnosed)?;
    }
    let candidate = ContinuationCandidate {
        inputs: pending.candidate_inputs(&workflow),
        workflow: &workflow,
        from: &from,
        execution_root,
        tree: Some(tree),
    };
    let environment = ChildLaunchEnvironment::from_parent(admitted);
    let (nested_admitted, _) =
        match admit_continuation_in(&pending, candidate, Some(environment), cancellation, output)
            .await
        {
            Ok(admitted) => admitted,
            Err(Unadmitted::Rejected(result)) => return Err(Unprepared::Rejected(result)),
            Err(Unadmitted::Failed(message)) => return Err(Unprepared::Failed(message)),
        };
    if let Err(error) = pending.validate_execution_root(&nested_admitted) {
        return Err(Unprepared::Diagnosed(error));
    }
    let mut stage_creator = if replaying_workspace {
        pending
            .stage_workspace_creator(nested_admitted.workflow(), &from)
            .map_err(Unprepared::Diagnosed)?
    } else {
        None
    };
    if stage_creator.is_some() {
        pending.mark_stage_workspace_rebuilt();
        pending
            .select_handover(&workflow, &from)
            .await
            .map_err(Unprepared::Diagnosed)?;
    }
    // A nested wait can itself carry another run's wait. A repair retry or host
    // resolution at the last level recovers the failed stage as the run's own would.
    let recoveries = loop {
        let stage = Repair {
            parent: &pending,
            admitted: &nested_admitted,
            target: &nested_wait.then,
            explicit_root,
            replaying_workspace,
            starting_workspace_rebuilt: pending.starting_workspace_rebuilt(),
            deferred_inputs: pending.effective_from_steps(&from) != from,
        };
        let primary = if nested_wait.is_carried() {
            Box::pin(prepare_nested(
                stage,
                nested_wait.clone(),
                reason,
                Some(nested_root.clone()),
                control.clone(),
                cancellation,
                output,
            ))
            .await?
        } else if continues_in_place(nested_wait.kind, reason) {
            let adopted = if replaying_workspace {
                None
            } else {
                super::resume::adopted_repair(
                    &pending,
                    &nested_wait.then,
                    &nested_wait,
                    control.clone(),
                )?
            };
            match adopted {
                Some(adopted) => {
                    if !super::create::is_runner_managed()
                        && adopts_separate_shared_root(
                            &pending,
                            &adopted,
                            nested_admitted.execution().root(),
                        )
                        .await?
                    {
                        return Err(Unprepared::UnavailableRoot);
                    }
                    Some(adopted)
                }
                None => {
                    prepare_stage(
                        stage,
                        reason,
                        Some(nested_root.clone()),
                        cancellation,
                        output,
                    )
                    .await?
                }
            }
        } else {
            None
        };
        let repair_target = (replaying_workspace
            && (nested_wait.is_carried() || continues_in_place(nested_wait.kind, reason)))
        .then_some(nested_wait.then.as_str());
        let replayed = if replaying_workspace {
            prepare_replay_visits(
                &pending,
                &nested_admitted,
                &from,
                repair_target,
                cancellation,
                output,
            )
            .await?
        } else {
            ChildReplayVisits::new()
        };
        let recoveries = ChildRecoveries { primary, replayed }.queue_waiting_child(repair_target);
        if let Some(creator) = stage_creator.take() {
            match rebuild_stage_workspace(
                &mut pending,
                &nested_admitted,
                creator,
                &from,
                &recoveries,
                cancellation,
                output,
            )
            .await?
            {
                (_, LocalStageWorkspaceRebuild::Rebuilt) => {}
                (_, LocalStageWorkspaceRebuild::Replay | LocalStageWorkspaceRebuild::NotRun) => {
                    drop(recoveries);
                    pending.clear_stage_workspace_rebuilt();
                    pending
                        .select_handover(&workflow, &from)
                        .await
                        .map_err(Unprepared::Diagnosed)?;
                    continue;
                }
                (_, LocalStageWorkspaceRebuild::Interrupted) => return Ok(None),
                (workspace, LocalStageWorkspaceRebuild::Refused(cause)) => {
                    let (code, message) = workspace_rebuild_refusal(
                        cause,
                        &format!("The workspace rebuild for `{workspace}`"),
                    );
                    let result =
                        continuation_output(output.0.clone(), output.1, parent.run_directory())
                            .render_continuation_refusal(
                                parent.run_directory(),
                                parent.prior_attempt_number(),
                                code,
                                &message,
                            );
                    return Err(Unprepared::Rejected(result));
                }
            }
        }
        break recoveries;
    };
    Ok(Some(ChildRecovery::Nested {
        step: target.to_owned(),
        item,
        continuation: Box::new(ChildContinuation {
            pending,
            workflow,
            admitted: nested_admitted,
            from,
            mode: ContinuationDefinitionMode::Inherited,
            reason,
            edge: None,
        }),
        recoveries: Box::new(recoveries),
        replay: replaying_workspace,
    }))
}

/// Prepare an abandoned child under its lock. A nested run carries a recorded wait or resumes
/// its running step or edge. A stage continues from its unfinished ordinary steps and inherits
/// the remaining results. Admission uses the parent's execution root and environment.
pub(super) async fn prepare_abandoned(
    recovery: ChildRecovery,
    parent: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    let ChildRecovery::Retry {
        step,
        item,
        directory,
    } = recovery
    else {
        return Ok(Some(recovery));
    };
    let refuse = |message: &'static str| {
        Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, parent.run_directory())
                .render_continuation_refusal(
                    parent.run_directory(),
                    parent.prior_attempt_number(),
                    REFUSAL_CODE,
                    message,
                ),
        )
    };
    let opened = directory.clone();
    let abandoned = match blocking_operation(move || open_abandoned_child(&opened)).await {
        Ok(abandoned) => abandoned,
        Err(BlockingOperationError::Operation(refusal)) => {
            return Err(rendered_refusal(*refusal, &refuse, output));
        }
        Err(BlockingOperationError::WorkerUnavailable) => {
            return Err(Unprepared::Failed("read the abandoned step's child run"));
        }
    };
    let continued = match abandoned {
        AbandonedChild::Exited => {
            let adopted = ChildRecovery::Adopt {
                step,
                item,
                directory,
                verified: None,
                replay: false,
            };
            if !super::create::is_runner_managed()
                && adopts_separate_shared_root(parent, &adopted, admitted.execution().root())
                    .await?
            {
                return Err(Unprepared::UnavailableRoot);
            }
            return Ok(Some(adopted));
        }
        AbandonedChild::Waiting(wait) => {
            return Ok(Some(ChildRecovery::Waiting {
                step,
                item,
                directory,
                wait,
            }));
        }
        AbandonedChild::Running(continued) => *continued,
    };
    let AbandonedContinuation {
        mut pending,
        tree,
        from,
        reason,
        edge,
        stage,
    } = continued;
    if edge.is_some() {
        pending.follow_stage_edge();
    } else {
        pending.continue_interrupted_visit();
    }
    let workflow = pending.previous_definition().clone();
    let candidate = ContinuationCandidate {
        inputs: pending.candidate_inputs(&workflow),
        workflow: &workflow,
        from: &from,
        execution_root: admitted.execution().root().to_owned(),
        tree: Some(tree),
    };
    let environment = ChildLaunchEnvironment::from_parent(admitted);
    let (child_admitted, _) =
        match admit_continuation_in(&pending, candidate, Some(environment), cancellation, output)
            .await
        {
            Ok(admitted) => admitted,
            Err(Unadmitted::Rejected(result)) => return Err(Unprepared::Rejected(result)),
            Err(Unadmitted::Failed(message)) => return Err(Unprepared::Failed(message)),
        };
    if let Err(error) = pending.validate_execution_root(&child_admitted) {
        return Err(Unprepared::Diagnosed(error));
    }
    let stage = match stage {
        Some(stage @ ChildRecovery::Retry { .. }) => {
            Box::pin(prepare_abandoned(
                stage,
                &pending,
                &child_admitted,
                cancellation,
                output,
            ))
            .await?
        }
        Some(adopted) => {
            if !super::create::is_runner_managed()
                && adopts_separate_shared_root(
                    &pending,
                    &adopted,
                    child_admitted.execution().root(),
                )
                .await?
            {
                return Err(Unprepared::UnavailableRoot);
            }
            Some(adopted)
        }
        None => None,
    };
    let nested = super::create::has_workflow_steps(&workflow);
    let continuation = Box::new(ChildContinuation {
        pending,
        workflow,
        admitted: child_admitted,
        from,
        mode: ContinuationDefinitionMode::Inherited,
        reason,
        edge,
    });
    Ok(Some(if nested {
        ChildRecovery::Nested {
            step,
            item,
            continuation,
            recoveries: Box::new(ChildRecoveries {
                primary: stage,
                ..ChildRecoveries::default()
            }),
            replay: false,
        }
    } else {
        ChildRecovery::Continue {
            step,
            item,
            continuation,
        }
    }))
}

/// The child's disposition read under its lock.
enum AbandonedChild {
    /// A child that settled since its parent inspected it.
    Exited,
    /// A nested run that reads `waiting` on this record.
    Waiting(Box<WaitRecord>),
    /// A child held for continuation.
    Running(Box<AbandonedContinuation>),
}

/// The locked child's tree and next entry, with the stage of a nested run when present.
struct AbandonedContinuation {
    pending: PendingLocalContinuation,
    tree: ValidatedTree,
    from: Vec<String>,
    reason: ContinuationReasonV1,
    edge: Option<ContinuationEdgeV1>,
    stage: Option<ChildRecovery>,
}

/// Acquire the child and quiesce its prior processes before its entry evidence is read.
fn open_abandoned_child(directory: &std::path::Path) -> Result<AbandonedChild, Box<Refusal>> {
    let pending = match acquire_local_continuation(directory) {
        Ok(LocalContinuationOpen::Acquired(pending)) => *pending,
        Ok(LocalContinuationOpen::Rejected(rejection)) => {
            return Err(Box::new(Refusal::Locked(rejection)));
        }
        Err(error) => return Err(Box::new(Refusal::Directory(error))),
    };
    let record = pending
        .record()
        .map_err(Refusal::Directory)?
        .ok_or(Refusal::Unowned(ABANDONED_CHANGED))?;
    let nested = super::create::has_workflow_steps(pending.previous_definition());
    match record.state {
        RunState::Waiting if nested => {
            let wait = pending
                .wait()
                .map_err(Refusal::Directory)?
                .ok_or(Refusal::Unowned(ABANDONED_CHANGED))?;
            return Ok(AbandonedChild::Waiting(Box::new(wait)));
        }
        RunState::Running | RunState::Waiting => {}
        RunState::Exited => return Ok(AbandonedChild::Exited),
    }
    let (from, reason, edge) = match pending.continued_edge() {
        Some(edge) => (
            vec![edge.target.clone()],
            ContinuationReasonV1::Edge,
            Some(ContinuationEdgeV1 {
                counted: false,
                ..edge.clone()
            }),
        ),
        None if !nested => (
            pending.abandoned_stage_restart(),
            ContinuationReasonV1::Resume,
            None,
        ),
        None => match pending.abandoned_steps().as_slice() {
            [step] => (vec![step.clone()], ContinuationReasonV1::Resume, None),
            _ => return Err(Box::new(Refusal::Unowned(NESTED_ABANDONED))),
        },
    };
    // As for the root's abandoned attempt, one level down: the running step's latest stage, from
    // the nested run's own `position`, is adopted when it exited and retried in place when it did
    // not; none runs afresh.
    let stage = match (nested, &edge, from.as_slice()) {
        (true, None, [step]) => {
            match dispatched_child_run(directory, step).map_err(Refusal::Directory)? {
                Some((directory, RunState::Exited, item)) => Some(ChildRecovery::Adopt {
                    step: step.clone(),
                    item,
                    directory,
                    verified: None,
                    replay: false,
                }),
                Some((directory, RunState::Running | RunState::Waiting, item)) => {
                    Some(ChildRecovery::Retry {
                        step: step.clone(),
                        item,
                        directory,
                    })
                }
                None => None,
            }
        }
        _ => None,
    };
    let tree = match pending.verify_tree_copy() {
        Some(Ok(tree)) => tree,
        Some(Err(mismatch)) => {
            return Err(Box::new(Refusal::TreeChanged {
                directory: directory.to_owned(),
                workflow_path: pending.previous_definition().source.workflow_path.clone(),
                mismatch,
            }));
        }
        None => return Err(Box::new(Refusal::Unowned(ABANDONED_CHANGED))),
    };
    Ok(AbandonedChild::Running(Box::new(AbandonedContinuation {
        pending,
        tree,
        from,
        reason,
        edge,
        stage,
    })))
}

/// Acquires the nested run `expected` names and verifies, under its lock, that it is the
/// root's own nested run of that step and element, in the same root and pinned tree, and that
/// it waits on `wait`'s kind and `since` at `nested` with the child the root's wait named.
fn open_waiting_nested(
    expected: &Expected,
    (wait, nested, child): &(WaitRecord, Vec<serde_json::Value>, Option<PathBuf>),
) -> Result<Box<VerifiedNested>, Box<Refusal>> {
    let pending = match acquire_local_continuation(&expected.directory) {
        Ok(LocalContinuationOpen::Acquired(pending)) => *pending,
        Ok(LocalContinuationOpen::Rejected(rejection)) => {
            return Err(Box::new(Refusal::Locked(rejection)));
        }
        Err(error) => return Err(Box::new(Refusal::Directory(error))),
    };
    let record = owned_child(&pending, expected, NESTED_UNOWNED)?;
    let nested_wait = pending
        .wait()
        .map_err(Refusal::Directory)?
        .filter(|nested_wait| {
            record.state == RunState::Waiting
                && nested_wait.kind == wait.kind
                && nested_wait.since == wait.since
                && nested_wait.step == *nested
                && child.as_ref().is_none_or(|child| {
                    nested_wait
                        .payload
                        .get("child")
                        .and_then(serde_json::Value::as_str)
                        == child.to_str()
                })
        })
        .ok_or(Refusal::Unowned(NESTED_UNOWNED))?;
    let tree = match pending.verify_tree_copy() {
        Some(Ok(tree)) => tree,
        Some(Err(mismatch)) => {
            return Err(Box::new(Refusal::TreeChanged {
                directory: expected.directory.clone(),
                workflow_path: pending.previous_definition().source.workflow_path.clone(),
                mismatch,
            }));
        }
        None => return Err(Box::new(Refusal::Unowned(NESTED_UNOWNED))),
    };
    Ok(Box::new(VerifiedNested {
        pending,
        wait: nested_wait,
        tree,
    }))
}

/// A refusal the blocking preflight returned, rendered for the command: an ownership refusal
/// through `refuse`, a lock, tree or resolution refusal for the run it names.
fn rendered_refusal(
    refusal: Refusal,
    refuse: &dyn Fn(&'static str) -> Unprepared,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Unprepared {
    match refusal {
        Refusal::Unowned(message) => refuse(message),
        Refusal::Locked(rejection) => Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, rejection.run_directory())
                .render_retry_rejection(&rejection),
        ),
        Refusal::TreeChanged {
            directory,
            workflow_path,
            mismatch,
        } => Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, &directory)
                .render_tree_copy_rejection(&workflow_path, &mismatch),
        ),
        Refusal::Unresolved {
            directory,
            attempt_number,
            failure,
        } => Unprepared::Rejected(
            continuation_output(output.0.clone(), output.1, &directory)
                .render_continuation_resolution_rejection(&directory, attempt_number, &failure),
        ),
        Refusal::Replacement => {
            Unprepared::Failed("prepare the control's agent-profile replacement")
        }
        Refusal::Directory(error) => Unprepared::Diagnosed(error),
    }
}

/// The child a parent's step maps a request for: the parent, its admitted workflow, the step
/// `target` at element `item` and the child workflow it names.
struct Mapped<'a> {
    parent: &'a PendingLocalContinuation,
    admitted: &'a AdmittedWorkflow,
    target: &'a str,
    item: Option<u64>,
    workflow: &'a str,
}

/// Refuses a continuation of the child `pending` holds unless the request the step would
/// map for it under `controls`, at its element, is its own workflow with the inputs its run
/// retained; another workflow is refused with `unowned`.
fn check_mapped_inputs(
    mapped: Mapped<'_>,
    pending: &PendingLocalContinuation,
    controls: &mut ControlContext,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
    unowned: &'static str,
) -> Result<(), Unprepared> {
    let Mapped {
        parent,
        admitted,
        target,
        item,
        workflow,
    } = mapped;
    if let Some(item) = item {
        controls.resume_item = Some((target.to_owned(), item));
    }
    let inputs = match parent.child_request_inputs(admitted, target, item, controls) {
        Ok(inputs) => inputs,
        Err(error) => return Err(Unprepared::Diagnosed(error)),
    };
    let checked = match inputs {
        Some(inputs) => retained_request(
            pending,
            &ChildRunRequest {
                step: target.to_owned(),
                workflow: workflow.to_owned(),
                inputs,
                item,
            },
        ),
        None => Err(INPUTS_UNSATISFIED.to_owned()),
    };
    let Err(code) = checked else {
        return Ok(());
    };
    let message = if code == INPUTS_UNSATISFIED {
        INPUTS_CHANGED
    } else {
        unowned
    };
    let code = if code == INPUTS_UNSATISFIED {
        INPUTS_UNSATISFIED
    } else {
        REFUSAL_CODE
    };
    Err(Unprepared::Rejected(
        continuation_output(output.0.clone(), output.1, parent.run_directory())
            .render_continuation_refusal(
                parent.run_directory(),
                parent.prior_attempt_number(),
                code,
                message,
            ),
    ))
}

/// Reads the child `expected` names without its lock to choose between a fresh stage and a
/// continuation, then acquires it and verifies, under the lock, that it is the parent's own
/// failed child of that step and element, in its pinned tree.
fn open_failed_child(expected: &Expected) -> Result<Opened, Box<Refusal>> {
    match latest_attempt_failed(&expected.directory) {
        Ok(true) => {}
        Ok(false) => return Ok(Opened::Fresh),
        Err(_) => return Err(Box::new(Refusal::Unowned(UNOWNED))),
    }
    let pending = match acquire_local_continuation(&expected.directory) {
        Ok(LocalContinuationOpen::Acquired(pending)) => *pending,
        Ok(LocalContinuationOpen::Rejected(rejection)) => {
            return Err(Box::new(Refusal::Locked(rejection)));
        }
        Err(error) => return Err(Box::new(Refusal::Directory(error))),
    };
    owned_child(&pending, expected, UNOWNED)?;
    let from = match pending.failed_attempt_restart() {
        FailedAttemptRestart::Steps(from) => from,
        FailedAttemptRestart::NotFailed => return Err(Box::new(Refusal::Unowned(CHANGED))),
        FailedAttemptRestart::FinalizerOnly => {
            return Err(Box::new(Refusal::Unowned(FINALIZER_ONLY)));
        }
    };
    let tree = verified_tree(&pending, expected, UNOWNED)?;
    let controls = parent_controls(expected).map_err(Refusal::Directory)?;
    let (workflow, mode) = child_definition(&pending, expected, controls.replacement)?;
    Ok(Opened::Child(Box::new(Verified {
        pending,
        controls: controls.controls,
        tree,
        from,
        workflow,
        mode,
    })))
}

fn open_replayed_child(
    expected: &Expected,
) -> Result<(Box<PendingLocalContinuation>, ValidatedTree), Box<Refusal>> {
    let pending =
        match PendingLocalContinuation::acquire_completed_child_replay(&expected.directory) {
            Ok(LocalContinuationOpen::Acquired(pending)) => pending,
            Ok(LocalContinuationOpen::Rejected(rejection)) => {
                return Err(Box::new(Refusal::Locked(rejection)));
            }
            Err(error) => return Err(Box::new(Refusal::Directory(error))),
        };
    owned_child(&pending, expected, REPLAY_UNOWNED)?;
    let tree = verified_tree(&pending, expected, REPLAY_UNOWNED)?;
    Ok((pending, tree))
}

fn verified_tree(
    pending: &PendingLocalContinuation,
    expected: &Expected,
    unowned: &'static str,
) -> Result<ValidatedTree, Box<Refusal>> {
    match pending.verify_tree_copy() {
        Some(Ok(tree)) => Ok(tree),
        Some(Err(mismatch)) => Err(Box::new(Refusal::TreeChanged {
            directory: expected.directory.clone(),
            workflow_path: pending.previous_definition().source.workflow_path.clone(),
            mismatch,
        })),
        None => Err(Box::new(Refusal::Unowned(unowned))),
    }
}

/// Refuses with `unowned` unless the run `pending` holds is the child `expected` names: in
/// that directory, naming the parent run, step and element, with the parent's child workflow,
/// pinned tree, definition and revision and the parent's tree copy. It returns the child's
/// record.
fn owned_child(
    pending: &PendingLocalContinuation,
    expected: &Expected,
    unowned: &'static str,
) -> Result<useful_execution::WorkflowRunRecord, Box<Refusal>> {
    if pending.run_directory() != expected.directory {
        return Err(Box::new(Refusal::Unowned(unowned)));
    }
    let record = pending
        .record()
        .map_err(Refusal::Directory)?
        .ok_or(Refusal::Unowned(unowned))?;
    let owned = record.parent.as_ref().is_some_and(|parent| {
        parent.run == expected.parent_run
            && parent.step == expected.step
            && parent.item == expected.item
    }) && record.workflow == expected.workflow
        && record.tree == expected.tree
        && record.definition == expected.definition
        && record.revision == expected.revision
        && pending.tree_copy().map(|(_, tree)| tree.digest()) == expected.tree_digest.as_deref();
    if owned {
        Ok(record)
    } else {
        Err(Box::new(Refusal::Unowned(unowned)))
    }
}

/// The controls the parent's next attempt starts with, with the continuation's reason: its
/// own or, for a nested parent, its root's.
fn parent_controls(expected: &Expected) -> Result<AttemptControls, LocalRunDirectoryError> {
    let reason = Some(expected.reason);
    match &expected.root {
        None => attempt_controls(
            &expected.parent_directory,
            expected.next_attempt,
            reason,
            expected.replay_control_source.as_ref(),
        ),
        Some(root) => AttemptControls::nested(
            &root.directory,
            &expected.parent_directory,
            expected.next_attempt,
            &root.prefix,
            reason,
            expected.replay_control_source.as_ref(),
        ),
    }
}

/// The definition the child's continuation runs under: its prior attempt's, or that file
/// resolved again with the agent-profile replacement a `control.retry` names for the
/// step, which a changed definition retains as the attempt's own.
fn child_definition(
    pending: &PendingLocalContinuation,
    expected: &Expected,
    replacement: Option<(String, serde_json::Value)>,
) -> Result<(ResolvedWorkflow, ContinuationDefinitionMode), Box<Refusal>> {
    let previous = pending.previous_definition();
    let replacement = replacement.filter(|(step, _)| *step == expected.step);
    let Some((_, profiles)) = replacement else {
        return Ok((previous.clone(), ContinuationDefinitionMode::Inherited));
    };
    let document =
        super::create::control_replacement_document(profiles).map_err(|_| Refusal::Replacement)?;
    let root = &previous.source.source_root;
    let resolved = resolve_workflow_file_with_agent_profiles(
        root,
        &root.join(&previous.source.workflow_path),
        Some(&document),
    )
    .map_err(|failure| Refusal::Unresolved {
        directory: expected.directory.clone(),
        attempt_number: pending.prior_attempt_number(),
        failure,
    })?;
    let replacement_digest = |workflow: &ResolvedWorkflow| {
        workflow
            .agent_profile_replacement
            .as_ref()
            .map(|replacement| replacement.digest.clone())
    };
    if resolved.content_digest == previous.content_digest
        && replacement_digest(&resolved) == replacement_digest(previous)
    {
        Ok((previous.clone(), ContinuationDefinitionMode::Inherited))
    } else {
        Ok((resolved, ContinuationDefinitionMode::Replaced))
    }
}

/// Whether `request` is for the child `pending` holds: its own workflow, and mapped inputs
/// that, completed as admission completes omitted optional inputs, are its retained
/// inputs. A mismatch is the child's rejection code.
pub(super) fn retained_request(
    pending: &PendingLocalContinuation,
    request: &ChildRunRequest,
) -> Result<(), String> {
    let recorded = pending
        .record()
        .ok()
        .flatten()
        .map(|record| record.workflow);
    if recorded.as_deref() != Some(request.workflow.as_str()) {
        return Err(REFUSAL_CODE.to_owned());
    }
    let supplied = super::create::child_request_inputs(request)?;
    let (initial, retained) = pending.root_specification();
    if completed_inputs_match(initial, supplied, retained) {
        Ok(())
    } else {
        Err(INPUTS_UNSATISFIED.to_owned())
    }
}

pub(super) fn replay_matches_request(
    continuation: &ChildContinuation,
    request: &ChildRunRequest,
) -> bool {
    retained_request(&continuation.pending, request).is_ok()
}

/// Begins the next attempt of the child `continuation` holds for the step's dispatched
/// `request`, with its reason, `retry` or `host` for a failed stage and `retry`, `host` or
/// `resume` for a nested run, and its continuation context bound. The request must be for
/// the child's own workflow with the mapped inputs its run retained; otherwise nothing is
/// written and the refusal is the child's rejection code. The attempt observes the step's
/// `cancellation`.
pub(super) fn begin(
    continuation: ChildContinuation,
    workspace: useful_execution::ChildWorkspace,
    request: &ChildRunRequest,
    cancellation: CancellationSource,
) -> Result<(ResolvedWorkflow, AdmittedWorkflow, LocalAttemptOwner), String> {
    let ChildContinuation {
        pending,
        workflow,
        admitted,
        from,
        mode,
        reason,
        edge,
    } = continuation;
    // The preflight checked the same request; under the lock held since, it is checked again.
    retained_request(&pending, request)?;
    let admitted = admitted
        .with_child_workspace(workspace)
        .with_cancellation_source(cancellation);
    pending
        .validate_execution_root(&admitted)
        .map_err(|_| "working_directory_unavailable".to_owned())?;
    let owned = pending
        .begin(&admitted, from, mode, reason, edge)
        .map_err(|_| "child_continuation_unavailable".to_owned())?;
    let admitted = owned
        .bind_continuation_context(admitted)
        .map_err(|_| "child_continuation_unavailable".to_owned())?;
    Ok((workflow, admitted, owned))
}
