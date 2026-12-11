use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;
use useful_execution::{
    AdmittedWorkflow, CONTROL_WITHDRAW, CancellationSource, ContinuationDefinitionMode,
    ContinuationEdgeV1, ContinuationReasonV1, ContinuationWorkspaceRebuildOutcomeV1, ControlsLock,
    LocalAttemptOwner, LocalContinuationOpen, LocalRetryBeginError, LocalRunDirectoryError,
    LocalStageWorkspaceRebuild, LocalWorkspaceRebuild, PendingLocalContinuation, ResolvedBy,
    ResolvedInputs, ResolvedWorkflow, RetainedWorkspace, RunState, UntestedHarnessAdvisory,
    ValidatedTree, WITHDRAWN_OUTCOME, WaitInspection, WaitKind, WaitProbe, WaitRecord,
    WorkflowRunOutput, WorkflowRunPresentationResult, WorkspaceRebuildRefusal,
    acquire_local_continuation_bridged, admit_local_continuation_workflow, await_begin_gate,
    dispatched_child_run, inspect_wait, normalize_terminal_path, normalize_terminal_scalar,
    positioned_element, read_local_run_status, resolve_workflow_file_with_agent_profiles,
    superseded_rejection_message,
};

use super::child_recovery::Unprepared;
use super::cloud_api::RunWaitArgs;
use super::create::{
    ChildLaunchEnvironment, ChildRecoveries, ChildRecovery, ChildReplayVisits, ExecutionLeaf,
};
use super::target::{Found, RunArg};
use crate::cli::context::OrgArgs;
use crate::cli::{HttpOptions, PrincipalAuthenticationArgs};
use crate::exit_code::ExitCode;

pub(super) const ABOUT: &str = "Continue a run from where it stands, rerunning nothing";
pub(super) const AFTER_HELP: &str = "RUN is a run directory, a run ID or a subject. An ID or a subject is looked up under the useful home and, when the home holds no such run, in Cloud in the organization in effect.

A run under the home continues once a control resolves its wait, and otherwise the command reports the wait unchanged; a run whose process died continues from the step it was running, and one whose latest attempt chained continues from the edge it took. An ended run is not resumed: the command refuses it, naming the commands that apply, useful workflow run retry among them unless the run succeeded.

For a Cloud run the command asks Cloud to continue the run under its own definition from where its record stands, and reports the request. It takes no --workflow or --execution-root.";

const COMMAND: &str = "useful workflow run resume";
const RETRY_COMMAND: &str = "useful workflow run retry";
const UPGRADE_COMMAND: &str = "useful workflow run upgrade";
const EXECUTION_ROOT_UNAVAILABLE: &str = "continuation_execution_root_unavailable";
const EXECUTION_ROOT_REMEDY: &str = "The required workspace is missing. Continue with --execution-root NEW --handover and supply the original starting files in NEW.";
const INHERITED_WORKSPACE_REMEDY: &str =
    "Hand over the parent run to rebuild the child's starting workspace.";
const WORKSPACE_REBUILD_HOST_FAILED: &str = "continuation_workspace_rebuild_host_failed";
const WORKSPACE_REBUILD_CREDENTIAL_UNMET: &str = "continuation_workspace_rebuild_credential_unmet";

pub(super) fn workspace_rebuild_refusal(
    cause: WorkspaceRebuildRefusal,
    subject: &str,
) -> (&'static str, String) {
    match cause {
        WorkspaceRebuildRefusal::HostFailure { exit_code } => (
            WORKSPACE_REBUILD_HOST_FAILED,
            format!(
                "{subject} reported a host failure (exit {exit_code}). Correct the host problem, then continue the run again."
            ),
        ),
        WorkspaceRebuildRefusal::CredentialUnmet { provider, reason } => {
            let problem = if reason.is_some() {
                "could not obtain"
            } else {
                "received no answer for"
            };
            (
                WORKSPACE_REBUILD_CREDENTIAL_UNMET,
                format!(
                    "{subject} {problem} the required `{provider}` credential. Repair the credential, then continue the run again.",
                    provider = provider.as_str(),
                ),
            )
        }
    }
}

/// The command a continuation's own documents name.
pub(super) fn command_name(leaf: ExecutionLeaf) -> &'static str {
    match leaf {
        ExecutionLeaf::Retry => RETRY_COMMAND,
        ExecutionLeaf::Restart | ExecutionLeaf::Upgrade => UPGRADE_COMMAND,
        ExecutionLeaf::Control(control) => control.command(),
        ExecutionLeaf::Run | ExecutionLeaf::Resume => COMMAND,
    }
}

/// The output a refused continuation of the run at `run_directory` is reported on: as
/// `useful workflow run resume` reports it, under `retry`'s, `upgrade`'s or the
/// continuing control command's name for those.
pub(super) fn continuation_output(
    config: useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
    run_directory: &Path,
) -> WorkflowRunOutput<io::Stdout, io::Stderr> {
    let output = WorkflowRunOutput::new(config, io::stdout(), io::stderr());
    match leaf {
        ExecutionLeaf::Restart | ExecutionLeaf::Upgrade => output.for_upgrade(run_directory),
        ExecutionLeaf::Control(control) => output.for_control(control, run_directory),
        ExecutionLeaf::Retry => output.for_retry_continuation(run_directory),
        ExecutionLeaf::Run | ExecutionLeaf::Resume => output.for_resume(run_directory),
    }
}

/// What the blocking closure that begins a continuation's or a retry's attempt hands back: the
/// attempt it began, or the pending value it did not begin because a withdrawal is unhonored
/// over the run, with the controls lock already dropped.
pub(super) enum Begun<P> {
    Owned(Box<LocalAttemptOwner>),
    Withdrawn(Box<P>),
}

/// The attempt that replayed a wait and the continuation selected by its resolution.
pub(super) struct ReplayedWait {
    pub(super) attempt_number: u64,
    pub(super) target: String,
    pub(super) reason: ContinuationReasonV1,
}

/// What the continuation starts from.
enum Selection {
    /// `--from`, as named.
    Explicit(Vec<String>),
    /// A wait a control resolved: continue at `target` once the run still waits on the wait
    /// whose identity is `wait`.
    Wait {
        wait: String,
        target: String,
        reason: ContinuationReasonV1,
        kind: WaitKind,
        carried: bool,
    },
    /// A wait a `control.withdraw` resolved.
    Withdraw { wait: String },
    /// A backward or limited edge the prior attempt took: continue at its target once the
    /// run's latest attempt still ended `continued` on it.
    Edge(ContinuationEdgeV1),
    /// A settled root wait whose recorded resolution can be replayed without probing a wait.
    ReplayedWait(ReplayedWait),
    /// A run whose process died while it ran.
    Abandoned,
    /// An ended run `retry` continues with neither `--from` nor `--all`: from the stage it
    /// stood at, read under the continuation's lock.
    Ended,
}

impl Selection {
    fn replay_wait_target(&self) -> Option<&str> {
        match self {
            Self::Wait {
                target,
                reason,
                kind,
                carried,
                ..
            } if (*kind != WaitKind::Answer || *carried)
                && super::child_recovery::replays_wait(*kind, *reason) =>
            {
                Some(target)
            }
            _ => None,
        }
    }
}

/// The documents of a resume that creates no attempt.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnattemptedDocument<'a> {
    schema_version: u8,
    command: &'static str,
    outcome: &'static str,
    exit_status: u8,
    run_directory: &'a str,
    attempt_number: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    wait: Option<&'a WaitRecord>,
}

#[derive(Debug, Args)]
pub(super) struct Command {
    #[command(flatten)]
    run: RunArg,
    #[arg(
        long,
        value_name = "FILE",
        help = "Replacement workflow file within the run's original source root, for a run under the useful home"
    )]
    workflow: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Existing execution root, for a run under the useful home; defaults to the previous attempt's root"
    )]
    execution_root: Option<PathBuf>,

    #[arg(
        long,
        requires = "execution_root",
        help = "Continue without the files earlier attempts left in the previous execution root"
    )]
    handover: bool,
    #[command(flatten)]
    org: OrgArgs,
    #[command(flatten)]
    presentation: super::PresentationOptions,
    #[command(flatten)]
    authentication: PrincipalAuthenticationArgs,
    #[command(flatten)]
    http: HttpOptions,
}

impl Command {
    /// Finds the run and continues it: a run under the home as `continue_run` continues it
    /// without `--from`, and a Cloud run through the continuation request naming no step,
    /// for which `--workflow`, `--execution-root` and `--handover` are usage errors, exit 2.
    pub(super) fn execute(self) -> super::super::super::CommandResult {
        let found = match super::control::find(
            COMMAND,
            &self.run,
            &self.org,
            &self.authentication,
            &self.http,
            self.presentation.output.json,
        ) {
            Ok(found) => found,
            Err(result) => return result,
        };
        let run_directory = match found {
            Found::Home(run_directory) => run_directory,
            Found::Cloud(run) => {
                if let Some(option) = [
                    self.handover.then_some("--handover"),
                    self.workflow.as_ref().map(|_| "--workflow"),
                    self.execution_root.as_ref().map(|_| "--execution-root"),
                ]
                .into_iter()
                .flatten()
                .next()
                {
                    return Err(super::super::super::CommandFailure::with_exit_code(
                        anyhow::anyhow!(
                            "{option} applies to a run under the useful home, and RUN names a Cloud run\n\n\
                             Leave out {option}: the Cloud run continues under its own definition."
                        ),
                        ExitCode::UsageError,
                    ));
                }
                let json = self.presentation.output.json;
                return super::cloud::CloudRun::found(
                    *run,
                    self.authentication,
                    self.http,
                    json,
                    false,
                )
                .continue_from(
                    COMMAND,
                    Vec::new(),
                    None,
                    RunWaitArgs {
                        wait: false,
                        timeout: None,
                    },
                );
            }
        };
        let config = super::create::presentation_config(&self.presentation);
        super::create::execute_with_runtime("start local workflow continuation runtime", async {
            let cancellation = CancellationSource::new();
            let signal_task = super::create::start_signal_observation(
                cancellation.clone(),
                super::create::UnixSignals::new()?,
            );
            continue_run(
                Continuation {
                    run_directory,
                    from_steps: Vec::new(),
                    workflow: self.workflow,
                    execution_root: self.execution_root,
                    handover: self.handover,
                    leaf: ExecutionLeaf::Resume,
                    edge: None,
                    bridge: None,
                },
                config,
                cancellation,
                signal_task,
            )
            .await
        })
    }
}

/// What a continuation continues: the run, `--from`, `--workflow` and `--execution-root`, and
/// the leaf whose command its documents name. `edge` is the backward or limited edge the
/// attempt that just ended `continued` took, which the attempt loop continues from without
/// probing the run, and `bridge` the run's controls lock that attempt took before it released
/// the run lock, held until this continuation tried the run lock again; a command's own
/// continuation carries none.
pub(super) struct Continuation {
    pub(super) run_directory: PathBuf,
    pub(super) from_steps: Vec<String>,
    pub(super) workflow: Option<PathBuf>,
    pub(super) execution_root: Option<PathBuf>,
    pub(super) handover: bool,
    pub(super) leaf: ExecutionLeaf,
    pub(super) edge: Option<ContinuationEdgeV1>,
    pub(super) bridge: Option<ControlsLock>,
}

/// Continues the run as `useful workflow run resume` does: without `from_steps`, from the wait
/// a control resolves, the step an abandoned attempt was running or the target of the edge a
/// `continued` attempt took, reporting a held wait unchanged, and for `retry` from the stage an
/// ended run stood at; with them, from the steps `retry --from` names. `useful workflow run
/// retry` on a repair wait continues through here once it recorded its control, and the attempt
/// loop continues from an edge or replayed wait, so every command chains.
pub(super) async fn continue_run(
    continuation: Continuation,
    config: useful_execution::PresentationConfig,
    cancellation: CancellationSource,
    signal_task: super::create::SignalObservation,
) -> super::super::super::CommandResult {
    continue_selected_run(
        continuation,
        config,
        cancellation,
        signal_task,
        None,
        ChildRecoveries::default(),
    )
    .await
}

pub(super) async fn continue_selected_run(
    continuation: Continuation,
    config: useful_execution::PresentationConfig,
    cancellation: CancellationSource,
    signal_task: super::create::SignalObservation,
    replayed_wait: Option<ReplayedWait>,
    remaining_recoveries: ChildRecoveries,
) -> super::super::super::CommandResult {
    let Continuation {
        run_directory,
        from_steps,
        workflow: replacement_workflow,
        execution_root,
        handover,
        leaf,
        edge,
        bridge,
    } = continuation;
    // A signal reads the run's control journal.
    let _journal = signal_task.watch(&run_directory);
    // A successor whose move did not finish is settled before anything else; an edge
    // continuation chains inside the process that already settled it.
    if edge.is_none() && replayed_wait.is_none() {
        let lineage_directory = run_directory.clone();
        match super::create::blocking_operation(move || {
            super::successor::reconcile(&lineage_directory)
        })
        .await
        {
            Ok(super::successor::Lineage::Settled | super::successor::Lineage::Superseded) => {}
            Ok(super::successor::Lineage::Abandoned { attempt_number, .. }) => {
                signal_task.abort();
                return super::create::rejection_exit(
                    continuation_output(config, leaf, &run_directory).render_continuation_refusal(
                        &run_directory,
                        attempt_number,
                        super::successor::ABANDONED_CODE,
                        super::successor::ABANDONED_MESSAGE,
                    ),
                );
            }
            Ok(super::successor::Lineage::PredecessorLocked) => {
                signal_task.abort();
                let attempt_number = read_local_run_status(&run_directory)
                    .map(|snapshot| snapshot.current_attempt_number)
                    .unwrap_or_default();
                return super::create::rejection_exit(
                    continuation_output(config, leaf, &run_directory).render_continuation_refusal(
                        &run_directory,
                        attempt_number,
                        super::successor::PREDECESSOR_LOCKED_CODE,
                        super::successor::PREDECESSOR_LOCKED_MESSAGE,
                    ),
                );
            }
            Err(super::create::BlockingOperationError::Operation(error)) => {
                signal_task.abort();
                return Err(error.into());
            }
            Err(super::create::BlockingOperationError::WorkerUnavailable) => {
                signal_task.abort();
                return Err(anyhow::anyhow!("reconcile the run's predecessor").into());
            }
        }
    }
    let selection = if let Some(replayed_wait) = replayed_wait {
        Selection::ReplayedWait(replayed_wait)
    } else if let Some(edge) = edge {
        Selection::Edge(edge)
    } else if from_steps.is_empty() {
        match probe(config.clone(), &run_directory, leaf).await {
            Ok(Probed::Continue(selection)) => selection,
            Ok(Probed::Finished(result)) => {
                signal_task.abort();
                return result;
            }
            Err(error) => {
                signal_task.abort();
                return Err(error);
            }
        }
    } else {
        Selection::Explicit(from_steps)
    };
    let requested = run_directory.clone();
    let opened = tokio::task::spawn_blocking(move || {
        // The bridge a chaining attempt carried is dropped once the run lock was tried, and on
        // every return before; the chained `begin` takes no controls lock.
        super::control::acquire_local_run(&requested, |requested| {
            acquire_local_continuation_bridged(requested, bridge)
        })
    })
    .await;
    let pending = match opened {
        Ok(Ok(LocalContinuationOpen::Acquired(pending))) => *pending,
        Ok(Ok(LocalContinuationOpen::Rejected(rejection))) => {
            signal_task.abort();
            return super::create::rejection_exit(
                continuation_output(config, leaf, rejection.run_directory())
                    .render_retry_rejection(&rejection),
            );
        }
        Ok(Err(error)) => {
            signal_task.abort();
            return error.report(
                command_name(leaf),
                &run_directory,
                config.mode() == useful_execution::PresentationMode::Json,
            );
        }
        Err(error) => {
            signal_task.abort();
            return Err(anyhow::Error::new(error).into());
        }
    };
    let selection = match selection {
        Selection::Abandoned => match pending.replayed_wait() {
            Ok(Some((target, reason))) => Selection::ReplayedWait(ReplayedWait {
                attempt_number: pending.prior_attempt_number(),
                target,
                reason,
            }),
            Ok(None) => Selection::Abandoned,
            Err(error) => return fail_with_error(pending, &signal_task, error.into()),
        },
        Selection::ReplayedWait(replayed) => {
            let current = match pending.replayed_wait() {
                Ok(current) => current,
                Err(error) => return diagnose_continuation(pending, &signal_task, error),
            };
            if pending.prior_attempt_number() != replayed.attempt_number
                || !current.is_some_and(|(target, reason)| {
                    target == replayed.target && reason == replayed.reason
                })
            {
                let result = refusal(
                    &config,
                    leaf,
                    &pending,
                    "wait_changed",
                    "The run's latest attempt changed while the command inspected it; run the command again.",
                );
                return reject_continuation(pending, &signal_task, result);
            }
            Selection::ReplayedWait(replayed)
        }
        selection => selection,
    };
    let chained = matches!(selection, Selection::Edge(_) | Selection::ReplayedWait(_));
    // A withdrawal no process honored over the run's open latest attempt ends the run `withdrawn`
    // without another attempt, as `cancel` of the waiting run would, whatever the continuation
    // starts from; settling the attempt for one would spend it. An edge continuation begins the
    // chained attempt, which honors it at its first step boundary.
    if !chained && matches!(pending.withdrawal_unhonored(), Ok(true)) {
        return end_continuation_withdrawn(pending, &signal_task, &config, leaf, |pending| {
            pending.end_running(WITHDRAWN_OUTCOME)
        })
        .await;
    }
    // The probe ran without the lock: the wait it evaluated must still be the run's. The reason
    // is the command's intent; `begin` records `restart` for any run-definition continuation,
    // including a `retry --from` that finishes an interrupted `upgrade --from`.
    let (from, reason) = match &selection {
        Selection::Explicit(from) if leaf == ExecutionLeaf::Restart => {
            (from.clone(), ContinuationReasonV1::Restart)
        }
        Selection::Explicit(from) => (from.clone(), ContinuationReasonV1::Resume),
        Selection::Wait { wait, .. } | Selection::Withdraw { wait }
            if !still_waits(&pending, wait) =>
        {
            let result = refusal(
                &config,
                leaf,
                &pending,
                "wait_changed",
                "The run's wait changed while the command inspected it; run the command again.",
            );
            return reject_continuation(pending, &signal_task, result);
        }
        Selection::Withdraw { .. } => {
            return end_continuation_withdrawn(
                pending,
                &signal_task,
                &config,
                leaf,
                PendingLocalContinuation::withdraw,
            )
            .await;
        }
        Selection::Wait { target, reason, .. } => (pending.wait_restart(target), *reason),
        Selection::Edge(edge) if !still_continues(&pending, edge) => {
            let result = refusal(
                &config,
                leaf,
                &pending,
                "wait_changed",
                "The run's latest attempt changed while the command inspected it; run the command again.",
            );
            return reject_continuation(pending, &signal_task, result);
        }
        Selection::Edge(edge) => (vec![edge.target.clone()], ContinuationReasonV1::Edge),
        Selection::ReplayedWait(replayed) => (vec![replayed.target.clone()], replayed.reason),
        Selection::Abandoned => match pending.abandoned_steps().as_slice() {
            [step] => (vec![step.clone()], ContinuationReasonV1::Resume),
            _ => {
                let result = refusal(
                    &config,
                    leaf,
                    &pending,
                    "continuation_definition_invalid",
                    "The abandoned attempt left no single running step to continue from; rerun it from a step with useful workflow run retry RUN --from STEP.",
                );
                return reject_continuation(pending, &signal_task, result);
            }
        },
        // An ended run continues from the stage it stood at.
        Selection::Ended => {
            let steps = pending.ended_attempt_restart();
            if steps.is_empty() {
                let result = refusal(
                    &config,
                    leaf,
                    &pending,
                    "continuation_step_required",
                    "The run names no stage it stood at; name the steps to rerun with --from STEP, or rerun every step with --all.",
                );
                return reject_continuation(pending, &signal_task, result);
            }
            (steps, ContinuationReasonV1::Resume)
        }
    };
    // A run admitted from a tree continues only from an unchanged copy.
    let check_inherited_workspace = handover || execution_root.is_none();
    let (mut pending, verified, inherited_workspace) =
        match tokio::task::spawn_blocking(move || {
            let verified = pending.verify_tree_copy();
            let inherited_workspace = if check_inherited_workspace {
                pending.inherited_workspace(handover)
            } else {
                Ok(None)
            };
            (pending, verified, inherited_workspace)
        })
        .await
        {
            Ok(verified) => verified,
            Err(_) => {
                signal_task.abort();
                return Err(anyhow::anyhow!("verify local workflow tree copy").into());
            }
        };
    if chained {
        pending.follow_stage_edge();
    } else if matches!(selection, Selection::Abandoned) {
        pending.continue_interrupted_visit();
    } else if let Selection::Wait { target, .. } = &selection {
        match pending.wait() {
            Ok(Some(wait)) => pending.follow_stage_wait(&wait, target),
            Ok(None) => return fail_continuation(pending, &signal_task, "read the resolved wait"),
            Err(error) => return diagnose_continuation(pending, &signal_task, error),
        }
    }
    let tree = match verified {
        None => None,
        Some(Ok(tree)) => Some(tree),
        Some(Err(mismatch)) => {
            let result = continuation_output(config, leaf, pending.run_directory())
                .render_tree_copy_rejection(
                    &pending.previous_definition().source.workflow_path,
                    &mismatch,
                );
            return reject_continuation(pending, &signal_task, result);
        }
    };
    let inherited_workspace = match inherited_workspace {
        Ok(workspace) => workspace,
        Err(error) => return diagnose_continuation(pending, &signal_task, error),
    };
    let tree_copy = pending.tree_copy().map(|(copy_root, _)| copy_root);
    let original_root = pending.previous_definition().source.source_root.clone();
    // A successor's first own attempt runs under the successor's own definition, the
    // run's, rather than the imported prior attempt's.
    let run_definition = replacement_workflow.is_none() && pending.imported_prior().is_some();
    let workflow = if let Some(path) = &replacement_workflow {
        let root = original_root.clone();
        let selected = path.clone();
        // A continuation inherits the run's retained replacement, even under a
        // replaced definition (Local Workflow Run CLI section 3.6.5).
        let replacement = pending
            .previous_definition()
            .agent_profile_replacement
            .as_ref()
            .map(|replacement| replacement.document.clone());
        match super::create::blocking_operation(move || {
            resolve_workflow_file_with_agent_profiles(&root, &selected, replacement.as_ref())
        })
        .await
        {
            Ok(workflow) => workflow,
            Err(super::create::BlockingOperationError::Operation(failure)) => {
                let result = continuation_output(config, leaf, pending.run_directory())
                    .render_continuation_resolution_rejection(
                        pending.run_directory(),
                        pending.prior_attempt_number(),
                        &failure,
                    );
                return reject_continuation(pending, &signal_task, result);
            }
            Err(super::create::BlockingOperationError::WorkerUnavailable) => {
                return fail_continuation(pending, &signal_task, "resolve continuation definition");
            }
        }
    } else if run_definition {
        pending.root_specification().0.clone()
    } else {
        pending.previous_definition().clone()
    };
    let explicit_root = execution_root.is_some();
    let mut execution_root =
        execution_root.unwrap_or_else(|| pending.prior_execution_root().to_owned());
    let operator_retry = matches!(
        selection,
        Selection::Wait {
            reason: ContinuationReasonV1::Retry,
            kind: WaitKind::Repair | WaitKind::Host,
            ..
        }
    );
    let runner_managed = super::create::is_runner_managed();
    let definition_replaced = replacement_workflow.is_some();
    let changed_child = definition_replaced
        && match from.as_slice() {
            [step] => !workflow.child_work_matches(pending.previous_definition(), step),
            _ => true,
        };
    let stage_entry_widened = if definition_replaced && !handover {
        let candidate = workflow.clone();
        let requested = from.clone();
        let (locked, selection) = tokio::task::spawn_blocking(move || {
            let selection = pending.select_replacement_stage_entry(&candidate, &requested);
            (pending, selection)
        })
        .await
        .map_err(anyhow::Error::new)?;
        pending = locked;
        match selection {
            Ok(widened) => widened,
            Err(error) => return diagnose_continuation(pending, &signal_task, error),
        }
    } else {
        false
    };
    let automatic_replay = !handover && !explicit_root;
    let mut adopted_workspace = if !runner_managed && !handover && !explicit_root {
        let prepared = async {
            let recorded =
                recorded_child_recovery(&selection, &from, changed_child, &pending, leaf).await?;
            match recorded {
                Some(recovery) => {
                    super::child_recovery::prepare_adopted_workspace(
                        &pending,
                        &workflow,
                        recovery,
                        reason,
                        (&config, leaf),
                    )
                    .await
                }
                None => Ok(None),
            }
        }
        .await;
        match prepared {
            Ok(workspace) => workspace,
            Err(error) => return reject_unprepared(pending, &signal_task, &config, leaf, error),
        }
    } else {
        None
    };
    let uses_adopted_root = adopted_workspace.is_some();
    if let Some(workspace) = &adopted_workspace {
        execution_root = workspace.child.prior_execution_root().to_owned();
    }
    let mut replaying = handover;
    let mut retained_root_source = None;
    if automatic_replay && !uses_adopted_root {
        let candidate = workflow.clone();
        let requested = from.clone();
        let (locked, displaced, creator) = tokio::task::spawn_blocking(move || {
            let displaced =
                definition_replaced && pending.replacement_displaces_start(&candidate, &requested);
            let creator = if displaced {
                Ok(None)
            } else {
                pending.imported_stage_workspace_creator(&candidate, &requested)
            };
            (pending, displaced, creator)
        })
        .await
        .map_err(anyhow::Error::new)?;
        pending = locked;
        let creator = match creator {
            Ok(creator) => creator,
            Err(error) => return diagnose_continuation(pending, &signal_task, error),
        };
        if let Some(creator) = creator {
            let creating_stage = creator.child.step.clone();
            match super::child_recovery::rebuild_imported_stage_workspace(
                &mut pending,
                creator,
                &from,
                &execution_root,
                &cancellation,
                (&config, leaf),
            )
            .await
            {
                Ok((_, LocalStageWorkspaceRebuild::Rebuilt)) => {}
                Ok((
                    workspace,
                    LocalStageWorkspaceRebuild::Replay | LocalStageWorkspaceRebuild::NotRun,
                )) => {
                    return reject_imported_workspace_rebuild(
                        pending,
                        &signal_task,
                        (&config, leaf),
                        &workspace,
                        &creating_stage,
                    );
                }
                Ok((_, LocalStageWorkspaceRebuild::Interrupted)) => {
                    return interrupt_before_attempt(pending, &signal_task, &cancellation).await;
                }
                Ok((workspace, LocalStageWorkspaceRebuild::Refused(cause))) => {
                    let (code, message) = workspace_rebuild_refusal(
                        cause,
                        &format!("The workspace rebuild for `{workspace}`"),
                    );
                    let result = refusal(&config, leaf, &pending, code, &message);
                    return reject_continuation(pending, &signal_task, result);
                }
                Err(error) => {
                    return reject_unprepared(pending, &signal_task, &config, leaf, error);
                }
            }
        }
        let candidate = workflow.clone();
        let requested = from.clone();
        let (locked, workspace) = tokio::task::spawn_blocking(move || {
            let workspace = if displaced {
                RetainedWorkspace::Unavailable
            } else {
                pending.retained_workspace(&candidate, &requested)
            };
            (pending, workspace)
        })
        .await
        .map_err(anyhow::Error::new)?;
        pending = locked;
        match workspace {
            RetainedWorkspace::Ready => (),
            RetainedWorkspace::NeedsExecutionRoot {
                needs_starting_source: false,
            } if runner_managed => {
                // The runner re-established its owned execution directory. The selected
                // named checkout survived and remains the workspace passed to the step.
            }
            _ if runner_managed => {
                return reject_unavailable_root(pending, &signal_task, &config, leaf);
            }
            RetainedWorkspace::Unavailable => replaying = true,
            RetainedWorkspace::NeedsExecutionRoot {
                needs_starting_source,
            } => {
                retained_root_source = Some(needs_starting_source);
            }
        }
    }
    let mut reconstructed_root = false;
    let mut stage_rebuild_checked = false;
    let mut stage_creator = None;
    let mut inherited_creator = None;
    let mut inherited_workspace_rebuilt = false;
    let (admitted, mut child_recovery, handover_entry, supplied_workspace) = loop {
        let fresh_child = if replaying {
            match pending.select_handover(&workflow, &from).await {
                Ok(fresh_child) => fresh_child,
                Err(error) => return diagnose_continuation(pending, &signal_task, error),
            }
        } else {
            stage_entry_widened
        };
        if let (Some(inherited), Some(creator)) = (&inherited_workspace, inherited_creator.take()) {
            match super::child_recovery::rebuild_inherited_workspace(
                &mut pending,
                inherited,
                creator,
                (&workflow, &from),
                &execution_root,
                &cancellation,
                (&config, leaf),
            )
            .await
            {
                Ok((_, LocalStageWorkspaceRebuild::Rebuilt)) => {
                    inherited_workspace_rebuilt = true;
                }
                Ok((
                    _,
                    LocalStageWorkspaceRebuild::Replay | LocalStageWorkspaceRebuild::NotRun,
                )) => {
                    return reject_inherited_workspace(pending, &signal_task, &config, leaf);
                }
                Ok((_, LocalStageWorkspaceRebuild::Interrupted)) => {
                    return interrupt_before_attempt(pending, &signal_task, &cancellation).await;
                }
                Ok((workspace, LocalStageWorkspaceRebuild::Refused(cause))) => {
                    let (code, message) = workspace_rebuild_refusal(
                        cause,
                        &format!("The workspace rebuild for `{workspace}`"),
                    );
                    let result = refusal(&config, leaf, &pending, code, &message);
                    return reject_continuation(pending, &signal_task, result);
                }
                Err(error) => {
                    return reject_unprepared(pending, &signal_task, &config, leaf, error);
                }
            }
        }
        if replaying
            && !inherited_workspace_rebuilt
            && let Some(inherited) = &inherited_workspace
            && pending.replay_needs_starting_source(&workflow, &from)
        {
            if handover
                && inherited.origin.declares_rebuild()
                && !super::create::has_workflow_steps(&workflow)
            {
                let inherited = inherited.clone();
                inherited_creator =
                    match tokio::task::spawn_blocking(move || inherited.rebuild_creator())
                        .await
                        .map_err(anyhow::Error::new)?
                    {
                        Ok(creator) => creator,
                        Err(error) => return diagnose_continuation(pending, &signal_task, error),
                    };
                if inherited_creator.is_some() {
                    pending.mark_starting_workspace_rebuilt();
                    continue;
                }
            }
            return reject_inherited_workspace(pending, &signal_task, &config, leaf);
        }
        if !stage_rebuild_checked && ((replaying && !handover) || retained_root_source.is_some()) {
            let replay_workflow = workflow.clone();
            let replay_from = from.clone();
            let materialized = tokio::task::spawn_blocking(move || {
                let needs_source = if replaying {
                    pending.replay_needs_starting_source(&replay_workflow, &replay_from)
                } else {
                    retained_root_source == Some(true)
                };
                let replay = pending.materialize_workspace_replay(needs_source);
                (pending, replay, needs_source)
            })
            .await
            .map_err(anyhow::Error::new)?;
            let (locked, replay, needs_source) = materialized;
            pending = locked;
            reconstructed_root = needs_source;
            execution_root = match replay {
                Ok(Some(root)) => root,
                Ok(None) => return reject_unavailable_root(pending, &signal_task, &config, leaf),
                Err(error) => return diagnose_continuation(pending, &signal_task, error),
            };
        }
        let retained_workspace = if (inherited_workspace_rebuilt
            || (!replaying && !explicit_root && execution_root == pending.prior_execution_root()))
            && let Some(inherited) = &inherited_workspace
        {
            let origin = inherited.origin.clone();
            let workspace_cancellation = cancellation.clone();
            let workspace = tokio::task::spawn_blocking(move || {
                super::create::open_inherited_workspace(&origin, &workspace_cancellation)
            })
            .await
            .map_err(anyhow::Error::new)?;
            match workspace {
                Ok(workspace) => {
                    execution_root = workspace.path().to_owned();
                    Some(workspace)
                }
                Err(_) if automatic_replay && !inherited_workspace_rebuilt => {
                    replaying = true;
                    continue;
                }
                Err(error) => return diagnose_continuation(pending, &signal_task, error),
            }
        } else {
            None
        };
        let candidate = ContinuationCandidate {
            inputs: pending.candidate_inputs(&workflow),
            workflow: &workflow,
            from: &from,
            execution_root: execution_root.clone(),
            tree: tree.clone(),
        };
        let (admitted, untested_advisories) =
            match admit_continuation(&pending, candidate, &cancellation, (&config, leaf)).await {
                Ok(admitted) => admitted,
                Err(Unadmitted::Rejected(result)) => {
                    return reject_continuation(pending, &signal_task, result);
                }
                Err(Unadmitted::Failed(message)) => {
                    return fail_continuation(pending, &signal_task, message);
                }
            };
        let admitted = match retained_workspace {
            Some(workspace) => admitted.with_child_workspace(workspace),
            None => admitted,
        };
        let admitted = match &tree_copy {
            Some(copy_root) => match super::create::bind_tree_copy(admitted, copy_root) {
                Ok(admitted) => admitted,
                Err(_) => {
                    return fail_continuation(
                        pending,
                        &signal_task,
                        super::create::TREE_COPY_PATH_FAILURE,
                    );
                }
            },
            None => admitted,
        };
        if let Err(error) = pending.validate_execution_root(&admitted) {
            return diagnose_continuation(pending, &signal_task, error);
        }
        let supplied_workspace = if explicit_root && !replaying {
            match pending.supply_stage_workspace(&from, admitted.execution().root()) {
                Ok(supplied) => supplied,
                Err(error) => return diagnose_continuation(pending, &signal_task, error),
            }
        } else {
            false
        };
        let retained_root = admitted.execution().root() == pending.prior_execution_root();
        // The Cloud runner installs the fresh checkout at its owned workspace path.
        if retained_root
            && handover
            && !inherited_workspace_rebuilt
            && !(runner_managed && operator_retry)
        {
            return reject_unavailable_root(pending, &signal_task, &config, leaf);
        }
        if replaying && !stage_rebuild_checked {
            stage_rebuild_checked = true;
            stage_creator = match pending.stage_workspace_creator(admitted.workflow(), &from) {
                Ok(creator) => creator,
                Err(error) => return diagnose_continuation(pending, &signal_task, error),
            };
            if stage_creator.is_some() {
                pending.mark_stage_workspace_rebuilt();
                continue;
            }
        }
        let recoveries = if let Some(workspace) = adopted_workspace.take() {
            workspace
                .prepare(&pending, &admitted, (&config, leaf))
                .map(|recovery| ChildRecoveries {
                    primary: Some(recovery),
                    replayed: ChildReplayVisits::new(),
                })
        } else {
            // The selection decides whether the rebuilt files reach the selected stage.
            let starting_workspace_rebuilt = pending.starting_workspace_rebuilt();
            prepare_child_recoveries(
                ChildSelection {
                    selection: &selection,
                    from: &from,
                    fresh_child: fresh_child || (reconstructed_root && !starting_workspace_rebuilt),
                    replaying: replaying || stage_entry_widened,
                    starting_workspace_rebuilt,
                    explicit_root,
                    changed_child,
                },
                &pending,
                &admitted,
                &cancellation,
                (&config, leaf),
            )
            .await
        };
        let child_recovery = match recoveries {
            Ok(recovery) => recovery,
            Err(Unprepared::RebuildRoot) if automatic_replay && !runner_managed && !replaying => {
                replaying = true;
                continue;
            }
            Err(error) => return reject_unprepared(pending, &signal_task, &config, leaf, error),
        };
        if let Some(creator) = stage_creator.take() {
            let imported_stage = (automatic_replay
                && pending.stage_workspace_creator_is_imported(&creator, &from))
            .then(|| creator.child.step.clone());
            match super::child_recovery::rebuild_stage_workspace(
                &mut pending,
                &admitted,
                creator,
                &from,
                &child_recovery,
                &cancellation,
                (&config, leaf),
            )
            .await
            {
                Ok((_, LocalStageWorkspaceRebuild::Rebuilt)) => {}
                Ok((
                    workspace,
                    LocalStageWorkspaceRebuild::Replay | LocalStageWorkspaceRebuild::NotRun,
                )) => {
                    drop(child_recovery);
                    if let Some(creating_stage) = imported_stage {
                        return reject_imported_workspace_rebuild(
                            pending,
                            &signal_task,
                            (&config, leaf),
                            &workspace,
                            &creating_stage,
                        );
                    }
                    pending.clear_stage_workspace_rebuilt();
                    continue;
                }
                Ok((_, LocalStageWorkspaceRebuild::Interrupted)) => {
                    return interrupt_before_attempt(pending, &signal_task, &cancellation).await;
                }
                Ok((workspace, LocalStageWorkspaceRebuild::Refused(cause))) => {
                    let (code, message) = workspace_rebuild_refusal(
                        cause,
                        &format!("The workspace rebuild for `{workspace}`"),
                    );
                    let result = refusal(&config, leaf, &pending, code, &message);
                    return reject_continuation(pending, &signal_task, result);
                }
                Err(error) => {
                    return reject_unprepared(pending, &signal_task, &config, leaf, error);
                }
            }
        }
        super::create::write_untested_advisories(&untested_advisories);
        break (
            admitted,
            child_recovery,
            widened_entry(&pending, &from),
            supplied_workspace,
        );
    };
    if !remaining_recoveries.replayed.is_empty() {
        child_recovery.replayed = remaining_recoveries.replayed;
    }
    child_recovery.primary = child_recovery.primary.or(remaining_recoveries.primary);
    let definition_mode = if replacement_workflow.is_some() {
        ContinuationDefinitionMode::Replaced
    } else if run_definition {
        ContinuationDefinitionMode::Run
    } else {
        ContinuationDefinitionMode::Inherited
    };
    let rebuild_admitted = admitted.clone();
    let rebuild_from = from.clone();
    let rebuild_cancellation = cancellation.clone();
    let (mut pending, child_recovery, rebuilt, child_rebuild_failures) =
        tokio::task::spawn_blocking(move || {
            let interrupted = || rebuild_cancellation.interruption_requested();
            let mut child_rebuild_failures = Vec::new();
            let rebuilt = match pending.rebuild_missing_workspaces(
                &rebuild_admitted,
                &rebuild_from,
                interrupted,
            ) {
                Ok(LocalWorkspaceRebuild::Ready) => {
                    super::child_recovery::rebuild_missing_workspaces(
                        &mut child_recovery,
                        interrupted,
                        &mut child_rebuild_failures,
                    )
                }
                outcome => outcome,
            };
            (pending, child_recovery, rebuilt, child_rebuild_failures)
        })
        .await
        .map_err(anyhow::Error::new)?;
    let rebuild_interrupted = match rebuilt {
        Ok(LocalWorkspaceRebuild::Ready) => false,
        Ok(LocalWorkspaceRebuild::Interrupted) => true,
        Ok(LocalWorkspaceRebuild::Refused { step, cause }) => {
            drop(child_recovery);
            let step = normalize_terminal_scalar(step.as_bytes());
            let (code, message) =
                workspace_rebuild_refusal(cause, &format!("The rebuild for {step}"));
            let result = refusal(&config, leaf, &pending, code, &message);
            return reject_continuation(pending, &signal_task, result);
        }
        Err(error) => {
            drop(child_recovery);
            return diagnose_continuation(pending, &signal_task, error);
        }
    };
    // An interruption held before the attempt begins starts none; the run, its wait and a
    // control the command recorded stay as they are. A signal that carries a recorded
    // `control.cancel` is a cancellation, which begins the attempt and cancels it.
    if rebuild_interrupted || cancellation.interruption_requested() {
        drop(child_recovery);
        return interrupt_before_attempt(pending, &signal_task, &cancellation).await;
    }
    let admitted_for_begin = admitted.clone();
    // An attempt a resolved wait starts, whatever resolved it and a successor's carried wait
    // included, continues from that wait and keeps it when an interruption stops it before any
    // step has started; `--from`, an edge and an abandoned run start from none.
    if matches!(selection, Selection::Wait { .. }) {
        pending.keep_resolved_wait();
    }
    let taken_edge = match selection {
        Selection::Edge(edge) => Some(edge),
        _ => None,
    };
    // Unless it chains from the preceding attempt, it begins under the controls lock only once no
    // withdrawal is unhonored over the run, one recorded since the check above included;
    // otherwise the continuation is handed back to end the run `withdrawn`.
    let begun = tokio::task::spawn_blocking(move || {
        let retain_source = !inherited_workspace_rebuilt
            && (handover || supplied_workspace)
            && !runner_managed
            && pending.replay_needs_starting_source(admitted_for_begin.workflow(), &from);
        let controls = if chained {
            None
        } else {
            // A test seam before the controls lock; nothing outside `test-fixtures`.
            await_begin_gate()?;
            let controls = pending.lock_controls()?;
            if matches!(pending.withdrawal_unhonored(), Ok(true)) {
                drop(controls);
                return Ok(Begun::Withdrawn(Box::new(pending)));
            }
            Some(controls)
        };
        let owned = pending.begin(
            &admitted_for_begin,
            from,
            definition_mode,
            reason,
            taken_edge,
        )?;
        if retain_source {
            owned.retain_handover_source(&admitted_for_begin)?;
        }
        drop(controls);
        Ok::<_, LocalRunDirectoryError>(Begun::Owned(Box::new(owned)))
    })
    .await
    .map_err(anyhow::Error::new)?
    .map_err(anyhow::Error::new)?;
    let owned = match begun {
        Begun::Owned(owned) => *owned,
        Begun::Withdrawn(pending) => {
            drop(child_recovery);
            return end_continuation_withdrawn(*pending, &signal_task, &config, leaf, |pending| {
                pending.end_running(WITHDRAWN_OUTCOME)
            })
            .await;
        }
    };
    let record = owned.continuation_record().map_err(anyhow::Error::new)?;
    let Some(record) = record else {
        signal_task.abort();
        return Err(anyhow::anyhow!("claimed continuation has no continuation record").into());
    };
    let attempt_number = owned.attempt_number();
    {
        let mut stderr = io::stderr().lock();
        if config.mode() == useful_execution::PresentationMode::Json {
            let event = serde_json::json!({
                "event": "continuation_partition", "attemptNumber": attempt_number,
                "continuation": record,
            });
            serde_json::to_writer(&mut stderr, &event).map_err(anyhow::Error::new)?;
            writeln!(stderr).map_err(anyhow::Error::new)?;
        } else {
            let start =
                handover_entry.map_or_else(String::new, |step| format!("start at {step}, "));
            let revalidated = record.revalidated_steps();
            let revalidate = if revalidated.is_empty() {
                String::new()
            } else {
                format!(", revalidate [{}]", revalidated.join(", "))
            };
            let rebuilt = record.rebuilt_workspaces();
            let rebuild = if rebuilt.is_empty() {
                String::new()
            } else {
                format!(", rebuild [{}]", rebuilt.join(", "))
            };
            let rebuilt = record.workspace_rebuilds();
            let label = |entry: &useful_execution::ContinuationWorkspaceRebuildV1| {
                let step = entry.step();
                match entry.stage() {
                    Some(stage) => format!("{stage}/{step}"),
                    None => step.to_owned(),
                }
            };
            let restored = rebuilt
                .iter()
                .filter(|entry| entry.outcome() == ContinuationWorkspaceRebuildOutcomeV1::Rebuilt)
                .map(label)
                .collect::<Vec<_>>();
            let failures = rebuilt
                .iter()
                .filter_map(|entry| Some((label(entry), entry.failure_code()?)));
            for (step, code) in failures.chain(child_rebuild_failures) {
                let step = normalize_terminal_scalar(step.as_bytes());
                writeln!(stderr, "! Workspace {step} will be replayed · code: {code}")
                    .map_err(anyhow::Error::new)?;
            }
            let restore = if restored.is_empty() {
                String::new()
            } else {
                format!(", restore [{}]", restored.join(", "))
            };
            writeln!(
                stderr,
                "Continuation attempt {attempt_number}: {start}reexecute [{}], inherit [{}]{revalidate}{rebuild}{restore}",
                record.reexecuted_steps().join(", "),
                record.inherited_step_ids().collect::<Vec<_>>().join(", ")
            )
            .map_err(anyhow::Error::new)?;
            // The JSON event names the root in its continuation record.
            if uses_adopted_root {
                writeln!(
                    stderr,
                    "Attempt {attempt_number} uses the adopted child's separate execution root at {}",
                    normalize_terminal_path(&execution_root)
                )
                .map_err(anyhow::Error::new)?;
            } else if reconstructed_root {
                writeln!(
                    stderr,
                    "Attempt {attempt_number} uses a separate execution root reconstructed from the run's starting files at {}",
                    normalize_terminal_path(&execution_root)
                )
                .map_err(anyhow::Error::new)?;
            }
        }
        stderr.flush().map_err(anyhow::Error::new)?;
    }
    let (owned, admitted) = tokio::task::spawn_blocking(move || {
        let admitted = owned.bind_continuation_context(admitted)?;
        Ok::<_, useful_execution::LocalRunDirectoryError>((owned, admitted))
    })
    .await
    .map_err(anyhow::Error::new)?
    .map_err(anyhow::Error::new)?;
    super::create::execute_recovering_attempt(
        workflow,
        admitted,
        owned,
        cancellation,
        signal_task,
        (config, leaf),
        child_recovery,
    )
    .await
}

fn widened_entry(pending: &PendingLocalContinuation, from: &[String]) -> Option<String> {
    match pending.effective_from_steps(from) {
        [entry] if from != std::slice::from_ref(entry) => Some(entry.clone()),
        _ => None,
    }
}

async fn interrupt_before_attempt(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    cancellation: &CancellationSource,
) -> super::super::super::CommandResult {
    signal_task.abort();
    tokio::task::spawn_blocking(move || drop(pending))
        .await
        .map_err(anyhow::Error::new)?;
    Err(super::create::signalled_before_attempt(
        cancellation.cancellation_reason(),
    ))
}

fn reject_unavailable_root(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    config: &useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
) -> super::super::super::CommandResult {
    let result = refusal(
        config,
        leaf,
        &pending,
        EXECUTION_ROOT_UNAVAILABLE,
        EXECUTION_ROOT_REMEDY,
    );
    reject_continuation(pending, signal_task, result)
}

fn reject_inherited_workspace(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    config: &useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
) -> super::super::super::CommandResult {
    let result = refusal(
        config,
        leaf,
        &pending,
        EXECUTION_ROOT_UNAVAILABLE,
        INHERITED_WORKSPACE_REMEDY,
    );
    reject_continuation(pending, signal_task, result)
}

fn reject_imported_workspace_rebuild(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
    workspace: &str,
    creating_stage: &str,
) -> super::super::super::CommandResult {
    let run = match pending.record() {
        Ok(Some(record)) => record.id,
        Ok(None) => normalize_terminal_path(pending.run_directory()),
        Err(error) => return diagnose_continuation(pending, signal_task, error),
    };
    let result = refusal(
        output.0,
        output.1,
        &pending,
        EXECUTION_ROOT_UNAVAILABLE,
        &format!(
            "The workspace rebuild for `{workspace}` did not restore the required workspace. Retry from the creating stage with `{RETRY_COMMAND} {run} --from {creating_stage}`."
        ),
    );
    reject_continuation(pending, signal_task, result)
}

fn reject_unprepared(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    config: &useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
    error: Unprepared,
) -> super::super::super::CommandResult {
    match error {
        Unprepared::Rejected(result) => reject_continuation(pending, signal_task, result),
        Unprepared::InvalidDispatchedChild => {
            let result = refusal(
                config,
                leaf,
                &pending,
                super::child_recovery::REFUSAL_CODE,
                "The recorded child does not belong to the waiting stage and element.",
            );
            reject_continuation(pending, signal_task, result)
        }
        Unprepared::Failed(message) => fail_continuation(pending, signal_task, message),
        Unprepared::Diagnosed(error) => diagnose_continuation(pending, signal_task, error),
        Unprepared::Operational(error) => fail_with_error(pending, signal_task, error),
        Unprepared::UnavailableRoot | Unprepared::RebuildRoot => {
            reject_unavailable_root(pending, signal_task, config, leaf)
        }
    }
}

struct ChildSelection<'a> {
    selection: &'a Selection,
    from: &'a [String],
    fresh_child: bool,
    replaying: bool,
    starting_workspace_rebuilt: bool,
    explicit_root: bool,
    changed_child: bool,
}

async fn prepare_child_recoveries(
    child: ChildSelection<'_>,
    pending: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<ChildRecoveries, Unprepared> {
    let waiting_target = if child.replaying {
        child.selection.replay_wait_target()
    } else {
        None
    };
    let replayed = if child.replaying {
        super::child_recovery::prepare_replay_visits(
            pending,
            admitted,
            child.from,
            waiting_target,
            cancellation,
            output,
        )
        .await?
    } else {
        ChildReplayVisits::new()
    };
    let primary = prepare_child_recovery(child, pending, admitted, cancellation, output).await?;
    Ok(ChildRecoveries { primary, replayed }.queue_waiting_child(waiting_target))
}

async fn prepare_child_recovery(
    child: ChildSelection<'_>,
    pending: &PendingLocalContinuation,
    admitted: &AdmittedWorkflow,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<Option<ChildRecovery>, Unprepared> {
    let ChildSelection {
        selection,
        from,
        fresh_child,
        replaying,
        starting_workspace_rebuilt,
        explicit_root,
        changed_child,
    } = child;
    if fresh_child {
        // Earlier elements may have written files needed at this element's entry.
        let (step, item) = match (selection, from) {
            (Selection::Abandoned, [step]) => {
                let directory = pending.run_directory().to_owned();
                let named = step.clone();
                let item =
                    tokio::task::spawn_blocking(move || positioned_element(&directory, &named))
                        .await
                        .map_err(|_| {
                            Unprepared::Failed("read the abandoned step's fan-out element")
                        })?
                        .map_err(Unprepared::Diagnosed)?;
                (step, item)
            }
            (
                Selection::Wait {
                    target,
                    reason,
                    kind,
                    ..
                },
                _,
            ) if selection.replay_wait_target().is_some() => {
                if !changed_child && from == std::slice::from_ref(target) {
                    let repair = super::child_recovery::Repair {
                        parent: pending,
                        admitted,
                        target,
                        explicit_root,
                        replaying_workspace: true,
                        starting_workspace_rebuilt,
                        deferred_inputs: pending.effective_from_steps(from) != from,
                    };
                    if let Some(recovery) =
                        super::child_recovery::prepare_wait(repair, *reason, cancellation, output)
                            .await?
                    {
                        return Ok(Some(recovery));
                    }
                }
                if *kind == WaitKind::Answer {
                    return Ok(None);
                }
                let wait = pending.wait().map_err(Unprepared::Diagnosed)?;
                let item = wait.as_ref().and_then(|wait| {
                    wait.fan_out_element()
                        .and_then(|(step, item)| (step == target).then_some(item))
                });
                (target, item)
            }
            _ => return Ok(None),
        };
        return Ok(item.filter(|item| *item > 1).map(|_| ChildRecovery::Fresh {
            step: step.clone(),
            item: Some(1),
        }));
    }
    let child_recovery =
        recorded_child_recovery(selection, from, changed_child, pending, output.1).await?;
    if let Some(recovery) = child_recovery.as_ref()
        && !super::create::is_runner_managed()
        && super::child_recovery::adopts_separate_shared_root(
            pending,
            recovery,
            admitted.execution().root(),
        )
        .await?
    {
        // An explicit alternate checkout keeps the normal fresh-stage semantics.
        return if explicit_root && admitted.execution().root() != pending.prior_execution_root() {
            Ok(None)
        } else {
            Err(Unprepared::UnavailableRoot)
        };
    }
    // A repair or host wait can continue the failed child it names. A wait carried from a nested
    // run continues that run, verified and admitted here under both locks before `begin` consumes
    // the parent's wait. An abandoned step's nested run is settled by its record under both locks
    // before `begin` settles the abandoned attempt.
    match (child_recovery, selection) {
        (Some(recovery @ ChildRecovery::Retry { .. }), Selection::Abandoned) => {
            super::child_recovery::prepare_abandoned(
                recovery,
                pending,
                admitted,
                cancellation,
                output,
            )
            .await
        }
        (Some(recovery), _) => Ok(Some(recovery)),
        (None, Selection::Wait { target, reason, .. }) if !changed_child => {
            let repair = super::child_recovery::Repair {
                parent: pending,
                admitted,
                target,
                explicit_root,
                replaying_workspace: (replaying || starting_workspace_rebuilt)
                    && selection.replay_wait_target().is_some(),
                starting_workspace_rebuilt,
                deferred_inputs: false,
            };
            super::child_recovery::prepare_wait(repair, *reason, cancellation, output).await
        }
        (None, _) => Ok(None),
    }
}

async fn recorded_child_recovery(
    selection: &Selection,
    from: &[String],
    changed_child: bool,
    pending: &PendingLocalContinuation,
    leaf: ExecutionLeaf,
) -> Result<Option<ChildRecovery>, Unprepared> {
    // The child run the abandoned step left, for a fan-out that of the element the run's
    // `position` names, is adopted or retried, a nested run's retry settled by its record
    // once the run is admitted; a repair retry, or a host wait's resolution, adopts the child
    // an independent repair completed.
    Ok(match (selection, from) {
        (Selection::Abandoned, [step]) if !changed_child => {
            let run_directory = pending.run_directory().to_owned();
            let step = step.clone();
            // An element whose child was never created runs afresh.
            let latest = tokio::task::spawn_blocking(move || {
                let latest = dispatched_child_run(&run_directory, &step)?;
                let fresh = match latest {
                    Some(_) => None,
                    None => positioned_element(&run_directory, &step)?,
                };
                Ok::<_, useful_execution::LocalRunDirectoryError>((step, latest, fresh))
            })
            .await;
            match latest {
                Ok(Ok((step, Some((directory, RunState::Exited, item)), _))) => {
                    Some(ChildRecovery::Adopt {
                        step,
                        item,
                        directory,
                        verified: None,
                        replay: false,
                    })
                }
                Ok(Ok((
                    step,
                    Some((directory, RunState::Running | RunState::Waiting, item)),
                    _,
                ))) => Some(ChildRecovery::Retry {
                    step,
                    item,
                    directory,
                }),
                Ok(Ok((step, None, Some(item)))) => Some(ChildRecovery::Fresh {
                    step,
                    item: Some(item),
                }),
                Ok(Ok((_, None, None))) => None,
                Ok(Err(_)) | Err(_) => {
                    return Err(Unprepared::Failed("read the abandoned step's child run"));
                }
            }
        }
        (
            Selection::Wait {
                reason: ContinuationReasonV1::Retry | ContinuationReasonV1::Host,
                ..
            },
            [step],
        ) if !changed_child && matches!(leaf, ExecutionLeaf::Resume | ExecutionLeaf::Retry) => {
            repaired_child(pending, step)?
        }
        _ => None,
    })
}

enum Probed {
    Continue(Selection),
    Finished(super::super::super::CommandResult),
}

/// Evaluates the run without taking its lock: a held wait is reported and the command ends,
/// a resolved wait or an abandoned run continues, and anything else is refused.
async fn probe(
    config: useful_execution::PresentationConfig,
    requested: &Path,
    leaf: ExecutionLeaf,
) -> Result<Probed, super::super::super::CommandFailure> {
    let command = command_name(leaf);
    let inspection = {
        let requested = requested.to_owned();
        tokio::task::spawn_blocking(move || {
            inspect_wait(&requested, &super::condition::Conditions::default())
        })
        .await
        .map_err(anyhow::Error::new)?
    };
    let WaitProbe {
        run_directory,
        attempt_number,
        inspection,
    } = match inspection {
        Ok(probe) => probe,
        Err(error) => {
            return Ok(Probed::Finished(super::control::write_refusal(
                command,
                Some(requested),
                &super::control::run_directory_invalid(&error),
                config.mode() == useful_execution::PresentationMode::Json,
            )));
        }
    };
    let refuse =
        |code: &'static str, message: &str| {
            Ok(Probed::Finished(super::create::rejection_exit(
                continuation_output(config.clone(), leaf, &run_directory)
                    .render_continuation_refusal(&run_directory, attempt_number, code, message),
            )))
        };
    match inspection {
        WaitInspection::Locked(rejection) => Ok(Probed::Finished(super::create::rejection_exit(
            continuation_output(config.clone(), leaf, rejection.run_directory())
                .render_retry_rejection(&rejection),
        ))),
        WaitInspection::Held { wait } => Ok(Probed::Finished(write_unattempted(
            &config,
            command,
            "waiting",
            &run_directory,
            attempt_number,
            Some(&wait),
        ))),
        WaitInspection::Satisfied {
            wait,
            by: ResolvedBy::Control(control),
        } if control.event == CONTROL_WITHDRAW => {
            Ok(Probed::Continue(Selection::Withdraw { wait: wait.id() }))
        }
        // An observed external event continues at the wait's `then`. The host condition has
        // reason `host`; a credential reset or another external event uses `resume`.
        WaitInspection::Satisfied {
            wait,
            by: ResolvedBy::External(_),
        } => Ok(Probed::Continue(Selection::Wait {
            wait: wait.id(),
            target: wait.then.clone(),
            kind: wait.kind,
            carried: wait.is_carried(),
            reason: if wait.kind == useful_execution::WaitKind::Host {
                ContinuationReasonV1::Host
            } else {
                ContinuationReasonV1::Resume
            },
        })),
        WaitInspection::Satisfied {
            wait,
            by: ResolvedBy::Control(control),
        } => {
            let (target, reason) = match control.event.as_str() {
                "control.hand_back" => (
                    wait.on_hand_back
                        .clone()
                        .unwrap_or_else(|| wait.then.clone()),
                    ContinuationReasonV1::Resume,
                ),
                "control.retry" => (wait.then.clone(), ContinuationReasonV1::Retry),
                _ => (wait.then.clone(), ContinuationReasonV1::Resume),
            };
            Ok(Probed::Continue(Selection::Wait {
                wait: wait.id(),
                target,
                reason,
                kind: wait.kind,
                carried: wait.is_carried(),
            }))
        }
        WaitInspection::Continued { edge } => Ok(Probed::Continue(Selection::Edge(edge))),
        WaitInspection::RuleInvalid { .. } => refuse(
            useful_execution::RuleError::CODE,
            "The wait's rule is not a conjunction of supported equalities; rerun it from a step with useful workflow run retry RUN --from STEP.",
        ),
        // A condition that cannot be read is refused, never reported held.
        WaitInspection::ConditionUnavailable { error, .. } => refuse(error.code, &error.message),
        WaitInspection::NoWait {
            state: Some(RunState::Running),
            ..
        } => Ok(Probed::Continue(Selection::Abandoned)),
        // A superseded run's refusal names its successor.
        WaitInspection::NoWait {
            state: Some(RunState::Exited),
            successor: Some(successor),
        } => refuse(
            "continuation_disposition_ineligible",
            &superseded_rejection_message(Some(&successor)),
        ),
        // `retry` continues an ended run that did not succeed, and `resume` continues no
        // ended run; each refusal names the state and the verbs that apply.
        WaitInspection::NoWait {
            state: Some(RunState::Exited),
            successor: None,
        } => match super::control::ended(&run_directory) {
            ended @ super::control::Standing::Ended { succeeded: true }
                if leaf == ExecutionLeaf::Retry =>
            {
                refuse(
                    "continuation_disposition_ineligible",
                    &ended.message(super::control::Placed::Home),
                )
            }
            _ if leaf == ExecutionLeaf::Retry => Ok(Probed::Continue(Selection::Ended)),
            ended => refuse(
                "continuation_disposition_ineligible",
                &ended.message(super::control::Placed::Home),
            ),
        },
        WaitInspection::NoWait {
            state: Some(RunState::Waiting),
            ..
        } => refuse(
            "wait_record_missing",
            "The run reads waiting but holds no wait record; rerun it from a step with useful workflow run retry RUN --from STEP.",
        ),
        // A run admitted from a workflow file's closure has no record: `retry` continues it
        // from the steps its latest attempt left.
        WaitInspection::NoWait { state: None, .. } if leaf == ExecutionLeaf::Retry => {
            Ok(Probed::Continue(Selection::Ended))
        }
        WaitInspection::NoWait { state: None, .. } => refuse(
            "continuation_definition_invalid",
            "This run does not wait; rerun it from a step with useful workflow run retry RUN --from STEP.",
        ),
    }
}

/// Whether the run's latest attempt, under the continuation's lock, still ended `continued`
/// on `edge`, for a root or a nested run.
pub(super) fn still_continues(
    pending: &PendingLocalContinuation,
    edge: &ContinuationEdgeV1,
) -> bool {
    pending.continued_edge().is_some_and(|taken| {
        (&taken.step, &taken.outcome, &taken.target) == (&edge.step, &edge.outcome, &edge.target)
    })
}

/// Whether the run, under the continuation's lock, still waits on the wait `wait` names.
pub(super) fn still_waits(pending: &PendingLocalContinuation, wait: &str) -> bool {
    matches!(pending.wait(), Ok(Some(current)) if current.id() == wait)
}

/// Consume an independently completed repair only for the exact child named by this wait.
/// A normal retry or requested profile replacement still runs afresh. The host condition
/// that resolved a host wait recorded no control.
fn repaired_child(
    pending: &PendingLocalContinuation,
    step: &str,
) -> Result<Option<ChildRecovery>, Unprepared> {
    let Some(wait) = pending.wait().map_err(Unprepared::Diagnosed)? else {
        return Ok(None);
    };
    let control = pending
        .resolving_control(&wait)
        .map_err(Unprepared::Diagnosed)?;
    adopted_repair(pending, step, &wait, control)
}

/// `repaired_child` for the run `pending` holds waiting on `wait`, which `control` resolved:
/// recorded on the run itself or, for a nested run, on its root. A `host` wait without a
/// control was resolved by the host condition and counts as a retry without an agent-profile
/// replacement.
pub(super) fn adopted_repair(
    pending: &PendingLocalContinuation,
    step: &str,
    wait: &useful_execution::WaitRecord,
    control: Option<useful_execution::ControlEvent>,
) -> Result<Option<ChildRecovery>, Unprepared> {
    let host = wait.kind == useful_execution::WaitKind::Host;
    if !(host || wait.kind == useful_execution::WaitKind::Repair)
        || wait.then != step
        || wait.step.first().and_then(serde_json::Value::as_str) != Some(step)
    {
        return Ok(None);
    }
    let retried = match control {
        Some(control) => {
            control.event == "control.retry"
                && control
                    .payload
                    .as_ref()
                    .is_none_or(|payload| !payload.contains_key("agentProfiles"))
        }
        None => host,
    };
    if !retried {
        return Ok(None);
    }
    let child =
        dispatched_child_run(pending.run_directory(), step).map_err(|error| match error {
            LocalRunDirectoryError::StateInvalid => Unprepared::InvalidDispatchedChild,
            error => Unprepared::Diagnosed(error),
        })?;
    let Some((directory, RunState::Exited, item)) = child else {
        return Ok(None);
    };
    if wait
        .payload
        .get("child")
        .and_then(serde_json::Value::as_str)
        .map(Path::new)
        != directory.strip_prefix(pending.run_directory()).ok()
    {
        return Ok(None);
    }
    let child = read_local_run_status(&directory).map_err(|error| {
        Unprepared::Operational(anyhow::anyhow!(
            "inspect repaired child {}: {}: {}",
            directory.display(),
            error.code.as_str(),
            error.code.message()
        ))
    })?;
    if !matches!(
        child.recovery,
        useful_execution::LocalRecoveryStatus::Settled
    ) || !child
        .status_state
        .succeeded_after(&wait.since)
        .map_err(|error| Unprepared::Operational(error.into()))?
    {
        return Ok(None);
    }
    Ok(Some(ChildRecovery::Adopt {
        step: step.to_owned(),
        item,
        directory,
        verified: None,
        replay: false,
    }))
}

fn refusal(
    config: &useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
    pending: &PendingLocalContinuation,
    code: &'static str,
    message: &str,
) -> WorkflowRunPresentationResult {
    continuation_output(config.clone(), leaf, pending.run_directory()).render_continuation_refusal(
        pending.run_directory(),
        pending.prior_attempt_number(),
        code,
        message,
    )
}

/// Reports a resume that created no attempt and exits 0: a held wait, with `--json` the
/// waiting document, or a withdrawn run.
fn write_unattempted(
    config: &useful_execution::PresentationConfig,
    command: &'static str,
    outcome: &'static str,
    run_directory: &Path,
    attempt_number: u64,
    wait: Option<&WaitRecord>,
) -> super::super::super::CommandResult {
    if config.mode() == useful_execution::PresentationMode::Json {
        let run_directory = run_directory
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("normalized run path is not UTF-8"))?;
        super::super::super::write_pretty_json(&UnattemptedDocument {
            schema_version: 1,
            command,
            outcome,
            exit_status: 0,
            run_directory,
            attempt_number,
            wait,
        })
        .map_err(anyhow::Error::new)?;
    } else {
        let mut stdout = io::stdout().lock();
        write!(
            stdout,
            "run {} {outcome} · attempt {attempt_number}",
            normalize_terminal_path(run_directory)
        )
        .map_err(anyhow::Error::new)?;
        if let Some(wait) = wait {
            write!(
                stdout,
                " · {} at step {} since {}",
                normalize_terminal_scalar(wait.kind_name().as_bytes()),
                normalize_terminal_scalar(wait.step_path().as_bytes()),
                normalize_terminal_scalar(wait.since.as_bytes()),
            )
            .map_err(anyhow::Error::new)?;
        }
        writeln!(stdout).map_err(anyhow::Error::new)?;
        stdout.flush().map_err(anyhow::Error::new)?;
    }
    Ok(ExitCode::Success)
}

/// A continuation to admit against `pending`'s run: `workflow` from `from` with `inputs`, in
/// `execution_root`, with the run's tree when it has one.
pub(super) struct ContinuationCandidate<'a> {
    pub(super) workflow: &'a ResolvedWorkflow,
    pub(super) from: &'a [String],
    pub(super) inputs: ResolvedInputs,
    pub(super) execution_root: PathBuf,
    pub(super) tree: Option<ValidatedTree>,
}

/// Why a continuation was not admitted: its refusal, rendered for the leaf, or an
/// operational failure.
pub(super) enum Unadmitted {
    Rejected(WorkflowRunPresentationResult),
    Failed(&'static str),
}

/// Admits `candidate` as the continuation of `pending`: the partition, the projected inputs,
/// the harness installations and the workflow's admission, every failure reported together
/// at phase `continuation`. The admitted workflow is not bound to a tree copy; the
/// advisories are for the caller to print once it goes on.
pub(super) async fn admit_continuation(
    pending: &PendingLocalContinuation,
    candidate: ContinuationCandidate<'_>,
    cancellation: &CancellationSource,
    output: (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<(AdmittedWorkflow, Vec<UntestedHarnessAdvisory>), Unadmitted> {
    admit_continuation_in(pending, candidate, None, cancellation, output).await
}

/// Admits a continuation from its parent's admitted environment and requirement when it
/// has a parent, or from the host environment otherwise.
pub(super) async fn admit_continuation_in(
    pending: &PendingLocalContinuation,
    candidate: ContinuationCandidate<'_>,
    parent_environment: Option<ChildLaunchEnvironment>,
    cancellation: &CancellationSource,
    (config, leaf): (&useful_execution::PresentationConfig, ExecutionLeaf),
) -> Result<(AdmittedWorkflow, Vec<UntestedHarnessAdvisory>), Unadmitted> {
    let ContinuationCandidate {
        workflow,
        from,
        inputs,
        execution_root,
        tree,
    } = candidate;
    let selection = pending.partition(workflow, from);
    let input_admission_failures =
        useful_execution::local_continuation_input_failures(workflow, &inputs);
    // Graph selection is independent of predecessor dispositions. Continue collecting
    // applicable profile and Git-admission failures even if inheritance was rejected.
    let candidate_reexecuted = pending.candidate_reexecuted_steps(workflow, from);
    let maximum_parallel_steps = pending.maximum_parallel_steps();
    let baseline = pending.git_baseline();
    let workflow_for_context = workflow.clone();
    let context_cancellation = cancellation.clone();
    let (context, installation_failures) = tokio::task::spawn_blocking(move || {
        super::create::continuation_execution_context(
            &workflow_for_context,
            execution_root,
            maximum_parallel_steps,
            context_cancellation,
            parent_environment,
        )
    })
    .await
    .map_err(|_| Unadmitted::Failed("prepare continuation execution context"))?;
    let context = if workflow.requires_git_capture() {
        context.with_local_git_baseline(baseline)
    } else {
        context
    };
    let context = match tree {
        Some(tree) => context.with_tree(tree),
        None => context,
    };
    // Every continuation, a successor's and a child's repair continuation included, sets
    // the source revision and actor the run was created with.
    let context = context.with_run_actor(pending.run_actor().clone());
    let context = match pending.source_revision() {
        Some(source_revision) => context.with_source_revision(source_revision.clone()),
        None => context,
    };
    let untested_advisories = context.untested_harness_advisories();
    let rejection = |admission: &[&useful_execution::AdmissionFailure]| {
        Unadmitted::Rejected(
            continuation_output(config.clone(), leaf, pending.run_directory())
                .render_continuation_admission_rejection(
                    pending.run_directory(),
                    pending.prior_attempt_number(),
                    selection
                        .as_ref()
                        .err()
                        .map(Vec::as_slice)
                        .unwrap_or_default(),
                    &[],
                    &installation_failures,
                    admission,
                ),
        )
    };
    let admitted = if let Some(reexecuted) = candidate_reexecuted {
        let context = context.with_continuation_reexecuted_steps(&reexecuted);
        let candidate = workflow.clone();
        match super::create::blocking_operation(move || {
            admit_local_continuation_workflow(candidate, inputs, context)
        })
        .await
        {
            Ok(admitted) => Some(admitted),
            Err(super::create::BlockingOperationError::Operation(failures)) => {
                let admission_failures = failures
                    .iter()
                    .filter(|failure| {
                        installation_failures.is_empty()
                            || failure.kind()
                                != useful_execution::AdmissionFailureKind::AgentStepRuntimeUnsupported
                    })
                    .collect::<Vec<_>>();
                return Err(rejection(&admission_failures));
            }
            Err(super::create::BlockingOperationError::WorkerUnavailable) => {
                return Err(Unadmitted::Failed("admit continuation execution"));
            }
        }
    } else {
        None
    };
    if selection.is_err() || !installation_failures.is_empty() {
        return Err(rejection(
            &input_admission_failures.iter().collect::<Vec<_>>(),
        ));
    }
    admitted
        .map(|admitted| (admitted, untested_advisories))
        .ok_or(Unadmitted::Failed("complete continuation admission"))
}

fn fail_continuation(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    message: &'static str,
) -> super::super::super::CommandResult {
    fail_with_error(pending, signal_task, anyhow::anyhow!(message))
}

/// `fail_continuation` with the cause the caller read.
fn fail_with_error(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    error: anyhow::Error,
) -> super::super::super::CommandResult {
    drop_continuation(pending, signal_task);
    Err(error.into())
}

fn diagnose_continuation(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    error: useful_execution::LocalRunDirectoryError,
) -> super::super::super::CommandResult {
    drop_continuation(pending, signal_task);
    super::create::diagnose(error)
}

/// What `end_withdrawn` needs of the run a command ends `withdrawn` without an attempt, read
/// before the command's pending continuation or retry is consumed: the run directory, its
/// latest attempt's number, the root's mirror (from the root workflow and its inputs) and the
/// output a refusal is rendered on.
pub(super) struct Unattempted {
    run_directory: PathBuf,
    attempt_number: u64,
    mirror: Option<useful_execution::Mirror>,
    output: WorkflowRunOutput<io::Stdout, io::Stderr>,
}

impl Unattempted {
    pub(super) fn new(
        run_directory: &Path,
        attempt_number: u64,
        (workflow, inputs): (&ResolvedWorkflow, &ResolvedInputs),
        output: WorkflowRunOutput<io::Stdout, io::Stderr>,
    ) -> Self {
        let mirror = super::mirror::read_run_record(run_directory).and_then(|record| {
            super::mirror::run_mirror(&record, &workflow.definition, inputs, run_directory)
        });
        Self {
            run_directory: run_directory.to_owned(),
            attempt_number,
            mirror,
            output,
        }
    }
}

/// `end_withdrawn` for a continuation, whose refusals are reported as its others are.
async fn end_continuation_withdrawn(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    config: &useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
    end: impl FnOnce(PendingLocalContinuation) -> Result<(), useful_execution::LocalRunDirectoryError>
    + Send
    + 'static,
) -> super::super::super::CommandResult {
    let unattempted = Unattempted::new(
        pending.run_directory(),
        pending.prior_attempt_number(),
        pending.root_specification(),
        continuation_output(config.clone(), leaf, pending.run_directory()),
    );
    end_withdrawn(pending, unattempted, signal_task, config, leaf, |pending| {
        end(pending).map_err(LocalRetryBeginError::from)
    })
    .await
}

/// Ends the run `withdrawn` without an attempt through `end`, which consumes the pending
/// continuation or retry, then performs the root's `onOutcome.withdrawn`, read before `end` and
/// written once the record reads `exited`, and reports the unattempted command under
/// `command_name(leaf)`. A mirrored run whose write has no credentials is refused first, and an
/// `end` refused `OwnershipUnproven` is reported as a retry rejection; neither changes the run.
/// The caller holds no controls lock.
pub(super) async fn end_withdrawn<P: Send + 'static>(
    pending: P,
    unattempted: Unattempted,
    signal_task: &super::create::SignalObservation,
    config: &useful_execution::PresentationConfig,
    leaf: ExecutionLeaf,
    end: impl FnOnce(P) -> Result<(), LocalRetryBeginError> + Send + 'static,
) -> super::super::super::CommandResult {
    let Unattempted {
        run_directory,
        attempt_number,
        mirror,
        output,
    } = unattempted;
    // A write without credentials refuses before the run changes. The pending value is dropped
    // unsettled, as `end.rs` drops its own: a waiting run's attempt is already settled, and an
    // abandoned attempt stays as the command found it.
    if let Err(failure) = super::mirror::outcome_credentials(mirror.as_ref(), WITHDRAWN_OUTCOME) {
        let result = output.render_continuation_refusal(
            &run_directory,
            attempt_number,
            failure.code,
            super::mirror::credentials_refusal(),
        );
        signal_task.abort();
        tokio::task::spawn_blocking(move || drop(pending))
            .await
            .map_err(anyhow::Error::new)?;
        return super::create::rejection_exit(result);
    }
    let withdrawn = tokio::task::spawn_blocking(move || {
        end(pending)?;
        if let Some(mirror) = &mirror {
            super::mirror::perform(
                mirror,
                Box::new(|mirror, target| mirror.outcome(target, WITHDRAWN_OUTCOME)),
            );
        }
        Ok::<_, LocalRetryBeginError>(())
    })
    .await;
    signal_task.abort();
    match withdrawn.map_err(anyhow::Error::new)? {
        Ok(()) => {}
        Err(LocalRetryBeginError::Rejected(rejection)) => {
            return super::create::rejection_exit(output.render_retry_rejection(&rejection));
        }
        Err(LocalRetryBeginError::Operational(error)) => {
            return Err(anyhow::Error::new(error).into());
        }
    }
    write_unattempted(
        config,
        command_name(leaf),
        "withdrawn",
        &run_directory,
        attempt_number,
        None,
    )
}

fn reject_continuation(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
    result: WorkflowRunPresentationResult,
) -> super::super::super::CommandResult {
    drop_continuation(pending, signal_task);
    super::create::rejection_exit(result)
}

/// Releases the run lock with the abandoned attempt intact.
fn drop_continuation(
    pending: PendingLocalContinuation,
    signal_task: &super::create::SignalObservation,
) {
    drop(pending);
    signal_task.abort();
}
