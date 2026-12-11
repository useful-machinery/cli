use super::super::continuation::{
    ReachedStage, StageHistory, VisitEntry, entry_inherits, reachable_steps, uses_shared_root,
};
use super::super::step_workspace::{ChildWorkspace, ResolvedWorkspaceCheckpoint};
use super::cloud_retained::open_retained_directory;
use super::*;

/// The ordered visits of the current edge walk. A rebuild moves the cursor back before
/// dispatch. A different route discards the abandoned suffix at its first divergence.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct StageWalk {
    visits: Vec<StageVisit>,
    cursor: usize,
    /// A resumed fan-out keeps the earlier elements of its interrupted visit.
    #[serde(skip_serializing_if = "Option::is_none")]
    resume_visit: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StageVisit {
    step: String,
    attempt: u64,
    children: Vec<VisitChild>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VisitChild {
    #[serde(skip_serializing_if = "Option::is_none")]
    item: Option<u64>,
    ordinal: u64,
}

/// Only visits in this half-open range supply completed work. A repair can also
/// keep the earlier items of the visit at the boundary.
pub(super) struct VisitRange {
    pub(super) start: usize,
    pub(super) boundary: usize,
    keep: usize,
}

#[derive(Clone, Copy)]
pub(super) struct StageReplayEntry {
    pub(super) start: usize,
    pub(super) boundary: usize,
    /// The entry is a recorded visit of a stage other than the requested one.
    pub(super) moved: bool,
}

impl StageWalk {
    fn after_child(
        &self,
        child: &ChildRunDirectory,
        end: usize,
    ) -> Result<&[StageVisit], LocalRunDirectoryError> {
        let visits = &self.reached()[..end];
        let index = visits
            .iter()
            .rposition(|visit| visit.owns_child(child))
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        Ok(&visits[index + 1..])
    }

    pub(super) fn for_workflow(workflow: &ResolvedWorkflow) -> Option<Self> {
        matches!(
            workflow.definition.scheduling,
            super::super::validated::Scheduling::Edges { .. }
        )
        .then(Self::default)
    }

    fn range(
        &self,
        requested: &str,
        replay_start: Option<usize>,
        entry: VisitEntry,
        completed: bool,
    ) -> VisitRange {
        let reached = &self.visits[..self.cursor];
        let selected = !completed && entry.selects_existing();
        let boundary = if selected {
            reached
                .iter()
                .rposition(|visit| visit.step == requested)
                .unwrap_or(self.cursor)
        } else {
            self.cursor
        };
        VisitRange {
            start: replay_start.unwrap_or(boundary).min(boundary),
            boundary,
            keep: boundary + usize::from(entry == VisitEntry::Repair && boundary < self.cursor),
        }
    }

    pub(super) fn imported(&self) -> Self {
        let mut walk = self.clone();
        walk.visits.truncate(walk.cursor);
        walk.resume_visit = None;
        walk
    }

    fn reached(&self) -> &[StageVisit] {
        &self.visits[..self.cursor]
    }

    pub(super) fn start(&mut self, step: &str, attempt: u64) {
        if self
            .visits
            .get(self.cursor)
            .is_none_or(|visit| visit.step != step)
        {
            self.visits.truncate(self.cursor);
            self.resume_visit = None;
            self.visits.push(StageVisit {
                step: step.to_owned(),
                attempt,
                children: Vec::new(),
            });
        }
        let visit = &mut self.visits[self.cursor];
        if self.resume_visit == Some(self.cursor) {
            self.resume_visit = None;
        } else {
            visit.children.clear();
        }
        visit.attempt = attempt;
        self.cursor += 1;
    }

    fn active_mut(
        &mut self,
        step: &str,
        attempt: u64,
    ) -> Result<&mut StageVisit, LocalRunDirectoryError> {
        self.visits[..self.cursor]
            .last_mut()
            .filter(|visit| visit.step == step && visit.attempt == attempt)
            .ok_or(LocalRunDirectoryError::StateConflict)
    }

    pub(super) fn validate(&self, state: &LocalRunStateV2) -> Result<(), LocalRunDirectoryError> {
        if self.cursor > self.visits.len()
            || self
                .resume_visit
                .is_some_and(|index| index < self.cursor || index >= self.visits.len())
            || self.visits.iter().any(|visit| {
                let attempt = visit.attempt_in(state);
                !super::super::schema_common::is_identifier(&visit.step)
                    || attempt.is_none_or(|a| !a.progress.steps.iter().any(|s| s.id == visit.step))
                    || visit
                        .children
                        .iter()
                        .any(|child| child.item == Some(0) || child.ordinal == 0)
                    || visit
                        .children
                        .windows(2)
                        .any(|pair| pair[0].item.is_none() || pair[0].item >= pair[1].item)
            })
        {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        Ok(())
    }
}

impl LocalRunStateV2 {
    pub(super) fn stage_children(
        &self,
        parent: &Path,
        source: u64,
    ) -> Result<Vec<ChildRunDirectory>, LocalRunDirectoryError> {
        let mut children = Vec::new();
        if let Some(walk) = &self.stage_walk {
            for visit in walk
                .reached()
                .iter()
                .filter(|visit| visit.attempt >= source)
            {
                children.extend(visit.children(parent, None)?);
            }
        }
        Ok(children)
    }
}

/// A workspace selected by a child on the recorded edge walk. Its owner is resolved
/// below the current run directory, so moving a record never borrows the old host's path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceOrigin {
    directory: PathBuf,
    by: String,
    rebuild: bool,
    rebuild_binds_point: bool,
    checkpoint: bool,
}

/// A directly entered child's starting workspace and the stage that supplied it.
#[derive(Clone)]
pub struct InheritedWorkspace {
    pub origin: WorkspaceOrigin,
    stage: ChildRunDirectory,
    parent_run: String,
    owner: String,
    preceding_visits: Arc<[PrecedingWorkspaceVisits]>,
}

struct PrecedingWorkspaceVisits {
    directory: PathBuf,
    visits: Vec<StageVisit>,
}

/// The retained part of a creating run's admission. The CLI supplies the launch
/// environment and execution root from the current run.
pub struct CheckpointRunAdmission {
    pub workflow: ResolvedWorkflow,
    pub inputs: ResolvedInputs,
    pub maximum_parallel_steps: usize,
    pub tree: ValidatedTree,
    pub tree_copy: PathBuf,
    pub source_revision: Option<SourceRevisionProvenance>,
    pub run_actor: RunActor,
    pub git_baseline: Option<LocalGitBaseline>,
}

/// The path of recorded children to the step that created the workspace an edge stage needs.
pub struct StageWorkspaceCreator {
    pub child: ChildRunDirectory,
    pub nested: Vec<ChildRunDirectory>,
    pub step: String,
}

impl StageWorkspaceCreator {
    pub fn creating_directory(&self) -> &Path {
        &self.nested.last().unwrap_or(&self.child).directory
    }

    fn owned_by(
        &self,
        parent_run: &str,
        owner: &str,
        pending: &PendingLocalContinuation,
    ) -> Result<bool, LocalRunDirectoryError> {
        let creating_directory = self.creating_directory();
        if pending.run_directory() != creating_directory {
            return Ok(false);
        }
        let mut parent_run = parent_run.to_owned();
        for child in std::iter::once(&self.child).chain(&self.nested) {
            let record = if child.directory == creating_directory {
                let Some(record) = pending.record()? else {
                    return Ok(false);
                };
                record
            } else {
                read_run_record(&open_retained_directory(&child.directory)?)?
            };
            if record.owner != owner
                || !record.parent.as_ref().is_some_and(|parent| {
                    parent.run == parent_run
                        && parent.step == child.step
                        && parent.item == child.item
                })
            {
                return Ok(false);
            }
            parent_run = record.id;
        }
        creator_succeeded(&pending.state, &self.step)
    }
}

fn creator_succeeded(state: &LocalRunStateV2, step: &str) -> Result<bool, LocalRunDirectoryError> {
    let index = LocalRunStateIndex::new(state)?;
    Ok(index.disposition(state.current_attempt_number, step)
        == Some(InheritedDisposition::Succeeded))
}

/// Writes held by a completed stage child, in the workspace it contributed to its caller.
enum StageWorkspaceWrites<'a> {
    CreatedAt(&'a str),
    PassedFrom(&'a ChildRunDirectory),
    Starting,
}

#[derive(Default)]
struct StageWorkspacePoints {
    budget: RetainedReadBudget,
    last: Option<Option<String>>,
}

impl StageWorkspacePoints {
    fn record_creator(
        &mut self,
        creator: &StageWorkspaceCreator,
    ) -> Result<(), LocalRunDirectoryError> {
        let mut children = std::iter::once(&creator.child).chain(&creator.nested).rev();
        let mut child = children
            .next()
            .ok_or(LocalRunDirectoryError::StateConflict)?;
        self.record_run(
            &child.directory,
            StageWorkspaceWrites::CreatedAt(&creator.step),
        )?;
        for parent in children {
            self.record_run(&parent.directory, StageWorkspaceWrites::PassedFrom(child))?;
            child = parent;
        }
        Ok(())
    }

    fn record_run(
        &mut self,
        directory: &Path,
        writes: StageWorkspaceWrites<'_>,
    ) -> Result<bool, LocalRunDirectoryError> {
        let root = open_retained_directory(directory)?;
        let run = read_run(&root)?;
        let state = read_state(&root)?;
        validate_run_state_pair(&run, &state)?;
        let prior = current_attempt(&state)?;
        if prior.imported.is_some() {
            return Ok(false);
        }
        let (workflow, _, _) = load_attempt_retained_execution_with_budget(
            &root,
            &run,
            &state,
            prior,
            &mut self.budget,
        )?;
        let (workspace, creator) = match writes {
            StageWorkspaceWrites::CreatedAt(step) => (
                StepWorkspace::Established {
                    by: step.to_owned(),
                },
                Some(step),
            ),
            _ => (StepWorkspace::Starting, None),
        };
        let mut switched_workspace = false;
        if let Some(walk) = &state.stage_walk {
            match writes {
                StageWorkspaceWrites::PassedFrom(child) => {
                    let visits = walk.after_child(child, walk.cursor)?;
                    self.record_visits(directory, visits, false)?;
                }
                StageWorkspaceWrites::Starting => {
                    let source = state.workspace_source_attempt()?.attempt_number;
                    let visits = walk.reached();
                    let start = visits.partition_point(|visit| visit.attempt < source);
                    switched_workspace = self.record_visits(directory, &visits[start..], true)?;
                }
                StageWorkspaceWrites::CreatedAt(_) => {
                    return Err(LocalRunDirectoryError::StateConflict);
                }
            }
        } else {
            let index = LocalRunStateIndex::new(&state)?;
            if let Some(execution) = index.last_workspace_write(
                &workflow,
                prior,
                &workspace,
                creator,
                &workflow.definition.presentation_order,
            ) {
                self.last = Some(execution.point.clone());
            }
        }
        if !switched_workspace
            && let Some(point) = last_finalizer_workspace_point(&workflow, prior, &workspace)
        {
            self.last = Some(point);
        }
        Ok(switched_workspace || own_workspace_exit(&workflow.definition, &state)?.is_some())
    }

    fn record_visits(
        &mut self,
        directory: &Path,
        visits: &[StageVisit],
        stop_at_new_workspace: bool,
    ) -> Result<bool, LocalRunDirectoryError> {
        for visit in visits {
            if self.record_visit(visit, directory, None)? && stop_at_new_workspace {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn record_visit(
        &mut self,
        visit: &StageVisit,
        directory: &Path,
        before: Option<u64>,
    ) -> Result<bool, LocalRunDirectoryError> {
        let children = visit.children(directory, before)?;
        let mut established = false;
        for child in &children {
            established = self.record_run(&child.directory, StageWorkspaceWrites::Starting)?;
        }
        // A fan-out that visits multiple workspaces returns its incoming workspace.
        Ok(children.len() == 1 && established)
    }
}

/// The last write to the starting workspace in the adopted child's current attempt.
/// A recorded write can have no workspace point.
pub fn last_adopted_workspace_point(
    directory: &Path,
) -> Result<Option<Option<String>>, LocalRunDirectoryError> {
    let mut points = StageWorkspacePoints::default();
    points.record_run(directory, StageWorkspaceWrites::Starting)?;
    Ok(points.last)
}

fn last_finalizer_workspace_point(
    workflow: &ResolvedWorkflow,
    prior: &LocalAttemptV1,
    workspace: &StepWorkspace,
) -> Option<Option<String>> {
    let Some(AttemptFinalizationV1::Complete(complete)) = &prior.finalization else {
        return None;
    };
    let reached = finalizers_that_could_have_run(prior);
    complete
        .finalizers
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            reached.contains(&entry.id.as_str())
                && workflow
                    .definition
                    .finalizers
                    .get(&entry.id)
                    .is_some_and(|node| {
                        &node.body.common().workspace == workspace
                            && wrote_workspace(&node.body, false)
                    })
        })
        .max_by_key(|(position, entry)| {
            let settled = entry
                .settled_at
                .as_deref()
                .and_then(parse_canonical_utc_timestamp);
            (settled, *position)
        })
        .map(|(_, entry)| entry.point.clone())
}

impl WorkspaceOrigin {
    fn path(&self) -> PathBuf {
        self.directory.join(WORKSPACES_DIRECTORY).join(&self.by)
    }

    fn open(&self) -> Result<AdmittedExecutionRoot, LocalRunDirectoryError> {
        let run = open_retained_directory(&self.directory)?;
        let workspaces = open_directory_at(&run, WORKSPACES_DIRECTORY)?;
        let directory = open_directory_at(&workspaces, &self.by)?;
        AdmittedExecutionRoot::admit_workspace(self.path(), directory)
            .map_err(|_| LocalRunDirectoryError::ParentUnavailable)
    }

    /// A creator can rebuild from recorded inputs even if earlier
    /// steps read the incoming checkout. Ask the same planner the child will use.
    fn rebuilds_without_incoming_files(
        &self,
        budget: &mut RetainedReadBudget,
    ) -> Result<bool, LocalRunDirectoryError> {
        let root = open_retained_directory(&self.directory)?;
        let run = read_run(&root)?;
        let state = read_state(&root)?;
        let prior = current_attempt(&state)?;
        if !child_attempt_can_replay(prior) || state.stage_walk.is_some() {
            return Ok(false);
        }
        let (workflow, _, parallelism) =
            load_attempt_retained_execution_with_budget(&root, &run, &state, prior, budget)?;
        let workflow = Arc::new(workflow);
        let mut workflows = RetainedWorkflows::from([(
            resolved_attempt_definition(&run, &state, prior)?,
            Arc::clone(&workflow),
        )]);
        let history = workspace_visit_history(&root, &run, &state, &mut workflows, budget)?;
        let empty = BTreeSet::new();
        let partition = ReplayGraph {
            prior: Some(prior),
            step_starts: &history,
            unfinished: BTreeSet::new(),
            completed_child_replay: true,
            serial: parallelism == 1,
        }
        .partition(
            &workflow,
            checkout_replay_entry(&workflow.definition, &self.by),
            &WorkspaceEntry::RebuildDataflow {
                starting_workspace_supplied: false,
            },
            &empty,
            &empty,
            &empty,
        )
        .map_err(|_| LocalRunDirectoryError::StateInvalid)?;
        let selected = partition.reexecuted.iter().chain(&partition.revalidated);
        Ok(!workspace_replay::needs_source(&workflow, selected, None))
    }

    pub fn open_child_workspace(&self) -> Result<ChildWorkspace, LocalRunDirectoryError> {
        self.open().map(ChildWorkspace::new)
    }

    pub fn declares_checkpoint(&self) -> bool {
        self.checkpoint
    }

    pub fn declares_rebuild(&self) -> bool {
        self.rebuild
    }

    fn rebuild_creator(
        &self,
        child: ChildRunDirectory,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<StageWorkspaceCreator>, LocalRunDirectoryError> {
        let Some(nested) = self.nested_children(&child, budget)? else {
            return Ok(None);
        };
        let root = open_retained_directory(&self.directory)?;
        let state = read_state(&root)?;
        Ok(
            creator_succeeded(&state, &self.by)?.then(|| StageWorkspaceCreator {
                child,
                nested,
                step: self.by.clone(),
            }),
        )
    }

    /// Starts at the resolving run's first child and follows the recorded path to
    /// the creator. A directly entered run supplies no ancestors.
    pub fn resolve_checkpoint(
        &self,
        ancestors: &[ChildRunDirectory],
        mut admit: impl FnMut(CheckpointRunAdmission) -> Result<AdmittedWorkflow, String>,
    ) -> Result<ResolvedWorkspaceCheckpoint, String> {
        let mut budget = RetainedReadBudget::default();
        for child in ancestors
            .iter()
            .take_while(|child| child.directory != self.directory)
        {
            let (retained, _, _) = checkpoint_run_admission(&child.directory, &mut budget)?;
            admit(retained)?;
        }
        let (retained, root, state) = checkpoint_run_admission(&self.directory, &mut budget)?;
        let admitted = admit(retained)?;
        let declaration = admitted
            .workflow()
            .definition
            .workspace_checkpoints
            .get(&self.by)
            .cloned()
            .ok_or_else(|| "workspace_checkpoint_declaration_unavailable".to_owned())?;
        let prior = current_attempt(&state).map_err(|_| CHECKPOINT_RECORD_UNAVAILABLE)?;
        let mut inputs = BTreeMap::new();
        for (name, reference) in &declaration.inputs {
            if reference.source != ResolvedValueSource::WorkspacePoint {
                let value = workspace_rebuild_input(
                    &root,
                    &state,
                    &admitted,
                    prior,
                    &reference.source,
                    None,
                )
                .map_err(|_| "workspace_checkpoint_input_unreadable")?
                .ok_or("input_source_unavailable")?;
                inputs.insert(name.clone(), value);
            }
        }
        Ok(ResolvedWorkspaceCheckpoint {
            creator: self.by.clone(),
            admitted,
            declaration,
            inputs,
        })
    }

    fn nested_children(
        &self,
        child: &ChildRunDirectory,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<Vec<ChildRunDirectory>>, LocalRunDirectoryError> {
        let mut nested = Vec::new();
        let mut directory = child.directory.clone();
        while directory != self.directory {
            let root = open_retained_directory(&directory)?;
            let state = read_state(&root)?;
            let Some(walk) = &state.stage_walk else {
                return Ok(None);
            };
            let Some((origin, next)) =
                walk.stage_exit_before(&state, &directory, walk.cursor, budget)?
            else {
                return Ok(None);
            };
            if &origin != self {
                return Ok(None);
            }
            directory.clone_from(&next.directory);
            nested.push(next);
        }
        Ok(Some(nested))
    }

    fn carry_checkpoint(
        &self,
        workspace: ChildWorkspace,
        child: ChildRunDirectory,
        resolve: impl FnOnce(&Self, &[ChildRunDirectory]) -> Result<ResolvedWorkspaceCheckpoint, String>,
    ) -> ChildWorkspace {
        if !self.declares_checkpoint() {
            return workspace;
        }
        let checkpoint = self
            .nested_children(&child, &mut RetainedReadBudget::default())
            .ok()
            .flatten()
            .ok_or_else(|| CHECKPOINT_RECORD_UNAVAILABLE.to_owned())
            .and_then(|nested| {
                let path = std::iter::once(child).chain(nested).collect::<Vec<_>>();
                resolve(self, &path)
            });
        workspace.with_checkpoint(checkpoint)
    }
}

const CHECKPOINT_RECORD_UNAVAILABLE: &str = "workspace_checkpoint_record_unavailable";

fn checkpoint_run_admission(
    directory: &Path,
    budget: &mut RetainedReadBudget,
) -> Result<(CheckpointRunAdmission, OwnedFd, LocalRunStateV2), &'static str> {
    let retained = (|| {
        let root = open_retained_directory(directory)?;
        let run = read_run(&root)?;
        let state = read_state(&root)?;
        validate_run_state_pair(&run, &state)?;
        let prior = current_attempt(&state)?;
        let execution = load_attempt_retained_execution_full(&root, &run, &state, prior, budget)?;
        Ok::<_, LocalRunDirectoryError>((root, run, state, execution))
    })();
    let (
        root,
        run,
        state,
        (workflow, inputs, maximum_parallel_steps, tree, source_revision, run_actor),
    ) = retained.map_err(|_| CHECKPOINT_RECORD_UNAVAILABLE)?;
    let tree = tree.ok_or("workflow_step_requires_tree")?;
    let tree_copy = tree_copy_directory(directory, &tree);
    let tree = verify_tree_copy(directory, &tree).map_err(|_| "tree_copy_modified")?;
    let git_baseline = run.git_baseline.as_ref().and_then(local_git_baseline);
    Ok((
        CheckpointRunAdmission {
            workflow,
            inputs,
            maximum_parallel_steps,
            tree,
            tree_copy,
            source_revision,
            run_actor,
            git_baseline,
        },
        root,
        state,
    ))
}

/// Find the workspace handed to a run entered directly by its directory. The
/// recorded absolute path identifies that workspace but cannot open it.
fn inherited_workspace(
    mut directory: &Path,
    root: &OwnedFd,
    recorded_root: &Path,
    keep_preceding_visits: bool,
) -> Result<Option<InheritedWorkspace>, LocalRunDirectoryError> {
    let Some(mut child) = read_optional_run_record(root)? else {
        return Ok(None);
    };
    if child.parent.is_some()
        && !same_file(root, &open_retained_directory(directory)?).is_ok_and(|same| same)
    {
        return Err(LocalRunDirectoryError::ParentUnavailable);
    }
    let mut budget = RetainedReadBudget::default();
    let mut preceding_visits = Vec::new();
    while let Some(link) = &child.parent {
        let depth = if link.item.is_some() { 4 } else { 3 };
        let Some(parent) = directory.ancestors().nth(depth) else {
            return Ok(None);
        };
        let Some(ordinal) = directory
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.parse().ok())
        else {
            return Ok(None);
        };
        let named = visit_child_directory(parent, &link.step, link.item, ordinal)?;
        if named.directory != directory {
            return Ok(None);
        }
        let parent_root = open_retained_directory(parent)?;
        let parent_record = read_run_record(&parent_root)?;
        if parent_record.id != link.run || parent_record.owner != child.owner {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        let state = read_state(&parent_root)?;
        validate_run_state_pair(&read_run(&parent_root)?, &state)?;
        if let Some(walk) = &state.stage_walk
            && let Some(boundary) = walk
                .reached()
                .iter()
                .rposition(|visit| visit.owns_child(&named))
        {
            if let Some((origin, stage)) =
                walk.stage_exit_before(&state, parent, boundary, &mut budget)?
            {
                let path = origin.path();
                // A restored parent may have a different directory name. Match the
                // creator by its path below that parent.
                let inherited = path == recorded_root
                    || path
                        .strip_prefix(parent)
                        .is_ok_and(|suffix| recorded_root.ends_with(suffix));
                if inherited && keep_preceding_visits {
                    preceding_visits.push(PrecedingWorkspaceVisits {
                        directory: parent.to_owned(),
                        visits: walk.after_child(&stage, boundary)?.to_vec(),
                    });
                }
                return Ok(inherited.then(|| InheritedWorkspace {
                    origin,
                    stage,
                    parent_run: parent_record.id,
                    owner: parent_record.owner,
                    preceding_visits: preceding_visits.into(),
                }));
            }
            if keep_preceding_visits {
                let source = state.workspace_source_attempt()?.attempt_number;
                let before_child = &walk.reached()[..boundary];
                let start = before_child.partition_point(|visit| visit.attempt < source);
                preceding_visits.push(PrecedingWorkspaceVisits {
                    directory: parent.to_owned(),
                    visits: before_child[start..].to_vec(),
                });
            }
        }
        directory = parent;
        child = parent_record;
    }
    Ok(None)
}

impl PendingLocalRetry {
    pub fn inherited_workspace(&self) -> Result<Option<WorkspaceOrigin>, LocalRunDirectoryError> {
        Ok(inherited_workspace(
            &self.normalized,
            &self.root,
            &self.prior_execution_root()?,
            false,
        )?
        .map(|workspace| workspace.origin))
    }
}

impl InheritedWorkspace {
    /// The last write to this workspace before the directly entered child ran.
    pub fn last_preceding_workspace_point(
        &self,
        creator: &StageWorkspaceCreator,
    ) -> Result<Option<Option<String>>, LocalRunDirectoryError> {
        let mut points = StageWorkspacePoints::default();
        points.record_creator(creator)?;
        // The ancestry walk collected each prefix from the child toward the creator's stage.
        for prefix in self.preceding_visits.iter().rev() {
            points.record_visits(&prefix.directory, &prefix.visits, false)?;
        }
        Ok(points.last)
    }

    pub fn rebuild_creator(&self) -> Result<Option<StageWorkspaceCreator>, LocalRunDirectoryError> {
        self.origin
            .rebuild_creator(self.stage.clone(), &mut RetainedReadBudget::default())
    }

    /// Checks the recorded child links to the locked creating run.
    pub fn owns_rebuild_creator(
        &self,
        creator: &StageWorkspaceCreator,
        pending: &PendingLocalContinuation,
    ) -> Result<bool, LocalRunDirectoryError> {
        if creator.creating_directory() != self.origin.directory || creator.step != self.origin.by {
            return Ok(false);
        }
        creator.owned_by(&self.parent_run, &self.owner, pending)
    }
}

pub(super) fn own_workspace_exit<'a>(
    definition: &'a super::super::validated::ValidatedWorkflow,
    state: &LocalRunStateV2,
) -> Result<Option<&'a str>, LocalRunDirectoryError> {
    if !definition
        .steps
        .values()
        .chain(definition.finalizers.values().map(|node| &node.body))
        .any(|node| node.common().workspace_use == DeclaredWorkspace::New)
    {
        return Ok(None);
    }
    let attempt = current_attempt(state)?;
    let mut reached = finalizers_that_could_have_run(attempt);
    if state.stage_walk.is_none() {
        let index = LocalRunStateIndex::new(state)?;
        reached.extend(
            attempt
                .progress
                .steps
                .iter()
                .filter(|step| match step.state {
                    AttemptStepStateV1::Inherited => {
                        index.disposition(attempt.attempt_number, &step.id)
                            == Some(super::super::runtime::InheritedDisposition::Succeeded)
                    }
                    AttemptStepStateV1::Skipped
                    | AttemptStepStateV1::Blocked
                    | AttemptStepStateV1::NotRun => false,
                    _ => step.started_at.is_some(),
                })
                .map(|step| step.id.as_str()),
        );
    }
    Ok(definition.outgoing_workspace(reached))
}

fn child_exit(
    directory: &Path,
    budget: &mut RetainedReadBudget,
) -> Result<Option<WorkspaceOrigin>, LocalRunDirectoryError> {
    let root = open_retained_directory(directory)?;
    let run = read_run(&root)?;
    let state = read_state(&root)?;
    validate_run_state_pair(&run, &state)?;
    let attempt = current_attempt(&state)?;
    if attempt.imported.is_some() {
        return Ok(None);
    }
    let (workflow, _, _) =
        load_attempt_retained_execution_with_budget(&root, &run, &state, attempt, budget)?;
    if let Some(by) = own_workspace_exit(&workflow.definition, &state)? {
        let rebuild = workflow.definition.workspace_rebuilds.get(by);
        return Ok(Some(WorkspaceOrigin {
            directory: directory.to_owned(),
            by: by.to_owned(),
            rebuild: rebuild.is_some(),
            rebuild_binds_point: rebuild.is_some_and(rebuild_binds_workspace_point),
            checkpoint: workflow.definition.workspace_checkpoints.contains_key(by),
        }));
    }
    match &state.stage_walk {
        Some(walk) => walk.exit_before(&state, directory, walk.cursor, budget),
        None => Ok(None),
    }
}

impl StageWalk {
    fn child_is_imported(
        &self,
        state: &LocalRunStateV2,
        child: &ChildRunDirectory,
        end: usize,
    ) -> bool {
        self.reached()[..end]
            .iter()
            .rfind(|visit| visit.owns_child(child))
            .and_then(|visit| visit.attempt_in(state))
            .is_some_and(|attempt| attempt.imported.is_some())
    }

    fn exit_before(
        &self,
        state: &LocalRunStateV2,
        directory: &Path,
        end: usize,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<WorkspaceOrigin>, LocalRunDirectoryError> {
        Ok(self
            .stage_exit_before(state, directory, end, budget)?
            .map(|(origin, _)| origin))
    }

    fn stage_exit_before(
        &self,
        state: &LocalRunStateV2,
        directory: &Path,
        end: usize,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<(WorkspaceOrigin, ChildRunDirectory)>, LocalRunDirectoryError> {
        let start = state.workspace_source_attempt()?.attempt_number;
        for visit in self.reached()[..end]
            .iter()
            .rev()
            .take_while(|visit| visit.attempt >= start)
        {
            // Fan-out elements are sibling branches. A private directory of one
            // element cannot become every other element's starting workspace.
            if let Some(exit) = visit.workspace_exit(directory, budget)? {
                return Ok(Some(exit));
            }
        }
        Ok(None)
    }
}

impl ChildRunParent {
    fn stage_workspace(
        &self,
        before_current: bool,
    ) -> Result<Option<(WorkspaceOrigin, ChildRunDirectory)>, LocalRunDirectoryError> {
        let state = lock_state(&self.state.current)?;
        let Some(walk) = &state.stage_walk else {
            return Ok(None);
        };
        let end = walk.cursor.saturating_sub(usize::from(before_current));
        walk.stage_exit_before(
            &state,
            &self.normalized,
            end,
            &mut RetainedReadBudget::default(),
        )
    }
}

impl ChildRunParent {
    /// Resolve the incoming checkout at dispatch, after earlier visits have actually run.
    pub fn child_workspace(
        &self,
        incoming: &ChildWorkspace,
        workflow: &ResolvedWorkflow,
        tree: &Path,
        resolve_checkpoint: impl FnOnce(
            &WorkspaceOrigin,
            &[ChildRunDirectory],
        ) -> Result<ResolvedWorkspaceCheckpoint, String>,
    ) -> Result<ChildWorkspace, LocalRunDirectoryError> {
        if let Some((origin, child)) = self.stage_workspace(true)? {
            match origin.open_child_workspace() {
                Ok(workspace) => {
                    return Ok(origin.carry_checkpoint(workspace, child, resolve_checkpoint));
                }
                Err(error) if workflow.needs_incoming_workspace(Some(tree)) => return Err(error),
                Err(_) => {}
            }
        }
        Ok(incoming.clone())
    }

    /// Resolve the workspace reached by the current attempt's stage walk, if any.
    pub fn finalizer_workspace(
        &self,
        resolve_checkpoint: impl FnOnce(
            &WorkspaceOrigin,
            &[ChildRunDirectory],
        ) -> Result<ResolvedWorkspaceCheckpoint, String>,
    ) -> Result<Option<ChildWorkspace>, LocalRunDirectoryError> {
        let reached = {
            let state = lock_state(&self.state.current)?;
            state.finalizer_stage_workspace_path(
                &self.normalized,
                state.current_attempt_number,
                &mut RetainedReadBudget::default(),
            )?
        };
        reached
            .map(|(origin, child)| {
                let workspace = origin.open_child_workspace()?;
                Ok(origin.carry_checkpoint(workspace, child, resolve_checkpoint))
            })
            .transpose()
    }
}

impl PendingLocalContinuation {
    pub fn inherited_workspace(
        &self,
        keep_preceding_visits: bool,
    ) -> Result<Option<InheritedWorkspace>, LocalRunDirectoryError> {
        inherited_workspace(
            &self.normalized,
            &self.root,
            self.prior_execution_root(),
            keep_preceding_visits,
        )
    }

    /// Compare an independently repaired child with the checkout its own visit
    /// received. That checkout can belong to a preceding sibling.
    pub fn child_has_separate_shared_root(
        parent: &Path,
        step: &str,
        child: &Path,
        incoming: &Path,
    ) -> Result<bool, LocalRunDirectoryError> {
        let root = open_retained_directory(child)?;
        let state = read_state(&root)?;
        let actual = Path::new(&current_attempt(&state)?.execution_root);
        if actual == incoming {
            return Ok(false);
        }
        let root = open_retained_directory(parent)?;
        let state = read_state(&root)?;
        if let Some(walk) = &state.stage_walk {
            let boundary = walk.range(step, None, VisitEntry::Selected, false).boundary;
            if let Some(origin) =
                walk.exit_before(&state, parent, boundary, &mut RetainedReadBudget::default())?
                && origin.path() == actual
            {
                return Ok(false);
            }
        }
        child_wrote_execution_root(child.to_owned(), &mut RetainedReadBudget::default())
    }

    pub fn stage_execution_root(
        &self,
        target: &str,
        incoming: &Path,
        child: &ResolvedWorkflow,
        retain_workspace: bool,
    ) -> Result<Option<PathBuf>, LocalRunDirectoryError> {
        let tree = self.tree_copy().map(|(path, _)| path);
        if (incoming != self.prior_execution_root() && !retain_workspace)
            || self.edge_replay_entry.is_some()
        {
            return Ok(Some(incoming.to_owned()));
        }
        let boundary = self
            .state
            .stage_walk
            .as_ref()
            .map(|walk| walk.range(target, None, self.visit_entry, false).boundary);
        Ok(self.checkout_at(boundary, incoming)?.or_else(|| {
            (!child.needs_incoming_workspace(tree.as_deref())).then(|| incoming.to_owned())
        }))
    }

    pub(super) fn checkout_at(
        &self,
        boundary: Option<usize>,
        incoming: &Path,
    ) -> Result<Option<PathBuf>, LocalRunDirectoryError> {
        let Some(walk) = self
            .state
            .stage_walk
            .as_ref()
            .filter(|_| !self.supplied_workspace)
        else {
            return Ok(Some(incoming.to_owned()));
        };
        match walk.exit_before(
            &self.state,
            &self.normalized,
            boundary.unwrap_or(walk.cursor),
            &mut RetainedReadBudget::default(),
        )? {
            Some(origin) => Ok(origin
                .open()
                .ok()
                .map(|root| root.provenance_path().to_owned())),
            None => Ok(Some(incoming.to_owned())),
        }
    }
}

impl LocalRunStateV2 {
    /// An edge finalizer inherits the last checkout reached by its attempt's walk.
    pub(super) fn finalizer_stage_workspace(
        &self,
        directory: &Path,
        attempt: u64,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<WorkspaceOrigin>, LocalRunDirectoryError> {
        Ok(self
            .finalizer_stage_workspace_path(directory, attempt, budget)?
            .map(|(origin, _)| origin))
    }

    fn finalizer_stage_workspace_path(
        &self,
        directory: &Path,
        attempt: u64,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<(WorkspaceOrigin, ChildRunDirectory)>, LocalRunDirectoryError> {
        let Some(walk) = &self.stage_walk else {
            return Ok(None);
        };
        let end = walk
            .reached()
            .partition_point(|visit| visit.attempt <= attempt);
        walk.stage_exit_before(self, directory, end, budget)
    }
}

pub(in crate::workflow) fn current_stage_workspace(
    directory: &Path,
) -> Result<Option<AdmittedExecutionRoot>, LocalRunDirectoryError> {
    let (_, root) = open_run_root(directory)?;
    let state = read_state(&root)?;
    state
        .finalizer_stage_workspace(
            directory,
            state.current_attempt_number,
            &mut RetainedReadBudget::default(),
        )?
        .map(|origin| origin.open())
        .transpose()
}

/// Evaluate shared-root use only for the children selected on this walk.
pub(super) fn stage_history(
    directory: &Path,
    include_readers: bool,
    requested_digest: Option<&str>,
) -> Result<StageHistory, LocalRunDirectoryError> {
    let (directory, root) = open_run_root(directory)?;
    let directory = directory.as_path();
    let state = read_state(&root)?;
    let mut stages = Vec::new();
    let mut budget = RetainedReadBudget::default();
    if let Some(walk) = &state.stage_walk {
        let run = read_run(&root)?;
        let current = resolved_attempt_definition(&run, &state, current_attempt(&state)?)?;
        let digest = requested_digest.unwrap_or(&current.digest.value);
        let start = state.workspace_source_attempt()?.attempt_number;
        for visit in walk.reached() {
            let current_workspace = visit.attempt >= start;
            let attempt = visit
                .attempt_in(&state)
                .ok_or(LocalRunDirectoryError::StateInvalid)?;
            let children_unknown = attempt.imported.is_some() && visit.children.is_empty();
            let wrote = if !current_workspace {
                Some(false)
            } else if children_unknown {
                None
            } else {
                Some(visit.used_execution_root(directory, &mut budget, include_readers, None)?)
            };
            let exit = if current_workspace && !children_unknown {
                visit.workspace_exit(directory, &mut budget)?
            } else {
                None
            };
            let mut needs_incoming = false;
            if let Some((origin, _)) = &exit {
                for child in visit.children(directory, None)? {
                    let child_root = open_retained_directory(&child.directory)?;
                    let child_state = read_state(&child_root)?;
                    let entry = Path::new(&current_attempt(&child_state)?.execution_root);
                    if child_used_execution_root(child.directory, &mut budget, true, Some(entry))? {
                        // A changed caller can dispatch fresh work with different inputs.
                        let definition = resolved_attempt_definition(&run, &state, attempt)?;
                        needs_incoming = definition.digest.value != digest
                            || !origin.rebuilds_without_incoming_files(&mut budget)?;
                        break;
                    }
                }
            }
            stages.push(ReachedStage {
                step: visit.step.clone(),
                used_workspace: wrote,
                established: exit.is_some(),
                rebuild: exit.as_ref().is_some_and(|(origin, _)| origin.rebuild),
                needs_incoming,
            });
        }
    }
    Ok(StageHistory(stages))
}

impl StageVisit {
    fn owns_child(&self, child: &ChildRunDirectory) -> bool {
        self.step == child.step
            && self
                .children
                .iter()
                .any(|entry| entry.item == child.item && entry.ordinal == child.ordinal)
    }

    fn workspace_exit(
        &self,
        directory: &Path,
        budget: &mut RetainedReadBudget,
    ) -> Result<Option<(WorkspaceOrigin, ChildRunDirectory)>, LocalRunDirectoryError> {
        if let [child] = self.children(directory, None)?.as_slice() {
            Ok(child_exit(&child.directory, budget)?.map(|origin| (origin, child.clone())))
        } else {
            Ok(None)
        }
    }

    fn used_execution_root(
        &self,
        directory: &Path,
        budget: &mut RetainedReadBudget,
        include_readers: bool,
        execution_root: Option<&Path>,
    ) -> Result<bool, LocalRunDirectoryError> {
        for child in self.children(directory, None)? {
            if child_used_execution_root(child.directory, budget, include_readers, execution_root)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn attempt_in<'a>(&self, state: &'a LocalRunStateV2) -> Option<&'a LocalAttemptV1> {
        state.recorded_attempt(self.attempt)
    }

    fn children(
        &self,
        parent: &Path,
        before: Option<u64>,
    ) -> Result<Vec<ChildRunDirectory>, LocalRunDirectoryError> {
        self.children
            .iter()
            .filter(|child| before.is_none_or(|limit| child.item.is_some_and(|item| item < limit)))
            .map(|child| visit_child_directory(parent, &self.step, child.item, child.ordinal))
            .collect()
    }
}

fn visit_child_directory(
    parent: &Path,
    step: &str,
    item: Option<u64>,
    ordinal: u64,
) -> Result<ChildRunDirectory, LocalRunDirectoryError> {
    if !super::super::schema_common::is_identifier(step) {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    let name = |n| attempt_directory_name(n).ok_or(LocalRunDirectoryError::StateInvalid);
    let mut directory = parent.join(CHILDREN_DIRECTORY).join(step);
    if let Some(item) = item {
        directory.push(name(item)?);
    }
    directory.push(name(ordinal)?);
    Ok(ChildRunDirectory {
        step: step.to_owned(),
        item,
        ordinal,
        directory,
    })
}

/// The child actually selected at the current stage and item. There can be older
/// directories for the same stage even before this visit dispatches its first child.
pub fn dispatched_child_run(
    requested: &Path,
    step: &str,
) -> Result<Option<(PathBuf, RunState, Option<u64>)>, LocalRunDirectoryError> {
    let (directory, root) = open_run_root(requested)?;
    let state = read_state(&root)?;
    let visit = state
        .stage_walk
        .as_ref()
        .and_then(|walk| walk.reached().last());
    let Some(visit) = visit.filter(|visit| visit.step == step) else {
        return Ok(None);
    };
    let parent = read_run_record(&root)?;
    let positioned =
        fan_out_element(&parent.position).and_then(|(stage, item)| (stage == step).then_some(item));
    let child = match positioned {
        Some(item) => visit.children.iter().find(|child| child.item == Some(item)),
        None => visit.children.last(),
    };
    let Some(child) = child else {
        return Ok(None);
    };
    let child = visit_child_directory(&directory, step, child.item, child.ordinal)?;
    let (_, root) = open_run_root(&child.directory)?;
    let run = read_run_record(&root)?;
    if !run.parent.as_ref().is_some_and(|owner| {
        owner.run == parent.id && owner.step == step && owner.item == child.item
    }) {
        return Err(LocalRunDirectoryError::StateInvalid);
    }
    Ok(Some((child.directory, run.state, child.item)))
}

impl ChildRunParent {
    /// Bind the actual dispatched child to the active visit before it may perform work.
    pub fn record_stage_child(
        &self,
        step: &str,
        item: Option<u64>,
        directory: &Path,
    ) -> Result<(), LocalRunDirectoryError> {
        let ordinal = directory
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse().ok())
            .ok_or(LocalRunDirectoryError::StateInvalid)?;
        if visit_child_directory(&self.normalized, step, item, ordinal)?.directory != directory {
            return Err(LocalRunDirectoryError::StateInvalid);
        }
        self.state.update(|state| {
            if state.current_attempt_number != self.attempt_number {
                return Err(LocalRunDirectoryError::StateConflict);
            }
            let Some(walk) = &mut state.stage_walk else {
                return Ok(());
            };
            let visit = walk.active_mut(step, self.attempt_number)?;
            // Elements dispatch in order. A retry at item N keeps items before N.
            visit.children.retain(|child| child.item < item);
            visit.children.push(VisitChild { item, ordinal });
            Ok(())
        })
    }
}

impl PendingLocalContinuation {
    /// Start from the operator's files when they differ from the checkout at this visit.
    pub fn supply_stage_workspace(
        &mut self,
        from: &[String],
        supplied: &Path,
    ) -> Result<bool, LocalRunDirectoryError> {
        let origin = match (&self.state.stage_walk, self.visit_range(from)) {
            (Some(walk), Some(range)) => walk.exit_before(
                &self.state,
                &self.normalized,
                range.start,
                &mut RetainedReadBudget::default(),
            )?,
            _ => None,
        };
        let selected = origin.map(|origin| origin.path());
        self.supplied_workspace =
            selected.as_deref().unwrap_or(&self.prior_execution_root) != supplied;
        Ok(self.supplied_workspace)
    }

    /// A changed stage that wrote files for the selected visit moves the walk
    /// back, even when the retained root still matches the old visit's entry.
    pub fn select_replacement_stage_entry(
        &mut self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Result<bool, LocalRunDirectoryError> {
        let (Some(walk), Some(range), [requested]) =
            (&self.state.stage_walk, self.visit_range(from), from)
        else {
            return Ok(false);
        };
        if !workflow.definition.steps.contains_key(requested) {
            return Ok(false);
        }
        let copy_root = self.tree_copy().map(|(root, _)| root);
        let reachable = reachable_steps(&workflow.definition, vec![requested]);
        if !uses_shared_root(&workflow.definition, reachable, copy_root.as_deref()) {
            return Ok(false);
        }
        let generations = starting_root_generations(&self.state);
        let entry = walk.reached().get(range.boundary);
        let attempt = match entry {
            Some(visit) => visit
                .attempt_in(&self.state)
                .ok_or(LocalRunDirectoryError::StateInvalid)?,
            None => current_attempt(&self.state)?,
        };
        let generation = generations[&attempt.attempt_number];
        let root = Path::new(&attempt.execution_root);
        let mut budget = RetainedReadBudget::default();
        for (index, visit) in walk.reached()[..range.boundary].iter().enumerate() {
            if generations[&visit.attempt] == generation
                && self
                    .step_starts
                    .writer_changed_at(workflow, visit.attempt, &visit.step)
                && visit.used_execution_root(&self.normalized, &mut budget, false, Some(root))?
            {
                self.edge_replay_entry = Some(StageReplayEntry {
                    start: index,
                    boundary: range.boundary,
                    moved: visit.step != *requested,
                });
                // A removed contributor identifies the invalid historical entry, but
                // cannot be scheduled. The shared entry check sends it through handover.
                if !workflow.definition.steps.contains_key(&visit.step) {
                    return Ok(true);
                }
                self.workspace_entry = WorkspaceEntry::Stages(vec![visit.step.clone()]);
                self.restarted_stages = walk.reached()[index..]
                    .iter()
                    .filter(|visit| workflow.definition.steps.contains_key(&visit.step))
                    .map(|visit| visit.step.clone())
                    .collect();
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn continue_interrupted_visit(&mut self) {
        self.visit_entry = VisitEntry::Repair;
    }

    pub fn follow_stage_edge(&mut self) {
        self.visit_entry = VisitEntry::Chained;
    }

    /// A wait can either continue the child it names or route to a new visit.
    pub fn follow_stage_wait(&mut self, wait: &WaitRecord, target: &str) {
        self.visit_entry = VisitEntry::for_wait(wait, target);
    }

    pub(super) fn visit_range(&self, from: &[String]) -> Option<VisitRange> {
        let walk = self.state.stage_walk.as_ref()?;
        let [requested] = from else {
            return None;
        };
        Some(walk.range(
            requested,
            self.edge_replay_entry.map(|entry| entry.start),
            self.visit_entry,
            self.completed_child_replay,
        ))
    }

    /// Returns the latest reached creator whose rebuild may avoid replaying its stage.
    /// A creating stage the requested entry runs again is replayed instead.
    pub fn stage_workspace_creator(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Result<Option<StageWorkspaceCreator>, LocalRunDirectoryError> {
        let [requested] = from else {
            return Ok(None);
        };
        if !matches!(self.workspace_entry, WorkspaceEntry::Stages(_))
            || self.restarted_stages.is_empty()
        {
            return Ok(None);
        }
        let (Some(walk), Some(range)) = (&self.state.stage_walk, self.visit_range(from)) else {
            return Ok(None);
        };
        let Some((origin, child)) = walk.stage_exit_before(
            &self.state,
            &self.normalized,
            range.boundary,
            &mut RetainedReadBudget::default(),
        )?
        else {
            return Ok(None);
        };
        if !origin.rebuild
            || !self.restarted_stages.contains(&child.step)
            || !entry_inherits(
                &workflow.definition,
                requested,
                &self.prior_unfinished_steps(),
                &child.step,
            )
        {
            return Ok(None);
        }
        origin.rebuild_creator(child, &mut RetainedReadBudget::default())
    }

    /// Whether the creator's stage visit came from a predecessor attempt.
    pub fn stage_workspace_creator_is_imported(
        &self,
        creator: &StageWorkspaceCreator,
        from: &[String],
    ) -> bool {
        matches!((&self.state.stage_walk, self.visit_range(from)), (Some(walk), Some(range))
            if walk.child_is_imported(&self.state, &creator.child, range.boundary))
    }

    /// Finds an absent workspace whose creator's stage was copied into this successor.
    pub fn imported_stage_workspace_creator(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Result<Option<StageWorkspaceCreator>, LocalRunDirectoryError> {
        let (Some(walk), Some(range), [step]) =
            (&self.state.stage_walk, self.visit_range(from), from)
        else {
            return Ok(None);
        };
        if !self
            .state
            .attempts
            .iter()
            .any(|attempt| attempt.imported.is_some())
            || !self.stage_needs_incoming_workspace(workflow, step)
        {
            return Ok(None);
        }
        // A child this run continues in place inherits writers of its own. Only a fresh
        // stage child starts from the last settled point, which is the one this rebuild binds.
        if range.keep > range.boundary && self.imported_prior().is_none() {
            return Ok(None);
        }
        let mut budget = RetainedReadBudget::default();
        let Some((origin, child)) =
            walk.stage_exit_before(&self.state, &self.normalized, range.boundary, &mut budget)?
        else {
            return Ok(None);
        };
        if !origin.declares_rebuild()
            || !walk.child_is_imported(&self.state, &child, range.boundary)
            || origin.open().is_ok()
        {
            return Ok(None);
        }
        origin.rebuild_creator(child, &mut budget)
    }

    /// An upgrade imports the recorded stages without their files. Check that the
    /// selected stage can recover its incoming workspace from an imported creator.
    pub fn successor_workspace_miss(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        wait: Option<&WaitRecord>,
        run: &str,
    ) -> Result<Option<CarryMiss>, LocalRunDirectoryError> {
        let (Some(walk), [step]) = (&self.state.stage_walk, from) else {
            return Ok(None);
        };
        if !matches!(
            workflow.definition.steps.get(step),
            Some(super::super::validated::ValidatedStep::Workflow(_))
        ) || !super::super::continuation::stage_needs_incoming(
            &workflow.definition,
            step,
            Some(&workflow.source.source_root),
        ) {
            return Ok(None);
        }
        let entry = wait.map_or(VisitEntry::Selected, |wait| {
            VisitEntry::for_wait(wait, step)
        });
        let range = walk.range(step, None, entry, false);
        let mut budget = RetainedReadBudget::default();
        let Some((origin, child)) =
            walk.stage_exit_before(&self.state, &self.normalized, range.boundary, &mut budget)?
        else {
            return Ok(None);
        };
        let creating_stage = child.step.clone();
        if origin.declares_rebuild()
            && let Some(creator) = origin.rebuild_creator(child, &mut budget)?
            && (!origin.rebuild_binds_point
                || self
                    .settled_stage_workspace_point(&creator, walk, &range)?
                    .flatten()
                    .is_some())
        {
            return Ok(None);
        }
        Ok(Some(CarryMiss {
            code: "workspace_unresolved",
            message: format!(
                "Step `{step}` needs the workspace created by `{creating_stage}/{}`. Upgrade from the creating stage with `useful workflow run upgrade {run} --from {creating_stage}`.",
                origin.by,
            ),
        }))
    }

    /// Checks every recorded child link from this run to the locked workspace creator.
    pub fn owns_stage_workspace_creator(
        &self,
        creator: &StageWorkspaceCreator,
        pending: &PendingLocalContinuation,
    ) -> Result<bool, LocalRunDirectoryError> {
        let Some(record) = self.record()? else {
            return Ok(false);
        };
        creator.owned_by(&record.id, &record.owner, pending)
    }

    /// The last writer in the creator's retained run and the stages this selection keeps.
    pub fn last_settled_stage_workspace_point(
        &self,
        creator: &StageWorkspaceCreator,
        from: &[String],
    ) -> Result<Option<Option<String>>, LocalRunDirectoryError> {
        let (Some(walk), Some(range)) = (&self.state.stage_walk, self.visit_range(from)) else {
            return Err(LocalRunDirectoryError::StateConflict);
        };
        self.settled_stage_workspace_point(creator, walk, &range)
    }

    fn settled_stage_workspace_point(
        &self,
        creator: &StageWorkspaceCreator,
        walk: &StageWalk,
        range: &VisitRange,
    ) -> Result<Option<Option<String>>, LocalRunDirectoryError> {
        let mut points = StageWorkspacePoints::default();
        points.record_creator(creator)?;
        let visits = walk.after_child(&creator.child, range.boundary)?;
        points.record_visits(&self.normalized, visits, false)?;
        self.record_kept_workspace_points(walk, range, &mut points)?;
        Ok(points.last)
    }

    pub(super) fn last_inherited_stage_starting_workspace_point(
        &self,
        from: &[String],
    ) -> Result<Option<Option<String>>, LocalRunDirectoryError> {
        let (Some(walk), Some(range)) = (&self.state.stage_walk, self.visit_range(from)) else {
            return Ok(None);
        };
        let mut points = StageWorkspacePoints::default();
        let visits = &walk.reached()[..range.start];
        let source = self.state.workspace_source_attempt()?.attempt_number;
        let start = visits.partition_point(|visit| visit.attempt < source);
        let switched = points.record_visits(&self.normalized, &visits[start..], true)?;
        if !switched && range.start == range.boundary {
            self.record_kept_workspace_points(walk, &range, &mut points)?;
        }
        Ok(points.last)
    }

    fn record_kept_workspace_points(
        &self,
        walk: &StageWalk,
        range: &VisitRange,
        points: &mut StageWorkspacePoints,
    ) -> Result<(), LocalRunDirectoryError> {
        if range.keep > range.boundary {
            let visit = &walk.visits[range.boundary];
            let item = match self.wait()? {
                Some(wait) => wait.fan_out_element().map(|(_, item)| item),
                None => position_element(&self.root, &visit.step)?,
            };
            if let Some(item) = item {
                points.record_visit(visit, &self.normalized, Some(item))?;
            }
        }
        Ok(())
    }

    /// The recorded visit the replay entry restarts, and the attempt that ran it.
    fn restarted_visit(&self) -> Option<(StageReplayEntry, &StageVisit, &LocalAttemptV1)> {
        let entry = self.edge_replay_entry?;
        let walk = self.state.stage_walk.as_ref()?;
        let visit = walk.visits.get(entry.start..entry.boundary)?.first()?;
        Some((entry, visit, visit.attempt_in(&self.state)?))
    }

    /// A replay can move into an earlier attempt. That visit's attempt supplies the
    /// inherited results, and its visits from the replay entry onward must run again.
    pub(super) fn replay_inheritance(
        &self,
    ) -> Option<(&LocalAttemptV1, impl Iterator<Item = &String>)> {
        let (entry, _, attempt) = self.restarted_visit()?;
        if attempt.attempt_number >= self.state.current_attempt_number {
            return None;
        }
        let replayed = self.state.stage_walk.as_ref()?.visits[entry.start..]
            .iter()
            .filter(move |visit| visit.attempt == attempt.attempt_number)
            .map(|visit| &visit.step);
        Some((attempt, replayed))
    }

    /// The recorded visit supplying the restarted stage's control inputs: one an earlier
    /// attempt ran, or one the latest attempt ran when the entry moved back to it from the
    /// requested stage. The attempt's continuation record then says the same, by
    /// `ContinuationRecordV1::control_replay_source`.
    pub fn replay_control_source(&self) -> Option<ReplayControlSource> {
        let (entry, visit, attempt) = self.restarted_visit()?;
        (entry.moved || attempt.attempt_number < self.state.current_attempt_number).then(|| {
            ReplayControlSource {
                attempt_number: attempt.attempt_number,
                step: visit.step.clone(),
            }
        })
    }

    pub(super) fn continued_walk(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
    ) -> Option<StageWalk> {
        let mut walk = StageWalk::for_workflow(workflow)?;
        if let Some(recorded) = &self.state.stage_walk {
            walk.clone_from(recorded);
        }
        if (self.visit_entry != VisitEntry::Chained || self.edge_replay_entry.is_some())
            && let Some(range) = self.visit_range(from)
        {
            walk.cursor = range.start;
            walk.visits.truncate(range.keep);
            walk.resume_visit = (range.keep > range.boundary).then_some(range.boundary);
        }
        Some(walk)
    }

    /// The reusable child dispatches of the prefix, plus the completed items of a
    /// matching repair visit whose workspace still needs replay. Imported visits
    /// replay with fresh children. A new route has no child to reuse after the boundary.
    pub async fn completed_handover_children(
        &self,
        workflow: &ResolvedWorkflow,
        from: &[String],
        repair_target: Option<&str>,
    ) -> Result<Vec<(String, Vec<ChildRunDirectory>)>, LocalRunDirectoryError> {
        let (Some(walk), Some(range)) = (&self.state.stage_walk, self.visit_range(from)) else {
            return Ok(Vec::new());
        };
        let children = |visit: &StageVisit, before| {
            let imported = visit
                .attempt_in(&self.state)
                .is_some_and(|attempt| attempt.imported.is_some());
            if !imported
                && self
                    .step_starts
                    .child_work_matches_at(workflow, visit.attempt, &visit.step)
            {
                visit.children(&self.normalized, before)
            } else {
                Ok(Vec::new())
            }
        };
        let mut stages = Vec::new();
        for visit in &walk.visits[range.start..range.boundary] {
            stages.push((visit.step.clone(), children(visit, None)?));
        }
        if !self.starting_workspace_rebuilt
            && let Some(target) = repair_target
            && self.visit_entry == VisitEntry::Repair
            && let Some(visit) = walk
                .visits
                .get(range.boundary)
                .filter(|visit| visit.step == target)
        {
            let before = self
                .wait()?
                .and_then(|wait| wait.fan_out_element().map(|(_, item)| item));
            if before.is_some() || stages.iter().any(|(step, _)| step == target) {
                let children = match before {
                    Some(item) => children(visit, Some(item))?,
                    None => Vec::new(),
                };
                stages.push((target.to_owned(), children));
            }
        }
        tokio::task::spawn_blocking(move || {
            let mut completed = Vec::new();
            for (step, children) in stages {
                let mut eligible = Vec::new();
                for child in children {
                    let (_, root) = open_run_root(&child.directory)?;
                    let run = read_run(&root)?;
                    let state = read_state(&root)?;
                    validate_run_state_pair(&run, &state)?;
                    if state.attempts.last().is_some_and(child_attempt_can_replay) {
                        eligible.push(child);
                    }
                }
                completed.push((step, eligible));
            }
            Ok(completed)
        })
        .await
        .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)?
    }
}
