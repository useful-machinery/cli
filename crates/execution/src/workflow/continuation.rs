use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use time::OffsetDateTime;

use super::admission::{ResolvedInput, ResolvedInputs};
use super::document::{DeclaredWorkspace, FailurePolicy, Output};
use super::local_run::LocalRunDirectoryError;
use super::resolution::{ResolvedWorkflow, resolve_workflow_file};
use super::validated::{
    ResolvedOutputSource, ResolvedValueSource, Scheduling, StepWorkspace, ValidatedEdgeTarget,
    ValidatedMessageSource, ValidatedStep, ValidatedWorkflow, WorkflowNode, WorkflowNodeRole,
    WorkflowValueType,
};
use super::wait::{Operand, WaitRecord, WaitRelease, parse_where};

pub(super) enum WorkspaceEntry {
    Retained(BTreeSet<StepWorkspace>),
    RebuildDataflow { starting_workspace_supplied: bool },
    Stages(Vec<String>),
}

impl WorkspaceEntry {
    pub(super) fn supplies(&self, workspace: &StepWorkspace) -> bool {
        match self {
            Self::Retained(supplied) => supplied.contains(workspace),
            Self::RebuildDataflow {
                starting_workspace_supplied,
            } => *starting_workspace_supplied && *workspace == StepWorkspace::Starting,
            Self::Stages(_) => false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Partition {
    pub(super) from_steps: Vec<String>,
    pub(crate) reexecuted: Vec<String>,
    pub(crate) revalidated: Vec<String>,
    pub(crate) inherited: Vec<String>,
    pub(crate) rebuilt: Vec<String>,
    pub(super) shared_root_displaced: bool,
}

impl Partition {
    pub(super) fn finalizers_only(
        workflow: &ValidatedWorkflow,
        not_reached: &BTreeSet<&str>,
    ) -> Self {
        // Keep the partition exhaustive, including stages the edge walk never reached.
        let (reexecuted, inherited) = workflow
            .presentation_order
            .iter()
            .cloned()
            .partition(|id| not_reached.contains(id.as_str()));
        Self {
            from_steps: Vec::new(),
            reexecuted,
            revalidated: Vec::new(),
            inherited,
            rebuilt: Vec::new(),
            shared_root_displaced: false,
        }
    }

    pub(super) fn replay_uninherited(
        &mut self,
        workflow: &ValidatedWorkflow,
        non_inheritable: &BTreeSet<&str>,
    ) {
        self.inherited
            .retain(|id| !non_inheritable.contains(id.as_str()));
        self.reexecuted = workflow
            .presentation_order
            .iter()
            .filter(|id| non_inheritable.contains(id.as_str()) || self.reexecuted.contains(id))
            .cloned()
            .collect();
    }
}

/// Resolve selections against the new definition, never against the prior attempt. The
/// validated presentation order is Kahn order with source-index tie breaking. An
/// edge-scheduled continuation names exactly one step and also re-executes every step in
/// `unfinished`, those the prior attempt left neither succeeded nor inherited, so the walk
/// restarts from the named step and reaches or leaves each of them `not_reached`; a
/// dataflow caller passes an empty set.
pub(crate) fn partition(
    workflow: &ValidatedWorkflow,
    from: &[String],
    unfinished: &BTreeSet<String>,
    unavailable_workspaces: &BTreeSet<String>,
    reusable: &BTreeSet<String>,
    recorded_writers: &BTreeSet<String>,
    reconsidered: &BTreeSet<String>,
) -> Result<Partition, Vec<String>> {
    let mut seen = BTreeSet::new();
    let invalid = from
        .iter()
        .filter(|id| !seen.insert((*id).clone()) || !workflow.steps.contains_key(*id))
        .cloned()
        .collect::<Vec<_>>();
    if (from.is_empty() && reconsidered.is_empty()) || !invalid.is_empty() {
        return Err(invalid);
    }
    let edges = matches!(workflow.scheduling, Scheduling::Edges { .. });
    if edges && from.len() > 1 {
        return Err(from[1..].to_vec());
    }

    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for id in &workflow.presentation_order {
        let Some(step) = workflow.steps.get(id) else {
            return Err(vec![id.clone()]);
        };
        for prerequisite in &step.common().prerequisites {
            dependents
                .entry(&prerequisite.producer)
                .or_default()
                .push(id);
        }
        // An edge-scheduled step has no prerequisites; the later steps its edges can start,
        // a wait's hand-back step among them, are its dependents, so a resume re-executes
        // the walk from it. An edge naming the step itself or an earlier step adds none, so
        // the producer a continued step reads stays inherited.
        if let ValidatedStep::Workflow(step) = step {
            let mut targets = Vec::new();
            for target in step.edges.values() {
                edge_step_targets(target, &mut targets);
            }
            let position = |step: &str| workflow.source_order.iter().position(|id| id == step);
            let producer = position(id);
            dependents.entry(id).or_default().extend(
                targets
                    .into_iter()
                    .filter(|target| position(target) > producer),
            );
        }
    }
    let roots = from.iter().chain(reconsidered).cloned().collect::<Vec<_>>();
    let mut reexecuted = dependent_closure(&roots, &dependents);
    let mut rebuilt = Vec::new();
    if edges {
        reexecuted.extend(unfinished.iter().map(String::as_str));
    } else {
        // Each consumer of a workspace unavailable at its entry also selects its
        // establishing step. Following these links and the ordinary dependents gives
        // the full closure.
        let rebuild = unavailable_workspaces
            .iter()
            .filter(|id| {
                workflow
                    .steps
                    .get(*id)
                    .is_some_and(|step| step.common().workspace_use == DeclaredWorkspace::New)
            })
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if !rebuild.is_empty() {
            for (id, step) in &workflow.steps {
                if let Some(StepWorkspace::Established { by }) = inherited_workspace(step)
                    && rebuild.contains(by.as_str())
                {
                    dependents.entry(id).or_default().push(by);
                }
            }
            let expanded = dependent_closure(&roots, &dependents);
            rebuilt = workflow
                .presentation_order
                .iter()
                .filter(|id| {
                    rebuild.contains(id.as_str())
                        && expanded.contains(id.as_str())
                        && !reexecuted.contains(id.as_str())
                })
                .cloned()
                .collect();
            reexecuted = expanded;
        }
    }
    // A new workspace starts empty. Once its step succeeded, the result can
    // survive a missing directory unless selected work needs the files it left.
    let needed_workspaces: BTreeSet<_> = reexecuted
        .iter()
        .filter_map(|id| workflow.steps.get(*id).and_then(inherited_workspace))
        .chain(
            workflow
                .finalizers
                .values()
                .filter_map(|node| inherited_workspace(&node.body)),
        )
        .collect();
    let mut partition = Partition {
        from_steps: from.to_vec(),
        reexecuted: Vec::new(),
        revalidated: Vec::new(),
        inherited: Vec::new(),
        rebuilt,
        shared_root_displaced: false,
    };
    for id in &workflow.presentation_order {
        if !reexecuted.contains(id.as_str()) {
            partition.inherited.push(id.clone());
            continue;
        }
        let step = workflow.steps[id].common();
        if edges
            || !reusable.contains(id)
            || seen.contains(id)
            || recorded_writers.contains(id)
            || matches!(
                step.workspace_use,
                DeclaredWorkspace::Read | DeclaredWorkspace::Write
            )
            || (step.workspace_use == DeclaredWorkspace::New
                && needed_workspaces.contains(&step.workspace))
        {
            partition.reexecuted.push(id.clone());
        } else {
            partition.revalidated.push(id.clone());
        }
    }
    Ok(partition)
}

fn inherited_workspace(step: &ValidatedStep) -> Option<&StepWorkspace> {
    let common = step.common();
    matches!(
        common.workspace_use,
        DeclaredWorkspace::Read | DeclaredWorkspace::Write
    )
    .then_some(&common.workspace)
}

/// A recovery handler runs in the failed step's directory and can write even for a read step.
pub(super) fn wrote_workspace(step: &ValidatedStep, ran_handler: bool) -> bool {
    workspace_use_wrote(step.common().workspace_use, ran_handler)
}

pub(super) fn workspace_checkpoint_creator<'a>(
    workflow: &ValidatedWorkflow,
    step: &'a ValidatedStep,
    may_run_handler: bool,
) -> Option<&'a str> {
    let StepWorkspace::Established { by } = &step.common().workspace else {
        return None;
    };
    (wrote_workspace(step, may_run_handler) && workflow.workspace_checkpoints.contains_key(by))
        .then_some(by.as_str())
}

fn workspace_use_wrote(use_kind: DeclaredWorkspace, ran_handler: bool) -> bool {
    match use_kind {
        DeclaredWorkspace::New | DeclaredWorkspace::Write => true,
        DeclaredWorkspace::Read => ran_handler,
        DeclaredWorkspace::None => false,
    }
}

fn finalizers_need_starting_workspace(workflow: &ValidatedWorkflow) -> bool {
    workflow
        .finalizers
        .values()
        .any(|finalizer| inherited_workspace(&finalizer.body) == Some(&StepWorkspace::Starting))
}

fn dependent_closure<'a>(
    from: &'a [String],
    dependents: &BTreeMap<&'a str, Vec<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut selected = from.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let mut queue = from.iter().map(String::as_str).collect::<VecDeque<_>>();
    while let Some(id) = queue.pop_front() {
        for dependent in dependents.get(id).into_iter().flatten() {
            if selected.insert(dependent) {
                queue.push_back(dependent);
            }
        }
    }
    selected
}

/// The steps an edge can start: a step target, a wait's `then` and `onHandBack`, and a
/// limited edge's `then` and `else`; an exit starts none.
fn edge_step_targets<'a>(target: &'a ValidatedEdgeTarget, targets: &mut Vec<&'a str>) {
    match target {
        ValidatedEdgeTarget::Step(id) => targets.push(id),
        ValidatedEdgeTarget::Exit(_) => {}
        ValidatedEdgeTarget::Limited { then, else_, .. }
        | ValidatedEdgeTarget::HostWait { then, else_, .. } => {
            targets.push(then);
            edge_step_targets(else_, targets);
        }
        ValidatedEdgeTarget::Wait {
            then, on_hand_back, ..
        } => {
            edge_step_targets(then, targets);
            targets.extend(on_hand_back.as_deref());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PriorState {
    Succeeded,
    Skipped,
    Inherited,
    Unsatisfied,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdmissionViolation {
    InvalidFrom {
        id: String,
    },
    Node {
        id: String,
        prior: Option<PriorState>,
    },
    RequiredSkipped {
        consumer: String,
        producer: String,
    },
    Reference {
        reference: String,
    },
}

pub(super) type StepStart = (u64, OffsetDateTime);

#[derive(Clone, Copy)]
pub(super) struct StepTiming {
    pub(super) verified: bool,
    pub(super) start: StepStart,
    pub(super) settled_at: Option<OffsetDateTime>,
}

impl StepTiming {
    pub(super) fn order(self) -> (StepStart, bool) {
        // The engine verifies results before dispatching new commands in the same commit.
        (self.start, !self.verified)
    }

    fn precedes(self, later: StepStart, serial: bool) -> bool {
        // Both times are commit times. Waiting for a slot starts a visit in the
        // same commit that settles the preceding one.
        self.order() < (later, true)
            && (self.verified
                || self.start.0 != later.0
                || serial
                || self
                    .settled_at
                    .is_some_and(|settled| self.start.1 < settled && settled <= later.1))
    }
}

/// Workspace facts from each step's latest visit, resolved under the definition it ran.
#[derive(Clone, Default)]
pub(super) struct StepStartHistory {
    steps: BTreeMap<String, WorkspaceVisit>,
    establishments: BTreeMap<String, StepStart>,
    definitions: BTreeMap<u64, Arc<ResolvedWorkflow>>,
    starting_generation: u64,
}

#[derive(Clone)]
struct WorkspaceVisit {
    timing: StepTiming,
    workspace: StepWorkspace,
    use_kind: DeclaredWorkspace,
    generation: Option<WorkspaceGeneration>,
    recovery_wrote: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WorkspaceGeneration {
    Starting(u64),
    Established(StepStart),
}

impl WorkspaceVisit {
    fn same_generation(&self, other: &Self) -> bool {
        self.workspace == other.workspace
            && (self.timing.start.0 == other.timing.start.0
                || self.generation.is_some() && self.generation == other.generation)
    }

    fn precedes(&self, later: &Self, serial: bool) -> bool {
        self.same_generation(later) && self.timing.precedes(later.timing.start, serial)
    }

    fn wrote(&self) -> bool {
        workspace_use_wrote(self.use_kind, self.recovery_wrote)
    }
}

/// Where an ordinary step or finalizer accesses files. A new visit has no prior timing.
#[derive(Clone, Copy)]
struct WorkspaceAccess<'a> {
    workspace: &'a StepWorkspace,
    visit: Option<&'a WorkspaceVisit>,
}

impl WorkspaceAccess<'_> {
    fn may_observe(self, writer: &WorkspaceVisit, serial: bool) -> bool {
        self.workspace == &writer.workspace
            && self.visit.is_none_or(|reader| {
                reader.same_generation(writer)
                    && !reader.timing.precedes(writer.timing.start, serial)
            })
    }
}

pub(super) struct DataflowReplay {
    pub(super) roots: Vec<String>,
    pub(super) consumers: Vec<String>,
    pub(super) displaced: BTreeSet<StepWorkspace>,
}

impl StepStartHistory {
    pub(super) fn on_starting_root(generation: u64) -> Self {
        Self {
            starting_generation: generation,
            ..Self::default()
        }
    }

    pub(super) fn record(
        &mut self,
        id: &str,
        timing: StepTiming,
        step: &ValidatedStep,
        starting_generation: u64,
        ran_handler: bool,
    ) {
        let common = step.common();
        let workspace = common.workspace.clone();
        let use_kind = common.workspace_use;
        if use_kind == DeclaredWorkspace::New
            && let StepWorkspace::Established { by } = &workspace
        {
            self.establishments.insert(by.clone(), timing.start);
        }
        let generation = match &workspace {
            StepWorkspace::Starting => Some(WorkspaceGeneration::Starting(starting_generation)),
            StepWorkspace::Established { by } => self
                .establishments
                .get(by)
                .copied()
                .map(WorkspaceGeneration::Established),
        };
        let recovery_wrote = ran_handler
            || self.steps.get(id).is_some_and(|previous| {
                previous.workspace == workspace
                    && previous.generation == generation
                    && previous.use_kind == use_kind
                    && previous.recovery_wrote
            });
        self.steps.insert(
            id.to_owned(),
            WorkspaceVisit {
                timing,
                workspace,
                use_kind,
                generation,
                recovery_wrote,
            },
        );
    }

    pub(super) fn record_definition(&mut self, attempt: u64, workflow: &Arc<ResolvedWorkflow>) {
        self.definitions.insert(attempt, Arc::clone(workflow));
    }

    pub(super) fn child_work_matches_at(
        &self,
        workflow: &ResolvedWorkflow,
        attempt: u64,
        id: &str,
    ) -> bool {
        self.definitions
            .get(&attempt)
            .is_some_and(|previous| workflow.child_work_matches(previous, id))
    }

    pub(super) fn writer_changed_at(
        &self,
        workflow: &ResolvedWorkflow,
        attempt: u64,
        id: &str,
    ) -> bool {
        self.definitions
            .get(&attempt)
            .is_some_and(|previous| writer_changed(workflow, previous, id))
    }

    fn current_visit(&self, id: &str) -> Option<&WorkspaceVisit> {
        let visit = self.steps.get(id)?;
        if let StepWorkspace::Established { by } = &visit.workspace
            && visit.generation
                != self
                    .establishments
                    .get(by)
                    .copied()
                    .map(WorkspaceGeneration::Established)
        {
            return None;
        }
        Some(visit)
    }

    fn matching_visit(&self, id: &str, step: &ValidatedStep) -> Option<&WorkspaceVisit> {
        let visit = self.current_visit(id)?;
        let common = step.common();
        (visit.workspace == common.workspace && visit.use_kind == common.workspace_use)
            .then_some(visit)
    }

    pub(super) fn wrote_workspace(&self, id: &str, step: &ValidatedStep) -> bool {
        self.matching_visit(id, step)
            .is_some_and(WorkspaceVisit::wrote)
    }

    pub(super) fn starting_workspace_readers<'a>(
        &'a self,
        workflow: &'a ValidatedWorkflow,
    ) -> impl Iterator<Item = &'a String> {
        workflow.steps.iter().filter_map(|(id, node)| {
            let common = node.common();
            (common.workspace == StepWorkspace::Starting
                && common.workspace_use == DeclaredWorkspace::Read
                && self.steps.contains_key(id))
            .then_some(id)
        })
    }

    /// Expand one dataflow selection against the files its steps and finalizers can observe.
    /// The ordinary execution loop verifies results for the consumers reached here.
    pub(super) fn dataflow_workspace_replay(
        &self,
        workflow: &ResolvedWorkflow,
        plan: &Partition,
        unavailable: &BTreeSet<String>,
        entry: &WorkspaceEntry,
        serial: bool,
    ) -> DataflowReplay {
        let definition = &workflow.definition;
        let mut consumers = Vec::new();
        let mut writers = Vec::new();
        for id in plan.reexecuted.iter().chain(&plan.revalidated) {
            let step = &definition.steps[id];
            let visit = self.matching_visit(id, step);
            let access = WorkspaceAccess {
                workspace: &step.common().workspace,
                visit,
            };
            if inherited_workspace(step).is_some() {
                consumers.push(access);
            }
            // A writer on its first visit follows the previously completed work.
            if let Some(prior) = self.current_visit(id)
                && prior.workspace == *access.workspace
                && wrote_workspace(step, visit.is_some_and(|v| v.recovery_wrote))
            {
                writers.push(prior);
            }
        }
        // Finalizers see the directory after the ordinary steps finish.
        consumers.extend(definition.finalizers.values().filter_map(|finalizer| {
            inherited_workspace(&finalizer.body).map(|workspace| WorkspaceAccess {
                workspace,
                visit: None,
            })
        }));
        let rebuilt: BTreeSet<_> = consumers
            .iter()
            .map(|access| access.workspace)
            .filter(|workspace| match workspace {
                StepWorkspace::Starting => !entry.supplies(workspace),
                StepWorkspace::Established { by } => unavailable.contains(by),
            })
            .collect();

        let mut roots = plan.from_steps.iter().collect::<BTreeSet<_>>();
        let mut reconsidered = Vec::new();
        if rebuilt.contains(&StepWorkspace::Starting) {
            reconsidered.extend(self.starting_workspace_readers(definition).cloned());
        }
        let inherited = plan.inherited.iter().collect::<BTreeSet<_>>();
        let reexecuted = plan.reexecuted.iter().collect::<BTreeSet<_>>();
        // Only an explicitly changed earlier contributor invalidates a directory that
        // is still here. Ordinary retries consume the live files as they stand.
        let displaced = self
            .steps
            .iter()
            .filter(|(id, prior)| {
                prior.wrote()
                    && self.current_visit(id).is_some()
                    && !plan.from_steps.contains(*id)
                    && (prior.workspace != StepWorkspace::Starting
                        || prior.generation
                            == Some(WorkspaceGeneration::Starting(self.starting_generation)))
                    && self.writer_changed_at(workflow, prior.timing.start.0, id)
                    && consumers
                        .iter()
                        .any(|consumer| consumer.may_observe(prior, serial))
            })
            .map(|(_, prior)| prior.workspace.clone())
            .collect();
        for (id, step) in &definition.steps {
            let common = step.common();
            let visit = self.matching_visit(id, step);
            if rebuilt.contains(&common.workspace)
                && (common.workspace == StepWorkspace::Starting || !reexecuted.contains(id))
                && (common.workspace_use == DeclaredWorkspace::New
                    || visit.is_some_and(WorkspaceVisit::wrote))
            {
                roots.insert(id);
            }
            if inherited.contains(id)
                && self.current_visit(id).is_some()
                && let Some(workspace) = inherited_workspace(step)
            {
                let consumer = WorkspaceAccess { workspace, visit };
                if writers
                    .iter()
                    .any(|writer| consumer.may_observe(writer, serial))
                {
                    reconsidered.push(id.clone());
                }
            }
        }
        let entry = if roots.len() == plan.from_steps.len() {
            plan.from_steps.clone()
        } else {
            definition
                .presentation_order
                .iter()
                .filter(|id| roots.contains(id))
                .cloned()
                .collect()
        };
        DataflowReplay {
            roots: entry,
            consumers: reconsidered,
            displaced,
        }
    }

    pub(super) fn recovery_writers(&self, workflow: &ValidatedWorkflow) -> BTreeSet<String> {
        workflow
            .steps
            .iter()
            .filter_map(|(id, step)| {
                let visit = self.matching_visit(id, step)?;
                visit.recovery_wrote.then(|| id.clone())
            })
            .collect()
    }

    /// Preserve witnessed order between a writer and another user of its workspace.
    /// These links govern scheduling only, and cannot contradict the ordinary graph.
    pub(super) fn workspace_replay_order(
        &self,
        workflow: &ValidatedWorkflow,
        selected: &BTreeSet<&str>,
        serial: bool,
    ) -> BTreeMap<String, Vec<String>> {
        let mut executions = workflow
            .presentation_order
            .iter()
            .filter(|id| selected.contains(id.as_str()))
            .filter_map(|id| {
                let step = &workflow.steps[id];
                let workspace = inherited_workspace(step)?;
                let visit = self.matching_visit(id, step)?;
                if let StepWorkspace::Established { by } = workspace
                    && !selected.contains(by.as_str())
                {
                    return None;
                }
                Some((id, visit, visit.wrote()))
            })
            .collect::<Vec<_>>();
        executions.sort_by_key(|(_, visit, _)| visit.timing.order());

        let mut dependents = BTreeMap::<&str, Vec<&str>>::new();
        for (id, step) in &workflow.steps {
            for prerequisite in &step.common().prerequisites {
                dependents
                    .entry(&prerequisite.producer)
                    .or_default()
                    .push(id);
            }
        }
        let mut replay_after = BTreeMap::<String, Vec<String>>::new();
        for (index, (id, visit, writer)) in executions.iter().enumerate() {
            // Extra incoming links cannot change these descendants. Keep only links
            // that will leave the ordinary and replay orders acyclic together.
            let descendants = dependent_closure(std::slice::from_ref(*id), &dependents);
            for (earlier, earlier_visit, earlier_writer) in &executions[..index] {
                if (*writer || *earlier_writer)
                    && earlier_visit.precedes(visit, serial)
                    && !descendants.contains(earlier.as_str())
                {
                    dependents.entry(earlier).or_default().push(id);
                    replay_after
                        .entry((*id).clone())
                        .or_default()
                        .push((*earlier).clone());
                }
            }
        }
        replay_after
    }
}

/// The stages in dispatch order. An imported visit uses its declaration where
/// the predecessor supplied no local child evidence.
#[derive(Clone, Default)]
pub struct StageHistory(pub(super) Vec<ReachedStage>);

#[derive(Clone)]
pub(super) struct ReachedStage {
    pub step: String,
    pub used_workspace: Option<bool>,
    pub established: bool,
    pub rebuild: bool,
    pub needs_incoming: bool,
}

impl StageHistory {
    fn latest_creator(&self, boundary: usize) -> Option<&ReachedStage> {
        self.0[..boundary].iter().rfind(|visit| visit.established)
    }

    /// Rebuild from the most recent creator that can recreate its workspace
    /// without earlier files. A creator that first reads its incoming checkout
    /// keeps the earlier writes that produced those inputs.
    pub(super) fn contributors<'a>(
        &'a self,
        boundary: usize,
        mut uses_workspace: impl FnMut(&str) -> bool + 'a,
    ) -> impl Iterator<Item = (usize, &'a str)> {
        let first = self.0[..boundary]
            .iter()
            .rposition(|visit| visit.established && !visit.needs_incoming)
            .unwrap_or(0);
        self.0
            .iter()
            .enumerate()
            .skip(first)
            .filter_map(move |(index, visit)| {
                (visit.established
                    || visit
                        .used_workspace
                        .unwrap_or_else(|| uses_workspace(&visit.step)))
                .then_some((index, visit.step.as_str()))
            })
    }
}

#[derive(Copy, Clone, Default, Eq, PartialEq)]
pub(super) enum VisitEntry {
    #[default]
    Selected,
    Repair,
    Advance,
    Chained,
}

impl VisitEntry {
    pub(super) fn for_wait(wait: &WaitRecord, target: &str) -> Self {
        let repair = matches!(
            wait.kind,
            super::document::WaitKind::Repair | super::document::WaitKind::Host
        );
        let same_stage = wait.step.first().and_then(serde_json::Value::as_str) == Some(target);
        if same_stage && (repair || wait.step.len() > 1) {
            Self::Repair
        } else if repair {
            // Repair directed to a different stage starts that stage's work afresh.
            Self::Selected
        } else {
            Self::Advance
        }
    }

    pub(super) fn selects_existing(self) -> bool {
        matches!(self, Self::Selected | Self::Repair)
    }
}

/// Find where a handover would resume for each way out of the wait.
pub async fn wait_release(
    workflow: &ResolvedWorkflow,
    wait: &WaitRecord,
    history: &StageHistory,
    copy_root: PathBuf,
) -> Result<WaitRelease, LocalRunDirectoryError> {
    let definition = workflow.definition.clone();
    if std::iter::once(&wait.then)
        .chain(&wait.on_hand_back)
        .any(|target| !definition.steps.contains_key(target))
    {
        return Err(LocalRunDirectoryError::WaitRecordInvalid);
    }
    let history = history.clone();
    let wait = wait.clone();
    tokio::task::spawn_blocking(move || {
        let resume_from = |target: &str| {
            let boundary = history
                .0
                .iter()
                .rposition(|visit| visit.step == target)
                .filter(|_| VisitEntry::for_wait(&wait, target).selects_existing())
                .unwrap_or(history.0.len());
            edge_handover(
                &definition,
                target,
                &history,
                boundary,
                Some(&copy_root),
                false,
                history.latest_creator(boundary).is_some_and(|visit| {
                    visit.rebuild
                        && entry_inherits(&definition, target, &BTreeSet::new(), &visit.step)
                }),
            )
            .entry
        };
        WaitRelease {
            resumes_from: resume_from(&wait.then),
            hand_back_resumes_from: wait.on_hand_back.as_deref().map(resume_from),
        }
    })
    .await
    .map_err(|_| LocalRunDirectoryError::StateWriteUnavailable)
}

pub(crate) struct EdgeHandover {
    pub(crate) start: usize,
    pub(crate) entry: String,
    pub(crate) restarted: BTreeSet<String>,
    pub(crate) requested_uses_execution_root: bool,
    /// The requested stage receives the rebuilt workspace files.
    pub(crate) workspace_supplied: bool,
}

/// Keep the requested entry when its incoming workspace was rebuilt. Otherwise, if
/// a reachable stage or a finalizer needs the workspace, include its prior writers.
pub(crate) fn edge_handover(
    workflow: &ValidatedWorkflow,
    requested: &str,
    history: &StageHistory,
    boundary: usize,
    copy_root: Option<&Path>,
    starting_workspace_supplied: bool,
    creator_workspace_supplied: bool,
) -> EdgeHandover {
    let workspace_supplied = if history.latest_creator(boundary).is_some() {
        creator_workspace_supplied
    } else {
        starting_workspace_supplied
    };
    if workspace_supplied {
        return EdgeHandover {
            start: boundary,
            entry: requested.to_owned(),
            restarted: BTreeSet::new(),
            requested_uses_execution_root: false,
            workspace_supplied: true,
        };
    }
    let mut children = BTreeMap::new();
    let mut uses_execution_root = |id: &str| {
        WorkspaceFlow::call(&workflow.steps[id], copy_root, &mut children).needs_incoming
    };
    let requested_uses_execution_root = uses_execution_root(requested);
    let needs_root = stage_needs_incoming(workflow, requested, copy_root);
    let mut restarted = BTreeSet::new();
    let mut start = boundary;
    if needs_root {
        for (index, id) in history.contributors(boundary, |id| {
            workflow.steps.contains_key(id) && uses_execution_root(id)
        }) {
            if workflow.steps.contains_key(id) {
                start = start.min(index);
                restarted.insert(id.to_owned());
            }
        }
    }
    let entry = if start < boundary {
        &history.0[start].step
    } else {
        requested
    };
    EdgeHandover {
        start,
        entry: entry.to_owned(),
        restarted,
        requested_uses_execution_root,
        workspace_supplied: false,
    }
}

pub(super) fn reachable_steps<'a>(
    workflow: &'a ValidatedWorkflow,
    mut pending: Vec<&'a str>,
) -> BTreeSet<&'a str> {
    let mut reached = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if reached.insert(id)
            && let ValidatedStep::Workflow(stage) = &workflow.steps[id]
        {
            // Later attempts can take a backward edge in this same execution root.
            for target in stage.edges.values() {
                edge_step_targets(target, &mut pending);
            }
        }
    }
    reached
}

/// Include routed steps that can start a later attempt in the same replay root.
pub(super) fn replay_steps<'a>(
    workflow: &'a ValidatedWorkflow,
    partition: &'a Partition,
    from: &'a [String],
) -> Vec<&'a str> {
    let routed = match (&workflow.scheduling, from) {
        (Scheduling::Edges { .. }, [entry]) => reachable_steps(workflow, vec![entry.as_str()]),
        _ => BTreeSet::new(),
    };
    partition
        .reexecuted
        .iter()
        .chain(&partition.revalidated)
        .map(String::as_str)
        .chain(routed)
        .collect()
}

/// What a future call can need from its incoming checkout and whether it
/// establishes its own checkout on every outgoing path. Recorded visits supply
/// the actual answer once the call has run.
#[derive(Clone, Copy)]
struct WorkspaceFlow {
    needs_incoming: bool,
    establishes: bool,
}

impl WorkspaceFlow {
    const UNKNOWN: Self = Self {
        needs_incoming: true,
        establishes: false,
    };

    fn call(step: &ValidatedStep, tree: Option<&Path>, files: &mut BTreeMap<String, Self>) -> Self {
        let ValidatedStep::Workflow(stage) = step else {
            return Self {
                needs_incoming: inherited_workspace(step) == Some(&StepWorkspace::Starting),
                establishes: step.common().workspace_use == DeclaredWorkspace::New,
            };
        };
        let Some(tree) = tree else {
            return Self::UNKNOWN;
        };
        if let Some(flow) = files.get(&stage.workflow) {
            return *flow;
        }
        files.insert(stage.workflow.clone(), Self::UNKNOWN);
        let flow = resolve_workflow_file(tree, &tree.join(&stage.workflow))
            .map_or(Self::UNKNOWN, |child| {
                Self::workflow(&child, Some(tree), files)
            });
        files.insert(stage.workflow.clone(), flow);
        flow
    }

    fn workflow(
        workflow: &ResolvedWorkflow,
        tree: Option<&Path>,
        files: &mut BTreeMap<String, Self>,
    ) -> Self {
        let definition = &workflow.definition;
        let mut flow = match &definition.scheduling {
            Scheduling::Dataflow => {
                let needs_incoming = definition
                    .steps
                    .values()
                    .chain(definition.finalizers.values().map(|node| &node.body))
                    .any(|node| inherited_workspace(node) == Some(&StepWorkspace::Starting));
                Self {
                    needs_incoming,
                    establishes: Self::always_establishes(definition),
                }
            }
            Scheduling::Edges { entry } => Self::route(definition, entry, tree, files),
        };
        flow.needs_incoming |= workflow.requires_git_capture();
        flow
    }

    fn always_establishes(workflow: &ValidatedWorkflow) -> bool {
        // Another entry can fail before the creator ever starts.
        let mut entries = workflow
            .steps
            .iter()
            .filter(|(_, node)| node.common().prerequisites.is_empty());
        let Some((id, creator)) = entries.next() else {
            return false;
        };
        if entries.next().is_some()
            || creator.common().condition.is_some()
            || creator.common().workspace_use != DeclaredWorkspace::New
        {
            return false;
        }
        let nodes = workflow.steps.keys().chain(workflow.finalizers.keys());
        workflow.outgoing_workspace(nodes.clone()) == Some(id.as_str())
            && nodes.filter_map(|node| workflow.node(node)).all(|node| {
                node.common().workspace_use == DeclaredWorkspace::None
                    || matches!(&node.common().workspace, StepWorkspace::Established { by } if by == id)
            })
    }

    fn route(
        workflow: &ValidatedWorkflow,
        entry: &str,
        tree: Option<&Path>,
        files: &mut BTreeMap<String, Self>,
    ) -> Self {
        let mut visited = BTreeSet::new();
        let mut pending = vec![entry];
        let mut needs_incoming = false;
        let mut forwards_incoming = false;
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(node @ ValidatedStep::Workflow(stage)) = workflow.steps.get(id) else {
                return Self::UNKNOWN;
            };
            let flow = Self::call(node, tree, files);
            needs_incoming |= flow.needs_incoming;
            if !flow.establishes || stage.for_each.is_some() {
                for target in stage.edges.values() {
                    forwards_incoming |= edge_can_exit(target);
                    edge_step_targets(target, &mut pending);
                }
            }
        }
        Self {
            needs_incoming: needs_incoming
                || (forwards_incoming && finalizers_need_starting_workspace(workflow)),
            establishes: !forwards_incoming,
        }
    }
}

fn edge_can_exit(target: &ValidatedEdgeTarget) -> bool {
    match target {
        ValidatedEdgeTarget::Exit(_) => true,
        ValidatedEdgeTarget::Limited { else_, .. }
        | ValidatedEdgeTarget::HostWait { else_, .. } => edge_can_exit(else_),
        ValidatedEdgeTarget::Wait { then, .. } => edge_can_exit(then),
        ValidatedEdgeTarget::Step(_) => false,
    }
}

pub(super) fn stage_needs_incoming(
    workflow: &ValidatedWorkflow,
    entry: &str,
    tree: Option<&Path>,
) -> bool {
    WorkspaceFlow::route(workflow, entry, tree, &mut BTreeMap::new()).needs_incoming
}

/// Whether a walk entering at `entry` inherits `stage` instead of running it again.
/// A rebuilt workspace stands in only for a creating stage the continuation inherits.
pub(super) fn entry_inherits(
    workflow: &ValidatedWorkflow,
    entry: &str,
    unfinished: &BTreeSet<String>,
    stage: &str,
) -> bool {
    let none = BTreeSet::new();
    partition(
        workflow,
        &[entry.to_owned()],
        unfinished,
        &none,
        &none,
        &none,
        &none,
    )
    .is_ok_and(|partition| partition.inherited.iter().any(|id| id == stage))
}

/// The limited routing edges a walk from this entry can take, including in later
/// attempts. Host waits keep their own budgets.
pub(super) fn reachable_limited_edges(
    workflow: &ValidatedWorkflow,
    entry: &str,
) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for id in reachable_steps(workflow, vec![entry]) {
        if let ValidatedStep::Workflow(stage) = &workflow.steps[id] {
            keys.extend(
                stage
                    .edges
                    .iter()
                    .filter(|(_, target)| matches!(target, ValidatedEdgeTarget::Limited { .. }))
                    .map(|(outcome, _)| super::runtime::edge_key(id, outcome)),
            );
        }
    }
    keys
}

/// Whether any selected node or an ordinary workflow finalizer uses the shared root.
pub(super) fn uses_shared_root(
    workflow: &ValidatedWorkflow,
    selected: impl IntoIterator<Item = impl AsRef<str>>,
    copy_root: Option<&Path>,
) -> bool {
    let mut children = BTreeMap::new();
    finalizers_need_starting_workspace(workflow)
        || selected.into_iter().any(|id| {
            workflow.steps.get(id.as_ref()).is_some_and(|step| {
                WorkspaceFlow::call(step, copy_root, &mut children).needs_incoming
            })
        })
}

pub(super) fn uses_git_capture(
    workflow: &ValidatedWorkflow,
    selected: impl IntoIterator<Item = impl AsRef<str>>,
) -> bool {
    workflow
        .finalizers
        .values()
        .any(|node| super::admission::has_git_output(&node.body))
        || selected.into_iter().any(|id| {
            workflow
                .steps
                .get(id.as_ref())
                .is_some_and(super::admission::has_git_output)
        })
}

/// Project immutable run values by the replacement declaration, without borrowing
/// undeclared values into the attempt. The caller must still admit the projected
/// values against every constraint of the resolved replacement definition.
pub(crate) fn project_inputs(
    workflow: &ValidatedWorkflow,
    prior: &ValidatedWorkflow,
    values: &ResolvedInputs,
) -> Result<ResolvedInputs, Vec<String>> {
    let (projected, unsatisfied) = project_input_candidates(workflow, prior, values);
    if unsatisfied.is_empty() {
        Ok(projected)
    } else {
        Err(unsatisfied)
    }
}

pub(crate) fn project_input_candidates(
    workflow: &ValidatedWorkflow,
    prior: &ValidatedWorkflow,
    values: &ResolvedInputs,
) -> (ResolvedInputs, Vec<String>) {
    let mut projected = BTreeMap::new();
    let mut unsatisfied = Vec::new();
    for (name, kind) in &workflow.declared_inputs {
        let retained = values.get(name);
        if retained.is_none() && workflow.input_may_be_omitted(name) {
            // Admission completes an optional or defaulted input the run does not have, as
            // Cloud's continuation planner leaves it to, and `PendingLocalContinuation::begin`
            // expects this projection completed the same way.
            continue;
        }
        if prior.declared_inputs.get(name) != Some(kind)
            || !matches!(
                (kind, retained),
                (WorkflowValueType::Text, Some(ResolvedInput::Text(_)))
                    | (WorkflowValueType::Json, Some(ResolvedInput::Json(_)))
                    | (WorkflowValueType::File, Some(ResolvedInput::File(_)))
                    | (
                        WorkflowValueType::AttachmentCollection,
                        Some(ResolvedInput::Attachments(_))
                    )
            )
        {
            unsatisfied.push(name.clone());
        } else if let Some(value) = retained {
            projected.insert(name.clone(), value.clone());
        }
    }
    (ResolvedInputs::new(projected), unsatisfied)
}

/// Collect independent node and ordinary-output definition failures. Inputs and
/// finalizer-to-finalizer references belong to their own admission domains.
pub(crate) fn check_inheritance(
    workflow: &ValidatedWorkflow,
    previous: &ValidatedWorkflow,
    partition: &Partition,
    states: &BTreeMap<String, PriorState>,
    effectively_skipped: &BTreeSet<String>,
) -> Vec<AdmissionViolation> {
    let inherited = partition
        .inherited
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut violations = Vec::new();
    for id in &partition.inherited {
        let prior = states.get(id).copied();
        if !matches!(
            prior,
            Some(PriorState::Succeeded | PriorState::Skipped | PriorState::Inherited)
        ) {
            violations.push(AdmissionViolation::Node {
                id: id.clone(),
                prior,
            });
        }
    }
    let references = ordered_references(
        workflow,
        referenced_outputs(
            workflow,
            partition.reexecuted.iter().chain(&partition.revalidated),
        ),
    );
    for id in partition.reexecuted.iter().chain(&partition.revalidated) {
        if let Some(step) = workflow.steps.get(id)
            && step.common().failure_policy == FailurePolicy::Required
        {
            // A single reference is unsatisfied when its producer was inherited skipped, and a
            // `firstOf` only when every source was; otherwise the step chooses when it starts.
            let mut producers = BTreeSet::new();
            visit_body_references(step, &mut |sources| {
                if sources.iter().all(|source| {
                    inherited.contains(source.node.id.as_str())
                        && effectively_skipped.contains(&source.node.id)
                }) {
                    producers.extend(sources.iter().map(|source| source.node.id.clone()));
                }
            });
            for producer in producers {
                violations.push(AdmissionViolation::RequiredSkipped {
                    consumer: id.clone(),
                    producer,
                });
            }
        }
    }
    for source in references {
        if source.node.role != WorkflowNodeRole::Step
            || !inherited.contains(source.node.id.as_str())
        {
            continue;
        }
        let expected = workflow
            .steps
            .get(&source.node.id)
            .and_then(|step| step.common().outputs.get(&source.output));
        let prior = previous
            .steps
            .get(&source.node.id)
            .and_then(|step| step.common().outputs.get(&source.output));
        if !matches!((expected, prior), (Some(expected), Some(prior)) if same_output_contract(&expected.definition, &prior.definition))
        {
            violations.push(AdmissionViolation::Reference {
                reference: source.reference(),
            });
        }
    }
    violations
}

fn ordered_references(
    workflow: &ValidatedWorkflow,
    references: BTreeSet<ResolvedOutputSource>,
) -> Vec<ResolvedOutputSource> {
    let indices = workflow
        .presentation_order
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect::<BTreeMap<_, _>>();
    let mut references = references.into_iter().collect::<Vec<_>>();
    references.sort_by_key(|source| {
        (
            indices
                .get(source.node.id.as_str())
                .copied()
                .unwrap_or(usize::MAX),
            source.reference(),
        )
    });
    references
}

pub(crate) fn sort_violations(violations: &mut [AdmissionViolation], workflow: &ValidatedWorkflow) {
    let indices = workflow
        .presentation_order
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect::<BTreeMap<_, _>>();
    violations.sort_by_key(|violation| {
        let (reason, node, reference) = match violation {
            AdmissionViolation::InvalidFrom { id } => (0, id.as_str(), id.as_str()),
            AdmissionViolation::Node { id, .. } => (1, id.as_str(), ""),
            AdmissionViolation::RequiredSkipped { consumer, producer } => {
                (1, consumer.as_str(), producer.as_str())
            }
            AdmissionViolation::Reference { reference } => (
                2,
                reference.split('.').nth(1).unwrap_or(""),
                reference.as_str(),
            ),
        };
        (
            reason,
            indices.get(node).copied().unwrap_or(usize::MAX),
            reference.to_owned(),
        )
    });
}

pub(crate) fn referenced_outputs<'a>(
    workflow: &ValidatedWorkflow,
    reexecuted: impl IntoIterator<Item = &'a String>,
) -> BTreeSet<ResolvedOutputSource> {
    let mut references = BTreeSet::new();
    for id in reexecuted {
        if let Some(step) = workflow.steps.get(id) {
            check_step_references(step, &mut references);
        }
    }
    for finalizer in workflow.finalizers.values() {
        check_step_references(&finalizer.body, &mut references);
    }
    // Every source of an export and of the outcome, so that an inherited one's value is
    // loaded whichever the export or the outcome settles on.
    references.extend(
        workflow
            .exports
            .values()
            .chain(workflow.outcome.as_ref().map(|outcome| &outcome.source))
            .flat_map(|sources| sources.iter())
            .cloned(),
    );
    references
}

/// A checkpoint can read inherited outputs that the selected node's body never references.
/// A missing binding fails when the checkpoint is reached.
pub(super) fn checkpoint_output_references(
    workflow: &ValidatedWorkflow,
    reexecuted: &[String],
) -> BTreeSet<ResolvedOutputSource> {
    let steps = reexecuted.iter().filter_map(|id| {
        let step = workflow.steps.get(id)?;
        let may_run_handler = workflow
            .recoveries
            .get(id)
            .and_then(Option::as_ref)
            .is_some_and(|recovery| recovery.handler.is_some());
        workspace_checkpoint_creator(workflow, step, may_run_handler)
    });
    let finalizers = workflow
        .finalizers
        .values()
        .filter_map(|finalizer| workspace_checkpoint_creator(workflow, &finalizer.body, false));
    steps
        .chain(finalizers)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|creator| workflow.workspace_checkpoints.get(creator))
        .flat_map(|checkpoint| checkpoint.inputs.values())
        .flat_map(|reference| reference.source.output_sources())
        .cloned()
        .collect()
}

fn check_step_references(step: &ValidatedStep, references: &mut BTreeSet<ResolvedOutputSource>) {
    for source in step.common().condition_values.values() {
        add_reference(source, references);
    }
    check_body_references(step, references);
}

pub(super) fn check_body_references(
    step: &ValidatedStep,
    references: &mut BTreeSet<ResolvedOutputSource>,
) {
    visit_body_references(step, &mut |sources| {
        references.extend(sources.iter().cloned())
    });
}

/// Visit each output reference of a step's body as the sources it may take: one for a single
/// reference, a `firstOf`'s list in written order, and none for a value that names no
/// output.
fn visit_body_references(step: &ValidatedStep, visit: &mut impl FnMut(&[ResolvedOutputSource])) {
    match step {
        ValidatedStep::Command(command) => {
            for reference in command.inputs.values() {
                visit(reference.source.output_sources());
            }
        }
        ValidatedStep::Workflow(workflow) => {
            for input in workflow.inputs.values() {
                visit(input.reference.source.output_sources());
            }
            if let Some(for_each) = &workflow.for_each {
                visit(for_each.items.source.output_sources());
            }
            for target in workflow.edges.values() {
                add_rule_references(target, visit);
            }
        }
        ValidatedStep::Agent(agent) => {
            // Document validation and resolved-reference admission traverse distinct types.
            // Keeping these traversals separate makes the admission boundary explicit.
            for source in agent
                .agent
                .message
                .text
                .iter()
                .chain(&agent.agent.message.attachments)
            {
                if let ValidatedMessageSource::Reference { source, .. } = source {
                    visit(source.output_sources());
                }
            }
        }
    }
}

/// The `outputs.<step>.<output>` operands of an `external` wait's rule, which the wait record
/// resolves to literals when the step enters it, so an inherited producer's value is loaded
/// for the attempt.
fn add_rule_references(
    target: &ValidatedEdgeTarget,
    visit: &mut impl FnMut(&[ResolvedOutputSource]),
) {
    match target {
        ValidatedEdgeTarget::Wait {
            rule: Some(rule), ..
        } => {
            for operand in parse_where(&rule.where_)
                .iter()
                .flatten()
                .flat_map(|(left, right)| [left, right])
            {
                if let Operand::Outputs { step, output } = operand {
                    visit(&[ResolvedOutputSource {
                        node: WorkflowNode {
                            id: step.clone(),
                            role: WorkflowNodeRole::Step,
                        },
                        output: output.clone(),
                        value_type: WorkflowValueType::Text,
                    }]);
                }
            }
        }
        ValidatedEdgeTarget::Limited { else_, .. }
        | ValidatedEdgeTarget::HostWait { else_, .. } => add_rule_references(else_, visit),
        ValidatedEdgeTarget::Wait { rule: None, .. }
        | ValidatedEdgeTarget::Step(_)
        | ValidatedEdgeTarget::Exit(_) => {}
    }
}

fn add_reference(source: &ResolvedValueSource, references: &mut BTreeSet<ResolvedOutputSource>) {
    references.extend(source.output_sources().iter().cloned());
}

/// Compare resolved node semantics and only the retained static bytes reachable
/// from this node. A change elsewhere in the closure does not change this node.
pub(crate) fn definition_changed(
    current: &ResolvedWorkflow,
    previous: &ResolvedWorkflow,
    id: &str,
) -> bool {
    compare_step_definition(current, previous, id, true)
}

impl ResolvedWorkflow {
    /// Whether the child's entry can consume the checkout handed to this call.
    pub fn needs_incoming_workspace(&self, tree: Option<&Path>) -> bool {
        WorkspaceFlow::workflow(self, tree, &mut BTreeMap::new()).needs_incoming
    }

    /// The work dispatched to a child. Its parent can change its routes or map the
    /// same inputs differently. Dispatch compares the actual mapped values per element.
    pub fn child_work_matches(&self, previous: &ResolvedWorkflow, id: &str) -> bool {
        let (Some(ValidatedStep::Workflow(child)), Some(ValidatedStep::Workflow(prior))) = (
            self.definition.steps.get(id),
            previous.definition.steps.get(id),
        ) else {
            return false;
        };
        child.workflow == prior.workflow
            && self.definition.node_passthrough(id) == previous.definition.node_passthrough(id)
            && child.child_paths == prior.child_paths
            && child
                .child_paths
                .iter()
                .all(|path| self.source_bytes(path) == previous.source_bytes(path))
    }
}

/// A command's output declarations and schemas govern capture after it runs.
/// Changing those alone is not evidence the command would write different files.
fn writer_changed(current: &ResolvedWorkflow, previous: &ResolvedWorkflow, id: &str) -> bool {
    compare_step_definition(current, previous, id, false)
}

fn compare_step_definition(
    current: &ResolvedWorkflow,
    previous: &ResolvedWorkflow,
    id: &str,
    include_command_outputs: bool,
) -> bool {
    let current_step = current.definition.steps.get(id);
    let previous_step = previous.definition.steps.get(id);
    let ignore_outputs =
        !include_command_outputs && matches!(current_step, Some(ValidatedStep::Command(_)));
    let step_changed = current_step != previous_step
        && !(ignore_outputs
            && previous_step
                .zip(current_step)
                .is_some_and(|(previous, current)| {
                    let mut previous = previous.clone();
                    previous
                        .common_mut()
                        .outputs
                        .clone_from(&current.common().outputs);
                    &previous == current
                }));
    if step_changed
        || current.definition.node_passthrough(id) != previous.definition.node_passthrough(id)
        || current.definition.recoveries.get(id) != previous.definition.recoveries.get(id)
    {
        return true;
    }
    let Some(step) = current_step else {
        return true;
    };
    let mut paths = BTreeSet::new();
    if !ignore_outputs {
        for output in step.common().outputs.values() {
            match &output.definition {
                Output::JsonPath { schema, .. } | Output::JsonAgentResult { schema } => {
                    paths.insert(schema.as_str());
                }
                _ => {}
            }
        }
    }
    if let Some(Some(super::validated::ValidatedStepRecovery {
        handler: Some(super::validated::ValidatedRecoveryHandler::Agent { prompt, .. }),
        ..
    })) = current.definition.recoveries.get(id)
    {
        paths.insert(prompt.as_str());
    }
    if matches!(step, ValidatedStep::Workflow(_)) && !current.child_work_matches(previous, id) {
        return true;
    }
    if let ValidatedStep::Agent(agent) = step {
        paths.insert(agent.agent.system_prompt.as_str());
        for source in agent
            .agent
            .message
            .text
            .iter()
            .chain(&agent.agent.message.attachments)
        {
            if let ValidatedMessageSource::File { path } = source {
                paths.insert(path);
            }
        }
    }
    paths
        .into_iter()
        .any(|path| current.source_bytes(path) != previous.source_bytes(path))
}

fn same_output_contract(current: &Output, previous: &Output) -> bool {
    match (current, previous) {
        (
            Output::TextPath { .. } | Output::TextAgentResponse,
            Output::TextPath { .. } | Output::TextAgentResponse,
        )
        | (
            Output::JsonPath { .. } | Output::JsonAgentResult { .. },
            Output::JsonPath { .. } | Output::JsonAgentResult { .. },
        )
        | (Output::GitBranchWorkspace, Output::GitBranchWorkspace)
        | (Output::ChildOutcome, Output::ChildOutcome) => true,
        (Output::FilePath { media_type: a, .. }, Output::FilePath { media_type: b, .. }) => a == b,
        (Output::ChildExport { value_type: a }, Output::ChildExport { value_type: b }) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partition(
        workflow: &ValidatedWorkflow,
        from: &[String],
        unfinished: &BTreeSet<String>,
        unavailable: &BTreeSet<String>,
        reusable: &BTreeSet<String>,
    ) -> Result<Partition, Vec<String>> {
        super::partition(
            workflow,
            from,
            unfinished,
            unavailable,
            reusable,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
    }

    fn stage_history<'a>(starts: impl IntoIterator<Item = (&'a str, StepStart)>) -> StageHistory {
        let mut starts = starts.into_iter().collect::<Vec<_>>();
        starts.sort_by_key(|(_, start)| *start);
        StageHistory(
            starts
                .into_iter()
                .map(|(id, _)| ReachedStage {
                    step: id.to_owned(),
                    used_workspace: None,
                    established: false,
                    rebuild: false,
                    needs_incoming: true,
                })
                .collect(),
        )
    }

    const WORKSPACE_STEPS: &str = r#"schemaVersion: 1
steps:
  candidate: {kind: cmd, workspace: new, command: {argv: ["true"]}}
  checkBase: {kind: cmd, workspace: read, dependsOn: [candidate], command: {argv: ["true"]}}
  edit: {kind: cmd, dependsOn: [checkBase], command: {argv: ["true"]}}
  checkEdit: {kind: cmd, workspace: read, dependsOn: [edit], command: {argv: ["true"]}}
  publish: {kind: cmd, dependsOn: [checkEdit], command: {argv: ["true"]}}
"#;

    const STARTING_WORKSPACE: &str = r#"schemaVersion: 1
steps:
  prepare: {kind: cmd, command: {argv: ["true"]}}
  test: {kind: cmd, dependsOn: [prepare], command: {argv: ["true"]}}
"#;

    const NEW_WORKSPACE: &str = r#"schemaVersion: 1
steps:
  checkout: {kind: cmd, workspace: new, command: {argv: ["true"]}}
  edit: {kind: cmd, dependsOn: [checkout], command: {argv: ["true"]}}
  test: {kind: cmd, dependsOn: [edit], command: {argv: ["true"]}}
"#;

    #[test]
    fn partition_revalidates_dependents_whose_recorded_result_may_apply() {
        let select = |steps: &str, from: &str, lost: &[&str], unfit: Option<&str>| {
            let workflow =
                super::super::validation::validate(super::super::decode(steps.as_bytes()).unwrap())
                    .unwrap();
            let reusable = workflow
                .steps
                .keys()
                .filter(|id| Some(id.as_str()) != unfit)
                .cloned()
                .collect();
            let lost = lost.iter().map(|id| (*id).to_owned()).collect();
            partition(
                &workflow,
                &[from.to_owned()],
                &BTreeSet::new(),
                &lost,
                &reusable,
            )
            .unwrap()
        };
        let selected = select(WORKSPACE_STEPS, "publish", &["candidate"], None);
        assert_eq!(
            selected.reexecuted,
            ["candidate", "checkBase", "edit", "checkEdit", "publish"]
        );
        assert!(selected.revalidated.is_empty());
        assert_eq!(selected.rebuilt, ["candidate"]);

        let steps = r#"schemaVersion: 1
steps:
  plan:
    kind: cmd
    command: {argv: ["true"]}
    outputs: {value: {kind: text, from: path, path: value.txt}}
  notify: {kind: cmd, workspace: none, inputs: {v: {ref: outputs.plan.value}}, command: {argv: ["true"]}}
  candidate: {kind: cmd, workspace: new, inputs: {v: {ref: outputs.plan.value}}, command: {argv: ["true"]}}
  edit: {kind: cmd, dependsOn: [candidate], command: {argv: ["true"]}}
  inspect: {kind: cmd, workspace: none, condition: {disposition: {node: plan, is: succeeded}}, command: {argv: ["true"]}}
"#;
        let selected = select(steps, "plan", &[], None);
        assert_eq!(selected.reexecuted, ["plan", "candidate", "edit"]);
        assert_eq!(selected.revalidated, ["notify", "inspect"]);
        let unfit = select(steps, "plan", &[], Some("notify"));
        assert_eq!(unfit.revalidated, ["inspect"]);
        assert!(unfit.reexecuted.iter().any(|id| id == "notify"));

        let unmarked = WORKSPACE_STEPS
            .replace("workspace: new, ", "")
            .replace("workspace: read, ", "");
        for id in ["candidate", "checkBase", "edit", "checkEdit", "publish"] {
            assert!(
                select(&unmarked, id, &[], None).revalidated.is_empty(),
                "{id}"
            );
        }
    }

    #[test]
    fn handover_widens_the_selection_only_when_it_uses_the_execution_root() {
        let none = STARTING_WORKSPACE.replace("dependsOn:", "workspace: none, dependsOn:");
        let from = ["test".to_owned()];
        for (steps, started, lost, expected) in [
            (
                STARTING_WORKSPACE,
                "prepare",
                None,
                &["prepare", "test"][..],
            ),
            (&none, "prepare", None, &["test"][..]),
            (NEW_WORKSPACE, "edit", Some("checkout"), &["test"][..]),
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("workflow.yaml");
            std::fs::write(&path, steps).unwrap();
            let workflow = resolve_workflow_file(root.path(), &path).unwrap();
            let unavailable = lost.map(str::to_owned).into_iter().collect();
            let selected = partition(
                &workflow.definition,
                &from,
                &BTreeSet::new(),
                &unavailable,
                &BTreeSet::new(),
            )
            .unwrap();
            let mut history = StepStartHistory::default();
            history.record(
                started,
                StepTiming {
                    verified: false,
                    start: (1, OffsetDateTime::UNIX_EPOCH),
                    settled_at: None,
                },
                &workflow.definition.steps[started],
                1,
                false,
            );
            assert_eq!(
                history
                    .dataflow_workspace_replay(
                        &workflow,
                        &selected,
                        &unavailable,
                        &WorkspaceEntry::RebuildDataflow {
                            starting_workspace_supplied: false,
                        },
                        true,
                    )
                    .roots,
                expected
            );
        }
    }

    #[test]
    fn continuation_replay_orders_only_comparable_workspace_starts() {
        let definition = |depends_on: &str| {
            let source = format!(
                r#"schemaVersion: 1
steps:
  write: {{kind: cmd, command: {{argv: ["true"]}}{depends_on}}}
  read: {{kind: cmd, workspace: read, command: {{argv: ["true"]}}}}
"#
            );
            super::super::validation::validate(super::super::decode(source.as_bytes()).unwrap())
                .unwrap()
        };
        let original = definition("");
        let replacement = definition(", dependsOn: [read]");
        let selected = BTreeSet::from(["read", "write"]);
        let start = |second| OffsetDateTime::from_unix_timestamp(second).unwrap();
        let timing = |attempt, started, settled: Option<i64>| StepTiming {
            verified: false,
            start: (attempt, start(started)),
            settled_at: settled.map(start),
        };
        let same_root = BTreeMap::from([(1, 1), (2, 1)]);
        let different_roots = BTreeMap::from([(1, 1), (2, 2)]);
        let write_first = Some(("write", "read"));
        let read_first = Some(("read", "write"));
        let writer = timing(1, 1, None);
        let reader = timing(1, 3, None);
        let later_reader = timing(2, 3, None);
        let settled_writer = timing(1, 1, Some(2));
        let judge = |write: StepTiming,
                     read: StepTiming,
                     workflow: &ValidatedWorkflow,
                     roots: &BTreeMap<u64, u64>,
                     serial,
                     expected: Option<(&str, &str)>| {
            let mut recorded = StepStartHistory::default();
            recorded.record(
                "write",
                write,
                &original.steps["write"],
                roots[&write.start.0],
                false,
            );
            recorded.record(
                "read",
                read,
                &original.steps["read"],
                roots[&read.start.0],
                false,
            );
            let actual = recorded.workspace_replay_order(workflow, &selected, serial);
            let expected = expected
                .map(|(earlier, later)| (later.to_owned(), vec![earlier.to_owned()]))
                .into_iter()
                .collect();
            assert_eq!(actual, expected);
        };
        let same_attempt = |write, read, serial, expected| {
            judge(write, read, &original, &same_root, serial, expected);
        };
        let verified_reader = StepTiming {
            verified: true,
            ..timing(1, 1, Some(1))
        };
        same_attempt(writer, verified_reader, false, read_first);
        same_attempt(writer, timing(1, 1, None), true, None);
        same_attempt(writer, reader, true, write_first);
        same_attempt(writer, reader, false, None);
        same_attempt(settled_writer, reader, false, write_first);
        same_attempt(timing(1, 3, None), timing(1, 1, Some(2)), false, read_first);
        same_attempt(timing(1, 1, Some(4)), reader, false, None);
        // One commit settles the writer and starts the reader that waited for its slot.
        same_attempt(timing(1, 1, Some(3)), reader, false, write_first);
        same_attempt(timing(1, 1, Some(0)), reader, false, None);
        judge(
            writer,
            later_reader,
            &original,
            &same_root,
            false,
            write_first,
        );
        judge(
            writer,
            later_reader,
            &original,
            &different_roots,
            true,
            None,
        );
        judge(
            settled_writer,
            reader,
            &replacement,
            &same_root,
            false,
            None,
        );
    }

    #[test]
    fn edge_handover_starts_at_the_first_stage_that_used_the_execution_root() {
        let copy = tempfile::tempdir().unwrap();
        let root = copy.path();
        std::fs::write(
            root.join("root.yaml"),
            r#"schemaVersion: 1
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: review, failed: exit.failed}}
  review: {kind: workflow, workflow: review.yaml, on: {succeeded: exit.succeeded, failed: build}}
"#,
        )
        .unwrap();
        let child = r#"schemaVersion: 1
steps:
  prepare: {kind: cmd, command: {argv: ["true"]}}
"#;
        let declared = child.replace("kind: cmd", "kind: cmd, workspace: none");
        for stage in ["design", "build", "review"] {
            std::fs::write(root.join(format!("{stage}.yaml")), child).unwrap();
        }
        let workflow =
            super::super::resolution::resolve_workflow_file(root, &root.join("root.yaml"))
                .unwrap()
                .definition;
        let start = |second| OffsetDateTime::from_unix_timestamp(second).unwrap();
        let design = [("design", (1, start(1)))];
        let built = [design[0], ("build", (1, start(2)))];
        let reviewed = [built[0], built[1], ("review", (1, start(3)))];
        let judge = |requested: &str,
                     declared_stages: &[&str],
                     unreadable: Option<&str>,
                     started: &[(&str, (u64, OffsetDateTime))],
                     expected: &str,
                     replayed: &[&str]| {
            for stage in ["design", "build", "review"] {
                let file = root.join(format!("{stage}.yaml"));
                let source = if unreadable == Some(stage) {
                    "malformed"
                } else if declared_stages.contains(&stage) {
                    &declared
                } else {
                    child
                };
                std::fs::write(file, source).unwrap();
            }
            let history = stage_history(started.iter().copied());
            let boundary = history
                .0
                .iter()
                .rposition(|visit| visit.step == requested)
                .unwrap_or(history.0.len());
            let EdgeHandover {
                entry, restarted, ..
            } = edge_handover(
                &workflow,
                requested,
                &history,
                boundary,
                Some(root),
                false,
                false,
            );
            assert_eq!(entry, expected, "{requested} with {declared_stages:?}");
            assert_eq!(
                restarted,
                replayed.iter().map(|id| (*id).to_owned()).collect()
            );
            if requested == "review" && expected == "build" {
                let selected = partition(
                    &workflow,
                    &[entry],
                    &restarted,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                )
                .unwrap();
                assert_eq!(selected.reexecuted, ["build", "review"]);
                assert_eq!(selected.inherited, ["design"]);
            }
        };
        judge("build", &[], None, &design, "design", &["design"]);
        judge("build", &["design"], None, &design, "build", &[]);
        judge("review", &["design"], None, &built, "build", &["build"]);
        judge(
            "review",
            &["design", "review"],
            None,
            &built,
            "build",
            &["build"],
        );
        for requested in ["design", "build", "review"] {
            judge(
                requested,
                &["design", "build", "review"],
                None,
                &reviewed,
                requested,
                &[],
            );
        }
        judge("build", &["build"], None, &design, "design", &["design"]);
        judge(
            "build",
            &["design", "review"],
            Some("build"),
            &built,
            "build",
            &["build"],
        );
        judge(
            "build",
            &["build", "review"],
            Some("build"),
            &design,
            "design",
            &["design"],
        );
        judge(
            "build",
            &[],
            None,
            &[("design", (2, start(1))), built[1]],
            "build",
            &["build", "design"],
        );
        judge(
            "review",
            &["design"],
            None,
            &reviewed,
            "build",
            &["build", "review"],
        );
        let revisited = [built[0], built[1], ("design", (2, start(1)))];
        judge("design", &["design"], None, &revisited, "build", &["build"]);
        judge(
            "design",
            &[],
            None,
            &revisited,
            "design",
            &["build", "design"],
        );
        let selection = edge_handover(
            &workflow,
            "build",
            &stage_history(design),
            1,
            None,
            false,
            false,
        );
        assert_eq!(selection.entry, "design");
        assert!(selection.requested_uses_execution_root);
    }

    #[test]
    fn edge_handover_keeps_the_requested_stage_with_the_starting_workspace_supplied() {
        let copy = tempfile::tempdir().unwrap();
        let root = copy.path();
        std::fs::write(
            root.join("root.yaml"),
            r#"schemaVersion: 1
steps:
  design: {kind: workflow, workflow: child.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: child.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("child.yaml"),
            r#"schemaVersion: 1
steps:
  prepare: {kind: cmd, command: {argv: ["true"]}}
"#,
        )
        .unwrap();
        let workflow =
            super::super::resolution::resolve_workflow_file(root, &root.join("root.yaml"))
                .unwrap()
                .definition;
        let history = stage_history([("design", (1, OffsetDateTime::UNIX_EPOCH))]);
        let selection = edge_handover(&workflow, "build", &history, 1, Some(root), true, false);
        assert_eq!(selection.entry, "build");
        assert_eq!(selection.start, 1);
        assert!(selection.restarted.is_empty());
        assert!(!selection.requested_uses_execution_root);
    }

    #[test]
    fn edge_handover_keeps_the_requested_stage_when_its_workspace_is_supplied() {
        let copy = tempfile::tempdir().unwrap();
        let root = copy.path();
        std::fs::write(
            root.join("root.yaml"),
            r#"schemaVersion: 1
steps:
  design: {kind: workflow, workflow: child.yaml, on: {succeeded: review, failed: exit.failed}}
  review: {kind: workflow, workflow: child.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: child.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        )
        .unwrap();
        std::fs::write(root.join("child.yaml"), STARTING_WORKSPACE).unwrap();
        let workflow = resolve_workflow_file(root, &root.join("root.yaml"))
            .unwrap()
            .definition;
        let time = OffsetDateTime::UNIX_EPOCH;
        let mut history = stage_history([("design", (1, time))]);
        history.0[0].established = true;
        history.0[0].needs_incoming = false;
        history.0[0].rebuild = true;
        let supplied = edge_handover(&workflow, "review", &history, 1, Some(root), false, true);
        assert_eq!(supplied.entry, "review");
        assert_eq!(supplied.start, 1);
        assert!(supplied.restarted.is_empty());
        assert!(!supplied.requested_uses_execution_root);
        assert!(supplied.workspace_supplied);

        history.0.push(ReachedStage {
            step: "review".to_owned(),
            used_workspace: Some(true),
            established: true,
            rebuild: false,
            needs_incoming: false,
        });
        let latest_supplied = history.latest_creator(2).is_some_and(|visit| visit.rebuild);
        let missing = edge_handover(
            &workflow,
            "build",
            &history,
            2,
            Some(root),
            false,
            latest_supplied,
        );
        assert_eq!(missing.entry, "review");
        assert_eq!(missing.start, 1);
        assert_eq!(missing.restarted, BTreeSet::from(["review".to_owned()]));
        assert!(!missing.workspace_supplied);
    }

    #[tokio::test]
    async fn a_release_wait_is_judged_from_its_hand_back_step_as_well_as_then() {
        let copy = tempfile::tempdir().unwrap();
        let root = copy.path();
        std::fs::write(
            root.join("root.yaml"),
            r#"schemaVersion: 1
steps:
  fix: {kind: workflow, workflow: fix.yaml, on: {succeeded: review, failed: exit.failed}}
  review: {kind: workflow, workflow: rebuilt.yaml, on: {succeeded: {wait: approval, runner: release, then: merge, onHandBack: review}, failed: fix}}
  merge: {kind: workflow, workflow: rebuilt.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        )
        .unwrap();
        let child = r#"schemaVersion: 1
steps:
  prepare: {kind: cmd, command: {argv: ["true"]}}
"#;
        std::fs::write(root.join("fix.yaml"), child).unwrap();
        std::fs::write(
            root.join("rebuilt.yaml"),
            child.replace("kind: cmd", "kind: cmd, workspace: none"),
        )
        .unwrap();
        let workflow = resolve_workflow_file(root, &root.join("root.yaml")).unwrap();
        let starts = stage_history([("fix", (1, OffsetDateTime::UNIX_EPOCH))]);
        let wait = WaitRecord {
            kind: super::super::document::WaitKind::Approval,
            since: "2026-11-08T08:00:00Z".to_owned(),
            step: vec![serde_json::Value::String("review".to_owned())],
            then: "merge".to_owned(),
            on_hand_back: Some("review".to_owned()),
            nested_then: None,
            rule: super::super::wait::derive_rule(super::super::document::WaitKind::Approval, true)
                .unwrap(),
            payload: serde_json::Map::new(),
            release: None,
        };
        assert_eq!(
            wait_release(&workflow, &wait, &starts, root.to_owned())
                .await
                .unwrap(),
            WaitRelease {
                resumes_from: "merge".to_owned(),
                hand_back_resumes_from: Some("fix".to_owned()),
            }
        );
    }

    #[tokio::test]
    async fn a_release_wait_records_where_a_handover_resumes() {
        let copy = tempfile::tempdir().unwrap();
        let root = copy.path();
        let parent = r#"schemaVersion: 1
steps:
  fix: {kind: workflow, workflow: fix.yaml, on: {succeeded: review, failed: exit.failed}}
  review: {kind: workflow, workflow: rebuilt.yaml, on: {succeeded: {wait: approval, runner: release, then: merge, onHandBack: fix}, failed: exit.failed}}
  merge: {kind: workflow, workflow: merge.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#;
        let child = r#"schemaVersion: 1
steps:
  prepare: {kind: cmd, command: {argv: ["true"]}}
"#;
        let rebuilt = child.replace("kind: cmd", "kind: cmd, workspace: new");
        std::fs::write(root.join("root.yaml"), parent).unwrap();
        std::fs::write(root.join("fix.yaml"), child).unwrap();
        std::fs::write(root.join("rebuilt.yaml"), &rebuilt).unwrap();
        std::fs::write(root.join("merge.yaml"), child).unwrap();
        let workflow = resolve_workflow_file(root, &root.join("root.yaml")).unwrap();
        let starts = stage_history(["fix", "review"].into_iter().zip([1, 2]).map(
            |(step, second)| {
                (
                    step,
                    (1, OffsetDateTime::from_unix_timestamp(second).unwrap()),
                )
            },
        ));
        let mut wait = WaitRecord {
            kind: super::super::document::WaitKind::Approval,
            since: "2026-11-08T08:00:00Z".to_owned(),
            step: vec![serde_json::Value::String("review".to_owned())],
            then: "merge".to_owned(),
            on_hand_back: None,
            nested_then: None,
            rule: super::super::wait::derive_rule(super::super::document::WaitKind::Approval, true)
                .unwrap(),
            payload: serde_json::Map::new(),
            release: None,
        };
        let release = wait_release(&workflow, &wait, &starts, root.to_owned())
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(release).unwrap(),
            serde_json::json!({"resumesFrom": "fix"})
        );
        std::fs::write(root.join("merge.yaml"), rebuilt).unwrap();
        let release = wait_release(&workflow, &wait, &starts, root.to_owned())
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(release).unwrap(),
            serde_json::json!({"resumesFrom": "merge"})
        );
        wait.on_hand_back = Some("fix".to_owned());
        let release = wait_release(&workflow, &wait, &starts, root.to_owned())
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(release).unwrap(),
            serde_json::json!({"resumesFrom": "merge", "handBackResumesFrom": "fix"})
        );
    }

    #[tokio::test]
    async fn a_dataflow_credential_wait_release_resumes_from_its_waiting_step() {
        let copy = tempfile::tempdir().unwrap();
        let root = copy.path();
        let file = root.join("root.yaml");
        std::fs::write(
            &file,
            r#"schemaVersion: 1
steps:
  build: {kind: cmd, workspace: new, command: {argv: ["true"]}}
  audit: {kind: cmd, command: {argv: ["true"]}}
"#,
        )
        .unwrap();
        let workflow = resolve_workflow_file(root, &file).unwrap();
        let kind = super::super::document::WaitKind::Credential;
        let wait = WaitRecord {
            kind,
            since: "2026-11-08T08:00:00Z".to_owned(),
            step: vec![serde_json::json!("build")],
            then: "build".to_owned(),
            on_hand_back: None,
            nested_then: None,
            rule: super::super::wait::derive_rule(kind, false).unwrap(),
            payload: serde_json::from_value(serde_json::json!({
                "credential": {"provider": "linear", "reason": "missing", "repairers": ["member"]}
            }))
            .unwrap(),
            release: None,
        };
        // A dataflow run records no stage visits, so another runner resumes at the wait's step.
        assert_eq!(
            wait_release(&workflow, &wait, &StageHistory::default(), root.to_owned())
                .await
                .unwrap(),
            WaitRelease {
                resumes_from: "build".to_owned(),
                hand_back_resumes_from: None,
            }
        );
    }

    #[test]
    fn a_lost_workspace_reexecutes_its_establishing_step_and_dependents() {
        let steps = WORKSPACE_STEPS;
        let select = |steps: &str, from: &str, lost: &[&str]| {
            let workflow =
                super::super::validation::validate(super::super::decode(steps.as_bytes()).unwrap())
                    .unwrap();
            let lost = lost.iter().map(|id| (*id).to_owned()).collect();
            partition(
                &workflow,
                &[from.to_owned()],
                &BTreeSet::new(),
                &lost,
                &BTreeSet::new(),
            )
            .unwrap()
        };
        let rebuilt = select(steps, "publish", &["candidate"]);
        assert_eq!(
            rebuilt.reexecuted,
            ["candidate", "checkBase", "edit", "checkEdit", "publish"]
        );
        assert!(rebuilt.inherited.is_empty());
        assert_eq!(rebuilt.rebuilt, ["candidate"]);

        let kept = select(steps, "publish", &[]);
        assert_eq!(kept.reexecuted, ["publish"]);
        assert!(kept.rebuilt.is_empty());
        assert!(
            select(steps, "candidate", &["candidate"])
                .rebuilt
                .is_empty()
        );

        let branches = format!(
            "{steps}{}",
            r#"  notify: {kind: cmd, workspace: none, dependsOn: [candidate], command: {argv: ["true"]}}
  other: {kind: cmd, workspace: new, command: {argv: ["true"]}}
  otherTail: {kind: cmd, dependsOn: [other], command: {argv: ["true"]}}
"#
        );
        let notify = select(&branches, "notify", &["candidate"]);
        assert_eq!(notify.reexecuted, ["notify"]);
        assert!(notify.rebuilt.is_empty());
        let publish = select(&branches, "publish", &["candidate", "other"]);
        assert_eq!(publish.inherited, ["other", "otherTail"]);
        assert_eq!(publish.rebuilt, ["candidate"]);
    }

    #[test]
    fn an_optional_or_defaulted_input_the_run_lacks_is_left_to_admission_to_complete() {
        let validated = |inputs: &str| {
            let document = super::super::decode(
                format!(
                    "schemaVersion: 1\ninputs:\n{inputs}steps:\n  work:\n    kind: cmd\n    command: {{argv: [\"true\"]}}\n"
                )
                .as_bytes(),
            )
            .unwrap();
            super::super::validation::validate(document).unwrap()
        };
        let prior = validated("  ticket: {kind: text}\n");
        let values = ResolvedInputs::new(BTreeMap::from([(
            "ticket".to_owned(),
            ResolvedInput::Text(std::sync::Arc::from("AUTO-199")),
        )]));

        let widened = validated(
            "  ticket: {kind: text}\n  branch: {kind: text, optional: true}\n  baseBranch: {kind: text, default: main}\n",
        );
        let projected = project_inputs(&widened, &prior, &values).unwrap();
        assert!(projected.get("ticket").is_some());
        assert!(projected.get("branch").is_none());
        assert!(projected.get("baseBranch").is_none());

        let demanding = validated("  ticket: {kind: text}\n  extra: {kind: text}\n");
        assert_eq!(
            project_inputs(&demanding, &prior, &values).unwrap_err(),
            ["extra".to_owned()]
        );
    }

    #[test]
    fn union_of_control_and_data_closures_uses_kahn_order_not_selection_order() {
        let document = super::super::decode(
            b"schemaVersion: 1\nsteps:\n  west:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      text: {kind: text, from: path, path: west.txt}\n  east:\n    kind: cmd\n    command: {argv: [\"true\"]}\n  join:\n    kind: cmd\n    dependsOn: [east]\n    inputs:\n      value: {ref: outputs.west.text}\n    command: {argv: [\"true\"]}\n  tail:\n    kind: cmd\n    dependsOn: [join]\n    command: {argv: [\"true\"]}\n  alone:\n    kind: cmd\n    command: {argv: [\"true\"]}\nfinalizers:\n  cleanup:\n    kind: cmd\n    command: {argv: [\"true\"]}\n",
        )
        .unwrap();
        let workflow = super::super::validation::validate(document).unwrap();
        let from = ["east".to_owned(), "west".to_owned()];
        let selected = partition(
            &workflow,
            &from,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["west", "east", "join", "tail"]);
        assert_eq!(selected.inherited, ["alone"]);
        assert_eq!(
            partition(
                &workflow,
                &["cleanup".to_owned()],
                &BTreeSet::new(),
                &BTreeSet::new(),
                &BTreeSet::new()
            ),
            Err(vec!["cleanup".to_owned()])
        );
        assert_eq!(
            partition(
                &workflow,
                &["east".to_owned(), "east".to_owned()],
                &BTreeSet::new(),
                &BTreeSet::new(),
                &BTreeSet::new()
            ),
            Err(vec!["east".to_owned()])
        );
    }

    #[test]
    fn an_edge_scheduled_resume_reexecutes_the_steps_its_edges_reach() {
        let document = super::super::decode(
            b"schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned: build\n      blocked: exit.failed\n  build:\n    kind: workflow\n    workflow: build.yaml\n    on:\n      built:\n        wait: approval\n        then: review\n        onHandBack: fix\n      failed: exit.failed\n  review:\n    kind: workflow\n    workflow: review.yaml\n    on:\n      approve: exit.landed\n  fix:\n    kind: workflow\n    workflow: fix.yaml\n    on:\n      fixed: exit.landed\n",
        )
        .unwrap();
        let child = |outcomes: &[&str]| super::super::validation::ChildWorkflowSummary {
            outcomes: outcomes
                .iter()
                .map(|outcome| (*outcome).to_owned())
                .collect(),
            exports: BTreeMap::new(),
            inputs: BTreeMap::new(),
            nesting: super::super::validation::ChildNesting::Stage,
            has_root_blocks: false,
            environment_passthrough: BTreeSet::new(),
            paths: BTreeSet::new(),
        };
        let children = BTreeMap::from([
            ("design.yaml".to_owned(), child(&["planned", "blocked"])),
            ("build.yaml".to_owned(), child(&["built", "failed"])),
            ("review.yaml".to_owned(), child(&["approve"])),
            ("fix.yaml".to_owned(), child(&["fixed"])),
        ]);
        let workflow =
            super::super::validation::validate_with_children(document, None, &children).unwrap();

        // A wait's `then` and its `onHandBack` are both dependents.
        let selected = partition(
            &workflow,
            &["build".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["build", "review", "fix"]);
        assert_eq!(selected.inherited, ["design"]);
        let selected = partition(
            &workflow,
            &["design".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["design", "build", "review", "fix"]);
        assert!(selected.inherited.is_empty());
        let selected = partition(
            &workflow,
            &["review".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["review"]);
        assert_eq!(selected.inherited, ["design", "build", "fix"]);
    }

    // An edge-scheduled continuation names one step and also re-executes every step the prior
    // attempt left unfinished, so the walk restarts from the named step.
    #[test]
    fn an_edge_scheduled_continuation_reexecutes_the_unfinished_steps() {
        let document = super::super::decode(
            b"schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned: review\n      blocked: exit.failed\n  review:\n    kind: workflow\n    workflow: review.yaml\n    on:\n      approve:\n        wait: approval\n        then: merge\n        onHandBack: fix\n  fix:\n    kind: workflow\n    workflow: fix.yaml\n    on:\n      built: merge\n  merge:\n    kind: workflow\n    workflow: merge.yaml\n    on:\n      landed: exit.landed\n",
        )
        .unwrap();
        let child = |outcomes: &[&str]| super::super::validation::ChildWorkflowSummary {
            outcomes: outcomes
                .iter()
                .map(|outcome| (*outcome).to_owned())
                .collect(),
            exports: BTreeMap::new(),
            inputs: BTreeMap::new(),
            nesting: super::super::validation::ChildNesting::Stage,
            has_root_blocks: false,
            environment_passthrough: BTreeSet::new(),
            paths: BTreeSet::new(),
        };
        let children = BTreeMap::from([
            ("design.yaml".to_owned(), child(&["planned", "blocked"])),
            ("review.yaml".to_owned(), child(&["approve"])),
            ("fix.yaml".to_owned(), child(&["built"])),
            ("merge.yaml".to_owned(), child(&["landed"])),
        ]);
        let workflow =
            super::super::validation::validate_with_children(document, None, &children).unwrap();
        // The prior attempt waited on `review`'s approval: `fix` and `merge` were not reached.
        let unfinished = BTreeSet::from(["fix".to_owned(), "merge".to_owned()]);

        let selected = partition(
            &workflow,
            &["merge".to_owned()],
            &unfinished,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["fix", "merge"]);
        assert_eq!(selected.inherited, ["design", "review"]);
        assert_eq!(
            partition(
                &workflow,
                &["fix".to_owned(), "merge".to_owned()],
                &unfinished,
                &BTreeSet::new(),
                &BTreeSet::new()
            ),
            Err(vec!["merge".to_owned()])
        );
    }

    // A backward edge adds no dependent, so the producer a continued step reads through an
    // output reference stays inherited, while a limited edge's forward `then` is one.
    #[test]
    fn an_edge_continuation_reexecutes_only_forward_targets() {
        let document = super::super::decode(
            b"schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned: review\n  review:\n    kind: workflow\n    workflow: review.yaml\n    on:\n      proceed: merge\n      hand_back:\n        then: fix\n        limit: 2\n        else:\n          wait: repair\n          then: review\n  fix:\n    kind: workflow\n    workflow: build.yaml\n    inputs:\n      findings: {ref: outputs.review.findings}\n    on:\n      built: review\n  merge:\n    kind: workflow\n    workflow: merge.yaml\n    on:\n      landed: exit.landed\n",
        )
        .unwrap();
        let child = |outcomes: &[&str], exports: &[&str], inputs: &[&str]| {
            super::super::validation::ChildWorkflowSummary {
                outcomes: outcomes
                    .iter()
                    .map(|outcome| (*outcome).to_owned())
                    .collect(),
                exports: exports
                    .iter()
                    .map(|export| ((*export).to_owned(), WorkflowValueType::Text))
                    .collect(),
                inputs: inputs
                    .iter()
                    .map(|input| ((*input).to_owned(), (WorkflowValueType::Text, true)))
                    .collect(),
                nesting: super::super::validation::ChildNesting::Stage,
                has_root_blocks: false,
                environment_passthrough: BTreeSet::new(),
                paths: BTreeSet::new(),
            }
        };
        let children = BTreeMap::from([
            ("design.yaml".to_owned(), child(&["planned"], &[], &[])),
            (
                "review.yaml".to_owned(),
                child(&["proceed", "hand_back"], &["findings"], &[]),
            ),
            (
                "build.yaml".to_owned(),
                child(&["built"], &[], &["findings"]),
            ),
            ("merge.yaml".to_owned(), child(&["landed"], &[], &[])),
        ]);
        let workflow =
            super::super::validation::validate_with_children(document, None, &children).unwrap();

        // `review` handed back: `fix` and `merge` were not reached.
        let unfinished = BTreeSet::from(["fix".to_owned(), "merge".to_owned()]);
        let selected = partition(
            &workflow,
            &["fix".to_owned()],
            &unfinished,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["fix", "merge"]);
        assert_eq!(selected.inherited, ["design", "review"]);

        // `fix` built and its backward edge continues at `review`.
        let unfinished = BTreeSet::from(["merge".to_owned()]);
        let selected = partition(
            &workflow,
            &["review".to_owned()],
            &unfinished,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.reexecuted, ["review", "fix", "merge"]);
        assert_eq!(selected.inherited, ["design"]);
    }

    // A step or export that reads an inherited `workflow` step's child export or
    // `outcome` keeps its contract, so the step stays inherited.
    #[test]
    fn an_inherited_workflow_steps_child_exports_and_outcome_keep_their_contract() {
        let document = super::super::decode(
            b"schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned: build\n      blocked: exit.failed\n  build:\n    kind: workflow\n    workflow: build.yaml\n    inputs:\n      parts: {ref: outputs.design.parts}\n      verdict: {ref: outputs.design.outcome}\n    on:\n      built: exit.landed\nexports:\n  parts: {ref: outputs.design.parts}\n  verdict: {ref: outputs.design.outcome}\n",
        )
        .unwrap();
        let summary = super::super::validation::ChildWorkflowSummary {
            outcomes: vec!["planned".to_owned(), "blocked".to_owned()],
            exports: BTreeMap::from([("parts".to_owned(), WorkflowValueType::Json)]),
            inputs: BTreeMap::new(),
            nesting: super::super::validation::ChildNesting::Stage,
            has_root_blocks: false,
            environment_passthrough: BTreeSet::new(),
            paths: BTreeSet::new(),
        };
        let children = BTreeMap::from([
            ("design.yaml".to_owned(), summary.clone()),
            (
                "build.yaml".to_owned(),
                super::super::validation::ChildWorkflowSummary {
                    outcomes: vec!["built".to_owned()],
                    exports: BTreeMap::new(),
                    inputs: BTreeMap::from([
                        ("parts".to_owned(), (WorkflowValueType::Json, false)),
                        ("verdict".to_owned(), (WorkflowValueType::Text, false)),
                    ]),
                    ..summary
                },
            ),
        ]);
        let workflow =
            super::super::validation::validate_with_children(document, None, &children).unwrap();
        let selected = partition(
            &workflow,
            &["build".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(selected.inherited, ["design"]);
        let states = BTreeMap::from([("design".to_owned(), PriorState::Succeeded)]);
        assert!(
            check_inheritance(&workflow, &workflow, &selected, &states, &BTreeSet::new())
                .is_empty()
        );

        let mut previous = workflow.clone();
        if let Some(ValidatedStep::Workflow(design)) = previous.steps.get_mut("design") {
            design.common.outputs.get_mut("parts").unwrap().definition = Output::ChildExport {
                value_type: WorkflowValueType::Text,
            };
        }
        let violations =
            check_inheritance(&workflow, &previous, &selected, &states, &BTreeSet::new());
        assert!(!violations.is_empty());
        assert!(violations.iter().all(|violation| matches!(
            violation,
            AdmissionViolation::Reference { reference } if reference == "outputs.design.parts"
        )));
    }

    #[test]
    fn reference_failures_follow_presentation_order_not_lexical_ids() {
        let document = super::super::decode(b"schemaVersion: 1\nsteps:\n  zeta:\n    kind: cmd\n    outputs:\n      value: {kind: text, from: path, path: z.txt}\n    command: {argv: [\"true\"]}\n  alpha:\n    kind: cmd\n    outputs:\n      value: {kind: text, from: path, path: a.txt}\n    command: {argv: [\"true\"]}\n  consume:\n    kind: cmd\n    inputs:\n      z: {ref: outputs.zeta.value}\n      a: {ref: outputs.alpha.value}\n    command: {argv: [\"true\"]}\n").unwrap();
        let workflow = super::super::validation::validate(document).unwrap();
        let selected = partition(
            &workflow,
            &["consume".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let mut previous = workflow.clone();
        for id in ["zeta", "alpha"] {
            if let Some(ValidatedStep::Command(command)) = previous.steps.get_mut(id) {
                command.common.outputs.clear();
            }
        }
        let states = BTreeMap::from([
            ("zeta".to_owned(), PriorState::Succeeded),
            ("alpha".to_owned(), PriorState::Succeeded),
        ]);
        assert_eq!(
            check_inheritance(&workflow, &previous, &selected, &states, &BTreeSet::new()),
            vec![
                AdmissionViolation::Reference {
                    reference: "outputs.zeta.value".to_owned()
                },
                AdmissionViolation::Reference {
                    reference: "outputs.alpha.value".to_owned()
                },
            ]
        );
    }

    // An inherited `workflow` step's definition covers the bytes its child resolution
    // reached, the child file and its schemas, and no others.
    #[test]
    fn definition_comparison_covers_the_bytes_a_workflow_steps_child_reached() {
        use std::fs;
        use std::path::Path;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        fs::write(root.join("workflow.yaml"), "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      succeeded: build\n      failed: exit.failed\n  build:\n    kind: workflow\n    workflow: build.yaml\n    on:\n      succeeded: exit.landed\n      failed: exit.failed\n").unwrap();
        let child = |name: &str, argv: &str| {
            format!(
                "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command: {{argv: [\"{argv}\"]}}\n    outputs:\n      result: {{kind: json, from: path, path: result.json, schema: {name}.schema.json}}\n"
            )
        };
        let schema = |kind: &str| {
            format!(
                r#"{{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"{kind}"}}"#
            )
        };
        for name in ["design", "build"] {
            fs::write(root.join(format!("{name}.yaml")), child(name, "true")).unwrap();
            fs::write(root.join(format!("{name}.schema.json")), schema("object")).unwrap();
        }
        let resolve =
            || super::super::resolution::resolve(root, Path::new("workflow.yaml")).unwrap();
        let previous = resolve();

        let edits = [
            (
                "design.yaml",
                child("design", "false"),
                child("design", "true"),
            ),
            ("design.schema.json", schema("string"), schema("object")),
        ];
        for (file, edited, original) in edits {
            fs::write(root.join(file), edited).unwrap();
            let current = resolve();
            assert!(definition_changed(&current, &previous, "design"), "{file}");
            assert!(!definition_changed(&current, &previous, "build"), "{file}");
            fs::write(root.join(file), original).unwrap();
        }

        let current = resolve();
        assert!(!definition_changed(&current, &previous, "design"));
        assert!(!definition_changed(&current, &previous, "build"));
    }

    #[test]
    fn definition_comparison_tracks_only_node_reached_static_bytes() {
        use std::fs;
        use std::path::Path;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        fs::write(root.join("flow.yaml"), "schemaVersion: 1\nsteps:\n  cached:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      result: {kind: json, from: path, path: result.json, schema: result.schema.json}\n  independent:\n    kind: cmd\n    command: {argv: [\"true\"]}\n").unwrap();
        fs::write(
            root.join("result.schema.json"),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        )
        .unwrap();
        let previous = super::super::resolution::resolve(root, Path::new("flow.yaml")).unwrap();
        fs::write(
            root.join("result.schema.json"),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string"}"#,
        )
        .unwrap();
        let current = super::super::resolution::resolve(root, Path::new("flow.yaml")).unwrap();
        assert!(definition_changed(&current, &previous, "cached"));
        assert!(!definition_changed(&current, &previous, "independent"));
    }

    #[test]
    fn definition_comparison_excludes_workspace_checkpoint_and_rebuild() {
        use std::{fs, path::Path};
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        let file = Path::new("flow.yaml");
        let resolve = |workspace: &str| {
            fs::write(
                root.join(file),
                format!(
                    "schemaVersion: 1\nsteps:\n  cached:\n    kind: cmd\n    command: {{argv: ['true']}}\n    workspace: {workspace}\n"
                ),
            )
            .unwrap();
            super::super::resolution::resolve(root, file).unwrap()
        };
        let previous = resolve("new");
        for field in ["rebuild", "checkpoint"] {
            let with_command = resolve(&format!("{{type: new, {field}: {{argv: ['true']}}}}"));
            let changed = resolve(&format!("{{type: new, {field}: {{argv: ['changed']}}}}"));
            assert!(!definition_changed(&with_command, &previous, "cached"));
            assert!(!definition_changed(&changed, &with_command, "cached"));
        }
    }

    #[test]
    fn definition_comparison_includes_agent_and_recovery_prompt_bytes() {
        use std::fs;
        use std::path::Path;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        fs::write(root.join("system.md"), "initial system").unwrap();
        fs::write(root.join("message.md"), "initial message").unwrap();
        fs::write(root.join("repair.md"), "initial repair").unwrap();
        fs::write(root.join("flow.yaml"), "schemaVersion: 1\nagentProfiles:\n  coding:\n    harness:\n      kind: pi\n      config: {model: fixture/model, thinking: off}\nsteps:\n  cached:\n    kind: agent\n    recovery:\n      retries: 1\n      handler:\n        kind: agent\n        profile: coding\n        prompt: repair.md\n    agent:\n      profile: coding\n      systemPrompt: system.md\n      message:\n        text: [{file: message.md}]\n").unwrap();
        let previous = super::super::resolution::resolve(root, Path::new("flow.yaml")).unwrap();
        for (file, bytes) in [("system.md", "new system"), ("repair.md", "new repair")] {
            fs::write(root.join(file), bytes).unwrap();
            let current = super::super::resolution::resolve(root, Path::new("flow.yaml")).unwrap();
            assert!(definition_changed(&current, &previous, "cached"), "{file}");
            fs::write(
                root.join(file),
                format!("initial {name}", name = file.trim_end_matches(".md")),
            )
            .unwrap();
        }
    }

    #[test]
    fn changed_retained_json_schema_is_recorded_without_rejecting_inheritance() {
        use std::{fs, path::Path};
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path();
        fs::write(root.join("flow.yaml"), "schemaVersion: 1\nsteps:\n  producer:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      value: {kind: json, from: path, path: value.json, schema: value.schema.json}\n  consumer:\n    kind: cmd\n    inputs:\n      value: {ref: outputs.producer.value}\n    command: {argv: [\"true\"]}\n").unwrap();
        fs::write(
            root.join("value.schema.json"),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        )
        .unwrap();
        let previous = super::super::resolution::resolve(root, Path::new("flow.yaml")).unwrap();
        fs::write(
            root.join("value.schema.json"),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string"}"#,
        )
        .unwrap();
        let current = super::super::resolution::resolve(root, Path::new("flow.yaml")).unwrap();
        let selected = partition(
            &current.definition,
            &["consumer".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let states = BTreeMap::from([("producer".to_owned(), PriorState::Succeeded)]);
        assert!(
            check_inheritance(
                &current.definition,
                &previous.definition,
                &selected,
                &states,
                &BTreeSet::new(),
            )
            .is_empty()
        );
        assert!(definition_changed(&current, &previous, "producer"));
    }

    #[test]
    fn condition_only_skipped_source_remains_admissible_across_inherited_chain() {
        let document = super::super::decode(b"schemaVersion: 1\nsteps:\n  producer:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      value: {kind: text, from: path, path: value.txt}\n  consumer:\n    kind: cmd\n    condition:\n      equals:\n        - ref: outputs.producer.value\n        - value: expected\n    command: {argv: [\"true\"]}\n").unwrap();
        let workflow = super::super::validation::validate(document).unwrap();
        let selected = partition(
            &workflow,
            &["consumer".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let states = BTreeMap::from([("producer".to_owned(), PriorState::Inherited)]);
        let skipped = BTreeSet::from(["producer".to_owned()]);
        assert!(check_inheritance(&workflow, &workflow, &selected, &states, &skipped).is_empty());
    }

    #[test]
    fn admission_reports_inherited_node_and_reference_failures_independently() {
        let document = super::super::decode(
            b"schemaVersion: 1\nsteps:\n  cached:\n    kind: cmd\n    outputs:\n      value: {kind: text, from: path, path: value.txt}\n    command: {argv: [\"true\"]}\n  run:\n    kind: cmd\n    inputs:\n      value: {ref: outputs.cached.value}\n    command: {argv: [\"true\"]}\n  stranded:\n    kind: cmd\n    command: {argv: [\"true\"]}\n",
        ).unwrap();
        let workflow = super::super::validation::validate(document).unwrap();
        let selected = partition(
            &workflow,
            &["run".to_owned()],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap();
        let mut previous = workflow.clone();
        if let Some(ValidatedStep::Command(command)) = previous.steps.get_mut("cached") {
            command.common.outputs.clear();
        }
        let states = BTreeMap::from([
            ("cached".to_owned(), PriorState::Inherited),
            ("stranded".to_owned(), PriorState::Unsatisfied),
        ]);
        assert_eq!(
            check_inheritance(&workflow, &previous, &selected, &states, &BTreeSet::new()),
            vec![
                AdmissionViolation::Node {
                    id: "stranded".to_owned(),
                    prior: Some(PriorState::Unsatisfied)
                },
                AdmissionViolation::Reference {
                    reference: "outputs.cached.value".to_owned()
                },
            ]
        );
        let states = BTreeMap::from([
            ("cached".to_owned(), PriorState::Skipped),
            ("stranded".to_owned(), PriorState::Succeeded),
        ]);
        assert!(
            check_inheritance(
                &workflow,
                &workflow,
                &selected,
                &states,
                &BTreeSet::from(["cached".to_owned()]),
            )
            .contains(&AdmissionViolation::RequiredSkipped {
                consumer: "run".to_owned(),
                producer: "cached".to_owned()
            })
        );
    }

    // A `firstOf` refuses a required re-executed consumer only when every source is inherited
    // and was skipped, naming each producer; a source that is re-executed, or inherited and
    // succeeded, admits it, and an advisory consumer is admitted in every case. Every source
    // of a re-executed consumer is a referenced output.
    #[test]
    fn a_first_of_refuses_a_required_consumer_only_when_every_source_was_skipped() {
        let validated = |policy: &str| {
            let document = super::super::decode(format!("schemaVersion: 1\ninputs:\n  branch: {{kind: text}}\nsteps:\n  a:\n    kind: cmd\n    condition: {{equals: [{{ref: inputs.branch}}, {{value: a}}]}}\n    command: {{argv: [\"true\"]}}\n    outputs:\n      result: {{kind: text, from: path, path: a.txt}}\n  b:\n    kind: cmd\n    condition: {{equals: [{{ref: inputs.branch}}, {{value: b}}]}}\n    command: {{argv: [\"true\"]}}\n    outputs:\n      result: {{kind: text, from: path, path: b.txt}}\n  c:\n    kind: cmd\n    failurePolicy: {policy}\n    inputs:\n      result: {{firstOf: [outputs.a.result, outputs.b.result]}}\n    command: {{argv: [\"true\"]}}\n").as_bytes()).unwrap();
            super::super::validation::validate(document).unwrap()
        };
        let source = |id: &str| ResolvedOutputSource {
            node: WorkflowNode {
                id: id.to_owned(),
                role: WorkflowNodeRole::Step,
            },
            output: "result".to_owned(),
            value_type: WorkflowValueType::Text,
        };
        let skipped = |ids: &[&str]| {
            ids.iter()
                .map(|id| (*id).to_owned())
                .collect::<BTreeSet<_>>()
        };
        for policy in ["required", "advisory"] {
            let workflow = validated(policy);
            let from_c = partition(
                &workflow,
                &["c".to_owned()],
                &BTreeSet::new(),
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
            .unwrap();
            assert_eq!(
                referenced_outputs(&workflow, &from_c.reexecuted),
                BTreeSet::from([source("a"), source("b")])
            );
            let refused = if policy == "required" {
                vec![
                    AdmissionViolation::RequiredSkipped {
                        consumer: "c".to_owned(),
                        producer: "a".to_owned(),
                    },
                    AdmissionViolation::RequiredSkipped {
                        consumer: "c".to_owned(),
                        producer: "b".to_owned(),
                    },
                ]
            } else {
                Vec::new()
            };
            let both_skipped = BTreeMap::from([
                ("a".to_owned(), PriorState::Skipped),
                ("b".to_owned(), PriorState::Skipped),
            ]);
            assert_eq!(
                check_inheritance(
                    &workflow,
                    &workflow,
                    &from_c,
                    &both_skipped,
                    &skipped(&["a", "b"])
                ),
                refused,
                "{policy}"
            );
            let a_succeeded = BTreeMap::from([
                ("a".to_owned(), PriorState::Succeeded),
                ("b".to_owned(), PriorState::Skipped),
            ]);
            assert!(
                check_inheritance(
                    &workflow,
                    &workflow,
                    &from_c,
                    &a_succeeded,
                    &skipped(&["b"])
                )
                .is_empty(),
                "{policy}"
            );
            let from_a = partition(
                &workflow,
                &["a".to_owned()],
                &BTreeSet::new(),
                &BTreeSet::new(),
                &BTreeSet::new(),
            )
            .unwrap();
            assert_eq!(from_a.reexecuted, ["a", "c"]);
            assert!(
                check_inheritance(
                    &workflow,
                    &workflow,
                    &from_a,
                    &both_skipped,
                    &skipped(&["a", "b"])
                )
                .is_empty(),
                "{policy}"
            );
        }
    }
}
