//! The tree run's resume loop: one assignment and claim carry the run through every engine
//! attempt. After `useful workflow run create` and each later `useful` process exits, the loop
//! reads `run.json`: `exited` ends the loop; `waiting` reads `wait.json` and, for a rule
//! with source `um` or `cloud`, runs `useful workflow run resume` once a control or event
//! is applied. For other conditions it runs on entry and then at an interval. If the engine
//! rejects a retry or resume and leaves the same wait in place, the loop evaluates it again
//! at the longer interval for an unavailable condition. An unanswered resume at the same
//! wait aborts the attempt. A `running` record with no process left (an abandoned attempt or
//! an unchained `continued` edge) runs `resume` once. A cancellation of a waiting run is
//! `useful workflow run cancel`; the runner's shutdown ends the loop with the record
//! as it stands. Between and during the processes the loop reports each new root position as
//! `tree_progress`, numbered from 1 apart from the attempt's transitions, with the step
//! observations of the run and its child runs that are new or changed since it last reported them,
//! and flushes those before the record's exit ends the loop. A report that carries a new root
//! position must be queued or the attempt aborts; one for steps alone that cannot be queued is
//! offered again with the next read and costs the run nothing. Once the loop has ended on an exited
//! record, after the last `useful` process and so after the outcome hook, it reads the run's
//! `mirror/` writes onto that record for the terminal report, the number the run's `mirror/` held
//! when the runner took it marking the leading writes as earlier attempts', which request no
//! release: none for a created run, and for an adopted run the count read before its offer's
//! deliveries are applied and before its first command. When the last document carries no settled
//! engine result, it also reads the result the run's current attempt recorded in `state.json`. For
//! an exit with a workflow outcome that the runner reports from the record, it also reads the
//! root's text exports from the result the current attempt published (`exports`), which
//! `records::recorded_exit` carries with the record's outcome.
//!
//! A `create` the runtime refuses made no run: it ends the loop as a `ClassifiedEnd::Refused`
//! naming the root workflow's first step, never as a missing record. An adopted run creates
//! nothing: with no named step the loop starts at the record the earlier attempt left, and
//! with named steps its first command is `useful workflow run retry RUN --from STEP...`,
//! whose refusal ends the loop as a `ClassifiedEnd::Refused` rather than as a failure. A
//! cancellation that reaches that first command before it starts an engine attempt, the
//! record still reading `exited` as the earlier attempt left it, ends the loop as a
//! `ClassifiedEnd::Unstarted`: the attempt is cancelled or interrupted and reports nothing of
//! that record. The adopted start reads the assignment's cancellation before it runs
//! anything: one already requested applies none of the offer's pending deliveries, and one
//! requested by the time they are applied launches no first command, the loop ending
//! `Unstarted` over an `exited` record and ending a standing run as one no process holds.
//!
//! Each trigger delivery for the assignment is applied once with `useful workflow run event`
//! and its application reported: while a process runs, beside it, so a cancel reaches the
//! live run; while the run waits, at once, the wait staying in place unless the application
//! ended or moved the run. The offer's pending deliveries are applied before the run's first
//! step: on an edge-scheduled root after `create`, which stopped the run before it, a run
//! they leave standing having the start's own stop put back, the runner's lifted and being
//! resumed; and before an adopted run's first command, which does not run when they ended
//! the run. On a root that is not edge-scheduled, which the runtime holds before nowhere,
//! they are applied once `create` returns, with no stop of the runner's.
//!
//! Each Cloud control for the assignment is applied once and its application reported. One that
//! names a wait (`answer`, `approve`, `hand_back`, `retry`, and `lift` when it names one) is
//! applied while the run waits and no process holds it, only when the run's current wait is that
//! wait, and is otherwise skipped `wait_not_current` with nothing run; an applied one is
//! followed by `resume`, except `retry`, which continues the run itself under the loop's
//! supervision. One that names none (`stop`, `withdraw`, and `lift` without a wait) is applied
//! as soon as it arrives, beside a running process as a delivery is. An applied `withdraw` is
//! followed by no `resume`: the loop reads the record, which ends it on an `exited` record the
//! command left; a withdrawal recorded for a process that then left the run waiting, as an
//! evaluation of a held wait does, is finished with one more
//! `useful workflow run cancel --control=withdraw`, reported no further.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use futures_util::FutureExt as _;
use futures_util::future::FusedFuture as _;
use opentelemetry::KeyValue;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use useful_execution::{CancellationReason, CancellationSource, wait_identity};
use useful_runner_protocol::{
    RunControl, RunControlAction, RunControlApplication, RunControlOutcome, RunControlSkip,
    RunControlWait, RunWaitEvent, RunWaitEventApplication, RunWaitEventOutcome, TreeProgressWait,
    TreeRootProgress, TreeStepObservation, TreeStepState, TriggerDelivery,
    TriggerDeliveryApplication,
};

use super::command::{self, CommandExit, UsefulCommand};
use super::exports::{EXPORT_READER_LOST, read_exports};
use super::records::{
    ClassifiedEnd, EngineResult, MIRROR_READER_LOST, RecordState, RefusedCommand, TreeConclusion,
    TreeRecord, TreeWait, conclude, conclude_classified, mirror_read_failure, published_read,
    read_json, read_record, read_recorded_result, read_resume_steps, read_wait,
};
use super::steps::{self, SettledRun, StepKey, StepReader, StepRole};
use super::{PendingStop, TreeRun, TreeStart};
use crate::service::assignment::{ExecutionReport, RunEvent};
use crate::telemetry::{self, Outcome, attribute};

/// The most step observations one progress report carries.
const MAXIMUM_REPORT_STEPS: usize = 64;

/// The loop's intervals: between evaluations of a held external wait, between
/// evaluations of one whose condition could not be read, and between reads of the
/// record while a `useful` process runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) struct ResumeIntervals {
    pub(in crate::service) held: Duration,
    pub(in crate::service) unavailable: Duration,
    pub(in crate::service) record: Duration,
}

impl Default for ResumeIntervals {
    fn default() -> Self {
        Self {
            held: Duration::from_secs(30),
            unavailable: Duration::from_secs(120),
            record: Duration::from_secs(1),
        }
    }
}

/// The record the loop ended on, the last command's document, the cancellation the
/// runner applied, for a run whose end the runner classifies itself, how it ended, the
/// engine's result the run directory recorded for an exited run whose document carries
/// none, the class of a failure to read the exited run's `mirror/`, and the class of the
/// first of its text exports that could not be listed.
#[derive(Debug)]
pub(in crate::service) struct TreeEnd {
    pub(in crate::service) record: Option<TreeRecord>,
    pub(in crate::service) document: Option<Value>,
    pub(in crate::service) cancellation: Option<CancellationReason>,
    pub(in crate::service) classified: Option<ClassifiedEnd>,
    pub(in crate::service) recorded: Option<EngineResult>,
    pub(in crate::service) mirror_failure: Option<&'static str>,
    pub(in crate::service) export_failure: Option<&'static str>,
}

impl TreeEnd {
    /// The loop's end on `record`, as the command that last ran left it.
    fn after(record: Option<TreeRecord>, exit: CommandExit) -> Self {
        Self::of(record, exit.document, exit.cancellation)
    }

    /// The loop's end on `record` with the last command's `document` and the applied
    /// `cancellation`, neither classified nor yet read beyond the record.
    fn of(
        record: Option<TreeRecord>,
        document: Option<Value>,
        cancellation: Option<CancellationReason>,
    ) -> Self {
        Self {
            record,
            document,
            cancellation,
            classified: None,
            recorded: None,
            mirror_failure: None,
            export_failure: None,
        }
    }

    /// The settled engine result the last command's document carries.
    fn documented(&self) -> Option<EngineResult> {
        self.document.as_ref().and_then(EngineResult::from_document)
    }

    /// The attempt's report: `records::conclude_classified` for an end the runner
    /// classified, otherwise `records::conclude` over the engine's result the document
    /// carries or, when it carries none, the one the run directory recorded.
    pub(in crate::service) fn conclusion(&self) -> TreeConclusion {
        match &self.classified {
            Some(classified) => conclude_classified(classified),
            None => {
                let documented = self.documented();
                conclude(
                    self.record.as_ref(),
                    documented.as_ref().or(self.recorded.as_ref()),
                    self.cancellation,
                )
            }
        }
    }

    /// The end with what the run at `directory` recorded beside its exited record, read on
    /// one blocking worker: its mirror writes on the record, the first `earlier_writes` of
    /// them marked an earlier attempt's; for an unclassified end whose outcome is not the
    /// engine's cancellation, the root's text exports on the record and the class of the
    /// first that could not be listed; and, for such an end whose document carries no
    /// settled result, the engine's result its current attempt recorded. Only a write past
    /// the earlier ones can request release: when their count could not be read every
    /// write is marked earlier, and a `mirror/` that cannot be read now reports no writes,
    /// so the report requests no release on an outcome it cannot confirm as the attempt's
    /// own. The end keeps the class of either mirror failure for the run event, the later
    /// read's when both failed, and a worker that did not return loses both reads.
    async fn with_exit_records(
        mut self,
        directory: PathBuf,
        earlier_writes: Result<usize, &'static str>,
    ) -> Self {
        if let Err(failure) = earlier_writes {
            self.mirror_failure = Some(failure);
        }
        let wants_result = self.classified.is_none() && self.documented().is_none();
        let Some(record) = self
            .record
            .as_mut()
            .filter(|record| record.state == RecordState::Exited)
        else {
            return self;
        };
        let wants_result = wants_result && !record.reads_cancellation();
        let wants_exports = self.classified.is_none() && !record.reads_cancellation();
        match tokio::task::spawn_blocking(move || {
            (
                useful_execution::read_mirror_writes(&directory),
                wants_result
                    .then(|| read_recorded_result(&directory))
                    .flatten(),
                wants_exports.then(|| read_exports(&directory)),
            )
        })
        .await
        {
            Ok((writes, recorded, exports)) => {
                match writes {
                    Ok(writes) => {
                        record.earlier_writes = earlier_writes.unwrap_or(writes.len());
                        record.mirror = writes;
                    }
                    Err(error) => self.mirror_failure = Some(mirror_read_failure(&error)),
                }
                self.recorded = recorded;
                if let Some(exports) = exports {
                    record.exports = exports.exports;
                    self.export_failure = exports.failure;
                }
            }
            Err(_) => {
                self.mirror_failure = Some(MIRROR_READER_LOST);
                if wants_exports {
                    self.export_failure = Some(EXPORT_READER_LOST);
                }
            }
        }
        self
    }
}

/// Why the loop ended without a record to conclude from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum DriveFailure {
    /// A command or record failed; the attempt aborts with this cause.
    Cause(&'static str),
    /// A report of a new root position or of a delivery's or control's application could
    /// not be queued; the enqueue recorded its cause.
    ReportUnqueued,
}

/// Queues one report of the run, a root progress report or a delivery's or control's
/// application; false when it could not be queued, which the loop survives only for a
/// progress report for steps alone.
pub(in crate::service) type ReportSink<'a> = &'a (dyn Fn(ExecutionReport) -> bool + Sync);

/// What the last `retry` or `resume` of a still-waiting run said about its wait.
enum Answer {
    /// `outcome` `waiting`: the wait holds.
    Held,
    /// `outcome` `rejected`: the engine declined to continue, so ask again later.
    Rejected,
    /// No document with a recognized answer about the wait.
    Unanswered,
}

fn answer(document: Option<&Value>) -> Answer {
    match document.and_then(|document| document["outcome"].as_str()) {
        Some("waiting") => Answer::Held,
        Some("rejected") => Answer::Rejected,
        _ => Answer::Unanswered,
    }
}

/// What the loop waits for before it next runs `resume` on a waiting run.
enum Pause {
    Now,
    For(Duration),
    Control,
    Release(Arc<tokio::sync::Notify>),
}

/// How a pause ended.
enum Woken {
    Released,
    /// The pause elapsed, or a control was applied for `resume` to act on.
    Due,
    /// A delivery's application ended the run or moved it off the wait, or a withdrawal was
    /// applied: the record is read again, and no `resume` runs on the control's account.
    Changed,
    /// A `retry` control ran the run's next command, which exited so.
    Ran(CommandExit),
    Cancelled(CancellationReason),
}

#[derive(Clone, PartialEq)]
struct RootObservation {
    attempt: u64,
    position: Vec<Value>,
    wait: Option<TreeProgressWait>,
    resumed_from: Option<Vec<String>>,
}

/// The progress reports sent so far: the last root observation, so an unchanged one is
/// not sent again, the state each step observation was last reported in, so only a new
/// or changed one is, and the last sequence.
struct Progress<'a> {
    delivery: Option<RecordProgress>,
    // Keep the previous assignment's record until the engine starts a new attempt.
    restored_attempt: Option<u64>,
    // Once known, the root steps the assignment's first engine attempt started from.
    resumed_from: Option<Vec<String>>,
    sink: ReportSink<'a>,
    sequence: u64,
    last: Option<RootObservation>,
    reported: HashMap<StepKey, TreeStepState>,
}

struct RecordProgress {
    signal: tokio::sync::watch::Sender<super::record_delivery::Signal>,
    directory: Option<PathBuf>,
    root: Option<(u64, RecordState, Option<String>)>,
    settled: HashMap<StepKey, TreeStepState>,
}

impl RecordProgress {
    fn observe(
        &mut self,
        record: &TreeRecord,
        wait: Option<&TreeWait>,
        steps: &[TreeStepObservation],
    ) {
        let root = (record.attempts, record.state, wait.map(TreeWait::identity));
        let mut changed = self.root.as_ref() != Some(&root);
        for step in steps {
            if matches!(
                step.state,
                TreeStepState::Succeeded
                    | TreeStepState::Inherited
                    | TreeStepState::Failed
                    | TreeStepState::Blocked
                    | TreeStepState::Skipped
                    | TreeStepState::NotRun
                    | TreeStepState::Cancelled
            ) {
                changed |= self.settled.insert(steps::key(step), step.state) != Some(step.state);
            }
        }
        if changed {
            self.root = Some(root);
            self.signal
                .send_replace(super::record_delivery::Signal::Progress(
                    self.directory.clone(),
                ));
        }
    }
}

impl Progress<'_> {
    /// Reports changes to the root's attempt, position, wait or resume steps, and the
    /// observations among `steps` that are new or changed, at most 64 a report. A report for
    /// steps alone restates the last root observation, or, before any, the record's attempt
    /// and position with no wait. A waiting record whose wait record is still unwritten
    /// reports nothing. An exited record reports root news when it has newly discovered
    /// resume steps or exits in an attempt after the last reported wait. Any changed step
    /// observations follow separately. If the sink refuses a report for steps alone, the
    /// loop continues and offers those observations and any that follow under the same
    /// sequence on the next read. This updates whether the run is waiting only when the
    /// loop queues a report that carries the root as news. The last read is kept for the
    /// overview on every observation.
    fn observe(
        &mut self,
        run: &TreeRun,
        record: &TreeRecord,
        wait: Option<&TreeWait>,
        steps: Vec<TreeStepObservation>,
    ) -> Result<(), DriveFailure> {
        run.activity()
            .record_read(published_read(record, wait, &steps));
        if self
            .restored_attempt
            .is_some_and(|restored| record.attempts > restored)
        {
            self.restored_attempt = None;
        }
        if self.restored_attempt.is_none()
            && let Some(delivery) = self.delivery.as_mut()
        {
            delivery.observe(record, wait, &steps);
        }
        let observe_root = |wait| RootObservation {
            attempt: record.attempts,
            position: record.position.clone(),
            wait,
            resumed_from: self.resumed_from.clone(),
        };
        let new_resume_steps = self.resumed_from.is_some()
            && self
                .last
                .as_ref()
                .is_none_or(|root| root.resumed_from.is_none());
        let observed = match (record.state, wait) {
            (RecordState::Waiting, None) => return Ok(()),
            (RecordState::Exited, _) => {
                let finished_after_wait = self
                    .last
                    .as_ref()
                    .is_some_and(|root| root.wait.is_some() && record.attempts > root.attempt);
                (new_resume_steps || finished_after_wait).then(|| observe_root(None))
            }
            (RecordState::Running, _) => Some(observe_root(None)),
            (RecordState::Waiting, Some(wait)) => Some(observe_root(Some(TreeProgressWait {
                kind: wait.kind.clone(),
                since: wait.since.clone(),
                step: wait.step.clone(),
                questions: wait.questions.clone(),
                failed_child: wait.failed_child.clone(),
                accepts: wait.accepts.clone(),
                release: wait.release.clone(),
                credential: wait.credential.clone(),
            }))),
        };
        let root = match observed {
            Some(observed) if self.last.as_ref() != Some(&observed) => Some(observed),
            _ => None,
        };
        let mut changed = steps
            .into_iter()
            .map(|observation| (steps::key(&observation), observation))
            .filter(|(key, observation)| self.reported.get(key) != Some(&observation.state))
            .collect::<Vec<_>>();
        if root.is_none() && changed.is_empty() {
            return Ok(());
        }
        // Only the first report of a changed root carries it as news.
        let mut steps_only = root.is_none();
        let root = root
            .or_else(|| self.last.clone())
            .unwrap_or_else(|| observe_root(None));
        let reported_at = run
            .sleeper
            .utc_now()
            .format(&Rfc3339)
            .map_err(|_| DriveFailure::Cause("tree_run_progress_timestamp_unavailable"))?;
        loop {
            let rest = if !steps_only && record.state == RecordState::Exited {
                std::mem::take(&mut changed)
            } else {
                changed.split_off(changed.len().min(MAXIMUM_REPORT_STEPS))
            };
            let sequence = self
                .sequence
                .checked_add(1)
                .ok_or(DriveFailure::Cause("tree_run_progress_sequence_exhausted"))?;
            let (keys, steps): (Vec<_>, Vec<_>) = changed.into_iter().unzip();
            let states = steps
                .iter()
                .map(|observation| observation.state)
                .collect::<Vec<_>>();
            let RootObservation {
                attempt,
                position,
                wait,
                resumed_from,
            } = root.clone();
            if !(self.sink)(ExecutionReport::TreeProgress {
                progress_sequence: sequence,
                progress: TreeRootProgress {
                    attempt,
                    position,
                    wait: wait.map(Box::new),
                    reported_at: reported_at.clone(),
                    steps,
                    resumed_from,
                },
                steps_only,
            }) {
                // Step reporting changes no run's result: observations that could not be
                // queued alone are offered again with the next read. A report that carries
                // a new root is the run's own.
                return if steps_only {
                    Ok(())
                } else {
                    Err(DriveFailure::ReportUnqueued)
                };
            }
            if !steps_only {
                run.activity().reported(root.wait.is_some());
            }
            self.sequence = sequence;
            self.last = Some(root.clone());
            self.reported.extend(keys.into_iter().zip(states));
            if rest.is_empty() {
                return Ok(());
            }
            changed = rest;
            steps_only = true;
        }
    }
}

/// One read of the run directory: its record, its wait record while it waits, and the
/// step observations of the run and its child runs.
struct Observation {
    record: TreeRecord,
    wait: Option<TreeWait>,
    steps: Vec<TreeStepObservation>,
}

/// The formatted run path, engine attempt, role, and step ID of a recorded interval.
type SettledStepKey = (Arc<str>, u64, StepRole, String);

struct Driver<'a> {
    run: &'a TreeRun,
    run_event: &'a RunEvent,
    started: SystemTime,
    workflow_name_read: bool,
    first_step_wait_recorded: bool,
    progress: Progress<'a>,
    directory: Option<PathBuf>,
    /// The attempt after the record this assignment adopted or restored.
    first_attempt: Option<u64>,
    /// How many writes the run's `mirror/` held when the runner took the run, which are
    /// earlier attempts': none for a run `create` made, and for an adopted run the count
    /// read before anything is applied to it, or the class of the failure to read it.
    earlier_writes: Result<usize, &'static str>,
    steps: Arc<Mutex<StepReader>>,
    recorded_steps: HashSet<SettledStepKey>,
    /// The deliveries and controls taken for application, by id, so a redelivered one is
    /// applied once.
    applied: BTreeSet<String>,
    /// The controls taken and not yet applied, in arrival order.
    controls: VecDeque<RunControl>,
    /// Whether a withdrawal was applied `recorded`, left for the process holding the run to
    /// honor, and the record has not been seen waiting since.
    withdrawal_recorded: bool,
}

/// The identity of the wait the run currently holds.
async fn current_wait(directory: &Path) -> Option<String> {
    observe_record(directory.to_owned())
        .await
        .filter(|(record, _)| record.state == RecordState::Waiting)
        .and_then(|(_, held)| held)
        .map(|held| held.identity())
}

/// Read the durable control log as the engine does. An unreadable record or an
/// unhonored withdrawal keeps the assignment.
async fn withdrawal_clear(directory: PathBuf) -> bool {
    tokio::task::spawn_blocking(move || {
        useful_execution::inspect_wait(&directory, &useful_execution::NoConditions)
            .and_then(|probe| probe.withdrawal_pending())
            .is_ok_and(|pending| !pending)
    })
    .await
    .unwrap_or(false)
}

/// Whether a command's document is the runtime's refusal, and its first diagnostic's
/// code.
fn refusal(document: Option<&Value>) -> Option<Option<String>> {
    let document = document.filter(|document| document["outcome"] == "rejected")?;
    Some(
        document["diagnostics"][0]["code"]
            .as_str()
            .map(str::to_owned),
    )
}

/// Runs the tree from `create`, or from the adopted record, to its end; see the module
/// documentation.
pub(super) async fn drive(
    run: &TreeRun,
    run_event: &RunEvent,
    sink: ReportSink<'_>,
) -> Result<TreeEnd, DriveFailure> {
    let started = run.sleeper.utc_now().into();
    let (signal, receiver) =
        tokio::sync::watch::channel(super::record_delivery::Signal::Progress(None));
    let record_progress = run.delivery.as_ref().map(|_| RecordProgress {
        signal,
        directory: None,
        root: None,
        settled: HashMap::new(),
    });
    let mut driver = Driver {
        run,
        run_event,
        started,
        workflow_name_read: false,
        first_step_wait_recorded: false,
        progress: Progress {
            delivery: record_progress,
            restored_attempt: None,
            resumed_from: None,
            sink,
            sequence: 0,
            last: None,
            reported: HashMap::new(),
        },
        directory: None,
        first_attempt: matches!(run.start, TreeStart::Create { .. }).then_some(1),
        earlier_writes: Ok(0),
        steps: Arc::default(),
        recorded_steps: HashSet::new(),
        applied: BTreeSet::new(),
        controls: VecDeque::new(),
        withdrawal_recorded: false,
    };
    let drive = async {
        let end = drive_to_end(&mut driver).await;
        if let Some(progress) = &driver.progress.delivery {
            use super::record_delivery::Signal;
            // A pending delivery or cancellation can end a restored run without
            // starting an engine attempt. Its changed terminal record belongs to this
            // assignment. A refusal leaves only the earlier assignment's record.
            let settled = end.as_ref().is_ok_and(|end| {
                end.classified.is_none()
                    && end
                        .record
                        .as_ref()
                        .is_some_and(|record| record.state == RecordState::Exited)
            });
            let signal = if end
                .as_ref()
                .is_ok_and(|end| matches!(end.classified, Some(ClassifiedEnd::Released)))
            {
                Signal::Released
            } else if matches!(run.start, TreeStart::Handover { .. })
                && !settled
                && (driver.directory.is_none() || driver.progress.restored_attempt.is_some())
            {
                Signal::Unstored
            } else {
                Signal::Final(driver.directory.clone())
            };
            progress.signal.send_replace(signal);
        }
        end
    };
    let (end, ()) = tokio::join!(drive, super::record_delivery::deliver(run, receiver));
    let end = end?;
    Ok(match driver.directory {
        Some(directory) => {
            end.with_exit_records(directory, driver.earlier_writes)
                .await
        }
        None => end,
    })
}

/// Runs `create`, or the adopted run's first command, then `resume` as the record asks,
/// until the loop ends.
async fn drive_to_end(driver: &mut Driver<'_>) -> Result<TreeEnd, DriveFailure> {
    let run = driver.run;
    // The attempt count of an adopted exited record its first command resumes from named
    // steps: a record still exited on that count is the earlier attempt's, not this one's.
    let mut adopted_exit: Option<u64> = None;
    let mut adopted_wait = None;
    let mut exit = match &run.start {
        TreeStart::Create {
            arguments, first, ..
        } => {
            let mut exit = driver.command(arguments.clone()).await?;
            // A refused `create` made no run, so there is no record to read.
            if exit.cancellation.is_none()
                && let Some(code) = refusal(exit.document.as_ref())
            {
                return Ok(TreeEnd {
                    classified: Some(ClassifiedEnd::Refused {
                        command: RefusedCommand::Create,
                        validation_step: None,
                        step: first.clone(),
                        code,
                    }),
                    ..TreeEnd::after(None, exit)
                });
            }
            let directory = match exit
                .document
                .as_ref()
                .and_then(|document| document["runDirectory"].as_str())
            {
                Some(reported) => Some(PathBuf::from(reported)),
                None => locate(driver.runs()?).await,
            };
            driver.set_directory(directory);
            if let Some(directory) = driver.directory.clone()
                && exit.cancellation.is_none()
            {
                exit = driver.apply_pending(&directory).await?.unwrap_or(exit);
            }
            exit
        }
        TreeStart::Adopt(steps) | TreeStart::Handover { steps, .. } => {
            let directory = match &run.start {
                TreeStart::Handover { private, tree, .. } => {
                    let restored: Result<_, &str> = async {
                        let directory = super::record_restore::restore(
                            run.delivery.as_ref(),
                            &run.useful,
                            private,
                            tree,
                            &run.cancellation,
                        )
                        .await?;
                        let (record, _) = observe_record(directory.clone())
                            .await
                            .ok_or("record_altered")?;
                        Ok((directory, record.attempts))
                    }
                    .await;
                    match restored {
                        Ok((directory, attempts)) => {
                            driver.progress.restored_attempt = Some(attempts);
                            driver.first_attempt = attempts.checked_add(1);
                            Some(directory)
                        }
                        Err(reason) => {
                            if let Some(cancellation) =
                                run.cancellation.source().cancellation_reason()
                            {
                                return Ok(TreeEnd::of(None, None, Some(cancellation)));
                            }
                            return handover_failure(
                                steps,
                                private,
                                &tree.workflow_path,
                                RefusedCommand::HandoverRecord,
                                Some(reason.into()),
                            )
                            .await;
                        }
                    }
                }
                _ => locate(driver.runs()?).await,
            };
            driver.set_directory(directory);
            let ended = match driver.directory.clone() {
                Some(directory) => {
                    // The writes the run already holds are earlier attempts', counted before
                    // a delivery or command of this attempt can add one.
                    if let Some((record, wait)) = observe_record(directory.clone()).await {
                        if matches!(&run.start, TreeStart::Adopt(_)) {
                            driver.first_attempt = record.attempts.checked_add(1);
                        }
                        adopted_wait = wait.as_ref().map(TreeWait::identity);
                    }
                    driver.earlier_writes = count_mirror_writes(directory.clone()).await;
                    driver.apply_adopted_pending(&directory).await?
                }
                None => false,
            };
            match driver.directory.clone() {
                Some(directory)
                    if !ended
                        && (!steps.is_empty() || driver.progress.restored_attempt.is_some()) =>
                {
                    let adopted_record = observe_record(directory.clone())
                        .await
                        .map(|(record, _)| record);
                    adopted_exit = adopted_record
                        .as_ref()
                        .filter(|record| record.state == RecordState::Exited)
                        .map(|record| record.attempts);
                    // A cancellation already requested launches no resume: over an exited
                    // record the loop ends as on a resume it reached before it started an
                    // attempt, and a standing run is ended as one no process holds.
                    let exit = match (
                        run.cancellation.source().cancellation_reason(),
                        adopted_record,
                    ) {
                        (Some(reason), Some(record)) if record.state != RecordState::Exited => {
                            return driver.cancelled(reason, &directory, record).await;
                        }
                        (Some(reason), _) => CommandExit {
                            document: None,
                            cancellation: Some(reason),
                        },
                        (None, _) => {
                            driver
                                .command(command::resume_from_arguments(
                                    &directory,
                                    steps,
                                    driver.handover_root(),
                                ))
                                .await?
                        }
                    };
                    if let TreeStart::Adopt(_) = &run.start
                        && let Some(first) = steps.first()
                        && exit.cancellation.is_none()
                        && let Some(code) = refusal(exit.document.as_ref())
                    {
                        // The loop never reads a refused run; its steps are reported here.
                        if let Some(observed) = driver.observe(directory).await {
                            driver.progress.observe(
                                run,
                                &observed.record,
                                observed.wait.as_ref(),
                                observed.steps,
                            )?;
                        }
                        return Ok(TreeEnd {
                            classified: Some(ClassifiedEnd::Refused {
                                command: RefusedCommand::Resume,
                                step: first.clone(),
                                validation_step: None,
                                code,
                            }),
                            ..TreeEnd::after(None, exit)
                        });
                    }
                    exit
                }
                // With no named step the loop starts at the record the earlier attempt left.
                _ => CommandExit {
                    document: None,
                    cancellation: None,
                },
            }
        }
    };
    let mut entered_wait: Option<String> = None;
    let mut resumed_running: Option<u64> = None;
    loop {
        if let TreeStart::Handover {
            steps,
            private,
            tree,
            ..
        } = &run.start
            && driver.progress.restored_attempt.is_some()
            && exit.cancellation.is_none()
            && let Some(code) = refusal(exit.document.as_ref())
        {
            return handover_failure(
                steps,
                private,
                &tree.workflow_path,
                RefusedCommand::Handover,
                code,
            )
            .await;
        }
        let observed = match &driver.directory {
            Some(directory) => driver.observe(directory.clone()).await,
            None => None,
        };
        let (Some(directory), Some(observed)) = (driver.directory.clone(), observed) else {
            return Ok(TreeEnd::after(None, exit));
        };
        let Observation {
            record,
            wait,
            steps,
        } = observed;
        // A process the cancellation reached ends the loop, settled or not.
        if let Some(cancellation) = exit.cancellation {
            driver.flush(&record, steps)?;
            // A first resume from named steps that left the adopted record exited on the
            // same attempt started nothing: the record is the earlier attempt's.
            let classified = (record.state == RecordState::Exited
                && adopted_exit == Some(record.attempts))
            .then_some(ClassifiedEnd::Unstarted { cancellation });
            return Ok(TreeEnd {
                classified,
                ..TreeEnd::after(Some(record), exit)
            });
        }
        let pause = match record.state {
            RecordState::Exited => {
                // A first resume from named steps that was not refused and left the
                // adopted record exited on the same attempt started nothing.
                if adopted_exit == Some(record.attempts) {
                    return Err(DriveFailure::Cause("tree_run_resume_stalled"));
                }
                driver.flush(&record, steps)?;
                // An adopted record that already exited has no document: the end-of-drive
                // read takes its result from the run directory.
                return Ok(TreeEnd::after(Some(record), exit));
            }
            RecordState::Running => {
                // A resume that left the record running on the same attempt started
                // nothing; asking again would only repeat it.
                if resumed_running == Some(record.attempts) {
                    return Err(DriveFailure::Cause("tree_run_resume_stalled"));
                }
                driver.progress.observe(run, &record, None, steps)?;
                resumed_running = Some(record.attempts);
                entered_wait = None;
                Pause::Now
            }
            RecordState::Waiting => {
                // A withdrawal recorded for a process that ended without honoring it, as an
                // evaluation of a held wait does, is finished on the waiting run, unreported,
                // and the record read again.
                if std::mem::take(&mut driver.withdrawal_recorded) {
                    command::finish_withdrawal(&run.useful, &directory, run.cancellation.source())
                        .await;
                    continue;
                }
                let Some(wait) = wait else {
                    return Err(DriveFailure::Cause("tree_run_wait_unavailable"));
                };
                driver.progress.observe(run, &record, Some(&wait), steps)?;
                run.activity().set_waiting(true);
                resumed_running = None;
                let identity = wait.identity();
                let entered = entered_wait.as_deref() != Some(identity.as_str());
                // Cloud continues a released run for a delivery, a control or a credential
                // repair alone, so a wait whose other condition this runner polls stays held.
                let may_release =
                    adopted_wait.as_ref() != Some(&identity) && wait.can_release_runner();
                entered_wait = Some(identity);
                if may_release
                    && let Some(delivery) = &driver.progress.delivery
                    && withdrawal_clear(directory.clone()).await
                {
                    let receipt = Arc::new(tokio::sync::Notify::new());
                    delivery
                        .signal
                        .send_replace(super::record_delivery::Signal::ForRelease(
                            directory.clone(),
                            receipt.clone(),
                        ));
                    Pause::Release(receipt)
                } else {
                    match (wait.awaits_delivery_or_control(), entered) {
                        (true, true) => Pause::Control,
                        (false, true) => Pause::Now,
                        (awaits_delivery_or_control, false) => match answer(exit.document.as_ref())
                        {
                            Answer::Unanswered => {
                                return Err(DriveFailure::Cause("tree_run_resume_unanswered"));
                            }
                            Answer::Rejected => Pause::For(run.intervals.unavailable),
                            Answer::Held if awaits_delivery_or_control => Pause::Control,
                            Answer::Held => Pause::For(run.intervals.held),
                        },
                    }
                }
            }
        };
        match driver
            .pause(pause, &directory, entered_wait.as_deref())
            .await?
        {
            Woken::Released => {
                return Ok(TreeEnd {
                    classified: Some(ClassifiedEnd::Released),
                    ..TreeEnd::after(Some(record), exit)
                });
            }
            Woken::Due => {}
            Woken::Changed => continue,
            Woken::Ran(ran) => {
                exit = ran;
                continue;
            }
            Woken::Cancelled(reason) => {
                return driver.cancelled(reason, &directory, record).await;
            }
        }
        exit = driver
            .command(command::resume_from_arguments(
                &directory,
                &[],
                driver.handover_root(),
            ))
            .await?;
    }
}

/// Name the step the handover could not start. On a record failure without a
/// named step, the staged tree still identifies the first root step.
async fn handover_failure(
    steps: &[String],
    private: &Path,
    workflow_path: &str,
    command: RefusedCommand,
    code: Option<String>,
) -> Result<TreeEnd, DriveFailure> {
    let step = match steps.first() {
        Some(step) => step.clone(),
        None => {
            let tree_directory = super::TreeLayout::under(private).tree;
            let path = workflow_path.to_owned();
            tokio::task::spawn_blocking(move || super::first_step(&tree_directory, &path))
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or(DriveFailure::Cause("workflow_tree_first_step_unavailable"))?
                .step
        }
    };
    Ok(TreeEnd {
        classified: Some(ClassifiedEnd::Refused {
            command,
            step,
            code,
            validation_step: None,
        }),
        ..TreeEnd::of(None, None, None)
    })
}

impl Driver<'_> {
    fn handover_root(&self) -> Option<&Path> {
        match (&self.run.start, self.progress.restored_attempt) {
            (TreeStart::Handover { execution_root, .. }, Some(_)) => Some(execution_root),
            _ => None,
        }
    }

    fn runs(&self) -> Result<&Path, DriveFailure> {
        self.run
            .runs
            .as_deref()
            .or_else(|| self.directory.as_deref().and_then(Path::parent))
            .ok_or(DriveFailure::Cause("tree_run_directory_unavailable"))
    }

    /// Keeps `directory` as the run's directory, and publishes it in the run's activity as
    /// where the run's directory is, which decides nothing.
    fn set_directory(&mut self, directory: Option<PathBuf>) {
        self.run.activity().publish_directory(directory.clone());
        if let Some(delivery) = self.progress.delivery.as_mut() {
            delivery.directory.clone_from(&directory);
        }
        self.directory = directory;
    }

    /// Supervises one `useful` command, reading the record at the record interval while it
    /// runs so a new attempt, stage or step state is reported as it starts, and applying
    /// each delivery, and each control that names no wait, that arrives once the run
    /// directory exists, beside the process.
    async fn command(
        &mut self,
        arguments: Vec<std::ffi::OsString>,
    ) -> Result<CommandExit, DriveFailure> {
        let run = self.run;
        let supervised = command::supervise(
            &run.useful,
            arguments,
            self.runs()?.to_owned(),
            &run.documents,
            run.cancellation.source(),
            run.shutdown(),
            run.cancellation.grace(),
        );
        tokio::pin!(supervised);
        // Completes at once with nothing applied; each batch of deliveries and controls
        // replaces it.
        let cancellation = run.cancellation.source();
        let applying = apply_beside(
            &run.useful,
            cancellation,
            PathBuf::new(),
            Vec::new(),
            Vec::new(),
        )
        .fuse();
        tokio::pin!(applying);
        loop {
            tokio::select! {
                biased;
                exit = &mut supervised => {
                    if !applying.is_terminated() {
                        let applied = (&mut applying).await;
                        self.report_beside(applied)?;
                    }
                    return exit.map_err(|failure| DriveFailure::Cause(failure.cause()));
                }
                applied = &mut applying, if !applying.is_terminated() => {
                    self.report_beside(applied)?;
                }
                () = run.deliveries.arrived(), if applying.is_terminated() => {}
                () = run.controls.arrived(), if applying.is_terminated() => {}
                () = run.sleeper.sleep(run.intervals.record) => {
                    if self.directory.is_none() {
                        let directory = locate(self.runs()?).await;
                        self.set_directory(directory);
                    }
                    if let Some(directory) = self.directory.clone()
                        && let Some(observed) = self.observe(directory).await
                    {
                        self.progress.observe(
                            run,
                            &observed.record,
                            observed.wait.as_ref(),
                            observed.steps,
                        )?;
                    }
                }
            }
            if applying.is_terminated()
                && let Some(directory) = self.directory.clone()
            {
                let deliveries = self.take_deliveries();
                let controls = self.take_unwaited_controls();
                if !deliveries.is_empty() || !controls.is_empty() {
                    applying.set(
                        apply_beside(&run.useful, cancellation, directory, deliveries, controls)
                            .fuse(),
                    );
                }
            }
        }
    }

    /// Waits as `pause` says, applying each delivery and control that arrives meanwhile to
    /// the run at `directory`: `Changed` once a delivery's application leaves the run off
    /// `wait`, the identity of the wait it holds, `Due`, `Ran` or, for a `withdraw`, `Changed`
    /// once a control is applied (`apply_control`), and `Cancelled` when the assignment's
    /// cancellation comes first.
    /// `Control` waits for an incoming control or event. `Now` waits for nothing; the command it precedes
    /// applies any delivery, and any control that names no wait.
    async fn pause(
        &mut self,
        pause: Pause,
        directory: &Path,
        wait: Option<&str>,
    ) -> Result<Woken, DriveFailure> {
        let run = self.run;
        let cancellation = run.cancellation.source();
        if matches!(pause, Pause::Now) {
            return Ok(cancellation
                .cancellation_reason()
                .map_or(Woken::Due, Woken::Cancelled));
        }
        let releasing = matches!(pause, Pause::Release(_));
        let elapsed = async move {
            match pause {
                Pause::Now => {}
                Pause::For(duration) => run.sleeper.sleep(duration).await,
                Pause::Control => std::future::pending().await,
                Pause::Release(receipt) => receipt.notified().await,
            }
        };
        tokio::pin!(elapsed);
        loop {
            if let Some(reason) = cancellation.cancellation_reason() {
                return Ok(Woken::Cancelled(reason));
            }
            let deliveries = self.take_deliveries();
            if !deliveries.is_empty() {
                let applications = command::apply_deliveries(
                    &run.useful,
                    directory.to_owned(),
                    deliveries,
                    cancellation,
                )
                .await;
                self.report_applications(applications)?;
                let held =
                    observe_record(directory.to_owned())
                        .await
                        .is_some_and(|(record, held)| {
                            record.state == RecordState::Waiting
                                && held.map(|held| held.identity()).as_deref() == wait
                        });
                // Even a delivery that left the wait current may have changed its record.
                if !held || releasing {
                    return Ok(Woken::Changed);
                }
                continue;
            }
            self.queue_controls();
            if let Some(control) = self.controls.pop_front() {
                if let Some(woken) = self.apply_control(control, directory).await? {
                    return Ok(woken);
                }
                if releasing {
                    return Ok(Woken::Changed);
                }
                continue;
            }
            if let Some(event) = run.wait_events.pop() {
                // Delivery names are chosen independently of control and trigger ids.
                if self
                    .applied
                    .insert(format!("wait-event/{}", event.delivery))
                    && self.apply_wait_event(event, directory).await?
                {
                    return Ok(Woken::Due);
                }
                if releasing {
                    return Ok(Woken::Changed);
                }
                continue;
            }
            tokio::select! {
                biased;
                reason = cancellation.wait_for_cancellation() => return Ok(Woken::Cancelled(reason)),
                () = run.deliveries.arrived() => {}
                () = run.controls.arrived() => {}
                () = run.wait_events.arrived() => {}
                () = &mut elapsed => return Ok(if releasing { Woken::Released } else { Woken::Due }),
            }
        }
    }

    /// Applies the offer's pending deliveries to the run `create` made. On an edge-scheduled
    /// root `create` stopped the run before its first step, and a run they leave standing has
    /// the start's own stop put back when it names a later step, the runner's stop lifted
    /// and is resumed; that `resume`'s exit is returned. On any other root they are applied
    /// as the run stands, and the loop goes on from its record.
    async fn apply_pending(
        &mut self,
        directory: &Path,
    ) -> Result<Option<CommandExit>, DriveFailure> {
        let run = self.run;
        let TreeStart::Create {
            first,
            pending_stop: Some(pending_stop),
            ..
        } = &run.start
        else {
            return Ok(None);
        };
        let cancellation = run.cancellation.source();
        let pending = self.take_pending();
        let applications =
            command::apply_deliveries(&run.useful, directory.to_owned(), pending, cancellation)
                .await;
        self.report_applications(applications)?;
        let PendingStop::Held { start } = pending_stop else {
            return Ok(None);
        };
        if !standing(directory).await || start.as_ref() == Some(first) {
            return Ok(None);
        }
        // A stop or lift the assignment's cancellation abandoned leaves the run stopped for
        // the loop to end as the cancellation says.
        let recorded = |recorded: bool| match recorded {
            true => Ok(true),
            false if cancellation.is_cancelled() => Ok(false),
            false => Err(DriveFailure::Cause(command::PENDING_STOP_UNLIFTED)),
        };
        if let Some(start) = start
            && !recorded(command::stop_before(&run.useful, directory, start, cancellation).await)?
        {
            return Ok(None);
        }
        if !recorded(command::lift(&run.useful, directory, first, cancellation).await)? {
            return Ok(None);
        }
        run.activity().set_waiting(false);
        self.command(command::resume_arguments(directory))
            .await
            .map(Some)
    }

    /// Applies the offer's pending deliveries to the adopted run at `directory` before its
    /// first command, as `create`'s stop lets them precede a created run's first step; true
    /// when they ended a run that was standing, which then resumes no step. A cancellation
    /// already requested applies none of them, so they stay open for the run's next attempt.
    async fn apply_adopted_pending(&mut self, directory: &Path) -> Result<bool, DriveFailure> {
        if self.run.cancellation.source().is_cancelled() {
            return Ok(false);
        }
        let pending = self.take_pending();
        if pending.is_empty() {
            return Ok(false);
        }
        let was_standing = standing(directory).await;
        let applications = command::apply_deliveries(
            &self.run.useful,
            directory.to_owned(),
            pending,
            self.run.cancellation.source(),
        )
        .await;
        self.report_applications(applications)?;
        Ok(was_standing && !standing(directory).await)
    }

    /// The offer's pending deliveries not yet taken, in the offer's order.
    fn take_pending(&mut self) -> Vec<TriggerDelivery> {
        self.run
            .pending
            .iter()
            .filter(|delivery| self.applied.insert(delivery.delivery_id.clone()))
            .cloned()
            .collect()
    }

    /// The deliveries queued for the assignment and not yet taken, in arrival order.
    fn take_deliveries(&mut self) -> Vec<TriggerDelivery> {
        self.run
            .deliveries
            .take()
            .into_iter()
            .filter(|delivery| self.applied.insert(delivery.delivery_id.clone()))
            .collect()
    }

    /// Moves the controls queued for the assignment, each id once, behind those taken
    /// before.
    fn queue_controls(&mut self) {
        let taken = self.run.controls.take();
        self.controls.extend(
            taken
                .into_iter()
                .filter(|control| self.applied.insert(control.control_id.clone())),
        );
    }

    /// The controls taken that name no wait, which apply beside a running process; those
    /// that name one stay for the next pause.
    fn take_unwaited_controls(&mut self) -> Vec<RunControl> {
        self.queue_controls();
        let (unwaited, waited): (Vec<_>, Vec<_>) = std::mem::take(&mut self.controls)
            .into_iter()
            .partition(|control| named_wait(&control.action).is_none());
        self.controls = waited.into();
        unwaited
    }

    /// Applies the Cloud event only while the run holds the named wait. An applied
    /// event wakes the run for the engine to evaluate the recorded event.
    async fn apply_wait_event(
        &self,
        event: RunWaitEvent,
        directory: &Path,
    ) -> Result<bool, DriveFailure> {
        let outcome = if current_wait(directory).await.as_ref() == Some(&event.wait) {
            let Some(outcome) = command::deliver_event(
                &self.run.useful,
                directory,
                &event,
                self.run.cancellation.source(),
            )
            .await
            else {
                return Ok(false);
            };
            outcome
        } else {
            RunWaitEventOutcome::Skipped
        };
        let applied = outcome == RunWaitEventOutcome::Applied;
        if applied {
            self.run.activity().set_waiting(false);
        }
        self.report(vec![ExecutionReport::RunWaitEventApplied {
            application: RunWaitEventApplication {
                delivery: event.delivery,
                outcome,
            },
        }])?;
        Ok(applied)
    }

    /// Applies `control` to the run at `directory`, which no process holds, and reports its
    /// application. A control naming a wait the run does not currently wait on is skipped
    /// `wait_not_current` and runs nothing. A `retry` runs as the loop's next command, `Ran`
    /// with its exit once it applied, was cancelled or was rejected by the engine, the
    /// rejection reported `refused`; a `withdraw` that applied is
    /// `Changed`, for the loop to read the record it left, and is followed by no `resume`;
    /// any other control that applied is `Due`, for `resume` to act on it; and one that did
    /// not, or that the assignment's cancellation abandoned unreported, leaves the run
    /// waiting as it was, `None`.
    async fn apply_control(
        &mut self,
        control: RunControl,
        directory: &Path,
    ) -> Result<Option<Woken>, DriveFailure> {
        let wait = named_wait(&control.action).map(|wait| wait_identity(&wait.kind, &wait.since));
        if let Some(wait) = &wait
            && current_wait(directory).await.as_ref() != Some(wait)
        {
            self.report_control(
                control.control_id,
                RunControlOutcome::Skipped(RunControlSkip::WaitNotCurrent),
            )?;
            return Ok(None);
        }
        if let (RunControlAction::Retry { wait: requested }, Some(wait)) = (&control.action, wait) {
            self.run.activity().set_waiting(false);
            let mut exit = self
                .command(command::retry_arguments(directory, self.handover_root()))
                .await?;
            if exit.cancellation.is_none()
                && matches!(requested.kind.as_str(), "repair" | "host")
                && let Some(repair) = self.run.repair_workspace.as_ref()
                && self.handover_root().is_none()
                && refusal(exit.document.as_ref()).flatten().as_deref()
                    == Some("continuation_execution_root_unavailable")
            {
                let cancellation = self.run.cancellation.source();
                let replaced = repair.replace(cancellation).await;
                if let Some(reason) = cancellation.cancellation_reason() {
                    return Ok(Some(Woken::Cancelled(reason)));
                }
                let root = replaced.map_err(DriveFailure::Cause)?;
                // The refused retry already recorded its control. Replay that resolution
                // from the fresh checkout without delivering the control a second time.
                exit = self
                    .command(command::resume_from_arguments(directory, &[], Some(&root)))
                    .await?;
            }
            let outcome =
                command::retry_outcome(&self.run.useful, exit.document.clone(), directory, wait)
                    .await;
            let applied = matches!(outcome, RunControlOutcome::Applied { .. });
            self.report_control(control.control_id, outcome)?;
            if applied || refusal(exit.document.as_ref()).is_some() || exit.cancellation.is_some() {
                return Ok(Some(Woken::Ran(exit)));
            }
            let waiting = self
                .progress
                .last
                .as_ref()
                .is_some_and(|root| root.wait.is_some());
            self.run.activity().set_waiting(waiting);
            return Ok(None);
        }
        let Some(outcome) = command::apply_control(
            &self.run.useful,
            directory,
            &control.action,
            self.run.cancellation.source(),
        )
        .await
        else {
            return Ok(None);
        };
        let applied = matches!(outcome, RunControlOutcome::Applied { .. });
        self.withdrawal_recorded |= recorded_withdrawal(&control.action, &outcome);
        let woken = applied.then(|| match control.action {
            RunControlAction::Withdraw => Woken::Changed,
            _ => {
                self.run.activity().set_waiting(false);
                Woken::Due
            }
        });
        self.report_control(control.control_id, outcome)?;
        Ok(woken)
    }

    /// Queues the applications made beside a running process, noting a withdrawal applied
    /// `recorded` among them.
    fn report_beside(&mut self, applied: AppliedBeside) -> Result<(), DriveFailure> {
        self.withdrawal_recorded |= applied.withdrawal_recorded;
        self.report(applied.reports)
    }

    fn report_control(
        &self,
        control_id: String,
        outcome: RunControlOutcome,
    ) -> Result<(), DriveFailure> {
        self.report(vec![ExecutionReport::RunControlApplied {
            application: RunControlApplication {
                control_id,
                outcome,
            },
        }])
    }

    fn report_applications(
        &self,
        applications: Vec<TriggerDeliveryApplication>,
    ) -> Result<(), DriveFailure> {
        self.report(
            applications
                .into_iter()
                .map(|application| ExecutionReport::TriggerDeliveryApplied { application })
                .collect(),
        )
    }

    /// Queues each application report in order.
    fn report(&self, reports: Vec<ExecutionReport>) -> Result<(), DriveFailure> {
        for report in reports {
            if !(self.progress.sink)(report) {
                return Err(DriveFailure::ReportUnqueued);
            }
        }
        Ok(())
    }

    /// Ends a run no process holds: the runner's shutdown leaves the record
    /// as it stands (`command::leaves_record`), and any other cancellation runs
    /// `useful workflow run cancel`, which ends a waiting or abandoned record `canceled`.
    async fn cancelled(
        &mut self,
        reason: CancellationReason,
        directory: &Path,
        record: TreeRecord,
    ) -> Result<TreeEnd, DriveFailure> {
        if command::leaves_record(reason) {
            return Ok(TreeEnd::of(Some(record), None, Some(reason)));
        }
        let _ = command::cancel_run(&self.run.useful, self.runs()?).await;
        let record = match self.observe(directory.to_owned()).await {
            Some(observed) => {
                self.flush(&observed.record, observed.steps)?;
                Some(observed.record)
            }
            None => None,
        };
        Ok(TreeEnd::of(record, None, Some(reason)))
    }

    /// Before the loop ends on an exited record, reports the step observations that
    /// changed since the last report, so they precede the terminal report.
    fn flush(
        &mut self,
        record: &TreeRecord,
        steps: Vec<TreeStepObservation>,
    ) -> Result<(), DriveFailure> {
        if record.state != RecordState::Exited || self.run.assignment_stop().is_cancelled() {
            return Ok(());
        }
        self.progress.observe(self.run, record, None, steps)
    }

    /// Reads the run directory on a blocking worker, including the assignment's resume
    /// steps while they are unknown and step observations from the run and its children.
    async fn observe(&mut self, directory: PathBuf) -> Option<Observation> {
        let reader = Arc::clone(&self.steps);
        let first_attempt = self
            .first_attempt
            .filter(|_| self.progress.resumed_from.is_none());
        let home = (!self.workflow_name_read).then(|| self.run.useful.home.clone());
        let drive_start = (!self.first_step_wait_recorded).then_some(self.started);
        self.workflow_name_read = true;
        let (workflow, scan) = tokio::task::spawn_blocking(move || {
            let workflow = home.and_then(|home| workflow_name(&home, &directory));
            let Some((record, wait)) = read_state(&directory) else {
                return (workflow, None);
            };
            let resumed_from = first_attempt
                .filter(|attempt| record.attempts >= *attempt)
                .and_then(|attempt| read_resume_steps(&directory, attempt));
            let mut reader = reader.lock().unwrap_or_else(PoisonError::into_inner);
            let steps = reader.scan(&directory);
            let first_step_wait =
                drive_start.and_then(|start| reader.first_step_wait(&directory, start));
            (
                workflow,
                Some((
                    Observation {
                        record,
                        wait,
                        steps,
                    },
                    resumed_from,
                    reader.take_settled(),
                    first_step_wait,
                )),
            )
        })
        .await
        .ok()?;
        if let Some(workflow) = workflow {
            self.run_event
                .set_shared(KeyValue::new(attribute::WORKFLOW_NAME, workflow));
        }
        let (observed, resumed_from, settled, first_step_wait) = scan?;
        if resumed_from.is_some() {
            self.progress.resumed_from = resumed_from;
        }
        if let Some(wait) = first_step_wait {
            self.run_event.set_phase(KeyValue::new(
                attribute::TREE_FIRST_STEP_WAIT_MS,
                telemetry::integer_u128(wait.as_millis()),
            ));
            self.first_step_wait_recorded = true;
        }
        self.record_settled_steps(settled);
        Some(observed)
    }

    fn record_settled_steps(&mut self, settled: Vec<SettledRun>) {
        for run in settled {
            let depth = telemetry::integer_u128(run.path.len() as u128);
            // The step names in these levels have been validated by child_run_directories.
            let path: Arc<str> = run
                .path
                .iter()
                .map(|level| match level.item {
                    Some(item) => format!("{}[{item}].{}", level.step, level.ordinal),
                    None => format!("{}.{}", level.step, level.ordinal),
                })
                .collect::<Vec<_>>()
                .join("/")
                .into();
            for step in run.steps {
                if step.settled < self.started
                    || !self.recorded_steps.insert((
                        Arc::clone(&path),
                        step.attempt,
                        step.role,
                        step.id.clone(),
                    ))
                {
                    continue;
                }
                let mut attributes = vec![
                    KeyValue::new(attribute::STEP_ID, step.id),
                    KeyValue::new(attribute::STEP_ROLE, step.role.as_str()),
                    KeyValue::new(attribute::TREE_RUN_DEPTH, depth),
                    KeyValue::new(
                        attribute::TREE_RUN_ATTEMPT,
                        telemetry::integer(step.attempt),
                    ),
                ];
                if !path.is_empty() {
                    attributes.push(KeyValue::new(attribute::TREE_RUN_PATH, Arc::clone(&path)));
                }
                if step.outcome == Outcome::Failure {
                    attributes.push(KeyValue::new(attribute::ERROR_TYPE, "tree_step_failed"));
                }
                if step.invocations.count > 0 {
                    attributes.extend([
                        KeyValue::new(
                            attribute::TREE_STEP_INVOCATION_MS,
                            telemetry::integer_u128(step.invocations.elapsed.as_millis()),
                        ),
                        KeyValue::new(
                            attribute::TREE_STEP_INVOCATION_COUNT,
                            telemetry::integer(step.invocations.count),
                        ),
                    ]);
                }
                self.run_event
                    .tree_step(step.started, step.settled, attributes, step.outcome);
            }
        }
    }
}

/// Reads the declared name from the definition containing this run, beneath its trusted home.
fn workflow_name(home: &Path, directory: &Path) -> Option<String> {
    let runs = directory.strip_prefix(home).ok()?.parent()?;
    let definition = runs.parent()?;
    if !runs.ends_with("runs") || definition.parent()? != Path::new("workflows") {
        return None;
    }
    let record_path = definition.join("definition.json");
    let record = read_json(home, record_path.to_str()?)?;
    record["name"]
        .as_str()
        .filter(|name| useful_support::is_identifier(name))
        .map(str::to_owned)
}

/// The wait `action` names, which must be the run's current wait for it to apply.
fn named_wait(action: &RunControlAction) -> Option<&RunControlWait> {
    match action {
        RunControlAction::Answer { wait, .. }
        | RunControlAction::Approve { wait }
        | RunControlAction::HandBack { wait, .. }
        | RunControlAction::Retry { wait } => Some(wait),
        RunControlAction::Lift { wait, .. } => wait.as_ref(),
        RunControlAction::Stop { .. } | RunControlAction::Withdraw => None,
    }
}

/// Whether `outcome` applied a withdrawal `action` by recording it for the process that holds
/// the run, which ends the run `withdrawn` only if that process honors it.
fn recorded_withdrawal(action: &RunControlAction, outcome: &RunControlOutcome) -> bool {
    matches!(action, RunControlAction::Withdraw)
        && matches!(
            outcome,
            RunControlOutcome::Applied { action_outcome } if action_outcome == command::RECORDED
        )
}

/// The applications `apply_beside` made, in order, and whether a withdrawal among them was
/// applied `recorded`.
struct AppliedBeside {
    reports: Vec<ExecutionReport>,
    withdrawal_recorded: bool,
}

/// Applies `deliveries`, then `controls`, which name no wait, to the run at `directory`
/// beside a running process, returning their applications in that order; none for those the
/// assignment's `cancellation` abandoned.
async fn apply_beside(
    useful: &UsefulCommand,
    cancellation: &CancellationSource,
    directory: PathBuf,
    deliveries: Vec<TriggerDelivery>,
    controls: Vec<RunControl>,
) -> AppliedBeside {
    let mut reports =
        command::apply_deliveries(useful, directory.clone(), deliveries, cancellation)
            .await
            .into_iter()
            .map(|application| ExecutionReport::TriggerDeliveryApplied { application })
            .collect::<Vec<_>>();
    let mut withdrawal_recorded = false;
    for control in controls {
        let Some(outcome) =
            command::apply_control(useful, &directory, &control.action, cancellation).await
        else {
            break;
        };
        withdrawal_recorded |= recorded_withdrawal(&control.action, &outcome);
        reports.push(ExecutionReport::RunControlApplied {
            application: RunControlApplication {
                control_id: control.control_id,
                outcome,
            },
        });
    }
    AppliedBeside {
        reports,
        withdrawal_recorded,
    }
}

/// The home's only run directory, once `create` has made it.
pub(super) async fn locate(runs: &Path) -> Option<PathBuf> {
    let runs = runs.to_owned();
    tokio::task::spawn_blocking(move || {
        command::only_entry(&runs).filter(|path| {
            path.file_name()
                .is_some_and(|name| !name.as_encoded_bytes().starts_with(b".run-"))
        })
    })
    .await
    .ok()
    .flatten()
}

/// How many writes the run's `mirror/` at `directory` holds, read on a blocking worker, or
/// the class of the failure to read it.
async fn count_mirror_writes(directory: PathBuf) -> Result<usize, &'static str> {
    match tokio::task::spawn_blocking(move || useful_execution::read_mirror_writes(&directory))
        .await
    {
        Ok(Ok(writes)) => Ok(writes.len()),
        Ok(Err(error)) => Err(mirror_read_failure(&error)),
        Err(_) => Err(MIRROR_READER_LOST),
    }
}

/// The run's record and, while it waits, its wait record.
fn read_state(directory: &Path) -> Option<(TreeRecord, Option<TreeWait>)> {
    let record = read_record(directory)?;
    let wait = (record.state == RecordState::Waiting)
        .then(|| read_wait(directory))
        .flatten();
    Some((record, wait))
}

/// Reads the run's record and, while it waits, its wait record, on a blocking worker.
async fn observe_record(directory: PathBuf) -> Option<(TreeRecord, Option<TreeWait>)> {
    tokio::task::spawn_blocking(move || read_state(&directory))
        .await
        .ok()
        .flatten()
}

/// Whether the run at `directory` stands: its record reads and does not read `exited`.
async fn standing(directory: &Path) -> bool {
    observe_record(directory.to_owned())
        .await
        .is_some_and(|(record, _)| record.state != RecordState::Exited)
}
