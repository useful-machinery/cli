//! Reading the local run and wait records a tree run leaves and the terminal report they
//! map to: the transport result is `cancelled` when the record's outcome is the engine's
//! `canceled` or `withdrawn`, and otherwise the outcome of the engine's published result,
//! read from the last `--json` document or, when that carries none, from the run
//! directory's record of the current attempt, a failure there with the primary issue of the
//! `result.json` that attempt published and never a step the runner selects itself; the
//! record's outcome, the workflow's choice, travels as `chosenOutcome` and never selects
//! the result, its run's mirror writes, every attempt's, as `mirror` and the departure the
//! attempt's own outcome write confirmed as `claimRelease`. An adopted run whose record
//! already read `exited` is concluded by the result its current attempt recorded, and one
//! whose first `retry --from` the runtime refused ends `failed` with the refusal's code, as
//! does a run whose `create` the runtime refused.

use std::path::Path;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use useful_execution::{
    CLOUD_SOURCE, CancellationReason, FailingNodeState, IntegrationProvider,
    LocalRunDirectoryError, MirrorAction, MirrorHook, MirrorSkipReason, MirrorWrite,
    MirrorWriteOutcome, RUN_ENDED, WaitQuestions, WaitRelease, WaitRule, WorkflowNodeRole,
    event_literal, read_durable_record, wait_credential, wait_failed_child, wait_identity,
    wait_questions,
};
use useful_runner_protocol::{
    TreeExit, TreeExport, TreeProgressCredentialSubject, TreeProgressFailedChild,
    TreeProgressFailedChildRole, TreeProgressFailedChildState, TreeProgressWaitAccepts,
    TreeProgressWaitCredential, TreeProgressWaitCredentialRequirement, TreeProgressWaitQuestion,
    TreeProgressWaitQuestions, TreeProgressWaitRelease, TreeStepObservation,
};
use useful_support::{is_diagnostic_slug, is_identifier};

use super::activity::RunRead;
use crate::control_protocol::{OverviewWait, StepPathPart};

/// The most mirror results one finish carries, the protocol's bound.
const MAXIMUM_MIRROR_RESULTS: usize = 1024;

/// Reads `<run directory>/<name>` as JSON through the engine's own reader of its durable
/// records (`useful_execution::read_durable_record`), `name` a path beneath the run directory:
/// a regular file opened, as each directory on the way to it, without following a symbolic
/// link and without waiting on a FIFO, of at most the engine's bound; `None` for a file
/// that is absent, behind a link, of another kind, larger or not JSON.
pub(super) fn read_json(run_directory: &Path, name: &str) -> Option<Value> {
    let bytes = read_durable_record(run_directory, name).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// What `run.json` reads: its state, outcome, attempt count, position and subject, and the
/// run's mirror writes once the resume loop has ended on it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct TreeRecord {
    pub(in crate::service) state: RecordState,
    pub(in crate::service) outcome: Option<String>,
    pub(in crate::service) attempts: u64,
    pub(in crate::service) position: Vec<Value>,
    /// The run's subject, a string or null; any other value reads as none.
    pub(in crate::service) subject: Option<String>,
    /// The run's `mirror/` writes in order, every attempt's, read only for the record the
    /// loop ends on; empty while the loop observes the record.
    pub(in crate::service) mirror: Vec<MirrorWrite>,
    /// How many leading writes of `mirror` an earlier attempt of the run made: those
    /// `mirror/` held when the runner took the run, or all of them when that count could
    /// not be read. Zero while the loop observes the record.
    pub(in crate::service) earlier_writes: usize,
    /// The root's text exports the exit lists, read only for the record the loop ends
    /// on, when it exits with a workflow outcome the runner reports from the record;
    /// empty while the loop observes the record.
    pub(in crate::service) exports: Vec<TreeExport>,
}

impl TreeRecord {
    /// Whether the record's outcome is the engine's own cancellation, `canceled` or
    /// `withdrawn`, which no workflow can declare.
    pub(in crate::service) fn reads_cancellation(&self) -> bool {
        matches!(self.outcome.as_deref(), Some("canceled" | "withdrawn"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum RecordState {
    Running,
    Waiting,
    Exited,
}

/// Reads `<run directory>/run.json`; `None` when it is absent, unreadable as `read_json`
/// reads it, or not a run record.
pub(in crate::service) fn read_record(run_directory: &Path) -> Option<TreeRecord> {
    let record = read_json(run_directory, "run.json")?;
    let state = match record["state"].as_str()? {
        "running" => RecordState::Running,
        "waiting" => RecordState::Waiting,
        "exited" => RecordState::Exited,
        _ => return None,
    };
    let outcome = match &record["outcome"] {
        Value::Null => None,
        Value::String(outcome) => Some(outcome.clone()),
        _ => return None,
    };
    Some(TreeRecord {
        state,
        outcome,
        attempts: record["attempts"]
            .as_u64()
            .filter(|attempts| *attempts >= 1)?,
        position: record["position"].as_array()?.clone(),
        subject: record["subject"].as_str().map(str::to_owned),
        mirror: Vec::new(),
        earlier_writes: 0,
        exports: Vec::new(),
    })
}

/// The most parts of a position or a wait's step an overview publishes.
const MAXIMUM_PUBLISHED_PATH: usize = 16;

/// The loop's read of `record`, `wait` and the step observations `steps` as an overview
/// publishes it. A step of the run can replace its records and the read is copied at each
/// record interval, so a position or a wait's step is published only when it is a path
/// `published_path` admits, and otherwise as empty, and a wait's `since` only when it is
/// RFC 3339.
pub(in crate::service) fn published_read(
    record: &TreeRecord,
    wait: Option<&TreeWait>,
    steps: &[TreeStepObservation],
) -> RunRead {
    let (running_steps, running_steps_omitted) = super::steps::running_now(steps);
    RunRead {
        position: published_path(&record.position),
        subject: record.subject.clone(),
        wait: wait.map(|wait| OverviewWait {
            kind: wait.kind.clone(),
            since: OffsetDateTime::parse(&wait.since, &Rfc3339)
                .is_ok()
                .then(|| wait.since.clone()),
            step: published_path(&wait.step),
        }),
        running_steps,
        running_steps_omitted,
    }
}

/// `path` as an overview or an assignment answer publishes it: at most 16 parts, each a
/// string, a non-negative integer or the engine's fan-out element `{"item": n}` as its
/// number; empty for any other path.
pub(in crate::service) fn published_path(path: &[Value]) -> Vec<StepPathPart> {
    if path.len() > MAXIMUM_PUBLISHED_PATH {
        return Vec::new();
    }
    path.iter()
        .map(|part| match part {
            Value::String(name) => Some(StepPathPart::Name(name.clone())),
            Value::Number(number) => number.as_u64().map(StepPathPart::Number),
            Value::Object(element) if element.len() == 1 => {
                element.get("item")?.as_u64().map(StepPathPart::Number)
            }
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
}

/// The class of a failure to read a run's `mirror/`, which the run event records beside the
/// exit that reports no writes for it: a file there that is not a write, or a repeated
/// ordinal; a `mirror/` or a file in it of the wrong kind or size; a file operation that
/// failed; or any other refusal of the run directory.
pub(in crate::service) fn mirror_read_failure(error: &LocalRunDirectoryError) -> &'static str {
    match error {
        LocalRunDirectoryError::StateFile { source, .. } => match **source {
            LocalRunDirectoryError::MirrorWriteInvalid => "mirror_write_invalid",
            _ => "mirror_layout_invalid",
        },
        LocalRunDirectoryError::File { .. } => "mirror_file_unavailable",
        _ => "mirror_directory_unavailable",
    }
}

/// The class recorded when the blocking worker reading a run's `mirror/` did not return.
pub(in crate::service) const MIRROR_READER_LOST: &str = "mirror_reader_lost";

/// What `wait.json` reads: the wait's kind, start and step, its rule's source, for an
/// `answer` wait the questions it reports, for a `credential` wait its credential facts and,
/// for a wait of any kind, the failed child it reports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) struct TreeWait {
    pub(in crate::service) kind: String,
    pub(in crate::service) since: String,
    pub(in crate::service) step: Vec<Value>,
    pub(in crate::service) source: String,
    pub(in crate::service) accepts: Option<TreeProgressWaitAccepts>,
    pub(in crate::service) release: Option<TreeProgressWaitRelease>,
    pub(in crate::service) credential: Option<TreeProgressWaitCredential>,
    /// `None` when the wait reports no questions: another kind, a payload that is not an
    /// object, or questions outside the bounds Cloud admits.
    pub(in crate::service) questions: Option<TreeProgressWaitQuestions>,
    /// `None` when the wait reports no failed child: a payload that is not an object, holds
    /// no `failedChild` or one that does not read as the engine's record, or a record outside
    /// the bounds Cloud admits.
    pub(in crate::service) failed_child: Option<TreeProgressFailedChild>,
}

impl TreeWait {
    /// The wait's identity `<kind>@<since>`.
    pub(in crate::service) fn identity(&self) -> String {
        wait_identity(&self.kind, &self.since)
    }

    /// Whether the run awaits a recorded control or a delivered Cloud event.
    pub(in crate::service) fn awaits_delivery_or_control(&self) -> bool {
        matches!(self.source.as_str(), "um" | CLOUD_SOURCE)
    }

    /// Whether this wait may give up its assignment: the engine recorded where another
    /// runner would resume, and Cloud can continue the released run without this runner.
    pub(in crate::service) fn can_release_runner(&self) -> bool {
        (self.kind == "credential" || self.awaits_delivery_or_control()) && self.release.is_some()
    }
}

/// Reads `<run directory>/wait.json`; `None` when it is absent, unreadable as `read_json`
/// reads it, or not a wait record. A credential wait must carry facts Cloud admits.
pub(in crate::service) fn read_wait(run_directory: &Path) -> Option<TreeWait> {
    let wait = read_json(run_directory, "wait.json")?;
    let kind = wait["kind"].as_str()?.to_owned();
    let payload = wait["payload"].as_object();
    let credential = if kind == "credential" {
        Some(reported_credential(payload?)?)
    } else {
        None
    };
    let questions = if kind == "answer" {
        payload.and_then(answer_questions)
    } else {
        None
    };
    let failed_child = payload.and_then(reported_failed_child);
    Some(TreeWait {
        kind,
        since: wait["since"].as_str()?.to_owned(),
        step: wait["step"].as_array()?.clone(),
        source: wait["rule"]["source"].as_str()?.to_owned(),
        accepts: accepts_cloud_event(&wait["rule"]),
        release: reported_release(&wait["release"]),
        credential,
        questions,
        failed_child,
    })
}

/// The credential facts in a wait's payload, once the engine's reader and Cloud both
/// admit them. Use the validated payload's spellings for the reason and repairers.
fn reported_credential(payload: &Map<String, Value>) -> Option<TreeProgressWaitCredential> {
    let requirements = wait_credential(payload)?
        .into_iter()
        .map(|facts| {
            let subject = match facts.provider.as_ref() {
                Some(provider) => TreeProgressCredentialSubject::Provider(provider.as_str()),
                None => TreeProgressCredentialSubject::Secret(facts.secret.as_deref()?),
            };
            if facts.met {
                return TreeProgressWaitCredentialRequirement::met(subject);
            }
            let record = serde_json::to_value(&facts).ok()?;
            let repairers = record["repairers"]
                .as_array()?
                .iter()
                .map(Value::as_str)
                .collect::<Option<Vec<_>>>()?;
            TreeProgressWaitCredentialRequirement::unmet(
                subject,
                record["reason"].as_str()?,
                &repairers,
                facts.resets_at.as_deref(),
            )
        })
        .collect::<Option<Vec<_>>>()?;
    TreeProgressWaitCredential::new(requirements)
}

/// The literal subscription Cloud can route from a resolved wait rule.
fn accepts_cloud_event(rule: &Value) -> Option<TreeProgressWaitAccepts> {
    let rule: WaitRule = serde_json::from_value(rule.clone()).ok()?;
    if rule.source != CLOUD_SOURCE || !rule.event.iter().any(|event| event == RUN_ENDED) {
        return None;
    }
    let run_id = event_literal(&rule.where_, &["runId"]).ok()??;
    let outcome = event_literal(&rule.where_, &["outcome"]).ok()?;
    TreeProgressWaitAccepts::new(run_id, outcome)
}

/// The local handover judgment also signals that the wait may release its runner.
fn reported_release(value: &Value) -> Option<TreeProgressWaitRelease> {
    let release: WaitRelease = serde_json::from_value(value.clone()).ok()?;
    TreeProgressWaitRelease::new(release.resumes_from, release.hand_back_resumes_from)
}

/// The questions an `answer` wait's `payload` asks, read as `useful workflow run answer` reads
/// them: the listed questions, or the one question with id `1` that a payload without a list
/// asks; `None` when they break a bound Cloud admits, so the wait is reported without them and
/// nothing is truncated.
fn answer_questions(payload: &Map<String, Value>) -> Option<TreeProgressWaitQuestions> {
    let questions = match wait_questions(payload) {
        WaitQuestions::Listed(questions) => questions
            .into_iter()
            .map(|question| TreeProgressWaitQuestion {
                id: question.id,
                text: question.text,
            })
            .collect(),
        WaitQuestions::Unlisted { text } => vec![TreeProgressWaitQuestion {
            id: "1".to_owned(),
            text,
        }],
    };
    TreeProgressWaitQuestions::new(questions)
}

/// The failed child a wait's `payload` records, read as `useful workflow run show` reads
/// it and reduced to the outcome, the failing node's `id` and role, its state and, for a
/// failed node, its phase and code; `None` when the payload records none or the reduction
/// breaks a bound Cloud admits, so the wait is reported without it and nothing is
/// truncated.
fn reported_failed_child(payload: &Map<String, Value>) -> Option<TreeProgressFailedChild> {
    let record = wait_failed_child(payload)?;
    let node = record.failing_node();
    let role = match node.role {
        WorkflowNodeRole::Step => TreeProgressFailedChildRole::Step,
        WorkflowNodeRole::Finalizer => TreeProgressFailedChildRole::Finalizer,
    };
    let (state, phase, code) = match node.state {
        FailingNodeState::Failed { phase, code } => (
            TreeProgressFailedChildState::Failed,
            Some(phase.to_owned()),
            code,
        ),
        FailingNodeState::Blocked => (TreeProgressFailedChildState::Blocked, None, None),
    };
    TreeProgressFailedChild::new(
        record.outcome().to_owned(),
        node.id,
        role,
        state,
        phase,
        code,
    )
}

/// How the attempt ends on the wire.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::service) enum TreeConclusion {
    /// A transport result, its gate transitions in order, and the root's exit.
    Terminal {
        transitions: Vec<Value>,
        result: TransportResult,
        exit: TreeExit,
    },
    /// No truthful result can be reported; the attempt is aborted with this cause.
    Unreportable(&'static str),
}

#[derive(Clone, Debug, PartialEq)]
pub(in crate::service) enum TransportResult {
    Released,
    Succeeded,
    Failed {
        primary_issue: Value,
        /// The runner's safe facts about a failure it classified itself.
        diagnostic: Option<Value>,
    },
    Cancelled {
        reason: CancellationReason,
    },
    /// The runner's own shutdown ended the run.
    Interrupted {
        reason: CancellationReason,
    },
}

impl TransportResult {
    /// The closed `WorkflowTerminalOutcome` the finish or interruption carries.
    pub(in crate::service) fn outcome(&self) -> Value {
        match self {
            Self::Released => Value::Null,
            Self::Succeeded => json!({ "outcome": "succeeded", "forceAbort": null }),
            Self::Failed { primary_issue, .. } => json!({
                "outcome": "failed",
                "primaryIssue": primary_issue,
                "forceAbort": null,
            }),
            Self::Cancelled { reason } | Self::Interrupted { reason } => json!({
                "outcome": "cancelled",
                "reason": reason.as_str(),
                "forceAbort": null,
            }),
        }
    }

    /// The root's workflow-state transitions from the open gate to the terminal state the
    /// result names, numbered from 1; a tree run reports no step transition.
    pub(in crate::service) fn gate_transitions(&self) -> Vec<Value> {
        let open = json!({ "state": "executing", "gate": "open" });
        let states = match self {
            Self::Released => return Vec::new(),
            Self::Succeeded => {
                vec![open, json!({ "state": "succeeded", "forceAbort": null })]
            }
            Self::Failed { primary_issue, .. } => vec![
                open,
                json!({ "state": "executing", "gate": "failure_stopped", "primaryIssue": primary_issue }),
                json!({ "state": "failed", "primaryIssue": primary_issue, "forceAbort": null }),
            ],
            Self::Cancelled { reason } | Self::Interrupted { reason } => vec![
                open,
                json!({ "state": "executing", "gate": "cancelling", "reason": reason.as_str() }),
                json!({ "state": "cancelled", "reason": reason.as_str(), "forceAbort": null }),
            ],
        };
        states
            .windows(2)
            .zip(1_u64..)
            .map(|(pair, sequence)| {
                json!({
                    "eventVersion": 1,
                    "eventType": "workflow_state_changed",
                    "transitionSequence": sequence,
                    "from": pair[0],
                    "to": pair[1],
                })
            })
            .collect()
    }
}

/// The engine's published result for the attempt that exited the run, as the runner read
/// it, and whether it read it from the run directory's record of that attempt rather
/// than from a command's `--json` document.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::service) struct EngineResult {
    pub(in crate::service) outcome: EngineOutcome,
    pub(in crate::service) recorded: bool,
}

/// The settled outcome of an engine result.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::service) enum EngineOutcome {
    Succeeded,
    /// A failure, with its primary issue when the result names one and its credential facts.
    Failed {
        primary_issue: Option<Value>,
        diagnostic: Option<Value>,
    },
    Cancelled,
}

impl EngineResult {
    /// The settled result a command's `--json` `document` carries: its `result.outcome`
    /// `succeeded`, `failed`, with `result.primaryIssue` when that is an object, or
    /// `cancelled`; `None` for a `waiting` or `continued` result, a refusal, or a document
    /// with no result.
    pub(in crate::service) fn from_document(document: &Value) -> Option<Self> {
        Some(Self {
            outcome: settled_outcome(&document["result"])?,
            recorded: false,
        })
    }
}

/// The settled outcome an engine result reads, whether a document carries it or the run
/// directory holds it as an attempt's `result.json`: its `outcome` `succeeded`, `failed`,
/// with its `primaryIssue` when that is an object, or `cancelled`; `None` for any other
/// outcome.
fn settled_outcome(result: &Value) -> Option<EngineOutcome> {
    Some(match result["outcome"].as_str()? {
        "succeeded" => EngineOutcome::Succeeded,
        "failed" => failed_outcome(result),
        "cancelled" => EngineOutcome::Cancelled,
        _ => return None,
    })
}

fn failed_outcome(result: &Value) -> EngineOutcome {
    let primary_issue = &result["primaryIssue"];
    EngineOutcome::Failed {
        primary_issue: primary_issue.is_object().then(|| primary_issue.clone()),
        diagnostic: credential_failure_diagnostic(result, primary_issue),
    }
}

fn credential_failure_diagnostic(result: &Value, issue: &Value) -> Option<Value> {
    if issue["state"] != "failed" || issue["detail"]["code"] != "credential_unavailable" {
        return None;
    }
    let id = issue["node"]["id"].as_str()?;
    let role = issue["node"]["role"].as_str()?;
    let nodes = match role {
        "step" => &result["steps"],
        "finalizer" => &result["finalization"]["finalizers"],
        _ => return None,
    };
    let node = nodes
        .as_array()?
        .iter()
        .find(|node| node["id"] == id && node["role"] == role && node["state"] == "failed")?;
    let diagnostic = &node["diagnostic"];
    let provider = IntegrationProvider::deserialize(&diagnostic["credentialProvider"]).ok()?;
    let cause = diagnostic["credentialCause"]
        .as_str()
        .filter(|cause| is_diagnostic_slug(cause))?;
    Some(json!({"credentialProvider": provider.as_str(), "credentialCause": cause}))
}

/// The result `<run directory>/state.json` records for the run's current attempt, counted
/// only once the attempt's result is recorded `published`, which the engine does before the
/// run's record reads `exited`: its state `succeeded`, `workflow_failed`, a failure whose
/// primary issue is that of the result the attempt published, as a document would carry it,
/// or `cancelled`. `None` for any other state, a result not recorded published, or a file
/// `read_json` cannot read.
pub(in crate::service) fn read_recorded_result(run_directory: &Path) -> Option<EngineResult> {
    let state = read_json(run_directory, "state.json")?;
    let attempt = published_attempt(&state)?;
    let outcome = match attempt["state"].as_str()? {
        "succeeded" => EngineOutcome::Succeeded,
        "workflow_failed" => {
            published_failure(run_directory, &attempt["result"]).unwrap_or(EngineOutcome::Failed {
                primary_issue: None,
                diagnostic: None,
            })
        }
        "cancelled" => EngineOutcome::Cancelled,
        _ => return None,
    };
    Some(EngineResult {
        outcome,
        recorded: true,
    })
}

/// The run's current attempt as `state` records it, the attempt whose `attemptNumber` is
/// `currentAttemptNumber`, once its result is recorded `published`; `None` otherwise.
pub(super) fn published_attempt(state: &Value) -> Option<&Value> {
    let current = state["currentAttemptNumber"].as_u64()?;
    recorded_attempt(state, current).filter(|attempt| attempt["result"]["status"] == "published")
}

fn recorded_attempt(state: &Value, number: u64) -> Option<&Value> {
    state["attempts"]
        .as_array()?
        .iter()
        .find(|attempt| attempt["attemptNumber"].as_u64() == Some(number))
}

/// The root steps the given attempt resumed from, within the progress frame's bounds.
pub(super) fn read_resume_steps(run_directory: &Path, attempt: u64) -> Option<Vec<String>> {
    let state = read_json(run_directory, "state.json")?;
    let record = recorded_attempt(&state, attempt)?;
    if attempt == 1 && record["continuation"].is_null() {
        // A full start has no continuation partition. Use the first committed start,
        // breaking simultaneous starts in the engine's recorded step order.
        let (_, first) = record["progress"]["steps"]
            .as_array()?
            .iter()
            .filter_map(|step| {
                let started = OffsetDateTime::parse(step["startedAt"].as_str()?, &Rfc3339).ok()?;
                Some((started, step["id"].as_str().filter(|id| is_identifier(id))?))
            })
            .min_by_key(|(started, _)| *started)?;
        return Some(vec![first.to_owned()]);
    }
    let steps = record["continuation"]["fromSteps"].as_array()?;
    if !(1..=useful_execution::MAXIMUM_WORKFLOW_NODES).contains(&steps.len()) {
        return None;
    }
    steps
        .iter()
        .map(|step| {
            step.as_str()
                .filter(|id| is_identifier(id))
                .map(str::to_owned)
        })
        .collect()
}

/// Reads the failure and its facts from an attempt's published result, as for a
/// document's result.
fn published_failure(run_directory: &Path, published: &Value) -> Option<EngineOutcome> {
    let directory = published["relativeDirectory"].as_str()?;
    let result = read_json(run_directory, &format!("{directory}/result.json"))?;
    (result["outcome"] == "failed").then(|| failed_outcome(&result))
}

/// Maps the record the resume loop ended on, the engine's result for the attempt that
/// exited it and the runner's applied cancellation to the attempt's report. An exited
/// record whose outcome is the engine's `canceled` or `withdrawn` is a cancellation whatever
/// any result reads; otherwise the engine's result is the transport result and the record's
/// outcome only the chosen one: `succeeded`, `failed` with its primary issue and diagnostic,
/// or `cancelled`. A failure read from the run's record with no credential facts carries
/// diagnostic stage `tree_run_adopted_failure`. No engine result, or a failure without its
/// issue, has no truthful result.
/// The loop ends on a record that does not read `exited`, or before `create` wrote one,
/// only when the runner's shutdown stopped it, which is an interruption
/// without an outcome; any other unsettled or missing record has no truthful result.
pub(in crate::service) fn conclude(
    record: Option<&TreeRecord>,
    engine: Option<&EngineResult>,
    cancellation: Option<CancellationReason>,
) -> TreeConclusion {
    let record = match record {
        Some(record) if record.state == RecordState::Exited => record,
        // No exited record: the runner's shutdown interrupted the attempt,
        // before `create` wrote the record or with the record as it stands.
        unsettled => {
            return match cancellation {
                Some(reason @ CancellationReason::RunnerShutdown) => {
                    let result = TransportResult::Interrupted { reason };
                    TreeConclusion::Terminal {
                        transitions: result.gate_transitions(),
                        exit: unchanged_exit(),
                        result,
                    }
                }
                _ => TreeConclusion::Unreportable(match unsettled {
                    Some(_) => "tree_run_record_unsettled",
                    None => "tree_run_record_unavailable",
                }),
            };
        }
    };
    let result = if record.reads_cancellation() {
        cancelled_result(cancellation)
    } else {
        match engine.map(|engine| (&engine.outcome, engine.recorded)) {
            Some((EngineOutcome::Succeeded, _)) => TransportResult::Succeeded,
            Some((
                EngineOutcome::Failed {
                    primary_issue: Some(primary_issue),
                    diagnostic,
                },
                recorded,
            )) => TransportResult::Failed {
                primary_issue: primary_issue.clone(),
                diagnostic: diagnostic
                    .clone()
                    .or_else(|| recorded.then(|| json!({ "stage": "tree_run_adopted_failure" }))),
            },
            Some((EngineOutcome::Cancelled, _)) => cancelled_result(cancellation),
            Some((
                EngineOutcome::Failed {
                    primary_issue: None,
                    ..
                },
                _,
            ))
            | None => return TreeConclusion::Unreportable("tree_run_failure_unclassified"),
        }
    };
    TreeConclusion::Terminal {
        transitions: result.gate_transitions(),
        exit: recorded_exit(record),
        result,
    }
}

/// The result of a run the runner's `cancellation` ended: an interruption for the runner's
/// shutdown, otherwise a cancellation, by force when the abort was forced.
fn cancelled_result(cancellation: Option<CancellationReason>) -> TransportResult {
    match cancellation {
        Some(reason @ CancellationReason::RunnerShutdown) => {
            TransportResult::Interrupted { reason }
        }
        Some(CancellationReason::ForceAbort) => TransportResult::Cancelled {
            reason: CancellationReason::ForceAbort,
        },
        // A cancellation the runner did not apply came from the host itself.
        _ => TransportResult::Cancelled {
            reason: CancellationReason::UserRequest,
        },
    }
}

/// The exit of an attempt that changed nothing of its run: no chosen outcome, no mirror
/// write, no release request and no export.
fn unchanged_exit() -> TreeExit {
    TreeExit {
        chosen_outcome: None,
        mirror: Vec::new(),
        claim_release: false,
        exports: Vec::new(),
    }
}

/// The exit `record` reports: its outcome as the chosen outcome, its run's mirror writes,
/// every attempt's, whether a write past the earlier attempts' confirms the runner's own
/// departure, and the root's text exports read for it.
fn recorded_exit(record: &TreeRecord) -> TreeExit {
    TreeExit {
        chosen_outcome: record.outcome.clone(),
        mirror: mirror_results(&record.mirror),
        claim_release: record
            .mirror
            .iter()
            .skip(record.earlier_writes)
            .any(confirms_departure),
        exports: record.exports.clone(),
    }
}

/// The writes as `MirrorResult`s, each its file without `schemaVersion` and without a
/// `reason` the protocol does not name (`travels`): the latest `MAXIMUM_MIRROR_RESULTS` of
/// them, so the outcome's write is always among them.
fn mirror_results(writes: &[MirrorWrite]) -> Vec<Value> {
    writes[writes.len().saturating_sub(MAXIMUM_MIRROR_RESULTS)..]
        .iter()
        .filter_map(|write| {
            let mut result = serde_json::to_value(write).ok()?;
            let result_object = result.as_object_mut()?;
            result_object.remove("schemaVersion");
            if !write.reason.is_none_or(travels) {
                result_object.remove("reason");
            }
            Some(result)
        })
        .collect()
}

/// Whether the runner protocol's `MirrorResult` names `reason`, so that it travels with its
/// write: a reason the protocol does not name would have Cloud refuse the frame, so its
/// write travels `skipped` with no `reason`.
const fn travels(reason: MirrorSkipReason) -> bool {
    match reason {
        MirrorSkipReason::GuardHeld => true,
        MirrorSkipReason::StartAnnounced => false,
    }
}

/// Whether `write` confirms a departure: the outcome hook's state write landed, or was
/// skipped because its guard held, the issue already being elsewhere. A failed write,
/// whose effect is unknown, confirms nothing, and only a write the attempt itself made
/// confirms the runner's own departure (`recorded_exit`).
fn confirms_departure(write: &MirrorWrite) -> bool {
    write.hook == MirrorHook::Outcome
        && matches!(write.action, MirrorAction::State { .. })
        && match write.outcome {
            MirrorWriteOutcome::Written => true,
            MirrorWriteOutcome::Skipped => write.reason == Some(MirrorSkipReason::GuardHeld),
            MirrorWriteOutcome::Failed => false,
        }
}

/// How a run ended when the runner classifies the end itself rather than concluding the
/// record and the engine's result: an adopted run's, or a created run's whose `create`
/// the runtime refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::service) enum ClassifiedEnd {
    Released,
    /// The runtime refused `command`, the run's first, with its first diagnostic's `code`,
    /// so `step` did not start: the first named step of a `retry --from`, or the root
    /// workflow's first step for a `create`.
    Refused {
        command: RefusedCommand,
        step: String,
        code: Option<String>,
        validation_step: Option<String>,
    },
    /// `cancellation` reached the first `retry --from` before it started an engine
    /// attempt: the record still reads `exited` as the earlier attempt left it.
    Unstarted {
        cancellation: CancellationReason,
    },
}

/// The run's first command the runtime refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::service) enum RefusedCommand {
    /// `useful workflow run create`, which made no run.
    Create,
    /// An adopted run's `useful workflow run retry --from`.
    Resume,
    Handover,
    HandoverRecord,
}

impl RefusedCommand {
    /// The stage of the refusal's diagnostic.
    fn stage(self) -> &'static str {
        match self {
            Self::Create => "tree_run_create_refused",
            Self::Resume => "tree_run_continuation_refused",
            Self::Handover => "tree_run_handover_refused",
            Self::HandoverRecord => "tree_run_handover_record_unavailable",
        }
    }
}

/// Concludes a classified `end`, whatever any engine result reads. A refused first command
/// is the failure of its step to start, with diagnostic stage `tree_run_create_refused` for
/// a `create` and `tree_run_continuation_refused` for a first resume and the runtime's code
/// as `declineCause`, no chosen outcome and no release request: the run did not change, or
/// was never made. Neither did one whose first resume a cancellation reached before any
/// attempt started: it is cancelled or interrupted as that cancellation reads, and nothing
/// of the record, which is the earlier attempt's, is reported.
pub(in crate::service) fn conclude_classified(end: &ClassifiedEnd) -> TreeConclusion {
    let (result, exit) = match end {
        ClassifiedEnd::Released => (TransportResult::Released, unchanged_exit()),
        ClassifiedEnd::Refused {
            command,
            step,
            code,
            validation_step,
        } => {
            let mut diagnostic = json!({ "stage": command.stage() });
            if let Some(code) = code.as_deref().filter(|code| is_diagnostic_slug(code)) {
                diagnostic["declineCause"] = json!(code);
            }
            if let Some(step) = validation_step {
                diagnostic["validationStep"] = json!(step);
            }
            (
                TransportResult::Failed {
                    primary_issue: json!({
                        "node": { "id": step, "role": "step" },
                        "state": "failed",
                        "detail": { "phase": "start", "code": "step_unavailable" },
                    }),
                    diagnostic: Some(diagnostic),
                },
                unchanged_exit(),
            )
        }
        ClassifiedEnd::Unstarted { cancellation } => {
            (cancelled_result(Some(*cancellation)), unchanged_exit())
        }
    };
    TreeConclusion::Terminal {
        transitions: result.gate_transitions(),
        exit,
        result,
    }
}
