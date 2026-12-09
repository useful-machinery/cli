use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use rustix::process::test_kill_process;
use serde_json::{Value, json};
use useful_test_support::watchdog::host_scaled_timeout;

use super::assignment::{
    AssignmentSession, effect, release_step_gate, wait_for_step_pid, wire_time,
};
use super::monotonic_now;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_tree_handover::{continuation_offer, released_run};
use super::runner_tree_run::{overview, recent_assignment, tree_control};
use super::workflow_mirror::{ISSUE_UPDATED_AT, LinearStub};

const ROOT: &str = "workflow.yaml";
const APPROVAL: &str = "approval.yaml";
const FINISH: &str = "finish.yaml";
const LINEAR_CONNECTION: &str = "lcn_01k0z6r1w8f4jy2m7q9v3x5abw";

const EXTERNAL_WORKFLOW: &str = r#"schemaVersion: 1
name: heldTree
environmentPassthrough: [TREE_WAIT_WRITTEN]
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on:
      succeeded:
        wait: external
        then: finish
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'}
      failed: exit.failed
  finish:
    kind: workflow
    workflow: finish.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#;
const CAPACITY_WORKFLOW: &str = r#"schemaVersion: 1
name: heldCapacity
outcomes: [failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on:
      succeeded:
        wait: external
        then: prepare
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'}
      failed: exit.failed
"#;
const APPROVAL_WORKFLOW: &str = "schemaVersion: 1
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: {wait: approval, then: finish, onHandBack: prepare}, failed: exit.failed}
  finish:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
";
const ANSWER_WORKFLOW: &str = "schemaVersion: 1
name: heldTree
outcomes: [landed, failed]
steps:
  ask:
    kind: workflow
    workflow: questions.yaml
    on: {succeeded: {wait: answer, then: finish}, failed: exit.failed}
  finish:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
";
const REPAIR_WORKFLOW: &str = "schemaVersion: 1
name: heldTree
environmentPassthrough: [TREE_WAIT_WRITTEN]
outcomes: [landed]
steps:
  repair:
    kind: workflow
    workflow: try.yaml
    on: {failed: {wait: repair, then: repair}, succeeded: exit.landed}
";
const BLOCKING_WORKFLOW: &str = "schemaVersion: 1
name: heldTree
environmentPassthrough: [TREE_WAIT_GATE, TREE_WAIT_PID, TREE_WAIT_WRITTEN]
outcomes: [landed, failed]
steps:
  work:
    kind: workflow
    workflow: block.yaml
    on: {succeeded: finish, failed: exit.failed}
  finish:
    kind: workflow
    workflow: finish.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
";
const PREPARE_WORKFLOW: &str = "schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: ['true']}
";
const FINISH_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [TREE_WAIT_WRITTEN]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'printf done > "$TREE_WAIT_WRITTEN"']}
"#;
pub(super) const QUESTIONS_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command:
      argv: [sh, -ec, 'printf "%s\n" ''[{"id":"scope","text":"Continue?"}]'' > questions.json']
    outputs:
      questions: {kind: json, from: path, path: questions.json, schema: questions.schema.json}
exports:
  questions: {ref: outputs.work.questions}
"#;
pub(super) const QUESTIONS_SCHEMA: &str =
    r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"array"}"#;
const TRY_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [TREE_WAIT_WRITTEN]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "try\n" >> "$TREE_WAIT_WRITTEN"; test "$(wc -l < "$TREE_WAIT_WRITTEN")" -eq 2']}
"#;
const BLOCK_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [TREE_WAIT_GATE, TREE_WAIT_PID]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s\n" "$$" > "$TREE_WAIT_PID"; read -r release < "$TREE_WAIT_GATE"']}
"#;
const TRIGGER_ROOT_HEADER: &str = "schemaVersion: 1
subject: ticket
inputs:
  ticket: {kind: text, default: AUTO-1}
bindings:
  connection: {kind: connection}
  linearTeam: {kind: linear.team}
  ownedState: {kind: linear.state}
  canceled: {kind: linear.state}
triggers:
  start:
    on: {source: $connection, event: issue.state_entered, where: 'event.team == $linearTeam and event.state == $ownedState'}
    subject: event.issue.identifier
    inputs: {ticket: event.issue.identifier}
  release:
    on: {source: $connection, event: issue.state_left, where: 'event.team == $linearTeam and event.state == $ownedState'}
    control:
      run: bySubject
      action: {when: 'event.to == $canceled', then: cancel, else: withdraw}
";
const TRIGGER_BLOCK_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [TREE_WAIT_GATE, TREE_WAIT_PID, TREE_WAIT_WRITTEN]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s\n" "$$" > "$TREE_WAIT_PID"; read -r release < "$TREE_WAIT_GATE"; printf "work done" > "$TREE_WAIT_WRITTEN"']}
"#;

const WAIT_EVENT: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-wait-event.json");
pub(super) const ANSWER_CONTROL: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-control-answer.json");
const LIFT_CONTROL: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-control-lift.json");
const RETRY_CONTROL: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-control-retry-host.json");
const STOP_CONTROL: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-control-stop.json");
const WITHDRAW_CONTROL: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-control-withdraw.json");
const TRIGGER_DELIVERY: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-trigger-delivery.json");
const PENDING_DELIVERIES_OFFER: &str = include_str!(
    "../fixtures/runner-protocol/v1/valid/cloud-assignment-offer-pending-deliveries.json"
);

async fn workflow_store(workflows: &[(&str, &str)]) -> RunRecordStore {
    let files: Vec<_> = workflows
        .iter()
        .map(|(path, workflow)| TreeFile {
            path,
            bytes: workflow.as_bytes(),
            executable: false,
        })
        .collect();
    RunRecordStore::start(&files).await
}

async fn start_waiting(session: &mut AssignmentSession, offer: &Value, kind: &str) -> Value {
    session.start(offer).await;
    wait_for_wait(session, offer, kind).await
}

pub(super) async fn wait_for_wait(
    session: &mut AssignmentSession,
    offer: &Value,
    kind: &str,
) -> Value {
    let progress = session
        .expect_matching(offer, "tree_progress", |frame| {
            frame["payload"]["state"] == "waiting"
        })
        .await;
    let wait = &progress["payload"]["wait"];
    assert_eq!(wait["kind"], kind, "{progress}");
    wait.clone()
}

fn wait_id(wait: &Value) -> String {
    format!(
        "{}@{}",
        wait["kind"].as_str().unwrap(),
        wait["since"].as_str().unwrap()
    )
}

pub(super) fn control_wait(wait: &Value) -> Value {
    json!({"kind": wait["kind"], "since": wait["since"]})
}

async fn send_wait_event(
    session: &mut AssignmentSession,
    offer: &Value,
    number: u64,
    wait: &str,
) -> Value {
    let fixture: Value = serde_json::from_str(WAIT_EVENT).unwrap();
    let mut event = fixture["payload"]["event"].clone();
    event["delivery"] = format!("rwe_{number:026}").into();
    event["wait"] = wait.into();
    event["at"] = wire_time(time::Duration::ZERO).into();
    let frame = effect(offer, "run_wait_event", number, json!({"event": event}));
    session.socket.send_frame(&frame).await;
    let applied = session.expect(offer, "run_wait_event_applied").await;
    assert_eq!(
        applied["payload"]["delivery"], event["delivery"],
        "{applied}"
    );
    assert_eq!(
        applied["payload"]["attemptId"],
        offer["payload"]["attemptId"]
    );
    applied
}

pub(super) fn control_from_fixture(fixture: &str) -> Value {
    let frame: Value = serde_json::from_str(fixture).unwrap();
    frame["payload"]["control"].clone()
}

fn approval(wait: &Value) -> Value {
    let mut control = control_from_fixture(LIFT_CONTROL);
    control["kind"] = "approve".into();
    control["wait"] = control_wait(wait);
    control.as_object_mut().unwrap().remove("before");
    control
}

pub(super) async fn send_control(
    session: &mut AssignmentSession,
    offer: &Value,
    number: u64,
    control: Value,
) -> Value {
    let frame = effect(
        offer,
        "run_control",
        number,
        json!({"controlId": format!("rct_{number:026}"), "control": control}),
    );
    session.socket.send_frame(&frame).await;
    let applied = session.expect(offer, "run_control_applied").await;
    assert_eq!(
        applied["payload"]["controlId"], frame["payload"]["controlId"],
        "{applied}"
    );
    assert_eq!(
        applied["payload"]["attemptId"],
        offer["payload"]["attemptId"]
    );
    applied
}

fn assert_held(session: &AssignmentSession, offer: &Value) {
    assert!(!session.observed.iter().any(|frame| {
        frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
            && matches!(
                frame["type"].as_str(),
                Some("execution_released" | "execution_finished")
            )
    }));
}

async fn finish_landed(session: &mut AssignmentSession, offer: &Value) {
    let finished = session.finish_tree(offer, "succeeded").await;
    assert_eq!(finished["payload"]["chosenOutcome"], "landed", "{finished}");
}

async fn trigger_workflow(root: &str, child: (&str, &str)) -> RunRecordStore {
    let root = root.replacen("schemaVersion: 1\n", TRIGGER_ROOT_HEADER, 1);
    workflow_store(&[(ROOT, &root), child, (FINISH, FINISH_WORKFLOW)]).await
}

fn pending_deliveries() -> Vec<Value> {
    let mut fixture: Value = serde_json::from_str(PENDING_DELIVERIES_OFFER).unwrap();
    let deliveries = fixture["payload"]["executionSpec"]["workflowTree"]["pendingDeliveries"]
        .as_array_mut()
        .unwrap();
    let observation = deliveries[0]["claim"]["observation"].clone();
    for delivery in deliveries.iter_mut() {
        if delivery["claim"]["observation"].is_null() {
            delivery["claim"]["observation"] = observation.clone();
        }
        issue_departure(delivery);
    }
    std::mem::take(deliveries)
}

fn trigger_offer(records: &RunRecordStore) -> Value {
    let mut offer = records.offer_without_source(ROOT);
    let tree = &mut offer["payload"]["executionSpec"]["workflowTree"];
    tree["bindings"] = json!({
        "connection": {"kind": "connection", "value": LINEAR_CONNECTION},
        "linearTeam": {"kind": "linear.team", "value": "AUTO"},
        "ownedState": {"kind": "linear.state", "value": "Engineering"},
        "canceled": {"kind": "linear.state", "value": "Canceled"}
    });
    tree["resolution"] = json!({
        "linearTeam": {"kind": "linear.team", "value": "AUTO", "id": "team-auto"},
        "ownedState": {"kind": "linear.state", "value": "Engineering", "id": "state-engineering"},
        "canceled": {"kind": "linear.state", "value": "Canceled", "id": "state-canceled"}
    });
    offer
}

async fn connect_to_linear(
    records: &RunRecordStore,
    linear: &LinearStub,
    environment: &[(&str, &OsStr)],
) -> AssignmentSession {
    AssignmentSession::connect_configuring_runner(None, None, records.routes(), |runner| {
        linear.point(runner).envs(environment.iter().copied());
    })
    .await
}

fn issue_departure(delivery: &mut Value) {
    let claim = &mut delivery["claim"];
    claim["connection"] = LINEAR_CONNECTION.into();
    claim["issue"] = "issue-1".into();
    claim["observation"]["team"] = "team-auto".into();
    claim["observation"]["state"] = "state-engineering".into();
    delivery["event"]["source"] = LINEAR_CONNECTION.into();
    let event = &mut delivery["event"]["payload"];
    event["issue"] = json!({"id": "issue-1", "identifier": "AUTO-1"});
    event["team"] = "team-auto".into();
    event["state"] = "state-engineering".into();
    event["to"] = "state-canceled".into();
}

fn trigger_delivery(offer: &Value, number: u64) -> Value {
    let mut fixture: Value = serde_json::from_str(TRIGGER_DELIVERY).unwrap();
    let mut payload = fixture["payload"].take();
    issue_departure(&mut payload);
    for field in ["effectId", "assignmentId", "attemptId", "runId"] {
        payload.as_object_mut().unwrap().remove(field);
    }
    effect(offer, "trigger_delivery", number, payload)
}

fn pending_offer(records: &RunRecordStore) -> (Value, Value) {
    let delivery = pending_deliveries().remove(0);
    let mut offer = trigger_offer(records);
    offer["payload"]["executionSpec"]["workflowTree"]["pendingDeliveries"] = json!([delivery]);
    (offer, delivery)
}

async fn expect_trigger_delivery(
    session: &mut AssignmentSession,
    offer: &Value,
    delivery: &Value,
) -> Value {
    let report = session.expect(offer, "trigger_delivery_applied").await;
    assert_eq!(
        report["payload"]["deliveryId"], delivery["deliveryId"],
        "{report}"
    );
    assert_eq!(
        report["payload"]["attemptId"], offer["payload"]["attemptId"],
        "{report}"
    );
    report["payload"].clone()
}

fn assert_issue_observation(report: &Value, state: &str) {
    assert_eq!(
        report["observation"],
        json!({
            "team": "team-auto",
            "state": state,
            "updatedAt": ISSUE_UPDATED_AT
        }),
        "{report}"
    );
}

async fn finish_triggered(session: &mut AssignmentSession, offer: &Value, outcome: &str) {
    let finished = session.finish_tree(offer, "cancelled").await;
    assert_eq!(finished["payload"]["chosenOutcome"], outcome, "{finished}");
}

struct BlockingStep {
    _work: tempfile::TempDir,
    gate: PathBuf,
    pid_file: PathBuf,
    written: PathBuf,
}

impl BlockingStep {
    fn new() -> Self {
        let work = tempfile::tempdir().unwrap();
        let gate = work.path().join("gate");
        nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
        Self {
            gate,
            pid_file: work.path().join("step-pid"),
            written: work.path().join("written"),
            _work: work,
        }
    }

    fn environment(&self) -> [(&str, &OsStr); 3] {
        [
            ("TREE_WAIT_GATE", self.gate.as_os_str()),
            ("TREE_WAIT_PID", self.pid_file.as_os_str()),
            ("TREE_WAIT_WRITTEN", self.written.as_os_str()),
        ]
    }
}

#[tokio::test]
async fn trigger_delivery_cancels_a_claimed_run_during_its_external_wait() {
    let records = trigger_workflow(EXTERNAL_WORKFLOW, ("prepare.yaml", PREPARE_WORKFLOW)).await;
    let linear = LinearStub::start();
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = connect_to_linear(
        &records,
        &linear,
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let offer = trigger_offer(&records);
    start_waiting(&mut session, &offer, "external").await;

    linear.issue_state("Canceled");
    let delivery = trigger_delivery(&offer, 4);
    session.socket.send_frame(&delivery).await;
    let report = expect_trigger_delivery(&mut session, &offer, &delivery["payload"]).await;
    assert_eq!(report["outcome"], "applied", "{report}");
    assert_eq!(report["action"], "cancel", "{report}");
    assert_issue_observation(&report, "state-canceled");
    finish_triggered(&mut session, &offer, "canceled").await;
    assert!(!written.exists());
}

#[tokio::test]
async fn trigger_delivery_withdraws_beside_a_running_step_and_the_step_finishes() {
    let records = trigger_workflow(BLOCKING_WORKFLOW, ("block.yaml", TRIGGER_BLOCK_WORKFLOW)).await;
    let linear = LinearStub::start();
    let step = BlockingStep::new();
    let mut session = connect_to_linear(&records, &linear, &step.environment()).await;
    let offer = trigger_offer(&records);
    session.start(&offer).await;
    let pid = wait_for_step_pid(&step.pid_file);

    linear.issue_state("Backlog");
    let delivery = trigger_delivery(&offer, 4);
    session.socket.send_frame(&delivery).await;
    let report = expect_trigger_delivery(&mut session, &offer, &delivery["payload"]).await;
    assert_eq!(report["outcome"], "applied", "{report}");
    assert_eq!(report["action"], "withdraw", "{report}");
    assert_issue_observation(&report, "state-backlog");
    assert_eq!(test_kill_process(pid), Ok(()));
    assert!(!step.written.exists());

    release_step_gate(&step.gate);
    finish_triggered(&mut session, &offer, "withdrawn").await;
    assert_eq!(fs::read(&step.written).unwrap(), b"work done");
}

#[tokio::test]
async fn refused_trigger_delivery_leaves_the_same_external_wait_current() {
    let records = trigger_workflow(EXTERNAL_WORKFLOW, ("prepare.yaml", PREPARE_WORKFLOW)).await;
    let linear = LinearStub::start();
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = connect_to_linear(
        &records,
        &linear,
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let offer = trigger_offer(&records);
    let wait = start_waiting(&mut session, &offer, "external").await;

    let mut delivery = trigger_delivery(&offer, 4);
    delivery["payload"]["event"]["payload"]["issueUpdatedAt"] =
        delivery["payload"]["claim"]["observation"]["updatedAt"].clone();
    session.socket.send_frame(&delivery).await;
    let report = expect_trigger_delivery(&mut session, &offer, &delivery["payload"]).await;
    assert_eq!(report["outcome"], "refused", "{report}");
    assert_eq!(report["code"], "event_not_later", "{report}");
    assert!(report["observation"].is_null(), "{report}");
    assert_held(&session, &offer);
    assert!(!written.exists());

    let applied = send_wait_event(&mut session, &offer, 5, &wait_id(&wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &offer).await;
    assert_eq!(fs::read(&written).unwrap(), b"done");
}

#[tokio::test]
async fn pending_trigger_delivery_is_answered_before_the_first_step_runs() {
    let records = trigger_workflow(BLOCKING_WORKFLOW, ("block.yaml", TRIGGER_BLOCK_WORKFLOW)).await;
    let linear = LinearStub::start();
    let step = BlockingStep::new();
    let mut session = connect_to_linear(&records, &linear, &step.environment()).await;
    let (offer, delivery) = pending_offer(&records);
    session.start(&offer).await;

    let report = expect_trigger_delivery(&mut session, &offer, &delivery).await;
    assert_eq!(report["outcome"], "refused", "{report}");
    assert_eq!(report["code"], "issue_in_owned_state", "{report}");
    assert_issue_observation(&report, "state-engineering");
    assert!(
        !session.observed.iter().any(|frame| {
            frame["type"] == "tree_progress"
                && frame["payload"]["steps"].as_array().is_some_and(|steps| {
                    steps.iter().any(|step| {
                        step["run"][0]["step"] == "work"
                            && matches!(
                                step["state"].as_str(),
                                Some("starting" | "running" | "capturing_outputs" | "succeeded")
                            )
                    })
                })
        }),
        "first step reported progress before the delivery was answered: {:?}",
        session.observed
    );
    assert!(!step.written.exists());

    release_step_gate(&step.gate);
    finish_landed(&mut session, &offer).await;
    assert_eq!(fs::read(&step.written).unwrap(), b"done");
}

#[tokio::test]
async fn pending_trigger_delivery_cancels_the_run_before_the_first_step() {
    let records = trigger_workflow(EXTERNAL_WORKFLOW, ("prepare.yaml", FINISH_WORKFLOW)).await;
    let linear = LinearStub::start();
    linear.issue_state("Canceled");
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = connect_to_linear(
        &records,
        &linear,
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let (offer, delivery) = pending_offer(&records);
    session.start(&offer).await;

    let report = expect_trigger_delivery(&mut session, &offer, &delivery).await;
    assert_eq!(report["outcome"], "applied", "{report}");
    assert_eq!(report["action"], "cancel", "{report}");
    assert_issue_observation(&report, "state-canceled");
    finish_triggered(&mut session, &offer, "canceled").await;
    assert!(!written.exists());
}

#[tokio::test]
async fn current_cloud_wait_event_resumes_the_run_and_another_wait_is_skipped() {
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "external").await;

    let skipped = send_wait_event(&mut session, &offer, 4, "external@2026-01-01T00:00:00Z").await;
    assert_eq!(skipped["payload"]["outcome"], "skipped", "{skipped}");
    assert_eq!(skipped["payload"]["code"], "wait_not_current", "{skipped}");
    assert_held(&session, &offer);
    assert!(!written.exists());

    let applied = send_wait_event(&mut session, &offer, 5, &wait_id(&wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &offer).await;
    assert_eq!(fs::read(&written).unwrap(), b"done");
}

#[tokio::test]
async fn approval_of_another_wait_is_skipped_and_current_approval_resumes() {
    let approval_root = APPROVAL_WORKFLOW.replacen(
        "schemaVersion: 1",
        "schemaVersion: 1\nname: heldApproval",
        1,
    );
    let records =
        workflow_store(&[(ROOT, &approval_root), ("prepare.yaml", PREPARE_WORKFLOW)]).await;
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "approval").await;

    let mut other = approval(&wait);
    other["wait"]["since"] = "2026-01-01T00:00:00Z".into();
    let skipped = send_control(&mut session, &offer, 4, other).await;
    assert_eq!(skipped["payload"]["outcome"], "skipped", "{skipped}");
    assert_eq!(skipped["payload"]["code"], "wait_not_current", "{skipped}");
    assert_held(&session, &offer);

    let applied = send_control(&mut session, &offer, 5, approval(&wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(applied["payload"]["actionOutcome"], "recorded", "{applied}");
    finish_landed(&mut session, &offer).await;
}

#[tokio::test]
async fn unknown_answer_is_refused_and_the_same_wait_still_accepts_an_answer() {
    let records = workflow_store(&[
        (ROOT, ANSWER_WORKFLOW),
        ("questions.yaml", QUESTIONS_WORKFLOW),
        ("questions.schema.json", QUESTIONS_SCHEMA),
        ("prepare.yaml", PREPARE_WORKFLOW),
    ])
    .await;
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "answer").await;
    assert_eq!(wait["questions"][0]["id"], "scope", "{wait}");

    let mut answer = control_from_fixture(ANSWER_CONTROL);
    answer["wait"] = control_wait(&wait);
    answer["answers"] = json!([{"question": "unknown", "text": "Yes."}]);
    let refused = send_control(&mut session, &offer, 4, answer.clone()).await;
    assert_eq!(refused["payload"]["outcome"], "refused", "{refused}");
    assert_eq!(refused["payload"]["code"], "question_unknown", "{refused}");
    assert_held(&session, &offer);

    answer["answers"] = json!([{"question": "scope", "text": "- Yes."}]);
    let applied = send_control(&mut session, &offer, 5, answer).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(applied["payload"]["actionOutcome"], "recorded", "{applied}");
    finish_landed(&mut session, &offer).await;
}

#[tokio::test]
async fn retry_continues_a_failed_step() {
    let records = workflow_store(&[(ROOT, REPAIR_WORKFLOW), ("try.yaml", TRY_WORKFLOW)]).await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("tries");
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "repair").await;
    assert_eq!(fs::read(&written).unwrap(), b"try\n");
    assert_eq!(wait["failedChild"]["node"]["id"], "work", "{wait}");
    let first = session
        .observed
        .iter()
        .find(|frame| frame["type"] == "tree_progress")
        .unwrap()
        .clone();
    let first_steps = first["payload"]["steps"].as_array().unwrap();
    assert!(
        first_steps.iter().any(|step| {
            step["run"] == json!([{"step": "repair", "ordinal": 1}])
                && step["step"] == "work"
                && step["runAttempt"] == 1
        }),
        "{first}"
    );
    let before_retry = session.observed.len();

    let mut retry = control_from_fixture(RETRY_CONTROL);
    retry["wait"] = control_wait(&wait);
    let applied = send_control(&mut session, &offer, 4, retry).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["actionOutcome"], "succeeded",
        "{applied}"
    );
    finish_landed(&mut session, &offer).await;
    assert_eq!(fs::read(&written).unwrap(), b"try\ntry\n");
    let deltas: Vec<_> = session.observed[before_retry..]
        .iter()
        .filter(|frame| frame["type"] == "tree_progress")
        .flat_map(|frame| frame["payload"]["steps"].as_array().into_iter().flatten())
        .collect();
    assert!(
        deltas
            .iter()
            .any(|step| step["step"] == "repair" && step["runAttempt"] == 2),
        "{deltas:?}"
    );
    assert!(
        deltas.iter().all(|step| !first_steps.contains(step)),
        "{deltas:?}"
    );
}

#[tokio::test]
async fn stop_applies_beside_a_running_step_and_another_offer_is_declined() {
    let records = workflow_store(&[
        (ROOT, BLOCKING_WORKFLOW),
        ("block.yaml", BLOCK_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let step = BlockingStep::new();
    let mut session =
        AssignmentSession::connect(None, None, records.routes(), &step.environment()).await;
    let offer = records.offer_without_source(ROOT);
    session.start(&offer).await;
    let pid = wait_for_step_pid(&step.pid_file);
    let running = super::poll_until(
        "the live overview to list the blocking step",
        || overview(&session),
        |shown| {
            shown["assignments"][0]["runningSteps"]
                .as_array()
                .is_some_and(|steps| {
                    steps
                        .iter()
                        .any(|step| step["step"] == "work" && step["state"] == "running")
                })
        },
    );
    assert_eq!(
        running["assignments"][0]["assignmentId"], offer["payload"]["assignmentId"],
        "{running}"
    );
    decline_for_capacity(
        &mut session,
        &records.numbered_offer_without_source(FINISH, 100),
    )
    .await;

    let mut stop = control_from_fixture(STOP_CONTROL);
    stop["before"] = "finish".into();
    let applied = send_control(&mut session, &offer, 4, stop).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(applied["payload"]["actionOutcome"], "recorded", "{applied}");
    assert_eq!(test_kill_process(pid), Ok(()));
    release_step_gate(&step.gate);
    let wait = wait_for_wait(&mut session, &offer, "stop").await;
    assert_eq!(wait["step"], json!(["finish"]));
    assert!(!step.written.exists());

    let mut lift = control_from_fixture(LIFT_CONTROL);
    lift["before"] = "finish".into();
    let applied = send_control(&mut session, &offer, 5, lift).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &offer).await;
    assert_eq!(fs::read(&step.written).unwrap(), b"done");
}

#[tokio::test]
async fn withdraw_ends_a_waiting_run_without_advancing_it() {
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let offer = records.offer_without_source(ROOT);
    start_waiting(&mut session, &offer, "external").await;

    let applied = send_control(
        &mut session,
        &offer,
        4,
        control_from_fixture(WITHDRAW_CONTROL),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["actionOutcome"], "withdrawn",
        "{applied}"
    );
    let finished = session.finish_tree(&offer, "cancelled").await;
    assert_eq!(
        finished["payload"]["chosenOutcome"], "withdrawn",
        "{finished}"
    );
    assert!(!written.exists());
}

#[tokio::test]
async fn held_runs_apply_their_own_control_and_event_and_finish_separately() {
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        (APPROVAL, APPROVAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let first = records.offer_without_source(ROOT);
    let first_wait = start_waiting(&mut session, &first, "external").await;
    let second = records.numbered_offer_without_source(APPROVAL, 100);
    session.start_numbered(&second, 101).await;
    let second_wait = wait_for_wait(&mut session, &second, "approval").await;

    let applied = send_control(&mut session, &second, 104, approval(&second_wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &second).await;
    assert_held(&session, &first);
    assert!(!session.observed.iter().any(|frame| {
        frame["type"] == "run_control_applied"
            && frame["payload"]["assignmentId"] == first["payload"]["assignmentId"]
    }));
    assert!(!written.exists());

    let applied = send_wait_event(&mut session, &first, 4, &wait_id(&first_wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &first).await;
    assert!(!session.observed.iter().any(|frame| {
        frame["type"] == "run_wait_event_applied"
            && frame["payload"]["assignmentId"] == second["payload"]["assignmentId"]
    }));
    assert_eq!(fs::read(&written).unwrap(), b"done");
}

async fn decline_for_capacity(session: &mut AssignmentSession, offer: &Value) {
    session.socket.send_frame(offer).await;
    let rejected = session.expect(offer, "assignment_rejected").await;
    assert_eq!(
        rejected["payload"]["decline"]["type"], "capacity_unavailable",
        "{rejected}"
    );
    session.assert_never_accepted(offer);
}

#[tokio::test]
async fn declines_the_129th_waiting_assignment_and_still_applies_an_event() {
    let records = workflow_store(&[
        (ROOT, CAPACITY_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
    ])
    .await;
    let routes = records.routes();
    let mut session = AssignmentSession::connect(
        None,
        None,
        move |route, request| {
            if route.starts_with(b"/v1/runner/run-records/") {
                return None;
            }
            routes(route, request)
        },
        &[],
    )
    .await;
    let first = records.offer_without_source(ROOT);
    let first_wait = start_waiting(&mut session, &first, "external").await;
    for index in 1..128 {
        let number = index * 10;
        let offer = records.numbered_offer_without_source(ROOT, number);
        session.start_numbered(&offer, number + 1).await;
        wait_for_wait(&mut session, &offer, "external").await;
    }
    decline_for_capacity(
        &mut session,
        &records.numbered_offer_without_source(ROOT, 1280),
    )
    .await;

    let applied = send_wait_event(&mut session, &first, 4, &wait_id(&first_wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
}

#[tokio::test]
async fn stop_before_is_visible_in_the_waiting_assignment_and_its_run_log() {
    let workflow = format!(
        "{BLOCKING_WORKFLOW}subject: ticket\ninputs:\n  ticket: {{kind: text, default: AUTO-1}}\n"
    );
    let records = workflow_store(&[
        (ROOT, &workflow),
        ("block.yaml", BLOCK_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let step = BlockingStep::new();
    let mut offer = records.offer_without_source(ROOT);
    offer["payload"]["executionSpec"]["workflowTree"]["stopBefore"] = "work".into();
    let mut session =
        AssignmentSession::connect(None, None, records.routes(), &step.environment()).await;
    let wait = start_waiting(&mut session, &offer, "stop").await;
    assert_eq!(wait["step"], json!(["work"]), "{wait}");
    assert!(!step.pid_file.exists());

    let shown = overview(&session);
    let entry = &shown["assignments"][0];
    assert_eq!(
        entry["assignmentId"], offer["payload"]["assignmentId"],
        "{shown}"
    );
    assert_eq!(entry["position"], json!([]), "{entry}");
    assert_eq!(entry["subject"], "AUTO-1", "{entry}");
    assert_eq!(
        entry["wait"],
        json!({"kind": "stop", "since": wait["since"], "step": ["work"]}),
        "{entry}"
    );
    assert!(entry.get("runningSteps").is_none(), "{entry}");
    let detail = tree_control(
        &session,
        serde_json::to_vec(&json!({
            "schemaVersion": 1,
            "operation": "assignment",
            "assignmentId": offer["payload"]["assignmentId"],
        }))
        .unwrap(),
    );
    assert_eq!(detail["outcome"], "assignment", "{detail}");
    assert_eq!(detail["assignment"]["log"]["source"], "run_log", "{detail}");
    let log = session
        .work_root()
        .join(session.hello["bootId"].as_str().unwrap())
        .join(offer["payload"]["assignmentId"].as_str().unwrap())
        .join("private/tree-run.log");
    assert!(log.is_file(), "{}", log.display());

    let mut lift = control_from_fixture(LIFT_CONTROL);
    lift["before"] = "work".into();
    let applied = send_control(&mut session, &offer, 5, lift).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    wait_for_step_pid(&step.pid_file);
    release_step_gate(&step.gate);
    finish_landed(&mut session, &offer).await;
}

#[tokio::test]
async fn overview_records_a_stopped_run_and_its_retained_continuation() {
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let offer = records.offer_without_source(ROOT);
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let wait = start_waiting(&mut session, &offer, "external").await;
    let commit = records
        .wait_for_commit("waiting run record", |commit| {
            commit.run_state.as_deref() == Some("waiting") && commit.outcome == "stored"
        })
        .await;
    // Cloud settled the run while the runner was away and answers stop on reconnect.
    session.reconnect_answering("stop").await;
    let retained = session.expect(&offer, "workspace_retention_report").await;
    assert_eq!(retained["payload"]["state"], "retained", "{retained}");
    let recent = recent_assignment(&session, &offer).await;
    assert_eq!(recent["result"], "fenced", "{recent}");
    let shown = overview(&session);
    let events = shown["events"].as_array().unwrap();
    assert!(
        !events.iter().any(|event| event["kind"] == "run_continued"),
        "{shown}"
    );

    let first = &offer["payload"];
    let mut continuation = records.numbered_offer_without_source(ROOT, 20);
    let next = &mut continuation["payload"];
    next["runId"] = first["runId"].clone();
    next["attemptNumber"] = 2.into();
    next["executionSpec"]["workflowTree"]["runUrl"] =
        first["executionSpec"]["workflowTree"]["runUrl"].clone();
    next["continuation"] = json!({
        "priorAssignmentId": first["assignmentId"],
        "priorAttemptId": first["attemptId"],
        "requiredRunnerBootId": retained["bootId"],
        "executionRoot": retained["payload"]["executionRoot"],
        "effectiveCapacity": first["executionSpec"]["capacity"],
        "priorManifestDigest": {
            "algorithm": "sha256",
            "value": commit.request["manifest"]["sha256"],
        },
        "request": {"fromSteps": [], "definition": "inherited"},
        "reexecutedSteps": [],
        "inheritedSteps": [],
        "priorSettlementSnapshot": null,
    });
    session
        .prepare_numbered(&continuation, time::Duration::minutes(15), 21)
        .await;
    session.expect(&continuation, "continuation_ready").await;
    session.start_prepared(&continuation, 22).await;
    let continued_wait = wait_for_wait(&mut session, &continuation, "external").await;
    assert_eq!(continued_wait["since"], wait["since"], "{continued_wait}");
    let shown = overview(&session);
    assert!(
        shown["events"].as_array().unwrap().iter().any(|event| {
            event["kind"] == "run_continued"
                && event["runId"] == first["runId"]
                && event["assignmentId"] == continuation["payload"]["assignmentId"]
        }),
        "{shown}"
    );
    let applied = send_wait_event(&mut session, &continuation, 24, &wait_id(&continued_wait)).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &continuation).await;
}

#[tokio::test]
async fn a_run_ending_in_create_flushes_seventy_changed_steps_in_two_frames() {
    let mut workflow = "schemaVersion: 1\nname: longProgress\nsteps:\n".to_owned();
    for step in 0..70 {
        writeln!(
            workflow,
            "  work{step:02}:\n    kind: cmd\n    command: {{argv: ['true']}}"
        )
        .unwrap();
        if step != 0 {
            workflow.push_str("    dependsOn: [work00]\n    condition: {not: {disposition: {node: work00, is: succeeded}}}\n");
        }
    }
    let records = workflow_store(&[(ROOT, &workflow)]).await;
    let offer = records.offer_without_source(ROOT);
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    session.start(&offer).await;
    session.finish_tree(&offer, "succeeded").await;
    let progress: Vec<_> = session
        .observed
        .iter()
        .filter(|frame| frame["type"] == "tree_progress")
        .map(|frame| {
            frame["payload"]["steps"]
                .as_array()
                .map_or(&[][..], Vec::as_slice)
        })
        .filter(|steps| !steps.is_empty())
        .collect();
    assert_eq!(
        progress.iter().map(|steps| steps.len()).collect::<Vec<_>>(),
        [64, 6]
    );
    let mut names: Vec<_> = progress
        .into_iter()
        .flatten()
        .map(|step| {
            assert_eq!(step["runAttempt"], 1, "{step}");
            let expected = if step["step"] == "work00" {
                "succeeded"
            } else {
                "skipped"
            };
            assert_eq!(step["state"], expected, "{step}");
            step["step"].as_str().unwrap()
        })
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        (0..70)
            .map(|step| format!("work{step:02}"))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn an_answer_wait_omits_the_entire_question_list_when_it_exceeds_sixty_four() {
    let questions: Vec<_> = (0..65)
        .map(|n| json!({"id": format!("q{n}"), "text": "Continue?"}))
        .collect();
    let questions = QUESTIONS_WORKFLOW.replace(
        r#"[{"id":"scope","text":"Continue?"}]"#,
        &json!(questions).to_string(),
    );
    let records = workflow_store(&[
        (ROOT, ANSWER_WORKFLOW),
        ("questions.yaml", &questions),
        ("questions.schema.json", QUESTIONS_SCHEMA),
        ("prepare.yaml", PREPARE_WORKFLOW),
    ])
    .await;
    let offer = records.offer_without_source(ROOT);
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    let wait = start_waiting(&mut session, &offer, "answer").await;
    assert!(wait.get("questions").is_none(), "{wait}");
}

#[tokio::test]
async fn progress_names_a_fanout_run_and_its_nested_answer_wait_can_be_answered() {
    const ROOT_WORKFLOW: &str = "schemaVersion: 1
name: fanoutTree
inputs:
  parts: {kind: json, default: parts.json}
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: part.yaml
    forEach: inputs.parts
    on: {landed: exit.landed, failed: exit.failed}
";
    let part = ANSWER_WORKFLOW.replace("name: heldTree\n", "");
    let records = workflow_store(&[
        (ROOT, ROOT_WORKFLOW),
        ("parts.json", r#"["only"]"#),
        ("part.yaml", &part),
        ("questions.yaml", QUESTIONS_WORKFLOW),
        ("questions.schema.json", QUESTIONS_SCHEMA),
        ("prepare.yaml", PREPARE_WORKFLOW),
    ])
    .await;
    let offer = records.offer_without_source(ROOT);
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    let wait = start_waiting(&mut session, &offer, "answer").await;
    assert_eq!(wait["step"], json!(["outer", {"item": 1}, "ask"]), "{wait}");
    assert_eq!(wait["questions"][0]["id"], "scope", "{wait}");
    assert!(
        session
            .observed
            .iter()
            .filter(|frame| frame["type"] == "tree_progress")
            .flat_map(|frame| frame["payload"]["steps"].as_array().into_iter().flatten())
            .any(
                |step| step["run"] == json!([{"step": "outer", "item": 1, "ordinal": 1}])
                    && step["step"] == "ask"
                    && step["runAttempt"] == 1
            ),
        "{:?}",
        session.observed
    );
    let mut answer = control_from_fixture(ANSWER_CONTROL);
    answer["wait"] = control_wait(&wait);
    answer["answers"] = json!([{"question": "scope", "text": "Yes."}]);
    let applied = send_control(&mut session, &offer, 4, answer).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    finish_landed(&mut session, &offer).await;
}

#[tokio::test]
async fn hand_back_applies_notes_that_begin_with_a_hyphen() {
    let root =
        APPROVAL_WORKFLOW.replacen("schemaVersion: 1", "schemaVersion: 1\nname: handBack", 1);
    let records = workflow_store(&[(ROOT, &root), ("prepare.yaml", PREPARE_WORKFLOW)]).await;
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "approval").await;

    let applied = send_control(
        &mut session,
        &offer,
        4,
        json!({
            "kind": "hand_back",
            "wait": control_wait(&wait),
            "notes": "- split the migration",
        }),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(applied["payload"]["actionOutcome"], "recorded", "{applied}");

    let next = wait_for_wait(&mut session, &offer, "approval").await;
    assert_ne!(wait["since"], next["since"], "{next}");
    let approved = send_control(&mut session, &offer, 5, approval(&next)).await;
    assert_eq!(approved["payload"]["outcome"], "applied", "{approved}");
    finish_landed(&mut session, &offer).await;
}

#[tokio::test]
async fn retry_continues_a_run_waiting_for_its_host() {
    const HOST_ROOT: &str = "schemaVersion: 1
name: heldHost
requires: {check: {argv: ['false']}}
environmentPassthrough: [TREE_WAIT_WRITTEN]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: stage.yaml
    on:
      planned: exit.landed
      failed: exit.failed
      host_failed:
        wait: host
        then: build
        limit: 2
        else: exit.failed
";
    let stage = super::workflow_continue::HOST_FAILING_STAGE
        .replace("schemaVersion: 1", "schemaVersion: 1\nenvironmentPassthrough: [TREE_WAIT_WRITTEN]")
        .replace(
            "argv: [decide]",
            r#"argv: [sh, -ec, 'printf planned > verdict.txt; test -f "$TREE_WAIT_WRITTEN" || exit 71']"#,
        );
    let records = workflow_store(&[(ROOT, HOST_ROOT), ("stage.yaml", &stage)]).await;
    let work = tempfile::tempdir().unwrap();
    let repaired = work.path().join("host-healthy");
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_WAIT_WRITTEN", repaired.as_os_str())],
    )
    .await;
    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "host").await;
    assert_eq!(wait["step"], json!(["build"]), "{wait}");

    fs::write(repaired, b"").unwrap();
    let applied = send_control(
        &mut session,
        &offer,
        4,
        json!({
            "kind": "retry",
            "wait": control_wait(&wait),
        }),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["actionOutcome"], "succeeded",
        "{applied}"
    );
    finish_landed(&mut session, &offer).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_host_check_cannot_open_the_runner_sign_in_directory() {
    const HOST_ROOT: &str = r#"schemaVersion: 1
name: heldHost
environmentPassthrough: [TREE_HOST_FIXTURE]
requires:
  check:
    argv:
      - sh
      - -ec
      - |
        IFS= read -r sign_ins < "$TREE_HOST_FIXTURE/sign-ins-path"
        ls -A "$sign_ins" > "$TREE_HOST_FIXTURE/listing.tmp"
        mv "$TREE_HOST_FIXTURE/listing.tmp" "$TREE_HOST_FIXTURE/listing"
        test -f "$TREE_HOST_FIXTURE/host-healthy"
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: stage.yaml
    on:
      planned: exit.landed
      failed: exit.failed
      host_failed:
        wait: host
        then: build
        limit: 2
        else: exit.failed
"#;
    let stage = super::workflow_continue::HOST_FAILING_STAGE
        .replace("schemaVersion: 1", "schemaVersion: 1\nenvironmentPassthrough: [TREE_HOST_FIXTURE]")
        .replace(
            "argv: [decide]",
            r#"argv: [sh, -ec, 'printf planned > verdict.txt; test -f "$TREE_HOST_FIXTURE/host-healthy" || exit 71']"#,
        );
    let records = workflow_store(&[(ROOT, HOST_ROOT), ("stage.yaml", &stage)]).await;
    let work = tempfile::tempdir().unwrap();
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_HOST_FIXTURE", work.path().as_os_str())],
    )
    .await;
    let sign_ins = session
        .state_directory()
        .join(".runner-agent-login/sign-ins");
    fs::create_dir_all(&sign_ins).unwrap();
    fs::write(sign_ins.join("fixture-sign-in"), b"synthetic").unwrap();
    fs::write(
        work.path().join("sign-ins-path"),
        format!("{}\n", sign_ins.display()),
    )
    .unwrap();

    let offer = records.offer_without_source(ROOT);
    let wait = start_waiting(&mut session, &offer, "host").await;
    let witness = work.path().join("listing");
    // The scripted Gateway shares this runtime, so it must keep serving during the poll.
    let listing = tokio::task::spawn_blocking(move || {
        super::poll_until(
            "the host check's sign-in listing",
            || fs::read_to_string(&witness),
            Result::is_ok,
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(listing, "", "sign-in visibility during a host check");

    fs::write(work.path().join("host-healthy"), b"").unwrap();
    let applied = send_control(
        &mut session,
        &offer,
        4,
        json!({"kind": "retry", "wait": control_wait(&wait)}),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["actionOutcome"], "succeeded",
        "{applied}"
    );
    finish_landed(&mut session, &offer).await;
}

#[tokio::test]
async fn withdrawal_is_recorded_while_the_step_finishes() {
    let records = workflow_store(&[
        (ROOT, BLOCKING_WORKFLOW),
        ("block.yaml", TRIGGER_BLOCK_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let step = BlockingStep::new();
    let mut session =
        AssignmentSession::connect(None, None, records.routes(), &step.environment()).await;
    let offer = records.offer_without_source(ROOT);
    session.start(&offer).await;
    let pid = wait_for_step_pid(&step.pid_file);

    let applied = send_control(
        &mut session,
        &offer,
        4,
        control_from_fixture(WITHDRAW_CONTROL),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(applied["payload"]["actionOutcome"], "recorded", "{applied}");
    assert_eq!(test_kill_process(pid), Ok(()));
    assert!(!step.written.exists());
    release_step_gate(&step.gate);
    finish_triggered(&mut session, &offer, "withdrawn").await;
    assert_eq!(fs::read(&step.written).unwrap(), b"work done");
}

#[tokio::test]
async fn cancellation_during_a_wait_finishes_with_the_user_request() {
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
    ])
    .await;
    let offer = records.offer_without_source(ROOT);
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    start_waiting(&mut session, &offer, "external").await;

    session.cancel_gracefully(&offer, 4).await;
    let finished = session.finish_tree(&offer, "cancelled").await;
    assert_eq!(
        finished["payload"]["outcome"]["reason"], "user_request",
        "{finished}"
    );
    assert_eq!(
        finished["payload"]["chosenOutcome"], "canceled",
        "{finished}"
    );
}

#[tokio::test]
async fn two_pending_deliveries_precede_the_first_step_and_leave_the_requested_stop() {
    let records = trigger_workflow(BLOCKING_WORKFLOW, ("block.yaml", TRIGGER_BLOCK_WORKFLOW)).await;
    let linear = LinearStub::start();
    let step = BlockingStep::new();
    let mut session = connect_to_linear(&records, &linear, &step.environment()).await;
    let deliveries = pending_deliveries();
    let mut offer = trigger_offer(&records);
    let tree = &mut offer["payload"]["executionSpec"]["workflowTree"];
    tree["stopBefore"] = "finish".into();
    tree["pendingDeliveries"] = json!(deliveries);
    session.start(&offer).await;

    for delivery in &deliveries {
        let report = expect_trigger_delivery(&mut session, &offer, delivery).await;
        assert_eq!(report["outcome"], "refused", "{report}");
        assert_eq!(report["code"], "issue_in_owned_state", "{report}");
    }
    assert!(
        !session.observed.iter().any(|frame| {
            frame["type"] == "tree_progress"
                && frame["payload"]["steps"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|step| {
                        step["step"] == "work"
                            && matches!(
                                step["state"].as_str(),
                                Some("starting" | "running" | "succeeded")
                            )
                    })
        }),
        "{:?}",
        session.observed
    );

    wait_for_step_pid(&step.pid_file);
    release_step_gate(&step.gate);
    let wait = wait_for_wait(&mut session, &offer, "stop").await;
    assert_eq!(wait["step"], json!(["finish"]), "{wait}");
    assert_eq!(fs::read(&step.written).unwrap(), b"work done");

    let mut lift = control_from_fixture(LIFT_CONTROL);
    lift["before"] = "finish".into();
    let lifted = send_control(&mut session, &offer, 7, lift).await;
    assert_eq!(lifted["payload"]["outcome"], "applied", "{lifted}");
    finish_landed(&mut session, &offer).await;
    assert_eq!(fs::read(&step.written).unwrap(), b"done");
}

async fn command_only_trigger() -> RunRecordStore {
    let root =
        PREPARE_WORKFLOW.replacen("schemaVersion: 1", "schemaVersion: 1\nname: commandOnly", 1);
    let root = root.replacen("schemaVersion: 1\n", TRIGGER_ROOT_HEADER, 1);
    workflow_store(&[(ROOT, &root)]).await
}

#[tokio::test]
async fn command_only_root_applies_pending_deliveries_without_a_stop() {
    let records = command_only_trigger().await;
    let linear = LinearStub::start();
    let mut session = connect_to_linear(&records, &linear, &[]).await;
    let mut offer = trigger_offer(&records);
    let deliveries = pending_deliveries();
    offer["payload"]["executionSpec"]["workflowTree"]["pendingDeliveries"] = json!(deliveries);
    session.start(&offer).await;
    for delivery in &deliveries {
        let report = expect_trigger_delivery(&mut session, &offer, delivery).await;
        assert_eq!(report["outcome"], "refused", "{report}");
        assert_eq!(report["code"], "issue_in_owned_state", "{report}");
    }
    session.finish_tree(&offer, "succeeded").await;
    assert!(
        !session.observed.iter().any(|frame| {
            frame["type"] == "tree_progress" && frame["payload"]["wait"]["kind"] == "stop"
        }),
        "{:?}",
        session.observed
    );
}

#[tokio::test]
async fn unholdable_start_stop_is_refused_during_create() {
    let records = command_only_trigger().await;
    let linear = LinearStub::start();
    let mut session = connect_to_linear(&records, &linear, &[]).await;
    let (mut offer, _) = pending_offer(&records);
    offer["payload"]["executionSpec"]["workflowTree"]["stopBefore"] = "work".into();

    session.start(&offer).await;
    let finished = session.finish_tree(&offer, "failed").await;
    assert_eq!(
        finished["payload"]["diagnostic"],
        json!({
            "stage": "tree_run_create_refused",
            "declineCause": "step_not_holdable",
        }),
        "{finished}"
    );
    assert!(
        !session
            .observed
            .iter()
            .any(|frame| frame["type"] == "trigger_delivery_applied")
    );
}

#[tokio::test]
async fn a_continuation_applies_pending_deliveries_before_its_first_command() {
    let root = EXTERNAL_WORKFLOW.replace(
        "        wait: external\n",
        "        wait: external\n        runner: release\n",
    );
    let root = root.replacen("schemaVersion: 1\n", TRIGGER_ROOT_HEADER, 1);
    let finish = FINISH_WORKFLOW.replace("    kind: cmd\n", "    kind: cmd\n    workspace: new\n");
    let records = workflow_store(&[
        (ROOT, &root),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, &finish),
    ])
    .await;
    let linear = LinearStub::start();
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = connect_to_linear(
        &records,
        &linear,
        &[("TREE_WAIT_WRITTEN", written.as_os_str())],
    )
    .await;
    let offer = trigger_offer(&records);
    session.start(&offer).await;
    let released = released_run(&mut session, &offer, &records, "external").await;

    let mut next = continuation_offer(&offer, &released, 20);
    next["payload"]["continuation"]["request"]["fromSteps"] = json!(["finish"]);
    next["payload"]["continuation"]["reexecutedSteps"] = json!(["finish"]);
    let deliveries = pending_deliveries();
    next["payload"]["executionSpec"]["workflowTree"]["pendingDeliveries"] = json!(deliveries);
    linear.issue_state("Canceled");
    session.start_numbered(&next, 21).await;
    let applied = expect_trigger_delivery(&mut session, &next, &deliveries[0]).await;
    assert_eq!(applied["outcome"], "applied", "{applied}");
    assert_eq!(applied["action"], "cancel", "{applied}");
    finish_triggered(&mut session, &next, "canceled").await;
    assert!(!written.exists());
}

#[tokio::test]
async fn sigterm_interrupts_the_waiting_and_running_tree_without_ending_either() {
    let blocking = BLOCKING_WORKFLOW.replace("name: heldTree\n", "");
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, FINISH_WORKFLOW),
        ("blocking.yaml", &blocking),
        ("block.yaml", BLOCK_WORKFLOW),
    ])
    .await;
    let step = BlockingStep::new();
    let mut session =
        AssignmentSession::connect(None, None, records.routes(), &step.environment()).await;
    let waiting = records.offer_without_source(ROOT);
    start_waiting(&mut session, &waiting, "external").await;
    let running = records.numbered_offer_without_source("blocking.yaml", 20);
    session.start_numbered(&running, 21).await;
    let pid = wait_for_step_pid(&step.pid_file);
    for (offer, state) in [(&waiting, "waiting"), (&running, "running")] {
        records
            .wait_for_commit(state, |commit| {
                commit.request["attemptId"] == offer["payload"]["attemptId"]
                    && commit.run_state.as_deref() == Some(state)
                    && commit.outcome == "stored"
            })
            .await;
    }

    session.signal_stop();
    let mut pending_interruptions = BTreeSet::from(
        [&waiting, &running].map(|offer| offer["payload"]["assignmentId"].as_str().unwrap()),
    );
    for _ in 0..2 {
        let interrupted = session
            .until("execution_interrupted", |frame| {
                frame["type"] == "execution_interrupted"
            })
            .await;
        let assignment_id = interrupted["payload"]["assignmentId"].as_str().unwrap();
        assert!(
            pending_interruptions.remove(assignment_id),
            "unexpected interruption: {interrupted}"
        );
        assert_eq!(
            interrupted["payload"]["reason"], "graceful_shutdown",
            "{interrupted}"
        );
    }
    assert!(session.wait_for_exit().await.success());
    assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
    assert!(!step.written.exists());
    for (offer, state) in [(&waiting, "waiting"), (&running, "running")] {
        let last = records
            .commits()
            .into_iter()
            .rev()
            .find(|commit| commit["attemptId"] == offer["payload"]["attemptId"])
            .unwrap();
        let stored = records.stored_run(&last);
        assert_eq!(stored["state"], state, "{stored}");
        assert!(stored["outcome"].is_null(), "{stored}");
    }
}

#[tokio::test]
async fn idle_timeout_waits_for_a_tree_run_and_restarts_at_its_finish() {
    const IDLE_INTERVAL: Duration = Duration::from_secs(1);
    let records = workflow_store(&[
        (ROOT, EXTERNAL_WORKFLOW),
        ("prepare.yaml", PREPARE_WORKFLOW),
        (FINISH, PREPARE_WORKFLOW),
    ])
    .await;
    let offer = records.offer_without_source(ROOT);
    let mut session =
        AssignmentSession::connect_configuring_runner(None, None, records.routes(), |runner| {
            runner.args(["--idle-timeout", "1s"]);
        })
        .await;
    let wait = start_waiting(&mut session, &offer, "external").await;
    assert!(
        host_scaled_timeout(
            "runner exit while waiting",
            IDLE_INTERVAL,
            session.wait_for_exit()
        )
        .await
        .is_err()
    );
    assert_eq!(
        overview(&session)["assignments"][0]["wait"]["kind"],
        "external"
    );

    let event = send_wait_event(&mut session, &offer, 4, &wait_id(&wait)).await;
    assert_eq!(event["payload"]["outcome"], "applied", "{event}");
    let finished = session
        .until_before_ack("tree execution to finish", |frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(finished["payload"]["chosenOutcome"], "landed", "{finished}");
    let acknowledged_at = monotonic_now();
    session.socket.acknowledge(&finished).await.unwrap();
    assert!(session.wait_for_exit().await.success());
    assert!(monotonic_now().duration_since(acknowledged_at) >= IDLE_INTERVAL);
}
