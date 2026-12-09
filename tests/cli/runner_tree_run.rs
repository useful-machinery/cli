use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use serde_json::{Value, json};
use useful_test_support::watchdog::host_scaled_watchdog;

use super::api_test_support::split_request;
use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, complete_records, control_exchange,
    control_schema, source_response, wait_for_step_pid, wire_time,
};
use super::gateway::RunnerHttpReply;
use super::run_records::{RecordReply, RecordRoute, RunRecordStore, TreeFile};
use super::runner_control_answers::OVERVIEW_REQUEST;
use super::workflow_mirror::LinearStub;
use super::{monotonic_now, poll_until};

const WORKFLOW_PATH: &str = "workflow.yaml";

const TWO_STEP_WORKFLOW: &[u8] = br#"schemaVersion: 1
name: treeRun
programs: [bin]
subject: ticket
inputs:
  ticket: {kind: text, default: AUTO-1}
environmentPassthrough: [TREE_RUN_WRITTEN]
outcomes: [built, failed]
outcome: {from: outputs.report.note, onFailure: failed}
steps:
  prepare:
    kind: cmd
    command: {argv: [check.sh]}
  report:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test -s "$TREE_RUN_WRITTEN"; printf built > note.txt']}
    outputs:
      note: {kind: text, from: path, path: note.txt}
exports:
  note: {ref: outputs.report.note}
"#;

#[tokio::test]
async fn runs_an_offered_tree_and_reports_its_progress_and_exports() {
    let source = AssignmentFixture::new(false, Source::Available);
    let records = RunRecordStore::start(&[
        TreeFile {
            path: WORKFLOW_PATH,
            bytes: TWO_STEP_WORKFLOW,
            executable: false,
        },
        TreeFile {
            path: "bin/check.sh",
            bytes: b"#!/bin/sh\nset -eu\ncat tracked.txt > \"$TREE_RUN_WRITTEN\"\n",
            executable: true,
        },
    ])
    .await;
    let offer = records.offer(WORKFLOW_PATH, &source);
    let mut session = source
        .connect_answering(
            records.routes(),
            &[("TREE_RUN_WRITTEN", source.written.as_os_str())],
        )
        .await;
    session.start(&offer).await;
    let first = session.expect(&offer, "tree_progress").await;
    assert_eq!(first["payload"]["progressSequence"], 1, "{first}");
    let finish = session
        .until_before_ack("tree execution to finish", |frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    // The terminal report can be sent before the runner settles its local overview entry.
    poll_until(
        "the overview to show the settled assignment before its acknowledgement",
        || overview(&session),
        |shown| {
            let entry = &shown["assignments"][0];
            entry["assignmentId"] == offer["payload"]["assignmentId"]
                && entry["phase"] == "finishing"
                && entry["subject"] == "AUTO-1"
        },
    );
    session.socket.acknowledge(&finish).await.unwrap();
    assert!(
        session.observed.iter().any(|frame| {
            frame["type"] == "tree_progress"
                && frame["payload"]["steps"].as_array().is_some_and(|steps| {
                    ["prepare", "report"]
                        .iter()
                        .all(|name| steps.iter().any(|step| step["step"] == *name))
                })
        }),
        "{:?}",
        session.observed
    );
    assert_eq!(finish["payload"]["chosenOutcome"], "built", "{finish}");
    assert_eq!(
        finish["payload"]["exports"],
        json!([{"name": "note", "size": 5, "text": "built"}]),
    );
    assert_eq!(fs::read(&source.written).unwrap(), b"baseline\n");
    let downloads = records.tree_downloads();
    let [request] = downloads.as_slice() else {
        panic!("{downloads:?}");
    };
    let tree = &offer["payload"]["executionSpec"]["workflowTree"];
    assert_eq!(request["digest"], tree["digest"]);
    assert_eq!(request["files"], json!(["bin/check.sh", "workflow.yaml"]));
    let commit = records
        .wait_for_commit("exited run record", |commit| {
            commit.run_state.as_deref() == Some("exited")
        })
        .await;
    let stored = records.stored_run(&commit.request);
    assert_eq!(stored["owner"], tree["owner"]["displayName"], "{stored}");
    assert_eq!(stored["external"]["url"], tree["runUrl"], "{stored}");
    assert_eq!(stored["subject"], "AUTO-1", "{stored}");
    let recent = recent_assignment(&session, &offer).await;
    assert_eq!(recent["result"], "succeeded", "{recent}");
    assert_eq!(recent["chosenOutcome"], "built", "{recent}");
    assert_eq!(recent["subject"], "AUTO-1", "{recent}");
    assert!(
        !overview(&session)["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "run_continued")
    );
}

pub(super) fn tree_control(session: &AssignmentSession, mut request: Vec<u8>) -> Value {
    let config: Value = serde_json::from_slice(&fs::read(session.config_path()).unwrap()).unwrap();
    let socket = PathBuf::from(config["controlSocketPath"].as_str().unwrap());
    if !request.ends_with(b"\n") {
        request.push(b'\n');
    }
    let answer: Value = serde_json::from_slice(&control_exchange(&socket, &request)).unwrap();
    control_schema()
        .validate(&answer)
        .unwrap_or_else(|error| panic!("{answer}: {error}"));
    answer
}

pub(super) fn overview(session: &AssignmentSession) -> Value {
    let response = tree_control(session, OVERVIEW_REQUEST.to_vec());
    assert_eq!(response["outcome"], "overview", "{response}");
    response["overview"].clone()
}

pub(super) async fn recent_assignment(session: &AssignmentSession, offer: &Value) -> Value {
    session.wait_for_idle().await;
    let shown = overview(session);
    shown["recentAssignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["assignmentId"] == offer["payload"]["assignmentId"])
        .unwrap_or_else(|| panic!("missing recent assignment: {shown}"))
        .clone()
}

async fn single_workflow(bytes: &[u8]) -> RunRecordStore {
    RunRecordStore::start(&[TreeFile {
        path: WORKFLOW_PATH,
        bytes,
        executable: false,
    }])
    .await
}

async fn start_without_source(
    records: &RunRecordStore,
    environment: &[(&str, &OsStr)],
) -> (AssignmentSession, Value) {
    let offer = records.offer_without_source(WORKFLOW_PATH);
    let mut session = AssignmentSession::connect(None, None, records.routes(), environment).await;
    session.start(&offer).await;
    (session, offer)
}

#[tokio::test]
async fn an_overlong_subject_is_refused_before_running_a_step_or_reaching_the_overview() {
    let subject = "s".repeat(257);
    let workflow = format!(
        "{WRITE_WITNESS_WORKFLOW}subject: ticket\ninputs:\n  ticket: {{kind: text, default: {subject}}}\n"
    );
    let records = single_workflow(workflow.as_bytes()).await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let (mut session, offer) =
        start_without_source(&records, &[("TREE_RUN_WRITTEN", written.as_os_str())]).await;
    let finish = session.finish_tree(&offer, "failed").await;
    assert_eq!(
        finish["payload"]["diagnostic"]["declineCause"], "subject_invalid",
        "{finish}"
    );
    assert!(!written.exists());
    let recent = recent_assignment(&session, &offer).await;
    assert!(recent.get("subject").is_none(), "{recent}");
}

fn run_event(session: &AssignmentSession, offer: &Value) -> Value {
    tokio::task::block_in_place(|| {
        poll_until(
            "the assignment's runner.run log record",
            || {
                let bytes = fs::read(session.log_path()).unwrap_or_default();
                complete_records(&bytes).find(|event| {
                    event["event.name"] == "runner.run"
                        && event["um.assignment.id"] == offer["payload"]["assignmentId"]
                })
            },
            Option::is_some,
        )
        .unwrap()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_events_report_the_record_delivery_verdict() {
    let records = single_workflow(
        b"schemaVersion: 1\nname: deliveringTree\nsteps:\n  work:\n    kind: cmd\n    command: {argv: ['true']}\n",
    )
    .await;
    for (reply, expected) in [
        (None, "stored"),
        (Some(RecordReply::Conflict), "assignment_fenced"),
        (Some(RecordReply::NotFound), "routes_unavailable"),
    ] {
        if let Some(reply) = reply {
            records.answer_record_requests(RecordRoute::Upload, reply);
        }
        let (mut session, offer) = start_without_source(&records, &[]).await;
        session.finish_tree(&offer, "succeeded").await;
        session.wait_for_idle().await;
        let event = run_event(&session, &offer);
        assert_eq!(event["um.run.record_delivery"], expected, "{event}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_publication_reports_validation_without_leaking_its_location_in_the_run_event() {
    let files = [
        TreeFile {
            path: WORKFLOW_PATH,
            bytes: b"schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: stage.yaml\n    on: {succeeded: exit.landed, failed: exit.failed}\n",
            executable: false,
        },
        TreeFile {
            path: "stage.yaml",
            bytes: b"schemaVersion: 1\nrequires: {tools: [git]}\nsteps:\n  work:\n    kind: cmd\n    command: {argv: ['true']}\n",
            executable: false,
        },
    ];
    let records = RunRecordStore::start_invalid_tree(&files).await;
    let offer = records.offer_without_source(WORKFLOW_PATH);
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    let rejected = session.expect(&offer, "assignment_rejected").await;
    let decline = &rejected["payload"]["decline"];
    assert_eq!(decline["type"], "execution_spec_invalid", "{decline}");
    assert_eq!(decline["reason"], "workflow_source_invalid", "{decline}");
    let diagnostic = &decline["diagnostic"];
    for (name, value) in [
        ("stage", "workflow_tree_publication"),
        ("declineCause", "workflow_tree_publication_refused"),
        ("validationCode", "child_workflow_root_blocks"),
        ("validationLocation", "step_workflow"),
    ] {
        assert_eq!(diagnostic[name], value, "{diagnostic}");
    }
    let event = run_event(&session, &offer);
    for (key, value) in [
        ("um.protocol.decline_type", "execution_spec_invalid"),
        ("um.protocol.decline_reason", "workflow_source_invalid"),
        (
            "um.protocol.decline_cause",
            "workflow_tree_publication_refused",
        ),
        ("um.diagnostic.stage", "workflow_tree_publication"),
        ("um.workflow.validation_code", "child_workflow_root_blocks"),
        ("um.workflow.validation_location", "step_workflow"),
    ] {
        assert_eq!(event[key], value, "{event}");
    }
    assert!(
        event.as_object().unwrap().values().all(|value| {
            !matches!(
                value.as_str(),
                Some("design" | "workflow.yaml" | "stage.yaml")
            )
        }),
        "{event}"
    );
}

#[tokio::test]
async fn failed_tree_run_reports_its_on_failure_outcome_and_available_text() {
    let records = single_workflow(
        br#"schemaVersion: 1
name: failingTree
outcomes: [built, blocked]
outcome: {from: outputs.build.verdict, onFailure: blocked}
steps:
  plan:
    kind: cmd
    command: {argv: [sh, -ec, 'printf repair > plan.txt']}
    outputs:
      note: {kind: text, from: path, path: plan.txt}
  build:
    kind: cmd
    dependsOn: [plan]
    command: {argv: [sh, -c, 'exit 1']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
exports:
  plan: {ref: outputs.plan.note}
  verdict: {ref: outputs.build.verdict}
"#,
    )
    .await;
    let (mut session, offer) = start_without_source(&records, &[]).await;
    let finish = session.finish_tree(&offer, "failed").await;
    let payload = &finish["payload"];
    assert_eq!(payload["outcome"]["primaryIssue"]["node"]["id"], "build");
    assert_eq!(payload["chosenOutcome"], "blocked");
    assert_eq!(
        payload["exports"],
        json!([{"name": "plan", "size": 6, "text": "repair"}]),
    );
    let recent = recent_assignment(&session, &offer).await;
    assert_eq!(recent["result"], "failed", "{recent}");
    assert_eq!(recent["chosenOutcome"], "blocked", "{recent}");
    let code = payload["outcome"]["primaryIssue"]["detail"]["code"]
        .as_str()
        .unwrap();
    assert_eq!(recent["failureCode"], code, "{recent}");
}

const CHOSEN_OUTCOME_WORKFLOW: &[u8] = br#"schemaVersion: 1
name: chosenOutcome
outcomes: [failed, blocked]
outcome: {from: outputs.report.verdict, onFailure: blocked}
steps:
  report:
    kind: cmd
    command: {argv: [sh, -ec, 'printf failed > verdict.txt']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
"#;

#[tokio::test]
async fn succeeded_tree_run_can_choose_an_outcome_named_failed() {
    let records = single_workflow(CHOSEN_OUTCOME_WORKFLOW).await;
    let (mut session, offer) = start_without_source(&records, &[]).await;
    let finish = session.finish_tree(&offer, "succeeded").await;
    assert_eq!(finish["payload"]["chosenOutcome"], "failed", "{finish}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_and_teardown_events_report_the_workflow_name_and_chosen_outcome() {
    let records = single_workflow(CHOSEN_OUTCOME_WORKFLOW).await;
    let (mut session, offer) = start_without_source(&records, &[]).await;
    session.finish_tree(&offer, "succeeded").await;
    let run = run_event(&session, &offer);
    assert_eq!(run["um.run.result"], "succeeded", "{run}");
    assert_eq!(run["um.run.chosen_outcome"], "failed", "{run}");
    assert_eq!(run["um.workflow.name"], "chosenOutcome", "{run}");

    let log = fs::read(session.log_path()).unwrap();
    let events: Vec<_> = complete_records(&log)
        .filter(|event| event["um.assignment.id"] == offer["payload"]["assignmentId"])
        .collect();
    let teardown = events
        .iter()
        .find(|event| event["event.name"] == "runner.run.teardown")
        .unwrap_or_else(|| panic!("no teardown record: {events:?}"));
    assert_eq!(teardown["um.workflow.name"], "chosenOutcome", "{teardown}");
    assert_eq!(teardown["um.run.chosen_outcome"], "failed", "{teardown}");
    assert_eq!(teardown["trace_id"], run["trace_id"].as_str().unwrap());
    assert_eq!(teardown["parent_span_id"], run["span_id"].as_str().unwrap());

    let execution = events
        .iter()
        .find(|event| event["event.name"] == "runner.run.execution")
        .unwrap_or_else(|| panic!("no execution record: {events:?}"));
    assert_eq!(
        execution["um.workflow.name"], "chosenOutcome",
        "{execution}"
    );
    assert!(
        execution["um.tree.first_step_wait_ms"].is_i64(),
        "{execution}"
    );
    assert!(
        execution.get("um.run.chosen_outcome").is_none(),
        "{execution}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.get("um.tree.first_step_wait_ms").is_some())
            .count(),
        1,
        "{events:?}"
    );
    drop(session);

    let records = single_workflow(REFUSED_CREATE_WORKFLOW.concat().as_bytes()).await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let (mut session, offer) =
        start_without_source(&records, &[("TREE_RUN_WRITTEN", written.as_os_str())]).await;
    session.finish_tree(&offer, "failed").await;
    let run = run_event(&session, &offer);
    assert!(run.get("um.run.chosen_outcome").is_none(), "{run}");
}

#[tokio::test]
async fn a_tree_without_source_runs_in_an_empty_workspace_without_git_credentials() {
    let records = single_workflow(
        br#"schemaVersion: 1
name: emptyWorkspace
steps:
  inspect:
    kind: cmd
    command: {argv: [sh, -ec, 'test -z "$(ls -A)"; printf empty > note.txt']}
    outputs:
      note: {kind: text, from: path, path: note.txt}
exports:
  note: {ref: outputs.inspect.note}
"#,
    )
    .await;
    let (mut session, offer) = start_without_source(&records, &[]).await;
    let finish = session.finish_tree(&offer, "succeeded").await;
    assert_eq!(
        finish["payload"]["exports"],
        json!([{"name": "note", "size": 5, "text": "empty"}]),
    );
    assert_eq!(records.source_credential_requests(), 0);
}

const WRITE_WITNESS_WORKFLOW: &str = r#"schemaVersion: 1
name: treeWitness
environmentPassthrough: [TREE_RUN_WRITTEN]
steps:
  write:
    kind: cmd
    command: {argv: [sh, -ec, 'printf ran > "$TREE_RUN_WRITTEN"']}
"#;

const REFUSED_CREATE_WORKFLOW: [&str; 2] = [
    WRITE_WITNESS_WORKFLOW,
    "requires:\n  tools: [useful-test-tree-run-tool-that-does-not-exist]\n",
];

#[tokio::test]
async fn a_tree_digest_mismatch_declines_the_assignment_before_running_a_step() {
    let records = single_workflow(WRITE_WITNESS_WORKFLOW.as_bytes()).await;
    let mut offer = records.offer_without_source(WORKFLOW_PATH);
    let spec = &mut offer["payload"]["executionSpec"];
    let mut other = spec["capacity"]["sourceClosureDigest"]["value"]
        .as_str()
        .unwrap()
        .to_owned();
    let first = if other.starts_with('0') { "1" } else { "0" };
    other.replace_range(..1, first);
    spec["workflowTree"]["digest"] = format!("sha256:{other}").into();
    spec["capacity"]["sourceClosureDigest"]["value"] = other.into();

    assert_tree_digest_mismatch_declined(
        &offer,
        records.routes(),
        "workflow_tree_publication",
        "workflow_tree_digest_mismatch",
    )
    .await;
}

#[tokio::test]
async fn a_tree_file_with_the_wrong_bytes_declines_the_assignment_before_running_a_step() {
    let workflow = WRITE_WITNESS_WORKFLOW.as_bytes();
    let other_path = "other.txt";
    let other_bytes = vec![b' '; workflow.len()];
    let records = RunRecordStore::start(&[
        TreeFile {
            path: WORKFLOW_PATH,
            bytes: workflow,
            executable: false,
        },
        TreeFile {
            path: other_path,
            bytes: &other_bytes,
            executable: false,
        },
    ])
    .await;
    let offer = records.offer_without_source(WORKFLOW_PATH);
    let routes = records.routes();

    assert_tree_digest_mismatch_declined(
        &offer,
        move |route, request| {
            let reply = routes(route, request)?;
            if route != b"/v1/runner/workflow-trees/download-capabilities" {
                return Some(reply);
            }
            let RunnerHttpReply::Immediate(response) = reply else {
                panic!("expected the tree download capabilities immediately");
            };
            let (_, body) = split_request(&response).unwrap();
            let mut capability: Value = serde_json::from_slice(body).unwrap();
            let files = capability["files"].as_array_mut().unwrap();
            let other_url = files
                .iter()
                .find(|file| file["path"] == other_path)
                .unwrap()["url"]
                .clone();
            let workflow_file = files
                .iter_mut()
                .find(|file| file["path"] == WORKFLOW_PATH)
                .unwrap();
            // Leave the capability metadata intact and serve a different equal-length blob.
            workflow_file["url"] = other_url;
            Some(source_response("200 OK", capability).into())
        },
        "workflow_tree_download",
        "workflow_tree_file_mismatch",
    )
    .await;
}

async fn assert_tree_digest_mismatch_declined(
    offer: &Value,
    routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
    stage: &str,
    cause: &str,
) {
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let mut session = AssignmentSession::connect(
        None,
        None,
        routes,
        &[("TREE_RUN_WRITTEN", written.as_os_str())],
    )
    .await;
    session
        .offer_and_prepare(offer, time::Duration::minutes(15))
        .await;
    let rejected = session.expect(offer, "assignment_rejected").await;
    assert_eq!(
        rejected["payload"]["decline"],
        json!({
            "type": "execution_spec_invalid",
            "reason": "workflow_source_digest_mismatch",
            "diagnostic": {
                "stage": stage,
                "declineCause": cause,
            },
        }),
    );
    session.flush_observations().await;
    session.assert_never_accepted(offer);
    assert!(!written.exists());
}

#[tokio::test]
async fn a_tree_finish_bounds_the_number_and_size_of_carried_text_exports() {
    let mut workflow = r#"schemaVersion: 1
name: boundedExports
steps:
  write:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%065537d' 0 > oversized.txt
          printf '%065536d' 0 > exact.txt
          printf x > one.txt
          : > empty.txt
    outputs:
      oversized: {kind: text, from: path, path: oversized.txt}
      exact: {kind: text, from: path, path: exact.txt}
      one: {kind: text, from: path, path: one.txt}
      empty: {kind: text, from: path, path: empty.txt}
exports:
  aOversized: {ref: outputs.write.oversized}
  bExact: {ref: outputs.write.exact}
  cExact: {ref: outputs.write.exact}
  dOverTotal: {ref: outputs.write.one}
"#
    .to_owned();
    for number in 0..62 {
        writeln!(workflow, "  e{number:02}: {{ref: outputs.write.empty}}").unwrap();
    }
    let records = single_workflow(workflow.as_bytes()).await;
    let (mut session, offer) = start_without_source(&records, &[]).await;
    let finish = session.finish_tree(&offer, "succeeded").await;
    let exports = finish["payload"]["exports"].as_array().unwrap();
    assert_eq!(exports.len(), 64);
    assert_eq!(exports[0], json!({"name": "aOversized", "size": 65_537}));
    for (entry, name) in exports[1..3].iter().zip(["bExact", "cExact"]) {
        assert_eq!(entry["name"], name);
        assert_eq!(entry["size"], 65_536);
        let text = entry["text"].as_str().unwrap();
        assert_eq!(text.len(), 65_536);
        assert!(text.bytes().all(|byte| byte == b'0'));
    }
    assert_eq!(exports[3], json!({"name": "dOverTotal", "size": 1}));
    for (number, entry) in exports[4..].iter().enumerate() {
        assert_eq!(
            entry,
            &json!({"name": format!("e{number:02}"), "size": 0, "text": ""})
        );
    }
}

#[tokio::test]
async fn a_tree_with_only_a_json_export_finishes_without_exports() {
    let records = RunRecordStore::start(&[
        TreeFile {
            path: WORKFLOW_PATH,
            bytes: br#"schemaVersion: 1
name: jsonExport
steps:
  write:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "{}" > summary.json']}
    outputs:
      summary: {kind: json, from: path, path: summary.json, schema: summary.schema.json}
exports:
  summary: {ref: outputs.write.summary}
"#,
            executable: false,
        },
        TreeFile {
            path: "summary.schema.json",
            bytes: br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
            executable: false,
        },
    ])
    .await;
    let (mut session, offer) = start_without_source(&records, &[]).await;
    let finish = session.finish_tree(&offer, "succeeded").await;
    assert!(finish["payload"].get("exports").is_none(), "{finish}");
}

const HELD_TREE_WORKFLOW: &[u8] = br#"schemaVersion: 1
name: cancellableTree
environmentPassthrough: [TREE_RUN_GATE, TREE_RUN_PID]
steps:
  block:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s\n" "$$" > "$TREE_RUN_PID"; read -r release < "$TREE_RUN_GATE"']}
"#;

async fn start_held_tree(
    records: &RunRecordStore,
    work: &Path,
    environment: &[(&str, &OsStr)],
) -> (AssignmentSession, Value, Pid) {
    let gate = work.join("gate");
    let pid_file = work.join("step-pid");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let mut environment = environment.to_vec();
    environment.extend([
        ("TREE_RUN_GATE", gate.as_os_str()),
        ("TREE_RUN_PID", pid_file.as_os_str()),
    ]);
    let (session, offer) = start_without_source(records, &environment).await;
    let pid = tokio::task::block_in_place(|| wait_for_step_pid(&pid_file));
    assert_eq!(test_kill_process(pid), Ok(()));
    (session, offer, pid)
}

fn wait_for_process_to_disappear(description: &str, pid: Pid) {
    tokio::task::block_in_place(|| {
        let _ = poll_until(
            description,
            || test_kill_process(pid),
            |state| *state == Err(rustix::io::Errno::SRCH),
        );
    });
}

fn wait_for_finalizer_marker(path: &Path) {
    tokio::task::block_in_place(|| {
        poll_until(
            &format!("the finalizer to write {}", path.display()),
            || path.is_file(),
            |seen| *seen,
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gracefully_cancelling_a_tree_run_reaps_its_blocking_step() {
    let records = single_workflow(HELD_TREE_WORKFLOW).await;
    let work = tempfile::tempdir().unwrap();
    let (mut session, offer, pid) = start_held_tree(&records, work.path(), &[]).await;

    session.cancel_gracefully(&offer, 4).await;
    let finish = session.finish_tree(&offer, "cancelled").await;
    assert_eq!(finish["payload"]["outcome"]["reason"], "user_request");
    wait_for_process_to_disappear("cancelled tree step process to disappear", pid);
}

// SC-WFFINALIZE-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_graceful_cancel_lets_a_tree_finalizer_outlive_the_cancellation_grace() {
    let records = RunRecordStore::start(&[
        TreeFile {
            path: WORKFLOW_PATH,
            bytes: br#"schemaVersion: 1
name: parentWithChildCleanup
environmentPassthrough: [TREE_RUN_GATE, TREE_RUN_PID, TREE_FINALIZER_MARKERS]
outcomes: [succeeded, failed]
steps:
  child:
    kind: workflow
    workflow: child.yaml
    on: {succeeded: exit.succeeded, failed: exit.failed}
"#,
            executable: false,
        },
        TreeFile {
            path: "child.yaml",
            bytes: br#"schemaVersion: 1
environmentPassthrough: [TREE_RUN_GATE, TREE_RUN_PID, TREE_FINALIZER_MARKERS]
steps:
  block:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s\n" "$$" > "$TREE_RUN_PID"; read -r release < "$TREE_RUN_GATE"']}
finalizers:
  cleanup:
    kind: cmd
    when: [cancelled]
    command:
      argv:
        - sh
        - -ec
        - |
          trap 'printf "TERM\n" >> "$TREE_FINALIZER_MARKERS/signal"' TERM
          trap 'printf "INT\n" >> "$TREE_FINALIZER_MARKERS/signal"' INT
          : > "$TREE_FINALIZER_MARKERS/start"
          for delay in 1 2 3; do sleep 1; done
          : > "$TREE_FINALIZER_MARKERS/end"
"#,
            executable: false,
        },
    ])
    .await;
    let work = tempfile::tempdir().unwrap();
    let (mut session, offer, _) = start_held_tree(
        &records,
        work.path(),
        &[("TREE_FINALIZER_MARKERS", work.path().as_os_str())],
    )
    .await;

    session.cancel_gracefully(&offer, 4).await;
    wait_for_finalizer_marker(&work.path().join("start"));
    let finish = session.finish_tree(&offer, "cancelled").await;
    assert_eq!(
        finish["payload"]["outcome"]["reason"], "user_request",
        "{finish}"
    );
    assert!(work.path().join("end").is_file(), "{finish}");
    assert!(!work.path().join("signal").exists(), "{finish}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_stops_a_gracefully_cancelled_tree_finalizer_after_the_grace() {
    let records = single_workflow(
        br#"schemaVersion: 1
name: cancellableTreeWithCleanup
environmentPassthrough: [TREE_RUN_GATE, TREE_RUN_PID, TREE_FINALIZER_MARKERS, TREE_FINALIZER_PID]
steps:
  block:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s\n" "$$" > "$TREE_RUN_PID"; read -r release < "$TREE_RUN_GATE"']}
finalizers:
  cleanup:
    kind: cmd
    when: [cancelled]
    command:
      argv:
        - sh
        - -ec
        - |
          printf "%s\n" "$$" > "$TREE_FINALIZER_PID"
          : > "$TREE_FINALIZER_MARKERS/start"
          sleep 2
          : > "$TREE_FINALIZER_MARKERS/past-grace"
          until [ -f "$TREE_FINALIZER_MARKERS/release" ]; do sleep 0.05; done
          : > "$TREE_FINALIZER_MARKERS/end"
"#,
    )
    .await;
    let work = tempfile::tempdir().unwrap();
    let pid_file = work.path().join("finalizer-pid");
    let (mut session, offer, _) = start_held_tree(
        &records,
        work.path(),
        &[
            ("TREE_FINALIZER_MARKERS", work.path().as_os_str()),
            ("TREE_FINALIZER_PID", pid_file.as_os_str()),
        ],
    )
    .await;

    session.cancel_gracefully(&offer, 4).await;
    wait_for_finalizer_marker(&work.path().join("start"));
    let finalizer_pid = tokio::task::block_in_place(|| wait_for_step_pid(&pid_file));
    wait_for_finalizer_marker(&work.path().join("past-grace"));
    session.signal_stop();
    let interrupted = session
        .until(
            "interruption of the assignment during finalization",
            |frame| {
                frame["type"] == "execution_interrupted"
                    && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
            },
        )
        .await;
    assert_eq!(
        interrupted["payload"]["reason"], "graceful_shutdown",
        "{interrupted}"
    );
    assert_eq!(
        interrupted["payload"]["terminalOutcome"]["reason"], "runner_shutdown",
        "{interrupted}"
    );
    let exit = session.wait_for_exit().await;
    assert!(exit.success(), "runner shutdown: {exit}");
    wait_for_process_to_disappear("stopped tree finalizer process to disappear", finalizer_pid);
    fs::write(work.path().join("release"), []).unwrap();
    assert!(!work.path().join("end").exists());
    assert!(
        !session.observed.iter().any(|frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        }),
        "{:?}",
        session.observed
    );
}

#[cfg(target_os = "linux")]
fn workflow_processes() -> HashMap<Pid, (Option<Pid>, bool)> {
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let pid = Pid::from_raw(entry.file_name().to_str()?.parse().ok()?)?;
            let path = entry.path();
            let stat = fs::read_to_string(path.join("stat")).ok()?;
            // After the parenthesized executable name come the state and parent PID.
            let parent = stat.rsplit_once(')')?.1.split_whitespace().nth(1)?;
            let parent = Pid::from_raw(parent.parse().ok()?);
            let creates_workflow = fs::read(path.join("cmdline")).is_ok_and(|args| {
                args.split(|&byte| byte == 0).skip(1).take(3).eq([
                    b"workflow".as_slice(),
                    b"run",
                    b"create",
                ])
            });
            Some((pid, (parent, creates_workflow)))
        })
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn workflow_processes() -> HashMap<Pid, (Option<Pid>, bool)> {
    // A BSD `ps` reads everything after a keyword's `=` as its header, so each column
    // takes its own `-o`.
    let output = std::process::Command::new("ps")
        .args(["-A", "-ww", "-o", "pid=", "-o", "ppid=", "-o", "args="])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = Pid::from_raw(fields.next()?.parse().ok()?)?;
            let parent = Pid::from_raw(fields.next()?.parse().ok()?);
            let creates_workflow = fields.skip(1).take(3).eq(["workflow", "run", "create"]);
            Some((pid, (parent, creates_workflow)))
        })
        .collect()
}

fn tree_create_process(runner_pid: Pid) -> Option<Pid> {
    let processes = workflow_processes();
    processes
        .iter()
        .find_map(|(&pid, &(parent, creates_workflow))| {
            (creates_workflow
                && std::iter::successors(parent, |pid| processes.get(pid)?.0)
                    .take(processes.len())
                    .any(|ancestor| ancestor == runner_pid))
            .then_some(pid)
        })
}

struct StoppedTreeProcess(Option<Pid>);

impl Drop for StoppedTreeProcess {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            // Let the runner's normal cleanup proceed if the stopped child outlives the test.
            let _ = kill_process(pid, Signal::CONT);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tree_process_that_never_accepts_the_cancel_is_killed_at_the_grace() {
    let records = single_workflow(HELD_TREE_WORKFLOW).await;
    let work = tempfile::tempdir().unwrap();
    let (mut session, offer, step_pid) = start_held_tree(&records, work.path(), &[]).await;
    let create_pid =
        tree_create_process(session.runner_pid()).expect("runner's workflow run create");
    kill_process(create_pid, Signal::STOP).unwrap();
    let mut stopped = StoppedTreeProcess(Some(create_pid));

    let sent_at = monotonic_now();
    let terminal = host_scaled_watchdog("cancel to reach a terminal frame", WATCHDOG, async {
        session.cancel_gracefully(&offer, 4).await;
        session
            .until("terminal frame for the stopped workflow", |frame| {
                (frame["type"] == "execution_finished" || frame["type"] == "execution_interrupted")
                    && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
            })
            .await
    })
    .await;
    let elapsed = monotonic_now().duration_since(sent_at);
    let grace = Duration::from_secs(
        offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"]
            .as_u64()
            .unwrap(),
    );
    assert!(
        elapsed >= grace,
        "terminal frame arrived after {elapsed:?}: {terminal}"
    );
    assert_eq!(terminal["type"], "execution_finished", "{terminal}");
    assert_eq!(
        terminal["payload"]["outcome"]["outcome"], "cancelled",
        "{terminal}"
    );
    assert_eq!(
        terminal["payload"]["outcome"]["reason"], "user_request",
        "{terminal}"
    );
    wait_for_process_to_disappear("stopped tree create process to disappear", create_pid);
    stopped.0 = None;
    wait_for_process_to_disappear("stopped tree step process to disappear", step_pid);
}

#[tokio::test]
async fn a_refused_create_finishes_the_attempt_with_the_refusal_code() {
    let records = single_workflow(REFUSED_CREATE_WORKFLOW.concat().as_bytes()).await;
    let work = tempfile::tempdir().unwrap();
    let written = work.path().join("written");
    let (mut session, offer) =
        start_without_source(&records, &[("TREE_RUN_WRITTEN", written.as_os_str())]).await;
    let finish = session.finish_tree(&offer, "failed").await;
    let payload = &finish["payload"];
    assert_eq!(
        payload["outcome"]["primaryIssue"],
        json!({
            "node": {"id": "write", "role": "step"},
            "state": "failed",
            "detail": {"phase": "start", "code": "step_unavailable"},
        }),
    );
    assert_eq!(
        payload["diagnostic"],
        json!({
            "stage": "tree_run_create_refused",
            "declineCause": "required_tool_unavailable",
        }),
    );
    assert!(payload.get("chosenOutcome").is_none(), "{finish}");
    assert!(!written.exists());
}

#[tokio::test]
async fn the_workspace_revision_reaches_a_step_and_the_workflow_revision_does_not() {
    let source = AssignmentFixture::new(false, Source::Available);
    let records = single_workflow(
        br#"schemaVersion: 1
name: sourceRevision
steps:
  inspect:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s\n' "${USEFUL_SOURCE_COMMIT_OID-unset}" "${USEFUL_SOURCE_BRANCH-unset}" \
            "${USEFUL_WORKFLOW_SOURCE_BRANCH-unset}" "${USEFUL_WORKFLOW_SOURCE_COMMIT_OID-unset}" > revision.txt
    outputs:
      revision: {kind: text, from: path, path: revision.txt}
exports:
  revision: {ref: outputs.inspect.revision}
"#,
    ).await;

    for schema in [2, 3] {
        let mut offer = records.offer(WORKFLOW_PATH, &source);
        let spec = &mut offer["payload"]["executionSpec"];
        let commit = spec["primaryWorkspaceSource"]["commitOid"]
            .as_str()
            .unwrap()
            .to_owned();
        let definition_commit = "fedcba9876543210fedcba9876543210fedcba98";
        let expected = if schema == 3 {
            spec["schemaVersion"] = 3.into();
            spec["workflowDefinitionSource"]["commitOid"] = definition_commit.into();
            spec["workspaceBranch"] = "feature/test".into();
            spec["workspaceMembership"] = json!({
                "repositoryConnectionId": spec["primaryWorkspaceSource"]["repositoryConnectionId"],
                "providerKind": "github",
                "providerRepositoryId": "1",
                "objectFormat": "sha1",
                "workspaceCommitOid": commit,
                "witness": {
                    "ref": "refs/heads/feature/test",
                    "tipOid": commit,
                    "relationship": "equal",
                    "observedAt": wire_time(time::Duration::ZERO),
                },
            });
            // Cloud runs omit the workflow definition's revision from their steps.
            format!("{commit}\nfeature/test\nunset\nunset\n")
        } else {
            format!("{commit}\nmain\nunset\nunset\n")
        };
        let mut session = source.connect_answering(records.routes(), &[]).await;
        session.start(&offer).await;
        let finish = session.finish_tree(&offer, "succeeded").await;
        assert_eq!(
            finish["payload"]["exports"][0]["text"], expected,
            "{finish}"
        );
    }
}

#[tokio::test]
async fn a_tree_is_accepted_with_an_empty_binding_map_and_an_ungated_runner_environment() {
    let records = single_workflow(
        br#"schemaVersion: 1
name: definitionBinding
inputs:
  note: {kind: text, optional: true}
bindings:
  verify: {kind: definition}
triggers:
  repair:
    on: {definition: $verify, outcome: broken}
    inputs: {note: event.runId}
steps:
  work:
    kind: cmd
    command: {argv: ['true']}
"#,
    )
    .await;
    let impossible_minimum = OsStr::new("18446744073709551615:/");
    let (mut session, offer) = start_without_source(
        &records,
        &[
            ("USEFUL_RUNNER_DISK_GATE", impossible_minimum),
            ("USEFUL_RUNNER_STEP_FENCE", OsStr::new("relative-fence")),
        ],
    )
    .await;
    assert_eq!(
        offer["payload"]["executionSpec"]["workflowTree"]["bindings"],
        json!({})
    );
    session.finish_tree(&offer, "succeeded").await;
}

#[tokio::test]
async fn linear_resolution_ids_reach_the_outcome_write_and_the_finish_releases_the_claim() {
    let records = single_workflow(
        br#"schemaVersion: 1
name: mirroredTree
bindings:
  done: {kind: linear.state}
inputs:
  ticket: {kind: text, default: AUTO-1}
outcomes: [landed, failed]
outcome: {from: outputs.work.verdict, onFailure: failed}
mirror:
  linear:
    issue: inputs.ticket
    onOutcome:
      landed: {state: $done}
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'printf landed > verdict.txt']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
"#,
    )
    .await;
    let linear = LinearStub::start();
    linear.rename_state("state-done", "Completed");
    let mut offer = records.offer_without_source(WORKFLOW_PATH);
    let tree = &mut offer["payload"]["executionSpec"]["workflowTree"];
    tree["bindings"] = json!({"done": {"kind": "linear.state", "value": "Done"}});
    tree["resolution"] = json!({
        "done": {"kind": "linear.state", "value": "Done", "id": "state-done", "name": "Done"}
    });
    let mut session =
        AssignmentSession::connect_configuring_runner(None, None, records.routes(), |runner| {
            linear.point(runner);
        })
        .await;
    session.start(&offer).await;
    let finish = session.finish_tree(&offer, "succeeded").await;
    assert!(
        linear.bodies().iter().any(|body| {
            body["operationName"] == "UpdateIssueState"
                && body["variables"] == json!({"id": "issue-1", "input": {"stateId": "state-done"}})
        }),
        "{:?}",
        linear.bodies()
    );
    let payload = &finish["payload"];
    assert_eq!(payload["chosenOutcome"], "landed", "{finish}");
    assert_eq!(payload["claimRelease"], true, "{finish}");
    let [write] = payload["mirror"].as_array().unwrap().as_slice() else {
        panic!("expected one outcome state write: {finish}");
    };
    assert_eq!(write["outcome"], "written", "{write}");
    assert_eq!(
        write["action"],
        json!({"kind": "state", "state": "Done", "binding": "done"}),
        "{write}"
    );
}
