use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use serde_json::{Value, json};

use super::assignment::{AssignmentFixture, AssignmentSession, Source};
use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::gateway::RunnerWelcome;
use super::pi_installation::quote;
use super::poll_until;
use super::run_records::{RecordReply, RecordRoute, RunRecordStore, TreeFile};
use super::runner_agent_login::clear_service_credentials;
use super::runner_control::{assignment, assignment_once_answered, overview, socket_path};
use super::runner_control_answers::LARGE_ANSWER_LIMIT;
use super::workflow_run::fixture_path_with_host_tools;

const WORKFLOW: &str = "workflow.yaml";

fn step<'a>(run: &'a Value, name: &str) -> &'a Value {
    run["steps"]
        .as_array()
        .unwrap_or_else(|| panic!("missing steps: {run}"))
        .iter()
        .find(|step| step["id"] == name)
        .unwrap_or_else(|| panic!("missing step {name}: {run}"))
}

fn overview_entry(socket: &Path, offer: &Value) -> Value {
    overview(socket)["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["assignmentId"] == offer["payload"]["assignmentId"])
        .unwrap()
        .clone()
}

fn running_step(id: &str, state: &str, attempt: u64) -> Value {
    json!({"step": id, "state": state, "run": [], "runAttempt": attempt})
}

fn assert_started(step: &Value) {
    let started = step["startedAt"].as_str().unwrap();
    time::OffsetDateTime::parse(started, &time::format_description::well_known::Rfc3339).unwrap();
    assert!(step["durationMilliseconds"].is_u64(), "{step}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tree_assignment_lists_work_in_order_and_reads_the_settled_run() {
    const PARALLEL: usize = 18;
    const BUILD: &str =
        r#"while [ -e "$TREE_VIEW_HOLD" ]; do sleep 0.02; done; printf built > report"#;
    let hold = tempfile::NamedTempFile::new().unwrap();
    let mut steps = serde_json::Map::new();
    steps.insert(
        "prepare".to_owned(),
        json!({"kind": "cmd", "command": {"argv": ["mkdir", "build"]}}),
    );
    for index in 0..PARALLEL {
        let id = format!("work{index:02}");
        let mut step = json!({
            "kind": "cmd", "dependsOn": ["prepare"], "cwd": "build",
            "command": {"argv": ["sh", "-ec", BUILD]}
        });
        if index == 0 {
            step["outputs"] =
                json!({"report": {"kind": "text", "from": "path", "path": "build/report"}});
        } else {
            step["command"]["argv"] = json!([
                "sh",
                "-ec",
                r#"while [ -e "$TREE_VIEW_HOLD" ]; do sleep 0.02; done"#
            ]);
        }
        steps.insert(id, step);
    }
    let definition = json!({
        "schemaVersion": 1, "name": "parallelView",
        "environmentPassthrough": ["TREE_VIEW_HOLD"], "steps": steps,
        "finalizers": {"cleanup": {"kind": "cmd", "command": {"argv": ["true"]}}}
    });
    let source = serde_json::to_vec(&definition).unwrap();
    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: &source,
        executable: false,
    }])
    .await;
    records.answer_record_requests(RecordRoute::Commit, RecordReply::HoldFinalCommit);
    let mut offer = records.offer_without_source(WORKFLOW);
    offer["payload"]["executionSpec"]["executionLimits"]["maximumParallelSteps"] = PARALLEL.into();
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[("TREE_VIEW_HOLD", hold.path().as_os_str())],
    )
    .await;
    session.start(&offer).await;
    let socket = socket_path(session.config_path());
    let expected = (0..16)
        .map(|index| running_step(&format!("work{index:02}"), "running", 1))
        .collect::<Vec<_>>();
    let shown = poll_until(
        "sixteen running steps with two omitted",
        || overview_entry(&socket, &offer),
        |entry| entry["runningSteps"] == json!(expected) && entry["runningStepsOmitted"] == 2,
    );
    assert_eq!(shown["activity"], "working");

    let before = assignment(&socket, &offer, None);
    let run = &before["run"];
    assert_eq!(run["workflowPath"], WORKFLOW, "{run}");
    assert_eq!(run["state"], "running", "{run}");
    assert_eq!(run["attempts"], 1);
    assert_eq!(run["attemptNumber"], 1);
    assert_eq!(run["attemptState"], "running");
    assert!(run.get("stepsOmitted").is_none(), "{run}");
    assert_eq!(step(run, "prepare")["state"], "succeeded");
    let work = step(run, "work00");
    assert_eq!(work["role"], "step");
    assert_eq!(work["needs"], json!(["prepare"]));
    assert_eq!(
        work["command"],
        json!({"argv": ["sh", "-ec", BUILD], "cwd": "build"})
    );
    assert_eq!(work["outputs"], report_output(false));
    assert_started(work);
    assert_eq!(step(run, "cleanup")["role"], "finalizer");
    assert_eq!(step(run, "cleanup")["state"], "pending");

    hold.close().unwrap();
    // Keep the assignment held while the runner reports its exited run record.
    records.wait_for_held_commit().await;
    let after = assignment(&socket, &offer, Some("work00"));
    let run = &after["run"];
    let settled = step(run, "work00");
    assert_eq!(run["state"], "exited");
    assert_eq!(run["attemptState"], "succeeded", "{run}");
    assert_eq!(settled["state"], "succeeded");
    assert_eq!(settled["startedAt"], work["startedAt"]);
    // The stored run has no invocation timing for an ordinary command.
    assert!(settled.get("durationMilliseconds").is_none(), "{settled}");
    assert_eq!(settled["outputs"], report_output(true));
    assert_eq!(step(run, "cleanup")["state"], "succeeded");
    assert!(after["entry"].get("runningSteps").is_none(), "{after}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assignment_reports_steps_that_do_not_fit_in_the_answer() {
    const PADDED_STEPS: usize = 18;
    let hold = tempfile::NamedTempFile::new().unwrap();
    let gate = json!([
        "sh",
        "-ec",
        "while [ -e \"$1\" ]; do sleep 0.02; done",
        "hold",
        hold.path()
    ]);
    let mut source = format!(
        "schemaVersion: 1\nname: boundedView\nsteps:\n  hold:\n    kind: cmd\n    command: {{argv: {gate}}}\n"
    );
    // Single-quoted YAML preserves the backslashes. The JSON answer doubles them
    // and crosses the wire limit with a workflow file that fits the input limit.
    let long_argument = "\\".repeat(30_000);
    let ids: Vec<_> = (0..PADDED_STEPS)
        .map(|index| format!("step{index:02}"))
        .collect();
    for id in &ids {
        writeln!(
            source,
            "  {id}:\n    kind: cmd\n    dependsOn: [hold]\n    command: {{argv: ['true', '{long_argument}']}}"
        )
        .unwrap();
    }
    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: source.as_bytes(),
        executable: false,
    }])
    .await;
    let offer = records.offer_without_source(WORKFLOW);
    let tree_routes = records.routes();
    // The fixture's upload reader accepts small requests. This test only needs
    // tree downloads and the local control response.
    let mut session = AssignmentSession::connect(
        None,
        None,
        move |route, request| {
            if route.starts_with(b"/v1/runner/run-records/") {
                return None;
            }
            tree_routes(route, request)
        },
        &[(
            "USEFUL_TEST_CONTROL_SNAPSHOT_BOUND_MILLISECONDS",
            OsStr::new("20000"),
        )],
    )
    .await;
    session.start(&offer).await;
    let socket = socket_path(session.config_path());
    poll_until(
        "the held command in the overview",
        || overview_entry(&socket, &offer),
        |entry| entry["runningSteps"] == json!([running_step("hold", "running", 1)]),
    );
    let (detail, answer_len) = assignment_once_answered(&socket, &offer);
    let run = &detail["run"];
    let steps = run["steps"].as_array().unwrap();
    assert!(steps.len() > 1, "the answer must show a padded step");
    assert!(
        answer_len <= LARGE_ANSWER_LIMIT,
        "answer is {answer_len} bytes"
    );
    // All padded steps have the same encoded length. One more also adds a comma.
    let step_len = serde_json::to_vec(steps.last().unwrap()).unwrap().len();
    assert!(
        answer_len + step_len + 1 > LARGE_ANSWER_LIMIT,
        "another {step_len}-byte step fits in the {answer_len}-byte answer"
    );
    let shown: Vec<_> = steps
        .iter()
        .map(|step| step["id"].as_str().unwrap())
        .collect();
    let omitted = run["stepsOmitted"].as_u64().unwrap();
    assert!(omitted > 0);
    let expected: Vec<_> = std::iter::once("hold")
        .chain(ids.iter().map(String::as_str))
        .collect();
    assert_eq!(shown.first(), Some(&"hold"));
    assert_eq!(shown, expected[..shown.len()]);
    assert_eq!(shown.len() as u64 + omitted, expected.len() as u64);
    session.cancel_gracefully(&offer, 4).await;
    session.finish_tree(&offer, "cancelled").await;
}

fn report_output(committed: bool) -> Value {
    json!([{"name": "report", "kind": "text", "committed": committed}])
}

fn single_workflow(
    source: &str,
    files: &[(&str, &str)],
    transitions: (u64, u64),
    invocations: u64,
) -> AssignmentFixture {
    let mut fixture = AssignmentFixture::with_workflow_files(source, files);
    let capacity = &mut fixture.offer["payload"]["executionSpec"]["capacity"];
    // AssignmentFixture starts from the one-step capacity vector. These workflows
    // have extra invocations and transitions, but no condition or presentation charge.
    let (general, selected) = transitions;
    capacity["generalMaximumTransitions"] = general.into();
    capacity["selectedMaximumTransitions"] = selected.into();
    capacity["maximumInvocations"] = invocations.into();
    capacity["nativeSessionRetentionBytes"] = (4_194_304 * invocations).into();
    capacity["diagnosticRetentionBytes"] = (8_388_608 * invocations).into();
    capacity["aggregateRetentionBytes"] = (12_582_912 * invocations).into();
    capacity["encodedOutboxBytes"] = (85_458_944 + 262_144 * (selected - 7)).into();
    fixture
}

fn records(log: &Value) -> &[Value] {
    log["records"].as_array().map_or(&[], Vec::as_slice)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_workflow_assignment_returns_recent_step_records_in_observed_order() {
    let work = tempfile::tempdir().unwrap();
    let next = work.path().join("next");
    let held = work.path().join("held");
    let finalizer = work.path().join("finalizer");
    let agent_hold = work.path().join("agent-hold");
    let run_hold = work.path().join("run-hold");
    for path in [&next, &held, &finalizer, &agent_hold, &run_hold] {
        fs::write(path, "").unwrap();
    }
    let command = r#"
printf 'first stdout\n'
while [ -e "$1" ]; do sleep 0.02; done
printf 'middle stderr\n' >&2
while [ -e "$2" ]; do sleep 0.02; done
i=0
while [ "$i" -lt 4096 ]; do
    printf 'old\n'
    i=$((i + 1))
done
printf '%016385d\n' 0
printf 'newest stdout\n'
while [ -e "$3" ]; do sleep 0.02; done
"#;
    let source = json!({
        "schemaVersion": 1,
        "agentProfiles": {"reviewer": {"harness": {
            "kind": "claude_code", "config": {"model": "fixture/review", "effort": "high"}
        }}},
        "steps": {
            "build": {"kind": "cmd", "command": {
                "argv": ["sh", "-ec", command, "build", next, held, run_hold]
            }},
            "review": {"kind": "agent", "dependsOn": ["build"], "agent": {
                "profile": "reviewer", "systemPrompt": "prompt.md",
                "message": {"text": [{"file": "prompt.md"}]}
            }}
        },
        "finalizers": {"cleanup": {"kind": "cmd", "command": {
            "argv": ["sh", "-ec", "while [ -e \"$1\" ]; do sleep 0.02; done", "cleanup", finalizer]
        }}}
    });
    let mut fixture = single_workflow(
        &source.to_string(),
        &[("prompt.md", "review fixture")],
        (21, 18),
        3,
    );
    fixture.offer["payload"]["credentialMode"] = "host".into();
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let wrapper = work.path().join("claude");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nif [ \"$1\" = -p ]; then while [ -e {} ]; do sleep 0.02; done; fi\nexec {} \"$@\"\n",
            quote(agent_hold.to_str().unwrap()),
            quote(claude.path_directory().join("claude").to_str().unwrap()),
        ),
    )
    .unwrap();
    fs::set_permissions(wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    let mut session = AssignmentSession::connect_welcoming(
        Some((fixture.source_project_root(), Source::Available)),
        None,
        |_, _| None,
        |runner| {
            clear_service_credentials(runner);
            runner.env("PATH", fixture_path_with_host_tools(&[work.path()]));
        },
        RunnerWelcome {
            credential_mode: Some("host"),
            ..RunnerWelcome::default()
        },
    )
    .await;
    session.start(&fixture.offer).await;
    let socket = socket_path(session.config_path());
    poll_until(
        "the first stdout record",
        || assignment(&socket, &fixture.offer, Some("build")),
        |detail| {
            records(&detail["log"])
                .iter()
                .any(|record| record["text"] == "first stdout")
        },
    );
    fs::remove_file(next).unwrap();
    let two = poll_until(
        "the stderr record after stdout",
        || assignment(&socket, &fixture.offer, Some("build")),
        |detail| records(&detail["log"]).len() >= 2,
    );
    assert_eq!(
        two["log"],
        json!({"source": "step_records", "step": "build", "records": [
            {"source": "stdout", "text": "first stdout"},
            {"source": "stderr", "text": "middle stderr"}
        ]})
    );
    assert_eq!(
        assignment(&socket, &fixture.offer, Some("missing"))["log"],
        json!({"source": "step_records"})
    );

    fs::remove_file(held).unwrap();
    let bounded = poll_until(
        "the newest record after the live record limit",
        || assignment(&socket, &fixture.offer, Some("build")),
        |detail| {
            records(&detail["log"])
                .last()
                .is_some_and(|record| record["text"] == "newest stdout")
        },
    );
    let log = &bounded["log"];
    let tail = records(log);
    assert_eq!(tail.len(), 4_096);
    assert_eq!(log["omittedRecords"], 5);
    assert_eq!(
        log["omittedBytes"],
        "first stdout".len() + "middle stderr".len() + 3 * "old".len()
    );
    assert_eq!(tail[0], json!({"source": "stdout", "text": "old"}));
    assert_eq!(
        tail[tail.len() - 3..],
        [
            json!({"source": "stdout", "text": "0".repeat(16_384)}),
            json!({"source": "stdout", "text": "0", "continuation": true}),
            json!({"source": "stdout", "text": "newest stdout"})
        ]
    );

    fs::remove_file(run_hold).unwrap();
    poll_until(
        "the agent starting before its harness responds",
        || overview_entry(&socket, &fixture.offer),
        |entry| entry["runningSteps"] == json!([running_step("review", "starting", 1)]),
    );
    fs::remove_file(agent_hold).unwrap();
    let reviewed = poll_until(
        "the assistant record and the held finalizer",
        || assignment(&socket, &fixture.offer, Some("review")),
        |detail| {
            detail["run"]["steps"].as_array().is_some_and(|steps| {
                steps
                    .iter()
                    .any(|step| step["id"] == "cleanup" && step["state"] == "running")
            })
        },
    );
    let built = step(&reviewed["run"], "build");
    assert_eq!(built["state"], "succeeded");
    assert_started(built);
    assert_eq!(
        step(&reviewed["run"], "review")["agent"],
        json!({"profile": "reviewer", "harness": "claude_code", "model": "fixture/review", "effort": "high"})
    );
    let assistant = records(&reviewed["log"])
        .iter()
        .filter(|record| record["source"] == "assistant")
        .collect::<Vec<_>>();
    assert_eq!(
        assistant,
        [&json!({"source": "assistant", "text": "claude response"})]
    );
    fs::remove_file(finalizer).unwrap();
    session.finish(&fixture.offer, "succeeded").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continued_tree_assignment_displays_inherited_outputs_without_running_them() {
    const SOURCE: &[u8] = br#"schemaVersion: 1
name: continuedView
environmentPassthrough: [TREE_VIEW_REPAIRED, TREE_VIEW_HOLD]
steps:
  prepare:
    kind: cmd
    command: {argv: [sh, -ec, 'printf built > report']}
    outputs:
      report: {kind: text, from: path, path: report}
  build:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test -f "$TREE_VIEW_REPAIRED"; while [ -e "$TREE_VIEW_HOLD" ]; do sleep 0.02; done']}
"#;
    let work = tempfile::tempdir().unwrap();
    let repaired = work.path().join("repaired");
    let hold = work.path().join("hold");
    fs::write(&hold, "").unwrap();
    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: SOURCE,
        executable: false,
    }])
    .await;
    let offer = records.offer_without_source(WORKFLOW);
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[
            ("TREE_VIEW_REPAIRED", repaired.as_os_str()),
            ("TREE_VIEW_HOLD", hold.as_os_str()),
        ],
    )
    .await;
    session.start(&offer).await;
    session.finish_tree(&offer, "failed").await;
    let retained = session.expect(&offer, "workspace_retention_report").await;
    assert_eq!(retained["payload"]["state"], "retained", "{retained}");
    let commit = records
        .wait_for_commit("the failed attempt record", |commit| {
            commit.run_state.as_deref() == Some("exited") && commit.outcome == "stored"
        })
        .await;
    session.wait_for_idle().await;

    let first = &offer["payload"];
    let mut continued = records.numbered_offer_without_source(WORKFLOW, 20);
    let next = &mut continued["payload"];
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
        "request": {"fromSteps": ["build"], "definition": "inherited"},
        "reexecutedSteps": ["build"],
        "inheritedSteps": [],
        "priorSettlementSnapshot": null,
    });
    fs::write(repaired, "").unwrap();
    session
        .prepare_numbered(&continued, time::Duration::minutes(15), 21)
        .await;
    session.expect(&continued, "continuation_ready").await;
    session.start_prepared(&continued, 22).await;
    let socket = socket_path(session.config_path());
    poll_until(
        "only the reexecuted step in the continued assignment's running steps",
        || overview_entry(&socket, &continued),
        |entry| entry["runningSteps"] == json!([running_step("build", "running", 2)]),
    );
    let detail = assignment(&socket, &continued, None);
    let run = &detail["run"];
    assert_eq!(run["attemptNumber"], 2);
    assert_eq!(run["attempts"], 2);
    let prepare = step(run, "prepare");
    assert_eq!(prepare["state"], "inherited");
    assert_eq!(prepare["outputs"], report_output(true));
    assert!(prepare.get("startedAt").is_none(), "{prepare}");
    assert!(prepare.get("durationMilliseconds").is_none(), "{prepare}");
    assert_started(step(run, "build"));
    fs::remove_file(hold).unwrap();
    session.finish_tree(&continued, "succeeded").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_workflow_overview_names_a_step_in_recovery_and_during_cancellation() {
    let work = tempfile::tempdir().unwrap();
    let recovery = work.path().join("recovery");
    let cancellation = work.path().join("cancellation");
    fs::write(&recovery, "").unwrap();
    fs::write(&cancellation, "").unwrap();
    let recovered = work.path().join("recovered");
    let interrupted = work.path().join("interrupted");
    let ready = work.path().join("ready");
    let command = r#"
test -e "$1"
trap ': > "$2"; while [ -e "$3" ]; do sleep 0.02; done; exit 0' INT
: > "$4"
while :; do sleep 0.02; done
"#;
    let source = json!({"schemaVersion": 1, "steps": {"task": {
        "kind": "cmd",
        "command": {"argv": ["sh", "-ec", command, "task", recovered, interrupted, cancellation, ready]},
        "recovery": {"retries": 1, "handler": {
            "kind": "cmd",
            "command": {"argv": [
                "sh", "-ec", r#"while [ -e "$1" ]; do sleep 0.02; done
: > "$2"
printf '%s' '{"schemaVersion":1,"decision":"recheck","summary":"Repaired","reason":"Retry can now start."}' > "$USEFUL_RECOVERY_RESULT""#,
                "recovery", recovery, recovered
            ]}
        }}
    }}});
    let mut fixture = single_workflow(&source.to_string(), &[], (13, 12), 3);
    fixture.offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"] =
        30.into();
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    let socket = socket_path(session.config_path());
    poll_until(
        "the held recovery handler in overview",
        || overview_entry(&socket, &fixture.offer),
        |entry| entry["runningSteps"] == json!([running_step("task", "recovering", 1)]),
    );
    fs::remove_file(recovery).unwrap();
    poll_until(
        "the retried command's interrupt trap",
        || ready.exists(),
        |ready| *ready,
    );
    session.cancel_gracefully(&fixture.offer, 4).await;
    poll_until(
        "the command to handle the interrupt",
        || interrupted.exists(),
        |ready| *ready,
    );
    let shown = overview_entry(&socket, &fixture.offer);
    assert_eq!(
        shown["runningSteps"],
        json!([running_step("task", "cancelling", 1)])
    );
    fs::remove_file(cancellation).unwrap();
    session.finish(&fixture.offer, "cancelled").await;
}
