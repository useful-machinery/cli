use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::process::{Pid, test_kill_process};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use useful_test_support::watchdog::host_scaled_duration;

use super::assignment::{
    AssignmentSession, complete_records, effect, release_step_gate, runner_status,
    wait_for_step_pid, wire_time,
};
use super::gateway::RunnerWelcome;
use super::monotonic_now;
use super::run_records::{RecordReply, RecordRoute, RunRecordStore, TreeFile};
use super::runner_prune::{assert_pruned, backdate, kept_assignment, kept_boot, prune};
use super::runner_serve_loop::answer_upgrade;
use super::runner_tree_wait::{
    ANSWER_CONTROL, QUESTIONS_SCHEMA, QUESTIONS_WORKFLOW, control_from_fixture, control_wait,
    send_control, wait_for_wait,
};
use super::runner_work_root::OWNER;

const ROOT: &str = "workflow.yaml";
const RELEASE_WORKFLOW: &[u8] = br#"schemaVersion: 1
name: releaseWait
environmentPassthrough: [TREE_HANDOVER_CALLS]
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on:
      succeeded:
        wait: external
        runner: release
        then: finish
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'}
      failed: exit.failed
  finish:
    kind: workflow
    workflow: finish.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#;
const PREPARE_WORKFLOW: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  work:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo prepare >> "$TREE_HANDOVER_CALLS"']}
"#;
const FINISH_WORKFLOW: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  work:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'test -z "$(ls -A)" && pwd > "$TREE_HANDOVER_CALLS.workspace" && echo finish >> "$TREE_HANDOVER_CALLS"']}
"#;
const CONTINUATION_OFFER: &str = include_str!(
    "../fixtures/runner-protocol/v1/valid/cloud-assignment-offer-tree-continuation.json"
);
const HANDOVER_OFFER: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-offer-handover.json");
const WAIT_EVENT: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-wait-event.json");
const UPLOAD_ISSUED: &str = include_str!("../fixtures/run-records/v1/upload-issued-request.json");
const COMMIT_STORED: &str = include_str!("../fixtures/run-records/v1/commit-stored-request.json");
const DOWNLOAD_MANIFEST: &str =
    include_str!("../fixtures/run-records/v1/download-manifest-request.json");
const DOWNLOAD_ISSUED: &str =
    include_str!("../fixtures/run-records/v1/download-issued-request.json");
const DOWNLOAD_REFUSED: &str =
    include_str!("../fixtures/run-records/v1/download-refused-response.json");

struct ReleaseFixture {
    records: RunRecordStore,
    offer: Value,
    calls: PathBuf,
    _files: tempfile::TempDir,
}

impl ReleaseFixture {
    async fn new() -> Self {
        Self::with_workflow(RELEASE_WORKFLOW).await
    }

    async fn holding_wait() -> Self {
        let workflow = std::str::from_utf8(RELEASE_WORKFLOW)
            .unwrap()
            .replace("        runner: release\n", "");
        Self::with_workflow(workflow.as_bytes()).await
    }

    async fn with_workflow(workflow: &[u8]) -> Self {
        Self::with_files(workflow, PREPARE_WORKFLOW, FINISH_WORKFLOW).await
    }

    async fn single_workflow(workflow: &[u8]) -> Self {
        Self::from_files(&[(ROOT, workflow)]).await
    }

    async fn with_files(workflow: &[u8], prepare: &[u8], finish: &[u8]) -> Self {
        Self::from_files(&[
            (ROOT, workflow),
            ("prepare.yaml", prepare),
            ("finish.yaml", finish),
        ])
        .await
    }

    async fn from_files(files: &[(&str, &[u8])]) -> Self {
        let files: Vec<_> = files
            .iter()
            .map(|(path, bytes)| TreeFile {
                path,
                bytes,
                executable: false,
            })
            .collect();
        let records = RunRecordStore::start(&files).await;
        let offer = records.offer_without_source(ROOT);
        let scratch = tempfile::tempdir().unwrap();
        Self {
            records,
            offer,
            calls: scratch.path().join("calls"),
            _files: scratch,
        }
    }

    async fn connect(&self) -> AssignmentSession {
        AssignmentSession::connect(
            None,
            None,
            self.records.routes(),
            &[("TREE_HANDOVER_CALLS", self.calls.as_os_str())],
        )
        .await
    }

    fn calls(&self) -> String {
        fs::read_to_string(&self.calls).unwrap()
    }
}

pub(super) struct ReleasedRun {
    pub(super) workspace: PathBuf,
    pub(super) record: Value,
    pub(super) wait: Value,
}

async fn wait_at_external_event(session: &mut AssignmentSession, offer: &Value) -> Value {
    wait_for_wait(session, offer, "external").await
}

pub(super) async fn released_run(
    session: &mut AssignmentSession,
    offer: &Value,
    records: &RunRecordStore,
    kind: &str,
) -> ReleasedRun {
    let wait = wait_for_wait(session, offer, kind).await;
    let stored = || {
        records.find_commit(|commit| {
            commit.request["attemptId"] == offer["payload"]["attemptId"]
                && commit.outcome == "stored"
                && commit.run_state.as_deref() == Some("waiting")
        })
    };
    let released = session
        .expect_matching(offer, "execution_released", |frame| {
            assert!(
                stored().is_some(),
                "execution released before the record broker stored the waiting run: {frame}"
            );
            true
        })
        .await;
    let commit = stored().unwrap();
    assert_eq!(commit.request["bootId"], released["bootId"], "{released}");
    assert_eq!(
        released["payload"]["attemptId"], offer["payload"]["attemptId"],
        "{released}"
    );
    let retained = session.expect(offer, "workspace_retention_report").await;
    assert!(released["sequence"].as_u64() < retained["sequence"].as_u64());
    assert_eq!(retained["payload"]["state"], "retained", "{retained}");
    assert_eq!(
        retained["payload"]["attemptId"], offer["payload"]["attemptId"],
        "{retained}"
    );
    let workspace = PathBuf::from(retained["payload"]["executionRoot"].as_str().unwrap());
    assert!(workspace.is_dir(), "{retained}");
    let authority = fs::read_to_string(
        workspace
            .parent()
            .unwrap()
            .join(".useful-runner-serve-attempt-v1"),
    )
    .unwrap();
    assert!(authority.lines().any(|line| line == "disposition=released"));
    ReleasedRun {
        workspace,
        record: commit.request,
        wait,
    }
}

pub(super) fn assignment_numbered(offer: &Value, number: u64) -> Value {
    let mut offer = offer.clone();
    offer["messageId"] = format!("cmsg_{number:026}").into();
    let payload = &mut offer["payload"];
    payload["effectId"] = format!("eff_{number:026}").into();
    payload["assignmentId"] = format!("asn_{number:026}").into();
    payload["attemptId"] = format!("atm_{number:026}").into();
    payload["executionSpec"]["executionSpecId"] = format!("xsp_{number:026}").into();
    offer
}

pub(super) fn make_directories_removable(directory: &Path) {
    // The test removes a retained run, including the sealed definition copy.
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            make_directories_removable(&entry.path());
        }
    }
}

pub(super) fn continuation_offer(prior: &Value, released: &ReleasedRun, number: u64) -> Value {
    continuation_from(prior, &released.workspace, &released.record, number, &[])
}

fn continuation_from(
    prior: &Value,
    workspace: &Path,
    record: &Value,
    number: u64,
    steps: &[&str],
) -> Value {
    let fixture: Value = serde_json::from_str(CONTINUATION_OFFER).unwrap();
    let mut continuation = fixture["payload"]["continuation"].clone();
    let earlier = &prior["payload"];
    let spec = &earlier["executionSpec"];
    continuation["priorAssignmentId"] = earlier["assignmentId"].clone();
    continuation["priorAttemptId"] = earlier["attemptId"].clone();
    continuation["requiredRunnerBootId"] = record["bootId"].clone();
    continuation["executionRoot"] = workspace.to_str().unwrap().into();
    continuation
        .as_object_mut()
        .unwrap()
        .remove("definitionSource");
    continuation["effectiveCapacity"] = spec["capacity"].clone();
    continuation["priorManifestDigest"]["value"] = record["manifest"]["sha256"].clone();
    continuation["request"]["fromSteps"] = json!(steps);
    continuation["reexecutedSteps"] = json!(steps);
    let mut next = assignment_numbered(prior, number);
    next["payload"]["attemptNumber"] = (earlier["attemptNumber"].as_u64().unwrap() + 1).into();
    let payload = next["payload"].as_object_mut().unwrap();
    payload.remove("handover");
    payload.insert("continuation".into(), continuation);
    next
}

async fn apply_wait_event(session: &mut AssignmentSession, offer: &Value, wait: &Value) {
    apply_wait_event_numbered(session, offer, wait, 40).await;
}

pub(super) async fn apply_wait_event_numbered(
    session: &mut AssignmentSession,
    offer: &Value,
    wait: &Value,
    number: u64,
) {
    let fixture: Value = serde_json::from_str(WAIT_EVENT).unwrap();
    let mut event = fixture["payload"]["event"].clone();
    event["delivery"] = format!("rwe_{number:026}").into();
    event["wait"] = format!("external@{}", wait["since"].as_str().unwrap()).into();
    event["at"] = wire_time(time::Duration::ZERO).into();
    let frame = effect(offer, "run_wait_event", number, json!({"event": event}));
    session.socket.send_frame(&frame).await;
    let applied = session.expect(offer, "run_wait_event_applied").await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["delivery"], event["delivery"],
        "{applied}"
    );
}

async fn finish_landed(session: &mut AssignmentSession, offer: &Value) -> Value {
    let finished = session.finish_tree(offer, "succeeded").await;
    assert_eq!(finished["payload"]["chosenOutcome"], "landed", "{finished}");
    session.wait_for_idle().await;
    session.flush_observations().await;
    assert_eq!(
        session
            .observed
            .iter()
            .filter(|frame| {
                frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                    && frame["type"] == "execution_finished"
            })
            .count(),
        1,
        "{:?}",
        session.observed
    );
    finished
}

/// Cloud ended the assignment while the runner was away, so the reconnect answers stop.
async fn stop_on_reconnect(session: &mut AssignmentSession) {
    session.reconnect_answering("stop").await;
}

pub(super) fn terminal_for(offer: &Value, frame: &Value) -> bool {
    frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        && matches!(
            frame["type"].as_str(),
            Some(
                "assignment_interrupted"
                    | "execution_finished"
                    | "execution_interrupted"
                    | "execution_released"
                    | "execution_aborted"
            )
        )
}

async fn start_blocking_tree(
    gate: &Path,
    pid_file: PathBuf,
) -> (RunRecordStore, Value, AssignmentSession, Pid) {
    nix::unistd::mkfifo(gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let records = RunRecordStore::start(&[TreeFile {
        path: ROOT,
        bytes: br#"schemaVersion: 1
name: blockingTree
environmentPassthrough: [TREE_HANDOVER_PID, TREE_HANDOVER_GATE]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'echo "$$" > "$TREE_HANDOVER_PID"; read -r release < "$TREE_HANDOVER_GATE"']}
"#,
        executable: false,
    }])
    .await;
    let offer = records.offer_without_source(ROOT);
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[
            ("TREE_HANDOVER_PID", pid_file.as_os_str()),
            ("TREE_HANDOVER_GATE", gate.as_os_str()),
        ],
    )
    .await;
    session.start(&offer).await;
    let pid = tokio::task::spawn_blocking(move || wait_for_step_pid(&pid_file))
        .await
        .unwrap();
    assert_eq!(test_kill_process(pid), Ok(()));
    (records, offer, session, pid)
}

#[tokio::test]
async fn a_stop_answer_kills_a_blocking_tree_step_without_finishing() {
    let temporary = tempfile::tempdir().unwrap();
    let (_records, offer, mut session, pid) =
        start_blocking_tree(&temporary.path().join("gate"), temporary.path().join("pid")).await;

    stop_on_reconnect(&mut session).await;
    session.wait_for_idle().await;
    session.flush_observations().await;
    assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
    assert!(
        session
            .observed
            .iter()
            .all(|frame| !terminal_for(&offer, frame)),
        "{:?}",
        session.observed
    );
}

#[tokio::test]
async fn a_tree_run_that_ends_during_a_cloud_outage_holds_its_finish_until_its_final_record_is_stored()
 {
    let temporary = tempfile::tempdir().unwrap();
    let gate = temporary.path().join("gate");
    let (records, offer, mut session, pid) =
        start_blocking_tree(&gate, temporary.path().join("pid")).await;

    records.close_record_requests(RecordRoute::Commit, usize::MAX);
    session.stop_serving_http().await;
    session.socket.send(Message::Close(None)).await.unwrap();
    for _ in 0..2 {
        let stream = session.accept_upgrade().await;
        answer_upgrade(
            stream,
            "503 Service Unavailable",
            &session.socket.authorization,
        )
        .await;
    }
    tokio::task::spawn_blocking(move || {
        release_step_gate(&gate);
        let _ = super::poll_until(
            "tree step process to exit",
            || test_kill_process(pid),
            |state| *state == Err(rustix::io::Errno::SRCH),
        );
    })
    .await
    .unwrap();

    session.resume_serving_http();
    records
        .wait_for_closed_record_requests(RecordRoute::Commit, 1)
        .await;
    session.stop_serving_http().await;
    session.accept_reconnect_answering("continue").await;
    assert_eq!(
        session.hello["payload"]["heldAssignments"],
        json!([{"assignmentId": offer["payload"]["assignmentId"], "state": "running"}]),
    );
    session.flush_observations().await;
    assert!(
        session
            .observed
            .iter()
            .all(|frame| !terminal_for(&offer, frame)),
        "{:?}",
        session.observed
    );

    records.resume_record_requests(RecordRoute::Commit);
    session.finish_tree(&offer, "succeeded").await;
    records
        .wait_for_commit("the final record", |commit| {
            commit.outcome == "stored" && commit.run_state.as_deref() == Some("exited")
        })
        .await;
}

#[tokio::test]
async fn stores_a_waiting_record_before_releasing_and_takes_another_offer() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let first = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    assert_eq!(first.wait["release"], json!({"resumesFrom": "finish"}));

    let mut next = assignment_numbered(&fixture.offer, 20);
    let run = "run_00000000000000000000000020";
    next["payload"]["runId"] = run.into();
    next["payload"]["executionSpec"]["workflowTree"]["runUrl"] =
        format!("https://usefulmachinery.com/acme/runs/{run}").into();
    session.start_numbered(&next, 21).await;
    let second = released_run(&mut session, &next, &fixture.records, "external").await;
    assert_eq!(fixture.calls(), "prepare\nprepare\n");
    for released in [first, second] {
        let directory = released.workspace.parent().unwrap();
        make_directories_removable(directory);
        fs::remove_dir_all(directory).unwrap();
    }
}

#[tokio::test]
async fn keeps_waiting_when_the_record_store_does_not_store_the_waiting_commit() {
    let fixture = ReleaseFixture::new().await;
    fixture.records.supersede_waiting_commits();
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let wait = wait_at_external_event(&mut session, &fixture.offer).await;
    fixture
        .records
        .wait_for_commit("the waiting commit to be superseded", |commit| {
            commit.request["attemptId"] == fixture.offer["payload"]["attemptId"]
                && commit.run_state.as_deref() == Some("waiting")
                && commit.outcome == "superseded"
        })
        .await;
    assert!(
        fixture
            .records
            .find_commit(|commit| {
                commit.run_state.as_deref() == Some("waiting") && commit.outcome == "stored"
            })
            .is_none()
    );
    assert_eq!(fixture.calls(), "prepare\n");

    apply_wait_event(&mut session, &fixture.offer, &wait).await;
    let finished = finish_landed(&mut session, &fixture.offer).await;
    assert!(
        !session
            .observed
            .iter()
            .any(|frame| frame["type"] == "execution_released"),
        "{:?}",
        session.observed
    );
    assert!(
        session.observed.iter().any(|frame| {
            frame["type"] == "workspace_retention_report"
                && frame["payload"]["attemptId"] == fixture.offer["payload"]["attemptId"]
                && frame["payload"]["state"] == "retained"
                && frame["sequence"].as_u64() > finished["sequence"].as_u64()
        }),
        "missing retained workspace report after {finished}: {:?}",
        session.observed
    );
    assert_eq!(fixture.calls(), "prepare\nfinish\n");
}

#[tokio::test]
async fn acknowledges_continuation_ready_and_resumes_the_released_wait_once() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    resume_retained_wait(&fixture, &mut session, &released).await;
}

#[tokio::test]
async fn a_continued_tree_records_only_the_steps_its_own_assignment_settled() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    let next = resume_retained_wait(&fixture, &mut session, &released).await;
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    let log = fs::read(session.log_path()).unwrap();
    let records: Vec<_> = complete_records(&log).collect();
    for (offer, expected_steps) in [
        (
            &fixture.offer,
            [("prepare", 0, None), ("work", 1, Some("prepare.1"))],
        ),
        (&next, [("finish", 0, None), ("work", 1, Some("finish.1"))]),
    ] {
        let assignment = &offer["payload"]["assignmentId"];
        let assignment_records = records
            .iter()
            .filter(|record| &record["um.assignment.id"] == assignment);
        let run = assignment_records
            .clone()
            .find(|record| record["event.name"] == "runner.run")
            .unwrap_or_else(|| panic!("missing runner.run for assignment {assignment}"));
        let span_id = run["span_id"].as_str().unwrap();
        let mut steps: Vec<_> = assignment_records
            .filter(|record| record["event.name"] == "runner.tree_step")
            .map(|record| {
                assert_eq!(record["parent_span_id"], span_id, "{record}");
                (
                    record["um.step.id"].as_str().unwrap(),
                    record["um.tree.run_depth"].as_u64().unwrap(),
                    record
                        .get("um.tree.run_path")
                        .map(|path| path.as_str().unwrap()),
                )
            })
            .collect();
        steps.sort_unstable();
        assert_eq!(steps, expected_steps, "assignment {assignment}");
    }
}

#[tokio::test]
async fn a_claimed_continuation_workspace_survives_the_kept_run_pass() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    let boot = kept_boot(&session.work_root(), 70);
    let other = kept_assignment(&boot, 70, 70, None, 0);
    session.restart().await;

    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    let directory = released.workspace.parent().unwrap();
    let data = released.workspace.join("retained-output");
    fs::write(&data, b"retained work").unwrap();

    let next = continuation_offer(&fixture.offer, &released, 20);
    start_continuation(&mut session, &next, 21).await;
    let wait = wait_at_external_event(&mut session, &next).await;
    assert_eq!(wait["since"], released.wait["since"]);
    let claim = directory.join(".useful-runner-serve-claim-v1");
    let claimant = next["payload"]["assignmentId"].as_str().unwrap();
    assert_eq!(fs::read_to_string(&claim).unwrap(), claimant);

    backdate(directory, 22);
    backdate(&other, 22);
    let report = prune(session.config_path(), &["--yes", "--json"]);
    assert_eq!(report["pruned"]["complete"], true, "{report}");
    assert!(!other.exists(), "{report}");
    assert_pruned(&session.log_path(), &other, "age");
    assert!(directory.join(OWNER).is_file());
    assert_eq!(fs::read_to_string(&claim).unwrap(), claimant);
    assert_eq!(fs::read(&data).unwrap(), b"retained work");

    apply_wait_event(&mut session, &next, &wait).await;
    finish_landed(&mut session, &next).await;
}

async fn resume_retained_wait(
    fixture: &ReleaseFixture,
    session: &mut AssignmentSession,
    released: &ReleasedRun,
) -> Value {
    let next = continuation_offer(&fixture.offer, released, 20);

    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    let ready = session
        .until_before_ack("continuation_ready", |frame| {
            if frame["payload"]["assignmentId"] != next["payload"]["assignmentId"] {
                return false;
            }
            assert_ne!(frame["type"], "assignment_rejected", "{frame}");
            frame["type"] == "continuation_ready"
        })
        .await;
    assert_eq!(ready["bootId"], released.record["bootId"], "{ready}");
    assert_eq!(ready["payload"]["attemptId"], next["payload"]["attemptId"]);
    session.flush_observations().await;
    session.assert_never_accepted(&next);
    assert_eq!(fixture.calls(), "prepare\n");
    session.socket.acknowledge(&ready).await.unwrap();

    session.start_prepared(&next, 22).await;
    let wait = wait_at_external_event(session, &next).await;
    assert_eq!(wait["since"], released.wait["since"]);
    apply_wait_event(session, &next, &wait).await;
    finish_landed(session, &next).await;
    assert_eq!(fixture.calls(), "prepare\nfinish\n");
    next
}

#[tokio::test]
async fn declines_continuation_from_another_boot_or_a_missing_retained_directory() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    let mut wrong_boot = continuation_offer(&fixture.offer, &released, 20);
    wrong_boot["payload"]["continuation"]["requiredRunnerBootId"] =
        "rbt_01k0z6r1w8f4jy2m7q9v3x5zzz".into();
    assert_ne!(
        wrong_boot["payload"]["continuation"]["requiredRunnerBootId"],
        released.record["bootId"]
    );
    assert_continuation_declined(
        &mut session,
        &wrong_boot,
        21,
        "execution_environment_unavailable",
    )
    .await;
    assert_eq!(fixture.calls(), "prepare\n");

    let directory = released.workspace.parent().unwrap();
    make_directories_removable(directory);
    fs::remove_dir_all(directory).unwrap();
    let missing = continuation_offer(&fixture.offer, &released, 30);
    assert_continuation_declined(&mut session, &missing, 31, "retained_workspace_unavailable")
        .await;
    assert!(!directory.exists(), "{directory:?} was recreated");
    assert_eq!(fixture.calls(), "prepare\n");
}

async fn assert_continuation_declined(
    session: &mut AssignmentSession,
    offer: &Value,
    prepare_effect: u64,
    reason: &str,
) {
    prepare_continuation_declined(session, offer, prepare_effect, reason).await;
    assert!(!session.observed.iter().any(|frame| {
        frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
            && frame["type"] == "continuation_ready"
    }));
}

async fn prepare_continuation_declined(
    session: &mut AssignmentSession,
    offer: &Value,
    prepare_effect: u64,
    reason: &str,
) -> Value {
    session
        .prepare_numbered(offer, time::Duration::minutes(15), prepare_effect)
        .await;
    let declined = session.expect(offer, "assignment_rejected").await;
    assert_eq!(declined["payload"]["decline"]["type"], "runner_unable");
    assert_eq!(
        declined["payload"]["decline"]["reason"], reason,
        "{declined}"
    );
    session.wait_for_idle().await;
    session.flush_observations().await;
    session.assert_never_accepted(offer);
    declined
}

fn handover_offer(prior: &Value, released: &ReleasedRun) -> Value {
    handover_from(prior, &released.record, 20, &["finish"])
}

pub(super) fn handover_from(prior: &Value, record: &Value, number: u64, steps: &[&str]) -> Value {
    let fixture: Value = serde_json::from_str(HANDOVER_OFFER).unwrap();
    let mut handover = fixture["payload"]["handover"].clone();
    let earlier = &prior["payload"];
    handover["priorAttemptId"] = earlier["attemptId"].clone();
    handover.as_object_mut().unwrap().remove("definitionSource");
    handover["effectiveCapacity"] = earlier["executionSpec"]["capacity"].clone();
    handover["priorManifestDigest"]["value"] = record["manifest"]["sha256"].clone();
    handover["request"]["fromSteps"] = json!(steps);
    handover["reexecutedSteps"] = json!(steps);
    let mut offer = assignment_numbered(prior, number);
    offer["payload"]["attemptNumber"] = (earlier["attemptNumber"].as_u64().unwrap() + 1).into();
    offer["payload"]["handover"] = handover;
    offer
}

fn assert_request_members(actual: &Value, fixture: &str) {
    fn compare(actual: &Value, expected: &Value) {
        match expected {
            Value::Object(object) => {
                assert_eq!(
                    actual.as_object().unwrap().keys().collect::<Vec<_>>(),
                    object.keys().collect::<Vec<_>>(),
                    "{actual} differs from {expected}"
                );
                for (name, value) in object {
                    compare(&actual[name], value);
                }
            }
            Value::Array(array) => {
                let actual = actual.as_array().unwrap();
                assert_eq!(actual.is_empty(), array.is_empty());
                if let Some(example) = array.first() {
                    for element in actual {
                        compare(element, example);
                    }
                }
            }
            _ => assert_eq!(
                std::mem::discriminant(actual),
                std::mem::discriminant(expected)
            ),
        }
    }

    compare(actual, &serde_json::from_str(fixture).unwrap());
}

#[tokio::test]
async fn hands_a_stored_wait_to_a_restarted_runner() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    let next = handover_offer(&fixture.offer, &released);
    fixture.records.authorize_restore(&next, &released.record);

    session.restart().await;
    let prior_directory = released.workspace.parent().unwrap();
    if prior_directory.exists() {
        make_directories_removable(prior_directory);
        fs::remove_dir_all(prior_directory).unwrap();
    }
    assert_eq!(fixture.calls(), "prepare\n");
    session.start_numbered(&next, 21).await;
    let finished = finish_landed(&mut session, &next).await;
    assert_ne!(finished["bootId"], released.record["bootId"]);
    assert_eq!(fixture.calls(), "prepare\nfinish\n");
    let workspace = fs::read_to_string(fixture.calls.with_extension("workspace")).unwrap();
    let replacement = session
        .work_root()
        .join(finished["bootId"].as_str().unwrap())
        .join(next["payload"]["assignmentId"].as_str().unwrap());
    assert!(
        Path::new(workspace.trim()).starts_with(&replacement),
        "{workspace}"
    );

    for (route, example) in [
        (RecordRoute::Upload, UPLOAD_ISSUED),
        (RecordRoute::Commit, COMMIT_STORED),
    ] {
        let requests = fixture.records.record_requests(route);
        assert!(!requests.is_empty(), "{route:?}");
        for request in requests {
            assert_request_members(&request, example);
        }
    }
    let downloads = fixture.records.record_requests(RecordRoute::Download);
    assert!(downloads.len() > 1, "{downloads:?}");
    assert_request_members(&downloads[0], DOWNLOAD_MANIFEST);
    for request in &downloads[1..] {
        assert_request_members(request, DOWNLOAD_ISSUED);
        assert!(request["files"].as_array().unwrap().len() <= 100);
    }
    for request in downloads {
        assert_eq!(request["bootId"], finished["bootId"]);
        assert_eq!(request["assignmentId"], next["payload"]["assignmentId"]);
        assert_eq!(request["attemptId"], next["payload"]["attemptId"]);
    }
}

#[tokio::test]
async fn refused_record_download_leaves_the_replacement_without_a_run() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    let stored = fixture.records.commits();
    let manifest = fixture.records.stored_manifest(&released.record);
    let next = handover_offer(&fixture.offer, &released);
    fixture.records.authorize_restore(&next, &released.record);
    fixture.records.answer_record_requests(
        RecordRoute::Download,
        RecordReply::Refused(DOWNLOAD_REFUSED),
    );

    session.restart().await;
    session.start_numbered(&next, 21).await;
    let finished = session
        .until_before_ack("handover restore failure", |frame| {
            frame["payload"]["assignmentId"] == next["payload"]["assignmentId"]
                && frame["type"] == "execution_finished"
        })
        .await;
    assert_ne!(finished["bootId"], released.record["bootId"]);
    assert_eq!(
        finished["payload"]["outcome"]["outcome"], "failed",
        "{finished}"
    );
    assert_eq!(
        finished["payload"]["diagnostic"],
        json!({
            "stage": "tree_run_handover_record_unavailable",
            "declineCause": "record_gone",
        })
    );
    let home = session
        .work_root()
        .join(finished["bootId"].as_str().unwrap())
        .join(next["payload"]["assignmentId"].as_str().unwrap())
        .join("private/home");
    assert!(home.is_dir(), "{home:?}");
    assert!(!home.join("workflows").exists(), "{home:?}");
    assert!(!home.join("runs").exists(), "{home:?}");
    session.socket.acknowledge(&finished).await.unwrap();
    session.wait_for_idle().await;
    assert_eq!(fixture.calls(), "prepare\n");
    assert_eq!(fixture.records.commits(), stored);
    assert_eq!(fixture.records.stored_manifest(&released.record), manifest);
    let downloads = fixture.records.record_requests(RecordRoute::Download);
    assert_eq!(downloads.len(), 1, "{downloads:?}");
    assert_request_members(&downloads[0], DOWNLOAD_MANIFEST);
}

#[tokio::test]
async fn record_refusal_fixtures_stop_delivery_but_the_workflow_finishes() {
    for (route, request, refusal) in [
        (
            RecordRoute::Upload,
            include_str!("../fixtures/run-records/v1/upload-refused-request.json"),
            include_str!("../fixtures/run-records/v1/upload-refused-response.json"),
        ),
        (
            RecordRoute::Commit,
            include_str!("../fixtures/run-records/v1/commit-limit-exceeded-request.json"),
            include_str!("../fixtures/run-records/v1/commit-limit-exceeded-response.json"),
        ),
        (
            RecordRoute::Commit,
            include_str!("../fixtures/run-records/v1/commit-manifest-invalid-request.json"),
            include_str!("../fixtures/run-records/v1/commit-manifest-invalid-response.json"),
        ),
        (
            RecordRoute::Commit,
            include_str!("../fixtures/run-records/v1/commit-sequence-reused-request.json"),
            include_str!("../fixtures/run-records/v1/commit-sequence-reused-response.json"),
        ),
    ] {
        let fixture = ReleaseFixture::holding_wait().await;
        fixture
            .records
            .answer_record_requests(route, RecordReply::Refused(refusal));
        let mut session = fixture.connect().await;
        session.start(&fixture.offer).await;
        let wait = wait_at_external_event(&mut session, &fixture.offer).await;
        fixture.records.wait_for_record_request(route).await;
        apply_wait_event(&mut session, &fixture.offer, &wait).await;
        finish_landed(&mut session, &fixture.offer).await;

        let requests = fixture.records.record_requests(route);
        assert_eq!(requests.len(), 1, "{refusal}: {requests:?}");
        assert_request_members(&requests[0], request);
        assert!(fixture.records.commits().is_empty(), "{refusal}");
        assert_eq!(fixture.calls(), "prepare\nfinish\n", "{refusal}");
    }
}

#[tokio::test]
async fn record_commits_follow_progress_and_a_missing_route_does_not_hold_the_finish() {
    for missing in [false, true] {
        let fixture = ReleaseFixture::holding_wait().await;
        let mut session = fixture.connect().await;
        session.start(&fixture.offer).await;
        let wait = wait_at_external_event(&mut session, &fixture.offer).await;
        let waiting = fixture
            .records
            .wait_for_commit("the waiting record", |commit| {
                commit.run_state.as_deref() == Some("waiting") && commit.outcome == "stored"
            })
            .await;
        if missing {
            fixture
                .records
                .answer_record_requests(RecordRoute::Upload, RecordReply::NotFound);
        }
        let uploads = fixture.records.record_requests(RecordRoute::Upload).len();
        let commits = fixture.records.commits();

        apply_wait_event(&mut session, &fixture.offer, &wait).await;
        finish_landed(&mut session, &fixture.offer).await;
        assert_eq!(fixture.calls(), "prepare\nfinish\n");
        if missing {
            assert_eq!(
                fixture.records.record_requests(RecordRoute::Upload).len(),
                uploads + 1
            );
            assert_eq!(fixture.records.commits(), commits);
        } else {
            let exited = fixture
                .records
                .find_commit(|commit| {
                    commit.run_state.as_deref() == Some("exited") && commit.outcome == "stored"
                })
                .unwrap();
            assert_eq!(exited.request["attemptId"], waiting.request["attemptId"]);
            assert!(
                exited.request["sequence"].as_u64().unwrap()
                    > waiting.request["sequence"].as_u64().unwrap()
            );
        }
    }
}

async fn stored_wait(records: &RunRecordStore, offer: &Value) -> Value {
    let commit = records
        .wait_for_commit("the waiting run to be stored", |commit| {
            commit.request["attemptId"] == offer["payload"]["attemptId"]
                && commit.run_state.as_deref() == Some("waiting")
                && commit.outcome == "stored"
        })
        .await;
    let run = records.stored_run(&commit.request);
    assert_eq!(run["state"], "waiting", "{run}");
    commit.request
}

fn assert_no_release(session: &AssignmentSession, offer: &Value) {
    assert!(
        !session.observed.iter().any(|frame| {
            frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && frame["type"] == "execution_released"
        }),
        "{:?}",
        session.observed
    );
}

#[tokio::test]
async fn release_wait_that_needs_the_execution_root_releases_and_replays() {
    let prepare = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'printf approved > plan; echo prepare >> "$TREE_HANDOVER_CALLS"']}
"#;
    let finish = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  work:
    kind: cmd
    command: {argv: [sh, -ec, 'test "$(cat plan)" = approved; echo finish >> "$TREE_HANDOVER_CALLS"']}
"#;
    let fixture = ReleaseFixture::with_files(RELEASE_WORKFLOW, prepare, finish).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    assert_eq!(released.wait["release"], json!({"resumesFrom": "prepare"}));
    let prior_directory = released.workspace.parent().unwrap();
    make_directories_removable(prior_directory);
    fs::remove_dir_all(prior_directory).unwrap();

    let next =
        start_replacement(&fixture, &mut session, &fixture.offer, &released.record, 20).await;
    let wait = wait_at_external_event(&mut session, &next).await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    assert_eq!(fixture.calls(), "prepare\n");
    apply_wait_event(&mut session, &next, &wait).await;
    let finished = finish_landed(&mut session, &next).await;
    assert_ne!(finished["bootId"], released.record["bootId"]);
    assert_no_release(&session, &next);
    assert_eq!(fixture.calls(), "prepare\nprepare\nfinish\n");
}

#[tokio::test]
async fn release_wait_on_a_polled_condition_stays_held() {
    let definition = std::str::from_utf8(RELEASE_WORKFLOW).unwrap().replace(
        r#"source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'"#,
        r#"source: github, event: pull_request.queue_settled, where: 'event.state == "merged"'"#,
    );
    let fixture = ReleaseFixture::with_workflow(definition.as_bytes()).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let wait = wait_at_external_event(&mut session, &fixture.offer).await;
    assert_eq!(wait["release"], json!({"resumesFrom": "finish"}), "{wait}");
    stored_wait(&fixture.records, &fixture.offer).await;
    session
        .observe_until(monotonic_now() + Duration::from_millis(250))
        .await;
    assert_eq!(fixture.calls(), "prepare\n");

    session.cancel_gracefully(&fixture.offer, 42).await;
    let finished = session.finish_tree(&fixture.offer, "cancelled").await;
    assert_eq!(
        finished["payload"]["chosenOutcome"], "canceled",
        "{finished}"
    );
    assert_no_release(&session, &fixture.offer);
}

#[tokio::test]
async fn release_wait_retries_a_commit_before_releasing() {
    let fixture = ReleaseFixture::new().await;
    fixture.records.defer_next_waiting_commit();
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;

    let wait = wait_at_external_event(&mut session, &fixture.offer).await;
    let reply = fixture.records.wait_for_deferred_commit().await;
    let first = stored_wait(&fixture.records, &fixture.offer).await;
    session.flush_observations().await;
    assert_no_release(&session, &fixture.offer);
    drop(reply);

    assert_eq!(wait["release"], json!({"resumesFrom": "finish"}), "{wait}");
    session
        .expect_matching(&fixture.offer, "execution_released", |frame| {
            assert!(
                fixture
                    .records
                    .commits()
                    .iter()
                    .filter(|commit| {
                        commit["attemptId"] == first["attemptId"]
                            && commit["manifest"] == first["manifest"]
                    })
                    .count()
                    >= 2,
                "runner released without retrying the interrupted commit: {frame}"
            );
            true
        })
        .await;
}

#[tokio::test]
async fn a_match_applies_before_the_waiting_store_is_acknowledged() {
    let fixture = ReleaseFixture::new().await;
    fixture.records.defer_next_waiting_commit();
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let wait = wait_at_external_event(&mut session, &fixture.offer).await;
    let reply = fixture.records.wait_for_deferred_commit().await;

    apply_wait_event(&mut session, &fixture.offer, &wait).await;
    assert_no_release(&session, &fixture.offer);
    reply.acknowledge();
    finish_landed(&mut session, &fixture.offer).await;
    assert_no_release(&session, &fixture.offer);
    assert_eq!(fixture.calls(), "prepare\nfinish\n");
}

#[tokio::test]
async fn handover_with_empty_from_steps_resumes_and_holds_for_an_event() {
    let fixture = ReleaseFixture::new().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "external").await;
    let next = handover_from(&fixture.offer, &released.record, 20, &[]);
    fixture.records.authorize_restore(&next, &released.record);

    session.restart().await;
    session.start_numbered(&next, 21).await;
    let wait = wait_at_external_event(&mut session, &next).await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    assert_eq!(fixture.calls(), "prepare\n");
    // The handover keeps the restored record until the event starts a new attempt.
    // Allow time for an unintended release to store the record and reach the socket.
    session
        .observe_until(monotonic_now() + host_scaled_duration(Duration::from_secs(2)))
        .await;
    assert_no_release(&session, &next);

    apply_wait_event(&mut session, &next, &wait).await;
    finish_landed(&mut session, &next).await;
    assert_no_release(&session, &next);
    assert_eq!(fixture.calls(), "prepare\nfinish\n");
}

#[tokio::test]
async fn a_retaining_continuation_holds_at_approval() {
    let definition = std::str::from_utf8(RELEASE_WORKFLOW)
        .unwrap()
        .replace(
            "wait: external",
            "wait: approval\n        onHandBack: prepare",
        )
        .lines()
        .filter(|line| !line.trim_start().starts_with("rule:"))
        .collect::<Vec<_>>()
        .join("\n");
    let fixture = ReleaseFixture::with_workflow(definition.as_bytes()).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "approval").await;
    assert_eq!(
        released.wait["release"],
        json!({"resumesFrom": "finish", "handBackResumesFrom": "prepare"})
    );

    let next = continuation_offer(&fixture.offer, &released, 20);
    session.start_numbered(&next, 21).await;
    let wait = wait_for_wait(&mut session, &next, "approval").await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    assert_eq!(fixture.calls(), "prepare\n");
    stored_wait(&fixture.records, &next).await;
    session
        .observe_until(monotonic_now() + host_scaled_duration(Duration::from_millis(250)))
        .await;
    assert_no_release(&session, &next);

    apply_control(&mut session, &next, &wait, "approve", 41).await;
    finish_landed(&mut session, &next).await;
    assert_no_release(&session, &next);
    assert_eq!(fixture.calls(), "prepare\nfinish\n");
}

const NESTED_ROOT: &[u8] = b"schemaVersion: 1
name: nestedReleaseWait
environmentPassthrough: [TREE_HANDOVER_CALLS]
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: part.yaml
    on: {checked: exit.landed, failed: exit.failed}
";
const NESTED_PART: &str = "schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
outcomes: [checked, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: work, failed: exit.failed}
  work:
    kind: workflow
    workflow: work.yaml
    on: {succeeded: exit.checked, failed: {wait: repair, runner: release, then: work}}
";
const FIX_STAGE: &str = "  fix:
    kind: workflow
    workflow: fix.yaml
    on: {succeeded: work, failed: exit.failed}
";
const NESTED_PREPARE: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  prepare:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo prepare >> "$TREE_HANDOVER_CALLS"']}
"#;
const NESTED_WORK: &str = r#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  build:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo work >> "$TREE_HANDOVER_CALLS"; test -f "$TREE_HANDOVER_CALLS.fixed"']}
"#;
const NESTED_FIX: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  fix:
    kind: cmd
    workspace: new
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$TREE_HANDOVER_CALLS.fix-started"
          while test -f "$TREE_HANDOVER_CALLS.hold"; do sleep 0.05; done
          touch "$TREE_HANDOVER_CALLS.fixed"
          echo fix >> "$TREE_HANDOVER_CALLS"
"#;

async fn nested_fixture(then: &str, needs_root: bool) -> ReleaseFixture {
    let part = if then == "fix" {
        NESTED_PART.replace("then: work", "then: fix") + FIX_STAGE
    } else {
        NESTED_PART.to_owned()
    };
    let work = if needs_root {
        NESTED_WORK.replace("    workspace: new\n", "")
    } else {
        NESTED_WORK.to_owned()
    };
    ReleaseFixture::from_files(&[
        (ROOT, NESTED_ROOT),
        ("part.yaml", part.as_bytes()),
        ("prepare.yaml", NESTED_PREPARE),
        ("work.yaml", work.as_bytes()),
        ("fix.yaml", NESTED_FIX),
    ])
    .await
}

fn assert_nested_wait(wait: &Value) {
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], json!(["outer", "work"]), "{wait}");
}

async fn send_wait_control(
    session: &mut AssignmentSession,
    offer: &Value,
    wait: &Value,
    kind: &str,
    number: u64,
) -> Value {
    let control = effect(
        offer,
        "run_control",
        number,
        json!({
            "controlId": format!("rct_{number:026}"),
            "control": {"kind": kind, "wait": {"kind": wait["kind"], "since": wait["since"]}}
        }),
    );
    session.socket.send_frame(&control).await;
    control
}

async fn apply_control(
    session: &mut AssignmentSession,
    offer: &Value,
    wait: &Value,
    kind: &str,
    number: u64,
) {
    let control = send_wait_control(session, offer, wait, kind, number).await;
    let applied = session.expect(offer, "run_control_applied").await;
    assert_eq!(
        applied["payload"]["controlId"], control["payload"]["controlId"],
        "{applied}"
    );
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
}

fn assert_wait_count(session: &AssignmentSession, offer: &Value, kind: &str, count: usize) {
    let waits: BTreeSet<_> = session
        .observed
        .iter()
        .filter(|frame| {
            frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && frame["type"] == "tree_progress"
                && frame["payload"]["wait"]["kind"] == kind
        })
        .map(|frame| frame["payload"]["wait"]["since"].as_str().unwrap())
        .collect();
    assert_eq!(waits.len(), count, "{waits:?}");
}

async fn resume_nested_wait(
    fixture: ReleaseFixture,
    then: &str,
    same_boot: bool,
    expected_calls: &str,
) {
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "repair").await;
    assert_nested_wait(&released.wait);
    assert_eq!(released.wait["release"], json!({"resumesFrom": "outer"}));
    assert_eq!(fixture.calls(), "prepare\nwork\n");

    let next = if same_boot {
        continuation_offer(&fixture.offer, &released, 20)
    } else {
        let next = handover_from(&fixture.offer, &released.record, 20, &[]);
        fixture.records.authorize_restore(&next, &released.record);
        session.restart().await;
        next
    };
    session.start_numbered(&next, 21).await;
    let wait = wait_for_wait(&mut session, &next, "repair").await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    assert_nested_wait(&wait);
    if then == "work" {
        fs::write(fixture.calls.with_extension("fixed"), b"").unwrap();
    }
    apply_control(&mut session, &next, &wait, "retry", 41).await;
    finish_landed(&mut session, &next).await;
    assert_wait_count(&session, &next, "repair", 1);
    assert_eq!(fixture.calls(), expected_calls);
}

// SC-CLOUDWAIT-7
#[tokio::test]
async fn nested_release_wait_retries_in_place_on_the_retaining_boot() {
    let fixture = nested_fixture("work", false).await;
    resume_nested_wait(fixture, "work", true, "prepare\nwork\nwork\n").await;
}

// SC-CLOUDWAIT-7
#[tokio::test]
async fn nested_release_wait_retries_at_the_recorded_stage_on_handover() {
    let fixture = nested_fixture("work", false).await;
    resume_nested_wait(fixture, "work", false, "prepare\nwork\nwork\n").await;
}

// SC-CLOUDWAIT-7
#[tokio::test]
async fn nested_release_wait_releases_when_a_nested_stage_needs_the_execution_root() {
    let fixture = nested_fixture("work", true).await;
    resume_nested_wait(fixture, "work", true, "prepare\nwork\nwork\n").await;
}

// SC-CLOUDWAIT-8
#[tokio::test]
async fn a_retaining_boot_continues_the_nested_workflow_at_fix() {
    let fixture = nested_fixture("fix", false).await;
    resume_nested_wait(fixture, "fix", true, "prepare\nwork\nfix\nwork\n").await;
}

// SC-CLOUDWAIT-8
#[tokio::test]
async fn a_handover_continues_the_recorded_nested_workflow_at_fix() {
    let fixture = nested_fixture("fix", false).await;
    resume_nested_wait(fixture, "fix", false, "prepare\nwork\nfix\nwork\n").await;
}

async fn start_replacement(
    fixture: &ReleaseFixture,
    session: &mut AssignmentSession,
    prior: &Value,
    record: &Value,
    number: u64,
) -> Value {
    let replacement = handover_from(prior, record, number, &[]);
    fixture.records.authorize_restore(&replacement, record);
    session.restart().await;
    session.start_numbered(&replacement, number + 1).await;
    replacement
}

async fn begin_nested_retry(
    fixture: &ReleaseFixture,
    session: &mut AssignmentSession,
    replacement: &Value,
) -> PathBuf {
    let wait = wait_for_wait(session, replacement, "repair").await;
    let gate = fixture.calls.with_extension("hold");
    fs::write(&gate, b"").unwrap();
    send_wait_control(session, replacement, &wait, "retry", 41).await;

    let started = fixture.calls.with_extension("fix-started");
    tokio::task::spawn_blocking(move || {
        super::poll_until(
            "the replacement to start the nested fix",
            || started.exists(),
            |started| *started,
        );
    })
    .await
    .unwrap();
    assert_eq!(fixture.calls(), "prepare\nwork\n");
    gate
}

// SC-CLOUDWAIT-9
#[tokio::test]
async fn second_handover_uses_the_stored_nested_retry_without_waiting_again() {
    let fixture = nested_fixture("fix", false).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "repair").await;
    let replacement =
        start_replacement(&fixture, &mut session, &fixture.offer, &released.record, 20).await;
    let gate = begin_nested_retry(&fixture, &mut session, &replacement).await;
    let kept = fixture
        .records
        .wait_for_commit("the replacement to store its running record", |commit| {
            commit.request["attemptId"] == replacement["payload"]["attemptId"]
                && commit.run_state.as_deref() == Some("running")
                && commit.outcome == "stored"
        })
        .await;
    assert_eq!(fixture.records.stored_run(&kept.request)["attempts"], 2);
    stop_on_reconnect(&mut session).await;
    session.wait_for_idle().await;

    let last = start_replacement(&fixture, &mut session, &replacement, &kept.request, 60).await;
    // Keep the predecessor's fix held until its process exits.
    fs::remove_file(gate).unwrap();
    finish_landed(&mut session, &last).await;
    assert_wait_count(&session, &last, "repair", 0);
    assert_eq!(fixture.calls(), "prepare\nwork\nfix\nwork\n");
}

// SC-CLOUDWAIT-10
#[tokio::test]
async fn a_replacement_reapplies_the_retry_when_the_predecessor_could_not_store_it() {
    let fixture = nested_fixture("fix", false).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "repair").await;
    fixture
        .records
        .answer_record_requests(RecordRoute::Commit, RecordReply::Conflict);
    let replacement =
        start_replacement(&fixture, &mut session, &fixture.offer, &released.record, 20).await;
    let gate = begin_nested_retry(&fixture, &mut session, &replacement).await;
    stop_on_reconnect(&mut session).await;
    assert!(
        !fixture
            .records
            .commits()
            .iter()
            .any(|commit| { commit["attemptId"] == replacement["payload"]["attemptId"] })
    );
    fixture.records.resume_record_requests(RecordRoute::Commit);

    let last = handover_from(&replacement, &released.record, 60, &[]);
    let first_attempt = fixture.offer["payload"]["attemptNumber"].as_u64().unwrap();
    fixture
        .records
        .authorize_restore_from_attempt(&last, &released.record, first_attempt);
    session.restart().await;
    // Keep the predecessor's fix held until its process exits.
    fs::remove_file(gate).unwrap();
    session.start_numbered(&last, 61).await;
    let wait = wait_for_wait(&mut session, &last, "repair").await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    apply_control(&mut session, &last, &wait, "retry", 41).await;
    finish_landed(&mut session, &last).await;
    assert_wait_count(&session, &last, "repair", 1);
    assert_eq!(fixture.calls(), "prepare\nwork\nfix\nwork\n");
}

const NESTED_ANSWER_PART: &[u8] = b"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
outcomes: [checked, failed]
steps:
  prepare:
    kind: workflow
    workflow: prepare.yaml
    on: {succeeded: ask, failed: exit.failed}
  ask:
    kind: workflow
    workflow: questions.yaml
    on: {succeeded: {wait: answer, runner: release, then: finish}, failed: exit.failed}
  finish:
    kind: workflow
    workflow: finish.yaml
    inputs:
      answers: {ref: controls.answers}
    on: {succeeded: exit.checked, failed: exit.failed}
";

enum NestedAnswerWorkspaces {
    Isolated,
    IsolatedFinish,
    SharedRoot,
}

async fn handover_nested_answer(workspaces: NestedAnswerWorkspaces, expected_prepares: &[&str]) {
    let mut prepare = std::str::from_utf8(NESTED_PREPARE).unwrap().to_owned();
    let mut questions = QUESTIONS_WORKFLOW.to_owned();
    if matches!(workspaces, NestedAnswerWorkspaces::Isolated) {
        questions = questions.replace("    kind: cmd\n", "    kind: cmd\n    workspace: new\n");
    } else {
        prepare = prepare.replace("    workspace: new\n", "");
    }
    let (finish_workspace, check_draft) =
        if matches!(workspaces, NestedAnswerWorkspaces::SharedRoot) {
            prepare = prepare.replace("echo prepare", "printf ready > draft; echo prepare");
            ("", "          test \"$(cat draft)\" = ready\n")
        } else {
            ("    workspace: new\n", "")
        };
    let finish = format!(
        r#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
inputs:
  answers: {{kind: json, optional: true}}
steps:
  write:
    kind: cmd
{finish_workspace}    inputs:
      answers: {{ref: inputs.answers}}
    command:
      argv:
        - sh
        - -ec
        - |
{check_draft}          printf 'finish %s\n' "$(cat "$USEFUL_STEP_INPUTS/values/answers")" >> "$TREE_HANDOVER_CALLS"
"#
    );
    let fixture = ReleaseFixture::from_files(&[
        (ROOT, NESTED_ROOT),
        ("part.yaml", NESTED_ANSWER_PART),
        ("prepare.yaml", prepare.as_bytes()),
        ("questions.yaml", questions.as_bytes()),
        ("questions.schema.json", QUESTIONS_SCHEMA.as_bytes()),
        ("finish.yaml", finish.as_bytes()),
    ])
    .await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let released = released_run(&mut session, &fixture.offer, &fixture.records, "answer").await;
    assert_eq!(released.wait["step"], json!(["outer", "ask"]));
    assert_eq!(released.wait["release"], json!({"resumesFrom": "outer"}));
    assert_eq!(fixture.calls(), "prepare\n");

    let next =
        start_replacement(&fixture, &mut session, &fixture.offer, &released.record, 20).await;
    let wait = wait_for_wait(&mut session, &next, "answer").await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    let mut answer = control_from_fixture(ANSWER_CONTROL);
    answer["wait"] = control_wait(&wait);
    answer["answers"] = json!([{"question": "scope", "text": "Yes."}]);
    let applied = send_control(&mut session, &next, 41, answer).await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");

    finish_landed(&mut session, &next).await;
    assert_wait_count(&session, &next, "answer", 1);
    let calls = fixture.calls();
    let mut calls = calls.lines();
    let finish = calls.next_back().unwrap().strip_prefix("finish ").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(finish).unwrap(),
        json!({"scope": "Yes."})
    );
    assert_eq!(calls.collect::<Vec<_>>(), expected_prepares);
}

// SC-CLOUDWAIT-14
#[tokio::test]
async fn handover_of_a_nested_answer_skips_prepare_with_isolated_workspaces() {
    handover_nested_answer(NestedAnswerWorkspaces::Isolated, &["prepare"]).await;
}

// SC-CLOUDWAIT-14
#[tokio::test]
async fn handover_of_a_nested_answer_skips_prepare_with_an_isolated_finish() {
    handover_nested_answer(NestedAnswerWorkspaces::IsolatedFinish, &["prepare"]).await;
}

// SC-CLOUDWAIT-14
#[tokio::test]
async fn handover_of_a_nested_answer_rebuilds_files_needed_by_finish() {
    handover_nested_answer(NestedAnswerWorkspaces::SharedRoot, &["prepare", "prepare"]).await;
}

const RETRY_BUILD: &[u8] = br#"schemaVersion: 1
name: retryBuild
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  design:
    kind: cmd
    command: {argv: [sh, -ec, 'echo design >> "$TREE_HANDOVER_CALLS"; printf plan > note']}
    outputs:
      note: {kind: text, from: path, path: note}
  build:
    kind: cmd
    dependsOn: [design]
    command:
      argv:
        - sh
        - -ec
        - |
          echo build >> "$TREE_HANDOVER_CALLS"
          test -f "$TREE_HANDOVER_CALLS.ready"
          printf 'before\000after' > note
    outputs:
      note: {kind: text, from: path, path: note}
exports:
  plan: {ref: outputs.design.note}
  result: {ref: outputs.build.note}
"#;

async fn retained_workspace(session: &mut AssignmentSession, offer: &Value) -> PathBuf {
    let report = session.expect(offer, "workspace_retention_report").await;
    assert_eq!(report["payload"]["state"], "retained", "{report}");
    assert_eq!(
        report["payload"]["attemptId"],
        offer["payload"]["attemptId"]
    );
    let workspace = PathBuf::from(report["payload"]["executionRoot"].as_str().unwrap());
    assert!(workspace.is_dir(), "{report}");
    workspace
}

async fn failed_build(
    fixture: &ReleaseFixture,
    session: &mut AssignmentSession,
) -> (Value, PathBuf, Value) {
    let offer = &fixture.offer;
    session.start(offer).await;
    let finish = session.finish_tree(offer, "failed").await;
    let workspace = retained_workspace(session, offer).await;
    let record = latest_record(&fixture.records, offer);
    assert_eq!(fixture.calls(), "design\nbuild\n");
    (finish, workspace, record)
}

fn latest_record(records: &RunRecordStore, offer: &Value) -> Value {
    records
        .commits()
        .into_iter()
        .rfind(|commit| commit["attemptId"] == offer["payload"]["attemptId"])
        .expect("the runner stored a record for this attempt")
}

async fn start_continuation(session: &mut AssignmentSession, offer: &Value, number: u64) {
    session
        .prepare_numbered(offer, time::Duration::minutes(15), number)
        .await;
    session.expect(offer, "continuation_ready").await;
    session.start_prepared(offer, number + 1).await;
}

fn assert_inherited_step(session: &AssignmentSession, offer: &Value, name: &str) {
    assert!(
        session.observed.iter().any(|frame| {
            frame["type"] == "tree_progress"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && frame["payload"]["steps"].as_array().is_some_and(|steps| {
                    steps.iter().any(|step| {
                        step["step"] == name
                            && step["run"] == json!([])
                            && step["state"] == "inherited"
                    })
                })
        }),
        "no inherited {name} for {offer}: {:?}",
        session.observed
    );
}

#[tokio::test]
async fn reruns_only_the_requested_build_and_reports_its_exact_exports() {
    let fixture = ReleaseFixture::single_workflow(RETRY_BUILD).await;
    let mut session = fixture.connect().await;
    let (failed, workspace, record) = failed_build(&fixture, &mut session).await;
    assert_eq!(
        failed["payload"]["exports"],
        json!([{"name": "plan", "text": "plan", "size": 4}])
    );

    fs::write(fixture.calls.with_extension("ready"), b"").unwrap();
    let next = continuation_from(&fixture.offer, &workspace, &record, 20, &["build"]);
    start_continuation(&mut session, &next, 21).await;
    let finish = session.finish_tree(&next, "succeeded").await;
    assert_eq!(
        finish["payload"]["exports"],
        json!([
            {"name": "plan", "text": "plan", "size": 4},
            {"name": "result", "text": "before\0after", "size": 12}
        ])
    );
    assert_eq!(retained_workspace(&mut session, &next).await, workspace);
    assert!(workspace.parent().unwrap().join("private/home").is_dir());
    assert_inherited_step(&session, &next, "design");
    assert_eq!(fixture.calls(), "design\nbuild\nbuild\n");
}

#[tokio::test]
async fn declines_a_retained_chain_without_its_tree_home() {
    let fixture = ReleaseFixture::single_workflow(RETRY_BUILD).await;
    let mut session = fixture.connect().await;
    let (_, workspace, record) = failed_build(&fixture, &mut session).await;
    let home = workspace.parent().unwrap().join("private/home");
    make_directories_removable(&home);
    fs::remove_dir_all(&home).unwrap();
    let next = continuation_from(&fixture.offer, &workspace, &record, 20, &["build"]);
    let decline =
        prepare_continuation_declined(&mut session, &next, 21, "retained_workspace_unavailable")
            .await;
    assert_eq!(
        decline["payload"]["decline"]["diagnostic"],
        json!({"stage": "workflow_tree_adoption", "declineCause": "tree_run_home_unavailable"}),
        "{decline}"
    );
    assert!(workspace.is_dir());
    assert_eq!(fixture.calls(), "design\nbuild\n");
}

#[tokio::test]
async fn declines_an_unproven_workspace_without_touching_it() {
    let fixture = ReleaseFixture::single_workflow(RETRY_BUILD).await;
    let mut session = fixture.connect().await;
    let (_, workspace, record) = failed_build(&fixture, &mut session).await;
    let unproven = workspace.with_file_name("unproven");
    fs::create_dir(&unproven).unwrap();
    fs::write(unproven.join("witness"), b"original").unwrap();
    let next = continuation_from(&fixture.offer, &unproven, &record, 20, &["build"]);
    assert_continuation_declined(&mut session, &next, 21, "ownership_unproven").await;
    assert_eq!(fs::read(unproven.join("witness")).unwrap(), b"original");
    assert_eq!(fs::read_dir(&unproven).unwrap().count(), 1);
    assert!(workspace.is_dir());
    assert_eq!(fixture.calls(), "design\nbuild\n");
}

#[tokio::test]
async fn a_refused_first_resume_keeps_the_run_continuable() {
    let workflow = std::str::from_utf8(RETRY_BUILD).unwrap().replace(
        "exports:\n",
        "  review:\n    kind: cmd\n    dependsOn: [build]\n    command: {argv: [sh, -ec, 'echo review >> \"$TREE_HANDOVER_CALLS\"']}\nexports:\n",
    );
    let fixture = ReleaseFixture::single_workflow(workflow.as_bytes()).await;
    let mut session = fixture.connect().await;
    let (_, workspace, record) = failed_build(&fixture, &mut session).await;
    let refused = continuation_from(&fixture.offer, &workspace, &record, 20, &["review"]);
    start_continuation(&mut session, &refused, 21).await;
    let finish = session.finish_tree(&refused, "failed").await;
    assert_eq!(finish["payload"]["claimRelease"], false, "{finish}");
    assert_eq!(
        finish["payload"]["diagnostic"],
        json!({
            "stage": "tree_run_continuation_refused",
            "declineCause": "continuation_nodes_unsatisfied"
        }),
        "{finish}"
    );
    assert_eq!(retained_workspace(&mut session, &refused).await, workspace);
    assert_eq!(fixture.calls(), "design\nbuild\n");

    fs::write(fixture.calls.with_extension("ready"), b"").unwrap();
    let next = continuation_from(&refused, &workspace, &record, 30, &["build"]);
    start_continuation(&mut session, &next, 31).await;
    session.finish_tree(&next, "succeeded").await;
    assert_eq!(retained_workspace(&mut session, &next).await, workspace);
    assert_eq!(fixture.calls(), "design\nbuild\nbuild\nreview\n");
}

const HANDOVER_BUILD: &[u8] = br#"schemaVersion: 1
name: inheritedBuild
environmentPassthrough: [TREE_HANDOVER_CALLS]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      plan: {ref: outputs.design.plan}
    on: {succeeded: exit.landed, failed: exit.failed}
exports:
  plan: {ref: outputs.design.plan}
"#;
const HANDOVER_DESIGN: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  work:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo design >> "$TREE_HANDOVER_CALLS"; printf approved > plan']}
    outputs:
      plan: {kind: text, from: path, path: plan}
exports:
  plan: {ref: outputs.work.plan}
"#;
const HANDOVER_BUILD_STEP: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
inputs:
  plan: {kind: text}
steps:
  work:
    kind: cmd
    workspace: new
    inputs:
      plan: {ref: inputs.plan}
    command: {argv: [sh, -ec, 'test ! -e undeclared; test "$(cat "$USEFUL_STEP_INPUTS/values/plan")" = approved; echo build >> "$TREE_HANDOVER_CALLS"']}
"#;

async fn stopped_build_fixture() -> ReleaseFixture {
    let mut fixture = ReleaseFixture::from_files(&[
        (ROOT, HANDOVER_BUILD),
        ("design.yaml", HANDOVER_DESIGN),
        ("build.yaml", HANDOVER_BUILD_STEP),
    ])
    .await;
    fixture.offer["payload"]["executionSpec"]["workflowTree"]["stopBefore"] = "build".into();
    fixture
}

async fn lift_build_stop(session: &mut AssignmentSession, offer: &Value, number: u64) {
    let lift = effect(
        offer,
        "run_control",
        number,
        json!({
            "controlId": format!("rct_{number:026}"),
            "control": {"kind": "lift", "wait": null, "before": "build"}
        }),
    );
    session.socket.send_frame(&lift).await;
    let applied = session.expect(offer, "run_control_applied").await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
}

#[tokio::test]
async fn handover_lifts_the_stop_and_builds_with_inherited_outputs() {
    let fixture = stopped_build_fixture().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let wait = wait_for_wait(&mut session, &fixture.offer, "stop").await;
    assert_eq!(wait["step"], json!(["build"]), "{wait}");
    let record = stored_wait(&fixture.records, &fixture.offer).await;
    stop_on_reconnect(&mut session).await;
    let workspace = retained_workspace(&mut session, &fixture.offer).await;
    fs::write(workspace.join("undeclared"), b"private").unwrap();

    let next = handover_from(&fixture.offer, &record, 20, &["build"]);
    fixture.records.authorize_restore(&next, &record);
    session.restart().await;
    session.start_numbered(&next, 21).await;
    let wait = wait_for_wait(&mut session, &next, "stop").await;
    assert_eq!(wait["step"], json!(["build"]), "{wait}");
    assert_eq!(fixture.calls(), "design\n");
    lift_build_stop(&mut session, &next, 40).await;
    session.finish_tree(&next, "succeeded").await;
    let replacement = retained_workspace(&mut session, &next).await;
    assert_ne!(replacement, workspace);
    assert!(replacement.parent().unwrap().join("private/home").is_dir());
    assert_inherited_step(&session, &next, "design");
    assert_eq!(fixture.calls(), "design\nbuild\n");
}

const HANDOVER_REBUILD: &[u8] = br#"schemaVersion: 1
name: checkout
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  checkout:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'test ! -e file; echo checkout >> "$TREE_HANDOVER_CALLS"; printf base > file']}
  edit:
    kind: cmd
    dependsOn: [checkout]
    command: {argv: [sh, -ec, 'echo edit >> "$TREE_HANDOVER_CALLS"; printf edited >> file']}
  test:
    kind: cmd
    dependsOn: [edit]
    command: {argv: [sh, -ec, 'echo test >> "$TREE_HANDOVER_CALLS"; test "$(cat file)" = baseedited; test -f "$TREE_HANDOVER_CALLS.ready"; printf passed > result']}
    outputs:
      result: {kind: text, from: path, path: result}
  notify:
    kind: cmd
    workspace: none
    inputs:
      result: {ref: outputs.test.result}
    command: {argv: [sh, -ec, 'test ! -e file; test "$(cat "$USEFUL_STEP_INPUTS/values/result")" = passed; echo notify >> "$TREE_HANDOVER_CALLS"']}
"#;

#[tokio::test]
async fn handover_rebuilds_the_workspace_before_the_requested_step() {
    let fixture = ReleaseFixture::single_workflow(HANDOVER_REBUILD).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    session.finish_tree(&fixture.offer, "failed").await;
    let prior = retained_workspace(&mut session, &fixture.offer).await;
    let record = latest_record(&fixture.records, &fixture.offer);
    assert_eq!(fixture.calls(), "checkout\nedit\ntest\n");
    fs::write(fixture.calls.with_extension("ready"), b"").unwrap();

    let next = handover_from(&fixture.offer, &record, 20, &["test"]);
    fixture.records.authorize_restore(&next, &record);
    session.restart().await;
    session.start_numbered(&next, 21).await;
    session.finish_tree(&next, "succeeded").await;
    let workspace = retained_workspace(&mut session, &next).await;
    assert_ne!(workspace, prior);
    assert!(workspace.parent().unwrap().join("private/home").is_dir());
    assert_eq!(
        fixture.calls(),
        "checkout\nedit\ntest\ncheckout\nedit\ntest\nnotify\n"
    );
    assert_eq!(
        fixture
            .records
            .stored_run(&latest_record(&fixture.records, &next))["attempts"],
        2
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_workspace_rebuild_cannot_open_the_runner_sign_in_directory() {
    const WORKSPACE: &str = r#"    workspace:
      type: new
      rebuild:
        environmentPassthrough: [TREE_HANDOVER_CALLS]
        argv:
          - sh
          - -ec
          - |
            IFS= read -r sign_ins < "$TREE_HANDOVER_CALLS.sign-ins-path"
            ls -A "$sign_ins" > "$TREE_HANDOVER_CALLS.listing"
            printf baseedited > file
"#;
    let workflow = std::str::from_utf8(HANDOVER_REBUILD).unwrap().replacen(
        "    workspace: new\n",
        WORKSPACE,
        1,
    );
    let fixture = ReleaseFixture::single_workflow(workflow.as_bytes()).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    session.finish_tree(&fixture.offer, "failed").await;
    let record = latest_record(&fixture.records, &fixture.offer);
    assert_eq!(fixture.calls(), "checkout\nedit\ntest\n");
    fs::write(fixture.calls.with_extension("ready"), b"").unwrap();

    let next = handover_from(&fixture.offer, &record, 20, &["test"]);
    fixture.records.authorize_restore(&next, &record);
    session.restart().await;
    let sign_ins = session
        .state_directory()
        .join(".runner-agent-login/sign-ins");
    fs::create_dir_all(&sign_ins).unwrap();
    fs::write(sign_ins.join("fixture-sign-in"), b"synthetic").unwrap();
    fs::write(
        fixture.calls.with_extension("sign-ins-path"),
        format!("{}\n", sign_ins.display()),
    )
    .unwrap();

    session.start_numbered(&next, 21).await;
    session.finish_tree(&next, "succeeded").await;
    assert_eq!(fixture.calls(), "checkout\nedit\ntest\ntest\nnotify\n");
    assert_eq!(
        fs::read_to_string(fixture.calls.with_extension("listing")).unwrap(),
        "",
        "sign-in visibility during a workspace rebuild"
    );
}

#[tokio::test]
async fn handover_replays_the_steps_that_wrote_to_the_execution_root() {
    let fixture = ReleaseFixture::single_workflow(RETRY_BUILD).await;
    let mut session = fixture.connect().await;
    let (_, workspace, kept) = failed_build(&fixture, &mut session).await;
    let manifest = fixture.records.stored_manifest(&kept);
    fs::write(fixture.calls.with_extension("ready"), b"").unwrap();

    let next = handover_from(&fixture.offer, &kept, 20, &["build"]);
    fixture.records.authorize_restore(&next, &kept);
    session.restart().await;
    session.start_numbered(&next, 21).await;
    let finish = session.finish_tree(&next, "succeeded").await;
    assert_eq!(
        finish["payload"]["exports"],
        json!([
            {"name": "plan", "text": "plan", "size": 4},
            {"name": "result", "text": "before\0after", "size": 12}
        ])
    );
    assert_ne!(retained_workspace(&mut session, &next).await, workspace);
    assert_eq!(fixture.records.stored_manifest(&kept), manifest);
    assert_eq!(fixture.calls(), "design\nbuild\ndesign\nbuild\n");
}

#[tokio::test]
async fn cancelled_finish_omits_exports_already_produced() {
    let fixture = stopped_build_fixture().await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    wait_for_wait(&mut session, &fixture.offer, "stop").await;
    assert_eq!(fixture.calls(), "design\n");

    session.cancel_gracefully(&fixture.offer, 4).await;
    let finish = session.finish_tree(&fixture.offer, "cancelled").await;
    assert!(finish["payload"].get("exports").is_none(), "{finish}");
    assert_eq!(fixture.calls(), "design\n");
}

#[tokio::test]
async fn replays_the_unacknowledged_finish_beside_a_second_offer_after_reconnect() {
    let fixture = stopped_build_fixture().await;
    let mut session = AssignmentSession::connect_welcoming(
        None,
        None,
        fixture.records.routes(),
        |command| {
            command.env("TREE_HANDOVER_CALLS", &fixture.calls);
        },
        RunnerWelcome::default(),
    )
    .await;
    session.start(&fixture.offer).await;
    wait_for_wait(&mut session, &fixture.offer, "stop").await;
    lift_build_stop(&mut session, &fixture.offer, 40).await;
    let first = session
        .until_before_ack("the first run to finish", |frame| {
            terminal_for(&fixture.offer, frame)
        })
        .await;
    let first_wire = session.socket.last_frame_text().to_owned();
    assert_eq!(first["type"], "execution_finished", "{first}");
    assert_eq!(first["payload"]["chosenOutcome"], "landed", "{first}");
    assert_eq!(
        first["payload"]["exports"],
        json!([{"name": "plan", "text": "approved", "size": 8}])
    );

    // The Gateway must acknowledge observations in order, including those of the new offer.
    session.withhold_observation_acknowledgements();
    // The finish can be sent before teardown lets the manager take another offer.
    let config: Value = serde_json::from_slice(&fs::read(session.config_path()).unwrap()).unwrap();
    let control = PathBuf::from(config["controlSocketPath"].as_str().unwrap());
    tokio::task::spawn_blocking(move || {
        super::poll_until(
            "the first assignment to finish teardown",
            || runner_status(&control),
            |status| {
                status
                    .as_ref()
                    .is_ok_and(|status| status["status"]["assignmentCounts"]["finishing"] == 1)
            },
        )
        .unwrap();
    })
    .await
    .unwrap();

    let next = fixture.records.numbered_offer_without_source(ROOT, 20);
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    session.expect(&next, "assignment_accepted").await;

    session.reconnect().await;
    let replay = session.expect(&fixture.offer, "execution_finished").await;
    assert_eq!(replay, first);
    assert_eq!(session.socket.last_frame_text(), first_wire);
    session.socket.acknowledge(&replay).await.unwrap();
    assert_eq!(fixture.calls(), "design\nbuild\n");
}

#[tokio::test]
async fn export_list_truncation_is_recorded() {
    let mut workflow = String::from(
        r#"schemaVersion: 1
name: exportTruncation
steps:
  write:
    kind: cmd
    command: {argv: [sh, -ec, 'printf value > note']}
    outputs:
      note: {kind: text, from: path, path: note}
exports:
"#,
    );
    for number in 0..65 {
        writeln!(workflow, "  e{number:02}: {{ref: outputs.write.note}}").unwrap();
    }
    let fixture = ReleaseFixture::single_workflow(workflow.as_bytes()).await;
    let mut session = fixture.connect().await;
    session.start(&fixture.offer).await;
    let finish = session.finish_tree(&fixture.offer, "succeeded").await;
    assert_eq!(finish["payload"]["exports"].as_array().unwrap().len(), 64);
    let log = session.log_path();
    let assignment = fixture.offer["payload"]["assignmentId"].clone();
    let event = tokio::task::spawn_blocking(move || {
        super::poll_until(
            "the assignment's export limit in runner.run",
            || {
                let bytes = fs::read(&log).unwrap_or_default();
                complete_records(&bytes).find(|event| {
                    event["event.name"] == "runner.run" && event["um.assignment.id"] == assignment
                })
            },
            Option::is_some,
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        event["um.run.export_read_failure"], "export_list_truncated",
        "{event}"
    );
}

const RECORD_RECOVERY: &[u8] = br#"schemaVersion: 1
name: recordRecovery
environmentPassthrough: [TREE_HANDOVER_CALLS]
outcomes: [landed, failed]
steps:
  first:
    kind: workflow
    workflow: first.yaml
    on:
      succeeded:
        wait: external
        then: second
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'}
      failed: exit.failed
  second:
    kind: workflow
    workflow: second.yaml
    inputs:
      bytes: {ref: outputs.first.bytes}
    on:
      succeeded:
        wait: external
        then: third
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'}
      failed: exit.failed
  third:
    kind: workflow
    workflow: third.yaml
    inputs:
      bytes: {ref: outputs.second.bytes}
    on: {succeeded: exit.landed, failed: exit.failed}
"#;
const FIRST_CHECKPOINT_WORKFLOW: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
steps:
  work:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo first >> "$TREE_HANDOVER_CALLS"; printf record-a > bytes']}
    outputs:
      bytes: {kind: text, from: path, path: bytes}
exports:
  bytes: {ref: outputs.work.bytes}
"#;
const SECOND_CHECKPOINT_WORKFLOW: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
inputs:
  bytes: {kind: text}
steps:
  work:
    kind: cmd
    workspace: new
    inputs:
      bytes: {ref: inputs.bytes}
    command: {argv: [sh, -ec, 'printf record-a | cmp - "$USEFUL_STEP_INPUTS/values/bytes"; echo second >> "$TREE_HANDOVER_CALLS"; printf record-b > bytes']}
    outputs:
      bytes: {kind: text, from: path, path: bytes}
exports:
  bytes: {ref: outputs.work.bytes}
"#;
const THIRD_CHECKPOINT_WORKFLOW: &[u8] = br#"schemaVersion: 1
environmentPassthrough: [TREE_HANDOVER_CALLS]
inputs:
  bytes: {kind: text}
steps:
  work:
    kind: cmd
    workspace: new
    inputs:
      bytes: {ref: inputs.bytes}
    command: {argv: [sh, -ec, 'printf record-b | cmp - "$USEFUL_STEP_INPUTS/values/bytes"; echo third >> "$TREE_HANDOVER_CALLS"']}
"#;

async fn recovery_fixture() -> ReleaseFixture {
    ReleaseFixture::from_files(&[
        (ROOT, RECORD_RECOVERY),
        ("first.yaml", FIRST_CHECKPOINT_WORKFLOW),
        ("second.yaml", SECOND_CHECKPOINT_WORKFLOW),
        ("third.yaml", THIRD_CHECKPOINT_WORKFLOW),
    ])
    .await
}

async fn first_checkpoint(
    fixture: &ReleaseFixture,
    session: &mut AssignmentSession,
) -> (Value, Value) {
    session.start(&fixture.offer).await;
    let wait = wait_at_external_event(session, &fixture.offer).await;
    assert_eq!(wait["step"], json!(["first"]), "{wait}");
    let record = stored_wait(&fixture.records, &fixture.offer).await;
    assert_eq!(fixture.calls(), "first\n");
    (wait, record)
}

async fn advance_to_second(
    fixture: &ReleaseFixture,
    session: &mut AssignmentSession,
    wait: &Value,
) -> Value {
    apply_wait_event_numbered(session, &fixture.offer, wait, 10).await;
    let wait = session
        .expect_matching(&fixture.offer, "tree_progress", |frame| {
            frame["payload"]["wait"]["step"] == json!(["second"])
        })
        .await;
    assert_eq!(wait["payload"]["wait"]["kind"], "external", "{wait}");
    assert_eq!(fixture.calls(), "first\nsecond\n");
    wait["payload"]["wait"].clone()
}

async fn second_checkpoint(fixture: &ReleaseFixture, first: &Value) -> Value {
    let second = fixture
        .records
        .wait_for_commit("the second waiting checkpoint", |commit| {
            commit.outcome == "stored"
                && commit.run_state.as_deref() == Some("waiting")
                && commit.request["attemptId"] == first["attemptId"]
                && commit.request["sequence"].as_u64() > first["sequence"].as_u64()
        })
        .await
        .request;
    let manifest: Value =
        serde_json::from_slice(&fixture.records.stored_manifest(&second)).unwrap();
    let digest = super::run_command::hex_digest(b"record-b");
    assert!(
        manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["sha256"] == digest),
        "{manifest}"
    );
    second
}

async fn recover_checkpoint(
    fixture: &ReleaseFixture,
    mut predecessor: AssignmentSession,
    kept: &Value,
    first_waiting_step: &str,
) {
    fixture
        .records
        .close_record_requests(RecordRoute::Commit, usize::MAX);
    stop_on_reconnect(&mut predecessor).await;
    retained_workspace(&mut predecessor, &fixture.offer).await;
    predecessor.signal_stop();
    assert!(predecessor.wait_for_exit().await.success());
    assert_eq!(latest_record(&fixture.records, &fixture.offer), *kept);
    fixture.records.resume_record_requests(RecordRoute::Commit);
    let replacement = handover_from(&fixture.offer, kept, 20, &[]);
    fixture.records.authorize_restore(&replacement, kept);
    let mut session = fixture.connect().await;
    session.start_numbered(&replacement, 21).await;
    let wait = wait_at_external_event(&mut session, &replacement).await;
    assert_eq!(wait["step"], json!([first_waiting_step]), "{wait}");
    apply_wait_event_numbered(&mut session, &replacement, &wait, 41).await;
    if first_waiting_step == "first" {
        let next = session
            .expect_matching(&replacement, "tree_progress", |frame| {
                frame["payload"]["wait"]["step"] == json!(["second"])
            })
            .await;
        apply_wait_event_numbered(&mut session, &replacement, &next["payload"]["wait"], 42).await;
    }
    finish_landed(&mut session, &replacement).await;
    assert_inherited_step(&session, &replacement, first_waiting_step);
}

#[tokio::test]
async fn the_store_catches_up_after_closed_connections_and_reconnect() {
    let fixture = recovery_fixture().await;
    let mut session = fixture.connect().await;
    let (wait, first) = first_checkpoint(&fixture, &mut session).await;
    fixture
        .records
        .close_record_requests(RecordRoute::Commit, 2);
    advance_to_second(&fixture, &mut session, &wait).await;
    fixture
        .records
        .wait_for_closed_record_requests(RecordRoute::Commit, 2)
        .await;

    session.reconnect().await;
    let kept = second_checkpoint(&fixture, &first).await;
    recover_checkpoint(&fixture, session, &kept, "second").await;
    assert_eq!(fixture.calls(), "first\nsecond\nthird\n");
}

#[tokio::test]
async fn a_lost_runner_leaves_the_last_complete_record_for_handover() {
    let fixture = recovery_fixture().await;
    let mut session = fixture.connect().await;
    let (wait, first) = first_checkpoint(&fixture, &mut session).await;
    fixture
        .records
        .close_record_requests(RecordRoute::Commit, usize::MAX);
    advance_to_second(&fixture, &mut session, &wait).await;
    fixture
        .records
        .wait_for_closed_record_requests(RecordRoute::Commit, 1)
        .await;

    recover_checkpoint(&fixture, session, &first, "first").await;
    assert_eq!(fixture.calls(), "first\nsecond\nsecond\nthird\n");
}

#[tokio::test]
async fn a_record_with_a_lost_answer_can_be_retried_or_recovered_without_its_runner() {
    for reconnect in [false, true] {
        let fixture = recovery_fixture().await;
        let mut session = fixture.connect().await;
        let (wait, first) = first_checkpoint(&fixture, &mut session).await;
        fixture.records.defer_next_waiting_commit();
        advance_to_second(&fixture, &mut session, &wait).await;
        let reply = fixture.records.wait_for_deferred_commit().await;
        let kept = second_checkpoint(&fixture, &first).await;
        if !reconnect {
            fixture
                .records
                .close_record_requests(RecordRoute::Commit, usize::MAX);
        }
        drop(reply);

        if reconnect {
            session.reconnect().await;
            fixture.records.wait_for_repeated_commit(&kept).await;
        }
        recover_checkpoint(&fixture, session, &kept, "second").await;
        assert_eq!(fixture.calls(), "first\nsecond\nthird\n");
    }
}

#[tokio::test]
async fn a_slow_store_does_not_hold_steps() {
    let fixture = recovery_fixture().await;
    fixture.records.defer_next_waiting_commit();
    let mut session = fixture.connect().await;
    let (wait, _) = first_checkpoint(&fixture, &mut session).await;
    let reply = fixture.records.wait_for_deferred_commit().await;

    let step = advance_to_second(&fixture, &mut session, &wait).await;
    reply.acknowledge();
    apply_wait_event_numbered(&mut session, &fixture.offer, &step, 11).await;
    finish_landed(&mut session, &fixture.offer).await;
    assert_eq!(fixture.calls(), "first\nsecond\nthird\n");
}
