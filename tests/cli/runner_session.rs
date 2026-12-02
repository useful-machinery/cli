use std::fs;
use std::time::Duration;

use rustix::process::test_kill_process;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use useful_test_support::watchdog::host_scaled_watchdog;

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, cloud_frame, effect,
    execution_transitions,
};
use super::gateway::{HeldGitRequest, decode_runner_frame, open_runner_session};
use super::runner_enrollment::serve_command;
use super::runner_status::ServeStatusFixture;
use super::{monotonic_now, poll_until};

#[tokio::test]
async fn welcomes_the_runner_and_acknowledges_its_observations() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let home = tempfile::tempdir().unwrap();
    let mut runner = tokio::process::Command::from(serve_command(&["--config", &fixture.config]))
        .env("HOME", home.path())
        .env("USEFUL_HOME", home.path().join("useful"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let (mut session, hello) = open_runner_session(&listener).await;
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["sequence"], 1);

    // An effect receipt after the opening proves that the runner accepted both
    // the welcome and the acknowledgement of its hello.
    let release =
        include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-release.json");
    let effect: Value = serde_json::from_str(release).unwrap();
    session.send(Message::Text(release.into())).await.unwrap();
    loop {
        let observation = session.receive_frame().await.expect("runner observation");
        session.acknowledge(&observation).await.unwrap();
        if observation["type"] == "effect_acknowledged" {
            assert_eq!(
                observation["payload"]["effectId"],
                effect["payload"]["effectId"]
            );
            assert_eq!(observation["bootId"], hello["bootId"]);
            assert!(observation["sequence"].as_u64().unwrap() > 1);
            break;
        }
    }
    runner.kill().await.unwrap();
}

#[test]
fn rejects_a_runner_frame_outside_the_schema() {
    let invalid = include_str!(
        "../fixtures/runner-protocol/v1/invalid/hello-tree-execution-wrong-version.json"
    );
    let frame: Value = serde_json::from_str(invalid).unwrap();
    let error = decode_runner_frame(invalid).expect_err("schema must refuse the runner frame");
    assert!(error.contains(frame["type"].as_str().unwrap()), "{error}");
    assert!(
        error.contains(frame["messageId"].as_str().unwrap()),
        "{error}"
    );
}

#[tokio::test]
async fn executes_an_accepted_assignment_and_reports_its_finish() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.expect(&fixture.offer, "execution_transition").await;
    session.finish(&fixture.offer, "succeeded").await;
    let reported = session.observed.iter().find(|frame| {
        frame["type"] == "workspace_retention_report"
            && frame["payload"]["assignmentId"] == fixture.offer["payload"]["assignmentId"]
    });
    let report = match reported {
        Some(frame) => frame.clone(),
        None => {
            session
                .expect(&fixture.offer, "workspace_retention_report")
                .await
        }
    };
    assert_eq!(report["payload"]["state"], "retained");
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
}

#[tokio::test]
async fn a_command_dag_reports_dense_execution_sequences_starting_at_one() {
    let fixture = AssignmentFixture::two_invocation_workflow(
        r#"schemaVersion: 1
steps:
  produce:
    kind: cmd
    command: {argv: [sh, -c, 'printf data > produced.txt']}
  consume:
    kind: cmd
    dependsOn: [produce]
    command: {argv: [sh, -c, 'test -s produced.txt']}
"#,
        false,
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "succeeded").await;
    let transitions: Vec<_> = execution_transitions(&session.observed).collect();
    let sequences: Vec<_> = transitions
        .iter()
        .map(|payload| payload["executionEventSequence"].as_u64().unwrap())
        .collect();
    assert!(sequences.len() >= 2);
    assert_eq!(sequences, (1..=sequences.len() as u64).collect::<Vec<_>>());
    for step in ["produce", "consume"] {
        assert!(transitions.iter().any(|payload| {
            let event = &payload["workflowEvent"];
            event["stepId"] == step && event["to"] == "succeeded"
        }));
    }
}

#[tokio::test]
async fn a_single_retry_reports_both_target_invocations_and_exhaustion() {
    let fixture = AssignmentFixture::two_invocation_workflow(
        r#"schemaVersion: 1
steps:
  verify:
    kind: cmd
    recovery: {retries: 1}
    command: {argv: [sh, -c, 'exit 75']}
"#,
        false,
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "failed").await;
    let events: Vec<_> = execution_transitions(&session.observed)
        .map(|payload| &payload["workflowEvent"])
        .collect();
    let roles: Vec<_> = events
        .iter()
        .filter_map(|event| event.get("invocationEvidence"))
        .map(|evidence| evidence["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["target", "target"]);
    assert!(
        events
            .iter()
            .any(|event| event["recoveryProgress"]["targetExecution"] == 2)
    );
    let finish = session
        .observed
        .iter()
        .find(|frame| frame["type"] == "execution_finished")
        .unwrap();
    let summary = &finish["payload"]["outcome"]["recoverySummaries"]["verify"];
    assert_eq!(summary["termination"]["kind"], "exhausted", "{summary}");
    assert_eq!(summary["rounds"].as_array().unwrap().len(), 1);
}

async fn await_accepted(fixture: &AssignmentFixture) -> AssignmentSession {
    let mut session = fixture.connect(None).await;
    session
        .offer_and_prepare(&fixture.offer, time::Duration::minutes(15))
        .await;
    session.expect(&fixture.offer, "assignment_accepted").await;
    session
}

fn assert_step_did_not_start(
    fixture: &AssignmentFixture,
    session: &AssignmentSession,
    expected_execution: &[&str],
) {
    assert!(!fixture.step_pids.exists());
    assert!(!fixture.written.exists());
    let execution: Vec<_> = session
        .observed
        .iter()
        .filter_map(|frame| {
            frame["type"]
                .as_str()
                .filter(|kind| kind.starts_with("execution_"))
        })
        .collect();
    assert_eq!(execution, expected_execution);
}

#[tokio::test]
async fn sigterm_while_cloud_holds_start_authorization_interrupts_without_running_a_step() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = await_accepted(&fixture).await;
    session.send_start(&fixture.offer, 2).await;
    // Cloud uses this observation to decide whether to authorize execution.
    session.expect(&fixture.offer, "execution_started").await;
    session
        .observe_until(monotonic_now() + Duration::from_millis(250))
        .await;
    assert_step_did_not_start(&fixture, &session, &["execution_started"]);

    session.signal_stop();
    for (field, value) in [("gate", "cancelling"), ("state", "cancelled")] {
        let transition = session.expect(&fixture.offer, "execution_transition").await;
        let event = &transition["payload"]["workflowEvent"];
        assert_eq!(event["eventType"], "workflow_state_changed", "{event}");
        assert_eq!(event["to"][field], value, "{event}");
        assert_eq!(event["to"]["reason"], "runner_shutdown", "{event}");
    }
    let interrupted = session
        .expect(&fixture.offer, "execution_interrupted")
        .await;
    assert_eq!(interrupted["payload"]["reason"], "graceful_shutdown");
    let retained = session
        .expect(&fixture.offer, "workspace_retention_report")
        .await;
    assert_eq!(retained["payload"]["state"], "retained");
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
    assert_step_did_not_start(
        &fixture,
        &session,
        &[
            "execution_started",
            "execution_transition",
            "execution_transition",
            "execution_interrupted",
        ],
    );
}

#[tokio::test]
async fn cancellation_before_start_or_during_authorization_never_runs_a_step() {
    for handshook in [false, true] {
        let fixture = AssignmentFixture::new(true, Source::Available);
        let mut session = await_accepted(&fixture).await;
        if handshook {
            session.send_start(&fixture.offer, 2).await;
            session.expect(&fixture.offer, "execution_started").await;
        }

        let cancel = effect(
            &fixture.offer,
            "assignment_cancel",
            3,
            json!({
                "mode": "graceful",
                "requestId": "cmd_01k0z6r1w8f4jy2m7q9v3x5abm",
            }),
        );
        session.socket.send_frame(&cancel).await;
        if handshook {
            session
                .socket
                .send_frame(&effect(
                    &fixture.offer,
                    "execution_start_authorized",
                    4,
                    json!({}),
                ))
                .await;
        }
        let applied = session
            .expect(&fixture.offer, "assignment_cancellation_applied")
            .await;
        assert_eq!(
            applied["payload"]["requestId"],
            cancel["payload"]["requestId"]
        );
        assert_eq!(applied["payload"]["disposition"], "pre_execution_stopped");
        let interruption = session
            .expect(&fixture.offer, "assignment_interrupted")
            .await;
        assert_eq!(interruption["payload"]["reason"], "user_request");
        session.wait_for_idle().await;
        session.flush_observations().await;
        let expected_execution: &[_] = if handshook {
            &["execution_started"]
        } else {
            &[]
        };
        assert_step_did_not_start(&fixture, &session, expected_execution);
    }
}

#[tokio::test]
async fn shutdown_of_started_work_reports_cancelled_finalization() {
    let work = tempfile::tempdir().unwrap();
    let gate = work.path().join("hold");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let fixture = AssignmentFixture::two_invocation_workflow(&json!({
        "schemaVersion": 1,
        "steps": {"hold": {
            "kind": "cmd",
            "command": {"argv": ["sh", "-c", "read -r release < \"$1\"", "hold", gate.to_str().unwrap()]}
        }},
        "finalizers": {"cleanup": {
            "kind": "cmd", "command": {"argv": ["true"]}
        }},
    }).to_string(), true);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session
        .expect_matching(&fixture.offer, "execution_transition", |frame| {
            let event = &frame["payload"]["workflowEvent"];
            event["stepId"] == "hold" && event["to"] == "running"
        })
        .await;
    session.signal_stop();
    let interruption = session
        .expect(&fixture.offer, "execution_interrupted")
        .await;
    assert_eq!(interruption["payload"]["reason"], "graceful_shutdown");
    let finalization = &interruption["payload"]["terminalOutcome"]["finalization"];
    assert_eq!(finalization["trigger"], "cancelled", "{interruption}");
    assert_eq!(finalization["cancellation"]["reason"], "runner_shutdown");
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

async fn release_with_a_pending_artifact_response(
    fixture: &AssignmentFixture,
) -> (AssignmentSession, Value, Value) {
    let mut session = fixture.connect(None).await;
    session.withhold_artifact_responses();
    session.start(&fixture.offer).await;
    let request = session
        .until_before_ack("pending artifact result registration", |frame| {
            frame["type"] == "artifact_result_register"
        })
        .await;
    let release = effect(
        &fixture.offer,
        "assignment_release",
        4,
        json!({"reason": "execution_lease_expired"}),
    );
    session.socket.send_frame(&release).await;
    // Revocation cancels the pending delivery. Keep its observation in flight while
    // the runner drops the assignment so the next frame still has a request to match.
    session.wait_for_idle().await;
    (session, request, release)
}

#[tokio::test]
async fn an_exact_late_artifact_response_preserves_the_session() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let (mut session, request, release) = release_with_a_pending_artifact_response(&fixture).await;
    let response = cloud_frame(
        "artifact_result_registration",
        100,
        json!({
            "requestMessageId": request["messageId"],
            "outcome": "retryable"
        }),
    );
    let before = session.observed.len();
    session.answer_artifact_request(request, &response).await;
    session.flush_observations().await;
    let after = &session.observed[before + 1..];
    assert!(
        after.iter().any(|frame| {
            frame["type"] == "effect_acknowledged"
                && frame["payload"]["effectId"] == release["payload"]["effectId"]
        }),
        "{after:?}"
    );
    assert!(
        after.iter().all(|frame| {
            let kind = frame["type"].as_str().unwrap();
            !kind.starts_with("artifact_") && kind != "execution_finished"
        }),
        "{after:?}"
    );
}

#[tokio::test]
async fn a_late_artifact_response_of_the_wrong_kind_ends_the_runner() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let (mut session, request, _) = release_with_a_pending_artifact_response(&fixture).await;
    let mut response: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/cloud-artifact-result-confirmation.json"
    ))
    .unwrap();
    response["payload"]["requestMessageId"] = request["messageId"].clone();
    session.stop_serving_http().await;
    session.socket.send_frame(&response).await;
    let exit = session.wait_for_exit().await;
    assert_eq!(exit.code(), Some(1), "{exit}");
}

async fn rejects_admission(source: Source, decline_type: &str, reason: &str) {
    let fixture = AssignmentFixture::new(false, source);
    let mut session = fixture.connect(None).await;
    session
        .offer_and_prepare(&fixture.offer, time::Duration::minutes(15))
        .await;
    let rejection = session.expect(&fixture.offer, "assignment_rejected").await;
    assert_eq!(
        rejection["payload"]["decline"]["type"], decline_type,
        "{rejection}"
    );
    assert_eq!(
        rejection["payload"]["decline"]["reason"], reason,
        "{rejection}"
    );
    session.assert_never_accepted(&fixture.offer);
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn rejects_a_workflow_digest_that_does_not_match_the_source() {
    rejects_admission(
        Source::DigestMismatch,
        "execution_spec_invalid",
        "workflow_source_digest_mismatch",
    )
    .await;
}

#[tokio::test]
async fn rejects_a_source_commit_cloud_reports_unavailable() {
    rejects_admission(
        Source::CommitUnavailable,
        "execution_spec_invalid",
        "source_commit_unavailable",
    )
    .await;
}

#[tokio::test]
async fn gracefully_cancels_a_running_step_and_reaps_its_process() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    let pid = fixture.step_pid();
    assert_eq!(test_kill_process(pid), Ok(()));
    session.cancel_gracefully(&fixture.offer, 4).await;
    session.finish(&fixture.offer, "cancelled").await;
    let _ = poll_until(
        "cancelled step process to disappear",
        || test_kill_process(pid),
        |state| *state == Err(rustix::io::Errno::SRCH),
    );
    assert!(!fixture.written.exists());
}

async fn held_source_request(receiver: oneshot::Receiver<HeldGitRequest>) -> HeldGitRequest {
    host_scaled_watchdog("the runner's workflow source fetch", WATCHDOG, receiver)
        .await
        .unwrap()
}

#[tokio::test]
async fn preparation_expires_while_the_source_fetch_is_held() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let (hold, held) = oneshot::channel();
    let mut session = fixture.connect(Some(hold)).await;
    session
        .offer_and_prepare(&fixture.offer, time::Duration::seconds(5))
        .await;
    let request = held_source_request(held).await;
    session.wait_for_idle().await;
    request.release().await;
    session.flush_observations().await;
    session.assert_never_accepted(&fixture.offer);
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn declines_a_second_offer_while_the_first_assignment_keeps_working() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    let pid = fixture.step_pid();
    let mut second = fixture.offer.clone();
    second["messageId"] = "cmsg_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second["payload"]["effectId"] = "eff_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second["payload"]["assignmentId"] = "asn_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second["payload"]["runId"] = "run_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second["payload"]["attemptId"] = "atm_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    session.socket.send_frame(&second).await;
    let rejected = session.expect(&second, "assignment_rejected").await;
    assert_eq!(
        rejected["payload"]["decline"]["type"], "capacity_unavailable",
        "{rejected}"
    );
    assert_eq!(test_kill_process(pid), Ok(()));
    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
}

#[tokio::test]
async fn replaying_an_applied_start_effect_runs_the_step_once() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = fixture.connect(None).await;
    let start = session.start(&fixture.offer).await;
    let pid = fixture.step_pid();
    session.socket.send_frame(&start).await;
    session.flush_observations().await;
    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
    let pids = fs::read_to_string(&fixture.step_pids).unwrap();
    assert_eq!(
        pids.lines().collect::<Vec<_>>(),
        [pid.as_raw_nonzero().to_string()]
    );
    assert_eq!(
        session
            .observed
            .iter()
            .filter(|frame| frame["type"] == "execution_started")
            .count(),
        1
    );
}
