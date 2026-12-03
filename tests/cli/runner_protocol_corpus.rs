use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::{
    Error, Message, error::ProtocolError, protocol::frame::coding::CloseCode,
};
use useful_test_support::watchdog::host_scaled_watchdog;

use super::gateway::{
    RunnerMessage, accept_runner_connection, accept_runner_socket, cloud_welcome, protocol_schema,
};
use super::runner_enrollment::serve_command;
use super::runner_status::ServeStatusFixture;

struct Fixture {
    name: String,
    text: String,
    frame: Value,
}

impl Fixture {
    fn kind(&self) -> &str {
        self.frame["type"].as_str().unwrap()
    }

    fn direction(&self) -> &str {
        let direction = self.frame["direction"].as_str().unwrap();
        assert!(
            matches!(direction, "cloud_to_runner" | "runner_to_cloud"),
            "{}: unknown direction {direction}",
            self.name
        );
        direction
    }
}

fn fixtures(directory: &str) -> Vec<Fixture> {
    let directory = crate::fixture_root()
        .join("tests/fixtures/runner-protocol/v1")
        .join(directory);
    let mut paths = fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("read {}: {error}", directory.display()))
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    paths.sort();
    assert!(!paths.is_empty(), "{} has no fixtures", directory.display());
    paths
        .into_iter()
        .map(|path| {
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            let frame = serde_json::from_str(&text)
                .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            Fixture { name, text, frame }
        })
        .collect()
}

#[test]
fn gateway_validator_agrees_with_the_fixture_corpus() {
    let schema = protocol_schema();
    for fixture in fixtures("valid") {
        schema
            .validate(&fixture.frame)
            .unwrap_or_else(|error| panic!("{} ({}): {error}", fixture.name, fixture.direction()));
    }
    for fixture in fixtures("invalid") {
        assert!(
            schema.validate(&fixture.frame).is_err(),
            "{} ({}): Gateway accepted an invalid frame",
            fixture.name,
            fixture.direction()
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionOutcome {
    Pong,
    Drained,
    UnmatchedArtifactResponse,
    ProtocolClose,
}

#[tokio::test]
async fn delivers_valid_cloud_frames_through_runner_sessions() {
    deliver_fixtures("valid", |fixture| match fixture.kind() {
        "welcome" if fixture.frame["payload"]["registrationMode"] == "draining" => {
            SessionOutcome::Drained
        }
        // A fresh runner holds no assignment, so a welcome that answers one is refused.
        "welcome" if answers_an_assignment(fixture) => SessionOutcome::ProtocolClose,
        "registration_mode" if fixture.frame["payload"]["mode"] == "draining" => {
            SessionOutcome::Drained
        }
        "artifact_carrier_confirmation"
        | "artifact_carrier_registration"
        | "artifact_result_confirmation"
        | "artifact_result_registration" => SessionOutcome::UnmatchedArtifactResponse,
        // The fixed acknowledgement names an ID other than the live hello's.
        "observation_ack" => SessionOutcome::ProtocolClose,
        _ => SessionOutcome::Pong,
    })
    .await;
}

#[tokio::test]
async fn refuses_invalid_cloud_frames_through_runner_sessions() {
    deliver_fixtures("invalid", |_| SessionOutcome::ProtocolClose).await;
}

async fn deliver_fixtures(directory: &str, expected: impl Fn(&Fixture) -> SessionOutcome) {
    let mut sessions = JoinSet::new();
    for fixture in fixtures(directory) {
        if fixture.direction() != "cloud_to_runner" {
            continue;
        }
        let outcome = expected(&fixture);
        sessions.spawn(async move {
            host_scaled_watchdog(
                format!("runner session for {}", fixture.name),
                Duration::from_secs(25),
                deliver_fixture(fixture, outcome),
            )
            .await;
        });
    }
    assert!(!sessions.is_empty(), "{directory} has no Cloud fixtures");
    let mut failures = Vec::new();
    while let Some(result) = sessions.join_next().await {
        if let Err(error) = result {
            failures.push(error.to_string());
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn answers_an_assignment(fixture: &Fixture) -> bool {
    fixture.frame["payload"]["assignmentAnswers"]
        .as_array()
        .is_some_and(|answers| !answers.is_empty())
}

async fn deliver_fixture(fixture: Fixture, expected: SessionOutcome) {
    const BARRIER: &[u8] = b"fixture-received";
    let name = &fixture.name;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let config = ServeStatusFixture::new(&endpoint);
    let home = tempfile::tempdir().unwrap();
    let mut runner = tokio::process::Command::from(serve_command(&[
        "--config",
        &config.config,
        "--exit-when-drained",
    ]))
    .env("HOME", home.path())
    .env("USEFUL_HOME", home.path().join("useful"))
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true)
    .spawn()
    .unwrap();

    let mut socket = accept_runner_socket(accept_runner_connection(&listener).await).await;
    let hello = socket.receive_hello().await;
    if fixture.kind() == "observation_ack" {
        assert_ne!(
            fixture.frame["payload"]["acknowledgedMessageId"], hello["messageId"],
            "{name}: the fixed observation must be unmatched"
        );
    }
    let is_welcome = fixture.kind() == "welcome"
        && (expected != SessionOutcome::ProtocolClose || answers_an_assignment(&fixture));
    if !is_welcome {
        socket.send(cloud_welcome()).await.unwrap();
        socket.acknowledge(&hello).await.unwrap();
    }
    socket
        .send(Message::Text(fixture.text.into()))
        .await
        .unwrap_or_else(|error| panic!("{name}: send fixture: {error}"));
    if is_welcome && expected == SessionOutcome::Pong {
        socket.acknowledge(&hello).await.unwrap();
    }
    let ping = if expected == SessionOutcome::Pong {
        Some(socket.send(Message::Ping(BARRIER.into())).await)
    } else {
        None
    };

    loop {
        match socket.receive().await {
            Some(Ok(RunnerMessage::Frame(frame))) => {
                assert!(
                    expected != SessionOutcome::ProtocolClose,
                    "{name}: runner sent a frame after the invalid Cloud frame: {frame}"
                );
                socket.acknowledge(&frame).await.unwrap();
            }
            Some(Ok(RunnerMessage::Control(Message::Pong(payload))))
                if expected == SessionOutcome::Pong && payload.as_ref() == BARRIER =>
            {
                ping.unwrap().unwrap();
                runner.kill().await.unwrap();
                return;
            }
            Some(Ok(RunnerMessage::Control(Message::Close(close)))) => {
                let code = close.as_ref().map(|close| close.code);
                if expected == SessionOutcome::ProtocolClose {
                    assert_eq!(code, Some(CloseCode::Protocol), "{name}: {close:?}");
                } else if expected == SessionOutcome::Drained {
                    assert_ne!(code, Some(CloseCode::Protocol), "{name}: {close:?}");
                } else {
                    panic!("{name}: runner closed with {close:?}");
                }
                break;
            }
            Some(Ok(RunnerMessage::Control(_))) => {}
            Some(Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake))) | None
                if matches!(
                    expected,
                    SessionOutcome::UnmatchedArtifactResponse | SessionOutcome::Drained
                ) =>
            {
                break;
            }
            ending => panic!("{name}: unexpected session ending: {ending:?}"),
        }
    }
    let status = runner.wait().await.unwrap();
    assert_eq!(
        status.success(),
        expected == SessionOutcome::Drained,
        "{name}: {status}"
    );
}

#[derive(Debug)]
enum RunnerFrameCoverage {
    Session(&'static str),
}

use RunnerFrameCoverage::Session;

const ACCEPTED_ASSIGNMENT: RunnerFrameCoverage =
    Session("executes_an_accepted_assignment_and_reports_its_finish");
const ARTIFACT_CARRIER: RunnerFrameCoverage =
    Session("uploads_and_confirms_each_export_carrier_before_registering_the_result");
const SHUTDOWN: RunnerFrameCoverage =
    Session("sigterm_while_cloud_holds_start_authorization_interrupts_without_running_a_step");
const OPENING: RunnerFrameCoverage =
    Session("welcomes_the_runner_and_acknowledges_its_observations");

const RUNNER_FRAME_COVERAGE: &[(&str, RunnerFrameCoverage)] = &[
    ("artifact_carrier_confirm", ARTIFACT_CARRIER),
    ("artifact_carrier_register", ARTIFACT_CARRIER),
    (
        "artifact_result_confirm",
        Session("delivers_the_registered_result_after_put_success_or_precondition_failed"),
    ),
    ("artifact_result_register", ACCEPTED_ASSIGNMENT),
    ("assignment_accepted", ACCEPTED_ASSIGNMENT),
    (
        "assignment_cancellation_applied",
        Session("gracefully_cancels_a_running_step_and_reaps_its_process"),
    ),
    (
        "assignment_interrupted",
        Session("cancellation_before_start_or_during_authorization_never_runs_a_step"),
    ),
    ("assignment_preparation_progress", ACCEPTED_ASSIGNMENT),
    ("assignment_preparing", ACCEPTED_ASSIGNMENT),
    (
        "assignment_rejected",
        Session("rejects_a_workflow_digest_that_does_not_match_the_source"),
    ),
    (
        "continuation_ready",
        Session("acknowledges_continuation_ready_and_resumes_the_released_wait_once"),
    ),
    ("effect_acknowledged", OPENING),
    (
        "execution_aborted",
        Session("a_blocked_workflow_git_socket_aborts_execution"),
    ),
    ("execution_finished", ACCEPTED_ASSIGNMENT),
    ("execution_interrupted", SHUTDOWN),
    (
        "execution_released",
        Session("stores_a_waiting_record_before_releasing_and_takes_another_offer"),
    ),
    ("execution_started", ACCEPTED_ASSIGNMENT),
    ("execution_transition", ACCEPTED_ASSIGNMENT),
    ("hello", OPENING),
    (
        "run_control_applied",
        Session("approval_of_another_wait_is_skipped_and_current_approval_resumes"),
    ),
    (
        "run_wait_event_applied",
        Session("current_cloud_wait_event_resumes_the_run_and_another_wait_is_skipped"),
    ),
    ("runner_stopping", SHUTDOWN),
    (
        "tree_progress",
        Session("runs_an_offered_tree_and_reports_its_progress_and_exports"),
    ),
    (
        "trigger_delivery_applied",
        Session("trigger_delivery_cancels_a_claimed_run_during_its_external_wait"),
    ),
    ("workspace_retention_report", ACCEPTED_ASSIGNMENT),
];

#[test]
fn accounts_for_every_runner_frame_type_in_the_fixture_corpus() {
    let valid = fixtures("valid");
    let fixture_types = valid
        .iter()
        .filter(|fixture| fixture.direction() == "runner_to_cloud")
        .map(Fixture::kind)
        .collect::<BTreeSet<_>>();
    let mut covered = BTreeMap::new();
    for (kind, coverage) in RUNNER_FRAME_COVERAGE {
        assert!(
            covered.insert(*kind, coverage).is_none(),
            "duplicate {kind}"
        );
        let Session(test) = coverage;
        assert!(!test.is_empty(), "{kind}");
    }
    let covered_types = covered.keys().copied().collect::<BTreeSet<_>>();
    assert_eq!(
        covered_types, fixture_types,
        "Runner frame coverage table: {covered:#?}"
    );
}
