use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error, Message, error::ProtocolError};
use useful_test_support::watchdog::{host_scaled_duration, host_scaled_watchdog};

use super::assignment::{
    AssignmentFixture, Source, WATCHDOG, cloud_frame, complete_records, effect, runner_status,
};
use super::gateway::{
    RunnerMessage, RunnerSession, RunnerWelcome, accept_runner_connection, accept_runner_socket,
    protocol_schema,
};
use super::runner_enrollment::{serve_command, write_private_json};
use super::runner_status::{ServeStatusFixture, enrolled_state_document};
use super::runner_work_root::{assignment_directory, retained_workspace};
use super::{http_response, monotonic_now, poll_until};

pub(super) struct ServingRunner {
    pub(super) child: Child,
    listener: TcpListener,
    config: ServeStatusFixture,
    _home: tempfile::TempDir,
}

impl ServingRunner {
    async fn start() -> Self {
        Self::start_as(None).await
    }

    /// Serves as `runner_id` when given one, and as the status fixture's runner otherwise.
    pub(super) async fn start_as(runner_id: Option<&str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
        let config = ServeStatusFixture::new(&endpoint);
        if let Some(runner_id) = runner_id {
            let mut state = enrolled_state_document(&endpoint);
            state["runnerId"] = runner_id.into();
            write_private_json(&config.state_directory().join("runner.json"), &state);
        }
        let home = tempfile::tempdir().unwrap();
        let child = Command::from(serve_command(&["--config", &config.config]))
            .env("HOME", home.path())
            .env("USEFUL_HOME", home.path().join("useful"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            child,
            listener,
            config,
            _home: home,
        }
    }

    pub(super) async fn upgrade(&self) -> RunnerSession {
        host_scaled_watchdog("runner WebSocket upgrade", WATCHDOG, async {
            accept_runner_socket(accept_runner_connection(&self.listener).await).await
        })
        .await
    }

    async fn reject_upgrade(&self, status: &str) {
        host_scaled_watchdog(
            format!("answer the runner's upgrade {status}"),
            WATCHDOG,
            async {
                let mut request = self.read_upgrade().await;
                request
                    .get_mut()
                    .write_all(&http_response(status, None, b""))
                    .await
                    .unwrap();
            },
        )
        .await;
    }

    async fn read_upgrade(&self) -> BufReader<tokio::net::TcpStream> {
        let stream = accept_runner_connection(&self.listener).await;
        let mut request = BufReader::new(stream);
        let mut line = String::new();
        request.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET /v1/runner/connect HTTP/1.1\r\n");
        loop {
            line.clear();
            assert_ne!(request.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                return request;
            }
        }
    }

    fn status(&self) -> Value {
        let config: Value =
            serde_json::from_slice(&fs::read(&self.config.config).unwrap()).unwrap();
        let socket = Path::new(config["controlSocketPath"].as_str().unwrap());
        let response = runner_status(socket).unwrap();
        assert_eq!(response["outcome"], "ok");
        response["status"].clone()
    }

    pub(super) async fn assert_terminal_exit(&mut self, cause: &str) {
        self.assert_exit(cause, 1).await;
    }

    async fn assert_exit(&mut self, cause: &str, code: i32) {
        let exit = host_scaled_watchdog(format!("runner exit after {cause}"), WATCHDOG, async {
            tokio::select! {
                biased;
                _ = accept_runner_connection(&self.listener) => {
                    panic!("unexpected runner upgrade after {cause}");
                }
                status = self.child.wait() => status.unwrap(),
            }
        })
        .await;
        assert_eq!(exit.code(), Some(code), "runner exit after {cause}: {exit}");
    }
}

async fn hello(socket: &mut RunnerSession) -> Value {
    host_scaled_watchdog("runner hello", WATCHDOG, socket.receive_hello()).await
}

async fn welcome(socket: &mut RunnerSession, hello: &Value, policy: RunnerWelcome<'_>) {
    socket.send(policy.continuing(hello)).await.unwrap();
    socket.acknowledge(hello).await.unwrap();
}

async fn synchronize(socket: &mut RunnerSession) {
    const BARRIER: &[u8] = b"runner-reconnect";
    socket.send(Message::Ping(BARRIER.into())).await.unwrap();
    host_scaled_watchdog("runner to answer the Gateway's ping", WATCHDOG, async {
        loop {
            match socket.receive().await {
                Some(Ok(RunnerMessage::Control(Message::Pong(payload))))
                    if payload.as_ref() == BARRIER =>
                {
                    return;
                }
                Some(Ok(RunnerMessage::Control(Message::Pong(_) | Message::Ping(_)))) => {}
                frame => panic!("unexpected frame before the runner's pong: {frame:?}"),
            }
        }
    })
    .await;
}

async fn close(socket: &mut RunnerSession, code: Option<CloseCode>) {
    socket
        .send(Message::Close(code.map(|code| CloseFrame {
            code,
            reason: "".into(),
        })))
        .await
        .unwrap();
}

async fn expect_close(socket: &mut RunnerSession, code: CloseCode) {
    host_scaled_watchdog(format!("runner close {code}"), WATCHDOG, async {
        loop {
            match socket.receive().await {
                Some(Ok(RunnerMessage::Control(Message::Close(Some(frame))))) => {
                    assert_eq!(frame.code, code, "runner close: {frame:?}");
                    return;
                }
                Some(Ok(RunnerMessage::Control(Message::Pong(_) | Message::Ping(_)))) => {}
                frame => panic!("expected close {code}, got {frame:?}"),
            }
        }
    })
    .await;
}

async fn effect_receipt(socket: &mut RunnerSession, effect: &Value) -> Value {
    let receipt = host_scaled_watchdog("effect receipt", WATCHDOG, socket.receive_frame())
        .await
        .expect("runner closed before sending an effect receipt");
    assert_eq!(receipt["type"], "effect_acknowledged", "{receipt}");
    assert_eq!(
        receipt["payload"]["effectId"],
        effect["payload"]["effectId"]
    );
    receipt
}

#[tokio::test]
async fn an_unanswered_upgrade_times_out_and_the_runner_retries() {
    let runner = ServingRunner::start().await;
    let mut unanswered = host_scaled_watchdog(
        "read the unanswered upgrade",
        WATCHDOG,
        runner.read_upgrade(),
    )
    .await;
    let waiting_since = monotonic_now();
    let received = host_scaled_watchdog(
        "runner to close its unanswered upgrade",
        WATCHDOG,
        unanswered.read(&mut [0]),
    )
    .await
    .unwrap();
    assert_eq!(
        received, 0,
        "runner sent more bytes after its upgrade request"
    );
    let elapsed = monotonic_now().duration_since(waiting_since);
    let latest = Duration::from_secs(10) + host_scaled_duration(Duration::from_secs(1));
    assert!(
        (Duration::from_secs(9)..=latest).contains(&elapsed),
        "unanswered upgrade closed after {elapsed:?}"
    );

    let mut retry = runner.upgrade().await;
    let opening = hello(&mut retry).await;
    assert_eq!(opening["sequence"], 1);
    welcome(&mut retry, &opening, RunnerWelcome::default()).await;
    synchronize(&mut retry).await;
}

#[tokio::test]
async fn unheld_cancel_trigger_delivery_and_run_control_only_send_receipts() {
    let runner = ServingRunner::start().await;
    let mut socket = runner.upgrade().await;
    let opening = hello(&mut socket).await;
    welcome(&mut socket, &opening, RunnerWelcome::default()).await;
    for (sequence, raw) in [
        include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-cancel.json"),
        include_str!("../fixtures/runner-protocol/v1/valid/cloud-trigger-delivery.json"),
        include_str!("../fixtures/runner-protocol/v1/valid/cloud-run-control-answer.json"),
    ]
    .into_iter()
    .enumerate()
    {
        let effect: Value = serde_json::from_str(raw).unwrap();
        socket.send_frame(&effect).await;
        let receipt = effect_receipt(&mut socket, &effect).await;
        assert_eq!(receipt["sequence"], sequence + 2);
        assert_eq!(receipt["bootId"], opening["bootId"]);
        socket.acknowledge(&receipt).await.unwrap();
        synchronize(&mut socket).await;
    }
}

#[tokio::test]
async fn a_full_observation_window_refills_one_slot_then_reconnects_on_effect_collision() {
    const WINDOW: u64 = 32;
    let release: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/cloud-assignment-release.json"
    ))
    .unwrap();
    let release_numbered = |number| {
        effect(
            &release,
            "assignment_release",
            number,
            json!({"reason": release["payload"]["reason"]}),
        )
    };
    let runner = ServingRunner::start().await;
    let mut first = runner.upgrade().await;
    let opening = hello(&mut first).await;
    welcome(&mut first, &opening, RunnerWelcome::default()).await;

    let mut window = Vec::new();
    for number in 1..=WINDOW {
        let effect = release_numbered(number);
        first.send_frame(&effect).await;
        let receipt = effect_receipt(&mut first, &effect).await;
        assert_eq!(receipt["sequence"], number + 1);
        window.push(receipt);
    }
    let queued = release_numbered(WINDOW + 1);
    first.send_frame(&queued).await;
    synchronize(&mut first).await;
    first.acknowledge(&window[0]).await.unwrap();
    let refill = effect_receipt(&mut first, &queued).await;
    assert_eq!(refill["sequence"], WINDOW + 2);

    let blocked = release_numbered(WINDOW + 2);
    let collision = release_numbered(WINDOW + 3);
    first.send_frame(&blocked).await;
    synchronize(&mut first).await;
    first.send_frame(&collision).await;
    expect_close(&mut first, CloseCode::Away).await;

    let mut replacement = runner.upgrade().await;
    let reconnect_hello = hello(&mut replacement).await;
    assert_eq!(reconnect_hello["bootId"], opening["bootId"]);
    welcome(&mut replacement, &reconnect_hello, RunnerWelcome::default()).await;
    for replay in [&blocked, &collision] {
        replacement.send_frame(replay).await;
        let receipt = effect_receipt(&mut replacement, replay).await;
        replacement.acknowledge(&receipt).await.unwrap();
        synchronize(&mut replacement).await;
    }
}

#[tokio::test]
async fn reconnect_clears_omitted_modes_and_the_offer_overrides_the_welcome() {
    let runner = ServingRunner::start().await;
    let mut first = runner.upgrade().await;
    let opening = hello(&mut first).await;
    let named_modes = RunnerWelcome {
        registration_mode: Some("draining"),
        credential_mode: Some("host"),
        ..RunnerWelcome::default()
    };
    welcome(&mut first, &opening, named_modes).await;
    synchronize(&mut first).await;
    assert_eq!(runner.status()["credentialMode"], "host");

    let registration_mode =
        |number, mode| cloud_frame("registration_mode", number, json!({"mode": mode}));
    for number in [10, 11] {
        first
            .send_frame(&registration_mode(number, "enabled"))
            .await;
        synchronize(&mut first).await;
    }
    let mut offered: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/cloud-assignment-offer.json"
    ))
    .unwrap();
    offered["payload"]["credentialMode"] = "cloud".into();
    first.send_frame(&offered).await;
    let receipt = effect_receipt(&mut first, &offered).await;
    first.acknowledge(&receipt).await.unwrap();
    assert_eq!(runner.status()["credentialMode"], "cloud");
    let offered_observation =
        host_scaled_watchdog("offer observation", WATCHDOG, first.receive_frame())
            .await
            .unwrap();
    assert_eq!(
        offered_observation["payload"]["assignmentId"],
        offered["payload"]["assignmentId"]
    );
    first.acknowledge(&offered_observation).await.unwrap();
    close(&mut first, None).await;

    let mut second = runner.upgrade().await;
    let next = hello(&mut second).await;
    assert_eq!(next["bootId"], opening["bootId"]);
    welcome(&mut second, &next, RunnerWelcome::default()).await;
    synchronize(&mut second).await;
    assert!(runner.status().get("credentialMode").is_none());
    // A second enabled record is only emitted if omission cleared the earlier enabled mode.
    second.send_frame(&registration_mode(12, "enabled")).await;
    synchronize(&mut second).await;
    close(&mut second, None).await;

    let log = runner.status()["logPath"].as_str().unwrap().to_owned();
    let (_, modes) = super::poll_until(
        "the replacement session to record its disconnect",
        || {
            let mut disconnected = false;
            let mut modes = Vec::new();
            for record in fs::read_to_string(&log)
                .unwrap()
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            {
                if record["event.name"] == "runner.registration_mode" {
                    modes.push(record["um.runner.registration_mode"].clone());
                }
                if record["event.name"] == "runner.gateway_connection"
                    && record["um.connection.attempt"] == 2
                {
                    disconnected = true;
                    break;
                }
            }
            (disconnected, modes)
        },
        |(disconnected, _)| *disconnected,
    );
    assert_eq!(modes, ["draining", "enabled", "enabled"]);
}

#[tokio::test]
async fn retryable_closes_keep_the_boot_within_successive_backoff_caps() {
    let batches: &[&[Option<CloseCode>]] = &[
        &[
            Some(CloseCode::Normal),
            Some(CloseCode::Away),
            Some(CloseCode::Error),
        ],
        &[Some(CloseCode::Library(4000)), None],
    ];
    for codes in batches {
        let runner = ServingRunner::start().await;
        let mut socket = runner.upgrade().await;
        let authorization = socket.authorization.clone();
        let mut opening = hello(&mut socket).await;
        let boot = opening["bootId"].clone();
        for (&code, cap_seconds) in codes.iter().zip([1, 2, 4]) {
            welcome(&mut socket, &opening, RunnerWelcome::default()).await;
            synchronize(&mut socket).await;
            let closed_at = monotonic_now();
            close(&mut socket, code).await;
            socket = runner.upgrade().await;
            let delay = monotonic_now().duration_since(closed_at);
            let cap = Duration::from_secs(cap_seconds);
            let slack = host_scaled_duration(Duration::from_millis(250));
            assert!(
                delay <= cap + slack,
                "close {code:?} retried after {delay:?}, cap {cap:?}"
            );
            assert_eq!(socket.authorization, authorization);
            opening = hello(&mut socket).await;
            assert_eq!(opening["bootId"], boot, "close {code:?}");
        }
    }
}

#[tokio::test]
async fn reconnect_uses_the_next_identity_only_after_the_opening_ack() {
    let runner = ServingRunner::start().await;
    let mut first = runner.upgrade().await;
    let original = hello(&mut first).await;
    welcome(&mut first, &original, RunnerWelcome::default()).await;
    synchronize(&mut first).await;
    close(&mut first, None).await;

    let mut second = runner.upgrade().await;
    let next = hello(&mut second).await;
    let unacknowledged = second.last_frame_text().to_owned();
    assert_eq!(next["bootId"], original["bootId"]);
    assert_ne!(next["messageId"], original["messageId"]);
    assert_eq!(next["sequence"], original["sequence"].as_u64().unwrap() + 1);
    second
        .send(RunnerWelcome::default().message())
        .await
        .unwrap();
    synchronize(&mut second).await;
    close(&mut second, None).await;

    let mut third = runner.upgrade().await;
    let replay = hello(&mut third).await;
    assert_eq!(replay, next);
    assert_eq!(third.last_frame_text(), unacknowledged);
}

#[tokio::test]
async fn reconnect_replays_an_unacknowledged_execution_finish_byte_for_byte() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    let finished = |frame: &Value| {
        frame["type"] == "execution_finished"
            && frame["payload"]["assignmentId"] == fixture.offer["payload"]["assignmentId"]
    };
    let original = session
        .until_before_ack("execution_finished", finished)
        .await;
    let original_text = session.socket.last_frame_text().to_owned();
    session.reconnect().await;
    let replay = session
        .until_before_ack("replayed execution_finished", finished)
        .await;
    assert_eq!(replay["messageId"], original["messageId"]);
    assert_eq!(replay["sequence"], original["sequence"]);
    assert_eq!(session.socket.last_frame_text(), original_text);
    session.socket.acknowledge(&replay).await.unwrap();
    session.flush_observations().await;
    assert!(
        !session.observed.iter().any(finished),
        "execution_finished was sent more than once"
    );
}

#[tokio::test]
async fn a_stop_or_drop_answer_discards_an_unacknowledged_finish() {
    for answer in ["stop", "drop"] {
        let fixture = AssignmentFixture::new(false, Source::Available);
        let offer = &fixture.offer;
        let assignment_id = &offer["payload"]["assignmentId"];
        let mut session = fixture.connect(None).await;
        session.start(offer).await;
        let finished = |frame: &Value| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == *assignment_id
        };
        session
            .until_before_ack("execution_finished", finished)
            .await;

        let config: Value =
            serde_json::from_slice(&fs::read(session.config_path()).unwrap()).unwrap();
        let control_socket = PathBuf::from(config["controlSocketPath"].as_str().unwrap());
        tokio::task::spawn_blocking(move || {
            poll_until(
                "the runner to hold a finishing assignment",
                || runner_status(&control_socket),
                |response| {
                    response.as_ref().is_ok_and(|response| {
                        response["outcome"] == "ok"
                            && response["status"]["assignmentCounts"]["finishing"] == 1
                    })
                },
            )
            .unwrap();
        })
        .await
        .unwrap();

        let workspace = assignment_directory(&session, offer).join("workspace");
        assert!(workspace.is_dir(), "finishing assignment has no workspace");
        session.reconnect_answering(answer).await;
        assert_eq!(
            session.hello["payload"]["heldAssignments"],
            json!([{"assignmentId": assignment_id, "state": "finishing"}]),
            "reconnect with {answer}"
        );

        if answer == "stop" {
            let retained = retained_workspace(&mut session, offer).await;
            assert_eq!(retained, workspace);
            assert!(workspace.is_dir(), "stopped assignment lost its workspace");
        } else {
            session.wait_for_idle().await;
            assert!(!workspace.exists(), "dropped assignment kept its workspace");
        }
        session.flush_observations().await;
        assert!(
            !session.observed.iter().any(finished),
            "reconnect with {answer} replayed execution_finished"
        );
        if answer == "drop" {
            assert!(
                !session.observed.iter().any(|frame| {
                    frame["type"] == "workspace_retention_report"
                        && frame["payload"]["assignmentId"] == *assignment_id
                }),
                "dropped assignment reported workspace retention"
            );
        }
    }
}

#[tokio::test]
async fn a_missing_welcome_abandons_the_socket_without_sending_a_close() {
    let runner = ServingRunner::start().await;
    let mut first = runner.upgrade().await;
    let _ = hello(&mut first).await;
    let waiting_since = monotonic_now();
    let received =
        host_scaled_watchdog("runner to time out waiting for welcome", WATCHDOG, async {
            loop {
                match first.receive().await {
                    Some(Ok(RunnerMessage::Control(Message::Ping(_) | Message::Pong(_)))) => {}
                    frame => return frame,
                }
            }
        })
        .await;
    let elapsed = monotonic_now().duration_since(waiting_since);
    assert!(
        matches!(
            received,
            None | Some(Err(Error::Protocol(
                ProtocolError::ResetWithoutClosingHandshake
            )))
        ),
        "expected disconnect without a close frame: {received:?}"
    );
    let latest = Duration::from_secs(5) + host_scaled_duration(Duration::from_secs(1));
    assert!(
        (Duration::from_secs(4)..=latest).contains(&elapsed),
        "welcome timeout after {elapsed:?}"
    );
    let _ = hello(&mut runner.upgrade().await).await;
}

#[tokio::test]
async fn inbound_silence_gets_a_going_away_close_before_reconnecting() {
    let runner = ServingRunner::start().await;
    let mut first = runner.upgrade().await;
    let opening = hello(&mut first).await;
    let welcome_policy = RunnerWelcome {
        ping_interval_seconds: 1,
        pong_timeout_seconds: 2,
        ..RunnerWelcome::default()
    };
    let silent_since = monotonic_now();
    welcome(&mut first, &opening, welcome_policy).await;
    first.stop_replying();
    expect_close(&mut first, CloseCode::Away).await;
    let elapsed = monotonic_now().duration_since(silent_since);
    let latest = Duration::from_secs(2) + host_scaled_duration(Duration::from_secs(1));
    assert!(
        (Duration::from_millis(1750)..=latest).contains(&elapsed),
        "inbound silence close after {elapsed:?}"
    );
    let next = hello(&mut runner.upgrade().await).await;
    assert_eq!(opening["bootId"], next["bootId"]);
}

#[tokio::test]
async fn a_gateway_text_frame_above_the_limit_gets_a_terminal_protocol_close() {
    let mut runner = ServingRunner::start().await;
    let mut socket = runner.upgrade().await;
    let opening = hello(&mut socket).await;
    welcome(&mut socket, &opening, RunnerWelcome::default()).await;
    synchronize(&mut socket).await;

    // A valid frame padded with JSON whitespace isolates the size limit.
    for (number, bytes) in [(1, 262_144), (2, 262_145)] {
        let frame = cloud_frame("registration_mode", number, json!({"mode": "enabled"}));
        protocol_schema().validate(&frame).unwrap();
        let mut text = frame.to_string();
        text.extend(std::iter::repeat_n(' ', bytes - text.len()));
        socket.send(Message::Text(text.into())).await.unwrap();
        if bytes == 262_144 {
            synchronize(&mut socket).await;
        }
    }
    expect_close(&mut socket, CloseCode::Protocol).await;
    runner
        .assert_terminal_exit("an oversized Gateway frame")
        .await;
}

#[tokio::test]
async fn policy_unsupported_and_size_closes_end_the_runner() {
    for code in [CloseCode::Policy, CloseCode::Unsupported, CloseCode::Size] {
        let mut runner = ServingRunner::start().await;
        let mut socket = runner.upgrade().await;
        let opening = hello(&mut socket).await;
        welcome(&mut socket, &opening, RunnerWelcome::default()).await;
        synchronize(&mut socket).await;
        close(&mut socket, Some(code)).await;
        runner
            .assert_terminal_exit(&format!("Gateway close {code}"))
            .await;
    }
}

#[tokio::test]
async fn a_close_refusing_admission_before_the_welcome_exits_5_once_and_releases_the_boot() {
    // SC-RUNNERVERSION-1: Cloud refuses admission after hello and before welcome.
    for code in [CloseCode::Policy, CloseCode::Unsupported, CloseCode::Size] {
        let mut runner = ServingRunner::start().await;
        let mut socket = runner.upgrade().await;
        let opening = hello(&mut socket).await;
        let boot_directory = runner
            .config
            .work_root()
            .join(opening["bootId"].as_str().unwrap());
        assert!(
            boot_directory.is_dir(),
            "runner did not create its boot directory"
        );
        close(&mut socket, Some(code)).await;
        runner
            .assert_exit(&format!("pre-welcome Gateway close {code}"), 5)
            .await;
        assert!(
            !boot_directory.exists(),
            "close {code} left its boot directory"
        );

        let log = fs::read(runner.config.state_directory().join("logs/runner.log")).unwrap();
        let records: Vec<_> = complete_records(&log)
            .filter(|record| record["event.name"] == "runner.gateway_connection")
            .collect();
        assert_eq!(
            records.len(),
            1,
            "connection records after close {code}: {records:?}"
        );
        let record = &records[0];
        assert_eq!(
            record["um.connection.failure_kind"], "terminal_protocol",
            "{record}"
        );
        assert!(record.get("um.connection.backoff_ms").is_none(), "{record}");
    }
}

#[tokio::test]
async fn bad_request_upgrade_is_terminal_and_other_gateway_errors_retry() {
    let mut runner = ServingRunner::start().await;
    runner.reject_upgrade("400 Bad Request").await;
    runner.assert_exit("upgrade answered 400", 5).await;

    for status in [
        "403 Forbidden",
        "429 Too Many Requests",
        "503 Service Unavailable",
    ] {
        let runner = ServingRunner::start().await;
        runner.reject_upgrade(status).await;
        let mut socket = runner.upgrade().await;
        let opening = hello(&mut socket).await;
        welcome(&mut socket, &opening, RunnerWelcome::default()).await;
        synchronize(&mut socket).await;
    }
}

#[tokio::test]
async fn an_invalid_welcome_is_terminal() {
    let unheld_answer = RunnerWelcome::default().answering(serde_json::json!([{
        "assignmentId": "asn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "answer": "continue"
    }]));
    let invalid_pong_interval = RunnerWelcome {
        ping_interval_seconds: 2,
        pong_timeout_seconds: 3,
        ..RunnerWelcome::default()
    }
    .message();
    for (welcome, cause) in [
        (
            unheld_answer,
            "an answer for an assignment the runner does not hold",
        ),
        (
            invalid_pong_interval,
            "a pong timeout below twice the ping interval",
        ),
    ] {
        let mut runner = ServingRunner::start().await;
        let mut socket = runner.upgrade().await;
        let _ = hello(&mut socket).await;
        socket.send(welcome).await.unwrap();
        runner.assert_terminal_exit(cause).await;
    }
}
