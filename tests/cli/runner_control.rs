use std::fs;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _, symlink};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use useful_test_support::RefusedPort;
use useful_test_support::watchdog::{host_scaled_duration, host_scaled_watchdog};

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, control_exchange, control_schema,
    release_step_gate, runner_status, source_response, wait_for_step_pid,
};
use super::gateway::{
    GatewayTask, RunnerHttpReply, RunnerWelcome, accept_runner_connection,
    accept_runner_connection_answering, accept_runner_socket, serve_runner_http,
};
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_control_answers::{OVERVIEW_REQUEST, fixture};
use super::runner_enrollment::{ConnectionWitness, ServeProcess, StandardInput, serve_command};
use super::runner_prune::{INVALID_REQUEST_RESPONSE, answer_bytes};
use super::runner_status::{STATUS_REQUEST, ServeStatusFixture};
use super::{http_response, monotonic_now, poll_until, run};

const SYNC_REQUEST: &[u8] =
    include_bytes!("../fixtures/runner-control/v1/valid/sync-credentials-request.json");
const RELOAD_REQUEST: &[u8] =
    include_bytes!("../fixtures/runner-control/v1/valid/reload-credential-request.json");
const SIGN_INS: &[u8] = b"/v1/runner/credentials/sign-ins";

fn read_document(path: &str) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub(super) fn socket_path(config: &str) -> PathBuf {
    PathBuf::from(read_document(config)["controlSocketPath"].as_str().unwrap())
}

fn enrolled_state(config: &str) -> Value {
    read_document(read_document(config)["runnerStatePath"].as_str().unwrap())
}

fn serve(fixture: &ServeStatusFixture) -> ServeProcess {
    let home = Path::new(&fixture.config).parent().unwrap();
    let mut command = serve_command(&["--config", &fixture.config]);
    command
        .env("HOME", home)
        .env("USEFUL_HOME", home.join("useful"));
    ServeProcess::start(command, StandardInput::Null)
}

fn wait_for_control(socket: &Path, serve: &mut ServeProcess) {
    poll_until(
        "the runner to answer its control socket",
        || {
            assert_eq!(serve.exited(), None, "runner exited before serving control");
            runner_status(socket)
        },
        Result::is_ok,
    )
    .unwrap();
}

fn control_response(bytes: &[u8]) -> Value {
    assert_eq!(
        bytes.iter().position(|byte| *byte == b'\n'),
        bytes.len().checked_sub(1),
        "expected one LF-terminated answer: {bytes:?}"
    );
    assert!(
        !bytes.is_empty(),
        "runner closed the socket without answering"
    );
    let value: Value = serde_json::from_slice(bytes).unwrap();
    control_schema()
        .validate(&value)
        .unwrap_or_else(|error| panic!("invalid control response {value}: {error}"));
    value
}

fn answer(socket: &Path, request: &[u8]) -> Value {
    control_response(&control_exchange(socket, request))
}

pub(super) fn overview(socket: &Path) -> Value {
    let response = answer(socket, OVERVIEW_REQUEST);
    assert_eq!(response["outcome"], "overview", "{response}");
    assert_eq!(response["schemaVersion"], 2, "{response}");
    response["overview"].clone()
}

fn assert_error(answer: &Value, code: &str) {
    assert_eq!(
        *answer,
        json!({"schemaVersion": 1, "outcome": "error", "error": code})
    );
}

#[test]
fn serves_the_invalid_request_corpus_and_rejects_the_retired_sync_operation() {
    let refused = RefusedPort::hold();
    let enrolled =
        ServeStatusFixture::new(&format!("ws://{}/v1/runner/connect", refused.address()));
    let socket = socket_path(&enrolled.config);
    let mut serve = serve(&enrolled);
    wait_for_control(&socket, &mut serve);

    for name in [
        "assignment-request-extra-field.json",
        "assignment-request-without-assignment-id.json",
        "drain-registration-request-extra-member.json",
        "extra-request-field.json",
        "kept-request-without-all.json",
        "overview-request-extra-field.json",
        "prune-request-all-not-boolean.json",
        "prune-request-extra-field.json",
        "unsupported-operation.json",
        "unsupported-request-version.json",
    ] {
        let expected = if name == "unsupported-request-version.json" {
            b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"unsupported_version\"}\n"
                .as_slice()
        } else {
            INVALID_REQUEST_RESPONSE
        };
        assert_eq!(
            control_exchange(&socket, &fixture(&format!("invalid/{name}"))),
            expected,
            "{name}"
        );
    }
    assert_eq!(
        control_exchange(
            &socket,
            b"{\"schemaVersion\":1,\"operation\":\"sync_agent_logins\"}\n"
        ),
        INVALID_REQUEST_RESPONSE
    );
}

fn empty_sign_ins() -> Vec<u8> {
    source_response(
        "200 OK",
        json!({"schemaVersion": 1, "signIns": [], "sessions": []}),
    )
}

fn valid_request_routes(request: &[u8]) -> RunnerHttpReply {
    match request.split(|byte| *byte == b' ').nth(1).unwrap() {
        SIGN_INS => empty_sign_ins(),
        b"/v1/runner/registration/drain" => source_response("204 No Content", Value::Null),
        _ => source_response("404 Not Found", Value::Null),
    }
    .into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_schema_valid_answers_to_the_valid_request_corpus() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let enrolled = ServeStatusFixture::new(&endpoint);
    let socket = socket_path(&enrolled.config);
    let mut serve = serve(&enrolled);
    wait_for_control(&socket, &mut serve);

    let stream = host_scaled_watchdog(
        "runner upgrade",
        WATCHDOG,
        accept_runner_connection_answering(&listener, &valid_request_routes),
    )
    .await;
    let mut cloud = accept_runner_socket(stream).await;
    let hello = cloud.receive_hello().await;
    assert_error(&answer(&socket, SYNC_REQUEST), "not_yet_connected");

    let _http = serve_runner_http(listener, valid_request_routes);
    cloud
        .send(RunnerWelcome::default().message())
        .await
        .unwrap();
    cloud.acknowledge(&hello).await.unwrap();
    poll_until(
        "the runner to learn its welcome",
        || runner_status(&socket),
        |status| {
            status
                .as_ref()
                .is_ok_and(|status| status["status"]["connectionState"] == "connected")
        },
    )
    .unwrap();

    let synced = answer(&socket, SYNC_REQUEST);
    assert_eq!(synced["outcome"], "synced", "{synced}");

    let shown = overview(&socket);
    let state = enrolled_state(&enrolled.config);
    let version = run(&["version", "--json"]);
    assert!(version.status.success(), "{version:?}");
    let version: Value = serde_json::from_slice(&version.stdout).unwrap();
    assert_eq!(shown["runner"]["runnerId"], state["runnerId"]);
    assert_eq!(shown["runner"]["bootId"], hello["bootId"]);
    assert_eq!(shown["runner"]["version"], version["version"]);
    assert_eq!(shown["runner"]["processState"], "running");
    assert_eq!(shown["connection"]["state"], "connected");
    assert!(shown["credentials"].is_object(), "{shown}");

    for (name, outcome) in [
        ("status-request.json", "ok"),
        ("kept-request.json", "kept"),
        ("kept-all-request.json", "kept"),
        ("prune-request.json", "pruned"),
        ("drain-registration-request.json", "drained"),
    ] {
        let response = answer(&socket, &fixture(&format!("valid/{name}")));
        assert_eq!(response["outcome"], outcome, "{name}: {response}");
    }

    let not_held = fixture("valid/assignment-not-held-response.json");
    for name in ["assignment-request.json", "assignment-root-request.json"] {
        let response = control_exchange(&socket, &fixture(&format!("valid/{name}")));
        assert_eq!(response, not_held, "{name}");
        assert_error(&control_response(&response), "assignment_not_held");
    }
    assert_error(&answer(&socket, RELOAD_REQUEST), "no_pending_credential");
}

#[test]
fn counts_the_line_feed_toward_the_request_limit_and_times_out_an_open_line() {
    let refused = RefusedPort::hold();
    let fixture = ServeStatusFixture::new(&format!("ws://{}/v1/runner/connect", refused.address()));
    let socket = socket_path(&fixture.config);
    let mut serve = serve(&fixture);
    wait_for_control(&socket, &mut serve);

    let mut request = STATUS_REQUEST.strip_suffix(b"\n").unwrap().to_vec();
    request.resize(4_095, b' ');
    request.push(b'\n');
    assert_eq!(answer(&socket, &request)["outcome"], "ok");
    request.insert(4_095, b' ');
    assert_eq!(
        control_exchange(&socket, &request),
        INVALID_REQUEST_RESPONSE
    );
    assert_eq!(
        control_exchange(&socket, b"not-json\n"),
        INVALID_REQUEST_RESPONSE
    );

    let started = monotonic_now();
    assert_eq!(control_exchange(&socket, b"{"), INVALID_REQUEST_RESPONSE);
    let elapsed = monotonic_now().duration_since(started);
    assert!(elapsed >= Duration::from_millis(1_900), "{elapsed:?}");
    assert!(
        elapsed < host_scaled_duration(Duration::from_secs(5)),
        "{elapsed:?}"
    );
}

#[test]
fn idle_status_before_welcome_is_bounded_and_keeps_enrolled_state_private() {
    let witness = ConnectionWitness::new();
    let fixture = ServeStatusFixture::new(&witness.url);
    let socket = socket_path(&fixture.config);
    let mut serve = serve(&fixture);
    wait_for_control(&socket, &mut serve);

    let raw = control_exchange(&socket, STATUS_REQUEST);
    let response = control_response(&raw);
    let status = &response["status"];
    let state = enrolled_state(&fixture.config);
    assert_eq!(response["outcome"], "ok");
    assert!(status.get("credentialMode").is_none(), "{status}");
    assert_eq!(
        status["assignmentCounts"],
        json!({"preparing": 0, "accepted": 0, "running": 0, "finishing": 0, "reporting": 0})
    );
    assert_eq!(
        status["currentCredentialId"],
        state["currentCredential"]["id"]
    );
    let raw = String::from_utf8(raw).unwrap();
    for forbidden in [
        state["currentCredential"]["secret"].as_str().unwrap(),
        "activationId",
        "connectionUrl",
        "organization",
        "workflow",
    ] {
        assert!(!raw.contains(forbidden), "status exposed {forbidden}");
    }

    assert_sync_refused(&fixture.config, "not_yet_connected");
    let requests = witness.settled();
    assert!(
        !requests
            .iter()
            .any(|request| request.split(' ').nth(1).map(str::as_bytes) == Some(SIGN_INS)),
        "{requests:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overview_groups_connection_failures_and_keeps_them_during_the_next_upgrade() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let socket = socket_path(&fixture.config);
    let mut serve = serve(&fixture);
    let (stop_refusing, mut stop) = oneshot::channel();
    let (held_upgrade, held) = oneshot::channel();
    let _gateway = GatewayTask(tokio::spawn(async move {
        loop {
            let stream = accept_runner_connection(&listener).await;
            if stop.try_recv().is_ok() {
                held_upgrade.send(stream).unwrap();
                break;
            }
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            loop {
                line.clear();
                let read = stream.read_line(&mut line).await.unwrap();
                assert!(read > 0, "runner closed the upgrade request");
                if line == "\r\n" {
                    break;
                }
            }
            stream
                .get_mut()
                .write_all(&http_response("503 Service Unavailable", None, b""))
                .await
                .unwrap();
        }
    }));
    wait_for_control(&socket, &mut serve);

    let backing_off = poll_until(
        "overview to report backoff after repeated Cloud refusals",
        || overview(&socket),
        |shown| {
            shown["connection"]["state"] == "backing_off"
                && shown["connection"]["attemptsSinceConnected"].as_u64() >= Some(2)
                && shown["events"][0]["kind"] == "connection_failed"
                && shown["events"][0]["count"].as_u64() >= Some(2)
        },
    );
    assert_eq!(
        backing_off["connection"]["lastFailure"],
        "cloud_unavailable"
    );
    assert!(backing_off["events"][0]["nextAttemptInMilliseconds"].is_u64());

    stop_refusing.send(()).unwrap();
    let upgrade = host_scaled_watchdog("a held runner upgrade", WATCHDOG, held)
        .await
        .unwrap();
    let status = answer(&socket, STATUS_REQUEST);
    assert_eq!(status["status"]["connectionState"], "connecting");
    assert_eq!(
        status["status"]["lastConnectionFailure"],
        "cloud_unavailable"
    );

    let mut cloud = accept_runner_socket(upgrade).await;
    let hello = cloud.receive_hello().await;
    cloud
        .send(RunnerWelcome::default().message())
        .await
        .unwrap();
    cloud.acknowledge(&hello).await.unwrap();
    assert_error(&answer(&socket, RELOAD_REQUEST), "no_pending_credential");
    let shown = overview(&socket);
    let events = shown["events"].as_array().unwrap();
    let event_index = |kind: &str| {
        events
            .iter()
            .position(|event| event["kind"] == kind)
            .unwrap_or_else(|| panic!("overview lacks {kind}: {shown}"))
    };
    let failed_reload = event_index("credential_reload_failed");
    let connected = event_index("connected");
    let mut failures = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event["kind"] == "connection_failed");
    let (connection_failed, failed) = failures.next().unwrap();
    assert!(failures.next().is_none(), "{events:?}");
    assert!(
        failed_reload < connected && connected < connection_failed,
        "{shown}"
    );
    assert_eq!(events[failed_reload]["error"], "no_pending_credential");
    assert!(failed["count"].as_u64() >= Some(2));
    assert_eq!(failed["failure"], "cloud_unavailable");
    assert!(failed["nextAttemptInMilliseconds"].is_u64());
}

fn assignment_request(offer: &Value, step: Option<&str>) -> Vec<u8> {
    let mut request = json!({
        "schemaVersion": 1,
        "operation": "assignment",
        "assignmentId": offer["payload"]["assignmentId"]
    });
    if let Some(step) = step {
        request["step"] = step.into();
    }
    answer_bytes(&request)
}

fn held_assignment(response: &Value, offer: &Value) -> Value {
    assert_eq!(response["outcome"], "assignment", "{response}");
    assert_eq!(
        response["assignment"]["entry"]["assignmentId"],
        offer["payload"]["assignmentId"]
    );
    response["assignment"].clone()
}

pub(super) fn assignment(socket: &Path, offer: &Value, step: Option<&str>) -> Value {
    held_assignment(&answer(socket, &assignment_request(offer, step)), offer)
}

/// A build that ignores the test snapshot bound keeps its one-second bound and can close
/// a request unanswered when building an answer cut to the response limit. This asks again
/// until the runner answers, and returns the detail and its wire answer length.
pub(super) fn assignment_once_answered(socket: &Path, offer: &Value) -> (Value, usize) {
    let request = assignment_request(offer, None);
    let bytes = poll_until(
        "the runner to answer the assignment request",
        || control_exchange(socket, &request),
        |bytes| !bytes.is_empty(),
    );
    (
        held_assignment(&control_response(&bytes), offer),
        bytes.len(),
    )
}

fn assert_sync_refused(config: &str, error: &str) {
    let output = run(&["runner", "sync", "--json", "--config", config]);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(error),
        "{output:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_a_working_single_workflow_syncs_beside_its_step_and_shows_stopping_after_sigterm() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let sign_in_requests = Arc::new(AtomicUsize::new(0));
    let requests = Arc::clone(&sign_in_requests);
    let mut session = fixture
        .connect_answering(
            move |route, _| {
                if route == SIGN_INS {
                    requests.fetch_add(1, Ordering::SeqCst);
                    Some(RunnerHttpReply::Immediate(empty_sign_ins()))
                } else {
                    None
                }
            },
            &[],
        )
        .await;
    let socket = socket_path(session.config_path());
    poll_until(
        "the startup credentials check to complete",
        || runner_status(&socket),
        |status| {
            status
                .as_ref()
                .is_ok_and(|status| status["status"]["credentials"].is_object())
                && sign_in_requests.load(Ordering::SeqCst) != 0
        },
    )
    .unwrap();

    session.start(&fixture.offer).await;
    fixture.step_pid();
    let shown = overview(&socket);
    let [entry] = shown["assignments"].as_array().unwrap().as_slice() else {
        panic!("overview should list the single running assignment: {shown}");
    };
    assert_eq!(
        entry["assignmentId"],
        fixture.offer["payload"]["assignmentId"]
    );
    assert_eq!(entry["phase"], "running");
    assert_eq!(entry["activity"], "working");

    let detail = assignment(&socket, &fixture.offer, Some("check"));
    assert_eq!(detail["log"]["source"], "step_records");
    assert_eq!(detail["log"]["step"], "check");
    assert_eq!(detail["run"]["state"], "running");

    // The working step was given no login, so a sync asks Cloud again beside it.
    let before = sign_in_requests.load(Ordering::SeqCst);
    let synced = run(&[
        "runner",
        "sync",
        "--json",
        "--config",
        session.config_path(),
    ]);
    assert_eq!(synced.status.code(), Some(0), "{synced:?}");
    let answer: Value = serde_json::from_slice(&synced.stdout).unwrap();
    assert_eq!(answer["outcome"], "synced", "{answer}");
    assert!(sign_in_requests.load(Ordering::SeqCst) > before);

    session.flush_observations().await;
    session.signal_stop();
    let interrupted = session
        .until_before_ack("the shutdown interruption", |frame| {
            frame["type"] == "execution_interrupted"
        })
        .await;
    assert_eq!(overview(&socket)["runner"]["processState"], "stopping");
    session.socket.acknowledge(&interrupted).await.unwrap();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
    assert!(!socket.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_the_log_of_a_held_tree_run() {
    const WORKFLOW: &str = "workflow.yaml";
    const WORKFLOW_BYTES: &[u8] = br#"schemaVersion: 1
name: treeLog
environmentPassthrough: [TREE_GATE, TREE_PID]
steps:
  check:
    kind: cmd
    command: {argv: [sh, -ec, 'printf "%s\n" "$$" > "$TREE_PID"; read -r release < "$TREE_GATE"']}
"#;
    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: WORKFLOW_BYTES,
        executable: false,
    }])
    .await;
    let work = tempfile::tempdir().unwrap();
    let gate = work.path().join("gate");
    let pid = work.path().join("pid");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let offer = records.offer_without_source(WORKFLOW);
    let mut session = AssignmentSession::connect(
        None,
        None,
        records.routes(),
        &[
            ("TREE_GATE", gate.as_os_str()),
            ("TREE_PID", pid.as_os_str()),
        ],
    )
    .await;
    session.start(&offer).await;
    wait_for_step_pid(&pid);
    let socket = socket_path(session.config_path());
    let detail = assignment(&socket, &offer, None);
    release_step_gate(&gate);
    session.finish_tree(&offer, "succeeded").await;
    assert_eq!(detail["log"]["source"], "run_log", "{detail}");
    assert_eq!(detail["log"]["omittedBytes"], 0);
}

#[tokio::test]
async fn assignment_preparation_answers_while_its_source_is_held() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let (hold, held) = oneshot::channel();
    let mut session = fixture.connect(Some(hold)).await;
    session
        .offer_and_prepare(&fixture.offer, time::Duration::minutes(15))
        .await;
    let request = host_scaled_watchdog("runner workflow source fetch", WATCHDOG, held)
        .await
        .unwrap();

    let detail = assignment(&socket_path(session.config_path()), &fixture.offer, None);
    assert_eq!(detail["entry"]["phase"], "preparing");
    assert!(detail.get("run").is_none(), "{detail}");
    assert!(detail.get("log").is_none(), "{detail}");

    request.release().await;
    session.start_prepared(&fixture.offer, 2).await;
    session.finish(&fixture.offer, "succeeded").await;
}

fn assert_serve_refused(fixture: &ServeStatusFixture) {
    let (status, stderr) = serve(fixture).wait_for_exit();
    assert_eq!(status.code(), Some(1), "{stderr}");
}

#[test]
fn one_runner_owns_the_private_socket_and_removes_it_on_sigterm() {
    let refused = RefusedPort::hold();
    let endpoint = format!("ws://{}/v1/runner/connect", refused.address());
    let fixture = ServeStatusFixture::new(&endpoint);
    let socket = socket_path(&fixture.config);
    let mut first = serve(&fixture);
    wait_for_control(&socket, &mut first);
    let metadata = fs::symlink_metadata(&socket).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);

    let second = ServeStatusFixture::new(&endpoint);
    let mut config = read_document(&second.config);
    config["controlSocketPath"] = serde_json::to_value(&socket).unwrap();
    fs::write(&second.config, serde_json::to_vec(&config).unwrap()).unwrap();
    assert_serve_refused(&second);
    assert_eq!(answer(&socket, STATUS_REQUEST)["outcome"], "ok");

    let (status, stderr) = first.terminate();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert_eq!(
        fs::symlink_metadata(&socket).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn replaces_a_stale_socket_and_leaves_unsafe_paths_alone() {
    let refused = RefusedPort::hold();
    let fixture = ServeStatusFixture::new(&format!("ws://{}/v1/runner/connect", refused.address()));
    let socket = socket_path(&fixture.config);
    let stale = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    drop(stale);
    let mut runner = serve(&fixture);
    wait_for_control(&socket, &mut runner);
    let (status, stderr) = runner.terminate();
    assert_eq!(status.code(), Some(0), "{stderr}");

    fs::write(&socket, b"existing regular file").unwrap();
    assert_serve_refused(&fixture);
    assert_eq!(fs::read(&socket).unwrap(), b"existing regular file");
    fs::remove_file(&socket).unwrap();

    let target = socket.with_file_name("target");
    fs::write(&target, b"link target").unwrap();
    symlink(&target, &socket).unwrap();
    assert_serve_refused(&fixture);
    assert_eq!(fs::read_link(&socket).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), b"link target");
    fs::remove_file(&socket).unwrap();

    fs::set_permissions(socket.parent().unwrap(), fs::Permissions::from_mode(0o770)).unwrap();
    assert_serve_refused(&fixture);
    assert!(!socket.exists());
}
