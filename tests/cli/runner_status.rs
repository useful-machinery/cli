use super::*;

use std::io::{BufRead as _, BufReader};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Condvar, Mutex};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};

pub(super) fn write_status_config(
    directory: &tempfile::TempDir,
    socket_path: &std::path::Path,
) -> String {
    let config = directory.path().join("runner.json");
    write_status_config_at(&config, socket_path);
    config.to_string_lossy().into_owned()
}

/// Writes at `config` an operator configuration naming `socket_path` as its
/// control socket and a state and work root a status must not read.
pub(super) fn write_status_config_at(config: &std::path::Path, socket_path: &std::path::Path) {
    fs::write(
        config,
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1,
            "deploymentMode": "production",
            "runnerStatePath": config.with_file_name("state-that-status-must-not-read.json"),
            "controlSocketPath": socket_path,
            "workRoot": "/path-status-must-not-read"
        }))
        .unwrap(),
    )
    .unwrap();
}

/// The control socket request `useful runner show` with no `RUNNER` sends.
pub(super) const STATUS_REQUEST: &[u8] = b"{\"schemaVersion\":1,\"operation\":\"status\"}\n";

/// A live runner's answer to a status request: connected, one assignment
/// running, boot `rbt_01k0z6r1w8f4jy2m7q9v3x5abc`.
pub(super) const CONNECTED_STATUS: &[u8] = b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":273600000,\"connectionState\":\"connected\",\"lastConnectedAt\":\"2026-08-06T19:00:00Z\",\"currentCredentialId\":\"rrc_01k0z6r1w8f4jy2m7q9v3x5abc\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":1,\"finishing\":0,\"reporting\":0}}}\n";

/// The protected state of a host enrolled to connect to `endpoint`.
pub(super) fn enrolled_state_document(endpoint: &str) -> serde_json::Value {
    let credential_secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]);
    serde_json::json!({
        "schemaVersion": 1,
        "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
        "connectionUrl": endpoint,
        "currentCredential": {
            "id": "rrc_01k0z6r1w8f4jy2m7q9v3x5abc",
            "secret": credential_secret,
            "activationId": "rna_01k0z6r1w8f4jy2m7q9v3x5abc",
            "enrolledAt": "2026-08-06T12:00:00Z"
        },
        "updatedAt": "2026-08-06T12:00:00Z"
    })
}

pub(super) struct ServeStatusFixture {
    root: tempfile::TempDir,
    _runtime: tempfile::TempDir,
    pub(super) config: String,
}

impl ServeStatusFixture {
    /// A runner that keeps no minimum of free space, so the host's disk never declines an
    /// offer it is sent.
    pub(super) fn new(endpoint: &str) -> Self {
        Self::new_inner(endpoint, false, 0)
    }

    /// A fixture whose configuration also names one `buildCaches` entry, `path` with its
    /// `maximumBytes`, which should lie outside the fixture's work root.
    pub(super) fn with_build_cache(
        endpoint: &str,
        path: &std::path::Path,
        maximum_bytes: u64,
    ) -> Self {
        let fixture = Self::new_inner(endpoint, false, 0);
        let mut config: serde_json::Value =
            serde_json::from_slice(&fs::read(&fixture.config).unwrap()).unwrap();
        config["buildCaches"] =
            serde_json::json!([{ "path": path, "maximumBytes": maximum_bytes }]);
        fs::write(&fixture.config, serde_json::to_vec(&config).unwrap()).unwrap();
        fixture
    }

    fn with_pending(endpoint: &str) -> Self {
        Self::new_inner(endpoint, true, 0)
    }

    /// A runner whose configuration keeps `minimum_free_disk_bytes` free on its work root.
    fn with_minimum_free_disk_bytes(endpoint: &str, minimum_free_disk_bytes: u64) -> Self {
        Self::new_inner(endpoint, false, minimum_free_disk_bytes)
    }

    fn new_inner(endpoint: &str, pending: bool, minimum_free_disk_bytes: u64) -> Self {
        let root = private_credential_directory();
        let runtime = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(runtime.path(), Permissions::from_mode(0o700)).unwrap();
        let state_directory = root.path().join("state");
        let source = root.path().join("source");
        let work = root.path().join("work");
        fs::create_dir(&state_directory).unwrap();
        fs::set_permissions(&state_directory, Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&source).unwrap();
        fs::create_dir(&work).unwrap();
        fs::set_permissions(&work, Permissions::from_mode(0o700)).unwrap();
        fs::write(
            source.join("workflow.yaml"),
            "schemaVersion: 1\nsteps: {}\n",
        )
        .unwrap();
        let state_path = state_directory.join("runner.json");
        let mut state = enrolled_state_document(endpoint);
        if pending {
            let pending_secret =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([2_u8; 32]);
            state["pendingCredential"] = serde_json::json!({
                "id": "rrc_01k0z6r1w8f4jy2m7q9v3x5abd",
                "secret": pending_secret,
                "activationId": "rna_01k0z6r1w8f4jy2m7q9v3x5abd",
                "enrolledAt": "2026-08-06T13:00:00Z"
            });
        }
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        fs::set_permissions(&state_path, Permissions::from_mode(0o600)).unwrap();
        let config_path = root.path().join("config.json");
        fs::write(
            &config_path,
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 1,
                "deploymentMode": "development",
                "runnerStatePath": state_path,
                "controlSocketPath": runtime.path().join("runner.sock"),
                "workRoot": work,
                "minimumFreeDiskBytes": minimum_free_disk_bytes
            }))
            .unwrap(),
        )
        .unwrap();
        Self {
            root,
            _runtime: runtime,
            config: config_path.to_string_lossy().into_owned(),
        }
    }

    /// The directory of `runnerStatePath`, where the runner keeps its
    /// readiness document.
    pub(super) fn state_directory(&self) -> std::path::PathBuf {
        self.root.path().join("state")
    }

    /// The runner's `workRoot`.
    fn work_root(&self) -> std::path::PathBuf {
        self.root.path().join("work")
    }
}

pub(super) fn cloud_welcome() -> Message {
    cloud_welcome_with_mode(None)
}

pub(super) fn cloud_welcome_with_mode(mode: Option<&str>) -> Message {
    let mut welcome = serde_json::json!({
            "protocolVersion": 1,
            "direction": "cloud_to_runner",
            "messageId": "cmsg_01k0z6r1w8f4jy2m7q9v3x5abh",
            "sentAt": "2026-07-23T00:00:00Z",
            "type": "welcome",
            "payloadVersion": 1,
            "payload": {
                "sessionId": "rsn_01k0z6r1w8f4jy2m7q9v3x5abj",
                "pingIntervalSeconds": 10,
                "pongTimeoutSeconds": 30,
                "leasePolicy": {
                    "schemaVersion": 2,
                    "forceStopAndReapBudgetMilliseconds": 5000,
                    "terminalReportDeliveryBudgetMilliseconds": 5000,
                    "renewalDeliveryBudgetMilliseconds": 5000,
                    "leaseDurationMilliseconds": 371000,
                    "fencingMarginMilliseconds": 11000
                }
            }
    });
    if let Some(mode) = mode {
        welcome["payload"]["registrationMode"] = mode.into();
    }
    Message::Text(welcome.to_string().into())
}

pub(super) fn cloud_observation_ack(message_id: &str, sequence: u64) -> Message {
    Message::Text(
        serde_json::json!({
            "protocolVersion": 1,
            "direction": "cloud_to_runner",
            "messageId": "cmsg_01k0z6r1w8f4jy2m7q9v3x5abk",
            "sentAt": "2026-07-23T00:00:01Z",
            "type": "observation_ack",
            "payloadVersion": 1,
            "payload": {
                "acknowledgedMessageId": message_id,
                "acknowledgedSequence": sequence
            }
        })
        .to_string()
        .into(),
    )
}

fn cloud_assignment_offer_with_mismatched_sources() -> Message {
    Message::Text(
        serde_json::json!({
            "protocolVersion": 1,
            "direction": "cloud_to_runner",
            "messageId": "cmsg_01k0z6r1w8f4jy2m7q9v3x5abm",
            "sentAt": "2026-07-23T00:00:02Z",
            "type": "assignment_offer",
            "payloadVersion": 1,
            "payload": {
                "effectId": "eff_01k0z6r1w8f4jy2m7q9v3x5abg",
                "assignmentId": "asn_01k0z6r1w8f4jy2m7q9v3x5abn",
                "runId": "run_01k0z6r1w8f4jy2m7q9v3x5abp",
                "projectId": "prj_01k0z6r1w8f4jy2m7q9v3x5abc",
                "attemptNumber": 1,
                "executionSpec": {
                    "executionSpecId": "xsp_01k0z6r1w8f4jy2m7q9v3x5abq",
                    "schemaVersion": 1,
                    "executionLimits": {
                        "maximumParallelSteps": 1,
                        "cancellationGraceSeconds": 1
                    },
                    "sourceBranch": "main",
                    "workflowDefinitionSource": {
                        "repositoryConnectionId": "rpc_01k0z6r1w8f4jy2m7q9v3x5abc",
                        "objectFormat": "sha1",
                        "commitOid": "0123456789abcdef0123456789abcdef01234567",
                        "workflowPath": "workflow.yaml",
                        "workflowSourceClosureDigest": {
                            "algorithm": "sha256",
                            "value": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        }
                    },
                    "primaryWorkspaceSource": {
                        "kind": "connected_repository",
                        "providerKind": "github",
                        "repositoryConnectionId": "rpc_01k0z6r1w8f4jy2m7q9v3x5abc",
                        "objectFormat": "sha1",
                        "commitOid": "1123456789abcdef0123456789abcdef01234567",
                        "materializationContract": "git_full_clone_v1"
                    },
                    "capacity": {
                        "executionContract": "workflow_v1_cloud_inputs_artifacts@1",
                        "sourceClosureDigest": {
                            "algorithm": "sha256",
                            "value": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        },
                        "generalMaximumTransitions": 8,
                        "selectedMaximumTransitions": 7,
                        "maximumInvocations": 1,
                        "maximumRetainedBytesPerInvocation": 4194304,
                        "diagnosticRetentionBytes": 8388608,
                        "nativeSessionRetentionBytes": 4194304,
                        "aggregateRetentionBytes": 12582912,
                        "conditionTransitionCount": 0,
                        "aggregateConditionTransitionBytes": 0,
                        "terminalResultStructureBytes": 67108864,
                        "portableResultBytes": 202027692,
                        "encodedOutboxBytes": 85458944
                    },
                    "runInputs": null
                },
                "attemptId": "atm_01k0z6r1w8f4jy2m7q9v3x5abc"
            }
        })
        .to_string()
        .into(),
    )
}

/// The start of each of the serving runner's HTTP requests to Cloud, its
/// agent-login setup and an admission's grant-token and source requests
/// among them, which share the endpoint's host and port with its connection.
const RUNNER_HTTP_REQUEST: &[u8] = b"POST /v1/runner/";

/// The next connection of the serving runner other than its HTTP requests:
/// this fake gateway has no HTTP routes and answers each of those requests
/// 404 at once, as a Cloud without them would.
fn accept_runner_request(listener: &TcpListener) -> std::net::TcpStream {
    loop {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream);
        if !request.starts_with(RUNNER_HTTP_REQUEST) {
            return stream;
        }
        let _ = stream.write_all(&http_response("404 Not Found", None, b""));
    }
}

/// `accept_runner_request` on an async listener, leaving the request unread.
async fn accept_runner_connection(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
    accept_runner_connection_answering(listener, &|_request: &[u8]| {
        http_response("404 Not Found", None, b"")
    })
    .await
}

/// `accept_runner_connection` for a fake gateway that has HTTP routes:
/// `routes` is given each of the runner's HTTP requests it read, head and
/// body, and returns the whole HTTP answer at once, 404 for a route it does
/// not have, so no request waits for the runner's timeout.
pub(super) async fn accept_runner_connection_answering(
    listener: &tokio::net::TcpListener,
    routes: &dyn Fn(&[u8]) -> Vec<u8>,
) -> tokio::net::TcpStream {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let mut start = [0_u8; RUNNER_HTTP_REQUEST.len()];
        let mut peeked = 0;
        while peeked < start.len() {
            peeked = stream.peek(&mut start).await.unwrap();
            if peeked == 0 || !RUNNER_HTTP_REQUEST.starts_with(&start[..peeked]) {
                break;
            }
        }
        if start != RUNNER_HTTP_REQUEST {
            return stream;
        }
        // The runner sends each short request whole, so reading it blocks
        // this fake only briefly.
        let mut stream = stream.into_std().unwrap();
        stream.set_nonblocking(false).unwrap();
        let request = read_request(&mut stream);
        let _ = stream.write_all(&routes(&request));
    }
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite's handshake callback requires its large error type"
)]
pub(super) async fn accept_runner_socket(
    stream: tokio::net::TcpStream,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    tokio_tungstenite::accept_hdr_async(
        stream,
        |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
         mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
            assert_eq!(
                request
                    .headers()
                    .get_all(header::SEC_WEBSOCKET_PROTOCOL)
                    .iter()
                    .count(),
                1
            );
            assert_eq!(
                request.headers()[header::SEC_WEBSOCKET_PROTOCOL],
                "um.runner.v1"
            );
            assert!(
                request.headers()[header::AUTHORIZATION]
                    .as_bytes()
                    .starts_with(b"Bearer rrc_")
            );
            response.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("um.runner.v1"),
            );
            Ok(response)
        },
    )
    .await
    .unwrap()
}

// `runner show` with no `RUNNER` asks the control socket alone, whatever deployment and
// organization the environment names; a status without readiness, as from a runner that
// has set up nothing, prints no agent-login line.
#[test]
fn runner_show_without_a_runner_queries_only_the_configured_local_socket() {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = runtime.path().join("runner.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let config = write_status_config(&directory, &socket_path);
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 64];
        let read = stream.read(&mut request).unwrap();
        assert_eq!(&request[..read], STATUS_REQUEST);
        stream.write_all(CONNECTED_STATUS).unwrap();
    });

    let output = run_with_env(
        &["runner", "show", "--config", &config],
        &[
            (
                "USEFUL_API_URL",
                "https://cloud-status-must-not-be-read.example",
            ),
            ("USEFUL_ORG", "organization-must-not-be-read"),
        ],
    );

    assert!(output.status.success());
    let expected = [
        "process:        running\n",
        "boot:           rbt_01k0z6r1w8f4jy2m7q9v3x5abc\n",
        "uptime:         3d 4h\n",
        "connection:     connected\n",
        "last connected: 2026-08-06T19:00:00Z\n",
        "credential:     ",
        "rrc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "\nassignments:    1 total (running: 1)\n",
    ]
    .concat();
    assert_eq!(output.stdout, expected.as_bytes());
    assert!(output.stderr.is_empty());
    server.join().unwrap();
}

#[test]
fn terminal_authentication_remains_locally_inspectable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let (request_seen, request_received) = mpsc::sync_channel(1);
    let (response_release, response_released) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        let mut stream = accept_runner_request(&listener);
        request_seen.send(()).unwrap();
        response_released.recv().unwrap();
        stream
            .write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\n\r\n")
            .unwrap();
    });
    let mut serve = Command::new(crate::executable())
        .args(["runner", "serve", "--config", &fixture.config])
        .env("OTEL_SDK_DISABLED", "true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let serve_stderr = serve.stderr.take().unwrap();
    #[derive(Clone, Copy)]
    enum TerminalObservation {
        Reported,
        StderrClosed,
    }
    let terminal_observation = Arc::new((Mutex::new(None), Condvar::new()));
    let reader_observation = Arc::clone(&terminal_observation);
    let stderr_reader = thread::spawn(move || {
        let mut output = String::new();
        for line in BufReader::new(serve_stderr).lines() {
            let Ok(line) = line else {
                break;
            };
            output.push_str(&line);
            output.push('\n');
            let is_terminal_authentication = serde_json::from_str::<serde_json::Value>(&line)
                .is_ok_and(|record| {
                    record["event.name"].as_str() == Some("runner.gateway_connection")
                        && record["um.connection.failure_kind"].as_str()
                            == Some("terminal_authentication")
                        && record["um.outcome"].as_str() == Some("failure")
                });
            if is_terminal_authentication {
                let (observation, changed) = &*reader_observation;
                let mut observation = observation.lock().unwrap();
                if observation.is_none() {
                    *observation = Some(TerminalObservation::Reported);
                    changed.notify_one();
                }
            }
        }
        let (observation, changed) = &*reader_observation;
        let mut observation = observation.lock().unwrap();
        if observation.is_none() {
            *observation = Some(TerminalObservation::StderrClosed);
            changed.notify_one();
        }
        output
    });
    request_received.recv().unwrap();
    response_release.send(()).unwrap();
    server.join().unwrap();

    // The completed gateway event is emitted after LiveStatus enters its terminal
    // authentication state, so it is an explicit synchronization signal for one query.
    const TERMINAL_EVENT_TIMEOUT: Duration = Duration::from_secs(30);
    let (observation, changed) = &*terminal_observation;
    let (observation, _) = changed
        .wait_timeout_while(
            observation.lock().unwrap(),
            TERMINAL_EVENT_TIMEOUT,
            |observation| observation.is_none(),
        )
        .unwrap();
    let wait_failure = match *observation {
        Some(TerminalObservation::Reported) => None,
        Some(TerminalObservation::StderrClosed) => {
            Some("Runner Serve closed stderr before reporting terminal authentication".to_owned())
        }
        None => Some(format!(
            "Runner Serve did not report terminal authentication within {TERMINAL_EVENT_TIMEOUT:?}"
        )),
    };
    drop(observation);
    if let Some(wait_failure) = wait_failure {
        let _ = serve.kill();
        let serve_status = serve.wait().unwrap();
        let serve_stderr = stderr_reader.join().unwrap();
        panic!("{wait_failure}: {serve_status:?}\n{serve_stderr}");
    }
    let status = run(&["runner", "show", "--config", &fixture.config]);
    if serve.try_wait().unwrap().is_none() {
        serve.kill().unwrap();
    }
    serve.wait().unwrap();
    let serve_stderr = stderr_reader.join().unwrap();

    assert!(
        status.status.success(),
        "Runner Serve became unreachable after terminal authentication: {serve_stderr}"
    );
    assert!(
        String::from_utf8_lossy(&status.stdout).contains("authentication_failed"),
        "unexpected status output: {}",
        String::from_utf8_lossy(&status.stdout)
    );
}

#[test]
fn pending_handshake_preserves_contiguous_current_boot_sequences() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::with_pending(&endpoint);
    let (sequences_sent, sequences_received) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let mut current =
                    accept_runner_socket(accept_runner_connection(&listener).await).await;
                let Some(Ok(Message::Text(current_hello))) = current.next().await else {
                    panic!("current connection omitted hello");
                };
                let current_hello: serde_json::Value =
                    serde_json::from_str(&current_hello).unwrap();
                current.send(cloud_welcome()).await.unwrap();
                current
                    .send(cloud_observation_ack(
                        current_hello["messageId"].as_str().unwrap(),
                        current_hello["sequence"].as_u64().unwrap(),
                    ))
                    .await
                    .unwrap();

                // Hold the pending HTTP upgrade so any current-session frames
                // must remain contiguous before the candidate hello is sent.
                let pending_stream = accept_runner_connection(&listener).await;
                // Keep this sequencing proof independent of source-provider I/O. A
                // mismatched identity pair produces a synchronous structured rejection
                // while the candidate handshake remains deliberately blocked.
                current
                    .send(cloud_assignment_offer_with_mismatched_sources())
                    .await
                    .unwrap();
                let mut latest_current_sequence = 0;
                while latest_current_sequence < 3 {
                    let Some(Ok(Message::Text(frame))) = current.next().await else {
                        panic!("current connection omitted assignment observations");
                    };
                    let frame: serde_json::Value = serde_json::from_str(&frame).unwrap();
                    latest_current_sequence =
                        latest_current_sequence.max(frame["sequence"].as_u64().unwrap());
                    if frame["type"] == "assignment_rejected" {
                        assert_eq!(
                            frame["payload"]["decline"],
                            serde_json::json!({
                                "type": "execution_spec_invalid",
                                "reason": "invalid_source_projection"
                            })
                        );
                        break;
                    }
                    assert_ne!(frame["type"], "assignment_accepted");
                }

                let mut pending = accept_runner_socket(pending_stream).await;
                let Some(Ok(Message::Text(pending_hello))) = pending.next().await else {
                    panic!("pending connection omitted hello");
                };
                let pending_hello: serde_json::Value =
                    serde_json::from_str(&pending_hello).unwrap();
                sequences_sent
                    .send((
                        latest_current_sequence,
                        pending_hello["sequence"].as_u64().unwrap(),
                    ))
                    .unwrap();
            });
    });
    let mut serve = Command::new(crate::executable())
        .args(["runner", "serve", "--config", &fixture.config])
        .env("OTEL_SDK_DISABLED", "true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let (latest_current_sequence, pending_hello_sequence) = sequences_received.recv().unwrap();
    serve.kill().unwrap();
    serve.wait().unwrap();
    server.join().unwrap();

    assert!(
        pending_hello_sequence > latest_current_sequence,
        "pending hello sequence {pending_hello_sequence} regressed behind current sequence {latest_current_sequence}"
    );
}

/// Whether `directory` holds, at any depth, an entry named `name`.
fn holds_entry_named(directory: &std::path::Path, name: &str) -> bool {
    fs::read_dir(directory).unwrap().any(|entry| {
        let entry = entry.unwrap();
        entry.file_name() == name
            || (entry.file_type().unwrap().is_dir() && holds_entry_named(&entry.path(), name))
    })
}

// A runner whose disk is below its minimum declines the offer of a new run
// `capacity_unavailable` with the stage `host_disk` and the cause `disk_space_low`, before
// it prepares anything for it.
#[test]
fn a_runner_on_a_low_disk_declines_an_offer_before_preparing_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture =
        ServeStatusFixture::with_minimum_free_disk_bytes(&endpoint, 9_007_199_254_740_991);
    let offer: serde_json::Value = serde_json::from_slice(
        &fs::read(
            crate::fixture_root()
                .join("tests/fixtures/runner-protocol/v1/valid/cloud-assignment-offer.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let assignment_id = offer["payload"]["assignmentId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (offer_now, offer_asked) = tokio::sync::oneshot::channel::<()>();
    let (answer_sent, answer_received) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let mut socket =
                    accept_runner_socket(accept_runner_connection(&listener).await).await;
                let mut offer_asked = offer_asked;
                let mut welcomed = false;
                let mut offered = false;
                loop {
                    // The offer follows the welcome and the opening's acknowledgement: the
                    // runner refuses an offer that reaches it before its handshake ends.
                    let frame = tokio::select! {
                        frame = socket.next() => frame,
                        asked = &mut offer_asked, if welcomed && !offered => {
                            asked.unwrap();
                            offered = true;
                            socket
                                .send(Message::Text(offer.to_string().into()))
                                .await
                                .unwrap();
                            continue;
                        }
                    };
                    let Some(Ok(Message::Text(frame))) = frame else {
                        panic!("the runner closed its connection before answering the offer");
                    };
                    let frame: serde_json::Value = serde_json::from_str(&frame).unwrap();
                    let hello = frame["type"] == "hello";
                    if hello {
                        socket.send(cloud_welcome()).await.unwrap();
                    }
                    if let (Some(message_id), Some(sequence)) =
                        (frame["messageId"].as_str(), frame["sequence"].as_u64())
                    {
                        socket
                            .send(cloud_observation_ack(message_id, sequence))
                            .await
                            .unwrap();
                    }
                    welcomed |= hello;
                    // The runner's first answer to the offer ends the exchange.
                    if matches!(
                        frame["type"].as_str(),
                        Some(
                            "assignment_rejected" | "assignment_preparing" | "assignment_accepted"
                        )
                    ) {
                        answer_sent.send(frame).unwrap();
                        return;
                    }
                }
            });
    });
    let mut serve = Command::new(crate::executable())
        .args(["runner", "serve", "--config", &fixture.config])
        .env("OTEL_SDK_DISABLED", "true")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    poll_until(
        "a disk warning in the status",
        || {
            if let Some(status) = serve.try_wait().unwrap() {
                panic!("Runner Serve exited {status} before its status warned of its disk");
            }
            String::from_utf8(run(&["runner", "show", "--config", &fixture.config]).stdout).unwrap()
        },
        |stdout| stdout.lines().any(|line| line.starts_with("disk warning:")),
    );
    offer_now.send(()).unwrap();
    let answer = answer_received.recv();
    serve.kill().unwrap();
    serve.wait().unwrap();
    let rejection = answer.expect("the runner answered the offer");
    server.join().unwrap();

    // The exchange ends at the runner's first answer to the offer, so no
    // `assignment_preparing` or `assignment_accepted` preceded the rejection.
    assert_eq!(rejection["type"], "assignment_rejected", "{rejection}");
    assert_eq!(rejection["payload"]["assignmentId"], assignment_id.as_str());
    assert_eq!(
        rejection["payload"]["decline"],
        serde_json::json!({
            "type": "capacity_unavailable",
            "diagnostic": {"stage": "host_disk", "declineCause": "disk_space_low"}
        })
    );
    assert!(!holds_entry_named(&fixture.work_root(), &assignment_id));
}

fn run_status_with_response(response: &'static [u8]) -> Output {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = runtime.path().join("runner.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0_u8; 64];
        let _ = stream.read(&mut request).unwrap();
        stream.write_all(response).unwrap();
    });
    let config = write_status_config(&directory, &socket_path);

    let output = run(&["runner", "show", "--config", &config]);

    server.join().unwrap();
    output
}

// The assignment line gives the total and each nonzero count, a waiting run's among
// them, and one line follows for each held run.
#[test]
fn runner_status_counts_waiting_runs_and_lists_each_held_run() {
    let output = run_status_with_response(include_bytes!(
        "../fixtures/runner-control/v1/valid/status-held-runs-response.json"
    ));

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines = stdout.lines().collect::<Vec<_>>();
    let assignments = lines
        .iter()
        .position(|line| line.starts_with("assignments:"))
        .unwrap_or_else(|| panic!("{stdout}"));
    let line = lines[assignments];
    for part in ["2 total", "preparing: 1", "waiting: 1"] {
        assert!(line.contains(part), "{stdout}");
    }
    assert!(!line.contains("running"), "{stdout}");
    for (offset, (run_id, state)) in [
        ("run_01k0z6r1w8f4jy2m7q9v3x5abp", "working"),
        ("run_01k0z6r1w8f4jy2m7q9v3x5abq", "waiting"),
    ]
    .into_iter()
    .enumerate()
    {
        let held = lines[assignments + 1 + offset];
        assert!(held.contains(run_id) && held.contains(state), "{stdout}");
    }
    assert_eq!(lines.len(), assignments + 3, "{stdout}");
    assert!(output.stderr.is_empty());
}

// the mode the runner goes by is one line of its own, and a
// runner that goes by none prints no such line.
#[test]
fn runner_status_prints_the_credential_mode_the_runner_goes_by() {
    let credential_mode_lines = |stdout: &str| {
        stdout
            .lines()
            .filter_map(|line| line.strip_prefix("credential mode:"))
            .map(str::trim)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let output = run_status_with_response(include_bytes!(
        "../fixtures/runner-control/v1/valid/status-credential-mode-response.json"
    ));
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(credential_mode_lines(&stdout), ["host"], "{stdout}");

    let output = run_status_with_response(include_bytes!(
        "../fixtures/runner-control/v1/valid/status-idle-response.json"
    ));
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(credential_mode_lines(&stdout).is_empty(), "{stdout}");
}

// Both `foreign_login` steps name the command an owner uses to change the credential mode.
// The `host` step identifies the active mode.
#[test]
fn runner_status_names_the_credential_mode_beside_foreign_login_in_host() {
    let in_host = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentialMode\":\"host\",\"credentials\":{\"updatedAt\":\"2026-11-12T01:00:00Z\",\"providers\":[{\"provider\":\"codex\",\"state\":\"foreign_login\",\"checkedAt\":\"2026-11-12T01:00:00Z\"}]}}}\n",
    );
    let no_mode = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentials\":{\"updatedAt\":\"2026-11-12T01:00:00Z\",\"providers\":[{\"provider\":\"codex\",\"state\":\"foreign_login\",\"checkedAt\":\"2026-11-12T01:00:00Z\"}]}}}\n",
    );

    assert!(in_host.status.success(), "{in_host:?}");
    assert!(no_mode.status.success(), "{no_mode:?}");
    let in_host = String::from_utf8(in_host.stdout).unwrap();
    let no_mode = String::from_utf8(no_mode.stdout).unwrap();
    for stdout in [&in_host, &no_mode] {
        super::runner_agent_login::assert_provider_lines(
            stdout,
            &[("codex", "foreign_login", "not_delivered")],
        );
    }
    let step =
        |stdout| super::runner_agent_login::printed_step(stdout, "codex", "resolve_service_login");
    assert!(
        step(&in_host).contains("`useful runner credentials`"),
        "{in_host}"
    );
    assert!(
        step(&no_mode).contains("`useful runner credentials`"),
        "{no_mode}"
    );
    assert_ne!(step(&in_host), step(&no_mode), "{in_host}");
}

#[test]
fn runner_status_prints_each_provider_readiness_once_the_runner_has_set_up() {
    let output = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentials\":{\"updatedAt\":\"2026-11-12T01:00:00Z\",\"providers\":[{\"provider\":\"codex\",\"state\":\"delivered\",\"credentialId\":\"agl_01k0z6r1w8f4jy2m7q9v3x5abc\",\"generation\":3,\"checkedAt\":\"2026-11-12T01:00:00Z\",\"installedAt\":\"2026-11-12T00:55:00Z\"},{\"provider\":\"claude_code\",\"state\":\"foreign_login\",\"checkedAt\":\"2026-11-12T01:00:00Z\"},{\"provider\":\"github\",\"state\":\"delivered\",\"credentialId\":\"pgr_01k0z6r1w8f4jy2m7q9v3x5abc\",\"generation\":4,\"expiresAt\":\"2026-11-12T09:00:00Z\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true},{\"provider\":\"gitlab\",\"state\":\"cloud_unavailable\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true},{\"provider\":\"linear\",\"state\":\"not_delivered\"}]}}}\n",
    );

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let expected = [
        "process:        running\n",
        "boot:           rbt_01k0z6r1w8f4jy2m7q9v3x5abc\n",
        "uptime:         10s\n",
        "connection:     connected\n",
        "assignments:    0 total\n",
    ]
    .concat();
    assert!(stdout.starts_with(&expected), "{stdout}");
    // A readiness without `lastUse`, as an earlier runner reports it, gives the
    // runner state its record gives.
    super::runner_agent_login::assert_provider_lines(
        &stdout,
        &[
            ("codex", "delivered", "unverified"),
            ("claude_code", "foreign_login", "not_delivered"),
            ("github", "delivered", "ready"),
            ("gitlab", "cloud_unavailable", "not_delivered"),
            ("linear", "not_delivered", "not_delivered"),
        ],
    );
    // An OAuth entry is one assignment's outcome: its line names the generation
    // issued, and no runner command helps one Cloud did not answer, since the
    // next assignment asks again.
    let line = |provider: &str| {
        stdout
            .lines()
            .find(|line| line.starts_with(&format!("{provider} credential:")))
            .unwrap()
    };
    assert!(line("github").contains("(generation 4)"), "{stdout}");
    assert!(line("gitlab").contains("sync_runner"), "{stdout}");
    assert!(!line("gitlab").contains("useful runner sync"), "{stdout}");
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_status_prints_each_cloud_provider_declaration() {
    let output = run_status_with_response(br#"{"schemaVersion":1,"outcome":"ok","status":{"processState":"running","bootId":"rbt_01k0z6r1w8f4jy2m7q9v3x5abc","uptimeMilliseconds":10000,"connectionState":"connected","assignmentCounts":{"preparing":0,"accepted":0,"running":0,"finishing":0,"reporting":0},"credentials":{"updatedAt":"2026-11-12T01:00:00Z","providers":[],"declarations":[{"id":"hcd_00000000000000000000000001","cloudProvider":"bedrock","state":"found","lastUse":"accepted","lastUseAt":"2026-11-12T00:55:00Z"},{"id":"hcd_00000000000000000000000002","cloudProvider":"vertex","state":"not_found"}]}}}
"#);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let bedrock = stdout
        .lines()
        .find_map(|line| line.strip_prefix("bedrock declaration:"))
        .unwrap();
    assert!(
        bedrock.split_whitespace().next() == Some("found")
            && bedrock.contains("accepted at 2026-11-12T00:55:00Z"),
        "{stdout}"
    );
    assert!(
        stdout
            .lines()
            .filter_map(|line| line.strip_prefix("vertex declaration:"))
            .any(|line| line.split_whitespace().next() == Some("not_found")),
        "{stdout}"
    );
}

#[test]
fn runner_status_prints_each_recorded_source_beside_its_provider() {
    let output = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentials\":{\"updatedAt\":\"2026-11-12T01:00:00Z\",\"providers\":[{\"provider\":\"codex\",\"state\":\"delivered\",\"credentialId\":\"agl_01k0z6r1w8f4jy2m7q9v3x5abc\",\"generation\":3,\"checkedAt\":\"2026-11-12T01:00:00Z\",\"installedAt\":\"2026-11-12T00:55:00Z\",\"source\":\"credential\"},{\"provider\":\"claude_code\",\"state\":\"not_authorized\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"source\":\"host\"},{\"provider\":\"github\",\"state\":\"not_delivered\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"runId\":\"run_01k0z6r1w8f4jy2m7q9v3x5abp\",\"source\":\"host\"},{\"provider\":\"gitlab\",\"state\":\"not_authorized\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"runId\":\"run_01k0z6r1w8f4jy2m7q9v3x5abp\"},{\"provider\":\"linear\",\"state\":\"not_delivered\"}]}}}\n",
    );

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    super::runner_agent_login::assert_provider_lines(
        &stdout,
        &[
            ("codex", "delivered", "unverified"),
            ("claude_code", "not_authorized", "not_delivered"),
            ("github", "not_delivered", "not_delivered"),
            ("gitlab", "not_authorized", "not_delivered"),
            ("linear", "not_delivered", "not_delivered"),
        ],
    );
    for (provider, source) in [
        ("codex", Some("credential")),
        ("claude_code", Some("host")),
        ("github", Some("host")),
        ("gitlab", None),
        ("linear", None),
    ] {
        assert_eq!(
            super::runner_agent_login::printed_source(&stdout, provider),
            source,
            "{stdout}"
        );
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_status_prints_an_ended_oauth_entry_as_of_its_run_and_not_as_current() {
    let output = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentials\":{\"updatedAt\":\"2026-11-12T02:00:00Z\",\"providers\":[{\"provider\":\"github\",\"state\":\"delivered\",\"credentialId\":\"pgr_01k0z6r1w8f4jy2m7q9v3x5abc\",\"generation\":4,\"expiresAt\":\"2026-11-12T09:00:00Z\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true,\"runId\":\"run_01k0z6r1w8f4jy2m7q9v3x5abp\",\"endedAt\":\"2026-11-12T02:00:00Z\"},{\"provider\":\"gitlab\",\"state\":\"revoked\",\"checkedAt\":\"2026-11-12T01:30:00Z\",\"selected\":true,\"endedAt\":\"2026-11-12T02:00:00Z\"},{\"provider\":\"linear\",\"state\":\"delivered\",\"credentialId\":\"pgr_01k0z6r1w8f4jy2m7q9v3x5abd\",\"generation\":1,\"expiresAt\":\"2026-11-12T09:00:00Z\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true,\"runId\":\"run_01k0z6r1w8f4jy2m7q9v3x5abq\"}]}}}\n",
    );

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    super::runner_agent_login::assert_provider_lines(
        &stdout,
        &[
            ("github", "delivered", "unverified"),
            ("gitlab", "revoked", "not_delivered"),
            ("linear", "delivered", "ready"),
        ],
    );
    let line = |provider: &str| {
        stdout
            .lines()
            .find(|line| line.starts_with(&format!("{provider} credential:")))
            .unwrap()
    };
    // An ended entry is as of its run and the time of its check.
    assert!(line("github").contains("as of run"), "{stdout}");
    assert!(
        line("github").contains("run_01k0z6r1w8f4jy2m7q9v3x5abp"),
        "{stdout}"
    );
    assert!(line("github").contains("2026-11-12T01:00:00Z"), "{stdout}");
    // One recorded before runs were is as of its check alone.
    assert!(line("gitlab").contains("as of"), "{stdout}");
    assert!(!line("gitlab").contains("as of run"), "{stdout}");
    assert!(line("gitlab").contains("2026-11-12T01:30:00Z"), "{stdout}");
    // The assignment the runner holds is current, its run unnamed.
    assert!(!line("linear").contains("as of"), "{stdout}");
    assert!(
        !line("linear").contains("run_01k0z6r1w8f4jy2m7q9v3x5abq"),
        "{stdout}"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_status_names_the_grant_to_reconnect_by_its_grant_provider() {
    let output = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentials\":{\"updatedAt\":\"2026-11-12T01:00:00Z\",\"providers\":[{\"provider\":\"github\",\"state\":\"not_delivered\"},{\"provider\":\"gitlab\",\"state\":\"needs_attention\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true},{\"provider\":\"linear\",\"state\":\"needs_attention\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true}]}}}\n",
    );

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    super::runner_agent_login::assert_provider_lines(
        &stdout,
        &[
            ("github", "not_delivered", "not_delivered"),
            ("gitlab", "needs_attention", "refused"),
            ("linear", "needs_attention", "refused"),
        ],
    );
    // The command the owner runs takes the grant's provider, which for
    // GitLab is the instance and not the entry's name.
    for (provider, grant_provider) in [("gitlab", "gitlab.com"), ("linear", "linear")] {
        let line = stdout
            .lines()
            .find(|line| line.starts_with(&format!("{provider} credential:")))
            .unwrap();
        assert!(
            line.contains(&format!(
                "`useful account credential reconnect {grant_provider}`"
            )),
            "{stdout}"
        );
    }
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_status_prints_the_runner_state_projected_from_the_record_and_last_use() {
    let output = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"ok\",\"status\":{\"processState\":\"running\",\"bootId\":\"rbt_01k0z6r1w8f4jy2m7q9v3x5abc\",\"uptimeMilliseconds\":10000,\"connectionState\":\"connected\",\"assignmentCounts\":{\"preparing\":0,\"accepted\":0,\"running\":0,\"finishing\":0,\"reporting\":0},\"credentials\":{\"updatedAt\":\"2026-11-12T01:00:00Z\",\"providers\":[{\"provider\":\"codex\",\"state\":\"delivered\",\"credentialId\":\"agl_01k0z6r1w8f4jy2m7q9v3x5abc\",\"generation\":3,\"checkedAt\":\"2026-11-12T01:00:00Z\",\"installedAt\":\"2026-11-12T00:55:00Z\",\"selected\":true,\"lastUse\":\"refused\"},{\"provider\":\"claude_code\",\"state\":\"not_authorized\",\"credentialId\":\"agl_01k0z6r1w8f4jy2m7q9v3x5abd\",\"checkedAt\":\"2026-11-12T01:00:00Z\",\"selected\":true},{\"provider\":\"github\",\"state\":\"not_delivered\"},{\"provider\":\"gitlab\",\"state\":\"not_delivered\"},{\"provider\":\"linear\",\"state\":\"not_delivered\"}]}}}\n",
    );

    // Status reports; it does not fail for a provider's runner state. A
    // serving process of an earlier release still says whether a provider
    // was selected, which changes nothing.
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    super::runner_agent_login::assert_provider_lines(
        &stdout,
        &[
            ("codex", "delivered", "refused"),
            ("claude_code", "not_authorized", "not_delivered"),
            ("github", "not_delivered", "not_delivered"),
            ("gitlab", "not_delivered", "not_delivered"),
            ("linear", "not_delivered", "not_delivered"),
        ],
    );
    // The next action is the owner's, so its line names the agent login.
    let line = stdout
        .lines()
        .find(|line| line.starts_with("codex credential:"))
        .unwrap();
    assert!(line.contains("reconnect"), "{line}");
    assert!(line.contains("agl_01k0z6r1w8f4jy2m7q9v3x5abc"), "{line}");
    // Its owner signs in to it again with `useful account credential reconnect`, naming the agent
    // login, which is the grant.
    let codex = stdout
        .lines()
        .find(|line| line.starts_with("codex credential:"));
    assert!(
        codex.is_some_and(|line| line
            .contains("`useful account credential reconnect agl_01k0z6r1w8f4jy2m7q9v3x5abc`")),
        "{stdout}"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_status_maps_control_protocol_errors_through_the_protocol_outcome() {
    let output = run_status_with_response(
        b"{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"unsupported_version\"}\n",
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn runner_status_maps_malformed_control_responses_through_the_protocol_outcome() {
    let output = run_status_with_response(b"not-json\n");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn runner_status_reports_absent_and_refused_sockets_as_not_reachable() {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = runtime.path().join("runner.sock");
    let config = write_status_config(&directory, &socket_path);
    let output = run(&["runner", "show", "--config", &config]);
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());

    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = runtime.path().join("runner.sock");
    drop(UnixListener::bind(&socket_path).unwrap());
    let config = write_status_config(&directory, &socket_path);
    let output = run(&["runner", "show", "--config", &config]);
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn runner_drain_reports_an_absent_local_runner_as_unavailable() {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let config = write_status_config(&directory, &runtime.path().join("absent.sock"));
    assert_eq!(
        run(&["runner", "drain", "--config", &config]).status.code(),
        Some(4)
    );
}

#[test]
fn runner_drain_explains_the_serving_runners_refusals() {
    for (error, exit, cause) in [
        ("drain_credential_refused", 1, "credential"),
        ("cloud_unreachable", 4, "Cloud"),
        ("invalid_request", 1, "useful runner serve"),
    ] {
        let directory = private_credential_directory();
        let runtime = tempfile::tempdir_in("/tmp").unwrap();
        let socket_path = runtime.path().join("runner.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let config = write_status_config(&directory, &socket_path);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            BufReader::new(&stream).read_line(&mut request).unwrap();
            let request: serde_json::Value = serde_json::from_str(&request).unwrap();
            assert_eq!(
                request,
                serde_json::json!({"schemaVersion": 1, "operation": "drain_registration"})
            );
            writeln!(
                stream,
                "{{\"schemaVersion\":1,\"outcome\":\"error\",\"error\":\"{error}\"}}"
            )
            .unwrap();
        });
        let output = run(&["runner", "drain", "--config", &config]);
        assert_eq!(output.status.code(), Some(exit), "{error}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(error) && stderr.replace(error, "").contains(cause),
            "{stderr}"
        );
        server.join().unwrap();
    }
}

#[tokio::test]
async fn runner_drain_asks_the_serving_runner_to_post_its_own_registration() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../fixtures/runner-registration-retirement/v1/request.json"
    ))
    .unwrap();
    let mut state = enrolled_state_document(&endpoint);
    state["runnerId"] = expected["runnerId"].clone();
    fs::write(
        fixture.state_directory().join("runner.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    let command = runner_enrollment::serve_command(&["--config", &fixture.config]);
    let mut serve = tokio::process::Command::from(command)
        .env("HOME", fixture.root.path())
        .env("USEFUL_HOME", fixture.root.path().join("useful"))
        .env("PATH", "")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (mut socket, _) = open_runner_session(&listener).await;
    let requests = Mutex::new(Vec::new());
    let routes = |request: &[u8]| {
        if request.starts_with(b"POST /v1/runner/registration/drain ") {
            requests
                .lock()
                .unwrap()
                .push(String::from_utf8(request.to_vec()).unwrap());
            http_response("204 No Content", None, b"")
        } else {
            http_response("404 Not Found", None, b"")
        }
    };
    let acknowledgements = async {
        while let Some(Ok(Message::Text(text))) = socket.next().await {
            let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
            if let Some(id) = frame["messageId"].as_str() {
                socket
                    .send(cloud_observation_ack(
                        id,
                        frame["sequence"].as_u64().unwrap(),
                    ))
                    .await
                    .unwrap();
            }
        }
    };
    let config = fixture.config.clone();
    let output = tokio::select! {
        _ = accept_runner_connection_answering(&listener, &routes) => panic!("unexpected reconnection"),
        () = acknowledgements => panic!("runner disconnected"),
        output = tokio::task::spawn_blocking(move || run_with_env(
            &["runner", "drain", "--config", &config],
            &[("USEFUL_API_URL", "https://cloud-drain-must-not-be-read.example"), ("USEFUL_ORG", "organization-must-not-be-read")],
        )) => output.unwrap(),
    };
    serve.kill().await.unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = requests.into_inner().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        header_value(&requests[0], "authorization"),
        "Bearer rrc_01k0z6r1w8f4jy2m7q9v3x5abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    let (_, body) = requests[0].split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        expected
    );
}

type RunnerSocket = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

#[tokio::test]
async fn runner_serve_exits_successfully_after_its_idle_timeout() {
    let served_for = time_until_serve_exits(&["--idle-timeout", "1s"], cloud_welcome(), None).await;
    assert!(served_for >= Duration::from_secs(1));
}

#[tokio::test]
async fn runner_serve_exits_when_welcomed_as_draining() {
    time_until_serve_exits(
        &["--exit-when-drained"],
        cloud_welcome_with_mode(Some("draining")),
        None,
    )
    .await;
}

#[tokio::test]
async fn runner_serve_exits_when_the_registration_changes_to_draining() {
    let draining = Message::Text(
        serde_json::json!({
            "protocolVersion": 1,
            "direction": "cloud_to_runner",
            "messageId": "cmsg_01k0z6r1w8f4jy2m7q9v3x5abw",
            "sentAt": "2026-07-23T00:00:02Z",
            "type": "registration_mode",
            "payloadVersion": 1,
            "payload": {"mode": "draining"}
        })
        .to_string()
        .into(),
    );
    time_until_serve_exits(
        &["--exit-when-drained", "--drain-deadline", "7d"],
        cloud_welcome_with_mode(Some("enabled")),
        Some(draining),
    )
    .await;
}

pub(super) async fn answer_until_runner_stops(
    mut socket: RunnerSocket,
    welcome: Message,
    mut update: Option<Message>,
    welcomed_at: &mut Option<std::time::Instant>,
) {
    while let Some(Ok(Message::Text(text))) = socket.next().await {
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame["type"] == "hello" {
            *welcomed_at = Some(monotonic_now());
            socket.send(welcome.clone()).await.unwrap();
        }
        if let Some(message_id) = frame["messageId"].as_str() {
            let sequence = frame["sequence"].as_u64().unwrap();
            socket
                .send(cloud_observation_ack(message_id, sequence))
                .await
                .unwrap();
        }
        if frame["type"] == "hello"
            && let Some(update) = update.take()
        {
            socket.send(update).await.unwrap();
        }
    }
}

async fn time_until_serve_exits(
    options: &[&str],
    welcome: Message,
    update: Option<Message>,
) -> Duration {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let home = tempfile::tempdir().unwrap();
    let mut args = vec!["--config", &fixture.config];
    args.extend_from_slice(options);
    let command = runner_enrollment::serve_command(&args);
    let mut serve = tokio::process::Command::from(command)
        .env("HOME", home.path())
        .env("USEFUL_HOME", home.path().join("useful"))
        .env("PATH", "")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut welcomed_at = None;
    let server = async {
        let socket = accept_runner_socket(accept_runner_connection(&listener).await).await;
        answer_until_runner_stops(socket, welcome, update, &mut welcomed_at).await
    };
    let mut wait_for_exit = tokio::task::spawn_blocking(move || {
        let status = poll_until(
            "the runner to exit",
            || serve.try_wait().unwrap(),
            Option::is_some,
        )
        .unwrap();
        (status, monotonic_now())
    });
    let (status, exited_at) = tokio::select! {
        () = server => wait_for_exit.await.unwrap(),
        exited = &mut wait_for_exit => exited.unwrap(),
    };
    assert_eq!(status.code(), Some(0));
    exited_at.duration_since(welcomed_at.expect("the runner said hello"))
}

async fn open_runner_session(
    listener: &tokio::net::TcpListener,
) -> (RunnerSocket, serde_json::Value) {
    let mut socket = accept_runner_socket(accept_runner_connection(listener).await).await;
    let Some(Ok(Message::Text(text))) = socket.next().await else {
        panic!("missing hello")
    };
    let hello: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(hello["type"], "hello");
    socket.send(cloud_welcome()).await.unwrap();
    socket
        .send(cloud_observation_ack(
            hello["messageId"].as_str().unwrap(),
            hello["sequence"].as_u64().unwrap(),
        ))
        .await
        .unwrap();
    (socket, hello)
}

#[tokio::test]
async fn reconnect_retains_the_boot_and_does_not_replay_an_old_effect_receipt() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let home = tempfile::tempdir().unwrap();
    let start = || {
        tokio::process::Command::new(crate::executable())
            .args(["runner", "serve", "--config", &fixture.config])
            .env("HOME", home.path())
            .env("USEFUL_HOME", home.path().join("useful"))
            .env("OTEL_SDK_DISABLED", "true")
            .env("PATH", "")
            .env_remove("USEFUL_RUNNER_JOIN_KEY")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    let mut child = start();
    let (mut first, hello) = open_runner_session(&listener).await;
    let release =
        include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-release.json");
    first.send(Message::Text(release.into())).await.unwrap();
    let receipt = loop {
        let Some(Ok(Message::Text(text))) = first.next().await else {
            panic!("missing effect receipt")
        };
        let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
        if frame["type"] == "effect_acknowledged" {
            break frame;
        }
    };
    let effect: serde_json::Value = serde_json::from_str(release).unwrap();
    assert_eq!(
        receipt["payload"]["effectId"],
        effect["payload"]["effectId"]
    );
    drop(first); // Deliberately lose the receipt acknowledgment.
    let (mut second, reconnect) = open_runner_session(&listener).await;
    assert_eq!(reconnect["bootId"], hello["bootId"]);
    let ping = b"reconnected".as_slice();
    second.send(Message::Ping(ping.into())).await.unwrap();
    loop {
        match second.next().await.unwrap().unwrap() {
            Message::Text(text) => {
                let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_ne!(frame["type"], "effect_acknowledged");
            }
            Message::Pong(bytes) if bytes.as_ref() == ping => break,
            other => panic!("unexpected frame {other:?}"),
        }
    }
    // An invalid effect must close the session without acknowledging or applying it.
    let malformed = include_str!(
        "../fixtures/runner-protocol/v1/invalid/cloud-run-control-answer-without-wait.json"
    );
    second.send(Message::Text(malformed.into())).await.unwrap();
    while let Some(Ok(message)) = second.next().await {
        match message {
            Message::Text(text) => {
                let frame: serde_json::Value = serde_json::from_str(&text).unwrap();
                assert_ne!(frame["type"], "effect_acknowledged");
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    assert!(!child.wait().await.unwrap().success());
    drop(second);
    let mut restarted = start();
    let (_socket, fresh) = open_runner_session(&listener).await;
    assert_eq!(fresh["runnerId"], hello["runnerId"]);
    assert_ne!(fresh["bootId"], hello["bootId"]);
    restarted.kill().await.unwrap();
}
