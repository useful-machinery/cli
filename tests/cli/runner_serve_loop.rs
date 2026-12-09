use std::collections::VecDeque;
use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use useful_test_support::watchdog::{
    host_scaled_duration, host_scaled_timeout, host_scaled_watchdog,
};
use useful_test_support::{ScriptedHttpServer, request_header, split_request};

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, cloud_frame, control_exchange,
    execution_transitions, release_step_gate, runner_status, wire_time,
};
use super::gateway::{
    RunnerHttpReply, RunnerSession, RunnerWelcome, accept_runner_connection_answering,
    accept_runner_socket, open_runner_session, serve_runner_http,
};
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_agent_login::{clear_service_credentials, private_json_answer};
use super::runner_control_answers::OVERVIEW_REQUEST;
use super::runner_enrollment::{
    ACTIVATION_ID, ConnectionWitness, JOIN_KEY_ID, JoinHost, ServeProcess, StandardInput,
    activation_artifact, enrollment_body, future_expiry, join_base, join_key_artifact,
    serve_command, write_private_json,
};
use super::runner_grant_tokens::issued;
use super::runner_status::ServeStatusFixture;
use super::runner_work_root::{ATTEMPT, assignment_directory, retained_workspace_report};
use super::{
    http_response, http_response_with_headers, json_http_response, monotonic_now, poll_until, run,
};

#[cfg(target_os = "linux")]
use super::assignment::{effect, wait_for_step_pid};
#[cfg(target_os = "linux")]
use super::workflow_run::process_is_live;

const DRAIN: &str = "/v1/runner/registration/drain";
const SOURCE: &str = "/v1/runner/source-credentials";
const OAUTH_PROVIDERS: &str = "/v1/runner/credentials/oauth-providers";
const ACCESS_TOKEN: &str = "/v1/runner/credentials/access-token";
const HOST_DECLARATIONS: &str = "/v1/runner/credentials/host-declarations";
const INPUT_MANIFEST: &str = "/v1/runner/run-inputs/manifest";
const INPUT_DOWNLOAD: &str = "/v1/runner/run-inputs/download-capabilities";
const RECORD_UPLOAD: &str = "/v1/runner/run-records/upload-capabilities";
const RECORD_COMMIT: &str = "/v1/runner/run-records/commit";

struct PrivateRequest {
    route: String,
    authorization: HeaderValue,
    assignment: Option<String>,
}

#[derive(Default)]
struct PrivateRequests {
    requests: Arc<Mutex<Vec<PrivateRequest>>>,
}

impl PrivateRequests {
    fn routes<Extra>(
        &self,
        extra: Extra,
    ) -> impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + use<Extra>
    where
        Extra: Fn(&str, &[u8], &Value) -> Option<RunnerHttpReply> + Send + Sync + 'static,
    {
        let requests = self.requests.clone();
        move |route, request| {
            let route = std::str::from_utf8(route).unwrap();
            let (head, body) = split_request(request).unwrap();
            let authorization =
                request_header(std::str::from_utf8(head).unwrap(), "authorization").unwrap();
            let body: Value = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(body).unwrap()
            };
            assert!(head.starts_with(b"POST "));
            requests.lock().unwrap().push(PrivateRequest {
                route: route.to_owned(),
                authorization: HeaderValue::from_str(authorization).unwrap(),
                assignment: body["assignmentId"].as_str().map(str::to_owned),
            });
            if let Some(reply) = extra(route, request, &body) {
                return Some(reply);
            }
            match route {
                DRAIN => Some(http_response("204 No Content", None, b"").into()),
                OAUTH_PROVIDERS => Some(
                    private_json_answer(&json!({
                        "schemaVersion": 1, "providers": [],
                    }))
                    .into(),
                ),
                HOST_DECLARATIONS => Some(
                    private_json_answer(&json!({
                        "schemaVersion": 1, "declarations": [],
                    }))
                    .into(),
                ),
                _ => None,
            }
        }
    }

    fn clear(&self) {
        self.requests.lock().unwrap().clear();
    }

    fn assert_bearer(&self, expected: &HeaderValue, assignment: Option<&str>, routes: &[&str]) {
        let requests = self.requests.lock().unwrap();
        for route in routes {
            assert!(
                requests.iter().any(|request| {
                    request.route == *route && request.assignment.as_deref() == assignment
                }),
                "missing POST {route} for assignment {assignment:?}"
            );
        }
        for request in requests.iter() {
            assert!(
                request.authorization == expected,
                "wrong bearer on POST {}",
                request.route
            );
        }
    }
}

fn state_path(session: &AssignmentSession) -> PathBuf {
    config_path_field(session.config_path(), "runnerStatePath")
}

fn config_path_field(path: &str, field: &str) -> PathBuf {
    let config: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    PathBuf::from(config[field].as_str().unwrap())
}

fn wait_for_connection(config: &str, connection: &str) -> Value {
    let socket = config_path_field(config, "controlSocketPath");
    poll_until(
        connection,
        || runner_status(&socket),
        |answer| {
            answer
                .as_ref()
                .is_ok_and(|answer| answer["status"]["connectionState"] == connection)
        },
    )
    .unwrap()["status"]
        .clone()
}

fn bearer(credential: &Value) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "Bearer {}.{}",
        credential["id"].as_str().unwrap(),
        credential["secret"].as_str().unwrap(),
    ))
    .unwrap()
}

struct Replacement {
    command: tokio::task::JoinHandle<Output>,
    enrollment: ScriptedHttpServer,
}

impl Replacement {
    fn begin(session: &AssignmentSession, state_path: &Path) -> Self {
        let current: Value = serde_json::from_slice(&fs::read(state_path).unwrap()).unwrap();
        let mut response = enrollment_body();
        response["connectionUrl"] = current["connectionUrl"].clone();
        let enrollment = ScriptedHttpServer::respond(json_http_response("201 Created", response));
        let key = activation_artifact(&join_base(&enrollment), ACTIVATION_ID);
        let key_path = state_path.with_file_name("replacement-key.json");
        write_private_json(&key_path, &key);
        let config = session.config_path().to_owned();
        let command = tokio::task::spawn_blocking(move || {
            run(&[
                "runner",
                "serve",
                "--config",
                &config,
                "--replace-credential",
                "--join-key-file",
                key_path.to_str().unwrap(),
                "--json",
            ])
        });
        Self {
            command,
            enrollment,
        }
    }

    async fn answer(self, error: Option<&str>) -> Value {
        let output = host_scaled_watchdog("credential replacement report", WATCHDOG, self.command)
            .await
            .unwrap();
        assert_eq!(output.status.success(), error.is_none(), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["cloudEnrollment"]["outcome"], "enrolled");
        if let Some(error) = error {
            assert_eq!(report["livePromotion"]["error"], error);
        } else {
            assert_eq!(report["livePromotion"]["outcome"], "promoted");
        }
        self.enrollment.finish_one();
        report
    }
}

async fn pending_hello(
    session: &AssignmentSession,
    state: &Path,
) -> (RunnerSession, Value, Vec<u8>) {
    let stream = session.accept_upgrade().await;
    let (socket, hello) = host_scaled_watchdog("pending hello", WATCHDOG, async {
        let mut socket = accept_runner_socket(stream).await;
        let hello = socket.receive_hello().await;
        (socket, hello)
    })
    .await;
    let bytes = fs::read(state).unwrap();
    let staged: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        socket.authorization == bearer(&staged["pendingCredential"]),
        "wrong bearer on the pending upgrade"
    );
    // The caller controls when to welcome and commit this session.
    (socket, hello, bytes)
}

async fn welcome(socket: &mut RunnerSession, hello: &Value) {
    socket
        .send(RunnerWelcome::default().continuing(hello))
        .await
        .unwrap();
    socket.acknowledge(hello).await.unwrap();
}

async fn read_upgrade(reader: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(reader.read_line(&mut head).await.unwrap(), 0);
    }
    assert!(head.starts_with("GET /v1/runner/connect HTTP/1.1\r\n"));
    head
}

pub(super) async fn answer_upgrade(stream: TcpStream, status: &str, expected: &HeaderValue) {
    host_scaled_watchdog("answer runner upgrade", WATCHDOG, async {
        let mut request = BufReader::new(stream);
        let head = read_upgrade(&mut request).await;
        assert!(request_header(&head, "authorization") == Some(expected.to_str().unwrap()));
        request
            .get_mut()
            .write_all(&http_response(status, None, b""))
            .await
            .unwrap();
    })
    .await;
}

async fn drain(session: &AssignmentSession) {
    let output = run_drain(session.config_path()).await;
    assert!(output.status.success(), "{output:?}");
}

async fn run_drain(config: &str) -> Output {
    let config = config.to_owned();
    let command =
        tokio::task::spawn_blocking(move || run(&["runner", "drain", "--config", &config]));
    // An unanswered Cloud request consumes the runner's 30-second HTTP timeout.
    host_scaled_watchdog("runner drain", Duration::from_secs(40), command)
        .await
        .unwrap()
}

async fn wait_for_startup_credentials(session: &AssignmentSession) {
    let socket = config_path_field(session.config_path(), "controlSocketPath");
    tokio::task::spawn_blocking(move || {
        poll_until(
            "the startup agent-login setup",
            || runner_status(&socket),
            |report| {
                report
                    .as_ref()
                    .is_ok_and(|report| report["status"]["credentials"].is_object())
            },
        )
        .unwrap();
    })
    .await
    .unwrap();
}

async fn sync_credentials(session: &AssignmentSession) {
    let config = session.config_path().to_owned();
    let synced = host_scaled_watchdog(
        "runner credential sync",
        WATCHDOG,
        tokio::task::spawn_blocking(move || {
            run(&["runner", "sync", "--config", &config, "--json"])
        }),
    )
    .await
    .unwrap();
    assert!(synced.status.success(), "{synced:?}");
}

const PROMOTION_WORKFLOW: &[u8] = br#"schemaVersion: 1
name: promotedBearer
inputs:
  request: {kind: json}
steps:
  check:
    kind: cmd
    inputs:
      request: {ref: inputs.request}
    command: {argv: [sh, -ec, 'test "$(cat "$USEFUL_STEP_INPUTS/values/request")" = null']}
"#;
const INPUT_SET: &str = "ris_01k0z6r1w8f4jy2m7q9v3x5abc";
const INPUT_OBJECT: &str = "/promotion-input";

async fn promotion_records() -> RunRecordStore {
    RunRecordStore::start_with_blob_fallback(
        &[TreeFile {
            path: "workflow.yaml",
            bytes: PROMOTION_WORKFLOW,
            executable: false,
        }],
        |mut stream, request| async move {
            let response = if request.starts_with(format!("GET {INPUT_OBJECT} ").as_bytes()) {
                http_response("200 OK", Some("application/json"), b"null")
            } else {
                http_response("404 Not Found", None, b"")
            };
            stream.write_all(&response).await.unwrap();
        },
    )
    .await
}

fn promotion_input(route: &str, origin: &str, vector: &Value) -> Option<Value> {
    match route {
        INPUT_MANIFEST => Some(json!({
            "schemaVersion": 1,
            "inputSetId": INPUT_SET,
            "manifestDigest": {"algorithm": "sha256", "value": vector["sha256"]},
            "manifest": vector["manifest"],
        })),
        INPUT_DOWNLOAD => {
            let member = &vector["manifest"]["inputs"]["request"];
            Some(json!({
                "schemaVersion": 1,
                "inputSetId": INPUT_SET,
                "capabilityExpiresAt": wire_time(time::Duration::minutes(5)),
                "members": [{
                    "memberId": "inputs/request",
                    "sha256": member["sha256"],
                    "sizeBytes": member["sizeBytes"],
                    "mediaType": "application/json",
                    "url": format!("{origin}{INPUT_OBJECT}"),
                }],
            }))
        }
        _ => None,
    }
}

fn promotion_credentials(route: &str, body: &Value) -> Option<RunnerHttpReply> {
    let answer = match route {
        OAUTH_PROVIDERS | "/v1/runner/credentials/providers" => json!({
            "schemaVersion": 1,
            "providers": [{
                "provider": "github",
                "environment": {"token": "GH_TOKEN", "tokenFile": "GH_TOKEN_FILE"}
            }],
        }),
        ACCESS_TOKEN => {
            assert_eq!(body["schemaVersion"], 2);
            assert_eq!(body["provider"], "github");
            return Some(issued(
                "github",
                "pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
                "synthetic-promotion-token",
                1,
                time::Duration::hours(1),
                600,
            ));
        }
        "/v1/runner/credential-sources" => {
            return Some(http_response("204 No Content", None, b"").into());
        }
        _ => return None,
    };
    Some(private_json_answer(&answer).into())
}

#[tokio::test]
async fn live_reload_keeps_running_work_and_promotes_the_private_request_bearer() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let records = promotion_records().await;
    let vectors: Value = serde_json::from_str(include_str!(
        "../fixtures/run-inputs/v1/manifest-digests.json"
    ))
    .unwrap();
    let input = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["name"] == "present-json-null")
        .unwrap()
        .clone();
    let mut next = records.numbered_offer("workflow.yaml", &fixture, 9);
    next["payload"]["credentialMode"] = "cloud".into();
    next["payload"]["executionSpec"]["runInputs"] = json!({
        "inputSetId": INPUT_SET,
        "manifestDigest": {"algorithm": "sha256", "value": input["sha256"]},
    });
    let assignment = next["payload"]["assignmentId"].clone();
    let record_routes = records.routes();
    let origin = records.blob_origin().to_owned();
    let requests = PrivateRequests::default();
    let routes = requests.routes(move |route, request, body| {
        if body["assignmentId"] == assignment {
            if let Some(reply) = promotion_credentials(route, body) {
                return Some(reply);
            }
            if let Some(reply) = promotion_input(route, &origin, &input) {
                return Some(private_json_answer(&reply).into());
            }
        }
        record_routes(route.as_bytes(), request)
    });
    let mut session = fixture
        .connect_answering_and_configuring(routes, clear_service_credentials)
        .await;
    wait_for_startup_credentials(&session).await;
    let state = state_path(&session);
    start_running_step(&mut session, &fixture).await;
    session.flush_observations().await;
    let (boot, sequence) = session
        .observed
        .iter()
        .max_by_key(|frame| frame["sequence"].as_u64().unwrap())
        .map(|frame| (frame["bootId"].clone(), frame["sequence"].as_u64().unwrap()))
        .unwrap();

    session.stop_serving_http().await;
    let replacement = Replacement::begin(&session, &state);
    let (mut pending, hello, bytes) = pending_hello(&session, &state).await;
    assert_eq!(hello["bootId"], boot);
    assert_eq!(hello["sequence"], sequence + 1);
    let staged: Value = serde_json::from_slice(&bytes).unwrap();

    welcome(&mut pending, &hello).await;
    session.resume_serving_http();
    let report = replacement.answer(None).await;
    session.socket = pending;
    let promoted: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(promoted["currentCredential"], staged["pendingCredential"]);
    assert_eq!(report["credentialId"], promoted["currentCredential"]["id"]);
    assert!(promoted.get("pendingCredential").is_none());

    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
    session.wait_for_idle().await;
    let expected = bearer(&promoted["currentCredential"]);
    requests.clear();
    sync_credentials(&session).await;
    requests.assert_bearer(&expected, None, &[HOST_DECLARATIONS]);

    // The new Cloud-mode offer uses the promoted bearer during admission.
    requests.clear();
    session.start_numbered(&next, 10).await;
    session.finish_tree(&next, "succeeded").await;
    records
        .wait_for_commit("the new offer's exited run record", |commit| {
            commit.request["assignmentId"] == next["payload"]["assignmentId"]
                && commit.run_state.as_deref() == Some("exited")
                && commit.outcome == "stored"
        })
        .await;
    requests.assert_bearer(
        &expected,
        next["payload"]["assignmentId"].as_str(),
        &[
            SOURCE,
            OAUTH_PROVIDERS,
            ACCESS_TOKEN,
            INPUT_MANIFEST,
            INPUT_DOWNLOAD,
            RECORD_UPLOAD,
            RECORD_COMMIT,
        ],
    );
    drain(&session).await;
    requests.assert_bearer(&expected, None, &[HOST_DECLARATIONS, DRAIN]);
}

#[tokio::test]
async fn reload_with_unwritable_state_recovers_serving_with_the_old_bearer() {
    let requests = PrivateRequests::default();
    let mut session =
        AssignmentSession::connect(None, None, requests.routes(|_, _, _| None), &[]).await;
    wait_for_startup_credentials(&session).await;
    let state = state_path(&session);
    session.flush_observations().await;

    session.stop_serving_http().await;
    let replacement = Replacement::begin(&session, &state);
    let (mut pending, hello, staged) = pending_hello(&session, &state).await;
    // Link the state after the runner has read it so the failure is at promotion.
    fs::hard_link(&state, state.with_extension("hard-link")).unwrap();
    welcome(&mut pending, &hello).await;
    let recovery = session.accept_upgrade().await;
    let (recovered, recovery_hello) = host_scaled_watchdog(
        "welcome of the old credential",
        WATCHDOG,
        super::gateway::welcome_runner(recovery, Default::default()),
    )
    .await;
    assert!(recovered.authorization == session.socket.authorization);
    assert_eq!(recovery_hello["bootId"], hello["bootId"]);
    assert_eq!(
        recovery_hello["sequence"],
        hello["sequence"].as_u64().unwrap() + 1
    );
    session.socket = recovered;
    session.resume_serving_http();

    replacement.answer(Some("state_update_failed")).await;
    assert_eq!(fs::read(&state).unwrap(), staged);
    session.flush_observations().await;
    requests.clear();
    sync_credentials(&session).await;
    requests.assert_bearer(&session.socket.authorization, None, &[HOST_DECLARATIONS]);
    drain(&session).await;
    requests.assert_bearer(&session.socket.authorization, None, &[DRAIN]);
}

#[tokio::test]
async fn reload_with_a_rejected_upgrade_keeps_the_pending_state_and_current_socket() {
    let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
    let state = state_path(&session);
    session.flush_observations().await;

    session.stop_serving_http().await;
    let replacement = Replacement::begin(&session, &state);
    let stream = session.accept_upgrade().await;
    let staged = fs::read(&state).unwrap();
    let pending: Value = serde_json::from_slice(&staged).unwrap();
    let expected = bearer(&pending["pendingCredential"]);
    answer_upgrade(stream, "401 Unauthorized", &expected).await;
    session.resume_serving_http();

    replacement
        .answer(Some("pending_authentication_failed"))
        .await;
    assert_eq!(fs::read(&state).unwrap(), staged);
    session.flush_observations().await;
}

#[tokio::test]
async fn pending_connection_faults_leave_the_state_and_current_connection_unchanged() {
    #[derive(Debug)]
    enum Fault {
        Reset,
        Upgrade,
        Welcome,
    }
    for (fault, code) in [
        (Fault::Reset, "pending_connection_failed"),
        (Fault::Upgrade, "pending_protocol_failed"),
        (Fault::Welcome, "pending_protocol_failed"),
    ] {
        let mut session = AssignmentSession::connect(None, None, |_, _| None, &[]).await;
        let state = state_path(&session);
        session.flush_observations().await;
        session.stop_serving_http().await;
        let replacement = Replacement::begin(&session, &state);
        let staged = match fault {
            Fault::Welcome => {
                let (mut pending, _, staged) = pending_hello(&session, &state).await;
                pending
                    .send(Message::Text("invalid welcome".into()))
                    .await
                    .unwrap();
                staged
            }
            Fault::Upgrade => {
                let stream = session.accept_upgrade().await;
                let staged = fs::read(&state).unwrap();
                let pending: Value = serde_json::from_slice(&staged).unwrap();
                answer_upgrade(
                    stream,
                    "400 Bad Request",
                    &bearer(&pending["pendingCredential"]),
                )
                .await;
                staged
            }
            Fault::Reset => {
                let stream = session.accept_upgrade().await;
                let staged = fs::read(&state).unwrap();
                rustix::net::sockopt::set_socket_linger(&stream, Some(Duration::ZERO)).unwrap();
                drop(stream);
                staged
            }
        };
        session.resume_serving_http();
        replacement.answer(Some(code)).await;
        assert!(
            fs::read(&state).unwrap() == staged,
            "{fault:?} changed state"
        );
        session.flush_observations().await;
    }
}

fn joined_host(cloud: &ConnectionWitness, endpoint: &str) -> JoinHost {
    let host = JoinHost::new(&join_key_artifact(&cloud.base, &future_expiry()));
    host.write_enrolled_state(endpoint);
    let mut state = host.state_document();
    let current = state["currentCredential"].as_object_mut().unwrap();
    current.remove("activationId");
    current.insert("joinKeyId".to_owned(), JOIN_KEY_ID.into());
    write_private_json(&host.state, &state);
    host
}

async fn next_upgrade(listener: &TcpListener) -> TcpStream {
    host_scaled_watchdog(
        "runner upgrade",
        WATCHDOG,
        accept_runner_connection_answering(listener, &|_| {
            http_response("404 Not Found", None, b"")
        }),
    )
    .await
}

#[tokio::test]
async fn a_rejoin_wait_after_503_ends_on_sigterm_without_resending() {
    let rejecting = ConnectionWitness::rejecting();
    let cloud = ConnectionWitness::answering_every_request(http_response(
        "503 Service Unavailable",
        None,
        b"",
    ));
    let host = joined_host(&cloud, &rejecting.url);
    let mut runner = tokio::process::Command::from(serve_command(&[
        "--config",
        &host.config,
        "--join-key-file",
        host.key_file.to_str().unwrap(),
    ]))
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .kill_on_drop(true)
    .spawn()
    .unwrap();
    let mut stderr = BufReader::new(runner.stderr.take().unwrap()).lines();
    // The runner announces each retry as it enters the wait. By the fourth retry
    // the jitter cap is eight seconds, giving SIGTERM more time to reach the wait.
    let announced_retries = host_scaled_watchdog("later rejoin retry after 503", WATCHDOG, async {
        let mut announced_retries = 0;
        while announced_retries < 4 {
            let line = stderr
                .next_line()
                .await
                .unwrap()
                .expect("runner exited before its rejoin wait");
            if line.trim() == "cause: cloud_unavailable" {
                announced_retries += 1;
            }
        }
        announced_retries
    })
    .await;
    let pid = Pid::from_raw(i32::try_from(runner.id().unwrap()).unwrap()).unwrap();
    kill_process(pid, Signal::TERM).unwrap();
    let exit = host_scaled_watchdog("runner stop in rejoin wait", WATCHDOG, runner.wait())
        .await
        .unwrap();
    assert_eq!(exit.code(), Some(0));
    let requests = cloud.settled();
    assert_eq!(requests.len(), announced_retries);
    let join_route = format!("POST /v1/runner-join-keys/{JOIN_KEY_ID}/join ");
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with(&join_route))
    );
}

#[tokio::test]
async fn a_key_joined_runner_exits_after_a_later_credential_refusal_without_rejoining() {
    let cloud = ConnectionWitness::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let host = joined_host(&cloud, &endpoint);
    let runner = host.serve(&["--join-key-file", host.key_file.to_str().unwrap()], &[]);
    let (mut socket, _) =
        host_scaled_watchdog("runner welcome", WATCHDOG, open_runner_session(&listener)).await;
    wait_for_connection(&host.config, "connected");
    socket.send(Message::Close(None)).await.unwrap();
    let stream = next_upgrade(&listener).await;
    answer_upgrade(stream, "401 Unauthorized", &socket.authorization).await;

    let (exit, stderr) = runner.wait_for_exit();
    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert!(cloud.settled().is_empty());
}

#[tokio::test]
async fn a_pending_credential_connects_after_current_refusal_without_rejoining() {
    let cloud = ConnectionWitness::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let host = joined_host(&cloud, &endpoint);
    let mut state = host.state_document();
    let mut pending = state["currentCredential"].clone();
    pending["id"] = "rrc_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    let credential = pending.as_object_mut().unwrap();
    credential.remove("joinKeyId");
    credential.insert("activationId".to_owned(), ACTIVATION_ID.into());
    state["pendingCredential"] = pending.clone();
    write_private_json(&host.state, &state);

    let runner = host.serve(&["--join-key-file", host.key_file.to_str().unwrap()], &[]);
    let stream = next_upgrade(&listener).await;
    answer_upgrade(
        stream,
        "401 Unauthorized",
        &bearer(&state["currentCredential"]),
    )
    .await;
    let (socket, _) = host_scaled_watchdog(
        "pending runner welcome",
        WATCHDOG,
        open_runner_session(&listener),
    )
    .await;
    assert!(socket.authorization == bearer(&pending));
    wait_for_connection(&host.config, "connected");
    assert!(host.state_document()["currentCredential"] == pending);
    let (exit, stderr) = runner.terminate();
    assert_eq!(exit.code(), Some(0), "{stderr}");
    assert!(cloud.settled().is_empty());
}

#[tokio::test]
async fn a_refused_credential_gives_up_an_accepted_assignment() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut session = fixture.connect(None).await;
    session
        .offer_and_prepare(&fixture.offer, time::Duration::minutes(15))
        .await;
    session.expect(&fixture.offer, "assignment_accepted").await;
    session.stop_serving_http().await;
    session.socket.send(Message::Close(None)).await.unwrap();
    let stream = session.accept_upgrade().await;
    answer_upgrade(stream, "401 Unauthorized", &session.socket.authorization).await;

    // A runner Cloud refuses stops its runs rather than holding them for a later return.
    let socket = config_path_field(session.config_path(), "controlSocketPath");
    poll_until(
        "the refused runner to give up its accepted assignment",
        || runner_status(&socket),
        |answer| {
            answer.as_ref().is_ok_and(|answer| {
                answer["status"]["connectionState"] == "authentication_failed"
                    && answer["status"]["assignmentCounts"]["accepted"] == 0
            })
        },
    )
    .unwrap();
}

#[tokio::test]
async fn a_workflow_advances_through_a_gateway_outage_and_reports_in_order_after_reconnect() {
    let files = tempfile::tempdir().unwrap();
    let gate = files.path().join("hold");
    let witness = files.path().join("after");
    nix::unistd::mkfifo(
        &gate,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let workflow = json!({
        "schemaVersion": 1,
        "steps": {
            "hold": {
                "kind": "cmd",
                "command": {"argv": ["sh", "-c", "read -r release < \"$1\"", "hold", gate]}
            },
            "after": {
                "kind": "cmd",
                "dependsOn": ["hold"],
                "command": {"argv": ["sh", "-c", ": > \"$1\"", "after", witness]}
            }
        }
    });
    let fixture = AssignmentFixture::two_invocation_workflow(&workflow.to_string(), false);
    let offer = &fixture.offer;
    let mut session = fixture.connect(None).await;
    let boot_id = session.hello["bootId"].clone();
    session.start(offer).await;
    session
        .expect_matching(offer, "execution_transition", |frame| {
            let event = &frame["payload"]["workflowEvent"];
            event["stepId"] == "hold" && event["to"] == "running"
        })
        .await;
    session.flush_observations().await;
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
        poll_until(
            "dependent step to run during the outage",
            || witness.is_file(),
            |seen| *seen,
        );
    })
    .await
    .unwrap();
    let stream = session.accept_upgrade().await;
    answer_upgrade(
        stream,
        "503 Service Unavailable",
        &session.socket.authorization,
    )
    .await;
    let observed_before_reconnect = session.observed.len();

    session.accept_reconnect_answering("continue").await;
    assert_eq!(session.hello["bootId"], boot_id);
    let assignment_id = &offer["payload"]["assignmentId"];
    assert_eq!(
        session.hello["payload"]["heldAssignments"],
        json!([{"assignmentId": assignment_id, "state": "running"}]),
    );
    session.finish(offer, "succeeded").await;

    let after_succeeded = |payload: &Value| {
        let event = &payload["workflowEvent"];
        payload["assignmentId"] == *assignment_id
            && event["stepId"] == "after"
            && event["to"] == "succeeded"
    };
    let (before, after) = session.observed.split_at(observed_before_reconnect);
    assert!(!execution_transitions(before).any(after_succeeded));
    assert!(execution_transitions(after).any(after_succeeded));
    let sequences: Vec<_> = execution_transitions(&session.observed)
        .filter(|payload| payload["assignmentId"] == *assignment_id)
        .map(|payload| payload["executionEventSequence"].as_u64().unwrap())
        .collect();
    assert_eq!(sequences, (1..=sequences.len() as u64).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_runner_refused_on_reconnect_stops_its_running_step_and_keeps_the_workspace() {
    for policy_close in [true, false] {
        let fixture = AssignmentFixture::new(true, Source::Available);
        let (mut session, pid) = running_step(&fixture, &[]).await;
        let directory = assignment_directory(&session, &fixture.offer);
        session.flush_observations().await;
        session.stop_serving_http().await;
        session.socket.send(Message::Close(None)).await.unwrap();
        let stream = session.accept_upgrade().await;
        if policy_close {
            host_scaled_watchdog("refuse runner admission", WATCHDOG, async {
                let mut socket = accept_runner_socket(stream).await;
                socket.receive_hello().await;
                socket
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Policy,
                        reason: "".into(),
                    })))
                    .await
                    .unwrap();
            })
            .await;
            assert_eq!(session.wait_for_exit().await.code(), Some(5));
        } else {
            answer_upgrade(stream, "401 Unauthorized", &session.socket.authorization).await;
            wait_for_authentication_failure(&session).await;
        }

        wait_for_step_exit(pid).await;
        assert!(!fixture.written.exists());
        assert!(directory.join("workspace").is_dir());
        let marker = fs::read_to_string(directory.join(ATTEMPT)).unwrap();
        assert!(marker.lines().any(|line| line == "disposition=interrupted"));
    }
}

// SC-RUNNERCONNECT-2
#[tokio::test]
async fn withdrawn_authority_interrupts_the_run_keeps_its_workspace_and_leaves_the_runner_serving()
{
    let fixture = AssignmentFixture::new(true, Source::Available);
    let offer = &fixture.offer;
    let (mut session, pid) = running_step(&fixture, &[]).await;
    session
        .socket
        .send_frame(&cloud_frame(
            "authority_withdrawn",
            4,
            json!({"reason": "registration_disabled"}),
        ))
        .await;
    session.flush_observations().await;
    let interrupted = match session.observed.iter().find(|frame| {
        frame["type"] == EXECUTION_INTERRUPTED
            && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
    }) {
        Some(frame) => frame.clone(),
        None => session.expect(offer, EXECUTION_INTERRUPTED).await,
    };
    assert_eq!(interrupted["payload"]["reason"], "graceful_shutdown");
    let (_, workspace) = retained_workspace_report(&mut session, offer).await;
    assert!(workspace.is_dir());
    wait_for_step_exit(pid).await;
    session.flush_observations().await;
    assert!(
        !session
            .observed
            .iter()
            .any(|frame| frame["type"] == "runner_stopping")
    );
    assert!(
        !session
            .observed
            .iter()
            .any(|frame| frame["type"] == "artifact_result_register")
    );

    session.stop_serving_http().await;
    session.socket.send(Message::Close(None)).await.unwrap();
    let stream = session.accept_upgrade().await;
    answer_upgrade(stream, "401 Unauthorized", &session.socket.authorization).await;
    wait_for_authentication_failure(&session).await;
    session.signal_stop();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

async fn wait_for_authentication_failure(session: &AssignmentSession) {
    let config = session.config_path().to_owned();
    tokio::task::spawn_blocking(move || wait_for_connection(&config, "authentication_failed"))
        .await
        .unwrap();
}

async fn wait_for_step_exit(pid: Pid) {
    tokio::task::spawn_blocking(move || {
        let _ = poll_until(
            "step process to exit",
            || test_kill_process(pid),
            |state| *state == Err(rustix::io::Errno::SRCH),
        );
    })
    .await
    .unwrap();
}

const STOP_INTERVAL: Duration = Duration::from_secs(1);
const MIN_STOP_WITHIN: Duration = Duration::from_secs(15);
const STOP_DEADLINE_SLACK: Duration = Duration::from_secs(5);
const EXECUTION_INTERRUPTED: &str = "execution_interrupted";

#[test]
fn sigterm_stops_a_runner_parked_by_unauthorized_upgrades() {
    let witness = ConnectionWitness::rejecting();
    let enrolled = ServeStatusFixture::new(&witness.url);
    let runner = ServeProcess::start(
        serve_command(&["--config", &enrolled.config]),
        StandardInput::Null,
    );
    wait_for_connection(&enrolled.config, "authentication_failed");
    let (exit, stderr) = runner.terminate();
    assert_eq!(exit.code(), Some(0), "{stderr}");
    let requests = witness.settled();
    assert!(!requests.is_empty());
    assert!(
        requests
            .iter()
            .all(|request| request.starts_with("GET /v1/runner/connect "))
    );
}

#[tokio::test]
async fn sigterm_during_an_outage_ends_within_stop_within_and_keeps_the_workspace() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) = running_step(&fixture, &["--stop-within", "15s"]).await;
    let directory = assignment_directory(&session, &fixture.offer);
    session.flush_observations().await;
    session.stop_serving_http().await;
    session.socket.send(Message::Close(None)).await.unwrap();
    let stream = session.accept_upgrade().await;
    answer_upgrade(
        stream,
        "503 Service Unavailable",
        &session.socket.authorization,
    )
    .await;

    let socket = config_path_field(session.config_path(), "controlSocketPath");
    tokio::task::spawn_blocking(move || {
        poll_until(
            "runner to record both the socket close and the refused upgrade",
            || serde_json::from_slice::<Value>(&control_exchange(&socket, OVERVIEW_REQUEST)),
            |overview| {
                overview.as_ref().is_ok_and(|overview| {
                    overview["overview"]["connection"]["attemptsSinceConnected"].as_u64() >= Some(2)
                })
            },
        )
        .unwrap();
    })
    .await
    .unwrap();

    let signalled_at = monotonic_now();
    session.signal_stop();
    let exit = session.wait_for_exit().await;
    let elapsed = monotonic_now().duration_since(signalled_at);
    assert_eq!(exit.code(), Some(1));
    assert!(
        elapsed <= MIN_STOP_WITHIN + host_scaled_duration(STOP_DEADLINE_SLACK),
        "runner exited {elapsed:?} after SIGTERM during the outage"
    );

    wait_for_step_exit(pid).await;
    assert!(directory.join("workspace").is_dir());
    let marker = fs::read_to_string(directory.join(ATTEMPT)).unwrap();
    assert!(
        marker
            .lines()
            .any(|line| line == "disposition=outcome_unknown")
    );
}

#[tokio::test]
async fn sigterm_stops_a_runner_promptly_during_reconnect_backoff() {
    let witness = ConnectionWitness::answering_every_request(http_response(
        "503 Service Unavailable",
        None,
        b"",
    ));
    let enrolled = ServeStatusFixture::new(&witness.url);
    let mut runner = tokio::process::Command::from(serve_command(&["--config", &enrolled.config]))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_for_connection(&enrolled.config, "backing_off");
    let socket = config_path_field(&enrolled.config, "controlSocketPath");
    let (requested_at, report) = poll_until(
        "reconnect backoff with at least three seconds remaining",
        || {
            let requested_at = monotonic_now();
            let report =
                serde_json::from_slice::<Value>(&control_exchange(&socket, OVERVIEW_REQUEST))
                    .unwrap();
            (requested_at, report)
        },
        |(_, report)| {
            report["overview"]["connection"]["nextAttemptInMilliseconds"].as_u64() >= Some(3_000)
        },
    );
    let connection = &report["overview"]["connection"];
    let attempts = connection["attemptsSinceConnected"].as_u64().unwrap();
    let reconnect_at = requested_at
        + Duration::from_millis(connection["nextAttemptInMilliseconds"].as_u64().unwrap());
    let pid = Pid::from_raw(i32::try_from(runner.id().unwrap()).unwrap()).unwrap();
    kill_process(pid, Signal::TERM).unwrap();
    let exit = host_scaled_watchdog("runner stop in reconnect backoff", WATCHDOG, runner.wait())
        .await
        .unwrap();
    assert!(
        monotonic_now() < reconnect_at,
        "runner outlasted {connection}"
    );
    assert_eq!(exit.code(), Some(0));
    assert_eq!(witness.settled().len() as u64, attempts);
}

#[cfg(target_os = "linux")]
async fn acknowledge_through(socket: &mut RunnerSession, kind: &str) {
    host_scaled_watchdog(kind, WATCHDOG, async {
        loop {
            let frame = socket.receive_frame().await.expect("runner disconnected");
            socket.acknowledge(&frame).await.unwrap();
            assert_ne!(frame["type"], "assignment_rejected", "{frame}");
            if frame["type"] == kind {
                return;
            }
        }
    })
    .await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sigkill_stops_a_guarded_step_and_its_descendant() {
    const WORKFLOW: &str = "workflow.yaml";
    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: br#"schemaVersion: 1
name: guardedTree
environmentPassthrough: [TREE_STEP_PID, TREE_CHILD_PID]
steps:
  hold:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          TREE_CHILD_PID="$TREE_CHILD_PID" sleep 300 </dev/null >/dev/null 2>&1 &
          child=$!
          printf '%s\n' "$$" > "$TREE_STEP_PID"
          printf '%s\n' "$child" > "$TREE_CHILD_PID"
          wait "$child"
"#,
        executable: false,
    }])
    .await;
    let offer = records.offer_without_source(WORKFLOW);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let work = tempfile::tempdir().unwrap();
    let step_pid = work.path().join("step.pid");
    let child_pid = work.path().join("child.pid");
    let mut owner = tokio::process::Command::from(serve_command(&["--config", &fixture.config]))
        .env("HOME", work.path())
        .env("USEFUL_HOME", work.path().join("useful"))
        .env("TREE_STEP_PID", &step_pid)
        .env("TREE_CHILD_PID", &child_pid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (mut socket, _) = host_scaled_watchdog(
        "guarded step runner welcome",
        WATCHDOG,
        open_runner_session(&listener),
    )
    .await;
    let routes = records.routes();
    let _http = serve_runner_http(listener, move |request| {
        let route = request.split(|byte| *byte == b' ').nth(1).unwrap();
        routes(route, request).unwrap_or_else(|| http_response("404 Not Found", None, b"").into())
    });

    socket.send_frame(&offer).await;
    acknowledge_through(&mut socket, "assignment_preparing").await;
    let spec = &offer["payload"]["executionSpec"]["executionSpecId"];
    socket
        .send_frame(&effect(
            &offer,
            "assignment_prepare",
            1,
            json!({
                "executionSpecId": spec,
                "preparationExpiresAt": wire_time(time::Duration::minutes(15)),
            }),
        ))
        .await;
    acknowledge_through(&mut socket, "assignment_accepted").await;
    socket
        .send_frame(&effect(
            &offer,
            "assignment_start",
            2,
            json!({
                "executionSpecId": spec,
            }),
        ))
        .await;
    acknowledge_through(&mut socket, "execution_started").await;
    socket
        .send_frame(&effect(&offer, "execution_start_authorized", 3, json!({})))
        .await;

    let processes = tokio::task::spawn_blocking(move || {
        [wait_for_step_pid(&step_pid), wait_for_step_pid(&child_pid)]
    })
    .await
    .unwrap();
    assert!(processes.into_iter().all(process_is_live));
    owner.kill().await.unwrap();
    assert_eq!(
        owner.wait().await.unwrap().signal(),
        Some(Signal::KILL.as_raw())
    );

    let deadline = monotonic_now() + WATCHDOG;
    let still_live = tokio::task::spawn_blocking(move || {
        poll_until(
            "guarded step and descendant to stop",
            || processes.map(process_is_live),
            |live| !live.iter().any(|live| *live) || monotonic_now() >= deadline,
        )
    })
    .await
    .unwrap();
    for (pid, live) in processes.into_iter().zip(still_live) {
        if live {
            let _ = kill_process(pid, Signal::KILL);
        }
    }
    assert_eq!(
        still_live,
        [false, false],
        "live step or descendant: {processes:?}"
    );
}

async fn running_step(fixture: &AssignmentFixture, options: &[&str]) -> (AssignmentSession, Pid) {
    let mut session = fixture
        .connect_configuring_runner(|command| {
            command.args(options);
        })
        .await;
    let pid = start_running_step(&mut session, fixture).await;
    (session, pid)
}

async fn start_running_step(session: &mut AssignmentSession, fixture: &AssignmentFixture) -> Pid {
    session.start(&fixture.offer).await;
    let pid = fixture.step_pid();
    session
        .expect_matching(&fixture.offer, "execution_transition", |frame| {
            let event = &frame["payload"]["workflowEvent"];
            event["eventType"] == "step_state_changed" && event["to"] == "running"
        })
        .await;
    pid
}

async fn change_registration_mode(session: &mut AssignmentSession, mode: &str, number: u64) {
    session
        .socket
        .send_frame(&cloud_frame(
            "registration_mode",
            number,
            json!({"mode": mode}),
        ))
        .await;
    session.flush_observations().await;
}

async fn finish_step_before_ack(
    session: &mut AssignmentSession,
    fixture: &AssignmentFixture,
) -> Value {
    fixture.release_step();
    let finish = session
        .until_before_ack("execution_finished", |frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == fixture.offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
    finish
}

async fn expect_shutdown_interruption(
    session: &mut AssignmentSession,
    fixture: &AssignmentFixture,
    pid: Pid,
) -> Value {
    let interrupted = session
        .until_before_ack_within(EXECUTION_INTERRUPTED, Duration::from_secs(5), |frame| {
            frame["type"] == EXECUTION_INTERRUPTED
                && frame["payload"]["assignmentId"] == fixture.offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(interrupted["payload"]["reason"], "graceful_shutdown");
    assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
    assert!(!fixture.written.exists(), "the interrupted step finished");
    interrupted
}

#[tokio::test]
async fn idle_timeout_spares_a_running_step_and_starts_again_after_finish() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) = running_step(&fixture, &["--idle-timeout", "1s"]).await;
    session.observe_until(monotonic_now() + STOP_INTERVAL).await;
    assert_eq!(test_kill_process(pid), Ok(()));

    let finish = finish_step_before_ack(&mut session, &fixture).await;
    assert!(
        host_scaled_timeout(
            "runner to exit before the finish acknowledgement",
            STOP_INTERVAL,
            session.wait_for_exit(),
        )
        .await
        .is_err()
    );
    let ack_sent_at = monotonic_now();
    session.socket.acknowledge(&finish).await.unwrap();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
    assert!(monotonic_now().duration_since(ack_sent_at) >= STOP_INTERVAL);
}

#[tokio::test]
async fn drain_waits_for_a_running_step_to_finish_before_exiting() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) = running_step(&fixture, &["--exit-when-drained"]).await;
    change_registration_mode(&mut session, "draining", 20).await;
    assert_eq!(test_kill_process(pid), Ok(()));

    let finish = finish_step_before_ack(&mut session, &fixture).await;
    session.socket.acknowledge(&finish).await.unwrap();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

#[tokio::test]
async fn a_draining_welcome_keeps_serving_without_exit_when_drained() {
    let mut session = AssignmentSession::connect_welcoming(
        None,
        None,
        |_, _| None,
        |_| {},
        RunnerWelcome {
            registration_mode: Some("draining"),
            ..RunnerWelcome::default()
        },
    )
    .await;
    session.flush_observations().await;
    wait_for_connection(session.config_path(), "connected");
    session.signal_stop();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

#[tokio::test]
async fn drain_deadline_reaps_the_running_step_and_reports_execution_interrupted() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) =
        running_step(&fixture, &["--exit-when-drained", "--drain-deadline", "1s"]).await;
    let draining_at = monotonic_now();
    change_registration_mode(&mut session, "draining", 20).await;

    let interrupted = expect_shutdown_interruption(&mut session, &fixture, pid).await;
    assert!(monotonic_now().duration_since(draining_at) >= STOP_INTERVAL);
    assert!(
        host_scaled_timeout(
            "drained runner to exit before its interruption is acknowledged",
            STOP_INTERVAL,
            session.wait_for_exit(),
        )
        .await
        .is_err()
    );
    session.socket.acknowledge(&interrupted).await.unwrap();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

#[tokio::test]
async fn enabling_a_draining_registration_cancels_its_deadline() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) =
        running_step(&fixture, &["--exit-when-drained", "--drain-deadline", "1s"]).await;
    change_registration_mode(&mut session, "draining", 20).await;
    change_registration_mode(&mut session, "enabled", 21).await;

    session.observe_until(monotonic_now() + STOP_INTERVAL).await;
    assert_eq!(test_kill_process(pid), Ok(()));
    let finish = finish_step_before_ack(&mut session, &fixture).await;
    session.socket.acknowledge(&finish).await.unwrap();
    session.wait_for_idle().await;
    session.flush_observations().await;
    session.signal_stop();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

async fn begin_shutdown(
    session: &mut AssignmentSession,
    fixture: &AssignmentFixture,
    pid: Pid,
) -> Value {
    // Ack everything before asking the runner to stop, then withhold the interruption ack.
    session.flush_observations().await;
    session.signal_stop();
    let interrupted = expect_shutdown_interruption(session, fixture, pid).await;
    assert!(
        host_scaled_timeout(
            "runner to exit before the interruption acknowledgement",
            Duration::from_millis(200),
            session.wait_for_exit(),
        )
        .await
        .is_err()
    );
    interrupted
}

#[tokio::test]
async fn sigterm_reaps_the_running_step_and_waits_for_the_execution_interrupted_ack() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) = running_step(&fixture, &[]).await;
    let interrupted = begin_shutdown(&mut session, &fixture, pid).await;

    session.socket.acknowledge(&interrupted).await.unwrap();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

#[tokio::test]
async fn sigterm_interrupts_a_run_already_cancelling_at_the_users_request() {
    let fixture = AssignmentFixture::with_interruptible_step(30);
    let (mut session, pid) = running_step(&fixture, &[]).await;
    session.cancel_gracefully(&fixture.offer, 4).await;
    fixture.wait_for_step_interrupt().await;

    session.signal_stop();
    session.wait_for_stopping().await;
    assert_eq!(test_kill_process(pid), Ok(()));
    fixture.release_step();

    let interrupted = session.expect(&fixture.offer, EXECUTION_INTERRUPTED).await;
    let payload = &interrupted["payload"];
    assert_eq!(payload["attemptId"], fixture.offer["payload"]["attemptId"]);
    assert_eq!(payload["reason"], "graceful_shutdown");
    assert_eq!(
        payload["terminalOutcome"],
        json!({"outcome": "cancelled", "reason": "user_request", "forceAbort": null})
    );
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
    assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != "execution_finished"),
        "shutdown finished execution: {:?}",
        session.observed
    );
}

#[tokio::test]
async fn sigterm_exits_at_the_stop_within_deadline_when_a_step_outlasts_it() {
    let fixture = AssignmentFixture::with_interruptible_step(60);
    let (mut session, pid) = running_step(&fixture, &["--stop-within", "15s"]).await;
    let directory = assignment_directory(&session, &fixture.offer);
    let signalled_at = monotonic_now();
    session.signal_stop();
    let stopping = session
        .until("runner_stopping", |frame| {
            frame["type"] == "runner_stopping"
        })
        .await;
    assert!(
        stopping["payload"]["stopWithinSeconds"]
            .as_u64()
            .is_some_and(|seconds| (1..=15).contains(&seconds)),
        "{stopping}"
    );
    fixture.wait_for_step_interrupt().await;

    let exit = session.wait_for_exit().await;
    let elapsed = monotonic_now().duration_since(signalled_at);
    assert_eq!(exit.code(), Some(1));
    assert!(
        (MIN_STOP_WITHIN..=MIN_STOP_WITHIN + host_scaled_duration(STOP_DEADLINE_SLACK))
            .contains(&elapsed),
        "runner exited {elapsed:?} after SIGTERM"
    );
    wait_for_step_exit(pid).await;
    assert!(directory.join("workspace").is_dir());

    for invalid in ["14s", "316s"] {
        let output = run(&[
            "runner",
            "serve",
            "--config",
            session.config_path(),
            "--stop-within",
            invalid,
        ]);
        assert_eq!(output.status.code(), Some(2), "--stop-within {invalid}");
    }
}

#[tokio::test]
async fn a_stopping_runner_declines_offers_and_reannounces_the_time_left_on_reconnect() {
    let fixture = AssignmentFixture::with_interruptible_step(60);
    let (mut session, _) = running_step(&fixture, &["--stop-within", "60s"]).await;
    session.signal_stop();
    let first_stopping = session
        .until("runner_stopping", |frame| {
            frame["type"] == "runner_stopping"
        })
        .await;
    let first_seconds = first_stopping["payload"]["stopWithinSeconds"]
        .as_u64()
        .unwrap();

    let mut second_offer = fixture.offer.clone();
    second_offer["messageId"] = "cmsg_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second_offer["payload"]["effectId"] = "eff_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second_offer["payload"]["assignmentId"] = "asn_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second_offer["payload"]["runId"] = "run_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    second_offer["payload"]["attemptId"] = "atm_01k0z6r1w8f4jy2m7q9v3x5ad1".into();
    session.socket.send_frame(&second_offer).await;
    let rejected = session.expect(&second_offer, "assignment_rejected").await;
    assert_eq!(
        rejected["payload"]["decline"]["type"],
        "capacity_unavailable"
    );

    fixture.wait_for_step_interrupt().await;
    fixture.release_step();
    let assignment = &fixture.offer["payload"]["assignmentId"];
    let is_interruption = |frame: &Value| {
        frame["type"] == EXECUTION_INTERRUPTED && frame["payload"]["assignmentId"] == *assignment
    };
    let interrupted = session
        .until_before_ack(EXECUTION_INTERRUPTED, is_interruption)
        .await;
    session.reconnect().await;
    assert!(
        session.hello["payload"]["heldAssignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|held| held["assignmentId"] == *assignment),
        "{}",
        session.hello
    );

    let stopping = session
        .until_before_ack("runner_stopping on reconnect", |frame| {
            frame["type"] == "runner_stopping"
        })
        .await;
    assert_ne!(stopping["messageId"], first_stopping["messageId"]);
    assert!(
        stopping["payload"]["stopWithinSeconds"]
            .as_u64()
            .is_some_and(|seconds| (1..=first_seconds).contains(&seconds)),
        "{stopping}"
    );
    session.socket.acknowledge(&stopping).await.unwrap();
    let replayed = session
        .until_before_ack("replayed execution_interrupted", is_interruption)
        .await;
    assert_eq!(replayed["messageId"], interrupted["messageId"]);
    session.socket.acknowledge(&replayed).await.unwrap();
    assert_eq!(session.wait_for_exit().await.code(), Some(0));
}

#[tokio::test]
async fn a_second_sigterm_forces_a_failed_exit_without_another_frame() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let (mut session, pid) = running_step(&fixture, &[]).await;
    begin_shutdown(&mut session, &fixture, pid).await;

    session.signal_stop();
    let exit = host_scaled_watchdog(
        "runner to exit promptly after the second SIGTERM",
        STOP_INTERVAL,
        session.wait_for_exit(),
    )
    .await;
    assert_eq!(exit.code(), Some(1));
    let frame = host_scaled_watchdog(
        "runner socket to close",
        WATCHDOG,
        session.socket.receive_frame(),
    )
    .await;
    assert!(
        frame.is_none(),
        "forced shutdown sent another frame: {frame:?}"
    );
}

#[tokio::test]
async fn runner_drain_reports_the_gateways_answer_and_a_closed_listener() {
    const REDIRECT: &str = "/v1/runner/registration/drain-redirect";
    let cases = [
        ("204 No Content", 0, None),
        ("401 Unauthorized", 1, Some("drain_credential_refused")),
        ("404 Not Found", 1, Some("drain_not_served")),
        ("429 Too Many Requests", 4, Some("cloud_unreachable")),
        ("503 Service Unavailable", 4, Some("cloud_unreachable")),
        ("500 Internal Server Error", 1, Some("drain_failed")),
        ("307 Temporary Redirect", 1, Some("drain_failed")),
        ("200 OK", 1, Some("drain_failed")),
    ];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let fixture = ServeStatusFixture::new(&format!("ws://{address}/v1/runner/connect"));
    let _runner = tokio::process::Command::from(serve_command(&["--config", &fixture.config]))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (_socket, _) = host_scaled_watchdog(
        "the serving runner to connect",
        WATCHDOG,
        open_runner_session(&listener),
    )
    .await;
    let (disconnected, closed) = oneshot::channel();
    let replies = cases
        .map(|(status, _, _)| {
            let headers = if status == "307 Temporary Redirect" {
                &[("Location", REDIRECT)][..]
            } else {
                &[]
            };
            http_response_with_headers(status, None, headers, b"").into()
        })
        .into_iter()
        .chain(std::iter::once(RunnerHttpReply::Hold(disconnected)))
        .collect::<VecDeque<_>>();
    let pending = Arc::new(Mutex::new(replies));
    let replies = Arc::clone(&pending);
    let redirect_followed = Arc::new(AtomicBool::new(false));
    let redirected = Arc::clone(&redirect_followed);
    let mut http = serve_runner_http(listener, move |request| {
        let path = request.split(|byte| *byte == b' ').nth(1).unwrap();
        if path == DRAIN.as_bytes() {
            replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected drain POST")
        } else if path == REDIRECT.as_bytes() {
            redirected.store(true, Ordering::Relaxed);
            http_response("204 No Content", None, b"").into()
        } else {
            http_response("404 Not Found", None, b"").into()
        }
    });

    for (index, (status, exit, error)) in cases.into_iter().enumerate() {
        assert_drain_answer(&fixture.config, status, exit, error).await;
        assert_eq!(
            pending.lock().unwrap().len(),
            cases.len() - index,
            "expected one drain POST for {status}"
        );
    }
    assert!(
        !redirect_followed.load(Ordering::Relaxed),
        "the drain POST followed the redirect"
    );
    assert_drain_answer(
        &fixture.config,
        "unanswered request",
        4,
        Some("cloud_unreachable"),
    )
    .await;
    host_scaled_watchdog("the unanswered drain connection to close", WATCHDOG, closed)
        .await
        .unwrap();
    assert!(pending.lock().unwrap().is_empty());

    http.0.abort();
    assert!((&mut http.0).await.unwrap_err().is_cancelled());
    assert_drain_answer(
        &fixture.config,
        "closed listener",
        4,
        Some("cloud_unreachable"),
    )
    .await;
}

async fn assert_drain_answer(config: &str, reply: &str, exit: i32, error: Option<&str>) {
    let output = run_drain(config).await;
    assert_eq!(output.status.code(), Some(exit), "{reply}: {output:?}");
    if let Some(error) = error {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(error), "{reply}: {stderr}");
    } else {
        assert!(String::from_utf8_lossy(&output.stdout).contains("draining"));
        assert!(output.stderr.is_empty(), "{output:?}");
    }
}
