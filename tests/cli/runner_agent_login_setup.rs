use super::*;

use std::collections::HashMap;
use std::os::unix::fs::symlink;
use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use useful_test_support::watchdog::{host_scaled_timeout, host_scaled_watchdog};

use super::assignment::{AssignmentFixture, AssignmentSession, Source, WATCHDOG, runner_status};
use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::gateway::{
    RunnerHttpReply, RunnerWelcome, accept_runner_connection_answering, accept_runner_socket,
    cloud_welcome, serve_runner_http, welcome_runner,
};
use super::runner_agent_login::{
    AGENT_LOGIN_ID, CLAUDE_CODE_LOGIN_ID, CLAUDE_CODE_TOKEN, CODEX_MATERIAL, ServedRunner,
    clear_service_credentials, private_json_answer,
};
use super::runner_enrollment::{
    JOIN_KEY_ID, ServeProcess, StandardInput, future_expiry, join_base, join_key_artifact,
    join_response_body, serve_command, write_private_json,
};
use super::runner_status::ServeStatusFixture;
use super::workflow_run::fixture_path_with_host_tools;

const STATUS: &str = "/v1/runner/credentials/status";
const DELIVERY: &str = "/v1/runner/credentials/delivery";
const HOST_DECLARATIONS: &str = "/v1/runner/credentials/host-declarations";
const BEDROCK_REQUEST: &str =
    include_str!("../fixtures/runner-credential-host-declarations/v1/request.json");
const BEDROCK_RESPONSE: &str =
    include_str!("../fixtures/runner-credential-host-declarations/v1/response.json");
const BEDROCK_SELECTOR: &str = "CLAUDE_CODE_USE_BEDROCK";
const BEDROCK_TOKEN: &str = "service-bedrock-token";
const OTHER_LOGIN_ID: &str = "agl_01k0z6r1w8f4jy2m7q9v3x5abe";
const NEW_CODEX_MATERIAL: &str =
    r#"{"auth_mode":"chatgpt","tokens":{"access_token":"new-codex-login"}}"#;
const NEW_CLAUDE_CODE_TOKEN: &str = "sk-ant-oat01-new-claude-code-login";

#[derive(Debug)]
struct Request {
    route: String,
    authorization: Option<String>,
    body: Value,
}

struct Routes {
    status: Vec<u8>,
    hold_status: Option<(oneshot::Sender<()>, oneshot::Receiver<Vec<u8>>)>,
    deliveries: HashMap<String, Vec<u8>>,
    declarations: Option<Vec<u8>>,
    requests: Vec<Request>,
}

#[derive(Clone)]
pub(super) struct Cloud(Arc<Mutex<Routes>>);

struct HeldStatus {
    arrived: oneshot::Receiver<()>,
    release: oneshot::Sender<Vec<u8>>,
    reply: Vec<u8>,
}

impl HeldStatus {
    async fn wait(&mut self) {
        host_scaled_watchdog("the runner's status request", WATCHDOG, &mut self.arrived)
            .await
            .unwrap();
    }

    fn release(self) {
        self.release.send(self.reply).unwrap();
    }
}

impl Cloud {
    pub(super) fn new(credentials: Vec<Value>) -> Self {
        let cloud = Self(Arc::new(Mutex::new(Routes {
            status: Vec::new(),
            hold_status: None,
            deliveries: HashMap::new(),
            declarations: None,
            requests: Vec::new(),
        })));
        cloud.status(credentials);
        cloud.delivery("codex", AGENT_LOGIN_ID, 1, CODEX_MATERIAL);
        cloud.delivery("claude_code", CLAUDE_CODE_LOGIN_ID, 1, CLAUDE_CODE_TOKEN);
        cloud
    }

    pub(super) fn status(&self, credentials: Vec<Value>) {
        self.status_reply(private_json_answer(&status_answer(credentials)));
    }

    fn status_reply(&self, reply: Vec<u8>) {
        self.0.lock().unwrap().status = reply;
    }

    fn hold_status(&self) -> HeldStatus {
        let (arrived, observed) = oneshot::channel();
        let (release, reply) = oneshot::channel();
        let mut routes = self.0.lock().unwrap();
        assert!(routes.hold_status.replace((arrived, reply)).is_none());
        HeldStatus {
            arrived: observed,
            release,
            reply: routes.status.clone(),
        }
    }

    fn delivery(&self, provider: &str, id: &str, generation: u64, material: &str) {
        self.delivery_reply(
            provider,
            private_json_answer(&delivery_answer(
                provider,
                id,
                generation,
                &STANDARD.encode(material),
            )),
        );
    }

    fn delivery_reply(&self, provider: &str, reply: Vec<u8>) {
        self.0
            .lock()
            .unwrap()
            .deliveries
            .insert(provider.to_owned(), reply);
    }

    fn declaration_reply(&self, reply: Vec<u8>) {
        self.0.lock().unwrap().declarations = Some(reply);
    }

    fn answer(&self, request: &[u8]) -> RunnerHttpReply {
        let (head, body) = api_test_support::split_request(request).unwrap();
        let head = std::str::from_utf8(head).unwrap();
        let route = head.split_whitespace().nth(1).unwrap();
        let mut routes = self.0.lock().unwrap();
        if !matches!(route, STATUS | DELIVERY)
            && (route != HOST_DECLARATIONS || routes.declarations.is_none())
        {
            return http_response("404 Not Found", None, b"").into();
        }
        if route == HOST_DECLARATIONS {
            assert_eq!(
                head.lines().next(),
                Some("POST /v1/runner/credentials/host-declarations HTTP/1.1")
            );
        }
        let authorization = head.lines().skip(1).find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim().to_owned())
        });
        let body: Value = serde_json::from_slice(body).unwrap();
        let provider = body["provider"].as_str().map(str::to_owned);
        routes.requests.push(Request {
            route: route.to_owned(),
            authorization,
            body,
        });
        if route == STATUS {
            if let Some((arrived, reply)) = routes.hold_status.take() {
                arrived.send(()).unwrap();
                return RunnerHttpReply::Deferred(reply);
            }
            routes.status.clone().into()
        } else if route == HOST_DECLARATIONS {
            routes.declarations.clone().unwrap().into()
        } else {
            routes.deliveries[provider.as_deref().unwrap()]
                .clone()
                .into()
        }
    }

    fn take_requests(&self) -> Vec<Request> {
        std::mem::take(&mut self.0.lock().unwrap().requests)
    }

    fn serve(&self, mode: Option<&'static str>) -> ServedRunner {
        self.serve_with(mode, |_, _| {})
    }

    pub(super) fn serve_with(
        &self,
        mode: Option<&'static str>,
        prepare: impl FnOnce(&Path, &mut Command),
    ) -> ServedRunner {
        let cloud = self.clone();
        let runner = ServedRunner::start(move |request| cloud.answer(request), mode, prepare);
        // The startup pass can install a login too. Let it finish before a test changes Cloud.
        wait_for_startup_setup(&runner.fixture.config);
        runner
    }
}

fn status_answer(credentials: Vec<Value>) -> Value {
    json!({"schemaVersion": 1, "credentials": credentials})
}

pub(super) fn authorized(provider: &str, id: &str, generation: u64) -> Value {
    json!({
        "provider": provider, "state": "authorized", "credentialId": id,
        "generation": generation, "recordSchemaVersion": 1
    })
}

fn codex(generation: u64) -> Value {
    authorized("codex", AGENT_LOGIN_ID, generation)
}

fn ended(state: &str) -> Value {
    json!({"provider": "codex", "state": state, "credentialId": AGENT_LOGIN_ID})
}

fn delivery_answer(provider: &str, id: &str, generation: u64, encoded: &str) -> Value {
    json!({
        "schemaVersion": 1, "provider": provider, "credentialId": id,
        "generation": generation, "recordSchemaVersion": 1, "material": encoded
    })
}

pub(super) fn sync(runner: &ServedRunner, exit: i32) -> Value {
    let output = runner.sync();
    assert_eq!(
        output.status.code(),
        Some(exit),
        "stdout: {}\nstderr: {}\nrunner: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        runner.stderr()
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn sync_command(config: &str) -> Output {
    run(&["runner", "sync", "--json", "--config", config])
}

fn provider<'a>(providers: &'a Value, name: &str) -> &'a Value {
    providers
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["provider"] == name)
        .unwrap()
}

pub(super) fn readiness<'a>(reply: &'a Value, name: &str) -> &'a Value {
    provider(&reply["credentials"]["providers"], name)
}

fn login_directory(runner: &ServedRunner) -> PathBuf {
    runner.fixture.state_directory().join(".runner-agent-login")
}

fn setup_records(runner: &ServedRunner) -> Vec<Value> {
    runner
        .stderr()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|record| record["event.name"] == "runner.agent_login_setup")
        .collect()
}

fn wait_for_records(runner: &ServedRunner, count: usize) -> Vec<Value> {
    poll_until(
        "agent-login setup records",
        || setup_records(runner),
        |records| records.len() >= count,
    )
}

fn doctor_readiness(config: &str) -> Value {
    let output = run(&[
        "runner",
        "doctor",
        "--check",
        "credentials.readiness",
        "--json",
        "--config",
        config,
    ]);
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    let checks = report["checks"].as_array().unwrap();
    let [check] = checks.as_slice() else {
        panic!("expected one doctor check: {report}");
    };
    assert_eq!(check["id"], "credentials.readiness");
    check.clone()
}

fn readiness_path(directory: &Path) -> PathBuf {
    directory.join(".runner-agent-logins.json")
}

fn written_readiness(path: &Path) -> Value {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    let schema = SCHEMA.get_or_init(|| {
        let bytes =
            fs::read(crate::fixture_root().join("schemas/runner-credentials-v2.schema.json"))
                .unwrap();
        let schema: Value = serde_json::from_slice(&bytes).unwrap();
        jsonschema::draft202012::new(&schema).unwrap()
    });
    let document: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    schema.validate(&document).unwrap();
    assert_eq!(document["schemaVersion"], 2);
    document
}

#[test]
fn doctor_accepts_exactly_the_valid_readiness_fixtures_and_requires_private_permissions() {
    let fixture = ServeStatusFixture::new("ws://127.0.0.1:1/v1/runner/connect");
    let path = readiness_path(&fixture.state_directory());
    let fixtures = crate::fixture_root().join("tests/fixtures/runner-credentials/v2");
    for (directory, valid) in [("valid", true), ("invalid", false)] {
        let mut documents: Vec<_> = fs::read_dir(fixtures.join(directory))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        documents.sort();
        assert!(!documents.is_empty());
        for document in documents {
            fs::copy(&document, &path).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
            let check = doctor_readiness(&fixture.config);
            if valid {
                assert_ne!(check["code"], "readiness_unknown", "{document:?}: {check}");
            } else {
                assert_eq!(check["code"], "readiness_unknown", "{document:?}: {check}");
                assert_eq!(check["details"]["cause"], "invalid_data", "{document:?}");
            }
        }
    }
    fs::copy(fixtures.join("valid/readiness.json"), &path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    let check = doctor_readiness(&fixture.config);
    assert_eq!(check["code"], "readiness_unknown");
    assert_eq!(check["details"]["cause"], "permission_denied");
}

#[test]
fn serving_rewrites_legacy_readiness_and_preserves_an_unknown_provider() {
    let cloud = Cloud::new(vec![codex(4)]);
    cloud.delivery("codex", AGENT_LOGIN_ID, 4, CODEX_MATERIAL);
    let runner = cloud.serve(None);
    let legacy = crate::fixture_root().join("tests/fixtures/runner-credentials/v1/readiness.json");
    let path = readiness_path(&runner.fixture.state_directory());
    fs::copy(&legacy, &path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    let check = doctor_readiness(&runner.fixture.config);
    assert_ne!(check["code"], "readiness_unknown");
    assert_eq!(check["details"]["codex"], "delivered");
    assert_eq!(check["details"]["github_source"], "org_integration");

    sync(&runner, 0);
    let mut written = written_readiness(&path);
    assert_eq!(
        provider(&written["providers"], "codex")["credentialId"],
        AGENT_LOGIN_ID
    );
    assert_eq!(
        provider(&written["providers"], "github")["authorizationId"],
        "cna_01k0z6r1w8f4jy2m7q9v3x5abc"
    );
    let future = json!({
        "provider": "future_agent",
        "state": "awaiting_consent",
        "credentialId": OTHER_LOGIN_ID,
        "checkedAt": "2026-11-12T01:00:00Z"
    });
    let entries = written["providers"].as_array_mut().unwrap();
    entries
        .iter_mut()
        .find(|entry| entry["provider"] == "github")
        .unwrap()["selected"] = true.into();
    entries.push(future.clone());
    write_private_json(&path, &written);

    let synced = sync(&runner, 0);
    assert!(
        synced["credentials"]["providers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["provider"] != "future_agent")
    );
    let rewritten = written_readiness(&path);
    assert_eq!(provider(&rewritten["providers"], "future_agent"), &future);
    assert!(
        provider(&rewritten["providers"], "github")
            .get("selected")
            .is_none()
    );
}

#[test]
fn serving_replaces_an_invalid_readiness_document() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let path = readiness_path(&runner.fixture.state_directory());
    let invalid = json!({
        "schemaVersion": 2,
        "updatedAt": "2026-11-12T01:00:00Z",
        "providers": [{"provider": "codex", "state": "awaiting_consent"}]
    });
    write_private_json(&path, &invalid);
    assert_eq!(
        doctor_readiness(&runner.fixture.config)["code"],
        "readiness_unknown"
    );

    assert_eq!(readiness(&sync(&runner, 0), "codex")["state"], "delivered");
    let replaced = written_readiness(&path);
    assert_eq!(
        provider(&replaced["providers"], "codex")["credentialId"],
        AGENT_LOGIN_ID
    );
}

fn connection_url(listener: &tokio::net::TcpListener) -> String {
    format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap())
}

fn wait_for_status(config: &str, description: &str, ready: impl Fn(&Value) -> bool) {
    let config: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
    let control = Path::new(config["controlSocketPath"].as_str().unwrap());
    poll_until(
        description,
        || runner_status(control),
        |report| report.as_ref().is_ok_and(&ready),
    )
    .unwrap();
}

fn wait_for_connected(config: &str) {
    wait_for_status(config, "the WebSocket session to connect", |report| {
        report["status"]["connectionState"] == "connected"
    });
}

fn wait_for_startup_setup(config: &str) {
    wait_for_status(config, "the startup agent-login setup", |report| {
        report["status"]["credentials"].is_object()
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_waits_for_welcome_and_a_held_status_does_not_delay_the_session() {
    let cloud = Cloud::new(vec![codex(1)]);
    let mut held = cloud.hold_status();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = ServeStatusFixture::new(&connection_url(&listener));
    let runner = ServedRunner::spawn(fixture, None, |_, _| {});
    let (mut socket, hello) = host_scaled_watchdog("runner hello", WATCHDOG, async {
        let stream =
            accept_runner_connection_answering(&listener, &|request| cloud.answer(request)).await;
        let mut socket = accept_runner_socket(stream).await;
        let hello = socket.receive_hello().await;
        (socket, hello)
    })
    .await;
    let routes = cloud.clone();
    let _http = serve_runner_http(listener, move |request| routes.answer(request));
    assert!(
        host_scaled_timeout(
            "status before welcome",
            Duration::from_secs(1),
            &mut held.arrived
        )
        .await
        .is_err(),
        "setup asked for status before the welcome"
    );
    assert!(cloud.take_requests().is_empty());

    socket.send(cloud_welcome()).await.unwrap();
    socket.acknowledge(&hello).await.unwrap();
    held.wait().await;
    wait_for_connected(&runner.fixture.config);
    let auth = login_directory(&runner).join("codex/auth.json");
    assert!(!auth.exists());
    held.release();

    wait_for_startup_setup(&runner.fixture.config);
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert_eq!(
        fs::metadata(&auth).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(readiness(&sync(&runner, 0), "codex")["state"], "delivered");
    let requests = cloud.take_requests();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.route == DELIVERY)
            .count(),
        1
    );
}

#[test]
fn a_status_transport_failure_keeps_the_runner_serving() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let auth = login_directory(&runner).join("codex/auth.json");
    cloud.take_requests();
    // Closing the TCP connection before any HTTP reply fails the request in transport.
    cloud.status_reply(Vec::new());

    assert_eq!(
        readiness(&sync(&runner, 1), "codex")["state"],
        "cloud_unavailable"
    );
    wait_for_connected(&runner.fixture.config);
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert!(!cloud.take_requests().is_empty());
}

#[tokio::test]
async fn a_revocation_waits_for_the_running_command_to_end() {
    let cloud = Cloud::new(vec![codex(1)]);
    let routes = cloud.clone();
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = fixture
        .connect_answering_and_configuring(
            move |route, request| {
                (route == STATUS.as_bytes() || route == DELIVERY.as_bytes())
                    .then(|| routes.answer(request))
            },
            clear_service_credentials,
        )
        .await;
    let auth = session
        .state_directory()
        .join(".runner-agent-login/codex/auth.json");
    let config = session.config_path().to_owned();
    // Settle startup setup and establish the installed login before offering work.
    let installed = tokio::task::spawn_blocking({
        let config = config.clone();
        move || {
            wait_for_connected(&config);
            sync_command(&config)
        }
    })
    .await
    .unwrap();
    assert!(installed.status.success(), "{installed:?}");
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);

    session.start(&fixture.offer).await;
    fixture.step_pid();
    cloud.take_requests();
    cloud.status(vec![ended("revoked")]);
    let busy = tokio::task::spawn_blocking({
        let config = config.clone();
        move || sync_command(&config)
    })
    .await
    .unwrap();
    assert_eq!(busy.status.code(), Some(4), "{busy:?}");
    assert!(String::from_utf8_lossy(&busy.stderr).contains("runner_busy"));
    assert!(cloud.take_requests().is_empty());
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);

    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
    session.wait_for_idle().await;
    let removed = tokio::task::spawn_blocking(move || sync_command(&config))
        .await
        .unwrap();
    assert!(removed.status.success(), "{removed:?}");
    let report: Value = serde_json::from_slice(&removed.stdout).unwrap();
    assert_eq!(readiness(&report, "codex")["state"], "revoked");
    assert!(!auth.exists());
}

struct RejoinWhileHeld {
    runner: ServedRunner,
    status: HeldStatus,
    new_listener: tokio::net::TcpListener,
    new_bearer: String,
}

impl RejoinWhileHeld {
    async fn start() -> Self {
        let cloud = Cloud::new(vec![codex(1)]);
        let mut status = cloud.hold_status();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_url = connection_url(&new_listener);
        let joined = join_response_body(0, &new_url);
        let enrollment = api_test_support::ScriptedHttpServer::respond(json_http_response(
            "201 Created",
            joined.clone(),
        ));
        let fixture = ServeStatusFixture::new(&connection_url(&listener));
        let state_path = fixture.state_directory().join("runner.json");
        let mut state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        let old_runner = state["runnerId"].clone();
        let credential = state["currentCredential"].as_object_mut().unwrap();
        credential.remove("activationId").unwrap();
        credential.insert("joinKeyId".to_owned(), JOIN_KEY_ID.into());
        write_private_json(&state_path, &state);
        let key = join_key_artifact(&join_base(&enrollment), &future_expiry());
        let key_path = fixture.state_directory().join("join-key.json");
        write_private_json(&key_path, &serde_json::from_str(&key).unwrap());
        let runner = ServedRunner::spawn(fixture, None, |_, command| {
            command.args(["--join-key-file", key_path.to_str().unwrap()]);
        });
        let mut socket = host_scaled_watchdog("runner hello before rejoin", WATCHDOG, async {
            let mut socket = accept_runner_socket(
                accept_runner_connection_answering(&listener, &|request| cloud.answer(request))
                    .await,
            )
            .await;
            socket.receive_hello().await;
            socket
        })
        .await;
        let old_bearer = socket.authorization.clone();
        let refuse_reconnect = tokio::spawn(async move {
            let stream =
                accept_runner_connection_answering(&listener, &|request| cloud.answer(request))
                    .await;
            let mut request = BufReader::new(stream);
            let mut head = String::new();
            loop {
                let offset = head.len();
                assert_ne!(request.read_line(&mut head).await.unwrap(), 0);
                if &head[offset..] == "\r\n" {
                    break;
                }
            }
            assert_eq!(
                useful_test_support::request_header(&head, "authorization"),
                Some(old_bearer.to_str().unwrap())
            );
            request
                .get_mut()
                .write_all(&http_response("401 Unauthorized", None, b""))
                .await
                .unwrap();
        });
        // Welcome starts setup. Leave hello unacknowledged so the key survives the disconnect.
        socket.send(cloud_welcome()).await.unwrap();
        status.wait().await;
        socket.send(Message::Close(None)).await.unwrap();
        drop(socket);
        host_scaled_watchdog("reconnect with the old bearer", WATCHDOG, refuse_reconnect)
            .await
            .unwrap();

        let request = tokio::task::spawn_blocking(move || enrollment.finish_one())
            .await
            .unwrap();
        let (_, body) = api_test_support::split_request(request.as_bytes()).unwrap();
        let body: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(body["previousRunnerId"], old_runner);
        let rejoined = poll_until(
            "the rejoin to persist its new credential",
            || serde_json::from_slice::<Value>(&fs::read(&state_path).unwrap()).unwrap(),
            |state| state["currentCredential"]["id"] == joined["credentialId"],
        );
        let credential = &rejoined["currentCredential"];
        let new_bearer = format!(
            "Bearer {}.{}",
            credential["id"].as_str().unwrap(),
            credential["secret"].as_str().unwrap(),
        );
        Self {
            runner,
            status,
            new_listener,
            new_bearer,
        }
    }
}

#[tokio::test]
async fn a_rejoin_uses_the_new_bearer_only_after_held_setup_releases() {
    let RejoinWhileHeld {
        runner,
        status,
        new_listener,
        new_bearer,
    } = RejoinWhileHeld::start().await;
    assert!(
        host_scaled_timeout(
            "connection before held setup releases",
            Duration::from_secs(1),
            new_listener.accept()
        )
        .await
        .is_err(),
        "the rejoined service connected before setup released"
    );
    status.release();

    let (socket, _) = host_scaled_watchdog("new bearer to connect", WATCHDOG, async {
        let stream = accept_runner_connection_answering(&new_listener, &|_| Vec::new()).await;
        welcome_runner(stream, Default::default()).await
    })
    .await;
    assert_eq!(socket.authorization.to_str().unwrap(), new_bearer);
    let _http = serve_runner_http(new_listener, |_| Vec::new().into());
    wait_for_connected(&runner.fixture.config);
}

#[tokio::test]
async fn sigterm_stops_a_rejoin_waiting_for_held_setup() {
    let RejoinWhileHeld {
        mut runner,
        status,
        new_listener,
        ..
    } = RejoinWhileHeld::start().await;
    runner.signal_stop();
    assert_eq!(
        runner.wait_for_exit().code(),
        Some(0),
        "{}",
        runner.stderr()
    );
    drop(status);
    assert!(
        host_scaled_timeout(
            "connection after SIGTERM",
            Duration::from_millis(100),
            new_listener.accept()
        )
        .await
        .is_err()
    );
}

#[test]
fn reports_installs_and_last_use_and_asks_for_the_named_generation_with_the_bearer() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let requests = cloud.take_requests();
    let os = match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "macos",
        other => panic!("unexpected runner OS {other}"),
    };
    assert_eq!(requests[0].route, STATUS);
    assert_eq!(
        requests[0].body,
        json!({
            "schemaVersion": 1,
            "os": os,
            "providers": [
                {"provider": "codex", "recordSchemaVersions": [1]},
                {"provider": "claude_code", "recordSchemaVersions": [1]}
            ]
        })
    );
    let delivery = requests
        .iter()
        .find(|request| request.route == DELIVERY)
        .unwrap();
    assert_eq!(
        delivery.body,
        json!({
            "schemaVersion": 1, "os": os, "provider": "codex",
            "credentialId": AGENT_LOGIN_ID, "generation": 1
        })
    );

    let record_path = runner
        .fixture
        .state_directory()
        .join(".runner-agent-logins.json");
    let mut recorded: Value = serde_json::from_slice(&fs::read(&record_path).unwrap()).unwrap();
    let used_at = "2026-11-12T02:20:00Z";
    let entry = recorded["providers"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["provider"] == "codex")
        .unwrap();
    // Seed the ordinary retained last-use record without invoking an external provider.
    entry["lastUse"] = json!("accepted");
    entry["lastUseAt"] = json!(used_at);
    fs::write(record_path, serde_json::to_vec(&recorded).unwrap()).unwrap();

    assert_eq!(readiness(&sync(&runner, 0), "codex")["state"], "delivered");
    let ready = cloud.take_requests();
    assert_eq!(
        provider(&ready[0].body["providers"], "codex"),
        &json!({
            "provider": "codex", "recordSchemaVersions": [1], "state": "delivered",
            "installed": {"credentialId": AGENT_LOGIN_ID, "generation": 1},
            "lastUse": "accepted", "lastUseAt": used_at
        })
    );

    cloud.status_reply(private_json_answer(
        &json!({"schemaVersion": 1, "credentials": false}),
    ));
    assert_eq!(
        readiness(&sync(&runner, 1), "codex")["state"],
        "cloud_unavailable"
    );
    let refused = cloud.take_requests();

    cloud.status(vec![codex(1)]);
    sync(&runner, 0);
    let recovered = cloud.take_requests();
    let unavailable = provider(&recovered[0].body["providers"], "codex");
    assert_eq!(unavailable["state"], "cloud_unavailable");
    assert_eq!(
        unavailable["installed"],
        json!({"credentialId": AGENT_LOGIN_ID, "generation": 1})
    );
    assert!(unavailable.get("lastUse").is_none());
    assert!(unavailable.get("lastUseAt").is_none());
    for request in requests
        .iter()
        .chain(&ready)
        .chain(&refused)
        .chain(&recovered)
    {
        assert_eq!(
            request.authorization.as_deref(),
            Some(
                "Bearer rrc_01k0z6r1w8f4jy2m7q9v3x5abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            ),
            "{request:?}"
        );
    }
}

#[test]
fn broken_cloud_answers_keep_the_held_login_and_fail_sync() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let auth = login_directory(&runner).join("codex/auth.json");

    let legal = status_answer(vec![codex(1)]);
    let wrong_shape = json!({"schemaVersion": 1, "logins": [codex(1)]});
    for reply in [
        http_response(
            "200 OK",
            Some("application/json"),
            legal.to_string().as_bytes(),
        ),
        private_json_answer(&wrong_shape),
    ] {
        cloud.status_reply(reply);
        assert_eq!(
            readiness(&sync(&runner, 1), "codex")["state"],
            "cloud_unavailable"
        );
        assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    }

    cloud.status(vec![codex(2)]);
    let mut oversized: Value = serde_json::from_str(NEW_CODEX_MATERIAL).unwrap();
    oversized["padding"] = json!("a".repeat(32 * 1024));
    for reply in [
        delivery_answer(
            "codex",
            AGENT_LOGIN_ID,
            3,
            &STANDARD.encode(NEW_CODEX_MATERIAL),
        ),
        delivery_answer("codex", AGENT_LOGIN_ID, 2, "not base64!"),
        delivery_answer(
            "codex",
            AGENT_LOGIN_ID,
            2,
            &STANDARD.encode(oversized.to_string()),
        ),
    ] {
        cloud.delivery_reply("codex", private_json_answer(&reply));
        cloud.take_requests();
        assert_eq!(
            readiness(&sync(&runner, 1), "codex")["state"],
            "cloud_unavailable"
        );
        assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
        assert!(
            cloud
                .take_requests()
                .iter()
                .any(|request| request.route == DELIVERY)
        );
    }
}

#[test]
fn an_unknown_provider_does_not_stop_a_known_provider_from_installing() {
    let cloud = Cloud::new(Vec::new());
    let runner = cloud.serve(None);
    cloud.status(vec![
        authorized("future_agent", OTHER_LOGIN_ID, 1),
        codex(1),
    ]);
    let reply = sync(&runner, 0);

    assert_eq!(readiness(&reply, "codex")["state"], "delivered");
    assert!(
        !reply["credentials"]["providers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["provider"] == "future_agent")
    );
    let requests = cloud.take_requests();
    let delivered: Vec<_> = requests
        .iter()
        .filter(|request| request.route == DELIVERY)
        .map(|request| request.body["provider"].as_str().unwrap())
        .collect();
    assert_eq!(delivered, ["codex"]);
}

#[test]
fn revocation_and_refusal_remove_a_held_login() {
    for (cloud_state, state) in [("revoked", "revoked"), ("unauthorized", "not_authorized")] {
        let cloud = Cloud::new(vec![codex(1)]);
        let runner = cloud.serve(None);
        let auth = login_directory(&runner).join("codex/auth.json");
        assert!(auth.is_file());

        cloud.status(vec![ended(cloud_state)]);
        assert_eq!(readiness(&sync(&runner, 0), "codex")["state"], state);
        assert!(!auth.exists());
    }

    // Cloud can also withdraw authorization between status and delivery.
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let auth = login_directory(&runner).join("codex/auth.json");
    cloud.status(vec![codex(2)]);
    let refusal = json!({"schemaVersion": 1, "reason": "unauthorized"});
    cloud.delivery_reply(
        "codex",
        http_response_with_headers(
            "409 Conflict",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            refusal.to_string().as_bytes(),
        ),
    );
    assert_eq!(
        readiness(&sync(&runner, 0), "codex")["state"],
        "not_authorized"
    );
    assert!(!auth.exists());
}

#[test]
fn a_new_generation_replaces_only_material_and_a_new_login_removes_the_old_home() {
    let cloud = Cloud::new(vec![
        codex(1),
        authorized("claude_code", CLAUDE_CODE_LOGIN_ID, 1),
    ]);
    let runner = cloud.serve(None);
    let directory = login_directory(&runner);
    let codex_home = directory.join("codex");
    let auth = codex_home.join("auth.json");
    let token = directory.join("claude-code.token");
    let mut previous_token = fs::File::open(&token).unwrap();
    let session = codex_home.join("sessions/rollout.jsonl");
    let database = codex_home.join("state_5.sqlite");
    fs::create_dir(codex_home.join("sessions")).unwrap();
    fs::write(&session, "kept session").unwrap();
    fs::write(&database, "kept database").unwrap();
    cloud.take_requests();

    cloud.delivery("codex", AGENT_LOGIN_ID, 2, NEW_CODEX_MATERIAL);
    cloud.delivery(
        "claude_code",
        CLAUDE_CODE_LOGIN_ID,
        2,
        NEW_CLAUDE_CODE_TOKEN,
    );
    cloud.status(vec![
        codex(2),
        authorized("claude_code", CLAUDE_CODE_LOGIN_ID, 2),
    ]);
    let refreshed = sync(&runner, 0);
    assert_eq!(readiness(&refreshed, "codex")["generation"], 2);
    assert_eq!(readiness(&refreshed, "claude_code")["generation"], 2);
    let deliveries = cloud.take_requests();
    for (provider, id) in [
        ("codex", AGENT_LOGIN_ID),
        ("claude_code", CLAUDE_CODE_LOGIN_ID),
    ] {
        let delivery = deliveries
            .iter()
            .find(|request| request.route == DELIVERY && request.body["provider"] == provider)
            .unwrap();
        assert_eq!(delivery.body["credentialId"], id);
        assert_eq!(delivery.body["generation"], 2);
    }
    assert_eq!(fs::read_to_string(&auth).unwrap(), NEW_CODEX_MATERIAL);
    assert_eq!(fs::read_to_string(&session).unwrap(), "kept session");
    assert_eq!(fs::read_to_string(&database).unwrap(), "kept database");
    assert_eq!(fs::read_to_string(&token).unwrap(), NEW_CLAUDE_CODE_TOKEN);
    let mut previous = String::new();
    previous_token.read_to_string(&mut previous).unwrap();
    assert_eq!(previous, CLAUDE_CODE_TOKEN);

    cloud.delivery("codex", OTHER_LOGIN_ID, 1, CODEX_MATERIAL);
    cloud.status(vec![
        authorized("codex", OTHER_LOGIN_ID, 1),
        authorized("claude_code", CLAUDE_CODE_LOGIN_ID, 2),
    ]);
    let other = sync(&runner, 0);
    assert_eq!(readiness(&other, "codex")["credentialId"], OTHER_LOGIN_ID);
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert!(!session.exists());
    assert!(!database.exists());
    assert_eq!(fs::read_to_string(&token).unwrap(), NEW_CLAUDE_CODE_TOKEN);
}

#[test]
fn temporary_files_are_swept_and_revocation_unlinks_without_following_symlinks() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let state = runner.fixture.state_directory();
    let directory = login_directory(&runner);
    let codex_home = directory.join("codex");
    let leftovers = [
        state.join(".runner-agent-logins.json.tmp.4242.0"),
        codex_home.join(".useful-auth.json.tmp.4242.1"),
        directory.join(".useful-claude-code.token.tmp.4242.2"),
    ];
    for path in &leftovers {
        fs::write(path, "leftover").unwrap();
    }
    let retained = [
        state.join(".runner-state.tmp.4242.3"),
        directory.join("notes"),
    ];
    for path in &retained {
        fs::write(path, "keep me").unwrap();
    }
    let outside = tempfile::NamedTempFile::new().unwrap();
    fs::write(outside.path(), "outside").unwrap();
    let swept_name = directory.join(".useful-claude-code.token.tmp.4242.4");
    symlink(outside.path(), &swept_name).unwrap();
    let inside_codex = codex_home.join("outside");
    symlink(outside.path(), &inside_codex).unwrap();

    sync(&runner, 0);
    for path in &leftovers {
        assert!(!path.exists(), "{path:?}");
    }
    for path in &retained {
        assert_eq!(fs::read_to_string(path).unwrap(), "keep me");
    }
    assert_eq!(fs::read_link(&swept_name).unwrap(), outside.path());
    assert_eq!(fs::read_link(&inside_codex).unwrap(), outside.path());

    cloud.status(vec![ended("revoked")]);
    assert_eq!(readiness(&sync(&runner, 0), "codex")["state"], "revoked");
    assert!(!codex_home.exists());
    assert_eq!(fs::read_to_string(outside.path()).unwrap(), "outside");
    assert_eq!(fs::read_link(swept_name).unwrap(), outside.path());
}

#[test]
fn codex_installation_stays_inside_the_runner_login_directory() {
    let sentinel = "outside credential material";

    {
        let cloud = Cloud::new(Vec::new());
        let runner = cloud.serve(None);
        let directory = login_directory(&runner);
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("sentinel");
        fs::write(&outside_file, sentinel).unwrap();
        symlink(outside.path(), &directory).unwrap();

        cloud.status(vec![codex(1)]);
        let reply = sync(&runner, 1);
        assert_eq!(readiness(&reply, "codex")["state"], "install_failed");
        assert_eq!(fs::read_link(&directory).unwrap(), outside.path());
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), sentinel);
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 1);
    }

    {
        let cloud = Cloud::new(Vec::new());
        let runner = cloud.serve(None);
        let directory = login_directory(&runner);
        fs::write(&directory, sentinel).unwrap();

        cloud.status(vec![codex(1)]);
        let reply = sync(&runner, 1);
        assert_eq!(readiness(&reply, "codex")["state"], "install_failed");
        assert!(fs::symlink_metadata(&directory).unwrap().is_file());
        assert_eq!(fs::read_to_string(&directory).unwrap(), sentinel);
    }

    let cloud = Cloud::new(Vec::new());
    let runner = cloud.serve(None);
    let directory = login_directory(&runner);
    let home = directory.join("codex");
    for path in [&directory, &home] {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
    }
    let auth = home.join("auth.json");
    let outside = tempfile::NamedTempFile::new().unwrap();
    fs::write(outside.path(), sentinel).unwrap();
    symlink(outside.path(), &auth).unwrap();

    cloud.status(vec![codex(1)]);
    let reply = sync(&runner, 0);
    assert_eq!(readiness(&reply, "codex")["state"], "delivered");
    assert!(fs::symlink_metadata(&auth).unwrap().is_file());
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert_eq!(fs::read_to_string(outside.path()).unwrap(), sentinel);
}

#[test]
fn a_file_in_place_of_the_runner_login_directory_is_left_when_nothing_is_authorized() {
    let cloud = Cloud::new(Vec::new());
    let runner = cloud.serve(None);
    let directory = login_directory(&runner);
    let file = b"owned by someone else";
    fs::write(&directory, file).unwrap();

    let reply = sync(&runner, 0);
    assert_eq!(readiness(&reply, "codex")["state"], "not_authorized");
    assert_eq!(readiness(&reply, "claude_code")["state"], "not_authorized");
    assert_eq!(fs::read(directory).unwrap(), file);
}

#[test]
fn a_failed_codex_removal_reports_its_cause_and_the_next_pass_finishes_it() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(None);
    let home = login_directory(&runner).join("codex");
    let sessions = home.join("sessions");
    fs::create_dir(&sessions).unwrap();
    fs::write(sessions.join("rollout.jsonl"), "session").unwrap();
    cloud.status(vec![ended("revoked")]);
    let before = wait_for_records(&runner, 1).len();

    fs::set_permissions(&sessions, Permissions::from_mode(0o500)).unwrap();
    let output = runner.sync();
    if sessions.is_dir() {
        fs::set_permissions(&sessions, Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();

    assert_eq!(readiness(&reply, "codex")["state"], "install_failed");
    assert!(!home.join("auth.json").exists());
    assert!(sessions.is_dir());
    let records = wait_for_records(&runner, before + 1);
    let failure = &records[before];
    assert_eq!(failure["um.agent_login.codex.state"], "install_failed");
    assert_eq!(failure["um.agent_login.codex.failure_stage"], "remove");
    assert_eq!(
        failure["um.agent_login.codex.failure_cause"],
        "permission_denied"
    );

    assert_eq!(readiness(&sync(&runner, 0), "codex")["state"], "revoked");
    assert!(!home.exists());
}

#[test]
fn cloud_delivery_leaves_service_logins_untouched_without_a_mode() {
    for (provider, case) in [
        ("codex", "CODEX_HOME"),
        ("codex", "HOME/.codex/auth.json"),
        ("claude_code", "CLAUDE_CODE_OAUTH_TOKEN"),
        ("claude_code", "CLAUDE_CONFIG_DIR"),
    ] {
        let external = tempfile::tempdir().unwrap();
        let directory = external.path();
        let file = directory.join("existing");
        let dangling = directory.join("absent");
        let mut service_link = None;
        fs::write(&file, "service credential").unwrap();
        let cloud = Cloud::new(vec![if provider == "codex" {
            codex(1)
        } else {
            authorized("claude_code", CLAUDE_CODE_LOGIN_ID, 1)
        }]);
        let runner = cloud.serve_with(None, |home, serve| match case {
            "CODEX_HOME" => {
                serve.env("CODEX_HOME", directory);
            }
            "HOME/.codex/auth.json" => {
                fs::create_dir(home.join(".codex")).unwrap();
                let path = home.join(".codex/auth.json");
                symlink(&dangling, &path).unwrap();
                service_link = Some(path);
            }
            "CLAUDE_CODE_OAUTH_TOKEN" => {
                serve.env("CLAUDE_CODE_OAUTH_TOKEN", "service-token");
            }
            "CLAUDE_CONFIG_DIR" => {
                fs::write(directory.join(".credentials.json"), "service config").unwrap();
                serve.env("CLAUDE_CONFIG_DIR", directory);
            }
            _ => panic!("unknown service login fixture {case}"),
        });

        let reply = sync(&runner, 0);
        assert_eq!(readiness(&reply, provider)["state"], "delivered", "{case}");
        assert!(
            cloud
                .take_requests()
                .iter()
                .any(|request| request.route == DELIVERY && request.body["provider"] == provider),
            "{case}"
        );
        let (installed, material) = if provider == "codex" {
            ("codex/auth.json", CODEX_MATERIAL)
        } else {
            ("claude-code.token", CLAUDE_CODE_TOKEN)
        };
        assert_eq!(
            fs::read_to_string(login_directory(&runner).join(installed)).unwrap(),
            material,
            "{case}"
        );
        if let Some(path) = service_link {
            assert_eq!(fs::read_link(&path).unwrap(), dangling);
            assert!(!dangling.exists());
            assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        }

        assert_eq!(fs::read_to_string(&file).unwrap(), "service credential");
        let expected_paths = if case == "CLAUDE_CONFIG_DIR" {
            assert_eq!(
                fs::read_to_string(directory.join(".credentials.json")).unwrap(),
                "service config"
            );
            2
        } else {
            1
        };
        assert_eq!(fs::read_dir(directory).unwrap().count(), expected_paths);
    }
}

#[test]
fn restart_with_service_codex_home_keeps_the_managed_login() {
    let cloud = Cloud::new(vec![codex(1)]);
    let mut runner = cloud.serve(None);
    let login = login_directory(&runner).join("codex");
    let auth = login.join("auth.json");
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert_eq!(
        cloud
            .take_requests()
            .iter()
            .filter(|request| request.route == DELIVERY)
            .count(),
        1
    );
    runner.signal_stop();
    assert!(runner.wait_for_exit().success());
    assert!(auth.is_file());

    let service_home = tempfile::tempdir().unwrap();
    let service_codex = service_home.path().join("service-codex");
    fs::create_dir(&service_codex).unwrap();
    let service_auth = service_codex.join("auth.json");
    fs::write(&service_auth, b"service credential").unwrap();
    let config = &runner.fixture.config;
    let mut command = serve_command(&["--config", config]);
    clear_service_credentials(&mut command);
    command
        .env("HOME", service_home.path())
        .env("PATH", service_home.path())
        .env("CODEX_HOME", &service_codex);
    let _restarted = ServeProcess::start(command, StandardInput::Null);
    wait_for_startup_setup(config);

    let document = written_readiness(&readiness_path(&runner.fixture.state_directory()));
    let codex = provider(&document["providers"], "codex");
    assert_eq!(codex["state"], "delivered", "{codex}");
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert_eq!(fs::read(&service_auth).unwrap(), b"service credential");
    assert_eq!(fs::read_dir(&service_codex).unwrap().count(), 1);
    assert!(
        cloud
            .take_requests()
            .iter()
            .all(|request| request.route != DELIVERY)
    );
}

#[test]
fn a_host_welcome_reports_removal_once_then_a_cloud_welcome_installs_again() {
    let cloud = Cloud::new(vec![codex(1)]);
    let runner = cloud.serve(Some("cloud"));
    let auth = login_directory(&runner).join("codex/auth.json");
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    cloud.take_requests();

    runner.switch_mode("host");
    let host = sync(&runner, 0);
    assert_eq!(host["credentialMode"], "host");
    assert_eq!(readiness(&host, "codex")["state"], "foreign_login");
    assert!(!auth.exists());
    let requests = cloud.take_requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].route, STATUS);
    let reported = provider(&requests[0].body["providers"], "codex");
    assert_eq!(reported["state"], "foreign_login");
    assert!(reported.get("installed").is_none());

    sync(&runner, 0);
    assert!(cloud.take_requests().is_empty());

    runner.switch_mode("cloud");
    let delivered = sync(&runner, 0);
    assert_eq!(delivered["credentialMode"], "cloud");
    assert_eq!(readiness(&delivered, "codex")["state"], "delivered");
    assert_eq!(fs::read_to_string(&auth).unwrap(), CODEX_MATERIAL);
    assert!(
        cloud
            .take_requests()
            .iter()
            .any(|request| request.route == DELIVERY)
    );
}

fn bedrock_reply() -> Value {
    serde_json::from_str(BEDROCK_RESPONSE).unwrap()
}

fn bedrock_readiness(state: &str) -> Value {
    json!([{
        "id": bedrock_reply()["declarations"][0]["id"],
        "cloudProvider": "bedrock",
        "state": state,
    }])
}

fn assert_bedrock_reports(cloud: &Cloud, expected: &Value) {
    let requests = cloud.take_requests();
    let reports: Vec<_> = requests
        .iter()
        .filter(|request| request.route == HOST_DECLARATIONS)
        .collect();
    assert!(!reports.is_empty(), "{requests:?}");
    for report in reports {
        assert_eq!(
            report.authorization.as_deref(),
            Some(
                "Bearer rrc_01k0z6r1w8f4jy2m7q9v3x5abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )
        );
        assert_eq!(&report.body, expected, "{report:?}");
    }
}

#[test]
fn bedrock_declaration_reports_selection_and_readiness_and_survives_a_disconnected_request() {
    for (selector, state, exit) in [("1", "found", 0), ("", "not_found", 1)] {
        let cloud = Cloud::new(Vec::new());
        cloud.declaration_reply(private_json_answer(&bedrock_reply()));
        let runner = cloud.serve_with(Some("cloud"), |_, command| {
            command
                .env(BEDROCK_SELECTOR, selector)
                .env_remove("CLAUDE_CODE_USE_MANTLE")
                .env_remove("CLAUDE_CODE_USE_VERTEX")
                .env_remove("CLAUDE_CODE_USE_FOUNDRY")
                .env("AWS_BEARER_TOKEN_BEDROCK", BEDROCK_TOKEN);
        });
        let path = readiness_path(&runner.fixture.state_directory());
        let expected = bedrock_readiness(state);
        let mut report: Value = serde_json::from_str(BEDROCK_REQUEST).unwrap();
        report["checks"] = json!([]);
        if selector.is_empty() {
            report["selected"] = json!([]);
        }

        let reply = sync(&runner, exit);
        assert_eq!(reply["credentials"]["declarations"], expected);
        assert_eq!(written_readiness(&path)["declarations"], expected);
        assert_bedrock_reports(&cloud, &report);

        // The server closes this request's connection without writing an HTTP response.
        cloud.declaration_reply(Vec::new());
        let retained = sync(&runner, exit);
        assert_eq!(retained["credentials"]["declarations"], expected);
        assert_eq!(written_readiness(&path)["declarations"], expected);
        assert_bedrock_reports(&cloud, &report);

        runner.switch_mode("host");
        let cleared = sync(&runner, 0);
        assert_eq!(cleared["credentialMode"], "host");
        assert!(cleared["credentials"].get("declarations").is_none());
        assert!(written_readiness(&path).get("declarations").is_none());
        assert!(
            cloud
                .take_requests()
                .iter()
                .all(|request| request.route != HOST_DECLARATIONS)
        );
    }
}

#[test]
fn bedrock_declaration_checks_use_only_its_credentials_on_the_startup_schedule_and_on_sync() {
    let mut script = ClaudeCodeScript::response();
    let (init, _) = script.frames.split_once('\n').unwrap();
    script.frames = format!(
        "{init}\n{}\n",
        json!({
            "type": "result", "subtype": "error_during_execution", "is_error": true,
            "terminal_reason": "unauthorized", "api_error_status": 401,
            "session_id": "$CLAUDE_SESSION"
        })
    );
    script.exit_code = 1;
    let claude = ClaudeCodeStandIn::new(&script);
    let cloud = Cloud::new(Vec::new());
    cloud.declaration_reply(private_json_answer(&bedrock_reply()));
    let runner = cloud.serve_with(None, |_, command| {
        command
            .env(
                "PATH",
                fixture_path_with_host_tools(&[claude.path_directory()]),
            )
            .env_remove(BEDROCK_SELECTOR)
            .env("CLAUDE_CODE_USE_MANTLE", "enabled")
            .env("AWS_REGION", "us-east-1")
            .env("AWS_BEARER_TOKEN_BEDROCK", BEDROCK_TOKEN)
            .env("CLAUDE_CODE_USE_VERTEX", "also-selected")
            .env_remove("CLAUDE_CODE_USE_FOUNDRY")
            .env("ANTHROPIC_FOUNDRY_API_KEY", "service-foundry-key")
            .env("CLAUDE_CODE_OAUTH_TOKEN", "service-claude-login")
            .env("ANTHROPIC_API_KEY", "service-anthropic-key");
    });
    let path = readiness_path(&runner.fixture.state_directory());
    let scheduled = written_readiness(&path);
    assert_eq!(scheduled["declarations"][0]["lastUse"], "refused");
    assert_eq!(claude.launches().len(), 1);
    cloud.take_requests();

    let synced = sync(&runner, 1);
    let checked = &synced["credentials"]["declarations"];
    let mut expected = bedrock_readiness("found");
    let checked_at = checked[0]["lastUseAt"].as_str().unwrap();
    time::OffsetDateTime::parse(checked_at, &time::format_description::well_known::Rfc3339)
        .unwrap();
    expected[0]["lastUse"] = json!("refused");
    expected[0]["lastUseAt"] = json!(checked_at);
    assert_eq!(checked, &expected);
    assert_eq!(written_readiness(&path)["declarations"], expected);

    let requests = cloud.take_requests();
    let reports: Vec<_> = requests
        .iter()
        .filter(|request| request.route == HOST_DECLARATIONS)
        .collect();
    let [before_check, after_check] = reports.as_slice() else {
        panic!("expected the report before and after the sync check: {requests:?}");
    };
    let mut report: Value = serde_json::from_str(BEDROCK_REQUEST).unwrap();
    report["selected"] = json!(["bedrock", "vertex"]);
    report["checks"][0]["checkedAt"] = scheduled["declarations"][0]["lastUseAt"].clone();
    assert_eq!(before_check.body, report);
    report["checks"][0]["checkedAt"] = json!(checked_at);
    assert_eq!(after_check.body, report);

    let launches = claude.launches();
    assert_eq!(launches.len(), 2);
    for launch in launches {
        for (name, expected) in [
            (BEDROCK_SELECTOR, None),
            ("CLAUDE_CODE_USE_MANTLE", Some("enabled")),
            ("AWS_REGION", Some("us-east-1")),
            ("AWS_BEARER_TOKEN_BEDROCK", Some(BEDROCK_TOKEN)),
            ("CLAUDE_CODE_USE_VERTEX", None),
            ("ANTHROPIC_FOUNDRY_API_KEY", None),
            ("CLAUDE_CODE_OAUTH_TOKEN", None),
            ("ANTHROPIC_API_KEY", None),
        ] {
            let observed = launch
                .process
                .environment
                .iter()
                .find(|(key, _)| key == name)
                .and_then(|(_, value)| value.to_str());
            assert_eq!(observed, expected, "{name}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_readiness_tracks_the_login_across_host_and_unset_welcomes() {
    let cloud = Cloud::new(Vec::new());
    let routes = cloud.clone();
    let home = tempfile::tempdir().unwrap();
    let service_config = home.path().join(".claude");
    fs::create_dir(&service_config).unwrap();
    let service_login = service_config.join(".credentials.json");
    fs::write(&service_login, b"{}").unwrap();
    let mut session = AssignmentSession::connect_configuring_runner(
        None,
        None,
        move |route, request| match route {
            b"/v1/runner/credentials/status" | b"/v1/runner/credentials/delivery" => {
                Some(routes.answer(request))
            }
            _ => None,
        },
        |command| {
            clear_service_credentials(command);
            command.env("HOME", home.path()).env("PATH", home.path());
        },
    )
    .await;
    session.flush_observations().await;
    let config = session.config_path().to_owned();
    let sync_ready = || {
        let output = sync_command(&config);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let token = session
        .state_directory()
        .join(".runner-agent-login/claude-code.token");

    let fallback = sync_ready();
    assert!(fallback.get("credentialMode").is_none(), "{fallback}");
    let claude = readiness(&fallback, "claude_code");
    assert_eq!(claude["state"], "not_authorized", "{claude}");
    assert_eq!(claude["source"], "host", "{claude}");
    assert!(!token.exists());

    cloud.status(vec![authorized("claude_code", CLAUDE_CODE_LOGIN_ID, 1)]);
    let delivered = sync_ready();
    let claude = readiness(&delivered, "claude_code");
    assert_eq!(claude["state"], "delivered", "{claude}");
    assert_eq!(claude["source"], "credential", "{claude}");
    assert_eq!(fs::read_to_string(&token).unwrap(), CLAUDE_CODE_TOKEN);

    session.stop_serving_http().await;
    session.socket.send(Message::Close(None)).await.unwrap();
    let stream = session.accept_upgrade().await;
    session.resume_serving_http();
    (session.socket, session.hello) = host_scaled_watchdog(
        "runner hello in host mode",
        WATCHDOG,
        welcome_runner(
            stream,
            RunnerWelcome {
                credential_mode: Some("host"),
                ..RunnerWelcome::default()
            },
        ),
    )
    .await;
    session.flush_observations().await;
    let host = sync_ready();
    assert_eq!(host["credentialMode"], "host", "{host}");
    let claude = readiness(&host, "claude_code");
    assert_eq!(claude["state"], "foreign_login", "{claude}");
    assert_eq!(claude["source"], "host", "{claude}");
    assert!(!token.exists());
    cloud.take_requests();

    session.reconnect().await;
    session.flush_observations().await;
    let restored = sync_ready();
    assert!(restored.get("credentialMode").is_none(), "{restored}");
    let claude = readiness(&restored, "claude_code");
    assert_eq!(claude["state"], "delivered", "{claude}");
    assert_eq!(claude["source"], "credential", "{claude}");
    assert_eq!(fs::read_to_string(&token).unwrap(), CLAUDE_CODE_TOKEN);
    assert_eq!(fs::read(&service_login).unwrap(), b"{}");
    assert!(
        cloud.take_requests().iter().any(|request| {
            request.route == DELIVERY && request.body["provider"] == "claude_code"
        })
    );
}

#[test]
fn a_readiness_write_failure_is_classified_and_the_runner_keeps_serving() {
    let cloud = Cloud::new(Vec::new());
    let runner = cloud.serve(None);
    let state = runner.fixture.state_directory();
    let before = wait_for_records(&runner, 1).len();

    fs::set_permissions(&state, Permissions::from_mode(0o500)).unwrap();
    let refused = runner.sync();
    fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();

    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("state_update_failed"));
    let records = wait_for_records(&runner, before + 1);
    assert_eq!(
        records[before]["error.type"],
        "agent_login_readiness_write_failed"
    );
    assert_eq!(
        records[before]["um.failure.cause_type"],
        "permission_denied"
    );

    assert!(runner.status().status.success());
    assert_eq!(
        readiness(&sync(&runner, 0), "codex")["state"],
        "not_authorized"
    );
}

#[test]
fn setup_records_a_change_and_an_unanswered_check_and_is_quiet_when_unchanged() {
    let cloud = Cloud::new(Vec::new());
    let runner = cloud.serve(None);
    let startup = wait_for_records(&runner, 1);
    assert_eq!(startup[0]["um.agent_login.codex.state"], "not_authorized");
    assert!(
        startup[0]
            .get("um.agent_login.codex.failure_stage")
            .is_none()
    );
    let baseline = startup.len();

    // No install to check and no readiness change.
    sync(&runner, 0);
    cloud.status(vec![codex(1)]);
    let installed = sync(&runner, 0);
    assert_eq!(
        installed["unansweredChecks"],
        json!([{"provider": "codex", "cause": "program_unavailable"}])
    );
    let records = wait_for_records(&runner, baseline + 1);
    let change = &records[baseline];
    assert_eq!(change["um.agent_login.codex.state"], "delivered");
    assert_eq!(change["um.agent_login.codex.failure_stage"], "check");
    assert_eq!(
        change["um.agent_login.codex.failure_cause"],
        "program_unavailable"
    );

    sync(&runner, 0);
    let records = wait_for_records(&runner, baseline + 2);
    let unanswered = &records[baseline + 1];
    assert_eq!(unanswered["um.agent_login.codex.state"], "delivered");
    assert_eq!(unanswered["um.agent_login.codex.failure_stage"], "check");
    assert_eq!(
        unanswered["um.agent_login.codex.failure_cause"],
        "program_unavailable"
    );
}
