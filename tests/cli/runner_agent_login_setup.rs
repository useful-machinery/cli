use super::*;

use std::os::unix::fs::{MetadataExt as _, symlink};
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
    AGENT_LOGIN_ID, CODEX_MATERIAL, ServedRunner, clear_service_credentials, private_json_answer,
};
use super::runner_enrollment::{
    JOIN_KEY_ID, ServeProcess, StandardInput, future_expiry, join_base, join_key_artifact,
    join_response_body, serve_command, write_private_json,
};
use super::runner_status::ServeStatusFixture;
use super::sign_in::{CodexDeviceProgram, DeviceOutcome};
use super::workflow_run::fixture_path_with_host_tools;
#[cfg(target_os = "linux")]
use super::workflow_status::wait_for_process_group_quiescence;

const LOGIN: &str = "/v1/runner/credentials/login";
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
const LEGACY_CLAUDE_CODE_LOGIN_ID: &str = "agl_01k0z6r1w8f4jy2m7q9v3x5abd";
const LEGACY_CLAUDE_CODE_TOKEN: &str = "sk-ant-oat01-legacy-claude-code-login";

#[derive(Debug)]
struct Request {
    route: String,
    authorization: Option<String>,
    body: Value,
}

struct Routes {
    hold_declaration: Option<(oneshot::Sender<()>, oneshot::Receiver<Vec<u8>>)>,
    declarations: Option<Vec<u8>>,
    requests: Vec<Request>,
}

#[derive(Clone)]
struct Cloud(Arc<Mutex<Routes>>);

struct HeldDeclaration {
    arrived: oneshot::Receiver<()>,
    release: oneshot::Sender<Vec<u8>>,
    reply: Vec<u8>,
}

impl HeldDeclaration {
    async fn wait(&mut self) {
        host_scaled_watchdog(
            "the runner's declaration report",
            WATCHDOG,
            &mut self.arrived,
        )
        .await
        .unwrap();
    }

    fn release(self) {
        self.release.send(self.reply).unwrap();
    }
}

impl Cloud {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Routes {
            hold_declaration: None,
            declarations: None,
            requests: Vec::new(),
        })))
    }

    fn hold_declaration(&self) -> HeldDeclaration {
        let (arrived, observed) = oneshot::channel();
        let (release, reply) = oneshot::channel();
        let mut routes = self.0.lock().unwrap();
        assert!(routes.hold_declaration.replace((arrived, reply)).is_none());
        HeldDeclaration {
            arrived: observed,
            release,
            reply: routes.declarations.clone().unwrap(),
        }
    }

    fn declaration_reply(&self, reply: Vec<u8>) {
        self.0.lock().unwrap().declarations = Some(reply);
    }

    fn answer(&self, request: &[u8]) -> RunnerHttpReply {
        let (head, body) = api_test_support::split_request(request).unwrap();
        let head = std::str::from_utf8(head).unwrap();
        let route = head.split_whitespace().nth(1).unwrap();
        let mut routes = self.0.lock().unwrap();
        if route != LOGIN && (route != HOST_DECLARATIONS || routes.declarations.is_none()) {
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
        routes.requests.push(Request {
            route: route.to_owned(),
            authorization,
            body,
        });
        if route == LOGIN {
            http_response_with_headers(
                "409 Conflict",
                Some("application/json"),
                &[("Cache-Control", "private, no-store")],
                br#"{"schemaVersion":1,"reason":"not_connected"}"#,
            )
            .into()
        } else if let Some((arrived, reply)) = routes.hold_declaration.take() {
            arrived.send(()).unwrap();
            RunnerHttpReply::Deferred(reply)
        } else {
            routes.declarations.clone().unwrap().into()
        }
    }

    fn take_requests(&self) -> Vec<Request> {
        std::mem::take(&mut self.0.lock().unwrap().requests)
    }

    fn serve(&self, mode: Option<&'static str>) -> ServedRunner {
        self.serve_with(mode, |_, _| {})
    }

    fn serve_with(
        &self,
        mode: Option<&'static str>,
        prepare: impl FnOnce(&Path, &mut Command),
    ) -> ServedRunner {
        let cloud = self.clone();
        let runner = ServedRunner::start(move |request| cloud.answer(request), mode, prepare);
        wait_for_startup_setup(&runner.fixture.config);
        runner
    }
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
            fs::read(crate::fixture_root().join("schemas/runner-credentials-v3.schema.json"))
                .unwrap();
        let schema: Value = serde_json::from_slice(&bytes).unwrap();
        jsonschema::draft202012::new(&schema).unwrap()
    });
    let document: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    schema.validate(&document).unwrap();
    assert_eq!(document["schemaVersion"], 3);
    document
}

#[test]
fn serve_refuses_to_start_when_its_sign_in_directory_cannot_be_prepared() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let fixture = ServeStatusFixture::new(&endpoint);
    let sign_in_directory = fixture.state_directory().join(".runner-agent-login");
    let contents = b"regular file occupying the sign-in directory";
    fs::write(&sign_in_directory, contents).unwrap();

    let home = tempfile::tempdir().unwrap();
    let mut command = serve_command(&["--config", &fixture.config]);
    command
        .env("HOME", home.path())
        .env("USEFUL_HOME", home.path().join("useful"));
    let runner = ServeProcess::start(command, StandardInput::Null);

    let (status, stderr) = runner.wait_for_exit();
    assert_eq!(status.code(), Some(1), "{stderr}");
    assert_eq!(fs::read(&sign_in_directory).unwrap(), contents);
    let connection = listener.accept();
    assert!(
        matches!(&connection, Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "{connection:?}"
    );
}

#[test]
fn doctor_accepts_exactly_the_valid_readiness_fixtures_and_requires_private_permissions() {
    let fixture = ServeStatusFixture::new("ws://127.0.0.1:1/v1/runner/connect");
    let path = readiness_path(&fixture.state_directory());
    let fixtures = crate::fixture_root().join("tests/fixtures/runner-credentials/v3");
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
fn serving_replaces_legacy_readiness_and_preserves_an_unknown_provider_in_current_readiness() {
    let cloud = Cloud::new();
    let runner = cloud.serve(None);
    let legacy = crate::fixture_root().join("tests/fixtures/runner-credentials/v1/readiness.json");
    let path = readiness_path(&runner.fixture.state_directory());
    fs::copy(&legacy, &path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    let check = doctor_readiness(&runner.fixture.config);
    assert_eq!(check["code"], "readiness_unknown");
    assert!(check["details"].get("github_source").is_none());

    sync(&runner, 0);
    let mut written = written_readiness(&path);
    let github = provider(&written["providers"], "github");
    assert_eq!(
        github,
        &json!({"provider": "github", "state": "not_delivered"})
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
    let cloud = Cloud::new();
    let runner = cloud.serve(None);
    let path = readiness_path(&runner.fixture.state_directory());
    let invalid = json!({
        "schemaVersion": 3,
        "signIns": [],
        "updatedAt": "2026-11-12T01:00:00Z",
        "providers": [{"provider": "codex", "state": "awaiting_consent"}]
    });
    write_private_json(&path, &invalid);
    assert_eq!(
        doctor_readiness(&runner.fixture.config)["code"],
        "readiness_unknown"
    );

    sync(&runner, 0);
    let replaced = written_readiness(&path);
    assert_eq!(
        provider(&replaced["providers"], "github")["state"],
        "not_delivered"
    );
}

#[test]
fn serving_replaces_readiness_with_delivered_logins_at_startup() {
    let cloud = Cloud::new();
    let runner = cloud.serve_with(None, |_, command| {
        let config: Value =
            serde_json::from_slice(&fs::read(command.get_args().last().unwrap()).unwrap()).unwrap();
        let state = Path::new(config["runnerStatePath"].as_str().unwrap());
        write_private_json(
            &readiness_path(state.parent().unwrap()),
            &json!({
                "schemaVersion": 3,
                "signIns": [],
                "updatedAt": "2026-11-12T01:00:00Z",
                "providers": [{"provider": "codex", "state": "not_authorized"}],
                "logins": [{"credentialId": AGENT_LOGIN_ID, "state": "not_authorized"}]
            }),
        );
    });

    let path = readiness_path(&runner.fixture.state_directory());
    let rewritten = written_readiness(&path);
    assert!(rewritten.get("logins").is_none(), "{rewritten}");
    assert_eq!(
        provider(&rewritten["providers"], "github")["state"],
        "not_delivered"
    );

    let synced = sync(&runner, 0);
    let credentials = &synced["credentials"];
    assert!(credentials["signIns"].is_array(), "{synced}");
    for name in ["github", "gitlab", "linear"] {
        assert_eq!(
            provider(&credentials["providers"], name)["state"],
            "not_delivered"
        );
    }
    assert!(credentials.get("logins").is_none(), "{synced}");
    assert!(
        credentials["providers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["provider"] != "codex")
    );
    assert!(synced.get("unansweredChecks").is_none(), "{synced}");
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

pub(super) fn wait_for_startup_setup(config: &str) {
    wait_for_status(config, "the startup agent-login setup", |report| {
        report["status"]["credentials"].is_object()
    });
}

#[test]
fn startup_removes_the_legacy_claude_token_and_ignores_cloud_delivery() {
    let cloud = Cloud::new();
    let runner = cloud.serve_with(None, |_, command| {
        let config = command.get_args().last().unwrap();
        let config: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
        let state = Path::new(config["runnerStatePath"].as_str().unwrap());
        let directory = state.with_file_name(".runner-agent-login");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, Permissions::from_mode(0o700)).unwrap();
        for name in ["claude-code.token", ".useful-claude-code.token.tmp.4242.0"] {
            let path = directory.join(name);
            fs::write(&path, LEGACY_CLAUDE_CODE_TOKEN).unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        }
        write_private_json(
            &readiness_path(state.parent().unwrap()),
            &json!({
                "schemaVersion": 3,
                "updatedAt": "2026-11-12T01:00:00Z",
                "signIns": [],
                "providers": [{
                    "provider": "claude_code", "state": "delivered",
                    "credentialId": LEGACY_CLAUDE_CODE_LOGIN_ID, "generation": 1,
                    "installedAt": "2026-11-12T01:00:00Z",
                    "installedPath": directory.join("claude-code.token"),
                    "lastUse": "refused", "lastUseAt": "2026-11-12T01:00:00Z"
                }]
            }),
        );
    });
    let directory = login_directory(&runner);
    assert!(!directory.join("claude-code.token").exists());
    assert!(
        !directory
            .join(".useful-claude-code.token.tmp.4242.0")
            .exists()
    );
    let assert_no_claude_code = |providers: &Value| {
        assert!(
            providers
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["provider"] != "claude_code"),
            "{providers}"
        );
    };
    let written = written_readiness(&readiness_path(&runner.fixture.state_directory()));
    assert_no_claude_code(&written["providers"]);
    assert_no_claude_code(&sync(&runner, 0)["credentials"]["providers"]);
}

// SC-RUNNERCRED-1 and SC-RUNNERCRED-12
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_removes_delivered_codex_homes_and_never_requests_them_again() {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let custody = CodexCustody::new();
    let codex = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
    let fixture = AssignmentFixture::new(true, Source::Available);
    let mut session = AssignmentSession::connect_welcoming(
        Some((fixture.source_project_root(), Source::Available)),
        None,
        move |route, _| {
            let route = std::str::from_utf8(route).unwrap();
            let answer = match route {
                STATUS => json!({"schemaVersion": 2, "credentials": [{
                    "provider": "codex",
                    "state": "authorized",
                    "credentialId": AGENT_LOGIN_ID,
                    "generation": 1,
                    "recordSchemaVersion": 1
                }]}),
                DELIVERY => json!({
                    "schemaVersion": 1,
                    "provider": "codex",
                    "credentialId": AGENT_LOGIN_ID,
                    "generation": 1,
                    "recordSchemaVersion": 1,
                    "material": STANDARD.encode(CODEX_MATERIAL),
                }),
                "/v1/runner/credentials/providers" | "/v1/runner/credentials/oauth-providers" => {
                    return Some(
                        private_json_answer(&json!({
                            "schemaVersion": 1,
                            "providers": [],
                        }))
                        .into(),
                    );
                }
                _ => return None,
            };
            recorded.lock().unwrap().push(route.to_owned());
            Some(private_json_answer(&answer).into())
        },
        |command| {
            clear_service_credentials(command);
            custody.prepare(command);
            command.env(
                "PATH",
                fixture_path_with_host_tools(&[codex.path_directory()]),
            );
        },
        RunnerWelcome {
            credential_mode: Some("cloud"),
            ..RunnerWelcome::default()
        },
    )
    .await;
    let config = session.config_path().to_owned();
    wait_for_startup_setup(&config);
    custody.assert_preserved(&session.state_directory());

    let reply = sync_command(&config);
    assert!(reply.status.success(), "{reply:?}");
    let synced: Value = serde_json::from_slice(&reply.stdout).unwrap();
    assert_eq!(synced["credentials"]["signIns"][0]["id"], CODEX_SIGN_IN);
    assert_eq!(synced["credentials"]["signIns"][0]["state"], "signed_in");
    let mut offer = fixture.offer.clone();
    offer["payload"]["credentialMode"] = "cloud".into();
    session.start(&offer).await;
    fixture.release_step();
    session.finish(&offer, "succeeded").await;
    custody.assert_preserved(&session.state_directory());
    let requests = requests.lock().unwrap();
    assert!(requests.is_empty(), "{requests:?}");
}

#[test]
fn startup_removes_delivered_codex_homes_before_cloud_welcomes_the_runner() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let custody = CodexCustody::new();
    let runner = ServedRunner::spawn(ServeStatusFixture::new(&endpoint), None, |_, command| {
        custody.prepare(command);
    });
    wait_for_status(
        &runner.fixture.config,
        "the control socket before welcome",
        |_| true,
    );
    custody.assert_preserved(&runner.fixture.state_directory());
}

const CODEX_SIGN_IN: &str = "rsi_01k0z6r1w8f4jy2m7q9v3x5abc";
const SIGN_IN_AUTH: &[u8] =
    br#"{"auth_mode":"chatgpt","tokens":{"access_token":"runner-sign-in"}}"#;
const SERVICE_AUTH: &[u8] = br#"{"auth_mode":"chatgpt","tokens":{"access_token":"service-login"}}"#;

struct CodexCustody(tempfile::TempDir);

impl CodexCustody {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        Self::write(
            &root.path().join("outside"),
            b"outside the runner directory",
        );
        Self::write(&root.path().join("service/auth.json"), SERVICE_AUTH);
        Self(root)
    }

    fn write(path: &Path, bytes: &[u8]) {
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, Permissions::from_mode(0o700)).unwrap();
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    }

    fn prepare(&self, command: &mut Command) {
        let config = command.get_args().last().unwrap();
        let config: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
        let state = Path::new(config["runnerStatePath"].as_str().unwrap());
        let directory = state.with_file_name(".runner-agent-login");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, Permissions::from_mode(0o700)).unwrap();
        let logins = directory.join("codex-logins");
        Self::write(
            &logins.join(AGENT_LOGIN_ID).join("auth.json"),
            CODEX_MATERIAL.as_bytes(),
        );
        Self::write(
            &directory.join("codex/auth.json"),
            CODEX_MATERIAL.as_bytes(),
        );
        symlink(self.0.path().join("outside"), logins.join(OTHER_LOGIN_ID)).unwrap();

        let sign_ins = directory.join("sign-ins");
        let installed = sign_ins.join(CODEX_SIGN_IN);
        Self::write(&installed.join("auth.json"), SIGN_IN_AUTH);
        Self::write(
            &sign_ins.join(format!(".generation-{CODEX_SIGN_IN}")),
            Self::generation(&installed).as_bytes(),
        );
        command.env("CODEX_HOME", self.0.path().join("service"));
    }

    fn generation(installed: &Path) -> String {
        let metadata = fs::metadata(installed).unwrap();
        format!(
            "1 {} {} codex {CODEX_SIGN_IN}\n",
            metadata.dev(),
            metadata.ino()
        )
    }

    fn assert_preserved(&self, state: &Path) {
        let directory = state.join(".runner-agent-login");
        for old_home in ["codex-logins", "codex"] {
            assert_eq!(
                directory
                    .join(old_home)
                    .symlink_metadata()
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound,
                "{old_home}"
            );
        }
        assert_eq!(
            fs::read(self.0.path().join("outside")).unwrap(),
            b"outside the runner directory"
        );
        let service = self.0.path().join("service");
        assert_eq!(fs::read_dir(&service).unwrap().count(), 1);
        assert_eq!(fs::read(service.join("auth.json")).unwrap(), SERVICE_AUTH);
        let sign_ins = directory.join("sign-ins");
        let installed = sign_ins.join(CODEX_SIGN_IN);
        assert_eq!(fs::read_dir(&sign_ins).unwrap().count(), 2);
        assert_eq!(fs::read_dir(&installed).unwrap().count(), 1);
        assert_eq!(fs::read(installed.join("auth.json")).unwrap(), SIGN_IN_AUTH);
        assert_eq!(
            fs::read(sign_ins.join(format!(".generation-{CODEX_SIGN_IN}"))).unwrap(),
            Self::generation(&installed).as_bytes()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_waits_for_welcome_and_held_declarations_do_not_delay_the_session() {
    let cloud = Cloud::new();
    cloud.declaration_reply(private_json_answer(&bedrock_reply()));
    let mut held = cloud.hold_declaration();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = ServeStatusFixture::new(&connection_url(&listener));
    let runner = ServedRunner::spawn(fixture, None, |_, command| {
        command.env_remove(BEDROCK_SELECTOR);
    });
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
            "declarations before welcome",
            Duration::from_secs(1),
            &mut held.arrived
        )
        .await
        .is_err()
    );
    assert!(cloud.take_requests().is_empty());

    socket.send(cloud_welcome()).await.unwrap();
    socket.acknowledge(&hello).await.unwrap();
    held.wait().await;
    wait_for_connected(&runner.fixture.config);
    held.release();

    wait_for_startup_setup(&runner.fixture.config);
    assert!(
        !sync(&runner, 1)["credentials"]["declarations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

struct RejoinWhileHeld {
    runner: ServedRunner,
    declaration: HeldDeclaration,
    new_listener: tokio::net::TcpListener,
    new_bearer: String,
}

impl RejoinWhileHeld {
    async fn start() -> Self {
        let cloud = Cloud::new();
        cloud.declaration_reply(private_json_answer(&bedrock_reply()));
        let mut declaration = cloud.hold_declaration();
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
        declaration.wait().await;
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
            declaration,
            new_listener,
            new_bearer,
        }
    }
}

#[tokio::test]
async fn a_rejoin_uses_the_new_bearer_only_after_held_setup_releases() {
    let RejoinWhileHeld {
        runner,
        declaration,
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
    declaration.release();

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
        declaration,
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
    drop(declaration);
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
        let cloud = Cloud::new();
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
    let cloud = Cloud::new();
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
    let work_root = runner.fixture.work_root();
    for launch in launches {
        let check_working_dir = Path::new(&launch.process.cwd);
        let check_dir = check_working_dir.parent().unwrap();
        assert!(!check_working_dir.starts_with(&work_root));
        assert!(
            !check_working_dir.try_exists().unwrap(),
            "login check left its working directory {check_working_dir:?}"
        );
        assert!(
            !check_dir.try_exists().unwrap(),
            "login check left its temporary directory {check_dir:?}"
        );
        #[cfg(target_os = "linux")]
        wait_for_process_group_quiescence(launch.process.process_group);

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

#[test]
fn a_readiness_write_failure_is_classified_and_the_runner_keeps_serving() {
    let cloud = Cloud::new();
    let runner = cloud.serve(None);
    let state = runner.fixture.state_directory();
    let before = setup_records(&runner).len();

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
    assert_eq!(sync(&runner, 0)["outcome"], "synced");
}
