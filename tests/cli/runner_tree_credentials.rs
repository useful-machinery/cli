use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustix::process::test_kill_process;
use serde_json::{Value, json};

use super::api_test_support::split_request;
use super::assignment::{
    AssignmentSession, complete_records, effect, release_step_gate, source_response,
    wait_for_step_pid, wire_time,
};
use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::gateway::{RunnerHttpReply, RunnerWelcome};
use super::harness::only_recorded_launch;
use super::poll_until;
use super::run;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_agent_login::{
    AGENT_LOGIN_ID, CLAUDE_CODE_LOGIN_ID, CLAUDE_CODE_TOKEN, clear_service_credentials,
    private_json_answer,
};
use super::runner_agent_login_setup::authorized;
use super::runner_grant_tokens::{issued, wait_for_token};
use super::runner_tree_handover::{continuation_offer, released_run};
use super::workflow_run::fixture_path_with_host_tools;

const ROOT: &str = "workflow.yaml";
const BEFORE: &str = "before.yaml";
const AFTER: &str = "after.yaml";

const STATUS: &str = "/v1/runner/credentials/status";
const DELIVERY: &str = "/v1/runner/credentials/delivery";
const ACCESS_TOKEN: &str = "/v1/runner/credentials/access-token";
const TOKEN_FAILURE: &str = "/v1/runner/credentials/token-failure";
const OAUTH_PROVIDERS: &str = "/v1/runner/credentials/oauth-providers";
const TOKEN_PROVIDERS: &str = "/v1/runner/credentials/token-providers";
const PROVIDERS: &str = "/v1/runner/credentials/providers";
const HOST_DECLARATIONS: &str = "/v1/runner/credentials/host-declarations";
const SOURCES: &str = "/v1/runner/credential-sources";

const GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
const AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";
const MEMBER_AGENT_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
const ORG_AGENT_KEY: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abe";
const BEDROCK_ID: &str = "hcd_01k0z6r1w8f4jy2m7q9v3x5abc";
const BEDROCK_SELECTOR: &str = "CLAUDE_CODE_USE_BEDROCK";
const GITHUB_NAMES: &[&str] = &["GH_TOKEN", "GH_TOKEN_FILE"];
const SERVICE_BLOCKED: &[(&str, &str)] = &[
    ("GH_TOKEN", "host-gh-token"),
    ("GH_TOKEN_FILE", "/host/gh-token"),
    ("GITLAB_TOKEN", "host-gitlab-token"),
    ("GITLAB_TOKEN_FILE", "/host/gitlab-token"),
    ("USEFUL_LINEAR_ACCESS_TOKEN", "host-linear-token"),
    ("USEFUL_LINEAR_ACCESS_TOKEN_FILE", "/host/linear-token"),
    ("CLAUDE_CODE_OAUTH_TOKEN", "host-claude-code-token"),
    ("CODEX_HOME", "/host/codex"),
    ("GITHUB_TOKEN", "host-github-alias"),
    ("LINEAR_API_KEY", "host-linear-api-key"),
    ("GITHUB_PUBLISH_TOKEN_FILE", "/host/github-publish-token"),
    ("UM_LINEAR_ACCESS_TOKEN", "host-retired-linear-token"),
    ("UM_LINEAR_ACCESS_TOKEN_FILE", "/host/retired-linear-token"),
    ("ANTHROPIC_API_KEY", "host-anthropic-api-key"),
    ("CLAUDE_CONFIG_DIR", "/host/claude-config"),
];
const MERGIFY_NAMES: &[(&str, &str)] = &[
    ("MERGIFY_TOKEN", "host-mergify-token"),
    ("MERGIFY_TOKEN_FILE", "/host/mergify-token"),
];

#[derive(Clone, Default)]
struct Cloud(Arc<Mutex<CloudState>>);

#[derive(Default)]
struct CloudState {
    requests: BTreeMap<String, Vec<Value>>,
    codex: Option<Codex>,
    claude_code_sign_in: bool,
    bedrock: bool,
    coding_agent_keys: BTreeMap<(&'static str, &'static str), (&'static str, u64)>,
    token_failure_reply: TokenFailureReply,
    member_key_needs_attention: bool,
    oauth_providers: Vec<Value>,
    providers: Vec<Value>,
    github: Option<GithubReply>,
    github_member: Option<GithubReply>,
    github_lifetime: Option<time::Duration>,
}

enum Codex {
    Authorized(u64),
    Revoked,
}

#[derive(Clone, Copy, Default)]
enum TokenFailureReply {
    #[default]
    Recorded,
    Refused,
    Unavailable,
}

#[derive(Clone, Copy)]
enum GithubReply {
    Issued {
        issuer: &'static str,
        generation: u64,
        refresh_after_seconds: u64,
    },
    NeedsAttention,
    Revoked,
    Unauthorized,
    Unavailable,
}

impl Cloud {
    fn requests(&self, route: &str) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .requests
            .get(route)
            .cloned()
            .unwrap_or_default()
    }

    fn codex(&self, generation: u64) {
        self.0.lock().unwrap().codex = Some(Codex::Authorized(generation));
    }

    fn revoke_codex(&self) {
        self.0.lock().unwrap().codex = Some(Codex::Revoked);
    }

    fn claude_code_sign_in(&self) {
        self.0.lock().unwrap().claude_code_sign_in = true;
    }

    fn declare_bedrock(&self) {
        self.0.lock().unwrap().bedrock = true;
    }

    fn coding_agent_key(
        &self,
        provider: &'static str,
        side: &'static str,
        token_id: &'static str,
        generation: u64,
    ) {
        self.0
            .lock()
            .unwrap()
            .coding_agent_keys
            .insert((provider, side), (token_id, generation));
    }

    fn with_github(reply: GithubReply) -> Self {
        let row = provider("github", GITHUB_NAMES[0], GITHUB_NAMES[1]);
        Self(Arc::new(Mutex::new(CloudState {
            oauth_providers: vec![row.clone()],
            providers: vec![row],
            github: Some(reply),
            ..CloudState::default()
        })))
    }

    fn github_member(&self, reply: GithubReply) {
        self.0.lock().unwrap().github_member = Some(reply);
    }

    fn github(&self, reply: GithubReply) {
        self.0.lock().unwrap().github = Some(reply);
    }

    fn answer(&self, route: &[u8], request: &[u8]) -> Option<RunnerHttpReply> {
        let route = std::str::from_utf8(route).unwrap();
        if !matches!(
            route,
            STATUS
                | DELIVERY
                | ACCESS_TOKEN
                | TOKEN_FAILURE
                | OAUTH_PROVIDERS
                | TOKEN_PROVIDERS
                | PROVIDERS
                | HOST_DECLARATIONS
                | SOURCES
        ) {
            return None;
        }
        let (head, body) = split_request(request).unwrap();
        let body: Value = serde_json::from_slice(body).unwrap();
        let mut state = self.0.lock().unwrap();
        state
            .requests
            .entry(route.to_owned())
            .or_default()
            .push(body.clone());
        Some(match route {
            STATUS => {
                let mut credentials: Vec<_> = state.codex.iter()
                    .map(|codex| match *codex {
                        Codex::Authorized(generation) => authorized("codex", AGENT_LOGIN_ID, generation),
                        Codex::Revoked => json!({"provider": "codex", "credentialId": AGENT_LOGIN_ID, "state": "revoked"}),
                    })
                    .collect();
                if state.claude_code_sign_in {
                    credentials.push(authorized("claude_code", CLAUDE_CODE_LOGIN_ID, 1));
                }
                ok(&json!({"schemaVersion": 1, "credentials": credentials}))
            }
            DELIVERY => {
                let provider = body["provider"].as_str().unwrap();
                let (id, generation, material) = match (provider, &state.codex) {
                    ("codex", Some(Codex::Authorized(generation))) => {
                        (AGENT_LOGIN_ID, *generation, codex_material(*generation))
                    }
                    ("claude_code", _) if state.claude_code_sign_in => {
                        (CLAUDE_CODE_LOGIN_ID, 1, CLAUDE_CODE_TOKEN.to_owned())
                    }
                    _ => panic!("unexpected native delivery: {body}"),
                };
                assert_eq!(body["generation"], generation);
                ok(&json!({
                    "schemaVersion": 1,
                    "provider": provider,
                    "credentialId": id,
                    "generation": generation,
                    "recordSchemaVersion": 1,
                    "material": STANDARD.encode(material),
                }))
            }
            OAUTH_PROVIDERS => ok(&json!({"schemaVersion": 1, "providers": state.oauth_providers})),
            TOKEN_PROVIDERS => ok(&json!({"schemaVersion": 1, "providers": []})),
            PROVIDERS => ok(&json!({"schemaVersion": 1, "providers": state.providers})),
            HOST_DECLARATIONS => {
                let declarations: Vec<_> = state.bedrock.then(|| json!({
                    "id": BEDROCK_ID, "codingAgent": "claude_code", "cloudProvider": "bedrock",
                })).into_iter().collect();
                ok(&json!({"schemaVersion": 1, "declarations": declarations}))
            }
            ACCESS_TOKEN => {
                assert_eq!(body["schemaVersion"], 2, "{body}");
                let side = body["side"].as_str().unwrap();
                assert!(matches!(side, "any" | "member" | "org"), "{body}");
                let github = if side == "member" {
                    state.github_member.or(state.github)
                } else {
                    state.github
                };
                match (body["provider"].as_str().unwrap(), github) {
                    (provider @ ("anthropic" | "openai"), _) => {
                        coding_agent_key_answer(&state, provider, side)
                    }
                    (
                        "github",
                        Some(GithubReply::Issued {
                            issuer,
                            generation,
                            refresh_after_seconds,
                        }),
                    ) if issuer != AUTHORIZATION_ID || side != "member" => issued(
                        "github",
                        issuer,
                        &github_token(generation),
                        generation,
                        state.github_lifetime.unwrap_or(time::Duration::hours(1)),
                        refresh_after_seconds,
                    ),
                    ("github", Some(GithubReply::NeedsAttention)) => source_response(
                        "409 Conflict",
                        json!({"schemaVersion": 1, "reason": "needs_attention"}),
                    )
                    .into(),
                    ("github", Some(GithubReply::Revoked)) => source_response(
                        "409 Conflict",
                        json!({"schemaVersion": 1, "reason": "revoked"}),
                    )
                    .into(),
                    ("github", Some(GithubReply::Unavailable)) => {
                        source_response("503 Service Unavailable", Value::Null).into()
                    }
                    _ => source_response(
                        "409 Conflict",
                        json!({"schemaVersion": 1, "reason": "unauthorized"}),
                    )
                    .into(),
                }
            }
            TOKEN_FAILURE => {
                assert!(
                    head.starts_with(b"POST /v1/runner/credentials/token-failure HTTP/1.1\r\n")
                );
                match state.token_failure_reply {
                    TokenFailureReply::Recorded => {
                        state.member_key_needs_attention = body["tokenId"] == MEMBER_AGENT_KEY;
                        source_response("204 No Content", Value::Null)
                    }
                    TokenFailureReply::Refused => source_response(
                        "409 Conflict",
                        serde_json::from_str(include_str!(
                            "../fixtures/runner-credential-token-failure/v1/refusal.json"
                        ))
                        .unwrap(),
                    ),
                    TokenFailureReply::Unavailable => {
                        source_response("503 Service Unavailable", Value::Null)
                    }
                }
                .into()
            }
            SOURCES => source_response("204 No Content", Value::Null).into(),
            _ => return None,
        })
    }
}

fn coding_agent_key_answer(state: &CloudState, provider: &str, side: &str) -> RunnerHttpReply {
    let sides: &[&str] = if side == "any" {
        &["member", "org"]
    } else {
        &[side]
    };
    let key = sides
        .iter()
        .copied()
        .filter(|&side| {
            !(state.member_key_needs_attention && provider == "anthropic" && side == "member")
        })
        .find_map(|side| {
            state
                .coding_agent_keys
                .get(&(provider, side))
                .map(|&(id, generation)| (side, id, generation))
        });
    if let Some((side, id, generation)) = key {
        return source_response(
            "200 OK",
            json!({
                "schemaVersion": 2,
                "provider": provider,
                "side": side,
                "issuerId": id,
                "generation": generation,
                "accessToken": coding_agent_key_material(provider, generation),
                "expiresAt": wire_time(time::Duration::hours(1)),
                "refreshAfterSeconds": 600,
            }),
        )
        .into();
    }
    source_response(
        "409 Conflict",
        json!({"schemaVersion": 1, "reason": "unauthorized"}),
    )
    .into()
}

fn coding_agent_key_material(provider: &str, generation: u64) -> String {
    format!("synthetic-tree-{provider}-key-{generation}")
}

fn provider(id: &str, token: &str, token_file: &str) -> Value {
    json!({"provider": id, "environment": {"token": token, "tokenFile": token_file}})
}

fn github_token(generation: u64) -> String {
    format!("synthetic-tree-github-token-{generation}")
}

fn grant() -> GithubReply {
    GithubReply::Issued {
        issuer: GRANT_ID,
        generation: 1,
        refresh_after_seconds: 600,
    }
}

fn codex_material(generation: u64) -> String {
    json!({"auth_mode": "chatgpt", "tokens": {"access_token": format!("tree-codex-token-{generation}")}}).to_string()
}

fn ok(body: &Value) -> RunnerHttpReply {
    private_json_answer(body).into()
}

struct Witnesses {
    directory: tempfile::TempDir,
}

impl Witnesses {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        // Credential setup must never launch the suite operator's coding agents.
        for program in ["codex", "claude"] {
            let path = directory.path().join(program);
            fs::write(&path, "#!/bin/sh\nexit 127\n").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
}

fn observer(target: &str, names: &[&str], block: bool) -> Value {
    let mut script = format!("env > \"${target}\"");
    let mut passthrough = names.to_vec();
    passthrough.push(target);
    if block {
        script.push_str("\nprintf '%s\\n' \"$$\" > \"$TREE_CREDENTIAL_PID\"\nread -r release < \"$TREE_CREDENTIAL_GATE\"");
        passthrough.extend(["TREE_CREDENTIAL_PID", "TREE_CREDENTIAL_GATE"]);
    }
    json!({
        "schemaVersion": 1,
        "environmentPassthrough": passthrough,
        "steps": {
            "observe": {
                "kind": "cmd",
                "command": {"argv": ["sh", "-ec", script]}
            }
        }
    })
}

async fn records(documents: &[(&str, Value)]) -> RunRecordStore {
    let documents: Vec<_> = documents
        .iter()
        .map(|(path, document)| (*path, document.to_string()))
        .collect();
    let files: Vec<_> = documents
        .iter()
        .map(|(path, document)| TreeFile {
            path,
            bytes: document.as_bytes(),
            executable: false,
        })
        .collect();
    RunRecordStore::start(&files).await
}

async fn approval_tree(names: &[&str], block: bool) -> RunRecordStore {
    observed_approval_tree(names, block, |_| {}).await
}

async fn observed_approval_tree(
    names: &[&str],
    block: bool,
    configure: impl FnOnce(&mut Value),
) -> RunRecordStore {
    let mut root = approval_root(names, block);
    configure(&mut root);
    records(&[
        (ROOT, root),
        (BEFORE, observer("TREE_CREDENTIAL_BEFORE", names, false)),
        (AFTER, observer("TREE_CREDENTIAL_AFTER", names, block)),
    ])
    .await
}

fn approval_root(names: &[&str], block: bool) -> Value {
    let mut passthrough = names.to_vec();
    passthrough.extend(["TREE_CREDENTIAL_BEFORE", "TREE_CREDENTIAL_AFTER"]);
    if block {
        passthrough.extend(["TREE_CREDENTIAL_PID", "TREE_CREDENTIAL_GATE"]);
    }
    json!({
        "schemaVersion": 1,
        "name": "credentialApproval",
        "environmentPassthrough": passthrough,
        "outcomes": ["done", "failed"],
        "steps": {
            "admit": {
                "kind": "workflow", "workflow": BEFORE,
                "on": {"succeeded": {"wait": "approval", "then": "resume", "onHandBack": "admit"}, "failed": "exit.failed"}
            },
            "resume": {
                "kind": "workflow", "workflow": AFTER,
                "on": {"succeeded": "exit.done", "failed": "exit.failed"}
            }
        }
    })
}

async fn connect(
    records: &RunRecordStore,
    cloud: &Cloud,
    witnesses: &Witnesses,
    welcome_mode: Option<&'static str>,
    environment: &[(&str, &str)],
) -> AssignmentSession {
    let routes = records.routes();
    let cloud = cloud.clone();
    AssignmentSession::connect_welcoming(
        None,
        None,
        move |route, request| routes(route, request).or_else(|| cloud.answer(route, request)),
        |runner| {
            clear_service_credentials(runner);
            for name in [
                "OPENAI_API_KEY",
                BEDROCK_SELECTOR,
                "CLAUDE_CODE_USE_MANTLE",
                "CLAUDE_CODE_USE_VERTEX",
                "CLAUDE_CODE_USE_FOUNDRY",
                "AWS_REGION",
                "AWS_BEARER_TOKEN_BEDROCK",
                "ANTHROPIC_FOUNDRY_API_KEY",
            ] {
                runner.env_remove(name);
            }
            runner.env(
                "PATH",
                fixture_path_with_host_tools(&[witnesses.directory.path()]),
            );
            runner.envs([
                ("TREE_CREDENTIAL_BEFORE", witnesses.path("before")),
                ("TREE_CREDENTIAL_AFTER", witnesses.path("after")),
                ("TREE_CREDENTIAL_RELEASE", witnesses.path("release")),
                ("TREE_CREDENTIAL_PID", witnesses.path("pid")),
                ("TREE_CREDENTIAL_GATE", witnesses.path("gate")),
            ]);
            runner.envs(environment.iter().copied());
        },
        RunnerWelcome {
            credential_mode: welcome_mode,
            ..RunnerWelcome::default()
        },
    )
    .await
}

async fn wait_for_approval(session: &mut AssignmentSession, offer: &Value) -> Value {
    let progress = session
        .expect_matching(offer, "tree_progress", |frame| {
            frame["payload"]["state"] == "waiting"
        })
        .await;
    let wait = &progress["payload"]["wait"];
    assert_eq!(wait["kind"], "approval", "{progress}");
    json!({"kind": "approval", "since": wait["since"]})
}

async fn approve(session: &mut AssignmentSession, offer: &Value, wait: &Value, number: u64) {
    session
        .socket
        .send_frame(&effect(
            offer,
            "run_control",
            number,
            json!({
                "controlId": format!("rct_{number:026}"),
                "control": {"kind": "approve", "wait": wait}
            }),
        ))
        .await;
}

async fn sync(session: &AssignmentSession) -> Output {
    let config = session.config_path().to_owned();
    tokio::task::spawn_blocking(move || run(&["runner", "sync", "--json", "--config", &config]))
        .await
        .unwrap()
}

async fn assert_synced(session: &AssignmentSession) -> Value {
    let synced = sync(session).await;
    assert_eq!(synced.status.code(), Some(0), "{synced:?}");
    let answer: Value = serde_json::from_slice(&synced.stdout).unwrap();
    assert_eq!(answer["outcome"], "synced", "{answer}");
    answer
}

fn auth_path(session: &AssignmentSession) -> PathBuf {
    session
        .state_directory()
        .join(".runner-agent-login/codex/auth.json")
}

fn make_gate(path: &Path) {
    nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU).unwrap();
}

#[tokio::test]
async fn sync_is_busy_and_does_not_ask_cloud_during_a_resumed_step() {
    let witnesses = Witnesses::new();
    let gate = witnesses.path("gate");
    make_gate(&gate);
    let records = approval_tree(&[], true).await;
    let offer = records.offer_without_source(ROOT);
    let cloud = Cloud::default();
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    session.start(&offer).await;
    let wait = wait_for_approval(&mut session, &offer).await;

    cloud.codex(1);
    assert_synced(&session).await;
    assert_eq!(
        fs::read_to_string(auth_path(&session)).unwrap(),
        codex_material(1)
    );

    let before = cloud.requests(STATUS).len();
    approve(&mut session, &offer, &wait, 10).await;
    // The shell, rather than a polled progress observation, witnesses the resumed command.
    let pid_path = witnesses.path("pid");
    let pid = tokio::task::spawn_blocking(move || wait_for_step_pid(&pid_path))
        .await
        .unwrap();
    let before_sync = test_kill_process(pid);
    let busy = sync(&session).await;
    let after_sync = test_kill_process(pid);
    release_step_gate(&gate);

    assert!(before_sync.is_ok(), "{before_sync:?}");
    assert!(after_sync.is_ok(), "{after_sync:?}");
    assert_eq!(busy.status.code(), Some(4), "{busy:?}");
    assert!(busy.stdout.is_empty(), "{busy:?}");
    assert!(
        String::from_utf8_lossy(&busy.stderr).contains("runner_busy"),
        "{busy:?}"
    );
    assert_eq!(cloud.requests(STATUS).len(), before);
    finish_approval(&mut session, &offer).await;
}

async fn finish_approval(session: &mut AssignmentSession, offer: &Value) -> Value {
    let finished = session.finish_tree(offer, "succeeded").await;
    assert_eq!(finished["payload"]["chosenOutcome"], "done", "{finished}");
    finished
}

fn environment(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

fn offer_in_mode(mut offer: Value, mode: Option<&str>) -> Value {
    if let Some(mode) = mode {
        offer["payload"]["credentialMode"] = mode.into();
    }
    offer
}

async fn observed_tree(names: &[&str], configure: impl FnOnce(&mut Value)) -> RunRecordStore {
    let mut root = observer("TREE_CREDENTIAL_BEFORE", names, false);
    root["name"] = "observeCredentials".into();
    configure(&mut root);
    records(&[(ROOT, root)]).await
}

#[tokio::test]
async fn an_unset_offer_prefers_issued_github_and_keeps_service_gitlab_on_refusal() {
    let cloud = Cloud::with_github(grant());
    cloud.0.lock().unwrap().oauth_providers.push(provider(
        "gitlab.com",
        "GITLAB_TOKEN",
        "GITLAB_TOKEN_FILE",
    ));
    let names = [
        "GH_TOKEN",
        "GH_TOKEN_FILE",
        "GITLAB_TOKEN",
        "GITLAB_TOKEN_FILE",
    ];
    let records = approval_tree(&names, false).await;
    let offer = records.offer_without_source(ROOT);
    let witnesses = Witnesses::new();
    let mut session = connect(
        &records,
        &cloud,
        &witnesses,
        None,
        &[
            ("GH_TOKEN", "host-github"),
            ("GH_TOKEN_FILE", "/host/github-token-file"),
            ("GITLAB_TOKEN", "host-gitlab"),
            ("GITLAB_TOKEN_FILE", "/host/token-file"),
        ],
    )
    .await;
    session.start(&offer).await;
    let wait = wait_for_approval(&mut session, &offer).await;

    let before = environment(&witnesses.path("before"));
    assert_eq!(before["GH_TOKEN"], github_token(1));
    assert_eq!(
        fs::read_to_string(&before["GH_TOKEN_FILE"]).unwrap(),
        github_token(1)
    );
    assert_eq!(before["GITLAB_TOKEN"], "host-gitlab");
    assert_eq!(before["GITLAB_TOKEN_FILE"], "/host/token-file");

    approve(&mut session, &offer, &wait, 10).await;
    finish_approval(&mut session, &offer).await;
    let after = environment(&witnesses.path("after"));
    for name in names {
        assert_eq!(after[name], before[name], "{name}");
    }
    let tokens = cloud.requests(ACCESS_TOKEN);
    assert!(
        tokens.iter().all(|request| request["side"] == "any"),
        "{tokens:?}"
    );
    assert!(
        tokens.iter().any(|request| request["provider"] == "github"),
        "{tokens:?}"
    );
    assert!(
        tokens
            .iter()
            .any(|request| request["provider"] == "gitlab.com"),
        "{tokens:?}"
    );
    assert!(cloud.requests(PROVIDERS).is_empty());
}

#[tokio::test]
async fn cloud_strips_service_values_and_unset_uses_them_as_fallback() {
    let service: Vec<_> = SERVICE_BLOCKED
        .iter()
        .chain(MERGIFY_NAMES)
        .copied()
        .chain([("OTHER_NAME", "host-other-value")])
        .collect();
    let names: Vec<_> = service
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| *name != "GITHUB_TOKEN")
        .collect();
    // The declared integration lets the tree inspect the sanitized environment even when
    // some of the variables it forwards have no matching Cloud credential.
    let records = observed_approval_tree(&names, false, |root| {
        root["requires"]["integrations"] = json!({"github": {}})
    })
    .await;
    for mode in [Some("cloud"), None] {
        let cloud = Cloud::with_github(grant());
        cloud.0.lock().unwrap().providers.push(provider(
            "mergify",
            MERGIFY_NAMES[0].0,
            MERGIFY_NAMES[1].0,
        ));
        let witnesses = Witnesses::new();
        let home = witnesses.path("host-home");
        fs::create_dir(&home).unwrap();
        let environment_to_offer: Vec<_> = service
            .iter()
            .copied()
            .chain([("HOME", home.to_str().unwrap())])
            .collect();
        let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
        let mut session = connect(&records, &cloud, &witnesses, mode, &environment_to_offer).await;
        session.start(&offer).await;
        let wait = wait_for_approval(&mut session, &offer).await;
        approve(&mut session, &offer, &wait, 10).await;
        finish_approval(&mut session, &offer).await;

        let env = environment(&witnesses.path("before"));
        let resumed = environment(&witnesses.path("after"));
        for name in names.iter().copied().chain(["HOME", "GITHUB_TOKEN"]) {
            assert_eq!(resumed.get(name), env.get(name), "{mode:?} {name}");
        }
        assert_eq!(env["HOME"], home.to_str().unwrap(), "{mode:?}");
        assert_eq!(env["OTHER_NAME"], "host-other-value", "{mode:?}");
        assert!(!env.contains_key("GITHUB_TOKEN"), "{mode:?}");
        assert_eq!(env["GH_TOKEN"], github_token(1));
        assert_ne!(env["GH_TOKEN_FILE"], "/host/gh-token");
        if mode.is_none() {
            assert!(cloud.requests(PROVIDERS).is_empty());
            // The host's API key is the step's one Claude Code credential, so its sign-in
            // token stays with the host.
            assert!(!env.contains_key("CLAUDE_CODE_OAUTH_TOKEN"));
            for &(name, value) in SERVICE_BLOCKED.iter().chain(MERGIFY_NAMES) {
                if !matches!(name, "GITHUB_TOKEN" | "CLAUDE_CODE_OAUTH_TOKEN")
                    && !GITHUB_NAMES.contains(&name)
                {
                    assert_eq!(env.get(name).map(String::as_str), Some(value), "{name}");
                }
            }
            continue;
        }
        assert!(!cloud.requests(PROVIDERS).is_empty());
        for &(name, _) in SERVICE_BLOCKED.iter().chain(MERGIFY_NAMES) {
            if !GITHUB_NAMES.contains(&name) {
                assert!(!env.contains_key(name), "{name}");
            }
        }
    }
}

#[tokio::test]
async fn cloud_uses_an_organization_github_token_and_reports_its_source() {
    let records = approval_tree(GITHUB_NAMES, false).await;
    let cloud = Cloud::with_github(GithubReply::Issued {
        issuer: AUTHORIZATION_ID,
        generation: 1,
        refresh_after_seconds: 600,
    });
    let witnesses = Witnesses::new();
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let mut session = connect(
        &records,
        &cloud,
        &witnesses,
        Some("cloud"),
        &[("GH_TOKEN", "host-gh-token")],
    )
    .await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    let accepted = session.expect(&offer, "assignment_accepted").await;
    session.authorize_start(&offer, 2).await;
    let wait = wait_for_approval(&mut session, &offer).await;

    assert_eq!(
        environment(&witnesses.path("before"))["GH_TOKEN"],
        github_token(1)
    );
    let reports = tokio::task::spawn_blocking({
        let cloud = cloud.clone();
        move || {
            poll_until(
                "GitHub's credential pick",
                || cloud.requests(SOURCES),
                |reports| !reports.is_empty(),
            )
        }
    })
    .await
    .unwrap();
    let [report] = reports.as_slice() else {
        panic!("expected one credential-sources report: {reports:?}")
    };
    assert_eq!(
        report,
        &json!({
            "schemaVersion": 2,
            "bootId": accepted["bootId"],
            "assignmentId": offer["payload"]["assignmentId"],
            "picks": [{
                "workflowPath": BEFORE, "integration": "github", "requirement": "any",
                "ordinal": 0, "step": null, "source": "org_integration",
                "authorizationId": AUTHORIZATION_ID, "reason": null,
            }],
        })
    );
    let sides: Vec<_> = cloud
        .requests(ACCESS_TOKEN)
        .into_iter()
        .map(|request| request["side"].clone())
        .collect();
    assert_eq!(sides, ["any", "member"]);
    approve(&mut session, &offer, &wait, 10).await;
    finish_approval(&mut session, &offer).await;
}

async fn step_github_tree() -> RunRecordStore {
    let root = json!({
        "schemaVersion": 1,
        "name": "stepCredentials",
        "requires": {"integrations": {"github": {}}},
        "environmentPassthrough": [
            "TREE_CREDENTIAL_BEFORE", "TREE_CREDENTIAL_AFTER", "TREE_CREDENTIAL_RELEASE",
            "TREE_CREDENTIAL_PID", "TREE_CREDENTIAL_GATE"
        ],
        "outcomes": ["done", "failed"],
        "steps": {
            "first": {
                "kind": "workflow", "workflow": "build.yaml",
                "on": {
                    "succeeded": {"wait": "approval", "then": "release", "onHandBack": "first"},
                    "failed": "exit.failed"
                }
            },
            "release": {
                "kind": "workflow", "workflow": "release.yaml",
                "on": {"succeeded": "second", "failed": "exit.failed"}
            },
            "second": {
                "kind": "workflow", "workflow": "build.yaml",
                "on": {"succeeded": "exit.done", "failed": "exit.failed"}
            }
        }
    });
    let build = json!({
        "schemaVersion": 1,
        "environmentPassthrough": [
            "TREE_CREDENTIAL_BEFORE", "TREE_CREDENTIAL_AFTER", "TREE_CREDENTIAL_PID",
            "TREE_CREDENTIAL_GATE"
        ],
        "steps": {
            "write": {
                "kind": "cmd",
                "command": {"argv": ["sh", "-ec", r#"
                    if test -f "$TREE_CREDENTIAL_BEFORE"; then
                        env > "$TREE_CREDENTIAL_AFTER"
                        cat "$GH_TOKEN_FILE" > "$TREE_CREDENTIAL_AFTER.token"
                        printf '%s\n' "$$" > "$TREE_CREDENTIAL_PID"
                        read -r release < "$TREE_CREDENTIAL_GATE"
                    else
                        env > "$TREE_CREDENTIAL_BEFORE"
                        cat "$GH_TOKEN_FILE" > "$TREE_CREDENTIAL_BEFORE.token"
                    fi
                "#]}
            }
        }
    });
    let release = json!({
        "schemaVersion": 1,
        "requires": {"integrations": {"github": {"as": "org"}}},
        "environmentPassthrough": ["TREE_CREDENTIAL_RELEASE"],
        "steps": {
            "publish": {
                "kind": "cmd",
                "command": {"argv": ["sh", "-ec", r#"
                    env > "$TREE_CREDENTIAL_RELEASE"
                    cat "$GH_TOKEN_FILE" > "$TREE_CREDENTIAL_RELEASE.token"
                "#]}
            }
        }
    });
    records(&[
        (ROOT, root),
        ("build.yaml", build),
        ("release.yaml", release),
    ])
    .await
}

fn step_token_path(session: &AssignmentSession, offer: &Value, name: &str) -> PathBuf {
    session
        .state_directory()
        .join(".runner-agent-login/assignments")
        .join(offer["payload"]["assignmentId"].as_str().unwrap())
        .join("step-credentials")
        .join(name)
}

fn witnessed_github_token(witness: &Path, generation: u64) -> PathBuf {
    let env = environment(witness);
    assert_eq!(env["GH_TOKEN"], github_token(generation), "{witness:?}");
    assert_eq!(
        fs::read_to_string(witness.with_extension("token")).unwrap(),
        github_token(generation),
        "{witness:?}"
    );
    assert!(
        env.keys().all(|name| !name.starts_with("USEFUL_INTERNAL_")),
        "{witness:?} contains runner-internal environment names"
    );
    PathBuf::from(&env["GH_TOKEN_FILE"])
}

async fn wait_for_picks(cloud: &Cloud, offer: &Value, count: usize) -> Value {
    let cloud = cloud.clone();
    let assignment = offer["payload"]["assignmentId"].clone();
    let report = tokio::task::spawn_blocking(move || {
        poll_until(
            "the runner's credential picks",
            || {
                cloud
                    .requests(SOURCES)
                    .into_iter()
                    .rfind(|report| report["assignmentId"] == assignment)
            },
            |report| {
                report.as_ref().is_some_and(|report| {
                    report["picks"]
                        .as_array()
                        .is_some_and(|picks| picks.len() >= count)
                })
            },
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(report["schemaVersion"], 2);
    report
}

async fn wait_for_credential_step(witnesses: &Witnesses) {
    let pid_path = witnesses.path("pid");
    tokio::task::spawn_blocking(move || wait_for_step_pid(&pid_path))
        .await
        .unwrap();
}

struct CodingAgentStep {
    session: AssignmentSession,
    _records: RunRecordStore,
    witnesses: Witnesses,
    offer: Value,
    boot_id: Value,
}

impl CodingAgentStep {
    async fn start(
        cloud: &Cloud,
        requirement: Option<(&str, &str)>,
        names: &[&str],
        mode: Option<&'static str>,
        service: &[(&str, &str)],
    ) -> Self {
        let mut step = Self::connect(cloud, requirement, names, mode, service).await;
        step.accept().await;
        step.run().await;
        step
    }

    async fn connect(
        cloud: &Cloud,
        requirement: Option<(&str, &str)>,
        names: &[&str],
        mode: Option<&'static str>,
        service: &[(&str, &str)],
    ) -> Self {
        let mut root = observer("TREE_CREDENTIAL_BEFORE", names, true);
        root["name"] = "observeAgentCredentials".into();
        if let Some((agent, side)) = requirement {
            root["requires"]["integrations"][agent] = json!({"as": side});
        }
        let records = records(&[(ROOT, root)]).await;
        let witnesses = Witnesses::new();
        make_gate(&witnesses.path("gate"));
        let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
        let session = connect(&records, cloud, &witnesses, mode, service).await;
        let with_sign_in = cloud.0.lock().unwrap().claude_code_sign_in;
        if with_sign_in {
            assert_synced(&session).await;
            let token = session
                .state_directory()
                .join(".runner-agent-login/claude-code.token");
            assert_eq!(fs::read_to_string(token).unwrap(), CLAUDE_CODE_TOKEN);
        }
        let boot_id = session.hello["bootId"].clone();
        Self {
            session,
            _records: records,
            witnesses,
            offer,
            boot_id,
        }
    }

    async fn accept(&mut self) {
        self.session
            .offer_and_prepare(&self.offer, time::Duration::minutes(15))
            .await;
        let accepted = self
            .session
            .expect(&self.offer, "assignment_accepted")
            .await;
        assert_eq!(accepted["bootId"], self.boot_id);
    }

    async fn run(&mut self) {
        self.session.authorize_start(&self.offer, 2).await;
        wait_for_credential_step(&self.witnesses).await;
    }

    fn environment(&self) -> BTreeMap<String, String> {
        environment(&self.witnesses.path("before"))
    }

    fn assert_requests(&self, cloud: &Cloud, provider: &str, sides: &[&str]) {
        let expected: Vec<_> = sides
            .iter()
            .map(|side| {
                json!({
                    "schemaVersion": 2,
                    "bootId": self.boot_id,
                    "assignmentId": self.offer["payload"]["assignmentId"],
                    "provider": provider,
                    "side": side,
                })
            })
            .collect();
        assert_eq!(cloud.requests(ACCESS_TOKEN), expected);
    }

    async fn assert_pick(
        &self,
        cloud: &Cloud,
        agent: &str,
        side: &str,
        source: &str,
        credential: Option<&str>,
    ) {
        let mut pick = json!({
            "workflowPath": ROOT, "integration": agent, "requirement": side,
            "ordinal": 0, "step": null, "source": source, "reason": null,
        });
        if let Some(id) = credential {
            pick["credentialId"] = id.into();
        }
        assert_eq!(
            wait_for_picks(cloud, &self.offer, 1).await,
            json!({
                "schemaVersion": 2,
                "bootId": self.boot_id,
                "assignmentId": self.offer["payload"]["assignmentId"],
                "picks": [pick],
            }),
        );
    }

    async fn finish(mut self) -> AssignmentSession {
        release_step_gate(&self.witnesses.path("gate"));
        self.session.finish_tree(&self.offer, "succeeded").await;
        self.session
    }
}

fn assert_step_variables(
    env: &BTreeMap<String, String>,
    names: &[&str],
    expected: &[(&str, &str)],
) {
    for name in names {
        assert_eq!(
            env.get(*name).map(String::as_str),
            expected
                .iter()
                .find_map(|(key, value)| (key == name).then_some(*value)),
            "{name}",
        );
    }
}

const CLAUDE_VARIABLES: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_API_KEY_FILE",
    "CLAUDE_CODE_OAUTH_TOKEN",
    BEDROCK_SELECTOR,
    "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "AWS_REGION",
    "AWS_BEARER_TOKEN_BEDROCK",
    "ANTHROPIC_FOUNDRY_API_KEY",
];

#[derive(Clone, Copy)]
enum ClaudeKeyFailure {
    Unauthorized,
    UsageLimit,
}

impl ClaudeKeyFailure {
    fn stand_in(self) -> ClaudeCodeStandIn {
        let mut script = ClaudeCodeScript::response();
        let (init, _) = script.frames.split_once('\n').unwrap();
        let (reason, status, rate_limit) = match self {
            Self::Unauthorized => ("unauthorized", 401, String::new()),
            Self::UsageLimit => (
                "usage_limit_exceeded",
                429,
                format!(
                    "{}\n",
                    json!({
                        "type": "rate_limit_event",
                        "rate_limit_info": {
                            "status": "rejected", "rateLimitType": "seven_day",
                            "resetsAt": 1_761_336_000,
                        },
                    })
                ),
            ),
        };
        script.frames = format!(
            "{init}\n{rate_limit}{}\n",
            json!({
                "type": "result", "subtype": "error_during_execution", "is_error": true,
                "terminal_reason": reason, "api_error_status": status, "session_id": "$CLAUDE_SESSION",
            }),
        );
        script.exit_code = 1;
        ClaudeCodeStandIn::new(&script)
    }

    fn expected_report(self, boot: &Value, offer: &Value) -> Value {
        let mut expected: Value = serde_json::from_str(include_str!(
            "../fixtures/runner-credential-token-failure/v1/request.json"
        ))
        .unwrap();
        expected["bootId"] = boot.clone();
        expected["assignmentId"] = offer["payload"]["assignmentId"].clone();
        expected["tokenId"] = MEMBER_AGENT_KEY.into();
        if matches!(self, Self::UsageLimit) {
            expected["outcome"] = "exhausted".into();
            expected["resetsAt"] = "2025-10-24T20:00:00Z".into();
        }
        expected
    }
}

async fn observe_coding_agent_token_failure(
    failure: ClaudeKeyFailure,
    reply: TokenFailureReply,
    integration: &str,
) {
    let provider = match integration {
        "claude_code" => "anthropic",
        "codex" => "openai",
        _ => panic!("unexpected integration {integration}"),
    };
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().token_failure_reply = reply;
    cloud.coding_agent_key(provider, "member", MEMBER_AGENT_KEY, 3);
    cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);

    let claude = failure.stand_in();
    let witnesses = Witnesses::new();
    fs::copy(
        claude.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();
    let gate = witnesses.path("gate");
    make_gate(&gate);

    // Resolve the next step from the same workflow and assignment while the failure's
    // issued key is still held, through a finalizer that runs after the failed agent.
    let mut workflow = observer("TREE_CREDENTIAL_AFTER", &[], true);
    workflow["name"] = "observeTokenFailure".into();
    let observe = workflow["steps"]["observe"].take();
    workflow["requires"]["integrations"][integration] = json!({"as": "any"});
    workflow["agentProfiles"]["claude"]["harness"] = json!({
        "kind": "claude_code", "config": {"model": "fixture/claude", "effort": "xhigh"}
    });
    workflow["steps"] = json!({"invoke": {
        "kind": "agent",
        "agent": {
            "profile": "claude", "systemPrompt": "system.md",
            "message": {"text": [{"file": "system.md"}]}
        }
    }});
    workflow["finalizers"] = json!({"observe": observe});
    let document = workflow.to_string();
    let records = RunRecordStore::start(&[
        TreeFile {
            path: ROOT,
            bytes: document.as_bytes(),
            executable: false,
        },
        TreeFile {
            path: "system.md",
            bytes: b"Exercise the fixture harness.",
            executable: false,
        },
    ])
    .await;
    let mode = Some("cloud");
    let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
    let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    let accepted = session.expect(&offer, "assignment_accepted").await;
    session.authorize_start(&offer, 2).await;
    wait_for_credential_step(&witnesses).await;

    let launch = only_recorded_launch(claude.launches());
    let initial = |name| {
        launch
            .process
            .environment
            .iter()
            .find(|(key, _)| key == name)
            .and_then(|(_, value)| value.to_str())
    };
    let after = environment(&witnesses.path("after"));
    let matched = integration == "claude_code";
    let recorded = matched && matches!(reply, TokenFailureReply::Recorded);
    if matched {
        let member_key = coding_agent_key_material(provider, 3);
        let next_key = coding_agent_key_material(provider, if recorded { 2 } else { 3 });
        assert_eq!(initial("ANTHROPIC_API_KEY"), Some(member_key.as_str()));
        assert_eq!(after["ANTHROPIC_API_KEY"], next_key);
        assert_eq!(
            cloud.requests(TOKEN_FAILURE),
            [failure.expected_report(&accepted["bootId"], &offer)],
        );
    } else {
        assert_eq!(initial("ANTHROPIC_API_KEY"), None);
        let home = Path::new(initial("CODEX_HOME").unwrap());
        let key: Value =
            serde_json::from_slice(&fs::read(home.join("auth.json")).unwrap()).unwrap();
        assert_eq!(
            key,
            json!({"OPENAI_API_KEY": coding_agent_key_material(provider, 3)})
        );
        assert!(cloud.requests(TOKEN_FAILURE).is_empty());
    }

    let mut picks = vec![json!({
        "workflowPath": ROOT, "integration": integration, "requirement": "any",
        "ordinal": 0, "step": null, "source": "token", "credentialId": MEMBER_AGENT_KEY,
        "reason": null,
    })];
    if recorded {
        picks.push(json!({
            "workflowPath": ROOT, "integration": integration, "requirement": "any",
            "ordinal": 1, "step": "observe", "source": "token", "credentialId": ORG_AGENT_KEY,
            "reason": "needs_attention",
        }));
    }
    assert_eq!(
        wait_for_picks(&cloud, &offer, picks.len()).await["picks"],
        json!(picks)
    );
    let access = json!({
        "schemaVersion": 2, "bootId": accepted["bootId"],
        "assignmentId": offer["payload"]["assignmentId"], "provider": provider, "side": "any",
    });
    assert_eq!(cloud.requests(ACCESS_TOKEN), vec![access; picks.len()]);

    release_step_gate(&gate);
    session.finish_tree(&offer, "failed").await;
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());
    let log = fs::read(session.log_path()).unwrap();
    let records: Vec<_> = complete_records(&log)
        .filter(|record| record["event.name"] == "runner.credential_token_failure")
        .collect();
    if matched && matches!(reply, TokenFailureReply::Unavailable) {
        let [record] = records.as_slice() else {
            panic!("expected one classified failure record: {records:?}");
        };
        assert_eq!(record["um.assignment.id"], offer["payload"]["assignmentId"]);
        assert_eq!(record["error.type"], "http_status");
        assert_eq!(record["um.outcome"], "failure");
        assert!(!record.to_string().contains(MEMBER_AGENT_KEY));
    } else {
        assert!(records.is_empty(), "{records:?}");
    }
}

#[tokio::test]
async fn coding_agent_token_failure_reported_unauthorized_uses_the_org_key() {
    observe_coding_agent_token_failure(
        ClaudeKeyFailure::Unauthorized,
        TokenFailureReply::Recorded,
        "claude_code",
    )
    .await;
}

#[tokio::test]
async fn coding_agent_token_failure_reported_usage_limit_carries_the_reset_and_uses_the_org_key() {
    observe_coding_agent_token_failure(
        ClaudeKeyFailure::UsageLimit,
        TokenFailureReply::Recorded,
        "claude_code",
    )
    .await;
}

#[tokio::test]
async fn coding_agent_token_failure_is_not_reported_for_another_providers_key() {
    observe_coding_agent_token_failure(
        ClaudeKeyFailure::Unauthorized,
        TokenFailureReply::Recorded,
        "codex",
    )
    .await;
}

#[tokio::test]
async fn coding_agent_token_failure_unrecorded_reports_keep_the_member_key() {
    for reply in [TokenFailureReply::Refused, TokenFailureReply::Unavailable] {
        observe_coding_agent_token_failure(ClaudeKeyFailure::Unauthorized, reply, "claude_code")
            .await;
    }
}

#[tokio::test]
async fn coding_agent_credentials_member_sign_in_wins_over_the_forwarded_bedrock_declaration_selector()
 {
    for side in ["any", "member", "org"] {
        let cloud = Cloud::default();
        cloud.claude_code_sign_in();
        cloud.declare_bedrock();
        cloud.coding_agent_key("anthropic", "member", MEMBER_AGENT_KEY, 1);
        cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
        let step = CodingAgentStep::start(
            &cloud,
            Some(("claude_code", side)),
            &[BEDROCK_SELECTOR, "AWS_REGION"],
            None,
            &[
                ("ANTHROPIC_API_KEY", "launching-anthropic-key"),
                (BEDROCK_SELECTOR, "1"),
                ("AWS_REGION", "us-west-2"),
            ],
        )
        .await;
        let org_key = coding_agent_key_material("anthropic", 2);
        let (credential, source, id, sides) = if side == "org" {
            (
                ("ANTHROPIC_API_KEY", org_key.as_str()),
                "token",
                ORG_AGENT_KEY,
                ["org"].as_slice(),
            )
        } else {
            (
                ("CLAUDE_CODE_OAUTH_TOKEN", CLAUDE_CODE_TOKEN),
                "credential",
                CLAUDE_CODE_LOGIN_ID,
                [].as_slice(),
            )
        };
        assert_step_variables(
            &step.environment(),
            CLAUDE_VARIABLES,
            &[credential, ("AWS_REGION", "us-west-2")],
        );
        step.assert_pick(&cloud, "claude_code", side, source, Some(id))
            .await;
        step.assert_requests(&cloud, "anthropic", sides);
        step.finish().await;
    }
}

#[tokio::test]
async fn coding_agent_credentials_any_prefers_the_member_key_then_uses_the_org_key() {
    for (member_available, expected_id, generation) in
        [(true, MEMBER_AGENT_KEY, 1), (false, ORG_AGENT_KEY, 2)]
    {
        let cloud = Cloud::default();
        if member_available {
            cloud.coding_agent_key("anthropic", "member", MEMBER_AGENT_KEY, 1);
        }
        cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
        let step = CodingAgentStep::start(
            &cloud,
            Some(("claude_code", "any")),
            &[],
            Some("cloud"),
            &[("CLAUDE_CODE_OAUTH_TOKEN", "host-sign-in")],
        )
        .await;
        assert_step_variables(
            &step.environment(),
            CLAUDE_VARIABLES,
            &[(
                "ANTHROPIC_API_KEY",
                &coding_agent_key_material("anthropic", generation),
            )],
        );
        step.assert_pick(&cloud, "claude_code", "any", "token", Some(expected_id))
            .await;
        step.assert_requests(&cloud, "anthropic", &["any"]);
        step.finish().await;
    }
}

#[tokio::test]
async fn coding_agent_credentials_unnamed_falls_back_to_host_and_cloud_isolates_it() {
    let cases = [
        (
            [
                ("ANTHROPIC_API_KEY", "host-key"),
                ("CLAUDE_CODE_OAUTH_TOKEN", "host-sign-in"),
            ]
            .as_slice(),
            ("ANTHROPIC_API_KEY", "host-key"),
        ),
        (
            [
                ("ANTHROPIC_API_KEY", ""),
                ("CLAUDE_CODE_OAUTH_TOKEN", "host-sign-in"),
            ]
            .as_slice(),
            ("CLAUDE_CODE_OAUTH_TOKEN", "host-sign-in"),
        ),
        (&[], (BEDROCK_SELECTOR, "1")),
    ];
    for (service, fallback) in cases {
        let service: Vec<_> = service
            .iter()
            .copied()
            .chain([(BEDROCK_SELECTOR, "1")])
            .collect();
        for mode in [None, Some("cloud")] {
            let cloud = Cloud::default();
            let step = CodingAgentStep::start(
                &cloud,
                Some(("claude_code", "any")),
                &[BEDROCK_SELECTOR],
                mode,
                &service,
            )
            .await;
            let expected = mode.is_none().then_some(fallback);
            assert_step_variables(&step.environment(), CLAUDE_VARIABLES, expected.as_slice());
            let source = if mode.is_none() { "host" } else { "none" };
            step.assert_pick(&cloud, "claude_code", "any", source, None)
                .await;
            step.assert_requests(&cloud, "anthropic", &["any"]);
            step.finish().await;
        }
    }
}

#[tokio::test]
async fn coding_agent_credentials_forwarding_only_the_anthropic_key_never_offers_a_sign_in() {
    for host_key in [None, Some(("ANTHROPIC_API_KEY", "host-key"))] {
        let cloud = Cloud::default();
        cloud.claude_code_sign_in();
        cloud.coding_agent_key("anthropic", "member", MEMBER_AGENT_KEY, 1);
        let step = CodingAgentStep::start(
            &cloud,
            None,
            &["ANTHROPIC_API_KEY"],
            None,
            host_key.as_slice(),
        )
        .await;
        assert_step_variables(&step.environment(), CLAUDE_VARIABLES, host_key.as_slice());
        let source = if host_key.is_some() { "host" } else { "none" };
        step.assert_pick(&cloud, "claude_code", "any", source, None)
            .await;
        step.assert_requests(&cloud, "anthropic", &[]);
        step.finish().await;
    }
}

#[tokio::test]
async fn coding_agent_credentials_only_declared_claude_code_receives_bedrock_configuration() {
    for declared in [false, true] {
        let cloud = Cloud::default();
        cloud.declare_bedrock();
        let step = CodingAgentStep::start(
            &cloud,
            declared.then_some(("claude_code", "any")),
            &[BEDROCK_SELECTOR],
            None,
            &[(BEDROCK_SELECTOR, "1"), ("AWS_REGION", "us-west-2")],
        )
        .await;
        let mut expected = vec![(BEDROCK_SELECTOR, "1")];
        if declared {
            expected.push(("AWS_REGION", "us-west-2"));
            step.assert_pick(
                &cloud,
                "claude_code",
                "any",
                "declared_host",
                Some(BEDROCK_ID),
            )
            .await;
            step.assert_requests(&cloud, "anthropic", &["any"]);
        } else {
            step.assert_pick(&cloud, "claude_code", "any", "host", None)
                .await;
            step.assert_requests(&cloud, "anthropic", &[]);
        }
        assert_step_variables(&step.environment(), CLAUDE_VARIABLES, &expected);
        step.finish().await;
    }
}

#[tokio::test]
async fn bedrock_declaration_supplies_the_cloud_step_and_reports_the_organization_pick() {
    let cloud = Cloud::default();
    cloud.declare_bedrock();
    let step = CodingAgentStep::start(
        &cloud,
        Some(("claude_code", "any")),
        &[
            BEDROCK_SELECTOR,
            "CLAUDE_CODE_USE_VERTEX",
            "ANTHROPIC_API_KEY",
        ],
        Some("cloud"),
        &[
            (BEDROCK_SELECTOR, "1"),
            ("AWS_REGION", "us-east-1"),
            ("AWS_BEARER_TOKEN_BEDROCK", "step-bedrock-token"),
            ("CLAUDE_CODE_USE_VERTEX", "1"),
            ("ANTHROPIC_FOUNDRY_API_KEY", "service-foundry-key"),
            ("ANTHROPIC_API_KEY", "service-anthropic-key"),
            ("CLAUDE_CODE_OAUTH_TOKEN", "service-claude-sign-in"),
        ],
    )
    .await;
    assert_step_variables(
        &step.environment(),
        CLAUDE_VARIABLES,
        &[
            (BEDROCK_SELECTOR, "1"),
            ("AWS_REGION", "us-east-1"),
            ("AWS_BEARER_TOKEN_BEDROCK", "step-bedrock-token"),
        ],
    );
    step.assert_requests(&cloud, "anthropic", &["any"]);
    step.assert_pick(
        &cloud,
        "claude_code",
        "any",
        "declared_host",
        Some(BEDROCK_ID),
    )
    .await;
    step.finish().await;
}

#[tokio::test]
async fn bedrock_declaration_is_learned_at_unnamed_admission_without_native_delivery() {
    let cloud = Cloud::default();
    let mut step = CodingAgentStep::connect(
        &cloud,
        Some(("claude_code", "org")),
        &[],
        None,
        &[(BEDROCK_SELECTOR, "1"), ("AWS_REGION", "us-east-1")],
    )
    .await;
    let before = assert_synced(&step.session).await;
    assert!(before["credentials"].get("declarations").is_none());
    let status_requests = cloud.requests(STATUS);
    let declaration_requests = cloud.requests(HOST_DECLARATIONS);

    cloud.declare_bedrock();
    step.accept().await;
    assert_eq!(cloud.requests(STATUS), status_requests);
    assert!(cloud.requests(DELIVERY).is_empty());
    assert_eq!(
        &cloud.requests(HOST_DECLARATIONS)[declaration_requests.len()..],
        [json!({"schemaVersion": 1, "selected": ["bedrock"], "checks": []})]
    );
    let path = step
        .session
        .state_directory()
        .join(".runner-agent-logins.json");
    let recorded: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(
        recorded["declarations"],
        json!([{"id": BEDROCK_ID, "cloudProvider": "bedrock", "state": "found"}])
    );

    step.run().await;
    assert_step_variables(
        &step.environment(),
        CLAUDE_VARIABLES,
        &[(BEDROCK_SELECTOR, "1"), ("AWS_REGION", "us-east-1")],
    );
    step.assert_requests(&cloud, "anthropic", &["org"]);
    step.assert_pick(
        &cloud,
        "claude_code",
        "org",
        "declared_host",
        Some(BEDROCK_ID),
    )
    .await;
    step.finish().await;
}

#[tokio::test]
async fn coding_agent_credentials_org_openai_key_uses_a_private_assignment_codex_home() {
    let cloud = Cloud::default();
    cloud.coding_agent_key("openai", "org", ORG_AGENT_KEY, 1);
    let step = CodingAgentStep::start(
        &cloud,
        Some(("codex", "org")),
        &["OPENAI_API_KEY"],
        None,
        &[
            ("OPENAI_API_KEY", "host-openai-key"),
            ("CODEX_HOME", "/host/codex"),
        ],
    )
    .await;
    let env = step.environment();
    assert!(!env.contains_key("OPENAI_API_KEY"));
    let home = PathBuf::from(&env["CODEX_HOME"]);
    assert!(home.starts_with(step_token_path(&step.session, &step.offer, "")));
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let auth = home.join("auth.json");
    let config = home.join("config.toml");
    let material: Value = serde_json::from_slice(&fs::read(&auth).unwrap()).unwrap();
    assert_eq!(
        material,
        json!({"OPENAI_API_KEY": coding_agent_key_material("openai", 1)})
    );
    assert_eq!(
        fs::read_to_string(&config).unwrap().trim(),
        "cli_auth_credentials_store = \"file\""
    );
    for file in [&auth, &config] {
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
    step.assert_pick(&cloud, "codex", "org", "token", Some(ORG_AGENT_KEY))
        .await;
    step.assert_requests(&cloud, "openai", &["org"]);
    let _session = step.finish().await;
    tokio::task::spawn_blocking(move || {
        poll_until(
            "assignment Codex home to be removed",
            || home.try_exists().unwrap(),
            |exists| !exists,
        )
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn coding_agent_credentials_forwarded_openai_key_requires_no_resolved_home_and_unnamed_mode()
{
    for mode in [None, Some("cloud")] {
        let cloud = Cloud::default();
        let step = CodingAgentStep::start(
            &cloud,
            Some(("codex", "org")),
            &["OPENAI_API_KEY"],
            mode,
            &[("OPENAI_API_KEY", "host-openai-key")],
        )
        .await;
        let forwarded = mode
            .is_none()
            .then_some(("OPENAI_API_KEY", "host-openai-key"));
        assert_step_variables(
            &step.environment(),
            &["CODEX_HOME", "OPENAI_API_KEY"],
            forwarded.as_slice(),
        );
        step.assert_pick(&cloud, "codex", "org", "none", None).await;
        step.assert_requests(&cloud, "openai", &["org"]);
        step.finish().await;
    }
}

async fn step_github_member_changes_to(member: GithubReply) {
    let org_generation = 9;
    let cloud = Cloud::with_github(GithubReply::Issued {
        issuer: AUTHORIZATION_ID,
        generation: org_generation,
        refresh_after_seconds: 600,
    });
    cloud.github_member(GithubReply::NeedsAttention);
    let records = step_github_tree().await;
    let witnesses = Witnesses::new();
    let gate = witnesses.path("gate");
    make_gate(&gate);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    let accepted = session.expect(&offer, "assignment_accepted").await;
    session.authorize_start(&offer, 2).await;
    let wait = wait_for_approval(&mut session, &offer).await;
    let first_file = witnessed_github_token(&witnesses.path("before"), org_generation);
    let requests_before_approval = cloud.requests(ACCESS_TOKEN).len();

    cloud.github_member(member);
    approve(&mut session, &offer, &wait, 10).await;
    wait_for_credential_step(&witnesses).await;

    assert_eq!(
        witnessed_github_token(&witnesses.path("release"), org_generation),
        step_token_path(&session, &offer, "org/github-org.token")
    );
    let restored = matches!(member, GithubReply::Issued { .. });
    if let GithubReply::Issued { generation, .. } = member {
        assert_eq!(
            witnessed_github_token(&witnesses.path("after"), generation),
            step_token_path(&session, &offer, "any/github-member.token")
        );
    } else {
        assert_eq!(
            witnessed_github_token(&witnesses.path("after"), org_generation),
            first_file
        );
    }
    assert!(
        cloud.requests(ACCESS_TOKEN)[requests_before_approval..]
            .iter()
            .any(|request| request["side"] == "member"),
        "the second build did not ask Cloud for the member token"
    );

    let expected: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-credential-sources/v2/request.json"
    ))
    .unwrap();
    let pick_count = if restored { 3 } else { 2 };
    let report = wait_for_picks(&cloud, &offer, pick_count).await;
    assert_eq!(report["bootId"], accepted["bootId"]);
    assert_eq!(report["assignmentId"], offer["payload"]["assignmentId"]);
    assert_eq!(
        report["picks"].as_array().unwrap(),
        &expected["picks"].as_array().unwrap()[..pick_count]
    );

    release_step_gate(&gate);
    finish_approval(&mut session, &offer).await;
    session.wait_for_idle().await;
    if !restored {
        let reports = cloud.requests(SOURCES);
        assert!(
            reports.iter().all(|report| report["picks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|pick| pick["ordinal"] == 0)),
            "{reports:?}"
        );
    }
}

// SC-RUNNERCRED-18
#[tokio::test]
async fn a_tree_uses_repaired_member_credentials_only_for_the_next_any_build() {
    step_github_member_changes_to(grant()).await;
}

#[tokio::test]
async fn an_unavailable_member_credential_keeps_the_organization_pick() {
    step_github_member_changes_to(GithubReply::Unavailable).await;
}

async fn repeated_github_step() -> RunRecordStore {
    let mut root = approval_root(&[], true);
    root["requires"]["integrations"] = json!({"github": {}});
    root["steps"]["resume"]["workflow"] = BEFORE.into();
    let build = json!({
        "schemaVersion": 1,
        "environmentPassthrough": [
            "TREE_CREDENTIAL_BEFORE", "TREE_CREDENTIAL_AFTER",
            "TREE_CREDENTIAL_PID", "TREE_CREDENTIAL_GATE"
        ],
        "steps": {
            "observe": {
                "kind": "cmd",
                "command": {"argv": ["sh", "-ec", r#"
                    if test -f "$TREE_CREDENTIAL_BEFORE"; then
                        witness=$TREE_CREDENTIAL_AFTER
                    else
                        witness=$TREE_CREDENTIAL_BEFORE
                    fi
                    env > "$witness"
                    if test -n "${GH_TOKEN_FILE:-}"; then
                        cat "$GH_TOKEN_FILE" > "$witness.token"
                    fi
                    if test "$witness" = "$TREE_CREDENTIAL_AFTER"; then
                        printf '%s\n' "$$" > "$TREE_CREDENTIAL_PID"
                        read -r release < "$TREE_CREDENTIAL_GATE"
                    fi
                "#]}
            }
        }
    });
    records(&[(ROOT, root), (BEFORE, build)]).await
}

#[tokio::test]
async fn unanswered_steps_keep_held_tokens_or_use_only_the_unnamed_service_fallback() {
    let records = repeated_github_step().await;
    for (mode, initially_held, expected_source) in [
        (None, false, "host"),
        (Some("cloud"), false, "none"),
        (Some("cloud"), true, "org_integration"),
    ] {
        let cloud = Cloud::with_github(if initially_held {
            installation(1, 600)
        } else {
            GithubReply::Unavailable
        });
        let witnesses = Witnesses::new();
        let gate = witnesses.path("gate");
        make_gate(&gate);
        let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
        let mut session = connect(
            &records,
            &cloud,
            &witnesses,
            mode,
            &[("GH_TOKEN", "host-gh-token")],
        )
        .await;
        session.start(&offer).await;
        let wait = wait_for_approval(&mut session, &offer).await;
        cloud.github(GithubReply::Unavailable);
        cloud.github_member(GithubReply::Unavailable);
        let requests_before_resume = cloud.requests(ACCESS_TOKEN).len();
        approve(&mut session, &offer, &wait, 10).await;
        wait_for_credential_step(&witnesses).await;
        let requests = cloud.requests(ACCESS_TOKEN);
        let mut expected_pick = json!({
            "workflowPath": BEFORE, "integration": "github", "requirement": "any",
            "ordinal": 0, "step": null, "source": expected_source, "reason": null,
        });
        if initially_held {
            assert_eq!(requests[requests_before_resume]["side"], "member");
            let first = witnessed_github_token(&witnesses.path("before"), 1);
            assert_eq!(witnessed_github_token(&witnesses.path("after"), 1), first);
            assert_eq!(fs::read_to_string(first).unwrap(), github_token(1));
            expected_pick["authorizationId"] = AUTHORIZATION_ID.into();
        } else {
            assert_eq!(requests[requests_before_resume]["side"], "any");
            let expected_token = mode.is_none().then_some("host-gh-token");
            for name in ["before", "after"] {
                let witness = witnesses.path(name);
                let env = environment(&witness);
                assert_eq!(
                    env.get("GH_TOKEN").map(String::as_str),
                    expected_token,
                    "{mode:?} {name}"
                );
                assert!(!env.contains_key("GH_TOKEN_FILE"), "{mode:?} {name}");
                assert!(!witness.with_extension("token").exists());
            }
        }
        let report = wait_for_picks(&cloud, &offer, 1).await;
        assert_eq!(report["picks"], json!([expected_pick]));
        release_step_gate(&gate);
        finish_approval(&mut session, &offer).await;
        session.wait_for_idle().await;
        for report in cloud.requests(SOURCES) {
            assert_eq!(
                report["picks"],
                json!([expected_pick]),
                "{mode:?} held={initially_held}"
            );
        }
    }
}

#[tokio::test]
async fn codex_steps_resolve_the_runner_or_service_home_without_cloud_delivery() {
    let mut root = approval_root(&[], true);
    root["requires"]["integrations"] = json!({"codex": {}});
    let any = observer("TREE_CREDENTIAL_BEFORE", &[], false);
    let mut org = observer("TREE_CREDENTIAL_AFTER", &[], true);
    org["requires"]["integrations"] = json!({"codex": {"as": "org"}});
    let records = records(&[(ROOT, root), (BEFORE, any), (AFTER, org)]).await;

    for (mode, org_home, org_source) in [
        (None, Some("/host/codex"), "host"),
        (Some("cloud"), None, "none"),
    ] {
        let cloud = Cloud::default();
        let witnesses = Witnesses::new();
        let gate = witnesses.path("gate");
        make_gate(&gate);
        let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
        let mut session = connect(
            &records,
            &cloud,
            &witnesses,
            mode,
            &[("CODEX_HOME", "/host/codex")],
        )
        .await;
        session
            .offer_and_prepare(&offer, time::Duration::minutes(15))
            .await;
        session.expect(&offer, "assignment_accepted").await;
        let auth = auth_path(&session);
        let runner_home = auth.parent().unwrap();
        fs::create_dir_all(runner_home).unwrap();
        fs::write(&auth, codex_material(1)).unwrap();
        let status_requests = cloud.requests(STATUS);

        session.authorize_start(&offer, 2).await;
        let wait = wait_for_approval(&mut session, &offer).await;
        approve(&mut session, &offer, &wait, 10).await;
        wait_for_credential_step(&witnesses).await;
        assert_eq!(
            environment(&witnesses.path("before"))["CODEX_HOME"],
            runner_home.to_str().unwrap()
        );
        let after = environment(&witnesses.path("after"));
        assert_eq!(after.get("CODEX_HOME").map(String::as_str), org_home);
        assert_eq!(fs::read_to_string(auth).unwrap(), codex_material(1));
        assert_eq!(cloud.requests(STATUS), status_requests);
        assert!(cloud.requests(DELIVERY).is_empty());
        // Only the org side asks for the organization's key; the sign-in serves `any`.
        let tokens = cloud.requests(ACCESS_TOKEN);
        assert!(!tokens.is_empty());
        for token in &tokens {
            assert_eq!(
                (&token["provider"], &token["side"]),
                (&json!("openai"), &json!("org")),
                "{token}"
            );
        }

        let report = wait_for_picks(&cloud, &offer, 2).await;
        assert_eq!(
            report["picks"],
            json!([
                {
                    "workflowPath": AFTER, "integration": "codex", "requirement": "org",
                    "ordinal": 0, "step": null, "source": org_source, "reason": null,
                },
                {
                    "workflowPath": BEFORE, "integration": "codex", "requirement": "any",
                    "ordinal": 0, "step": null, "source": "credential", "reason": null,
                }
            ])
        );
        release_step_gate(&gate);
        finish_approval(&mut session, &offer).await;
    }
}

fn installation(generation: u64, refresh_after_seconds: u64) -> GithubReply {
    GithubReply::Issued {
        issuer: AUTHORIZATION_ID,
        generation,
        refresh_after_seconds,
    }
}

async fn wait_for_github_token(path: &Path, generation: u64) {
    let path = path.to_owned();
    let replacement = github_token(generation);
    tokio::task::spawn_blocking(move || {
        poll_until(
            "GitHub token refresh to replace the held assignment's file",
            || fs::read_to_string(&path),
            |result| result.as_ref().is_ok_and(|token| token == &replacement),
        )
        .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_installation_file_refreshes_and_revokes_independently_after_promotion() {
    let records = repeated_github_step().await;
    let cloud = Cloud::with_github(GithubReply::NeedsAttention);
    cloud.github_member(GithubReply::NeedsAttention);
    let witnesses = Witnesses::new();
    let gate = witnesses.path("gate");
    make_gate(&gate);
    let offer = records.offer_without_source(ROOT);
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    session.expect(&offer, "assignment_accepted").await;
    cloud.github(installation(1, 0));
    session.authorize_start(&offer, 2).await;
    let wait = wait_for_approval(&mut session, &offer).await;
    let installation_file = witnessed_github_token(&witnesses.path("before"), 1);
    assert_eq!(
        installation_file,
        step_token_path(&session, &offer, "any/github-org.token")
    );

    cloud.github_member(GithubReply::Issued {
        issuer: GRANT_ID,
        generation: 2,
        refresh_after_seconds: 600,
    });
    approve(&mut session, &offer, &wait, 10).await;
    wait_for_credential_step(&witnesses).await;
    let member_file = witnessed_github_token(&witnesses.path("after"), 2);
    assert_eq!(
        member_file,
        step_token_path(&session, &offer, "any/github-member.token")
    );
    let report = wait_for_picks(&cloud, &offer, 2).await;
    assert_eq!(
        report["picks"],
        json!([
            {
                "workflowPath": BEFORE, "integration": "github", "requirement": "any",
                "ordinal": 0, "step": null, "source": "org_integration",
                "authorizationId": AUTHORIZATION_ID, "reason": null,
            },
            {
                "workflowPath": BEFORE, "integration": "github", "requirement": "any",
                "ordinal": 1, "step": "observe", "source": "credential",
                "credentialId": GRANT_ID, "reason": "preferred_credential_available",
            }
        ])
    );

    let requests_before_refresh = cloud.requests(ACCESS_TOKEN).len();
    cloud.github(installation(3, 0));
    wait_for_github_token(&installation_file, 3).await;
    assert_eq!(fs::read_to_string(&member_file).unwrap(), github_token(2));
    cloud.github(GithubReply::Revoked);
    wait_for_token(&installation_file, None).await;
    assert_eq!(fs::read_to_string(&member_file).unwrap(), github_token(2));
    let requests = cloud.requests(ACCESS_TOKEN);
    let refreshes = &requests[requests_before_refresh..];
    assert!(refreshes.len() >= 2, "{refreshes:?}");
    assert!(
        refreshes.iter().all(|request| request["side"] == "org"),
        "{refreshes:?}"
    );
    release_step_gate(&gate);
    finish_approval(&mut session, &offer).await;
}

async fn github_demotion_reports(reply: GithubReply, reason: &str) {
    let records = repeated_github_step().await;
    let cloud = Cloud::with_github(GithubReply::NeedsAttention);
    let witnesses = Witnesses::new();
    let gate = witnesses.path("gate");
    make_gate(&gate);
    let offer = records.offer_without_source(ROOT);
    let mut session = connect(
        &records,
        &cloud,
        &witnesses,
        None,
        &[("GH_TOKEN", "host-gh-token")],
    )
    .await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    session.expect(&offer, "assignment_accepted").await;
    if matches!(reply, GithubReply::Unavailable) {
        cloud.0.lock().unwrap().github_lifetime = Some(time::Duration::seconds(8));
    }
    cloud.github(GithubReply::Issued {
        issuer: GRANT_ID,
        generation: 1,
        refresh_after_seconds: 0,
    });
    session.authorize_start(&offer, 2).await;
    let wait = wait_for_approval(&mut session, &offer).await;
    let member_file = witnessed_github_token(&witnesses.path("before"), 1);
    assert_eq!(
        member_file,
        step_token_path(&session, &offer, "any/github-member.token")
    );

    cloud.github(reply);
    wait_for_token(&member_file, None).await;
    approve(&mut session, &offer, &wait, 10).await;
    wait_for_credential_step(&witnesses).await;
    let witness = witnesses.path("after");
    let env = environment(&witness);
    assert_eq!(env["GH_TOKEN"], "host-gh-token");
    assert!(!env.contains_key("GH_TOKEN_FILE"));
    assert!(!witness.with_extension("token").exists());
    let report = wait_for_picks(&cloud, &offer, 2).await;
    assert_eq!(
        report["picks"],
        json!([
            {
                "workflowPath": BEFORE, "integration": "github", "requirement": "any",
                "ordinal": 0, "step": null, "source": "credential",
                "credentialId": GRANT_ID, "reason": null,
            },
            {
                "workflowPath": BEFORE, "integration": "github", "requirement": "any",
                "ordinal": 1, "step": "observe", "source": "host", "reason": reason,
            }
        ])
    );
    release_step_gate(&gate);
    finish_approval(&mut session, &offer).await;
}

#[tokio::test]
async fn a_demotion_reports_the_cloud_refusal_or_unavailability() {
    tokio::join!(
        github_demotion_reports(GithubReply::Unauthorized, "unauthorized"),
        github_demotion_reports(GithubReply::Revoked, "revoked"),
        github_demotion_reports(GithubReply::NeedsAttention, "needs_attention"),
        github_demotion_reports(GithubReply::Unavailable, "cloud_unavailable"),
    );
}

#[tokio::test]
async fn continuation_admission_has_no_pick_report_until_a_step_resolves() {
    let mut root = approval_root(&[], true);
    root["requires"]["integrations"] = json!({"github": {}});
    root["steps"]["admit"]["on"]["succeeded"]["runner"] = "release".into();
    let mut before = observer("TREE_CREDENTIAL_BEFORE", &[], false);
    let mut after = observer("TREE_CREDENTIAL_AFTER", &[], true);
    before["steps"]["observe"]["workspace"] = "new".into();
    after["steps"]["observe"]["workspace"] = "new".into();
    let records = records(&[(ROOT, root), (BEFORE, before), (AFTER, after)]).await;
    let cloud = Cloud::with_github(grant());
    let witnesses = Witnesses::new();
    let gate = witnesses.path("gate");
    make_gate(&gate);
    let offer = records.offer_without_source(ROOT);
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    session.start(&offer).await;
    let released = released_run(&mut session, &offer, &records, "approval").await;
    let next = continuation_offer(&offer, &released, 20);
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    session.expect(&next, "continuation_ready").await;
    assert!(
        cloud
            .requests(SOURCES)
            .iter()
            .all(|report| report["assignmentId"] != next["payload"]["assignmentId"]),
        "{:?}",
        cloud.requests(SOURCES)
    );
    assert!(!witnesses.path("after").exists());

    session.start_prepared(&next, 22).await;
    let wait = wait_for_approval(&mut session, &next).await;
    approve(&mut session, &next, &wait, 25).await;
    wait_for_credential_step(&witnesses).await;
    let after = environment(&witnesses.path("after"));
    assert_eq!(after["GH_TOKEN"], github_token(1));
    assert_eq!(
        fs::read_to_string(&after["GH_TOKEN_FILE"]).unwrap(),
        github_token(1)
    );
    let report = wait_for_picks(&cloud, &next, 1).await;
    assert_eq!(
        report["picks"],
        json!([{
            "workflowPath": AFTER, "integration": "github", "requirement": "any",
            "ordinal": 0, "step": null, "source": "credential",
            "credentialId": GRANT_ID, "reason": null,
        }])
    );
    release_step_gate(&gate);
    finish_approval(&mut session, &next).await;
}

async fn decline_before_create(
    records: &RunRecordStore,
    cloud: &Cloud,
    offer: &Value,
    service: &[(&str, &str)],
) -> Value {
    let witnesses = Witnesses::new();
    let mut session = connect(records, cloud, &witnesses, Some("cloud"), service).await;
    session
        .offer_and_prepare(offer, time::Duration::minutes(15))
        .await;
    let rejected = session.expect(offer, "assignment_rejected").await;
    session.flush_observations().await;
    session.assert_never_accepted(offer);
    let home = session
        .work_root()
        .join(rejected["bootId"].as_str().unwrap())
        .join(offer["payload"]["assignmentId"].as_str().unwrap())
        .join("private/home/workflows");
    if let Ok(definitions) = fs::read_dir(home) {
        for directory in definitions {
            assert!(
                !directory.unwrap().path().join("runs").exists(),
                "{rejected}"
            );
        }
    }
    assert!(!witnesses.path("before").exists());
    rejected["payload"]["decline"].clone()
}

#[tokio::test]
async fn cloud_declines_a_revoked_required_github_before_create() {
    let records = observed_tree(GITHUB_NAMES, |_| {}).await;
    let cloud = Cloud::with_github(GithubReply::Revoked);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let decline =
        decline_before_create(&records, &cloud, &offer, &[("GH_TOKEN", "host-gh-token")]).await;
    assert_eq!(decline["type"], "execution_spec_invalid", "{decline}");
    assert_eq!(decline["reason"], "grant_required", "{decline}");
    assert_eq!(
        decline["diagnostic"]["providers"],
        json!(["github"]),
        "{decline}"
    );
    assert_eq!(cloud.requests(ACCESS_TOKEN)[0]["provider"], "github");
}

#[tokio::test]
async fn cloud_declines_before_create_when_no_listed_linear_credential_covers_the_binding() {
    let records = observed_tree(&[], |root| {
        root["bindings"]["team"] = json!({"kind": "linear.team"})
    })
    .await;
    let cloud = Cloud::default();
    let mut offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let tree = &mut offer["payload"]["executionSpec"]["workflowTree"];
    tree["bindings"] = json!({"team": {"kind": "linear.team", "value": "AUTO"}});
    tree["resolution"] =
        json!({"team": {"kind": "linear.team", "value": "AUTO", "id": "team-auto"}});
    let decline = decline_before_create(&records, &cloud, &offer, &[]).await;
    assert_eq!(decline["type"], "execution_spec_invalid", "{decline}");
    assert_eq!(decline["reason"], "grant_required", "{decline}");
    assert_eq!(
        decline["diagnostic"]["providers"],
        json!(["linear"]),
        "{decline}"
    );
    assert!(cloud.requests(ACCESS_TOKEN).is_empty());
}

#[tokio::test]
async fn an_unanswered_required_token_declines_cloud_as_unable_before_create() {
    let records = observed_tree(GITHUB_NAMES, |_| {}).await;
    let cloud = Cloud::with_github(GithubReply::Unavailable);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let decline = decline_before_create(&records, &cloud, &offer, &[]).await;
    assert_eq!(decline["type"], "runner_unable", "{decline}");
    assert_eq!(decline["reason"], "input_service_unavailable", "{decline}");
    assert_eq!(
        decline["diagnostic"]["declineCause"], "cloud_unanswered",
        "{decline}"
    );
    assert_eq!(cloud.requests(ACCESS_TOKEN)[0]["provider"], "github");
}

#[tokio::test]
async fn resumed_steps_receive_the_login_replaced_or_removed_by_sync() {
    let records = approval_tree(&["CODEX_HOME"], false).await;
    for replacement in [Some(2), None] {
        let cloud = Cloud::default();
        cloud.codex(1);
        let witnesses = Witnesses::new();
        let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
        let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
        session.start(&offer).await;
        let wait = wait_for_approval(&mut session, &offer).await;

        let auth = auth_path(&session);
        let kept_home = auth.parent().unwrap().to_str().unwrap();
        assert_eq!(
            environment(&witnesses.path("before"))["CODEX_HOME"],
            kept_home
        );
        assert_eq!(fs::read_to_string(&auth).unwrap(), codex_material(1));

        if let Some(generation) = replacement {
            cloud.codex(generation);
        } else {
            cloud.revoke_codex();
        }
        let answer = assert_synced(&session).await;
        if let Some(generation) = replacement {
            assert_eq!(
                fs::read_to_string(&auth).as_deref().ok(),
                Some(codex_material(generation).as_str()),
                "{answer}"
            );
        } else {
            assert!(!auth.exists());
        }

        approve(&mut session, &offer, &wait, 10).await;
        finish_approval(&mut session, &offer).await;
        let after = environment(&witnesses.path("after"));
        assert_eq!(
            after.get("CODEX_HOME").map(String::as_str),
            replacement.map(|_| kept_home)
        );
    }
}

#[tokio::test]
async fn a_resumed_host_step_receives_no_login_installed_while_it_waited() {
    let cloud = Cloud::default();
    let records = approval_tree(&["CODEX_HOME"], false).await;
    let witnesses = Witnesses::new();
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("host"));
    let cloud_offer = offer_in_mode(
        records.numbered_offer_without_source(ROOT, 100),
        Some("cloud"),
    );
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let wait = wait_for_approval(&mut session, &offer).await;
    assert!(!environment(&witnesses.path("before")).contains_key("CODEX_HOME"));

    cloud.codex(1);
    session.start_numbered(&cloud_offer, 101).await;
    let cloud_wait = wait_for_approval(&mut session, &cloud_offer).await;
    assert_eq!(
        fs::read_to_string(auth_path(&session)).unwrap(),
        codex_material(1)
    );

    approve(&mut session, &offer, &wait, 10).await;
    finish_approval(&mut session, &offer).await;
    assert!(!environment(&witnesses.path("after")).contains_key("CODEX_HOME"));

    approve(&mut session, &cloud_offer, &cloud_wait, 105).await;
    finish_approval(&mut session, &cloud_offer).await;
}

#[tokio::test]
async fn a_resumed_step_reads_the_refreshed_token_and_its_file() {
    let cloud = Cloud::with_github(GithubReply::Issued {
        issuer: GRANT_ID,
        generation: 1,
        refresh_after_seconds: 0,
    });
    let records = approval_tree(GITHUB_NAMES, true).await;
    let witnesses = Witnesses::new();
    let gate = witnesses.path("gate");
    make_gate(&gate);
    let offer = records.offer_without_source(ROOT);
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    session.start(&offer).await;
    let wait = wait_for_approval(&mut session, &offer).await;
    let before = environment(&witnesses.path("before"));
    let token_file = PathBuf::from(&before["GH_TOKEN_FILE"]);
    assert_eq!(before["GH_TOKEN"], github_token(1));
    assert_eq!(fs::read_to_string(&token_file).unwrap(), github_token(1));

    cloud.0.lock().unwrap().github = Some(GithubReply::Issued {
        issuer: GRANT_ID,
        generation: 2,
        refresh_after_seconds: 600,
    });
    tokio::task::spawn_blocking({
        let token_file = token_file.clone();
        move || {
            let replacement = github_token(2);
            poll_until(
                "GitHub token refresh to replace the held assignment's file",
                || fs::read_to_string(&token_file),
                |result| result.as_ref().is_ok_and(|token| token == &replacement),
            )
            .unwrap();
        }
    })
    .await
    .unwrap();

    approve(&mut session, &offer, &wait, 10).await;
    let pid_path = witnesses.path("pid");
    tokio::task::spawn_blocking(move || wait_for_step_pid(&pid_path))
        .await
        .unwrap();
    let after = environment(&witnesses.path("after"));
    let current = fs::read_to_string(&after["GH_TOKEN_FILE"]).unwrap();
    release_step_gate(&gate);

    assert_eq!(after["GH_TOKEN"], github_token(2));
    assert_eq!(after["GH_TOKEN_FILE"], before["GH_TOKEN_FILE"]);
    assert_eq!(current, github_token(2));
    finish_approval(&mut session, &offer).await;
}

#[tokio::test]
async fn a_second_offer_replaces_or_removes_the_login_beside_a_waiting_run() {
    let records = approval_tree(GITHUB_NAMES, false).await;
    for next_mode in [None, Some("host")] {
        let cloud = Cloud::with_github(grant());
        cloud.codex(1);
        let witnesses = Witnesses::new();
        let first = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
        let second = offer_in_mode(records.numbered_offer_without_source(ROOT, 100), next_mode);
        let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
        session.start(&first).await;
        let first_wait = wait_for_approval(&mut session, &first).await;
        let first_token = environment(&witnesses.path("before"))["GH_TOKEN_FILE"].clone();
        let auth = auth_path(&session);
        assert_eq!(fs::read_to_string(&auth).unwrap(), codex_material(1));

        cloud.codex(2);
        session.start_numbered(&second, 101).await;
        let second_wait = wait_for_approval(&mut session, &second).await;
        if next_mode == Some("host") {
            assert!(!auth.exists());
            assert!(!environment(&witnesses.path("before")).contains_key("GH_TOKEN_FILE"));
        } else {
            assert_eq!(fs::read_to_string(&auth).unwrap(), codex_material(2));
        }
        assert_eq!(fs::read_to_string(&first_token).unwrap(), github_token(1));

        approve(&mut session, &second, &second_wait, 105).await;
        finish_approval(&mut session, &second).await;
        approve(&mut session, &first, &first_wait, 10).await;
        finish_approval(&mut session, &first).await;
    }
}

#[tokio::test]
async fn ending_one_held_run_leaves_the_other_token_files_and_retains_its_own_workspace() {
    let records = approval_tree(GITHUB_NAMES, false).await;
    let cloud = Cloud::with_github(grant());
    let witnesses = Witnesses::new();
    let first = records.offer_without_source(ROOT);
    let second = records.numbered_offer_without_source(ROOT, 100);
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    session.start(&first).await;
    let first_wait = wait_for_approval(&mut session, &first).await;
    let first_token = PathBuf::from(&environment(&witnesses.path("before"))["GH_TOKEN_FILE"]);
    session.start_numbered(&second, 101).await;
    let second_wait = wait_for_approval(&mut session, &second).await;
    let second_token = PathBuf::from(&environment(&witnesses.path("before"))["GH_TOKEN_FILE"]);
    assert_ne!(first_token, second_token);
    assert_eq!(fs::read_to_string(&first_token).unwrap(), github_token(1));
    assert_eq!(fs::read_to_string(&second_token).unwrap(), github_token(1));

    approve(&mut session, &first, &first_wait, 10).await;
    let finished = finish_approval(&mut session, &first).await;
    let retained = session.expect(&first, "workspace_retention_report").await;
    assert_eq!(retained["payload"]["state"], "retained", "{retained}");
    wait_for_token(&first_token, None).await;
    assert_eq!(fs::read_to_string(&second_token).unwrap(), github_token(1));

    let kept = session
        .work_root()
        .join(finished["bootId"].as_str().unwrap())
        .join(first["payload"]["assignmentId"].as_str().unwrap());
    assert!(kept.join("workspace").is_dir());
    assert!(kept.join("private/home").is_dir());

    approve(&mut session, &second, &second_wait, 105).await;
    finish_approval(&mut session, &second).await;
    session.wait_for_idle().await;
    wait_for_token(&second_token, None).await;
}

#[tokio::test]
async fn ending_one_held_run_removes_only_its_step_token_file() {
    let records = observed_approval_tree(&[], false, |root| {
        root["requires"]["integrations"] = json!({"github": {"as": "org"}});
    })
    .await;
    let organization = |generation| GithubReply::Issued {
        issuer: AUTHORIZATION_ID,
        generation,
        refresh_after_seconds: 600,
    };
    let cloud = Cloud::with_github(organization(1));
    let witnesses = Witnesses::new();
    let first = records.offer_without_source(ROOT);
    let second = records.numbered_offer_without_source(ROOT, 100);
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    let before = witnesses.path("before");

    session.start(&first).await;
    let first_wait = wait_for_approval(&mut session, &first).await;
    let first_token = step_token_path(&session, &first, "org/github-org.token");
    assert_eq!(
        Path::new(&environment(&before)["GH_TOKEN_FILE"]),
        first_token
    );

    cloud.0.lock().unwrap().github = Some(organization(2));
    session.start_numbered(&second, 101).await;
    let second_wait = wait_for_approval(&mut session, &second).await;
    let second_token = step_token_path(&session, &second, "org/github-org.token");
    assert_eq!(
        Path::new(&environment(&before)["GH_TOKEN_FILE"]),
        second_token
    );
    assert_eq!(fs::read_to_string(&first_token).unwrap(), github_token(1));
    assert_eq!(fs::read_to_string(&second_token).unwrap(), github_token(2));

    approve(&mut session, &first, &first_wait, 10).await;
    finish_approval(&mut session, &first).await;
    wait_for_token(&first_token, None).await;
    assert_eq!(fs::read_to_string(&second_token).unwrap(), github_token(2));

    approve(&mut session, &second, &second_wait, 105).await;
    finish_approval(&mut session, &second).await;
    wait_for_token(&second_token, None).await;
}
