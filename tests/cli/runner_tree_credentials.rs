use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use super::api_test_support::split_request;
use super::assignment::{
    AssignmentSession, complete_records, effect, release_step_gate, source_response,
    wait_for_step_pid, wire_time,
};
use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::codex_harness::{CodexScript, CodexStandIn};
use super::gateway::{RunnerHttpReply, RunnerWelcome};
use super::harness::{RecordedLaunch, only_recorded_launch};
use super::pi_installation::quote;
use super::poll_until;
use super::run;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_agent_login::{clear_service_credentials, private_json_answer};
use super::runner_grant_tokens::{issued, wait_for_token};
use super::runner_login_check::codex_failed_turn;
use super::runner_tree_handover::{
    continuation_offer, handover_from, make_directories_removable, released_run,
};
use super::runner_tree_wait::{control_wait, send_control, wait_for_wait};
use super::sign_in::{
    CODE, CodexDeviceProgram, DeviceOutcome, GENERATION, RENEWAL_ID, SESSION_ID, SignInCloud,
    SignInProgram,
};
use super::workflow_run::fixture_path_with_host_tools;

const ROOT: &str = "workflow.yaml";
const BEFORE: &str = "before.yaml";
const AFTER: &str = "after.yaml";

const LOGIN: &str = "/v1/runner/credentials/login";
const STATUS: &str = "/v1/runner/credentials/status";
const DELIVERY: &str = "/v1/runner/credentials/delivery";
const ACCESS_TOKEN: &str = "/v1/runner/credentials/access-token";
const TOKEN_FAILURE: &str = "/v1/runner/credentials/token-failure";
const OAUTH_PROVIDERS: &str = "/v1/runner/credentials/oauth-providers";
const SECRET: &str = "/v1/runner/credentials/secret";
const PROVIDERS: &str = "/v1/runner/credentials/providers";
const HOST_DECLARATIONS: &str = "/v1/runner/credentials/host-declarations";
const SOURCES: &str = "/v1/runner/credential-sources";
const SIGN_IN: &str = "/v1/runner/credentials/sign-in";
const RUN_ACTOR: &str = "/v1/runner/credentials/run-actor";

const GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
const JIRA_TOKEN: &str = "jira-acme-organization-token";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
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
    sign_ins: Option<SignInCloud>,
    step_sign_ins: BTreeMap<String, StepSignIn>,
    run_actors: BTreeMap<String, bool>,
    bedrock: bool,
    coding_agent_keys: BTreeMap<(&'static str, &'static str), (&'static str, u64)>,
    token_failure_reply: TokenFailureReply,
    member_key_needs_attention: bool,
    oauth_providers: Vec<Value>,
    providers: Vec<Value>,
    github: Option<GithubReply>,
    github_member: Option<GithubReply>,
    jira_connected: bool,
    deploy_key: DeployKeyReply,
}

#[derive(Clone, Copy)]
enum StepSignIn {
    Ada(u64),
    NoMember,
    AssignmentNotCurrent,
}

#[derive(Clone, Copy, Default)]
enum TokenFailureReply {
    #[default]
    Recorded,
    Refused,
    Unavailable,
}

#[derive(Clone, Copy, Default)]
enum DeployKeyReply {
    #[default]
    Unauthorized,
    Refused(&'static str),
    Issued,
}

impl DeployKeyReply {
    fn answer(self, side: &str) -> RunnerHttpReply {
        match self {
            Self::Unauthorized => credential_refusal("unauthorized"),
            Self::Refused(fixture) => {
                source_response("409 Conflict", serde_json::from_str(fixture).unwrap()).into()
            }
            Self::Issued => {
                let mut issued: Value = serde_json::from_str(include_str!(
                    "../fixtures/runner-credential-secret/v1/issued.json"
                ))
                .unwrap();
                issued["side"] = if side == "any" { "org" } else { side }.into();
                issued["expiresAt"] = wire_time(time::Duration::hours(1)).into();
                ok(&issued)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum GithubReply {
    Issued {
        issuer: &'static str,
        generation: u64,
        refresh_after_seconds: u64,
    },
    NeedsAttention(&'static str),
    NeedsAttentionNoMember,
    NoMember,
    Revoked,
    Unauthorized,
    Unavailable,
}

impl Cloud {
    fn step_sign_in(&self, offer: &Value, answer: StepSignIn) {
        self.0.lock().unwrap().step_sign_ins.insert(
            offer["payload"]["assignmentId"]
                .as_str()
                .unwrap()
                .to_owned(),
            answer,
        );
    }

    fn run_actor(&self, offer: &Value, member: bool) {
        self.0.lock().unwrap().run_actors.insert(
            offer["payload"]["assignmentId"]
                .as_str()
                .unwrap()
                .to_owned(),
            member,
        );
    }

    fn requests(&self, route: &str) -> Vec<Value> {
        self.0
            .lock()
            .unwrap()
            .requests
            .get(route)
            .cloned()
            .unwrap_or_default()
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
        if route == b"/v1/runner/credentials/sign-ins" {
            return self.0.lock().unwrap().sign_ins.as_ref()?.answer(request);
        }
        let route = std::str::from_utf8(route).unwrap();
        if !matches!(
            route,
            STATUS
                | DELIVERY
                | ACCESS_TOKEN
                | TOKEN_FAILURE
                | OAUTH_PROVIDERS
                | SECRET
                | PROVIDERS
                | HOST_DECLARATIONS
                | SOURCES
                | LOGIN
                | SIGN_IN
                | RUN_ACTOR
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
            STATUS | DELIVERY => return None,
            LOGIN => credential_refusal("not_connected"),
            OAUTH_PROVIDERS => ok(&json!({"schemaVersion": 1, "providers": state.oauth_providers})),
            SECRET => {
                assert_eq!(body["schemaVersion"], 1, "{body}");
                let side = body["side"].as_str().unwrap();
                assert!(matches!(side, "any" | "member" | "org"), "{body}");
                match (body["key"].as_str(), body["provider"].as_str()) {
                    (Some("DEPLOY_KEY"), None) => state.deploy_key.answer(side),
                    (None, Some(provider @ ("anthropic" | "openai"))) => {
                        coding_agent_key_answer(&state, provider, side)
                    }
                    _ => panic!("unexpected secret request: {body}"),
                }
            }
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
                        panic!("the access-token route was asked for the {provider} key: {body}")
                    }
                    ("jira-acme", _) if state.jira_connected && side == "org" => source_response(
                        "200 OK",
                        json!({
                            "schemaVersion": 2,
                            "provider": "jira-acme",
                            "side": "org",
                            "issuerId": GRANT_ID,
                            "generation": 1,
                            "accessToken": JIRA_TOKEN,
                            "expiresAt": wire_time(time::Duration::hours(1)),
                            "refreshAfterSeconds": 600
                        }),
                    )
                    .into(),
                    (
                        "github",
                        Some(GithubReply::Issued {
                            issuer,
                            generation,
                            refresh_after_seconds,
                        }),
                    ) if issuer != INSTALLATION_ID || side != "member" => issued(
                        "github",
                        issuer,
                        &github_token(generation),
                        generation,
                        time::Duration::hours(1),
                        refresh_after_seconds,
                    ),
                    ("github", Some(GithubReply::NeedsAttention(reason))) => source_response(
                        "409 Conflict",
                        json!({
                            "schemaVersion": 2, "reason": "needs_attention",
                            "credentialReason": reason,
                        }),
                    )
                    .into(),
                    ("github", Some(GithubReply::NeedsAttentionNoMember)) if side == "any" => {
                        source_response(
                            "409 Conflict",
                            serde_json::from_str(include_str!(
                                "../fixtures/runner-credential-token/v1/refusal-any-no_member.json"
                            ))
                            .unwrap(),
                        )
                        .into()
                    }
                    ("github", Some(GithubReply::NoMember)) => source_response(
                        "409 Conflict",
                        serde_json::from_str(include_str!(
                            "../fixtures/runner-credential-token/v1/refusal-no_member.json"
                        ))
                        .unwrap(),
                    )
                    .into(),
                    ("github", Some(GithubReply::Revoked)) => source_response(
                        "409 Conflict",
                        json!({"schemaVersion": 2, "reason": "revoked"}),
                    )
                    .into(),
                    ("github", Some(GithubReply::Unavailable)) => {
                        source_response("503 Service Unavailable", Value::Null).into()
                    }
                    _ => source_response(
                        "409 Conflict",
                        json!({"schemaVersion": 2, "reason": "unauthorized"}),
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
            SIGN_IN => step_sign_in_answer(&state, &body),
            RUN_ACTOR => run_actor_answer(&state, &body)?,
            _ => return None,
        })
    }
}

fn run_actor_answer(state: &CloudState, request: &Value) -> Option<RunnerHttpReply> {
    let assignment = request["assignmentId"].as_str().unwrap();
    let member = state.run_actors.get(assignment)?;
    let response = if *member {
        include_str!("../fixtures/runner-credential-run-actor/v1/response-member.json")
    } else {
        include_str!("../fixtures/runner-credential-run-actor/v1/response-no_member.json")
    };
    Some(ok(&serde_json::from_str(response).unwrap()))
}

fn step_sign_in_answer(state: &CloudState, request: &Value) -> RunnerHttpReply {
    let fixture = match request["provider"].as_str() {
        Some("codex") => {
            include_str!("../fixtures/runner-credential-sign-in/v1/request-codex.json")
        }
        _ => include_str!("../fixtures/runner-credential-sign-in/v1/request.json"),
    };
    let mut expected: Value = serde_json::from_str(fixture).unwrap();
    expected["bootId"] = request["bootId"].clone();
    expected["assignmentId"] = request["assignmentId"].clone();
    assert_eq!(request, &expected);
    let assignment = request["assignmentId"].as_str().unwrap();
    let refusal = match state.step_sign_ins.get(assignment) {
        Some(StepSignIn::Ada(generation)) => {
            let mut response: Value = serde_json::from_str(include_str!(
                "../fixtures/runner-credential-sign-in/v1/response.json"
            ))
            .unwrap();
            response["generation"] = (*generation).into();
            return ok(&response);
        }
        Some(StepSignIn::NoMember) => {
            include_str!("../fixtures/runner-credential-sign-in/v1/refusal-no_member.json")
        }
        Some(StepSignIn::AssignmentNotCurrent) => include_str!(
            "../fixtures/runner-credential-sign-in/v1/refusal-assignment_not_current.json"
        ),
        None => include_str!("../fixtures/runner-credential-sign-in/v1/refusal-not_signed_in.json"),
    };
    source_response("409 Conflict", serde_json::from_str(refusal).unwrap()).into()
}

fn coding_agent_key_answer(state: &CloudState, provider: &str, side: &str) -> RunnerHttpReply {
    let sides: &[&str] = if side == "any" {
        &["member", "org"]
    } else {
        &[side]
    };
    let member_key_set_aside =
        state.member_key_needs_attention && matches!(provider, "anthropic" | "openai");
    let key = sides
        .iter()
        .copied()
        .filter(|&side| !(member_key_set_aside && side == "member"))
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
                "schemaVersion": 1,
                "provider": provider,
                "side": side,
                "tokenId": id,
                "version": generation,
                "value": coding_agent_key_material(provider, generation),
                "expiresAt": wire_time(time::Duration::hours(1)),
                "refreshAfterSeconds": 600,
            }),
        )
        .into();
    }
    // Cloud says why it set the member's key aside once a failure of it is recorded.
    let set_aside = member_key_set_aside
        && side == "member"
        && state.coding_agent_keys.contains_key(&(provider, side));
    let refusal = if set_aside {
        json!({"schemaVersion": 1, "reason": "needs_attention", "credentialReason": "refused"})
    } else {
        json!({"schemaVersion": 1, "reason": "unauthorized"})
    };
    source_response("409 Conflict", refusal).into()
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

fn credential_refusal(reason: &str) -> RunnerHttpReply {
    source_response(
        "409 Conflict",
        json!({"schemaVersion": 1, "reason": reason}),
    )
    .into()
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
    connect_with_routes(
        records.routes(),
        cloud,
        witnesses,
        welcome_mode,
        environment,
    )
    .await
}

async fn connect_with_routes(
    routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
    cloud: &Cloud,
    witnesses: &Witnesses,
    welcome_mode: Option<&'static str>,
    environment: &[(&str, &str)],
) -> AssignmentSession {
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

fn make_gate(path: &Path) {
    nix::unistd::mkfifo(path, nix::sys::stat::Mode::S_IRWXU).unwrap();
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

async fn wait_for_credential_requests(
    cloud: &Cloud,
    offer: &Value,
    route: &'static str,
    count: usize,
) {
    let cloud = cloud.clone();
    let assignment = offer["payload"]["assignmentId"].clone();
    tokio::task::spawn_blocking(move || {
        poll_until(
            &format!("{count} requests to {route} from the waiting assignment"),
            || cloud.requests(route),
            |requests| {
                requests
                    .iter()
                    .filter(|request| request["assignmentId"] == assignment)
                    .count()
                    >= count
            },
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_unset_offer_keeps_its_runner_at_a_missing_github_wait_and_a_retry_continues_it() {
    let cloud = Cloud::with_github(GithubReply::Revoked);
    let records = observed_tree(GITHUB_NAMES, |root| {
        root["requires"]["integrations"]["github"] = json!({});
    })
    .await;
    let offer = records.offer_without_source(ROOT);
    let witnesses = Witnesses::new();
    let observation = witnesses.path("before");
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    session.start(&offer).await;

    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "github", "met": false, "reason": "missing", "repairers": ["member", "org", "host"]}]),
        "{wait}"
    );
    assert!(wait.get("release").is_none(), "{wait}");
    assert!(!observation.exists());

    // Assignment setup and step resolution each ask once before the first wait probe.
    wait_for_credential_requests(&cloud, &offer, ACCESS_TOKEN, 3).await;
    cloud.github(grant());
    let applied = send_control(
        &mut session,
        &offer,
        4,
        json!({"kind": "retry", "wait": control_wait(&wait)}),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    session.finish_tree(&offer, "succeeded").await;
    assert_eq!(environment(&observation)["GH_TOKEN"], github_token(1));
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != "execution_released"),
        "{:?}",
        session.observed
    );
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
async fn cloud_waits_rather_than_use_service_values_and_unset_uses_them_as_fallback() {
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
        if mode.is_some() {
            // Cloud mode strips the service's values, so the first step waits for a
            // forwarded provider that Cloud holds no credential for.
            let wait = wait_for_wait(&mut session, &offer, "credential").await;
            let requirements = wait["credential"]["requirements"].as_array().unwrap();
            assert!(
                requirements
                    .iter()
                    .any(|requirement| requirement["met"] == false
                        && requirement["reason"] == "missing"
                        && requirement["provider"] != "github"),
                "{wait}"
            );
            assert!(!witnesses.path("before").exists());
            assert!(!cloud.requests(PROVIDERS).is_empty());
            continue;
        }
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
    }
}

#[tokio::test]
async fn cloud_uses_an_organization_github_token_and_reports_its_source() {
    let records = approval_tree(GITHUB_NAMES, false).await;
    let cloud = Cloud::with_github(GithubReply::Issued {
        issuer: INSTALLATION_ID,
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
            "schemaVersion": 3,
            "bootId": accepted["bootId"],
            "assignmentId": offer["payload"]["assignmentId"],
            "picks": [{
                "workflowPath": BEFORE, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
                "ordinal": 0, "step": null, "source": "org_integration",
                "installationId": INSTALLATION_ID, "reason": null,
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

#[tokio::test]
async fn cloud_tree_steps_read_their_runs_actor_with_an_installation_token() {
    // SC-RUN-10
    let records = observed_tree(GITHUB_NAMES, |workflow| {
        workflow["requires"] = json!({"integrations": {"github": {"as": "any"}}});
    })
    .await;
    let cloud = Cloud::with_github(installation(1, 600));
    let witnesses = Witnesses::new();
    let mode = Some("cloud");
    let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
    let observation = witnesses.path("before");

    for (number, member) in [
        (100, Some(("prn_00000000000000000000000001", "Ada"))),
        (200, Some(("prn_00000000000000000000000002", "Ben"))),
        (300, None),
    ] {
        let mut offer = offer_in_mode(records.numbered_offer_without_source(ROOT, number), mode);
        let kind = if let Some((id, name)) = member {
            offer["payload"]["actor"] =
                json!({"kind": "member", "principalId": id, "displayName": name});
            "member"
        } else {
            offer["payload"]["actor"] = json!({"kind": "app"});
            "app"
        };
        session.start_numbered(&offer, number + 1).await;
        session.finish_tree(&offer, "succeeded").await;

        let env = environment(&observation);
        fs::remove_file(&observation).unwrap();
        assert_eq!(env["GH_TOKEN"], github_token(1));
        assert_eq!(env["USEFUL_RUN_ACTOR"], kind);
        assert_eq!(
            env.get("USEFUL_RUN_ACTOR_ID").map(String::as_str),
            member.map(|(id, _)| id)
        );
        assert_eq!(
            env.get("USEFUL_RUN_ACTOR_NAME").map(String::as_str),
            member.map(|(_, name)| name)
        );
    }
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
    assert_eq!(report["schemaVersion"], 3);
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

    /// Starts the offer and answers the credential wait its step entered before it ran.
    async fn waiting(
        cloud: &Cloud,
        requirement: Option<(&str, &str)>,
        names: &[&str],
        mode: Option<&'static str>,
        service: &[(&str, &str)],
    ) -> (Self, Value) {
        let mut step = Self::connect(cloud, requirement, names, mode, service).await;
        step.accept().await;
        let credential = step.wait_for_credential().await;
        (step, credential)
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

    async fn wait_for_credential(&mut self) -> Value {
        self.session.authorize_start(&self.offer, 2).await;
        let wait = wait_for_wait(&mut self.session, &self.offer, "credential").await;
        assert!(!self.witnesses.path("before").exists(), "{wait}");
        wait["credential"].clone()
    }

    fn environment(&self) -> BTreeMap<String, String> {
        environment(&self.witnesses.path("before"))
    }

    fn assert_requests(&self, cloud: &Cloud, provider: &str, sides: &[&str]) {
        let expected: Vec<_> = sides
            .iter()
            .map(|side| {
                json!({
                    "schemaVersion": 1,
                    "bootId": self.boot_id,
                    "assignmentId": self.offer["payload"]["assignmentId"],
                    "provider": provider,
                    "side": side,
                })
            })
            .collect();
        assert_eq!(cloud.requests(SECRET), expected);
        assert!(cloud.requests(ACCESS_TOKEN).is_empty());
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
            "workflowPath": ROOT, "kind": "integration", "integration": agent, "replacedIntegration": null, "requirement": side,
            "ordinal": 0, "step": null, "source": source, "reason": null,
        });
        if let Some(id) = credential {
            pick["credentialId"] = id.into();
        }
        assert_eq!(
            wait_for_picks(cloud, &self.offer, 1).await,
            json!({
                "schemaVersion": 3,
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

#[tokio::test]
async fn codex_sign_in_is_selected_for_each_runs_actor_on_a_shared_runner() {
    // SC-SIGNIN-16
    let sign_ins = SignInCloud::session("codex", "device_code");
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());

    cloud.coding_agent_key("openai", "org", ORG_AGENT_KEY, 2);
    let witnesses = Witnesses::new();
    let program = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
    fs::copy(
        program.path_directory().join("codex"),
        witnesses.path("codex"),
    )
    .unwrap();

    let mut workflow = observer("TREE_CREDENTIAL_BEFORE", &["CODEX_HOME"], false);
    workflow["name"] = "observeCodexSignIn".into();
    workflow["requires"] = json!({"integrations": {"codex": {"as": "any"}}});
    workflow["steps"]["observe"]["command"]["argv"][2] = json!(
        r#"env > "$TREE_CREDENTIAL_BEFORE"
           cat "$CODEX_HOME/auth.json" > "$TREE_CREDENTIAL_AFTER""#
    );
    workflow["environmentPassthrough"]
        .as_array_mut()
        .unwrap()
        .push("TREE_CREDENTIAL_AFTER".into());
    let any = records(&[(ROOT, workflow.clone())]).await;
    workflow["requires"]["integrations"]["codex"]["as"] = "member".into();
    let member = records(&[(ROOT, workflow)]).await;
    let mode = Some("cloud");
    let routes = sign_in_tree_routes(&any, [&member]);
    let mut session = connect_with_routes(routes, &cloud, &witnesses, mode, &[]).await;
    complete_codex_sign_in(&session, &sign_ins, &program).await;
    let sign_in = codex_sign_in_directory(&session);
    assert!(sign_in.join("auth.json").is_file());

    let ada = offer_in_mode(any.numbered_offer_without_source(ROOT, 100), mode);
    cloud.step_sign_in(&ada, StepSignIn::Ada(GENERATION));
    session.start_numbered(&ada, 101).await;
    session.finish_tree(&ada, "succeeded").await;
    assert_eq!(
        environment(&witnesses.path("before"))["CODEX_HOME"],
        sign_in.to_str().unwrap()
    );

    let bob = offer_in_mode(any.numbered_offer_without_source(ROOT, 200), mode);
    session.start_numbered(&bob, 201).await;
    session.finish_tree(&bob, "succeeded").await;
    let bob_environment = fs::read_to_string(witnesses.path("before")).unwrap();
    assert!(!bob_environment.contains(sign_in.to_str().unwrap()));
    let bob_auth: Value =
        serde_json::from_slice(&fs::read(witnesses.path("after")).unwrap()).unwrap();
    assert_eq!(
        bob_auth,
        json!({"OPENAI_API_KEY": coding_agent_key_material("openai", 2)})
    );

    let bob_member = offer_in_mode(member.numbered_offer_without_source(ROOT, 300), mode);
    session.start_numbered(&bob_member, 301).await;
    let wait = wait_for_wait(&mut session, &bob_member, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "codex", "met": false, "reason": "missing", "repairers": ["member"]}])
    );
    session.cancel_forcibly(&bob_member, 310).await;
    session.finish_tree(&bob_member, "cancelled").await;

    let no_member = offer_in_mode(member.numbered_offer_without_source(ROOT, 400), mode);
    cloud.step_sign_in(&no_member, StepSignIn::NoMember);
    session.start_numbered(&no_member, 401).await;
    let terminal = session
        .until("the assignment's failure or credential wait", |frame| {
            frame["payload"]["assignmentId"] == no_member["payload"]["assignmentId"]
                && (frame["type"] == "execution_finished"
                    || (frame["type"] == "tree_progress"
                        && frame["payload"]["wait"]["kind"] == "credential"))
        })
        .await;
    assert_eq!(terminal["type"], "execution_finished", "{terminal}");
    assert_eq!(
        terminal["payload"]["outcome"]["primaryIssue"]["detail"]["code"],
        "credential_unavailable"
    );
    assert_eq!(
        terminal["payload"]["diagnostic"],
        json!({"credentialProvider": "codex", "credentialCause": "no_member"})
    );
    assert!(cloud.requests(LOGIN).is_empty());
}

async fn complete_codex_sign_in(
    session: &AssignmentSession,
    cloud: &SignInCloud,
    program: &CodexDeviceProgram,
) {
    assert_synced(session).await;
    program.approve();
    let cloud = cloud.clone();
    tokio::task::spawn_blocking(move || {
        cloud.wait_for_matching("signIns", |report| {
            report["state"] == "signed_in" && report["generation"] == GENERATION
        });
    })
    .await
    .unwrap();
}

fn codex_sign_in_directory(session: &AssignmentSession) -> PathBuf {
    session
        .state_directory()
        .join(".runner-agent-login/sign-ins")
        .join(SESSION_ID)
}

#[cfg(target_os = "linux")]
struct ClaudeStepView {
    session: AssignmentSession,
    cloud: Cloud,
    witnesses: Witnesses,
    directory: PathBuf,
    _program: SignInProgram,
    _stand_in: ClaudeCodeStandIn,
}

#[cfg(target_os = "linux")]
async fn claude_step_view<const N: usize>(
    primary: &RunRecordStore,
    alternatives: [&RunRecordStore; N],
) -> ClaudeStepView {
    let sign_ins = SignInCloud::starting();
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
    let witnesses = Witnesses::new();
    let observation = witnesses.path("release");
    let stand_in = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let program = SignInProgram::with_step(
        false,
        &format!(
            r#"
            env > {observation} || exit 1
            if has_sign_in; then
                printf 'LOGIN_MARKER=present\n' >> {observation} || exit 1
            fi
            {{ IFS= read -r sign_ins; IFS= read -r ada; }} < {paths} || exit 1
            ls -A "$sign_ins" > {listing} || exit 1
            if cat "$ada/signed-in" > /dev/null 2>&1; then
                printf 'login-marker-readable\n' >> {listing} || exit 1
            fi
            exec {stand_in} "$@"
            "#,
            observation = quote(observation.to_str().unwrap()),
            paths = quote(witnesses.path("after").to_str().unwrap()),
            listing = quote(witnesses.path("agent-view").to_str().unwrap()),
            stand_in = quote(stand_in.path_directory().join("claude").to_str().unwrap()),
        ),
    );
    fs::copy(
        program.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();

    let routes = sign_in_tree_routes(primary, alternatives);
    let session = connect_with_routes(routes, &cloud, &witnesses, Some("cloud"), &[]).await;
    complete_sign_in(&session, &sign_ins, GENERATION).await;
    let directory = actor_sign_in_directory(&session, &program);
    assert!(directory.join("signed-in").is_file());
    let pid = program.login_parent();
    assert!(Path::new("/proc").join(pid.to_string()).exists());
    fs::write(
        witnesses.path("after"),
        format!(
            "{}\n{}\n{pid}\n",
            directory.parent().unwrap().display(),
            directory.display()
        ),
    )
    .unwrap();
    ClaudeStepView {
        session,
        cloud,
        witnesses,
        directory,
        _program: program,
        _stand_in: stand_in,
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn runner_step_view_hides_another_actors_claude_sign_in() {
    // SC-SIGNIN-11
    let mut bob = observer(
        "TREE_CREDENTIAL_BEFORE",
        &[
            "TREE_CREDENTIAL_AFTER",
            "CLAUDE_CONFIG_DIR",
            "ANTHROPIC_API_KEY",
        ],
        false,
    );
    bob["name"] = "observeSignInIsolation".into();
    bob["requires"] = json!({"integrations": {"claude_code": {"as": "any"}}});
    bob["steps"]["observe"]["command"]["argv"][2] = json!(
        r#"
        { IFS= read -r sign_ins; IFS= read -r ada; IFS= read -r runner_pid; } < "$TREE_CREDENTIAL_AFTER"
        ls -A "$sign_ins" > "$TREE_CREDENTIAL_BEFORE"
        if cat "$ada/signed-in" > /dev/null 2>&1; then
            printf 'login-marker-readable\n' >> "$TREE_CREDENTIAL_BEFORE"
        fi
        if ls "/proc/$runner_pid" > /dev/null 2>&1; then
            printf 'runner-process-visible\n' >> "$TREE_CREDENTIAL_BEFORE"
        fi
    "#
    );
    let bob_records = records(&[(ROOT, bob)]).await;
    let ada_records = agent_records(&sign_in_agent_workflow().to_string()).await;
    let mode = Some("cloud");
    let mut view = claude_step_view(&ada_records, [&bob_records]).await;

    let bob = offer_in_mode(bob_records.numbered_offer_without_source(ROOT, 100), mode);
    view.session.start_numbered(&bob, 101).await;
    view.session.finish_tree(&bob, "succeeded").await;
    assert!(
        view.cloud
            .requests(SIGN_IN)
            .iter()
            .any(|request| { request["assignmentId"] == bob["payload"]["assignmentId"] })
    );
    assert_eq!(
        fs::read_to_string(view.witnesses.path("before")).unwrap(),
        ""
    );

    let ada = offer_in_mode(ada_records.numbered_offer_without_source(ROOT, 200), mode);
    view.cloud.step_sign_in(&ada, StepSignIn::Ada(GENERATION));
    view.session.start_numbered(&ada, 201).await;
    view.session.finish_tree(&ada, "succeeded").await;
    assert_step_sign_in(
        &view.witnesses.path("release"),
        view.directory.to_str().unwrap(),
        None,
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn runner_step_view_hides_another_actors_sign_in_from_an_agent_step() {
    let records = agent_records(&sign_in_agent_workflow().to_string()).await;
    let mut view = claude_step_view(&records, []).await;
    let bob = offer_in_mode(
        records.numbered_offer_without_source(ROOT, 100),
        Some("cloud"),
    );
    view.session.start_numbered(&bob, 101).await;
    view.session.finish_tree(&bob, "succeeded").await;

    assert_eq!(
        fs::read_to_string(view.witnesses.path("agent-view")).unwrap(),
        ""
    );
    assert_step_sign_in(
        &view.witnesses.path("release"),
        view.directory.to_str().unwrap(),
        Some(&coding_agent_key_material("anthropic", 2)),
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn runner_step_view_survives_unmounting_and_a_nested_namespace() {
    let mut workflow = observer("TREE_CREDENTIAL_BEFORE", &["TREE_CREDENTIAL_AFTER"], false);
    workflow["name"] = "observeSignInIsolationAfterUnmounting".into();
    workflow["requires"] = json!({"integrations": {"claude_code": {"as": "any"}}});
    workflow["steps"]["observe"]["command"]["argv"][2] = json!(
        r#"
        python3 -I -c '
import ctypes
import json
import os
from pathlib import Path
from sys import argv

paths, witness = map(Path, argv[1:])
sign_ins, ada, _ = paths.read_text().splitlines()
libc = ctypes.CDLL(None, use_errno=True)
MNT_DETACH = 2
CLONE_NEWNS, CLONE_NEWUSER = 0x00020000, 0x10000000

def view_after_unmounting():
    unmounted = libc.umount2(os.fsencode(sign_ins), MNT_DETACH) == 0
    try:
        Path(ada, "signed-in").read_bytes()
    except (FileNotFoundError, PermissionError):
        readable = False
    else:
        readable = True
    return {"unmounted": unmounted, "listing": sorted(os.listdir(sign_ins)), "readable": readable}

seen = {"step": view_after_unmounting()}
# Keep the step identity so the process can still write its witness.
uid, gid = os.getuid(), os.getgid()
if libc.unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0:
    Path("/proc/self/setgroups").write_text("deny")
    Path("/proc/self/uid_map").write_text(f"{uid} {uid} 1")
    Path("/proc/self/gid_map").write_text(f"{gid} {gid} 1")
    seen["nested"] = view_after_unmounting()
witness.write_text(json.dumps(seen))
        ' "$TREE_CREDENTIAL_AFTER" "$TREE_CREDENTIAL_BEFORE"
        "#
    );
    let bob_records = records(&[(ROOT, workflow)]).await;
    let ada_records = agent_records(&sign_in_agent_workflow().to_string()).await;
    let mut view = claude_step_view(&ada_records, [&bob_records]).await;
    let bob = offer_in_mode(
        bob_records.numbered_offer_without_source(ROOT, 100),
        Some("cloud"),
    );
    view.session.start_numbered(&bob, 101).await;
    view.session.finish_tree(&bob, "succeeded").await;

    let seen: Value =
        serde_json::from_slice(&fs::read(view.witnesses.path("before")).unwrap()).unwrap();
    let hidden = json!({"unmounted": false, "listing": [], "readable": false});
    assert_eq!(seen, json!({"step": hidden, "nested": hidden}));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn runner_step_view_gives_a_step_only_its_actors_codex_sign_in() {
    let sign_ins = SignInCloud::session("codex", "device_code");
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    cloud.coding_agent_key("openai", "org", ORG_AGENT_KEY, 2);
    let witnesses = Witnesses::new();
    let program = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
    fs::copy(
        program.path_directory().join("codex"),
        witnesses.path("codex"),
    )
    .unwrap();

    let workflow = json!({
        "schemaVersion": 1,
        "name": "observeCodexSignInView",
        "requires": {"integrations": {"codex": {"as": "any"}}},
        "environmentPassthrough": [
            "TREE_CREDENTIAL_BEFORE", "TREE_CREDENTIAL_AFTER", "TREE_CREDENTIAL_RELEASE"
        ],
        "steps": {"observe": {"kind": "cmd", "command": {"argv": ["sh", "-ec", r#"
            { IFS= read -r sign_ins; IFS= read -r ada; } < "$TREE_CREDENTIAL_AFTER"
            ls -A "$sign_ins" > "$TREE_CREDENTIAL_BEFORE"
            if [ "$CODEX_HOME" = "$ada" ]; then
                printf 'written by the step\n' > "$CODEX_HOME/step-write"
            else
                if cat "$ada/auth.json" > /dev/null 2>&1; then
                    printf 'other-sign-in-readable\n' >> "$TREE_CREDENTIAL_BEFORE"
                fi
                cat "$CODEX_HOME/auth.json" > "$TREE_CREDENTIAL_RELEASE"
            fi
        "#]}}}
    });
    let records = records(&[(ROOT, workflow)]).await;
    let mode = Some("cloud");
    let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
    complete_codex_sign_in(&session, &sign_ins, &program).await;
    let sign_in = codex_sign_in_directory(&session);
    assert!(sign_in.join("auth.json").is_file());
    fs::write(
        witnesses.path("after"),
        format!(
            "{}\n{}\n",
            sign_in.parent().unwrap().display(),
            sign_in.display()
        ),
    )
    .unwrap();

    let bob = offer_in_mode(records.numbered_offer_without_source(ROOT, 100), mode);
    session.start_numbered(&bob, 101).await;
    session.finish_tree(&bob, "succeeded").await;
    assert_eq!(fs::read_to_string(witnesses.path("before")).unwrap(), "");
    let bob_auth: Value =
        serde_json::from_slice(&fs::read(witnesses.path("release")).unwrap()).unwrap();
    assert_eq!(
        bob_auth,
        json!({"OPENAI_API_KEY": coding_agent_key_material("openai", 2)})
    );

    let ada = offer_in_mode(records.numbered_offer_without_source(ROOT, 200), mode);
    cloud.step_sign_in(&ada, StepSignIn::Ada(GENERATION));
    session.start_numbered(&ada, 201).await;
    session.finish_tree(&ada, "succeeded").await;
    assert_eq!(
        fs::read_to_string(witnesses.path("before")).unwrap(),
        format!("{SESSION_ID}\n")
    );
    assert_eq!(
        fs::read_to_string(sign_in.join("step-write")).unwrap(),
        "written by the step\n"
    );
}

#[tokio::test]
async fn claude_sign_in_is_selected_for_each_runs_actor_on_a_shared_runner() {
    let sign_ins = SignInCloud::starting();
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    cloud.coding_agent_key("anthropic", "member", MEMBER_AGENT_KEY, 1);
    cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
    let witnesses = Witnesses::new();
    let observation = witnesses.path("before");
    let refuse = witnesses.path("refuse");
    let success = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let refused = ClaudeKeyFailure::Unauthorized.stand_in();
    let program = SignInProgram::with_step(
        false,
        &format!(
            "case \" $* \" in\n\
             *' --model fixture/claude '*)\n\
                 env > {observation};\n\
                 if has_sign_in; then\n\
                     printf 'LOGIN_MARKER=present\\n' >> {observation};\n\
                 fi;\n\
                 if [ -f {refuse} ]; then rm {refuse}; exec {refused} \"$@\"; fi;\n\
                 ;;\n\
             esac;\n\
             exec {success} \"$@\"",
            observation = quote(observation.to_str().unwrap()),
            refuse = quote(refuse.to_str().unwrap()),
            refused = quote(refused.path_directory().join("claude").to_str().unwrap()),
            success = quote(success.path_directory().join("claude").to_str().unwrap()),
        ),
    );
    fs::copy(
        program.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();
    let mut any = sign_in_agent_workflow();
    let any_document = any.to_string();
    any["name"] = "observeMemberSignIn".into();
    any["requires"]["integrations"]["claude_code"]["as"] = "member".into();
    let member_document = any.to_string();
    let records = agent_records(&any_document).await;
    let member_records = agent_records(&member_document).await;
    let forwards_token = sign_in_forward_records("CLAUDE_CODE_OAUTH_TOKEN").await;
    let forwards_dir = sign_in_forward_records("CLAUDE_CONFIG_DIR").await;
    let routes = sign_in_tree_routes(&records, [&member_records, &forwards_token, &forwards_dir]);
    let mode = Some("cloud");
    let service: Vec<_> = SERVICE_BLOCKED
        .iter()
        .copied()
        .chain([(BEDROCK_SELECTOR, "1")])
        .collect();
    cloud.declare_bedrock();
    let mut session = connect_with_routes(routes, &cloud, &witnesses, mode, &service).await;
    // The sync that starts the sign-in reports the participant's status while it awaits code.
    complete_sign_in(&session, &sign_ins, GENERATION).await;
    let directory = actor_sign_in_directory(&session, &program);
    let actor_path = directory.to_str().unwrap();
    let member_key = coding_agent_key_material("anthropic", 1);
    let org_key = coding_agent_key_material("anthropic", 2);

    for (number, who, expected) in [
        (100, Some(StepSignIn::Ada(GENERATION)), None),
        (200, None, Some(member_key.as_str())),
        (300, None, Some(org_key.as_str())),
        (400, Some(StepSignIn::NoMember), Some(org_key.as_str())),
    ] {
        if number == 300 {
            cloud
                .0
                .lock()
                .unwrap()
                .coding_agent_keys
                .remove(&("anthropic", "member"));
        }
        let offer = offer_in_mode(records.numbered_offer_without_source(ROOT, number), mode);
        if number == 100 {
            cloud.step_sign_in(&offer, StepSignIn::AssignmentNotCurrent);
        } else if let Some(who) = who {
            cloud.step_sign_in(&offer, who);
        }
        session.start_numbered(&offer, number + 1).await;
        if number == 100 {
            let pending = cloud.clone();
            tokio::task::spawn_blocking(move || {
                poll_until(
                    "the runner to ask Cloud again about Ada's assignment",
                    || pending.requests(SIGN_IN).len(),
                    |attempts| *attempts >= 2,
                );
            })
            .await
            .unwrap();
            assert!(!observation.exists());
            assert!(cloud.requests(SECRET).is_empty());
            cloud.step_sign_in(&offer, who.unwrap());
        }
        session.finish_tree(&offer, "succeeded").await;
        assert_step_sign_in(&observation, actor_path, expected);
        if number == 100 {
            let expected: Value = serde_json::from_str(include_str!(
                "../fixtures/runner-credential-sources/v3/sign-in-request.json"
            ))
            .unwrap();
            let report = wait_for_picks(&cloud, &offer, 1).await;
            assert_eq!(report["picks"], expected["picks"]);
        }
    }

    let offer = offer_in_mode(
        member_records.numbered_offer_without_source(ROOT, 500),
        mode,
    );
    session.start_numbered(&offer, 501).await;
    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"][0]["provider"],
        "claude_code"
    );
    session.cancel_forcibly(&offer, 510).await;
    session.finish_tree(&offer, "cancelled").await;

    fs::write(&refuse, []).unwrap();
    let offer = offer_in_mode(records.numbered_offer_without_source(ROOT, 600), mode);
    cloud.step_sign_in(&offer, StepSignIn::Ada(GENERATION));
    session.start_numbered(&offer, 601).await;
    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(wait["credential"]["requirements"][0]["reason"], "refused");
    assert_step_sign_in(&observation, actor_path, None);
    session.cancel_forcibly(&offer, 610).await;
    session.finish_tree(&offer, "cancelled").await;

    let offer = offer_in_mode(records.numbered_offer_without_source(ROOT, 700), mode);
    cloud.step_sign_in(&offer, StepSignIn::Ada(GENERATION));
    session.start_numbered(&offer, 701).await;
    session.finish_tree(&offer, "succeeded").await;
    assert_step_sign_in(&observation, actor_path, Some(&org_key));

    sign_ins.renew();
    complete_sign_in(&session, &sign_ins, GENERATION + 1).await;
    let renewed_directory = directory.with_file_name(RENEWAL_ID);
    let actor_path = renewed_directory.to_str().unwrap();
    for (number, records) in [
        (800, &records),
        (900, &forwards_token),
        (1000, &forwards_dir),
    ] {
        let offer = offer_in_mode(records.numbered_offer_without_source(ROOT, number), mode);
        cloud.step_sign_in(&offer, StepSignIn::Ada(GENERATION + 1));
        session.start_numbered(&offer, number + 1).await;
        session.finish_tree(&offer, "succeeded").await;
        let expected = [("CLAUDE_CONFIG_DIR", actor_path)];
        assert_step_variables(
            &environment(&observation),
            &[
                "CLAUDE_CONFIG_DIR",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "ANTHROPIC_API_KEY",
            ],
            if number == 900 { &[] } else { &expected },
        );
    }
    let asked: Vec<_> = cloud
        .requests(SIGN_IN)
        .into_iter()
        .map(|request| {
            assert_eq!(request["bootId"], session.hello["bootId"]);
            request["assignmentId"].as_str().unwrap().to_owned()
        })
        .collect();
    assert!(!asked.contains(&format!("asn_{:026}", 900)));
    assert!(asked.contains(&format!("asn_{:026}", 1000)));
}

// SC-RUNNERCRED-20
#[tokio::test]
async fn a_kept_credential_wait_continues_when_its_actor_signs_in() {
    let sign_ins = SignInCloud::starting();
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    let witnesses = Witnesses::new();
    let observation = witnesses.path("before");
    let host_home = witnesses.path("host-claude");
    fs::create_dir(&host_home).unwrap();
    let success = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let refused = ClaudeKeyFailure::Unauthorized.stand_in();
    let program = SignInProgram::with_step(
        false,
        &format!(
            "case \" $* \" in\n\
             *' --model fixture/claude '*)\n\
                 env > {observation};\n\
                 if [ ! -f \"${{CLAUDE_CONFIG_DIR-}}/signed-in\" ]; then exec {refused} \"$@\"; fi;\n\
                 ;;\n\
             esac;\n\
             exec {success} \"$@\"",
            observation = quote(observation.to_str().unwrap()),
            refused = quote(refused.path_directory().join("claude").to_str().unwrap()),
            success = quote(success.path_directory().join("claude").to_str().unwrap()),
        ),
    );
    fs::copy(
        program.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();
    let mut workflow = sign_in_agent_workflow();
    workflow.as_object_mut().unwrap().remove("requires");
    workflow["environmentPassthrough"] = json!(["CLAUDE_CONFIG_DIR"]);
    let records = agent_records(&workflow.to_string()).await;
    let offer = records.offer_without_source(ROOT);
    cloud.run_actor(&offer, true);
    let host_home = host_home.to_str().unwrap();
    let mut session = connect(
        &records,
        &cloud,
        &witnesses,
        None,
        &[("CLAUDE_CONFIG_DIR", host_home)],
    )
    .await;
    session.start(&offer).await;
    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "claude_code", "met": false, "reason": "refused", "repairers": ["member", "org", "host"]}])
    );
    assert_eq!(environment(&observation)["CLAUDE_CONFIG_DIR"], host_home);

    complete_sign_in(&session, &sign_ins, GENERATION).await;
    cloud.step_sign_in(&offer, StepSignIn::Ada(GENERATION));
    let finish = session
        .until_before_ack_within("execution_finished", Duration::from_secs(60), |frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    session.socket.acknowledge(&finish).await.unwrap();
    let actor_home = actor_sign_in_directory(&session, &program);
    assert_eq!(
        environment(&observation)["CLAUDE_CONFIG_DIR"],
        actor_home.to_str().unwrap()
    );
}

#[tokio::test]
async fn a_kept_exhausted_wait_continues_once_its_reported_reset_has_passed() {
    for (member, repairers) in [
        (true, &["member", "org", "host"][..]),
        (false, &["org", "host"][..]),
    ] {
        let cloud = Cloud::default();
        let witnesses = Witnesses::new();
        let launches = witnesses.path("launches");
        let exhausted = ClaudeKeyFailure::UsageLimit.stand_in();
        let success = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
        fs::write(
            witnesses.path("claude"),
            format!(
                r#"#!/bin/sh
program={success}
case " $* " in
    *' --model fixture/claude '*)
        if [ ! -f {launches} ]; then program={exhausted}; fi
        printf '%s\n' launch >> {launches} || exit 1
        ;;
esac
exec "$program" "$@"
"#,
                launches = quote(launches.to_str().unwrap()),
                exhausted = quote(exhausted.path_directory().join("claude").to_str().unwrap()),
                success = quote(success.path_directory().join("claude").to_str().unwrap()),
            ),
        )
        .unwrap();
        let records = agent_records(&sign_in_agent_workflow().to_string()).await;
        let offer = records.offer_without_source(ROOT);
        cloud.run_actor(&offer, member);
        if !member {
            cloud.step_sign_in(&offer, StepSignIn::NoMember);
        }
        let mut session = connect(
            &records,
            &cloud,
            &witnesses,
            None,
            &[("CLAUDE_CODE_OAUTH_TOKEN", "host-sign-in")],
        )
        .await;
        session.start(&offer).await;
        let wait = wait_for_wait(&mut session, &offer, "credential").await;
        assert_eq!(
            wait["credential"]["requirements"],
            json!([{
                "provider": "claude_code", "met": false, "reason": "exhausted",
                "resetsAt": "2025-10-24T20:00:00Z", "repairers": repairers,
            }]),
            "{wait}"
        );
        assert!(wait.get("release").is_none(), "{wait}");

        session.finish_tree(&offer, "succeeded").await;
        assert_eq!(fs::read_to_string(&launches).unwrap().lines().count(), 2);
        assert!(
            session
                .observed
                .iter()
                .all(|frame| frame["type"] != "execution_released"),
            "{:?}",
            session.observed
        );
    }
}

#[tokio::test]
async fn a_retry_leases_a_refused_sign_in_again() {
    let sign_ins = SignInCloud::starting();
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    let witnesses = Witnesses::new();
    let launches = witnesses.path("launches");
    let refused = ClaudeKeyFailure::Unauthorized.stand_in();
    let success = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let program = SignInProgram::with_step(
        false,
        &format!(
            r#"
program={success}
if [ ! -f {launches} ]; then program={refused}; fi
printf '%s\n' "${{CLAUDE_CONFIG_DIR-}}" >> {launches} || exit 1
exec "$program" "$@"
"#,
            launches = quote(launches.to_str().unwrap()),
            refused = quote(refused.path_directory().join("claude").to_str().unwrap()),
            success = quote(success.path_directory().join("claude").to_str().unwrap()),
        ),
    );
    fs::copy(
        program.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();
    let records = agent_records(&sign_in_agent_workflow().to_string()).await;
    let offer = records.offer_without_source(ROOT);
    let mut session = connect(&records, &cloud, &witnesses, None, &[]).await;
    complete_sign_in(&session, &sign_ins, GENERATION).await;
    let actor_home = actor_sign_in_directory(&session, &program);
    let actor_home = actor_home.to_str().unwrap();
    cloud.run_actor(&offer, true);
    cloud.step_sign_in(&offer, StepSignIn::Ada(GENERATION));
    session.start(&offer).await;

    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"][0]["reason"], "refused",
        "{wait}"
    );
    wait_for_credential_requests(&cloud, &offer, SIGN_IN, 2).await;
    let initial = fs::read_to_string(&launches).unwrap();
    assert_eq!(initial.lines().collect::<Vec<_>>(), [actor_home]);

    let applied = send_control(
        &mut session,
        &offer,
        4,
        json!({"kind": "retry", "wait": control_wait(&wait)}),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["actionOutcome"], "succeeded",
        "{applied}"
    );
    session.finish_tree(&offer, "succeeded").await;
    let retried = fs::read_to_string(&launches).unwrap();
    assert_eq!(
        retried.lines().collect::<Vec<_>>(),
        [actor_home, actor_home]
    );
}

#[tokio::test]
async fn retries_keep_then_continue_a_two_level_credential_wait() {
    let witnesses = Witnesses::new();
    let host_home = witnesses.path("host-claude");
    fs::create_dir(&host_home).unwrap();
    let refused = ClaudeKeyFailure::Unauthorized.stand_in();
    let success = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    fs::write(
        witnesses.path("claude"),
        format!(
            "#!/bin/sh\n\
             if [ -f \"${{CLAUDE_CONFIG_DIR-}}/repaired\" ]; then exec {success} \"$@\"; fi\n\
             exec {refused} \"$@\"\n",
            success = quote(success.path_directory().join("claude").to_str().unwrap()),
            refused = quote(refused.path_directory().join("claude").to_str().unwrap()),
        ),
    )
    .unwrap();

    let mut leaf = sign_in_agent_workflow();
    let properties = leaf.as_object_mut().unwrap();
    properties.remove("name");
    properties.remove("requires");
    leaf["environmentPassthrough"] = json!(["CLAUDE_CONFIG_DIR"]);
    let records = RunRecordStore::start(&[
        TreeFile {
            path: ROOT,
            bytes: b"schemaVersion: 1
name: nestedCredentialWait
environmentPassthrough: [CLAUDE_CONFIG_DIR]
inputs:
  parts: {kind: json, default: parts.json}
outcomes: [succeeded, failed]
steps:
  parts:
    kind: workflow
    workflow: part.yaml
    forEach: inputs.parts
    on: {succeeded: exit.succeeded, failed: exit.failed}
",
            executable: false,
        },
        TreeFile {
            path: "parts.json",
            bytes: br#"["only"]"#,
            executable: false,
        },
        TreeFile {
            path: "part.yaml",
            bytes: b"schemaVersion: 1
environmentPassthrough: [CLAUDE_CONFIG_DIR]
outcomes: [succeeded, failed]
steps:
  partBuild:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.succeeded, failed: exit.failed}
",
            executable: false,
        },
        TreeFile {
            path: "build.yaml",
            bytes: leaf.to_string().as_bytes(),
            executable: false,
        },
        TreeFile {
            path: "system.md",
            bytes: b"Exercise the fixture harness.",
            executable: false,
        },
    ])
    .await;
    let cloud = Cloud::default();
    let offer = records.offer_without_source(ROOT);
    cloud.run_actor(&offer, true);
    let mut session = connect(
        &records,
        &cloud,
        &witnesses,
        None,
        &[("CLAUDE_CONFIG_DIR", host_home.to_str().unwrap())],
    )
    .await;
    session.start(&offer).await;
    let wait = wait_for_wait(&mut session, &offer, "credential").await;

    let applied = send_control(
        &mut session,
        &offer,
        4,
        json!({"kind": "retry", "wait": control_wait(&wait)}),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(applied["payload"]["actionOutcome"], "waiting", "{applied}");
    let again = wait_for_wait(&mut session, &offer, "credential").await;
    let since = |wait: &Value| {
        time::OffsetDateTime::parse(
            wait["since"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
    };
    assert!(since(&again) > since(&wait), "{wait} -> {again}");
    for wait in [&wait, &again] {
        assert_eq!(
            wait["step"],
            json!(["parts", {"item": 1}, "partBuild", "invoke"]),
            "{wait}"
        );
        assert_eq!(
            wait["credential"]["requirements"][0]["reason"], "refused",
            "{wait}"
        );
    }

    // Repair the host login in place so polling cannot identify a different credential.
    fs::write(host_home.join("repaired"), b"").unwrap();
    let applied = send_control(
        &mut session,
        &offer,
        5,
        json!({"kind": "retry", "wait": control_wait(&again)}),
    )
    .await;
    assert_eq!(applied["payload"]["outcome"], "applied", "{applied}");
    assert_eq!(
        applied["payload"]["actionOutcome"], "succeeded",
        "{applied}"
    );
    session.finish_tree(&offer, "succeeded").await;
    session.wait_for_idle().await;
    session.flush_observations().await;
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != "execution_aborted"),
        "{:?}",
        session.observed
    );
}

// SC-RUNNERCRED-22
#[tokio::test]
async fn a_codex_step_with_nothing_to_use_waits_as_missing_until_its_actor_signs_in() {
    let sign_ins = SignInCloud::session("codex", "device_code");
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    let witnesses = Witnesses::new();
    let host_home = witnesses.path("host-home");
    fs::create_dir(&host_home).unwrap();
    let codex = CodexStandIn::new(&CodexScript::response());
    let device = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
    fs::write(
        witnesses.path("codex"),
        format!(
            r#"#!/bin/sh
case "$1" in
    login) exec {device} "$@" ;;
    *) exec {app_server} "$@" ;;
esac
"#,
            app_server = quote(codex.path_directory().join("codex").to_str().unwrap()),
            device = quote(device.path_directory().join("codex").to_str().unwrap()),
        ),
    )
    .unwrap();

    let mut workflow = sign_in_agent_workflow();
    workflow.as_object_mut().unwrap().remove("requires");
    workflow["agentProfiles"] = json!({"codex": {"harness": {
        "kind": "codex", "config": {"model": "fixture/codex", "effort": "high"}
    }}});
    workflow["steps"]["invoke"]["agent"]["profile"] = "codex".into();
    workflow["environmentPassthrough"] = json!(["CODEX_HOME"]);
    let records = agent_records(&workflow.to_string()).await;
    let offer = records.offer_without_source(ROOT);
    cloud.run_actor(&offer, true);
    let mut session = connect(
        &records,
        &cloud,
        &witnesses,
        None,
        &[("HOME", host_home.to_str().unwrap())],
    )
    .await;
    session.start(&offer).await;
    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "codex", "met": false, "reason": "missing", "repairers": ["member", "org", "host"]}])
    );
    assert!(codex.launches().is_empty());

    complete_codex_sign_in(&session, &sign_ins, &device).await;
    cloud.step_sign_in(&offer, StepSignIn::Ada(GENERATION));
    let finish = session
        .until_before_ack_within("execution_finished", Duration::from_secs(60), |frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    session.socket.acknowledge(&finish).await.unwrap();
    let launch = only_recorded_launch(codex.launches());
    let offered_home = launch
        .process
        .environment
        .iter()
        .find_map(|(name, value)| (name == "CODEX_HOME").then_some(Path::new(value)));
    assert_eq!(
        offered_home,
        Some(codex_sign_in_directory(&session).as_path())
    );
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());
}

fn sign_in_agent_workflow() -> Value {
    json!({
        "schemaVersion": 1,
        "name": "observeActorSignIn",
        "requires": {"integrations": {"claude_code": {"as": "any"}}},
        "agentProfiles": {"claude": {"harness": {
            "kind": "claude_code", "config": {"model": "fixture/claude", "effort": "xhigh"}
        }}},
        "steps": {"invoke": {"kind": "agent", "agent": {
            "profile": "claude", "systemPrompt": "system.md", "message": {
                "text": [{"file": "system.md"}]
            }
        }}}
    })
}

fn sign_in_tree_routes<const N: usize>(
    primary: &RunRecordStore,
    alternatives: [&RunRecordStore; N],
) -> impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + use<N> {
    let alternatives = alternatives.map(|store| {
        let offer = store.offer_without_source(ROOT);
        (
            offer["payload"]["executionSpec"]["workflowTree"]["digest"].clone(),
            store.routes(),
        )
    });
    let routes = primary.routes();
    move |route: &[u8], request: &[u8]| {
        if route == b"/v1/runner/workflow-trees/download-capabilities" {
            let (_, body) = split_request(request).unwrap();
            let body: Value = serde_json::from_slice(body).unwrap();
            if let Some((_, alternative)) = alternatives
                .iter()
                .find(|(digest, _)| *digest == body["digest"])
            {
                return alternative(route, request);
            }
        }
        routes(route, request)
    }
}

async fn agent_records(document: &str) -> RunRecordStore {
    RunRecordStore::start(&[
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
    .await
}

async fn sign_in_forward_records(variable: &str) -> RunRecordStore {
    let mut workflow = observer("TREE_CREDENTIAL_BEFORE", &[variable], false);
    workflow["name"] = "observeForwardedSignIn".into();
    records(&[(ROOT, workflow)]).await
}

async fn complete_sign_in(session: &AssignmentSession, cloud: &SignInCloud, generation: u64) {
    let _ = sync(session).await;
    let cloud = cloud.clone();
    tokio::task::spawn_blocking(move || {
        cloud.submit(CODE);
        cloud.wait_for_matching("signIns", |report| {
            report["state"] == "signed_in" && report["generation"] == generation
        });
    })
    .await
    .unwrap();
}

fn actor_sign_in_directory(session: &AssignmentSession, program: &SignInProgram) -> PathBuf {
    let (directory, _, _, _) = program.environment();
    let configured = session
        .state_directory()
        .join(".runner-agent-login/sign-ins")
        .join(SESSION_ID);
    assert_eq!(configured.canonicalize().unwrap(), directory);
    configured
}

fn assert_step_sign_in(observation: &Path, actor_path: &str, key: Option<&str>) {
    let env = environment(observation);
    let names = &[
        "CLAUDE_CONFIG_DIR",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "LOGIN_MARKER",
        BEDROCK_SELECTOR,
    ];
    if let Some(key) = key {
        assert_step_variables(&env, names, &[("ANTHROPIC_API_KEY", key)]);
        assert!(env.values().all(|value| !value.contains(actor_path)));
    } else {
        assert_step_variables(
            &env,
            names,
            &[
                ("CLAUDE_CONFIG_DIR", actor_path),
                ("LOGIN_MARKER", "present"),
            ],
        );
    }
}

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

fn failing_coding_agent(failure: ClaudeKeyFailure) -> (ClaudeCodeStandIn, Witnesses) {
    let claude = failure.stand_in();
    let witnesses = Witnesses::new();
    fs::copy(
        claude.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();
    (claude, witnesses)
}

fn coding_agent_failure_workflow(integration: &str) -> Value {
    json!({
        "schemaVersion": 1,
        "name": "observeTokenFailure",
        "requires": {"integrations": {integration: {"as": "any"}}},
        "agentProfiles": {"claude": {"harness": {
            "kind": "claude_code", "config": {"model": "fixture/claude", "effort": "xhigh"}
        }}},
        "steps": {"invoke": {
            "kind": "agent",
            "agent": {
                "profile": "claude", "systemPrompt": "system.md",
                "message": {"text": [{"file": "system.md"}]}
            }
        }}
    })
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

    let (claude, witnesses) = failing_coding_agent(failure);
    // The failed step waits for its credential. A retry resolves it again from the same
    // workflow and assignment while the failure's issued key is still held.
    let records = agent_records(&coding_agent_failure_workflow(integration).to_string()).await;
    let mode = Some("cloud");
    let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
    let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    let accepted = session.expect(&offer, "assignment_accepted").await;
    session.authorize_start(&offer, 2).await;
    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    let mut requirement = json!({
        "provider": "claude_code", "met": false, "reason": "refused", "repairers": ["member", "org"],
    });
    if matches!(failure, ClaudeKeyFailure::UsageLimit) {
        requirement["reason"] = "exhausted".into();
        requirement["resetsAt"] = "2025-10-24T20:00:00Z".into();
    }
    assert_eq!(
        wait["credential"]["requirements"],
        json!([requirement]),
        "{wait}"
    );
    let initial = only_recorded_launch(claude.launches());

    session
        .socket
        .send_frame(&effect(
            &offer,
            "run_control",
            10,
            json!({
                "controlId": format!("rct_{:026}", 10),
                "control": {"kind": "retry", "wait": {"kind": "credential", "since": wait["since"]}}
            }),
        ))
        .await;
    let again = wait_for_wait(&mut session, &offer, "credential").await;
    assert_ne!(again["since"], wait["since"], "{again}");

    let launches = claude.launches();
    assert_eq!(launches.len(), 2, "{launches:?}");
    let retried = launches
        .into_iter()
        .find(|launch| launch.directory != initial.directory)
        .unwrap();
    let variable = |launch: &RecordedLaunch, name: &str| {
        launch
            .process
            .environment
            .iter()
            .find(|(key, _)| key == name)
            .and_then(|(_, value)| value.to_str())
            .map(str::to_owned)
    };
    let matched = integration == "claude_code";
    let recorded = matched && matches!(reply, TokenFailureReply::Recorded);
    if matched {
        let member_key = coding_agent_key_material(provider, 3);
        let next_key = coding_agent_key_material(provider, if recorded { 2 } else { 3 });
        assert_eq!(variable(&initial, "ANTHROPIC_API_KEY"), Some(member_key));
        assert_eq!(variable(&retried, "ANTHROPIC_API_KEY"), Some(next_key));
        assert_eq!(
            cloud.requests(TOKEN_FAILURE)[0],
            failure.expected_report(&accepted["bootId"], &offer),
        );
    } else {
        for launch in [&initial, &retried] {
            assert_eq!(variable(launch, "ANTHROPIC_API_KEY"), None);
            let home = variable(launch, "CODEX_HOME").unwrap();
            let key: Value =
                serde_json::from_slice(&fs::read(Path::new(&home).join("auth.json")).unwrap())
                    .unwrap();
            assert_eq!(
                key,
                json!({"OPENAI_API_KEY": coding_agent_key_material(provider, 3)})
            );
        }
        assert!(cloud.requests(TOKEN_FAILURE).is_empty());
    }

    let mut picks = vec![json!({
        "workflowPath": ROOT, "kind": "integration", "integration": integration, "replacedIntegration": null, "requirement": "any",
        "ordinal": 0, "step": null, "source": "token", "credentialId": MEMBER_AGENT_KEY,
        "reason": null,
    })];
    if recorded {
        picks.push(json!({
            "workflowPath": ROOT, "kind": "integration", "integration": integration, "replacedIntegration": null, "requirement": "any",
            "ordinal": 1, "step": "invoke", "source": "token", "credentialId": ORG_AGENT_KEY,
            "reason": "needs_attention",
        }));
    }
    assert_eq!(
        wait_for_picks(&cloud, &offer, picks.len()).await["picks"],
        json!(picks)
    );

    session.cancel_gracefully(&offer, 20).await;
    session.finish_tree(&offer, "cancelled").await;
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());
    let log = fs::read(session.log_path()).unwrap();
    let records: Vec<_> = complete_records(&log)
        .filter(|record| record["event.name"] == "runner.credential_token_failure")
        .collect();
    if matched && matches!(reply, TokenFailureReply::Unavailable) {
        // The step and its retry each failed on the member's key.
        assert_eq!(records.len(), 2, "{records:?}");
        for record in records {
            assert_eq!(record["um.assignment.id"], offer["payload"]["assignmentId"]);
            assert_eq!(record["error.type"], "http_status");
            assert_eq!(record["um.outcome"], "failure");
            assert!(!record.to_string().contains(MEMBER_AGENT_KEY));
        }
    } else {
        assert!(records.is_empty(), "{records:?}");
    }
}

#[tokio::test]
async fn an_undeclared_coding_agent_step_waits_rather_than_use_a_stored_key() {
    let cloud = Cloud::default();
    cloud.coding_agent_key("anthropic", "member", MEMBER_AGENT_KEY, 3);
    cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
    let witnesses = Witnesses::new();
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    fs::copy(
        claude.path_directory().join("claude"),
        witnesses.path("claude"),
    )
    .unwrap();
    let mut workflow = sign_in_agent_workflow();
    workflow.as_object_mut().unwrap().remove("requires");
    workflow["environmentPassthrough"] = json!(["CLAUDE_CONFIG_DIR", "ANTHROPIC_API_KEY"]);
    let records = agent_records(&workflow.to_string()).await;
    let mode = Some("cloud");
    let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
    cloud.run_actor(&offer, true);
    let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
    session.start(&offer).await;

    let progress = session
        .until("a credential wait or execution finish", |frame| {
            frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && (frame["type"] == "execution_finished"
                    || (frame["type"] == "tree_progress" && frame["payload"]["state"] == "waiting"))
        })
        .await;
    let requests = cloud.requests(SECRET);
    assert!(requests.is_empty(), "{requests:?}");
    assert!(claude.launches().is_empty());
    let wait = &progress["payload"]["wait"];
    assert_eq!(wait["kind"], "credential", "{progress}");
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "claude_code", "met": false, "reason": "missing", "repairers": ["member", "org"]}]),
        "{wait}"
    );
}

#[tokio::test]
async fn claude_code_key_failure_wait_omits_the_member_when_the_run_has_none() {
    let cloud = Cloud::default();
    cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
    let (_claude, witnesses) = failing_coding_agent(ClaudeKeyFailure::Unauthorized);
    let records = agent_records(&coding_agent_failure_workflow("claude_code").to_string()).await;
    let mode = Some("cloud");
    let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
    cloud.step_sign_in(&offer, StepSignIn::NoMember);
    cloud.run_actor(&offer, false);
    let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    session.expect(&offer, "assignment_accepted").await;
    session.authorize_start(&offer, 2).await;

    let wait = wait_for_wait(&mut session, &offer, "credential").await;
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "claude_code", "met": false, "reason": "refused", "repairers": ["org"]}]),
        "{wait}"
    );
}

#[tokio::test]
async fn a_codex_key_failure_is_reported_and_waits_without_a_reset() {
    let mut workflow = coding_agent_failure_workflow("codex");
    workflow["environmentPassthrough"] = json!(["CODEX_HOME"]);
    workflow["agentProfiles"] = json!({"codex": {"harness": {
        "kind": "codex", "config": {"model": "fixture/codex", "effort": "high"}
    }}});
    workflow["steps"]["invoke"]["agent"]["profile"] = "codex".into();
    let records = agent_records(&workflow.to_string()).await;

    for (error, outcome) in [
        ("unauthorized", "refused"),
        ("usageLimitExceeded", "exhausted"),
    ] {
        let cloud = Cloud::default();
        cloud.coding_agent_key("openai", "member", MEMBER_AGENT_KEY, 3);
        cloud.coding_agent_key("openai", "org", ORG_AGENT_KEY, 2);
        let codex = CodexStandIn::new(&codex_failed_turn(error));
        let witnesses = Witnesses::new();
        fs::copy(
            codex.path_directory().join("codex"),
            witnesses.path("codex"),
        )
        .unwrap();
        let mode = Some("cloud");
        let offer = offer_in_mode(records.offer_without_source(ROOT), mode);
        let mut session = connect(&records, &cloud, &witnesses, mode, &[]).await;
        session
            .offer_and_prepare(&offer, time::Duration::minutes(15))
            .await;
        let accepted = session.expect(&offer, "assignment_accepted").await;
        session.authorize_start(&offer, 2).await;
        let progress = session
            .until("a credential wait or execution finish", |frame| {
                frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                    && (frame["type"] == "execution_finished"
                        || (frame["type"] == "tree_progress"
                            && frame["payload"]["state"] == "waiting"))
            })
            .await;
        let wait = &progress["payload"]["wait"];
        assert_eq!(wait["kind"], "credential", "{progress}");
        assert_eq!(
            wait["credential"]["requirements"],
            json!([{"provider": "codex", "met": false, "reason": outcome, "repairers": ["member", "org"]}]),
            "{wait}"
        );

        let mut report: Value = serde_json::from_str(include_str!(
            "../fixtures/runner-credential-token-failure/v1/request.json"
        ))
        .unwrap();
        report["bootId"] = accepted["bootId"].clone();
        report["assignmentId"] = offer["payload"]["assignmentId"].clone();
        report["tokenId"] = MEMBER_AGENT_KEY.into();
        report["outcome"] = outcome.into();
        assert_eq!(cloud.requests(TOKEN_FAILURE), [report]);

        let initial = only_recorded_launch(codex.launches());
        session
            .socket
            .send_frame(&effect(
                &offer,
                "run_control",
                10,
                json!({
                    "controlId": format!("rct_{:026}", 10),
                    "control": {"kind": "retry", "wait": control_wait(wait)}
                }),
            ))
            .await;
        let again = wait_for_wait(&mut session, &offer, "credential").await;
        assert_ne!(again["since"], wait["since"], "{again}");
        let launches = codex.launches();
        assert_eq!(launches.len(), 2, "{launches:?}");
        let retried = launches
            .iter()
            .find(|launch| launch.directory != initial.directory)
            .unwrap();
        for (launch, version) in [(&initial, 3), (retried, 2)] {
            let home = launch
                .process
                .environment
                .iter()
                .find_map(|(name, value)| (name == "CODEX_HOME").then_some(Path::new(value)))
                .unwrap();
            let auth: Value =
                serde_json::from_slice(&fs::read(home.join("auth.json")).unwrap()).unwrap();
            assert_eq!(
                auth,
                json!({"OPENAI_API_KEY": coding_agent_key_material("openai", version)})
            );
        }

        session.cancel_gracefully(&offer, 20).await;
        session.finish_tree(&offer, "cancelled").await;
        session.wait_for_idle().await;
        session.signal_stop();
        assert!(session.wait_for_exit().await.success());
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
async fn claude_code_member_requirement_fails_when_the_run_has_no_member() {
    // SC-SIGNIN-6
    let cloud = Cloud::default();
    let mut step = CodingAgentStep::connect(
        &cloud,
        Some(("claude_code", "member")),
        &[],
        Some("cloud"),
        &[],
    )
    .await;
    cloud.step_sign_in(&step.offer, StepSignIn::NoMember);
    step.accept().await;
    step.session.authorize_start(&step.offer, 2).await;
    let assignment = &step.offer["payload"]["assignmentId"];
    let terminal = step
        .session
        .until("the assignment's failure or credential wait", |frame| {
            frame["payload"]["assignmentId"] == *assignment
                && (frame["type"] == "execution_finished"
                    || (frame["type"] == "tree_progress"
                        && frame["payload"]["wait"]["kind"] == "credential"))
        })
        .await;
    assert_eq!(terminal["type"], "execution_finished", "{terminal}");
    let outcome = &terminal["payload"]["outcome"];
    assert_eq!(outcome["outcome"], "failed", "{terminal}");
    assert_eq!(
        outcome["primaryIssue"]["node"]["id"], "observe",
        "{terminal}"
    );
    assert_eq!(
        outcome["primaryIssue"]["detail"]["code"], "credential_unavailable",
        "{terminal}"
    );
    assert_eq!(
        terminal["payload"]["diagnostic"],
        json!({"credentialProvider": "claude_code", "credentialCause": "no_member"}),
        "{terminal}"
    );
    assert!(!step.witnesses.path("before").exists(), "{terminal}");
}

#[tokio::test]
async fn claude_code_credential_wait_names_the_sides_that_can_repair_it() {
    for (side, sign_in, repairers) in [
        ("member", None, &["member"][..]),
        ("any", None, &["member", "org"][..]),
        ("any", Some(StepSignIn::NoMember), &["org"][..]),
    ] {
        let cloud = Cloud::default();
        let mut step =
            CodingAgentStep::connect(&cloud, Some(("claude_code", side)), &[], Some("cloud"), &[])
                .await;
        if let Some(sign_in) = sign_in {
            cloud.step_sign_in(&step.offer, sign_in);
        }
        step.accept().await;
        assert_eq!(
            step.wait_for_credential().await["requirements"],
            json!([{"provider": "claude_code", "met": false, "reason": "missing", "repairers": repairers}])
        );
    }
}

#[tokio::test]
async fn claude_code_any_uses_the_organization_key_when_no_sign_in_is_available() {
    for sign_in in [None, Some(StepSignIn::NoMember)] {
        let cloud = Cloud::default();
        cloud.coding_agent_key("anthropic", "org", ORG_AGENT_KEY, 2);
        let mut step = CodingAgentStep::connect(
            &cloud,
            Some(("claude_code", "any")),
            &[],
            Some("cloud"),
            &[],
        )
        .await;
        if let Some(sign_in) = sign_in {
            cloud.step_sign_in(&step.offer, sign_in);
        }
        step.accept().await;
        step.run().await;
        assert_step_variables(
            &step.environment(),
            CLAUDE_VARIABLES,
            &[(
                "ANTHROPIC_API_KEY",
                &coding_agent_key_material("anthropic", 2),
            )],
        );
        step.assert_pick(&cloud, "claude_code", "any", "token", Some(ORG_AGENT_KEY))
            .await;
        step.finish().await;
    }
}

#[tokio::test]
async fn coding_agent_credentials_unnamed_falls_back_to_host_and_cloud_waits_without_it() {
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
        // Cloud mode gives the step none of the service's values, so it waits unstarted.
        let cloud = Cloud::default();
        let (step, wait) = CodingAgentStep::waiting(
            &cloud,
            Some(("claude_code", "any")),
            &[BEDROCK_SELECTOR],
            Some("cloud"),
            &service,
        )
        .await;
        assert_eq!(
            wait["requirements"],
            json!([{"provider": "claude_code", "met": false, "reason": "missing", "repairers": ["member", "org"]}])
        );
        step.assert_requests(&cloud, "anthropic", &["any"]);

        let cloud = Cloud::default();
        let step = CodingAgentStep::start(
            &cloud,
            Some(("claude_code", "any")),
            &[BEDROCK_SELECTOR],
            None,
            &service,
        )
        .await;
        assert_step_variables(&step.environment(), CLAUDE_VARIABLES, &[fallback]);
        step.assert_pick(&cloud, "claude_code", "any", "host", None)
            .await;
        step.assert_requests(&cloud, "anthropic", &["any"]);
        step.finish().await;
    }
}

#[tokio::test]
async fn coding_agent_credentials_forwarding_only_the_anthropic_key_never_offers_a_sign_in() {
    for host_key in [None, Some(("ANTHROPIC_API_KEY", "host-key"))] {
        let cloud = Cloud::default();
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
async fn coding_agent_credentials_forwarded_openai_key_waits_for_the_declared_organization_side() {
    // The workflow requires the organization's side, which holds no key, so the step waits
    // in either mode and the service's forwarded key never stands in for it.
    for mode in [None, Some("cloud")] {
        let cloud = Cloud::default();
        let (step, wait) = CodingAgentStep::waiting(
            &cloud,
            Some(("codex", "org")),
            &["OPENAI_API_KEY"],
            mode,
            &[("OPENAI_API_KEY", "host-openai-key")],
        )
        .await;
        assert_eq!(
            wait["requirements"],
            json!([{"provider": "codex", "met": false, "reason": "missing", "repairers": ["org"]}]),
            "{mode:?}"
        );
        step.assert_requests(&cloud, "openai", &["org"]);
    }
}

async fn step_github_member_changes_to(member: GithubReply) {
    let org_generation = 9;
    let cloud = Cloud::with_github(GithubReply::Issued {
        issuer: INSTALLATION_ID,
        generation: org_generation,
        refresh_after_seconds: 600,
    });
    cloud.github_member(GithubReply::NeedsAttention("expired"));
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
        "../fixtures/runner-credential-sources/v3/request.json"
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

// A step whose Cloud token request goes unanswered keeps the token it already holds. Without
// one it waits for Cloud, which the in-crate step credential tests cover.
#[tokio::test]
async fn an_unanswered_step_keeps_its_held_token() {
    let records = repeated_github_step().await;
    let mode = Some("cloud");
    let cloud = Cloud::with_github(installation(1, 600));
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
    assert_eq!(requests[requests_before_resume]["side"], "member");
    let first = witnessed_github_token(&witnesses.path("before"), 1);
    assert_eq!(witnessed_github_token(&witnesses.path("after"), 1), first);
    assert_eq!(fs::read_to_string(first).unwrap(), github_token(1));
    let expected_pick = json!({
        "workflowPath": BEFORE, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
        "ordinal": 0, "step": null, "source": "org_integration", "reason": null,
        "installationId": INSTALLATION_ID,
    });
    let report = wait_for_picks(&cloud, &offer, 1).await;
    assert_eq!(report["picks"], json!([expected_pick]));
    release_step_gate(&gate);
    finish_approval(&mut session, &offer).await;
    session.wait_for_idle().await;
    for report in cloud.requests(SOURCES) {
        assert_eq!(report["picks"], json!([expected_pick]));
    }
}

fn installation(generation: u64, refresh_after_seconds: u64) -> GithubReply {
    GithubReply::Issued {
        issuer: INSTALLATION_ID,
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
    let cloud = Cloud::with_github(GithubReply::NeedsAttention("expired"));
    cloud.github_member(GithubReply::NeedsAttention("expired"));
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
                "workflowPath": BEFORE, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
                "ordinal": 0, "step": null, "source": "org_integration",
                "installationId": INSTALLATION_ID, "reason": null,
            },
            {
                "workflowPath": BEFORE, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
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
    let cloud = Cloud::with_github(GithubReply::NeedsAttention("expired"));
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
                "workflowPath": BEFORE, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
                "ordinal": 0, "step": null, "source": "credential",
                "credentialId": GRANT_ID, "reason": null,
            },
            {
                "workflowPath": BEFORE, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
                "ordinal": 1, "step": "observe", "source": "host", "reason": reason,
            }
        ])
    );
    release_step_gate(&gate);
    finish_approval(&mut session, &offer).await;
}

#[tokio::test]
async fn a_demotion_reports_the_cloud_refusal() {
    tokio::join!(
        github_demotion_reports(GithubReply::Unauthorized, "unauthorized"),
        github_demotion_reports(GithubReply::Revoked, "revoked"),
        github_demotion_reports(GithubReply::NeedsAttention("expired"), "needs_attention"),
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
            "workflowPath": AFTER, "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
            "ordinal": 0, "step": null, "source": "credential",
            "credentialId": GRANT_ID, "reason": null,
        }])
    );
    release_step_gate(&gate);
    finish_approval(&mut session, &next).await;
}

/// Starts `offer` on a runner welcomed in Cloud credential mode and answers the wait its
/// only step entered before it started.
async fn credential_wait_before_the_step(
    records: &RunRecordStore,
    cloud: &Cloud,
    offer: &Value,
    service: &[(&str, &str)],
) -> Value {
    let witnesses = Witnesses::new();
    let mut session = connect(records, cloud, &witnesses, Some("cloud"), service).await;
    session.start(offer).await;
    let wait = wait_for_wait(&mut session, offer, "credential").await;
    assert!(!witnesses.path("before").exists(), "{wait}");
    wait
}

#[tokio::test]
async fn cloud_waits_before_the_step_for_a_revoked_required_github() {
    let records = observed_tree(GITHUB_NAMES, |_| {}).await;
    let cloud = Cloud::with_github(GithubReply::Revoked);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let wait =
        credential_wait_before_the_step(&records, &cloud, &offer, &[("GH_TOKEN", "host-gh-token")])
            .await;
    assert_eq!(wait["step"], json!(["observe"]), "{wait}");
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "github", "met": false, "reason": "missing", "repairers": ["member", "org"]}]),
        "{wait}"
    );
    assert_eq!(cloud.requests(ACCESS_TOKEN)[0]["provider"], "github");
}

#[tokio::test]
async fn cloud_waits_before_the_step_for_a_missing_required_secret() {
    // SC-SECRET-9
    let records = observed_tree(&[], |root| {
        root["requires"]["secrets"] = json!({"DEPLOY_KEY": {"as": "org"}});
    })
    .await;
    let cloud = Cloud::default();
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let frame = session
        .until("the assignment's credential wait or completion", |frame| {
            frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && (frame["type"] == "execution_finished"
                    || (frame["type"] == "tree_progress"
                        && frame["payload"]["wait"]["kind"] == "credential"))
        })
        .await;
    assert_eq!(frame["type"], "tree_progress", "{frame}");
    assert_eq!(
        frame["payload"]["wait"]["credential"]["requirements"],
        json!([{"secret": "DEPLOY_KEY", "met": false, "reason": "missing", "repairers": ["org"]}]),
        "{frame}"
    );
    assert!(!witnesses.path("before").exists(), "{frame}");
}

#[tokio::test]
async fn cloud_waits_for_the_organization_when_a_github_requirement_has_no_member() {
    let records = observed_tree(GITHUB_NAMES, |_| {}).await;
    let cloud = Cloud::with_github(GithubReply::NeedsAttentionNoMember);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let wait = credential_wait_before_the_step(&records, &cloud, &offer, &[]).await;
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "github", "met": false, "reason": "expired", "repairers": ["org"]}]),
        "{wait}"
    );
}

#[tokio::test]
async fn cloud_refusals_give_provider_and_secret_waits_their_reason_and_repairers() {
    let records = observed_tree(GITHUB_NAMES, |_| {}).await;
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    for reason in [
        "expired",
        "refused",
        "exhausted",
        "scope_missing",
        "unverified_authority",
    ] {
        let cloud = Cloud::with_github(GithubReply::NeedsAttention(reason));
        let wait = credential_wait_before_the_step(&records, &cloud, &offer, &[]).await;
        assert_eq!(
            wait["credential"]["requirements"],
            json!([{"provider": "github", "met": false, "reason": reason, "repairers": ["member", "org"]}]),
            "{wait}"
        );
    }

    for (side, reply, reason, repairers) in [
        (
            "member",
            DeployKeyReply::Unauthorized,
            "missing",
            &["member"][..],
        ),
        (
            "any",
            DeployKeyReply::Unauthorized,
            "missing",
            &["member", "org"][..],
        ),
        (
            "any",
            DeployKeyReply::Refused(include_str!(
                "../fixtures/runner-credential-secret/v1/refusal-any-no_member.json"
            )),
            "missing",
            &["org"][..],
        ),
        (
            "any",
            DeployKeyReply::Refused(include_str!(
                "../fixtures/runner-credential-secret/v1/refusal.json"
            )),
            "expired",
            &["member", "org"][..],
        ),
    ] {
        let records = observed_tree(&[], |root| {
            root["requires"]["secrets"]["DEPLOY_KEY"] = json!({"as": side});
        })
        .await;
        let cloud = Cloud::default();
        cloud.0.lock().unwrap().deploy_key = reply;
        let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
        let wait = credential_wait_before_the_step(&records, &cloud, &offer, &[]).await;
        assert_eq!(
            wait["credential"]["requirements"],
            json!([{"secret": "DEPLOY_KEY", "met": false, "reason": reason, "repairers": repairers}]),
            "{wait}"
        );
    }
}

#[tokio::test]
async fn a_member_github_requirement_fails_when_the_run_has_no_member() {
    let records = observed_tree(GITHUB_NAMES, |root| {
        root["requires"]["integrations"]["github"] = json!({"as": "member"});
    })
    .await;
    let cloud = Cloud::with_github(GithubReply::NoMember);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let terminal = session
        .until("the assignment's failure or credential wait", |frame| {
            frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && (frame["type"] == "execution_finished"
                    || (frame["type"] == "tree_progress"
                        && frame["payload"]["wait"]["kind"] == "credential"))
        })
        .await;
    assert_eq!(terminal["type"], "execution_finished", "{terminal}");
    let outcome = &terminal["payload"]["outcome"];
    assert_eq!(outcome["outcome"], "failed", "{terminal}");
    assert_eq!(
        outcome["primaryIssue"]["detail"]["code"], "credential_unavailable",
        "{terminal}"
    );
    assert_eq!(
        terminal["payload"]["diagnostic"],
        json!({"credentialProvider": "github", "credentialCause": "no_member"}),
        "{terminal}"
    );
    assert!(!witnesses.path("before").exists(), "{terminal}");
}

async fn jira_and_secret_tree(with_github: bool) -> RunRecordStore {
    observed_tree(&["JIRA_TOKEN", "DEPLOY_KEY"], |root| {
        root["requires"]["integrations"]["jira-acme"] = json!({"as": "org"});
        root["requires"]["secrets"]["DEPLOY_KEY"] = json!({"as": "org"});
        if with_github {
            root["requires"]["integrations"]["github"] = json!({});
        }
        root["steps"]["observe"]["command"]["argv"][2] = json!(
            r#"printf 'JIRA_TOKEN=%s\nDEPLOY_KEY=%s\n' "$JIRA_TOKEN" "$DEPLOY_KEY" > "$TREE_CREDENTIAL_BEFORE""#
        );
    })
    .await
}

#[tokio::test]
async fn a_credential_wait_lists_every_requirement_and_releases_without_a_host_repairer() {
    let records = jira_and_secret_tree(true).await;
    let cloud = Cloud::with_github(grant());
    cloud
        .0
        .lock()
        .unwrap()
        .providers
        .push(provider("jira-acme", "JIRA_TOKEN", "JIRA_TOKEN_FILE"));
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let wait = released_run(&mut session, &offer, &records, "credential")
        .await
        .wait;
    assert_eq!(wait["step"], json!(["observe"]), "{wait}");
    assert_eq!(
        wait["credential"]["requirements"],
        json!([
            {"provider": "github", "met": true},
            {"provider": "jira-acme", "met": false, "reason": "missing", "repairers": ["org"]},
            {"secret": "DEPLOY_KEY", "met": false, "reason": "missing", "repairers": ["org"]},
        ]),
        "{wait}"
    );
    assert!(wait.get("release").is_some(), "{wait}");
    assert!(!witnesses.path("before").exists());
}

#[tokio::test]
async fn a_continued_run_holds_its_credential_wait_until_every_requirement_is_provided() {
    let records = jira_and_secret_tree(false).await;
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().providers =
        vec![provider("jira-acme", "JIRA_TOKEN", "JIRA_TOKEN_FILE")];
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let released = released_run(&mut session, &offer, &records, "credential").await;

    cloud.0.lock().unwrap().jira_connected = true;
    let next = continuation_offer(&offer, &released, 20);
    session.start_numbered(&next, 21).await;
    let wait = wait_for_wait(&mut session, &next, "credential").await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    assert_eq!(wait["step"], released.wait["step"], "{wait}");
    assert_eq!(wait["credential"], released.wait["credential"], "{wait}");
    let assignment = next["payload"]["assignmentId"].clone();
    wait_for_credential_requests(&cloud, &next, SECRET, 1).await;
    assert!(!witnesses.path("before").exists());

    cloud.0.lock().unwrap().deploy_key = DeployKeyReply::Issued;
    let finish = session
        .until_before_ack_within("execution_finished", Duration::from_secs(60), |frame| {
            frame["type"] == "execution_finished" && frame["payload"]["assignmentId"] == assignment
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    session.socket.acknowledge(&finish).await.unwrap();
    let observed = environment(&witnesses.path("before"));
    assert_eq!(observed["JIRA_TOKEN"], JIRA_TOKEN);
    assert_eq!(observed["DEPLOY_KEY"], "test");
    assert!(!session.observed.iter().any(|frame| {
        frame["type"] == "execution_released" && frame["payload"]["assignmentId"] == assignment
    }));
}

// SC-RUNNERCRED-21
#[tokio::test]
async fn an_organization_can_connect_a_listed_provider_while_its_step_waits() {
    let records = observed_tree(&[], |root| {
        root["requires"]["integrations"]["jira-acme"] = json!({"as": "org"});
        root["steps"]["observe"]["command"]["argv"][2] = json!(
            r#"test -n "$JIRA_TOKEN"
               test "$(cat "$JIRA_TOKEN_FILE")" = "$JIRA_TOKEN"
               printf '%s' "$JIRA_TOKEN" > "$TREE_CREDENTIAL_BEFORE""#
        );
    })
    .await;
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().providers =
        vec![provider("jira-acme", "JIRA_TOKEN", "JIRA_TOKEN_FILE")];
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let released = released_run(&mut session, &offer, &records, "credential").await;
    let wait = &session
        .observed
        .iter()
        .find(|frame| frame["type"] == "tree_progress" && frame["payload"]["state"] == "waiting")
        .unwrap()["payload"]["wait"];
    assert_eq!(wait["step"], json!(["observe"]), "{wait}");
    assert_eq!(
        wait["credential"]["requirements"],
        json!([{"provider": "jira-acme", "met": false, "reason": "missing", "repairers": ["org"]}]),
        "{wait}"
    );
    assert!(!witnesses.path("before").exists());

    // Cloud offers the released run again after the organization connects the credential.
    cloud.0.lock().unwrap().jira_connected = true;
    let next = continuation_offer(&offer, &released, 20);
    session.start_numbered(&next, 21).await;
    session.finish_tree(&next, "succeeded").await;
    assert_eq!(
        fs::read_to_string(witnesses.path("before")).unwrap(),
        JIRA_TOKEN
    );
    let report = wait_for_picks(&cloud, &next, 1).await;
    assert_eq!(report["picks"][0]["integration"], "jira-acme");
    assert_eq!(report["picks"][0]["requirement"], "org");
    assert_eq!(report["picks"][0]["source"], "credential");
    assert_eq!(report["picks"][0]["credentialId"], GRANT_ID);
    assert!(
        cloud
            .requests(ACCESS_TOKEN)
            .iter()
            .all(|request| { request["provider"] == "jira-acme" && request["side"] == "org" })
    );
}

#[tokio::test]
async fn a_replacement_runner_reports_a_released_credential_wait_and_continues_when_it_is_provided()
{
    let records = observed_tree(&[], |root| {
        root["requires"]["integrations"]["jira-acme"] = json!({"as": "org"});
        root["steps"]["observe"]["command"]["argv"][2] = json!(
            r#"test -n "$JIRA_TOKEN"
               test "$(cat "$JIRA_TOKEN_FILE")" = "$JIRA_TOKEN"
               printf '%s\n' "$JIRA_TOKEN" >> "$TREE_CREDENTIAL_BEFORE""#
        );
    })
    .await;
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().providers =
        vec![provider("jira-acme", "JIRA_TOKEN", "JIRA_TOKEN_FILE")];
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    let released = released_run(&mut session, &offer, &records, "credential").await;
    let next = handover_from(&offer, &released.record, 20, &[]);
    records.authorize_restore(&next, &released.record);

    session.restart().await;
    assert_ne!(session.hello["bootId"], released.record["bootId"]);
    let prior_directory = released.workspace.parent().unwrap();
    if prior_directory.exists() {
        make_directories_removable(prior_directory);
        fs::remove_dir_all(prior_directory).unwrap();
    }
    session.start_numbered(&next, 21).await;
    let wait = wait_for_wait(&mut session, &next, "credential").await;
    assert_eq!(wait["since"], released.wait["since"], "{wait}");
    assert_eq!(wait["step"], released.wait["step"], "{wait}");
    assert_eq!(wait["credential"], released.wait["credential"], "{wait}");

    let assignment = next["payload"]["assignmentId"].clone();
    tokio::task::spawn_blocking({
        let cloud = cloud.clone();
        let assignment = assignment.clone();
        move || {
            poll_until(
                "the replacement's jira-acme access-token request",
                || cloud.requests(ACCESS_TOKEN),
                |requests| {
                    requests.iter().any(|request| {
                        request["assignmentId"] == assignment && request["provider"] == "jira-acme"
                    })
                },
            )
        }
    })
    .await
    .unwrap();
    assert!(!witnesses.path("before").exists());
    cloud.0.lock().unwrap().jira_connected = true;

    let finish = session
        .until_before_ack_within("execution_finished", Duration::from_secs(60), |frame| {
            frame["type"] == "execution_finished" && frame["payload"]["assignmentId"] == assignment
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    session.socket.acknowledge(&finish).await.unwrap();
    assert!(!session.observed.iter().any(|frame| {
        frame["type"] == "execution_released" && frame["payload"]["assignmentId"] == assignment
    }));
    assert_eq!(
        fs::read_to_string(witnesses.path("before"))
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        [JIRA_TOKEN]
    );
}

#[tokio::test]
async fn cloud_starts_a_run_whose_binding_no_listed_linear_credential_covers() {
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
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    session.finish_tree(&offer, "succeeded").await;
    assert!(witnesses.path("before").exists());
    assert!(cloud.requests(ACCESS_TOKEN).is_empty());
}

#[tokio::test]
async fn an_unanswered_required_token_holds_the_cloud_step_until_cloud_answers() {
    let records = observed_tree(GITHUB_NAMES, |_| {}).await;
    let cloud = Cloud::with_github(GithubReply::Unavailable);
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
    let witnesses = Witnesses::new();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    session.start(&offer).await;
    session
        .expect_matching(&offer, "tree_progress", |frame| {
            frame["payload"]["state"] == "running"
        })
        .await;
    session.flush_observations().await;
    assert!(!witnesses.path("before").exists());
    assert_eq!(cloud.requests(ACCESS_TOKEN)[0]["provider"], "github");

    // The held step asks again when it next reads its start gate, 30 seconds on.
    cloud.github(grant());
    // Keep reading the Gateway socket while the step is held so its keepalives continue.
    let finish = session
        .until_before_ack_within("execution_finished", Duration::from_secs(60), |frame| {
            frame["type"] == "execution_finished"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
        })
        .await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    session.socket.acknowledge(&finish).await.unwrap();
    assert_eq!(
        environment(&witnesses.path("before"))["GH_TOKEN"],
        github_token(1)
    );
    assert!(cloud.requests(ACCESS_TOKEN).len() > 1);
}

#[tokio::test]
async fn a_resumed_host_step_receives_no_held_sign_in() {
    let sign_ins = SignInCloud::session("codex", "device_code");
    let cloud = Cloud::default();
    cloud.0.lock().unwrap().sign_ins = Some(sign_ins.clone());
    let records = approval_tree(&["CODEX_HOME"], false).await;
    let witnesses = Witnesses::new();
    let offer = offer_in_mode(records.offer_without_source(ROOT), Some("host"));
    let cloud_offer = offer_in_mode(
        records.numbered_offer_without_source(ROOT, 100),
        Some("cloud"),
    );
    let program = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
    fs::copy(
        program.path_directory().join("codex"),
        witnesses.path("codex"),
    )
    .unwrap();
    let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
    complete_codex_sign_in(&session, &sign_ins, &program).await;
    session.start(&offer).await;
    let wait = wait_for_approval(&mut session, &offer).await;
    assert!(!environment(&witnesses.path("before")).contains_key("CODEX_HOME"));

    cloud.step_sign_in(&cloud_offer, StepSignIn::Ada(GENERATION));
    session.start_numbered(&cloud_offer, 101).await;
    let cloud_wait = wait_for_approval(&mut session, &cloud_offer).await;
    let home = codex_sign_in_directory(&session);
    assert_eq!(
        environment(&witnesses.path("before"))["CODEX_HOME"],
        home.to_str().unwrap()
    );

    approve(&mut session, &offer, &wait, 10).await;
    finish_approval(&mut session, &offer).await;
    assert!(!environment(&witnesses.path("after")).contains_key("CODEX_HOME"));

    approve(&mut session, &cloud_offer, &cloud_wait, 105).await;
    finish_approval(&mut session, &cloud_offer).await;
    assert_eq!(
        environment(&witnesses.path("after"))["CODEX_HOME"],
        home.to_str().unwrap()
    );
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
async fn a_second_offer_leaves_the_waiting_runs_token_in_place() {
    let records = approval_tree(GITHUB_NAMES, false).await;
    for next_mode in [None, Some("host")] {
        let cloud = Cloud::with_github(grant());

        let witnesses = Witnesses::new();
        let first = offer_in_mode(records.offer_without_source(ROOT), Some("cloud"));
        let second = offer_in_mode(records.numbered_offer_without_source(ROOT, 100), next_mode);
        let mut session = connect(&records, &cloud, &witnesses, Some("cloud"), &[]).await;
        session.start(&first).await;
        let first_wait = wait_for_approval(&mut session, &first).await;
        let first_token = environment(&witnesses.path("before"))["GH_TOKEN_FILE"].clone();

        session.start_numbered(&second, 101).await;
        let second_wait = wait_for_approval(&mut session, &second).await;
        if next_mode == Some("host") {
            assert!(!environment(&witnesses.path("before")).contains_key("GH_TOKEN_FILE"));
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
        issuer: INSTALLATION_ID,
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
