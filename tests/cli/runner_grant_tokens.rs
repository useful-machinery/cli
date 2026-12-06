use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};
use tokio::sync::oneshot;

use super::assignment::{
    AssignmentFixture, AssignmentSession, complete_records, release_step_gate, source_response,
    wire_time,
};
use super::gateway::RunnerHttpReply;
use super::runner_agent_login::{AGENT_LOGIN_ID, clear_service_credentials};
use super::runner_agent_login_setup::authorized;
use super::runner_home::mode;
use super::{monotonic_now, poll_until};

const GITHUB: &[&str] = &["GH_TOKEN", "GH_TOKEN_FILE"];
const MERGIFY: &[&str] = &["MERGIFY_TOKEN", "MERGIFY_TOKEN_FILE"];
const EXAMPLE: &[&str] = &["EXAMPLE_ACCESS_TOKEN", "EXAMPLE_ACCESS_TOKEN_FILE"];
const GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
const GITHUB_TOKEN: &str = "synthetic-workflow-github-token";
const EXAMPLE_TOKEN: &str = "synthetic-workflow-example-token";
const UNSET: &str = "<unset>";

const ACCESS_TOKEN: &str = "/v1/runner/credentials/access-token";
const OAUTH_PROVIDERS: &str = "/v1/runner/credentials/oauth-providers";
const TOKEN_PROVIDERS: &str = "/v1/runner/credentials/token-providers";
const CREDENTIAL_PROVIDERS: &str = "/v1/runner/credentials/providers";
const CREDENTIAL_SOURCES: &str = "/v1/runner/credential-sources";
const ASSIGNMENT_LOGIN: &str = "/v1/runner/credentials/login";
const LOGIN_STATUS: &str = "/v1/runner/credentials/status";
const SECRET: &str = "/v1/runner/credentials/secret";
const LOGIN_DELIVERY: &str = "/v1/runner/credentials/delivery";
const SOURCE: &str = "/v1/runner/source-credentials";

#[derive(Clone, Debug)]
struct Request {
    route: String,
    body: Value,
    at: Instant,
}

#[derive(Clone, Default)]
struct Requests(Arc<Mutex<Vec<Request>>>);

impl Requests {
    fn record(&self, route: &[u8], request: &[u8]) -> Request {
        let (_, body) = std::str::from_utf8(request)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        let request = Request {
            route: std::str::from_utf8(route).unwrap().to_owned(),
            body: serde_json::from_str(body).unwrap(),
            at: monotonic_now(),
        };
        self.0.lock().unwrap().push(request.clone());
        request
    }

    fn matching(&self, route: &str) -> Vec<Request> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.route == route)
            .cloned()
            .collect()
    }

    fn login_request_count(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|request| matches!(request.route.as_str(), LOGIN_STATUS | LOGIN_DELIVERY))
            .count()
    }

    async fn wait_for(&self, route: &'static str, count: usize) -> Vec<Request> {
        let requests = self.clone();
        tokio::task::spawn_blocking(move || {
            poll_until(
                route,
                || requests.matching(route),
                |found| found.len() >= count,
            )
        })
        .await
        .unwrap()
    }
}

struct Workflow {
    fixture: AssignmentFixture,
    output: PathBuf,
    _directory: tempfile::TempDir,
}

impl Workflow {
    fn observing(
        integrations: &[(&str, &str)],
        passthrough: &[&str],
        narrowed: Option<&[&str]>,
        observed: &[&str],
    ) -> Self {
        Self::with_script(integrations, &[], passthrough, narrowed, observed, "")
    }

    fn with_script(
        integrations: &[(&str, &str)],
        secrets: &[&str],
        passthrough: &[&str],
        narrowed: Option<&[&str]>,
        observed: &[&str],
        afterward: &str,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("variables");
        let mut script = String::from("printf '%s\\n'");
        for name in observed {
            write!(script, " \"${{{name}-{UNSET}}}\"").unwrap();
        }
        script.push_str(" > \"$1\"\n");
        script.push_str(afterward);
        let mut document = json!({
            "schemaVersion": 1,
            "environmentPassthrough": passthrough,
            "steps": {"observe": {
                "kind": "cmd",
                "command": {"argv": ["sh", "-ec", script, "observe", output]}
            }}
        });
        if !integrations.is_empty() {
            document["requires"]["integrations"] = Value::Object(
                integrations
                    .iter()
                    .map(|(name, side)| (name.to_string(), json!({"as": side})))
                    .collect(),
            );
        }
        if !secrets.is_empty() {
            document["requires"]["secrets"] = Value::Object(
                secrets
                    .iter()
                    .map(|name| ((*name).to_owned(), json!({})))
                    .collect(),
            );
        }
        if let Some(narrowed) = narrowed {
            document["steps"]["observe"]["environmentPassthrough"] = json!(narrowed);
        }
        Self {
            fixture: AssignmentFixture::with_workflow(&document.to_string()),
            output,
            _directory: directory,
        }
    }

    async fn connect(
        &self,
        requests: &Requests,
        routes: impl Fn(Request) -> Option<RunnerHttpReply> + Send + Sync + 'static,
        configure: impl FnOnce(&mut Command),
    ) -> AssignmentSession {
        let requests = requests.clone();
        self.fixture
            .connect_answering_and_configuring(
                move |route, request| routes(requests.record(route, request)),
                |runner| {
                    clear_service_credentials(runner);
                    for name in MERGIFY.iter().copied().chain([
                        "BUILDKITE_API_TOKEN",
                        "BUILDKITE_API_TOKEN_FILE",
                        "GITHUB_TOKEN",
                    ]) {
                        runner.env_remove(name);
                    }
                    configure(runner);
                },
            )
            .await
    }

    fn values(&self) -> Vec<String> {
        fs::read_to_string(&self.output)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    async fn run(&self, session: &mut AssignmentSession) {
        session.start(&self.fixture.offer).await;
        session.finish(&self.fixture.offer, "succeeded").await;
    }

    async fn accept(&self, session: &mut AssignmentSession) -> Value {
        session
            .offer_and_prepare(&self.fixture.offer, time::Duration::minutes(15))
            .await;
        session
            .expect(&self.fixture.offer, "assignment_accepted")
            .await
    }
}

fn oauth_entry(provider: &str, names: &[&str]) -> Value {
    json!({
        "provider": provider,
        "environment": {"token": names[0], "tokenFile": names[1]}
    })
}

fn oauth_list(entries: &[Value]) -> RunnerHttpReply {
    source_response("200 OK", json!({"schemaVersion": 1, "providers": entries})).into()
}

pub(super) fn issued(
    provider: &str,
    issuer: &str,
    token: &str,
    generation: u64,
    lifetime: time::Duration,
    refresh: u64,
) -> RunnerHttpReply {
    source_response(
        "200 OK",
        json!({
            "schemaVersion": 2,
            "provider": provider,
            "side": issued_side(issuer),
            "issuerId": issuer,
            "generation": generation,
            "accessToken": token,
            "expiresAt": wire_time(lifetime),
            "refreshAfterSeconds": refresh
        }),
    )
    .into()
}

fn issued_side(issuer: &str) -> &'static str {
    if issuer.starts_with("pgr_") {
        "member"
    } else {
        "org"
    }
}

/// The token route's refusal, which names why a credential needs attention.
fn refusal(reason: &str) -> Vec<u8> {
    source_response("409 Conflict", token_refusal(reason))
}

fn token_refusal(reason: &str) -> Value {
    let mut refusal = json!({"schemaVersion": 2, "reason": reason});
    if reason == "needs_attention" {
        refusal["credentialReason"] = "expired".into();
    }
    refusal
}

fn github_issued() -> RunnerHttpReply {
    issued(
        "github",
        GRANT_ID,
        GITHUB_TOKEN,
        1,
        time::Duration::hours(1),
        600,
    )
}

fn login_directory(session: &AssignmentSession) -> PathBuf {
    session.state_directory().join(".runner-agent-login")
}

fn assignment_id(offer: &Value) -> &str {
    offer["payload"]["assignmentId"].as_str().unwrap()
}

fn assignment_directory(session: &AssignmentSession, offer: &Value) -> PathBuf {
    login_directory(session)
        .join("assignments")
        .join(assignment_id(offer))
}

fn write_private(path: &Path, contents: &str) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, contents.as_bytes()).unwrap();
}

fn github_readiness(session: &AssignmentSession) -> Value {
    let body: Value = serde_json::from_slice(
        &fs::read(session.state_directory().join(".runner-agent-logins.json")).unwrap(),
    )
    .unwrap();
    body["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|provider| provider["provider"] == "github")
        .unwrap()
        .clone()
}

#[tokio::test]
async fn declared_integrations_offer_their_token_and_file_names() {
    let grants = [
        ("github", GITHUB, GITHUB_TOKEN, GRANT_ID),
        (
            "gitlab.com",
            &["GITLAB_TOKEN", "GITLAB_TOKEN_FILE"],
            "synthetic-workflow-gitlab-token",
            GRANT_ID,
        ),
        (
            "linear",
            &[
                "USEFUL_LINEAR_ACCESS_TOKEN",
                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
            ],
            "synthetic-workflow-linear-token",
            GRANT_ID,
        ),
    ];
    let providers: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-credential-providers/v1/credential-providers.json"
    ))
    .unwrap();
    let oauth: Vec<_> = providers["providers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| {
            grants
                .iter()
                .any(|(provider, _, _, _)| row["provider"] == *provider)
        })
        .cloned()
        .collect();
    let observed: Vec<_> = CODEX_LOGIN_NAMES
        .iter()
        .copied()
        .chain(
            grants
                .iter()
                .flat_map(|(_, names, _, _)| names.iter().copied()),
        )
        .collect();
    let mut read_files = String::from("cat \"$CODEX_HOME/auth.json\" > \"$1.codex\"\n");
    for (provider, names, _, _) in grants {
        let file_variable = names[1];
        writeln!(
            read_files,
            "if [ -n \"${{{file_variable}-}}\" ]; then cat \"${file_variable}\" > \"$1.{provider}\"; fi"
        )
        .unwrap();
    }

    {
        let integrations: Vec<_> = [("codex", "member")]
            .into_iter()
            .chain(
                grants
                    .iter()
                    .map(|(provider, _, _, issuer)| (*provider, issued_side(issuer))),
            )
            .collect();
        let requests = Requests::default();
        let log = tempfile::NamedTempFile::new().unwrap();
        let offered_login = Arc::new(Mutex::new(LoginOffer::Unsupported));
        let cloud = offered_login.clone();
        let workflow = Workflow::with_script(
            &integrations,
            &[],
            &[],
            Some(&[]),
            &observed,
            &format!("{read_files}\ntouch \"$1.ready\"\nread -r release < \"$1.gate\""),
        );
        let gate = workflow.output.with_extension("gate");
        nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let mut session = workflow
            .connect(
                &requests,
                move |request| match request.route.as_str() {
                    OAUTH_PROVIDERS => Some(oauth_list(&oauth)),
                    ACCESS_TOKEN => {
                        let name = request.body["provider"].as_str().unwrap();
                        let (provider, _, token, issuer) = grants
                            .into_iter()
                            .find(|(provider, _, _, _)| *provider == name)
                            .unwrap_or_else(|| panic!("unexpected provider {name}"));
                        assert!(
                            request.body["side"] == "any"
                                || request.body["side"] == issued_side(issuer),
                            "unexpected token request: {request:?}"
                        );
                        Some(issued(
                            provider,
                            issuer,
                            token,
                            2,
                            time::Duration::hours(1),
                            600,
                        ))
                    }
                    _ => native_logins(request, *cloud.lock().unwrap()),
                },
                |runner| {
                    runner.stderr(log.reopen().unwrap());
                },
            )
            .await;
        wait_for_startup_login_pass(log.path()).await;
        *offered_login.lock().unwrap() = LoginOffer::Authorized(1);
        let offer = &workflow.fixture.offer;
        workflow.accept(&mut session).await;

        let login = login_directory(&session);
        session.authorize_start(offer, 2).await;
        let ready = workflow.output.with_extension("ready");
        tokio::task::spawn_blocking(move || {
            poll_until(
                "the step's credential reads",
                || ready.exists(),
                |ready| *ready,
            );
        })
        .await
        .unwrap();
        let mut expected = vec![
            login
                .join("codex-logins")
                .join(AGENT_LOGIN_ID)
                .to_str()
                .unwrap()
                .to_owned(),
        ];
        let directory = assignment_directory(&session, offer);
        let asked = requests.matching(ACCESS_TOKEN);
        for (provider, _, token, issuer) in grants {
            let side = issued_side(issuer);
            let mut asked_sides: Vec<_> = asked
                .iter()
                .filter(|request| request.body["provider"] == provider)
                .map(|request| request.body["side"].as_str().unwrap())
                .collect();
            asked_sides.sort_unstable();
            if integrations.contains(&(provider, side)) {
                assert_eq!(asked_sides, ["any", side], "{provider}");
                let file = directory
                    .join("step-credentials")
                    .join(side)
                    .join(format!("{provider}-{side}.token"));
                assert_eq!(mode(&file), 0o600, "{provider}");
                assert_eq!(mode(file.parent().unwrap()), 0o700, "{provider}");
                expected.extend([token.to_owned(), file.to_str().unwrap().to_owned()]);
            } else {
                assert_eq!(asked_sides, ["any"], "{provider}");
                expected.extend([UNSET.to_owned(), UNSET.to_owned()]);
            }
        }
        assert_eq!(workflow.values(), expected);
        release_step_gate(&gate);
        session.finish(offer, "succeeded").await;
        let auth: Value =
            serde_json::from_slice(&fs::read(workflow.output.with_extension("codex")).unwrap())
                .unwrap();
        assert_eq!(auth, codex_material(1));
        for (provider, _, token, issuer) in grants {
            let copied = workflow.output.with_extension(provider);
            if integrations.contains(&(provider, issued_side(issuer))) {
                assert_eq!(fs::read_to_string(&copied).unwrap(), token, "{provider}");
            } else {
                assert!(!copied.exists(), "{provider}");
            }
        }
    }
}

#[tokio::test]
async fn passthrough_prefers_issued_tokens_and_keeps_service_values_on_refusal() {
    let passthrough = [
        "GH_TOKEN",
        "GH_TOKEN_FILE",
        "USEFUL_LINEAR_ACCESS_TOKEN",
        EXAMPLE[0],
        EXAMPLE[1],
    ];
    let observed = [
        "GH_TOKEN",
        "GH_TOKEN_FILE",
        "USEFUL_LINEAR_ACCESS_TOKEN",
        "GITHUB_TOKEN",
        EXAMPLE[0],
    ];
    let workflow = Workflow::with_script(
        &[],
        &[],
        &passthrough,
        Some(&passthrough),
        &observed,
        "cat \"$EXAMPLE_ACCESS_TOKEN_FILE\" > \"$1.example\"",
    );
    for host_github in [false, true] {
        let requests = Requests::default();
        let mut session = workflow
            .connect(
                &requests,
                |request| match request.route.as_str() {
                    OAUTH_PROVIDERS => Some(oauth_list(&[
                        oauth_entry("github", GITHUB),
                        oauth_entry("example", EXAMPLE),
                        oauth_entry(
                            "linear",
                            &[
                                "USEFUL_LINEAR_ACCESS_TOKEN",
                                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
                            ],
                        ),
                    ])),
                    ACCESS_TOKEN => Some(match request.body["provider"].as_str().unwrap() {
                        "github" => github_issued(),
                        "example" => issued(
                            "example",
                            GRANT_ID,
                            EXAMPLE_TOKEN,
                            1,
                            time::Duration::hours(1),
                            600,
                        ),
                        "linear" => refusal("unauthorized").into(),
                        provider => panic!("unexpected provider {provider}"),
                    }),
                    _ => None,
                },
                |runner| {
                    runner.env("USEFUL_LINEAR_ACCESS_TOKEN", "service-linear");
                    runner.env("GITHUB_TOKEN", "private-github");
                    runner.env(EXAMPLE[0], "service-example");
                    runner.env(EXAMPLE[1], "/service/example-token");
                    if host_github {
                        runner.env("GH_TOKEN", "service-github");
                    }
                },
            )
            .await;
        workflow.run(&mut session).await;
        let asked = requests.matching(ACCESS_TOKEN);
        assert!(
            asked.iter().all(|request| request.body["side"] == "any"),
            "{asked:?}"
        );
        let mut providers: Vec<_> = asked
            .iter()
            .map(|request| request.body["provider"].as_str().unwrap())
            .collect();
        providers.sort_unstable();
        assert_eq!(providers, ["example", "github", "linear", "linear"]);
        let token = assignment_directory(&session, &workflow.fixture.offer).join("github.token");
        assert_eq!(
            workflow.values(),
            [
                GITHUB_TOKEN,
                token.to_str().unwrap(),
                "service-linear",
                UNSET,
                EXAMPLE_TOKEN,
            ]
        );
        assert_eq!(
            fs::read_to_string(workflow.output.with_extension("example")).unwrap(),
            EXAMPLE_TOKEN
        );
    }
}

fn plant_unheld_tokens(root: &Path) -> [PathBuf; 5] {
    const OTHER: &str = "asn_01k0z6r1w8f4jy2m7q9v3x5abz";
    let abandoned = [
        root.join("assignments").join(OTHER).join("github.token"),
        root.join("github.token"),
        root.join("gitlab.token"),
        root.join("linear.token"),
        root.join("grant-tokens/legacy.token"),
    ];
    for path in &abandoned {
        write_private(path, "stale-other-token");
    }
    abandoned
}

#[tokio::test]
async fn preparation_removes_unheld_tokens_and_refuses_other_providers_names() {
    let workflow = Workflow::observing(&[], GITHUB, None, GITHUB);
    let requests = Requests::default();
    let log = tempfile::NamedTempFile::new().unwrap();
    let leftovers = Arc::new(Mutex::new(None::<[PathBuf; 5]>));
    let check_leftovers = leftovers.clone();
    let mut session = workflow
        .connect(
            &requests,
            move |request| match request.route.as_str() {
                OAUTH_PROVIDERS => Some(oauth_list(&[
                    oauth_entry("github", GITHUB),
                    oauth_entry("example-home", &["HOME", "EXAMPLE_HOME_FILE"]),
                    oauth_entry(
                        "example-claude",
                        &["EXAMPLE_CLAUDE", "CLAUDE_CODE_OAUTH_TOKEN"],
                    ),
                    oauth_entry("example-github", &["GH_TOKEN", "EXAMPLE_GH_FILE"]),
                ])),
                ACCESS_TOKEN => Some(github_issued()),
                SOURCE => {
                    let paths = check_leftovers.lock().unwrap();
                    let paths = paths.as_ref().expect("abandoned tokens planted");
                    assert!(paths.iter().all(|path| !path.exists()), "{paths:?}");
                    None
                }
                _ => native_logins(request, LoginOffer::Unsupported),
            },
            |runner| {
                runner.stderr(log.reopen().unwrap());
            },
        )
        .await;
    wait_for_startup_login_pass(log.path()).await;
    *leftovers.lock().unwrap() = Some(plant_unheld_tokens(&login_directory(&session)));

    workflow.run(&mut session).await;

    assert!(
        !requests.matching(SOURCE).is_empty(),
        "admission did not request source credentials"
    );
    let requests = requests.matching(ACCESS_TOKEN);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(
        requests[0].body,
        json!({
            "schemaVersion": 2,
            "provider": "github",
            "side": "any",
            "assignmentId": assignment_id(&workflow.fixture.offer),
            "bootId": session.observed[0]["bootId"]
        })
    );
    assert_eq!(workflow.values()[0], GITHUB_TOKEN);
}

#[tokio::test]
async fn idle_startup_removes_unheld_tokens_and_ends_interrupted_entries_without_requesting_any() {
    let workflow = Workflow::observing(&[], GITHUB, None, GITHUB);
    let requests = Requests::default();
    let log = tempfile::NamedTempFile::new().unwrap();
    let mut abandoned = Vec::new();
    // The entries of a run an interrupted runner left: each names its run and has no end.
    let mut interrupted: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-credentials/v3/valid/credential-tokens.json"
    ))
    .unwrap();
    for entry in interrupted["providers"].as_array_mut().unwrap() {
        if entry["provider"] == "github" || entry["provider"] == "gitlab" {
            entry["runId"] = "run_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        }
    }
    let mut session = workflow
        .connect(
            &requests,
            |request| native_logins(request, LoginOffer::Unsupported),
            |runner| {
                let mut args = runner.get_args();
                let config = args
                    .find(|arg| *arg == "--config")
                    .and_then(|_| args.next())
                    .unwrap();
                let config: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
                let state = Path::new(config["runnerStatePath"].as_str().unwrap());
                let root = state.parent().unwrap().join(".runner-agent-login");
                abandoned.extend(plant_unheld_tokens(&root));
                for name in ["github", "gitlab", "linear"] {
                    let path = root.join(format!(".useful-{name}.token.tmp.4242.1"));
                    write_private(&path, "interrupted-write");
                    abandoned.push(path);
                }
                write_private(
                    &state.with_file_name(".runner-agent-logins.json"),
                    &interrupted.to_string(),
                );
                runner.stderr(log.reopen().unwrap());
            },
        )
        .await;

    wait_for_startup_login_pass(log.path()).await;
    for path in &abandoned {
        assert!(!path.exists(), "{}", path.display());
    }
    let recorded: Value = serde_json::from_slice(
        &fs::read(session.state_directory().join(".runner-agent-logins.json")).unwrap(),
    )
    .unwrap();
    for provider in ["github", "gitlab"] {
        let entry = |document: &Value| {
            document["providers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["provider"] == provider)
                .unwrap_or_else(|| panic!("{provider}: {document}"))
                .clone()
        };
        let (left, ended) = (entry(&interrupted), entry(&recorded));
        assert!(ended["endedAt"].is_string(), "{provider}: {ended}");
        for member in ["state", "runId", "checkedAt"] {
            assert_eq!(ended[member], left[member], "{provider} {member}");
        }
    }
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    for route in [OAUTH_PROVIDERS, TOKEN_PROVIDERS, ACCESS_TOKEN, SOURCE] {
        let asked = requests.matching(route);
        assert!(asked.is_empty(), "{asked:?}");
    }
}

#[tokio::test]
async fn oauth_refusals_keep_no_file_and_record_the_readiness_state() {
    let workflow = Workflow::observing(&[], GITHUB, None, GITHUB);
    for (status, reason, state) in [
        ("409 Conflict", Some("revoked"), "revoked"),
        ("409 Conflict", Some("unauthorized"), "not_authorized"),
        ("404 Not Found", None, "not_authorized"),
        ("409 Conflict", Some("needs_attention"), "needs_attention"),
        (
            "409 Conflict",
            Some("provider_unavailable"),
            "unsupported_target",
        ),
        ("503 Service Unavailable", None, "cloud_unavailable"),
        (
            "409 Conflict",
            Some("assignment_not_current"),
            "cloud_unavailable",
        ),
    ] {
        let list_refused = reason == Some("assignment_not_current");
        let requests = Requests::default();
        let log = tempfile::NamedTempFile::new().unwrap();
        let mut session = workflow
            .connect(
                &requests,
                move |request| match request.route.as_str() {
                    OAUTH_PROVIDERS if list_refused => Some(
                        source_response(
                            "409 Conflict",
                            json!({"schemaVersion": 1, "reason": "assignment_not_current"}),
                        )
                        .into(),
                    ),
                    OAUTH_PROVIDERS => Some(oauth_list(&[oauth_entry("github", GITHUB)])),
                    ACCESS_TOKEN => Some(
                        source_response(status, reason.map_or(Value::Null, token_refusal)).into(),
                    ),
                    _ => None,
                },
                |runner| {
                    runner.stderr(log.reopen().unwrap());
                },
            )
            .await;
        let offer = &workflow.fixture.offer;
        workflow.accept(&mut session).await;
        assert_eq!(
            github_readiness(&session)["state"],
            state,
            "{status} {reason:?}"
        );
        assert_eq!(
            requests.matching(ACCESS_TOKEN).len(),
            usize::from(!list_refused)
        );
        assert!(
            !assignment_directory(&session, offer)
                .join("github.token")
                .exists()
        );
        session.authorize_start(offer, 2).await;
        session.finish(offer, "succeeded").await;
        assert_eq!(workflow.values(), [UNSET, UNSET], "{status} {reason:?}");
        if list_refused {
            session.wait_for_idle().await;
            session.signal_stop();
            assert!(session.wait_for_exit().await.success());
            let records = runner_events(log.path(), "runner.grant_token");
            assert!(
                records.iter().any(|record| {
                    record["um.grant_token.provider"] == "github"
                        && record["um.grant_token.failure_stage"] == "list"
                        && record["um.grant_token.failure_cause"] == "http_status"
                        && record["um.grant_token.http_status"] == 409
                        && record["um.assignment.id"] == assignment_id(offer)
                }),
                "{records:?}"
            );
        }
    }
}

#[tokio::test]
async fn managed_environment_passes_declared_values_and_source_metadata() {
    let visible = [
        "RUNNER_VISIBLE",
        "GH_TOKEN",
        "USEFUL_SOURCE_BRANCH",
        "USEFUL_SOURCE_COMMIT_OID",
    ];
    let hidden = [
        ("RUNNER_HIDDEN", "service-hidden"),
        ("GITHUB_TOKEN", "service-github-alias"),
        ("SSH_AUTH_SOCK", "/runner/private-agent.sock"),
        ("USEFUL_SOURCE_TOKEN_FD", "9"),
        ("GIT_TRACE_CURL", "0"),
        ("GIT_TRACE_REDACT", "1"),
        ("GIT_CURL_VERBOSE", "0"),
        ("GIT_ASKPASS", "false"),
        ("GIT_SSH_COMMAND", "false"),
        ("GIT_CONFIG_PARAMETERS", "'user.name'='fixture'"),
        ("SSH_AGENT_PID", "9"),
    ];
    let names: Vec<_> = visible
        .into_iter()
        .chain(hidden.map(|(name, _)| name))
        .collect();
    let workflow = Workflow::observing(&[], &["RUNNER_VISIBLE", "GH_TOKEN"], None, &names);
    let mut session = workflow
        .connect(
            &Requests::default(),
            |_| None,
            |runner| {
                runner
                    .env("RUNNER_VISIBLE", "service-visible")
                    .env("GH_TOKEN", "service-github")
                    .envs(hidden);
            },
        )
        .await;
    workflow.run(&mut session).await;
    let spec = &workflow.fixture.offer["payload"]["executionSpec"];
    let values = workflow.values();
    let (observed_visible, observed_hidden) = values.split_at(visible.len());
    assert_eq!(
        observed_visible,
        [
            "service-visible",
            "service-github",
            spec["sourceBranch"].as_str().unwrap(),
            spec["primaryWorkspaceSource"]["commitOid"]
                .as_str()
                .unwrap(),
        ]
    );
    assert_eq!(observed_hidden.len(), hidden.len());
    for ((name, _), value) in hidden.into_iter().zip(observed_hidden) {
        assert_eq!(value, UNSET, "{name}");
    }
}

pub(super) async fn wait_for_token(path: &Path, expected: Option<&'static str>) {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let _ = poll_until(
            "the current assignment token",
            || fs::read_to_string(&path),
            |result| match expected {
                Some(expected) => result.as_deref().is_ok_and(|token| token == expected),
                None => result
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            },
        );
    })
    .await
    .unwrap();
}

async fn run_with_refresh(
    replacement: Option<&str>,
    answer: impl Fn(usize) -> RunnerHttpReply + Send + Sync + 'static,
) -> (Workflow, AssignmentSession, Requests, PathBuf) {
    let workflow = Workflow::with_script(
        &[],
        &[],
        GITHUB,
        None,
        GITHUB,
        r#"read -r release < "$1.gate""#,
    );
    let gate = workflow.output.with_extension("gate");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let requests = Requests::default();
    let asked = AtomicUsize::new(0);
    let mut session = workflow
        .connect(
            &requests,
            move |request| match request.route.as_str() {
                OAUTH_PROVIDERS => Some(oauth_list(&[oauth_entry("github", GITHUB)])),
                ACCESS_TOKEN => {
                    assert_eq!(request.body["provider"], "github");
                    Some(answer(asked.fetch_add(1, Ordering::Relaxed)))
                }
                _ => None,
            },
            |_| {},
        )
        .await;
    session.start(&workflow.fixture.offer).await;
    let file = assignment_directory(&session, &workflow.fixture.offer).join("github.token");
    let token = fs::read_to_string(&file).unwrap();
    assert!(token == GITHUB_TOKEN || replacement == Some(token.as_str()));
    (workflow, session, requests, file)
}

#[tokio::test]
async fn refresh_replaces_the_token_file_and_revocation_ends_requests() {
    const REPLACEMENT: &str = "synthetic-workflow-replacement-token";
    let (refuse, refusal_reply) = oneshot::channel();
    let refusal_reply = Mutex::new(Some(refusal_reply));
    let (workflow, mut session, requests, file) =
        run_with_refresh(Some(REPLACEMENT), move |number| match number {
            0 => issued(
                "github",
                GRANT_ID,
                GITHUB_TOKEN,
                1,
                time::Duration::hours(1),
                0,
            ),
            1 => issued(
                "github",
                GRANT_ID,
                REPLACEMENT,
                2,
                time::Duration::hours(1),
                0,
            ),
            2 => RunnerHttpReply::Deferred(refusal_reply.lock().unwrap().take().unwrap()),
            _ => refusal("revoked").into(),
        })
        .await;

    let replaced = requests.wait_for(ACCESS_TOKEN, 2).await;
    assert!(
        replaced[1].at - replaced[0].at >= Duration::from_secs(5),
        "{replaced:?}"
    );
    wait_for_token(&file, Some(REPLACEMENT)).await;
    assert_eq!(mode(&file), 0o600);

    requests.wait_for(ACCESS_TOKEN, 3).await;
    refuse.send(refusal("revoked")).unwrap();
    wait_for_token(&file, None).await;
    session
        .observe_until(monotonic_now() + Duration::from_secs(6))
        .await;
    assert_eq!(requests.matching(ACCESS_TOKEN).len(), 3);
    assert_eq!(github_readiness(&session)["state"], "revoked");
    release_step_gate(&workflow.output.with_extension("gate"));
    session.finish(&workflow.fixture.offer, "succeeded").await;
    let values = workflow.values();
    assert_eq!(values.len(), 2);
    assert!([GITHUB_TOKEN, REPLACEMENT].contains(&values[0].as_str()));
    assert_eq!(values[1], file.to_str().unwrap());
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    // Both generations must have been installed even if the first filesystem sample raced refresh.
    let records = runner_events(&session.log_path(), "runner.grant_token");
    let generations = records
        .iter()
        .filter(|record| record["um.grant_token.provider"] == "github")
        .filter_map(|record| record["um.grant_token.generation"].as_u64())
        .collect::<Vec<_>>();
    assert_eq!(generations, [1, 2]);
}

#[tokio::test]
async fn a_refresh_failure_backs_off_and_removes_the_expired_file() {
    let (workflow, mut session, requests, file) = run_with_refresh(None, |number| match number {
        0 => issued(
            "github",
            GRANT_ID,
            GITHUB_TOKEN,
            1,
            time::Duration::seconds(8),
            0,
        ),
        _ => source_response("503 Service Unavailable", Value::Null).into(),
    })
    .await;

    let retried = requests.wait_for(ACCESS_TOKEN, 3).await;
    assert!(
        retried[2].at - retried[1].at >= Duration::from_secs(5),
        "{retried:?}"
    );
    wait_for_token(&file, None).await;
    let retried = requests.wait_for(ACCESS_TOKEN, 4).await;
    assert!(
        retried[3].at - retried[2].at >= Duration::from_secs(10),
        "{retried:?}"
    );
    assert!(!file.exists());
    release_step_gate(&workflow.output.with_extension("gate"));
    session.finish(&workflow.fixture.offer, "succeeded").await;
    assert_eq!(workflow.values(), [GITHUB_TOKEN, file.to_str().unwrap()]);
}

const CODEX_LOGIN_NAMES: &[&str] = &["CODEX_HOME"];

#[derive(Clone, Copy)]
enum LoginOffer {
    Unsupported,
    Authorized(u64),
    Revoked,
}

fn codex_material(generation: u64) -> Value {
    json!({
        "auth_mode": "chatgpt",
        "tokens": {"access_token": format!("synthetic-workflow-codex-generation-{generation}")}
    })
}

fn native_logins(request: Request, offer: LoginOffer) -> Option<RunnerHttpReply> {
    match request.route.as_str() {
        ASSIGNMENT_LOGIN => Some(match offer {
            LoginOffer::Authorized(generation) => source_response(
                "200 OK",
                json!({"schemaVersion": 1, "credentialId": AGENT_LOGIN_ID, "generation": generation}),
            ),
            _ => source_response("409 Conflict", json!({"schemaVersion": 1, "reason": "not_connected"})),
        }.into()),
        LOGIN_STATUS => {
            let credential = match offer {
                LoginOffer::Unsupported => json!({
                    "provider": "codex", "credentialId": AGENT_LOGIN_ID, "state": "unsupported_target"
                }),
                LoginOffer::Authorized(generation) => {
                    authorized("codex", AGENT_LOGIN_ID, generation)
                }
                LoginOffer::Revoked => json!({
                    "provider": "codex", "credentialId": AGENT_LOGIN_ID, "state": "revoked"
                }),
            };
            Some(
                source_response(
                    "200 OK",
                    json!({"schemaVersion": 2, "credentials": [credential]}),
                )
                .into(),
            )
        }
        LOGIN_DELIVERY => {
            let LoginOffer::Authorized(generation) = offer else {
                panic!("delivery requested without authorization: {request:?}");
            };
            assert_eq!(request.body["provider"], "codex");
            assert_eq!(request.body["generation"], generation);
            let material = codex_material(generation).to_string();
            Some(
                source_response(
                    "200 OK",
                    json!({
                        "schemaVersion": 1,
                        "provider": "codex",
                        "credentialId": AGENT_LOGIN_ID,
                        "generation": generation,
                        "recordSchemaVersion": 1,
                        "material": base64::engine::general_purpose::STANDARD.encode(material),
                    }),
                )
                .into(),
            )
        }
        _ => None,
    }
}

fn runner_events(log: &Path, name: &str) -> Vec<Value> {
    complete_records(&fs::read(log).unwrap())
        .filter(|record| record["event.name"] == name)
        .collect()
}

async fn wait_for_startup_login_pass(log: &Path) {
    let log = log.to_owned();
    tokio::task::spawn_blocking(move || {
        poll_until(
            "the startup login pass",
            || runner_events(&log, "runner.agent_login_setup"),
            |events| !events.is_empty(),
        )
    })
    .await
    .unwrap();
}

fn distinct_offer(template: &Value, index: u64) -> Value {
    let mut offer = template.clone();
    offer["messageId"] = format!("cmsg_{index:026}").into();
    for (member, prefix) in [
        ("assignmentId", "asn"),
        ("attemptId", "atm"),
        ("effectId", "eff"),
        ("runId", "run"),
    ] {
        offer["payload"][member] = format!("{prefix}_{index:026}").into();
    }
    offer
}

#[tokio::test]
async fn each_step_requires_cloud_to_confirm_its_installed_login() {
    let workflow = Workflow::with_script(
        &[],
        &[],
        CODEX_LOGIN_NAMES,
        Some(CODEX_LOGIN_NAMES),
        CODEX_LOGIN_NAMES,
        r#"if [ -n "${CODEX_HOME-}" ]; then cat "$CODEX_HOME/auth.json" > "$1.codex"; fi"#,
    );
    let requests = Requests::default();
    let log = tempfile::NamedTempFile::new().unwrap();
    // Startup records the available login without installing material or checking a harness.
    let offered_login = Arc::new(Mutex::new(LoginOffer::Unsupported));
    let cloud = offered_login.clone();
    let mut session = workflow
        .connect(
            &requests,
            move |request| native_logins(request, *cloud.lock().unwrap()),
            |runner| {
                runner.stderr(log.reopen().unwrap());
            },
        )
        .await;
    wait_for_startup_login_pass(log.path()).await;
    *offered_login.lock().unwrap() = LoginOffer::Authorized(1);

    let codex = login_directory(&session)
        .join("codex-logins")
        .join(AGENT_LOGIN_ID);
    for (effect_number, current, next) in [
        (10, Some(1), LoginOffer::Authorized(3)),
        (20, Some(3), LoginOffer::Authorized(3)),
        (30, Some(3), LoginOffer::Revoked),
        (40, None, LoginOffer::Revoked),
    ] {
        let offer = distinct_offer(&workflow.fixture.offer, effect_number);
        session
            .prepare_numbered(&offer, time::Duration::minutes(15), effect_number + 1)
            .await;
        session.expect(&offer, "assignment_accepted").await;
        assert_eq!(codex.join("auth.json").is_file(), current.is_some());
        let prior = requests.login_request_count();
        let lookups = requests.matching(ASSIGNMENT_LOGIN).len();
        *offered_login.lock().unwrap() = next;
        session.authorize_start(&offer, effect_number + 2).await;
        session.finish(&offer, "succeeded").await;
        session.wait_for_idle().await;
        assert_eq!(requests.login_request_count(), prior);
        assert_eq!(requests.matching(ASSIGNMENT_LOGIN).len(), lookups + 1);

        let copied = workflow.output.with_extension("codex");
        if let Some(current) = current.filter(
            |current| matches!(next, LoginOffer::Authorized(generation) if generation == *current),
        ) {
            assert_eq!(workflow.values(), [codex.to_str().unwrap().to_owned()]);
            let material: Value = serde_json::from_slice(&fs::read(&copied).unwrap()).unwrap();
            assert_eq!(
                material["tokens"]["access_token"],
                codex_material(current)["tokens"]["access_token"]
            );
            fs::remove_file(copied).unwrap();
        } else {
            assert_eq!(workflow.values(), [UNSET]);
            assert!(!copied.exists());
        }
    }
    assert!(
        requests
            .matching(LOGIN_DELIVERY)
            .iter()
            .any(|request| request.body["generation"] == 3)
    );
}

#[tokio::test]
async fn narrowed_steps_hide_logins_and_forwarded_logins_follow_the_offer_mode() {
    let names = ["CLAUDE_CODE_OAUTH_TOKEN", "CODEX_HOME"];
    let service_home = tempfile::tempdir().unwrap();
    for (narrowed, mode) in [(true, None), (false, None), (false, Some("host"))] {
        let mut workflow = Workflow::observing(
            &[],
            &names,
            Some(if narrowed { &[] } else { &names }),
            &names,
        );
        if let Some(mode) = mode {
            workflow.fixture.offer["payload"]["credentialMode"] = mode.into();
        }
        let requests = Requests::default();
        let log = tempfile::NamedTempFile::new().unwrap();
        let offered_login = Arc::new(Mutex::new(LoginOffer::Unsupported));
        let cloud = offered_login.clone();
        let mut session = workflow
            .connect(
                &requests,
                move |request| native_logins(request, *cloud.lock().unwrap()),
                |runner| {
                    runner.stderr(log.reopen().unwrap());
                    runner.env("CLAUDE_CODE_OAUTH_TOKEN", "service-claude");
                    runner.env("CODEX_HOME", service_home.path());
                },
            )
            .await;
        wait_for_startup_login_pass(log.path()).await;
        *offered_login.lock().unwrap() = LoginOffer::Authorized(1);
        let offer = &workflow.fixture.offer;
        workflow.accept(&mut session).await;
        let directory = login_directory(&session);
        if mode.is_none() {
            let delivered = requests.matching(LOGIN_DELIVERY);
            assert!(
                directory
                    .join("codex-logins")
                    .join(AGENT_LOGIN_ID)
                    .join("auth.json")
                    .is_file(),
                "{delivered:?}"
            );
        }
        session.authorize_start(offer, 2).await;
        session.finish(offer, "succeeded").await;
        if narrowed {
            assert_eq!(workflow.values(), [UNSET, UNSET]);
        } else if mode == Some("host") {
            assert_eq!(
                workflow.values(),
                ["service-claude", service_home.path().to_str().unwrap()]
            );
            assert!(requests.matching(LOGIN_DELIVERY).is_empty());
        } else {
            assert_eq!(
                workflow.values(),
                [
                    "service-claude".to_owned(),
                    directory
                        .join("codex-logins")
                        .join(AGENT_LOGIN_ID)
                        .to_str()
                        .unwrap()
                        .to_owned()
                ]
            );
        }
    }
}

#[tokio::test]
async fn a_forwarded_claude_code_token_uses_the_host_or_a_required_secret() {
    const NAME: &str = "CLAUDE_CODE_OAUTH_TOKEN";
    const HOST: &str = "service-claude";
    const STORED: &str = "stored-claude";
    for (mode, requires_secret, expected) in [
        (None, false, HOST),
        (Some("cloud"), false, UNSET),
        (None, true, STORED),
        (Some("cloud"), true, STORED),
    ] {
        let names = [NAME];
        let mut workflow = Workflow::with_script(
            &[],
            if requires_secret { &names } else { &[] },
            &names,
            None,
            &names,
            "",
        );
        if let Some(mode) = mode {
            workflow.fixture.offer["payload"]["credentialMode"] = mode.into();
        }
        let requests = Requests::default();
        let mut session = workflow
            .connect(
                &requests,
                move |request| {
                    if request.route == CREDENTIAL_PROVIDERS {
                        return Some(oauth_list(&[]));
                    }
                    if request.route == SECRET {
                        assert!(requires_secret, "{request:?}");
                        assert_eq!(request.body["key"], NAME);
                        return Some(
                            source_response(
                                "200 OK",
                                json!({
                                    "schemaVersion": 1,
                                    "key": NAME,
                                    "side": "member",
                                    "secretId": "itk_00000000000000000000000001",
                                    "version": 1,
                                    "value": STORED,
                                    "expiresAt": wire_time(time::Duration::hours(1)),
                                    "refreshAfterSeconds": 600,
                                }),
                            )
                            .into(),
                        );
                    }
                    None
                },
                |runner| {
                    runner.env(NAME, HOST);
                },
            )
            .await;
        workflow.run(&mut session).await;
        assert_eq!(workflow.values(), [expected], "{mode:?}, {requires_secret}");
        assert_eq!(!requests.matching(SECRET).is_empty(), requires_secret);
    }
}

#[tokio::test]
async fn credential_picks_are_reported_after_acceptance_even_if_cloud_refuses() {
    const BUILDKITE_NAMES: &[&str] = &["BUILDKITE_API_TOKEN", "BUILDKITE_API_TOKEN_FILE"];
    // The forwarded names of the three providers have a pick; the two retired
    // services' names are ordinary variables with none.
    const PROVIDERS: usize = 3;
    let names = [
        "GH_TOKEN",
        "GITLAB_TOKEN",
        "USEFUL_LINEAR_ACCESS_TOKEN",
        "MERGIFY_TOKEN",
        "BUILDKITE_API_TOKEN",
    ];
    for status in ["204 No Content", "409 Conflict", "404 Not Found"] {
        let workflow = Workflow::with_script(
            &[],
            &[],
            &names,
            None,
            &names,
            r#"read -r release < "$1.gate""#,
        );
        let gate = workflow.output.with_extension("gate");
        nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let requests = Requests::default();
        let log = tempfile::NamedTempFile::new().unwrap();
        let (answer, pending) = oneshot::channel();
        let pending = Mutex::new(Some(pending));
        let mut session = workflow
            .connect(
                &requests,
                move |request| match request.route.as_str() {
                    OAUTH_PROVIDERS => Some(oauth_list(&[
                        oauth_entry("github", GITHUB),
                        oauth_entry("gitlab.com", &["GITLAB_TOKEN", "GITLAB_TOKEN_FILE"]),
                        oauth_entry(
                            "linear",
                            &[
                                "USEFUL_LINEAR_ACCESS_TOKEN",
                                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
                            ],
                        ),
                    ])),
                    ACCESS_TOKEN => Some(match request.body["provider"].as_str().unwrap() {
                        "github" if request.body["side"] == "member" => {
                            refusal("unauthorized").into()
                        }
                        "github" => issued(
                            "github",
                            INSTALLATION_ID,
                            GITHUB_TOKEN,
                            2,
                            time::Duration::hours(1),
                            600,
                        ),
                        "gitlab.com" => issued(
                            "gitlab.com",
                            GRANT_ID,
                            "synthetic-workflow-gitlab-token",
                            2,
                            time::Duration::hours(1),
                            600,
                        ),
                        "linear" => refusal("unauthorized").into(),
                        provider => panic!("unexpected provider {provider}"),
                    }),
                    CREDENTIAL_SOURCES => Some(match pending.lock().unwrap().take() {
                        Some(first) => RunnerHttpReply::Deferred(first),
                        None => credential_report_reply(status).into(),
                    }),
                    _ => None,
                },
                |runner| {
                    runner.env("GH_TOKEN", "service-github");
                    runner.env("MERGIFY_TOKEN", "service-mergify");
                    runner.env("USEFUL_LINEAR_ACCESS_TOKEN", "service-linear");
                    runner.env(BUILDKITE_NAMES[0], "service-buildkite");
                    runner.stderr(log.reopen().unwrap());
                },
            )
            .await;
        let offer = &workflow.fixture.offer;
        let accepted = workflow.accept(&mut session).await;
        assert!(requests.matching(CREDENTIAL_SOURCES).is_empty());
        session.authorize_start(offer, 2).await;
        requests.wait_for(CREDENTIAL_SOURCES, 1).await;
        let (complete_report, values) = tokio::task::spawn_blocking({
            let requests = requests.clone();
            let output = workflow.output.clone();
            move || {
                let values = poll_until(
                    "the step to receive its credentials",
                    || fs::read_to_string(&output),
                    |result| {
                        result
                            .as_ref()
                            .is_ok_and(|contents| contents.lines().count() == names.len())
                    },
                )
                .unwrap();
                answer.send(credential_report_reply(status)).unwrap();
                let complete_report = poll_until(
                    "the report to include each integration pick",
                    || requests.matching(CREDENTIAL_SOURCES),
                    |reports| {
                        reports.iter().any(|report| {
                            report.body["picks"]
                                .as_array()
                                .is_some_and(|picks| picks.len() == PROVIDERS)
                        })
                    },
                )
                .into_iter()
                .find(|report| {
                    report.body["picks"]
                        .as_array()
                        .is_some_and(|picks| picks.len() == PROVIDERS)
                })
                .unwrap();
                (complete_report, values)
            }
        })
        .await
        .unwrap();
        let pick = |integration, source| {
            json!({
                "workflowPath": "workflow.yaml",
                "kind": "integration",
                "integration": integration,
                "replacedIntegration": null,
                "requirement": "any",
                "ordinal": 0,
                "step": null,
                "source": source,
                "reason": null,
            })
        };
        let mut github = pick("github", "org_integration");
        github["installationId"] = INSTALLATION_ID.into();
        let mut gitlab = pick("gitlab.com", "credential");
        gitlab["credentialId"] = GRANT_ID.into();
        assert_eq!(
            complete_report.body,
            json!({
                "schemaVersion": 3,
                "bootId": accepted["bootId"],
                "assignmentId": assignment_id(offer),
                "picks": [github, gitlab, pick("linear", "host")]
            })
        );
        assert_eq!(
            values.lines().collect::<Vec<_>>(),
            [
                GITHUB_TOKEN,
                "synthetic-workflow-gitlab-token",
                "service-linear",
                "service-mergify",
                "service-buildkite"
            ]
        );
        let asked = requests.matching(ACCESS_TOKEN);
        assert!(
            asked.iter().any(
                |request| request.body["provider"] == "github" && request.body["side"] == "any"
            ),
            "missing any-side request for github: {asked:?}"
        );
        release_step_gate(&gate);
        session.finish(offer, "succeeded").await;
        session.wait_for_idle().await;
        session.signal_stop();
        assert!(session.wait_for_exit().await.success());
        let records = runner_events(log.path(), "runner.credential_sources");
        if status == "409 Conflict" {
            assert!(!records.is_empty());
            for record in records {
                assert_eq!(record["um.assignment.id"], assignment_id(offer));
                assert_eq!(record["um.credential_sources.http_status"], 409);
            }
        } else {
            assert!(records.is_empty(), "{status}: {records:?}");
        }
    }
}

fn credential_report_reply(status: &str) -> Vec<u8> {
    let body = if status == "409 Conflict" {
        json!({"schemaVersion": 1, "reason": "credential_unknown"})
    } else {
        Value::Null
    };
    source_response(status, body)
}
