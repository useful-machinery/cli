use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::{aead, agreement, hkdf, rand};
use serde_json::{Value, json};

use super::claude_code_installation::{COMPLETE_HELP, ClaudeCodeFixture};
use super::codex_installation::CodexFixture;
use super::gateway::RunnerHttpReply;
use super::pi_installation::quote;
use super::runner_agent_login::private_json_answer;
use super::{http_response, poll_until};

pub(super) const SIGN_IN_ID: &str = "rsi_00000000000000000000000001";
pub(super) const SESSION_ID: &str = "rss_00000000000000000000000002";
pub(super) const RENEWAL_ID: &str = "rss_00000000000000000000000003";
pub(super) const AUTHORIZATION_URL: &str = "https://claude.ai/oauth/authorize?state=runner-fixture";
pub(super) const CODE: &str = "provider-fixture-code-kept-out-of-cloud";
pub(super) const MALFORMED_CODE: &str = "provider-fixture-malformed-code";
pub(super) const GENERATION: u64 = 3;
pub(super) const LOGIN_EXPIRES_AT: &str = "2099-11-01T05:20:00Z";
pub(super) const DEVICE_ADDRESS: &str = "https://auth.openai.com/codex/device";
pub(super) const DEVICE_CODE: &str = "ABCD-E5FG";

pub(super) enum ClaudeLoginExit {
    SignedIn,
    SignedOut,
    Failed,
}

pub(super) struct SignInProgram {
    fixture: ClaudeCodeFixture,
    observations: tempfile::TempDir,
}

impl SignInProgram {
    pub(super) fn new(fail_to_start: bool) -> Self {
        Self::with_step(fail_to_start, "exit 97")
    }

    pub(super) fn with_step(fail_to_start: bool, step: &str) -> Self {
        Self::with_login_script(fail_to_start, ":", step)
    }

    pub(super) fn exit_after_prompt(outcome: ClaudeLoginExit) -> Self {
        let after_prompt = match outcome {
            ClaudeLoginExit::SignedIn => "record_sign_in; exit $?",
            ClaudeLoginExit::SignedOut => "exit 0",
            ClaudeLoginExit::Failed => "exit 1",
        };
        Self::with_login_script(false, after_prompt, "exit 97")
    }

    fn with_login_script(fail_to_start: bool, after_prompt: &str, step: &str) -> Self {
        let observations = tempfile::tempdir().unwrap();
        let environment = observations.path().join("environment");
        let logouts = observations.path().join("logouts");
        let login_parent = observations.path().join("login-parent");
        let execution = format!(
            r#"
config_directory() {{
    CDPATH= cd -P -- "$CLAUDE_CONFIG_DIR" && pwd -P
}}

keychain_entry() {{
    checksum=$(printf '%s' "$CLAUDE_CONFIG_DIR" | PATH={path} sha256sum) || return 1
    printf '%s/keychain-%s\n' {observations} "${{checksum%% *}}"
}}

has_sign_in() {{
    [ -n "${{CLAUDE_CONFIG_DIR-}}" ] && [ -f "$CLAUDE_CONFIG_DIR/signed-in" ] &&
        entry=$(keychain_entry) && [ -f "$entry" ]
}}

record_sign_in() {{
    entry=$(keychain_entry) &&
        : > "$entry" && : > "$CLAUDE_CONFIG_DIR/signed-in"
}}

case "$*" in
    'auth login --console --sso'|'auth login')
        directory=$(config_directory) || exit 1
        printf '%s\n' "$directory" "$CLAUDE_CONFIG_DIR" "$$" "${{CLAUDE_CODE_OAUTH_TOKEN+set}}" \
            "${{ANTHROPIC_API_KEY+set}}" "${{CLAUDE_CODE_CLOUD_SELECTORS+set}}" \
            "${{CLAUDE_CODE_USE_BEDROCK+set}}" > {environment}
        printf '%s\n' "${{PPID-}}" > {login_parent}
        {before_address}
        printf '%s\n' 'Login starting' >&2
        printf 'If the browser did not open, visit:\n%s\n' {address}
        printf 'Paste code here if prompted > '
        {after_prompt}
        IFS= read -r code
        if [ "$code" = {code} ]; then
            record_sign_in || exit 1
            printf '%s\n' 'Login warning' >&2
            exit 0
        fi
        printf '%s\n' "$code" >&2
        if [ "$code" = {malformed_code} ]; then
            PATH={path}
            export PATH
            exec sleep 600
        fi
        exit 1
        ;;
    'auth status --json')
        if has_sign_in; then
            printf '{{"loggedIn":true,"authMethod":"claude.ai","loginExpiresAt":"{LOGIN_EXPIRES_AT}"}}\n'
            exit 0
        fi
        printf '{{"loggedIn":false}}\n'
        exit 1
        ;;
    'auth logout')
        directory=$(config_directory) || exit 1
        entry=$(keychain_entry) || exit 1
        printf '%s\t%s\n' "$directory" "$CLAUDE_CONFIG_DIR" >> {logouts}
        PATH={path} rm -f -- "$entry"
        ;;
    *) {step} ;;
esac
"#,
            observations = quote(observations.path().to_str().unwrap()),
            environment = quote(environment.to_str().unwrap()),
            login_parent = quote(login_parent.to_str().unwrap()),
            logouts = quote(logouts.to_str().unwrap()),
            before_address = if fail_to_start { "exit 1" } else { ":" },
            address = quote(AUTHORIZATION_URL),
            code = quote(CODE),
            malformed_code = quote(MALFORMED_CODE),
            path = quote(&std::env::var("PATH").unwrap_or_default()),
        );
        let fixture = ClaudeCodeFixture::with_execution(
            "2.1.321 (Claude Code)",
            COMPLETE_HELP,
            true,
            &execution,
        );
        Self {
            fixture,
            observations,
        }
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.fixture.path_directory()
    }

    pub(super) fn environment(&self) -> (PathBuf, PathBuf, i32, Vec<String>) {
        let environment = fs::read_to_string(self.observations.path().join("environment")).unwrap();
        let mut lines = environment.lines();
        let path = lines.next().unwrap().into();
        let config_dir = lines.next().unwrap().into();
        let pid = lines.next().unwrap().parse().unwrap();
        (path, config_dir, pid, lines.map(str::to_owned).collect())
    }

    pub(super) fn logouts(&self) -> Vec<(PathBuf, PathBuf)> {
        fs::read_to_string(self.observations.path().join("logouts"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let (directory, config_dir) = line.split_once('\t').unwrap();
                (directory.into(), config_dir.into())
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn login_parent(&self) -> u32 {
        fs::read_to_string(self.observations.path().join("login-parent"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }
}

pub(super) enum DeviceOutcome {
    SignedIn,
    NoPrompt,
    SignedOut,
    Refused,
}

pub(super) struct CodexDeviceProgram {
    _installation: CodexFixture,
    directory: tempfile::TempDir,
}

impl CodexDeviceProgram {
    pub(super) fn new(outcome: DeviceOutcome) -> Self {
        let installation =
            CodexFixture::with_execution_and_capability_hook("0.173.0", "exit 97", None);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let (before_prompt, after_approval) = match outcome {
            DeviceOutcome::SignedIn => (":", r#"printf '{}\n' > "$CODEX_HOME/auth.json""#),
            DeviceOutcome::NoPrompt => ("exit 1", ":"),
            DeviceOutcome::SignedOut => (":", "exit 0"),
            DeviceOutcome::Refused => (":", "exit 1"),
        };
        // Wrap the installation fixture's probes with the sign-in commands.
        let script = format!(
            r#"#!/bin/sh
case "$*" in
    'login --device-auth')
        {before_prompt}
        staging=$(CDPATH= cd -P -- "$CODEX_HOME" && pwd -P) || exit 1
        test -f "$CODEX_HOME/config.toml" || exit 1
        printf '%s\n' "$staging" "${{OPENAI_API_KEY+set}}" "$CODEX_HOME" > {environment}
        printf '\nWelcome to Codex [v\033[90m0.173.0\033[0m]\n'
        printf "\033[90mOpenAI's command-line coding agent\033[0m\n"
        printf '\nFollow these steps to sign in with ChatGPT using device code authorization:\n'
        printf '\n1. Open this link in your browser and sign in to your account\n   \033[94m%s\033[0m\n' {address}
        printf '\n2. Enter this one-time code \033[90m(expires in 15 minutes)\033[0m\n   \033[94m%s\033[0m\n' {code}
        printf '\n\033[90mContinue only if you started this login in Codex. If a website or another person gave you this code, cancel.\033[0m\n\n'
        while [ ! -f {approved} ]; do
            PATH={system_path} sleep 0.02
        done
        {after_approval}
        ;;
    'login status') test -f "$CODEX_HOME/auth.json" ;;
    *) exec {codex} "$@" ;;
esac
"#,
            environment = quote(path.join("environment").to_str().unwrap()),
            approved = quote(path.join("approved").to_str().unwrap()),
            address = quote(DEVICE_ADDRESS),
            code = quote(DEVICE_CODE),
            system_path = quote(&std::env::var("PATH").unwrap_or_default()),
            codex = quote(
                installation
                    .path_directory()
                    .join("codex")
                    .to_str()
                    .unwrap()
            ),
        );
        let executable = path.join("codex");
        fs::write(&executable, script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _installation: installation,
            directory,
        }
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.directory.path()
    }

    pub(super) fn environment(&self) -> (PathBuf, String, String) {
        let environment = fs::read_to_string(self.directory.path().join("environment")).unwrap();
        let mut lines = environment.lines();
        (
            lines.next().unwrap().into(),
            lines.next().unwrap().to_owned(),
            lines.next().unwrap().to_owned(),
        )
    }

    pub(super) fn approve(&self) {
        fs::write(self.directory.path().join("approved"), b"").unwrap();
    }
}

pub(super) struct CodexBrowserProgram {
    _device: CodexDeviceProgram,
    directory: tempfile::TempDir,
}

impl CodexBrowserProgram {
    pub(super) fn new() -> Self {
        let device = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
        let directory = tempfile::tempdir().unwrap();
        let script = format!(
            r#"#!/bin/sh
if [ "$*" = 'login' ]; then
    test -f "$CODEX_HOME/config.toml" || exit 1
    PATH={system_path} exec python3 -c {server} {observations}
fi
exec {codex} "$@"
"#,
            system_path = quote(&std::env::var("PATH").unwrap()),
            server = quote(BROWSER_SERVER),
            observations = quote(directory.path().to_str().unwrap()),
            codex = quote(device.path_directory().join("codex").to_str().unwrap()),
        );
        let executable = directory.path().join("codex");
        fs::write(&executable, script).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _device: device,
            directory,
        }
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.directory.path()
    }

    pub(super) fn request(&self, id: &str) -> Option<String> {
        self.request_record(&format!("request-{id}"))
    }

    pub(super) fn completion_request(&self, id: &str) -> Option<String> {
        self.request_record(&format!("completion-request-{id}"))
    }

    fn request_record(&self, name: &str) -> Option<String> {
        match fs::read_to_string(self.directory.path().join(name)) {
            Ok(request) => Some(request),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("{error}"),
        }
    }

    pub(super) fn approve_locally(&self, id: &str) {
        fs::write(self.directory.path().join(format!("approved-{id}")), b"").unwrap();
    }

    pub(super) fn set_redirect(&self, id: &str, location: &str) {
        fs::write(
            self.directory.path().join(format!("redirect-{id}")),
            location,
        )
        .unwrap();
    }
}

const BROWSER_SERVER: &str = r#"
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qs

session_id = Path.cwd().name.removeprefix(".staging-")
observations = Path(sys.argv[1])
approved = observations / ("approved-" + session_id)
auth = Path(os.environ["CODEX_HOME"], "auth.json")

class Callback(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/success":
            (observations / ("completion-request-" + session_id)).write_text(self.requestline)
            if not parsed.query and auth.exists():
                approved.touch()
                self.send_response(200)
            else:
                self.send_response(400)
            self.end_headers()
            return
        (observations / ("request-" + session_id)).write_text(self.requestline)
        code = parse_qs(parsed.query).get("code", [None])[0]
        if code == "refused":
            self.send_response(400)
        elif code == "approved-local":
            auth.write_text("{}")
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/success?id_token=fixture-token")
        else:
            self.send_response(302)
            redirect = observations / ("redirect-" + session_id)
            self.send_header("Location", redirect.read_text() if redirect.exists() else "/never-follow")
            if code == "approved":
                approved.touch()
        self.end_headers()

with HTTPServer(("127.0.0.1", 0), Callback) as server:
    server.timeout = 0.02
    redirect = f"http://localhost:{server.server_port}/auth/callback"
    query = urlencode(dict(redirect_uri=redirect, state="fixture-state"))
    print(f"\033[94mhttps://auth.openai.com/oauth/authorize?{query}\033[0m",
          file=sys.stderr, flush=True)
    while not approved.exists():
        server.handle_request()
auth.write_text("{}")
"#;

#[derive(Clone)]
pub(super) struct SignInCloud {
    inner: Arc<Mutex<CloudState>>,
}

struct CloudState {
    sessions: BTreeMap<&'static str, Value>,
    session_id: &'static str,
    provider: &'static str,
    method: &'static str,
    generation: u64,
    held: Vec<Value>,
    requests: Vec<Value>,
    outage: Option<Outage>,
}

#[derive(Clone, Copy)]
pub(super) enum Outage {
    Disconnected,
    NotFound,
}

impl SignInCloud {
    pub(super) fn starting() -> Self {
        Self::session("claude_code", "console")
    }

    pub(super) fn session(provider: &'static str, method: &'static str) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CloudState {
                sessions: BTreeMap::from([(
                    SESSION_ID,
                    starting_session(SESSION_ID, SIGN_IN_ID, provider, method),
                )]),
                session_id: SESSION_ID,
                provider,
                method,
                generation: GENERATION,
                held: Vec::new(),
                requests: Vec::new(),
                outage: None,
            })),
        }
    }

    /// Answers this fixture's Cloud route, leaving other routes to the caller.
    pub(super) fn answer(&self, request: &[u8]) -> Option<RunnerHttpReply> {
        if !request.starts_with(b"POST /v1/runner/credentials/sign-ins ") {
            return None;
        }
        let request = std::str::from_utf8(request).unwrap();
        let (_, body) = request.split_once("\r\n\r\n").unwrap();
        let request: Value = serde_json::from_str(body).unwrap();
        let mut cloud = self.inner.lock().unwrap();
        assert_eq!(request["schemaVersion"], 1);
        assert!(request["signIns"].is_array());
        if let Some(outage) = cloud.outage {
            cloud.requests.push(request);
            return Some(match outage {
                Outage::Disconnected => {
                    let (send, receive) = tokio::sync::oneshot::channel();
                    drop(send);
                    RunnerHttpReply::Deferred(receive)
                }
                Outage::NotFound => http_response("404 Not Found", None, b"").into(),
            });
        }
        for report in request["sessions"].as_array().unwrap() {
            let id = report["id"].as_str().unwrap();
            match report["state"].as_str().unwrap() {
                state @ ("awaiting_code" | "awaiting_approval") => {
                    if let Some(session) = cloud.sessions.get_mut(id)
                        && session["state"] == "starting"
                    {
                        session["state"] = json!(state);
                    }
                }
                "completed" => {
                    let session = cloud.sessions.remove(id).unwrap();
                    assert!(
                        matches!(
                            session["state"].as_str(),
                            Some("code_submitted" | "awaiting_approval" | "awaiting_code")
                        ),
                        "completion reached Cloud before the prompt: {id}"
                    );
                    let sign_in_id = &session["signInId"];
                    let generation = cloud.generation;
                    cloud.held.retain(|entry| entry["id"] != *sign_in_id);
                    cloud.held.push(json!({
                        "id": sign_in_id, "provider": session["provider"], "generation": generation,
                    }));
                }
                "failed" => {
                    cloud.sessions.remove(id);
                }
                state => panic!("unexpected session report {state}"),
            }
        }
        cloud.requests.push(request);
        let response = json!({
            "schemaVersion": 1,
            "signIns": cloud.held,
            "sessions": cloud.sessions.values().collect::<Vec<_>>(),
        });
        Some(private_json_answer(&response).into())
    }

    pub(super) fn submit(&self, code: &str) {
        let session_id = self.inner.lock().unwrap().session_id;
        self.submit_to(session_id, AUTHORIZATION_URL, code);
    }

    pub(super) fn submit_to(&self, session_id: &str, authorization_url: &str, code: &str) {
        let report = self.wait_for_matching("sessions", |report| {
            report["state"] == "awaiting_code" && report["id"] == session_id
        });
        assert_eq!(report["authorizationUrl"], authorization_url);
        let key: [u8; 32] = STANDARD
            .decode(report["runnerPublicKey"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sealed = seal_code(&key, session_id, code.as_bytes());
        let mut cloud = self.inner.lock().unwrap();
        let session = cloud.sessions.get_mut(session_id).unwrap();
        session["state"] = json!("code_submitted");
        session["sealedCode"] = json!(STANDARD.encode(sealed));
    }

    pub(super) fn drop_session(&self) {
        let mut cloud = self.inner.lock().unwrap();
        let session_id = cloud.session_id;
        cloud.sessions.remove(session_id);
    }

    pub(super) fn add_codex_session(&self, id: &'static str, sign_in_id: &str, method: &str) {
        self.inner
            .lock()
            .unwrap()
            .sessions
            .insert(id, starting_session(id, sign_in_id, "codex", method));
    }

    pub(super) fn disconnect_sign_in(&self) {
        self.inner.lock().unwrap().held.clear();
    }

    pub(super) fn set_outage(&self, outage: Option<Outage>) {
        self.inner.lock().unwrap().outage = outage;
    }

    pub(super) fn renew(&self) {
        let mut cloud = self.inner.lock().unwrap();
        cloud.session_id = RENEWAL_ID;
        cloud.generation += 1;
        let session = starting_session(RENEWAL_ID, SIGN_IN_ID, cloud.provider, cloud.method);
        cloud.sessions.insert(RENEWAL_ID, session);
    }

    pub(super) fn wait_for_report(&self, list: &str, state: &str) -> Value {
        self.wait_for_matching(list, |report| report["state"] == state)
    }

    pub(super) fn wait_for_matching(&self, list: &str, matches: impl Fn(&Value) -> bool) -> Value {
        poll_until(
            &format!("a matching report in {list}"),
            || {
                let cloud = self.inner.lock().unwrap();
                cloud.requests.iter().find_map(|request| {
                    request[list]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|report| matches(report))
                        .cloned()
                })
            },
            Option::is_some,
        )
        .unwrap()
    }

    pub(super) fn requests(&self) -> Vec<Value> {
        self.inner.lock().unwrap().requests.clone()
    }
}

fn starting_session(id: &str, sign_in_id: &str, provider: &str, method: &str) -> Value {
    json!({
        "id": id,
        "signInId": sign_in_id,
        "provider": provider,
        "method": method,
        "sso": provider == "claude_code",
        "state": "starting",
    })
}

// An independent implementation of the sign-in wire seal for an installed binary.
fn seal_code(runner_public: &[u8; 32], session_id: &str, code: &[u8]) -> Vec<u8> {
    let private =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rand::SystemRandom::new())
            .unwrap();
    let sender_public = private.compute_public_key().unwrap();
    let key = code_key(
        private,
        runner_public,
        sender_public.as_ref(),
        runner_public,
        session_id,
    );
    let mut sealed = code.to_vec();
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key([0; 12]),
        aead::Aad::from(session_id),
        &mut sealed,
    )
    .unwrap();
    let mut wire = sender_public.as_ref().to_vec();
    wire.extend(sealed);
    wire
}

pub(super) fn open_code(
    private: agreement::EphemeralPrivateKey,
    runner_public: &[u8],
    session_id: &str,
    sealed: Vec<u8>,
) -> Vec<u8> {
    let (sender_public, body) = sealed.split_at(32);
    let key = code_key(
        private,
        sender_public,
        sender_public,
        runner_public,
        session_id,
    );
    let mut ciphertext = body.to_vec();
    key.open_in_place(
        aead::Nonce::assume_unique_for_key([0; 12]),
        aead::Aad::from(session_id),
        &mut ciphertext,
    )
    .unwrap()
    .to_vec()
}

fn code_key(
    private: agreement::EphemeralPrivateKey,
    peer_public: &[u8],
    sender_public: &[u8],
    runner_public: &[u8],
    session_id: &str,
) -> aead::LessSafeKey {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer_public);
    let mut salt = sender_public.to_vec();
    salt.extend(runner_public);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt);
    let info = [
        b"useful.runner-sign-in.code.v1".as_slice(),
        session_id.as_bytes(),
    ];
    agreement::agree_ephemeral(private, &peer, |shared| {
        let extracted = salt.extract(shared);
        let expanded = extracted.expand(&info, &aead::AES_256_GCM)?;
        Ok::<_, ring::error::Unspecified>(aead::LessSafeKey::new(expanded.into()))
    })
    .unwrap()
    .unwrap()
}
