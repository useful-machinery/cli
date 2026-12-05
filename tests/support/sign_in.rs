use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ring::{aead, agreement, hkdf, rand};
use serde_json::{Value, json};

use super::claude_code_installation::{COMPLETE_HELP, ClaudeCodeFixture};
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

pub(super) struct SignInProgram {
    fixture: ClaudeCodeFixture,
    observations: tempfile::TempDir,
}

impl SignInProgram {
    pub(super) fn new(fail_to_start: bool) -> Self {
        Self::with_step(fail_to_start, "exit 97")
    }

    pub(super) fn with_step(fail_to_start: bool, step: &str) -> Self {
        let observations = tempfile::tempdir().unwrap();
        let environment = observations.path().join("environment");
        let logouts = observations.path().join("logouts");
        let login_parent = observations.path().join("login-parent");
        let execution = format!(
            r#"
config_directory() {{
    CDPATH= cd -P -- "$CLAUDE_CONFIG_DIR" && pwd -P
}}

case "$*" in
    'auth login --console --sso'|'auth login')
        directory=$(config_directory) || exit 1
        printf '%s\n' "$directory" "$$" "${{CLAUDE_CODE_OAUTH_TOKEN+set}}" \
            "${{ANTHROPIC_API_KEY+set}}" "${{CLAUDE_CODE_CLOUD_SELECTORS+set}}" \
            "${{CLAUDE_CODE_USE_BEDROCK+set}}" > {environment}
        printf '%s\n' "${{PPID-}}" > {login_parent}
        {before_address}
        printf '%s\n' 'Login starting' >&2
        printf 'If the browser did not open, visit:\n%s\n' {address}
        printf 'Paste code here if prompted > '
        IFS= read -r code
        if [ "$code" = {code} ]; then
            : > "$CLAUDE_CONFIG_DIR/signed-in"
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
        if [ -f "$CLAUDE_CONFIG_DIR/signed-in" ]; then
            printf '{{"loggedIn":true,"authMethod":"claude.ai","loginExpiresAt":"{LOGIN_EXPIRES_AT}"}}\n'
            exit 0
        fi
        printf '{{"loggedIn":false}}\n'
        exit 1
        ;;
    'auth logout')
        directory=$(config_directory) || exit 1
        printf '%s\n' "$directory" >> {logouts}
        exit 0
        ;;
    *) {step} ;;
esac
"#,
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

    pub(super) fn environment(&self) -> (PathBuf, i32, Vec<String>) {
        let environment = fs::read_to_string(self.observations.path().join("environment")).unwrap();
        let mut lines = environment.lines();
        let path = lines.next().unwrap().into();
        let pid = lines.next().unwrap().parse().unwrap();
        (path, pid, lines.map(str::to_owned).collect())
    }

    pub(super) fn logouts(&self) -> Vec<PathBuf> {
        fs::read_to_string(self.observations.path().join("logouts"))
            .unwrap_or_default()
            .lines()
            .map(PathBuf::from)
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

#[derive(Clone)]
pub(super) struct SignInCloud {
    inner: Arc<Mutex<CloudState>>,
}

struct CloudState {
    session: Option<Value>,
    session_id: &'static str,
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
        Self {
            inner: Arc::new(Mutex::new(CloudState {
                session: Some(starting_session(SESSION_ID)),
                session_id: SESSION_ID,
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
            assert_eq!(report["id"], cloud.session_id);
            match report["state"].as_str().unwrap() {
                "awaiting_code" => {
                    if let Some(session) = &mut cloud.session
                        && session["state"] == "starting"
                    {
                        session["state"] = json!("awaiting_code");
                    }
                }
                "completed" => {
                    cloud.session = None;
                    cloud.held = vec![json!({
                        "id": SIGN_IN_ID, "provider": "claude_code", "generation": cloud.generation,
                    })];
                }
                "failed" => cloud.session = None,
                state => panic!("unexpected session report {state}"),
            }
        }
        cloud.requests.push(request);
        let response = json!({
            "schemaVersion": 1,
            "signIns": cloud.held,
            "sessions": cloud.session.iter().collect::<Vec<_>>(),
        });
        Some(private_json_answer(&response).into())
    }

    pub(super) fn submit(&self, code: &str) {
        let session_id = self.inner.lock().unwrap().session_id;
        let report = self.wait_for_matching("sessions", |report| {
            report["state"] == "awaiting_code" && report["id"] == session_id
        });
        assert_eq!(report["authorizationUrl"], AUTHORIZATION_URL);
        let key: [u8; 32] = STANDARD
            .decode(report["runnerPublicKey"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sealed = seal_code(&key, session_id, code.as_bytes());
        let mut cloud = self.inner.lock().unwrap();
        let session = cloud.session.as_mut().unwrap();
        session["state"] = json!("code_submitted");
        session["sealedCode"] = json!(STANDARD.encode(sealed));
    }

    pub(super) fn drop_session(&self) {
        self.inner.lock().unwrap().session = None;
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
        cloud.session = Some(starting_session(RENEWAL_ID));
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

fn starting_session(id: &str) -> Value {
    json!({
        "id": id,
        "signInId": SIGN_IN_ID,
        "provider": "claude_code",
        "method": "console",
        "sso": true,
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
