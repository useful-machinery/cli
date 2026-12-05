//! Driving the installed Claude Code program over pipes.

use std::convert::Infallible;
use std::ffi::OsString;
use std::future::pending;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{self, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStderr, ChildStdin, Command};
use tokio::sync::oneshot;

use super::wire::{FailureReason, Method, SessionProgress};
use crate::control_protocol::SignInState;
use crate::service::control_timeout;
use crate::telemetry::io_error_class;
use crate::{OpenFailure, RunnerKey};

const MAX_AUTHORIZATION_URL_BYTES: usize = 2048;
const MAX_STATUS_BYTES: u64 = 16 * 1024;
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
const REFUSAL_GRACE: Duration = Duration::from_secs(5);
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a login stopped: the closed reason Cloud is told, with the stage that
/// failed and its classified cause, which only the runner records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LoginFailure {
    pub(super) reason: FailureReason,
    pub(super) stage: LoginStage,
    pub(super) cause: LoginCause,
}

impl LoginFailure {
    pub(super) const fn new(reason: FailureReason, stage: LoginStage, cause: LoginCause) -> Self {
        Self {
            reason,
            stage,
            cause,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoginStage {
    /// Creating the session's staging directory.
    Staging,
    /// Generating the session's one-time key.
    Key,
    /// Starting the program.
    Spawn,
    /// Reading the authorization address the program prints.
    Address,
    /// Waiting for the member's sealed code and opening it.
    Code,
    /// Writing the code and waiting for the program to exit.
    Submit,
    /// Reading the login the program left.
    Status,
}

impl LoginStage {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Key => "key",
            Self::Spawn => "spawn",
            Self::Address => "address",
            Self::Code => "code",
            Self::Submit => "submit",
            Self::Status => "status",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoginCause {
    /// An operating-system call failed with this kind.
    Io(io::ErrorKind),
    /// The stage's bound passed.
    Timeout,
    /// The program exited before the stage finished, or exited with a failure.
    Exited,
    /// The program wrote to stderr after code submission and kept running.
    ErrorOutput,
    /// The program gave the runner no pipe.
    NoPipe,
    /// The program's output held no authorization address.
    NoAddress,
    /// The operating system gave no key.
    KeyGeneration,
    /// The session ended before its code arrived.
    SessionEnded,
    /// The sealed code's length is outside its bounds.
    CodeLength,
    /// No key could be agreed with the sealed code's sender.
    CodeKeyAgreement,
    /// The sealed code did not authenticate for this session and key.
    CodeAuthentication,
    /// The opened code holds a control character.
    CodeControlCharacter,
    /// The program exited without leaving a login.
    SignedOut,
}

impl LoginCause {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Io(kind) => io_error_class(kind),
            Self::Timeout => "timeout",
            Self::Exited => "program_exited",
            Self::ErrorOutput => "error_output",
            Self::NoPipe => "no_pipe",
            Self::NoAddress => "no_address",
            Self::KeyGeneration => "key_generation",
            Self::SessionEnded => "session_ended",
            Self::CodeLength => "code_length",
            Self::CodeKeyAgreement => "code_key_agreement",
            Self::CodeAuthentication => "code_authentication",
            Self::CodeControlCharacter => "code_control_character",
            Self::SignedOut => "signed_out",
        }
    }
}

#[derive(Clone)]
pub(crate) struct SignInProgram {
    executable: PathBuf,
    home: Option<OsString>,
    path: Option<OsString>,
}

impl SignInProgram {
    pub(crate) fn new(executable: &Path) -> Self {
        Self {
            executable: executable.to_owned(),
            home: std::env::var_os("HOME"),
            path: std::env::var_os("PATH"),
        }
    }

    fn command(&self, directory: &Arc<OwnedFd>) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .env_clear()
            .envs(
                [
                    ("HOME", self.home.as_deref()),
                    ("PATH", self.path.as_deref()),
                ]
                .into_iter()
                .filter_map(|(key, value)| value.map(|value| (key, value))),
            )
            .env("CLAUDE_CONFIG_DIR", ".")
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // The descriptor closes at exec, and the program starts inside the directory.
        useful_execution::start_in_directory(command.as_std_mut(), Arc::clone(directory));
        command
    }

    pub(super) async fn login(
        &self,
        directory: &Arc<OwnedFd>,
        method: Method,
        sso: bool,
        session_id: &str,
        sealed_code: oneshot::Receiver<Vec<u8>>,
        awaiting: impl FnOnce(SessionProgress),
    ) -> Result<LoginStatus, LoginFailure> {
        let start_failed =
            |stage, cause| LoginFailure::new(FailureReason::StartFailed, stage, cause);
        // The key's failure carries nothing beyond its kind.
        let (key, public_key) = RunnerKey::generate()
            .map_err(|_| start_failed(LoginStage::Key, LoginCause::KeyGeneration))?;
        let mut command = self.command(directory);
        command
            .args(["auth", "login"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if matches!(method, Method::Console) {
            command.arg("--console");
        }
        if sso {
            command.arg("--sso");
        }

        let mut child = command.spawn().map_err(|error| {
            let reason = match error.kind() {
                io::ErrorKind::NotFound => FailureReason::ProgramUnavailable,
                _ => FailureReason::StartFailed,
            };
            LoginFailure::new(reason, LoginStage::Spawn, LoginCause::Io(error.kind()))
        })?;
        let (Some(stdin), Some(mut stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(start_failed(LoginStage::Spawn, LoginCause::NoPipe));
        };
        let authorization_url = control_timeout(LOGIN_TIMEOUT, async {
            tokio::select! {
                biased;
                never = drain(&mut stderr) => match never {},
                url = read_authorization_url(&mut stdout) => url,
            }
        })
        .await
        .map_err(|_| start_failed(LoginStage::Address, LoginCause::Timeout))?
        .ok_or_else(|| start_failed(LoginStage::Address, LoginCause::NoAddress))?;
        awaiting(SessionProgress::AwaitingCode {
            authorization_url,
            runner_public_key: STANDARD.encode(public_key),
        });

        tokio::select! {
            result = submit_code(&mut child, stdin, stderr, sealed_code, key, session_id) => result?,
            never = drain(stdout) => match never {},
        }
        let status = self.status(directory).await;
        if status.state != SignInState::SignedIn {
            return Err(LoginFailure::new(
                FailureReason::SignInIncomplete,
                LoginStage::Status,
                LoginCause::SignedOut,
            ));
        }
        Ok(status)
    }

    pub(super) async fn status(&self, directory: &Arc<OwnedFd>) -> LoginStatus {
        match control_timeout(STATUS_TIMEOUT, self.read_status(directory)).await {
            Ok(Some(status)) if status.logged_in => LoginStatus {
                state: SignInState::SignedIn,
                login_expires_at: status
                    .login_expires_at
                    .and_then(|value| OffsetDateTime::parse(&value, &Rfc3339).ok())
                    .and_then(|value| value.format(&Rfc3339).ok()),
            },
            _ => LoginStatus::SIGNED_OUT,
        }
    }

    /// Give the provider program a chance to clear its sign-in before the
    /// runner removes its copy. A provider failure cannot keep that copy.
    pub(super) async fn logout(&self, directory: &Arc<OwnedFd>) {
        let _ = control_timeout(
            STATUS_TIMEOUT,
            self.command(directory)
                .args(["auth", "logout"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .status(),
        )
        .await;
    }

    async fn read_status(&self, directory: &Arc<OwnedFd>) -> Option<AuthStatus> {
        let mut child = self
            .command(directory)
            .args(["auth", "status", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()?
            .take(MAX_STATUS_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .ok()?;
        if bytes.len() as u64 > MAX_STATUS_BYTES {
            return None;
        }
        let status: AuthStatus = serde_json::from_slice(&bytes).ok()?;
        let exit = child.wait().await.ok()?;
        exit.success().then_some(status)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthStatus {
    logged_in: bool,
    login_expires_at: Option<String>,
}

pub(super) struct LoginStatus {
    pub(super) state: SignInState,
    pub(super) login_expires_at: Option<String>,
}

impl LoginStatus {
    pub(super) const SIGNED_OUT: Self = Self {
        state: SignInState::SignedOut,
        login_expires_at: None,
    };
}

async fn submit_code(
    child: &mut Child,
    mut stdin: ChildStdin,
    mut stderr: ChildStderr,
    sealed_code: oneshot::Receiver<Vec<u8>>,
    key: RunnerKey,
    session_id: &str,
) -> Result<(), LoginFailure> {
    let rejected = |stage, cause| LoginFailure::new(FailureReason::CodeRejected, stage, cause);
    let sealed = tokio::select! {
        biased;
        never = drain(&mut stderr) => match never {},
        _ = child.wait() => return Err(LoginFailure::new(
            FailureReason::StartFailed,
            LoginStage::Code,
            LoginCause::Exited,
        )),
        sealed = sealed_code => {
            sealed.map_err(|_| rejected(LoginStage::Code, LoginCause::SessionEnded))?
        }
    };
    let code = key.open(session_id, &sealed).map_err(|failure| {
        let cause = match failure {
            OpenFailure::Length => LoginCause::CodeLength,
            OpenFailure::KeyAgreement(_) => LoginCause::CodeKeyAgreement,
            OpenFailure::Authentication(_) => LoginCause::CodeAuthentication,
        };
        rejected(LoginStage::Code, cause)
    })?;
    if code.iter().any(u8::is_ascii_control) {
        return Err(rejected(LoginStage::Code, LoginCause::CodeControlCharacter));
    }
    let exit = control_timeout(LOGIN_TIMEOUT, async {
        stdin.write_all(&code).await?;
        stdin.write_all(b"\n").await?;
        drop(code);
        drop(stdin);
        // Claude Code can emit warnings before a successful exit.
        tokio::select! {
            biased;
            exit = child.wait() => exit.map(Some),
            () = wait_for_refusal(stderr, REFUSAL_GRACE) => Ok(None),
        }
    })
    .await
    .map_err(|_| {
        LoginFailure::new(
            FailureReason::SignInIncomplete,
            LoginStage::Submit,
            LoginCause::Timeout,
        )
    })?
    .map_err(|error| rejected(LoginStage::Submit, LoginCause::Io(error.kind())))?;
    match exit {
        Some(exit) if exit.success() => Ok(()),
        Some(_) => Err(rejected(LoginStage::Submit, LoginCause::Exited)),
        None => Err(rejected(LoginStage::Submit, LoginCause::ErrorOutput)),
    }
}

async fn wait_for_refusal(mut stderr: impl AsyncRead + Unpin, grace: Duration) {
    // Observe that the program wrote to stderr without keeping what it wrote.
    let Ok(1) = stderr.read(&mut [0]).await else {
        return pending().await;
    };
    let _ = control_timeout(grace, drain(stderr)).await;
}

async fn drain(mut output: impl AsyncRead + Unpin) -> Infallible {
    let _ = io::copy(&mut output, &mut io::sink()).await;
    pending().await
}

/// Claude Code prints the address as a word before it prompts for the code.
/// Scan words without accumulating its output or returning any other text.
async fn read_authorization_url(mut stdout: impl AsyncRead + Unpin) -> Option<String> {
    let mut buffer = [0; 4096];
    let mut word = Vec::new();
    let mut oversized = false;
    loop {
        let count = stdout.read(&mut buffer).await.ok()?;
        if count == 0 {
            return authorization_url(&word, oversized);
        }
        for byte in &buffer[..count] {
            if byte.is_ascii_whitespace() {
                if let Some(url) = authorization_url(&word, oversized) {
                    return Some(url);
                }
                word.clear();
                oversized = false;
            } else if word.len() < MAX_AUTHORIZATION_URL_BYTES {
                word.push(*byte);
            } else {
                oversized = true;
            }
        }
    }
}

fn authorization_url(word: &[u8], oversized: bool) -> Option<String> {
    if oversized || !word.starts_with(b"https://") || word.iter().any(u8::is_ascii_control) {
        return None;
    }
    let value = std::str::from_utf8(word).ok()?;
    let url = reqwest::Url::parse(value).ok()?;
    url.host_str()?;
    Some(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recognizes_an_authorization_address_split_across_pipe_reads() {
        let (mut writer, reader) = tokio::io::duplex(1);
        let output = async move {
            writer.write_all(b"If the browser did not open, visit:\nhttps://claude.ai/oauth/authorize?state=abc\nPaste code here if prompted > ").await.ok();
        };
        // The reader returns at the newline and never consumes the prompt.
        tokio::select! {
            result = read_authorization_url(reader) => assert_eq!(result.as_deref(), Some("https://claude.ai/oauth/authorize?state=abc")),
            () = output => panic!("the prompt should not have been read"),
        }
    }

    #[tokio::test]
    async fn discards_unsuitable_addresses_without_retaining_program_output() {
        let long = "a".repeat(MAX_AUTHORIZATION_URL_BYTES);
        let output = format!(
            "http://claude.ai/oauth https:// https://claude.ai/{long} https://console.anthropic.com/ok"
        );
        assert_eq!(
            read_authorization_url(output.as_bytes()).await.as_deref(),
            Some("https://console.anthropic.com/ok")
        );
    }
}
