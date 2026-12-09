//! Driving the installed sign-in programs.

use std::convert::Infallible;
use std::ffi::OsString;
use std::fs::File;
use std::future::pending;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Client, Response, StatusCode, Url, header::LOCATION};
use rustix::fs::{Mode, OFlags, openat};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::{self, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStderr, ChildStdin, Command};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::directories::ProgramDirectory;
use super::wire::{FailureReason, Method, Provider, SessionProgress};
use crate::agent_login::codex::{CONFIG, CONFIG_FILE};
use crate::control_protocol::SignInState;
use crate::service::control_timeout;
use crate::telemetry::io_error_class;
use crate::{OpenFailure, RunnerKey};

const MAX_AUTHORIZATION_URL_BYTES: usize = 2048;
const BROWSER_CALLBACK_PATH: &str = "/auth/callback";
const BROWSER_SUCCESS_PATH: &str = "/success";
const MAX_DEVICE_CODE_BYTES: usize = 64;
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
    /// Creating or checking the session's staging directory.
    Staging,
    /// Writing the login program's private configuration.
    Config,
    /// Generating the session's one-time key.
    Key,
    /// Starting the program.
    Spawn,
    /// Reading the authorization address the program prints.
    Address,
    /// Reading the verification address and one-time code the program prints.
    DevicePrompt,
    /// Waiting for the device login to finish.
    Approval,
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
            Self::Config => "config",
            Self::Key => "key",
            Self::Spawn => "spawn",
            Self::Address => "address",
            Self::DevicePrompt => "device_prompt",
            Self::Approval => "approval",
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
    /// The program printed a device verification address without a code.
    NoDeviceCode,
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
    /// The authorization address did not name a local callback.
    NoBrowserCallback,
    /// The submitted address did not name this login's callback.
    InvalidBrowserCallback,
    /// The HTTP client for the callback could not be initialized.
    CallbackClient,
    /// The callback server could not be reached.
    CallbackConnect,
    /// The callback request failed before a response arrived.
    CallbackRequest,
    /// The callback server refused the code.
    CallbackRefused,
    /// The callback server answered with an unexpected HTTP status.
    CallbackUnexpectedStatus,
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
            Self::NoDeviceCode => "no_device_code",
            Self::KeyGeneration => "key_generation",
            Self::SessionEnded => "session_ended",
            Self::CodeLength => "code_length",
            Self::CodeKeyAgreement => "code_key_agreement",
            Self::CodeAuthentication => "code_authentication",
            Self::CodeControlCharacter => "code_control_character",
            Self::NoBrowserCallback => "no_browser_callback",
            Self::InvalidBrowserCallback => "invalid_browser_callback",
            Self::CallbackClient => "callback_client",
            Self::CallbackConnect => "callback_connect",
            Self::CallbackRequest => "callback_request",
            Self::CallbackRefused => "callback_refused",
            Self::CallbackUnexpectedStatus => "callback_unexpected_status",
            Self::SignedOut => "signed_out",
        }
    }
}

#[derive(Clone)]
pub(crate) struct SignInProgram {
    executable: PathBuf,
    provider: Provider,
    home: Option<OsString>,
    path: Option<OsString>,
}

impl SignInProgram {
    pub(crate) fn new(executable: &Path) -> Self {
        Self::for_provider(executable, Provider::ClaudeCode)
    }

    pub(crate) fn codex(executable: &Path) -> Self {
        Self::for_provider(executable, Provider::Codex)
    }

    fn for_provider(executable: &Path, provider: Provider) -> Self {
        Self {
            executable: executable.to_owned(),
            provider,
            home: std::env::var_os("HOME"),
            path: std::env::var_os("PATH"),
        }
    }

    fn command(&self, directory: &ProgramDirectory) -> Result<Command, LoginFailure> {
        // A login can wait for the member before its status program starts.
        let path = directory
            .checked_path()
            .map_err(|error| start_failed(LoginStage::Staging, LoginCause::Io(error.kind())))?;
        let home_variable = match self.provider {
            Provider::ClaudeCode => "CLAUDE_CONFIG_DIR",
            Provider::Codex => "CODEX_HOME",
        };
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
            .env(home_variable, path)
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // The descriptor closes at exec, and the program starts inside the directory.
        useful_execution::start_in_directory(
            command.as_std_mut(),
            Arc::clone(directory.descriptor()),
        );
        Ok(command)
    }

    /// Prepare the program's home off the runner's executor and relative to
    /// the same opened directory the login will run inside.
    pub(super) fn prepare_home(&self, directory: &ProgramDirectory) -> Result<(), LoginFailure> {
        if self.provider == Provider::Codex {
            let write_config = || -> io::Result<()> {
                let file = openat(
                    &**directory.descriptor(),
                    CONFIG_FILE,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                )?;
                File::from(file).write_all(CONFIG)
            };
            write_config().map_err(|error| {
                LoginFailure::new(
                    FailureReason::StartFailed,
                    LoginStage::Config,
                    LoginCause::Io(error.kind()),
                )
            })?;
        }
        Ok(())
    }

    pub(super) async fn device_login(
        &self,
        directory: &ProgramDirectory,
        awaiting: impl FnOnce(SessionProgress),
    ) -> Result<LoginStatus, LoginFailure> {
        let mut command = self.command(directory)?;
        command
            .args(["login", "--device-auth"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = spawn_login(&mut command)?;
        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take())
        else {
            return Err(LoginFailure::new(
                FailureReason::StartFailed,
                LoginStage::Spawn,
                LoginCause::NoPipe,
            ));
        };
        let (authorization_url, user_code) = control_timeout(LOGIN_TIMEOUT, async {
            tokio::select! {
                biased;
                never = drain(&mut stderr) => match never {},
                prompt = read_device_prompt(&mut stdout) => prompt,
            }
        })
        .await
        .unwrap_or(Err(LoginCause::Timeout))
        .map_err(|cause| {
            LoginFailure::new(FailureReason::StartFailed, LoginStage::DevicePrompt, cause)
        })?;
        awaiting(SessionProgress::AwaitingApproval {
            authorization_url,
            user_code,
        });

        // Cloud ends the session on expiry or cancellation, which drops the
        // driver and stops the child. Keep draining both pipes until then.
        let exit = tokio::select! {
            exit = child.wait() => exit,
            never = drain(stdout) => match never {},
            never = drain(stderr) => match never {},
        };
        let incomplete =
            |cause| LoginFailure::new(FailureReason::SignInIncomplete, LoginStage::Approval, cause);
        if !exit
            .map_err(|error| incomplete(LoginCause::Io(error.kind())))?
            .success()
        {
            return Err(incomplete(LoginCause::Exited));
        }
        self.completed_status(directory).await
    }

    pub(super) fn spawn_browser(
        &self,
        directory: &ProgramDirectory,
    ) -> Result<Child, LoginFailure> {
        spawn_login(
            self.command(directory)?
                .arg("login")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
    }

    pub(super) async fn browser_login(
        &self,
        directory: &ProgramDirectory,
        child: &mut Child,
        session_id: &str,
        sealed_code: oneshot::Receiver<Vec<u8>>,
        awaiting: impl FnOnce(SessionProgress),
    ) -> Result<LoginStatus, LoginFailure> {
        let (key, public_key) = RunnerKey::generate()
            .map_err(|_| start_failed(LoginStage::Key, LoginCause::KeyGeneration))?;
        let (Some(mut stdout), Some(mut stderr)) = (child.stdout.take(), child.stderr.take())
        else {
            return Err(start_failed(LoginStage::Spawn, LoginCause::NoPipe));
        };
        let authorization_url = read_login_address(&mut stderr, &mut stdout).await?;
        let port = authorization_callback_port(&authorization_url)
            .ok_or_else(|| start_failed(LoginStage::Address, LoginCause::NoBrowserCallback))?;
        awaiting(SessionProgress::AwaitingCode {
            authorization_url,
            runner_public_key: STANDARD.encode(public_key),
        });

        let finish = async {
            let sealed = tokio::select! {
                biased;
                exit = child.wait() => {
                    let exit = exit.map_err(|error| start_failed(LoginStage::Code, LoginCause::Io(error.kind())))?;
                    if !exit.success() {
                        return Err(start_failed(LoginStage::Code, LoginCause::Exited));
                    }
                    return self.completed_status(directory).await.map_err(|failure| {
                        start_failed(failure.stage, failure.cause)
                    });
                }
                sealed = sealed_code => sealed.map_err(|_| rejected(LoginStage::Code, LoginCause::SessionEnded))?,
            };
            let code = open_sealed_code(key, session_id, &sealed)?;
            request_browser_callback(port, &code).await?;
            drop(code);
            let exit = control_timeout(LOGIN_TIMEOUT, child.wait())
                .await
                .map_err(|_| {
                    LoginFailure::new(
                        FailureReason::SignInIncomplete,
                        LoginStage::Submit,
                        LoginCause::Timeout,
                    )
                })?
                .map_err(|error| rejected(LoginStage::Submit, LoginCause::Io(error.kind())))?;
            if !exit.success() {
                return Err(rejected(LoginStage::Submit, LoginCause::Exited));
            }
            self.completed_status(directory).await
        };
        tokio::select! {
            result = finish => result,
            never = drain(stdout) => match never {},
            never = drain(stderr) => match never {},
        }
    }

    pub(super) async fn claude_login(
        &self,
        directory: &ProgramDirectory,
        method: Method,
        sso: bool,
        session_id: &str,
        sealed_code: oneshot::Receiver<Vec<u8>>,
        awaiting: impl FnOnce(SessionProgress),
    ) -> Result<LoginStatus, LoginFailure> {
        // The key's failure carries nothing beyond its kind.
        let (key, public_key) = RunnerKey::generate()
            .map_err(|_| start_failed(LoginStage::Key, LoginCause::KeyGeneration))?;
        let mut command = self.command(directory)?;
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

        let mut child = spawn_login(&mut command)?;
        let (Some(stdin), Some(mut stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(start_failed(LoginStage::Spawn, LoginCause::NoPipe));
        };
        let authorization_url = read_login_address(&mut stdout, &mut stderr).await?;
        awaiting(SessionProgress::AwaitingCode {
            authorization_url,
            runner_public_key: STANDARD.encode(public_key),
        });

        tokio::select! {
            result = submit_code(&mut child, stdin, stderr, sealed_code, key, session_id) => result?,
            never = drain(stdout) => match never {},
        }
        self.completed_status(directory).await
    }

    async fn completed_status(
        &self,
        directory: &ProgramDirectory,
    ) -> Result<LoginStatus, LoginFailure> {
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

    pub(super) async fn status(&self, directory: &ProgramDirectory) -> LoginStatus {
        let Ok(mut command) = self.command(directory) else {
            return LoginStatus::SIGNED_OUT;
        };
        if self.provider == Provider::Codex {
            let exit = control_timeout(
                STATUS_TIMEOUT,
                command
                    .args(["login", "status"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .status(),
            )
            .await;
            return match exit {
                Ok(Ok(status)) if status.success() => LoginStatus {
                    state: SignInState::SignedIn,
                    login_expires_at: None,
                },
                _ => LoginStatus::SIGNED_OUT,
            };
        }
        match control_timeout(STATUS_TIMEOUT, Self::read_status(command)).await {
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
    pub(super) async fn logout(&self, directory: &ProgramDirectory) {
        let Ok(mut command) = self.command(directory) else {
            return;
        };
        let args: &[&str] = match self.provider {
            Provider::ClaudeCode => &["auth", "logout"],
            Provider::Codex => &["logout"],
        };
        let _ = control_timeout(
            STATUS_TIMEOUT,
            command
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .status(),
        )
        .await;
    }

    async fn read_status(mut command: Command) -> Option<AuthStatus> {
        let mut child = command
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

fn spawn_login(command: &mut Command) -> Result<Child, LoginFailure> {
    command.spawn().map_err(|error| {
        let reason = match error.kind() {
            io::ErrorKind::NotFound => FailureReason::ProgramUnavailable,
            _ => FailureReason::StartFailed,
        };
        LoginFailure::new(reason, LoginStage::Spawn, LoginCause::Io(error.kind()))
    })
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
    let sealed = tokio::select! {
        biased;
        never = drain(&mut stderr) => match never {},
        exit = child.wait() => return match exit {
            Ok(status) if status.success() => Ok(()),
            _ => Err(start_failed(LoginStage::Code, LoginCause::Exited)),
        },
        sealed = sealed_code => {
            sealed.map_err(|_| rejected(LoginStage::Code, LoginCause::SessionEnded))?
        }
    };
    let code = open_sealed_code(key, session_id, &sealed)?;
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

fn rejected(stage: LoginStage, cause: LoginCause) -> LoginFailure {
    LoginFailure::new(FailureReason::CodeRejected, stage, cause)
}

fn start_failed(stage: LoginStage, cause: LoginCause) -> LoginFailure {
    LoginFailure::new(FailureReason::StartFailed, stage, cause)
}

fn open_sealed_code(
    key: RunnerKey,
    session_id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, LoginFailure> {
    let code = key.open(session_id, sealed).map_err(|failure| {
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
    Ok(code)
}

fn authorization_callback_port(authorization_url: &str) -> Option<u16> {
    let url = Url::parse(authorization_url).ok()?;
    let (_, redirect) = url.query_pairs().find(|(name, _)| name == "redirect_uri")?;
    let (port, callback) = browser_loopback_address(&redirect, BROWSER_CALLBACK_PATH)?;
    (callback.query().is_none() && callback.fragment().is_none()).then_some(port)
}

fn browser_loopback_address(address: &str, expected_path: &str) -> Option<(u16, Url)> {
    // Require the literal local authority and path before URL normalization.
    let local = address.strip_prefix("http://")?;
    let (authority, path_and_query) = local.split_at(local.find('/')?);
    let (host, port) = authority.split_once(':')?;
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let path = path_and_query.split(['?', '#']).next()?;
    if !matches!(host, "localhost" | "127.0.0.1") || path != expected_path {
        return None;
    }
    Some((port, Url::parse(address).ok()?))
}

async fn request_browser_callback(port: u16, code: &[u8]) -> Result<(), LoginFailure> {
    let (_, pasted) = std::str::from_utf8(code)
        .ok()
        .and_then(|address| browser_loopback_address(address, BROWSER_CALLBACK_PATH))
        .filter(|(pasted_port, _)| *pasted_port == port)
        .ok_or_else(|| rejected(LoginStage::Code, LoginCause::InvalidBrowserCallback))?;
    let mut target = browser_target(port, BROWSER_CALLBACK_PATH)?;
    target.set_query(pasted.query());
    useful_support::install_provider();
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(LOGIN_TIMEOUT)
        .build()
        .map_err(|_| rejected(LoginStage::Submit, LoginCause::CallbackClient))?;
    let response = send_browser_request(&client, target).await?;
    match response.status() {
        StatusCode::OK => Ok(()),
        StatusCode::FOUND => {
            if response.headers().get(LOCATION).is_some_and(|location| {
                location
                    .to_str()
                    .ok()
                    .and_then(|address| browser_loopback_address(address, BROWSER_SUCCESS_PATH))
                    .is_some_and(|(location_port, _)| location_port == port)
            }) {
                // Codex's local success page exits the login server. Its Location
                // query can carry an ID token, which the server does not need.
                let target = browser_target(port, BROWSER_SUCCESS_PATH)?;
                let completion = send_browser_request(&client, target).await?;
                if completion.status() != StatusCode::OK {
                    return Err(rejected(
                        LoginStage::Submit,
                        LoginCause::CallbackUnexpectedStatus,
                    ));
                }
            }
            Ok(())
        }
        StatusCode::BAD_REQUEST => Err(rejected(LoginStage::Submit, LoginCause::CallbackRefused)),
        _ => Err(rejected(
            LoginStage::Submit,
            LoginCause::CallbackUnexpectedStatus,
        )),
    }
}

fn browser_target(port: u16, path: &str) -> Result<Url, LoginFailure> {
    Url::parse(&format!("http://127.0.0.1:{port}{path}"))
        .map_err(|_| rejected(LoginStage::Submit, LoginCause::InvalidBrowserCallback))
}

async fn send_browser_request(client: &Client, target: Url) -> Result<Response, LoginFailure> {
    client.get(target).send().await.map_err(|error| {
        // The error may contain the callback query. Keep only its class.
        let cause = if error.is_timeout() {
            LoginCause::Timeout
        } else if error.is_connect() {
            LoginCause::CallbackConnect
        } else {
            LoginCause::CallbackRequest
        };
        rejected(LoginStage::Submit, cause)
    })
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

async fn read_login_address(
    prompt: impl AsyncRead + Unpin,
    other: impl AsyncRead + Unpin,
) -> Result<String, LoginFailure> {
    control_timeout(LOGIN_TIMEOUT, async {
        tokio::select! {
            biased;
            never = drain(other) => match never {},
            url = read_authorization_url(prompt) => url,
        }
    })
    .await
    .map_err(|_| start_failed(LoginStage::Address, LoginCause::Timeout))?
    .ok_or_else(|| start_failed(LoginStage::Address, LoginCause::NoAddress))
}

async fn read_authorization_url(output: impl AsyncRead + Unpin) -> Option<String> {
    scan_words(output, authorization_url).await.ok().flatten()
}

async fn read_device_prompt(
    stdout: impl AsyncRead + Unpin,
) -> Result<(String, String), LoginCause> {
    let mut address = None;
    let prompt = scan_words(stdout, |word| {
        if address.is_none() {
            address = authorization_url(word);
            return None;
        }
        if word.len() <= MAX_DEVICE_CODE_BYTES
            && word.contains(&b'-')
            && word
                .iter()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'-')
        {
            let code = std::str::from_utf8(word).ok()?.to_owned();
            return Some((address.take()?, code));
        }
        None
    })
    .await
    .map_err(|error| LoginCause::Io(error.kind()))?;
    prompt.ok_or(if address.is_some() {
        LoginCause::NoDeviceCode
    } else {
        LoginCause::NoAddress
    })
}

#[derive(Clone, Copy)]
enum PromptSequence {
    Text,
    Escape,
    Csi,
}

/// Scan words across reads, discarding CSI formatting and bounding the
/// retained bytes to the current word and the fixed-size read buffer.
async fn scan_words<T>(
    mut output: impl AsyncRead + Unpin,
    mut find: impl FnMut(&[u8]) -> Option<T>,
) -> io::Result<Option<T>> {
    let mut buffer = [0; 4096];
    let mut word = Vec::new();
    let mut oversized = false;
    let mut sequence = PromptSequence::Text;
    loop {
        let count = output.read(&mut buffer).await?;
        if count == 0 {
            return Ok((!oversized).then(|| find(&word)).flatten());
        }
        for &byte in &buffer[..count] {
            match (sequence, byte) {
                (PromptSequence::Text, b'\x1b') => {
                    sequence = PromptSequence::Escape;
                    continue;
                }
                (PromptSequence::Escape, b'[') => {
                    sequence = PromptSequence::Csi;
                    continue;
                }
                (PromptSequence::Csi, 0x40..=0x7e) => {
                    sequence = PromptSequence::Text;
                    continue;
                }
                (PromptSequence::Csi, 0x20..=0x3f) => continue,
                (PromptSequence::Escape | PromptSequence::Csi, _) => {
                    // Invalid sequences cannot make an invalid token valid.
                    oversized = true;
                    sequence = PromptSequence::Text;
                }
                (PromptSequence::Text, _) => {}
            }
            if byte.is_ascii_whitespace() {
                if !oversized && let Some(value) = find(&word) {
                    return Ok(Some(value));
                }
                word.clear();
                oversized = false;
            } else if word.len() < MAX_AUTHORIZATION_URL_BYTES {
                word.push(byte);
            } else {
                oversized = true;
            }
        }
    }
}

fn authorization_url(word: &[u8]) -> Option<String> {
    if !word.starts_with(b"https://") || word.iter().any(u8::is_ascii_control) {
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

    #[tokio::test]
    async fn recognizes_a_colored_device_prompt_across_pipe_reads() {
        let (mut writer, reader) = tokio::io::duplex(1);
        let output = async move {
            writer
                .write_all(
                    b"IGNORE-ME\nOpen this link in your browser\n\x1b[94mhttps://auth.openai.com/codex/device\x1b[0m\nEnter this one-time code\n\x1b[94mABCD-E5FG\x1b[0m\n",
                )
                .await
                .unwrap();
        };
        let (prompt, ()) = tokio::join!(read_device_prompt(reader), output);
        assert_eq!(
            prompt.unwrap(),
            (
                "https://auth.openai.com/codex/device".to_owned(),
                "ABCD-E5FG".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn device_prompt_missing_its_code_preserves_the_cause() {
        let too_long = "A".repeat(MAX_DEVICE_CODE_BYTES);
        let output = format!("https://auth.openai.com/codex/device\n{too_long}-\nno-valid-code\n");
        assert_eq!(
            read_device_prompt(output.as_bytes()).await,
            Err(LoginCause::NoDeviceCode)
        );
    }
}
