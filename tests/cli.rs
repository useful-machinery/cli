#![allow(
    clippy::disallowed_macros,
    reason = "integration tests use Cargo-provided build and executable paths"
)]
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "integration tests use panic shortcuts to express assertion failures"
)]

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions, Permissions};
use std::io;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

#[path = "cli/account_deletion.rs"]
mod account_deletion;
#[path = "cli/account_integration.rs"]
mod account_integration;
#[path = "cli/account_secret.rs"]
mod account_secret;
#[path = "cli/account_show.rs"]
mod account_show;
#[path = "cli/account_signup.rs"]
mod account_signup;
#[path = "cli/account_update.rs"]
mod account_update;
#[path = "cli/command_tree.rs"]
mod command_tree;
#[path = "cli/local_journey.rs"]
mod local_journey;
use api_test_support::read_request;
use useful_test_support as api_test_support;
#[path = "cli/artifact_remote.rs"]
mod artifact_remote;
#[path = "cli/artifact_validate.rs"]
mod artifact_validate;
#[path = "cli/auth_login.rs"]
mod auth_login;
#[cfg(target_os = "linux")]
#[path = "cli/claude_code_containment.rs"]
mod claude_code_containment;
#[path = "cli/claude_code_installation.rs"]
mod claude_code_installation;
#[path = "cli/claude_code_launch.rs"]
mod claude_code_launch;
#[path = "cli/claude_code_protocol.rs"]
mod claude_code_protocol;
#[path = "cli/claude_code_result_tool.rs"]
mod claude_code_result_tool;
#[cfg(target_os = "linux")]
#[path = "cli/codex_containment.rs"]
mod codex_containment;
#[path = "cli/codex_installation.rs"]
mod codex_installation;
#[path = "cli/codex_launch.rs"]
mod codex_launch;
#[path = "cli/codex_protocol.rs"]
mod codex_protocol;
#[path = "cli/codex_result.rs"]
mod codex_result;
#[path = "cli/connection.rs"]
mod connection;
#[path = "cli/delegation.rs"]
mod delegation;
#[path = "cli/github.rs"]
mod github;
#[path = "cli/gitlab.rs"]
mod gitlab;
#[path = "cli/grant.rs"]
mod grant;
#[path = "cli/identities.rs"]
mod identities;
#[path = "cli/invitation.rs"]
mod invitation;
#[path = "cli/notification.rs"]
mod notification;
#[path = "cli/org_integration.rs"]
mod org_integration;
#[path = "cli/org_oauth_credential.rs"]
mod org_oauth_credential;
#[path = "cli/org_provider.rs"]
mod org_provider;
#[path = "cli/org_secret.rs"]
mod org_secret;
#[path = "cli/organization.rs"]
mod organization;
#[path = "cli/organization_audit.rs"]
mod organization_audit;
#[path = "cli/organization_deletion.rs"]
mod organization_deletion;
#[cfg(target_os = "linux")]
#[path = "cli/pi_containment.rs"]
mod pi_containment;
#[path = "cli/pi_installation.rs"]
mod pi_installation;
#[path = "cli/pi_launch.rs"]
mod pi_launch;
#[path = "cli/pi_protocol.rs"]
mod pi_protocol;
#[path = "cli/pi_result_bridge.rs"]
mod pi_result_bridge;
#[path = "cli/project.rs"]
mod project;
#[path = "cli/publication.rs"]
mod publication;
#[path = "cli/recovery.rs"]
mod recovery;
#[path = "cli/run.rs"]
mod run_command;
#[path = "cli/runner_administration.rs"]
mod runner_administration;
#[path = "cli/runner_agent_login.rs"]
mod runner_agent_login;
#[path = "cli/runner_agent_login_setup.rs"]
mod runner_agent_login_setup;
#[path = "cli/runner_artifact_delivery.rs"]
mod runner_artifact_delivery;
#[path = "cli/runner_control.rs"]
mod runner_control;
#[path = "cli/runner_control_answers.rs"]
mod runner_control_answers;
#[path = "cli/runner_control_run_view.rs"]
mod runner_control_run_view;
#[path = "cli/runner_conversations.rs"]
mod runner_conversations;
#[path = "cli/runner_disk_reclaim.rs"]
mod runner_disk_reclaim;
#[path = "cli/runner_doctor.rs"]
mod runner_doctor;
#[path = "cli/runner_enrollment.rs"]
mod runner_enrollment;
#[path = "cli/runner_ephemeral.rs"]
mod runner_ephemeral;
#[path = "cli/runner_execution_evidence.rs"]
mod runner_execution_evidence;
#[path = "cli/runner_grant_tokens.rs"]
mod runner_grant_tokens;
#[path = "cli/runner_harness.rs"]
mod runner_harness;
#[path = "cli/runner_home.rs"]
mod runner_home;
#[path = "cli/runner_login_check.rs"]
mod runner_login_check;
#[path = "cli/runner_protocol_corpus.rs"]
mod runner_protocol_corpus;
#[path = "cli/runner_prune.rs"]
mod runner_prune;
#[path = "cli/runner_reconnect.rs"]
mod runner_reconnect;
#[path = "cli/runner_registration.rs"]
mod runner_registration;
#[path = "cli/runner_run_inputs.rs"]
mod runner_run_inputs;
#[path = "cli/runner_serve_loop.rs"]
mod runner_serve_loop;
#[path = "cli/runner_session.rs"]
mod runner_session;
#[path = "cli/runner_sign_in.rs"]
mod runner_sign_in;
#[path = "cli/runner_source.rs"]
mod runner_source;
#[path = "cli/runner_status.rs"]
mod runner_status;
#[path = "cli/runner_telemetry.rs"]
mod runner_telemetry;
#[path = "cli/runner_tree_credentials.rs"]
mod runner_tree_credentials;
#[path = "cli/runner_tree_handover.rs"]
mod runner_tree_handover;
#[path = "cli/runner_tree_run.rs"]
mod runner_tree_run;
#[path = "cli/runner_tree_wait.rs"]
mod runner_tree_wait;
#[path = "cli/runner_watch.rs"]
mod runner_watch;
#[cfg(target_os = "linux")]
#[path = "cli/runner_watch_assignment.rs"]
mod runner_watch_assignment;
#[path = "cli/runner_work_root.rs"]
mod runner_work_root;
#[path = "cli/runner_workflow_git.rs"]
mod runner_workflow_git;
#[path = "cli/service_principal.rs"]
mod service_principal;
#[path = "cli/terminal_screen.rs"]
mod terminal_screen;
#[path = "cli/workflow_conditions.rs"]
mod workflow_conditions;
#[path = "cli/workflow_continue.rs"]
mod workflow_continue;
#[path = "cli/workflow_definition.rs"]
mod workflow_definition;
#[path = "cli/workflow_doctor.rs"]
mod workflow_doctor;
#[path = "cli/workflow_finalizers.rs"]
mod workflow_finalizers;
#[path = "cli/workflow_git.rs"]
mod workflow_git;
#[path = "cli/workflow_mirror.rs"]
mod workflow_mirror;
#[path = "cli/workflow_nested.rs"]
mod workflow_nested;
#[path = "cli/workflow_reference.rs"]
mod workflow_reference;
#[path = "cli/workflow_retry.rs"]
mod workflow_retry;
#[path = "cli/workflow_run.rs"]
mod workflow_run;
#[path = "cli/workflow_run_control.rs"]
mod workflow_run_control;
#[path = "cli/workflow_run_create.rs"]
mod workflow_run_create;
#[path = "cli/workflow_run_list.rs"]
mod workflow_run_list;
#[path = "cli/workflow_run_progress.rs"]
mod workflow_run_progress;
#[path = "cli/workflow_run_record.rs"]
mod workflow_run_record;
#[path = "cli/workflow_run_summary.rs"]
mod workflow_run_summary;
#[cfg(target_os = "linux")]
#[path = "cli/workflow_run_terminal.rs"]
mod workflow_run_terminal;
#[cfg(target_os = "linux")]
#[path = "cli/workflow_run_terminal_inspector.rs"]
mod workflow_run_terminal_inspector;
#[cfg(target_os = "linux")]
#[path = "cli/workflow_run_terminal_keys.rs"]
mod workflow_run_terminal_keys;
#[cfg(target_os = "linux")]
#[path = "cli/workflow_run_terminal_log.rs"]
mod workflow_run_terminal_log;
#[path = "cli/workflow_scheduling.rs"]
mod workflow_scheduling;
#[path = "cli/workflow_schema.rs"]
mod workflow_schema;
#[path = "cli/workflow_status.rs"]
mod workflow_status;
#[path = "cli/workflow_step_environment.rs"]
mod workflow_step_environment;
#[path = "cli/workflow_step_launch.rs"]
mod workflow_step_launch;
#[path = "cli/workflow_step_outputs.rs"]
mod workflow_step_outputs;
#[cfg(target_os = "linux")]
#[path = "cli/workflow_step_stop.rs"]
mod workflow_step_stop;
#[path = "cli/workflow_step_workspaces.rs"]
mod workflow_step_workspaces;
#[path = "cli/workflow_validate.rs"]
mod workflow_validate;
#[path = "cli/workflow_view.rs"]
mod workflow_view;
#[cfg(target_os = "linux")]
#[path = "cli/workflow_view_terminal.rs"]
mod workflow_view_terminal;

#[path = "support/assignment.rs"]
mod assignment;
#[path = "support/candidate.rs"]
mod candidate;
#[path = "support/claude_code_harness.rs"]
mod claude_code_harness;
#[path = "support/codex_harness.rs"]
mod codex_harness;
#[path = "support/gateway.rs"]
mod gateway;
#[path = "support/harness.rs"]
mod harness;
#[path = "support/run_records.rs"]
mod run_records;
#[path = "support/sign_in.rs"]
mod sign_in;
#[cfg(target_os = "linux")]
#[path = "support/terminal.rs"]
mod terminal;

fn executable() -> &'static std::path::Path {
    static EXECUTABLE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    EXECUTABLE.get_or_init(|| candidate::resolve().expect("resolve the candidate executable"))
}

fn isolated_candidate_command() -> Command {
    let mut command = Command::new(executable());
    command.env_clear();
    // The HTTP client needs the sandbox's CA bundle even for loopback HTTP.
    if let Some(bundle) = std::env::var_os("SSL_CERT_FILE") {
        command.env("SSL_CERT_FILE", bundle);
    }
    command
}

fn transcript_directory() -> Option<&'static Path> {
    use std::os::unix::ffi::OsStringExt as _;

    static DIRECTORY: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIRECTORY
        .get_or_init(|| {
            // The launcher puts the recording input beside its TMPDIR symlink.
            let input = std::env::temp_dir()
                .parent()?
                .join(".useful-test-transcript-directory");
            match fs::read(input) {
                Ok(directory) => Some(std::ffi::OsString::from_vec(directory).into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => panic!("read test transcript directory: {error}"),
            }
        })
        .as_deref()
}

trait CandidateCommand {
    fn candidate_output(&mut self) -> io::Result<Output>;
    fn spawn_buffered(&mut self) -> io::Result<BufferedCandidate>;
}

impl CandidateCommand for Command {
    fn candidate_output(&mut self) -> io::Result<Output> {
        let output = self.output()?;
        record_command(self, None, &output);
        Ok(output)
    }

    fn spawn_buffered(&mut self) -> io::Result<BufferedCandidate> {
        let child = self.spawn()?;
        let arguments =
            transcript_directory().map(|_| self.get_args().map(OsStr::to_owned).collect());
        Ok(BufferedCandidate { child, arguments })
    }
}

#[derive(Debug)]
struct BufferedCandidate {
    child: Child,
    arguments: Option<Vec<OsString>>,
}

impl BufferedCandidate {
    fn wait_with_output(self) -> io::Result<Output> {
        self.wait_with_input(None)
    }

    /// Collects buffered streams after the fixture has supplied any known stdin bytes.
    fn wait_with_input(self, stdin: Option<&[u8]>) -> io::Result<Output> {
        let output = self.child.wait_with_output()?;
        if let Some(arguments) = self.arguments {
            record_output(arguments.iter().map(OsString::as_os_str), stdin, &output);
        }
        Ok(output)
    }

    fn record(&mut self, output: &Output) {
        if let Some(arguments) = self.arguments.take() {
            record_output(arguments.iter().map(OsString::as_os_str), None, output);
        }
    }
}

impl Deref for BufferedCandidate {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl DerefMut for BufferedCandidate {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

fn record_command(command: &Command, stdin: Option<&[u8]>, output: &Output) {
    record_output(command.get_args(), stdin, output);
}

fn record_output<'a>(
    arguments: impl Iterator<Item = &'a OsStr>,
    stdin: Option<&[u8]>,
    output: &Output,
) {
    record_invocation(
        arguments,
        stdin,
        output.status,
        &output.stdout,
        &output.stderr,
        None,
    );
}

fn record_invocation<'a>(
    arguments: impl Iterator<Item = &'a OsStr>,
    stdin: Option<&[u8]>,
    status: std::process::ExitStatus,
    stdout: &[u8],
    stderr: &[u8],
    terminal: Option<Vec<serde_json::Value>>,
) {
    static WRITE_LOCK: Mutex<()> = Mutex::new(());

    fn byte_string(bytes: &[u8]) -> serde_json::Value {
        use base64::Engine as _;

        match std::str::from_utf8(bytes) {
            Ok(text) => serde_json::Value::String(text.to_owned()),
            Err(_) => serde_json::json!({
                "base64": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        }
    }

    let Ok(test_name) = std::env::var("NEXTEST_TEST_NAME") else {
        return;
    };
    let Some(directory) = transcript_directory() else {
        return;
    };

    let _write_guard = WRITE_LOCK.lock().expect("lock test transcript");
    let path = directory.join(format!("{test_name}.jsonl"));
    let mut transcript = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open test transcript");
    if transcript.metadata().expect("stat test transcript").len() == 0 {
        let temporary = std::env::temp_dir();
        let canonical = temporary
            .canonicalize()
            .expect("resolve test temporary root");
        let header = serde_json::json!({
            "temp_dir": byte_string(temporary.as_os_str().as_encoded_bytes()),
            "canonical_temp_dir": byte_string(canonical.as_os_str().as_encoded_bytes()),
            "executable": byte_string(executable().as_os_str().as_encoded_bytes()),
        });
        writeln!(transcript, "{header}").expect("write test transcript header");
    }

    let arguments: Vec<_> = arguments
        .map(|argument| byte_string(argument.as_encoded_bytes()))
        .collect();
    let status = match status.code() {
        Some(code) => serde_json::json!({ "code": code }),
        None => {
            serde_json::json!({ "signal": status.signal().expect("terminating signal") })
        }
    };
    let mut record = serde_json::json!({
        "args": arguments,
        "stdin": stdin.map(byte_string),
        "status": status,
        "stdout": byte_string(stdout),
        "stderr": byte_string(stderr),
    });
    if let Some(screens) = terminal {
        record["terminal"] = serde_json::Value::Array(screens);
    }
    writeln!(transcript, "{record}").expect("write test transcript record");
}

fn fixture_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("e2e fixtures live under cli/")
}

fn version() -> String {
    std::env::var("USEFUL_TEST_VERSION").unwrap_or_else(|_| "0.0.0-dev".into())
}

fn build_identity() -> String {
    std::env::var("USEFUL_TEST_BUILD_IDENTITY").unwrap_or_else(|_| "unknown".into())
}

struct TestPty {
    master: std::os::fd::OwnedFd,
    slave: std::os::fd::OwnedFd,
}

/// Opens a pseudoterminal pair for terminal-boundary tests.
///
/// The peer is opened by name instead of through Linux's `TIOCGPTPEER` ioctl, and close-on-exec
/// is applied to the controlling end after `posix_openpt`, so the helper builds on every target
/// the CLI supports rather than only on Linux.
fn open_test_pty(size: Option<&rustix::termios::Winsize>) -> io::Result<TestPty> {
    use rustix::fs::{Mode, OFlags, open};
    use rustix::io::{FdFlags, fcntl_setfd};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
    fcntl_setfd(&master, FdFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let peer = ptsname(&master, Vec::new())?;
    let slave = open(
        peer,
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if let Some(size) = size {
        rustix::termios::tcsetwinsize(&slave, *size)?;
    }
    Ok(TestPty { master, slave })
}

fn install_interrupt_handler(handler: impl FnOnce() + Send + 'static) {
    let (ready, registered) = mpsc::sync_channel(0);
    let _ = thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let mut interrupt =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).unwrap();
            ready.send(()).unwrap();
            let _ = interrupt.recv().await;
            handler();
        });
    });
    registered.recv().unwrap();
}

// The process harness owns its clock independently of the program being timed.
#[expect(
    clippy::disallowed_methods,
    reason = "test clock for deadlines on child processes, locks and signals"
)]
fn monotonic_now() -> std::time::Instant {
    std::time::Instant::now()
}

#[expect(
    clippy::disallowed_methods,
    reason = "bounded test waits on external process and signal observations"
)]
fn sleep(interval: std::time::Duration) {
    std::thread::sleep(interval);
}

/// Polls an external boundary that has no explicit readiness signal.
///
/// The internal deadline remains below nextest's 60-second integration-test slow timeout so a
/// failed poll reports its last observation before the suite-level hang backstop takes ownership.
fn poll_until<T: std::fmt::Debug>(
    description: &str,
    observe: impl FnMut() -> T,
    condition: impl FnMut(&T) -> bool,
) -> T {
    poll_until_with_timeout(description, Duration::from_secs(30), observe, condition)
}

fn poll_until_with_timeout<T: std::fmt::Debug>(
    description: &str,
    timeout: Duration,
    mut observe: impl FnMut() -> T,
    mut condition: impl FnMut(&T) -> bool,
) -> T {
    const POLL_INTERVAL: Duration = Duration::from_millis(10);

    let deadline = monotonic_now() + timeout;
    loop {
        let observation = observe();
        if condition(&observation) {
            return observation;
        }
        if monotonic_now() >= deadline {
            panic!(
                "{description} did not complete within {timeout:?}; last observed state: {observation:?}"
            );
        }
        sleep(POLL_INTERVAL);
    }
}

/// Records the candidate observation that completed a fixture poll.
fn poll_candidate(
    description: &str,
    mut command: impl FnMut() -> Command,
    ready: impl FnMut(&Output) -> bool,
) -> Output {
    let mut last_command = None;
    let output = poll_until(
        description,
        || {
            let mut command = command();
            let output = command.output().unwrap();
            last_command = Some(command);
            output
        },
        ready,
    );
    record_command(&last_command.unwrap(), None, &output);
    output
}

const ECHO_IDEMPOTENCY_KEY: &str = api_test_support::REQUEST_IDEMPOTENCY_KEY_ECHO;
const CREDENTIALS_FILE_VARIABLE: &str = "USEFUL_CREDENTIALS_FILE";
const USEFUL_HOME_VARIABLE: &str = "USEFUL_HOME";
/// The variables a launched `useful` never inherits from whoever runs the suite: the
/// deployment, and the organization and project in effect.
const DEPLOYMENT_VARIABLES: [&str; 6] = [
    "USEFUL_API_URL",
    "USEFUL_AUTH_ISSUER",
    "USEFUL_AUTH_AUDIENCE",
    "USEFUL_AUTH_CLIENT_ID",
    "USEFUL_ORG",
    "USEFUL_PROJECT",
];
const RUNNER_TELEMETRY_VARIABLES: [&str; 9] = [
    "OTEL_SDK_DISABLED",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT",
    "OTEL_EXPORTER_OTLP_TIMEOUT",
];

/// A fresh, empty `useful` home a launched `useful` receives as `USEFUL_HOME` unless the
/// test names its own, so no command reaches the real `$HOME/.useful` (whose
/// `runner/` may hold a live runner) of whoever runs the suite.
struct IsolatedUsefulHome(tempfile::TempDir);

impl IsolatedUsefulHome {
    fn new() -> Self {
        Self(tempfile::tempdir().expect("temporary useful home should be created"))
    }

    fn apply_unless_given<Name: AsRef<str>, Value>(
        &self,
        command: &mut Command,
        environment: &[(Name, Value)],
    ) {
        if !environment
            .iter()
            .any(|(name, _)| name.as_ref() == USEFUL_HOME_VARIABLE)
        {
            command.env(USEFUL_HOME_VARIABLE, self.0.path());
        }
    }
}

fn run(args: &[&str]) -> Output {
    run_with_env(args, &[])
}

fn run_with_env(args: &[&str], environment: &[(&str, &str)]) -> Output {
    run_with_env_from(args, environment, None)
}

fn run_with_stdin(args: &[&str], environment: &[(&str, &str)], standard_input: &[u8]) -> Output {
    let useful_home = IsolatedUsefulHome::new();
    let mut command = Command::new(crate::executable());
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES
        .into_iter()
        .chain(RUNNER_TELEMETRY_VARIABLES)
    {
        command.env_remove(variable);
    }
    useful_home.apply_unless_given(&mut command, environment);
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command.spawn_buffered().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    match stdin.write_all(standard_input) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("write CLI standard input: {error}"),
    }
    drop(stdin);
    child.wait_with_input(Some(standard_input)).unwrap()
}

fn run_with_env_in(args: &[&str], environment: &[(&str, &str)], current_dir: &Path) -> Output {
    run_with_env_from(args, environment, Some(current_dir))
}

fn run_with_env_from(
    args: &[&str],
    environment: &[(&str, &str)],
    current_dir: Option<&Path>,
) -> Output {
    let credential_directory =
        tempfile::tempdir().expect("temporary credential directory should be created");
    fs::set_permissions(credential_directory.path(), Permissions::from_mode(0o700))
        .expect("temporary credential directory should be private");
    let default_credential_path = credential_directory.path().join("credentials.json");
    let default_path = tempfile::tempdir().expect("temporary empty PATH should be created");
    let useful_home = IsolatedUsefulHome::new();
    let mut command = Command::new(crate::executable());
    command.args(args).env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES
        .into_iter()
        .chain(RUNNER_TELEMETRY_VARIABLES)
    {
        command.env_remove(variable);
    }
    useful_home.apply_unless_given(&mut command, environment);
    if !environment
        .iter()
        .any(|(name, _)| *name == CREDENTIALS_FILE_VARIABLE)
    {
        command.env(CREDENTIALS_FILE_VARIABLE, default_credential_path);
    }
    if !environment.iter().any(|(name, _)| *name == "PATH") {
        command.env("PATH", default_path.path());
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    if let Some(current_dir) = current_dir {
        command.current_dir(current_dir);
    }

    command.candidate_output().expect("useful should run")
}

fn assert_human_doctor_detail_matches_json(
    human: &Output,
    json: &serde_json::Value,
    human_label: &str,
    json_key: &str,
) {
    let expected = json["checks"][0]["details"][json_key]
        .as_str()
        .unwrap_or_else(|| panic!("JSON doctor report should contain {json_key}"));
    let expected_line = format!("{human_label}: {expected}");
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        stdout.lines().any(|line| line.trim() == expected_line),
        "human doctor report should contain {expected_line:?}: {stdout}"
    );
}

#[test]
fn human_doctor_retains_observed_versions_after_capability_failures() {
    let pi_help = pi_installation::COMPLETE_HELP
        .replace("  --approve, -a Trust project files for this run\n", "");
    let pi = pi_installation::PiFixture::new("0.84.7", &pi_help, true);
    let claude_help =
        claude_code_installation::COMPLETE_HELP.replace("  --session-id <uuid> Use session\n", "");
    let claude = claude_code_installation::ClaudeCodeFixture::new(
        "2.1.235 (Claude Code)",
        &claude_help,
        true,
    );
    let path = std::env::join_paths([pi.path_directory(), claude.path_directory()]).unwrap();

    let output = run_with_env(
        &[
            "runner",
            "doctor",
            "--check",
            "execution.harness.pi-json-v1",
            "--check",
            "execution.harness.claude-code-stream-json-v1",
        ],
        &[("PATH", path.to_str().unwrap())],
    );

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("code: unsupported_pi_capability"));
    assert!(stdout.contains("code: unsupported_claude_code_capability"));
    let missing = ["observed version: 0.84.7", "observed version: 2.1.235"]
        .into_iter()
        .filter(|field| !stdout.lines().any(|line| line.trim() == *field))
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "capability-failure report omitted observed versions {missing:?}: {stdout}"
    );
}

#[test]
fn human_doctor_retains_observed_versions_after_late_probe_failures() {
    let malformed_pi = pi_installation::PiFixture::new("0.84.7", "not Pi help\n", true);
    let malformed_claude = claude_code_installation::ClaudeCodeFixture::new(
        "2.1.235 (Claude Code)",
        "not Claude help\n",
        true,
    );
    let malformed_path = std::env::join_paths([
        malformed_pi.path_directory(),
        malformed_claude.path_directory(),
    ])
    .unwrap();
    let failed_pi = pi_installation::PiFixture::with_execution_and_capability_hook(
        "0.84.7",
        pi_installation::COMPLETE_HELP,
        true,
        "exit 97",
        "exit 88",
    );
    let failed_claude =
        claude_code_installation::ClaudeCodeFixture::with_execution_and_capability_hook(
            "2.1.235 (Claude Code)",
            claude_code_installation::COMPLETE_HELP,
            true,
            "exit 97",
            "exit 88",
        );
    let failed_path =
        std::env::join_paths([failed_pi.path_directory(), failed_claude.path_directory()]).unwrap();

    let mut missing = Vec::new();
    for (path, pi_code, claude_code) in [
        (
            &malformed_path,
            "malformed_pi_capabilities",
            "malformed_claude_code_capabilities",
        ),
        (
            &failed_path,
            "unexecutable_pi_installation",
            "unexecutable_claude_code_installation",
        ),
    ] {
        let output = run_with_env(
            &[
                "runner",
                "doctor",
                "--check",
                "execution.harness.pi-json-v1",
                "--check",
                "execution.harness.claude-code-stream-json-v1",
            ],
            &[("PATH", path.to_str().unwrap())],
        );

        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&format!("code: {pi_code}")));
        assert!(stdout.contains(&format!("code: {claude_code}")));
        for version in ["0.84.7", "2.1.235"] {
            if !stdout
                .lines()
                .any(|line| line.trim() == format!("observed version: {version}"))
            {
                missing.push(format!("{pi_code}/{claude_code}: {version}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "late probe failures omitted observed versions: {missing:?}"
    );
}

fn fake_git(body: &str) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("temporary Git directory should be created");
    let git_path = directory.path().join("git");
    let mut git = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(git_path)
        .expect("fake Git should be created");
    git.write_all(b"#!/bin/sh\n")
        .expect("fake Git should include its interpreter");
    git.write_all(body.as_bytes())
        .expect("fake Git should include its body");
    git.write_all(b"\n")
        .expect("fake Git should end with a newline");
    directory
}

struct OneShotServer {
    api_url: String,
    server: api_test_support::ScriptedHttpServer,
}

impl OneShotServer {
    fn respond(status: &str, content_type: Option<&str>, body: &[u8]) -> Self {
        let server = api_test_support::ScriptedHttpServer::respond(http_response(
            status,
            content_type,
            body,
        ));
        Self {
            api_url: server.api_url.trim_end_matches('/').to_owned(),
            server,
        }
    }

    fn finish(self) -> String {
        self.server.finish_one()
    }
}

struct ScriptedServer {
    api_url: String,
    issuer: String,
    server: api_test_support::ScriptedHttpServer,
}

impl ScriptedServer {
    fn respond(responses: Vec<Vec<u8>>) -> Self {
        Self::start(responses, None)
    }

    fn respond_with_paused_last_response(responses: Vec<Vec<u8>>) -> Self {
        let pause_index = responses.len().checked_sub(1);
        Self::start(responses, pause_index)
    }

    fn respond_with_paused_first_response(responses: Vec<Vec<u8>>) -> Self {
        Self::start(responses, Some(0))
    }

    fn start(responses: Vec<Vec<u8>>, pause_response: Option<usize>) -> Self {
        let server = api_test_support::ScriptedHttpServer::respond_in_sequence_with_pause(
            responses,
            pause_response,
        );
        let api_url = server.api_url.trim_end_matches('/').to_owned();
        let issuer = format!(
            "{}auth/",
            server
                .api_url
                .strip_suffix("api/")
                .expect("fixture API URL should end with api/")
        );
        Self {
            api_url,
            issuer,
            server,
        }
    }

    fn next_request(&mut self) -> String {
        self.server.next_request()
    }

    fn wait_for_request(&mut self) -> String {
        self.server
            .wait_for_request()
            .expect("fixture request sender should remain available")
    }

    fn release_paused_response(&mut self) {
        self.server.release_response();
    }

    fn finish(self) -> Vec<String> {
        self.server.finish()
    }
}

fn http_response(status: &str, content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
    http_response_with_headers(status, content_type, &[], body)
}

fn http_response_with_headers(
    status: &str,
    content_type: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut response = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
    if let Some(content_type) = content_type {
        response.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut response = response.into_bytes();
    response.extend_from_slice(body);
    response
}

fn json_http_response(status: &str, value: serde_json::Value) -> Vec<u8> {
    http_response(
        status,
        Some("application/json"),
        &serde_json::to_vec(&value).unwrap(),
    )
}

fn problem_http_response(status: &str, value: serde_json::Value) -> Vec<u8> {
    http_response(
        status,
        Some("application/problem+json"),
        &serde_json::to_vec(&value).unwrap(),
    )
}

/// The common 403 `forbidden` problem, which the deployment answers for an account it refuses.
fn forbidden_problem_response() -> Vec<u8> {
    problem_http_response(
        "403 Forbidden",
        serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/forbidden",
            "title": "Forbidden",
            "status": 403
        }),
    )
}

fn header_value<'a>(request: &'a str, name: &str) -> &'a str {
    useful_test_support::request_header(request, name)
        .expect("request should contain expected header")
}

/// Neither stream of a finished command may carry any of `secrets`.
fn assert_no_secret_output(output: &Output, secrets: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in secrets {
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "output exposed secret {secret:?}"
        );
    }
}

fn request_form(request: &str) -> std::collections::HashMap<String, String> {
    let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

fn private_credential_directory() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("temporary credential directory should be created");
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))
        .expect("temporary credential directory should be private");
    directory
}

fn write_runner_config(directory: &tempfile::TempDir, connection_url: &str) -> String {
    let state_path = directory.path().join("runner-state.json");
    let config_path = directory.path().join("runner.json");
    let work_root = directory.path().join("work");
    fs::create_dir(&work_root).expect("create runner work root");
    fs::set_permissions(&work_root, Permissions::from_mode(0o700))
        .expect("protect runner work root");
    let mode = if connection_url.starts_with("ws://") {
        "development"
    } else {
        "production"
    };
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schemaVersion": 1,
            "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abd",
            "connectionUrl": connection_url,
            "currentCredential": {
                "id": "rrc_01k0z6r1w8f4jy2m7q9v3x5abd",
                "secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "activationId": "rna_01k0z6r1w8f4jy2m7q9v3x5abd",
                "enrolledAt": "2026-08-06T12:00:00Z"
            },
            "updatedAt": "2026-08-06T12:00:00Z"
        }))
        .expect("encode runner state"),
    )
    .expect("write runner state");
    fs::set_permissions(&state_path, Permissions::from_mode(0o600)).expect("protect runner state");
    let config = serde_json::json!({
        "schemaVersion": 1,
        "deploymentMode": mode,
        "runnerStatePath": state_path,
        "controlSocketPath": directory.path().join("runner.sock"),
        "workRoot": work_root
    });
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&config).expect("encode runner config"),
    )
    .expect("write runner config");
    config_path.to_string_lossy().into_owned()
}

fn deployment_environment<'a>(
    api_url: &'a str,
    credential_path: &'a str,
) -> [(&'static str, &'a str); 6] {
    deployment_environment_with_issuer(api_url, "http://auth.fixture.example/", credential_path)
}

fn deployment_environment_with_issuer<'a>(
    api_url: &'a str,
    issuer: &'a str,
    credential_path: &'a str,
) -> [(&'static str, &'a str); 6] {
    [
        (CREDENTIALS_FILE_VARIABLE, credential_path),
        ("USEFUL_API_URL", api_url),
        ("USEFUL_AUTH_ISSUER", issuer),
        ("USEFUL_AUTH_AUDIENCE", "https://api.fixture.example"),
        ("USEFUL_AUTH_CLIENT_ID", "fixture-public-client"),
        // Scripted servers answer at once, so skip the production polling
        // cadence between observations. Controlled-clock unit tests cover it.
        ("USEFUL_TEST_POLL_INTERVAL_MILLISECONDS", "10"),
    ]
}

fn write_credential_fixture(
    credential_path: &std::path::Path,
    api_url: &str,
    access_token: &str,
    expires_at: &str,
) {
    write_credential_fixture_for_deployment(
        credential_path,
        api_url,
        "http://auth.fixture.example/",
        access_token,
        expires_at,
    );
}

fn write_credential_fixture_for_deployment(
    credential_path: &std::path::Path,
    api_url: &str,
    issuer: &str,
    access_token: &str,
    expires_at: &str,
) {
    write_credential_fixture_with_refresh_token(
        credential_path,
        api_url,
        issuer,
        access_token,
        expires_at,
        "unique-fixture-refresh-token",
    );
}

fn write_credential_fixture_with_refresh_token(
    credential_path: &std::path::Path,
    api_url: &str,
    issuer: &str,
    access_token: &str,
    expires_at: &str,
    refresh_token: &str,
) {
    let mut credential_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(credential_path)
        .expect("credential fixture should open");
    serde_json::to_writer_pretty(
        &mut credential_file,
        &serde_json::json!({
            "schemaVersion": 1,
            "credentials": [{
                "deployment": {
                    "apiUrl": api_url,
                    "issuer": issuer,
                    "audience": "https://api.fixture.example",
                    "clientId": "fixture-public-client"
                },
                "accessToken": access_token,
                "expiresAt": expires_at,
                "refreshToken": refresh_token
            }]
        }),
    )
    .unwrap();
    credential_file.write_all(b"\n").unwrap();
}

#[test]
fn auth_without_a_subcommand_prints_composed_help_without_loading_deployment() {
    let output = run_with_env(
        &["account"],
        &[("USEFUL_API_URL", "partial-override-is-ignored")],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(output.status.success());
    assert!(!stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn version_command_and_flag_report_the_resolved_build_version() {
    let expected = format!("useful {}\n", crate::version());

    for args in [["version"].as_slice(), ["--version"].as_slice()] {
        let output = run(args);

        assert!(output.status.success());
        assert_eq!(output.stdout, expected.as_bytes());
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn structured_version_reports_the_resolved_build_version_contract() {
    let output = run(&["version", "--json"]);
    let expected_executable_path =
        std::fs::canonicalize(crate::executable()).expect("useful executable path should resolve");
    let mut actual: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("version output should be JSON");
    let actual_executable_path = actual
        .get("executablePath")
        .and_then(serde_json::Value::as_str)
        .expect("version output should contain an executable path");
    assert_eq!(
        std::fs::canonicalize(actual_executable_path)
            .expect("reported executable path should resolve"),
        expected_executable_path
    );
    actual
        .as_object_mut()
        .expect("version output should be an object")
        .remove("executablePath");
    let expected = serde_json::json!({
        "schemaVersion": 1,
        "command": "useful",
        "version": crate::version(),
        "buildIdentity": crate::build_identity(),
    });

    assert!(output.status.success());
    assert_eq!(actual, expected);
    assert!(output.stdout.ends_with(b"\n"));
    assert!(output.stderr.is_empty());
}

#[test]
fn version_inspection_ignores_deployment_credentials_and_network() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("network sentinel should bind");
    listener
        .set_nonblocking(true)
        .expect("network sentinel should be nonblocking");
    let api_url = format!("http://{}/api", listener.local_addr().unwrap());
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    fs::write(&credential_path, b"not a credential store").unwrap();
    let credential_path = credential_path
        .to_str()
        .expect("temporary credential path should be UTF-8");
    let environments: [&[(&str, &str)]; 2] = [
        &[
            ("USEFUL_API_URL", "partial-override-is-ignored"),
            (CREDENTIALS_FILE_VARIABLE, credential_path),
        ],
        &[
            ("USEFUL_API_URL", &api_url),
            ("USEFUL_AUTH_ISSUER", &api_url),
            ("USEFUL_AUTH_AUDIENCE", "https://api.version.invalid"),
            ("USEFUL_AUTH_CLIENT_ID", "version-client"),
            (CREDENTIALS_FILE_VARIABLE, credential_path),
        ],
    ];

    for environment in environments {
        for args in [
            ["version"].as_slice(),
            ["--version"].as_slice(),
            ["version", "--json"].as_slice(),
        ] {
            let output = run_with_env(args, environment);

            assert!(output.status.success(), "{args:?}: {output:?}");
            assert!(!output.stdout.is_empty(), "{args:?}");
            assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        }
    }
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "version inspection must not open a network connection"
    );
}

#[test]
fn insecure_http_flag_is_scoped_to_networked_leaf_commands() {
    let misplaced = run(&["--allow-insecure-http", "account", "show"]);

    assert_eq!(misplaced.status.code(), Some(2));
    assert!(misplaced.stdout.is_empty());

    let body = br#"{"type":"https://api.usefulmachinery.com/problems/unauthorized","title":"Unauthorized","status":401}"#;
    let server = OneShotServer::respond("401 Unauthorized", Some("application/problem+json"), body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&server.api_url, credential_path_string);

    let output = run_with_env(&["account", "show", "--allow-insecure-http"], &environment);

    assert_eq!(output.status.code(), Some(3));
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn deployment_overrides_are_complete_and_well_formed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let issuer = format!("{api_url}/auth/");
    let overrides = [
        ("USEFUL_API_URL", api_url.as_str()),
        ("USEFUL_AUTH_ISSUER", issuer.as_str()),
        ("USEFUL_AUTH_AUDIENCE", "https://api.fixture.example"),
        ("USEFUL_AUTH_CLIENT_ID", "fixture-public-client"),
    ];
    let args = ["account", "logout", "--json", "--allow-insecure-http"];
    let assert_refused = |environment: &[(&str, &str)]| {
        let output = run_with_env(&args, environment);
        assert_eq!(output.status.code(), Some(1), "{environment:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{environment:?}");
    };

    // Every nonempty proper subset of the deployment variables must be refused.
    for mask in 1..(1 << overrides.len()) - 1 {
        let environment: Vec<_> = overrides
            .into_iter()
            .enumerate()
            .filter_map(|(index, entry)| (mask & (1 << index) != 0).then_some(entry))
            .collect();
        assert_refused(&environment);
    }
    for url in [
        "not a URL",
        "file:///tmp/api",
        "https://user@example.test/api",
        "https://example.test/api?query",
        "https://example.test/api#fragment",
    ] {
        for index in [0, 1] {
            let mut environment = overrides;
            environment[index].1 = url;
            assert_refused(&environment);
        }
    }
    for index in [2, 3] {
        let mut environment = overrides;
        environment[index].1 = "";
        assert_refused(&environment);
    }

    // Route a stray HTTPS connection to the listener without overriding the deployment.
    let default_environment = [
        ("HTTPS_PROXY", api_url.as_str()),
        ("https_proxy", api_url.as_str()),
        ("NO_PROXY", ""),
        ("no_proxy", ""),
    ];
    for (environment, expected) in [
        (&overrides[..], api_url.as_str()),
        (&default_environment[..], "https://api.usefulmachinery.com"),
    ] {
        let output = run_with_env(&args, environment);
        assert!(output.status.success(), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["deployment"], expected);
        assert_eq!(result["revocation"], "not_applicable");
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn networked_auth_requires_http_opt_in_but_local_logout_does_not() {
    let body = br#"{"type":"https://api.usefulmachinery.com/problems/unauthorized","title":"Unauthorized","status":401}"#;
    let server = OneShotServer::respond("401 Unauthorized", Some("application/problem+json"), body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&server.api_url, credential_path_string);
    let rejected = run_with_env(&["account", "show"], &environment);
    let accepted = run_with_env(&["account", "show", "--allow-insecure-http"], &environment);
    let local_logout = run_with_env(&["account", "logout"], &environment);

    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());

    assert_eq!(accepted.status.code(), Some(3));
    assert!(accepted.stderr.is_empty());

    assert!(local_logout.status.success());
    assert!(!local_logout.stdout.is_empty());
    assert!(local_logout.stderr.is_empty());
    server.finish();
}

#[test]
fn status_does_not_apply_transport_policy_to_the_unused_issuer() {
    let refused = api_test_support::RefusedPort::hold();
    let api_url = format!("https://{}/api", refused.address());
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&api_url, credential_path_string);

    let output = run_with_env(&["account", "show", "--json"], &environment);

    assert_eq!(output.status.code(), Some(4));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["state"],
        "unreachable"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn structured_status_preserves_authenticated_actions_without_interpreting_them() {
    let actions = serde_json::json!([
        {
            "id": "future.action",
            "kind": "unknown-kind",
            "guide": "http://127.0.0.1:1/guarded-guide",
            "command": "do-not-execute",
            "additional": { "preserved": true }
        },
        "unknown-action-shape"
    ]);
    let body = serde_json::to_vec(&serde_json::json!({
        "principal": {
            "id": "prn_fixture",
            "type": "human",
            "state": "active",
            "displayName": "Ada Lovelace",
            "futurePrincipalField": {"recognized": false}
        },
        "actions": actions,
        "futureEnvelopeField": ["ignored"]
    }))
    .unwrap();
    let server = OneShotServer::respond("200 OK", Some("application/json"), &body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        "unique-authenticated-synthetic-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    // The organization named, the status is the only request.
    let mut environment = deployment_environment(&server.api_url, credential_path_string).to_vec();
    environment.push(("USEFUL_ORG", "acme"));

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "state": "authenticated",
            "deployment": server.api_url,
            "principal": {
                "id": "prn_fixture",
                "type": "human",
                "state": "active",
                "displayName": "Ada Lovelace"
            },
            "actions": actions,
            "organizationInEffect": {"organization": "acme", "source": "environment"}
        })
    );
    assert!(output.stdout.ends_with(b"\n"));
    assert!(output.stderr.is_empty());
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("unique-authenticated-synthetic-token")
    );
    let request = server.finish();
    assert!(request.starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    assert_eq!(
        crate::header_value(&request, "authorization"),
        "Bearer unique-authenticated-synthetic-token"
    );
    let mut accepted_media_types = header_value(&request, "accept")
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    accepted_media_types.sort_unstable();
    assert_eq!(
        accepted_media_types,
        ["application/json", "application/problem+json"]
    );
}

#[test]
fn human_authenticated_status_reproduces_opaque_actions() {
    let actions = serde_json::json!([
        {
            "id": "future.action",
            "kind": "unknown-kind",
            "guide": "http://127.0.0.1:1/guarded-guide",
            "command": "do-not-execute"
        },
        "unknown-action-shape"
    ]);
    let body = serde_json::to_vec(&serde_json::json!({
        "principal": {
            "id": "prn_fixture",
            "type": "human",
            "state": "active",
            "displayName": "Ada Lovelace"
        },
        "actions": actions.clone()
    }))
    .unwrap();
    let server = OneShotServer::respond("200 OK", Some("application/json"), &body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    // The organization named, the status is the only request.
    let mut environment = deployment_environment(&server.api_url, credential_path_string).to_vec();
    environment.push(("USEFUL_ORG", "acme"));

    let output = run_with_env(&["account", "show", "--allow-insecure-http"], &environment);

    assert!(output.status.success());
    let lines: Vec<_> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(!lines[0].is_empty());
    // The organization and the project in effect follow the actions.
    let reproduced: Vec<serde_json::Value> = lines[1..lines.len() - 2]
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(reproduced, actions.as_array().unwrap().to_owned());
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn structured_status_preserves_signup_actions_without_synthesizing_fields() {
    let actions = serde_json::json!([{
        "id": "future.action",
        "kind": "unknown-kind",
        "guide": "https://example.invalid/future",
        "additional": { "preserved": true }
    }]);
    let body = serde_json::to_vec(&serde_json::json!({
        "type": "https://api.usefulmachinery.com/problems/principal-not-provisioned",
        "title": "Principal not provisioned",
        "status": 403,
        "actions": actions
    }))
    .unwrap();
    let server = OneShotServer::respond("403 Forbidden", Some("application/problem+json"), &body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        "unique-signup-synthetic-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&server.api_url, credential_path_string);

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value,
        serde_json::json!({
            "schemaVersion": 1,
            "state": "signup_required",
            "deployment": server.api_url,
            "actions": actions
        })
    );
    assert!(value.get("nextAction").is_none());
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn structured_status_omits_absent_optional_fields() {
    let cases = [
        (
            "200 OK",
            "application/json",
            br#"{"principal":{"id":"prn_fixture","type":"human","state":"active"}}"#.as_slice(),
            "principal",
            "displayName",
        ),
        (
            "403 Forbidden",
            "application/problem+json",
            br#"{"type":"https://api.usefulmachinery.com/problems/principal-not-provisioned","title":"Principal not provisioned","status":403}"#.as_slice(),
            "",
            "actions",
        ),
    ];

    for (http_status, content_type, body, parent, absent_field) in cases {
        let server = OneShotServer::respond(http_status, Some(content_type), body);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        let credential_path_string = credential_path.to_str().unwrap();
        // The organization named, the status is the only request.
        let mut environment =
            deployment_environment(&server.api_url, credential_path_string).to_vec();
        environment.push(("USEFUL_ORG", "acme"));

        let output = run_with_env(
            &["account", "show", "--json", "--allow-insecure-http"],
            &environment,
        );

        assert!(output.status.success());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let container = if parent.is_empty() {
            &value
        } else {
            &value[parent]
        };
        assert!(container.get(absent_field).is_none());
        assert!(value.get("nextAction").is_none());
        server.finish();
    }
}

#[test]
fn status_without_a_credential_still_contacts_the_server_without_authorization() {
    let body = br#"{"type":"https://api.usefulmachinery.com/problems/unauthorized","title":"Unauthorized","status":401}"#;
    let server = OneShotServer::respond("401 Unauthorized", Some("application/problem+json"), body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&server.api_url, credential_path_string);

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "state": "unauthenticated",
            "deployment": server.api_url
        })
    );
    assert!(output.stderr.is_empty());
    let request = server.finish();
    assert!(useful_test_support::request_header(&request, "authorization").is_none());
}

#[test]
fn status_reports_a_refused_account_as_forbidden_and_keeps_the_sign_in() {
    let actions = serde_json::json!([{"id": "future.action", "details": {"opaque": true}}]);
    let body = serde_json::to_vec(&serde_json::json!({
        "type": "https://api.usefulmachinery.com/problems/forbidden",
        "title": "Forbidden",
        "status": 403,
        "actions": actions
    }))
    .unwrap();
    for json in [true, false] {
        let server =
            OneShotServer::respond("403 Forbidden", Some("application/problem+json"), &body);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        write_credential_fixture(
            &credential_path,
            &server.api_url,
            "unique-refused-account-token",
            "2999-01-01T00:00:00Z",
        );
        let stored = fs::read(&credential_path).unwrap();
        let environment =
            deployment_environment(&server.api_url, credential_path.to_str().unwrap());
        let mut arguments = vec!["account", "show", "--allow-insecure-http"];
        if json {
            arguments.push("--json");
        }

        let output = run_with_env(&arguments, &environment);

        assert_eq!(output.status.code(), Some(1));
        if json {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
                serde_json::json!({
                    "schemaVersion": 1,
                    "state": "forbidden",
                    "deployment": server.api_url,
                    "actions": actions
                })
            );
            assert!(output.stderr.is_empty());
        } else {
            assert!(String::from_utf8_lossy(&output.stdout).contains("useful account restore"));
        }
        assert_eq!(fs::read(&credential_path).unwrap(), stored);
        let request = server.finish();
        assert_eq!(
            crate::header_value(&request, "authorization"),
            "Bearer unique-refused-account-token"
        );
    }
}

#[test]
fn async_client_requests_name_the_cli_version_in_the_user_agent() {
    let body = br#"{"type":"https://api.usefulmachinery.com/problems/unauthorized","title":"Unauthorized","status":401}"#;
    let server = OneShotServer::respond("401 Unauthorized", Some("application/problem+json"), body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let environment = deployment_environment(&server.api_url, credential_path.to_str().unwrap());

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        header_value(&server.finish(), "user-agent"),
        format!("useful/{}", crate::version())
    );
}

#[test]
fn expired_status_credential_is_refreshed_and_rotated_before_api_use() {
    let server = ScriptedServer::respond(vec![
        json_http_response(
            "200 OK",
            serde_json::json!({
                "access_token": "unique-rotated-status-access-token",
                "refresh_token": "unique-rotated-status-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_refreshed", "type": "human", "state": "active"}
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_with_refresh_token(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-expired-status-access-token",
        "2000-01-01T00:00:00Z",
        "unique-original-status-refresh-token",
    );
    // The organization named, the status is the only request.
    let mut environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    )
    .to_vec();
    environment.push(("USEFUL_ORG", "acme"));

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["state"],
        "authenticated"
    );
    assert!(output.stderr.is_empty());
    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
    assert_eq!(
        request_form(&requests[0])
            .get("grant_type")
            .map(String::as_str),
        Some("refresh_token")
    );
    assert_eq!(
        request_form(&requests[0])
            .get("refresh_token")
            .map(String::as_str),
        Some("unique-original-status-refresh-token")
    );
    assert_eq!(
        crate::header_value(&requests[1], "authorization"),
        "Bearer unique-rotated-status-access-token"
    );
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["accessToken"],
        "unique-rotated-status-access-token"
    );
    assert_eq!(
        stored["credentials"][0]["refreshToken"],
        "unique-rotated-status-refresh-token"
    );
}

#[test]
fn a_credential_expiring_within_the_margin_is_refreshed_first() {
    const SAVED_ACCESS: &str = "margin-saved-access-token";
    const ROTATED_ACCESS: &str = "margin-rotated-access-token";
    for (seconds_remaining, should_refresh) in [(10, true), (120, false)] {
        let principal = json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_margin", "type": "human", "state": "active"}
            }),
        );
        let responses = if should_refresh {
            vec![
                auth_login::issued_token_response(ROTATED_ACCESS, "margin-rotated-refresh-token"),
                principal,
            ]
        } else {
            vec![principal]
        };
        let server = ScriptedServer::respond(responses);
        let directory = private_credential_directory();
        let path = directory.path().join("credentials.json");
        let expires_at = assignment::wire_time(time::Duration::seconds(seconds_remaining));
        write_credential_fixture_for_deployment(
            &path,
            &server.api_url,
            &server.issuer,
            SAVED_ACCESS,
            &expires_at,
        );
        let mut environment = deployment_environment_with_issuer(
            &server.api_url,
            &server.issuer,
            path.to_str().unwrap(),
        )
        .to_vec();
        environment.push(("USEFUL_ORG", "acme"));

        let output = run_with_env(
            &["account", "show", "--json", "--allow-insecure-http"],
            &environment,
        );

        assert!(output.status.success(), "{seconds_remaining}s: {output:?}");
        let requests = server.finish();
        let access = if should_refresh {
            assert_eq!(requests.len(), 2);
            assert!(requests[0].starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
            assert_eq!(request_form(&requests[0])["grant_type"], "refresh_token");
            ROTATED_ACCESS
        } else {
            assert_eq!(requests.len(), 1);
            SAVED_ACCESS
        };
        let status = requests.last().unwrap();
        assert!(status.starts_with("GET /api/v1/me HTTP/1.1\r\n"));
        assert_eq!(
            header_value(status, "authorization"),
            format!("Bearer {access}")
        );
    }
}

#[test]
fn rejected_status_access_token_refreshes_once_and_retries_once() {
    let unauthorized = problem_http_response(
        "401 Unauthorized",
        serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/unauthorized",
            "title": "Unauthorized",
            "status": 401
        }),
    );
    let server = ScriptedServer::respond(vec![
        unauthorized,
        json_http_response(
            "200 OK",
            serde_json::json!({
                "access_token": "unique-recovered-status-access-token",
                "refresh_token": "unique-recovered-status-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_recovered", "type": "human", "state": "active"}
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_with_refresh_token(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-rejected-status-access-token",
        "2999-01-01T00:00:00Z",
        "unique-rejected-status-refresh-token",
    );
    // The organization named, the status is the only request.
    let mut environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    )
    .to_vec();
    environment.push(("USEFUL_ORG", "acme"));

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        crate::header_value(&requests[0], "authorization"),
        "Bearer unique-rejected-status-access-token"
    );
    assert!(requests[1].starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
    assert_eq!(
        crate::header_value(&requests[2], "authorization"),
        "Bearer unique-recovered-status-access-token"
    );
}

#[test]
fn a_second_status_rejection_stops_without_an_authentication_loop() {
    let unauthorized = || {
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401
            }),
        )
    };
    let server = ScriptedServer::respond(vec![
        unauthorized(),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "access_token": "unique-twice-rejected-status-access-token",
                "refresh_token": "unique-twice-rejected-status-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        ),
        unauthorized(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-initially-rejected-status-access-token",
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    );

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(server.finish().len(), 3);
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert!(stored["credentials"].as_array().unwrap().is_empty());
}

#[test]
fn terminal_refresh_rejection_removes_session_and_checks_anonymously() {
    let unauthorized = || {
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401
            }),
        )
    };
    let server = ScriptedServer::respond(vec![
        unauthorized(),
        json_http_response(
            "400 Bad Request",
            serde_json::json!({"error": "invalid_grant"}),
        ),
        unauthorized(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-terminal-status-access-token",
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    );

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["state"],
        "unauthenticated"
    );
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(useful_test_support::request_header(&requests[2], "authorization").is_none());
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert!(stored["credentials"].as_array().unwrap().is_empty());
}

#[test]
fn terminal_refresh_rejection_keeps_a_sign_in_replaced_meanwhile() {
    let unauthorized = problem_http_response(
        "401 Unauthorized",
        serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/unauthorized",
            "title": "Unauthorized",
            "status": 401
        }),
    );
    let mut server = ScriptedServer::start(
        vec![
            unauthorized.clone(),
            json_http_response(
                "400 Bad Request",
                serde_json::json!({"error": "invalid_grant"}),
            ),
            unauthorized,
        ],
        Some(1),
    );
    let directory = private_credential_directory();
    let path = directory.path().join("credentials.json");
    write_credential_fixture_with_refresh_token(
        &path,
        &server.api_url,
        &server.issuer,
        "old-access-token",
        "2999-01-01T00:00:00Z",
        "old-refresh-token",
    );
    let child = isolated_candidate_command()
        .args(["account", "show", "--json", "--allow-insecure-http"])
        .envs(deployment_environment_with_issuer(
            &server.api_url,
            &server.issuer,
            path.to_str().unwrap(),
        ))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();

    let rejected = server.next_request();
    assert_eq!(
        header_value(&rejected, "authorization"),
        "Bearer old-access-token"
    );
    let exchange = server.next_request();
    assert!(exchange.starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
    assert_eq!(
        request_form(&exchange)["refresh_token"],
        "old-refresh-token"
    );

    // Replace the sign-in before the issuer refuses the old refresh token.
    let replacement = directory.path().join("replacement.json");
    write_credential_fixture_with_refresh_token(
        &replacement,
        &server.api_url,
        &server.issuer,
        "replacement-access-token",
        "2999-01-01T00:00:00Z",
        "replacement-refresh-token",
    );
    let expected = fs::read(&replacement).unwrap();
    fs::rename(&replacement, &path).unwrap();
    server.release_paused_response();

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["state"], "unauthenticated");
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    assert!(useful_test_support::request_header(&requests[0], "authorization").is_none());
    assert_eq!(fs::read(&path).unwrap(), expected);
}

#[test]
fn transient_refresh_failure_preserves_the_rotating_session() {
    for (status, category) in [
        ("429 Too Many Requests", "rate_limited"),
        ("503 Service Unavailable", "server"),
    ] {
        let response = http_response(status, None, &[]);
        let server = ScriptedServer::respond(vec![response]);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        write_credential_fixture_with_refresh_token(
            &credential_path,
            &server.api_url,
            &server.issuer,
            "unique-transient-status-access-token",
            "2000-01-01T00:00:00Z",
            "unique-transient-status-refresh-token",
        );
        let before = fs::read(&credential_path).unwrap();
        let environment = deployment_environment_with_issuer(
            &server.api_url,
            &server.issuer,
            credential_path.to_str().unwrap(),
        );

        let output = run_with_env(
            &["account", "show", "--json", "--allow-insecure-http"],
            &environment,
        );

        assert_eq!(output.status.code(), Some(4));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["category"],
            category
        );
        assert_eq!(fs::read(&credential_path).unwrap(), before);
        let requests = server.finish();
        assert_eq!(requests.len(), 1);
        assert!(
            requests
                .iter()
                .all(|request| request.starts_with("POST /auth/oauth/token HTTP/1.1\r\n"))
        );
    }
}

#[test]
fn connection_failure_during_refresh_preserves_the_rotating_session() {
    let refused = api_test_support::RefusedPort::hold();
    let api_url = "http://api.fixture.test/api";
    let issuer = format!("http://{}/auth/", refused.address());
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_with_refresh_token(
        &credential_path,
        api_url,
        &issuer,
        "unique-connection-refresh-access-token",
        "2000-01-01T00:00:00Z",
        "unique-connection-refresh-token",
    );
    let before = fs::read(&credential_path).unwrap();
    let environment =
        deployment_environment_with_issuer(api_url, &issuer, credential_path.to_str().unwrap());

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(4));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["category"],
        "connection"
    );
    assert_eq!(fs::read(&credential_path).unwrap(), before);
}

#[test]
fn one_ambiguous_refresh_response_is_retried_and_rotated_atomically() {
    let server = ScriptedServer::respond(vec![
        Vec::new(),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "access_token": "unique-ambiguous-recovered-access-token",
                "refresh_token": "unique-ambiguous-recovered-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_ambiguous", "type": "human", "state": "active"}
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_with_refresh_token(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-ambiguous-expired-access-token",
        "2000-01-01T00:00:00Z",
        "unique-ambiguous-original-refresh-token",
    );
    // The organization named, the status is the only request.
    let mut environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    )
    .to_vec();
    environment.push(("USEFUL_ORG", "acme"));

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    for request in &requests[..2] {
        assert_eq!(
            request_form(request)
                .get("refresh_token")
                .map(String::as_str),
            Some("unique-ambiguous-original-refresh-token")
        );
    }
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["refreshToken"],
        "unique-ambiguous-recovered-refresh-token"
    );
}

#[test]
fn concurrent_processes_exchange_one_rotating_refresh_token_once() {
    let mut oauth = ScriptedServer::respond_with_paused_first_response(vec![json_http_response(
        "200 OK",
        serde_json::json!({
            "access_token": "unique-concurrent-rotated-access-token",
            "refresh_token": "unique-concurrent-rotated-refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600
        }),
    )]);
    let mut server = ScriptedServer::respond_with_paused_first_response(vec![
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized", "status": 401
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_concurrent_one", "type": "human", "state": "active"}
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_concurrent_two", "type": "human", "state": "active"}
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_with_refresh_token(
        &credential_path,
        &server.api_url,
        &oauth.issuer,
        "unique-concurrent-expired-access-token",
        "2999-01-01T00:00:00Z",
        "unique-concurrent-original-refresh-token",
    );
    let credential_path = credential_path.to_str().unwrap();
    let api_url = server.api_url.clone();
    let issuer = oauth.issuer.clone();
    // The organization named, the status is the only request.
    let mut environment =
        deployment_environment_with_issuer(&api_url, &issuer, credential_path).to_vec();
    environment.push(("USEFUL_ORG", "acme"));
    let useful_home = IsolatedUsefulHome::new();
    let command = || {
        let mut command = Command::new(crate::executable());
        command
            .args(["account", "show", "--json", "--allow-insecure-http"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
            .env_remove(CREDENTIALS_FILE_VARIABLE)
            .env("PATH", "");
        useful_home.apply_unless_given(&mut command, &environment);
        for variable in DEPLOYMENT_VARIABLES {
            command.env_remove(variable);
        }
        for &(name, value) in &environment {
            command.env(name, value);
        }
        command
    };

    let first = command()
        .spawn()
        .expect("first status process should start");
    // Hold the rejected request while the other process reads the same sign-in
    // at expiry. Both must have used the old credential before rotation can finish.
    let rejected = server.next_request();
    assert_eq!(
        header_value(&rejected, "authorization"),
        "Bearer unique-concurrent-expired-access-token"
    );
    let mut saved: serde_json::Value =
        serde_json::from_slice(&fs::read(credential_path).unwrap()).unwrap();
    saved["credentials"][0]["expiresAt"] = "2000-01-01T00:00:00Z".into();
    fs::write(credential_path, serde_json::to_vec(&saved).unwrap()).unwrap();
    let second = command().spawn().unwrap();
    let refresh_request = oauth.next_request();
    assert!(refresh_request.starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
    server.release_paused_response();
    // The rejected process now needs the exchange the other one holds. Give it time to start
    // a competing exchange, which the issuer's single response would leave unanswered, so a
    // process that does not wait for the holder fails here instead of reading the rotated
    // sign-in by luck.
    sleep(Duration::from_millis(500));
    oauth.release_paused_response();
    assert!(oauth.finish().is_empty());

    let first = first
        .wait_with_output()
        .expect("first status process should finish");
    let second = second
        .wait_with_output()
        .expect("second status process should finish");
    assert!(first.status.success());
    assert!(second.status.success());
    assert!(first.stderr.is_empty());
    assert!(second.stderr.is_empty());
    let captured = [
        first.stdout.as_slice(),
        first.stderr.as_slice(),
        second.stdout.as_slice(),
        second.stderr.as_slice(),
    ]
    .concat();
    for secret in [
        "unique-concurrent-expired-access-token",
        "unique-concurrent-original-refresh-token",
        "unique-concurrent-rotated-access-token",
        "unique-concurrent-rotated-refresh-token",
    ] {
        assert!(
            !captured
                .windows(secret.len())
                .any(|part| part == secret.as_bytes())
        );
    }
    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| {
        request.starts_with("GET /api/v1/me HTTP/1.1\r\n")
            && crate::header_value(request, "authorization")
                == "Bearer unique-concurrent-rotated-access-token"
    }));
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(credential_path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["refreshToken"],
        "unique-concurrent-rotated-refresh-token"
    );
}

#[test]
fn unreachable_status_uses_unavailable_exit_code() {
    for (http_status, expected_category) in [
        ("429 Too Many Requests", "rate_limited"),
        ("503 Service Unavailable", "server"),
    ] {
        let server = OneShotServer::respond(http_status, None, &[]);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        let credential_path_string = credential_path.to_str().unwrap();
        let environment = deployment_environment(&server.api_url, credential_path_string);

        let output = run_with_env(
            &["account", "show", "--json", "--allow-insecure-http"],
            &environment,
        );

        assert_eq!(output.status.code(), Some(4));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::json!({
                "schemaVersion": 1,
                "state": "unreachable",
                "deployment": server.api_url,
                "category": expected_category
            })
        );
        assert!(output.stderr.is_empty());
        server.finish();
    }
}

#[test]
fn status_does_not_follow_a_redirect() {
    let redirect_target = TcpListener::bind("127.0.0.1:0").unwrap();
    redirect_target.set_nonblocking(true).unwrap();
    let location = format!("http://{}/redirect", redirect_target.local_addr().unwrap());
    let server = ScriptedServer::respond(vec![http_response_with_headers(
        "302 Found",
        None,
        &[("Location", &location)],
        &[],
    )]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let access_token = "unique-redirect-synthetic-token";
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        access_token,
        "2999-01-01T00:00:00Z",
    );
    let stored = fs::read(&credential_path).unwrap();

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &deployment_environment(&server.api_url, credential_path.to_str().unwrap()),
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_no_secret_output(&output, &[access_token, "unique-fixture-refresh-token"]);
    assert_eq!(fs::read(&credential_path).unwrap(), stored);
    assert!(matches!(redirect_target.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    let requests = server.finish();
    assert_eq!(
        header_value(&requests[0], "authorization"),
        format!("Bearer {access_token}")
    );
}

fn run_saved_credential_status(api_url: &str, access_token: &str) -> Output {
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        api_url,
        access_token,
        "2999-01-01T00:00:00Z",
    );
    let mut environment =
        deployment_environment(api_url, credential_path.to_str().unwrap()).to_vec();
    environment.push(("USEFUL_ORG", "acme"));
    run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    )
}

#[test]
fn status_bounds_the_body_before_reporting_a_status() {
    for status in ["200 OK", "503 Service Unavailable"] {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        let principal = br#"{"principal":{"id":"prn_fixture","type":"human","state":"active"}}"#;
        let body_len = 1024 * 1024 + 1;
        response.extend_from_slice(principal);
        response.resize(response.len() + body_len - principal.len(), b' ');
        let server = ScriptedServer::respond(vec![response]);

        let output = run_saved_credential_status(&server.api_url, "oversized-body-fixture-token");

        assert_eq!(output.status.code(), Some(1), "HTTP {status}: {output:?}");
        assert!(output.stdout.is_empty(), "HTTP {status}: {output:?}");
        server.finish();
    }
}

fn assert_unreachable_status(output: &Output, api_url: &str, category: &str) {
    assert_eq!(output.status.code(), Some(4));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "state": "unreachable",
            "deployment": api_url,
            "category": category
        })
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn status_holds_the_whole_exchange_to_one_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let partial_body_url = format!("http://{}/api", listener.local_addr().unwrap());
    let (release, held) = mpsc::channel::<()>();
    let partial_body_server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_request(&mut stream);
        // Spend half the deadline reaching the body to distinguish a single exchange
        // deadline from a fresh body-read timeout.
        sleep(Duration::from_secs(10));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n{")
            .unwrap();
        let _ = held.recv();
    });

    let silent = thread::spawn(|| {
        let peer = api_test_support::SilentHttpPeer::hold().unwrap();
        let api_url = peer.api_url.trim_end_matches('/');
        let started = monotonic_now();
        let output = run_saved_credential_status(api_url, "silent-peer-fixture-token");
        (
            api_url.to_owned(),
            output,
            monotonic_now().duration_since(started),
        )
    });
    let partial_body = thread::spawn(move || {
        let started = monotonic_now();
        let output = run_saved_credential_status(&partial_body_url, "stalled-body-fixture-token");
        (
            partial_body_url,
            output,
            monotonic_now().duration_since(started),
        )
    });

    for (case, check) in [("silent peer", silent), ("stalled body", partial_body)] {
        let (api_url, output, elapsed) = check.join().unwrap();
        assert_unreachable_status(&output, &api_url, "timeout");
        assert!(
            (Duration::from_secs(20)..Duration::from_secs(29)).contains(&elapsed),
            "{case} took {elapsed:?}"
        );
    }
    release.send(()).unwrap();
    partial_body_server.join().unwrap();
}

#[test]
fn status_classifies_closed_connections_and_failed_handshakes() {
    let refused = api_test_support::RefusedPort::hold();
    let refused_url = format!("http://{}", refused.address());
    let output = run_saved_credential_status(&refused_url, "refused-connection-fixture-token");
    assert_unreachable_status(&output, &refused_url, "connection");

    // The scripted server reads the HTTP request, then closes without replying.
    let closed = ScriptedServer::respond(vec![Vec::new()]);
    let output = run_saved_credential_status(&closed.api_url, "closed-connection-fixture-token");
    assert_unreachable_status(&output, &closed.api_url, "connection");
    closed.finish();

    let plain_http_peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_url = format!("https://{}/api", plain_http_peer.local_addr().unwrap());
    let (release, held) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = plain_http_peer.accept().unwrap();
        // Reply before reading. The TLS client cannot send an HTTP request to this peer.
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let _ = held.recv();
    });
    let output = run_saved_credential_status(&tls_url, "failed-handshake-fixture-token");
    assert_unreachable_status(&output, &tls_url, "tls");
    release.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn credential_failure_emits_no_status_or_network_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let malformed = br#"{"accessToken":"unique-local-status-secret""#;
    let mut credential_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&credential_path)
        .unwrap();
    credential_file.write_all(malformed).unwrap();
    drop(credential_file);
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&api_url, credential_path_string);

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("unique-local-status-secret"));
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(fs::read(&credential_path).unwrap(), malformed);
}

#[test]
fn account_show_refuses_unsafe_saved_credentials_before_any_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let issuer = format!("{api}/auth/");
    for case in [
        "symlink",
        "readable-by-group",
        "public-parent",
        "lock-symlink",
        "oversized-token",
        "unknown-version",
        "unknown-member",
    ] {
        let directory = private_credential_directory();
        let path = directory.path().join("credentials.json");
        let saved = directory.path().join("saved");
        let lock = directory.path().join("credentials.json.lock");
        let token = if case == "oversized-token" {
            format!(
                "unsafe-file-token{}",
                "x".repeat(65_537 - "unsafe-file-token".len())
            )
        } else {
            "unsafe-file-token".to_owned()
        };
        write_credential_fixture_for_deployment(
            &path,
            &api,
            &issuer,
            &token,
            "2999-01-01T00:00:00Z",
        );
        match case {
            "symlink" => {
                fs::rename(&path, &saved).unwrap();
                std::os::unix::fs::symlink(&saved, &path).unwrap();
            }
            "readable-by-group" => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap()
            }
            "public-parent" => {
                fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).unwrap();
            }
            "lock-symlink" => {
                fs::write(&saved, b"other private file").unwrap();
                fs::set_permissions(&saved, fs::Permissions::from_mode(0o600)).unwrap();
                std::os::unix::fs::symlink(&saved, &lock).unwrap();
            }
            "unknown-version" | "unknown-member" => {
                let mut contents: serde_json::Value =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                if case == "unknown-version" {
                    contents["schemaVersion"] = 2.into();
                } else {
                    contents["unknown"] = true.into();
                }
                fs::write(&path, serde_json::to_vec(&contents).unwrap()).unwrap();
            }
            "oversized-token" => {}
            _ => panic!("unrecognized fixture case {case}"),
        }
        let original = fs::read(&path).unwrap();
        let environment = deployment_environment_with_issuer(&api, &issuer, path.to_str().unwrap());
        for command in ["show", "logout"] {
            let output = run_with_env(
                &["account", command, "--json", "--allow-insecure-http"],
                &environment,
            );
            assert_eq!(
                output.status.code(),
                Some(1),
                "{case}, {command}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{case}, {command}");
            assert_no_secret_output(&output, &["unsafe-file-token"]);
            assert_eq!(fs::read(&path).unwrap(), original);
            if case == "symlink" {
                assert_eq!(fs::read_link(&path).unwrap(), saved);
                assert_eq!(fs::read(&saved).unwrap(), original);
            }
            if case == "lock-symlink" {
                assert_eq!(fs::read_link(&lock).unwrap(), saved);
                assert_eq!(fs::read(&saved).unwrap(), b"other private file");
            }
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        }
    }
}

#[test]
fn credentials_default_to_the_home_directory() {
    let server = ScriptedServer::respond(vec![
        auth_login::device_authorization_response("home-device-code", "ABCD-EFGH"),
        auth_login::issued_token_response("home-access-token", "home-refresh-token"),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {"id": "prn_home", "type": "human", "state": "active"}
            }),
        ),
    ]);
    let home = private_credential_directory();
    let useful_home = private_credential_directory();
    let environment = deployment_environment_with_issuer(&server.api_url, &server.issuer, "");

    let output = isolated_candidate_command()
        .args([
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ])
        .envs(
            environment
                .into_iter()
                .filter(|(name, _)| *name != CREDENTIALS_FILE_VARIABLE),
        )
        .env("HOME", home.path())
        .env(USEFUL_HOME_VARIABLE, useful_home.path())
        .candidate_output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let directory = home.path().join(".useful");
    let path = directory.join("credentials.json");
    assert_eq!(
        fs::metadata(directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let stored: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["refreshToken"],
        "home-refresh-token"
    );
    assert!(!useful_home.path().join("credentials.json").exists());
    assert_eq!(server.finish().len(), 3);
}

#[test]
fn status_protocol_failure_emits_no_status_and_does_not_leak_credentials() {
    let token = "unique-protocol-synthetic-token";
    let body_marker = "unique-malformed-response-secret";
    let wrong_media_type = serde_json::json!({
        "principal": {"id": "prn_fixture", "type": "human", "state": "active"},
        "extra": body_marker
    });
    let foreign_forbidden = serde_json::json!({
        "type": "https://example.invalid/problems/foreign",
        "title": body_marker,
        "status": 403
    });
    let not_found = serde_json::json!({
        "type": "https://api.usefulmachinery.com/problems/not-found",
        "title": body_marker,
        "status": 404
    });
    for (status, media_type, body) in [
        (
            "200 OK",
            "text/plain",
            serde_json::to_vec(&wrong_media_type).unwrap(),
        ),
        (
            "200 OK",
            "application/json",
            body_marker.as_bytes().to_vec(),
        ),
        (
            "403 Forbidden",
            "application/problem+json",
            serde_json::to_vec(&foreign_forbidden).unwrap(),
        ),
        (
            "404 Not Found",
            "application/problem+json",
            serde_json::to_vec(&not_found).unwrap(),
        ),
    ] {
        let server = OneShotServer::respond(status, Some(media_type), &body);

        let output = run_saved_credential_status(&server.api_url, token);

        assert_eq!(output.status.code(), Some(1), "HTTP {status}: {output:?}");
        assert!(output.stdout.is_empty(), "HTTP {status}: {output:?}");
        assert_no_secret_output(
            &output,
            &[token, "unique-fixture-refresh-token", body_marker],
        );
        server.finish();
    }
}

#[test]
fn malformed_unauthorized_response_deletes_the_rejected_credential() {
    let malformed = http_response(
        "401 Unauthorized",
        Some("application/problem+json"),
        b"not-json",
    );
    let server = ScriptedServer::respond(vec![
        malformed.clone(),
        json_http_response(
            "400 Bad Request",
            serde_json::json!({"error": "invalid_grant"}),
        ),
        malformed,
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-malformed-401-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    let environment =
        deployment_environment_with_issuer(&server.api_url, &server.issuer, credential_path_string);

    let output = run_with_env(
        &["account", "show", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert!(stored["credentials"].as_array().unwrap().is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("unique-malformed-401-token"));
    assert_eq!(server.finish().len(), 3);
}

#[test]
fn human_status_writes_the_recognized_result_to_stdout() {
    let body = br#"{"type":"https://api.usefulmachinery.com/problems/unauthorized","title":"Unauthorized","status":401}"#;
    let server = OneShotServer::respond("401 Unauthorized", Some("application/problem+json"), body);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = deployment_environment(&server.api_url, credential_path_string);

    let output = run_with_env(&["account", "show", "--allow-insecure-http"], &environment);

    assert_eq!(output.status.code(), Some(3));
    assert!(!output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn logout_revokes_and_removes_only_the_selected_renewable_session() {
    let server = ScriptedServer::respond(vec![http_response("200 OK", None, &[])]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let mut credential_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&credential_path)
        .expect("credential fixture should open");
    let credential_fixture = serde_json::json!({
        "schemaVersion": 1,
        "credentials": [
            {
                "deployment": {
                    "apiUrl": &server.api_url,
                    "issuer": &server.issuer,
                    "audience": "https://api.fixture.example",
                    "clientId": "fixture-public-client"
                },
                "accessToken": "selected-synthetic-token",
                "expiresAt": "2026-07-22T12:00:00Z",
                "refreshToken": "selected-synthetic-refresh-token"
            },
            {
                "deployment": {
                    "apiUrl": "https://other-api.fixture.example",
                    "issuer": "https://other-auth.fixture.example/",
                    "audience": "https://other-api.fixture.example",
                    "clientId": "other-public-client"
                },
                "accessToken": "retained-synthetic-token",
                "expiresAt": "2026-07-22T12:00:00Z",
                "refreshToken": "retained-synthetic-refresh-token"
            }
        ]
    });
    serde_json::to_writer_pretty(&mut credential_file, &credential_fixture).unwrap();
    credential_file.write_all(b"\n").unwrap();
    drop(credential_file);
    let credential_path_string = credential_path.to_str().unwrap();
    let environment =
        deployment_environment_with_issuer(&server.api_url, &server.issuer, credential_path_string);

    let first = run_with_env(
        &["account", "logout", "--json", "--allow-insecure-http"],
        &environment,
    );
    let second = run_with_env(
        &["account", "logout", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(first.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&first.stdout).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "deployment": server.api_url,
            "credentialRemoved": true,
            "revocation": "confirmed"
        })
    );
    assert!(first.stderr.is_empty());
    assert!(second.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&second.stdout).unwrap()["revocation"],
        "not_applicable"
    );
    assert!(second.stderr.is_empty());

    let request = server.finish().pop().unwrap();
    assert!(request.starts_with("POST /auth/oauth/revoke HTTP/1.1\r\n"));
    let form = request_form(&request);
    assert_eq!(
        form.get("token").map(String::as_str),
        Some("selected-synthetic-refresh-token")
    );
    assert_eq!(
        form.get("client_id").map(String::as_str),
        Some("fixture-public-client")
    );
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    let credentials = stored["credentials"].as_array().unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(
        credentials[0]["deployment"]["apiUrl"],
        "https://other-api.fixture.example"
    );
}

#[test]
fn logout_removes_local_session_when_revocation_is_unconfirmed() {
    let server = ScriptedServer::respond(vec![Vec::new()]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-unconfirmed-logout-access-token",
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    );

    let output = run_with_env(
        &["account", "logout", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["revocation"],
        "unconfirmed"
    );
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert!(stored["credentials"].as_array().unwrap().is_empty());
    server.finish();
}

#[test]
fn logout_without_a_file_creates_only_private_lock_files() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let issuer = format!("{api}/auth/");
    let directory = private_credential_directory();
    let path = directory.path().join("credentials.json");
    let environment = deployment_environment_with_issuer(&api, &issuer, path.to_str().unwrap());

    let output = run_with_env(
        &["account", "logout", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["credentialRemoved"], false);
    assert_eq!(result["revocation"], "not_applicable");
    let mut files: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            assert_eq!(
                entry.metadata().unwrap().permissions().mode() & 0o777,
                0o600
            );
            entry.file_name().into_string().unwrap()
        })
        .collect();
    files.sort_unstable();
    let [file_lock, refresh_lock] = files.as_slice() else {
        panic!("expected only the two lock files, found {files:?}");
    };
    assert_eq!(file_lock, "credentials.json.lock");
    let digest = refresh_lock
        .strip_prefix("credentials.json.refresh.")
        .and_then(|name| name.strip_suffix(".lock"))
        .unwrap();
    assert_eq!(digest.len(), 64);
    assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
}

#[test]
fn logout_preserves_malformed_credentials_without_leaking_contents() {
    let credential_directory =
        tempfile::tempdir().expect("temporary credential directory should be created");
    fs::set_permissions(credential_directory.path(), Permissions::from_mode(0o700))
        .expect("temporary credential directory should be private");
    let credential_path = credential_directory.path().join("credentials.json");
    let malformed = br#"{"accessToken":"unique-malformed-synthetic-secret""#;
    let mut credential_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&credential_path)
        .expect("credential fixture should open");
    credential_file.write_all(malformed).unwrap();
    drop(credential_file);
    let credential_path_string = credential_path
        .to_str()
        .expect("temporary credential path should be UTF-8");

    let output = run_with_env(
        &["account", "logout", "--json"],
        &[(CREDENTIALS_FILE_VARIABLE, credential_path_string)],
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("unique-malformed-synthetic-secret"));
    assert_eq!(fs::read(credential_path).unwrap(), malformed);
}

const RUNNER_DOCTOR_OPT_IN_CHECKS: [&str; 6] = [
    "execution.harness.pi-json-v1",
    "execution.harness.claude-code-stream-json-v1",
    "execution.harness.codex-app-server-v1",
    "credentials.readiness",
    "environment.disk-space",
    "execution.step-isolation",
];

/// The IDs of a doctor report's `checks` or `notRun` member.
fn runner_doctor_ids(report: &serde_json::Value, member: &str) -> Vec<String> {
    report[member]
        .as_array()
        .unwrap_or_else(|| panic!("{member} should be an array: {report}"))
        .iter()
        .map(|check| {
            assert!(check["title"].is_string(), "{check}");
            check["id"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn runner_doctor_reports_list_the_checks_they_did_not_run() {
    let git_directory = fake_git("printf '%s\\n' 'git version 2.47.0'");
    let path = git_directory
        .path()
        .to_str()
        .expect("temporary PATH should be UTF-8");

    let output = run_with_env(&["runner", "doctor", "--json"], &[("PATH", path)]);
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("runner doctor report should be JSON");
    assert_eq!(
        runner_doctor_ids(&report, "checks"),
        ["environment.command.git"]
    );
    assert_eq!(
        runner_doctor_ids(&report, "notRun"),
        RUNNER_DOCTOR_OPT_IN_CHECKS
    );
    assert_eq!(
        report["summary"],
        serde_json::json!({"passed": 1, "failed": 0})
    );

    let output = run_with_env(&["runner", "doctor"], &[("PATH", path)]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for id in ["environment.command.git"]
        .into_iter()
        .chain(RUNNER_DOCTOR_OPT_IN_CHECKS)
    {
        assert!(
            stdout
                .lines()
                .any(|line| line.split_whitespace().any(|word| word == id)),
            "{id}: {stdout}"
        );
    }

    let output = run_with_env(
        &[
            "runner",
            "doctor",
            "--check",
            "environment.command.git",
            "--check",
            "execution.harness.pi-json-v1",
            "--json",
        ],
        &[("PATH", path)],
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("runner doctor report should be JSON");
    assert_eq!(
        runner_doctor_ids(&report, "checks"),
        ["environment.command.git", "execution.harness.pi-json-v1"]
    );
    assert_eq!(
        runner_doctor_ids(&report, "notRun"),
        RUNNER_DOCTOR_OPT_IN_CHECKS[1..]
    );
}

#[test]
fn runner_doctor_reports_git_success_in_human_form() {
    let git_directory = fake_git(
        "printf '%s\\n' 'git version 2.47.0 unique-raw-command-output'\nprintf '%s\\n' 'unique-child-standard-error' >&2",
    );
    let path = git_directory
        .path()
        .to_str()
        .expect("temporary PATH should be UTF-8");

    let output = run_with_env(&["runner", "doctor"], &[("PATH", path)]);

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.is_empty());
    assert!(!stdout.contains("unique-raw-command-output"));
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_doctor_reports_schema_one_json() {
    let git_directory = fake_git("printf '%s\\n' 'git version 2.47.0'");
    let path = git_directory
        .path()
        .to_str()
        .expect("temporary PATH should be UTF-8");

    let output = run_with_env(
        &[
            "runner",
            "doctor",
            "--check",
            "environment.command.git",
            "--json",
        ],
        &[("PATH", path)],
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("runner doctor report should be JSON");

    assert!(output.status.success());
    assert_eq!(
        report,
        serde_json::json!({
            "schemaVersion": 1,
            "command": "useful runner doctor",
            "deployment": null,
            "checks": [{
                "id": "environment.command.git",
                "title": "Git",
                "status": "pass",
                "code": "ok",
                "message": "Git 2.47.0 is available (minimum 2.43.0).",
                "details": {
                    "minimumVersion": "2.43.0",
                    "version": "2.47.0"
                }
            }],
            "notRun": [
                {"id": "execution.harness.pi-json-v1", "title": "PiJsonV1 installation"},
                {
                    "id": "execution.harness.claude-code-stream-json-v1",
                    "title": "ClaudeCodeStreamJsonV1 installation"
                },
                {
                    "id": "execution.harness.codex-app-server-v1",
                    "title": "CodexAppServerV1 installation"
                },
                {"id": "credentials.readiness", "title": "Credential readiness"},
                {"id": "environment.disk-space", "title": "Disk space"},
                {"id": "execution.step-isolation", "title": "Step isolation"}
            ],
            "summary": {
                "passed": 1,
                "failed": 0
            }
        })
    );
    assert!(report.get("ready").is_none());
    assert!(output.stdout.ends_with(b"\n"));
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_doctor_reports_missing_git() {
    let empty_path = tempfile::tempdir().expect("temporary empty PATH should be created");
    let path = empty_path
        .path()
        .to_str()
        .expect("temporary PATH should be UTF-8");

    let output = run_with_env(&["runner", "doctor"], &[("PATH", path)]);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains("command_not_found"));
    assert!(output.stderr.is_empty());
}

#[test]
fn runner_doctor_rejects_unknown_check_without_running_git() {
    let git_directory =
        fake_git("printf invoked > \"$MARKER\"\nprintf '%s\\n' 'git version 2.47.0'");
    let marker = git_directory.path().join("invoked");
    let path = git_directory
        .path()
        .to_str()
        .expect("temporary PATH should be UTF-8");
    let marker_path = marker.to_str().expect("marker path should be UTF-8");

    let output = run_with_env(
        &["runner", "doctor", "--check", "no.such.check"],
        &[("PATH", path), ("MARKER", marker_path)],
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!marker.exists());
}

#[test]
fn runner_doctor_does_not_load_human_configuration() {
    let git_directory = fake_git("printf '%s\\n' 'git version 2.47.0'");
    let path = git_directory
        .path()
        .to_str()
        .expect("temporary PATH should be UTF-8");

    let output = run_with_env(
        &["runner", "doctor"],
        &[
            ("PATH", path),
            ("USEFUL_API_URL", "partial-override-is-ignored"),
            (CREDENTIALS_FILE_VARIABLE, "/dev/null/credentials.json"),
        ],
    );

    assert!(output.status.success());
    assert!(!output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

fn record_runner_readiness(
    directory: &Path,
    providers: &[serde_json::Value],
    logins: &[serde_json::Value],
) {
    let path = directory.join(".runner-agent-logins.json");
    fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 3,
            "signIns": [],
            "logins": logins,
            "updatedAt": "2026-11-12T01:00:00Z",
            "providers": providers,
        }))
        .expect("encode readiness document"),
    )
    .expect("write readiness document");
    fs::set_permissions(&path, Permissions::from_mode(0o600)).expect("protect readiness document");
}

fn record_codex_readiness(directory: &Path, state: &str) {
    record_runner_readiness(
        directory,
        &[serde_json::json!({"provider": "codex", "state": state})],
        &[],
    );
}

#[test]
fn runner_doctor_agent_logins_check_reads_the_recorded_readiness() {
    let runner_directory = private_credential_directory();
    let config_path = write_runner_config(
        &runner_directory,
        "https://not-a-websocket.example.test/v1/runner/connect",
    );
    let check = ["runner", "doctor", "--check", "credentials.readiness"];

    let with_config = [check.as_slice(), &["--config", &config_path]].concat();
    let unknown = run(&with_config);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stdout).contains("readiness_unknown"));

    record_codex_readiness(runner_directory.path(), "unsupported_target");
    let failed = run(&with_config);
    assert_eq!(failed.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&failed.stdout);
    assert!(stdout.contains("code: unsupported_target"), "{stdout}");
    // Each provider's runner state and next action.
    let codex = stdout
        .lines()
        .find(|line| line.trim_start().starts_with("codex credential:"))
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(codex.contains("runner state not_delivered"), "{stdout}");
    assert!(codex.contains("check_target"), "{stdout}");
    assert!(failed.stderr.is_empty());

    let json = run(&[with_config.as_slice(), &["--json"]].concat());
    assert_eq!(json.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("runner doctor report should be JSON");
    assert_eq!(report["checks"][0]["id"], "credentials.readiness");
    assert_eq!(report["checks"][0]["status"], "fail");
    assert_eq!(report["checks"][0]["code"], "unsupported_target");
    assert_eq!(report["checks"][0]["details"]["provider"], "codex");
    assert_eq!(
        report["checks"][0]["details"]["codex_runner_state"],
        "not_delivered"
    );
    assert_eq!(
        report["checks"][0]["details"]["codex_next_action"],
        "check_target"
    );
    assert_eq!(
        report["summary"],
        serde_json::json!({"passed": 0, "failed": 1})
    );

    // The host's own login is in use: the check passes and names it.
    record_codex_readiness(runner_directory.path(), "foreign_login");
    let foreign_login = run(&with_config);
    assert!(foreign_login.status.success(), "{foreign_login:?}");
    let stdout = String::from_utf8_lossy(&foreign_login.stdout);
    let codex = stdout
        .lines()
        .find(|line| line.trim_start().starts_with("codex credential:"))
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(
        codex.contains("next action resolve_service_login"),
        "{stdout}"
    );
    assert!(codex.contains("`useful runner credentials`"), "{stdout}");

    let json = run(&[with_config.as_slice(), &["--json"]].concat());
    assert!(json.status.success(), "{json:?}");
    let report: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("runner doctor report should be JSON");
    assert_eq!(report["checks"][0]["code"], "ok");
    assert_eq!(
        report["checks"][0]["details"]["codex_runner_state"],
        "not_delivered"
    );
    assert_eq!(
        report["checks"][0]["details"]["codex_next_action"],
        "resolve_service_login"
    );

    record_codex_readiness(runner_directory.path(), "delivered");
    let passed = run(&with_config);
    assert!(passed.status.success());
    // The check never reads the runner state, so its credential cannot reach the report.
    assert!(!String::from_utf8_lossy(&passed.stdout).contains("AAAAAAAAAAAAAAAA"));
}

/// Writes the runner configuration `write_runner_config` writes, naming `minimum` as its
/// `minimumFreeDiskBytes`.
fn write_runner_config_with_minimum(directory: &tempfile::TempDir, minimum: u64) -> String {
    let config_path = write_runner_config(
        directory,
        "https://not-a-websocket.example.test/v1/runner/connect",
    );
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&config_path).expect("read runner config"))
            .expect("decode runner config");
    config["minimumFreeDiskBytes"] = minimum.into();
    fs::write(
        &config_path,
        serde_json::to_vec_pretty(&config).expect("encode runner config"),
    )
    .expect("write runner config");
    config_path
}

#[test]
fn runner_doctor_disk_space_check_judges_the_work_roots_disk() {
    let check = ["runner", "doctor", "--check", "environment.disk-space"];

    let roomy = private_credential_directory();
    let config_path = write_runner_config_with_minimum(&roomy, 0);
    let with_config = [check.as_slice(), &["--config", &config_path]].concat();
    let passed = run(&with_config);
    assert!(passed.status.success(), "{passed:?}");
    assert!(passed.stderr.is_empty());

    let json = run(&[with_config.as_slice(), &["--json"]].concat());
    assert!(json.status.success(), "{json:?}");
    let report: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("runner doctor report should be JSON");
    let result = &report["checks"][0];
    assert_eq!(result["id"], "environment.disk-space");
    assert_eq!(result["status"], "pass");
    assert_eq!(result["code"], "ok");
    let size = |key: &str| {
        result["details"][key]
            .as_str()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("{key} in {result}"))
    };
    assert!(size("available_bytes") <= size("total_bytes"), "{result}");
    assert_eq!(size("minimum_free_bytes"), 0);
    assert_eq!(
        report["summary"],
        serde_json::json!({"passed": 1, "failed": 0})
    );

    let cramped = private_credential_directory();
    let config_path = write_runner_config_with_minimum(&cramped, 9_007_199_254_740_991);
    let failed = run(&[check.as_slice(), &["--config", &config_path]].concat());
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let stdout = String::from_utf8_lossy(&failed.stdout);
    assert!(stdout.contains("code: disk_space_low"), "{stdout}");
    assert!(failed.stderr.is_empty());
}

#[test]
fn otlp_configuration_is_ignored_outside_valid_runner_serve() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind unused OTLP receiver");
    listener
        .set_nonblocking(true)
        .expect("make unused OTLP receiver nonblocking");
    let endpoint = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    let environment = [
        ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint.as_str()),
        (
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "authorization=HEADER-SENTINEL",
        ),
        ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "50"),
    ];

    for args in [
        ["--help"].as_slice(),
        ["version"].as_slice(),
        ["runner", "--help"].as_slice(),
        ["runner", "doctor"].as_slice(),
        ["runner", "serve", "--help"].as_slice(),
        ["runner", "serve"].as_slice(),
    ] {
        let output = run_with_env(args, &environment);
        assert!(!String::from_utf8_lossy(&output.stderr).contains("HEADER-SENTINEL"));
    }

    let runner_directory = private_credential_directory();
    let config_path = write_runner_config(
        &runner_directory,
        "https://not-a-websocket.example.test/v1/runner/connect",
    );
    let invalid_config = run_with_env(&["runner", "serve", "--config", &config_path], &environment);
    assert_eq!(invalid_config.status.code(), Some(1));
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
}

#[test]
fn privacy_and_malformed_configuration_make_no_otlp_request() {
    for (privacy, malformed_endpoint, expected_diagnostic) in [
        (Some("true"), false, None),
        (Some("not-a-boolean"), false, Some("privacy_invalid")),
        (None, true, Some("endpoint_invalid")),
    ] {
        let otlp_listener = TcpListener::bind("127.0.0.1:0").expect("bind unused OTLP receiver");
        otlp_listener
            .set_nonblocking(true)
            .expect("make unused OTLP receiver nonblocking");
        let endpoint = format!(
            "http://{}/v1/traces{}",
            otlp_listener.local_addr().unwrap(),
            if malformed_endpoint {
                "?secret=value"
            } else {
                ""
            }
        );
        // This telemetry fixture needs Runner Serve to terminate; credential
        // rejection now intentionally leaves the local control service alive.
        let gateway = OneShotServer::respond("400 Bad Request", None, &[]);
        let gateway_url = gateway.api_url.replacen("http://", "ws://", 1).replacen(
            "/api",
            "/v1/runner/connect",
            1,
        );
        // Runner control sockets require a short lexical Unix path; this
        // fixture exercises telemetry rather than hostile socket paths.
        let runner_directory = tempfile::tempdir_in("/tmp").expect("short runner directory");
        fs::set_permissions(runner_directory.path(), Permissions::from_mode(0o700))
            .expect("protect short runner directory");
        let config_path = write_runner_config(&runner_directory, &gateway_url);
        let mut environment = vec![
            ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint.as_str()),
            ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "50"),
        ];
        if let Some(privacy) = privacy {
            environment.push(("OTEL_SDK_DISABLED", privacy));
        }

        let output = run_with_env(&["runner", "serve", "--config", &config_path], &environment);

        assert_eq!(output.status.code(), Some(5));
        gateway.finish();
        assert!(matches!(
            otlp_listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        let stderr = String::from_utf8_lossy(&output.stderr);
        match expected_diagnostic {
            Some(classification) => assert!(stderr.contains(&format!(
                "\"diagnostic.classification\":\"{classification}\""
            ))),
            None => assert!(!stderr.contains("diagnostic.classification")),
        }
        assert!(!stderr.contains("secret=value"));
    }
}

#[test]
fn runner_serve_defaults_to_the_runner_home_and_rejects_removed_flags() {
    let unenrolled = run(&["runner", "serve"]);
    assert_eq!(unenrolled.status.code(), Some(1));
    assert!(unenrolled.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&unenrolled.stderr);
    assert!(
        stderr.contains("useful runner serve --join-key-file"),
        "{stderr}"
    );
    assert!(!stderr.contains("useful runner enroll"), "{stderr}");

    let directory = private_credential_directory();
    let config_path =
        write_runner_config(&directory, "wss://gateway.example.test/v1/runner/connect");
    for arguments in [
        vec![
            "--gateway-url",
            "wss://gateway.example.test/v1/runner/connect",
        ],
        vec!["--credential-file", "runner.credential"],
        vec!["--allow-insecure-http"],
        vec!["--workflow-source-root", "schemas"],
        vec!["--workflow-path", "workflow-v1.schema.json"],
        vec!["--work-root", "tests"],
    ] {
        let mut command = vec!["runner", "serve", "--config", config_path.as_str()];
        command.extend(arguments);
        let output = run(&command);
        assert_eq!(output.status.code(), Some(2));
    }
}

#[test]
fn runner_serve_redacts_invalid_protected_state() {
    let directory = private_credential_directory();
    let config_path =
        write_runner_config(&directory, "wss://gateway.example.test/v1/runner/connect");
    let state_path = directory.path().join("runner-state.json");
    let secret_marker = "RUNNER-CREDENTIAL-MUST-NOT-LEAK";
    fs::write(&state_path, secret_marker).expect("replace runner state with invalid content");
    fs::set_permissions(&state_path, Permissions::from_mode(0o600))
        .expect("protect invalid runner state");

    let output = run(&["runner", "serve", "--config", &config_path]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains(secret_marker));
}

#[test]
fn unknown_commands_are_usage_errors() {
    let output = run(&["unknown"]);

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

fn run_is_owned(run: &Path) -> bool {
    ownership_is_active(run_ownership_command(run).candidate_output())
}

// Fixture readiness probes may run a different number of times before ownership is acquired.
fn probe_run_ownership(run: &Path) -> bool {
    ownership_is_active(run_ownership_command(run).output())
}

fn run_ownership_command(run: &Path) -> Command {
    let mut command = workflow_run::isolated_command(&[]);
    command
        .args(["workflow", "run", "show"])
        .arg(run)
        .arg("--json");
    command
}

fn ownership_is_active(output: io::Result<Output>) -> bool {
    let Ok(output) = output else {
        return false;
    };
    output.status.success()
        && serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .is_ok_and(|status| status["recovery"]["status"] == "active")
}

struct HeldRuns {
    process: Child,
    release: PathBuf,
    _temporary: tempfile::TempDir,
}

impl HeldRuns {
    fn hold(runs: &[&Path]) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let release = temporary.path().join("release");
        let holder = Self {
            process: Command::new(executable())
                .env("USEFUL_TEST_HOLD_RUNS", std::env::join_paths(runs).unwrap())
                .env("USEFUL_TEST_HOLD_RUNS_RELEASE", &release)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
            release,
            _temporary: temporary,
        };
        let marker = holder.release.with_extension("held");
        poll_until(
            "the executable's hold marker",
            || marker.is_file(),
            |held| *held,
        );
        holder
    }

    fn pid(&self) -> rustix::process::Pid {
        rustix::process::Pid::from_raw(i32::try_from(self.process.id()).unwrap()).unwrap()
    }
}

impl Drop for HeldRuns {
    fn drop(&mut self) {
        let _ = fs::write(&self.release, "");
        let deadline = monotonic_now() + Duration::from_secs(10);
        while self.process.try_wait().ok().flatten().is_none() {
            if monotonic_now() >= deadline {
                let _ = self.process.kill();
                let _ = self.process.wait();
                return;
            }
            sleep(Duration::from_millis(10));
        }
    }
}
