use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, IoSlice, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::num::NonZeroUsize;
use std::os::fd::AsFd as _;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use nix::unistd::getpgid;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::pi_installation::{COMPLETE_HELP, PiFixture, quote};
use crate::workflow_run::{RunBundle, fixture_path_with_host_tools, isolated_command};

const RECORDING_VARIABLE: &str = "HARNESS_STAND_IN_RECORDINGS";
const LAUNCH_VARIABLE: &str = "HARNESS_STAND_IN_LAUNCH";
const SHELL_VARIABLES: &[&str] = &[
    RECORDING_VARIABLE,
    LAUNCH_VARIABLE,
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
];
/// On macOS, CoreFoundation sets this in the launching guard worker's own environment,
/// and the launched program inherits it.
const PLATFORM_VARIABLES: &[&str] = if cfg!(target_os = "macos") {
    &["__CF_USER_TEXT_ENCODING"]
} else {
    &[]
};

#[derive(Debug)]
pub(super) struct RecordedLaunch {
    pub(super) arguments: Vec<OsString>,
    pub(super) process: RecordedProcess,
    pub(super) directory: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct RecordedProcess {
    pub(super) environment: Vec<(OsString, OsString)>,
    pub(super) cwd: OsString,
    pub(super) stdin: Vec<u8>,
    pub(super) pid: u32,
    pub(super) process_group: i32,
}

impl RecordedLaunch {
    /// The invocation's diagnostic directory, which holds the native session directory.
    pub(super) fn pi_diagnostic_directory(&self) -> &Path {
        self.arguments
            .windows(2)
            .find(|pair| pair[0] == "--session-dir")
            .and_then(|pair| Path::new(&pair[1]).parent())
            .unwrap()
    }
}

pub(super) fn assert_exit(output: &Output, code: i32) {
    assert_eq!(
        output.status.code(),
        Some(code),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

pub(super) fn only_recorded_launch(launches: Vec<RecordedLaunch>) -> RecordedLaunch {
    let [launch] = launches.try_into().unwrap();
    launch
}

pub(super) fn snapshot_file(launch: &RecordedLaunch, original: &Path, name: &str) {
    fs::write(launch.directory.join(name), fs::read(original).unwrap()).unwrap();
    let mode = fs::metadata(original).unwrap().permissions().mode() & 0o777;
    fs::write(
        launch.directory.join(format!("{name}.mode")),
        mode.to_string(),
    )
    .unwrap();
}

/// The payloads of the `kind` observations among activity lines, which `--plain` writes to
/// stdout and `--json` to stderr.
pub(super) fn activity_observations<'a>(activity: &'a [u8], kind: &str) -> Vec<&'a str> {
    std::str::from_utf8(activity)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (label, payload) = line.split_once('·')?;
            let mut fields = label.split_whitespace();
            (fields.next_back() == Some(kind) && fields.next_back() == Some("event"))
                .then_some(payload.trim())
        })
        .collect()
}

pub(super) fn recording_execution(root: &Path, test: &str) -> String {
    let executable = env::current_exe().unwrap();
    // Reserve an ordinal before starting the harness. Isolated launches can reuse a PID.
    format!(
        r#"set -eu
export {RECORDING_VARIABLE}={}
launch=1
while ! (set -C; : > "${RECORDING_VARIABLE}/$launch.args") 2>/dev/null; do
    test -f "${RECORDING_VARIABLE}/$launch.args"
    launch=$((launch + 1))
done
export {LAUNCH_VARIABLE}=$launch
for argument do printf '%s\0' "$argument"; done > "${RECORDING_VARIABLE}/$launch.args"
exec {} --exact {} --ignored --test-threads=1 3>&1 >/dev/null"#,
        quote(root.to_str().unwrap()),
        quote(executable.to_str().unwrap()),
        quote(test),
    )
}

pub(super) fn recording_root() -> PathBuf {
    PathBuf::from(env::var_os(RECORDING_VARIABLE).unwrap())
}

pub(super) fn record_process(root: &Path, stdin: Vec<u8>) -> RecordedLaunch {
    let launch: u32 = env::var(LAUNCH_VARIABLE).unwrap().parse().unwrap();
    let directory = root.join(launch.to_string());
    fs::create_dir(&directory).unwrap();
    let mut environment: Vec<_> = env::vars_os()
        .filter(|(name, _)| {
            !SHELL_VARIABLES
                .iter()
                .chain(PLATFORM_VARIABLES)
                .any(|variable| name == variable)
        })
        .collect();
    environment.sort();
    let process = RecordedProcess {
        environment,
        cwd: env::current_dir().unwrap().into_os_string(),
        stdin,
        pid: std::process::id(),
        process_group: getpgid(None).unwrap().as_raw(),
    };
    let staging = directory.join("process.json.tmp");
    serde_json::to_writer(File::create(&staging).unwrap(), &process).unwrap();
    fs::rename(staging, directory.join("process.json")).unwrap();
    let arguments = read_arguments(root, launch);
    RecordedLaunch {
        arguments,
        process,
        directory,
    }
}

fn read_arguments(root: &Path, launch: u32) -> Vec<OsString> {
    let bytes = fs::read(root.join(format!("{launch}.args"))).unwrap();
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .strip_suffix(&[0])
        .unwrap()
        .split(|byte| *byte == 0)
        .map(|argument| OsString::from_vec(argument.to_vec()))
        .collect()
}

pub(super) fn recorded_launches(root: &Path) -> Vec<RecordedLaunch> {
    let mut launches: Vec<u32> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension() == Some(OsStr::new("args")))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().parse().unwrap())
        .collect();
    launches.sort_unstable();
    launches
        .into_iter()
        .filter_map(|launch| {
            let directory = root.join(launch.to_string());
            let path = directory.join("process.json");
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
                Err(error) => panic!("read {}: {error}", path.display()),
            };
            let process = serde_json::from_reader(file).unwrap();
            Some(RecordedLaunch {
                arguments: read_arguments(root, launch),
                process,
                directory,
            })
        })
        .collect()
}

pub(super) struct PiStandIn {
    root: tempfile::TempDir,
    fixture: PiFixture,
}

impl PiStandIn {
    pub(super) fn new(script: &PiScript) -> Self {
        Self::with_capability_hook(script, ":")
    }

    pub(super) fn with_capability_hook(script: &PiScript, hook: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        serde_json::to_writer(
            File::create(root.path().join("script.json")).unwrap(),
            script,
        )
        .unwrap();
        let fixture = PiFixture::with_execution_and_capability_hook(
            "0.84.2",
            COMPLETE_HELP,
            true,
            &recording_execution(root.path(), "harness::pi_stand_in"),
            hook,
        );
        Self { root, fixture }
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.fixture.path_directory()
    }

    pub(super) fn command(&self, bundle: &RunBundle, destination: &Path) -> Command {
        self.command_with_format(bundle, destination, "--json")
    }

    pub(super) fn plain_command(&self, bundle: &RunBundle, destination: &Path) -> Command {
        self.command_with_format(bundle, destination, "--plain")
    }

    fn command_with_format(&self, bundle: &RunBundle, destination: &Path, format: &str) -> Command {
        let mut args = bundle.args(destination);
        args.insert(args.len() - 1, format.to_owned());
        let mut command = isolated_command(&args);
        command.env(
            "PATH",
            fixture_path_with_host_tools(&[self.path_directory()]),
        );
        command
    }

    pub(super) fn launches(&self) -> Vec<RecordedLaunch> {
        recorded_launches(self.root.path())
    }
}

#[derive(Default, Deserialize, Serialize)]
pub(super) struct PiScript {
    pub(super) transcript: String,
    pub(super) stderr: Vec<u8>,
    pub(super) exit_code: i32,
    pub(super) capture_launch_files: bool,
    pub(super) stdout_chunk_size: Option<NonZeroUsize>,
    pub(super) rejection_seed: Option<PiRejectionSeed>,
    pub(super) result_actions: Vec<PiResultAction>,
    #[cfg(target_os = "linux")]
    pub(super) containment: Option<PiContainment>,
}

pub(super) const PI_RESULT_TOOL: &str = "$PI_RESULT_TOOL";

#[derive(Deserialize, Serialize)]
pub(super) enum PiResultAction {
    Events(Vec<Value>),
    Request {
        payload: String,
        framing: PiResultFraming,
        reply: PiResultReply,
    },
    ReplaceSocket,
    /// Waits for the test to create the file.
    AwaitFile(PathBuf),
}

#[derive(Deserialize, Serialize)]
pub(super) enum PiResultFraming {
    Complete,
    DeclaredLength(u32),
    TrailingByte,
    SecondFrame,
}

#[derive(Deserialize, Serialize)]
pub(super) enum PiResultReply {
    Record,
    CloseAfterFrame,
    Observe(PathBuf),
    #[cfg(target_os = "linux")]
    HoldUntilInterrupted(PathBuf),
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) struct PiContainment {
    pub(super) control: PathBuf,
    pub(super) interrupt: Option<PiInterrupt>,
    pub(super) descendant: Option<PiDescendant>,
    pub(super) hold: bool,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) enum PiInterrupt {
    ExitWithLateOutput,
    StayAlive,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) enum ContainmentDescendant {
    InGroup,
    HoldsStdoutInNewSession,
    Stubborn { holds_stdout: bool },
}

#[cfg(target_os = "linux")]
pub(super) use ContainmentDescendant as PiDescendant;

#[cfg(target_os = "linux")]
impl PiContainment {
    fn start(&self, stdout: &File, stderr: &File) -> tokio::runtime::Runtime {
        let on_interrupt = self.interrupt.as_ref().map(|interrupt| {
            let exits = matches!(interrupt, PiInterrupt::ExitWithLateOutput);
            let mut stdout = stdout.try_clone().unwrap();
            let mut stderr = stderr.try_clone().unwrap();
            move || {
                if exits {
                    stderr.write_all(b"Pi stderr after interrupt\n").unwrap();
                    stdout.write_all(b"{\"type\":\"agent_start\"}\n").unwrap();
                    std::process::exit(41);
                }
            }
        });
        start_containment(
            self.control.as_path(),
            self.descendant.as_ref(),
            stdout,
            on_interrupt,
        )
    }

    fn finish(&self, runtime: &tokio::runtime::Runtime) {
        if self.hold {
            hold_containment(&self.control, runtime);
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn start_containment(
    control: &Path,
    descendant: Option<&ContainmentDescendant>,
    stdout: &File,
    on_interrupt: Option<impl FnOnce() + Send + 'static>,
) -> tokio::runtime::Runtime {
    let staging = control.join("leader.tmp");
    fs::write(
        control.join("leader-token"),
        recording_root().as_os_str().as_encoded_bytes(),
    )
    .unwrap();
    fs::write(&staging, std::process::id().to_string()).unwrap();
    fs::rename(staging, control.join("leader")).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    if let Some(on_interrupt) = on_interrupt {
        let _entered = runtime.enter();
        let mut signal =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).unwrap();
        let control = control.to_owned();
        runtime.spawn(async move {
            signal.recv().await.unwrap();
            File::create(control.join("interrupted")).unwrap();
            on_interrupt();
        });
    }
    if let Some(descendant) = descendant {
        let mut child = Command::new("/bin/sh");
        child
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .env("HARNESS_DESCENDANT_CONTROL", control);
        match descendant {
            ContainmentDescendant::Stubborn { holds_stdout } => {
                child
                    .args([
                        "-c",
                        r#"
set -eu
if [ "$2" = closed ]; then exec 3>&-; fi
trap '' INT TERM
printf '%s' "$$" > "$1/descendant.tmp"
mv "$1/descendant.tmp" "$1/descendant"
exec sleep 60
"#,
                        "harness-descendant",
                    ])
                    .arg(control)
                    .arg(if *holds_stdout { "open" } else { "closed" });
            }
            ContainmentDescendant::InGroup | ContainmentDescendant::HoldsStdoutInNewSession => {
                child
                    .args(["-c", "exec 3>&-; exec \"$@\"", "harness-descendant"])
                    .arg(env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "harness::containment_descendant",
                        "--ignored",
                        "--test-threads=1",
                    ]);
                if matches!(descendant, ContainmentDescendant::HoldsStdoutInNewSession) {
                    // libtest can use fd 1 for its own output. Hold stdout via another fd.
                    child.env("HARNESS_DESCENDANT_NEW_SESSION", "1");
                    child.stderr(stdout.try_clone().unwrap());
                }
            }
        }
        #[expect(
            clippy::zombie_processes,
            reason = "the fixture leaves the descendant alive across its leader's exit to test containment"
        )]
        let _child = child.spawn().unwrap();
        runtime.block_on(wait_for_containment_marker(
            control,
            "descendant",
            Duration::from_secs(90),
        ));
    }
    runtime
}

#[cfg(target_os = "linux")]
pub(super) fn hold_containment(control: &Path, runtime: &tokio::runtime::Runtime) {
    runtime.block_on(async {
        let mut release = tokio::net::unix::pipe::OpenOptions::new()
            .read_write(true)
            .open_receiver(control.join("release"))
            .unwrap();
        File::create(control.join("phase-reached")).unwrap();
        containment_watchdog("harness release FIFO", async {
            use tokio::io::AsyncReadExt as _;

            assert_eq!(release.read_u8().await.unwrap(), 1);
        })
        .await;
    });
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::disallowed_methods,
    reason = "a host-scaled watchdog bounds polling the harness readiness file"
)]
pub(super) async fn wait_for_containment_marker(control: &Path, marker: &str, bound: Duration) {
    let path = control.join(marker);
    useful_test_support::watchdog::host_scaled_watchdog(
        format!("harness marker {marker}"),
        bound,
        async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
    )
    .await;
}

#[cfg(target_os = "linux")]
fn containment_watchdog<T>(
    case: &str,
    future: impl std::future::Future<Output = T>,
) -> impl std::future::Future<Output = T> {
    useful_test_support::watchdog::host_scaled_watchdog(case, Duration::from_secs(90), future)
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "runs as a child of a harness stand-in"]
async fn containment_descendant() {
    let _interrupt =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).unwrap();
    if env::var_os("HARNESS_DESCENDANT_NEW_SESSION").is_some() {
        nix::unistd::setsid().unwrap();
    }
    let control = PathBuf::from(env::var_os("HARNESS_DESCENDANT_CONTROL").unwrap());
    let staging = control.join("descendant.tmp");
    fs::write(&staging, std::process::id().to_string()).unwrap();
    fs::rename(staging, control.join("descendant")).unwrap();
    containment_watchdog("harness descendant lifetime", std::future::pending::<()>()).await;
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct PiResultEndpoint {
    pub(super) extension: PathBuf,
    pub(super) extension_mode: u32,
    pub(super) socket: PathBuf,
    pub(super) socket_file: PathBuf,
    pub(super) socket_mode: u32,
    pub(super) alias: PathBuf,
    pub(super) alias_mode: u32,
}

#[derive(Deserialize, Serialize)]
pub(super) enum PiRejectionSeed {
    File,
    InaccessibleDirectory,
}

impl PiScript {
    pub(super) fn response() -> Self {
        Self {
            transcript: include_str!("../fixtures/pi-json-v1/response-success.jsonl").to_owned(),
            ..Self::default()
        }
    }
}

pub(super) fn pi_extension_config(path: &Path) -> Value {
    let source = fs::read_to_string(path).unwrap();
    let config = source
        .lines()
        .find_map(|line| line.strip_prefix("const GENERATED_CONFIG_JSON = "))
        .unwrap()
        .strip_suffix(';')
        .unwrap();
    let encoded: String = serde_json::from_str(config).unwrap();
    serde_json::from_str(&encoded).unwrap()
}

fn capture_pi_launch_files(launch: &RecordedLaunch) {
    let attachments = launch
        .arguments
        .iter()
        .filter_map(|argument| argument.as_bytes().strip_prefix(b"@"))
        .map(|path| Path::new(OsStr::from_bytes(path)));
    for (index, path) in attachments.enumerate() {
        fs::copy(path, launch.directory.join(format!("attachment-{index}"))).unwrap();
    }
    let extension = launch
        .arguments
        .windows(2)
        .find(|pair| {
            pair[0] == "--extension"
                && Path::new(&pair[1]).ends_with("pi-json-v1-input-extension.ts")
        })
        .map(|pair| Path::new(&pair[1]))
        .unwrap();
    let config = pi_extension_config(extension);
    fs::copy(extension, launch.directory.join("input-extension.ts")).unwrap();
    for name in ["systemPrompt", "message"] {
        if let Some(input) = config.get(name) {
            let path = input["path"].as_str().unwrap();
            assert!(Path::new(path).is_absolute());
            fs::copy(path, launch.directory.join(name)).unwrap();
        }
    }
}

fn seed_rejection(launch: &RecordedLaunch, seed: PiRejectionSeed) {
    let path = launch
        .pi_diagnostic_directory()
        .join("protocol-rejection.json");
    let bytes = b"untrusted preseeded Pi rejection";
    match seed {
        PiRejectionSeed::File => fs::write(&path, bytes).unwrap(),
        PiRejectionSeed::InaccessibleDirectory => {
            fs::create_dir(&path).unwrap();
            fs::write(path.join("provider-transcript"), bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }
    }
    fs::write(launch.directory.join("rejection-seeded"), bytes).unwrap();
}

fn result_endpoint(launch: &RecordedLaunch) -> (PiResultEndpoint, String) {
    let extension = launch
        .arguments
        .windows(2)
        .find(|pair| {
            pair[0] == "--extension"
                && Path::new(&pair[1]).ends_with("pi-json-v1-result-extension.ts")
        })
        .map(|pair| PathBuf::from(&pair[1]))
        .unwrap();
    let config = pi_extension_config(&extension);
    let tool_name = config["toolName"].as_str().unwrap().to_owned();
    let socket = PathBuf::from(config["socketPath"].as_str().unwrap());
    let alias = socket.parent().unwrap().parent().unwrap().to_path_buf();
    let extension_metadata = fs::symlink_metadata(&extension).unwrap();
    let socket_metadata = fs::symlink_metadata(&socket).unwrap();
    let socket_file = fs::canonicalize(&socket).unwrap();
    let alias_metadata = fs::symlink_metadata(&alias).unwrap();
    assert!(extension_metadata.is_file());
    assert!(socket_metadata.file_type().is_socket());
    assert!(alias_metadata.is_dir());
    (
        PiResultEndpoint {
            extension,
            extension_mode: extension_metadata.permissions().mode() & 0o777,
            socket,
            socket_file,
            socket_mode: socket_metadata.permissions().mode() & 0o777,
            alias,
            alias_mode: alias_metadata.permissions().mode() & 0o777,
        },
        tool_name,
    )
}

fn share_pi_result_connection(connection: &UnixStream, observer: &Path) {
    // The adapter can kill Pi as soon as it sends Fatal. Give the test its own
    // handle to the same client socket before Pi sends the request.
    let observer_socket = UnixDatagram::unbound().unwrap();
    observer_socket.connect(observer).unwrap();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [connection.as_fd()];
    assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    assert_eq!(
        sendmsg(
            &observer_socket,
            &[IoSlice::new(b"R")],
            &mut control,
            SendFlags::empty()
        )
        .unwrap(),
        1
    );
    let held = observed_connection_marker(observer);
    crate::poll_until(
        "the observer to hold the result connection",
        || held.exists(),
        |held| *held,
    );
}

/// The file a reply observer creates once it holds the shared result connection.
pub(super) fn observed_connection_marker(observer: &Path) -> PathBuf {
    observer.with_file_name("connection-held")
}

pub(super) fn read_pi_result_reply(connection: &mut UnixStream, read_eof: bool) -> Value {
    let mut length = [0; 4];
    connection.read_exact(&mut length).unwrap();
    let mut payload = vec![0; usize::try_from(u32::from_be_bytes(length)).unwrap()];
    connection.read_exact(&mut payload).unwrap();
    let response: Value = serde_json::from_slice(&payload).unwrap();
    if read_eof {
        match connection.read(&mut [0]) {
            Err(error)
                if response["kind"] == "Fatal"
                    && error.kind() == io::ErrorKind::ConnectionReset =>
            {
                // Closing a rejected connection can reset it if bytes remain unread.
            }
            terminal => assert_eq!(terminal.unwrap(), 0),
        }
    }
    response
}

fn play_pi_result_actions(
    launch: &RecordedLaunch,
    actions: Vec<PiResultAction>,
    mut write_stdout: impl FnMut(&str),
) {
    let (endpoint, tool_name) = result_endpoint(launch);
    serde_json::to_writer(
        File::create(launch.directory.join("result-endpoint.json")).unwrap(),
        &endpoint,
    )
    .unwrap();
    let mut requests = 0;
    for action in actions {
        match action {
            PiResultAction::Events(events) => {
                for event in events {
                    let line = event.to_string().replace(PI_RESULT_TOOL, &tool_name);
                    write_stdout(&format!("{line}\n"));
                }
            }
            PiResultAction::Request {
                payload,
                framing,
                reply,
            } => {
                requests += 1;
                let payload = payload.replace(PI_RESULT_TOOL, &tool_name);
                let payload_length = match framing {
                    PiResultFraming::DeclaredLength(length) => length,
                    _ => u32::try_from(payload.len()).unwrap(),
                };
                let mut bytes = payload_length.to_be_bytes().to_vec();
                bytes.extend_from_slice(payload.as_bytes());
                match framing {
                    PiResultFraming::TrailingByte => bytes.push(0),
                    PiResultFraming::SecondFrame => bytes.extend_from_within(..),
                    _ => {}
                }
                let mut connection = UnixStream::connect(&endpoint.socket).unwrap();
                connection
                    .set_read_timeout(Some(Duration::from_secs(85)))
                    .unwrap();
                if let PiResultReply::Observe(observer) = &reply {
                    share_pi_result_connection(&connection, observer);
                }
                connection.write_all(&bytes).unwrap();
                File::create(
                    launch
                        .directory
                        .join(format!("result-request-{requests}.sent")),
                )
                .unwrap();
                match reply {
                    #[cfg(target_os = "linux")]
                    PiResultReply::HoldUntilInterrupted(control) => {
                        // Keep the incomplete request in flight while the leader waits for SIGINT.
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_time()
                            .build()
                            .unwrap();
                        File::create(control.join("phase-reached")).unwrap();
                        runtime.block_on(containment_watchdog(
                            "Pi interrupted validation",
                            std::future::pending::<()>(),
                        ));
                    }
                    PiResultReply::Observe(_) => {
                        // Keep an unfinished request open until the adapter ends the step.
                        crate::sleep(Duration::from_secs(85));
                    }
                    PiResultReply::Record | PiResultReply::CloseAfterFrame => {
                        let response = read_pi_result_reply(
                            &mut connection,
                            matches!(reply, PiResultReply::Record),
                        );
                        drop(connection);
                        serde_json::to_writer(
                            File::create(
                                launch
                                    .directory
                                    .join(format!("result-reply-{requests}.json")),
                            )
                            .unwrap(),
                            &response,
                        )
                        .unwrap();
                    }
                }
            }
            PiResultAction::ReplaceSocket => {
                fs::remove_file(&endpoint.socket).unwrap();
                fs::create_dir(&endpoint.socket).unwrap();
            }
            PiResultAction::AwaitFile(path) => {
                crate::poll_until(
                    "the test to release the Pi stand-in",
                    || path.exists(),
                    |released| *released,
                );
            }
        }
    }
}

#[test]
#[ignore = "runs as the Pi harness stand-in from the workflow tests"]
fn pi_stand_in() {
    let root = recording_root();
    let mut stdin = Vec::new();
    io::stdin().read_to_end(&mut stdin).unwrap();
    let launch = record_process(&root, stdin);
    let script_file = File::open(root.join("script.json")).unwrap();
    let script: PiScript = serde_json::from_reader(BufReader::new(script_file)).unwrap();
    if script.capture_launch_files {
        capture_pi_launch_files(&launch);
    }
    if let Some(seed) = script.rejection_seed {
        seed_rejection(&launch, seed);
    }
    let mut stdout = OpenOptions::new().write(true).open("/dev/fd/3").unwrap();
    let mut stderr = OpenOptions::new().write(true).open("/dev/fd/2").unwrap();
    #[cfg(target_os = "linux")]
    let containment_runtime = script.containment.as_ref().map(|containment| {
        stderr.write_all(&script.stderr).unwrap();
        containment.start(&stdout, &stderr)
    });
    let cwd = serde_json::to_string(launch.process.cwd.to_str().unwrap()).unwrap();
    let chunk_size = script
        .stdout_chunk_size
        .map_or(usize::MAX, NonZeroUsize::get);
    let mut write_frame = |frame: &str| {
        for chunk in frame.as_bytes().chunks(chunk_size) {
            stdout.write_all(chunk).unwrap();
        }
    };
    let mut frames = script.transcript.split_inclusive('\n');
    if let Some(header) = frames.next() {
        let header = header.replacen(
            r#""cwd":"/execution/worktree""#,
            &format!(r#""cwd":{cwd}"#),
            1,
        );
        write_frame(&header);
    }
    for frame in frames {
        write_frame(frame);
    }
    if !script.result_actions.is_empty() {
        play_pi_result_actions(&launch, script.result_actions, write_frame);
    }
    #[cfg(target_os = "linux")]
    if let Some((containment, runtime)) = script.containment.as_ref().zip(containment_runtime) {
        containment.finish(&runtime);
    } else {
        stderr.write_all(&script.stderr).unwrap();
    }
    #[cfg(not(target_os = "linux"))]
    stderr.write_all(&script.stderr).unwrap();
    if script.exit_code != 0 {
        std::process::exit(script.exit_code);
    }
}
