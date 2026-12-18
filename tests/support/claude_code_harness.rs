use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use useful_test_support::mcp::McpServerProcess;

use crate::claude_code_installation::{COMPLETE_HELP, ClaudeCodeFixture};
#[cfg(target_os = "linux")]
use crate::harness::{ContainmentDescendant, hold_containment, start_containment};
use crate::harness::{
    RecordedLaunch, record_process, recorded_launches, recording_execution, recording_root,
    snapshot_file,
};
use crate::workflow_run::{RunBundle, fixture_path_with_host_tools, isolated_command};

const VERSION: &str = "2.1.321";
pub(super) const RESOURCE_BYTES: &[u8] = b"native session resource\x00\xff";

pub(super) struct ClaudeCodeStandIn {
    root: tempfile::TempDir,
    fixture: ClaudeCodeFixture,
}

impl ClaudeCodeStandIn {
    pub(super) fn new(script: &ClaudeCodeScript) -> Self {
        Self::with_capability_hook(script, ":")
    }

    pub(super) fn with_capability_hook(script: &ClaudeCodeScript, hook: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("script.json"),
            serde_json::to_vec(script).unwrap(),
        )
        .unwrap();
        let fixture = ClaudeCodeFixture::with_execution_and_capability_hook(
            &format!("{VERSION} (Claude Code)"),
            COMPLETE_HELP,
            true,
            &recording_execution(root.path(), "claude_code_harness::claude_code_stand_in"),
            hook,
        );
        Self { root, fixture }
    }

    pub(super) fn command(&self, bundle: &RunBundle, destination: &Path) -> Command {
        self.command_with_args(bundle, bundle.args(destination), &[])
    }

    pub(super) fn command_with_args(
        &self,
        bundle: &RunBundle,
        mut args: Vec<String>,
        options: &[String],
    ) -> Command {
        let workflow = args.pop().unwrap();
        args.push("--json".to_owned());
        args.extend_from_slice(options);
        args.push(workflow);
        let mut command = isolated_command(&args);
        command
            .env(
                "PATH",
                fixture_path_with_host_tools(&[self.fixture.path_directory()]),
            )
            .env("HOME", bundle.initial_cwd())
            .env("CLAUDE_CONFIG_DIR", bundle.claude_config());
        command
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.fixture.path_directory()
    }

    pub(super) fn launches(&self) -> Vec<RecordedLaunch> {
        recorded_launches(self.root.path())
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct McpRequest {
    pub(super) method: String,
    pub(super) params: Value,
}

#[derive(Deserialize, Serialize)]
pub(super) struct ClaudeCodeScript {
    /// Stream bytes, with quoted placeholders for the runtime cwd, model and session id.
    pub(super) frames: String,
    pub(super) stderr: Vec<u8>,
    pub(super) exit_code: i32,
    pub(super) initialize_result_relay: bool,
    /// Requests after the init frame. Each group uses a freshly initialized relay.
    pub(super) result_tool_sessions: Vec<Vec<McpRequest>>,
    pub(super) check_stop_before_and_after_submissions: bool,
    pub(super) write_transcript: bool,
    pub(super) capture_attachment_paths: bool,
    #[cfg(target_os = "linux")]
    pub(super) containment: Option<ClaudeCodeContainment>,
}

impl ClaudeCodeScript {
    pub(super) fn response() -> Self {
        Self {
            frames: concat!(
                r#"{"type":"system","subtype":"init","cwd":"$CLAUDE_CWD","session_id":"$CLAUDE_SESSION","model":"$CLAUDE_MODEL","permissionMode":"auto","claude_code_version":"2.1.321"}"#,
                "\n",
                r#"{"type":"assistant","message":{"id":"msg-stand-in","type":"message","role":"assistant","content":[{"type":"text","text":"claude response"}],"model":"$CLAUDE_MODEL"},"parent_tool_use_id":null,"session_id":"$CLAUDE_SESSION"}"#,
                "\n",
                r#"{"type":"result","subtype":"success","is_error":false,"terminal_reason":"completed","num_turns":1,"result":"claude response","session_id":"$CLAUDE_SESSION"}"#,
                "\n"
            )
            .to_owned(),
            stderr: Vec::new(),
            exit_code: 0,
            initialize_result_relay: true,
            result_tool_sessions: Vec::new(),
            check_stop_before_and_after_submissions: false,
            write_transcript: true,
            capture_attachment_paths: false,
            #[cfg(target_os = "linux")]
            containment: None,
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) const LATE_STDERR: &[u8] = b"Claude Code stderr after interrupt\n";
#[cfg(target_os = "linux")]
pub(super) const MIB: usize = 1024 * 1024;

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) struct ClaudeCodeContainment {
    pub(super) control: PathBuf,
    pub(super) phase: ClaudeCodePhase,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) enum ClaudeCodePhase {
    BeforeInput,
    NativeWork,
    AfterSubmission,
    StubbornGroup,
    DescendantOnExit,
    WideInitBeforeInput,
    DelayedInput,
    QuietAfterInit,
    PeriodicOutput,
    QuietAfterResult,
    QuietIgnoringInterrupt,
}

#[cfg(target_os = "linux")]
impl ClaudeCodeContainment {
    fn start(&self, stdout: &File, stderr: &File) -> tokio::runtime::Runtime {
        use ClaudeCodePhase::*;

        let on_interrupt = match self.phase {
            DescendantOnExit | WideInitBeforeInput | DelayedInput => None,
            _ => {
                let ignore = matches!(self.phase, StubbornGroup | QuietIgnoringInterrupt);
                let late_result = matches!(self.phase, QuietAfterResult);
                let mut stdout = stdout.try_clone().unwrap();
                let mut stderr = stderr.try_clone().unwrap();
                Some(move || {
                    if late_result {
                        writeln!(
                            stdout,
                            "{}",
                            json!({"type": "result", "subtype": "error_during_execution",
                                "is_error": true, "num_turns": 1,
                                "terminal_reason": "error_during_execution"})
                        )
                        .unwrap();
                    }
                    if !ignore {
                        stderr.write_all(LATE_STDERR).unwrap();
                        std::process::exit(130);
                    }
                })
            }
        };
        let descendant = matches!(self.phase, StubbornGroup | DescendantOnExit)
            .then_some(ContainmentDescendant::InGroup);
        start_containment(&self.control, descendant.as_ref(), stdout, on_interrupt)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a host-scaled watchdog bounds fixture waits before the first stdin read"
    )]
    fn before_input<'a>(
        &self,
        runtime: &tokio::runtime::Runtime,
        stdout: &mut File,
        frames: &'a str,
    ) -> &'a str {
        use ClaudeCodePhase::*;
        use useful_test_support::watchdog::host_scaled_watchdog;

        let bound = std::time::Duration::from_secs(15);
        match self.phase {
            BeforeInput => {
                runtime.block_on(host_scaled_watchdog(
                    "Claude Code stdin has pending bytes",
                    bound,
                    async {
                        loop {
                            let pending = rustix::io::ioctl_fionread(io::stdin()).unwrap();
                            if pending != 0 {
                                assert!(pending < MIB as u64, "the attachment fit in stdin");
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        }
                    },
                ));
                hold_containment(&self.control, runtime);
            }
            WideInitBeforeInput => {
                let (init, remaining) = frames.split_once('\n').unwrap();
                stdout.write_all(init.as_bytes()).unwrap();
                stdout.write_all(&vec![b' '; MIB - init.len() - 1]).unwrap();
                stdout.write_all(b"\n").unwrap();
                return remaining;
            }
            DelayedInput => runtime.block_on(host_scaled_watchdog(
                "Claude Code delays its first stdin read",
                bound,
                async {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                },
            )),
            NativeWork
            | AfterSubmission
            | StubbornGroup
            | DescendantOnExit
            | QuietAfterInit
            | PeriodicOutput
            | QuietAfterResult
            | QuietIgnoringInterrupt => {}
        }
        frames
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the stand-in writes frames at a real-time cadence to exercise the CLI quiet bound"
    )]
    fn during_work<'a>(
        &self,
        runtime: &tokio::runtime::Runtime,
        stdout: &mut File,
        remaining: &'a str,
    ) -> &'a str {
        use ClaudeCodePhase::*;

        match self.phase {
            NativeWork | StubbornGroup | DescendantOnExit => {
                let (work, _) = remaining.trim_end_matches('\n').rsplit_once('\n').unwrap();
                writeln!(stdout, "{work}").unwrap();
                hold_containment(&self.control, runtime);
                &remaining[work.len() + 1..]
            }
            QuietAfterInit | QuietIgnoringInterrupt => {
                let (init, rest) = remaining.split_once('\n').unwrap();
                writeln!(stdout, "{init}").unwrap();
                hold_containment(&self.control, runtime);
                rest
            }
            PeriodicOutput => {
                let (init, rest) = remaining.split_once('\n').unwrap();
                let (frame, result) = rest.split_once('\n').unwrap();
                writeln!(stdout, "{init}").unwrap();
                runtime.block_on(async {
                    for _ in 0..8 {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        writeln!(stdout, "{frame}").unwrap();
                    }
                });
                result
            }
            QuietAfterResult => {
                stdout.write_all(remaining.as_bytes()).unwrap();
                hold_containment(&self.control, runtime);
                ""
            }
            BeforeInput | WideInitBeforeInput | DelayedInput | AfterSubmission => remaining,
        }
    }
}

#[cfg(target_os = "linux")]
impl ClaudeCodePhase {
    pub(super) fn tests_quiet_bound(&self) -> bool {
        matches!(
            self,
            Self::QuietAfterInit
                | Self::PeriodicOutput
                | Self::QuietAfterResult
                | Self::QuietIgnoringInterrupt
        )
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct RecordedNativeSession {
    pub(super) project: PathBuf,
    pub(super) entries: BTreeSet<PathBuf>,
    pub(super) transcript: PathBuf,
    pub(super) resources: PathBuf,
}

fn argument(launch: &RecordedLaunch, option: &str) -> Option<PathBuf> {
    launch
        .arguments
        .windows(2)
        .find(|pair| pair[0] == option)
        .map(|pair| PathBuf::from(&pair[1]))
}

fn record_stdin(launch: &RecordedLaunch) -> Vec<u8> {
    let input = File::from(rustix::io::dup(io::stdin()).unwrap());
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    input.read_until(b'\n', &mut line).unwrap();
    fs::write(launch.directory.join("stdin.jsonl"), &line).unwrap();

    // A second blocking read would wait for the stand-in itself to exit.
    // Also check what read_until buffered ahead of the first newline.
    let mut descriptors = [PollFd::new(input.get_ref(), PollFlags::IN)];
    let probe = if !input.buffer().is_empty() {
        "extra_bytes"
    } else if poll(
        &mut descriptors,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        }),
    )
    .unwrap()
        == 0
    {
        "open_empty"
    } else if input.read(&mut [0]).unwrap() == 0 {
        "closed"
    } else {
        "extra_bytes"
    };
    fs::write(launch.directory.join("stdin-probe"), probe).unwrap();
    line
}

// Claude Code sanitizes JavaScript UTF-16 code units. A long project name uses the first
// 200 sanitized units plus the base-36 magnitude of the signed JavaScript string hash.
fn claude_project_slug(cwd: &str) -> String {
    let mut sanitized = String::new();
    let mut hash = 0_i32;
    for unit in cwd.encode_utf16() {
        let ascii = u8::try_from(unit).ok().filter(u8::is_ascii_alphanumeric);
        sanitized.push(ascii.map_or('-', char::from));
        hash = hash.wrapping_mul(31).wrapping_add(i32::from(unit));
    }
    if sanitized.len() <= 200 {
        return sanitized;
    }
    sanitized.truncate(200);
    sanitized.push('-');
    let mut value = hash.unsigned_abs();
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit(value % 36, 36).unwrap());
        value /= 36;
        if value == 0 {
            break;
        }
    }
    sanitized.extend(digits.into_iter().rev());
    sanitized
}

fn record_native_session(launch: &RecordedLaunch, session: &str, write_transcript: bool) {
    let config = env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env::var_os("HOME").unwrap()).join(".claude"));
    let project = config
        .join("projects")
        .join(claude_project_slug(launch.process.cwd.to_str().unwrap()));
    let transcript_link = project.join(format!("{session}.jsonl"));
    let resources_link = project.join(session);
    let record = RecordedNativeSession {
        entries: fs::read_dir(&project)
            .unwrap()
            .map(|entry| PathBuf::from(entry.unwrap().file_name()))
            .collect(),
        transcript: fs::read_link(&transcript_link).unwrap(),
        resources: fs::read_link(&resources_link).unwrap(),
        project,
    };
    fs::write(
        launch.directory.join("native-session.json"),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    if write_transcript {
        let mut transcript = File::create(transcript_link).unwrap();
        writeln!(
            transcript,
            "{}",
            json!({"type": "user", "sessionId": session})
        )
        .unwrap();
        fs::write(resources_link.join("resource.bin"), RESOURCE_BYTES).unwrap();
    }
}

fn snapshot_referenced_attachments(launch: &RecordedLaunch, line: &[u8]) {
    let frame: Value = serde_json::from_slice(line).unwrap();
    for block in frame["message"]["content"].as_array().unwrap() {
        if let Some(path) = block["text"]
            .as_str()
            .and_then(|text| text.strip_prefix("Scherzo attachment "))
            .and_then(|text| text.split_once(" and is available to runner tools at "))
            .and_then(|(_, path)| path.strip_suffix('.'))
        {
            let path = Path::new(path);
            let basename = path.file_name().unwrap().to_str().unwrap();
            fs::copy(
                path,
                launch.directory.join(format!("attachment-{basename}")),
            )
            .unwrap();
        }
    }
}

pub(super) fn recorded_mcp_replies(launch: &RecordedLaunch) -> Vec<Vec<Value>> {
    serde_json::from_slice(&fs::read(launch.directory.join("mcp-replies.json")).unwrap()).unwrap()
}

pub(super) fn recorded_stop_checks(launch: &RecordedLaunch) -> Vec<Value> {
    serde_json::from_reader(File::open(launch.directory.join("stop-checks.json")).unwrap()).unwrap()
}

fn check_idle_stop(settings: &Path) -> Value {
    let settings: Value = serde_json::from_reader(File::open(settings).unwrap()).unwrap();
    let hook = &settings["hooks"]["Stop"][0]["hooks"][0];
    let mut child = Command::new(hook["command"].as_str().unwrap())
        .args(
            hook["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|arg| arg.as_str().unwrap()),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = json!({"hook_event_name": "Stop", "background_tasks": [], "session_crons": []});
    serde_json::to_writer(child.stdin.take().unwrap(), &input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    if output.stdout.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

fn initialize_result_relay(config: &Path) -> (McpServerProcess, Value) {
    let mut relay = McpServerProcess::start(config).unwrap();
    let initialized = relay.initialize().unwrap();
    (relay, initialized)
}

fn record_mcp_sessions(
    launch: &RecordedLaunch,
    config: &Path,
    first: (McpServerProcess, Value),
    sessions: Vec<Vec<McpRequest>>,
) {
    let mut first = Some(first);
    let mut replies = Vec::new();
    for requests in sessions {
        let (mut relay, initialized) = first
            .take()
            .unwrap_or_else(|| initialize_result_relay(config));
        let mut session_replies = vec![initialized];
        for request in requests {
            session_replies.push(relay.request(&request.method, request.params).unwrap());
        }
        replies.push(session_replies);
    }
    serde_json::to_writer(
        File::create(launch.directory.join("mcp-replies.json")).unwrap(),
        &replies,
    )
    .unwrap();
}

#[test]
#[ignore = "runs as the Claude Code harness stand-in from the workflow tests"]
fn claude_code_stand_in() {
    let root = recording_root();
    let launch = record_process(&root, Vec::new());
    let script: ClaudeCodeScript =
        serde_json::from_slice(&fs::read(root.join("script.json")).unwrap()).unwrap();
    let session = argument(&launch, "--session-id").unwrap();
    let session = session.to_str().unwrap();
    let model = argument(&launch, "--model").unwrap();

    let mut stdout = OpenOptions::new().write(true).open("/dev/fd/3").unwrap();
    let mut stderr = OpenOptions::new().write(true).open("/dev/fd/2").unwrap();
    let mut frames = script.frames;
    for (placeholder, value) in [
        ("\"$CLAUDE_CWD\"", launch.process.cwd.to_str().unwrap()),
        ("\"$CLAUDE_SESSION\"", session),
        ("\"$CLAUDE_MODEL\"", model.to_str().unwrap()),
    ] {
        frames = frames.replace(placeholder, &serde_json::to_string(value).unwrap());
    }
    let frames = frames.as_str();
    #[cfg(target_os = "linux")]
    let containment = script
        .containment
        .as_ref()
        .map(|containment| (containment, containment.start(&stdout, &stderr)));
    #[cfg(target_os = "linux")]
    let frames = match &containment {
        Some((containment, runtime)) => containment.before_input(runtime, &mut stdout, frames),
        None => frames,
    };
    let line = record_stdin(&launch);
    if script.capture_attachment_paths {
        snapshot_referenced_attachments(&launch, &line);
    }
    let prompt = argument(&launch, "--append-system-prompt-file").unwrap();
    snapshot_file(&launch, &prompt, "system-prompt");
    record_native_session(&launch, session, script.write_transcript);
    let config = argument(&launch, "--mcp-config");
    let settings = argument(&launch, "--settings");
    if let Some(settings) = &settings {
        snapshot_file(&launch, settings, "settings.json");
    }
    let mut relay = config.as_deref().and_then(|config| {
        snapshot_file(&launch, config, "mcp-config.json");
        script
            .initialize_result_relay
            .then(|| initialize_result_relay(config))
    });
    let remaining = if script.result_tool_sessions.is_empty() {
        frames
    } else {
        let (init, mut remaining) = frames.split_once('\n').unwrap();
        writeln!(stdout, "{init}").unwrap();
        stdout.flush().unwrap();
        let stop_before = script.check_stop_before_and_after_submissions.then(|| {
            writeln!(
                stdout,
                "{}",
                json!({"type": "assistant", "message": {
                        "id": "msg-before-stop", "type": "message", "role": "assistant",
                        "content": [{"type": "text", "text": "finished working"}],
                        "model": model.to_str().unwrap(),
                    }, "parent_tool_use_id": null, "session_id": session}),
            )
            .unwrap();
            stdout.flush().unwrap();
            check_idle_stop(settings.as_deref().expect("launch supplies --settings"))
        });
        record_mcp_sessions(
            &launch,
            config.as_deref().unwrap(),
            relay.take().unwrap(),
            script.result_tool_sessions,
        );
        if let Some(stop_before) = stop_before {
            let (response, result) = remaining.split_once('\n').unwrap();
            writeln!(stdout, "{response}").unwrap();
            stdout.flush().unwrap();
            remaining = result;
            let stop_after = check_idle_stop(settings.as_deref().unwrap());
            serde_json::to_writer(
                File::create(launch.directory.join("stop-checks.json")).unwrap(),
                &[stop_before, stop_after],
            )
            .unwrap();
        }
        #[cfg(target_os = "linux")]
        if let Some((containment, runtime)) = &containment
            && matches!(containment.phase, ClaudeCodePhase::AfterSubmission)
        {
            hold_containment(&containment.control, runtime);
        }
        remaining
    };
    #[cfg(target_os = "linux")]
    let remaining = match &containment {
        Some((containment, runtime)) => containment.during_work(runtime, &mut stdout, remaining),
        None => remaining,
    };
    stdout.write_all(remaining.as_bytes()).unwrap();
    stderr.write_all(&script.stderr).unwrap();
    drop(relay);
    if script.exit_code != 0 {
        std::process::exit(script.exit_code);
    }
}
