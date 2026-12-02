use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::codex_installation::CodexFixture;
#[cfg(target_os = "linux")]
use crate::harness::{ContainmentDescendant, hold_containment, start_containment};
use crate::harness::{
    RecordedLaunch, record_process, recorded_launches, recording_execution, recording_root,
    snapshot_file,
};
use crate::workflow_run::{RunBundle, fixture_path_with_host_tools, isolated_command};

pub(super) const VERSION: &str = "0.171.0";
pub(super) const TURN_ID: &str = "turn-stand-in";
pub(super) const CORRECTION_TURN_ID: &str = "turn-correction";
pub(super) const LEAD_THREAD: &str = "$lead-thread";
#[cfg(target_os = "linux")]
pub(super) const APPROVAL: &str = "item/commandExecution/requestApproval";

pub(super) struct CodexStandIn {
    root: tempfile::TempDir,
    fixture: CodexFixture,
}

impl CodexStandIn {
    pub(super) fn new(script: &CodexScript) -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("stderr.bin"), &script.stderr).unwrap();
        serde_json::to_writer(
            File::create(root.path().join("script.json")).unwrap(),
            script,
        )
        .unwrap();
        let fixture = CodexFixture::with_execution_and_capability_hook(
            &script.version,
            &recording_execution(root.path(), "codex_harness::codex_stand_in"),
            None,
        );
        Self { root, fixture }
    }

    pub(super) fn command(&self, bundle: &RunBundle, destination: &Path) -> Command {
        self.command_with_options(bundle, destination, &[])
    }

    pub(super) fn command_with_options(
        &self,
        bundle: &RunBundle,
        destination: &Path,
        options: &[String],
    ) -> Command {
        let mut args = bundle.args(destination);
        let workflow = args.pop().unwrap();
        args.push("--json".to_owned());
        args.extend_from_slice(options);
        args.push(workflow);
        let mut command = isolated_command(&args);
        command
            .env(
                "PATH",
                fixture_path_with_host_tools(&[self.path_directory()]),
            )
            .env("HOME", bundle.initial_cwd())
            .env_remove("CODEX_HOME");
        command
    }

    pub(super) fn path_directory(&self) -> &Path {
        self.fixture.path_directory()
    }

    pub(super) fn recorded_probes(&self) -> Vec<u8> {
        self.fixture.recorded_probes()
    }

    pub(super) fn launches(&self) -> Vec<RecordedLaunch> {
        recorded_launches(self.root.path())
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct CodexScript {
    pub(super) version: String,
    pub(super) developer_instructions: Option<String>,
    pub(super) model_provider: Option<String>,
    pub(super) final_message: String,
    #[serde(skip)]
    pub(super) stderr: Vec<u8>,
    pub(super) exit_code: i32,
    pub(super) protocol: Option<CodexProtocol>,
}

impl CodexScript {
    pub(super) fn response() -> Self {
        Self {
            version: VERSION.to_owned(),
            developer_instructions: Some("native fixture instructions".to_owned()),
            model_provider: Some("openai".to_owned()),
            final_message: "codex response".to_owned(),
            stderr: Vec::new(),
            exit_code: 0,
            protocol: None,
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct CodexProtocol {
    pub(super) initialize: Vec<CodexFrame>,
    pub(super) config: Vec<CodexFrame>,
    pub(super) thread: Vec<CodexFrame>,
    pub(super) turn: Vec<CodexFrame>,
    pub(super) correction: Vec<CodexFrame>,
    pub(super) stay_alive_after_eof: bool,
    #[cfg(target_os = "linux")]
    pub(super) containment: Option<CodexContainment>,
}

impl Default for CodexProtocol {
    fn default() -> Self {
        Self {
            initialize: vec![CodexFrame::Reply],
            config: vec![CodexFrame::Reply],
            thread: vec![CodexFrame::Reply, CodexFrame::ThreadStarted(None)],
            turn: vec![CodexFrame::Reply, CodexFrame::TurnStarted],
            correction: Vec::new(),
            stay_alive_after_eof: false,
            #[cfg(target_os = "linux")]
            containment: None,
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) struct CodexContainment {
    pub(super) control: PathBuf,
    pub(super) descendant: Option<ContainmentDescendant>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Serialize)]
pub(super) enum CodexInterrupt {
    Complete,
    Park,
}

#[derive(Deserialize, Serialize)]
pub(super) enum CodexFrame {
    Reply,
    ReplyWith(Vec<(String, Value)>),
    ReplyError(i32),
    ThreadStarted(Option<String>),
    TurnStarted,
    Json(Value),
    Raw(String),
    Bytes(Vec<u8>),
    ReadAnswers(usize),
    Exit,
    #[cfg(target_os = "linux")]
    Mark(String),
    #[cfg(target_os = "linux")]
    Hold,
    #[cfg(target_os = "linux")]
    Interrupt(CodexInterrupt),
    #[cfg(target_os = "linux")]
    FloodApprovals,
}

impl From<Value> for CodexFrame {
    fn from(frame: Value) -> Self {
        Self::Json(frame)
    }
}

/// Leaves the stand-in alive for `useful` to stop. It outlasts the longest bound `useful`
/// waits on, and ends by itself if a candidate never stops it.
fn wait_to_be_stopped() -> ! {
    crate::sleep(Duration::from_secs(90));
    std::process::exit(98);
}

fn bind_thread_id(value: &mut Value, thread_id: &str) {
    match value {
        Value::String(name) if name == LEAD_THREAD => *name = thread_id.to_owned(),
        Value::Array(values) => {
            for value in values {
                bind_thread_id(value, thread_id);
            }
        }
        Value::Object(fields) => {
            for value in fields.values_mut() {
                bind_thread_id(value, thread_id);
            }
        }
        _ => {}
    }
}

struct Server<'a, Input, Output> {
    input: Input,
    output: Output,
    recording: File,
    launch: &'a RecordedLaunch,
    exit_code: i32,
    thread_id: String,
    stay_alive_after_eof: bool,
    #[cfg(target_os = "linux")]
    containment: Option<(&'a Path, tokio::runtime::Runtime)>,
}

impl<Input: BufRead, Output: Write> Server<'_, Input, Output> {
    fn receive(&mut self) -> Value {
        read_frame(&mut self.input, &mut self.recording).unwrap_or_else(|| {
            File::create(self.launch.directory.join("client-eof")).unwrap();
            if self.stay_alive_after_eof {
                wait_to_be_stopped();
            }
            std::process::exit(self.exit_code);
        })
    }

    fn exchange(&mut self, frames: &[CodexFrame], request: &Value, result: &Value) {
        for frame in frames {
            match frame {
                CodexFrame::Reply => reply(&mut self.output, request, result),
                CodexFrame::ReplyWith(fields) => {
                    let mut answer = json!({"id": request["id"], "result": result});
                    for (path, value) in fields {
                        let (parent, field) = path.rsplit_once('/').unwrap();
                        answer.pointer_mut(parent).unwrap()[field] = value.clone();
                    }
                    bind_thread_id(&mut answer, &self.thread_id);
                    send(&mut self.output, &answer);
                }
                CodexFrame::ReplyError(code) => send(
                    &mut self.output,
                    &json!({"id": request["id"], "error": {"code": code, "message": "fixture rejection"}}),
                ),
                CodexFrame::ThreadStarted(other) => {
                    let mut thread = result["thread"].clone();
                    if let Some(id) = other {
                        thread["id"] = json!(id);
                        thread["sessionId"] = json!(id);
                    }
                    notify(
                        &mut self.output,
                        "thread/started",
                        &json!({"thread": thread}),
                    );
                }
                CodexFrame::TurnStarted => notify(
                    &mut self.output,
                    "turn/started",
                    &json!({"threadId": self.thread_id, "turn": result["turn"]}),
                ),
                CodexFrame::Json(value) => {
                    let mut value = value.clone();
                    bind_thread_id(&mut value, &self.thread_id);
                    send(&mut self.output, &value);
                }
                CodexFrame::Raw(bytes) => self.raw(bytes.as_bytes()),
                CodexFrame::Bytes(bytes) => self.raw(bytes),
                CodexFrame::ReadAnswers(count) => {
                    for _ in 0..*count {
                        self.receive();
                    }
                }
                CodexFrame::Exit => std::process::exit(self.exit_code),
                #[cfg(target_os = "linux")]
                CodexFrame::Mark(marker) => {
                    let (control, _) = self.containment.as_ref().unwrap();
                    File::create(control.join(marker)).unwrap();
                }
                #[cfg(target_os = "linux")]
                CodexFrame::Hold => {
                    let (control, runtime) = self.containment.as_ref().unwrap();
                    hold_containment(control, runtime);
                }
                #[cfg(target_os = "linux")]
                CodexFrame::Interrupt(action) => self.interrupt(action),
                #[cfg(target_os = "linux")]
                CodexFrame::FloodApprovals => self.flood_approvals(),
            }
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        if let Err(error) = self
            .output
            .write_all(bytes)
            .and_then(|()| self.output.flush())
        {
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            std::process::exit(self.exit_code);
        }
    }

    #[cfg(target_os = "linux")]
    fn interrupt(&mut self, action: &CodexInterrupt) {
        let request = loop {
            let frame = self.receive();
            if frame["method"] == "turn/interrupt" {
                break frame;
            }
            assert_eq!(frame["result"], json!({"decision": "decline"}));
        };
        if matches!(action, CodexInterrupt::Park) {
            wait_to_be_stopped();
        }
        reply(&mut self.output, &request, &json!({}));
        notify(
            &mut self.output,
            "turn/completed",
            &json!({
                "threadId": self.thread_id,
                "turn": {"id": TURN_ID, "items": [], "status": "interrupted"},
            }),
        );
    }

    #[cfg(target_os = "linux")]
    fn flood_approvals(&mut self) {
        // Keep the client answers unread and exceed the socket's send buffer
        // without reaching the protocol's retained correlation limit.
        for index in 0..8_000 {
            let mut frame = serde_json::to_vec(&json!({
                "id": index,
                "method": APPROVAL,
                "params": {"threadId": self.thread_id, "turnId": TURN_ID},
            }))
            .unwrap();
            frame.push(b'\n');
            self.raw(&frame);
        }
        wait_to_be_stopped();
    }
}

#[cfg(target_os = "linux")]
pub(super) fn lead_notification(method: &str, mut params: Value) -> CodexFrame {
    params["threadId"] = json!(LEAD_THREAD);
    params["turnId"] = json!(TURN_ID);
    json!({"method": method, "params": params}).into()
}

#[cfg(target_os = "linux")]
pub(super) fn terminal(status: &str) -> CodexFrame {
    json!({
        "method": "turn/completed",
        "params": {"threadId": LEAD_THREAD, "turn": {"id": TURN_ID, "items": [], "status": status}},
    })
    .into()
}

pub(super) fn sqlite_home(launch: &RecordedLaunch) -> PathBuf {
    launch
        .arguments
        .iter()
        .find_map(|argument| argument.to_str()?.strip_prefix("sqlite_home="))
        .map(|quoted| serde_json::from_str(quoted).unwrap())
        .unwrap()
}

pub(super) fn lead_thread_id(pid: u32) -> String {
    format!("018f7f1e-7b5a-7d13-8f19-{pid:012x}")
}

pub(super) fn client_frames(launch: &RecordedLaunch) -> Vec<Value> {
    let input = fs::read_to_string(launch.directory.join("client.jsonl")).unwrap();
    input
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn read_frame(input: &mut impl BufRead, recording: &mut File) -> Option<Value> {
    let mut bytes = Vec::new();
    if input.read_until(b'\n', &mut bytes).unwrap() == 0 {
        return None;
    }
    recording.write_all(&bytes).unwrap();
    assert!(bytes.ends_with(b"\n"));
    Some(serde_json::from_slice(&bytes).unwrap())
}

fn send(output: &mut impl Write, frame: &Value) {
    let mut line = serde_json::to_vec(frame).unwrap();
    line.push(b'\n');
    output.write_all(&line).unwrap();
    output.flush().unwrap();
}

fn reply(output: &mut impl Write, request: &Value, result: &Value) {
    send(output, &json!({"id": request["id"], "result": result}));
}

fn notify(output: &mut impl Write, method: &str, params: &Value) {
    send(output, &json!({"method": method, "params": params}));
}

fn record_local_images(launch: &RecordedLaunch, turn: &Value) {
    let Some(input) = turn["params"]["input"].as_array() else {
        return;
    };
    for (position, item) in input.iter().enumerate() {
        if item["type"] == "localImage" {
            let path = Path::new(item["path"].as_str().unwrap());
            snapshot_file(launch, path, &format!("local-image-{position}"));
        }
    }
}

#[test]
#[ignore = "runs as the Codex harness stand-in from the workflow tests"]
fn codex_stand_in() {
    let root = recording_root();
    let launch = record_process(&root, Vec::new());
    let script: CodexScript =
        serde_json::from_reader(File::open(root.join("script.json")).unwrap()).unwrap();
    let defaults = CodexProtocol::default();
    let protocol = script.protocol.as_ref().unwrap_or(&defaults);
    let mut server = Server {
        input: io::stdin().lock(),
        output: OpenOptions::new().write(true).open("/dev/fd/3").unwrap(),
        recording: File::create(launch.directory.join("client.jsonl")).unwrap(),
        launch: &launch,
        exit_code: script.exit_code,
        thread_id: lead_thread_id(launch.process.pid),
        stay_alive_after_eof: protocol.stay_alive_after_eof,
        #[cfg(target_os = "linux")]
        containment: None,
    };
    let mut stderr = OpenOptions::new().write(true).open("/dev/fd/2").unwrap();
    io::copy(
        &mut File::open(root.join("stderr.bin")).unwrap(),
        &mut stderr,
    )
    .unwrap();

    let codex_home = env::var_os("CODEX_HOME").map_or_else(
        || PathBuf::from(env::var_os("HOME").unwrap()).join(".codex"),
        PathBuf::from,
    );
    fs::write(
        launch.directory.join("codex-home"),
        codex_home.to_str().unwrap(),
    )
    .unwrap();
    let sqlite_home = sqlite_home(&launch);
    let metadata = fs::metadata(&sqlite_home).unwrap();
    assert!(metadata.is_dir());
    fs::write(
        launch.directory.join("sqlite-mode"),
        (metadata.permissions().mode() & 0o777).to_string(),
    )
    .unwrap();

    #[cfg(target_os = "linux")]
    if let Some(containment) = &protocol.containment {
        let runtime = start_containment(
            &containment.control,
            containment.descendant.as_ref(),
            &server.output,
            None::<fn()>,
        );
        server.containment = Some((&containment.control, runtime));
    }
    let initialize = server.receive();
    server.exchange(
        &protocol.initialize,
        &initialize,
        &json!({"userAgent": format!("codex/{}", script.version), "codexHome": codex_home}),
    );
    server.receive(); // initialized notification
    let config = server.receive();
    server.exchange(
        &protocol.config,
        &config,
        &json!({
            "config": {
                "developer_instructions": script.developer_instructions,
                "sqlite_home": sqlite_home,
                "model_provider": script.model_provider,
            },
            "origins": {},
        }),
    );

    let thread_request = server.receive();
    let cwd = launch.process.cwd.to_str().unwrap();
    let thread_id = server.thread_id.clone();
    let provider = script.model_provider.as_deref().unwrap_or("openai");
    let thread = json!({
        "id": thread_id,
        "sessionId": thread_id,
        "ephemeral": true,
        "path": null,
        "forkedFromId": null,
        "parentThreadId": null,
        "projectId": null,
        "turns": [],
        "cliVersion": script.version,
        "cwd": cwd,
        "modelProvider": provider,
    });
    server.exchange(
        &protocol.thread,
        &thread_request,
        &json!({
            "thread": thread,
            "model": thread_request["params"]["model"],
            "modelProvider": provider,
            "cwd": cwd,
            "approvalPolicy": "on-request",
            "approvalsReviewer": "auto_review",
            "sandbox": {
                "type": "workspaceWrite",
                "writableRoots": [],
                "networkAccess": false,
                "excludeTmpdirEnvVar": false,
                "excludeSlashTmp": false,
            },
        }),
    );
    let turn_request = server.receive();
    record_local_images(&launch, &turn_request);
    let turn = json!({"id": TURN_ID, "items": [], "status": "inProgress"});
    server.exchange(&protocol.turn, &turn_request, &json!({"turn": turn}));
    if !protocol.correction.is_empty() {
        let request = server.receive();
        assert_eq!(request["method"], "turn/start");
        let turn = json!({"id": CORRECTION_TURN_ID, "items": [], "status": "inProgress"});
        server.exchange(&protocol.correction, &request, &json!({"turn": turn}));
    }
    if script.protocol.is_none() {
        complete_turn(&mut server.output, &thread_id, &script.final_message);
        server.receive();
    } else {
        loop {
            server.receive();
        }
    }
    std::process::exit(script.exit_code);
}

fn complete_turn(output: &mut impl Write, thread_id: &str, text: &str) {
    let item = json!({"id": "final-message", "type": "agentMessage", "text": ""});
    notify(
        output,
        "item/started",
        &json!({"threadId": thread_id, "turnId": TURN_ID, "item": item}),
    );
    let item = json!({
        "id": "final-message",
        "type": "agentMessage",
        "text": text,
        "phase": "final_answer",
    });
    notify(
        output,
        "item/completed",
        &json!({"threadId": thread_id, "turnId": TURN_ID, "item": item}),
    );
    notify(
        output,
        "turn/completed",
        &json!({
            "threadId": thread_id,
            "turn": {"id": TURN_ID, "items": [item], "status": "completed"},
        }),
    );
}
