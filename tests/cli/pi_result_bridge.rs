use std::fs::{self, File};
use std::io::{BufRead as _, BufReader, IoSliceMut, Read as _};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use serde_json::{Value, json};

use crate::CandidateCommand as _;
use crate::harness::{
    PI_RESULT_TOOL, PiResultAction, PiResultEndpoint, PiResultFraming, PiResultReply, PiScript,
    PiStandIn, RecordedLaunch, activity_observations, observed_connection_marker,
    read_pi_result_reply,
};
use crate::monotonic_now;
use crate::workflow_run::{RunBundle, response_agent_source, result_json};

const SESSION: &str = concat!(
    r#"{"type":"session","version":3,"id":"result-fixture","timestamp":"2026-07-30T12:00:00Z","cwd":"/execution/worktree"}"#,
    "\n",
    r#"{"type":"agent_start"}"#,
    "\n",
);
const CALL_ID: &str = "call-result";
const ATTEMPT_RESULT: &str = "attempts/000001/result";
const FRAME_LIMIT: u32 = 16 * 1024 * 1024;
const REJECTED_FEEDBACK_LIMIT: usize = 8 * 1024;
const PROTOCOL_FAILURE: &str = "harness_protocol_failed";
const CORRELATION_INVALID: &str = "result_correlation_invalid";

pub(super) fn result_bundle() -> RunBundle {
    let source = response_agent_source()
        .replace("response:", "result:")
        .replace("outputs.answer.response", "outputs.answer.result")
        .replace(
            "kind: text\n        from: agent_response",
            "kind: json\n        from: agent_result\n        schema: result.schema.json",
        );
    let bundle = RunBundle::new(&source);
    bundle.write_source("message.md", "prompt");
    bundle.write_source("system.md", "system");
    bundle.write_source(
        "result.schema.json",
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {"count": {"type": "integer", "minimum": 1}},
            "required": ["count"],
            "additionalProperties": false,
        })
        .to_string(),
    );
    bundle
}

pub(super) fn result_script(actions: Vec<PiResultAction>) -> PiScript {
    PiScript {
        transcript: SESSION.to_owned(),
        result_actions: actions,
        ..PiScript::default()
    }
}

fn result_args(count: impl Into<Value>) -> Value {
    json!({"result": {"count": count.into()}})
}

fn call(call_id: &str, tool: &str, arguments: &Value) -> Value {
    json!({"type": "toolCall", "id": call_id, "name": tool, "arguments": arguments})
}

fn assistant(calls: &[Value]) -> Value {
    json!({
        "role": "assistant",
        "content": calls,
        "api": "test-api",
        "provider": "test-provider",
        "model": "test-model",
        "usage": {
            "input": 1, "output": 1, "cacheRead": 0, "cacheWrite": 0, "totalTokens": 2,
            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "total": 0},
        },
        "stopReason": "toolUse",
        "timestamp": 2,
    })
}

fn result_start(call_id: &str, arguments: &Value) -> Value {
    json!({
        "type": "tool_execution_start",
        "toolCallId": call_id,
        "toolName": PI_RESULT_TOOL,
        "args": arguments,
    })
}

fn start_call(call_id: &str, arguments: &Value) -> PiResultAction {
    PiResultAction::Events(vec![
        json!({"type": "turn_start"}),
        json!({
            "type": "message_end",
            "message": assistant(&[call(call_id, PI_RESULT_TOOL, arguments)]),
        }),
        result_start(call_id, arguments),
    ])
}

fn start_blocked_call(arguments: &Value) -> PiResultAction {
    let calls = [
        call("blocked", PI_RESULT_TOOL, arguments),
        call("sibling", "read", &json!({"path": "input.txt"})),
    ];
    PiResultAction::Events(vec![
        json!({"type": "turn_start"}),
        json!({"type": "message_end", "message": assistant(&calls)}),
        result_start("blocked", arguments),
    ])
}

fn tool_end(call_id: &str, is_error: bool) -> Value {
    json!({
        "type": "tool_execution_end",
        "toolCallId": call_id,
        "toolName": PI_RESULT_TOOL,
        "result": {
            "content": [{"type": "text", "text": "fixture reply"}],
            "details": {},
            "terminate": !is_error,
        },
        "isError": is_error,
    })
}

fn tool_message(call_id: &str, is_error: bool) -> Value {
    json!({
        "role": "toolResult",
        "toolCallId": call_id,
        "toolName": PI_RESULT_TOOL,
        "content": [{"type": "text", "text": "fixture reply"}],
        "details": {},
        "isError": is_error,
        "timestamp": 3,
    })
}

fn finish_call(call_id: &str, arguments: &Value, is_error: bool) -> PiResultAction {
    let assistant = assistant(&[call(call_id, PI_RESULT_TOOL, arguments)]);
    let tool_message = tool_message(call_id, is_error);
    let mut events = vec![
        tool_end(call_id, is_error),
        json!({"type": "message_end", "message": tool_message}),
        json!({"type": "turn_end", "message": assistant, "toolResults": [tool_message]}),
    ];
    if !is_error {
        events.extend([
            json!({"type": "agent_end", "messages": [assistant, tool_message], "willRetry": false}),
            json!({"type": "agent_settled"}),
        ]);
    }
    PiResultAction::Events(events)
}

fn request(call_id: &str, tool_name: &str, arguments: &Value) -> Value {
    json!({
        "kind": "ValidatePiResultV1",
        "toolCallId": call_id,
        "toolName": tool_name,
        "arguments": arguments,
    })
}

fn submit(call_id: &str, arguments: &Value) -> PiResultAction {
    PiResultAction::Request {
        payload: request(call_id, PI_RESULT_TOOL, arguments).to_string(),
        framing: PiResultFraming::Complete,
        reply: PiResultReply::Record,
    }
}

pub(super) fn accepted_result_actions() -> Vec<PiResultAction> {
    let arguments = result_args(1);
    vec![
        start_call(CALL_ID, &arguments),
        submit(CALL_ID, &arguments),
        finish_call(CALL_ID, &arguments, false),
    ]
}

pub(super) fn pending_result_actions() -> Vec<PiResultAction> {
    let arguments = result_args(1);
    vec![
        start_call(CALL_ID, &arguments),
        PiResultAction::Request {
            payload: "{".to_owned(),
            framing: PiResultFraming::DeclaredLength(64),
            reply: PiResultReply::Record,
        },
    ]
}

struct Run {
    _bundle: RunBundle,
    _stand_in: PiStandIn,
    launch: RecordedLaunch,
    destination: PathBuf,
    result: Value,
    stdout: Vec<u8>,
}

impl Run {
    #[track_caller]
    fn play(actions: Vec<PiResultAction>, exit: i32) -> Self {
        Self::play_in_format(actions, exit, false)
    }

    #[track_caller]
    fn play_in_format(actions: Vec<PiResultAction>, exit: i32, plain: bool) -> Self {
        Self::play_with(actions, exit, plain, |command| {
            command.candidate_output().unwrap()
        })
    }

    #[track_caller]
    fn play_with(
        actions: Vec<PiResultAction>,
        exit: i32,
        plain: bool,
        run: impl FnOnce(&mut Command) -> Output,
    ) -> Self {
        let bundle = result_bundle();
        let stand_in = PiStandIn::new(&result_script(actions));
        let destination = bundle.result("run");
        let mut command = if plain {
            stand_in.plain_command(&bundle, &destination)
        } else {
            stand_in.command(&bundle, &destination)
        };
        let output = run(&mut command);
        assert_eq!(
            output.status.code(),
            Some(exit),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let result = result_json(&destination);
        let [launch] = stand_in.launches().try_into().unwrap();
        Self {
            _bundle: bundle,
            _stand_in: stand_in,
            launch,
            destination,
            result,
            stdout: output.stdout,
        }
    }

    fn diagnostics(&self) -> &Path {
        self.launch.pi_diagnostic_directory()
    }

    fn reply(&self, index: usize) -> Value {
        serde_json::from_reader(
            File::open(
                self.launch
                    .directory
                    .join(format!("result-reply-{index}.json")),
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[track_caller]
    fn assert_committed(&self, count: i32) {
        assert_eq!(self.result["outcome"], "succeeded", "{}", self.result);
        assert_eq!(
            self.result["steps"][0]["state"], "succeeded",
            "{}",
            self.result
        );
        let export = &self.result["exports"]["result"];
        assert_eq!(export["state"], "available", "{export}");
        let path = export["path"].as_str().unwrap();
        let retained: Value = serde_json::from_reader(
            File::open(self.destination.join(ATTEMPT_RESULT).join(path)).unwrap(),
        )
        .unwrap();
        assert_eq!(retained, json!({"count": count}));
    }

    #[track_caller]
    fn assert_failure(&self, code: &str) {
        assert_eq!(self.result["outcome"], "failed", "{}", self.result);
        let step = &self.result["steps"][0];
        assert_eq!(step["state"], "failed", "{step}");
        assert_eq!(step["detail"]["code"], code, "{step}");
        let export = &self.result["exports"]["result"];
        assert_eq!(
            export,
            &json!({"state": "unavailable", "reason": "source_failed"})
        );
    }

    #[track_caller]
    fn assert_rejection(&self, reason: &str) {
        let path = self.diagnostics().join("protocol-rejection.json");
        let rejection: Value = serde_json::from_reader(
            File::open(&path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display())),
        )
        .unwrap();
        assert_eq!(rejection["detail"]["reason"], reason, "{rejection}");
    }

    #[track_caller]
    fn assert_no_stream_rejection(&self) {
        let rejection = self.diagnostics().join("protocol-rejection.json");
        assert_eq!(
            fs::symlink_metadata(&rejection).unwrap_err().kind(),
            std::io::ErrorKind::NotFound,
            "{}",
            rejection.display(),
        );
    }

    #[track_caller]
    fn assert_harness_event(&self, native_type: &str) {
        assert!(
            activity_observations(&self.stdout, "harness_event")
                .into_iter()
                .any(|payload| payload.rsplit('·').next().map(str::trim) == Some(native_type)),
            "{native_type} was absent from:\n{}",
            String::from_utf8_lossy(&self.stdout),
        );
    }
}

/// Runs `useful` and creates `release` once its activity reports a completed turn.
fn output_releasing_after_a_turn(command: &mut Command, release: &Path) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut activity = BufReader::new(child.stderr.take().unwrap());
    let (stdout, stderr) = std::thread::scope(|scope| {
        let stdout = scope.spawn(move || {
            let mut bytes = Vec::new();
            stdout.read_to_end(&mut bytes).unwrap();
            bytes
        });
        let mut stderr = Vec::new();
        let mut released = false;
        loop {
            let line = stderr.len();
            if activity.read_until(b'\n', &mut stderr).unwrap() == 0 {
                break;
            }
            if !released
                && activity_observations(&stderr[line..], "lifecycle").contains(&"turn_completed")
            {
                File::create(release).unwrap();
                released = true;
            }
        }
        (stdout.join().unwrap(), stderr)
    });
    let output = Output {
        status: child.wait().unwrap(),
        stdout,
        stderr,
    };
    child.record(&output);
    output
}

#[test]
fn rejects_invalid_schema_value_then_commits_the_corrected_submission() {
    let rejected = result_args(0);
    let accepted = result_args(1);
    let gate = tempfile::tempdir().unwrap();
    let release = gate.path().join("release");
    let run = Run::play_with(
        vec![
            start_call("first", &rejected),
            submit("first", &rejected),
            finish_call("first", &rejected, true),
            // A request that reaches `useful` before the rejected call's end is refused, and
            // nothing tells a harness that `useful` has read its stream. A real Pi spends a
            // model turn here. The stand-in waits until `useful` reports the turn completed.
            PiResultAction::AwaitFile(release.clone()),
            start_call("corrected", &accepted),
            submit("corrected", &accepted),
            finish_call("corrected", &accepted, false),
        ],
        0,
        false,
        |command| output_releasing_after_a_turn(command, &release),
    );
    let reply = run.reply(1);
    assert_eq!(reply["kind"], "Rejected", "{reply}");
    let feedback = reply["feedback"].as_str().unwrap();
    assert!(!feedback.is_empty());
    assert!(feedback.len() <= REJECTED_FEEDBACK_LIMIT);
    assert_eq!(run.reply(2)["kind"], "Valid");
    run.assert_committed(1);
}

#[test]
fn bridge_uses_private_files_and_removes_them_after_exit() {
    let run = Run::play(accepted_result_actions(), 0);
    run.assert_committed(1);
    let endpoint: PiResultEndpoint = serde_json::from_reader(
        File::open(run.launch.directory.join("result-endpoint.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(endpoint.extension_mode, 0o400);
    assert_eq!(endpoint.socket_mode, 0o600);
    assert_eq!(endpoint.alias_mode, 0o700);
    assert_eq!(endpoint.alias.parent(), Some(Path::new("/tmp")));
    assert!(
        endpoint
            .alias
            .file_name()
            .unwrap()
            .as_bytes()
            .starts_with(b".szp-")
    );
    assert!(endpoint.socket.as_os_str().as_bytes().len() < 100);
    for path in [
        endpoint.extension,
        endpoint.socket,
        endpoint.socket_file,
        endpoint.alias,
    ] {
        assert_eq!(
            fs::symlink_metadata(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound,
            "{}",
            path.display(),
        );
    }
}

struct ReplyObserver {
    _directory: tempfile::TempDir,
    address: PathBuf,
    connection: JoinHandle<UnixStream>,
}

impl ReplyObserver {
    fn new() -> Self {
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let address = directory.path().join("reply");
        let socket = UnixDatagram::bind(&address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let held = observed_connection_marker(&address);
        // macOS discards a passed socket whose sender closes it before the receiver
        // takes it, so hold the connection before the stand-in sends its request.
        let connection = thread::spawn(move || {
            let connection = receive_connection(&socket);
            File::create(held).unwrap();
            connection
        });
        Self {
            _directory: directory,
            address,
            connection,
        }
    }

    fn submission(&self, payload: String, framing: PiResultFraming) -> PiResultAction {
        PiResultAction::Request {
            payload,
            framing,
            reply: PiResultReply::Observe(self.address.clone()),
        }
    }

    fn read(self) -> Value {
        let mut connection = self.connection.join().unwrap();
        read_pi_result_reply(&mut connection, true)
    }
}

fn receive_connection(socket: &UnixDatagram) -> UnixStream {
    let mut byte = [0];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let message = recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::empty(),
    )
    .unwrap();
    assert_eq!(message.bytes, 1);
    let Some(RecvAncillaryMessage::ScmRights(mut fds)) = control.drain().next() else {
        panic!("stand-in did not share the result connection");
    };
    let connection = UnixStream::from(fds.next().unwrap());
    // macOS refuses socket options once the adapter has disconnected.
    connection
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    connection
}

#[track_caller]
fn assert_fatal_correlation(actions: Vec<PiResultAction>, request: Value, rejection: Option<&str>) {
    let mut script = if rejection.is_none() {
        schema_rejection_turn()
    } else {
        Vec::new()
    };
    script.extend(actions);
    let observer = ReplyObserver::new();
    script.push(observer.submission(request.to_string(), PiResultFraming::Complete));
    let run = Run::play(script, 1);
    assert_eq!(observer.read()["kind"], "Fatal");
    run.assert_failure(PROTOCOL_FAILURE);
    if let Some(reason) = rejection {
        run.assert_rejection(reason);
    } else {
        assert_eq!(run.reply(1)["kind"], "Rejected");
        run.assert_no_stream_rejection();
    }
}

fn schema_rejection_turn() -> Vec<PiResultAction> {
    // A reply proves the adapter consumed agent_start before a socket failure
    // that can be handled without checking the recorded tool events.
    let rejected = result_args(0);
    vec![
        start_call("preflight", &rejected),
        submit("preflight", &rejected),
        finish_call("preflight", &rejected, true),
    ]
}

#[test]
fn rejects_a_request_for_the_wrong_result_tool_name() {
    let arguments = result_args(1);
    assert_fatal_correlation(
        vec![start_call(CALL_ID, &arguments)],
        request(CALL_ID, "wrong-tool", &arguments),
        None,
    );
}

#[test]
fn rejects_a_request_for_an_unknown_call_id() {
    let arguments = result_args(1);
    assert_fatal_correlation(
        vec![start_call(CALL_ID, &arguments)],
        request("unknown-call", PI_RESULT_TOOL, &arguments),
        Some(CORRELATION_INVALID),
    );
}

#[test]
fn rejects_request_arguments_that_disagree_with_the_native_call() {
    assert_fatal_correlation(
        vec![start_call(CALL_ID, &result_args(1))],
        request(CALL_ID, PI_RESULT_TOOL, &result_args(2)),
        Some(CORRELATION_INVALID),
    );
}

#[test]
fn rejects_a_request_with_extra_arguments() {
    let arguments = result_args(1);
    let mut extra = arguments.clone();
    extra["other"] = json!(true);
    assert_fatal_correlation(
        vec![start_call(CALL_ID, &arguments)],
        request(CALL_ID, PI_RESULT_TOOL, &extra),
        None,
    );
}

#[test]
fn rejects_a_socket_request_from_a_blocked_sibling_result_call() {
    let arguments = result_args(1);
    assert_fatal_correlation(
        vec![start_blocked_call(&arguments)],
        request("blocked", PI_RESULT_TOOL, &arguments),
        Some(CORRELATION_INVALID),
    );
}

#[test]
fn rejects_a_new_result_request_while_a_blocked_call_is_unfinished() {
    let arguments = result_args(1);
    assert_fatal_correlation(
        vec![
            start_blocked_call(&arguments),
            start_call(CALL_ID, &arguments),
        ],
        request(CALL_ID, PI_RESULT_TOOL, &arguments),
        Some(CORRELATION_INVALID),
    );
}

#[test]
fn rejects_a_successful_native_end_for_a_blocked_result_call() {
    let run = Run::play(
        vec![
            start_blocked_call(&result_args(1)),
            PiResultAction::Events(vec![tool_end("blocked", false)]),
        ],
        1,
    );
    run.assert_failure(PROTOCOL_FAILURE);
    run.assert_rejection(CORRELATION_INVALID);
}

#[test]
fn rejects_malformed_native_result_starts_without_a_socket_request() {
    let arguments = result_args(1);
    let mut no_id = result_start(CALL_ID, &arguments);
    no_id.as_object_mut().unwrap().remove("toolCallId");
    let mut additive_field = result_start(CALL_ID, &arguments);
    additive_field["unexpected"] = json!(true);
    for malformed in [no_id, additive_field] {
        let run = Run::play(
            vec![PiResultAction::Events(vec![
                json!({
                    "type": "message_end",
                    "message": assistant(&[call(CALL_ID, PI_RESULT_TOOL, &arguments)]),
                }),
                malformed,
            ])],
            1,
        );
        run.assert_failure(PROTOCOL_FAILURE);
        run.assert_rejection(CORRELATION_INVALID);
    }
}

#[test]
fn malformed_socket_frames_return_fatal_and_fail_the_step() {
    let arguments = result_args(1);
    let valid = request(CALL_ID, PI_RESULT_TOOL, &arguments);
    let duplicate = format!(
        r#"{{"kind":"ValidatePiResultV1",{}"#,
        &valid.to_string()[1..]
    );
    let mut unknown_member = valid.clone();
    unknown_member["unexpected"] = json!(true);
    for (case, payload, framing) in [
        (
            "oversized",
            String::new(),
            PiResultFraming::DeclaredLength(FRAME_LIMIT + 1),
        ),
        ("malformed JSON", "{".to_owned(), PiResultFraming::Complete),
        ("duplicate keys", duplicate, PiResultFraming::Complete),
        (
            "unknown member",
            unknown_member.to_string(),
            PiResultFraming::Complete,
        ),
        (
            "trailing byte",
            valid.to_string(),
            PiResultFraming::TrailingByte,
        ),
        (
            "second frame",
            valid.to_string(),
            PiResultFraming::SecondFrame,
        ),
    ] {
        let observer = ReplyObserver::new();
        let mut actions = schema_rejection_turn();
        actions.extend([
            start_call(CALL_ID, &arguments),
            observer.submission(payload, framing),
        ]);
        let run = Run::play(actions, 1);
        assert_eq!(run.reply(1)["kind"], "Rejected", "{case}");
        assert_eq!(observer.read()["kind"], "Fatal", "{case}");
        run.assert_failure(PROTOCOL_FAILURE);
    }
}

#[test]
fn closing_the_client_after_reading_valid_still_commits() {
    let mut actions = accepted_result_actions();
    let PiResultAction::Request { reply, .. } = &mut actions[1] else {
        panic!("fixture did not contain a request");
    };
    *reply = PiResultReply::CloseAfterFrame;
    let run = Run::play(actions, 0);
    assert_eq!(run.reply(1)["kind"], "Valid");
    run.assert_committed(1);
}

#[test]
fn rejects_new_work_after_socket_acceptance() {
    for event in [
        json!({"type": "turn_start"}),
        json!({"type": "tool_execution_start", "toolCallId": "later", "toolName": "read", "args": {}}),
    ] {
        let mut actions = accepted_result_actions();
        actions[2] = PiResultAction::Events(vec![event]);
        let run = Run::play(actions, 1);
        assert_eq!(run.reply(1)["kind"], "Valid");
        run.assert_failure(PROTOCOL_FAILURE);
        run.assert_rejection("event_after_result_acceptance");
    }
}

#[test]
fn rejects_terminal_arguments_that_disagree_with_the_accepted_value() {
    let mut actions = accepted_result_actions();
    let PiResultAction::Events(events) = &mut actions[2] else {
        panic!("fixture did not contain terminal events");
    };
    let agent_end = events
        .iter_mut()
        .find(|event| event["type"] == "agent_end")
        .unwrap();
    agent_end["messages"][0]["content"][0]["arguments"] = result_args(2);
    let run = Run::play(actions, 1);
    assert_eq!(run.reply(1)["kind"], "Valid");
    run.assert_failure(PROTOCOL_FAILURE);
    run.assert_rejection(CORRELATION_INVALID);
}

#[test]
fn duration_must_be_numeric_on_the_correlated_native_end() {
    for (duration, exit) in [(json!(1.25), 0), (json!("invalid"), 1)] {
        let mut actions = accepted_result_actions();
        let PiResultAction::Events(events) = &mut actions[2] else {
            panic!("fixture did not contain terminal events");
        };
        events[0]["durationMs"] = duration;
        let run = Run::play(actions, exit);
        assert_eq!(run.reply(1)["kind"], "Valid");
        if exit == 0 {
            run.assert_committed(1);
        } else {
            run.assert_failure(PROTOCOL_FAILURE);
            run.assert_rejection(CORRELATION_INVALID);
        }
    }
}

#[test]
fn result_correlation_treats_equal_integer_and_decimal_arguments_as_equal() {
    let native = result_args(42.0);
    let submitted = result_args(42);
    let run = Run::play(
        vec![
            start_call(CALL_ID, &native),
            submit(CALL_ID, &submitted),
            finish_call(CALL_ID, &native, false),
        ],
        0,
    );
    assert_eq!(run.reply(1)["kind"], "Valid");
    run.assert_committed(42);
}

#[test]
fn ordinary_call_reusing_the_result_call_id_does_not_claim_it() {
    let mut actions = accepted_result_actions();
    let ordinary = assistant(&[call(CALL_ID, "inspect", &json!({"path": "old"}))]);
    actions.insert(
        0,
        PiResultAction::Events(vec![json!({
            "type": "message_end", "message": ordinary,
        })]),
    );
    let run = Run::play(actions, 0);
    assert_eq!(run.reply(1)["kind"], "Valid");
    run.assert_committed(1);
}

#[test]
fn nested_tools_and_response_frames_cannot_settle_an_accepted_result() {
    for complete in [true, false] {
        let mut actions = accepted_result_actions();
        if !complete {
            actions.pop();
        }
        actions.insert(0, PiResultAction::Events(vec![
            json!({
                "type": "tool_execution_start", "toolCallId": "nested", "toolName": "read",
                "parentToolCallId": "parent", "args": {"path": "input.txt"},
            }),
            json!({
                "type": "tool_execution_end", "toolCallId": "nested", "toolName": "read",
                "parentToolCallId": "parent", "isError": false, "result": {"terminate": true, "content": []},
            }),
        ]));
        actions.insert(
            3,
            PiResultAction::Events(vec![json!({
                "type": "response", "command": "prompt", "success": true,
                "data": {"disposition": "started"},
            })]),
        );
        let run = Run::play_in_format(actions, i32::from(!complete), true);
        assert_eq!(run.reply(1)["kind"], "Valid");
        run.assert_harness_event("tool_execution_start");
        run.assert_harness_event("tool_execution_end");
        run.assert_harness_event("response");
        if complete {
            run.assert_committed(1);
        } else {
            run.assert_failure(PROTOCOL_FAILURE);
        }
    }
}

#[test]
fn bridge_shutdown_failure_does_not_discard_the_result() {
    let mut actions = accepted_result_actions();
    actions.insert(2, PiResultAction::ReplaceSocket);
    let run = Run::play(actions, 0);
    assert_eq!(run.reply(1)["kind"], "Valid");
    run.assert_committed(1);
    let stderr = run.result["steps"][0]["invocations"][0]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["kind"] == "agent_harness_stderr")
        .unwrap();
    let reference = stderr["reference"].as_str().unwrap();
    let stderr = fs::read_to_string(run.destination.join(reference)).unwrap();
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("bridge shutdown:")),
        "{stderr:?}"
    );
}

#[test]
fn unfinished_socket_frame_fails_at_the_receive_deadline() {
    let observer = ReplyObserver::new();
    let mut actions = pending_result_actions();
    let PiResultAction::Request { reply, .. } = &mut actions[1] else {
        panic!("fixture did not contain a request");
    };
    *reply = PiResultReply::Observe(observer.address.clone());
    let started = monotonic_now();
    let run = Run::play(actions, 1);
    let elapsed = monotonic_now().duration_since(started);
    assert!(elapsed >= Duration::from_secs(60), "{elapsed:?}");
    assert_eq!(observer.read()["kind"], "Fatal");
    run.assert_failure(PROTOCOL_FAILURE);
    run.assert_no_stream_rejection();
}
