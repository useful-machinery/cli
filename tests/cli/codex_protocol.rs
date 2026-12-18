use std::fs;
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::Duration;

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde_json::{Value, json};
use useful_test_support::watchdog::host_scaled_duration;

use crate::CandidateCommand as _;
use crate::codex_harness::{
    CodexFrame, CodexProtocol, CodexScript, CodexStandIn, LEAD_THREAD, TURN_ID, client_frames,
    lead_thread_id,
};
use crate::harness::{RecordedLaunch, activity_observations, assert_exit, only_recorded_launch};
use crate::workflow_run::{
    RunBundle, no_value_codex_agent_source, response_codex_agent_source, result_json,
};
use crate::{monotonic_now, sleep};

const ATTEMPT: &str = "attempts/000001";
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const FRAME_LIMIT: usize = 16 * 1024 * 1024;
const DIAGNOSTIC_LIMIT: usize = 64 * 1024;
const CHILD: &str = "018f7f1e-7b5a-7d13-8f19-2b6a4c8d0e13";
const DONE: &str = "lead response";
const PRIVATE: &str = "private-provider-message-sentinel";
const SYSTEM: &str = "system instructions";
const APPROVAL: &str = "item/commandExecution/requestApproval";

struct Replay {
    _bundle: RunBundle,
    _stand_in: CodexStandIn,
    output: Output,
    destination: PathBuf,
    result: Value,
    launch: RecordedLaunch,
}

impl Replay {
    fn run(script: CodexScript, system: &str) -> Self {
        Self::run_source(response_codex_agent_source(), script, system, false)
            .unwrap_or_else(|error| panic!("{error}"))
    }

    fn run_source(
        source: &str,
        script: CodexScript,
        system: &str,
        watchdog: bool,
    ) -> Result<Self, String> {
        let stand_in = CodexStandIn::new(&script);
        let bundle = RunBundle::new(source);
        bundle.write_source("system.md", system);
        bundle.write_source("message.md", "prompt");
        fs::create_dir(bundle.initial_cwd().join(".codex")).unwrap();
        let destination = bundle.result("run");
        let mut command = stand_in.command(&bundle, &destination);
        let output = if watchdog {
            let mut child = command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_buffered()
                .unwrap();
            let bound = host_scaled_duration(Duration::from_secs(20));
            let deadline = monotonic_now() + bound;
            while child.try_wait().unwrap().is_none() {
                if monotonic_now() >= deadline {
                    child.kill().unwrap();
                    for launch in stand_in.launches() {
                        if !launch.directory.join("client-eof").exists() {
                            let _ = killpg(
                                Pid::from_raw(launch.process.process_group),
                                Signal::SIGKILL,
                            );
                        }
                    }
                    let output = child.wait_with_output().unwrap();
                    let state =
                        fs::read_to_string(destination.join("state.json")).unwrap_or_default();
                    return Err(format!(
                        "workflow did not finish within {bound:?}\nstate: {state}\nactivity: {}",
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                sleep(Duration::from_millis(10));
            }
            child.wait_with_output().unwrap()
        } else {
            command.candidate_output().unwrap()
        };
        assert!(
            destination
                .join(ATTEMPT)
                .join("result/result.json")
                .is_file(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        let result = result_json(&destination);
        let launch = only_recorded_launch(stand_in.launches());
        Ok(Self {
            _bundle: bundle,
            _stand_in: stand_in,
            output,
            destination,
            result,
            launch,
        })
    }

    fn protocol(protocol: CodexProtocol) -> Self {
        Self::run(
            CodexScript {
                protocol: Some(protocol),
                ..CodexScript::response()
            },
            SYSTEM,
        )
    }

    fn running(frames: impl IntoIterator<Item = CodexFrame>) -> Self {
        Self::protocol(running(frames))
    }

    fn activity(frames: impl IntoIterator<Item = CodexFrame>) -> Self {
        let run = Self::running(frames.into_iter().chain(completed_response(DONE)));
        run.assert_success(Some(DONE));
        run
    }

    fn observations(&self, kind: &str) -> Vec<&str> {
        activity_observations(&self.output.stderr, kind)
    }

    fn methods(&self) -> Vec<&str> {
        self.observations("harness_event")
            .into_iter()
            .map(|event| {
                event
                    .split_once('·')
                    .map_or("", |(_, method)| method.trim())
            })
            .collect()
    }

    fn diagnostics(&self, level: &str) -> Vec<&str> {
        self.observations("diagnostic")
            .into_iter()
            .filter_map(|payload| {
                let (actual, message) = payload.split_once('·')?;
                (actual.trim() == level).then_some(message.trim())
            })
            .collect()
    }

    #[track_caller]
    fn assert_milestone(&self, name: &str, count: usize) {
        let lifecycle = self.observations("lifecycle");
        assert_eq!(
            lifecycle.iter().filter(|&&event| event == name).count(),
            count,
            "{lifecycle:?}"
        );
    }

    fn diagnostic_directory(&self) -> PathBuf {
        let parent = self
            .destination
            .join(ATTEMPT)
            .join("diagnostics/codex-app-server-v1");
        let entries: Vec<_> = fs::read_dir(parent).unwrap().map(Result::unwrap).collect();
        let [entry]: [_; 1] = entries.try_into().unwrap();
        entry.path()
    }

    #[track_caller]
    fn assert_rejection(&self, expected: Option<(&str, &str)>) {
        let path = self.diagnostic_directory().join("protocol-rejection.json");
        if let Some((reason, stage)) = expected {
            let rejection: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert_eq!(rejection["detail"]["reason"], reason, "{rejection}");
            assert_eq!(rejection["detail"]["stage"], stage, "{rejection}");
        } else {
            assert!(!path.exists(), "unexpected {}", path.display());
        }
    }

    #[track_caller]
    fn assert_success(&self, response: Option<&str>) {
        assert_exit(&self.output, 0);
        let step = &self.result["steps"][0];
        assert_eq!(self.result["outcome"], "succeeded", "{}", self.result);
        assert_eq!(step["state"], "succeeded", "{step}");
        assert!(step["detail"].get("code").is_none(), "{step}");
        assert!(step["detail"].get("phase").is_none(), "{step}");
        assert!(step.get("diagnostic").is_none(), "{step}");
        let export = &self.result["exports"]["response"];
        if let Some(text) = response {
            assert_eq!(export["state"], "available", "{export}");
            let path = export["path"].as_str().unwrap();
            let bytes = fs::read(self.destination.join(ATTEMPT).join("result").join(path)).unwrap();
            assert!(
                bytes == text.as_bytes(),
                "export differs from expected {} bytes (got {})",
                text.len(),
                bytes.len()
            );
        } else {
            assert!(export.is_null(), "{export}");
        }
        self.assert_rejection(None);
        self.assert_milestone("harness_started", 1);
        self.assert_milestone("harness_completed", 1);
    }

    #[track_caller]
    fn assert_failure(&self, code: &str, phase: &str, diagnostic: Option<&Value>) {
        self.assert_failed_step(code, phase, diagnostic);
        assert_eq!(
            self.result["exports"]["response"],
            json!({"state": "unavailable", "reason": "source_failed"})
        );
    }

    #[track_caller]
    fn assert_failed_step(&self, code: &str, phase: &str, diagnostic: Option<&Value>) {
        assert_exit(&self.output, 1);
        assert_eq!(self.result["outcome"], "failed", "{}", self.result);
        self.assert_step_failure(code, phase, diagnostic);
    }

    /// A refused login or a reported limit fails the step during execution and leaves the
    /// run waiting for the credential.
    #[track_caller]
    fn assert_credential_wait(&self, reason: &str, diagnostic: Value) {
        assert_exit(&self.output, 0);
        assert_eq!(self.result["outcome"], "waiting", "{}", self.result);
        assert_eq!(self.result["credentialWaitStep"], "answer");
        let report: Value = serde_json::from_slice(&self.output.stdout).unwrap();
        let wait = &report["wait"];
        assert_eq!(wait["kind"], "credential", "{wait}");
        assert_eq!(
            wait["payload"]["credential"]["requirements"],
            json!([{
                "provider": "codex",
                "reason": reason,
                "repairers": ["host"],
                "met": false,
            }]),
            "{wait}"
        );
        self.assert_step_failure("harness_failed", "execution", Some(&diagnostic));
        self.assert_rejection(None);
    }

    #[track_caller]
    fn assert_step_failure(&self, code: &str, phase: &str, diagnostic: Option<&Value>) {
        let step = &self.result["steps"][0];
        assert_eq!(step["state"], "failed", "{step}");
        assert_eq!(step["detail"]["code"], code, "{step}");
        assert_eq!(step["detail"]["phase"], phase, "{step}");
        assert_eq!(step.get("diagnostic"), diagnostic, "{step}");
        self.assert_milestone("harness_started", usize::from(phase == "execution"));
    }

    #[track_caller]
    fn assert_setup_rejection(&self, reason: &str, stage: &str) {
        self.assert_failure("harness_start_failed", "start", None);
        self.assert_rejection(Some((reason, stage)));
    }

    #[track_caller]
    fn assert_protocol_rejection(&self, reason: &str, stage: &str) {
        self.assert_failure("harness_protocol_failed", "execution", None);
        self.assert_rejection(Some((reason, stage)));
    }

    #[track_caller]
    fn assert_harness_failure(&self, phase: &str, diagnostic: Value) {
        self.assert_failure("harness_failed", phase, Some(&diagnostic));
        self.assert_rejection(None);
    }

    fn assert_provider_message_private(&self) {
        for path in [
            self.destination.join(ATTEMPT).join("result/result.json"),
            self.destination.join("local-run.json"),
            self.diagnostic_directory().join("metadata.json"),
        ] {
            assert!(
                !fs::read_to_string(&path).unwrap().contains(PRIVATE),
                "{}",
                path.display()
            );
        }
    }
}

fn running(frames: impl IntoIterator<Item = CodexFrame>) -> CodexProtocol {
    let mut protocol = CodexProtocol::default();
    protocol.turn.extend(frames);
    protocol
}

fn overridden(path: &str, value: Value) -> CodexFrame {
    CodexFrame::ReplyWith(vec![(path.to_owned(), value)])
}

fn notification(method: &str, params: Value) -> CodexFrame {
    json!({"method": method, "params": params}).into()
}

fn lead_notification(method: &str, mut params: Value) -> CodexFrame {
    params["threadId"] = json!(LEAD_THREAD);
    params["turnId"] = json!(TURN_ID);
    notification(method, params)
}

fn item(method: &str, item: Value) -> CodexFrame {
    lead_notification(method, json!({"item": item}))
}

fn message(id: &str, text: &str, phase: &str) -> CodexFrame {
    item(
        "item/completed",
        json!({"id": id, "type": "agentMessage", "text": text, "phase": phase}),
    )
}

fn asynchronous_final() -> CodexFrame {
    item(
        "item/completed",
        json!({"id": "async", "type": "agentMessage", "text": "async only", "phase": "final_answer", "delivery": "async"}),
    )
}

fn terminal(status: &str) -> CodexFrame {
    notification(
        "turn/completed",
        json!({"threadId": LEAD_THREAD, "turn": {"id": TURN_ID, "items": [], "status": status}}),
    )
}

fn terminal_with_error(status: &str, info: Value) -> CodexFrame {
    let mut frame = terminal(status);
    json_frame(&mut frame)["params"]["turn"]["error"] = provider_error(info);
    frame
}

fn completed_response(text: &str) -> [CodexFrame; 2] {
    [
        message("final", text, "final_answer"),
        terminal("completed"),
    ]
}

fn provider_error(info: Value) -> Value {
    json!({"message": PRIVATE, "codexErrorInfo": info})
}

fn native_error(info: Value, retry: bool) -> CodexFrame {
    lead_notification(
        "error",
        json!({"error": provider_error(info), "willRetry": retry}),
    )
}

fn warning(thread: &str, message: &str) -> CodexFrame {
    notification("warning", json!({"threadId": thread, "message": message}))
}

fn json_frame(frame: &mut CodexFrame) -> &mut Value {
    let CodexFrame::Json(value) = frame else {
        panic!("fixture frame is not a JSON document");
    };
    value
}

#[test]
fn sc_agentoutcome_6_a_finished_step_shows_what_its_builder_did_and_used() {
    // SC-AGENTOUTCOME-6
    const BUILDER_PROMPT: &str = "builder prompt sentinel";
    const BUILDER_RESPONSE: &str = "builder response sentinel";
    let run = Replay::activity([
        lead_notification(
            "item/agentMessage/delta",
            json!({"itemId": "lead", "delta": "partial lead response"}),
        ),
        item(
            "item/completed",
            json!({
                "id": "spawn",
                "type": "collabAgentToolCall",
                "prompt": BUILDER_PROMPT,
                "receiverThreadIds": [CHILD],
            }),
        ),
        lead_notification(
            "thread/tokenUsage/updated",
            json!({"tokenUsage": {"total": {
                "inputTokens": 12, "cachedInputTokens": 6, "outputTokens": 4,
                "reasoningOutputTokens": 2, "totalTokens": 16,
            }}}),
        ),
        notification(
            "thread/started",
            json!({"thread": {"id": CHILD, "parentThreadId": LEAD_THREAD, "agentNickname": "builder"}}),
        ),
        notification(
            "turn/started",
            json!({"threadId": CHILD, "turn": {"id": "builder-turn", "status": "inProgress"}}),
        ),
        notification(
            "item/completed",
            json!({"threadId": CHILD, "turnId": "builder-turn", "item": {
                "id": "builder-message", "type": "agentMessage", "text": BUILDER_RESPONSE,
            }}),
        ),
        notification(
            "thread/tokenUsage/updated",
            json!({"threadId": CHILD, "turnId": "builder-turn", "tokenUsage": {"total": {
                "inputTokens": 30, "cachedInputTokens": 10, "outputTokens": 8,
                "reasoningOutputTokens": 4, "totalTokens": 38,
            }}}),
        ),
        notification(
            "turn/completed",
            json!({"threadId": CHILD, "turn": {"id": "builder-turn", "status": "completed"}}),
        ),
    ]);

    let session = run.diagnostic_directory().join("session");
    let summary: Value =
        serde_json::from_slice(&fs::read(session.join("conversations.json")).unwrap()).unwrap();
    let [lead, child] = summary["conversations"].as_array().unwrap().as_slice() else {
        panic!("expected two conversations: {summary}");
    };
    let lead_id = lead_thread_id(run.launch.process.pid);
    assert_eq!(lead["threadId"], lead_id);
    assert_eq!(lead["lead"], true);
    assert_eq!(lead["tokenUsage"]["total"]["cachedInputTokens"], 6);
    assert_eq!(child["threadId"], CHILD);
    assert_eq!(child["lead"], false);
    assert_eq!(child["parentThreadId"], lead_id);
    assert_eq!(child["agentNickname"], "builder");
    assert_eq!(child["tokenUsage"]["total"]["cachedInputTokens"], 10);

    let stream = fs::read_to_string(session.join("stream.jsonl")).unwrap();
    let entries: Vec<Value> = stream
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(entries.iter().all(Value::is_object));
    let clients: Vec<_> = entries
        .iter()
        .filter(|entry| entry["from"] == "client")
        .map(|entry| &entry["frame"])
        .collect();
    let [thread_start, turn_start] = clients.as_slice() else {
        panic!("expected two requests: {clients:?}");
    };
    assert_eq!(thread_start["method"], "thread/start");
    assert_eq!(turn_start["method"], "turn/start");
    assert_eq!(turn_start["params"]["input"][0]["text"], "prompt");
    assert!(entries.iter().any(|entry| {
        entry["from"] == "server"
            && entry["frame"]["params"]["threadId"] == CHILD
            && entry["frame"]["params"]["item"]["text"] == BUILDER_RESPONSE
    }));
    assert!(entries.iter().any(|entry| {
        entry["from"] == "server" && entry["frame"]["params"]["item"]["prompt"] == BUILDER_PROMPT
    }));
    for entry in &entries {
        let frame = &entry["frame"];
        assert!(
            !frame["method"]
                .as_str()
                .is_some_and(|method| method.ends_with("delta"))
        );
        if entry["from"] == "server" && frame.get("method").is_none() {
            assert!(!matches!(frame["id"].as_u64(), Some(1 | 2)));
        }
    }
}

#[test]
fn unreadable_or_stale_initialization_fails_before_start() {
    for (frames, reason, stage) in [
        (
            vec![CodexFrame::Raw("not-json\n".to_owned()), CodexFrame::Exit],
            "frame_decode_failed",
            "initialize",
        ),
        (
            vec![CodexFrame::Bytes(vec![0xff, b'\n']), CodexFrame::Exit],
            "frame_decode_failed",
            "initialize",
        ),
        (
            vec![CodexFrame::Raw("{\"id\":1".to_owned()), CodexFrame::Exit],
            "partial_frame_at_end_of_stream",
            "initialize",
        ),
        (
            vec![overridden(
                "/result/codexHome",
                json!("/different-native-home"),
            )],
            "initialization_response_invalid",
            "initialize",
        ),
        (
            vec![CodexFrame::Reply, CodexFrame::Reply],
            "response_correlation_invalid",
            "config_read",
        ),
        (
            vec![overridden("/jsonrpc", json!("2.0"))],
            "json_rpc_envelope_unsupported",
            "initialize",
        ),
    ] {
        let run = Replay::protocol(CodexProtocol {
            initialize: frames,
            ..CodexProtocol::default()
        });
        run.assert_setup_rejection(reason, stage);
    }
}

#[test]
fn effective_configuration_and_instructions_are_checked_before_start() {
    let run = Replay::protocol(CodexProtocol {
        config: vec![overridden(
            "/result/config/sqlite_home",
            json!("/different-sqlite-home"),
        )],
        ..CodexProtocol::default()
    });
    run.assert_setup_rejection("configuration_response_invalid", "config_read");

    let run = Replay::protocol(CodexProtocol {
        thread: vec![CodexFrame::ReplyError(-32603)],
        ..CodexProtocol::default()
    });
    run.assert_setup_rejection("response_rejected", "thread_start");

    for (native, system) in [
        (String::new(), String::new()),
        ("n".repeat(FRAME_LIMIT - 4096), "s".repeat(8192)),
    ] {
        let run = Replay::run(
            CodexScript {
                developer_instructions: Some(native),
                ..CodexScript::response()
            },
            &system,
        );
        run.assert_setup_rejection("effective_instructions_invalid", "config_read");
    }
}

#[test]
fn thread_start_requires_a_fresh_root_with_the_admitted_configuration() {
    for (field, value, reason) in [
        (
            "/result/thread/projectId",
            json!("project"),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/forkedFromId",
            json!(CHILD),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/parentThreadId",
            json!(CHILD),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/path",
            json!("/previous-thread"),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/ephemeral",
            json!(false),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/turns",
            json!([{"id": "previous-turn"}]),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/id",
            json!(CHILD.to_uppercase()),
            "thread_correlation_invalid",
        ),
        (
            "/result/thread/id",
            json!("018f7f1e-7b5a-4d13-8f19-2b6a4c8d0e13"),
            "thread_correlation_invalid",
        ),
        (
            "/result/thread/cliVersion",
            json!("0.170.0"),
            "thread_start_response_invalid",
        ),
        (
            "/result/thread/cwd",
            json!("/different-project"),
            "thread_start_response_invalid",
        ),
        (
            "/result/cwd",
            json!("/different-project"),
            "thread_start_response_invalid",
        ),
        (
            "/result/model",
            json!("fixture/other"),
            "thread_start_response_invalid",
        ),
        (
            "/result/approvalPolicy",
            json!("never"),
            "thread_start_response_invalid",
        ),
        (
            "/result/approvalsReviewer",
            json!("user"),
            "thread_start_response_invalid",
        ),
        (
            "/result/approvalsReviewer",
            Value::Null,
            "thread_start_response_invalid",
        ),
        (
            "/result/sandbox/type",
            json!("dangerFullAccess"),
            "thread_start_response_invalid",
        ),
        (
            "/result/sandbox/type",
            json!("externalSandbox"),
            "thread_start_response_invalid",
        ),
        (
            "/result/sandbox/type",
            json!("readOnly"),
            "thread_start_response_invalid",
        ),
    ] {
        let run = Replay::protocol(CodexProtocol {
            thread: vec![overridden(field, value)],
            ..CodexProtocol::default()
        });
        run.assert_setup_rejection(reason, "thread_start");
    }

    let unknown_sandbox = "private-sandbox-type-sentinel";
    let run = Replay::protocol(CodexProtocol {
        thread: vec![overridden("/result/sandbox/type", json!(unknown_sandbox))],
        ..CodexProtocol::default()
    });
    run.assert_setup_rejection("thread_start_response_invalid", "thread_start");
    let rejection =
        fs::read_to_string(run.diagnostic_directory().join("protocol-rejection.json")).unwrap();
    assert!(!rejection.contains(unknown_sandbox), "{rejection}");

    let run = Replay::protocol(CodexProtocol {
        thread: vec![
            CodexFrame::ThreadStarted(Some(CHILD.to_owned())),
            CodexFrame::Reply,
        ],
        ..CodexProtocol::default()
    });
    run.assert_setup_rejection("thread_correlation_invalid", "thread_start");
}

#[test]
fn nullable_and_additive_thread_metadata_work_in_either_order() {
    for notification_first in [false, true] {
        let mut protocol = running(completed_response(DONE));
        protocol.thread[0] = CodexFrame::ReplyWith(vec![
            (
                "/result/thread/additive".to_owned(),
                json!({"future": true}),
            ),
            ("/result/additive".to_owned(), json!("future")),
        ]);
        if notification_first {
            protocol.thread.swap(0, 1);
        }
        let run = Replay::protocol(protocol);
        run.assert_success(Some(DONE));
        run.assert_milestone("session_established", 1);
        assert!(run.methods().is_empty());
    }
}

#[test]
fn start_acknowledgement_accepts_early_turn_frames_in_order() {
    for held in [false, true] {
        let mut protocol = running(completed_response(DONE));
        protocol.turn.swap(0, 1);
        if held {
            protocol
                .turn
                .insert(1, message("earlier", "earlier final", "final_answer"));
            let answer = protocol.turn.remove(2);
            protocol.turn.push(answer);
        }
        let run = Replay::protocol(protocol);
        run.assert_success(Some(DONE));
        let observed: Vec<_> = run
            .observations("lifecycle")
            .into_iter()
            .filter(|name| {
                matches!(
                    *name,
                    "harness_started" | "turn_started" | "message_completed" | "turn_completed"
                )
            })
            .collect();
        let mut expected = vec![
            "harness_started",
            "turn_started",
            "message_completed",
            "turn_completed",
        ];
        if held {
            expected.insert(3, "message_completed");
        }
        assert_eq!(observed, expected);
    }
}

#[test]
fn start_acknowledgement_refuses_mismatch_missing_answer_and_early_completion() {
    let started = || CodexFrame::TurnStarted;
    for (turn, reason, stage) in [
        (
            vec![
                started(),
                overridden("/result/turn/id", json!("other-turn")),
            ],
            "turn_correlation_invalid",
            "turn_start",
        ),
        (
            vec![CodexFrame::Reply, terminal("completed")],
            "turn_completion_invalid",
            "start_acknowledgement",
        ),
        (
            vec![started(), CodexFrame::Exit],
            "terminal_invariant_invalid",
            "turn_start",
        ),
        (
            vec![
                started(),
                notification("future/held", json!({"data": "x".repeat(FRAME_LIMIT / 2)})),
                notification("future/held", json!({"data": "y".repeat(FRAME_LIMIT / 2)})),
                CodexFrame::Exit,
            ],
            "notification_transition_invalid",
            "turn_start",
        ),
    ] {
        let run = Replay::protocol(CodexProtocol {
            turn,
            ..CodexProtocol::default()
        });
        run.assert_setup_rejection(reason, stage);
    }
}

#[test]
fn warning_before_thread_reply_is_warning_activity_even_for_another_thread() {
    let mut protocol = running(completed_response(DONE));
    protocol
        .thread
        .insert(0, warning(CHILD, "early fixture warning"));
    let run = Replay::protocol(protocol);
    run.assert_success(Some(DONE));
    assert_eq!(run.diagnostics("warning").len(), 1);
    assert!(run.methods().is_empty());
}

#[test]
fn streamed_final_overrides_commentary_and_terminal_items() {
    let mut finished = terminal("completed");
    json_frame(&mut finished)["params"]["turn"]["items"] = json!([
        {"id": "summary", "type": "agentMessage", "text": "different", "phase": "final_answer"}
    ]);
    let run = Replay::running([
        message("commentary", "commentary", "commentary"),
        message("final", "12345", "final_answer"),
        finished,
    ]);
    run.assert_success(Some("12345"));
    run.assert_milestone("message_completed", 2);
}

fn streams_without_a_settled_response() -> [(&'static str, Vec<CodexFrame>, usize, usize); 6] {
    [
        (
            "partial response",
            vec![message("partial", "partial", "partial_answer")],
            1,
            0,
        ),
        (
            "delta only",
            vec![lead_notification(
                "item/agentMessage/delta",
                json!({"itemId": "delta", "delta": "provisional"}),
            )],
            0,
            1,
        ),
        (
            "empty final",
            vec![message("final", "", "final_answer")],
            1,
            0,
        ),
        ("async final", vec![asynchronous_final()], 1, 0),
        (
            "ordinary final followed by async final",
            vec![message("final", DONE, "final_answer"), asynchronous_final()],
            2,
            0,
        ),
        ("no message", vec![], 0, 0),
    ]
}

#[test]
fn completed_turn_without_a_requested_response_succeeds() {
    for (label, mut frames, completed, deltas) in streams_without_a_settled_response() {
        frames.push(terminal("completed"));
        let run = Replay::run_source(
            no_value_codex_agent_source(),
            CodexScript {
                protocol: Some(running(frames)),
                ..CodexScript::response()
            },
            SYSTEM,
            true,
        )
        .unwrap_or_else(|error| panic!("{label}: {error}"));
        run.assert_success(None);
        run.assert_milestone("message_completed", completed);
        assert_eq!(run.observations("assistant").len(), deltas, "{label}");
    }
}

#[test]
fn completed_turn_without_a_final_can_settle_a_declared_response_output() {
    let response_source = response_codex_agent_source();
    let ready = Replay::running([
        message("partial", "partial", "partial_answer"),
        message("final", DONE, "final_answer"),
        terminal("completed"),
    ]);
    ready.assert_success(Some(DONE));

    let mut failures = Vec::new();
    for (declaration, source, expected_export) in [
        (
            "exported response",
            response_source,
            json!({"state": "unavailable", "reason": "source_failed"}),
        ),
        (
            "unexported response",
            response_source.split_once("exports:\n").unwrap().0,
            Value::Null,
        ),
    ] {
        for (label, mut frames, completed, deltas) in streams_without_a_settled_response() {
            frames.push(terminal("completed"));
            let run = match Replay::run_source(
                source,
                CodexScript {
                    protocol: Some(running(frames)),
                    ..CodexScript::response()
                },
                SYSTEM,
                true,
            ) {
                Ok(run) => run,
                Err(error) => {
                    failures.push(format!("{declaration}, {label}: {error}"));
                    continue;
                }
            };
            run.assert_failed_step("missing_response", "execution", None);
            assert_eq!(
                run.result["exports"]["response"], expected_export,
                "{declaration}, {label}"
            );
            assert!(
                !run.destination
                    .join(ATTEMPT)
                    .join("result/exports/0001")
                    .exists()
            );
            let state: Value =
                serde_json::from_slice(&fs::read(run.destination.join("state.json")).unwrap())
                    .unwrap();
            let step = &state["attempts"][0]["progress"]["steps"][0];
            assert_eq!(step["state"], "failed", "{step}");
            assert_eq!(step["outputs"], json!([]), "{step}");
            run.assert_rejection(None);
            run.assert_milestone("harness_completed", 1);
            run.assert_milestone("message_completed", completed);
            assert_eq!(run.observations("assistant").len(), deltas, "{label}");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn response_bytes_have_an_inclusive_eight_mib_limit() {
    let exact = "x".repeat(RESPONSE_LIMIT);
    Replay::running(completed_response(&exact)).assert_success(Some(&exact));
    let oversized = "x".repeat(RESPONSE_LIMIT + 1);
    let run = Replay::running([message("final", &oversized, "final_answer")]);
    run.assert_failure("captured_value_too_large", "execution", None);
    run.assert_rejection(None);
    run.assert_milestone("message_completed", 0);
}

#[test]
fn native_terminal_failure_and_nonzero_exit_discard_provisional_response() {
    for (status, failure) in [("failed", "model_error"), ("interrupted", "model_aborted")] {
        let run = Replay::running([message("final", DONE, "final_answer"), terminal(status)]);
        run.assert_harness_failure("execution", json!({"harnessFailure": failure}));
        run.assert_milestone("message_completed", 1);
        run.assert_milestone("turn_completed", 1);
    }
    let run = Replay::running([
        message("final", DONE, "final_answer"),
        terminal_with_error("completed", json!("other")),
    ]);
    run.assert_protocol_rejection("turn_completion_invalid", "running");
    run.assert_milestone("turn_completed", 0);

    let run = Replay::run(
        CodexScript {
            exit_code: 7,
            ..CodexScript::response()
        },
        SYSTEM,
    );
    run.assert_harness_failure("execution", json!({"harnessFailure":"unsuccessful_exit"}));
    run.assert_milestone("turn_completed", 1);
}

#[test]
fn child_thread_events_and_approval_cannot_decide_the_lead_response() {
    let child_turn = "builder-turn";
    let run = Replay::activity([
        notification("thread/started", json!({"thread": {"id": CHILD}})),
        notification(
            "turn/started",
            json!({"threadId": CHILD, "turn": {"id": child_turn}}),
        ),
        notification(
            "item/completed",
            json!({"threadId": CHILD, "turnId": child_turn,
            "item": {"id": "child-result", "type": "agentMessage", "text": "child response", "phase": "final_answer"}}),
        ),
        notification(
            "error",
            json!({"threadId": CHILD, "turnId": child_turn,
            "willRetry": false, "error": {"message": "child failed", "codexErrorInfo": "unauthorized"}}),
        ),
        notification(
            "turn/completed",
            json!({"threadId": CHILD,
            "turn": {"id": child_turn, "status": "failed"}}),
        ),
        notification(
            "thread/status/changed",
            json!({"threadId": CHILD, "status": {"type": "active"}}),
        ),
        item(
            "item/started",
            json!({"id": "subagent", "type": "subAgentActivity"}),
        ),
        item(
            "item/completed",
            json!({"id": "subagent", "type": "subAgentActivity"}),
        ),
        request(
            json!("child-approval"),
            APPROVAL,
            json!({"threadId": CHILD, "turnId": child_turn}),
        ),
        CodexFrame::ReadAnswers(1),
    ]);
    assert_eq!(
        run.methods(),
        [
            "thread/started",
            "turn/started",
            "item/completed",
            "error",
            "turn/completed",
            "thread/status/changed",
            "item/started",
            APPROVAL
        ],
    );
    assert!(run.diagnostics("error").is_empty());
    assert_eq!(
        answers(&run),
        [json!({"id": "child-approval", "result": {"decision": "decline"}})],
    );
}

#[test]
fn a_child_threads_final_message_never_supplies_the_response() {
    let child_final = || {
        [
            notification("thread/started", json!({"thread": {"id": CHILD}})),
            notification(
                "turn/started",
                json!({"threadId": CHILD, "turn": {"id": "builder-turn"}}),
            ),
            notification(
                "item/completed",
                json!({"threadId": CHILD, "turnId": "builder-turn",
                "item": {"id": "child-result", "type": "agentMessage", "text": "child response", "phase": "final_answer"}}),
            ),
        ]
    };

    let run = Replay::running(
        [message("final", DONE, "final_answer")]
            .into_iter()
            .chain(child_final())
            .chain([terminal("completed")]),
    );
    run.assert_success(Some(DONE));

    let run = Replay::running(child_final().into_iter().chain([terminal("completed")]));
    run.assert_failure("missing_response", "execution", None);
    run.assert_rejection(None);
}

fn diagnostic(class: &str, failure: &str, status: Option<u16>) -> Value {
    let mut fields = json!({"harnessError": class, "harnessFailure": failure});
    if let Some(status) = status {
        fields["httpStatus"] = json!(status);
    }
    fields
}

#[test]
fn codex_error_info_maps_to_closed_diagnostics_without_provider_text() {
    let simple = [
        ("contextWindowExceeded", "context_window_exceeded"),
        ("sessionBudgetExceeded", "other"),
        ("usageLimitExceeded", "usage_limit_exceeded"),
        ("rateLimitExceeded", "rate_limited"),
        ("flexUnavailable", "other"),
        ("serverOverloaded", "overloaded"),
        ("modelNotFound", "bad_request"),
        ("policyCapacityUnavailable", "other"),
        ("cyberPolicy", "other"),
        ("bioPolicy", "other"),
        ("misalignmentPolicyViolation", "other"),
        ("inferenceHookDenied", "other"),
        ("tooManyDenials", "other"),
        ("internalServerError", "server_error"),
        ("unauthorized", "unauthorized"),
        ("badRequest", "bad_request"),
        ("threadRollbackFailed", "other"),
        ("sandboxError", "sandbox_error"),
        ("other", "other"),
    ]
    .into_iter()
    .map(|(info, class)| (json!(info), class, "model_error", None));
    let structured = [
        (
            json!({"httpConnectionFailed": {"httpStatusCode": 502}}),
            "other",
            "model_error",
            Some(502),
        ),
        (
            json!({"responseStreamConnectionFailed": {"httpStatusCode": 504}}),
            "other",
            "model_error",
            Some(504),
        ),
        (
            json!({"responseStreamDisconnected": {"httpStatusCode": 503}}),
            "stream_disconnected",
            "model_output_truncated",
            Some(503),
        ),
        (
            json!({"responseTooManyFailedAttempts": {"httpStatusCode": 500}}),
            "other",
            "model_error",
            Some(500),
        ),
        (
            json!({"activeTurnNotSteerable": {"turnKind": "review"}}),
            "other",
            "model_error",
            None,
        ),
        (
            json!({"activeTurnNotSteerable": {"turnKind": "compact"}}),
            "other",
            "model_error",
            None,
        ),
    ];
    for (info, class, failure, status) in simple.chain(structured) {
        let run = Replay::running([
            native_error(info.clone(), false),
            terminal_with_error("failed", info),
        ]);
        let diagnostic = diagnostic(class, failure, status);
        match class {
            "unauthorized" => run.assert_credential_wait("refused", diagnostic),
            "usage_limit_exceeded" => run.assert_credential_wait("exhausted", diagnostic),
            _ => run.assert_harness_failure("execution", diagnostic),
        }
        assert_eq!(run.diagnostics("error").len(), 2);
        run.assert_provider_message_private();
    }
}

#[test]
fn retry_exhaustion_keeps_stream_truncation_and_terminal_http_status() {
    let run = Replay::running([
        native_error(
            json!({"responseStreamDisconnected": {"httpStatusCode": 503}}),
            true,
        ),
        terminal_with_error(
            "failed",
            json!({"responseTooManyFailedAttempts": {"httpStatusCode": 500}}),
        ),
    ]);
    run.assert_harness_failure(
        "execution",
        diagnostic("other", "model_output_truncated", Some(500)),
    );
    run.assert_milestone("retry_started", 1);
    run.assert_milestone("retry_completed", 1);
    assert_eq!(run.diagnostics("error").len(), 2);
    run.assert_provider_message_private();
}

#[test]
fn early_failure_and_denial_interruption_keep_their_classification() {
    let run = Replay::protocol(CodexProtocol {
        turn: vec![
            CodexFrame::Reply,
            native_error(json!("unauthorized"), false),
            terminal_with_error("failed", json!("unauthorized")),
        ],
        ..CodexProtocol::default()
    });
    run.assert_harness_failure("start", diagnostic("unauthorized", "model_error", None));
    assert_eq!(run.diagnostics("error").len(), 2);
    run.assert_provider_message_private();

    let run = Replay::running([terminal_with_error("interrupted", json!("tooManyDenials"))]);
    run.assert_harness_failure("execution", diagnostic("other", "model_error", None));
    assert_eq!(run.diagnostics("error").len(), 1);
    run.assert_provider_message_private();

    let run = Replay::running([
        warning(LEAD_THREAD, &"w".repeat(DIAGNOSTIC_LIMIT)),
        native_error(json!("unauthorized"), false),
        terminal_with_error("failed", json!("unauthorized")),
    ]);
    run.assert_credential_wait("refused", diagnostic("unauthorized", "model_error", None));
    assert_eq!(run.diagnostics("warning").len(), 1);
    assert!(run.diagnostics("error").is_empty());
    run.assert_provider_message_private();
}

#[test]
fn contradictory_native_and_terminal_reports_fail_the_protocol() {
    for (info, terminal, reason) in [
        (
            json!("unauthorized"),
            terminal_with_error("failed", json!("badRequest")),
            "native_error_invalid",
        ),
        (
            json!({"activeTurnNotSteerable": {"turnKind": "review"}}),
            terminal_with_error(
                "failed",
                json!({"activeTurnNotSteerable": {"turnKind": "compact"}}),
            ),
            "native_error_invalid",
        ),
        (
            json!("unauthorized"),
            terminal_with_error("failed", json!({"responseTooManyFailedAttempts": {}})),
            "native_error_invalid",
        ),
        (
            json!("unauthorized"),
            terminal("completed"),
            "turn_completion_invalid",
        ),
    ] {
        let run = Replay::running([native_error(info, false), terminal]);
        run.assert_protocol_rejection(reason, "running");
        assert_eq!(run.diagnostics("error").len(), 1);
        run.assert_milestone("turn_completed", 0);
        run.assert_provider_message_private();
        assert!(
            !fs::read_to_string(run.diagnostic_directory().join("protocol-rejection.json"))
                .unwrap()
                .contains(PRIVATE)
        );
    }
}

#[test]
fn native_retry_recovers_in_one_invocation() {
    let run = Replay::activity([native_error(json!("flexUnavailable"), true)]);
    run.assert_milestone("retry_started", 1);
    run.assert_milestone("retry_completed", 1);
    assert_eq!(run.diagnostics("error").len(), 1);
    assert_eq!(
        client_frames(&run.launch)
            .iter()
            .filter(|frame| frame["method"] == "turn/start")
            .count(),
        1,
    );
}

fn request(id: Value, method: &str, params: Value) -> CodexFrame {
    json!({"id": id, "method": method, "params": params}).into()
}

fn answers(run: &Replay) -> Vec<Value> {
    client_frames(&run.launch)
        .into_iter()
        .filter(|frame| frame.get("method").is_none())
        .collect()
}

#[test]
fn server_requests_get_only_the_unattended_answers_until_the_terminal() {
    let params = json!({"threadId": LEAD_THREAD, "turnId": TURN_ID, "itemId": "command"});
    let run = Replay::running([
        request(json!("command"), APPROVAL, params.clone()),
        request(
            json!("file"),
            "item/fileChange/requestApproval",
            params.clone(),
        ),
        request(
            json!("permissions"),
            "item/permissions/requestApproval",
            params.clone(),
        ),
        request(
            json!("question"),
            "item/tool/requestUserInput",
            params.clone(),
        ),
        request(
            json!("mcp"),
            "mcpServer/elicitation/request",
            params.clone(),
        ),
        request(
            json!("mcp-null"),
            "mcpServer/elicitation/request",
            json!({"threadId": LEAD_THREAD, "turnId": null}),
        ),
        request(json!(47), "future/serverRequest", params.clone()),
        CodexFrame::ReadAnswers(7),
        message("final", DONE, "final_answer"),
        terminal("completed"),
        request(json!("late"), APPROVAL, params),
    ]);
    run.assert_success(Some(DONE));
    let mut replies = answers(&run);
    let unknown = replies.pop().unwrap();
    assert_eq!(unknown["id"], 47);
    assert_eq!(unknown["error"]["code"], -32601);
    assert!(unknown.get("result").is_none());
    assert_eq!(
        replies,
        [
            json!({"id": "command", "result": {"decision": "decline"}}),
            json!({"id": "file", "result": {"decision": "decline"}}),
            json!({"id": "permissions", "result": {"permissions": {}}}),
            json!({"id": "question", "result": {"answers": {}}}),
            json!({"id": "mcp", "result": {"action": "decline"}}),
            json!({"id": "mcp-null", "result": {"action": "decline"}}),
        ],
    );
    assert_eq!(
        run.methods(),
        [
            APPROVAL,
            "item/fileChange/requestApproval",
            "item/permissions/requestApproval",
            "item/tool/requestUserInput",
            "mcpServer/elicitation/request",
            "mcpServer/elicitation/request",
            "future/serverRequest",
            APPROVAL
        ],
    );
}

#[test]
fn unknown_methods_without_params_are_observed_and_refused() {
    let run = Replay::activity([
        json!({"method": "future/notification"}).into(),
        json!({"id": "future-request", "method": "future/request"}).into(),
        CodexFrame::ReadAnswers(1),
    ]);
    assert_eq!(run.methods(), ["future/notification", "future/request"]);
    let [answer]: [Value; 1] = answers(&run).try_into().unwrap();
    assert_eq!(answer["id"], "future-request");
    assert_eq!(answer["error"]["code"], -32601);
    assert!(answer.get("result").is_none());
}

#[test]
fn malformed_and_repeated_server_requests_fail_the_protocol() {
    let run = Replay::running([
        request(json!("repeated"), APPROVAL, json!({})),
        CodexFrame::ReadAnswers(1),
        request(json!("repeated"), APPROVAL, json!({})),
    ]);
    run.assert_protocol_rejection("server_request_repeated", "running");
    assert_eq!(run.methods(), [APPROVAL]);
    assert_eq!(answers(&run).len(), 1);

    let run = Replay::running([json!({"id": "missing-params", "method": APPROVAL}).into()]);
    run.assert_protocol_rejection("server_request_envelope_invalid", "running");
    assert!(run.methods().is_empty());
    assert!(answers(&run).is_empty());
}

#[test]
fn additive_notifications_leave_the_lead_response_unchanged() {
    let realtime = json!({"id": "realtime-item", "realtimeSessionId": "session-1",
        "type": "transcriptSegment", "role": "assistant", "text": "not a workflow response"});
    let frames = [
        (
            "project/changed",
            json!({"projectId": "project-1", "changeType": "created"}),
        ),
        (
            "project/changed",
            json!({"projectId": "project-1", "changeType": "renamed"}),
        ),
        (
            "autoApprovalReview/strictReviewRequired",
            json!({"threadId": LEAD_THREAD, "turnId": TURN_ID, "startedAtMs": 19, "futureField": true}),
        ),
        (
            "mcpServer/event/stream/notification",
            json!({"subscriptionId": "subscription-1",
            "notification": {"method": "notifications/progress", "params": {"progress": 1}}}),
        ),
        (
            "thread/prediction/updated",
            json!({"threadId": LEAD_THREAD, "sourceTurnId": TURN_ID,
            "result": {"type": "completed", "text": "prediction"}}),
        ),
        (
            "thread/readState/changed",
            json!({"threadId": LEAD_THREAD, "readState": {"revision": "rev-1", "firstUnread": null}}),
        ),
        (
            "thread/compacted",
            json!({"threadId": LEAD_THREAD, "turnId": TURN_ID}),
        ),
        (
            "model/rerouted",
            json!({"threadId": LEAD_THREAD, "turnId": TURN_ID, "fromModel": "selected", "toModel": "future", "reason": "fixture"}),
        ),
        (
            "item/mcpToolCall/progress",
            json!({"threadId": LEAD_THREAD, "turnId": TURN_ID, "itemId": "mcp-item", "message": "native progress"}),
        ),
        (
            "thread/realtime/item/started",
            json!({"threadId": LEAD_THREAD, "item": realtime}),
        ),
        (
            "thread/realtime/item/transcript/delta",
            json!({"threadId": LEAD_THREAD,
            "itemId": "realtime-item", "delta": "provisional"}),
        ),
        (
            "thread/realtime/item/completed",
            json!({"threadId": LEAD_THREAD, "item": {
                "id": "realtime-item", "realtimeSessionId": "session-2", "type": "transcriptSegment", "role": "assistant"
            }}),
        ),
        (
            "modelProvider/authRecoveryStarted",
            json!({"threadId": LEAD_THREAD, "turnId": TURN_ID, "provider": "native-provider", "message": "recovering"}),
        ),
        (
            "modelProvider/authRecoveryCompleted",
            json!({"threadId": LEAD_THREAD, "turnId": TURN_ID, "provider": "native-provider", "message": "recovered"}),
        ),
        ("warning", json!({"threadId": LEAD_THREAD, "message": 3})),
        ("configWarning", json!({"summary": true})),
        (
            "mcpServer/startupStatus/updated",
            json!({"threadId": LEAD_THREAD, "name": 7, "status": "ready"}),
        ),
    ];
    let mut methods: Vec<_> = frames.iter().map(|(method, _)| *method).collect();
    methods.dedup();
    let run = Replay::activity(
        frames
            .into_iter()
            .map(|(method, params)| notification(method, params)),
    );
    assert_eq!(run.methods(), methods);
    // Thread start reports the started sandbox; no additive notification adds another.
    let diagnostics = run.observations("diagnostic");
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let information = run.diagnostics("information");
    let [started_sandbox] = information.as_slice() else {
        panic!("expected one informational sandbox diagnostic, got {diagnostics:?}");
    };
    for fragment in [
        "workspace-write",
        "networkAccess=false",
        "writableRoots=0",
        "approvalsReviewer=auto_review",
    ] {
        assert!(started_sandbox.contains(fragment), "{started_sandbox}");
    }

    for (kind, status) in [
        ("commandExecution", "unsupported"),
        ("fileChange", "unsupported"),
        ("mcpToolCall", "unsupported"),
        ("mcpToolCall", "declined"),
    ] {
        let run = Replay::activity([
            item(
                "item/started",
                json!({"id": "tool", "type": kind, "status": "inProgress"}),
            ),
            item(
                "item/completed",
                json!({"id": "tool", "type": kind, "status": status, "aggregatedOutput": ""}),
            ),
        ]);
        assert_eq!(run.observations("tool_call").len(), 1);
        assert_eq!(run.methods(), ["item/completed"]);
    }
}

#[test]
fn a_widened_thread_sandbox_warns_and_allows_the_turn() {
    let private_root = "/private/codex-writable-root";
    for (network_access, writable_roots) in [
        (true, &[][..]),
        (false, &[private_root][..]),
        (true, &[private_root][..]),
    ] {
        let mut protocol = running(completed_response(DONE));
        protocol.thread[0] = CodexFrame::ReplyWith(vec![
            (
                "/result/sandbox/networkAccess".to_owned(),
                json!(network_access),
            ),
            (
                "/result/sandbox/writableRoots".to_owned(),
                json!(writable_roots),
            ),
        ]);
        let run = Replay::protocol(protocol);
        run.assert_success(Some(DONE));
        let warnings = run.diagnostics("warning");
        let [started_sandbox] = warnings.as_slice() else {
            panic!("expected one sandbox warning, got {warnings:?}");
        };
        let network = format!("networkAccess={network_access}");
        let roots = format!("writableRoots={}", writable_roots.len());
        for fragment in [
            "workspace-write",
            "approvalsReviewer=auto_review",
            &network,
            &roots,
        ] {
            assert!(started_sandbox.contains(fragment), "{started_sandbox}");
        }
        assert!(!String::from_utf8_lossy(&run.output.stderr).contains(private_root));
    }
}

#[test]
fn progress_noise_reports_activity_without_deciding_the_turn() {
    let delta = json!({"itemId": "unannounced", "delta": "progress"});
    let command = || {
        item(
            "item/started",
            json!({"id": "open", "type": "commandExecution"}),
        )
    };
    let mut frames = vec![
        lead_notification("thread/tokenUsage/updated", json!({"tokenUsage": {}})),
        lead_notification("item/agentMessage/delta", delta.clone()),
        lead_notification("item/reasoning/textDelta", delta.clone()),
        notification(
            "item/agentMessage/delta",
            json!({"threadId": LEAD_THREAD,
            "turnId": "other-turn", "itemId": "unannounced", "delta": "unrelated"}),
        ),
        lead_notification(
            "hook/started",
            json!({"run": {"id": "unfinished", "eventName": "Stop"}}),
        ),
        command(),
        item(
            "item/completed",
            json!({"id": "orphan", "type": "commandExecution", "status": "completed"}),
        ),
        item(
            "item/completed",
            json!({"id": "surprise", "type": "commandExecution", "status": "future"}),
        ),
        command(),
        command(),
        lead_notification(
            "thread/realtime/item/completed",
            json!({"sessionId": "s", "itemId": "unseen"}),
        ),
    ];
    for omitted in ["/params/threadId", "/params/turnId", "/params/item/id"] {
        let mut frame = item(
            "item/completed",
            json!({"id": "partial", "type": "commandExecution", "status": "completed"}),
        );
        let (parent, field) = omitted.rsplit_once('/').unwrap();
        json_frame(&mut frame)
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field);
        frames.push(frame);
    }
    let run = Replay::activity(frames);
    assert_eq!(
        run.methods(),
        [
            "thread/tokenUsage/updated",
            "item/agentMessage/delta",
            "item/completed",
            "thread/realtime/item/completed"
        ]
    );
    assert_eq!(run.observations("assistant").len(), 1);
    assert_eq!(run.observations("reasoning").len(), 1);
    assert_eq!(run.observations("tool_call").len(), 5);
    assert_eq!(run.observations("tool_result").len(), 1);
}

#[test]
fn unknown_method_observations_deduplicate_and_share_an_overflow_slot() {
    let run =
        Replay::activity((0..70).map(|index| notification(&format!("future/{index}"), json!({}))));
    let methods = run.methods();
    assert_eq!(methods.len(), 65);
    for (position, method) in methods.into_iter().enumerate() {
        assert_eq!(method, format!("future/{position}"));
    }

    let run = Replay::activity([
        notification(&"m".repeat(65), json!({})),
        notification(&"n".repeat(65), json!({})),
        notification("future/repeated", json!({})),
        notification("future/repeated", json!({"different": true})),
    ]);
    assert_eq!(run.methods(), ["", "future/repeated"]);
}

#[test]
fn changing_the_leads_project_is_a_protocol_error() {
    let run = Replay::running([
        message("final", DONE, "final_answer"),
        lead_notification("thread/project/updated", json!({"projectId": "assigned"})),
    ]);
    run.assert_protocol_rejection("notification_transition_invalid", "running");
    assert!(run.methods().is_empty());
    run.assert_milestone("message_completed", 1);
}

#[test]
fn deciding_notifications_for_the_lead_require_correlated_typed_fields() {
    for (mut frame, field) in [
        (message("final", DONE, "final_answer"), "/params/turnId"),
        (native_error(json!("unauthorized"), false), "/params/turnId"),
        (terminal("completed"), "/params/turn/id"),
        (
            notification(
                "turn/started",
                json!({"threadId": LEAD_THREAD,
            "turn": {"id": TURN_ID, "status": "inProgress"}}),
            ),
            "/params/turn/id",
        ),
    ] {
        let frame = json_frame(&mut frame);
        for value in [Value::Null, json!("wrong-turn")] {
            let mut invalid = frame.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            let run = Replay::running([invalid.into()]);
            run.assert_protocol_rejection("turn_correlation_invalid", "running");
            assert!(run.methods().is_empty());
        }
    }
    for (field, value, reason) in [
        ("text", json!(7), "message_invalid"),
        ("phase", json!("future"), "message_invalid"),
        ("type", json!(7), "item_correlation_invalid"),
        ("id", json!(7), "item_correlation_invalid"),
    ] {
        let mut frame = message("final", DONE, "final_answer");
        json_frame(&mut frame)["params"]["item"][field] = value;
        let run = Replay::running([frame]);
        run.assert_protocol_rejection(reason, "running");
        run.assert_milestone("message_completed", 0);
        assert!(run.methods().is_empty());
    }
}

#[test]
fn server_request_identity_and_aggregate_correlation_bytes_are_bounded() {
    let run = Replay::running((0..260).flat_map(|index| {
        let id = format!("{}-{index:03}", "i".repeat(252));
        [
            request(json!(id), APPROVAL, json!({})),
            CodexFrame::ReadAnswers(1),
        ]
    }));
    run.assert_protocol_rejection("retained_correlation_limit_exceeded", "running");
    assert_eq!(run.methods().len(), 255);
    assert_eq!(answers(&run).len(), 255);

    let run = Replay::running([request(json!("i".repeat(257)), APPROVAL, json!({}))]);
    run.assert_protocol_rejection("identity_invalid", "running");
    assert!(run.methods().is_empty());
    assert!(answers(&run).is_empty());
}

#[test]
fn a_thousand_long_item_ids_do_not_exhaust_correlation_storage() {
    let frames = (0..1000).flat_map(|index| {
        let id = format!("{}-{index:03}", "c".repeat(252));
        [
            item(
                "item/started",
                json!({"id": id, "type": "agentMessage", "text": ""}),
            ),
            message(&id, "working", "commentary"),
        ]
    });
    let run = Replay::activity(frames);
    run.assert_milestone("message_started", 1000);
    run.assert_milestone("message_completed", 1001);
    assert!(run.methods().is_empty());
}

#[test]
fn frame_size_counts_bytes_before_the_newline() {
    let mut exact = json!({"method": "future/exact-frame", "params": {}}).to_string();
    exact.push_str(&" ".repeat(FRAME_LIMIT - exact.len()));
    let oversized = format!("{exact} ");
    exact.push('\n');
    let run = Replay::activity([CodexFrame::Raw(exact)]);
    assert_eq!(run.methods(), ["future/exact-frame"]);

    let run = Replay::running([CodexFrame::Raw(oversized), CodexFrame::Exit]);
    run.assert_protocol_rejection("frame_too_large", "running");
    assert!(run.methods().is_empty());
}

#[test]
fn guardian_review_is_warning_activity_and_does_not_settle_the_turn() {
    let decision = "Automatic approval review denied (risk: high, authorization: unknown): fixture";
    let run = Replay::activity([notification(
        "guardianWarning",
        json!({"threadId": LEAD_THREAD, "message": decision}),
    )]);
    assert_eq!(run.diagnostics("warning"), [decision]);
    assert!(run.methods().is_empty());
}

#[test]
fn warning_activity_escapes_controls_and_stops_at_the_diagnostic_budget() {
    let control_warning = "unsafe\u{1b}diagnostic";
    let filler = "f".repeat(15_000);
    let run = Replay::activity(
        [warning(LEAD_THREAD, control_warning)]
            .into_iter()
            .chain((0..4).map(|_| warning(LEAD_THREAD, &filler)))
            .chain([
                warning(LEAD_THREAD, &"w".repeat(DIAGNOSTIC_LIMIT + 128)),
                warning(LEAD_THREAD, "past the budget"),
            ]),
    );
    let warnings = run.diagnostics("warning");
    let [first, fillers @ .., retained] = warnings.as_slice() else {
        panic!("expected the escaped warning and the clipped warning")
    };
    assert_eq!(fillers, [filler.as_str(); 4]);
    assert!(first.contains(r"\u{1b}"));
    assert!(!first.contains('\u{1b}'));
    assert_eq!(
        warnings.iter().map(|message| message.len()).sum::<usize>(),
        DIAGNOSTIC_LIMIT
    );
    assert!(retained.bytes().all(|byte| byte == b'w'));
}

#[test]
fn post_terminal_turn_frames_are_activity_but_bad_wire_data_still_fails() {
    let run = Replay::running(completed_response(DONE).into_iter().chain([
        terminal("completed"),
        native_error(json!("unauthorized"), false),
        message("late", "late response", "final_answer"),
    ]));
    run.assert_success(Some(DONE));
    assert_eq!(run.methods(), ["turn/completed", "error", "item/completed"]);
    assert!(run.diagnostics("error").is_empty());
    run.assert_milestone("turn_completed", 1);
    run.assert_milestone("message_completed", 1);

    for (tail, reason) in [
        ("not-json\n", "frame_decode_failed"),
        ("{\"method\":", "partial_frame_at_end_of_stream"),
    ] {
        let run = Replay::running(
            completed_response(DONE)
                .into_iter()
                .chain([CodexFrame::Raw(tail.to_owned()), CodexFrame::Exit]),
        );
        run.assert_protocol_rejection(reason, "terminal");
        run.assert_milestone("turn_completed", 1);
    }

    let run = Replay::running([
        message("provisional", DONE, "final_answer"),
        CodexFrame::Exit,
    ]);
    run.assert_protocol_rejection("terminal_invariant_invalid", "running");
    run.assert_milestone("turn_completed", 0);
}

#[test]
fn codex_drains_stderr_past_the_retention_ceiling() {
    let stderr = b"fixture stderr\n\0\xff".repeat(300 * 1024);
    let total = u64::try_from(stderr.len()).unwrap();
    let run = Replay::run(
        CodexScript {
            stderr,
            ..CodexScript::response()
        },
        SYSTEM,
    );
    run.assert_success(Some("codex response"));
    let retention = run.result["commandOutputPolicy"]["maximumRetainedBytesPerStream"]
        .as_u64()
        .unwrap();
    assert_eq!(retention, 4 * 1024 * 1024);
    assert!(total > retention);
    let diagnostics = run.result["steps"][0]["invocations"][0]["diagnostics"]
        .as_array()
        .unwrap();
    let stderr = diagnostics
        .iter()
        .find(|entry| entry["kind"] == "agent_harness_stderr")
        .unwrap();
    assert_eq!(stderr["stream"]["fullyDrained"], true);
    assert_eq!(stderr["stream"]["truncated"], true);
    assert_eq!(stderr["stream"]["retainedBytes"], retention);
    assert_eq!(stderr["stream"]["discardedBytes"], total - retention);
    let reference = stderr["reference"].as_str().unwrap();
    assert!(reference.ends_with("/stderr.bin"), "{reference}");
    let bytes = fs::read(run.destination.join(reference)).unwrap();
    assert_eq!(u64::try_from(bytes.len()).unwrap(), retention);
    assert!(
        bytes.iter().copied().eq(b"fixture stderr\n\0\xff"
            .iter()
            .copied()
            .cycle()
            .take(bytes.len()))
    );
}
