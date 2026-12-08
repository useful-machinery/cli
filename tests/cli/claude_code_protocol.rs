use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Output;

use serde_json::{Value, json};

use crate::CandidateCommand as _;
use crate::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use crate::harness::activity_observations;
use crate::workflow_run::{
    RunBundle, response_claude_code_agent_source, result_claude_code_agent_source, result_json,
};

const ATTEMPT: &str = "attempts/000001";
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const FRAME_LIMIT: usize = 16 * 1024 * 1024;
const RESPONSE_FIXTURE: &str =
    include_str!("../fixtures/claude-code-stream-json-v1/response-duplicates-and-subagent.jsonl");
const COMPACTION_FIXTURE: &str =
    include_str!("../fixtures/claude-code-stream-json-v1/compaction-completion.jsonl");
const PRIVATE_RESULT: &str = "private-result-sentinel";
const PRIVATE_ERROR: &str = "private-error-sentinel";

#[derive(Clone, Copy)]
enum ValueMode {
    None,
    Response,
    Result,
}

impl ValueMode {
    fn source(self) -> &'static str {
        match self {
            Self::None => {
                response_claude_code_agent_source()
                    .split_once("    outputs:\n")
                    .unwrap()
                    .0
            }
            Self::Response => response_claude_code_agent_source(),
            Self::Result => result_claude_code_agent_source(),
        }
    }

    fn export(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Response => Some("response"),
            Self::Result => Some("result"),
        }
    }
}

struct Replay {
    _bundle: RunBundle,
    destination: PathBuf,
    result: Value,
    output: Output,
    mode: ValueMode,
}

impl Replay {
    fn run(mode: ValueMode, script: &ClaudeCodeScript) -> Self {
        let bundle = RunBundle::new(mode.source());
        bundle.write_source("system.md", "system");
        bundle.write_source("message.md", "prompt");
        if matches!(mode, ValueMode::Result) {
            bundle.write_source(
                "result.schema.json",
                br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"integer"}"#,
            );
        }
        let destination = bundle.result("run");
        let output = ClaudeCodeStandIn::new(script)
            .command(&bundle, &destination)
            .candidate_output()
            .unwrap();
        assert!(
            destination.is_dir(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let result = result_json(&destination);
        Self {
            _bundle: bundle,
            destination,
            result,
            output,
            mode,
        }
    }

    fn started(frames: &[Value]) -> Self {
        Self::run(
            ValueMode::Response,
            &script(framed(framed(String::new(), &[init()]), frames)),
        )
    }

    fn activity(frames: &[Value]) -> Self {
        let mut frames = frames.to_vec();
        frames.push(success("done"));
        let run = Self::started(&frames);
        run.assert_success(Some("done"));
        run
    }

    #[track_caller]
    fn assert_exit(&self, exit: i32) {
        assert_eq!(
            self.output.status.code(),
            Some(exit),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&self.output.stdout),
            String::from_utf8_lossy(&self.output.stderr),
        );
    }

    #[track_caller]
    fn assert_success(&self, response: Option<&str>) {
        self.assert_exit(0);
        let step = &self.result["steps"][0];
        assert_eq!(self.result["outcome"], "succeeded", "{}", self.result);
        assert_eq!(step["state"], "succeeded", "{step}");
        assert!(step["detail"].get("code").is_none(), "{step}");
        assert!(step.get("diagnostic").is_none(), "{step}");
        let exports = &self.result["exports"];
        match response {
            Some(text) => {
                let export = &exports["response"];
                assert_eq!(export["state"], "available", "{exports}");
                let path = export["path"].as_str().unwrap();
                let path = self.destination.join(ATTEMPT).join("result").join(path);
                assert_eq!(fs::read(path).unwrap(), text.as_bytes());
            }
            None => assert_eq!(*exports, json!({})),
        }
    }

    #[track_caller]
    fn assert_failure(&self, code: &str, diagnostic: Option<Value>) {
        self.assert_exit(1);
        assert_eq!(self.result["outcome"], "failed", "{}", self.result);
        self.assert_failed_step(code, diagnostic);
    }

    /// A refused login or a reported limit fails the step and leaves the run waiting for
    /// the credential, with the reset time the failure kept.
    #[track_caller]
    fn assert_credential_wait(&self, reason: &str, diagnostic: Value) {
        self.assert_exit(0);
        assert_eq!(self.result["outcome"], "waiting", "{}", self.result);
        assert_eq!(self.result["credentialWaitStep"], "answer");
        let report: Value = serde_json::from_slice(&self.output.stdout).unwrap();
        let wait = &report["wait"];
        assert_eq!(wait["kind"], "credential", "{wait}");
        let mut requirement = json!({
            "provider": "claude_code",
            "reason": reason,
            "repairers": ["host"],
            "met": false,
        });
        if let Some(resets_at) = diagnostic.get("resetsAt") {
            requirement["resetsAt"] = resets_at.clone();
        }
        assert_eq!(
            wait["payload"]["credential"]["requirements"],
            json!([requirement]),
            "{wait}"
        );
        self.assert_failed_step("harness_failed", Some(diagnostic));
    }

    #[track_caller]
    fn assert_failed_step(&self, code: &str, diagnostic: Option<Value>) {
        let step = &self.result["steps"][0];
        assert_eq!(step["state"], "failed", "{step}");
        assert_eq!(step["detail"]["code"], code, "{step}");
        assert_eq!(step.get("diagnostic"), diagnostic.as_ref(), "{step}");
        let name = self.mode.export().unwrap();
        assert_eq!(
            self.result["exports"][name],
            json!({"state": "unavailable", "reason": "source_failed"}),
        );
    }

    fn observations(&self, kind: &str) -> Vec<&str> {
        activity_observations(&self.output.stderr, kind)
    }

    fn diagnostics(&self, level: &str) -> Vec<&str> {
        self.observations("diagnostic")
            .into_iter()
            .filter_map(|line| {
                let (actual, message) = line.split_once('·')?;
                (actual.trim() == level).then_some(message.trim())
            })
            .collect()
    }

    #[track_caller]
    fn assert_milestone_count(&self, milestone: &str, expected: usize) {
        let lifecycle = self.observations("lifecycle");
        let actual = lifecycle.iter().filter(|item| **item == milestone).count();
        assert_eq!(actual, expected, "{milestone}: {lifecycle:?}");
    }

    fn attempt_directory(&self, directory: &str) -> PathBuf {
        let mut entries = fs::read_dir(self.destination.join(ATTEMPT).join(directory)).unwrap();
        let entry = entries.next().unwrap().unwrap();
        assert!(entries.next().is_none());
        assert!(entry.file_type().unwrap().is_dir());
        entry.path()
    }

    fn diagnostic_directory(&self) -> PathBuf {
        self.attempt_directory("diagnostics/claude-code-stream-json-v1")
    }
}

fn script(frames: String) -> ClaudeCodeScript {
    ClaudeCodeScript {
        frames,
        ..ClaudeCodeScript::response()
    }
}

fn framed(mut stream: String, frames: &[Value]) -> String {
    for frame in frames {
        writeln!(stream, "{frame}").unwrap();
    }
    stream
}

fn init() -> Value {
    json!({"type": "system", "subtype": "init", "cwd": "$CLAUDE_CWD",
        "session_id": "$CLAUDE_SESSION", "model": "$CLAUDE_MODEL",
        "permissionMode": "auto", "claude_code_version": "2.1.321"})
}

fn system(subtype: &str, fields: Value) -> Value {
    let mut frame = json!({"type": "system", "subtype": subtype});
    frame
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    frame
}

fn success(text: &str) -> Value {
    json!({"type": "result", "subtype": "success", "is_error": false,
        "terminal_reason": "completed", "num_turns": 1, "result": text})
}

fn failure(reason: &str, status: Option<u16>) -> Value {
    json!({"type": "result", "subtype": "error_during_execution", "is_error": true,
        "terminal_reason": reason, "api_error_status": status, "result": PRIVATE_RESULT})
}

fn error_message(code: &str, status: Option<u16>) -> Value {
    json!({"type": "assistant", "message": {"id": "msg-api-error", "model": "<synthetic>",
        "type": "message", "role": "assistant", "content": [{"type": "text", "text": PRIVATE_ERROR}]},
        "parent_tool_use_id": null, "error": code, "api_error_status": status,
        "is_api_error_message": true})
}

fn model_error(class: &str, status: Option<u16>) -> Value {
    let mut diagnostic = json!({"harnessError": class, "harnessFailure": "model_error"});
    if let Some(status) = status {
        diagnostic["httpStatus"] = json!(status);
    }
    diagnostic
}

fn rate_limit(info: Value) -> Value {
    json!({"type": "rate_limit_event", "rate_limit_info": info})
}

fn stream_event(parent: Option<&str>, event: Value) -> Value {
    json!({"type": "stream_event", "event": event, "parent_tool_use_id": parent})
}

#[test]
fn observations_are_held_until_the_start_is_acknowledged() {
    let assistant = json!({"type": "assistant", "message": {"id": "early",
        "role": "assistant", "content": [{"type": "text", "text": "before init"}]}});
    // Separate the early observation and initialization across stdout reads.
    let mut early = framed(String::new(), &[assistant]);
    early.extend(std::iter::repeat_n('\n', 32 * 1024));
    let mut wrong_version = init();
    wrong_version["claude_code_version"] = json!("2.1.320");
    for (mode, mut frames, initialize_result_relay) in [
        (ValueMode::Response, vec![wrong_version], true),
        (ValueMode::Response, vec![], true),
        (ValueMode::Result, vec![init()], false),
    ] {
        frames.push(success("done"));
        let script = ClaudeCodeScript {
            initialize_result_relay,
            ..script(framed(early.clone(), &frames))
        };
        let run = Replay::run(mode, &script);
        run.assert_failure("harness_start_failed", None);
        assert_eq!(run.result["steps"][0]["detail"]["phase"], "start");
        assert!(run.observations("assistant").is_empty());
        run.assert_milestone_count("harness_started", 0);
    }

    let run = Replay::run(
        ValueMode::Response,
        &script(framed(early, &[init(), success("done")])),
    );
    run.assert_success(Some("done"));
    assert_eq!(run.observations("assistant"), ["before init"]);
    run.assert_milestone_count("harness_started", 1);
}

#[test]
fn result_and_exit_status_decide_the_step() {
    let mut no_text = success("removed");
    no_text.as_object_mut().unwrap().remove("result");
    let mut zero_turns = success("ignored");
    zero_turns["num_turns"] = json!(0);
    for (results, exit_code, code, diagnostic) in [
        (
            vec![success("lost")],
            17,
            "harness_failed",
            Some(json!({"harnessFailure": "unsuccessful_exit"})),
        ),
        (
            vec![],
            0,
            "harness_failed",
            Some(json!({"harnessFailure": "unsuccessful_exit"})),
        ),
        (
            vec![],
            17,
            "harness_failed",
            Some(json!({"harnessFailure": "unsuccessful_exit"})),
        ),
        (
            vec![failure("error_during_execution", None)],
            17,
            "harness_failed",
            Some(model_error("other", None)),
        ),
        (vec![no_text], 0, "missing_response", None),
        (
            vec![success(&"x".repeat(RESPONSE_LIMIT + 1))],
            0,
            "captured_value_too_large",
            None,
        ),
    ] {
        let turns = results.len();
        let script = ClaudeCodeScript {
            exit_code,
            ..script(framed(framed(String::new(), &[init()]), &results))
        };
        let run = Replay::run(ValueMode::Response, &script);
        run.assert_failure(code, diagnostic);
        assert_eq!(run.result["steps"][0]["detail"]["phase"], "execution");
        run.assert_milestone_count("harness_started", 1);
        run.assert_milestone_count("turn_completed", turns);
    }

    let run = Replay::started(&[success("kept"), zero_turns]);
    run.assert_success(Some("kept"));
    run.assert_milestone_count("turn_completed", 2);

    let frames = framed(String::new(), &[init(), success("ignored")]) + r#"{"type":"result""#;
    let run = Replay::run(ValueMode::None, &script(frames));
    run.assert_success(None);
    run.assert_milestone_count("turn_completed", 1);
    assert_eq!(run.diagnostics("warning").len(), 1);
}

#[test]
fn terminal_reasons_classify_provider_failures_and_only_limits_retain_the_reset() {
    let rejected = rate_limit(json!({
        "status": "rejected", "rateLimitType": "seven_day", "resetsAt": 1_761_336_000,
    }));
    let allowed = rate_limit(json!({
        "status": "allowed", "rateLimitType": "five_hour", "resetsAt": 1,
    }));
    for (reason, class, status) in [
        ("rate_limit", "rate_limited", None),
        ("rate_limited", "rate_limited", Some(429)),
        ("context_window_exceeded", "context_window_exceeded", None),
        ("prompt_too_long", "context_window_exceeded", Some(400)),
        ("usage_limit_exceeded", "usage_limit_exceeded", None),
        ("unauthorized", "unauthorized", Some(401)),
        ("overloaded", "overloaded", Some(529)),
        ("bad_request", "bad_request", Some(400)),
        ("server_error", "server_error", Some(500)),
        ("sandbox_error", "sandbox_error", None),
    ] {
        let run = Replay::started(&[rejected.clone(), allowed.clone(), failure(reason, status)]);
        let mut diagnostic = model_error(class, status);
        if matches!(class, "rate_limited" | "usage_limit_exceeded") {
            diagnostic["resetsAt"] = json!("2025-10-24T20:00:00Z");
        }
        match class {
            "unauthorized" => run.assert_credential_wait("refused", diagnostic),
            "rate_limited" | "usage_limit_exceeded" => {
                run.assert_credential_wait("exhausted", diagnostic);
            }
            _ => run.assert_failure("harness_failed", Some(diagnostic)),
        }
        assert_eq!(run.diagnostics("warning").len(), 1, "{reason}");
        run.assert_milestone_count("turn_completed", 1);
    }

    let run = Replay::started(&[allowed, failure("rate_limit", None)]);
    run.assert_failure("harness_failed", Some(model_error("rate_limited", None)));
    assert!(run.diagnostics("warning").is_empty());
    run.assert_milestone_count("turn_completed", 1);
}

#[test]
fn api_error_class_and_status_are_scoped_to_the_next_result() {
    for (code, class, message_status, result_status, expected_status) in [
        (
            "prompt_too_long",
            "context_window_exceeded",
            None,
            None,
            None,
        ),
        (
            "usageLimitExceeded",
            "usage_limit_exceeded",
            None,
            None,
            None,
        ),
        (
            "rate_limit_error",
            "rate_limited",
            Some(429),
            None,
            Some(429),
        ),
        (
            "authentication_failed",
            "unauthorized",
            Some(401),
            Some(403),
            Some(403),
        ),
        ("overloaded_error", "overloaded", Some(529), None, Some(529)),
        (
            "invalid_request_error",
            "bad_request",
            None,
            Some(400),
            Some(400),
        ),
        (
            "internalServerError",
            "server_error",
            Some(500),
            None,
            Some(500),
        ),
        ("sandboxError", "sandbox_error", None, None, None),
        (
            "responseStreamDisconnected",
            "stream_disconnected",
            None,
            None,
            None,
        ),
        ("provider_specific", "other", None, None, None),
    ] {
        let run = Replay::started(&[
            error_message(code, message_status),
            failure("api_error", result_status),
        ]);
        let diagnostic = model_error(class, expected_status);
        match class {
            "unauthorized" => run.assert_credential_wait("refused", diagnostic),
            "usage_limit_exceeded" => run.assert_credential_wait("exhausted", diagnostic),
            _ => run.assert_failure("harness_failed", Some(diagnostic)),
        }
        assert_eq!(run.diagnostics("error"), [PRIVATE_ERROR]);
        for path in [
            run.destination.join(ATTEMPT).join("result/result.json"),
            run.destination.join("local-run.json"),
            run.diagnostic_directory().join("metadata.json"),
            run.diagnostic_directory().join("permission-mode.json"),
        ] {
            let retained = fs::read_to_string(&path).unwrap();
            assert!(!retained.contains(PRIVATE_RESULT), "{path:?}");
            assert!(!retained.contains(PRIVATE_ERROR), "{path:?}");
        }
    }

    let run = Replay::started(&[
        error_message("rate_limit_error", Some(429)),
        success("recovered"),
        failure("api_error", None),
    ]);
    run.assert_failure("harness_failed", Some(model_error("other", None)));
    assert_eq!(run.diagnostics("error").len(), 1);
    run.assert_milestone_count("turn_completed", 2);
}

#[test]
fn replayed_stream_shows_each_message_fragment_once_and_exports_the_last_result() {
    let run = Replay::run(ValueMode::Response, &script(RESPONSE_FIXTURE.to_owned()));
    run.assert_success(Some("wer"));
    assert_eq!(
        run.observations("assistant"),
        ["earlier", "subagent", "final", "answer"]
    );
    run.assert_milestone_count("message_completed", 2);
    assert!(run.observations("harness_event").is_empty());
}

#[test]
fn permission_activity_reports_changes_and_retains_the_initial_mode() {
    for (reported, levels) in [
        (Some("auto"), &["information", "warning", "information"][..]),
        (Some("default"), &["warning"][..]),
        (None, &["warning"][..]),
        (Some("private path"), &["warning"][..]),
    ] {
        let mut initial = init();
        if let Some(mode) = reported {
            initial["permissionMode"] = json!(mode);
        } else {
            initial.as_object_mut().unwrap().remove("permissionMode");
        }
        let mut frames = vec![initial.clone(), initial];
        if reported == Some("auto") {
            frames.extend([
                system(
                    "status",
                    json!({"status": null, "permissionMode": "default"}),
                ),
                system(
                    "status",
                    json!({"status": null, "permissionMode": "default"}),
                ),
                system("status", json!({"status": null, "permissionMode": "auto"})),
            ]);
        }
        frames.push(success("done"));
        let run = Replay::run(ValueMode::Response, &script(framed(String::new(), &frames)));
        run.assert_success(Some("done"));
        let observations = run.observations("diagnostic");
        let observed_levels: Vec<_> = observations
            .iter()
            .map(|line| line.split_once('·').unwrap().0.trim())
            .collect();
        assert_eq!(observed_levels, levels);
        let retained: Value = serde_json::from_slice(
            &fs::read(run.diagnostic_directory().join("permission-mode.json")).unwrap(),
        )
        .unwrap();
        let mut expected = json!({"schemaVersion": 1, "requested": "auto"});
        if let Some(mode @ ("auto" | "default")) = reported {
            expected["reported"] = json!(mode);
        }
        assert_eq!(retained, expected);
        assert!(run.observations("harness_event").is_empty());
    }
}

#[test]
fn permission_denial_does_not_stop_the_step() {
    let run = Replay::activity(&[system(
        "permission_denied",
        json!({
            "tool_name": "Bash", "tool_use_id": "denied-call", "decision_reason_type": "classifier",
            "decision_reason_code": "policy_block", "message": "private denial text",
        }),
    )]);
    let [warning]: [_; 1] = run.diagnostics("warning").try_into().unwrap();
    for field in ["Bash", "classifier", "policy_block"] {
        assert!(warning.contains(field), "{warning:?}");
    }
    assert!(!warning.contains("private denial text"));
}

#[test]
fn retries_and_rate_limit_events_appear_as_activity() {
    let run = Replay::activity(&[
        system(
            "api_retry",
            json!({"attempt": 2, "max_retries": 10, "retry_delay_ms": 4000,
            "error_status": 529, "error": "overloaded"}),
        ),
        system(
            "api_retry",
            json!({"attempt": 3, "max_retries": 10, "retry_delay_ms": 8000,
            "error_status": null, "error": "unknown"}),
        ),
        rate_limit(json!({"status": "allowed", "rateLimitType": "five_hour"})),
        rate_limit(json!({"status": "allowed_warning", "rateLimitType": "seven_day"})),
        rate_limit(json!({"status": "rejected"})),
    ]);
    run.assert_milestone_count("retry_started", 1);
    run.assert_milestone_count("retry_completed", 1);
    let warnings = run.diagnostics("warning");
    assert_eq!(warnings.len(), 4, "{warnings:?}");
    for (warning, field) in warnings
        .iter()
        .zip(["overloaded", "3/10", "seven_day", "rejected"])
    {
        assert!(warning.contains(field), "{warning:?}");
    }
    assert!(
        warnings
            .iter()
            .all(|warning| !warning.contains("five_hour"))
    );
}

#[test]
fn completed_and_failed_compaction_are_activity() {
    let frames = framed(String::new(), &[init()]) + COMPACTION_FIXTURE;
    let completed = Replay::run(
        ValueMode::Response,
        &script(framed(frames, &[success("done")])),
    );
    completed.assert_success(Some("done"));
    completed.assert_milestone_count("compaction_completed", 1);
    assert!(completed.diagnostics("warning").is_empty());

    let failed = Replay::activity(&[
        system("status", json!({"status": "compacting"})),
        system(
            "status",
            json!({"status": null, "compact_result": "failed",
            "compact_error": "fixture compaction failure"}),
        ),
    ]);
    failed.assert_milestone_count("compaction_completed", 0);
    assert_eq!(failed.diagnostics("warning").len(), 1);
    assert!(failed.observations("harness_event").is_empty());
}

#[test]
fn subagent_start_resume_and_settlement_are_activity() {
    let run = Replay::activity(&[
        system(
            "task_started",
            json!({"task_id": "t1", "tool_use_id": "agent-call",
            "task_type": "local_agent", "description": "fixture subagent", "subagent_type": "Explore",
            "is_backgrounded": true}),
        ),
        system(
            "task_notification",
            json!({"task_id": "t1", "status": "completed"}),
        ),
        system(
            "task_started",
            json!({"task_id": "t1", "tool_use_id": "send-message",
            "task_type": "local_agent", "description": null}),
        ),
        system("task_notification", json!({"task_id": "t1"})),
        system(
            "task_started",
            json!({"task_id": "w1", "task_type": "local_workflow"}),
        ),
        system(
            "task_notification",
            json!({"task_id": "w1", "status": "completed"}),
        ),
    ]);
    let notices = run.diagnostics("information");
    assert_eq!(notices.len(), 5, "{notices:?}");
    for (notice, state) in notices[1..]
        .iter()
        .zip(["started", "completed", "resumed", "settled"])
    {
        assert!(
            notice.contains(state) && notice.contains("Explore"),
            "{notice:?}"
        );
    }
    let [event]: [_; 1] = run.observations("harness_event").try_into().unwrap();
    assert!(event.ends_with("system · task_started"), "{event:?}");
}

#[test]
fn live_activity_carries_reasoning_tools_usage_and_each_threads_model() {
    let main = |event: Value| stream_event(None, event);
    let subagent = |event: Value| stream_event(Some("tool-1"), event);
    let run = Replay::activity(&[
        main(json!({"type": "message_start", "message": {
            "id": "msg-tools", "type": "message", "role": "assistant", "content": [],
            "model": "root-model", "usage": {"input_tokens": 1, "output_tokens": 0}}})),
        main(json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "thinking", "thinking": "fixture plan"}})),
        main(json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "fixture delta"}})),
        main(json!({"type": "content_block_stop", "index": 0})),
        main(json!({"type": "content_block_start", "index": 1,
            "content_block": {"type": "tool_use", "id": "tool-1", "name": "Agent", "input": {}}})),
        main(json!({"type": "content_block_delta", "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": "{}"}})),
        main(json!({"type": "content_block_stop", "index": 1})),
        main(
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"},
            "usage": {"output_tokens": 2}}),
        ),
        main(json!({"type": "message_stop"})),
        json!({"type": "tool_progress", "tool_use_id": "tool-1-heartbeat-3",
            "tool_name": "Agent", "heartbeat": true}),
        subagent(json!({"type": "message_start", "message": {
            "id": "msg-subagent", "type": "message", "role": "assistant", "content": [],
            "model": "builder-model", "usage": {"input_tokens": 3, "output_tokens": 0}}})),
        subagent(json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "text", "text": "fixture subagent text"}})),
        subagent(json!({"type": "content_block_stop", "index": 0})),
        subagent(json!({"type": "message_stop"})),
        json!({"type": "user", "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "tool-1", "content": [
                {"type": "text", "text": "fixture result"}]},
            {"type": "tool_result", "tool_use_id": "tool-2", "is_error": true, "content": [
                {"type": "tool_reference", "tool_name": "Bash"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                    "data": "AA=="}}]},
        ]}, "parent_tool_use_id": null}),
    ]);
    assert_eq!(
        run.observations("reasoning"),
        ["fixture plan", "fixture delta"]
    );
    assert_eq!(run.observations("assistant"), ["fixture subagent text"]);
    let calls = run.observations("tool_call");
    assert_eq!(calls.len(), 4, "{calls:?}");
    for (call, phase) in calls
        .iter()
        .zip(["started", "updated", "completed", "updated"])
    {
        assert_eq!(
            call.split('·').map(str::trim).collect::<Vec<_>>(),
            [phase, "Agent", "tool-1"],
        );
    }
    let results = run.observations("tool_result");
    assert_eq!(results.len(), 2, "{results:?}");
    assert_eq!(
        results[0].split('·').map(str::trim).collect::<Vec<_>>(),
        ["tool-1", "ok", "fixture result"],
    );
    assert_eq!(
        results[1].split('·').map(str::trim).collect::<Vec<_>>(),
        ["tool-2", "error", ""],
    );
    assert_eq!(run.observations("model"), ["root-model", "builder-model"]);
    let usages = run.observations("usage");
    let tokens: Vec<Vec<u64>> = usages
        .iter()
        .map(|usage| {
            usage
                .split_whitespace()
                .filter_map(|field| field.parse().ok())
                .collect()
        })
        .collect();
    assert_eq!(tokens, [vec![1, 0], vec![1, 2], vec![3, 0]]);
    assert!(run.observations("harness_event").is_empty());
}

#[test]
fn invocation_usage_sums_the_final_cumulative_counts_of_each_message() {
    let mut frames = Vec::new();
    for (id, input, output) in [("first", 10, 4), ("second", 3, 2)] {
        frames.extend([
            stream_event(
                None,
                json!({"type": "message_start", "message": {
                    "id": id, "type": "message", "role": "assistant", "content": [],
                    "model": "fixture-model", "usage": {"input_tokens": input, "output_tokens": 1}
                }}),
            ),
            stream_event(
                None,
                json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                "usage": {"output_tokens": output}}),
            ),
            stream_event(None, json!({"type": "message_stop"})),
        ]);
    }
    let run = Replay::activity(&frames);
    assert_eq!(
        run.result["steps"][0]["invocations"][0]["usage"],
        json!({"inputTokens": 13, "outputTokens": 6})
    );
}

#[test]
fn malformed_and_oversized_lines_do_not_interrupt_the_stream() {
    let mut stream = framed(String::new(), &[init()]);
    stream.push_str("fixture line is not JSON\n");
    stream.push('"');
    stream.extend(std::iter::repeat_n('x', FRAME_LIMIT - 1));
    stream.push_str("\"\n");
    let run = Replay::run(
        ValueMode::Response,
        &script(framed(stream, &[success("done")])),
    );
    run.assert_success(Some("done"));
    let warnings = run.diagnostics("warning");
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[1].contains(&(FRAME_LIMIT + 1).to_string()));
    assert!(run.observations("harness_event").is_empty());
    assert!(
        !run.diagnostic_directory()
            .join("protocol-rejection.json")
            .exists()
    );
}

#[test]
fn unknown_events_are_counted_once_per_kind_and_orphaned_tool_deltas_are_ignored() {
    for (unknown, kind) in [
        (
            json!({"type": "future_additive_event"}),
            "future_additive_event",
        ),
        (
            system("hook_started", json!({"hook_id": "h1"})),
            "system · hook_started",
        ),
        (
            system("hook_finished", json!({"hook_id": "h1"})),
            "system · hook_finished",
        ),
        (
            stream_event(
                Some("unannounced-call"),
                json!({"type": "content_block_delta",
                "index": 3, "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
            ),
            "stream_event",
        ),
    ] {
        let run = Replay::activity(&[unknown.clone(), unknown]);
        let [event]: [_; 1] = run.observations("harness_event").try_into().unwrap();
        assert!(event.ends_with(kind), "{event:?}");
        assert!(run.observations("tool_call").is_empty());
        assert!(run.diagnostics("warning").is_empty());
        assert!(
            !run.diagnostic_directory()
                .join("protocol-rejection.json")
                .exists()
        );
    }

    let run = Replay::activity(&[
        system("hook_started", json!({"hook_id": "h1"})),
        system("hook_finished", json!({"hook_id": "h1"})),
    ]);
    let events = run.observations("harness_event");
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events[0].ends_with("system · hook_started"));
    assert!(events[1].ends_with("system · hook_finished"));
    assert!(
        !run.diagnostic_directory()
            .join("protocol-rejection.json")
            .exists()
    );
}

#[test]
fn no_value_step_retains_stderr_and_consumes_protocol_stdout() {
    let script = ClaudeCodeScript {
        stderr: b"fixture stderr\n\0\xfflast bytes".repeat(2 * 1024),
        ..ClaudeCodeScript::response()
    };
    let run = Replay::run(ValueMode::None, &script);
    run.assert_success(None);
    assert_eq!(run.observations("assistant"), ["claude response"]);
    let directory = run.attempt_directory("invocations");
    assert_eq!(fs::read(directory.join("stdout.bin")).unwrap(), b"");
    let stderr = fs::read(directory.join("stderr.bin")).unwrap();
    assert!(
        stderr == script.stderr,
        "retained {} of {} stderr bytes",
        stderr.len(),
        script.stderr.len()
    );
}

#[test]
fn no_value_step_fully_drains_stderr_above_the_retention_ceiling() {
    let frames = framed(
        String::new(),
        &[
            system(
                "init",
                json!({"claude_code_version": "2.1.321", "permissionMode": "auto"}),
            ),
            success("ignored"),
        ],
    );
    let script = ClaudeCodeScript {
        stderr: b"fixture stderr\n\0\xff".repeat(256 * 1024),
        ..script(frames)
    };
    let run = Replay::run(ValueMode::None, &script);
    run.assert_success(None);
    run.assert_milestone_count("turn_completed", 1);
    let retention = run.result["commandOutputPolicy"]["maximumRetainedBytesPerStream"]
        .as_u64()
        .unwrap();
    let diagnostics = run.result["steps"][0]["invocations"][0]["diagnostics"]
        .as_array()
        .unwrap();
    let stderr = diagnostics
        .iter()
        .find(|entry| entry["kind"] == "agent_harness_stderr")
        .unwrap();
    let total = u64::try_from(script.stderr.len()).unwrap();
    assert!(total > retention);
    assert_eq!(stderr["stream"]["fullyDrained"], true);
    assert_eq!(stderr["stream"]["truncated"], true);
    assert_eq!(stderr["stream"]["retainedBytes"], retention);
    assert_eq!(stderr["stream"]["discardedBytes"], total - retention);
    let bytes = fs::read(run.attempt_directory("invocations").join("stderr.bin")).unwrap();
    assert!(
        bytes == script.stderr[..usize::try_from(retention).unwrap()],
        "retained stderr differs from the stream prefix ({} bytes)",
        bytes.len(),
    );
}
