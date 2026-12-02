use std::fs;
use std::path::PathBuf;
use std::process::Output;

use serde_json::{Value, json};

use crate::CandidateCommand as _;
use crate::harness::{PiRejectionSeed, PiScript, PiStandIn, activity_observations};
use crate::workflow_run::{RunBundle, response_agent_source, result_json};

const ATTEMPT: &str = "attempts/000001";
const FRAME_LIMIT: usize = 16 * 1024 * 1024;
const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const SESSION: &str = r#"{"type":"session","version":3,"id":"fixture","timestamp":"2026-07-30T12:00:00Z","cwd":"/execution/worktree"}"#;

struct Replay {
    _bundle: RunBundle,
    destination: PathBuf,
    diagnostic_directory: PathBuf,
    result: Value,
    output: Output,
}

fn bundle(capture_response: bool) -> RunBundle {
    let source = response_agent_source();
    let source = if capture_response {
        source
    } else {
        source.split_once("    outputs:\n").unwrap().0
    };
    let bundle = RunBundle::new(source);
    bundle.write_source("message.md", "prompt");
    bundle.write_source("system.md", "system");
    bundle
}

impl Replay {
    #[track_caller]
    fn response(script: &PiScript, exit: i32) -> Self {
        Self::run(bundle(true), script, exit, false)
    }

    #[track_caller]
    fn plain_response(script: &PiScript) -> Self {
        Self::run(bundle(true), script, 0, true)
    }

    #[track_caller]
    fn run(bundle: RunBundle, script: &PiScript, exit: i32, plain: bool) -> Self {
        let stand_in = PiStandIn::new(script);
        let destination = bundle.result("run");
        let mut command = if plain {
            stand_in.plain_command(&bundle, &destination)
        } else {
            stand_in.command(&bundle, &destination)
        };
        let output = command.candidate_output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        let [launch] = stand_in.launches().try_into().unwrap();
        let diagnostic_directory = launch.pi_diagnostic_directory().to_owned();
        if script.rejection_seed.is_some() {
            // The recording proves the stand-in placed its seed before emitting the rejection.
            let seed = fs::read(launch.directory.join("rejection-seeded")).unwrap();
            let retained = fs::read(diagnostic_directory.join("protocol-rejection.json")).unwrap();
            assert!(
                !String::from_utf8_lossy(&retained).contains(std::str::from_utf8(&seed).unwrap())
            );
        }

        let result = result_json(&destination);
        Self {
            _bundle: bundle,
            destination,
            diagnostic_directory,
            result,
            output,
        }
    }

    fn rejection_file(&self) -> PathBuf {
        self.diagnostic_directory.join("protocol-rejection.json")
    }

    #[track_caller]
    fn assert_success(&self, response: Option<&str>) {
        let step = &self.result["steps"][0];
        assert_eq!(self.result["outcome"], "succeeded", "{}", self.result);
        assert_eq!(step["state"], "succeeded", "{step}");
        assert!(step["detail"].get("code").is_none(), "{step}");
        assert!(step.get("diagnostic").is_none(), "{step}");
        assert!(!self.rejection_file().exists());
        let exports = &self.result["exports"];
        if let Some(response) = response {
            assert_eq!(exports["response"]["state"], "available", "{exports}");
            let path = exports["response"]["path"].as_str().unwrap();
            assert_eq!(
                fs::read(self.destination.join(ATTEMPT).join("result").join(path)).unwrap(),
                response.as_bytes(),
            );
        } else {
            assert_eq!(*exports, json!({}));
        }
    }

    #[track_caller]
    fn assert_failure(&self, code: &str, diagnostic: Option<Value>, captures_response: bool) {
        let step = &self.result["steps"][0];
        assert_eq!(self.result["outcome"], "failed", "{}", self.result);
        assert_eq!(step["state"], "failed", "{step}");
        assert_eq!(step["detail"]["code"], code, "{step}");
        assert_eq!(step.get("diagnostic"), diagnostic.as_ref(), "{step}");
        let exports = &self.result["exports"];
        if captures_response {
            assert_eq!(
                exports["response"],
                json!({"state": "unavailable", "reason": "source_failed"}),
            );
        } else {
            assert_eq!(*exports, json!({}));
        }
        if !matches!(code, "harness_protocol_failed" | "harness_start_failed") {
            assert!(!self.rejection_file().exists());
        }
    }

    #[track_caller]
    fn assert_rejection(&self, reason: &str, stage: &str, state: Value) -> Value {
        let rejection: Value =
            serde_json::from_slice(&fs::read(self.rejection_file()).unwrap()).unwrap();
        assert_eq!(rejection["detail"]["reason"], reason, "{rejection}");
        assert_eq!(rejection["detail"]["stage"], stage, "{rejection}");
        assert_eq!(rejection["detail"]["state"], state, "{rejection}");
        rejection
    }

    fn observations(&self, kind: &str) -> Vec<&str> {
        activity_observations(&self.output.stdout, kind)
    }
}

fn rejection_state(header: bool, started: bool, candidate: bool, settled: bool) -> Value {
    json!({
        "sessionHeaderSeen": header,
        "agentStarted": started,
        "terminalCandidateRetained": candidate,
        "resultAccepted": false,
        "settled": settled,
    })
}

fn script(transcript: impl Into<String>) -> PiScript {
    PiScript {
        transcript: transcript.into(),
        ..PiScript::default()
    }
}

fn events_script(events: &[Value]) -> PiScript {
    // Keep the header literal so the player can substitute the invocation's cwd.
    let mut transcript = format!("{SESSION}\n");
    for event in events {
        transcript.push_str(&event.to_string());
        transcript.push('\n');
    }
    script(transcript)
}

fn usage() -> Value {
    json!({
        "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "totalTokens": 0,
        "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "total": 0},
    })
}

fn assistant(content: Value, stop_reason: &str) -> Value {
    json!({
        "role": "assistant",
        "content": content,
        "api": "test-api",
        "provider": "test-provider",
        "model": "test-model",
        "usage": usage(),
        "stopReason": stop_reason,
        "timestamp": 2,
    })
}

fn text(message: &str) -> Value {
    assistant(json!([{"type": "text", "text": message}]), "stop")
}

fn end(messages: &[Value], will_retry: bool) -> Value {
    json!({"type": "agent_end", "messages": messages, "willRetry": will_retry})
}

fn terminal(assistant: Value) -> PiScript {
    events_script(&[
        json!({"type": "agent_start"}),
        end(&[assistant], false),
        json!({"type": "agent_settled"}),
    ])
}

fn update(event: Value) -> Value {
    json!({"type": "message_update", "usage": usage(), "assistantMessageEvent": event})
}

#[test]
fn startup_refuses_invalid_first_frames_and_exit_without_agent_start() {
    for (transcript, reason, stage, header_seen) in [
        (
            "not JSON\n".to_owned(),
            "frame_decode_failed",
            "frame_decode",
            false,
        ),
        (
            "{}\n".to_owned(),
            "session_header_invalid",
            "session_header",
            false,
        ),
        (
            format!("{}\n", SESSION.replace(r#""version":3"#, r#""version":2"#)),
            "session_header_invalid",
            "session_header",
            false,
        ),
        (
            format!("{}\n", SESSION.replace("/execution/worktree", "/wrong-cwd")),
            "session_header_invalid",
            "session_header",
            false,
        ),
        (
            format!(
                "{{\"type\":\"turn_start\"}}\n{}",
                PiScript::response().transcript
            ),
            "session_header_invalid",
            "session_header",
            false,
        ),
        (
            format!("{SESSION}\n"),
            "end_of_stream_invariant_invalid",
            "end_of_stream",
            true,
        ),
    ] {
        let run = Replay::response(&script(transcript), 1);
        run.assert_failure("harness_start_failed", None, true);
        run.assert_rejection(
            reason,
            stage,
            rejection_state(header_seen, false, false, false),
        );
    }
}

#[test]
fn second_agent_start_during_the_same_run_replaces_stand_in_rejection() {
    let mut script = events_script(&[
        json!({"type": "agent_start"}),
        json!({"type": "agent_start"}),
    ]);
    for seed in [
        PiRejectionSeed::File,
        PiRejectionSeed::InaccessibleDirectory,
    ] {
        script.rejection_seed = Some(seed);
        let run = Replay::response(&script, 1);
        run.assert_failure("harness_protocol_failed", None, true);
        let state = rejection_state(true, true, false, false);
        let rejection =
            run.assert_rejection("event_transition_invalid", "event_payload", state.clone());
        assert_eq!(
            rejection,
            json!({
                "schemaVersion": 1,
                "profile": "PiJsonV1",
                "detail": {
                    "reason": "event_transition_invalid",
                    "stage": "event_payload",
                    "outerEvent": "agent_start",
                    "state": state,
                }
            })
        );
    }
}

#[test]
fn lifecycle_violations_report_rejection_at_the_invalid_transition() {
    let complete = terminal(text("answer")).transcript;
    let without_settled = complete
        .strip_suffix("{\"type\":\"agent_settled\"}\n")
        .unwrap();

    for (transcript, reason, stage, candidate, settled) in [
        (
            format!("{SESSION}\n{{\"type\":\"agent_start\"}}\n{SESSION}\n"),
            "session_event_repeated",
            "event_envelope",
            false,
            false,
        ),
        (
            events_script(&[
                json!({"type": "agent_start"}),
                json!({"type": "agent_settled"}),
            ])
            .transcript,
            "event_transition_invalid",
            "event_payload",
            false,
            false,
        ),
        (
            events_script(&[
                json!({"type": "agent_start"}),
                end(&[text("answer")], true),
                json!({"type": "agent_settled"}),
            ])
            .transcript,
            "event_transition_invalid",
            "event_payload",
            true,
            false,
        ),
        (
            terminal(assistant(json!([]), "pending")).transcript,
            "terminal_invariant_invalid",
            "terminal_validation",
            false,
            false,
        ),
        (
            terminal(assistant(json!([]), "unrecognized")).transcript,
            "terminal_invariant_invalid",
            "terminal_validation",
            false,
            false,
        ),
        (
            format!("{complete}{{\"type\":\"turn_start\"}}\n"),
            "event_after_settlement",
            "event_envelope",
            true,
            true,
        ),
        (
            without_settled.to_owned(),
            "end_of_stream_invariant_invalid",
            "end_of_stream",
            true,
            false,
        ),
        (
            format!("{complete}{{"),
            "partial_frame_at_end_of_stream",
            "end_of_stream",
            true,
            true,
        ),
        (
            format!("{without_settled}{{\"type\":\"agent_settled\",\"aborted\":\"true\"}}\n"),
            "event_shape_invalid",
            "event_payload",
            true,
            false,
        ),
    ] {
        let run = Replay::response(&script(transcript), 1);
        run.assert_failure("harness_protocol_failed", None, true);
        run.assert_rejection(
            reason,
            stage,
            rejection_state(true, true, candidate, settled),
        );
    }
}

#[test]
fn accepts_seven_byte_writes_and_a_free_form_session_id() {
    let mut script = PiScript::response();
    script.transcript = script.transcript.replacen(
        "00000000-0000-4000-8000-000000000001",
        "provider session £/自由",
        1,
    );
    script.stdout_chunk_size = std::num::NonZeroUsize::new(7);
    Replay::response(&script, 0).assert_success(Some("hello world"));
}

#[test]
fn accepts_turn_start_observation_after_header_and_before_agent_start() {
    let run = Replay::plain_response(&events_script(&[
        json!({"type": "turn_start"}),
        json!({"type": "agent_start"}),
        end(&[text("answer")], false),
        json!({"type": "agent_settled"}),
    ]));
    run.assert_success(Some("answer"));
    assert!(run.observations("lifecycle").contains(&"turn_started"));
}

#[test]
fn settlement_aborted_bit_does_not_override_the_latest_agent_end() {
    for aborted in [None, Some(true), Some(false)] {
        let mut settled = json!({"type": "agent_settled"});
        if let Some(aborted) = aborted {
            settled["aborted"] = json!(aborted);
        }

        let script = events_script(&[
            json!({"type": "agent_start"}),
            end(&[text("superseded")], false),
            json!({"type": "agent_start"}),
            end(&[text("replacement")], false),
            settled,
        ]);
        Replay::response(&script, 0).assert_success(Some("replacement"));
    }
}

#[test]
fn agent_end_uses_last_parseable_assistant_over_streaming_observations() {
    let tool = json!({"type": "toolCall", "id": "known", "name": "inspect", "arguments": {}});
    let pending = assistant(json!([]), "pending");
    let malformed_end =
        update(json!({"type": "text_end", "contentIndex": 0, "content": "conflicting snapshot"}));
    let script = events_script(&[
        json!({"type": "agent_start"}),
        json!({"type": "future_observation", "data": "ignored"}),
        json!({"type": "queue_update", "steering": false}),
        json!({"type": "tool_execution_update", "toolCallId": "unknown", "toolName": "inspect", "args": {}, "partialResult": {"content": []}}),
        json!({"type": "tool_execution_end", "toolCallId": "unknown", "toolName": "inspect", "result": {"content": []}, "isError": true}),
        json!({"type": "message_start", "message": pending}),
        update(json!({"type": "toolcall_start", "contentIndex": 0})),
        update(json!({"type": "toolcall_end", "contentIndex": 0, "toolCall": tool})),
        json!({"type": "message_start", "message": pending}),
        update(json!({"type": "text_start", "contentIndex": 0})),
        update(json!({"type": "text_delta", "contentIndex": 0, "delta": "streamed text"})),
        malformed_end,
        json!({"type": "message_end", "message": text("message_end candidate")}),
        end(
            &[
                text("earlier agent_end candidate"),
                text("chosen agent_end candidate"),
                assistant(json!([]), "unknown_stop_reason"),
                json!({"role": "user", "content": "later non-assistant", "timestamp": 3}),
            ],
            false,
        ),
        json!({"type": "agent_settled"}),
    ]);
    let run = Replay::plain_response(&script);
    run.assert_success(Some("chosen agent_end candidate"));
    assert_eq!(run.observations("harness_event").len(), 3);
    assert_eq!(run.observations("tool_call").len(), 4);
    assert_eq!(run.observations("tool_result").len(), 1);
}

#[test]
fn accepts_thinking_end_snapshots_that_rewrite_the_deltas() {
    let script = events_script(&[
        json!({"type": "agent_start"}),
        json!({"type": "message_start", "message": assistant(json!([]), "pending")}),
        update(json!({"type": "thinking_start", "contentIndex": 0})),
        update(json!({"type": "thinking_delta", "contentIndex": 0, "delta": "initial\n\n"})),
        update(json!({"type": "thinking_end", "contentIndex": 0, "content": "initial"})),
        update(json!({"type": "thinking_start", "contentIndex": 1})),
        update(json!({"type": "thinking_delta", "contentIndex": 1, "delta": "draft"})),
        update(json!({"type": "thinking_end", "contentIndex": 1, "content": "rewritten final"})),
        end(
            &[assistant(
                json!([
                    {"type": "thinking", "thinking": "initial"},
                    {"type": "thinking", "thinking": "rewritten final"},
                    {"type": "text", "text": "answer"},
                ]),
                "stop",
            )],
            false,
        ),
        json!({"type": "agent_settled"}),
    ]);
    let run = Replay::plain_response(&script);
    run.assert_success(Some("answer"));
    assert!(!run.observations("reasoning").is_empty());
    assert_eq!(
        run.observations("lifecycle")
            .into_iter()
            .filter(|milestone| *milestone == "message_updated")
            .count(),
        4,
    );
    assert!(run.observations("harness_event").is_empty());
}

#[test]
fn native_retry_and_compaction_leave_the_recovered_response_in_control() {
    let fixture = include_str!("../fixtures/pi-json-v1/native-recovery.jsonl");
    let transcript = fixture.replace(
        "{\"type\":\"auto_retry_end\",\"success\":true,\"attempt\":1}\n",
        concat!(
            "{\"type\":\"auto_retry_end\",\"success\":true,\"attempt\":1}\n",
            "{\"type\":\"compaction_start\",\"reason\":\"threshold\"}\n",
            "{\"type\":\"compaction_end\",\"reason\":\"threshold\",\"aborted\":false,\"willRetry\":false}\n",
        ),
    );
    let run = Replay::plain_response(&script(transcript));
    run.assert_success(Some("recovered"));
    let lifecycle = run.observations("lifecycle");
    for event in [
        "retry_started",
        "retry_completed",
        "compaction_started",
        "compaction_completed",
    ] {
        assert!(lifecycle.contains(&event), "missing {event}: {lifecycle:?}");
    }
}

#[test]
fn closed_terminal_stop_reasons_classify_failed_response_runs() {
    for (reason, failure) in [
        ("length", "model_output_truncated"),
        ("error", "model_error"),
        ("aborted", "model_aborted"),
        ("toolUse", "unexpected_terminal_tool_use"),
    ] {
        let content = if reason == "toolUse" {
            json!([{"type": "toolCall", "id": "ordinary", "name": "inspect", "arguments": {}}])
        } else {
            json!([])
        };
        Replay::response(&terminal(assistant(content, reason)), 1).assert_failure(
            "harness_failed",
            Some(json!({"harnessFailure": failure})),
            true,
        );
    }

    Replay::response(&terminal(assistant(json!([]), "stop")), 1).assert_failure(
        "missing_response",
        None,
        true,
    );

    let script = PiScript {
        exit_code: 23,
        ..PiScript::response()
    };
    Replay::response(&script, 1).assert_failure(
        "harness_failed",
        Some(json!({"harnessFailure": "unsuccessful_exit"})),
        true,
    );
}

#[test]
fn last_provider_error_projects_only_closed_diagnostic_fields() {
    const SENTINEL: &str = "private-provider-sentinel";
    for (code, class, status) in [
        ("prompt_too_long", "context_window_exceeded", 400),
        ("usageLimitExceeded", "usage_limit_exceeded", 429),
        ("rate_limit_error", "rate_limited", 429),
        ("authentication_failed", "unauthorized", 401),
        ("serverOverloaded", "overloaded", 503),
        ("invalid_request_error", "bad_request", 400),
        ("internalServerError", "server_error", 500),
        ("sandboxError", "sandbox_error", 403),
        ("responseStreamDisconnected", "stream_disconnected", 502),
        (SENTINEL, "other", 418),
    ] {
        let mut message = assistant(json!([]), "error");
        message["errorMessage"] = json!(SENTINEL);
        message["diagnostics"] = json!([
            {"type": "provider", "timestamp": 1, "error": {"message": "previous", "code": "prompt_too_long", "status": 422}},
            {"type": "provider", "timestamp": 2, "error": {"message": SENTINEL, "stack": SENTINEL, "code": code, "status": status}},
            {"type": "provider", "timestamp": 3},
        ]);
        let run = Replay::response(
            &events_script(&[
                json!({"type": "agent_start"}),
                json!({"type": "message_end", "message": message}),
                end(&[message], false),
                json!({"type": "agent_settled"}),
            ]),
            1,
        );
        run.assert_failure(
            "harness_failed",
            Some(json!({"harnessError": class, "harnessFailure": "model_error", "httpStatus": status})),
            true,
        );
        for path in [
            run.destination.join(ATTEMPT).join("result/result.json"),
            run.destination.join("local-run.json"),
            run.diagnostic_directory.join("metadata.json"),
        ] {
            let contents = fs::read_to_string(&path).unwrap();
            assert!(!contents.contains(SENTINEL), "provider text in {path:?}");
        }
    }

    let mut message = assistant(json!([]), "error");
    message["errorMessage"] = json!(SENTINEL);
    message["diagnostics"] = json!([{"type": "provider", "timestamp": 2}]);
    Replay::response(&terminal(message), 1).assert_failure(
        "harness_failed",
        Some(json!({"harnessFailure": "model_error"})),
        true,
    );
}

fn streaming_text(delta_bytes: &[usize]) -> PiScript {
    let mut events = vec![
        json!({"type": "agent_start"}),
        json!({"type": "message_start", "message": assistant(json!([]), "pending")}),
        update(json!({"type": "text_start", "contentIndex": 0})),
    ];
    for bytes in delta_bytes {
        let delta = "x".repeat(*bytes);
        events.push(update(
            json!({"type": "text_delta", "contentIndex": 0, "delta": delta}),
        ));
    }
    events.extend([
        end(&[text("terminal response")], false),
        json!({"type": "agent_settled"}),
    ]);
    events_script(&events)
}

#[test]
fn response_limit_applies_to_deltas_and_to_final_agent_end_text() {
    let too_many_deltas = streaming_text(&[RESPONSE_LIMIT / 2, RESPONSE_LIMIT / 2 + 1]);
    Replay::response(&too_many_deltas, 1).assert_failure("captured_value_too_large", None, true);
    let too_much_final_text = terminal(text(&"x".repeat(RESPONSE_LIMIT + 1)));
    Replay::response(&too_much_final_text, 1).assert_failure(
        "captured_value_too_large",
        None,
        true,
    );
}

#[test]
fn frame_limit_excludes_newline_and_refuses_one_extra_byte_before_agent_start() {
    for (frame_bytes, exit) in [(FRAME_LIMIT, 0), (FRAME_LIMIT + 1, 1)] {
        let bundle = bundle(true);
        let cwd = fs::canonicalize(bundle.execution_root()).unwrap();
        let header = SESSION.replace(
            r#""/execution/worktree""#,
            &serde_json::to_string(cwd.to_str().unwrap()).unwrap(),
        );
        let mut transcript = header;
        transcript.push_str(&" ".repeat(frame_bytes - transcript.len()));
        assert_eq!(transcript.len(), frame_bytes);
        // The profile counts frame bytes before the delimiter.
        transcript.push('\n');
        let response = PiScript::response();
        transcript.push_str(response.transcript.split_once('\n').unwrap().1);
        let run = Replay::run(bundle, &script(transcript), exit, false);
        if exit == 0 {
            run.assert_success(Some("hello world"));
        } else {
            run.assert_failure("harness_start_failed", None, true);
            run.assert_rejection(
                "frame_too_large",
                "frame_read",
                rejection_state(false, false, false, false),
            );
        }
    }
}

#[test]
fn retained_text_limit_applies_to_steps_without_value_outputs() {
    let script = streaming_text(&[FRAME_LIMIT / 2, FRAME_LIMIT / 2 + 1]);
    let run = Replay::run(bundle(false), &script, 1, false);
    run.assert_failure("harness_protocol_failed", None, false);
    run.assert_rejection(
        "retained_state_limit_exceeded",
        "event_payload",
        rejection_state(true, true, false, false),
    );
}

#[test]
fn no_value_step_retains_exact_stderr_and_empty_stdout() {
    let script = PiScript {
        stderr: b"fixture stderr\n\0\xfflast line".to_vec(),
        ..PiScript::response()
    };
    let run = Replay::run(bundle(false), &script, 0, false);
    run.assert_success(None);
    let mut entries = fs::read_dir(run.destination.join(ATTEMPT).join("invocations")).unwrap();
    let invocation = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    assert_eq!(fs::read(invocation.join("stdout.bin")).unwrap(), b"");
    assert_eq!(
        fs::read(invocation.join("stderr.bin")).unwrap(),
        script.stderr
    );
}
