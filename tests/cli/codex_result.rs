use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::{Pid, test_kill_process};
use serde_json::{Value, json};

use crate::codex_harness::{
    CodexFrame, CodexProtocol, CodexScript, CodexStandIn, FOLLOW_UP_TURN_ID, LEAD_THREAD, TURN_ID,
    client_frames, lead_thread_id,
};
use crate::harness::{RecordedLaunch, activity_observations, assert_exit, only_recorded_launch};
use crate::workflow_run::{RunBundle, result_codex_agent_source, result_json};
use crate::{CandidateCommand as _, monotonic_now};

const MAXIMUM_RESULT_BYTES: usize = 8 * 1024 * 1024;
const MAXIMUM_CORRECTION_BYTES: usize = 8 * 1024;
const SETTLEMENT_GRACE: Duration = Duration::from_secs(30);
const SEVEN: &str = r#"{"result":"7"}"#;
const ZERO: &str = r#"{"result":"0"}"#;
const BUILDER: Turn = Turn {
    thread: "018f7f1e-7b5a-7d13-8f19-2b6a4c8d0e13",
    id: "builder-turn",
};
const INITIAL: Turn = Turn {
    thread: LEAD_THREAD,
    id: TURN_ID,
};
const FOLLOW_UP: Turn = Turn {
    thread: LEAD_THREAD,
    id: FOLLOW_UP_TURN_ID,
};

struct Turn {
    thread: &'static str,
    id: &'static str,
}

impl Turn {
    fn item(&self, item: Value) -> CodexFrame {
        self.notification("item/completed", json!({"item": item}))
    }

    fn message(&self, id: &str, text: &str) -> CodexFrame {
        self.item(final_message(id, text))
    }

    fn notification(&self, method: &str, mut params: Value) -> CodexFrame {
        params["threadId"] = json!(self.thread);
        params["turnId"] = json!(self.id);
        json!({"method": method, "params": params}).into()
    }

    fn terminal(&self, status: &str, items: Value) -> CodexFrame {
        json!({
            "method": "turn/completed",
            "params": {
                "threadId": self.thread,
                "turn": {"id": self.id, "items": items, "status": status},
            },
        })
        .into()
    }

    fn completed(&self) -> CodexFrame {
        self.terminal("completed", json!([]))
    }

    fn result(&self, text: &str) -> [CodexFrame; 2] {
        [self.message("final", text), self.completed()]
    }
}

fn final_message(id: &str, text: &str) -> Value {
    json!({"id": id, "type": "agentMessage", "text": text, "phase": "final_answer"})
}

fn integer_schema() -> Value {
    json!({"type": "integer", "minimum": 1})
}

fn protocol(turn: impl IntoIterator<Item = CodexFrame>) -> CodexProtocol {
    let mut protocol = CodexProtocol::default();
    protocol.turn.extend(turn);
    protocol
}

fn with_follow_up(
    turn: impl IntoIterator<Item = CodexFrame>,
    follow_up: impl IntoIterator<Item = CodexFrame>,
) -> CodexProtocol {
    let mut protocol = protocol(turn);
    protocol.follow_up = follow_up.into_iter().collect();
    protocol
}

fn follow_up_result(text: &str) -> impl Iterator<Item = CodexFrame> {
    [CodexFrame::Reply, CodexFrame::TurnStarted]
        .into_iter()
        .chain(FOLLOW_UP.result(text))
}

struct ResultRun {
    _bundle: RunBundle,
    _stand_in: CodexStandIn,
    result_directory: PathBuf,
    result: Value,
    output: Output,
    launch: RecordedLaunch,
    elapsed: Duration,
}

impl ResultRun {
    fn run(mut schema: Value, protocol: CodexProtocol) -> Self {
        schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        let bundle = RunBundle::new(result_codex_agent_source());
        bundle.write_source("system.md", "system");
        bundle.write_source("message.md", "prompt");
        bundle.write_source("result.schema.json", schema.to_string());
        fs::create_dir(bundle.initial_cwd().join(".codex")).unwrap();
        let stand_in = CodexStandIn::new(&CodexScript {
            protocol: Some(protocol),
            ..CodexScript::response()
        });
        let destination = bundle.result("run");
        let mut command = stand_in.command(&bundle, &destination);
        let started = monotonic_now();
        let output = command.candidate_output().unwrap();
        let elapsed = monotonic_now() - started;
        let result_directory = destination.join("attempts/000001/result");
        assert!(
            result_directory.join("result.json").is_file(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );

        Self {
            _bundle: bundle,
            result: result_json(&destination),
            result_directory,
            output,
            launch: only_recorded_launch(stand_in.launches()),
            _stand_in: stand_in,
            elapsed,
        }
    }

    fn integer(turn: impl IntoIterator<Item = CodexFrame>) -> Self {
        Self::run(integer_schema(), protocol(turn))
    }

    #[track_caller]
    fn assert_export(&self, expected: &Value) {
        assert_exit(&self.output, 0);
        assert_eq!(self.result["outcome"], "succeeded");
        let export = &self.result["exports"]["result"];
        assert_eq!(export["state"], "available", "{export}");
        let path = self.result_directory.join(export["path"].as_str().unwrap());
        let actual: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(&actual, expected);
    }

    #[track_caller]
    fn assert_failure(&self, code: &str) {
        assert_exit(&self.output, 1);
        assert_eq!(self.result["outcome"], "failed");
        let step = &self.result["steps"][0];
        assert_eq!(step["detail"]["code"], code, "{step}");
        assert_eq!(step["detail"]["phase"], "execution", "{step}");
        assert_eq!(
            self.result["exports"]["result"],
            json!({"state": "unavailable", "reason": "source_failed"}),
        );
        assert!(!self.result_directory.join("exports/0001").exists());
    }

    #[track_caller]
    fn assert_model_failure(&self, failure: &str) {
        self.assert_failure("harness_failed");
        assert_eq!(
            self.result["steps"][0]["diagnostic"]["harnessFailure"], failure,
            "{}",
            self.result["steps"][0],
        );
    }

    #[track_caller]
    fn assert_turns(&self, count: usize, rejections: usize) {
        let turns: Vec<_> = client_frames(&self.launch)
            .into_iter()
            .filter(|frame| frame["method"] == "turn/start")
            .collect();
        assert_eq!(turns.len(), count, "{turns:?}");
        let lead = lead_thread_id(self.launch.process.pid);
        for turn in &turns {
            let params = &turn["params"];
            assert_eq!(params["threadId"], lead);
            for key in ["approvalPolicy", "sandboxPolicy", "approvalsReviewer"] {
                assert!(params.get(key).is_none(), "turn overrides {key}: {turn}");
            }
            let mut schema = params["outputSchema"].clone();
            schema["properties"]["result"]
                .as_object_mut()
                .unwrap()
                .remove("description");
            assert_eq!(
                schema,
                json!({
                    "type": "object",
                    "properties": {"result": {"type": "string"}},
                    "required": ["result"],
                    "additionalProperties": false,
                }),
            );
        }
        if let Some(follow_up) = turns.get(1) {
            let input = follow_up["params"]["input"].as_array().unwrap();
            let [text] = input.as_slice() else {
                panic!("expected one follow-up input: {input:?}");
            };
            assert_eq!(text["type"], "text");
            let feedback = text["text"].as_str().unwrap();
            assert!(!feedback.is_empty());
            assert!(feedback.len() <= MAXIMUM_CORRECTION_BYTES);
        }
        let rejected_results = self
            .observations("value_rejected")
            .into_iter()
            .filter(|payload| payload.starts_with("result ·"))
            .count();
        assert_eq!(rejected_results, rejections);
    }

    fn observations(&self, kind: &str) -> Vec<&str> {
        activity_observations(&self.output.stderr, kind)
    }

    #[track_caller]
    fn assert_input_closed(&self) {
        assert!(self.launch.directory.join("client-eof").is_file());
    }

    fn result_record(&self) -> Value {
        let directories = fs::read_dir(
            self.result_directory
                .parent()
                .unwrap()
                .join("diagnostics/codex-app-server-v1"),
        )
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
        let [invocation] = directories.as_slice() else {
            panic!("expected one Codex diagnostic invocation: {directories:?}");
        };
        serde_json::from_slice(&fs::read(invocation.join("result-record.json")).unwrap()).unwrap()
    }
}

#[test]
fn every_json_root_is_exported_as_submitted() {
    for (kind, value) in [
        ("object", json!({"answer": 7})),
        ("array", json!([7, {"answer": true}])),
        ("string", json!("7")),
        ("number", json!(7)),
        ("boolean", json!(true)),
        ("null", Value::Null),
    ] {
        let envelope = json!({"result": value.to_string()}).to_string();
        let mut item = final_message("final", &envelope);
        match kind {
            "object" => {
                item.as_object_mut().unwrap().remove("phase");
            }
            "array" => item["phase"] = Value::Null,
            _ => {}
        }
        let run = ResultRun::run(
            json!({"type": kind}),
            protocol([INITIAL.item(item), INITIAL.completed()]),
        );
        run.assert_export(&value);
        run.assert_turns(1, 0);
    }
}

#[test]
fn malformed_or_schema_invalid_envelopes_get_one_correction() {
    let schema = json!({"type": ["integer", "object"], "minimum": 1});
    for malformed in [
        "not JSON",
        "```json\n{\"result\":\"7\"}\n```",
        r#"{"result":"1","result":"7"}"#,
        r#"{"result":"7","extra":false}"#,
        r#"{"result":"not JSON"}"#,
        r#"{"result":"{\"answer\":1,\"answer\":7}"}"#,
        ZERO,
    ] {
        let run = ResultRun::run(
            schema.clone(),
            with_follow_up(INITIAL.result(malformed), follow_up_result(SEVEN)),
        );
        run.assert_export(&json!(7));
        run.assert_turns(2, 1);
        let rejection = if malformed == ZERO {
            "schema_rejected"
        } else {
            "malformed"
        };
        assert_eq!(
            run.result_record()["events"],
            json!([rejection, "corrected", "accepted"]),
        );
    }
}

#[test]
fn two_distinct_final_messages_require_one_correction() {
    let run = ResultRun::run(
        integer_schema(),
        with_follow_up(
            [
                INITIAL.message("first", r#"{"result":"1"}"#),
                INITIAL.message("second", SEVEN),
                INITIAL.completed(),
            ],
            follow_up_result(SEVEN),
        ),
    );
    run.assert_export(&json!(7));
    run.assert_turns(2, 1);
}

#[test]
fn a_second_rejection_exhausts_the_correction_and_closes_input() {
    let run = ResultRun::run(
        integer_schema(),
        with_follow_up(INITIAL.result(ZERO), follow_up_result(ZERO)),
    );
    run.assert_failure("missing_result");
    run.assert_turns(2, 2);
    run.assert_input_closed();
    assert_eq!(
        run.result_record(),
        json!({
            "schemaVersion": 1,
            "disposition": "schema_rejected",
            "reason": "correction_limit_reached",
            "asks": 0,
            "corrections": 1,
            "events": ["schema_rejected", "corrected", "schema_rejected"],
        }),
    );
}

#[test]
fn the_result_record_omits_rejected_values_and_feedback() {
    let marker = "private-result-marker";
    let rejected = json!({"result": json!(marker).to_string()}).to_string();
    let run = ResultRun::run(
        integer_schema(),
        with_follow_up(INITIAL.result(&rejected), follow_up_result(SEVEN)),
    );
    run.assert_export(&json!(7));
    let record = run.result_record();
    assert!(!record.to_string().contains(marker));
    assert_eq!(
        record,
        json!({
            "schemaVersion": 1,
            "disposition": "accepted",
            "reason": "accepted",
            "asks": 0,
            "corrections": 1,
            "events": ["schema_rejected", "corrected", "accepted"],
        }),
    );
}

#[test]
fn a_correction_start_error_is_a_protocol_failure_during_execution() {
    let run = ResultRun::run(
        integer_schema(),
        with_follow_up(INITIAL.result(ZERO), [CodexFrame::ReplyError(-32603)]),
    );
    run.assert_failure("harness_protocol_failed");
    run.assert_turns(2, 1);
}

#[test]
fn a_failed_or_interrupted_correction_preserves_its_terminal_failure() {
    for (status, failure) in [("failed", "model_error"), ("interrupted", "model_aborted")] {
        let run = ResultRun::run(
            integer_schema(),
            with_follow_up(
                INITIAL.result(ZERO),
                [
                    CodexFrame::Reply,
                    CodexFrame::TurnStarted,
                    FOLLOW_UP.message("final", SEVEN),
                    FOLLOW_UP.terminal(status, json!([])),
                ],
            ),
        );
        run.assert_model_failure(failure);
        run.assert_turns(2, 1);
    }
}

#[test]
fn an_oversized_result_gets_one_correction() {
    let inner = Value::String("x".repeat(MAXIMUM_RESULT_BYTES)).to_string();
    let envelope = json!({"result": inner}).to_string();
    let run = ResultRun::run(
        json!({"type": ["integer", "string"], "minimum": 1}),
        with_follow_up(INITIAL.result(&envelope), follow_up_result(SEVEN)),
    );
    run.assert_export(&json!(7));
    run.assert_turns(2, 1);
    assert_eq!(
        run.result_record()["events"],
        json!(["too_large", "corrected", "accepted"]),
    );
}

#[test]
fn the_last_completion_of_one_item_supplies_the_result() {
    let run = ResultRun::integer([
        INITIAL.message("same-item", r#"{"result":"1"}"#),
        INITIAL.message("same-item", SEVEN),
        INITIAL.completed(),
    ]);
    run.assert_export(&json!(7));
    run.assert_turns(1, 0);
}

fn async_message(text: &str) -> CodexFrame {
    let mut message = final_message("async", text);
    message["delivery"] = json!("async");
    INITIAL.item(message)
}

fn unanswered_ask() -> [CodexFrame; 3] {
    [
        CodexFrame::Reply,
        CodexFrame::TurnStarted,
        FOLLOW_UP.completed(),
    ]
}

#[test]
fn sc_agentoutcome_7_a_codex_lead_can_answer_an_ask_for_its_result() {
    // SC-AGENTOUTCOME-7
    let run = ResultRun::run(
        integer_schema(),
        with_follow_up([INITIAL.completed()], follow_up_result(SEVEN)),
    );
    run.assert_export(&json!(7));
    run.assert_turns(2, 0);
    assert_eq!(
        run.result_record(),
        json!({
            "schemaVersion": 1,
            "disposition": "accepted",
            "reason": "accepted",
            "asks": 1,
            "corrections": 0,
            "events": ["no_result", "asked", "accepted"],
        }),
    );
}

#[test]
fn result_candidates_require_an_ordinary_final_item_completion() {
    let mut partial = final_message("partial", SEVEN);
    partial["phase"] = json!("partial_answer");
    let prediction = json!({
        "method": "thread/prediction/updated",
        "params": {
            "threadId": LEAD_THREAD,
            "sourceTurnId": TURN_ID,
            "result": {"type": "completed", "text": SEVEN},
        },
    });
    for frames in [
        vec![INITIAL.terminal("completed", json!([final_message("nested", SEVEN)]))],
        vec![prediction.into(), INITIAL.completed()],
        vec![INITIAL.item(partial), INITIAL.completed()],
        vec![async_message(SEVEN), INITIAL.completed()],
        vec![INITIAL.completed()],
    ] {
        let run = ResultRun::run(integer_schema(), with_follow_up(frames, unanswered_ask()));
        run.assert_failure("missing_result");
        run.assert_turns(2, 0);
        let record = run.result_record();
        assert_eq!(record["disposition"], "no_result");
        assert_eq!(record["reason"], "ask_limit_reached");
    }
}

#[test]
fn an_async_message_before_the_final_does_not_supply_the_result() {
    let run = ResultRun::integer(
        [async_message(r#"{"result":"99"}"#)]
            .into_iter()
            .chain(INITIAL.result(SEVEN)),
    );
    run.assert_export(&json!(7));
    run.assert_turns(1, 0);
}

#[test]
fn sc_agentoutcome_4_the_leads_result_decides_when_a_builder_reports() {
    // SC-AGENTOUTCOME-4
    let run = ResultRun::integer(
        BUILDER
            .result(r#"{"result":"99"}"#)
            .into_iter()
            .chain([
                INITIAL.notification("thread/tokenUsage/updated", json!({"tokenUsage": {}})),
                INITIAL.notification(
                    "item/agentMessage/delta",
                    json!({"itemId": "unannounced", "delta": "progress"}),
                ),
                INITIAL.notification(
                    "hook/started",
                    json!({"run": {"id": "unfinished", "eventName": "Stop"}}),
                ),
            ])
            .chain(INITIAL.result(SEVEN)),
    );
    run.assert_export(&json!(7));
    run.assert_turns(1, 0);
    assert_eq!(
        run.observations("harness_event")
            .into_iter()
            .filter(|event| {
                event
                    .split_once('·')
                    .is_some_and(|(_, method)| method.trim() == "turn/completed")
            })
            .count(),
        1,
    );
}

#[test]
fn a_builder_result_does_not_replace_an_absent_or_failed_lead_result() {
    for status in ["completed", "failed"] {
        let turn = BUILDER
            .result(r#"{"result":"99"}"#)
            .into_iter()
            .chain([INITIAL.terminal(status, json!([]))]);
        if status == "completed" {
            let run = ResultRun::run(integer_schema(), with_follow_up(turn, unanswered_ask()));
            run.assert_failure("missing_result");
            run.assert_turns(2, 0);
        } else {
            let run = ResultRun::integer(turn);
            run.assert_model_failure("model_error");
            run.assert_turns(1, 0);
        }
    }
}

#[test]
fn an_accepted_result_is_discarded_if_the_harness_outlives_the_settlement_grace() {
    let mut protocol = protocol(INITIAL.result(SEVEN));
    protocol.stay_alive_after_eof = true;
    let run = ResultRun::run(integer_schema(), protocol);
    run.assert_failure("result_settlement_failed");
    run.assert_turns(1, 0);
    run.assert_input_closed();
    assert!(
        run.elapsed >= SETTLEMENT_GRACE,
        "useful finished after {:?}, before the settlement grace",
        run.elapsed,
    );
    let pid = Pid::from_raw(i32::try_from(run.launch.process.pid).unwrap()).unwrap();
    assert_eq!(test_kill_process(pid), Err(Errno::SRCH));
}
