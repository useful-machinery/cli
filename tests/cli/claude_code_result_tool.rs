use std::fs;
use std::process::Output;

use serde_json::{Value, json};
use useful_test_support::mcp::{McpToolAnswer, tool_answer};

use crate::CandidateCommand as _;
use crate::claude_code_harness::{
    ClaudeCodeScript, ClaudeCodeStandIn, McpRequest, recorded_mcp_replies,
};
use crate::harness::activity_observations;
use crate::workflow_run::{RunBundle, result_claude_code_agent_source, result_json};

const RESULT_LIMIT: usize = 8 * 1024 * 1024;
const FEEDBACK_LIMIT: usize = 8 * 1024;

struct ResultRun {
    output: Output,
    result: Value,
    export: Option<Value>,
    replies: Vec<Vec<Value>>,
}

impl ResultRun {
    fn run(mut schema: Value, sessions: Vec<Vec<McpRequest>>) -> Self {
        let bundle = RunBundle::new(result_claude_code_agent_source());
        bundle.write_source("system.md", "system");
        bundle.write_source("message.md", "prompt");
        schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
        bundle.write_source("result.schema.json", serde_json::to_vec(&schema).unwrap());
        let stand_in = ClaudeCodeStandIn::new(&ClaudeCodeScript {
            result_tool_sessions: sessions,
            ..ClaudeCodeScript::response()
        });
        let destination = bundle.result("result-tool");
        let output = stand_in
            .command(&bundle, &destination)
            .candidate_output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            destination.is_dir(),
            "stdout: {}\nstderr: {stderr}",
            String::from_utf8_lossy(&output.stdout),
        );
        let result = result_json(&destination);
        let export = result["exports"]["result"]["path"].as_str().map(|path| {
            let exported = fs::read(destination.join("attempts/000001/result").join(path)).unwrap();
            serde_json::from_slice(&exported).unwrap()
        });
        let launches = stand_in.launches();
        assert_eq!(launches.len(), 1, "{stderr}");
        let replies = recorded_mcp_replies(&launches[0]);
        Self {
            output,
            result,
            export,
            replies,
        }
    }

    #[track_caller]
    fn assert_export(&self, expected: &Value) {
        assert_eq!(
            self.output.status.code(),
            Some(0),
            "{}\n{}",
            self.result,
            String::from_utf8_lossy(&self.output.stderr),
        );
        assert_eq!(self.result["outcome"], "succeeded");
        assert_eq!(self.result["exports"]["result"]["state"], "available");
        assert_eq!(self.export.as_ref(), Some(expected));
    }

    #[track_caller]
    fn assert_missing_result(&self) {
        assert_eq!(self.output.status.code(), Some(1), "{}", self.result);
        assert_eq!(self.result["outcome"], "failed");
        assert_eq!(self.result["steps"][0]["detail"]["code"], "missing_result");
        assert_eq!(
            self.result["exports"]["result"],
            json!({"state": "unavailable", "reason": "source_failed"}),
        );
        assert!(self.export.is_none());
    }

    fn assert_submission_activity(&self, expected: &[&str]) {
        let activity: Vec<_> = self
            .output
            .stderr
            .split(|&byte| byte == b'\n')
            .filter_map(|line| {
                if activity_observations(line, "diagnostic")
                    .iter()
                    .any(|payload| payload.starts_with("information ·"))
                {
                    Some("information")
                } else if activity_observations(line, "value_rejected")
                    .iter()
                    .any(|payload| payload.starts_with("result ·"))
                {
                    Some("value_rejected")
                } else {
                    None
                }
            })
            .collect();
        // The initialization frame also reports the permission mode at information level.
        let (permission_mode, submissions) = activity.split_first().unwrap();
        assert_eq!(*permission_mode, "information");
        assert_eq!(submissions, expected);
    }
}

fn request(method: &str, params: Value) -> McpRequest {
    McpRequest {
        method: method.to_owned(),
        params,
    }
}

fn submit_arguments(arguments: Value) -> McpRequest {
    request(
        "tools/call",
        json!({"name": "submit", "arguments": arguments}),
    )
}

fn submit(result: Value) -> McpRequest {
    submit_arguments(json!({"submission": {"result": result}}))
}

fn submission_answers(session: &[Value]) -> Vec<McpToolAnswer> {
    let (initialized, replies) = session.split_first().unwrap();
    assert_eq!(initialized["serverInfo"]["name"], "useful_workflow_result");
    replies
        .iter()
        .map(|reply| tool_answer(&reply["result"]).unwrap())
        .collect()
}

#[test]
fn last_accepted_submission_wins_and_each_submission_emits_activity() {
    let run = ResultRun::run(
        json!({"type": "integer", "minimum": 1}),
        vec![vec![
            submit(json!(0)),
            submit(json!(3)),
            submit(json!(5)),
            submit(json!(0)),
        ]],
    );
    let answers = submission_answers(&run.replies[0]);
    let errors: Vec<_> = answers.iter().map(|answer| answer.is_error).collect();
    assert_eq!(errors, [true, false, false, true]);
    run.assert_export(&json!(5));
    run.assert_submission_activity(&[
        "value_rejected",
        "information",
        "information",
        "value_rejected",
    ]);
}

#[test]
fn accepts_and_exports_every_json_root() {
    for (kind, value) in [
        ("object", json!({"nested": ["value", null]})),
        ("array", json!(["value", 7, false])),
        ("string", json!("7")),
        ("number", json!(2.5)),
        ("boolean", json!(true)),
        ("null", Value::Null),
    ] {
        let run = ResultRun::run(json!({"type": kind}), vec![vec![submit(value.clone())]]);
        let answers = submission_answers(&run.replies[0]);
        assert_eq!(answers.len(), 1, "{kind}");
        assert!(!answers[0].is_error, "{kind}");
        run.assert_export(&value);
    }
}

#[test]
fn oversized_submission_gets_bounded_feedback_and_can_be_corrected() {
    let run = ResultRun::run(
        json!({"type": "string"}),
        vec![vec![
            submit(json!("x".repeat(RESULT_LIMIT + 1))),
            submit(json!("kept")),
        ]],
    );
    let answers = submission_answers(&run.replies[0]);
    assert_eq!(answers.len(), 2);
    assert!(answers[0].is_error);
    assert!((1..=FEEDBACK_LIMIT).contains(&answers[0].text.len()));
    assert!(!answers[1].is_error);
    run.assert_export(&json!("kept"));
    run.assert_submission_activity(&["value_rejected", "information"]);
}

#[test]
fn successful_turn_without_an_accepted_submission_fails_with_missing_result() {
    let schema = json!({"type": "integer", "minimum": 1});
    let no_submission = ResultRun::run(schema.clone(), vec![vec![]]);
    assert!(submission_answers(&no_submission.replies[0]).is_empty());
    no_submission.assert_missing_result();

    let rejected = ResultRun::run(
        schema,
        vec![vec![
            submit_arguments(json!({"submission": {}})),
            submit(json!(0)),
        ]],
    );
    let answers = submission_answers(&rejected.replies[0]);
    let errors: Vec<_> = answers.iter().map(|answer| answer.is_error).collect();
    assert_eq!(errors, [true, true]);
    rejected.assert_missing_result();
    rejected.assert_submission_activity(&["value_rejected", "value_rejected"]);
}

#[test]
fn result_tool_lists_submit_and_remains_available_after_restart() {
    let run = ResultRun::run(
        json!({"type": "integer"}),
        vec![
            vec![
                request("tools/list", json!({})),
                request("unknown", json!({})),
                request("tools/call", json!({"name": "unknown", "arguments": {}})),
            ],
            vec![request("tools/list", json!({})), submit(json!(7))],
        ],
    );
    assert_eq!(run.replies.len(), 2);
    for session in &run.replies {
        assert_eq!(session[0]["serverInfo"]["name"], "useful_workflow_result");
        let tools = session[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "submit");
    }
    assert_eq!(run.replies[0][2]["error"]["code"], -32601);
    assert_eq!(run.replies[0][3]["error"]["code"], -32602);
    assert!(!tool_answer(&run.replies[1][2]["result"]).unwrap().is_error);
    run.assert_export(&json!(7));
}
