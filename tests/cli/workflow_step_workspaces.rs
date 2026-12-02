use std::fs;
use std::path::Path;
use std::process::Output;

use serde_json::Value;

use crate::CandidateCommand as _;

use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::harness::assert_exit;
use super::workflow_run::{
    RunBundle, response_claude_code_agent_source, result_step, run, succeeded, workflow_run_schema,
};

const SKIPPED_WORKSPACE: &str = r#"  gate:
    kind: cmd
    command: {argv: ["true"]}
  candidate:
    kind: cmd
    workspace: new
    condition:
      disposition: {node: gate, is: failed}
    command: {argv: [touch, candidate-ran]}
"#;

fn run_json(bundle: &RunBundle, destination: &Path) -> Output {
    let mut args = bundle.args(destination);
    args.insert(args.len() - 1, "--json".to_owned());
    run(&args)
}

fn failed(output: &Output) -> Value {
    assert_exit(output, 1);
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("missing JSON result: {error}\n{output:?}");
    });
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    assert_eq!(terminal["result"]["outcome"], "failed", "{terminal}");
    terminal
}

fn assert_missing_workspace(output: &Output, destination: &Path) {
    let terminal = failed(output);
    assert_eq!(
        result_step(&terminal, "candidate")["state"],
        "skipped",
        "{terminal}"
    );
    let step = result_step(&terminal, "dependent");
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "start", "{step}");
    assert_eq!(
        step["detail"]["code"], "working_directory_unavailable",
        "{step}"
    );
    assert!(!destination.join("workspaces/candidate").exists());
    assert!(!destination.join("workspaces/dependent").exists());
}

#[test]
fn command_cannot_start_in_a_skipped_steps_workspace() {
    let bundle = RunBundle::new(&format!(
        "schemaVersion: 1\nsteps:\n{SKIPPED_WORKSPACE}  dependent:\n    kind: cmd\n    workspace: write\n    dependsOn: [candidate]\n    command: {{argv: [touch, dependent-ran]}}\n"
    ));
    let destination = bundle.result("missing-workspace");

    assert_missing_workspace(&run_json(&bundle, &destination), &destination);
    assert!(!bundle.execution_root().join("candidate-ran").exists());
    assert!(!bundle.execution_root().join("dependent-ran").exists());
}

#[test]
fn agent_cannot_start_in_a_skipped_steps_workspace() {
    let source = response_claude_code_agent_source()
        .replace("steps:\n", &format!("steps:\n{SKIPPED_WORKSPACE}"))
        .replace(
            "  answer:\n    kind: agent\n",
            "  dependent:\n    kind: agent\n    workspace: write\n    dependsOn: [candidate]\n",
        )
        .replace("outputs.answer.response", "outputs.dependent.response");
    let bundle = RunBundle::new(&source);
    bundle.write_source("system.md", "System prompt");
    bundle.write_source("message.md", "Message");
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let destination = bundle.result("agent-missing-workspace");

    let output = claude
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();

    assert_missing_workspace(&output, &destination);
    assert!(claude.launches().is_empty());
}

#[test]
fn a_recovery_handler_runs_in_the_workspace_its_target_left() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  candidate:
    kind: cmd
    workspace: new
    command: {argv: [sh, -c, 'printf target > target.txt; exit 75']}
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - sh
            - -ec
            - |
              cp target.txt handler.txt
              printf '%s' '{"schemaVersion":1,"decision":"gave_up","summary":"Inspected the target.","reason":"Nothing can repair it."}' > "$USEFUL_RECOVERY_RESULT"
"#,
    );
    let destination = bundle.result("handler-workspace");

    let terminal = failed(&run_json(&bundle, &destination));

    let candidate = result_step(&terminal, "candidate");
    assert_eq!(
        candidate["recovery"]["termination"]["kind"], "gave_up",
        "{candidate}"
    );
    assert_eq!(
        fs::read(destination.join("workspaces/candidate/handler.txt")).unwrap(),
        b"target"
    );
    assert!(!bundle.execution_root().join("target.txt").exists());
    assert!(!bundle.execution_root().join("handler.txt").exists());
}

#[test]
fn a_finalizer_runs_in_the_execution_root_after_a_new_step() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  candidate:
    kind: cmd
    workspace: new
    command: {argv: [touch, candidate.txt]}
finalizers:
  finish:
    kind: cmd
    command: {argv: [sh, -ec, 'test ! -e candidate.txt; touch final.txt']}
"#,
    );
    let destination = bundle.result("finalizer-workspace");

    succeeded(&run_json(&bundle, &destination));

    assert!(bundle.execution_root().join("final.txt").is_file());
    assert!(!bundle.execution_root().join("candidate.txt").exists());
    assert!(
        destination
            .join("workspaces/candidate/candidate.txt")
            .is_file()
    );
    assert!(!destination.join("workspaces/candidate/final.txt").exists());
}

#[test]
fn a_path_output_is_relative_to_the_workspace_even_with_a_nested_cwd() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  candidate:
    kind: cmd
    workspace: new
    command: {argv: [mkdir, nested]}
  report:
    kind: cmd
    workspace: write
    dependsOn: [candidate]
    cwd: nested
    command: {argv: [sh, -ec, 'printf from-cwd > report.txt; printf from-workspace > ../report.txt']}
    outputs:
      report: {kind: text, from: path, path: report.txt}
exports:
  report: {ref: outputs.report.report}
"#,
    );
    fs::write(
        bundle.execution_root().join("report.txt"),
        "from-execution-root",
    )
    .unwrap();
    let destination = bundle.result("output-workspace");

    let terminal = succeeded(&run_json(&bundle, &destination));

    let export = terminal["result"]["exports"]["report"]["path"]
        .as_str()
        .unwrap();
    assert_eq!(
        fs::read(destination.join("attempts/000001/result").join(export)).unwrap(),
        b"from-workspace"
    );
}
