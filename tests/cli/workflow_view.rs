use crate::CandidateCommand;
#[cfg(target_os = "linux")]
use base64::Engine as _;
#[cfg(target_os = "linux")]
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read as _;
#[cfg(target_os = "linux")]
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Output;
#[cfg(target_os = "linux")]
use std::process::Stdio;

#[cfg(target_os = "linux")]
use nix::fcntl::{FcntlArg, fcntl};
#[cfg(target_os = "linux")]
use nix::unistd::pipe;
#[cfg(target_os = "linux")]
use rustix::fd::OwnedFd;
#[cfg(target_os = "linux")]
use rustix::process::{Pid, Signal, kill_process};
#[cfg(target_os = "linux")]
use rustix::termios::Winsize;

#[cfg(target_os = "linux")]
use super::poll_until;
#[cfg(target_os = "linux")]
use super::terminal::{TerminalExit, TerminalSession};
use super::workflow_definition::read_json;
use super::workflow_run::{
    CHILD_TREE_DECIDE, CHILD_TREE_ROOT, FIRST_OF_WORKFLOW, RunBundle, child_tree, child_tree_args,
    isolated_command, run, run_with_branch,
};
#[cfg(target_os = "linux")]
use super::workflow_run::{finalizer_signal_bundle, signal_bundle};
use super::workflow_status::RunFileDamage;

pub(super) fn workflow_view_schema() -> jsonschema::Validator {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../../schemas/workflow-view-result-v1.schema.json"
    ))
    .unwrap();
    jsonschema::draft202012::new(&schema).unwrap()
}

pub(super) fn view_args(run_directory: &Path, options: &[&str]) -> Vec<String> {
    let mut args = vec![
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ];
    args.extend(options.iter().map(|option| (*option).to_owned()));
    args
}

#[cfg(target_os = "linux")]
pub(super) fn retry_args(run_directory: &Path, execution_root: &Path) -> Vec<String> {
    vec![
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        run_directory.to_string_lossy().into_owned(),
        "--all".to_owned(),
        "--execution-root".to_owned(),
        execution_root.to_string_lossy().into_owned(),
        "--plain".to_owned(),
        "--color".to_owned(),
        "never".to_owned(),
    ]
}

#[cfg(target_os = "linux")]
fn status_args(run_directory: &Path) -> Vec<String> {
    vec![
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        run_directory.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ]
}

#[cfg(target_os = "linux")]
fn durable_files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, directory: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut children = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        children.sort();
        for child in children {
            if child.is_dir() {
                visit(root, &child, files);
            } else {
                files.insert(
                    child.strip_prefix(root).unwrap().to_owned(),
                    fs::read(child).unwrap(),
                );
            }
        }
    }

    let mut files = BTreeMap::new();
    visit(root, root, &mut files);
    files
}

fn successful_run(name: &str) -> (RunBundle, PathBuf) {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  complete:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n",
    );
    let run_directory = bundle.result(name);
    let produced = run(&bundle.args(&run_directory));
    assert!(
        produced.status.success(),
        "{}",
        String::from_utf8_lossy(&produced.stderr)
    );
    (bundle, run_directory)
}

#[cfg(target_os = "linux")]
#[test]
fn automatic_and_explicit_plain_and_json_are_complete_frozen_snapshots() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  complete:\n    kind: cmd\n    command:\n      argv: [\"printf\", \"unique-retained-payload\"]\n",
    );
    let run_directory = bundle.result("noninteractive-success");
    let produced = run(&bundle.args(&run_directory));
    assert!(produced.status.success());
    let before = durable_files(&run_directory);

    let automatic = isolated_command(&view_args(&run_directory, &[]))
        .env("TERM", "xterm")
        .candidate_output()
        .unwrap();
    let explicit = isolated_command(&view_args(&run_directory, &["--plain", "--color", "never"]))
        .candidate_output()
        .unwrap();
    assert!(automatic.status.success());
    assert!(explicit.status.success());
    assert_eq!(automatic.stdout, explicit.stdout);
    assert!(automatic.stderr.is_empty());
    assert!(explicit.stderr.is_empty());
    assert!(!automatic.stdout.contains(&0x1b));
    let plain = String::from_utf8(automatic.stdout).unwrap();
    for expected in [
        "attempt 1 of 1 · current · initial · state succeeded · outcome succeeded",
        "workflow main.yaml · 1 node · concurrency 1",
        "ordinary phase",
        "node complete · role step · kind cmd · policy required · state succeeded",
        "terminal counts: 1 succeeded",
        "result succeeded",
    ] {
        assert!(plain.contains(expected), "missing {expected:?}: {plain:?}");
    }
    for excluded in [
        "unique-retained-payload",
        "stdout",
        "stderr",
        "argv",
        "exports",
        "observed",
        "transition",
    ] {
        assert!(!plain.contains(excluded), "plain exposed {excluded:?}");
    }

    let colored = isolated_command(&view_args(
        &run_directory,
        &["--plain", "--color", "always"],
    ))
    .candidate_output()
    .unwrap();
    assert!(colored.status.success());
    assert!(colored.stderr.is_empty());
    assert!(colored.stdout.contains(&0x1b));
    let no_color = isolated_command(&view_args(&run_directory, &["--plain"]))
        .env("TERM", "xterm")
        .env("NO_COLOR", "1")
        .candidate_output()
        .unwrap();
    assert!(no_color.status.success());
    assert!(!no_color.stdout.contains(&0x1b));

    let mut json_outputs = Vec::new();
    for color in ["auto", "always", "never"] {
        let output = isolated_command(&view_args(&run_directory, &["--json", "--color", color]))
            .candidate_output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(!output.stdout.contains(&0x1b));
        assert!(output.stdout.ends_with(b"\n"));
        assert!(!output.stdout[..output.stdout.len() - 1].ends_with(b"\n"));
        json_outputs.push(output.stdout);
    }
    assert_eq!(json_outputs[0], json_outputs[1]);
    assert_eq!(json_outputs[1], json_outputs[2]);
    let view: serde_json::Value = serde_json::from_slice(&json_outputs[0]).unwrap();
    let selected_result = run_directory.join("attempts/000001/result/result.json");
    let expected_result: serde_json::Value =
        serde_json::from_slice(&fs::read(selected_result).unwrap()).unwrap();
    assert!(workflow_view_schema().is_valid(&view));
    assert_eq!(view["schemaVersion"], 1);
    assert_eq!(view["command"], "useful workflow run view");
    assert_eq!(view["outcome"], "view");
    assert_eq!(view["exitStatus"], 0);
    assert_eq!(view["currentAttemptNumber"], 1);
    assert_eq!(view["attemptNumber"], 1);
    assert_eq!(view["selection"], "current");
    assert_eq!(view["trigger"], "initial");
    assert_eq!(view["attemptState"], "succeeded");
    assert_eq!(view["result"], expected_result);

    let plain =
        TerminalSession::start(&view_args(&run_directory, &["--plain", "--color", "never"]))
            .finish();
    assert!(plain.status.success());
    assert!(
        String::from_utf8(plain.output)
            .unwrap()
            .contains("ordinary phase")
    );
    assert_eq!(plain.alternate_entries, 0);
    let json = TerminalSession::start(&view_args(&run_directory, &["--json"])).finish();
    assert!(json.status.success());
    assert!(serde_json::from_slice::<serde_json::Value>(&json.output).is_ok());
    assert_eq!(json.alternate_entries, 0);
    assert_eq!(durable_files(&run_directory), before);
}

// `valid/recovery-handler-launch-diagnostic.json` carries a recovery handler's
// `command_launch_failed` diagnostic, and
// `invalid/recovery-handler-launch-diagnostic-slug.json` is refused for its `launchFailure`
// that is no slug.
#[test]
fn closed_workflow_view_schema_accepts_valid_and_rejects_invalid_fixtures() {
    let validator = workflow_view_schema();
    let root = crate::fixture_root().join("tests/fixtures/workflow-view/v1");
    for (category, valid) in [("valid", true), ("invalid", false)] {
        let mut fixtures = std::fs::read_dir(root.join(category))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        fixtures.sort_unstable_by_key(std::fs::DirEntry::file_name);
        assert!(!fixtures.is_empty());
        for fixture in fixtures {
            let value: serde_json::Value =
                serde_json::from_slice(&std::fs::read(fixture.path()).unwrap()).unwrap();
            assert_eq!(
                validator.is_valid(&value),
                valid,
                "unexpected schema result for {}",
                fixture.path().display()
            );
        }
    }

    // Only a failed node carries a closed, non-empty `diagnostic`.
    let succeeded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("valid/success-current.json")).unwrap())
            .unwrap();
    let detail = serde_json::json!({"phase": "execution", "code": "harness_failed"});
    let mut failed = succeeded.clone();
    failed["attemptState"] = "workflow_failed".into();
    failed["result"]["outcome"] = "failed".into();
    failed["result"]["primaryIssue"] = serde_json::json!({
        "node": {"id": "complete", "role": "step"},
        "state": "failed",
        "detail": detail,
    });
    let step = failed["result"]["steps"][0].as_object_mut().unwrap();
    step.insert("kind".to_owned(), "agent".into());
    step.insert("state".to_owned(), "failed".into());
    step.insert("detail".to_owned(), detail);
    step.remove("commandOutput");
    step.insert(
        "diagnostic".to_owned(),
        serde_json::json!({
            "harnessError": "rate_limited",
            "harnessFailure": "model_error",
            "httpStatus": 429,
            "resetsAt": "2025-10-24T20:00:00Z"
        }),
    );
    assert!(validator.is_valid(&failed), "{failed}");
    let mut on_succeeded = succeeded;
    on_succeeded["result"]["steps"][0]["diagnostic"] =
        serde_json::json!({"harnessFailure": "model_error"});
    let mut unknown_member = failed.clone();
    unknown_member["result"]["steps"][0]["diagnostic"]["message"] = "provider text".into();
    let mut empty = failed;
    empty["result"]["steps"][0]["diagnostic"] = serde_json::json!({});
    for invalid in [on_succeeded, unknown_member, empty] {
        assert!(!validator.is_valid(&invalid), "{invalid}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn workflow_view_schema_accepts_valid_tilde_workflow_path() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  complete:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n",
    );
    fs::rename(
        bundle.source_root().join("main.yaml"),
        bundle.source_root().join("~"),
    )
    .unwrap();
    let run_directory = bundle.result("tilde-workflow-path");
    let produced = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "create".to_owned(),
        "--path".to_owned(),
        bundle.source_root().to_string_lossy().into_owned(),
        "--execution-root".to_owned(),
        bundle.execution_root().to_string_lossy().into_owned(),
        "--run-dir".to_owned(),
        run_directory.to_string_lossy().into_owned(),
        "--workflow".to_owned(),
        "~".to_owned(),
        "--plain".to_owned(),
    ]);
    assert!(
        produced.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );

    let viewed = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap();
    assert!(viewed.status.success());
    let document: serde_json::Value = serde_json::from_slice(&viewed.stdout).unwrap();
    assert_eq!(document["result"]["workflow"]["path"], "~");
    assert!(
        workflow_view_schema().is_valid(&document),
        "a successful workflow view document must validate against its public schema"
    );
}

#[test]
fn view_accepts_explicit_noninteractive_modes_and_rejects_their_conflict() {
    let missing = tempfile::tempdir().unwrap().path().join("missing-run");

    let plain = isolated_command(&view_args(&missing, &["--plain"]))
        .candidate_output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(1));
    assert!(plain.stdout.is_empty());
    assert!(String::from_utf8_lossy(&plain.stderr).contains("run_directory_unavailable"));

    let json = isolated_command(&view_args(&missing, &["--json"]))
        .candidate_output()
        .unwrap();
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stderr.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&error));
    assert_eq!(error["outcome"], "error");
    assert_eq!(error["error"]["code"], "run_directory_unavailable");
    assert!(error.get("runDirectory").is_none());

    let conflict = isolated_command(&view_args(&missing, &["--plain", "--json"]))
        .candidate_output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    assert!(conflict.stdout.is_empty());
}

#[test]
fn plain_view_shows_the_source_a_first_of_took_and_refuses_one_the_state_does_not_hold() {
    let bundle = RunBundle::new(FIRST_OF_WORKFLOW);
    let (produced, run_directory) = run_with_branch(&bundle, "first-of", "a");
    assert!(produced.status.success(), "{produced:?}");

    let plain = isolated_command(&view_args(&run_directory, &["--plain", "--color", "never"]))
        .candidate_output()
        .unwrap();
    assert!(plain.status.success(), "{plain:?}");
    let plain = String::from_utf8(plain.stdout).unwrap();
    let lines = plain.lines().collect::<Vec<_>>();
    let row = lines
        .iter()
        .position(|line| line.starts_with("- node c "))
        .unwrap_or_else(|| panic!("{plain}"));
    let source = lines.get(row + 1).copied().unwrap_or_default();
    assert!(
        source.contains("outputs.a.result")
            && source.replace("outputs.a.result", "").contains("result"),
        "{plain}"
    );
    assert_eq!(plain.matches("outputs.a.result").count(), 1, "{plain}");

    // A source the attempt's state does not record makes the result invalid.
    let state_path = run_directory.join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    let consumer = state["attempts"][0]["progress"]["steps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|step| step["id"] == "c")
        .unwrap();
    consumer["inputSources"][0]["ref"] = serde_json::json!("outputs.b.result");
    let mut bytes = serde_json::to_vec_pretty(&state).unwrap();
    bytes.push(b'\n');
    std::fs::write(state_path, bytes).unwrap();
    let refused = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let refused: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&refused), "{refused}");
    assert_eq!(
        refused["error"]["code"], "published_result_invalid",
        "{refused}"
    );
}

#[test]
fn archived_step_condition_blockers_require_unavailable_outputs() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  ok:
    kind: cmd
    command: {argv: ["/bin/sh", "-c", "printf x > ready.txt"]}
    outputs:
      ready: {kind: text, from: path, path: ready.txt}
  zfail:
    kind: cmd
    dependsOn: [ok]
    command: {argv: ["/bin/sh", "-c", "exit 4"]}
    outputs:
      v: {kind: text, from: path, path: v.txt}
      w: {kind: text, from: path, path: w.txt}
  condonz:
    kind: cmd
    condition:
      all:
        - equals: [{ref: outputs.ok.ready}, {value: x}]
        - equals: [{ref: outputs.zfail.v}, {value: x}]
    command: {argv: ["true"]}
  mixed:
    kind: cmd
    dependsOn: [zfail]
    condition:
      equals: [{ref: outputs.zfail.v}, {value: x}]
    inputs:
      value: {ref: outputs.zfail.w}
    command: {argv: ["true"]}
"#,
    );
    let run_directory = bundle.result("step-condition-blockers");
    let produced = run(&bundle.args(&run_directory));
    assert_eq!(produced.status.code(), Some(1), "{produced:?}");

    let viewed = run(&view_args(&run_directory, &["--json"]));
    let view: serde_json::Value = serde_json::from_slice(&viewed.stdout).unwrap();
    assert_eq!(viewed.status.code(), Some(0), "{view}");
    let schema = workflow_view_schema();
    assert!(schema.is_valid(&view), "{view}");
    let steps = view["result"]["steps"].as_array().unwrap();
    for (id, prerequisites) in [
        (
            "condonz",
            serde_json::json!([{"kind": "condition", "ref": "outputs.zfail.v"}]),
        ),
        (
            "mixed",
            serde_json::json!([
                {"kind": "control", "node": "zfail"},
                {"kind": "condition", "ref": "outputs.zfail.v"},
                {"kind": "body", "ref": "outputs.zfail.w"},
            ]),
        ),
    ] {
        let step = steps.iter().find(|step| step["id"] == id).unwrap();
        assert_eq!(step["state"], "blocked", "{step}");
        assert_eq!(step["detail"]["prerequisites"], prerequisites, "{step}");
    }
    let plain = run(&view_args(&run_directory, &["--plain", "--color", "never"]));
    assert_eq!(plain.status.code(), Some(0), "{plain:?}");
    let text = String::from_utf8(plain.stdout).unwrap();
    assert!(text.contains("condition outputs.zfail.v"), "{text}");

    let state_path = run_directory.join("state.json");
    let result_path = run_directory.join("attempts/000001/result/result.json");
    let mut state = read_json(&state_path);
    let mut result = read_json(&result_path);
    write_attempt_json(&state_path, &state);
    write_attempt_json(&result_path, &result);
    let rewritten = run(&view_args(&run_directory, &["--json"]));
    assert_eq!(rewritten.status.code(), Some(0), "{rewritten:?}");

    // A declared condition source whose producer succeeded cannot be a blocker.
    for steps in [
        &mut state["attempts"][0]["progress"]["steps"],
        &mut result["steps"],
    ] {
        let blocked = steps
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|step| step["id"] == "condonz")
            .unwrap();
        blocked["detail"]["prerequisites"][0]["ref"] = serde_json::json!("outputs.ok.ready");
    }
    write_attempt_json(&state_path, &state);
    write_attempt_json(&result_path, &result);
    assert_view_error(
        &json_view_error(&run_directory),
        &schema,
        "published_result_invalid",
        None,
    );
}

#[test]
fn archived_finalizers_show_condition_blockers_and_failures() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
inputs:
  left: {kind: json}
steps:
  zfail:
    kind: cmd
    command: {argv: ["/bin/sh", "-c", "exit 4"]}
    outputs:
      v: {kind: text, from: path, path: v.txt}
finalizers:
  guarded:
    kind: cmd
    condition: {equals: [{ref: outputs.zfail.v}, {value: x}]}
    command: {argv: ["true"]}
  broken:
    kind: cmd
    condition: {equals: [{ref: inputs.left, pointer: /missing}, {value: 1}]}
    inputs: {value: {ref: outputs.zfail.v}}
    command: {argv: ["true"]}
"#,
    );
    let run_directory = bundle.result("finalizer-conditions");
    let mut args = bundle.args(&run_directory);
    args.extend(["--input-json", "left", "{}"].map(str::to_owned));
    let produced = run(&args);
    assert_eq!(produced.status.code(), Some(1), "{produced:?}");

    let viewed = run(&view_args(&run_directory, &["--json"]));
    let view: serde_json::Value = serde_json::from_slice(&viewed.stdout).unwrap();
    assert_eq!(viewed.status.code(), Some(0), "{view}");
    assert!(workflow_view_schema().is_valid(&view), "{view}");
    let finalizers = view["result"]["finalization"]["finalizers"]
        .as_array()
        .unwrap();
    let guarded = finalizers
        .iter()
        .find(|node| node["id"] == "guarded")
        .unwrap();
    assert_eq!(guarded["state"], "blocked", "{guarded}");
    assert_eq!(
        guarded["detail"]["prerequisites"],
        serde_json::json!([{"kind": "condition", "ref": "outputs.zfail.v"}]),
        "{guarded}"
    );
    let broken = finalizers
        .iter()
        .find(|node| node["id"] == "broken")
        .unwrap();
    assert_eq!(broken["state"], "failed", "{broken}");
    assert_eq!(broken["detail"]["phase"], "condition", "{broken}");
    assert_eq!(broken["detail"]["code"], "json_pointer_missing", "{broken}");
}

// `view` looks under the home alone, so an ID the home lacks is `run_not_found` naming `useful
// workflow run show`, which reads a Cloud run, and nothing is sent to the deployment in effect.
#[test]
fn json_view_refuses_an_unknown_run_id_with_its_error_document() {
    let home = tempfile::tempdir().unwrap();
    let server = super::ScriptedServer::respond(Vec::new());
    let credentials = super::private_credential_directory();
    let credential_path = credentials.path().join("credentials.json");
    let mut command = isolated_command(&view_args(
        Path::new("run_7zzzzzzzzzzzzzzzzzzzzzzzzz"),
        &["--json"],
    ));
    command
        .env("USEFUL_HOME", home.path())
        .env("USEFUL_ORG", "acme-research");
    for (name, value) in
        super::deployment_environment(&server.api_url, credential_path.to_str().unwrap())
    {
        command.env(name, value);
    }
    let output = command.candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&error), "{error}");
    assert_eq!(error["command"], "useful workflow run view");
    assert_eq!(error["outcome"], "error");
    assert_eq!(error["error"]["code"], "run_not_found", "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("useful workflow run show")),
        "{error}"
    );
    assert!(error.get("runDirectory").is_none(), "{error}");
    assert!(server.finish().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn every_ineligible_automatic_terminal_arrangement_continues_to_plain_loading() {
    let missing = tempfile::tempdir().unwrap().path().join("missing-run");
    let args = view_args(&missing, &[]);
    for (stdin_terminal, stdout_terminal, term) in [
        (false, true, Some("xterm")),
        (true, false, Some("xterm")),
        (true, true, None),
        (true, true, Some("")),
        (true, true, Some("dumb")),
    ] {
        let output = run_with_terminal_arrangement(&args, stdin_terminal, stdout_terminal, term);

        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("run_directory_unavailable"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("requires terminal"));
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn an_ineligible_automatic_arrangement_continues_to_plain_loading() {
    let missing = tempfile::tempdir().unwrap().path().join("missing-run");
    let output = isolated_command(&view_args(&missing, &[]))
        .env("TERM", "xterm")
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("run_directory_unavailable"));
}

#[cfg(target_os = "linux")]
#[test]
fn view_selects_current_and_historical_attempts_without_blocking_status_or_retry() {
    let argv = serde_json::to_string(&[
        "sh",
        "-c",
        "if test -f first-attempt-complete; then printf current-success; else printf historical-failure >&2; : > first-attempt-complete; exit 17; fi",
    ])
    .unwrap();
    let bundle = RunBundle::new(&format!(
        "schemaVersion: 1\nsteps:\n  execute:\n    kind: cmd\n    command:\n      argv: {argv}\n"
    ));
    let run_directory = bundle.result("history");
    let initial = run(&bundle.args(&run_directory));
    assert_eq!(initial.status.code(), Some(1));
    fs::remove_file(bundle.source_root().join("main.yaml")).unwrap();

    let failed_before = durable_files(&run_directory);
    let mut failed_view = TerminalSession::start(&view_args(&run_directory, &[]));
    failed_view.wait_for("initial failed attempt", |screen| {
        screen.alternate()
            && screen.contains("attempt 1 of 1 · current at snapshot · initial")
            && screen.contains("attempt state workflow_failed · outcome failed")
    });
    assert!(finish_view(failed_view, b"q").status.success());
    assert_eq!(durable_files(&run_directory), failed_before);

    let retried = run(&retry_args(&run_directory, bundle.execution_root()));
    assert!(
        retried.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&retried.stdout),
        String::from_utf8_lossy(&retried.stderr)
    );

    let settled_before = durable_files(&run_directory);
    let mut current_view = TerminalSession::start(&view_args(&run_directory, &[]));
    current_view.wait_for("current succeeded attempt", |screen| {
        screen.alternate()
            && screen.contains("attempt 2 of 2 · current at snapshot")
            && screen.contains("attempt state succeeded · outcome succeeded")
    });
    let status = isolated_command(&status_args(&run_directory))
        .candidate_output()
        .unwrap();
    assert!(status.status.success());
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["state"]["currentAttemptNumber"], 2);
    assert_eq!(status["state"]["attempts"][0]["state"], "workflow_failed");
    assert_eq!(status["state"]["attempts"][1]["state"], "succeeded");
    assert!(finish_view(current_view, b"q").status.success());

    let mut historical_view = TerminalSession::start(&view_args(
        &run_directory,
        &["--attempt", "1", "--color", "never"],
    ));
    historical_view.wait_for("historical failed attempt", |screen| {
        screen.alternate()
            && screen.contains("attempt 1 of 2 · historical · initial")
            && screen.contains("attempt state workflow_failed · outcome failed")
    });
    assert!(finish_view(historical_view, b"q").status.success());

    for (options, attempt_number, selection, state, outcome) in [
        (vec!["--json"], 2, "current", "succeeded", "succeeded"),
        (
            vec!["--json", "--attempt", "1"],
            1,
            "historical",
            "workflow_failed",
            "failed",
        ),
    ] {
        let output = isolated_command(&view_args(&run_directory, &options))
            .candidate_output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(workflow_view_schema().is_valid(&value));
        assert_eq!(value["currentAttemptNumber"], 2);
        assert_eq!(value["attemptNumber"], attempt_number);
        assert_eq!(value["selection"], selection);
        assert_eq!(value["attemptState"], state);
        assert_eq!(value["result"]["attemptNumber"], attempt_number);
        assert_eq!(value["result"]["outcome"], outcome);
    }
    let failed_plain = isolated_command(&view_args(
        &run_directory,
        &["--plain", "--attempt", "1", "--color", "never"],
    ))
    .candidate_output()
    .unwrap();
    assert!(failed_plain.status.success());
    assert!(failed_plain.stderr.is_empty());
    assert!(String::from_utf8_lossy(&failed_plain.stdout).contains("primary issue:"));
    assert_eq!(durable_files(&run_directory), settled_before);
}

#[test]
fn json_view_carries_resolved_export_presentation_valid_against_its_schema() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  report:
    kind: cmd
    command:
      argv: ["/bin/sh", "-c", "printf 'Weekly report' > title.txt && printf body > report.md"]
    outputs:
      title:
        kind: text
        from: path
        path: title.txt
      body:
        kind: file
        from: path
        path: report.md
        mediaType: text/markdown
finalizers:
  notes:
    kind: cmd
    when: [succeeded]
    command:
      argv: ["/bin/sh", "-c", "exit 5"]
    outputs:
      notes:
        kind: file
        from: path
        path: notes.md
        mediaType: text/markdown
  summarize:
    kind: cmd
    failurePolicy: advisory
    when: [succeeded]
    command:
      argv: ["/bin/sh", "-c", "printf summary > summary.txt; exit 3"]
    outputs:
      summary:
        kind: text
        from: path
        path: summary.txt
exports:
  report:
    ref: outputs.report.body
    presentation:
      title:
        ref: outputs.report.title
      description:
        ref: outputs.summarize.summary
  notes:
    ref: outputs.notes.notes
    presentation:
      title:
        value: Notes
"#,
    );
    let run_directory = bundle.result("resolved-presentation");
    let produced = run(&bundle.args(&run_directory));
    assert!(
        run_directory
            .join("attempts/000001/result/result.json")
            .is_file(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );

    let output = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let view: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let schema = workflow_view_schema();
    let errors = schema
        .iter_errors(&view)
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect::<Vec<_>>();
    assert!(errors.is_empty(), "{errors:#?}");
    let exports = &view["result"]["exports"];
    assert_eq!(exports["report"]["state"], "available");
    assert_eq!(
        exports["report"]["presentation"],
        serde_json::json!({
            "title": {"state": "available", "value": "Weekly report"},
            "description": {"state": "unavailable", "reason": "source_failed"}
        })
    );
    assert_eq!(
        exports["notes"],
        serde_json::json!({
            "state": "unavailable",
            "reason": "source_failed",
            "presentation": {"title": {"state": "available", "value": "Notes"}}
        })
    );
}

#[cfg(target_os = "linux")]
#[test]
fn archived_finalization_is_ordered_and_presented_as_a_distinct_phase() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  fail:
    kind: cmd
    command:
      argv: ["/bin/sh", "-c", "exit 17"]
finalizers:
  cleanup:
    kind: cmd
    command:
      argv: ["true"]
"#,
    );
    let run_directory = bundle.result("finalized");
    let produced = run(&bundle.args(&run_directory));
    assert_eq!(
        produced.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );

    let mut view = TerminalSession::start(&view_args(&run_directory, &["--color", "never"]));
    let ordinary_and_finalization = view.wait_for("archived phases", |screen| {
        screen.alternate()
            && screen.contains("ordinary phase")
            && screen.contains("finalization phase · trigger failed")
    });
    let ordinary = ordinary_and_finalization
        .rows()
        .position(|row| row.contains("ordinary phase"))
        .unwrap();
    let finalization = ordinary_and_finalization
        .rows()
        .position(|row| row.contains("finalization phase · trigger failed"))
        .unwrap();
    assert!(ordinary < finalization, "{ordinary_and_finalization:?}");
    view.press(b"j");
    view.wait_for("selected finalizer and archived trigger", |screen| {
        screen.contains("finalization trigger failed · 0 issues")
            && screen.contains("finalizer · true")
    });
    assert!(finish_view(view, b"q").status.success());
    let plain = isolated_command(&view_args(&run_directory, &["--plain", "--color", "never"]))
        .candidate_output()
        .unwrap();
    assert!(plain.status.success());
    assert!(plain.stderr.is_empty());
    let plain = String::from_utf8(plain.stdout).unwrap();
    assert!(plain.contains("ordinary phase"));
    assert!(plain.contains("finalization phase · trigger failed"));
    assert!(plain.contains("node cleanup · role finalizer"));
    assert!(plain.contains("finalization: trigger failed · 0 issues · complete"));
    let json = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap();
    assert!(json.status.success());
    assert!(json.stderr.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&json));
    assert!(json["result"]["finalization"].is_object());
    let state_path = run_directory.join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    state["attempts"][0]["finalization"]["trigger"] = serde_json::json!("succeeded");
    let mut bytes = serde_json::to_vec_pretty(&state).unwrap();
    bytes.push(b'\n');
    fs::write(state_path, bytes).unwrap();
    let invalid = TerminalSession::start(&view_args(&run_directory, &[])).finish();
    assert_eq!(invalid.status.code(), Some(1));
    assert!(
        invalid.primary.text().contains("published_result_invalid"),
        "{invalid:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn archived_finalization_cancellation_uses_the_ordinary_trigger() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bundle = finalizer_signal_bundle();
    let run_directory = bundle.result("cancelled-finalization");
    let child = isolated_command(&bundle.args(&run_directory))
        .env(
            "WORKFLOW_RUN_FIXTURE_SOCKET",
            listener.local_addr().unwrap().to_string(),
        )
        .env("WORKFLOW_RUN_FIXTURE_MODE", "signal-exit")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let (mut control, _) = listener.accept().unwrap();
    let mut ready = [0_u8; 1];
    control.read_exact(&mut ready).unwrap();
    assert_eq!(ready, [1]);
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(pid, Signal::INT).unwrap();
    let produced = child.wait_with_output().unwrap();
    assert_eq!(produced.status.code(), Some(130));

    let mut view = TerminalSession::start(&view_args(&run_directory, &["--color", "never"]));
    view.wait_for("cancelled archived finalization", |screen| {
        screen.alternate()
            && screen.contains("finalization trigger succeeded · 0 issues")
            && screen.contains("user_request")
    });
    assert!(finish_view(view, b"q").status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn stream_at_live_tui_cap_is_published_validated_and_viewable() {
    const STREAM_BYTES: usize = 4 * 1024 * 1024;

    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  emit:\n    kind: cmd\n    command:\n      argv: [\"sh\", \"-c\", \"cat retained.log\"]\n",
    );
    let emitted = vec![b'x'; STREAM_BYTES];
    fs::write(bundle.execution_root().join("retained.log"), &emitted).unwrap();
    let run_directory = bundle.result("durable-stream-cap");
    let mut args = bundle.args(&run_directory);
    args.insert(args.len() - 1, "--json".to_owned());

    let produced = run(&args);

    assert!(
        produced.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );
    let terminal: serde_json::Value = serde_json::from_slice(&produced.stdout).unwrap();
    let result_directory = PathBuf::from(terminal["resultDirectory"].as_str().unwrap());
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(result_directory.join("result.json")).unwrap()).unwrap();
    let stream = &result["steps"][0]["commandOutput"]["stdout"];
    assert_eq!(
        result["commandOutputPolicy"]["maximumRetainedBytesPerStream"],
        u64::try_from(STREAM_BYTES).unwrap()
    );
    assert_eq!(
        stream["retainedBytes"],
        u64::try_from(STREAM_BYTES).unwrap()
    );
    assert_eq!(stream["discardedBytes"], 0);
    assert_eq!(stream["truncated"], false);
    assert_eq!(
        BASE64_STANDARD
            .decode(stream["data"].as_str().unwrap())
            .unwrap(),
        emitted
    );

    let validation = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "artifact".to_owned(),
        "validate".to_owned(),
        result_directory.to_string_lossy().into_owned(),
    ]);
    assert!(
        validation.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&validation.stdout),
        String::from_utf8_lossy(&validation.stderr)
    );

    let mut view = TerminalSession::start(&view_args(&run_directory, &[]));
    view.wait_for("archived succeeded attempt", |screen| {
        screen.alternate() && screen.contains("attempt state succeeded · outcome succeeded")
    });
    assert!(finish_view(view, b"q").status.success());
}

// An attempt the operator stopped with SIGINT, which the interruption failed, is
// inspectable with its cancellation reason, and Ctrl-C in the viewer restores the
// terminal.
#[cfg(target_os = "linux")]
#[test]
fn interrupted_attempt_is_inspectable_and_ctrl_c_restores_the_terminal() {
    let bundle = signal_bundle();
    let run_directory = bundle.result("interrupted");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let child = isolated_command(&bundle.args(&run_directory))
        .env(
            "WORKFLOW_RUN_FIXTURE_SOCKET",
            listener.local_addr().unwrap().to_string(),
        )
        .env("WORKFLOW_RUN_FIXTURE_MODE", "signal-exit")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let (mut control, _) = listener.accept().unwrap();
    let mut event = [0_u8; 1];
    control.read_exact(&mut event).unwrap();
    assert_eq!(event, [1]);
    let owner = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(owner, Signal::INT).unwrap();
    control.read_exact(&mut event).unwrap();
    assert_eq!(event, [2]);
    let interrupted = child.wait_with_output().unwrap();
    assert_eq!(interrupted.status.code(), Some(130));

    let before = durable_files(&run_directory);
    let mut quit_view = TerminalSession::start(&view_args(&run_directory, &[]));
    quit_view.wait_for("archived cancellation", |screen| {
        screen.alternate()
            && screen.contains("attempt state workflow_failed · outcome failed")
            && screen.contains("cancellation user_request")
    });
    assert!(finish_view(quit_view, b"q").status.success());

    let mut interrupted_view = TerminalSession::start(&view_args(&run_directory, &[]));
    interrupted_view.wait_for("archived failed attempt", |screen| {
        screen.alternate() && screen.contains("attempt state workflow_failed · outcome failed")
    });
    assert_eq!(
        finish_view(interrupted_view, b"\x03").status.code(),
        Some(130)
    );

    let plain = isolated_command(&view_args(&run_directory, &["--plain", "--color", "never"]))
        .candidate_output()
        .unwrap();
    assert!(plain.status.success());
    assert!(plain.stderr.is_empty());
    let plain = String::from_utf8(plain.stdout).unwrap();
    assert!(
        plain.contains("state workflow_failed · outcome failed"),
        "{plain}"
    );
    assert!(plain.contains("cancellation: user_request"));

    let json = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap();
    assert!(json.status.success());
    assert!(json.stderr.is_empty());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&json));
    assert_eq!(json["attemptState"], "workflow_failed");
    assert_eq!(json["result"]["outcome"], "failed");
    assert_eq!(json["result"]["cancellation"]["reason"], "user_request");
    assert_eq!(durable_files(&run_directory), before);
}

#[cfg(target_os = "linux")]
#[test]
fn view_reports_unavailable_attempts_and_results_before_terminal_ownership() {
    let (_bundle, run_directory) = successful_run("unavailable");

    let unknown = TerminalSession::start(&view_args(&run_directory, &["--attempt", "2"])).finish();
    assert_eq!(unknown.status.code(), Some(1));
    assert!(
        unknown
            .primary
            .text()
            .contains("attempt 2: attempt_unknown"),
        "{unknown:?}"
    );
    assert_eq!(unknown.alternate_entries, 0);
    let unknown_json = isolated_command(&view_args(&run_directory, &["--json", "--attempt", "2"]))
        .candidate_output()
        .unwrap();
    assert_eq!(unknown_json.status.code(), Some(1));
    assert!(unknown_json.stderr.is_empty());
    let unknown_json: serde_json::Value = serde_json::from_slice(&unknown_json.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&unknown_json));
    assert_eq!(unknown_json["attemptNumber"], 2);
    assert_eq!(unknown_json["error"]["code"], "attempt_unknown");

    fs::remove_file(run_directory.join("attempts/000001/result/result.json")).unwrap();
    let missing = TerminalSession::start(&view_args(&run_directory, &[])).finish();
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        missing
            .primary
            .text()
            .contains("published_result_unavailable"),
        "{missing:?}"
    );
    assert_eq!(missing.alternate_entries, 0);
    let missing_json = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap();
    assert_eq!(missing_json.status.code(), Some(1));
    assert!(missing_json.stderr.is_empty());
    let missing_json: serde_json::Value = serde_json::from_slice(&missing_json.stdout).unwrap();
    assert!(workflow_view_schema().is_valid(&missing_json));
    assert_eq!(
        missing_json["error"]["code"],
        "published_result_unavailable"
    );
    assert!(missing_json.get("attemptNumber").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn signals_abandon_blocked_plain_and_json_output_without_replacement() {
    let mut workflow = String::from("schemaVersion: 1\nsteps:\n");
    for index in 0..64 {
        workflow.push_str(&format!(
            "  node{index:03}LongIdentity:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n"
        ));
    }
    let bundle = RunBundle::new(&workflow);
    let run_directory = bundle.result("blocked-view-output");
    let produced = run(&bundle.args(&run_directory));
    assert!(
        produced.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&produced.stdout),
        String::from_utf8_lossy(&produced.stderr)
    );
    let before = durable_files(&run_directory);

    let complete_plain =
        isolated_command(&view_args(&run_directory, &["--plain", "--color", "never"]))
            .candidate_output()
            .unwrap()
            .stdout;
    let complete_json = isolated_command(&view_args(&run_directory, &["--json"]))
        .candidate_output()
        .unwrap()
        .stdout;
    assert!(complete_plain.len() > 4096);
    assert!(complete_json.len() > 4096);

    for (mode, complete) in [
        ("--plain", complete_plain.as_slice()),
        ("--json", complete_json.as_slice()),
    ] {
        for (signal, expected_status) in [(Signal::INT, 130), (Signal::TERM, 143)] {
            let (mut reader, writer) = small_output_pipe();
            let mut child =
                isolated_command(&view_args(&run_directory, &[mode, "--color", "never"]))
                    .stdout(Stdio::from(writer))
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap();
            let process = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
            let mut prefix = vec![0_u8; 1];
            reader.read_exact(&mut prefix).unwrap();
            assert!(
                child.try_wait().unwrap().is_none(),
                "the complete document must not fit in the bounded unread pipe"
            );

            kill_process(process, signal).unwrap();
            let status = wait_for_exit(&mut child, "signal during blocked workflow view output");
            assert_eq!(status.code(), Some(expected_status));
            reader.read_to_end(&mut prefix).unwrap();
            assert!(!prefix.is_empty());
            assert!(prefix.len() < complete.len());
            assert_eq!(prefix, complete[..prefix.len()]);
            if mode == "--json" {
                assert!(serde_json::from_slice::<serde_json::Value>(&prefix).is_err());
            } else {
                assert!(!String::from_utf8_lossy(&prefix).contains("result succeeded"));
            }
        }
    }
    assert_eq!(durable_files(&run_directory), before);
}

#[cfg(target_os = "linux")]
#[test]
fn a_blocked_json_view_holds_its_snapshot_without_blocking_status_or_retry() {
    let argv = serde_json::to_string(&[
        "sh",
        "-c",
        "if test -f first-attempt-complete; then printf current-success; else head -c 100000 /dev/zero; : > first-attempt-complete; exit 17; fi",
    ])
    .unwrap();
    let bundle = RunBundle::new(&format!(
        "schemaVersion: 1\nsteps:\n  execute:\n    kind: cmd\n    command:\n      argv: {argv}\n"
    ));
    let run_directory = bundle.result("blocked-view-concurrency");
    let initial = run(&bundle.args(&run_directory));
    assert_eq!(initial.status.code(), Some(1));

    let (mut reader, writer) = small_output_pipe();
    let mut view = isolated_command(&view_args(&run_directory, &["--json"]))
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = vec![0_u8; 1];
    reader.read_exact(&mut output).unwrap();
    assert!(view.try_wait().unwrap().is_none());

    let status = isolated_command(&status_args(&run_directory))
        .candidate_output()
        .unwrap();
    assert!(status.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&status.stdout).unwrap()["state"]["currentAttemptNumber"],
        1
    );
    let retried = run(&retry_args(&run_directory, bundle.execution_root()));
    assert!(
        retried.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&retried.stdout),
        String::from_utf8_lossy(&retried.stderr)
    );

    reader.read_to_end(&mut output).unwrap();
    let view_status = wait_for_exit(&mut view, "draining a held workflow view snapshot");
    assert!(view_status.success());
    let viewed: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(viewed["currentAttemptNumber"], 1);
    assert_eq!(viewed["attemptNumber"], 1);
    assert_eq!(viewed["attemptState"], "workflow_failed");
    assert_eq!(viewed["result"]["attemptNumber"], 1);
    assert_eq!(viewed["result"]["outcome"], "failed");

    let after = isolated_command(&status_args(&run_directory))
        .candidate_output()
        .unwrap();
    assert!(after.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&after.stdout).unwrap()["state"]["currentAttemptNumber"],
        2
    );
}

#[cfg(target_os = "linux")]
#[test]
fn broken_plain_and_json_destinations_fail_without_mutating_the_run() {
    let (_bundle, run_directory) = successful_run("broken-view-output");
    let before = durable_files(&run_directory);

    for mode in ["--plain", "--json"] {
        let (reader, writer) = pipe().unwrap();
        drop(reader);
        let output = isolated_command(&view_args(&run_directory, &[mode]))
            .stdout(Stdio::from(writer))
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("write workflow view output"));
    }
    assert_eq!(durable_files(&run_directory), before);
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_setup_failure_after_raw_mode_restores_input_and_preserves_the_archive() {
    let (_bundle, run_directory) = successful_run("terminal-failure");
    let before = durable_files(&run_directory);
    let output = TerminalSession::spawn(
        isolated_command(&view_args(&run_directory, &[])),
        (0, 0),
        false,
        true,
    )
    .finish();

    assert_eq!(output.status.code(), Some(1));
    assert!(!output.stderr.is_empty());
    assert_eq!(durable_files(&run_directory), before);
}

#[cfg(target_os = "linux")]
fn finish_view(mut view: TerminalSession, input: &[u8]) -> TerminalExit {
    view.press(input);
    let exit = view.finish();
    assert_view_restored(&exit);
    exit
}

#[cfg(target_os = "linux")]
pub(super) fn assert_view_restored(exit: &TerminalExit) {
    assert_eq!(exit.alternate_entries, 1, "{exit:?}");
    assert!(exit.last_alternate.is_some(), "{exit:?}");
    assert!(!exit.primary.alternate(), "{exit:?}");
    assert!(!exit.primary.cursor_hidden(), "{exit:?}");
    assert!(!exit.primary.text().contains("── summary"), "{exit:?}");
    assert!(
        !exit.primary.text().contains("result succeeded · exit 0"),
        "{exit:?}"
    );
}

#[cfg(target_os = "linux")]
fn small_output_pipe() -> (fs::File, OwnedFd) {
    let (reader, writer) = pipe().unwrap();
    let capacity = fcntl(&writer, FcntlArg::F_SETPIPE_SZ(4096)).unwrap();
    assert_eq!(capacity, 4096);
    (fs::File::from(reader), writer)
}

#[cfg(target_os = "linux")]
struct ChildCleanup<'a> {
    child: &'a mut std::process::Child,
    armed: bool,
}

#[cfg(target_os = "linux")]
impl Drop for ChildCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_for_exit(child: &mut std::process::Child, action: &str) -> std::process::ExitStatus {
    let mut cleanup = ChildCleanup { child, armed: true };
    let status = poll_until(
        &format!("workflow view exit after {action}"),
        || cleanup.child.try_wait().unwrap(),
        Option::is_some,
    );
    cleanup.armed = false;
    status.unwrap()
}

#[cfg(target_os = "linux")]
fn run_with_terminal_arrangement(
    args: &[String],
    stdin_terminal: bool,
    stdout_terminal: bool,
    term: Option<&str>,
) -> Output {
    let size = Winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let super::TestPty {
        master: _master,
        slave,
    } = super::open_test_pty(Some(&size)).unwrap();
    let mut command = isolated_command(args);
    command
        .stdin(if stdin_terminal {
            Stdio::from(rustix::io::dup(&slave).unwrap())
        } else {
            Stdio::null()
        })
        .stdout(if stdout_terminal {
            Stdio::from(rustix::io::dup(&slave).unwrap())
        } else {
            Stdio::piped()
        })
        .stderr(Stdio::piped());
    if let Some(term) = term {
        command.env("TERM", term);
    } else {
        command.env_remove("TERM");
    }
    command.candidate_output().unwrap()
}

pub(super) fn json_view_error(directory: &Path) -> Output {
    isolated_command(&view_args(directory, &["--json"]))
        .candidate_output()
        .unwrap()
}

pub(super) fn write_attempt_json(path: &Path, document: &serde_json::Value) {
    let mut bytes = serde_json::to_vec_pretty(document).unwrap();
    bytes.push(b'\n');
    fs::write(path, bytes).unwrap();
}

pub(super) fn assert_view_error(
    output: &Output,
    schema: &jsonschema::Validator,
    code: &str,
    attempt: Option<u64>,
) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!output.stdout.contains(&0x1b), "{output:?}");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(schema.is_valid(&document), "{document}");
    assert_eq!(document["error"]["code"], code, "{document}");
    assert_eq!(
        document
            .get("attemptNumber")
            .map(|number| number.as_u64().unwrap()),
        attempt,
        "{document}"
    );
    let message = document["error"]["message"].as_str().unwrap();
    assert!(!message.is_empty() && message.len() <= 256 && !message.contains('\x1b'));
}

#[test]
fn a_damaged_published_result_is_refused() {
    let (_bundle, directory) = successful_run("damaged-published-result");
    let path = directory.join("attempts/000001/result/result.json");
    let schema = workflow_view_schema();
    RunFileDamage::Symlink.with(&path, || {
        assert_view_error(
            &json_view_error(&directory),
            &schema,
            "published_result_unavailable",
            None,
        );
    });
    RunFileDamage::UnknownMember.with(&path, || {
        assert_view_error(
            &json_view_error(&directory),
            &schema,
            "published_result_invalid",
            None,
        );
    });
    let mut oversized = read_json(&path);
    let stream_limit = oversized["commandOutputPolicy"]["maximumRetainedBytesPerStream"]
        .as_u64()
        .unwrap();
    oversized["steps"][0]["commandOutput"]["stdout"]["retainedBytes"] =
        serde_json::json!(stream_limit + 1);
    fs::write(&path, serde_json::to_vec(&oversized).unwrap()).unwrap();
    assert_view_error(
        &json_view_error(&directory),
        &schema,
        "published_result_invalid",
        None,
    );

    let tree = child_tree(CHILD_TREE_DECIDE);
    tree.write_source(
        "workflow.yaml",
        &format!("{CHILD_TREE_ROOT}exports:\n  result: {{ref: outputs.build.result}}\n"),
    );
    let build = fs::read_to_string(tree.source_root().join("build.yaml")).unwrap();
    tree.write_source(
        "build.yaml",
        &format!("{build}exports:\n  result: {{ref: outputs.make.verdict}}\n"),
    );
    fs::write(tree.execution_root().join("verdict-input"), "blocked").unwrap();
    let directory = tree.result("not-reached");
    let produced = run(&child_tree_args(&tree, &directory));
    assert!(produced.status.success(), "{produced:?}");
    let path = directory.join("attempts/000001/result/result.json");
    let original = read_json(&path);
    assert_eq!(original["outcome"], "succeeded", "{original}");
    assert_eq!(original["steps"][1]["id"], "build", "{original}");
    assert_eq!(original["steps"][1]["state"], "not_run", "{original}");
    assert_eq!(
        original["exports"]["result"],
        serde_json::json!({"state": "unavailable", "reason": "source_not_run"})
    );
    let viewed = run(&view_args(&directory, &["--json"]));
    assert!(viewed.status.success(), "{viewed:?}");

    for (location, value) in [
        (
            "/steps/1",
            serde_json::json!({
                "failedChild": {
                    "outcome": "failed",
                    "primaryIssue": {
                        "node": {"id": "make", "role": "step"},
                        "state": "failed",
                        "detail": {"phase": "execution", "code": "command_exit", "exitCode": 1}
                    }
                }
            }),
        ),
        (
            "/steps/1/detail",
            serde_json::json!({"code": "failure_stop"}),
        ),
        (
            "/exports/result",
            serde_json::json!({"reason": "source_skipped"}),
        ),
    ] {
        let mut altered = original.clone();
        altered
            .pointer_mut(location)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        fs::write(&path, serde_json::to_vec(&altered).unwrap()).unwrap();
        assert_view_error(
            &json_view_error(&directory),
            &schema,
            "published_result_invalid",
            None,
        );
    }
}

#[test]
fn archived_inherited_exports_keep_their_sources_skipped_disposition() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
inputs:
  branch: {kind: text}
steps:
  a:
    kind: cmd
    condition: {equals: [{ref: inputs.branch}, {value: a}]}
    command: {argv: [sh, -c, 'printf a > a.txt']}
    outputs:
      result: {kind: text, from: path, path: a.txt}
  b:
    kind: cmd
    command: {argv: [sh, -c, 'test "$PHASE" = final']}
exports:
  result: {ref: outputs.a.result}
"#,
    );
    let (initial, directory) = run_with_branch(&bundle, "inherited-skip", "b");
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let retried = super::workflow_run::isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        directory.to_str().unwrap().to_owned(),
        "--from".to_owned(),
        "b".to_owned(),
        "--json".to_owned(),
    ])
    .env("PHASE", "final")
    .candidate_output()
    .unwrap();
    assert!(retried.status.success(), "{retried:?}");

    let path = directory.join("attempts/000002/result/result.json");
    let mut result = read_json(&path);
    assert_eq!(result["attemptNumber"], 2, "{result}");
    assert_eq!(result["steps"][0]["id"], "a", "{result}");
    assert_eq!(result["steps"][0]["state"], "inherited", "{result}");
    assert_eq!(
        result["steps"][0]["detail"]["priorState"], "skipped",
        "{result}"
    );
    assert_eq!(
        result["exports"]["result"],
        serde_json::json!({"state": "unavailable", "reason": "source_skipped"})
    );

    let viewed = run(&view_args(&directory, &["--json"]));
    assert!(viewed.status.success(), "{viewed:?}");
    let view: serde_json::Value = serde_json::from_slice(&viewed.stdout).unwrap();
    let schema = workflow_view_schema();
    assert!(schema.is_valid(&view), "{view}");
    assert_eq!(view["attemptNumber"], 2);
    assert_eq!(
        view["result"]["exports"]["result"],
        result["exports"]["result"]
    );

    result["exports"]["result"]["reason"] = serde_json::json!("source_failed");
    fs::write(&path, serde_json::to_vec(&result).unwrap()).unwrap();
    assert_view_error(
        &json_view_error(&directory),
        &schema,
        "published_result_invalid",
        None,
    );
}

#[cfg(target_os = "linux")]
#[test]
fn json_view_reports_a_running_attempt_as_nonterminal() {
    use super::workflow_run::spawn_held_child_tree;

    let (_bundle, directory, child) = spawn_held_child_tree("archive-nonterminal");
    let refused = json_view_error(&directory);
    let owner = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(owner, Signal::TERM).unwrap();
    let stopped = child.wait_with_output().unwrap();
    assert_eq!(stopped.status.code(), Some(143), "{stopped:?}");
    assert_view_error(
        &refused,
        &workflow_view_schema(),
        "attempt_nonterminal",
        Some(1),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn json_view_reports_unpublished_and_failed_publications_separately() {
    let (_bundle, directory) = successful_run("archive-publication");
    let state_file = directory.join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_file).unwrap()).unwrap();
    fs::remove_dir_all(directory.join("attempts/000001/result")).unwrap();

    let schema = workflow_view_schema();
    for (result, code) in [
        (
            serde_json::json!({"status": "not_published", "reason": "publication_pending"}),
            "attempt_unpublished",
        ),
        (
            serde_json::json!({"status": "publication_failed", "phase": "rename"}),
            "attempt_publication_failed",
        ),
    ] {
        state["attempts"][0]["result"] = result;
        write_attempt_json(&state_file, &state);
        assert_view_error(&json_view_error(&directory), &schema, code, Some(1));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn json_view_reports_an_interrupted_or_rejected_attempt_without_publication() {
    use std::os::unix::net::UnixStream;

    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  pending:\n    kind: cmd\n    command: {argv: [\"true\"]}\n",
    );
    let directory = bundle.result("archive-interrupted");
    let mut args = bundle.args(&directory);
    args.insert(args.len() - 1, "--plain".to_owned());
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    let output = isolated_command(&args)
        .stdout(Stdio::from(OwnedFd::from(writer)))
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");

    let schema = workflow_view_schema();
    assert_view_error(
        &json_view_error(&directory),
        &schema,
        "attempt_interrupted",
        Some(1),
    );

    // A rejection before execution has the same untouched progress, with its own
    // attempt state and result disposition.
    let state_file = directory.join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_file).unwrap()).unwrap();
    let attempt = &mut state["attempts"][0];
    attempt["state"] = serde_json::json!("rejected");
    attempt.as_object_mut().unwrap().remove("interruption");
    attempt["rejection"] = serde_json::json!({"code": "immutable_specification_unusable"});
    attempt["result"] = serde_json::json!({"status": "not_published", "reason": "rejected"});
    write_attempt_json(&state_file, &state);
    assert_view_error(
        &json_view_error(&directory),
        &schema,
        "attempt_rejected",
        Some(1),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn json_view_classifies_invalid_run_and_retained_workflow_records() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_bundle, directory) = successful_run("archive-invalid-records");
    let retained_workflow = directory.join("workflow/files/0001");
    fs::set_permissions(&retained_workflow, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&retained_workflow, b"corrupt\x1b[2J").unwrap();
    let schema = workflow_view_schema();
    assert_view_error(
        &json_view_error(&directory),
        &schema,
        "retained_workflow_invalid",
        None,
    );

    fs::write(directory.join("state.json"), b"invalid\x1b[2J").unwrap();
    assert_view_error(
        &json_view_error(&directory),
        &schema,
        "run_directory_invalid",
        None,
    );
}

#[cfg(target_os = "linux")]
#[test]
fn json_view_reports_the_carrier_limit_for_a_published_result() {
    let (_bundle, directory) = successful_run("archive-carrier-limit");
    let result_directory = directory.join("attempts/000001/result");
    let result_file = result_directory.join("result.json");
    let mut result: serde_json::Value =
        serde_json::from_slice(&fs::read(&result_file).unwrap()).unwrap();
    let mut exports = serde_json::Map::new();
    for index in 1..=4097 {
        let path = format!("exports/{index:04}");
        fs::write(result_directory.join(&path), b"x").unwrap();
        exports.insert(
            format!("export{index:04}"),
            serde_json::json!({
                "state": "available",
                "kind": "file",
                "mediaType": "application/octet-stream",
                "path": path,
                "sizeBytes": 1,
                "digest": {
                    "algorithm": "sha256",
                    "value": "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
                }
            }),
        );
    }
    result["exports"] = serde_json::Value::Object(exports);
    fs::write(result_file, serde_json::to_vec(&result).unwrap()).unwrap();
    assert_view_error(
        &json_view_error(&directory),
        &workflow_view_schema(),
        "carrier_limit_exceeded",
        None,
    );
}

#[test]
fn plain_view_counts_committed_agent_response_and_path_outputs() {
    use super::harness::{PiScript, PiStandIn};
    use super::workflow_run::response_agent_source;

    let pi = PiStandIn::new(&PiScript::response());
    for (source, expected) in [
        (response_agent_source().to_owned(), "hello world"),
        (
            response_agent_source().replace(
                "from: agent_response",
                "from: path\n        path: report.txt",
            ),
            "path output",
        ),
    ] {
        let bundle = RunBundle::new(&source);
        bundle.write_source("system.md", "system");
        bundle.write_source("message.md", "prompt");
        std::fs::write(bundle.execution_root().join("report.txt"), "path output").unwrap();
        let directory = bundle.result("archive-agent-output");
        let output = pi.command(&bundle, &directory).candidate_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let result = document["resultDirectory"].as_str().unwrap();
        let export = document["result"]["exports"]["response"]["path"]
            .as_str()
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(Path::new(result).join(export)).unwrap(),
            expected,
        );

        let plain = run(&view_args(&directory, &["--plain", "--color", "never"]));
        assert!(plain.status.success(), "{plain:?}");
        assert!(plain.stderr.is_empty(), "{plain:?}");
        let plain = String::from_utf8(plain.stdout).unwrap();
        let row = plain
            .lines()
            .find(|line| line.starts_with("- node answer ·"))
            .unwrap();
        assert!(row.contains("kind agent"), "{row}");
        assert!(row.contains("1 output committed"), "{row}");
    }
}
