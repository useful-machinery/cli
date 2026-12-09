use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use crate::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use crate::claude_code_installation::{COMPLETE_HELP, ClaudeCodeFixture};
use crate::codex_harness::{CodexScript, CodexStandIn};
use crate::harness::{PiStandIn, recording_execution};
use crate::pi_result_bridge::{accepted_result_actions, result_bundle, result_script};
use crate::workflow_run::{
    RunBundle, TreeBundle, child_tree, child_tree_args, fixture_path_with_host_tools,
    isolated_command, no_value_codex_agent_source, progress_position, progress_records,
    response_claude_code_agent_source, result_json, workflow_run_schema,
};
use crate::workflow_run_control::run_control;
use crate::{CandidateCommand as _, poll_until};

const REJECTION: &str = "schemaVersion: [\n";
const PROMPT_FILES: [(&str, &str); 2] = [
    ("system.md", "private-system-sentinel"),
    ("message.md", "private-message-sentinel"),
];

fn create(bundle: &RunBundle, destination: &Path, mode: &str) -> Command {
    let mut args = bundle.args(destination);
    args.splice(
        args.len() - 1..args.len() - 1,
        [mode, "--color", "never"].map(str::to_owned),
    );
    isolated_command(&args)
}

fn summary_row<'a>(stream: &'a str, step: &str) -> &'a str {
    let summary = stream.split_once("── summary ─").unwrap().1;
    summary
        .lines()
        .find(|line| line.split_whitespace().next() == Some(step))
        .unwrap_or_else(|| panic!("missing {step} in summary {summary}"))
}

#[test]
fn plain_completion_reports_committed_outputs_in_order_and_counts_them_in_summary() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  one:
    kind: cmd
    command: {argv: [sh, -c, 'printf report > report.txt']}
    outputs:
      report: {kind: file, from: path, path: report.txt, mediaType: text/plain}
  two:
    kind: cmd
    dependsOn: [one]
    command: {argv: [sh, -c, 'printf abc > abc.txt; printf def > def.txt']}
    outputs:
      first: {kind: text, from: path, path: abc.txt}
      second: {kind: text, from: path, path: def.txt}
  none:
    kind: cmd
    dependsOn: [two]
    command: {argv: ["true"]}
"#,
    );
    let output = create(&bundle, &bundle.result("outputs"), "--plain")
        .candidate_output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");

    let records = progress_records(&output.stdout);
    let committed = progress_position(&records, "one", "output");
    let done = progress_position(&records, "one", "done");
    assert_eq!(records[committed].detail, ["report", "·", "file"]);
    assert!(committed < done);
    assert!(
        records[done]
            .detail
            .join(" ")
            .starts_with("exit 0 · 1 output after ")
    );
    let two_done = progress_position(&records, "two", "done");
    assert!(
        records[two_done]
            .detail
            .join(" ")
            .starts_with("exit 0 · 2 outputs")
    );
    let none_done = progress_position(&records, "none", "done");
    assert!(
        records[none_done]
            .detail
            .join(" ")
            .starts_with("exit 0 after ")
    );

    let stream = std::str::from_utf8(&output.stdout).unwrap();
    assert!(summary_row(stream, "one").contains("exit 0 · 1 output"));
    assert!(summary_row(stream, "two").contains("exit 0 · 2 outputs"));
    assert!(summary_row(stream, "none").ends_with("exit 0"));
    assert_outcome_line(stream, "succeeded · exit 0 · 3 succeeded");
}

fn assert_outcome_line(stream: &str, expected: &str) {
    let actual = stream
        .lines()
        .find_map(|line| {
            let line = line.strip_prefix("run ")?;
            let (_, total) = line.rsplit_once(expected)?;
            Some(total)
        })
        .unwrap_or_else(|| panic!("missing outcome {expected:?} in {stream}"));
    let elapsed = actual
        .strip_prefix(" · ")
        .unwrap()
        .strip_suffix(" total")
        .unwrap();
    assert!(
        elapsed.starts_with(|c: char| c.is_ascii_digit()),
        "{elapsed}"
    );
}

#[test]
fn plain_failure_summarizes_the_primary_issue_and_actual_terminal_counts() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  a:
    kind: cmd
    command: {argv: ["true"]}
  b:
    kind: cmd
    dependsOn: [a]
    command: {argv: [sh, -c, 'exit 23']}
  c:
    kind: cmd
    dependsOn: [b]
    command: {argv: ["true"]}
"#,
    );
    let output = create(&bundle, &bundle.result("failed"), "--plain")
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stream = std::str::from_utf8(&output.stdout).unwrap();
    assert_outcome_line(
        stream,
        "failed · exit 1 · 1 succeeded · 1 failed · 1 blocked",
    );
    assert!(
        stream.lines().any(|line| {
            line == "primary issue: step b · Failed · execution · command_exit · exit 23"
        }),
        "{stream}"
    );
    assert!(
        !stream.lines().any(|line| line.starts_with("cancellation:")),
        "{stream}"
    );
}

#[test]
fn json_publication_failure_leaves_stdout_empty_and_names_the_failure_on_stderr() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  race:
    kind: cmd
    command: {argv: [sh, -c, 'mkdir "$RESULT_TARGET"; printf racing-target > "$RESULT_TARGET"/marker']}
"#,
    );
    let destination = bundle.result("racing");
    let target = destination.join("attempts/000001/result");
    let output = create(&bundle, &destination, "--json")
        .env("RESULT_TARGET", &target)
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(stderr.contains("result publication failed"), "{stderr}");
    assert_eq!(fs::read(target.join("marker")).unwrap(), b"racing-target");
}

fn unavailable_source() -> RunBundle {
    let bundle = RunBundle::new(REJECTION);
    fs::rename(
        bundle.source_root(),
        bundle.initial_cwd().join("moved-source"),
    )
    .unwrap();
    bundle
}

#[test]
fn json_rejection_is_pretty_and_has_no_unresolved_workflow_identity() {
    let bundle = unavailable_source();
    let destination = bundle.result("rejected");
    let output = create(&bundle, &destination, "--json")
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert!(stdout.starts_with("{\n  "), "{stdout}");
    assert!(stdout.contains("\n  \"workflow\": null"), "{stdout}");
    let document: Value = serde_json::from_str(stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&document), "{document}");
    assert_eq!(document["outcome"], "rejected");
    assert_eq!(document["phase"], "resolution");
    assert_eq!(document["workflow"], Value::Null);
    assert_eq!(
        document["diagnostics"][0]["code"],
        "source_root_unavailable"
    );
    assert!(!destination.exists());
}

#[test]
fn a_missing_source_directory_diagnostic_names_the_supported_path_flag() {
    let bundle = unavailable_source();
    let destination = bundle.result("rejected");
    let output = create(&bundle, &destination, "--plain")
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(stderr.contains("source_root_unavailable"), "{stderr}");
    assert!(
        stderr.contains("--path") && !stderr.contains("--source-root"),
        "{stderr}"
    );
    assert!(!destination.exists());
}

#[test]
fn json_rejection_with_an_already_closed_destination_reports_the_write_failure() {
    let bundle = RunBundle::new(REJECTION);
    let destination = bundle.result("rejected");
    let (reader, writer) = nix::unistd::pipe().unwrap();
    drop(reader);
    let output = create(&bundle, &destination, "--json")
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap()
        .wait_with_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        stderr.contains("TerminalJsonWriter") && stderr.contains("BrokenPipe"),
        "{stderr}"
    );
    assert!(!destination.exists());
}

#[test]
fn a_closed_destination_cancels_the_parent_while_its_child_step_is_running() {
    let bundle = child_tree(
        "#!/bin/sh\nset -eu\n: > started\nwhile [ ! -e emit ]; do sleep 0.01; done\nprintf planned > verdict.txt\nprintf plan > plan.txt\n",
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
inputs:
  ticket: {kind: text}
outcomes: [planned, blocked, failed]
outcome: {from: outputs.decide.verdict, onFailure: failed}
steps:
  decide:
    kind: cmd
    command: {argv: [decide]}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
      plan: {kind: text, from: path, path: plan.txt}
  hold:
    kind: cmd
    dependsOn: [decide]
    command: {argv: [sleep, "30"]}
exports:
  plan: {ref: outputs.decide.plan}
"#,
    );
    let root = bundle.execution_root();
    let destination = bundle.result("closed-child-output");
    let mut args = child_tree_args(&bundle, &destination);
    args.retain(|arg| arg != "--json");
    args.extend(["--plain", "--color", "never"].map(str::to_owned));
    let mut child = isolated_command(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();

    let (started, exited) = poll_until(
        "running child step",
        || (root.join("started").exists(), child.try_wait().unwrap()),
        |(started, exited)| *started || exited.is_some(),
    );
    assert!(
        started && exited.is_none(),
        "child workflow failed before its start marker: {:?}",
        child.wait_with_output().unwrap()
    );
    drop(child.stdout.take());
    fs::write(root.join("emit"), "").unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let result = result_json(&destination);
    assert_eq!(result["outcome"], "cancelled", "{result}");
    assert_eq!(
        result["cancellation"]["reason"], "caller_output_failure",
        "{result}"
    );
    let child_result = result_json(&destination.join("children/design/000001"));
    assert_eq!(child_result["outcome"], "cancelled", "{child_result}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_stalled_plain_destination_drains_every_record_and_exits_successfully() {
    use std::io::{Read as _, Write as _};
    use std::time::Duration;

    use nix::fcntl::{FcntlArg, fcntl};

    const PIPE_BYTES: u16 = 4096;
    const LINES: usize = 1500;
    let bundle = RunBundle::new(&format!(
        r#"schemaVersion: 1
steps:
  emit:
    kind: cmd
    command:
      argv: [sh, -c, ': > ready; i=0; while [ "$i" -lt {LINES} ]; do printf "line-%04d\n" "$i"; i=$((i+1)); done']
"#
    ));
    let (reader, writer) = nix::unistd::pipe().unwrap();
    assert_eq!(
        fcntl(&writer, FcntlArg::F_SETPIPE_SZ(i32::from(PIPE_BYTES))).unwrap(),
        i32::from(PIPE_BYTES)
    );
    let mut writer = File::from(writer);
    let filler = vec![b'#'; usize::from(PIPE_BYTES)];
    writer.write_all(&filler).unwrap();
    let mut command = create(&bundle, &bundle.result("stalled"), "--plain");
    let child = command
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    command.stdout(Stdio::null());

    let ready = bundle.execution_root().join("ready");
    poll_until(
        "the emitting step starts with a full destination",
        || ready.exists(),
        |ready| *ready,
    );
    crate::sleep(Duration::from_millis(300));
    let drain = std::thread::spawn(move || {
        let mut stream = Vec::new();
        File::from(reader).read_to_end(&mut stream).unwrap();
        stream
    });
    let mut output = child.wait_with_output().unwrap();
    let stream = drain.join().unwrap();
    output.stdout = stream.strip_prefix(filler.as_slice()).unwrap().to_vec();
    crate::record_command(&command, None, &output);

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let records = progress_records(&output.stdout);
    let observed = records
        .iter()
        .filter(|record| record.scope == "emit" && record.token == "stdout")
        .map(|record| record.detail.join(" "))
        .collect::<Vec<_>>();
    let expected = (0..LINES)
        .map(|line| format!("line-{line:04}"))
        .collect::<Vec<_>>();
    assert_eq!(observed, expected);
    assert_outcome_line(
        std::str::from_utf8(&output.stdout).unwrap(),
        "succeeded · exit 0 · 1 succeeded",
    );
}

#[test]
fn a_local_cancel_summarizes_the_termination_request() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: [sh, -c, ': > started; exec sleep 30']}
"#,
    );
    let destination = bundle.result("cancelled");
    let mut args = bundle.args(&destination);
    for arg in &mut args {
        if arg == "--json" {
            *arg = "--plain".to_owned();
        }
    }
    args.extend(["--color", "never"].map(str::to_owned));
    let mut child = isolated_command(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let marker = bundle.execution_root().join("started");
    let (started, exited) = poll_until(
        "the command step starts",
        || (marker.exists(), child.try_wait().unwrap()),
        |(started, exited)| *started || exited.is_some(),
    );
    assert!(
        started && exited.is_none(),
        "workflow failed before its start marker: {:?}",
        child.wait_with_output().unwrap()
    );
    let cancel = run_control(None, "cancel", &destination, &[]);
    let output = child.wait_with_output().unwrap();

    assert!(cancel.status.success(), "{cancel:?}");
    assert_eq!(output.status.code(), Some(143), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stream = std::str::from_utf8(&output.stdout).unwrap();
    assert_outcome_line(stream, "cancelled · exit 143 · 1 cancelled");
    assert!(
        stream
            .lines()
            .any(|line| line == "cancellation: termination_request"),
        "{stream}"
    );
}

#[test]
fn termination_while_the_disk_gate_holds_a_step_leaves_timed_evidence() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command: {argv: [touch, started]}\n",
    );
    let destination = bundle.result("held");
    let log = bundle.initial_cwd().join("plain.log");
    let mut command = create(&bundle, &destination, "--plain");
    let child = command
        .env(
            "USEFUL_RUNNER_DISK_GATE",
            format!("9007199254740991:{}", bundle.execution_root().display()),
        )
        .stdout(File::create(&log).unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    poll_until(
        "the disk gate holds the first step",
        || {
            progress_records(&fs::read(&log).unwrap())
                .iter()
                .any(|record| record.scope == "work" && record.token == "held")
        },
        |held| *held,
    );
    kill_process(
        Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        Signal::TERM,
    )
    .unwrap();
    let mut output = child.wait_with_output().unwrap();
    output.stdout = fs::read(log).unwrap();
    crate::record_command(&command, None, &output);

    assert_eq!(output.status.code(), Some(143), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!bundle.execution_root().join("started").exists());
    let stream = std::str::from_utf8(&output.stdout).unwrap();
    assert_outcome_line(stream, "failed · exit 143 · 1 failed");
    assert!(
        stream.contains("primary issue: step work · Failed · start · interrupted"),
        "{stream}"
    );
    assert!(
        stream
            .lines()
            .any(|line| line == "cancellation: termination_request"),
        "{stream}"
    );

    let result = result_json(&destination);
    let step = &result["steps"][0];
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "start", "{step}");
    assert_eq!(step["detail"]["code"], "interrupted", "{step}");
    assert!(
        step["startedAt"].is_string() && step["durationMilliseconds"].is_u64(),
        "{step}"
    );
}

#[test]
fn export_presentation_reports_referenced_text_failures_and_trims_available_text() {
    let mut source = String::from(
        r#"schemaVersion: 1
steps:
  produce:
    kind: cmd
    command: {argv: [sh, -c, 'printf body > report.txt']}
    outputs:
      report: {kind: file, from: path, path: report.txt, mediaType: text/plain}
"#,
    );
    let titles = [
        (
            "blank",
            " \r\n\t".to_owned(),
            json!({"state":"unavailable","reason":"blank"}),
        ),
        (
            "controls",
            "a\u{202e}b".to_owned(),
            json!({"state":"unavailable","reason":"control_character"}),
        ),
        (
            "oversized",
            "é".repeat(256),
            json!({"state":"unavailable","reason":"too_large"}),
        ),
        (
            "multiline",
            "one\ntwo".to_owned(),
            json!({"state":"unavailable","reason":"multiline_title"}),
        ),
        (
            "trimmed",
            " \r\n Weekly report \t\n".to_owned(),
            json!({"state":"available","value":"Weekly report"}),
        ),
    ];
    for (name, _, _) in &titles {
        source.push_str(&format!(
            "      {name}: {{kind: text, from: path, path: {name}.txt}}\n"
        ));
    }
    source.push_str("exports:\n");
    for (name, _, _) in &titles {
        source.push_str(&format!("  {name}: {{ref: outputs.produce.report, presentation: {{title: {{ref: outputs.produce.{name}}}}}}}\n"));
    }
    let bundle = RunBundle::new(&source);
    for (name, content, _) in &titles {
        fs::write(bundle.execution_root().join(format!("{name}.txt")), content).unwrap();
    }
    let output = create(&bundle, &bundle.result("export-text"), "--json")
        .candidate_output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&document), "{document}");
    for (name, _, expected) in titles {
        let export = &document["result"]["exports"][name];
        assert_eq!(export["state"], "available", "{export}");
        assert_eq!(export["presentation"]["title"], expected, "{export}");
    }
}

#[test]
fn invalid_literal_export_presentation_rejects_before_running_a_step() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  produce:
    kind: cmd
    command: {argv: [touch, ran]}
    outputs:
      report: {kind: file, from: path, path: ran, mediaType: text/plain}
exports:
  report:
    ref: outputs.produce.report
    presentation:
      title: {value: "one\ntwo"}
"#,
    );
    let output = create(&bundle, &bundle.result("bad-literal"), "--json")
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["outcome"], "rejected", "{document}");
    assert_eq!(
        document["diagnostics"][0]["code"], "invalid_export_presentation",
        "{document}"
    );
    assert!(!bundle.execution_root().join("ran").exists());
}

fn write_private_prompts(bundle: &RunBundle) {
    for (file, content) in PROMPT_FILES {
        bundle.write_source(file, content);
    }
}

fn assert_agent_start(stream: &[u8], step: &str, expected: &str) {
    let records = progress_records(stream);
    let start = progress_position(&records, step, "start");
    assert_eq!(
        records[start].detail.join(" "),
        format!("agent · {expected}")
    );
    let stream = std::str::from_utf8(stream).unwrap();
    for (file, content) in PROMPT_FILES {
        assert!(
            !stream.contains(file) && !stream.contains(content),
            "{stream}"
        );
    }
}

#[test]
fn plain_agent_records_show_harness_profile_and_level_without_prompts() {
    let pi = PiStandIn::new(&result_script(accepted_result_actions()));
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let codex = CodexStandIn::new(&CodexScript::response());
    let pi_bundle = result_bundle();
    let pi_source = fs::read_to_string(pi_bundle.source_root().join("main.yaml")).unwrap();
    let pi_source = pi_source
        .replace("thinking: off", "thinking: high")
        .replace("      result:", "      plan:")
        .replace("outputs.answer.result", "outputs.answer.plan");
    pi_bundle.write_source("main.yaml", pi_source);
    let claude_bundle = RunBundle::new(response_claude_code_agent_source());
    let codex_bundle = RunBundle::new(no_value_codex_agent_source());
    fs::create_dir(codex_bundle.initial_cwd().join(".codex")).unwrap();

    for (bundle, path, step, expected, completion, committed_detail) in [
        (
            &pi_bundle,
            pi.path_directory(),
            "answer",
            "local · pi · fixture/model · thinking=high",
            "1 output committed",
            Some(["plan", "·", "json"]),
        ),
        (
            &claude_bundle,
            claude.path_directory(),
            "answer",
            "local · claude code · fixture/claude · effort=high",
            "1 output committed",
            None,
        ),
        (
            &codex_bundle,
            codex.path_directory(),
            "act",
            "local · codex · fixture/codex · effort=high",
            "0 outputs committed",
            None,
        ),
    ] {
        write_private_prompts(bundle);
        let output = create(bundle, &bundle.result("agent"), "--plain")
            .env("PATH", fixture_path_with_host_tools(&[path]))
            .env("HOME", bundle.initial_cwd())
            .env("CLAUDE_CONFIG_DIR", bundle.claude_config())
            .env_remove("CODEX_HOME")
            .candidate_output()
            .unwrap();

        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_agent_start(&output.stdout, step, expected);
        let records = progress_records(&output.stdout);
        let done = progress_position(&records, step, "done");
        assert!(records[done].detail.join(" ").starts_with(completion));
        let stream = std::str::from_utf8(&output.stdout).unwrap();
        assert!(summary_row(stream, step).contains(completion));
        if let Some(detail) = committed_detail {
            let committed = progress_position(&records, step, "output");
            assert_eq!(records[committed].detail, detail);
            assert!(committed < done);
        }
    }
}

#[test]
fn untested_claude_code_writes_one_advisory_line() {
    let root = tempfile::tempdir().unwrap();
    let mut script = ClaudeCodeScript::response();
    script.frames = script.frames.replace("2.1.321", "2.2.0");
    fs::write(
        root.path().join("script.json"),
        serde_json::to_vec(&script).unwrap(),
    )
    .unwrap();
    let claude = ClaudeCodeFixture::with_execution(
        "2.2.0 (Claude Code)",
        COMPLETE_HELP,
        true,
        &recording_execution(root.path(), "claude_code_harness::claude_code_stand_in"),
    );
    let bundle = RunBundle::new(response_claude_code_agent_source());
    write_private_prompts(&bundle);
    let output = create(&bundle, &bundle.result("untested-claude"), "--plain")
        .env(
            "PATH",
            fixture_path_with_host_tools(&[claude.path_directory()]),
        )
        .env("HOME", bundle.initial_cwd())
        .env("CLAUDE_CONFIG_DIR", bundle.claude_config())
        .candidate_output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    let advisory = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(advisory.lines().count(), 1, "{advisory}");
    assert!(
        advisory.contains("2.2.0") && advisory.contains("2.1.340"),
        "{advisory}"
    );
}
