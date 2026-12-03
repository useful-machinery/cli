use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use crate::harness::PiStandIn;
use crate::pi_result_bridge::{accepted_result_actions, result_bundle, result_script};
use crate::workflow_definition::read_json;
use crate::workflow_run::{
    RunBundle, TreeBundle, isolated_command, path_args, result_step, run, succeeded,
};
use crate::{CandidateCommand as _, poll_until};

const OBJECT_SCHEMA: &str =
    r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#;

fn json_args(bundle: &RunBundle, destination: &Path) -> Vec<String> {
    let mut args = bundle.args(destination);
    args.insert(args.len() - 1, "--json".to_owned());
    args
}

fn failed(output: &Output, status: i32) -> Value {
    assert_eq!(
        output.status.code(),
        Some(status),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["result"]["outcome"], "failed", "{terminal}");
    terminal
}

// SC-OUTPUTS-2: a missing file withholds the entire set of outputs from its step.
#[test]
fn a_missing_output_withholds_its_steps_outputs_and_preserves_prior_outputs() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  prior:
    kind: cmd
    command: {argv: [sh, -c, 'printf prior-bytes > prior.txt']}
    outputs:
      report: {kind: file, from: path, path: prior.txt, mediaType: text/plain}
  failing:
    kind: cmd
    dependsOn: [prior]
    command: {argv: [sh, -c, 'printf present-bytes > present.txt']}
    outputs:
      first: {kind: file, from: path, path: present.txt, mediaType: text/plain}
      second: {kind: file, from: path, path: missing.txt, mediaType: text/plain}
exports:
  prior: {ref: outputs.prior.report}
  failing: {ref: outputs.failing.first}
"#,
    );
    let destination = bundle.result("missing-output");

    let terminal = failed(&run(&json_args(&bundle, &destination)), 1);
    let step = result_step(&terminal, "failing");
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "output_capture", "{step}");
    assert_eq!(step["detail"]["code"], "output_missing", "{step}");
    assert_eq!(step["detail"]["output"], "second", "{step}");
    let exports = &terminal["result"]["exports"];
    assert_eq!(
        exports["failing"],
        json!({"state": "unavailable", "reason": "source_failed"})
    );
    assert_eq!(exports["prior"]["state"], "available", "{exports}");
    let carrier = exports["prior"]["path"].as_str().unwrap();
    assert_eq!(
        fs::read(destination.join("attempts/000001/result").join(carrier)).unwrap(),
        b"prior-bytes"
    );

    let state = read_json(&destination.join("state.json"));
    let persisted_step = state["attempts"][0]["progress"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "failing")
        .unwrap();
    assert_eq!(persisted_step["outputs"], json!([]), "{persisted_step}");
}

#[test]
fn each_capture_refusal_withholds_the_set_and_keeps_the_prior_export() {
    const FILE: &str = "kind: file, mediaType: text/plain";
    const TEXT: &str = "kind: text";
    const JSON: &str = "kind: json, schema: object.schema.json";
    let cases = [
        ("mkfifo bad", "bad", FILE, "output_not_regular_file"),
        ("mkdir bad", "bad", FILE, "output_not_regular_file"),
        ("ln -s ok.txt bad", "bad", FILE, "output_symbolic_link"),
        (
            "mkdir real; cp ok.txt real/bad; ln -s real linked",
            "linked/bad",
            FILE,
            "output_symbolic_link",
        ),
        ("touch p", "p/bad", FILE, "output_parent_not_directory"),
        (r"printf '\377' > bad", "bad", TEXT, "output_invalid_utf8"),
        ("printf '{' > bad", "bad", JSON, "output_invalid_json"),
        (
            r#"printf '{"a":1,"a":2}' > bad"#,
            "bad",
            JSON,
            "output_duplicate_json_member",
        ),
        (
            "printf '[1]' > bad",
            "bad",
            JSON,
            "output_json_schema_mismatch",
        ),
        (
            "truncate -s 67108865 bad",
            "bad",
            FILE,
            "captured_file_size_limit",
        ),
    ];
    for (setup, path, output_kind, code) in cases {
        let bundle = RunBundle::new(&format!(
            r#"schemaVersion: 1
steps:
  prior:
    kind: cmd
    command: {{argv: [sh, -ec, 'printf prior-bytes > prior.txt']}}
    outputs:
      report: {{kind: file, from: path, path: prior.txt, mediaType: text/plain}}
  failing:
    kind: cmd
    dependsOn: [prior]
    command:
      argv:
        - sh
        - -ec
        - |
          printf ok-bytes > ok.txt
          {setup}
    outputs:
      ok: {{kind: file, from: path, path: ok.txt, mediaType: text/plain}}
      bad: {{from: path, path: {path}, {output_kind}}}
exports:
  prior: {{ref: outputs.prior.report}}
  ok: {{ref: outputs.failing.ok}}
"#,
        ));
        bundle.write_source("object.schema.json", OBJECT_SCHEMA);
        let destination = bundle.result("capture-refusal");

        let terminal = failed(&run(&json_args(&bundle, &destination)), 1);
        let step = result_step(&terminal, "failing");
        assert_eq!(
            step["detail"],
            json!({"phase": "output_capture", "code": code, "output": "bad"}),
            "{setup}"
        );
        let exports = &terminal["result"]["exports"];
        assert_eq!(
            exports["ok"],
            json!({"state": "unavailable", "reason": "source_failed"}),
            "{setup}"
        );
        assert_eq!(exports["prior"]["state"], "available", "{setup}: {exports}");
        let attempt = destination.join("attempts/000001");
        let result = attempt.join("result");
        let carrier = result.join(exports["prior"]["path"].as_str().unwrap());
        assert_eq!(fs::read(&carrier).unwrap(), b"prior-bytes", "{setup}");
        let published: Vec<_> = fs::read_dir(result.join("exports"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(published, [carrier], "{setup}");
        assert_eq!(
            fs::symlink_metadata(attempt.join("values/steps/failing"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound,
            "{setup}"
        );
        let staging: Vec<_> = fs::read_dir(destination.join(".private"))
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| {
                !(matches!(
                    entry.file_name().to_str(),
                    Some("workspace-sources" | "retained-checkouts")
                ) && entry.file_type().unwrap().is_dir())
            })
            .map(|entry| entry.file_name())
            .collect();
        assert!(staging.is_empty(), "{setup}: {staging:?}");
    }
}

#[test]
fn path_backed_exports_canonicalize_json_and_preserve_text_bytes() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  write:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          printf '\357\273\277one\r\ntwo\n' > text.txt
          printf '{ "z": 2, "a": 1 }' > object.json
    outputs:
      text: {kind: text, from: path, path: text.txt}
      object: {kind: json, from: path, path: object.json, schema: object.schema.json}
exports:
  text: {ref: outputs.write.text}
  object: {ref: outputs.write.object}
"#,
    );
    bundle.write_source("object.schema.json", OBJECT_SCHEMA);
    let destination = bundle.result("path-backed-values");

    let terminal = succeeded(&run(&json_args(&bundle, &destination)));
    let exports = &terminal["result"]["exports"];
    let result = destination.join("attempts/000001/result");
    for (name, expected) in [
        ("text", b"\xEF\xBB\xBFone\r\ntwo\n".as_slice()),
        ("object", br#"{"a":1,"z":2}"#.as_slice()),
    ] {
        let carrier = result.join(exports[name]["path"].as_str().unwrap());
        assert_eq!(fs::read(carrier).unwrap(), expected, "{name}");
    }
}

#[test]
fn retry_cleans_only_an_empty_abandoned_result_preflight() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  check:
    kind: cmd
    command: {argv: [sh, -ec, 'test -f ready']}
"#,
    );
    let destination = bundle.result("abandoned-preflight");
    failed(&run(&json_args(&bundle, &destination)), 1);
    let private = destination.join(".private");
    let abandoned = private.join(".result-preflight-01kbcdefghjkmnpqrstvwxyz01");
    let occupied = private.join(".result-preflight-01kbcdefghjkmnpqrstvwxyz02");
    let invalid_name = private.join(".result-preflight-notaulid");
    for directory in [&abandoned, &occupied, &invalid_name] {
        fs::create_dir(directory).unwrap();
    }
    fs::write(occupied.join("keep"), b"retained").unwrap();
    fs::write(bundle.execution_root().join("ready"), b"").unwrap();

    let terminal = succeeded(&run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        "--all".to_owned(),
        "--json".to_owned(),
        destination.to_str().unwrap().to_owned(),
    ]));
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(
        fs::symlink_metadata(abandoned).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(fs::read(occupied.join("keep")).unwrap(), b"retained");
    assert!(invalid_name.is_dir());
}

#[test]
fn a_command_interrupted_before_its_clean_exit_cannot_commit_its_output() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  active:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          trap 'printf interrupted-bytes > report.txt; exit 0' INT
          : > ready
          while [ -d "$PWD" ]; do sleep 0.05; done
    outputs:
      report: {kind: file, from: path, path: report.txt, mediaType: text/plain}
exports:
  report: {ref: outputs.active.report}
"#,
    );
    let destination = bundle.result("interrupted-output");
    let child = isolated_command(&json_args(&bundle, &destination))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let ready = bundle.execution_root().join("ready");
    poll_until(
        "the interrupt trap is installed",
        || ready.exists(),
        |ready| *ready,
    );

    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(pid, Signal::INT).unwrap();
    let terminal = failed(&child.wait_with_output().unwrap(), 130);
    assert_eq!(
        fs::read(bundle.execution_root().join("report.txt")).unwrap(),
        b"interrupted-bytes"
    );
    let step = result_step(&terminal, "active");
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "execution", "{step}");
    assert_eq!(step["detail"]["code"], "interrupted", "{step}");
    assert_eq!(
        terminal["result"]["exports"]["report"],
        json!({"state": "unavailable", "reason": "source_failed"})
    );
}

#[test]
fn a_first_of_branch_with_an_undeclared_outcome_fails_during_capture() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
inputs:
  pick: {kind: text}
outcomes: [planned, adopted, failed]
outcome:
  from: {firstOf: [outputs.route.verdict, outputs.adopt.verdict]}
  onFailure: failed
steps:
  route:
    kind: cmd
    condition: {equals: [{ref: inputs.pick}, {value: route}]}
    command: {argv: [sh, -c, 'printf planned > route.txt']}
    outputs:
      verdict: {kind: text, from: path, path: route.txt}
  adopt:
    kind: cmd
    condition: {equals: [{ref: inputs.pick}, {value: adopt}]}
    command: {argv: [sh, -c, 'printf shipped > adopt.txt']}
    outputs:
      verdict: {kind: text, from: path, path: adopt.txt}
"#,
    );
    let destination = bundle.result("undeclared-outcome");
    let output = run(&path_args(
        bundle.source_root(),
        bundle.execution_root(),
        &[
            "--run-dir",
            destination.to_str().unwrap(),
            "--input-text",
            "pick",
            "adopt",
        ],
    ));

    let terminal = failed(&output, 1);
    let step = result_step(&terminal, "adopt");
    assert_eq!(result_step(&terminal, "route")["state"], "skipped");
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "output_capture", "{step}");
    assert_eq!(step["detail"]["code"], "outcome_undeclared", "{step}");
    assert_eq!(step["detail"]["output"], "verdict", "{step}");
}

#[test]
fn a_successful_command_reports_truncation_and_byte_counts_for_both_streams() {
    const STDOUT_BYTES: u64 = 4 * 1024 * 1024 + 11;
    const STDERR_BYTES: u64 = 4 * 1024 * 1024 + 23;
    let bundle = RunBundle::new(&format!(
        r#"schemaVersion: 1
steps:
  noisy:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          head -c {STDOUT_BYTES} /dev/zero
          head -c {STDERR_BYTES} /dev/zero >&2
"#,
    ));
    let destination = bundle.result("truncated-streams");

    let terminal = succeeded(&run(&json_args(&bundle, &destination)));
    let retention = terminal["result"]["commandOutputPolicy"]["maximumRetainedBytesPerStream"]
        .as_u64()
        .unwrap();
    let step = result_step(&terminal, "noisy");
    assert_eq!(step["state"], "succeeded");
    for (name, written) in [("stdout", STDOUT_BYTES), ("stderr", STDERR_BYTES)] {
        let stream = &step["commandOutput"][name];
        assert_eq!(stream["truncated"], true, "{name}");
        assert_eq!(stream["retainedBytes"], retention, "{name}");
        assert_eq!(stream["discardedBytes"], written - retention, "{name}");
    }
}

#[test]
fn a_command_reads_an_agents_json_result_from_its_named_input() {
    let bundle = result_bundle();
    let source = fs::read_to_string(bundle.source_root().join("main.yaml")).unwrap();
    bundle.write_source(
        "main.yaml",
        source.replace(
            "exports:\n",
            r#"  consume:
    kind: cmd
    dependsOn: [answer]
    inputs:
      answer: {ref: outputs.answer.result}
    command: {argv: [sh, -c, 'cp "$USEFUL_STEP_INPUTS/values/answer" received.json']}
exports:
"#,
        ),
    );
    let stand_in = PiStandIn::new(&result_script(accepted_result_actions()));
    let destination = bundle.result("agent-result-input");

    let output = stand_in
        .command(&bundle, &destination)
        .candidate_output()
        .unwrap();
    let terminal = succeeded(&output);
    assert_eq!(result_step(&terminal, "consume")["state"], "succeeded");
    assert_eq!(
        read_json(&bundle.execution_root().join("received.json")),
        json!({"count": 1})
    );
}
