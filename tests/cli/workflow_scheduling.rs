use std::fs;
use std::io;
use std::path::Path;
use std::process::{Output, Stdio};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::workflow_run::{RunBundle, isolated_command, result_json, run};
use super::{BufferedCandidate, CandidateCommand, poll_until};

pub(super) fn create_args(bundle: &RunBundle, destination: &Path, parallelism: u16) -> Vec<String> {
    let mut args = bundle.args(destination);
    let workflow = args.len() - 1;
    args.splice(
        workflow..workflow,
        ["--json".to_owned(), format!("--max-parallel={parallelism}")],
    );
    args
}

pub(super) fn start(bundle: &RunBundle, destination: &Path, parallelism: u16) -> BufferedCandidate {
    isolated_command(&create_args(bundle, destination, parallelism))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap()
}

pub(super) fn assert_result(output: Output, destination: &Path, exit: i32, outcome: &str) -> Value {
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], outcome, "{terminal}");
    assert_eq!(terminal["exitStatus"], exit, "{terminal}");
    let result = result_json(destination);
    assert_eq!(terminal["result"], result);
    assert_eq!(result["outcome"], outcome, "{result}");
    result
}

fn step<'a>(steps: &'a Value, id: &str) -> &'a Value {
    steps
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == id)
        .unwrap_or_else(|| panic!("missing step {id} in {steps}"))
}

pub(super) fn wait_for_file(path: &Path) {
    poll_until(
        &format!("{} appears", path.display()),
        || path.exists(),
        |ready| *ready,
    );
}

fn progress_steps(destination: &Path) -> io::Result<Value> {
    let state: Value = serde_json::from_slice(&fs::read(destination.join("state.json"))?)
        .expect("read committed run state as JSON");
    Ok(state["attempts"][0]["progress"]["steps"].clone())
}

fn wait_for_step_state(destination: &Path, id: &str, expected: &str) {
    poll_until(
        &format!("{id} is recorded as {expected}"),
        || match progress_steps(destination) {
            Ok(steps) => Some(steps),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => panic!("read committed run state: {error}"),
        },
        |steps| {
            steps
                .as_ref()
                .is_some_and(|steps| step(steps, id)["state"] == expected)
        },
    );
}

#[test]
fn a_single_slot_starts_ready_steps_in_bytewise_id_order() {
    let mut source = "schemaVersion: 1\nsteps:\n".to_owned();
    for id in ["zeta", "alpha", "middle", "aZ", "ab"] {
        source.push_str(&format!(
            "  {id}:\n    kind: cmd\n    command:\n      argv: [sh, -c, 'echo \"$1\" >> order', sh, {id}]\n"
        ));
    }
    let bundle = RunBundle::new(&source);
    let destination = bundle.result("serial-order");

    let output = run(&create_args(&bundle, &destination, 1));

    assert_result(output, &destination, 0, "succeeded");
    assert_eq!(
        fs::read(bundle.execution_root().join("order")).unwrap(),
        b"aZ\nab\nalpha\nmiddle\nzeta\n"
    );
}

#[test]
fn two_slots_start_the_first_two_ready_ids_and_wait_for_a_free_slot() {
    let mut source = "schemaVersion: 1\nsteps:\n".to_owned();
    for id in ["zeta", "middle", "alpha"] {
        source.push_str(&format!(
            r#"  {id}:
    kind: cmd
    command:
      argv:
        - sh
        - -c
        - |
          : > "$1.ready"
          until [ -f "$1.release" ]; do
            [ -d "$PWD" ] || exit 1
            sleep 0.01
          done
        - sh
        - {id}
"#,
        ));
    }
    let bundle = RunBundle::new(&source);
    let destination = bundle.result("parallel-order");
    let root = bundle.execution_root();
    let child = start(&bundle, &destination, 2);

    wait_for_file(&root.join("alpha.ready"));
    wait_for_file(&root.join("middle.ready"));
    let steps = progress_steps(&destination).unwrap();
    assert_eq!(step(&steps, "zeta")["state"], "pending");
    assert!(!root.join("zeta.ready").exists());
    fs::write(root.join("alpha.release"), []).unwrap();
    wait_for_file(&root.join("zeta.ready"));
    fs::write(root.join("zeta.release"), []).unwrap();
    wait_for_step_state(&destination, "zeta", "succeeded");
    fs::write(root.join("middle.release"), []).unwrap();

    assert_result(
        child.wait_with_output().unwrap(),
        &destination,
        0,
        "succeeded",
    );
}

#[test]
fn the_first_committed_required_failure_stays_primary() {
    // `late` is declared first, sorts first and fails last, so only commit order selects `prompt`.
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  late:
    kind: cmd
    command:
      argv:
        - sh
        - -c
        - |
          while [ -d "$PWD" ] && [ ! -f release ]; do sleep 0.01; done
          exit 1
  prompt:
    kind: cmd
    command: {argv: [sh, -c, 'exit 1']}
"#,
    );
    let destination = bundle.result("parallel-failures");
    let child = start(&bundle, &destination, 2);
    wait_for_step_state(&destination, "prompt", "failed");
    fs::write(bundle.execution_root().join("release"), []).unwrap();

    let result = assert_result(child.wait_with_output().unwrap(), &destination, 1, "failed");
    assert_eq!(step(&result["steps"], "late")["detail"]["exitCode"], 1);
    assert_eq!(result["primaryIssue"]["node"]["id"], "prompt");
}

#[test]
fn a_required_failure_takes_precedence_over_an_earlier_advisory_failure() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  advisory:
    kind: cmd
    failurePolicy: advisory
    command: {argv: [sh, -c, 'exit 1']}
  required:
    kind: cmd
    dependsOn: [advisory]
    command: {argv: [sh, -c, 'exit 1']}
"#,
    );
    let destination = bundle.result("advisory-then-required");

    let output = run(&create_args(&bundle, &destination, 1));

    let result = assert_result(output, &destination, 1, "failed");
    assert_eq!(step(&result["steps"], "advisory")["state"], "failed");
    assert_eq!(step(&result["steps"], "required")["state"], "failed");
    assert_eq!(result["primaryIssue"]["node"]["id"], "required");
}

#[test]
fn a_required_failure_stops_new_steps_but_keeps_an_active_siblings_export() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  fail:
    kind: cmd
    command:
      argv:
        - sh
        - -c
        - |
          while [ -d "$PWD" ] && [ ! -f sibling.ready ]; do sleep 0.01; done
          exit 1
  sibling:
    kind: cmd
    command:
      argv:
        - sh
        - -c
        - |
          : > sibling.ready
          until [ -f sibling.release ]; do
            [ -d "$PWD" ] || exit 1
            sleep 0.01
          done
          printf 'from sibling' > report.txt
    outputs:
      report: {kind: text, from: path, path: report.txt}
  skippedAfterFailure:
    kind: cmd
    dependsOn: [sibling]
    command: {argv: [sh, -c, ': > should-not-start']}
  unsatisfied:
    kind: cmd
    dependsOn: [fail]
    command: {argv: [sh, -c, ': > should-not-start']}
exports:
  report: {ref: outputs.sibling.report}
"#,
    );
    let destination = bundle.result("failure-stops-new-work");
    let root = bundle.execution_root();
    let child = start(&bundle, &destination, 2);
    wait_for_step_state(&destination, "fail", "failed");
    fs::write(root.join("sibling.release"), []).unwrap();

    let result = assert_result(child.wait_with_output().unwrap(), &destination, 1, "failed");
    assert_eq!(result["primaryIssue"]["node"]["id"], "fail");
    let steps = &result["steps"];
    assert_eq!(step(steps, "sibling")["state"], "succeeded");
    assert_eq!(step(steps, "skippedAfterFailure")["state"], "not_run");
    assert_eq!(step(steps, "unsatisfied")["state"], "blocked");
    assert_eq!(result["exports"]["report"]["state"], "available");
    assert!(!root.join("should-not-start").exists());
}

#[test]
fn a_blocked_consumer_lists_each_control_and_body_prerequisite_once_in_order() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  z:
    kind: cmd
    command: {argv: [sh, -c, 'exit 1']}
    outputs:
      value: {kind: text, from: path, path: z.txt}
  a:
    kind: cmd
    dependsOn: [z]
    command: {argv: ["true"]}
    outputs:
      value: {kind: text, from: path, path: a.txt}
  consumer:
    kind: cmd
    dependsOn: [z]
    inputs:
      first: {ref: outputs.z.value}
      second: {ref: outputs.a.value}
      third: {ref: outputs.z.value}
    command: {argv: ["true"]}
"#,
    );
    let destination = bundle.result("blocked-prerequisites");
    let result = assert_result(
        run(&create_args(&bundle, &destination, 1)),
        &destination,
        1,
        "failed",
    );
    let consumer = step(&result["steps"], "consumer");
    assert_eq!(consumer["state"], "blocked");
    assert_eq!(
        consumer["detail"],
        json!({"code": "prerequisites_unsatisfied", "prerequisites": [
            {"kind": "control", "node": "z"},
            {"kind": "body", "ref": "outputs.a.value"},
            {"kind": "body", "ref": "outputs.z.value"}
        ]})
    );
}

fn interrupt(bundle: &RunBundle, destination: &Path, signal: Signal) -> Output {
    let child = start(bundle, destination, 1);
    wait_for_file(&bundle.execution_root().join("ready"));
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(pid, signal).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn sigterm_makes_an_interrupted_advisory_step_the_primary_issue() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  advisory:
    kind: cmd
    failurePolicy: advisory
    command:
      argv:
        - sh
        - -c
        - |
          trap 'exit 130' INT
          : > ready
          while [ -d "$PWD" ]; do sleep 1; done
"#,
    );
    let destination = bundle.result("term-advisory");

    let output = interrupt(&bundle, &destination, Signal::TERM);

    let result = assert_result(output, &destination, 143, "failed");
    let advisory = step(&result["steps"], "advisory");
    assert_eq!(advisory["state"], "failed");
    assert_eq!(advisory["detail"]["code"], "interrupted");
    assert_eq!(result["primaryIssue"]["node"]["id"], "advisory");
    assert_eq!(result["primaryIssue"]["detail"]["code"], "interrupted");
}

#[test]
fn sigint_during_the_first_invocation_does_not_start_recovery() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  recoverable:
    kind: cmd
    recovery:
      retries: 1
      handler:
        kind: cmd
        command: {argv: [sh, -c, ': > handler-ran']}
    command:
      argv:
        - sh
        - -c
        - |
          trap 'exit 130' INT
          printf x >> invocations
          : > ready
          while [ -d "$PWD" ]; do sleep 1; done
"#,
    );
    let destination = bundle.result("int-no-recovery");

    let output = interrupt(&bundle, &destination, Signal::INT);

    let result = assert_result(output, &destination, 130, "failed");
    let recoverable = step(&result["steps"], "recoverable");
    assert_eq!(recoverable["state"], "failed");
    assert_eq!(recoverable["detail"]["code"], "interrupted");
    let root = bundle.execution_root();
    assert_eq!(fs::read(root.join("invocations")).unwrap(), b"x");
    assert!(!root.join("handler-ran").exists());
}

#[test]
fn a_dependent_step_and_finalizer_see_the_prerequisites_committed_state() {
    let check_state = serde_json::to_string(
        r#"import json, os, sys
with open(os.environ["RUN_STATE"]) as snapshot:
    steps = json.load(snapshot)["attempts"][0]["progress"]["steps"]
assert next(step for step in steps if step["id"] == sys.argv[1])["state"] == "succeeded"
"#,
    )
    .unwrap();
    let bundle = RunBundle::new(&format!(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command: {{argv: [sh, -c, 'exit 0']}}
  second:
    kind: cmd
    dependsOn: [first]
    command: {{argv: [python3, -c, {check_state}, first]}}
finalizers:
  check:
    kind: cmd
    when: [succeeded]
    command: {{argv: [python3, -c, {check_state}, second]}}
"#,
    ));
    let destination = bundle.result("commit-before-release");

    let output = isolated_command(&create_args(&bundle, &destination, 1))
        .env("RUN_STATE", destination.join("state.json"))
        .candidate_output()
        .unwrap();

    let result = assert_result(output, &destination, 0, "succeeded");
    assert_eq!(step(&result["steps"], "second")["state"], "succeeded");
    assert_eq!(
        step(&result["finalization"]["finalizers"], "check")["state"],
        "succeeded"
    );
}
