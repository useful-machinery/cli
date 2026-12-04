use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::TcpListener;
use std::process::Stdio;
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::workflow_continue::{completed, read_json};
use super::workflow_definition::Home;
use super::workflow_run::{
    RunBundle, TreeBundle, isolated_command, result_json, run, run_record,
    tree_finalizer_signal_bundle,
};
use super::workflow_run_control::{control_command, recorded_as};
use super::workflow_scheduling::{assert_result, create_args, start, wait_for_file};
use super::{CandidateCommand, poll_until};

fn finalizer<'a>(finalization: &'a Value, id: &str) -> &'a Value {
    finalization["finalizers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["id"] == id)
        .unwrap_or_else(|| panic!("missing finalizer {id} in {finalization}"))
}

fn ordered_finalizers() -> RunBundle {
    let mut source = String::from(
        "schemaVersion: 1\nsteps:\n  ordinary:\n    kind: cmd\n    command: {argv: [touch, ordinary.done]}\nfinalizers:\n",
    );
    for id in ["zeta", "alpha", "middle"] {
        source.push_str(&format!(
            r#"  {id}:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          test -f ordinary.done
          printf '%s\n' "$1" >> order
          : > "$1.ready"
          if [ -f hold-finalizers ]; then
            until [ -f "$1.release" ]; do
              test -d "$PWD"
              sleep 0.01
            done
          fi
        - sh
        - {id}
"#,
        ));
    }
    RunBundle::new(&source)
}

#[test]
fn one_slot_runs_finalizers_in_bytewise_id_order() {
    let bundle = ordered_finalizers();
    let destination = bundle.result("serial");

    assert_result(
        run(&create_args(&bundle, &destination, 1)),
        &destination,
        0,
        "succeeded",
    );
    assert_eq!(
        fs::read(bundle.execution_root().join("order")).unwrap(),
        b"alpha\nmiddle\nzeta\n"
    );
}

#[test]
fn two_slots_start_two_finalizers_and_admit_the_third_on_release() {
    let bundle = ordered_finalizers();
    let root = bundle.execution_root();
    fs::write(root.join("hold-finalizers"), []).unwrap();
    let destination = bundle.result("parallel");
    let child = start(&bundle, &destination, 2);

    wait_for_file(&root.join("alpha.ready"));
    wait_for_file(&root.join("middle.ready"));
    let state = read_json(&destination.join("state.json"));
    assert_eq!(
        finalizer(&state["attempts"][0]["finalization"], "zeta")["state"],
        "pending"
    );
    assert!(!root.join("zeta.ready").exists());
    fs::write(root.join("alpha.release"), []).unwrap();
    wait_for_file(&root.join("zeta.ready"));
    fs::write(root.join("middle.release"), []).unwrap();
    poll_until(
        "the middle finalizer to settle",
        || read_json(&destination.join("state.json")),
        |state| finalizer(&state["attempts"][0]["finalization"], "middle")["state"] == "succeeded",
    );
    fs::write(root.join("zeta.release"), []).unwrap();

    assert_result(
        child.wait_with_output().unwrap(),
        &destination,
        0,
        "succeeded",
    );
}

#[test]
fn advisory_step_failure_selects_the_success_trigger_and_blocks_its_output_consumer() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  lint:
    kind: cmd
    failurePolicy: advisory
    command: {argv: [sh, -c, 'exit 7']}
    outputs:
      report: {kind: text, from: path, path: lint.txt}
finalizers:
  consume:
    kind: cmd
    failurePolicy: advisory
    inputs:
      report: {ref: outputs.lint.report}
    command: {argv: [touch, unexpected-consumer]}
  onFailure:
    kind: cmd
    when: [failed]
    command: {argv: [touch, unexpected-failure-hook]}
  independent:
    kind: cmd
    when: [succeeded]
    command: {argv: [touch, independent-ran]}
"#,
    );
    let destination = bundle.result("advisory-step");

    let result = assert_result(
        run(&create_args(&bundle, &destination, 2)),
        &destination,
        0,
        "succeeded",
    );
    let finalization = &result["finalization"];
    assert_eq!(finalization["trigger"], "succeeded");
    assert_eq!(finalizer(finalization, "consume")["state"], "blocked");
    let failure_hook = finalizer(finalization, "onFailure");
    assert_eq!(failure_hook["state"], "not_run");
    assert_eq!(
        failure_hook["detail"]["code"],
        "finalizer_trigger_not_selected"
    );
    assert_eq!(finalizer(finalization, "independent")["state"], "succeeded");
}

#[test]
fn after_releases_a_finalizer_once_predecessors_with_mixed_outcomes_settle() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: ["true"]}
finalizers:
  blocked:
    kind: cmd
    failurePolicy: advisory
    inputs:
      value: {ref: outputs.fails.value}
    command: {argv: ["true"]}
  fails:
    kind: cmd
    failurePolicy: advisory
    command:
      argv:
        - sh
        - -ec
        - |
          : > fails.ready
          until [ -f fails.release ]; do
            test -d "$PWD"
            sleep 0.01
          done
          exit 7
    outputs:
      value: {kind: text, from: path, path: value.txt}
  filtered:
    kind: cmd
    when: [failed]
    command: {argv: ["true"]}
  succeeds:
    kind: cmd
    command: {argv: ["true"]}
  skipped:
    kind: cmd
    condition:
      disposition: {node: work, is: failed}
    command: {argv: ["true"]}
  last:
    kind: cmd
    after: [blocked, fails, filtered, succeeds, skipped]
    command: {argv: [touch, last-ran]}
"#,
    );
    let root = bundle.execution_root();
    let destination = bundle.result("after");
    let child = start(&bundle, &destination, 3);

    wait_for_file(&root.join("fails.ready"));
    let state = poll_until(
        "the failed predecessor is held while the successful one settles",
        || read_json(&destination.join("state.json")),
        |state| {
            let finalization = &state["attempts"][0]["finalization"];
            finalizer(finalization, "fails")["state"] == "running"
                && finalizer(finalization, "succeeds")["state"] == "succeeded"
        },
    );
    let finalization = &state["attempts"][0]["finalization"];
    assert_eq!(finalizer(finalization, "last")["state"], "pending");
    assert!(!root.join("last-ran").exists());
    fs::write(root.join("fails.release"), []).unwrap();

    let result = assert_result(
        child.wait_with_output().unwrap(),
        &destination,
        0,
        "succeeded",
    );
    for (id, state) in [
        ("blocked", "blocked"),
        ("fails", "failed"),
        ("filtered", "not_run"),
        ("succeeds", "succeeded"),
        ("skipped", "skipped"),
        ("last", "succeeded"),
    ] {
        assert_eq!(finalizer(&result["finalization"], id)["state"], state);
    }
    assert!(root.join("last-ran").exists());
}

#[test]
fn a_required_finalizer_failure_preserves_the_ordinary_primary_issue() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: [sh, -c, 'exit 7']}
finalizers:
  cleanup:
    kind: cmd
    when: [failed]
    command: {argv: [sh, -c, 'exit 8']}
"#,
    );
    let destination = bundle.result("required-finalizer");

    let result = assert_result(
        run(&create_args(&bundle, &destination, 1)),
        &destination,
        1,
        "failed",
    );
    assert_eq!(
        result["primaryIssue"]["node"],
        json!({"id": "work", "role": "step"})
    );
    assert_eq!(result["primaryIssue"]["detail"]["exitCode"], 7);
    assert_eq!(
        finalizer(&result["finalization"], "cleanup")["state"],
        "failed"
    );
    assert_eq!(
        result["finalization"]["issues"],
        json!([{"node": {"id": "cleanup", "role": "finalizer"}, "impact": "required"}])
    );
}

#[test]
fn an_advisory_finalizer_failure_is_reported_without_failing_the_run() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: ["true"]}
finalizers:
  cleanup:
    kind: cmd
    failurePolicy: advisory
    command: {argv: [sh, -c, 'exit 8']}
"#,
    );
    let destination = bundle.result("advisory-finalizer");

    let result = assert_result(
        run(&create_args(&bundle, &destination, 1)),
        &destination,
        0,
        "succeeded",
    );
    assert_eq!(
        finalizer(&result["finalization"], "cleanup")["state"],
        "failed"
    );
    assert_eq!(
        result["finalization"]["issues"],
        json!([{"node": {"id": "cleanup", "role": "finalizer"}, "impact": "advisory"}])
    );
}

#[test]
fn a_repair_wait_publishes_no_finalization_and_runs_no_cleanup() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
outcomes: [landed]
steps:
  build:
    kind: workflow
    workflow: stage.yaml
    on:
      ready: exit.landed
      failed: {wait: repair, then: build}
finalizers:
  cleanup:
    kind: cmd
    command: {argv: [touch, cleanup-ran]}
"#,
    );
    bundle.write_source(
        "stage.yaml",
        r#"schemaVersion: 1
outcomes: [ready, failed]
outcome: {from: outputs.work.verdict, onFailure: failed}
steps:
  work:
    kind: cmd
    command: {argv: [sh, -c, 'exit 1']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
"#,
    );
    let destination = bundle.result("repair-wait");

    let terminal = completed(&run(&bundle.args(&destination)));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
    let result = &terminal["result"];
    assert_eq!(result["outcome"], "waiting", "{result}");
    assert_eq!(*result, result_json(&destination));
    assert!(result.get("finalization").is_none(), "{result}");
    assert!(!bundle.execution_root().join("cleanup-ran").exists());
}

#[test]
fn sigint_during_ordinary_work_still_runs_cleanup() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          : > ordinary.ready
          while [ -d "$PWD" ]; do sleep 0.01; done
finalizers:
  cleanup:
    kind: cmd
    when: [failed]
    command: {argv: [touch, cleanup-ran]}
"#,
    );
    let root = bundle.execution_root();
    let destination = bundle.result("interrupted-step");
    let child = start(&bundle, &destination, 1);

    wait_for_file(&root.join("ordinary.ready"));
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(pid, Signal::INT).unwrap();

    let result = assert_result(
        child.wait_with_output().unwrap(),
        &destination,
        130,
        "failed",
    );
    assert_eq!(result["cancellation"]["reason"], "user_request");
    assert_eq!(result["steps"][0]["detail"]["code"], "interrupted");
    assert_eq!(result["finalization"]["trigger"], "failed");
    assert_eq!(
        finalizer(&result["finalization"], "cleanup")["state"],
        "succeeded"
    );
    assert!(root.join("cleanup-ran").exists());
}

#[test]
fn runner_cancel_during_finalization_preserves_a_successful_run() {
    let bundle = tree_finalizer_signal_bundle();
    let destination = bundle.result("cancel-during-finalization");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let run = isolated_command(&bundle.args(&destination))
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
    let mut byte = [0_u8; 1];
    control.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [1]);
    let destination = fs::canonicalize(destination).unwrap();

    let cancel = control_command(None, "cancel", &destination, &["--control", "cancel"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let control_path = destination.join("controls/0001-cancel.json");
    wait_for_file(&control_path);
    control
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let observed = control.read_exact(&mut byte);
    let timed_out = matches!(
        observed.as_ref().map_err(|error| error.kind()),
        Err(ErrorKind::WouldBlock | ErrorKind::TimedOut)
    );
    if timed_out {
        control.write_all(&[0]).unwrap();
    }
    drop(control);
    let run = run.wait_with_output().unwrap();
    let cancel = cancel.wait_with_output().unwrap();
    assert!(
        timed_out,
        "expected no finalizer signal: {observed:?}, byte {byte:?}"
    );

    let result = assert_result(run, &destination, 0, "succeeded");
    let finalization = &result["finalization"];
    assert!(finalization.get("cancellation").is_none(), "{finalization}");
    assert_eq!(finalizer(finalization, "active")["state"], "succeeded");
    let record = run_record(&destination);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "succeeded", "{record}");
    assert_eq!(
        read_json(&control_path)["payload"],
        json!({"scope": "ordinary"})
    );
    recorded_as(&cancel, "cancel", "recorded", &destination);
}

const HOLD_PHASE_PROGRAM: &str = r#"#!/bin/sh
set -eu
fixture=FIXTURE_DIR
trap 'touch "$fixture/$1.signalled"; exit 0' TERM INT
touch "$fixture/$1.ready"
while [ -d "$fixture" ] && [ ! -e "$fixture/$1.continue" ]; do sleep 0.01; done
"#;

#[test]
fn runner_cancel_preserves_the_finalizer_of_a_running_child() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on:
      built: exit.landed
      failed: {wait: repair, then: build}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
outcomes: [built, failed]
outcome: {from: outputs.work.verdict, onFailure: failed}
steps:
  work:
    kind: cmd
    command: {argv: [sh, -c, 'printf built > verdict.txt']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
finalizers:
  release:
    kind: cmd
    command: {argv: [hold-phase, release]}
"#,
    );
    bundle.write_fixture_program("bin/hold-phase", HOLD_PHASE_PROGRAM);
    let fixture = bundle.fixture_dir();
    let destination = bundle.result("cancel-child-finalizing");
    let run = isolated_command(&bundle.args(&destination))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    wait_for_file(&fixture.join("release.ready"));
    let destination = fs::canonicalize(destination).unwrap();
    let cancel = control_command(None, "cancel", &destination, &["--control", "cancel"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    wait_for_file(&destination.join("controls/0001-cancel.json"));
    // Give the recorded control time to signal the run before releasing the finalizer.
    crate::sleep(Duration::from_secs(2));
    fs::write(fixture.join("release.continue"), []).unwrap();

    let run = run.wait_with_output().unwrap();
    let cancel = cancel.wait_with_output().unwrap();
    assert!(!fixture.join("release.signalled").exists());
    assert_result(run, &destination, 143, "cancelled");
    let child = destination.join("children/build/000001");
    let result = result_json(&child);
    assert_eq!(
        finalizer(&result["finalization"], "release")["state"],
        "succeeded"
    );
    let child_record = run_record(&child);
    assert_eq!(child_record["state"], "exited", "{child_record}");
    assert_eq!(child_record["outcome"], "built", "{child_record}");
    let record = run_record(&destination);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");
    recorded_as(&cancel, "cancel", "canceled", &destination);
}

// SC-WFFINALIZE-3: a graceful cancellation stops ordinary work and a second leaves cleanup running.
#[test]
fn repeated_runner_cancellation_lets_cleanup_finish() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
name: gracefulCancel
programs: [bin]
steps:
  work:
    kind: cmd
    command: {argv: [hold-phase, work]}
finalizers:
  release:
    kind: cmd
    when: [cancelled]
    command: {argv: [hold-phase, release]}
"#,
    );
    bundle.write_fixture_program("bin/hold-phase", HOLD_PHASE_PROGRAM);
    let fixture = bundle.fixture_dir();
    let home = Home::new();
    let published = home.json(&["publish", bundle.source_root().to_str().unwrap()]);
    assert_eq!(published["outcome"], "published", "{published}");
    let definition = published["definition"]["id"].as_str().unwrap();
    let run = isolated_command(
        &[
            "workflow",
            "run",
            "create",
            definition,
            "--execution-root",
            bundle.execution_root().to_str().unwrap(),
            "--json",
        ]
        .map(str::to_owned),
    )
    .env("USEFUL_HOME", home.path())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn_buffered()
    .unwrap();
    wait_for_file(&fixture.join("work.ready"));
    let mut runs = fs::read_dir(home.definition_directory(definition).join("runs")).unwrap();
    let destination = fs::canonicalize(runs.next().unwrap().unwrap().path()).unwrap();
    assert!(runs.next().is_none());
    let cancel = || {
        control_command(
            Some(&home),
            "cancel",
            &destination,
            &["--control", "cancel"],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap()
    };
    let first_cancel = cancel();
    wait_for_file(&fixture.join("release.ready"));
    let second_cancel = cancel();
    wait_for_file(&destination.join("controls/0002-cancel.json"));
    // The second control is about to signal the run. Give an incorrectly stopped
    // finalizer time to write its marker before releasing it.
    crate::sleep(Duration::from_secs(2));
    fs::write(fixture.join("release.continue"), []).unwrap();

    let run = run.wait_with_output().unwrap();
    let first_cancel = first_cancel.wait_with_output().unwrap();
    let second_cancel = second_cancel.wait_with_output().unwrap();
    assert!(fixture.join("work.signalled").exists());
    assert!(!fixture.join("release.signalled").exists());
    let result = assert_result(run, &destination, 143, "cancelled");
    let finalization = &result["finalization"];
    assert_eq!(finalization["trigger"], "cancelled");
    assert!(finalization.get("cancellation").is_none(), "{finalization}");
    assert_eq!(finalizer(finalization, "release")["state"], "succeeded");
    let record = run_record(&destination);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");
    recorded_as(&first_cancel, "cancel", "canceled", &destination);
    recorded_as(&second_cancel, "cancel", "canceled", &destination);
}

// SC-WFFINALIZE-1: release a resource after a required failure and record the same
// ordinary-phase context bytes in a second finalizer that runs after cleanup.
#[test]
fn failing_run_releases_its_resource_and_binds_identical_context_bytes() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  provision:
    kind: cmd
    command: {argv: [sh, -c, 'printf resource-token > resource.txt']}
    outputs:
      resource: {kind: file, from: path, path: resource.txt, mediaType: text/plain}
  test:
    kind: cmd
    dependsOn: [provision]
    command: {argv: [sh, -c, 'exit 1']}
finalizers:
  release:
    kind: cmd
    inputs:
      resource: {ref: outputs.provision.resource}
      context: {ref: finalization.context}
    command:
      argv:
        - sh
        - -ec
        - |
          cp "$USEFUL_STEP_INPUTS/values/resource" released.txt
          cp "$USEFUL_STEP_INPUTS/values/context" release.json
  report:
    kind: cmd
    when: [succeeded]
    command: {argv: [sh, -c, 'printf success > report.txt']}
    outputs:
      receipt: {kind: text, from: path, path: report.txt}
  audit:
    kind: cmd
    after: [release]
    inputs:
      context: {ref: finalization.context}
    command: {argv: [sh, -c, 'cp "$USEFUL_STEP_INPUTS/values/context" audit.json']}
exports:
  receipt: {ref: outputs.report.receipt}
"#,
    );
    let root = bundle.execution_root();
    let destination = bundle.result("context");

    let result = assert_result(
        run(&create_args(&bundle, &destination, 2)),
        &destination,
        1,
        "failed",
    );
    let ordinary: Vec<_> = result["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            (
                step["id"].as_str().unwrap(),
                step["state"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(ordinary, [("provision", "succeeded"), ("test", "failed")]);
    let finalization = &result["finalization"];
    assert_eq!(finalizer(finalization, "release")["state"], "succeeded");
    assert_eq!(finalizer(finalization, "audit")["state"], "succeeded");
    assert_eq!(finalizer(finalization, "report")["state"], "not_run");
    assert_eq!(
        result["exports"]["receipt"]["reason"],
        "source_trigger_not_selected"
    );
    assert_eq!(
        fs::read(root.join("released.txt")).unwrap(),
        b"resource-token"
    );

    let bytes = fs::read(root.join("release.json")).unwrap();
    assert_eq!(bytes, fs::read(root.join("audit.json")).unwrap());
    let context: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(context["schemaVersion"], 2);
    assert_eq!(context["trigger"], "failed");
    assert_eq!(context["primaryIssueStepId"], "test");
    let issues = context["ordinaryIssues"].as_array().unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0]["stepId"], "test");
    assert_eq!(issues[0]["failurePolicy"], "required");
    assert_eq!(issues[0]["disposition"], "failed");
    assert_eq!(issues[0]["failure"]["exitCode"], 1);
}

#[test]
fn finalization_context_sorts_advisory_required_and_blocked_issues_by_step_id() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  lint:
    kind: cmd
    failurePolicy: advisory
    command: {argv: [sh, -c, 'exit 7']}
  a:
    kind: cmd
    dependsOn: [lint]
    command: {argv: [sh, -c, 'exit 9']}
  zeta:
    kind: cmd
    dependsOn: [a]
    command: {argv: ["true"]}
finalizers:
  report:
    kind: cmd
    inputs:
      context: {ref: finalization.context}
    command: {argv: [sh, -c, 'cp "$USEFUL_STEP_INPUTS/values/context" context.json']}
"#,
    );
    let destination = bundle.result("ordered-issues");
    let result = assert_result(
        run(&create_args(&bundle, &destination, 1)),
        &destination,
        1,
        "failed",
    );
    assert_eq!(
        finalizer(&result["finalization"], "report")["state"],
        "succeeded"
    );
    let context = read_json(&bundle.execution_root().join("context.json"));
    let issues = context["ordinaryIssues"].as_array().unwrap();
    let ids = issues
        .iter()
        .map(|issue| issue["stepId"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, ["a", "lint", "zeta"]);
    assert_eq!(issues[1]["failurePolicy"], "advisory");
    assert_eq!(issues[2]["disposition"], "blocked");
    assert_eq!(issues[2]["blockedCode"], "prerequisites_unsatisfied");
    assert_eq!(issues[2].get("failure"), Some(&Value::Null));
}
