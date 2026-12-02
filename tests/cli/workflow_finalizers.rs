use std::fs;

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::poll_until;
use super::workflow_continue::{completed, read_json};
use super::workflow_run::{RunBundle, TreeBundle, result_json, run};
use super::workflow_scheduling::{assert_result, create_args, start, wait_for_file};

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
