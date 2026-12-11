use crate::CandidateCommand;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::process::Signal;

use super::poll_until;
use super::workflow_run::{
    FIRST_OF_EXPORT_WORKFLOW, FIRST_OF_WORKFLOW, INHERITED_SOURCE_COMMIT, RunBundle, TreeBundle,
    assert_run_view_accepts, assert_second_attempt_saw_the_actor,
    assert_second_attempt_saw_the_source_revision, command_with_inherited_actor, failed_actor_run,
    failed_source_revision_run, fixture_path_with_host_tools, git, initialize_git_repository,
    input_sources, isolated_command, result_step, run_record, workflow_run_schema,
};
use super::workflow_run_control::control_command;
use super::workflow_run_control::{
    LiveRun, WITHDRAW, control_count, control_file, file_tree, live_run_held_at_design,
    recorded_as, refused, run_control,
};
use super::workflow_run_list::shown_plain;

pub(super) const GIT_CONTINUATION_SOURCE: &str = r#"schemaVersion: 1
steps:
  capture:
    kind: cmd
    command: {argv: ["true"]}
    outputs:
      branch: {kind: git_branch, from: workspace}
  check:
    kind: cmd
    dependsOn: [capture]
    command: {argv: ["sh", "-c", "test \"$PHASE\" = continuation"]}
exports:
  branch: {ref: outputs.capture.branch}
"#;

/// `useful workflow run retry RUN --from STEP… --json`, or `resume RUN --json` with no step.
fn continue_args(run: &Path, from: &[&str]) -> Vec<String> {
    let mut args = vec![
        "workflow".to_owned(),
        "run".to_owned(),
        if from.is_empty() { "resume" } else { "retry" }.to_owned(),
        run.to_string_lossy().into_owned(),
    ];
    for id in from {
        args.extend(["--from".to_owned(), (*id).to_owned()]);
    }
    args.push("--json".to_owned());
    args
}

fn in_checkout(mut args: Vec<String>, root: &Path) -> Vec<String> {
    args.extend([
        "--execution-root".to_owned(),
        root.to_str().unwrap().to_owned(),
    ]);
    args
}

fn copy_checkout(root: &Path, destination: &Path) {
    fs::create_dir(destination).unwrap();
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), destination.join(entry.file_name())).unwrap();
        }
    }
}

// A child's admitted empty JSON survives the retained-record round trip without
// applying its object schema to null.
#[test]
fn continuation_preserves_an_omitted_schema_constrained_child_input() {
    let bundle = TreeBundle::new(
        "schemaVersion: 1\nsteps:\n  build:\n    kind: workflow\n    workflow: child.yaml\n    on:\n      succeeded: exit.succeeded\n      failed: exit.failed\n",
    );
    bundle.write_source(
        "findings.schema.json",
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    );
    bundle.write_source(
        "child.yaml",
        r#"schemaVersion: 1
inputs:
  findings: {kind: json, optional: true, schema: findings.schema.json}
steps:
  prepare:
    kind: cmd
    command:
      argv: ["sh", "-c", "printf prepared > prepared.txt"]
    outputs:
      text: {kind: text, from: path, path: prepared.txt}
  gate:
    kind: cmd
    dependsOn: [prepare]
    inputs:
      prior: {ref: outputs.prepare.text}
      findings: {ref: inputs.findings}
    command:
      argv:
        - sh
        - -c
        - 'test -e ready && test "$(cat "$USEFUL_STEP_INPUTS/values/findings")" = null && cp "$USEFUL_STEP_INPUTS/values/prior" final.txt'
"#,
    );
    let run = bundle.result("optional-child");
    let initial = isolated_command(&bundle.args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(0), "{initial:?}");
    assert_eq!(run_record(&run)["outcome"], "failed");
    let child = run.join("children/build/000001");
    let manifest_path = child.join("workflow/manifest.json");
    let original_manifest = fs::read(&manifest_path).unwrap();
    fs::write(bundle.execution_root().join("prepared.txt"), "changed").unwrap();
    let checkout = bundle.result("prepared-checkout");
    fs::create_dir(&checkout).unwrap();
    fs::write(checkout.join("ready"), "").unwrap();

    let output = isolated_command(&in_checkout(continue_args(&child, &["gate"]), &checkout))
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        fs::read_to_string(checkout.join("final.txt")).unwrap(),
        "prepared"
    );
    assert_eq!(fs::read(manifest_path).unwrap(), original_manifest);
    let result = read_json(&child.join("attempts/000002/result/result.json"));
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_eq!(result["steps"][0]["state"], "inherited", "{result}");

    // An explicit null remains invalid during fresh admission.
    let explicit_run = bundle.result("explicit-null");
    let mut explicit = bundle.args_for(&explicit_run, "child.yaml");
    explicit.extend([
        "--input-json".to_owned(),
        "findings".to_owned(),
        "null".to_owned(),
    ]);
    let output = isolated_command(&explicit).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let rejected: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rejected["outcome"], "rejected", "{rejected}");
    assert!(!explicit_run.join("state.json").exists());
}

// Recovering an omitted empty value must not waive a replacement's changed
// schema, requiredness or default.
#[test]
fn continuation_rejects_incompatible_replacements_of_optional_json_inputs() {
    for (name, original_schema, explicit_null, replacement_declaration, replacement_schema) in [
        (
            "required",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
            false,
            "kind: json, schema: findings.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        ),
        (
            "new-default",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
            false,
            "kind: json, default: {}, schema: findings.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        ),
        (
            "changed-schema",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
            false,
            "kind: json, optional: true, schema: findings.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string"}"#,
        ),
        (
            "explicit-null",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":["object","null"]}"#,
            true,
            "kind: json, optional: true, schema: findings.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        ),
    ] {
        let bundle = RunBundle::new(
            "schemaVersion: 1\ninputs:\n  findings: {kind: json, optional: true, schema: findings.schema.json}\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: ['false']}\n",
        );
        let schema_path = bundle.source_root().join("findings.schema.json");
        fs::write(&schema_path, original_schema).unwrap();
        let run = bundle.result(name);
        let mut initial = bundle.args(&run);
        if explicit_null {
            initial.extend([
                "--input-json".to_owned(),
                "findings".to_owned(),
                "null".to_owned(),
            ]);
        }
        let output = isolated_command(&initial).candidate_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
        assert!(run.join("state.json").exists(), "{name}: {output:?}");

        fs::write(schema_path, replacement_schema).unwrap();
        let replacement = bundle.source_root().join("candidate.yaml");
        fs::write(
            &replacement,
            format!(
                "schemaVersion: 1\ninputs:\n  findings: {{{replacement_declaration}}}\nsteps:\n  fail:\n    kind: cmd\n    command: {{argv: ['false']}}\n"
            ),
        )
        .unwrap();
        let mut request = continue_args(&run, &["fail"]);
        request.extend([
            "--workflow".to_owned(),
            replacement.to_string_lossy().into_owned(),
        ]);
        let output = isolated_command(&request).candidate_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
        let rejected: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            rejected["diagnostics"].as_array().unwrap().iter().any(|d| {
                d["code"] == "continuation_inputs_unsatisfied"
                    && d["location"]["input"] == "findings"
            }),
            "{name}: {rejected}"
        );
        assert_eq!(
            read_json(&run.join("state.json"))["attempts"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}

// A replacement that adds an optional or defaulted input the run lacks continues with
// the empty value or the default, and a later resume without a replacement inherits
// that definition and sees the same values, while the run's own definition and inputs
// stay as retained.
#[test]
fn continuation_completes_an_optional_or_defaulted_input_the_replacement_adds() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: ['false']}\n",
    );
    let run = bundle.result("added-inputs");
    let output = isolated_command(&bundle.args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(run.join("state.json").exists(), "{output:?}");
    let manifest_path = run.join("workflow/manifest.json");
    let original_manifest = fs::read(&manifest_path).unwrap();

    let replacement = bundle.source_root().join("candidate.yaml");
    fs::write(
        &replacement,
        r#"schemaVersion: 1
environmentPassthrough: [WORKFLOW_MARKER]
inputs:
  extra: {kind: text, optional: true}
  base: {kind: text, default: main}
steps:
  fail:
    kind: cmd
    inputs:
      extra: {ref: inputs.extra}
      base: {ref: inputs.base}
    command:
      argv:
        - sh
        - -c
        - 'printf "%s|%s" "$(cat "$USEFUL_STEP_INPUTS/values/extra")" "$(cat "$USEFUL_STEP_INPUTS/values/base")" > "$WORKFLOW_MARKER/seen.txt" && test -e "$WORKFLOW_MARKER/ready"'
"#,
    )
    .unwrap();
    let attempts = || {
        read_json(&run.join("state.json"))["attempts"]
            .as_array()
            .unwrap()
            .len()
    };
    let observations = bundle.result("observations");
    fs::create_dir(&observations).unwrap();
    let seen = observations.join("seen.txt");

    let mut request = continue_args(&run, &["fail"]);
    request.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&request)
        .env("WORKFLOW_MARKER", &observations)
        .candidate_output()
        .unwrap();
    assert_eq!(attempts(), 2, "{output:?}");
    assert_eq!(fs::read_to_string(&seen).unwrap(), "|main", "{output:?}");
    assert_eq!(fs::read(&manifest_path).unwrap(), original_manifest);

    // With no replacement the attempt inherits the replaced attempt's definition, and the
    // inputs the run lacks are completed to the same values.
    fs::remove_file(&seen).unwrap();
    fs::write(observations.join("ready"), "").unwrap();
    let output = isolated_command(&continue_args(&run, &["fail"]))
        .env("WORKFLOW_MARKER", &observations)
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(attempts(), 3, "{output:?}");
    assert_eq!(fs::read_to_string(&seen).unwrap(), "|main", "{output:?}");
    assert_eq!(fs::read(&manifest_path).unwrap(), original_manifest);
    let result = read_json(&run.join("attempts/000003/result/result.json"));
    assert_eq!(result["outcome"], "succeeded", "{result}");
}

#[test]
fn continuation_collects_all_missing_candidate_harness_profiles() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  first:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    fs::write(
        bundle.source_root().join("system.md"),
        "You are a test agent.",
    )
    .unwrap();
    fs::write(bundle.source_root().join("message.md"), "Act.").unwrap();
    let replacement = bundle.source_root().join("candidate.yaml");
    fs::write(
        &replacement,
        r#"schemaVersion: 1
agentProfiles:
  pi:
    harness:
      kind: pi
      config:
        model: fixture/model
        thinking: off
  codex:
    harness:
      kind: codex
      config:
        model: fixture/codex
        effort: high
steps:
  first:
    kind: cmd
    command: {argv: ["false"]}
    outputs:
      branch: {kind: git_branch, from: workspace}
  pi:
    kind: agent
    agent:
      profile: pi
      systemPrompt: system.md
      message:
        text:
          - file: message.md
  codex:
    kind: agent
    agent:
      profile: codex
      systemPrompt: system.md
      message:
        text:
          - file: message.md
"#,
    )
    .unwrap();
    let run = bundle.result("all-harnesses");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let mut request = continue_args(&run, &["first"]);
    request.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&request)
        .env("PATH", "/nonexistent")
        .candidate_output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let profiles = result["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["location"]["kind"] == "agent_harness")
        .map(|d| d["location"]["profile"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(profiles.len(), 2, "{result}");
    assert!(profiles.contains(&"PiJsonV1"));
    assert!(profiles.contains(&"CodexAppServerV1"));
    assert!(
        result["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("git_"))),
        "{result}"
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["attempts"].as_array().unwrap().len(), 1);
}

#[test]
fn continuation_reports_every_immutable_input_constraint_failure() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
inputs:
  first: {kind: json, schema: first.schema.json}
  second: {kind: json, schema: second.schema.json}
steps:
  fail:
    kind: cmd
    command: {argv: ["false"]}
"#,
    );
    for name in ["first.schema.json", "second.schema.json"] {
        fs::write(
            bundle.source_root().join(name),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        )
        .unwrap();
    }
    let run = bundle.result("input-constraint-aggregation");
    let mut initial = bundle.args(&run);
    let position = initial.len() - 1;
    initial.splice(
        position..position,
        [
            "--input-json".to_owned(),
            "first".to_owned(),
            r#"{"value":1}"#.to_owned(),
            "--input-json".to_owned(),
            "second".to_owned(),
            r#"{"value":2}"#.to_owned(),
            "--json".to_owned(),
        ],
    );
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    for name in ["first.schema.json", "second.schema.json"] {
        fs::write(
            bundle.source_root().join(name),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string"}"#,
        )
        .unwrap();
    }
    fs::write(
        bundle.source_root().join("main.yaml"),
        r#"schemaVersion: 1
inputs:
  first: {kind: json, schema: first.schema.json}
  second: {kind: json, schema: second.schema.json}
  third: {kind: text}
steps:
  fail:
    kind: cmd
    command: {argv: ["false"]}
"#,
    )
    .unwrap();
    let mut request = continue_args(&run, &["fail"]);
    request.extend([
        "--workflow".to_owned(),
        bundle
            .source_root()
            .join("main.yaml")
            .to_string_lossy()
            .into_owned(),
    ]);
    let output = isolated_command(&request).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = result["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 3, "{result}");
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| { diagnostic["code"] == "continuation_inputs_unsatisfied" })
    );
    assert_eq!(
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic["location"]["input"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["first", "second", "third"]
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["attempts"].as_array().unwrap().len(), 1);
}

#[test]
fn continuation_acquires_after_pre_rename_publication_crash() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = bundle.result("pre-rename-crash");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    fs::remove_dir_all(run.join("attempts/000001/result")).unwrap();
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    state["attempts"][0]["result"] =
        serde_json::json!({"status": "not_published", "reason": "publication_pending"});
    let mut bytes = serde_json::to_vec_pretty(&state).unwrap();
    bytes.push(b'\n');
    fs::write(run.join("state.json"), bytes).unwrap();

    let replacement = bundle.source_root().join("invalid.yaml");
    fs::write(&replacement, "schemaVersion: 2\nsteps: {}\n").unwrap();
    let mut request = continue_args(&run, &["fail"]);
    request.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&request).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["phase"], "continuation");
    assert_eq!(
        result["diagnostics"][0]["code"],
        "continuation_definition_invalid"
    );
}

#[test]
fn replacement_resolution_failure_uses_the_continuation_diagnostic_vocabulary() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = bundle.result("invalid-replacement-definition");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let replacement = bundle.source_root().join("invalid.yaml");
    fs::write(&replacement, "schemaVersion: 2\nsteps: {}\n").unwrap();
    let mut request = continue_args(&run, &["fail"]);
    request.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&request).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&result), "{result}");
    assert_eq!(result["command"], "useful workflow run retry");
    assert_eq!(result["phase"], "continuation");
    assert_eq!(
        result["diagnostics"][0]["code"],
        "continuation_definition_invalid"
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["attempts"].as_array().unwrap().len(), 1);
}

#[test]
fn invalid_selection_keeps_independent_immutable_input_diagnostics() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = bundle.result("invalid-selection-and-input");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let replacement = bundle.source_root().join("replacement.yaml");
    fs::write(
        &replacement,
        "schemaVersion: 1\ninputs:\n  required: {kind: text}\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: [\"true\"]}\n",
    )
    .unwrap();
    let mut request = continue_args(&run, &["missing"]);
    request.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&request).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&result), "{result}");
    assert_eq!(result["diagnostics"].as_array().unwrap().len(), 2);
    assert_eq!(
        result["diagnostics"][0]["code"],
        "continuation_definition_invalid"
    );
    assert_eq!(
        result["diagnostics"][1]["code"],
        "continuation_inputs_unsatisfied"
    );
    assert_eq!(result["diagnostics"][1]["location"]["input"], "required");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["attempts"].as_array().unwrap().len(), 1);
}

#[test]
fn changed_inherited_json_schema_does_not_revalidate_producer_evidence() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: []
steps:
  producer:
    kind: cmd
    command: {argv: ["sh", "-c", "printf '{\"value\":1}' > value.json"]}
    outputs:
      value: {kind: json, from: path, path: value.json, schema: value.schema.json}
  consumer:
    kind: cmd
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["false"]}
"#,
    );
    fs::write(
        bundle.source_root().join("value.schema.json"),
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    )
    .unwrap();
    let run = bundle.result("changed-json-schema");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    fs::write(
        bundle.source_root().join("value.schema.json"),
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"string"}"#,
    )
    .unwrap();
    fs::write(
        bundle.source_root().join("main.yaml"),
        r#"schemaVersion: 1
environmentPassthrough: []
steps:
  producer:
    kind: cmd
    command: {argv: ["sh", "-c", "printf '{\"value\":1}' > value.json"]}
    outputs:
      value: {kind: json, from: path, path: value.json, schema: value.schema.json}
  consumer:
    kind: cmd
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["true"]}
"#,
    )
    .unwrap();
    let mut request = continue_args(&run, &["consumer"]);
    request.extend([
        "--workflow".to_owned(),
        bundle
            .source_root()
            .join("main.yaml")
            .to_string_lossy()
            .into_owned(),
    ]);
    let output = isolated_command(&request).candidate_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let attempt = &state["attempts"][1];
    assert_eq!(attempt["progress"]["steps"][0]["state"], "inherited");
    assert_eq!(
        attempt["continuation"]["inheritedSteps"][0]["definitionChanged"],
        true
    );
}

#[test]
fn an_inherited_child_output_type_change_is_rejected_in_workflow_order() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  zeta: {kind: workflow, workflow: produce.yaml, on: {succeeded: alpha, failed: exit.failed}}
  alpha: {kind: workflow, workflow: produce.yaml, on: {succeeded: finish, failed: exit.failed}}
  finish: {kind: workflow, workflow: finish.yaml, on: {succeeded: exit.succeeded, failed: {wait: repair, then: finish}}}
exports:
  zeta: {ref: outputs.zeta.value}
  alpha: {ref: outputs.alpha.value}
"#,
    );
    let producer = r#"schemaVersion: 1
steps:
  write:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'printf "{}" > value']}
    outputs:
      value: {kind: text, from: path, path: value}
exports:
  value: {ref: outputs.write.value}
"#;
    bundle.write_source("produce.yaml", producer);
    bundle.write_source(
        "finish.yaml",
        "schemaVersion: 1\nsteps:\n  check: {kind: cmd, command: {argv: [test, -e, ready]}}\n",
    );
    let run = bundle.result("child-export-type-change");
    let initial = isolated_command(&bundle.args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(completed(&initial)["wait"]["kind"], "repair");

    bundle.write_source(
        "produce.yaml",
        &producer.replace("kind: text,", "kind: json, schema: value.schema.json,"),
    );
    bundle.write_source(
        "value.schema.json",
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    );
    let before = fs::read(run.join("state.json")).unwrap();
    let mut retry = continue_args(&run, &["finish"]);
    retry.extend([
        "--workflow".to_owned(),
        bundle
            .source_root()
            .join("workflow.yaml")
            .to_string_lossy()
            .into_owned(),
    ]);
    let output = isolated_command(&retry).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let rejection: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rejection["outcome"], "rejected");
    assert_eq!(
        rejection["diagnostics"],
        serde_json::json!([
            {"code": "continuation_references_unsatisfied", "location": {"kind": "reference", "reference": "outputs.zeta.value"}},
            {"code": "continuation_references_unsatisfied", "location": {"kind": "reference", "reference": "outputs.alpha.value"}}
        ])
    );
    assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
}

#[test]
fn an_inherited_child_definition_changes_only_when_reached_bytes_change() {
    let initial_child = r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  write:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'printf "{}" > value.json']}
    outputs:
      value: {kind: json, from: path, path: value.json, schema: value.schema.json}
"#;
    for (path, replacement, changed) in [
        ("child.yaml", initial_child.replace("printf", "echo"), true),
        (
            "value.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"array"}"#
                .to_owned(),
            true,
        ),
        ("unused.md", "unreferenced bytes changed".to_owned(), false),
    ] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  cached: {kind: workflow, workflow: child.yaml, on: {succeeded: finish, failed: exit.failed}}
  finish: {kind: workflow, workflow: finish.yaml, on: {succeeded: exit.succeeded, failed: {wait: repair, then: finish}}}
"#,
        );
        bundle.write_source("child.yaml", initial_child);
        bundle.write_source(
            "value.schema.json",
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
        );
        bundle.write_source("unused.md", "initial unreferenced bytes");
        bundle.write_source(
            "finish.yaml",
            "schemaVersion: 1\nenvironmentPassthrough: [PHASE]\nsteps:\n  check: {kind: cmd, workspace: none, command: {argv: [sh, -c, 'test \"$PHASE\" = final']}}\n",
        );
        let run = bundle.result("child-definition-change");
        let initial = isolated_command(&bundle.args(&run))
            .candidate_output()
            .unwrap();
        assert_eq!(completed(&initial)["wait"]["kind"], "repair");
        bundle.write_source(path, &replacement);

        let mut retry = continue_args(&run, &["finish"]);
        retry.extend([
            "--workflow".to_owned(),
            bundle
                .source_root()
                .join("workflow.yaml")
                .to_string_lossy()
                .into_owned(),
        ]);
        let output = isolated_command(&retry)
            .env("PHASE", "final")
            .candidate_output()
            .unwrap();
        assert_eq!(completed(&output)["outcome"], "succeeded", "{path}");
        let state = read_json(&run.join("state.json"));
        assert_eq!(
            state["attempts"][1]["continuation"]["inheritedSteps"],
            serde_json::json!([{"id": "cached", "priorState": "succeeded", "definitionChanged": changed}]),
            "{path}"
        );
    }
}

#[test]
fn an_inherited_definition_tracks_agent_and_recovery_prompt_bytes_independently() {
    use super::pi_installation::{COMPLETE_HELP, PiFixture};

    let pi = PiFixture::new("0.84.2", COMPLETE_HELP, true);
    let path = fixture_path_with_host_tools(&[pi.path_directory()]);
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
agentProfiles:
  local:
    harness:
      kind: pi
      config: {model: fixture/model, thinking: off}
steps:
  seed:
    kind: cmd
    command: {argv: ['true']}
  agent:
    kind: agent
    condition:
      disposition: {node: seed, is: failed}
    agent:
      profile: local
      systemPrompt: system.md
      message:
        text: [{file: message.md}]
  recoverable:
    kind: cmd
    workspace: none
    command: {argv: ['true']}
    recovery:
      retries: 1
      handler: {kind: agent, profile: local, prompt: recovery.md}
  finish:
    kind: cmd
    dependsOn: [agent, recoverable]
    command: {argv: [test, -e, ready]}
"#,
    );
    for file in ["system.md", "message.md", "recovery.md"] {
        bundle.write_source(file, "original prompt");
    }
    let run = bundle.result("prompt-definition-change");
    let mut args = bundle.args(&run);
    args.insert(args.len() - 1, "--json".to_owned());
    let initial = isolated_command(&args)
        .env("PATH", &path)
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let initial: serde_json::Value = serde_json::from_slice(&initial.stdout).unwrap();
    assert_eq!(initial["outcome"], "failed", "{initial}");
    let mut retry = continue_args(&run, &["finish"]);
    retry.extend([
        "--workflow".to_owned(),
        bundle
            .source_root()
            .join("main.yaml")
            .to_string_lossy()
            .into_owned(),
    ]);
    for (attempt, file, agent_changed, recovery_changed) in [
        (1, "system.md", true, false),
        (2, "recovery.md", false, true),
    ] {
        bundle.write_source(file, "changed prompt");
        let output = isolated_command(&retry)
            .env("PATH", &path)
            .candidate_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let state = read_json(&run.join("state.json"));
        let current = &state["attempts"][attempt];
        assert_eq!(current["state"], "workflow_failed", "{file}: {output:?}");
        let inherited = current["continuation"]["inheritedSteps"]
            .as_array()
            .unwrap();
        for (id, changed) in [
            ("seed", false),
            ("agent", agent_changed),
            ("recoverable", recovery_changed),
        ] {
            let step = inherited.iter().find(|step| step["id"] == id).unwrap();
            assert_eq!(step["definitionChanged"], changed, "{file}: {step}");
        }
    }
}

#[test]
fn chained_inheritance_rejects_a_referenced_output_without_retained_evidence() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nenvironmentPassthrough: []\nsteps:\n  producer:\n    kind: cmd\n    command: {argv: [\"true\"]}\n  middle:\n    kind: cmd\n    dependsOn: [producer]\n    command: {argv: [\"false\"]}\n",
    );
    let workflow_path = bundle.source_root().join("main.yaml");
    let run = bundle.result("missing-chained-output");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    fs::write(
        &workflow_path,
        "schemaVersion: 1\nenvironmentPassthrough: []\nsteps:\n  producer:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      value: {kind: text, from: path, path: value.txt}\n  middle:\n    kind: cmd\n    dependsOn: [producer]\n    command: {argv: [\"false\"]}\n",
    )
    .unwrap();
    let mut second = continue_args(&run, &["middle"]);
    second.extend([
        "--workflow".to_owned(),
        workflow_path.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        isolated_command(&second)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let state = read_json(&run.join("state.json"));
    let attempt = &state["attempts"][1];
    assert_eq!(attempt["state"], "workflow_failed");
    assert_eq!(
        attempt["continuation"]["inheritedSteps"],
        serde_json::json!([{"id": "producer", "priorState": "succeeded", "definitionChanged": true}])
    );
    fs::write(
        &workflow_path,
        "schemaVersion: 1\nenvironmentPassthrough: []\nsteps:\n  producer:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      value: {kind: text, from: path, path: value.txt}\n  middle:\n    kind: cmd\n    dependsOn: [producer]\n    command: {argv: [\"false\"]}\n  consumer:\n    kind: cmd\n    inputs:\n      value: {ref: outputs.producer.value}\n    command: {argv: [\"true\"]}\n",
    )
    .unwrap();
    let before = fs::read(run.join("state.json")).unwrap();
    let mut third = continue_args(&run, &["middle", "consumer"]);
    third.extend([
        "--workflow".to_owned(),
        workflow_path.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&third).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["diagnostics"][0]["code"],
        "continuation_references_unsatisfied"
    );
    assert_eq!(
        result["diagnostics"][0]["location"]["reference"],
        "outputs.producer.value"
    );
    assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
    assert!(!run.join("attempts/000003").exists());
}

#[test]
fn chained_continuation_authenticates_the_original_producer_closure_before_claim() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  bootstrap:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = bundle.result("historical-producer-closure");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let replacement = bundle.source_root().join("replacement.yaml");
    fs::write(
        bundle.source_root().join("value.schema.json"),
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    )
    .unwrap();
    fs::write(
        &replacement,
        r#"schemaVersion: 1
steps:
  producer:
    kind: cmd
    command: {argv: ["sh", "-c", "printf '{\"value\":1}' > value.json"]}
    outputs:
      value: {kind: json, from: path, path: value.json, schema: value.schema.json}
  consumer:
    kind: cmd
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["false"]}
"#,
    )
    .unwrap();
    let mut second = continue_args(&run, &["producer"]);
    second.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        isolated_command(&second)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let mut third = continue_args(&run, &["consumer"]);
    third.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        isolated_command(&third)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );

    fs::remove_file(run.join("attempts/000002/workflow/manifest.json")).unwrap();
    let before = fs::read(run.join("state.json")).unwrap();
    let output = isolated_command(&third).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
    assert!(!run.join("attempts/000004").exists());
}

#[test]
fn continuation_accumulates_inheritance_and_executed_git_admission_failures() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: []
steps:
  producer:
    kind: cmd
    command: {argv: ["sh", "-c", "echo value > value.txt"]}
    outputs:
      value: {kind: text, from: path, path: value.txt}
  consumer:
    kind: cmd
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["false"]}
"#,
    );
    fs::write(
        bundle.source_root().join("alternate.yaml"),
        r#"schemaVersion: 1
environmentPassthrough: []
steps:
  producer:
    kind: cmd
    command: {argv: ["sh", "-c", "echo value > value.txt"]}
    outputs:
      value: {kind: file, from: path, path: value.txt, mediaType: text/plain}
  consumer:
    kind: cmd
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: ["true"]}
    outputs:
      branch: {kind: git_branch, from: workspace}
"#,
    )
    .unwrap();
    let run = bundle.result("admission-aggregation");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let mut request = continue_args(&run, &["consumer"]);
    request.extend([
        "--workflow".to_owned(),
        bundle
            .source_root()
            .join("alternate.yaml")
            .to_string_lossy()
            .into_owned(),
    ]);
    let output = isolated_command(&request).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let codes = result["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(
        codes.contains(&"continuation_references_unsatisfied"),
        "{codes:?}"
    );
    assert!(
        codes.iter().any(|code| code.starts_with("git_")),
        "{codes:?}"
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    assert_eq!(state["attempts"].as_array().unwrap().len(), 1);
}

#[test]
fn invalid_selection_does_not_claim_an_attempt() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command: {argv: [\"false\"]}\nfinalizers:\n  cleanup:\n    kind: cmd\n    command: {argv: [\"true\"]}\n",
    );
    let run = bundle.result("invalid-selection");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let before = fs::read(run.join("state.json")).unwrap();
    for selected in [
        &["missing"][..],
        &["cleanup"][..],
        &["work", "work"][..],
        &["zzz", "aaa"][..],
    ] {
        let output = isolated_command(&continue_args(&run, selected))
            .candidate_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            diagnostic["diagnostics"][0]["code"],
            "continuation_definition_invalid"
        );
        if selected.len() == 2 && selected[0] == "zzz" {
            assert_eq!(diagnostic["diagnostics"][0]["location"]["id"], "aaa");
            assert_eq!(diagnostic["diagnostics"][1]["location"]["id"], "zzz");
        }
        assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
        assert!(!run.join("attempts/000002").exists());
    }
}

#[test]
fn retry_from_two_steps_records_their_control_and_data_dependents_in_workflow_order() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  west:
    kind: cmd
    command: {argv: [sh, -c, 'printf west > west.txt']}
    outputs:
      value: {kind: text, from: path, path: west.txt}
  east:
    kind: cmd
    command: {argv: [touch, east.done]}
  join:
    kind: cmd
    dependsOn: [east]
    inputs:
      west: {ref: outputs.west.value}
    command: {argv: [sh, -ec, 'test "$PHASE" = retry; test -f east.done; cp "$USEFUL_STEP_INPUTS/values/west" joined']}
  tail:
    kind: cmd
    dependsOn: [join]
    command: {argv: [cp, joined, finished]}
  alone:
    kind: cmd
    command: {argv: [sh, -c, 'echo alone >> calls']}
"#,
    );
    let run = bundle.result("two-from-steps");
    let initial = isolated_command(&bundle.args(&run))
        .env("PHASE", "initial")
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    fs::remove_file(bundle.execution_root().join("east.done")).unwrap();
    fs::remove_file(bundle.execution_root().join("west.txt")).unwrap();
    let retry = isolated_command(&continue_args(&run, &["west", "east"]))
        .env("PHASE", "retry")
        .candidate_output()
        .unwrap();
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    let state = read_json(&run.join("state.json"));
    let continuation = &state["attempts"][1]["continuation"];
    assert_eq!(continuation["reason"], "resume");
    assert_eq!(
        continuation["fromSteps"],
        serde_json::json!(["west", "east"])
    );
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["west", "east", "join", "tail"])
    );
    assert_eq!(
        continuation["inheritedSteps"],
        serde_json::json!([{"id": "alone", "priorState": "succeeded", "definitionChanged": false}])
    );
    assert!(continuation.get("revalidatedSteps").is_none());
    assert!(continuation.get("rebuiltWorkspaces").is_none());
    assert!(bundle.execution_root().join("west.txt").is_file());
    assert_eq!(
        fs::read(bundle.execution_root().join("finished")).unwrap(),
        b"west"
    );
    assert_eq!(
        fs::read(bundle.execution_root().join("calls")).unwrap(),
        b"alone\n"
    );
}

#[test]
fn an_inherited_disposition_runs_only_on_continuation() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  cached:
    kind: cmd
    command: {argv: [touch, cached.done]}
  observe:
    kind: cmd
    condition:
      disposition: {node: cached, is: inherited}
    command: {argv: [touch, observed]}
  finish:
    kind: cmd
    dependsOn: [observe]
    command: {argv: [sh, -c, 'test "$PHASE" = final']}
"#,
    );
    let run = bundle.result("inherited-disposition");
    let initial = isolated_command(&bundle.args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let state = read_json(&run.join("state.json"));
    assert_eq!(
        state["attempts"][0]["progress"]["steps"][1]["state"],
        "skipped"
    );
    assert!(!bundle.execution_root().join("observed").exists());

    let retry = isolated_command(&continue_args(&run, &["observe", "finish"]))
        .env("PHASE", "final")
        .candidate_output()
        .unwrap();
    let terminal = completed(&retry);
    assert_eq!(result_step(&terminal, "cached")["state"], "inherited");
    assert_eq!(result_step(&terminal, "observe")["state"], "succeeded");
    assert!(bundle.execution_root().join("observed").is_file());
}

#[test]
fn a_condition_can_read_a_skipped_source_across_continuations() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  gate:
    kind: cmd
    command: {argv: [sh, -c, 'printf no > flag']}
    outputs:
      flag: {kind: text, from: path, path: flag}
  producer:
    kind: cmd
    condition:
      equals: [{ref: outputs.gate.flag}, {value: yes}]
    command: {argv: [touch, unexpected]}
    outputs:
      value: {kind: text, from: path, path: unexpected}
  finish:
    kind: cmd
    dependsOn: [producer]
    command: {argv: [sh, -c, 'test "$PHASE" = final']}
finalizers:
  cleanup:
    kind: cmd
    failurePolicy: advisory
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: [touch, cleaned]}
"#;
    let bundle = RunBundle::new(definition);
    let run = bundle.result("chained-condition");
    let initial = isolated_command(&bundle.args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let second = isolated_command(&continue_args(&run, &["finish"]))
        .candidate_output()
        .unwrap();
    assert_eq!(second.status.code(), Some(1), "{second:?}");
    let state = read_json(&run.join("state.json"));
    assert_eq!(
        state["attempts"][1]["continuation"]["inheritedSteps"][1],
        serde_json::json!({"id": "producer", "priorState": "skipped", "definitionChanged": false}),
        "{second:?}"
    );

    bundle.write_source(
        "main.yaml",
        definition.replace(
            "  finish:\n",
            r#"  observe:
    kind: cmd
    failurePolicy: advisory
    condition:
      equals: [{ref: outputs.producer.value}, {value: expected}]
    command: {argv: [touch, observed]}
  finish:
"#,
        ),
    );
    let mut retry = continue_args(&run, &["observe", "finish"]);
    retry.extend([
        "--workflow".to_owned(),
        bundle
            .source_root()
            .join("main.yaml")
            .to_string_lossy()
            .into_owned(),
    ]);
    let third = isolated_command(&retry)
        .env("PHASE", "final")
        .candidate_output()
        .unwrap();
    let terminal = completed(&third);
    assert_eq!(terminal["outcome"], "succeeded");
    let state = read_json(&run.join("state.json"));
    assert_eq!(
        state["attempts"][2]["continuation"]["inheritedSteps"][1],
        serde_json::json!({"id": "producer", "priorState": "inherited", "definitionChanged": false})
    );
    let observe = result_step(&terminal, "observe");
    assert_eq!(observe["state"], "blocked");
    assert_eq!(
        observe["detail"]["prerequisites"],
        serde_json::json!([{"kind": "condition", "ref": "outputs.producer.value"}])
    );
    let cleanup = &terminal["result"]["finalization"]["finalizers"][0];
    assert_eq!(cleanup["id"], "cleanup");
    assert_eq!(cleanup["state"], "blocked", "{cleanup}");
    assert!(!bundle.execution_root().join("observed").exists());
    assert!(!bundle.execution_root().join("cleaned").exists());
}

// A step the prior attempt did not settle cannot be inherited, and an admitted resume
// lists the re-executed and the inherited steps in the order the workflow would start
// them, not in name order.
#[test]
fn continuation_inherits_only_settled_steps_and_lists_them_in_start_order() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  zeta:\n    kind: cmd\n    command: {argv: [\"true\"]}\n  alpha:\n    kind: cmd\n    dependsOn: [zeta]\n    command: {argv: [\"true\"]}\n  gamma:\n    kind: cmd\n    dependsOn: [alpha]\n    command: {argv: [\"sh\", \"-c\", \"test \\\"$PHASE\\\" = continuation\"]}\n  beta:\n    kind: cmd\n    dependsOn: [gamma]\n    command: {argv: [\"true\"]}\n",
    );
    let run = bundle.result("start-order");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let before = fs::read(run.join("state.json")).unwrap();
    let refused = isolated_command(&continue_args(&run, &["beta"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    let refusal: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&refusal), "{refusal}");
    assert_eq!(
        refusal["diagnostics"],
        serde_json::json!([{"code": "continuation_nodes_unsatisfied",
            "location": {"kind": "step", "id": "gamma", "priorState": "unsatisfied"}}]),
        "{refusal}"
    );
    assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
    assert!(!run.join("attempts/000002").exists());

    let admitted = isolated_command(&continue_args(&run, &["gamma"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert!(
        admitted.status.success(),
        "{} {}",
        String::from_utf8_lossy(&admitted.stdout),
        String::from_utf8_lossy(&admitted.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let continuation = &state["attempts"][1]["continuation"];
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["gamma", "beta"])
    );
    assert_eq!(
        continuation["inheritedSteps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["zeta", "alpha"]
    );
}

// A required re-executed step that consumes an output of an inherited step that was skipped
// is refused naming consumer and producer; an advisory consumer is admitted and blocks when
// it runs.
#[test]
fn continuation_refuses_a_required_consumer_of_a_skipped_inherited_output() {
    let workflow = |policy: &str| {
        format!(
            "schemaVersion: 1\nsteps:\n  gate:\n    kind: cmd\n    command: {{argv: [\"sh\", \"-c\", \"printf no > flag.txt\"]}}\n    outputs:\n      flag: {{kind: text, from: path, path: flag.txt}}\n  producer:\n    kind: cmd\n    condition:\n      equals:\n        - ref: outputs.gate.flag\n        - value: \"yes\"\n    command: {{argv: [\"sh\", \"-c\", \"printf made > made.txt\"]}}\n    outputs:\n      made: {{kind: text, from: path, path: made.txt}}\n  consumer:\n    kind: cmd\n    failurePolicy: {policy}\n    inputs:\n      made: {{ref: outputs.producer.made}}\n    command: {{argv: [\"true\"]}}\n  flaky:\n    kind: cmd\n    dependsOn: [consumer]\n    command: {{argv: [\"sh\", \"-c\", \"test \\\"$PHASE\\\" = continuation\"]}}\n"
        )
    };
    for policy in ["required", "advisory"] {
        let bundle = RunBundle::new(&workflow(policy));
        let run = bundle.result(policy);
        let mut initial = bundle.args(&run);
        initial.insert(initial.len() - 1, "--json".to_owned());
        assert_eq!(
            isolated_command(&initial)
                .env("PHASE", "initial")
                .candidate_output()
                .unwrap()
                .status
                .code(),
            Some(1),
            "{policy}"
        );
        let output = isolated_command(&continue_args(&run, &["consumer"]))
            .env("PHASE", "continuation")
            .candidate_output()
            .unwrap();
        let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
        if policy == "required" {
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(
                terminal["diagnostics"],
                serde_json::json!([{"code": "continuation_nodes_unsatisfied",
                    "location": {"kind": "required_skipped", "consumer": "consumer",
                        "producer": "producer"}}]),
                "{terminal}"
            );
            assert!(!run.join("attempts/000002").exists());
        } else {
            let state: serde_json::Value =
                serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
            let attempt = &state["attempts"][1];
            assert_eq!(
                attempt["continuation"]["reexecutedSteps"],
                serde_json::json!(["consumer", "flaky"]),
                "{terminal}"
            );
            assert_eq!(attempt["progress"]["steps"][2]["id"], "consumer");
            assert_eq!(
                attempt["progress"]["steps"][2]["state"], "blocked",
                "{attempt}"
            );
        }
    }
}

// SC-WFCOND-6: a continuation re-executes a `firstOf` consumer, which chooses again from
// re-executed and inherited sources, and is refused only when every source was inherited
// skipped.
#[test]
fn continuation_chooses_a_first_of_again_and_refuses_it_when_every_source_was_skipped() {
    let bundle = RunBundle::new(&format!(
        "{FIRST_OF_WORKFLOW}  check:\n    kind: cmd\n    dependsOn: [c]\n    command: {{argv: [\"sh\", \"-c\", \"test \\\"$PHASE\\\" = continuation\"]}}\n"
    ));
    let copied = bundle.execution_root().join("c.txt");
    let initial = |name: &str, branch: &str| {
        let run = bundle.result(name);
        let mut args = bundle.args(&run);
        args.splice(
            args.len() - 1..args.len() - 1,
            [
                "--input-text".to_owned(),
                "branch".to_owned(),
                branch.to_owned(),
                "--json".to_owned(),
            ],
        );
        assert_eq!(
            isolated_command(&args)
                .env("PHASE", "initial")
                .candidate_output()
                .unwrap()
                .status
                .code(),
            Some(1),
            "{name}"
        );
        run
    };
    let resume = |run: &Path, from: &str| {
        fs::remove_file(&copied).unwrap();
        let checkout = run.with_extension("checkout");
        copy_checkout(bundle.execution_root(), &checkout);
        let output = isolated_command(&in_checkout(continue_args(run, &[from]), &checkout))
            .env("PHASE", "continuation")
            .candidate_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
        let attempt = state["attempts"][1].clone();
        let inherited = attempt["continuation"]["inheritedSteps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        (attempt, inherited, checkout)
    };
    let recorded = BTreeMap::from([(
        "c".to_owned(),
        serde_json::json!([{"input": "result", "ref": "outputs.a.result"}]),
    )]);

    let from_a = initial("from-a", "a");
    let (attempt, inherited, checkout) = resume(&from_a, "a");
    assert_eq!(
        attempt["continuation"]["reexecutedSteps"],
        serde_json::json!(["a", "c", "check"]),
        "{attempt}"
    );
    assert_eq!(inherited, ["b"]);
    assert_eq!(
        fs::read_to_string(checkout.join("c.txt")).unwrap(),
        "from a"
    );
    assert_eq!(input_sources(&attempt["progress"]["steps"]), recorded);

    let from_c = initial("from-c", "a");
    // The re-executed `c` takes the value retained for the inherited `a`, not the file.
    fs::write(bundle.execution_root().join("a.txt"), "changed").unwrap();
    let (attempt, inherited, checkout) = resume(&from_c, "c");
    assert_eq!(
        attempt["continuation"]["reexecutedSteps"],
        serde_json::json!(["c", "check"]),
        "{attempt}"
    );
    assert_eq!(inherited, ["a", "b"]);
    assert_eq!(
        fs::read_to_string(checkout.join("c.txt")).unwrap(),
        "from a"
    );
    assert_eq!(input_sources(&attempt["progress"]["steps"]), recorded);

    let neither = initial("neither", "neither");
    let before = fs::read(neither.join("state.json")).unwrap();
    let refused = isolated_command(&continue_args(&neither, &["c"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    let refusal: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&refusal), "{refusal}");
    assert_eq!(
        refusal["diagnostics"],
        serde_json::json!([
            {"code": "continuation_nodes_unsatisfied",
                "location": {"kind": "required_skipped", "consumer": "c", "producer": "a"}},
            {"code": "continuation_nodes_unsatisfied",
                "location": {"kind": "required_skipped", "consumer": "c", "producer": "b"}}
        ]),
        "{refusal}"
    );
    assert_eq!(fs::read(neither.join("state.json")).unwrap(), before);
    assert!(!neither.join("attempts/000002").exists());
}

// An inherited source of a `firstOf` export keeps the attempt that produced its
// value, and the result names it as the export's source.
#[test]
fn a_continuation_names_the_inherited_source_a_first_of_export_took() {
    let bundle = RunBundle::new(&FIRST_OF_EXPORT_WORKFLOW.replace(
        "exports:\n",
        "  check:\n    kind: cmd\n    command: {argv: [\"sh\", \"-c\", \"test \\\"$PHASE\\\" = continuation\"]}\nexports:\n",
    ));
    let run = bundle.result("first-of-export");
    let mut initial = bundle.args(&run);
    initial.splice(
        initial.len() - 1..initial.len() - 1,
        [
            "--input-text".to_owned(),
            "branch".to_owned(),
            "a".to_owned(),
            "--json".to_owned(),
        ],
    );
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let continued = isolated_command(&continue_args(&run, &["check"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert!(
        continued.status.success(),
        "{} {}",
        String::from_utf8_lossy(&continued.stdout),
        String::from_utf8_lossy(&continued.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let inherited = state["attempts"][1]["continuation"]["inheritedSteps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(inherited, ["a", "b"]);
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("attempts/000002/result/result.json")).unwrap())
            .unwrap();
    let export = &result["exports"]["result"];
    assert_eq!(export["state"], "available", "{result}");
    assert_eq!(export["provenance"], "inherited", "{result}");
    assert_eq!(export["producer"]["attemptNumber"], 1, "{result}");
    assert_eq!(
        result["exportSources"]["result"]["node"]["id"], "a",
        "{result}"
    );
    assert_eq!(
        result["exportSources"]["result"]["output"], "result",
        "{result}"
    );
    assert_run_view_accepts(&run);
}

// An inherited outcome source that nothing re-executed reads still names the continuation's
// outcome, as one reference and as a `firstOf` whose first source was inherited as skipped.
#[test]
fn a_continuation_takes_its_outcome_from_an_inherited_source() {
    let source = r#"schemaVersion: 1
environmentPassthrough: [PHASE]
inputs:
  branch: {kind: text}
outcomes: [planned, failed]
outcome:
  from: FROM
  onFailure: failed
steps:
  gate:
    kind: cmd
    condition: {equals: [{ref: inputs.branch}, {value: gate}]}
    command: {argv: ["sh", "-c", "printf planned > gate.txt"]}
    outputs:
      verdict: {kind: text, from: path, path: gate.txt}
  decide:
    kind: cmd
    command: {argv: ["sh", "-c", "printf planned > decide.txt"]}
    outputs:
      verdict: {kind: text, from: path, path: decide.txt}
  check:
    kind: cmd
    dependsOn: [decide]
    command: {argv: ["sh", "-c", "test \"$PHASE\" = continuation"]}
"#;
    for from in [
        "outputs.decide.verdict",
        "{firstOf: [outputs.gate.verdict, outputs.decide.verdict]}",
    ] {
        let bundle = TreeBundle::new(&source.replace("FROM", from));
        let run = bundle.result("outcome");
        let mut initial = bundle.args(&run);
        initial.extend([
            "--input-text".to_owned(),
            "branch".to_owned(),
            "decide".to_owned(),
        ]);
        let output = isolated_command(&initial)
            .env("PHASE", "initial")
            .candidate_output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{from}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(run_record(&run)["outcome"], "failed", "{from}");

        let continued = isolated_command(&continue_args(&run, &["check"]))
            .env("PHASE", "continuation")
            .candidate_output()
            .unwrap();
        assert!(
            continued.status.success(),
            "{from}: {} {}",
            String::from_utf8_lossy(&continued.stdout),
            String::from_utf8_lossy(&continued.stderr)
        );
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
        let inherited = state["attempts"][1]["continuation"]["inheritedSteps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(inherited, ["gate", "decide"], "{from}");
        let record = run_record(&run);
        assert_eq!(record["attempts"], 2, "{from}");
        assert_eq!(record["outcome"], "planned", "{from}: {record}");
    }
}

#[test]
fn inherited_zero_delta_git_keeps_original_producer_without_carrier() {
    let bundle = RunBundle::new(GIT_CONTINUATION_SOURCE);
    initialize_git_repository(bundle.execution_root());
    let run = bundle.result("inherited-zero-delta");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let continued = isolated_command(&continue_args(&run, &["check"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert!(
        continued.status.success(),
        "{} {}",
        String::from_utf8_lossy(&continued.stdout),
        String::from_utf8_lossy(&continued.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("attempts/000002/result/result.json")).unwrap())
            .unwrap();
    assert_eq!(result["exports"]["branch"]["provenance"], "inherited");
    assert_eq!(result["exports"]["branch"]["producer"]["attemptNumber"], 1);
    assert!(result["exports"]["branch"]["carrier"].is_null());
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    assert!(state["attempts"][1]["progress"]["steps"][0]["outputs"][0]["carrier"].is_null());
    let view = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert!(view.status.success());
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(
        &fs::read(crate::fixture_root().join("schemas/workflow-view-result-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    assert!(jsonschema::validator_for(&schema).unwrap().is_valid(&view));
}

#[test]
fn continuation_git_capture_uses_initial_baseline_after_head_advances() {
    let bundle = RunBundle::new(&GIT_CONTINUATION_SOURCE.replace(
        "  capture:\n    kind: cmd\n",
        r#"  advance:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          printf 'advanced\n' > tracked.txt
          git add tracked.txt
          git -c core.hooksPath=/dev/null commit --quiet -m advance
  capture:
    kind: cmd
    dependsOn: [advance]
"#,
    ));
    initialize_git_repository(bundle.execution_root());
    let baseline = git(bundle.execution_root(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();
    let run = bundle.result("git-baseline");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    let first = isolated_command(&initial)
        .env("PHASE", "initial")
        .candidate_output()
        .unwrap();
    assert_eq!(
        first.status.code(),
        Some(1),
        "{} {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let head = git(bundle.execution_root(), &["rev-parse", "HEAD"])
        .trim()
        .to_owned();
    assert_ne!(baseline, head);
    let resumed = isolated_command(&continue_args(&run, &["capture"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert!(
        resumed.status.success(),
        "{} {}",
        String::from_utf8_lossy(&resumed.stdout),
        String::from_utf8_lossy(&resumed.stderr)
    );
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("attempts/000002/result/result.json")).unwrap())
            .unwrap();
    assert_eq!(result["exports"]["branch"]["baseOid"], baseline);
    assert_eq!(result["exports"]["branch"]["headOid"], head);
    assert!(result["exports"]["branch"]["carrier"].is_object());
}

#[test]
fn retry_after_failed_continuation_reruns_the_initial_definition_without_context() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command: {argv: [sh, -ec, 'test -z "${USEFUL_CONTINUATION_CONTEXT:-}"; echo first >> "$WORKFLOW_MARKER"']}
  second:
    kind: cmd
    dependsOn: [first]
    command: {argv: ["sh", "-c", "if test \"$PHASE\" = continued; then test -r \"$USEFUL_CONTINUATION_CONTEXT\"; exit 75; fi; test -z \"${USEFUL_CONTINUATION_CONTEXT:-}\"; test \"$PHASE\" = retry"]}
finalizers:
  cleanup:
    kind: cmd
    command: {argv: [sh, -c, 'echo cleanup >> "$WORKFLOW_MARKER"']}
"#,
    );
    let run = bundle.result("retry-after-continuation");
    let calls = bundle.result("calls");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .env("WORKFLOW_MARKER", &calls)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let replacement = bundle.source_root().join("replacement.yaml");
    fs::write(
        &replacement,
        r#"schemaVersion: 1
environmentPassthrough: [WORKFLOW_MARKER]
steps:
  first:
    kind: cmd
    command: {argv: [sh, -c, 'echo replacement >> "$WORKFLOW_MARKER"']}
  second:
    kind: cmd
    dependsOn: [first]
    command: {argv: ["sh", "-c", "test -r \"$USEFUL_CONTINUATION_CONTEXT\"; exit 75"]}
finalizers:
  cleanup:
    kind: cmd
    command: {argv: [sh, -c, 'echo replacement-cleanup >> "$WORKFLOW_MARKER"']}
"#,
    )
    .unwrap();
    let mut continuation = continue_args(&run, &["second"]);
    continuation.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        isolated_command(&continuation)
            .env("PHASE", "continued")
            .env("WORKFLOW_MARKER", &calls)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let retry = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        run.to_string_lossy().into_owned(),
        "--all".to_owned(),
        "--execution-root".to_owned(),
        bundle.execution_root().to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .env("PHASE", "retry")
    .env("WORKFLOW_MARKER", &calls)
    .candidate_output()
    .unwrap();
    assert!(
        retry.status.success(),
        "{} {}",
        String::from_utf8_lossy(&retry.stdout),
        String::from_utf8_lossy(&retry.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let last = &state["attempts"][2];
    assert_eq!(last["trigger"], "explicit_retry");
    assert!(last["continuation"].is_null());
    assert_eq!(last["progress"]["steps"][0]["state"], "succeeded");
    assert_eq!(last["progress"]["steps"][1]["state"], "succeeded");
    assert_eq!(last["finalization"]["finalizers"][0]["state"], "succeeded");
    assert_eq!(
        fs::read_to_string(calls).unwrap(),
        "first\ncleanup\nreplacement\nreplacement-cleanup\nfirst\ncleanup\n"
    );
}

#[test]
fn inherited_json_and_file_values_stage_from_original_producer() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  producer:
    kind: cmd
    command: {argv: ["sh", "-c", "echo '{\"ok\":true}' > data.json; echo artifact > file.txt"]}
    outputs:
      data: {kind: json, from: path, path: data.json, schema: data.schema.json}
      document: {kind: file, from: path, path: file.txt, mediaType: text/plain}
  consume:
    kind: cmd
    inputs:
      data: {ref: outputs.producer.data}
      document: {ref: outputs.producer.document}
    command:
      argv: ["sh", "-c", "test -r $USEFUL_STEP_INPUTS/values/data; test -r $USEFUL_STEP_INPUTS/values/document; test $PHASE = continuation"]
exports:
  retainedDocument: {ref: outputs.producer.document}
"#,
    );
    fs::write(bundle.source_root().join("data.schema.json"), r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","required":["ok"],"properties":{"ok":{"const":true}}}"#).unwrap();
    let run = bundle.result("json-file");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let output = isolated_command(&continue_args(&run, &["consume"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    for descriptor in state["attempts"][1]["progress"]["steps"][0]["outputs"]
        .as_array()
        .unwrap()
    {
        assert_eq!(descriptor["producer"]["attemptNumber"], 1);
    }
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("attempts/000002/result/result.json")).unwrap())
            .unwrap();
    assert_eq!(
        result["exports"]["retainedDocument"]["provenance"],
        "inherited"
    );
    assert_eq!(
        result["exports"]["retainedDocument"]["producer"]["attemptNumber"],
        1
    );
}

#[test]
fn recovery_recheck_keeps_its_repair_workspace() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  retained:
    kind: cmd
    command: {argv: ["true"]}
  repairable:
    kind: cmd
    dependsOn: [retained]
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - /bin/sh
            - -c
            - |
              set -eu
              if test "$PHASE" = resumed; then
                test -r "$USEFUL_CONTINUATION_CONTEXT"
                test -f partial.txt
                test "$(cat plan.txt)" = baseline
                rm partial.txt
                printf repaired > plan.txt
              else
                test -z "${USEFUL_CONTINUATION_CONTEXT:-}"
              fi
              printf '%s' '{"schemaVersion":1,"decision":"recheck","summary":"Retried after preparation.","reason":"Recheck current state."}' > "$USEFUL_RECOVERY_RESULT"
    command:
      argv:
        - /bin/sh
        - -c
        - |
          set -eu
          if test "$PHASE" = resumed; then
            test -r "$USEFUL_CONTINUATION_CONTEXT"
            case "$(cat plan.txt)" in
              baseline) touch partial.txt; exit 75 ;;
              repaired) test ! -e partial.txt ;;
              *) exit 1 ;;
            esac
          else
            test -z "${USEFUL_CONTINUATION_CONTEXT:-}"
            exit 75
          fi
"#,
    );
    let checkout = bundle.execution_root();
    initialize_git_repository(checkout);
    fs::write(checkout.join("plan.txt"), "baseline").unwrap();
    git(checkout, &["add", "plan.txt"]);
    git(checkout, &["commit", "--quiet", "-m", "starting plan"]);
    let run = bundle.result("recovery-context");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let output = isolated_command(&continue_args(&run, &["repairable"]))
        .env("PHASE", "resumed")
        .candidate_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let attempts = state["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2, "{state}");
    let attempt = &attempts[1];
    assert_eq!(attempt["progress"]["steps"][0]["state"], "inherited");
    assert_eq!(attempt["progress"]["steps"][1]["state"], "succeeded");
    assert_eq!(
        attempt["progress"]["steps"][1]["recovery"]["configuredRetries"],
        1
    );
}

#[test]
fn a_continuation_reports_whether_the_workspace_changed_since_settlement() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    workspace: none\n    command: {argv: [sh, -c, 'exit 3']}\n",
    );
    let root = bundle.execution_root();
    initialize_git_repository(root);
    let run = bundle.result("workspace-changes");
    let mut args = bundle.args(&run);
    args.insert(args.len() - 1, "--json".to_owned());
    let output = isolated_command(&args).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let failure: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(failure["outcome"], "failed", "{failure}");

    let retry = |number, modified| {
        let output = isolated_command(&continue_args(&run, &["work"]))
            .candidate_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let failure: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(failure["outcome"], "failed", "{failure}");
        let attempt = partition_event(&output);
        assert_eq!(attempt["attemptNumber"], number, "{attempt}");
        let workspace = &attempt["continuation"]["workspace"];
        assert_eq!(workspace["modified"], modified, "{workspace}");
        let start = &workspace["startSnapshot"];
        let prior = &workspace["priorSettlementSnapshot"];
        assert_eq!(start["algorithm"], "git_worktree_sha256_v1", "{start}");
        assert_eq!(prior["algorithm"], start["algorithm"], "{prior}");
        let start_digest = start["value"].as_str().unwrap();
        let prior_digest = prior["value"].as_str().unwrap();
        assert_eq!(start_digest != prior_digest, modified, "{workspace}");
    };
    retry(2, false);
    fs::write(root.join("tracked.txt"), "changed\n").unwrap();
    retry(3, true);
    std::os::unix::fs::symlink("tracked.txt", root.join("link")).unwrap();
    retry(4, true);
}

#[test]
fn replacement_definition_and_root_are_selected_independently() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  prior:\n    kind: cmd\n    command: {argv: [\"sh\", \"-c\", \"echo original >> calls\"]}\n  target:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = bundle.result("replacement");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let replacement = bundle.source_root().join("replacement.yaml");
    fs::write(&replacement, "schemaVersion: 1\nsteps:\n  prior:\n    kind: cmd\n    command: {argv: [\"sh\", \"-c\", \"echo changed >> calls\"]}\n  target:\n    kind: cmd\n    command: {argv: [\"sh\", \"-c\", \"echo target >> calls\"]}\n").unwrap();
    let normalized_replacement = fs::canonicalize(&replacement).unwrap();
    let new_root = bundle.result("other-root");
    fs::create_dir(&new_root).unwrap();
    let normalized_new_root = fs::canonicalize(&new_root).unwrap();
    let mut args = continue_args(&run, &["target"]);
    args.extend([
        "--workflow".to_owned(),
        replacement.to_string_lossy().into_owned(),
        "--execution-root".to_owned(),
        new_root.to_string_lossy().into_owned(),
    ]);
    let output = isolated_command(&args).candidate_output().unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let attempt = &state["attempts"][1];
    assert_eq!(
        attempt["continuation"]["definitionSource"]["kind"],
        "replaced"
    );
    assert_eq!(
        attempt["continuation"]["inheritedSteps"][0]["definitionChanged"],
        true
    );
    assert_eq!(attempt["continuation"]["workspace"]["modified"], "unknown");
    assert_eq!(
        attempt["continuation"]["workspace"]["executionRoot"],
        normalized_new_root.to_str().unwrap()
    );
    assert_eq!(
        attempt["continuation"]["request"]["definition"]["replaced"]["path"],
        normalized_replacement.to_str().unwrap()
    );
    assert!(run.join("attempts/000002/workflow/manifest.json").exists());
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("calls")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(new_root.join("calls")).unwrap(),
        "target\n"
    );
    let status = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(
        &fs::read(crate::fixture_root().join("schemas/workflow-status-result-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    assert!(
        jsonschema::validator_for(&schema)
            .unwrap()
            .is_valid(&status)
    );
}

#[test]
fn chained_continuation_keeps_original_producer_and_reruns_finalizers() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  producer:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          echo producer >> "$WORKFLOW_MARKER"
          echo inherited > output.txt
          echo cleanup-token > token.txt
    outputs:
      value: {kind: text, from: path, path: output.txt}
      token: {kind: text, from: path, path: token.txt}
  consumer:
    kind: cmd
    workspace: none
    inputs:
      value: {ref: outputs.producer.value}
    command: {argv: [sh, -ec, 'echo consumer >> "$WORKFLOW_MARKER"; test "$PHASE" = final']}
finalizers:
  cleanup:
    kind: cmd
    workspace: none
    inputs:
      token: {ref: outputs.producer.token}
    command:
      argv:
        - sh
        - -ec
        - |
          if test "$PHASE" != initial; then
            test -r "$USEFUL_CONTINUATION_CONTEXT"
          else
            test -z "$USEFUL_CONTINUATION_CONTEXT"
          fi
          cat "$USEFUL_STEP_INPUTS/values/token" > "$WORKFLOW_MARKER.value"
          echo cleanup >> "$WORKFLOW_MARKER"
exports:
  retained: {ref: outputs.producer.value}
"#,
    );
    let run = bundle.result("chain");
    let calls = bundle.result("calls");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .env("PHASE", "initial")
            .env("WORKFLOW_MARKER", &calls)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    fs::write(bundle.execution_root().join("token.txt"), "changed\n").unwrap();
    fs::remove_file(calls.with_extension("value")).unwrap();
    assert_eq!(
        isolated_command(&continue_args(&run, &["consumer"]))
            .env("PHASE", "again")
            .env("WORKFLOW_MARKER", &calls)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let last = isolated_command(&continue_args(&run, &["consumer"]))
        .env("PHASE", "final")
        .env("WORKFLOW_MARKER", &calls)
        .candidate_output()
        .unwrap();
    assert!(
        last.status.success(),
        "{} {}",
        String::from_utf8_lossy(&last.stdout),
        String::from_utf8_lossy(&last.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let attempts = state["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 3);
    assert_eq!(
        attempts[2]["continuation"]["inheritedSteps"][0]["priorState"],
        "inherited"
    );
    assert_eq!(
        attempts[2]["progress"]["steps"][0]["detail"]["priorAttemptNumber"],
        2
    );
    assert_eq!(
        attempts[2]["progress"]["steps"][0]["outputs"][0]["producer"]["attemptNumber"],
        1
    );
    assert_eq!(
        attempts[2]["finalization"]["finalizers"][0]["state"],
        "succeeded"
    );
    assert_eq!(
        fs::read(calls.with_extension("value")).unwrap(),
        b"cleanup-token\n"
    );
    let portable: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("attempts/000003/result/result.json")).unwrap())
            .unwrap();
    assert_eq!(portable["exports"]["retained"]["provenance"], "inherited");
    assert_eq!(
        portable["exports"]["retained"]["producer"]["attemptNumber"],
        1
    );
    assert!(run.join("attempts/000003/result/exports/0001").is_file());
    let view = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert!(view.status.success());
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(
        &fs::read(crate::fixture_root().join("schemas/workflow-view-result-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    assert!(jsonschema::validator_for(&schema).unwrap().is_valid(&view));
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        "producer\nconsumer\ncleanup\nconsumer\ncleanup\nconsumer\ncleanup\n"
    );
    assert!(!run.join("attempts/000002/values/step/producer").exists());
    assert!(!run.join("attempts/000003/values/step/producer").exists());
}

#[test]
fn workflow_continue_inherits_prior_output_and_executes_only_downstream() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command: {argv: [sh, -ec, 'printf first > first.txt; echo first >> "$WORKFLOW_MARKER"; test -z "${USEFUL_CONTINUATION_CONTEXT:-}"']}
    outputs:
      value: {kind: text, from: path, path: first.txt}
  second:
    kind: cmd
    inputs:
      value: {ref: outputs.first.value}
    command:
      argv:
        - sh
        - -ec
        - |
          echo second >> "$WORKFLOW_MARKER"
          if test "$PHASE" = continuation; then
            test -r "$USEFUL_CONTINUATION_CONTEXT"
            grep -q inheritedOutputs "$USEFUL_CONTINUATION_CONTEXT"
          else
            test -z "${USEFUL_CONTINUATION_CONTEXT:-}"
            false
          fi
"#,
    );
    let run = bundle.result("continuation");
    let calls = bundle.result("calls");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    let first = isolated_command(&initial)
        .env("PHASE", "initial")
        .env("WORKFLOW_MARKER", &calls)
        .candidate_output()
        .unwrap();
    assert_eq!(
        first.status.code(),
        Some(1),
        "{} {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    let output = isolated_command(&continue_args(&run, &["second"]))
        .env("PHASE", "continuation")
        .env("WORKFLOW_MARKER", &calls)
        .candidate_output()
        .unwrap();
    assert!(
        output.status.success(),
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let continuation = &state["attempts"][1];
    assert_eq!(continuation["trigger"], "continuation");
    assert_eq!(
        continuation["continuation"]["reexecutedSteps"],
        serde_json::json!(["second"])
    );
    // `retry --from` records the reason `resume`, the record vocabulary of a continuation from
    // named steps.
    assert_eq!(continuation["continuation"]["reason"], "resume");
    assert_eq!(continuation["progress"]["steps"][0]["state"], "inherited");
    assert_eq!(continuation["progress"]["steps"][1]["state"], "succeeded");
    let event: serde_json::Value =
        serde_json::from_slice(output.stderr.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    assert_eq!(event["event"], "continuation_partition");
    assert_eq!(event["continuation"], continuation["continuation"]);
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    assert_eq!(terminal["command"], "useful workflow run retry");
    assert_eq!(
        terminal["result"]["continuation"],
        continuation["continuation"]
    );
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("attempts/000002/result/result.json")).unwrap())
            .unwrap();
    assert_eq!(result["continuation"], continuation["continuation"]);
    assert_eq!(result["steps"][0]["state"], "inherited");
    assert!(result["steps"][0]["startedAt"].is_null());
    assert!(result["steps"][0]["durationMilliseconds"].is_null());
    assert!(result["steps"][0]["commandOutput"].is_null());
    assert!(result["steps"][0]["invocations"].is_null());
    let context: serde_json::Value = serde_json::from_slice(
        &fs::read(run.join("attempts/000002/continuation-context.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(context["continuation"], continuation["continuation"]);
    assert_eq!(
        context["inheritedOutputs"]["first"][0]["producer"]["attemptNumber"],
        1
    );
    assert_eq!(
        continuation["progress"]["steps"][0]["outputs"][0]["producer"]["attemptNumber"],
        1
    );
    let status = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert!(status.status.success());
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        status["state"]["attempts"][1]["continuation"],
        continuation["continuation"]
    );
    assert_eq!(
        status["workspaceModified"],
        continuation["continuation"]["workspace"]["modified"]
    );
    let schema: serde_json::Value = serde_json::from_slice(
        &fs::read(crate::fixture_root().join("schemas/workflow-status-result-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    let status_validator = jsonschema::validator_for(&schema).unwrap();
    assert_eq!(
        status["state"]["attempts"][1]["continuation"]["workspace"]["preparation"],
        "ready"
    );
    assert!(status_validator.is_valid(&status));
    let mut historical_status = status.clone();
    historical_status["state"]["attempts"][1]["continuation"]["workspace"]
        .as_object_mut()
        .unwrap()
        .remove("preparation");
    assert!(status_validator.is_valid(&historical_status));
    let view = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert!(
        view.status.success(),
        "{} {}",
        String::from_utf8_lossy(&view.stdout),
        String::from_utf8_lossy(&view.stderr)
    );
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert_eq!(view["result"]["continuation"], continuation["continuation"]);
    let plain = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run.to_string_lossy().into_owned(),
        "--plain".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert!(plain.status.success());
    let plain = String::from_utf8(plain.stdout).unwrap();
    assert!(plain.contains("inherited"));
    assert!(plain.contains("workspace modified"));
    let view_schema: serde_json::Value = serde_json::from_slice(
        &fs::read(crate::fixture_root().join("schemas/workflow-view-result-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    let validator = jsonschema::validator_for(&view_schema).unwrap();
    assert_eq!(
        view["result"]["continuation"]["workspace"]["preparation"],
        "ready"
    );
    assert!(
        validator.is_valid(&view),
        "{:?}",
        validator
            .iter_errors(&view)
            .map(|error| error.to_string())
            .collect::<Vec<_>>()
    );
    let mut historical_view = view.clone();
    historical_view["result"]["continuation"]["workspace"]
        .as_object_mut()
        .unwrap()
        .remove("preparation");
    assert!(validator.is_valid(&historical_view));
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        "first\nsecond\nsecond\n"
    );
    let before = fs::read(run.join("state.json")).unwrap();
    let rejected = isolated_command(&continue_args(&run, &["second"]))
        .candidate_output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(1));
    let diagnostic: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&diagnostic), "{diagnostic}");
    assert_eq!(
        diagnostic["diagnostics"][0]["code"],
        "continuation_disposition_ineligible"
    );
    assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
}

/// `useful workflow run retry RUN --json`, with neither `--from` nor `--all`.
fn retry_args(run: &Path) -> Vec<String> {
    vec![
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ]
}

// `retry RUN` of an exited run whose latest attempt failed continues it, reexecuting the
// steps the attempt left other than `succeeded`, `skipped` or `inherited` and inheriting the
// rest, its documents naming `retry`; a run that names no step to continue from, whose
// failure was a finalizer's alone, is refused `continuation_step_required`, naming `--from`
// and `--all`, with nothing written.
#[test]
fn retry_of_an_ended_run_continues_from_the_steps_its_attempt_left() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command: {argv: [sh, -ec, 'echo first >> "$WORKFLOW_MARKER"']}
  second:
    kind: cmd
    dependsOn: [first]
    command: {argv: [sh, -ec, 'echo second >> "$WORKFLOW_MARKER"; test "$PHASE" = retry']}
"#,
    );
    let run = bundle.result("ended-failed");
    let calls = bundle.result("calls");
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    let first = isolated_command(&initial)
        .env("PHASE", "initial")
        .env("WORKFLOW_MARKER", &calls)
        .candidate_output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1), "{first:?}");

    let output = isolated_command(&retry_args(&run))
        .env("PHASE", "retry")
        .env("WORKFLOW_MARKER", &calls)
        .candidate_output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["command"], "useful workflow run retry");
    assert_eq!(terminal["attemptNumber"], 2);
    let event = partition_event(&output);
    assert_eq!(
        event["continuation"]["fromSteps"],
        serde_json::json!(["second"])
    );
    assert_eq!(event["continuation"]["reason"], "resume");
    let state = read_json(&run.join("state.json"));
    let attempt = &state["attempts"][1];
    assert_eq!(attempt["progress"]["steps"][0]["state"], "inherited");
    assert_eq!(attempt["progress"]["steps"][1]["state"], "succeeded");
    assert_eq!(
        fs::read_to_string(calls).unwrap(),
        "first\nsecond\nsecond\n"
    );

    let finalized = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command: {argv: [\"true\"]}\nfinalizers:\n  cleanup:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = finalized.result("finalizer-failed");
    let mut initial = finalized.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    assert_eq!(
        isolated_command(&initial)
            .candidate_output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let before = fs::read(run.join("state.json")).unwrap();
    let output = isolated_command(&retry_args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let rejection: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&rejection), "{rejection}");
    assert_eq!(rejection["command"], "useful workflow run retry");
    assert_eq!(rejection["phase"], "continuation");
    let diagnostic = &rejection["diagnostics"][0];
    assert_eq!(diagnostic["code"], "continuation_step_required");
    let message = diagnostic["message"].as_str().unwrap();
    assert!(
        message.contains("--from") && message.contains("--all"),
        "{message}"
    );
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(
        read_json(&run.join("state.json"))["attempts"],
        serde_json::from_slice::<serde_json::Value>(&before).unwrap()["attempts"]
    );
}

// `retry RUN` of a `running` run whose process is gone is refused `run_not_live`, naming `resume`;
// once the run ended, an edge-scheduled run continues from the stage its latest attempt started
// last, which its record's `position` named.
#[test]
fn retry_of_an_ended_edge_scheduled_run_continues_from_its_position() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "ended-at-design");
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    let refusal = crate::poll_candidate(
        "the abandoned run's retry refusal",
        || control_command(None, "retry", &run, &[]),
        |output| {
            serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .is_ok_and(|document| document["diagnostics"][0]["code"] == "run_not_live")
        },
    );
    let refusal = refused(&refusal, "retry", "run_not_live");
    assert!(
        refusal["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("resume"),
        "{refusal}"
    );
    assert_eq!(attempt_count(&run), 1);

    fs::write(&live.release, "").unwrap();
    crate::poll_candidate(
        "the abandoned run's cancellation",
        || control_command(None, "cancel", &run, &[]),
        |output| output.status.success(),
    );
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");

    decide(&bundle, "review", "approve");
    let checkout = bundle.result("retry-checkout");
    copy_checkout(bundle.execution_root(), &checkout);
    let output = isolated_command(&in_checkout(retry_args(&run), &checkout))
        .output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["command"], "useful workflow run retry");
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let event = partition_event(&output);
    assert_eq!(
        event["continuation"]["fromSteps"],
        serde_json::json!(["design"])
    );
    assert_eq!(event["continuation"]["reason"], "resume");
    assert_eq!(attempt_count(&run), 2);
}

// A run withdrawn at the wait after a later stage is continued by `retry RUN` from that
// stage, the step its latest attempt started last, and the stages before it are not run
// again.
#[test]
fn retry_of_a_run_withdrawn_past_its_first_stage_continues_from_the_stage_it_stood_at() {
    let bundle = wait_tree();
    decide(&bundle, "review", "approve");
    let (run, terminal) = waiting_run(&bundle, "withdrawn-at-review", "planned");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let withdrawn = run_control(None, "cancel", &run, &[]);
    assert!(withdrawn.status.success(), "{withdrawn:?}");
    assert_eq!(run_record(&run)["outcome"], "withdrawn");
    let attempts = attempt_count(&run);

    // A `design` that ran again would now wait on an answer.
    decide(&bundle, "design", "blocked");
    let checkout = bundle.result("retry-checkout");
    copy_checkout(bundle.execution_root(), &checkout);
    let output = isolated_command(&in_checkout(retry_args(&run), &checkout))
        .output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["command"], "useful workflow run retry");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["review"])
    );
    assert_eq!(attempt_count(&run), attempts + 1);
}

#[test]
fn continuation_applies_the_retained_profile_replacement_to_every_attempt() {
    // The replaced profile is unused, so no harness installation is required.
    let definition = |profiles: &str| {
        format!(
            "schemaVersion: 1\nenvironmentPassthrough: [PHASE]\n{profiles}steps:\n  execute:\n    kind: cmd\n    command: {{argv: [\"sh\", \"-c\", \"test \\\"$PHASE\\\" = continuation\"]}}\n"
        )
    };
    let declared = "agentProfiles:\n  unused:\n    harness:\n      kind: pi\n      config:\n        model: fixture/model\n        thinking: low\n";
    let bundle = RunBundle::new(&definition(declared));
    let document = bundle.initial_cwd().join("profiles.yaml");
    fs::write(
        &document,
        "schemaVersion: 1\nagentProfiles:\n  unused:\n    harness:\n      kind: claude_code\n      config:\n        model: fixture/claude\n        effort: low\n",
    )
    .unwrap();
    let run = bundle.result("replaced-continuation");
    let mut initial = bundle.args(&run);
    initial.splice(
        initial.len() - 1..initial.len() - 1,
        [
            "--agent-profiles".to_owned(),
            document.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ],
    );
    let first = isolated_command(&initial)
        .env("PHASE", "initial")
        .candidate_output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1));
    fs::remove_file(&document).unwrap();
    let replacement = |attempt: &str| -> serde_json::Value {
        let result: serde_json::Value = serde_json::from_slice(
            &fs::read(run.join(format!("attempts/{attempt}/result/result.json"))).unwrap(),
        )
        .unwrap();
        result["workflow"]["agentProfileReplacement"].clone()
    };
    let retained = replacement("000001");
    assert_eq!(
        retained["profiles"]["unused"]["harness"]["kind"],
        "claude_code"
    );
    let continue_with = |workflow: Option<&str>, phase: &str| {
        let mut request = continue_args(&run, &["execute"]);
        if let Some(workflow) = workflow {
            let path = bundle.source_root().join(workflow);
            request.extend(["--workflow".to_owned(), path.to_string_lossy().into_owned()]);
        }
        isolated_command(&request)
            .env("PHASE", phase)
            .candidate_output()
            .unwrap()
    };

    fs::write(bundle.source_root().join("undeclared.yaml"), definition("")).unwrap();
    let rejected = continue_with(Some("undeclared.yaml"), "continuation");
    assert_eq!(rejected.status.code(), Some(1));
    let rejection: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rejection["phase"], "continuation");
    assert_eq!(
        rejection["diagnostics"][0]["code"],
        "continuation_definition_invalid"
    );
    assert!(!run.join("attempts/000002").exists());

    fs::write(
        bundle.source_root().join("replacement.yaml"),
        definition(declared),
    )
    .unwrap();
    // A failed continuation can itself be continued; each attempt reapplies the replacement.
    for (workflow, phase, status, attempt) in [
        (None, "unset", Some(1), "000002"),
        (Some("replacement.yaml"), "continuation", Some(0), "000003"),
    ] {
        let output = continue_with(workflow, phase);
        assert_eq!(
            output.status.code(),
            status,
            "{attempt}: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(replacement(attempt), retained, "{attempt}");
    }
}

#[test]
fn a_continuation_of_a_tree_run_verifies_and_rebinds_the_copy() {
    let script = "#!/bin/sh\nset -eu\nprintf '%s' \"$USEFUL_WORKFLOW_ROOT\" > workflow-root\ntest \"$PHASE\" = continuation\n";
    let bundle = TreeBundle::new(
        "schemaVersion: 1\nenvironmentPassthrough: [PHASE]\nprograms: [bin]\nsteps:\n  report:\n    kind: cmd\n    command:\n      argv: [\"report\"]\n",
    );
    bundle.write_program("bin/report", script);
    let destination = bundle.result("tree-continuation");
    let output = isolated_command(&bundle.args(&destination))
        .env("PHASE", "initial")
        .candidate_output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let run_directory = fs::canonicalize(&destination).unwrap();
    let record = run_record(&run_directory);
    assert_eq!(
        (&record["state"], &record["attempts"]),
        (&"exited".into(), &1.into())
    );
    let copy = run_directory.join("workflow/tree");
    let program = copy.join("bin/report");
    let workflow_root = bundle.execution_root().join("workflow-root");
    fs::remove_file(&workflow_root).unwrap();

    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    let rejected = isolated_command(&continue_args(&run_directory, &["report"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(1));
    let rejection: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&rejection), "{rejection}");
    assert_eq!(rejection["command"], "useful workflow run retry");
    assert_eq!(rejection["phase"], "tree");
    assert_eq!(rejection["diagnostics"][0]["code"], "tree_copy_modified");
    assert!(!run_directory.join("attempts/000002").exists());

    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o555)).unwrap();
    let output = isolated_command(&continue_args(&run_directory, &["report"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(
        fs::read_to_string(&workflow_root).unwrap(),
        copy.to_str().unwrap()
    );
    let resumed = run_record(&run_directory);
    assert_eq!(resumed["state"], "exited");
    assert_eq!(resumed["attempts"], 2);
    assert_eq!(resumed["id"], record["id"]);
}

// A continuation attempt's step sees the revision the run was created with, whatever the
// launching environment holds.
#[test]
fn a_continuation_sees_the_source_revision_the_run_was_created_with() {
    let (_bundle, run_directory, observed) = failed_source_revision_run("source-continuation");

    let output = isolated_command(&continue_args(&run_directory, &["report"]))
        .env("USEFUL_SOURCE_COMMIT_OID", INHERITED_SOURCE_COMMIT)
        .candidate_output()
        .unwrap();

    assert_second_attempt_saw_the_source_revision(&output, &observed);
}

#[test]
fn a_continuation_sees_the_actor_the_run_was_created_with() {
    let (bundle, run_directory) = failed_actor_run("actor-continuation");
    let output = command_with_inherited_actor(&continue_args(&run_directory, &["report"]))
        .candidate_output()
        .unwrap();
    assert_second_attempt_saw_the_actor(&output, &bundle);
}

/// A root whose `design` waits for answers when blocked and for a repair when it fails,
/// each continuing at `design` itself with the answers given so far, whose `review` waits
/// for an approval or a hand-back to `fix` (SC-CONTINUE-7), and whose `merge`, once
/// admitted to the queue, waits for the pull request `design` exported to leave it.
pub(super) const WAIT_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    inputs:
      answers:
        ref: controls.answers
    on:
      planned: review
      blocked:
        wait: answer
        then: design
      failed:
        wait: repair
        then: design
  review:
    kind: workflow
    workflow: review.yaml
    on:
      approve:
        wait: approval
        then: merge
        onHandBack: fix
      failed: exit.failed
  fix:
    kind: workflow
    workflow: fix.yaml
    inputs:
      notes:
        ref: wait.notes
    on:
      built: merge
      failed: exit.failed
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      admitted:
        wait: external
        then: merge
        rule:
          source: github
          event: pull_request.queue_settled
          where: event.pullRequest == outputs.design.pullRequest
      landed: exit.landed
      failed: exit.failed
";

/// A root of the wait tree with no `workflow` step: its one `cmd` step runs `decide design`,
/// whose verdict is the run's outcome, and holds as `design` does.
pub(super) const COMMAND_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    command:
      argv: [decide, design]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-design.txt
";

/// `decide NAME` records its nonempty step inputs as `seen-<input>` and reports the
/// fixture's `verdict-NAME`, first taking it from the head of `verdicts-NAME` when
/// that queue holds one, and the pull request `verdict-NAME-pullRequest` names, if any;
/// while the fixture holds `hold-NAME` it first writes `held-NAME` and sleeps until
/// `release-NAME` appears.
const WAIT_TREE_DECIDE: &str = "#!/bin/sh
set -eu
fixture=.
if [ -e \"$fixture/hold-$1\" ]; then
  : > \"$fixture/held-$1\"
  while [ ! -e \"$fixture/release-$1\" ]; do sleep 0.1; done
fi
if [ -s \"$fixture/verdicts-$1\" ]; then
  printf '%s' \"$(head -n 1 \"$fixture/verdicts-$1\")\" > \"$fixture/verdict-$1\"
  tail -n +2 \"$fixture/verdicts-$1\" > \"$fixture/verdicts-$1.tmp\"
  mv -f \"$fixture/verdicts-$1.tmp\" \"$fixture/verdicts-$1\"
fi
for input in answers notes findings awaited; do
  if [ -s \"${USEFUL_STEP_INPUTS:-}/values/$input\" ]; then
    cat \"$USEFUL_STEP_INPUTS/values/$input\" > \"$fixture/seen-$input.tmp\"
    mv -f \"$fixture/seen-$input.tmp\" \"$fixture/seen-$input\"
  fi
done
cat \"$fixture/verdict-$1\" > \"verdict-$1.txt\"
if [ -e \"$fixture/verdict-$1-pullRequest\" ]; then
  cat \"$fixture/verdict-$1-pullRequest\" > \"pull-request-$1.txt\"
else
  : > \"pull-request-$1.txt\"
fi
";

#[derive(Clone, Copy)]
enum WaitTreeWorkspace {
    Shared,
    // Keep the entry root stable when the operator changes a fixture verdict.
    Separate,
}

impl WaitTreeWorkspace {
    fn controls(self, bundle: &TreeBundle) -> std::path::PathBuf {
        match self {
            Self::Shared => bundle.execution_root().to_owned(),
            Self::Separate => bundle.fixture_dir(),
        }
    }

    fn step_declaration(self) -> &'static str {
        match self {
            Self::Shared => "",
            Self::Separate => "    workspace: new\n",
        }
    }

    fn install_decide(self, bundle: &TreeBundle) {
        match self {
            Self::Shared => bundle.write_program("bin/decide", WAIT_TREE_DECIDE),
            Self::Separate => bundle.write_fixture_program(
                "bin/decide",
                &(WAIT_TREE_DECIDE.replace("fixture=.", "fixture=FIXTURE_DIR")
                    + "case $1 in\n  design) cp \"$fixture/questions.txt\" questions.txt ;;\n  review) if [ -f \"$fixture/findings.txt\" ]; then cp \"$fixture/findings.txt\" findings.txt; fi ;;\nesac\n"),
            ),
        }
    }
}

/// The PI profile `design` declares and never uses, which a `control.retry` may replace.
const UNUSED_PROFILE: &str = "agentProfiles:
  unused:
    harness:
      kind: pi
      config:
        model: fixture/model
        thinking: low
";

/// The `questions` output `design` exports into its wait's payload: its kind and the file
/// in the execution root it is read from.
/// A JSON output also names its result schema, a file beside the child workflow.
struct Questions {
    kind: &'static str,
    path: &'static str,
    schema: Option<&'static str>,
}

const TEXT_QUESTIONS: Questions = Questions {
    kind: "text",
    path: "questions.txt",
    schema: None,
};

const JSON_QUESTIONS: Questions = Questions {
    kind: "json",
    path: "questions.json",
    schema: Some("questions.schema.json"),
};

fn wait_tree_child(
    name: &str,
    outcomes: &str,
    input: Option<(&str, &str)>,
    questions: &Questions,
    workspace: WaitTreeWorkspace,
) -> String {
    let (declared, mapped) = match input {
        Some((input, kind)) => (
            format!("inputs:\n  {input}:\n    kind: {kind}\n    optional: true\n"),
            format!("    inputs:\n      {input}:\n        ref: inputs.{input}\n"),
        ),
        None => (String::new(), String::new()),
    };
    // `design` also exports the questions its wait's payload carries and the pull request
    // `merge`'s external wait observes.
    let (profiles, questions) = if name == "design" {
        (
            UNUSED_PROFILE,
            format!(
                "      questions:\n        kind: {}\n        from: path\n        path: {}\n{}      pullRequest:\n        kind: text\n        from: path\n        path: pull-request-design.txt\nexports:\n  questions:\n    ref: outputs.decide.questions\n  pullRequest:\n    ref: outputs.decide.pullRequest\n",
                questions.kind,
                questions.path,
                questions
                    .schema
                    .map(|schema| format!("        schema: {schema}\n"))
                    .unwrap_or_default(),
            ),
        )
    } else {
        ("", String::new())
    };
    let workspace = workspace.step_declaration();
    format!(
        "schemaVersion: 1\n{profiles}{declared}outcomes: [{outcomes}]\noutcome:\n  from: outputs.decide.verdict\n  onFailure: failed\nsteps:\n  decide:\n    kind: cmd\n{workspace}{mapped}    command:\n      argv: [decide, {name}]\n    outputs:\n      verdict:\n        kind: text\n        from: path\n        path: verdict-{name}.txt\n{questions}"
    )
}

pub(super) fn wait_tree() -> TreeBundle {
    let bundle = wait_tree_asking(&TEXT_QUESTIONS, WaitTreeWorkspace::Shared);
    fs::write(
        bundle.execution_root().join(TEXT_QUESTIONS.path),
        "1. keep the cache?",
    )
    .unwrap();
    bundle
}

/// The wait tree whose `design` exports `questions` as JSON, the execution root's
/// `questions.json`.
pub(super) fn wait_tree_with_json_questions(questions: &serde_json::Value) -> TreeBundle {
    let bundle = wait_tree_asking(&JSON_QUESTIONS, WaitTreeWorkspace::Shared);
    fs::write(
        bundle.execution_root().join(JSON_QUESTIONS.path),
        serde_json::to_vec(questions).unwrap(),
    )
    .unwrap();
    bundle
}

/// The wait tree with fixture controls outside the entry root and declared outputs in step workspaces.
pub(super) fn wait_tree_for_repair() -> TreeBundle {
    let bundle = wait_tree_asking(&TEXT_QUESTIONS, WaitTreeWorkspace::Separate);
    fs::write(
        bundle.fixture_dir().join(TEXT_QUESTIONS.path),
        "1. keep the cache?",
    )
    .unwrap();
    bundle
}

fn wait_tree_asking(questions: &Questions, workspace: WaitTreeWorkspace) -> TreeBundle {
    let bundle = TreeBundle::new(WAIT_TREE_ROOT);
    for (name, outcomes, input) in [
        (
            "design",
            "planned, blocked, failed",
            Some(("answers", "json")),
        ),
        ("review", "approve, failed", None),
        ("fix", "built, failed", Some(("notes", "text"))),
        ("merge", "admitted, landed, failed", None),
    ] {
        bundle.write_source(
            &format!("{name}.yaml"),
            &wait_tree_child(name, outcomes, input, questions, workspace),
        );
    }
    if let Some(schema) = questions.schema {
        bundle.write_source(
            schema,
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"array"}"#,
        );
    }
    workspace.install_decide(&bundle);
    bundle
}

pub(super) fn decide(bundle: &TreeBundle, step: &str, verdict: &str) {
    decide_at(bundle.execution_root(), step, verdict);
}

pub(super) fn decide_at(fixture: &Path, step: &str, verdict: &str) {
    fs::write(fixture.join(format!("verdict-{step}")), verdict).unwrap();
}

pub(super) fn resume(run: &Path) -> std::process::Output {
    resume_command(run).candidate_output().unwrap()
}

pub(super) fn resume_command(run: &Path) -> std::process::Command {
    isolated_command(&continue_args(run, &[]))
}

/// Appends `control` to the run as `controls/<NNNN>-<event>.json`.
pub(super) fn append_control(run: &Path, control: &serde_json::Value) {
    let directory = run.join("controls");
    if !directory.exists() {
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let ordinal = fs::read_dir(&directory).unwrap().count() + 1;
    let event = control["event"]
        .as_str()
        .and_then(|event| event.strip_prefix("control."))
        .unwrap();
    fs::write(
        directory.join(format!("{ordinal:04}-{event}.json")),
        serde_json::to_vec(control).unwrap(),
    )
    .unwrap();
}

/// A control event for the run at `run`, resolving `wait` when it names one.
pub(super) fn control(
    run: &Path,
    event: &str,
    wait: Option<&serde_json::Value>,
    payload: serde_json::Value,
) -> serde_json::Value {
    let mut control = serde_json::json!({
        "source": "um",
        "event": event,
        "run": run_record(run)["id"],
        "by": "operator",
        "at": "2026-11-07T12:00:00Z",
        "payload": payload,
    });
    if let Some(wait) = wait {
        control["wait"] = format!(
            "{}@{}",
            wait["kind"].as_str().unwrap(),
            wait["since"].as_str().unwrap()
        )
        .into();
    }
    control
}

pub(super) fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap_or_else(|_| panic!("{path:?}"))
}

pub(super) fn completed(output: &std::process::Output) -> serde_json::Value {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    terminal
}

pub(super) fn partition_event(output: &std::process::Output) -> serde_json::Value {
    let event: serde_json::Value =
        serde_json::from_slice(output.stderr.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    assert_eq!(event["event"], "continuation_partition", "{event}");
    event
}

pub(super) fn attempt_count(run: &Path) -> usize {
    fs::read_dir(run.join("attempts")).unwrap().count()
}

/// Creates the wait tree's run with `design` deciding `verdict`, which waits.
pub(super) fn waiting_run(
    bundle: &TreeBundle,
    name: &str,
    verdict: &str,
) -> (std::path::PathBuf, serde_json::Value) {
    decide(bundle, "design", verdict);
    launch_waiting_run(bundle, name)
}

pub(super) fn waiting_repair_tree_run(
    bundle: &TreeBundle,
    name: &str,
    verdict: &str,
) -> (std::path::PathBuf, serde_json::Value) {
    decide_at(&bundle.fixture_dir(), "design", verdict);
    launch_waiting_run(bundle, name)
}

fn launch_waiting_run(bundle: &TreeBundle, name: &str) -> (std::path::PathBuf, serde_json::Value) {
    let destination = bundle.result(name);
    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    (fs::canonicalize(&destination).unwrap(), terminal)
}

// SC-CONTINUE-7
#[test]
fn an_answered_and_handed_back_run_continues_through_its_waits_to_landing() {
    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "answered", "blocked");
    let wait = &terminal["wait"];
    assert_eq!(wait["kind"], "answer", "{terminal}");
    assert_eq!(wait["then"], "design");
    assert_eq!(wait["step"], serde_json::json!(["design"]));
    assert_eq!(wait["payload"]["child"], "children/design/000001");
    assert_eq!(wait["payload"]["outcome"], "blocked");
    assert_eq!(wait["payload"]["questions"], "1. keep the cache?");
    let recorded = read_json(&run.join("wait.json"));
    assert!(
        super::workflow_definition::schema("workflow-run-wait-v1.schema.json").is_valid(&recorded),
        "{recorded}"
    );
    assert_eq!(&recorded, wait);
    assert_eq!(recorded, read_json(&run.join("attempts/000001/wait.json")));
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting");
    assert_eq!(record["outcome"], serde_json::Value::Null);
    assert_eq!(record["attempts"], 1);
    let result = read_json(&run.join("attempts/000001/result/result.json"));
    assert_eq!(result["outcome"], "waiting");
    for step in ["review", "fix", "merge"] {
        let step = super::workflow_run::result_step(&terminal, step);
        assert_eq!(step["state"], "not_run", "{terminal}");
        assert_eq!(step["detail"]["code"], "not_reached", "{terminal}");
    }

    // A held wait changes nothing and answers quickly.
    let before = fs::read(run.join("run.json")).unwrap();
    let started = crate::monotonic_now();
    let held = completed(&resume(&run));
    assert!(
        crate::monotonic_now().saturating_duration_since(started)
            < std::time::Duration::from_secs(2)
    );
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(held["attemptNumber"], 1);
    assert_eq!(&held["wait"], wait);
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(fs::read(run.join("run.json")).unwrap(), before);

    // The answer continues from `design` itself, whose second child receives the answers
    // as JSON, and `review` enters an approval wait.
    append_control(
        &run,
        &control(
            &run,
            "control.answer",
            Some(wait),
            serde_json::json!({
                "question": "1",
                "text": "keep it",
                "answers": {"1": "keep it"},
                "complete": true,
            }),
        ),
    );
    decide(&bundle, "design", "planned");
    decide(&bundle, "review", "approve");
    let output = resume(&run);
    let terminal = completed(&output);
    let event = partition_event(&output);
    assert_eq!(event["attemptNumber"], 2);
    assert_eq!(
        event["continuation"]["fromSteps"],
        serde_json::json!(["design"])
    );
    assert_eq!(
        event["continuation"]["reexecutedSteps"],
        serde_json::json!(["design", "review", "fix", "merge"])
    );
    assert_eq!(event["continuation"]["reason"], "resume");
    assert_eq!(
        read_json(&bundle.execution_root().join("seen-answers")),
        serde_json::json!({"1": "keep it"})
    );
    assert!(run.join("children/design/000002").is_dir());
    assert!(!run.join("children/design/000003").exists());
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let approval = &terminal["wait"];
    assert_eq!(approval["kind"], "approval");
    assert_eq!(approval["then"], "merge");
    assert_eq!(approval["onHandBack"], "fix");
    assert_eq!(attempt_count(&run), 2);
    assert!(run.join("attempts/000001/wait.json").is_file());
    let recorded = read_json(&run.join("wait.json"));
    assert_eq!(
        recorded["rule"],
        serde_json::json!({
            "source": "um",
            "event": ["control.approve", "control.hand_back"],
            "where": "event.run == run.id and event.wait == wait.id",
        })
    );
    assert_eq!(recorded, *approval);

    // A hand-back continues from `fix` with the notes.
    append_control(
        &run,
        &control(
            &run,
            "control.hand_back",
            Some(approval),
            serde_json::json!({"notes": "tighten the test"}),
        ),
    );
    decide(&bundle, "fix", "built");
    decide(&bundle, "merge", "landed");
    let output = resume(&run);
    let terminal = completed(&output);
    let event = partition_event(&output);
    assert_eq!(event["attemptNumber"], 3);
    assert_eq!(
        event["continuation"]["fromSteps"],
        serde_json::json!(["fix"])
    );
    assert_eq!(
        event["continuation"]["inheritedSteps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["design", "review"]
    );
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("seen-notes")).unwrap(),
        "tighten the test"
    );
    assert!(run.join("children/fix/000001").is_dir());
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert!(terminal.get("wait").is_none(), "{terminal}");
    assert!(!run.join("wait.json").exists());
    let record = run_record(&run);
    assert_eq!(record["state"], "exited");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["attempts"], 3);

    // An exited run is not resumed without `--from`.
    let before = fs::read(run.join("run.json")).unwrap();
    let refused = resume(&run);
    assert_eq!(refused.status.code(), Some(1));
    let rejection: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&rejection), "{rejection}");
    assert_eq!(
        rejection["diagnostics"][0]["code"],
        "continuation_disposition_ineligible"
    );
    assert_eq!(attempt_count(&run), 3);
    assert_eq!(fs::read(run.join("run.json")).unwrap(), before);
}

#[test]
fn an_edge_retry_refuses_two_steps_and_approval_selects_only_unfinished_steps() {
    let bundle = wait_tree();
    decide(&bundle, "review", "approve");
    decide(&bundle, "merge", "landed");
    let (run, waiting) = waiting_run(&bundle, "approval-selection", "planned");
    assert_eq!(waiting["wait"]["kind"], "approval");

    let before = fs::read(run.join("state.json")).unwrap();
    let retry = isolated_command(&continue_args(&run, &["fix", "merge"]))
        .candidate_output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(1), "{retry:?}");
    let rejection: serde_json::Value = serde_json::from_slice(&retry.stdout).unwrap();
    assert_eq!(rejection["outcome"], "rejected");
    assert_eq!(rejection["phase"], "continuation");
    assert_eq!(
        rejection["diagnostics"],
        serde_json::json!([{"code": "continuation_definition_invalid",
            "location": {"kind": "from_step", "id": "merge"}}])
    );
    assert_eq!(fs::read(run.join("state.json")).unwrap(), before);
    assert_eq!(attempt_count(&run), 1);

    let approved = run_control(None, "approve", &run, &[]);
    let terminal = completed(&approved);
    assert_eq!(terminal["outcome"], "succeeded");
    let state = read_json(&run.join("state.json"));
    let continuation = &state["attempts"][1]["continuation"];
    assert_eq!(continuation["reason"], "resume");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["fix", "merge"])
    );
    assert_eq!(
        continuation["inheritedSteps"],
        serde_json::json!([
            {"id": "design", "priorState": "succeeded", "definitionChanged": false},
            {"id": "review", "priorState": "succeeded", "definitionChanged": false}
        ])
    );
    assert_eq!(result_step(&terminal, "fix")["state"], "not_run");
    assert_eq!(result_step(&terminal, "merge")["state"], "succeeded");
}

/// A root whose `build` step fans out over the parts `design` exports and then lands
/// through `merge`.
pub(super) const FAN_OUT_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: build
      failed: exit.failed
  build:
    kind: workflow
    workflow: build.yaml
    forEach: outputs.design.parts
    inputs:
      part:
        ref: item.name
      answers:
        ref: controls.answers
    on:
      built: merge
      blocked:
        wait: answer
        then: build
      failed: exit.failed
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      landed: exit.landed
      failed: exit.failed
";

/// `design` exports the execution root's `parts.json`; `merge` reports `verdict-merge.txt`.
const FAN_OUT_TREE_DESIGN: &str = "schemaVersion: 1
outcomes: [planned, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    command:
      argv: [\"true\"]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-design.txt
      parts:
        kind: json
        from: path
        path: parts.json
        schema: parts.schema.json
exports:
  parts:
    ref: outputs.decide.parts
";

const FAN_OUT_TREE_BUILD: &str = "schemaVersion: 1
inputs:
  part:
    kind: text
  answers:
    kind: json
    optional: true
outcomes: [built, blocked, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    inputs:
      part:
        ref: inputs.part
      answers:
        ref: inputs.answers
    command:
      argv: [build-decide]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-build.txt
";

const FAN_OUT_TREE_MERGE: &str = "schemaVersion: 1
outcomes: [landed, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    command:
      argv: [\"true\"]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-merge.txt
";

/// `build-decide` reports the execution root's `verdict-build-<part>` for the part it was
/// given and records the answers it received, an omitted input reading `null`, as
/// `seen-answers-<part>`.
const FAN_OUT_TREE_DECIDE: &str = "#!/bin/sh
set -eu
part=$(cat \"$USEFUL_STEP_INPUTS/values/part\")
answers=$(cat \"$USEFUL_STEP_INPUTS/values/answers\")
if [ \"$answers\" != null ]; then
  printf '%s' \"$answers\" > \"seen-answers-$part\"
fi
cat \"verdict-build-$part\" > verdict-build.txt
";

/// The schema `design`'s `parts` output is checked against.
const PARTS_SCHEMA: &str =
    r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"array"}"#;

/// The fan-out tree, its execution root deciding `design` `planned` with parts `a`, `b` and
/// `c`, whose builds decide `built`, `blocked` and `built`, and `merge` `landed`.
pub(super) fn fan_out_tree() -> TreeBundle {
    let bundle = TreeBundle::new(FAN_OUT_TREE_ROOT);
    bundle.write_source("design.yaml", FAN_OUT_TREE_DESIGN);
    bundle.write_source("build.yaml", FAN_OUT_TREE_BUILD);
    bundle.write_source("merge.yaml", FAN_OUT_TREE_MERGE);
    bundle.write_source("parts.schema.json", PARTS_SCHEMA);
    bundle.write_program("bin/build-decide", FAN_OUT_TREE_DECIDE);
    for (file, contents) in [
        ("verdict-design.txt", "planned"),
        ("parts.json", r#"[{"name":"a"},{"name":"b"},{"name":"c"}]"#),
        ("verdict-build-a", "built"),
        ("verdict-build-b", "blocked"),
        ("verdict-build-c", "built"),
        ("verdict-merge.txt", "landed"),
    ] {
        fs::write(bundle.execution_root().join(file), contents).unwrap();
    }
    bundle
}

fn assert_fan_out_inputs_unavailable(bundle: &TreeBundle, case: &str) {
    let destination = bundle.result(case);
    let output = isolated_command(&bundle.args(&destination))
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{case}: {output:?}");
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{case}: missing JSON result: {error}\n{output:?}"));
    assert!(
        workflow_run_schema().is_valid(&terminal),
        "{case}: {terminal}"
    );
    assert_eq!(
        result_step(&terminal, "design")["state"],
        "succeeded",
        "{case}: {terminal}"
    );
    let build = result_step(&terminal, "build");
    assert_eq!(build["state"], "failed", "{case}: {build}");
    assert_eq!(build["detail"]["phase"], "start", "{case}: {build}");
    assert_eq!(
        build["detail"]["code"], "inputs_unavailable",
        "{case}: {build}"
    );
    assert!(!destination.join("children/build").exists(), "{case}");
}

#[test]
fn an_empty_fan_out_needs_an_outcome_and_never_runs_a_child() {
    let bundle = fan_out_tree();
    fs::write(bundle.execution_root().join("parts.json"), "[]").unwrap();
    assert_fan_out_inputs_unavailable(&bundle, "empty-without-outcome");

    bundle.write_source(
        "workflow.yaml",
        &FAN_OUT_TREE_ROOT.replace(
            "forEach: outputs.design.parts",
            "forEach: {items: outputs.design.parts, empty: built}",
        ),
    );
    let destination = bundle.result("empty-with-outcome");
    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(
        result_step(&terminal, "build")["state"],
        "succeeded",
        "{terminal}"
    );
    assert_eq!(run_record(&destination)["outcome"], "landed");
    assert!(!destination.join("children/build").exists());
}

#[test]
fn a_fan_out_checks_the_list_and_every_item_input_before_starting_children() {
    let bundle = fan_out_tree();
    bundle.write_source(
        "parts.schema.json",
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema"}"#,
    );
    for (case, parts) in [
        ("not-an-array", r#"{"name":"a"}"#),
        ("not-a-text-input", r#"[{"name":"a"},{"name":7}]"#),
    ] {
        fs::write(bundle.execution_root().join("parts.json"), parts).unwrap();
        assert_fan_out_inputs_unavailable(&bundle, case);
    }
}

#[test]
fn a_fan_out_ends_at_an_element_whose_outcome_routes_to_an_exit() {
    let bundle = fan_out_tree();
    fs::write(bundle.execution_root().join("verdict-build-b"), "failed").unwrap();
    let destination = bundle.result("element-exits");

    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );

    assert_eq!(run_record(&destination)["outcome"], "failed");
    assert_eq!(
        result_step(&terminal, "build")["state"],
        "succeeded",
        "{terminal}"
    );
    assert_eq!(
        result_step(&terminal, "merge")["state"],
        "not_run",
        "{terminal}"
    );
    assert_eq!(
        ordinals_of(&destination.join("children/build")),
        ["000001", "000002"]
    );
    let second = destination.join("children/build/000002/000001");
    assert_eq!(run_record(&second)["outcome"], "failed");
}

#[test]
fn interrupting_the_second_fan_out_child_waits_at_that_item_for_repair() {
    let bundle = fan_out_tree();
    bundle.write_source(
        "workflow.yaml",
        &FAN_OUT_TREE_ROOT.replace(
            "      failed: exit.failed\n  merge:",
            "      failed:\n        wait: repair\n        then: build\n  merge:",
        ),
    );
    bundle.write_program(
        "bin/build-decide",
        &FAN_OUT_TREE_DECIDE.replace(
            "cat \"verdict-build-$part\"",
            r#"if [ "$part" = b ]; then
  : > held-second
  while [ ! -e release-second ]; do sleep 0.1; done
fi
cat "verdict-build-$part""#,
        ),
    );
    let root = bundle.execution_root();
    let destination = bundle.result("interrupted-item");
    let mut live = LiveRun {
        process: isolated_command(&bundle.args(&destination))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: root.join("release-second"),
    };
    let marker = root.join("held-second");
    poll_until(
        "the second fan-out child's held command",
        || marker.exists() || live.process.try_wait().unwrap().is_some(),
        |ready| *ready,
    );
    assert!(
        marker.exists(),
        "the run ended before starting the second item's command"
    );

    let output = live.signal(Signal::INT);

    assert_eq!(output.status.code(), Some(130), "{output:?}");
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("missing JSON result: {error}\n{output:?}"));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let record = run_record(&destination);
    let position = serde_json::json!(["build", {"item": 2}]);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["position"], position, "{record}");
    let wait = read_json(&destination.join("wait.json"));
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], position, "{wait}");
    assert_eq!(
        wait["payload"]["interrupted"]["reason"], "user_request",
        "{wait}"
    );
    assert_eq!(
        ordinals_of(&destination.join("children/build")),
        ["000001", "000002"]
    );
}

// a fan-out waits at the element whose child blocked, and the answered run resumes at that element,
// reruns only it with the answers and continues with the rest to landing.
#[test]
fn a_fan_out_waits_at_its_element_and_resumes_the_same_element() {
    let bundle = fan_out_tree();
    let root = bundle.execution_root();
    let destination = bundle.result("fan-out");
    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(&destination).unwrap();
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["kind"], "answer", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["build", {"item": 2}]));
    assert_eq!(wait["then"], "build");
    assert_eq!(wait["payload"]["outcome"], "blocked");
    assert_eq!(wait["payload"]["child"], "children/build/000002/000001");
    assert_eq!(
        run_record(&run)["position"],
        serde_json::json!(["build", {"item": 2}])
    );
    assert!(!run.join("children/build/000003").exists());

    // The answer completes the wait and continues the run itself.
    fs::write(root.join("verdict-build-b"), "built").unwrap();
    let terminal = completed(&run_control(None, "answer", &run, &["--text", "split"]));
    assert_eq!(terminal["command"], "useful workflow run answer");
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["position"], serde_json::json!([]));
    let ordinals = |element: &str| ordinals_of(&run.join("children/build").join(element));
    assert_eq!(ordinals("000001"), ["000001"]);
    assert_eq!(ordinals("000002"), ["000001", "000002"]);
    assert_eq!(ordinals("000003"), ["000001"]);
    // The answers reach the resumed element and the one after it; `a` did not run again.
    let answers = serde_json::json!({"1": "split"});
    assert_eq!(read_json(&root.join("seen-answers-b")), answers);
    assert_eq!(read_json(&root.join("seen-answers-c")), answers);
    assert!(!root.join("seen-answers-a").exists());

    let output = run_control(None, "show", &run, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let children = shown["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|child| {
            (
                child["step"].as_str().unwrap().to_owned(),
                child["item"].clone(),
                child["ordinal"].as_u64().unwrap(),
                child["outcome"].clone(),
            )
        })
        .collect::<Vec<_>>();
    let child = |step: &str, item: serde_json::Value, ordinal, outcome: &str| {
        (step.to_owned(), item, ordinal, serde_json::json!(outcome))
    };
    assert_eq!(
        children,
        [
            child("build", 1.into(), 1, "built"),
            child("build", 2.into(), 1, "blocked"),
            child("build", 2.into(), 2, "built"),
            child("build", 3.into(), 1, "built"),
            child("design", serde_json::Value::Null, 1, "planned"),
            child("merge", serde_json::Value::Null, 1, "landed"),
        ],
        "{shown}"
    );
}

#[test]
fn a_fan_out_continuation_uses_the_wait_field_and_item_only_for_the_resuming_attempt() {
    let bundle = fan_out_tree();
    bundle.write_source(
        "workflow.yaml",
        &FAN_OUT_TREE_ROOT
            .replace(
                "        ref: controls.answers",
                "        ref: controls.answers\n      note:\n        ref: wait.text",
            )
            .replace(
                "      landed: exit.landed",
                "      again: build\n      landed: exit.landed",
            ),
    );
    bundle.write_source(
        "build.yaml",
        &FAN_OUT_TREE_BUILD
            .replace(
                "  answers:\n    kind: json",
                "  note:\n    kind: text\n    optional: true\n  answers:\n    kind: json",
            )
            .replace(
                "        ref: inputs.answers",
                "        ref: inputs.answers\n      note:\n        ref: inputs.note",
            ),
    );
    bundle.write_program(
        "bin/build-decide",
        &format!(
            "{FAN_OUT_TREE_DECIDE}\n\
note=missing\n\
if [ -s \"$USEFUL_STEP_INPUTS/values/note\" ]; then\n\
  note=$(cat \"$USEFUL_STEP_INPUTS/values/note\")\n\
fi\n\
printf '%s %s\\n' \"$part\" \"$note\" >> builds.log\n"
        ),
    );
    bundle.write_source(
        "merge.yaml",
        &wait_tree_child(
            "merge",
            "again, landed, failed",
            None,
            &TEXT_QUESTIONS,
            WaitTreeWorkspace::Shared,
        ),
    );
    bundle.write_program("bin/decide", WAIT_TREE_DECIDE);
    let root = bundle.execution_root();
    fs::write(root.join("verdicts-merge"), "again\nlanded\n").unwrap();

    let destination = bundle.result("fan-out-wait");
    let first = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(first["outcome"], "waiting", "{first}");
    assert_eq!(
        first["wait"]["step"],
        serde_json::json!(["build", {"item": 2}])
    );
    let run = fs::canonicalize(&destination).unwrap();
    fs::write(root.join("verdict-build-b"), "built").unwrap();
    let output = run_control(None, "answer", &run, &["--text", "split"]);
    let attempts = chained(&output);
    assert_eq!(attempts.len(), 2, "{attempts:?}");
    assert_eq!(attempts[0]["attemptNumber"], 2);
    assert_eq!(attempts[0]["outcome"], "continued");
    assert_eq!(attempts[1]["attemptNumber"], 3);
    assert_eq!(attempts[1]["outcome"], "succeeded");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert!(!run.join("attempts/000002/wait.json").exists());
    assert_eq!(
        fs::read_to_string(root.join("builds.log")).unwrap(),
        "a missing\nb missing\nb split\nc split\na missing\nb missing\nc missing\n"
    );
}

// A repair retry consumes a child completed independently after the wait, preserving earlier
// elements and continuing the remaining fan-out, and, when the child's repair attempt failed
// again, continues that child with a new attempt rather than adopting it. A repaired child
// whose status cannot be read fails the retry before an attempt begins, and the recorded
// retry adopts it once it reads again.
#[test]
fn a_repair_retry_adopts_its_independently_completed_child() {
    for mode in [
        "completed",
        "unrepaired",
        "profiles",
        "refailed",
        "unreadable",
    ] {
        let bundle = fan_out_tree();
        bundle.write_source(
            "workflow.yaml",
            &FAN_OUT_TREE_ROOT.replace(
                "      failed: exit.failed\n  merge:",
                "      failed:\n        wait: repair\n        then: build\n  merge:",
            ),
        );
        // Isolate each child's verdict while leaving the checkout active for merge.
        let mut build =
            FAN_OUT_TREE_BUILD.replace("    kind: cmd\n", "    kind: cmd\n    workspace: none\n");
        if mode == "profiles" {
            build = build.replacen(
                "schemaVersion: 1\n",
                &format!("schemaVersion: 1\n{UNUSED_PROFILE}"),
                1,
            );
        }
        bundle.write_source("build.yaml", &build);
        let write_verdict = if mode == "unrepaired" {
            "cat FIXTURE_DIR/\"verdict-build-$part\" > verdict-build.txt"
        } else {
            "verdict=$(cat FIXTURE_DIR/\"verdict-build-$part\")\ntest \"$verdict\" != failed\nprintf '%s' \"$verdict\" > verdict-build.txt"
        };
        bundle.write_fixture_program(
            "bin/build-decide",
            &FAN_OUT_TREE_DECIDE.replace(
                "cat \"verdict-build-$part\" > verdict-build.txt",
                write_verdict,
            ),
        );
        let root = bundle.execution_root();
        let fixture = bundle.fixture_dir();
        for (part, verdict) in [("a", "built"), ("b", "failed"), ("c", "built")] {
            let name = format!("verdict-build-{part}");
            fs::remove_file(root.join(&name)).unwrap();
            fs::write(fixture.join(name), verdict).unwrap();
        }
        let verdict_b = fixture.join("verdict-build-b");
        let destination = bundle.result("repaired-child");
        let terminal = completed(
            &isolated_command(&bundle.args(&destination))
                .candidate_output()
                .unwrap(),
        );
        assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
        let run = fs::canonicalize(&destination).unwrap();
        let child = run.join("children/build/000002/000001");
        if mode == "refailed" {
            // The repair attempt fails again, so the retry must not adopt the child.
            let output = isolated_command(&continue_args(&child, &["decide"]))
                .candidate_output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(attempt_count(&child), 2);
            assert_eq!(run_record(&child)["outcome"], "failed");
        }
        fs::write(&verdict_b, "built").unwrap();
        if matches!(mode, "completed" | "profiles" | "unreadable") {
            let checkout = bundle.result("repaired-checkout");
            copy_checkout(root, &checkout);
            let resumed = completed(
                &isolated_command(&in_checkout(continue_args(&child, &["decide"]), &checkout))
                    .candidate_output()
                    .unwrap(),
            );
            assert_eq!(resumed["outcome"], "succeeded", "{resumed}");
            assert_eq!(run_record(&child)["outcome"], "built");
        }
        let profiles = fixture.join("replacement-profiles.json");
        if mode == "profiles" {
            fs::write(
                &profiles,
                serde_json::json!({
                    "schemaVersion": 1,
                    "agentProfiles": {"unused": {"harness": {
                        "kind": "claude_code",
                        "config": {"model": "fixture/claude", "effort": "low"}
                    }}}
                })
                .to_string(),
            )
            .unwrap();
        }
        if matches!(mode, "completed" | "unreadable") {
            // Only the child's retained result can finish b now; a fresh child would fail.
            fs::remove_file(&verdict_b).unwrap();
        }
        let extra = if mode == "profiles" {
            vec!["--agent-profiles", profiles.to_str().unwrap()]
        } else {
            Vec::new()
        };
        let (state, hidden) = (child.join("state.json"), fixture.join("hidden-state.json"));
        if mode == "unreadable" {
            fs::rename(&state, &hidden).unwrap();
        }
        let mut output = run_control(None, "retry", &run, &extra);
        if mode == "unreadable" {
            assert_ne!(output.status.code(), Some(0), "{output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("children/build/000002/000001"), "{stderr}");
            assert_eq!(run_record(&run)["state"], "waiting");
            assert!(run.join("wait.json").exists());
            assert_eq!(attempt_count(&run), 1);
            assert_eq!(ordinals_of(&run.join("children/build/000002")), ["000001"]);
            fs::rename(&hidden, &state).unwrap();
            output = resume(&run);
        }
        let retried = completed(&output);
        assert_eq!(retried["outcome"], "succeeded", "{mode}: {retried}");
        assert_eq!(run_record(&run)["outcome"], "landed", "{mode}: {retried}");
        for item in ["000001", "000003"] {
            assert_eq!(
                ordinals_of(&run.join("children/build").join(item)),
                ["000001"]
            );
        }
        let expected = if matches!(mode, "completed" | "unreadable" | "refailed") {
            vec!["000001"]
        } else {
            vec!["000001", "000002"]
        };
        assert_eq!(
            ordinals_of(&run.join("children/build/000002")),
            expected,
            "{mode}"
        );
        let attempts = match mode {
            "unrepaired" => 1,
            "refailed" => 3,
            _ => 2,
        };
        assert_eq!(attempt_count(&child), attempts, "{mode}");
        if mode == "refailed" {
            assert_eq!(run_record(&child)["outcome"], "built");
        }
        if mode == "profiles" {
            let fresh = read_json(
                &run.join("children/build/000002/000002/attempts/000001/result/result.json"),
            );
            assert_eq!(
                fresh["workflow"]["agentProfileReplacement"]["profiles"]["unused"]["harness"]["kind"],
                "claude_code"
            );
        }
    }
}

/// A root whose plain `build` step maps the `parts` json export of its `design` child and
/// waits for an answer when the build blocks.
const JSON_EXPORT_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: build
      failed: exit.failed
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      parts:
        ref: outputs.design.parts
    on:
      built: exit.landed
      blocked:
        wait: answer
        then: build
      failed: exit.failed
";

/// `build` copies its `parts` input to `seen-parts.json` and reports `verdict-build.txt`.
const JSON_EXPORT_TREE_BUILD: &str = "schemaVersion: 1
inputs:
  parts:
    kind: json
outcomes: [built, blocked, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    inputs:
      parts:
        ref: inputs.parts
    command:
      argv: [build-copy-parts]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-build.txt
";

// A json export an inherited `workflow` step committed reaches the `workflow` step a resume
// re-executes, reloaded from the prior attempt.
#[test]
fn a_resumed_workflow_step_receives_an_inherited_childs_json_export() {
    let bundle = TreeBundle::new(JSON_EXPORT_TREE_ROOT);
    bundle.write_source("design.yaml", FAN_OUT_TREE_DESIGN);
    bundle.write_source("build.yaml", JSON_EXPORT_TREE_BUILD);
    bundle.write_source("parts.schema.json", PARTS_SCHEMA);
    bundle.write_program(
        "bin/build-copy-parts",
        "#!/bin/sh\nset -eu\ncp \"$USEFUL_STEP_INPUTS/values/parts\" seen-parts.json\n",
    );
    let root = bundle.execution_root();
    let parts = serde_json::json!([{"name": "a"}, {"name": "b"}]);
    for (file, contents) in [
        ("verdict-design.txt", "planned".to_owned()),
        ("parts.json", parts.to_string()),
        ("verdict-build.txt", "blocked".to_owned()),
    ] {
        fs::write(root.join(file), contents).unwrap();
    }
    let destination = bundle.result("json-export");
    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(&destination).unwrap();
    fs::remove_file(root.join("seen-parts.json")).unwrap();

    fs::write(root.join("verdict-build.txt"), "built").unwrap();
    let terminal = completed(&run_control(
        None,
        "answer",
        &run,
        &["--question", "1", "--text", "go"],
    ));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(read_json(&root.join("seen-parts.json")), parts);
    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(
        ordinals_of(&run.join("children/build")),
        ["000001", "000002"]
    );
}

pub(super) fn ordinals_of(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    names.sort();
    names
}

// A `control.retry` continues a repair wait with reason `retry` and resolves `then`'s child with
// its agent-profile replacement; a `control.withdraw` ends a run without another attempt.
#[test]
fn a_repair_wait_is_retried_with_replaced_profiles_or_withdrawn() {
    let bundle = wait_tree_for_repair();
    let fixture = bundle.fixture_dir();
    let (run, terminal) = waiting_repair_tree_run(&bundle, "retried", "failed");
    let wait = terminal["wait"].clone();
    assert_eq!(wait["kind"], "repair", "{terminal}");
    let recorded = read_json(&run.join("wait.json"));
    assert_eq!(
        recorded["rule"],
        serde_json::json!({
            "source": "um",
            "event": ["control.retry", "control.withdraw"],
            "where": "event.run == run.id and event.wait == wait.id",
        })
    );
    assert_eq!(recorded, wait);
    let profiles = serde_json::json!({
        "unused": {
            "harness": {
                "kind": "claude_code",
                "config": {"model": "fixture/claude", "effort": "low"}
            }
        }
    });
    append_control(
        &run,
        &control(
            &run,
            "control.retry",
            Some(&wait),
            serde_json::json!({"agentProfiles": profiles}),
        ),
    );
    decide_at(&fixture, "design", "planned");
    decide_at(&fixture, "review", "approve");
    let output = resume(&run);
    let terminal = completed(&output);
    assert_eq!(partition_event(&output)["continuation"]["reason"], "retry");
    assert_eq!(terminal["result"]["continuation"]["reason"], "retry");
    let child = read_json(&run.join("children/design/000002/attempts/000001/result/result.json"));
    assert_eq!(
        child["workflow"]["agentProfileReplacement"]["profiles"]["unused"]["harness"]["kind"],
        "claude_code",
        "{child}"
    );
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");

    let (run, terminal) = waiting_repair_tree_run(&bundle, "withdrawn", "failed");
    append_control(
        &run,
        &control(
            &run,
            "control.withdraw",
            Some(&terminal["wait"]),
            serde_json::json!({}),
        ),
    );
    let withdrawn = completed(&resume(&run));
    assert_eq!(withdrawn["outcome"], "withdrawn", "{withdrawn}");
    assert_eq!(withdrawn["attemptNumber"], 1);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited");
    assert_eq!(record["outcome"], "withdrawn");
    assert_eq!(record["attempts"], 1);
    assert_eq!(attempt_count(&run), 1);
    assert!(!run.join("wait.json").exists());
}

// A stop control in force before `review` makes the run wait `stop` there, and only a lift
// naming that stop continues it from `review`.
#[test]
fn a_stop_before_a_step_waits_until_it_is_lifted() {
    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "stopped", "blocked");
    let stop = control(
        &run,
        "control.stop",
        None,
        serde_json::json!({"before": "review"}),
    );
    append_control(&run, &stop);
    append_control(
        &run,
        &control(
            &run,
            "control.answer",
            Some(&terminal["wait"]),
            serde_json::json!({
                "question": "1",
                "text": "keep it",
                "answers": {"1": "keep it"},
                "complete": true,
            }),
        ),
    );
    decide(&bundle, "design", "planned");
    let terminal = completed(&resume(&run));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let wait = &terminal["wait"];
    assert_eq!(wait["kind"], "stop");
    assert_eq!(wait["step"], serde_json::json!(["review"]));
    assert_eq!(wait["then"], "review");
    assert_eq!(wait["payload"]["by"], "operator");
    assert_eq!(wait["payload"]["at"], stop["at"]);
    let review = super::workflow_run::result_step(&terminal, "review");
    assert_eq!(review["state"], "not_run", "{terminal}");
    assert_eq!(review["detail"]["code"], "not_reached", "{terminal}");
    assert!(!run.join("children/review").exists());
    assert_eq!(completed(&resume(&run))["outcome"], "waiting");

    // A lift naming an earlier stop for the same step leaves the wait held.
    append_control(
        &run,
        &control(
            &run,
            "control.lift",
            None,
            serde_json::json!({"before": "review", "stop": "2026-11-07T11:00:00Z"}),
        ),
    );
    let held = completed(&resume(&run));
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(&held["wait"], wait);
    assert_eq!(attempt_count(&run), 2);

    append_control(
        &run,
        &control(
            &run,
            "control.lift",
            None,
            serde_json::json!({"before": "review", "stop": stop["at"]}),
        ),
    );
    decide(&bundle, "review", "approve");
    let output = resume(&run);
    let terminal = completed(&output);
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["review"])
    );
    assert!(run.join("children/review/000001").is_dir());
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
}

/// A root whose `review` hands back to `fix` under a limit of one, after which it waits for a
/// repair at `review`, and whose `fix` builds back to `review`. `fix` reads the review's
/// `findings`.
pub(super) const LOOP_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: review
      blocked: exit.failed
      failed: exit.failed
  review:
    kind: workflow
    workflow: review.yaml
    on:
      proceed: merge
      hand_back:
        then: fix
        limit: 1
        else:
          wait: repair
          then: review
      failed: exit.failed
  fix:
    kind: workflow
    workflow: fix.yaml
    inputs:
      findings:
        ref: outputs.review.findings
    on:
      built: review
      failed: exit.failed
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      admitted:
        wait: external
        then: merge
        rule:
          source: github
          event: pull_request.queue_settled
          where: event.pullRequest == outputs.design.pullRequest
      landed: exit.landed
      failed: exit.failed
";

/// The loop tree: the wait tree's children, `review` declaring `proceed, hand_back, failed`
/// and exporting the execution root's `findings.txt` as text `findings`, which `fix` reads.
pub(super) fn loop_tree() -> TreeBundle {
    loop_tree_with(
        LOOP_TREE_ROOT,
        "proceed, hand_back, failed",
        "admitted, landed, failed",
        WaitTreeWorkspace::Shared,
    )
}

/// The loop tree's children under `root`, `review` and `merge` declaring the outcomes given.
fn loop_tree_with(
    root: &str,
    review: &str,
    merge: &str,
    workspace: WaitTreeWorkspace,
) -> TreeBundle {
    let bundle = TreeBundle::new(root);
    for (name, outcomes, input) in [
        (
            "design",
            "planned, blocked, failed",
            Some(("answers", "json")),
        ),
        ("fix", "built, failed", Some(("findings", "text"))),
        ("merge", merge, Some(("awaited", "text"))),
    ] {
        bundle.write_source(
            &format!("{name}.yaml"),
            &wait_tree_child(name, outcomes, input, &TEXT_QUESTIONS, workspace),
        );
    }
    bundle.write_source(
        "review.yaml",
        &(wait_tree_child("review", review, None, &TEXT_QUESTIONS, workspace)
            + "      findings:\n        kind: text\n        from: path\n        path: findings.txt\nexports:\n  findings:\n    ref: outputs.decide.findings\n"),
    );
    workspace.install_decide(&bundle);
    let controls = workspace.controls(&bundle);
    fs::write(controls.join(TEXT_QUESTIONS.path), "1. keep the cache?").unwrap();
    fs::write(controls.join("findings.txt"), "the cache is stale").unwrap();
    bundle
}

/// Queues `verdicts` for `step`, one per run of its `decide`, in order.
pub(super) fn decide_each(bundle: &TreeBundle, step: &str, verdicts: &[&str]) {
    decide_each_at(bundle.execution_root(), step, verdicts);
}

fn decide_each_at(fixture: &Path, step: &str, verdicts: &[&str]) {
    let mut queue = verdicts.join("\n");
    queue.push('\n');
    fs::write(fixture.join(format!("verdicts-{step}")), queue).unwrap();
}

/// The documents a chaining command writes with `--json`, one per attempt, each valid; the
/// command exits 0.
pub(super) fn chained(output: &std::process::Output) -> Vec<serde_json::Value> {
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let documents = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<serde_json::Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    for document in &documents {
        assert!(workflow_run_schema().is_valid(document), "{document}");
    }
    documents
}

/// `useful workflow run show RUN --json`, valid against its schema.
pub(super) fn status_document(run: &Path) -> serde_json::Value {
    let output = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(
        &fs::read(crate::fixture_root().join("schemas/workflow-status-result-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(
        validator.is_valid(&status),
        "{status}\n{:?}",
        validator.iter_errors(&status).collect::<Vec<_>>()
    );
    status
}

/// A stage whose `decide` writes `planned` and exits with the code in the execution root's
/// `exit-code`, whose 71 marks its failure as the host's and takes `host_failed`.
pub(super) const HOST_FAILING_STAGE: &str = "schemaVersion: 1
outcomes: [planned, failed, host_failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
  onInfrastructure: host_failed
steps:
  decide:
    kind: cmd
    infrastructureExitCodes: [71]
    command:
      argv: [decide]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict.txt
";

/// `bin/decide` for `HOST_FAILING_STAGE`.
pub(super) const HOST_FAILING_PROGRAM: &str =
    "#!/bin/sh\nset -eu\nprintf planned > verdict.txt\nexit \"$(cat exit-code)\"\n";

/// The rule a `host` wait derives.
pub(super) fn host_rule() -> serde_json::Value {
    serde_json::json!({
        "source": "host",
        "event": ["host.healthy"],
        "where": "event.run == run.id and event.wait == wait.id",
    })
}

// A stage that fails on its host takes its host wait: the run waits on a `host` wait at the
// stage with the derived rule, and the `run.json` write that reads `waiting` counts the edge.
#[test]
fn a_host_failed_stage_enters_a_host_wait_counted_in_the_run_record() {
    let bundle = TreeBundle::new(
        "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: stage.yaml
    on:
      planned: exit.landed
      failed: exit.failed
      host_failed:
        wait: host
        then: build
        limit: 2
        else:
          wait: repair
          then: build
",
    );
    bundle.write_source("stage.yaml", HOST_FAILING_STAGE);
    bundle.write_program("bin/decide", HOST_FAILING_PROGRAM);
    fs::write(bundle.execution_root().join("exit-code"), "71").unwrap();
    let destination = bundle.result("host-waiting");
    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let run = fs::canonicalize(&destination).unwrap();

    let wait = read_json(&run.join("wait.json"));
    assert!(
        super::workflow_definition::schema("workflow-run-wait-v1.schema.json").is_valid(&wait),
        "{wait}"
    );
    assert_eq!(wait["kind"], "host", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["build"]), "{wait}");
    assert_eq!(wait["then"], "build", "{wait}");
    assert_eq!(wait["rule"], host_rule(), "{wait}");
    assert_eq!(wait["payload"]["child"], "children/build/000001", "{wait}");
    assert_eq!(
        wait["payload"]["failedChild"]["outcome"], "host_failed",
        "{wait}"
    );
    assert_eq!(
        wait["payload"]["failedChild"]["primaryIssue"]["node"]["id"], "decide",
        "{wait}"
    );

    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(
        record["edges"],
        serde_json::json!({"build.host_failed": 1}),
        "{record}"
    );

    let status = status_document(&run);
    assert_eq!(status["wait"]["kind"], "host", "{status}");
}

/// A root whose `build` stage (`HOST_FAILING_STAGE`) routes `host_failed` to a host wait
/// under a limit of two, then to a `repair` wait, and whose `requires.check` is
/// `HOST_CHECK_PROGRAM`.
pub(super) const HOST_CHECK_ROOT: &str = "schemaVersion: 1
programs: [bin]
requires:
  check:
    argv: [host-check]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: stage.yaml
    on:
      planned: exit.landed
      failed: exit.failed
      host_failed:
        wait: host
        then: build
        limit: 2
        else:
          wait: repair
          then: build
";

/// `bin/host-check` for `HOST_CHECK_ROOT`: healthy once the execution root holds `healthy`.
pub(super) const HOST_CHECK_PROGRAM: &str = "#!/bin/sh\ntest -e healthy\n";

/// `HOST_CHECK_ROOT`'s tree with its stage and programs; the stage exits with the code in the
/// execution root's `exit-code`, which the caller writes.
pub(super) fn host_check_tree() -> TreeBundle {
    host_tree_with_check(HOST_CHECK_ROOT, HOST_CHECK_PROGRAM)
}

fn host_tree_with_check(workflow: &str, check: &str) -> TreeBundle {
    let bundle = TreeBundle::new(workflow);
    bundle.write_source("stage.yaml", HOST_FAILING_STAGE);
    bundle.write_program("bin/decide", HOST_FAILING_PROGRAM);
    bundle.write_program("bin/host-check", check);
    bundle
}

/// Creates `bundle`'s run `name` with the stage exiting 71, which waits for its host.
pub(super) fn host_waiting_run(bundle: &TreeBundle, name: &str) -> std::path::PathBuf {
    host_waiting_run_with(bundle, name, |_| {})
}

fn host_waiting_run_with(
    bundle: &TreeBundle,
    name: &str,
    configure: impl FnOnce(&mut Command),
) -> std::path::PathBuf {
    fs::write(bundle.execution_root().join("exit-code"), "71").unwrap();
    let destination = bundle.result(name);
    let mut command = isolated_command(&bundle.args(&destination));
    configure(&mut command);
    let terminal = completed(&command.candidate_output().unwrap());
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "host", "{terminal}");
    fs::canonicalize(&destination).unwrap()
}

// `resume` evaluates a host wait through the root's `requires.check`: while it fails the wait
// holds and nothing in the run directory changes; once it passes the run continues at the
// stage with reason `host`. A host that stays failing takes the edge's `else` once the limit
// is reached.
#[test]
fn a_host_wait_holds_while_the_check_fails_and_continues_once_it_passes() {
    let bundle = host_check_tree();
    let root = bundle.execution_root();
    let run = host_waiting_run(&bundle, "host-held");
    let before = file_tree(&run);
    let held = completed(&resume(&run));
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(held["wait"]["kind"], "host", "{held}");
    assert_eq!(held["wait"]["rule"], host_rule(), "{held}");
    assert_eq!(file_tree(&run), before);

    fs::write(root.join("healthy"), "").unwrap();
    fs::write(root.join("exit-code"), "0").unwrap();
    let terminal = completed(&resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let status = status_document(&run);
    let attempts = status["state"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2, "{status}");
    assert_eq!(attempts[1]["continuation"]["reason"], "host", "{status}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(
        record["edges"],
        serde_json::json!({"build.host_failed": 1}),
        "{record}"
    );

    // A host that the check finds healthy but on which the stage keeps failing is waited
    // for twice, and the third failure takes `else`.
    let run = host_waiting_run(&bundle, "host-exhausted");
    for expected in ["host", "repair"] {
        let terminal = completed(&resume(&run));
        assert_eq!(terminal["outcome"], "waiting", "{terminal}");
        assert_eq!(terminal["wait"]["kind"], expected, "{terminal}");
    }
    let record = run_record(&run);
    assert_eq!(
        record["edges"],
        serde_json::json!({"build.host_failed": 2}),
        "{record}"
    );
    let status = status_document(&run);
    let reasons = status["state"]["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .map(|attempt| attempt["continuation"]["reason"].clone())
        .collect::<Vec<_>>();
    assert_eq!(reasons, ["host", "host"], "{status}");
}

#[test]
fn a_host_wait_holds_until_its_required_path_tool_returns() {
    let workflow = HOST_CHECK_ROOT.replace(
        "requires:\n",
        "requires:\n  tools: [useful-test-host-tool]\n",
    );
    let bundle = host_tree_with_check(&workflow, HOST_CHECK_PROGRAM);
    let host_bin = tempfile::tempdir().unwrap();
    let tool = host_bin.path().join("useful-test-host-tool");
    let install_tool = || {
        fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    };
    install_tool();
    let path = fixture_path_with_host_tools(&[host_bin.path()]);
    let run = host_waiting_run_with(&bundle, "missing-host-tool", |command| {
        command.env("PATH", &path);
    });
    fs::write(bundle.execution_root().join("healthy"), "").unwrap();
    fs::write(bundle.execution_root().join("exit-code"), "0").unwrap();
    fs::remove_file(&tool).unwrap();

    let before = file_tree(&run);
    let resume_with_tool_path = || {
        completed(
            &resume_command(&run)
                .env("PATH", &path)
                .candidate_output()
                .unwrap(),
        )
    };
    let held = resume_with_tool_path();
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(held["wait"]["kind"], "host");
    assert_eq!(file_tree(&run), before);

    install_tool();
    let terminal = resume_with_tool_path();
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(terminal["result"]["continuation"]["reason"], "host");
}

#[test]
fn a_host_wait_finds_a_required_tool_in_the_retained_tree_without_path() {
    let workflow = HOST_CHECK_ROOT.replace("requires:\n", "requires:\n  tools: [copied-tool]\n");
    let bundle = host_tree_with_check(&workflow, HOST_CHECK_PROGRAM);
    bundle.write_program("bin/copied-tool", "#!/bin/sh\nexit 0\n");
    bundle.write_program(
        "bin/decide",
        "#!/bin/sh\ntest -e healthy || exit 71\nprintf planned > verdict.txt\n",
    );
    let run = host_waiting_run(&bundle, "retained-host-tool");
    fs::remove_file(bundle.source_root().join("bin/copied-tool")).unwrap();
    fs::write(bundle.execution_root().join("healthy"), "").unwrap();

    let terminal = completed(
        &resume_command(&run)
            .env_remove("PATH")
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(terminal["result"]["continuation"]["reason"], "host");
}

#[test]
fn an_unlaunchable_host_check_leaves_the_wait_held() {
    let bundle = host_tree_with_check(
        HOST_CHECK_ROOT,
        "#!/nonexistent/useful-host-check-interpreter\nexit 0\n",
    );
    let run = host_waiting_run(&bundle, "unlaunchable-host-check");
    let before = file_tree(&run);

    let held = completed(&resume(&run));
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(held["wait"]["kind"], "host");
    assert_eq!(file_tree(&run), before);
}

#[test]
fn a_host_check_runs_with_the_execution_root_tree_environment_and_closed_stdin() {
    let workflow = HOST_CHECK_ROOT.replace(
        "requires:\n",
        "environmentPassthrough: [HOST_CHECK_KEPT]\nrequires:\n",
    );
    let bundle = host_tree_with_check(
        &workflow,
        r#"#!/bin/sh
set -eu
pwd -P > observed-cwd
printf '%s' "$PATH" > observed-path
printf '%s' "$USEFUL_WORKFLOW_ROOT" > observed-tree
printf '%s' "${HOST_CHECK_KEPT-unset}" > observed-kept
printf '%s' "${HOST_CHECK_OMITTED-unset}" > observed-omitted
if IFS= read -r line; then
    printf open > observed-stdin
else
    printf closed > observed-stdin
fi
"#,
    );
    let root = bundle.execution_root();
    let run = host_waiting_run(&bundle, "host-check-environment");
    fs::write(root.join("exit-code"), "0").unwrap();
    let input = root.join("check-stdin");
    fs::write(&input, "visible if inherited\n").unwrap();
    let path = std::env::var("PATH").unwrap();

    let terminal = completed(
        &resume_command(&run)
            .env("PATH", &path)
            .env("USEFUL_WORKFLOW_ROOT", "/wrong-tree")
            .env("HOST_CHECK_KEPT", "kept")
            .env("HOST_CHECK_OMITTED", "omitted")
            .stdin(fs::File::open(input).unwrap())
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let copy = run.join("workflow/tree");
    let observed = |name: &str| fs::read_to_string(root.join(name)).unwrap();
    assert_eq!(
        observed("observed-cwd").trim_end(),
        fs::canonicalize(root).unwrap().to_str().unwrap()
    );
    assert_eq!(
        observed("observed-path"),
        format!("{}:{path}", copy.join("bin").display())
    );
    assert_eq!(observed("observed-tree"), copy.to_str().unwrap());
    assert_eq!(observed("observed-kept"), "kept");
    assert_eq!(observed("observed-omitted"), "unset");
    assert_eq!(observed("observed-stdin"), "closed");
}

#[test]
fn a_host_check_timeout_holds_the_wait_and_stops_its_descendants() {
    let bundle = host_tree_with_check(
        HOST_CHECK_ROOT,
        "#!/bin/sh\n(: > descendant-started; sleep 70; : > late) &\nsleep 120\n",
    );
    let run = host_waiting_run(&bundle, "slow-host-check");
    let before = file_tree(&run);

    let started = crate::monotonic_now();
    let held = completed(&resume(&run));
    let elapsed = crate::monotonic_now().saturating_duration_since(started);
    assert!(
        (Duration::from_secs(60)..Duration::from_secs(90)).contains(&elapsed),
        "resume took {elapsed:?}"
    );
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(held["wait"]["kind"], "host");
    assert_eq!(file_tree(&run), before);

    let root = bundle.execution_root();
    assert!(root.join("descendant-started").exists());
    crate::sleep(Duration::from_secs(15));
    assert!(!root.join("late").exists());
}

// A failed child continued by hand to success after the host wait began is adopted when the
// host condition resolves the wait: the stage does not run again, here where it would now
// fail, and the run lands with reason `host`.
#[test]
fn a_resolved_host_wait_adopts_its_independently_completed_child() {
    let bundle = host_check_tree();
    bundle.write_fixture_program(
        "bin/decide",
        "#!/bin/sh\nset -eu\ntest -e FIXTURE_DIR/retry-ready || exit \"$(cat exit-code)\"\nprintf planned > verdict.txt\n",
    );
    let root = bundle.execution_root();
    let run = host_waiting_run(&bundle, "host-adopted");
    let child = run.join("children/build/000001");
    let checkout = bundle.result("repaired-checkout");
    copy_checkout(root, &checkout);
    let retry_ready = bundle.fixture_dir().join("retry-ready");
    fs::write(&retry_ready, "").unwrap();
    let repaired = completed(
        &isolated_command(&in_checkout(continue_args(&child, &["decide"]), &checkout))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(repaired["outcome"], "succeeded", "{repaired}");
    assert_eq!(run_record(&child)["outcome"], "planned");

    // Only the child's retained result can finish the stage now; a new attempt would fail.
    fs::remove_file(&retry_ready).unwrap();
    fs::write(root.join("healthy"), "").unwrap();
    let output = resume(&run);
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(terminal["result"]["continuation"]["reason"], "host");
    assert_eq!(
        partition_event(&output)["continuation"]["workspace"]["executionRoot"],
        checkout.canonicalize().unwrap().to_str().unwrap()
    );
    let record = run_record(&run);
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(ordinals_of(&run.join("children/build")), ["000001"]);
    assert_eq!(attempt_count(&child), 2);
}

// A limited hand-back ends the attempt `continued` and the same command continues from `fix` with
// the edge counted; `fix`'s backward edge continues at `review` uncounted; the review proceeds
// and the run lands, and `--json` writes one document per chained attempt.
#[test]
fn a_limited_hand_back_and_a_backward_edge_chain_attempts_to_landing() {
    let bundle = loop_tree();
    decide(&bundle, "design", "planned");
    decide_each(&bundle, "review", &["hand_back", "proceed"]);
    decide(&bundle, "fix", "built");
    decide(&bundle, "merge", "landed");
    let destination = bundle.result("looped");
    let documents = chained(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    let outcomes = documents
        .iter()
        .map(|document| document["outcome"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(outcomes, ["continued", "continued", "succeeded"]);
    let run = fs::canonicalize(&destination).unwrap();
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("seen-findings")).unwrap(),
        "the cache is stale"
    );

    let status = status_document(&run);
    let attempts = status["state"]["attempts"].as_array().unwrap();
    let states = attempts
        .iter()
        .map(|attempt| attempt["state"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(states, ["continued", "continued", "succeeded"], "{status}");
    assert_eq!(
        attempts[0]["takenEdge"],
        serde_json::json!({"step": "review", "outcome": "hand_back", "target": "fix", "counted": true})
    );
    assert_eq!(attempts[1]["continuation"]["reason"], "edge");
    assert_eq!(
        attempts[1]["continuation"]["edge"],
        serde_json::json!({"step": "review", "outcome": "hand_back", "target": "fix", "counted": true})
    );
    assert_eq!(
        attempts[1]["continuation"]["fromSteps"],
        serde_json::json!(["fix"])
    );
    assert_eq!(
        attempts[1]["continuation"]["reexecutedSteps"],
        serde_json::json!(["fix", "merge"])
    );
    assert_eq!(
        attempts[1]["continuation"]["inheritedSteps"],
        serde_json::json!([
            {"id": "design", "priorState": "succeeded", "definitionChanged": false},
            {"id": "review", "priorState": "succeeded", "definitionChanged": false}
        ])
    );
    assert_eq!(attempts[2]["continuation"]["reason"], "edge");
    assert_eq!(
        attempts[2]["continuation"]["fromSteps"],
        serde_json::json!(["review"])
    );
    assert_eq!(
        attempts[2]["continuation"]["reexecutedSteps"],
        serde_json::json!(["review", "fix", "merge"])
    );
    assert_eq!(
        attempts[2]["continuation"]["edge"],
        serde_json::json!({"step": "fix", "outcome": "built", "target": "review", "counted": false})
    );
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["attempts"], 3);
    assert_eq!(record["edges"], serde_json::json!({"review.hand_back": 1}));
}

/// Runs the loop tree until its second hand-back exhausts the limit and the run waits for a
/// repair at `review`.
fn exhausted_loop(
    bundle: &TreeBundle,
    fixture: &Path,
    name: &str,
) -> (std::path::PathBuf, serde_json::Value) {
    decide_at(fixture, "design", "planned");
    decide_each_at(fixture, "review", &["hand_back", "hand_back"]);
    decide_at(fixture, "fix", "built");
    let destination = bundle.result(name);
    let documents = chained(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    let outcomes = documents
        .iter()
        .map(|document| document["outcome"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(outcomes, ["continued", "continued", "waiting"]);
    let wait = documents[2]["wait"].clone();
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["review"]));
    assert_eq!(wait["then"], "review");
    let run = fs::canonicalize(&destination).unwrap();
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 3);
    // The second hand-back took the `else`, uncounted.
    assert_eq!(record["edges"], serde_json::json!({"review.hand_back": 1}));
    (run, wait)
}

// Once the limit is reached the hand-back takes its `else`, a repair wait at `review` that a
// `control.retry` continues from `review`.
#[test]
fn an_exhausted_limit_waits_for_a_repair_that_a_retry_continues() {
    let bundle = loop_tree_with(
        LOOP_TREE_ROOT,
        "proceed, hand_back, failed",
        "admitted, landed, failed",
        WaitTreeWorkspace::Separate,
    );
    let fixture = bundle.fixture_dir();
    let (run, wait) = exhausted_loop(&bundle, &fixture, "exhausted");
    append_control(
        &run,
        &control(&run, "control.retry", Some(&wait), serde_json::json!({})),
    );
    decide_each_at(&fixture, "review", &["proceed"]);
    decide_at(&fixture, "merge", "landed");
    let output = resume(&run);
    let documents = chained(&output);
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["outcome"], "succeeded", "{}", documents[0]);
    let partition = partition_event(&output);
    assert_eq!(partition["continuation"]["reason"], "retry");
    assert_eq!(
        partition["continuation"]["fromSteps"],
        serde_json::json!(["review"])
    );
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["edges"], serde_json::json!({"review.hand_back": 1}));
}

// Once the limit is reached the hand-back takes its `else`, here an exit, and the run records
// that exit's outcome.
#[test]
fn an_exhausted_limit_whose_else_is_an_exit_records_that_exit() {
    const OUTCOMES: &str = "outcomes: [landed, failed]\n";
    const ELSE_WAIT: &str = "        else:\n          wait: repair\n          then: review\n";
    assert!(LOOP_TREE_ROOT.contains(OUTCOMES), "{LOOP_TREE_ROOT}");
    let root = LOOP_TREE_ROOT.replacen(OUTCOMES, "outcomes: [landed, exhausted, failed]\n", 1);
    assert!(root.contains(ELSE_WAIT), "{root}");
    let root = root.replacen(ELSE_WAIT, "        else: exit.exhausted\n", 1);
    let bundle = loop_tree_with(
        &root,
        "proceed, hand_back, failed",
        "admitted, landed, failed",
        WaitTreeWorkspace::Shared,
    );
    decide(&bundle, "design", "planned");
    decide_each(&bundle, "review", &["hand_back", "hand_back"]);
    decide(&bundle, "fix", "built");
    let destination = bundle.result("exhausted-exit");
    let documents = chained(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    let outcomes = documents
        .iter()
        .map(|document| document["outcome"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(outcomes, ["continued", "continued", "succeeded"]);
    let run = fs::canonicalize(&destination).unwrap();
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "exhausted", "{record}");
    assert_eq!(record["attempts"], 3);
    assert_eq!(record["edges"], serde_json::json!({"review.hand_back": 1}));
}

/// Removes `path` and everything under it, making each entry writable first.
fn remove_tree(path: &Path) {
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700)).unwrap();
            remove_tree(&entry.path());
        } else {
            fs::remove_file(entry.path()).unwrap();
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_dir(path).unwrap();
}

/// Runs the loop tree as `exhausted_loop` does and rewinds the run to the moment attempt 2
/// (`fix` built, backward to `review`) ended `continued`, before its process began the next:
/// the record reads `running` with 2 attempts and no wait.
fn interrupted_chain(bundle: &TreeBundle, name: &str) -> std::path::PathBuf {
    let (run, _) = exhausted_loop(bundle, bundle.execution_root(), name);
    let mut state = read_json(&run.join("state.json"));
    state["attempts"].as_array_mut().unwrap().pop();
    state["currentAttemptNumber"] = 2.into();
    let walk = &mut state["stageWalk"];
    let visits = walk["visits"].as_array_mut().unwrap();
    visits.retain(|visit| visit["attempt"].as_u64().unwrap() <= 2);
    walk["cursor"] = visits.len().into();
    let mut bytes = serde_json::to_vec_pretty(&state).unwrap();
    bytes.push(b'\n');
    fs::write(run.join("state.json"), bytes).unwrap();
    remove_tree(&run.join("attempts/000003"));
    fs::remove_file(run.join("wait.json")).unwrap();
    let mut record = run_record(&run);
    record["state"] = "running".into();
    record["attempts"] = 2.into();
    let mut bytes = serde_json::to_vec_pretty(&record).unwrap();
    bytes.push(b'\n');
    let record_path = run.join("run.json");
    fs::set_permissions(&record_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&record_path, bytes).unwrap();
    assert_eq!(
        status_document(&run)["state"]["attempts"][1]["state"],
        "continued"
    );
    run
}

// A run whose process ended after an attempt ended `continued` and before the next began
// is continued by `resume` from the recorded edge's target, uncounted.
#[test]
fn resume_continues_a_run_whose_latest_attempt_continued() {
    let bundle = loop_tree();
    let run = interrupted_chain(&bundle, "interrupted-chain");

    decide_each(&bundle, "review", &["proceed"]);
    decide(&bundle, "merge", "landed");
    let output = resume(&run);
    let documents = chained(&output);
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["outcome"], "succeeded", "{}", documents[0]);
    assert_eq!(documents[0]["attemptNumber"], 3);
    let continuation = &partition_event(&output)["continuation"];
    assert_eq!(continuation["reason"], "edge");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["review"]));
    assert_eq!(
        continuation["edge"],
        serde_json::json!({"step": "fix", "outcome": "built", "target": "review", "counted": false})
    );
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["attempts"], 3);
    assert_eq!(record["edges"], serde_json::json!({"review.hand_back": 1}));
}

// A withdrawal of a run whose process ended between chained attempts ends it `withdrawn` and
// spends the withdrawal it records, so a later `retry` of the run is not withdrawn by it: the
// retry's attempt runs its stages.
#[test]
fn withdraw_of_a_run_whose_latest_attempt_continued_is_spent() {
    let bundle = loop_tree();
    let run = interrupted_chain(&bundle, "withdrawn-chain");

    let output = run_control(None, "cancel", &run, &WITHDRAW);
    let document = recorded_as(&output, "cancel", "withdrawn", &run);
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    assert_eq!(control_count(&run), 1);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");

    decide_each(&bundle, "review", &["proceed"]);
    decide(&bundle, "merge", "landed");
    let retry = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        run.to_string_lossy().into_owned(),
        "--all".to_owned(),
        "--execution-root".to_owned(),
        bundle.execution_root().to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    let documents = chained(&retry);
    let last = documents.last().unwrap();
    assert_ne!(last["outcome"], "cancelled", "{last}");
    let result = read_json(&run.join("attempts/000003/result/result.json"));
    let steps = result["steps"].as_array().unwrap();
    assert!(
        steps.iter().any(|step| step["state"] == "succeeded"),
        "{result}"
    );
    for step in steps {
        assert!(
            step["state"] != "cancelled" || step["detail"]["code"] != "user_request",
            "{result}"
        );
    }
    let record = run_record(&run);
    assert_ne!(record["outcome"], "withdrawn", "{record}");
    assert!(record["attempts"].as_u64().unwrap() >= 3, "{record}");
}

// A withdrawal that arrives after the process released the run for one chained attempt and before
// it took the run for the next waits for the process, which keeps the run's controls lock across
// that gap; it then finds the run held, appends `control.withdraw` naming no wait and answers
// `recorded`, and the chained attempt honors it: the run ends `withdrawn` after 2 attempts, never
// by the `withdraw` itself.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_between_chained_attempts_waits_for_the_process_and_is_recorded() {
    let bundle = loop_tree();
    decide(&bundle, "design", "planned");
    decide_each(&bundle, "review", &["hand_back"]);
    // `fix` fails and takes no edge, so the chained attempt ends the run `withdrawn` whether the
    // control lands before its first step boundary or while `fix` runs.
    decide(&bundle, "fix", "failed");
    let destination = bundle.result("chain-withdrawn");
    let gate = bundle.result("chain-lock-gate");
    fs::create_dir_all(gate.parent().unwrap()).unwrap();
    let live = isolated_command(&bundle.args(&destination))
        .env("USEFUL_TEST_RUN_LOCK_GATE", &gate)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_buffered()
        .unwrap();
    poll_until(
        "the chaining process's gap between attempts",
        || gate.with_extension("inspected").exists(),
        |inspected| *inspected,
    );
    let run = fs::canonicalize(&destination).unwrap();
    // Attempt 1 ended `continued`, the run lock is free and the record reads `running`.
    assert!(!crate::run_is_owned(&run));
    assert_eq!(run_record(&run)["state"], "running");
    let state = read_json(&run.join("state.json"));
    assert_eq!(state["attempts"][0]["state"], "continued");

    let mut withdraw = control_command(None, "cancel", &run, &WITHDRAW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_buffered()
        .unwrap();
    crate::sleep(std::time::Duration::from_millis(500));
    if withdraw.try_wait().unwrap().is_some() {
        panic!(
            "the withdraw did not wait for the chaining process: {:?}",
            withdraw.wait_with_output().unwrap()
        );
    }
    assert_eq!(control_count(&run), 0);

    fs::write(&gate, "").unwrap();
    let output = withdraw.wait_with_output().unwrap();
    let document = recorded_as(&output, "cancel", "recorded", &run);
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    assert_eq!(control_count(&run), 1);

    let exited = live.wait_with_output().unwrap();
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}\n{exited:?}");
    assert_eq!(record["outcome"], "withdrawn", "{record}\n{exited:?}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(attempt_count(&run), 2);
    assert_eq!(control_count(&run), 1);
    refused(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        "run_exited",
    );
}

/// The pull request `design` exports in the external-wait scenarios.
pub(super) const QUEUED_PULL_REQUEST: &str =
    "https://github.com/useful-machinery/platform/pull/3958";

/// What the queue stub answers for `QUEUED_PULL_REQUEST`.
#[derive(Clone, Copy, Debug)]
pub(super) enum QueueAnswer {
    /// GitHub: open; Mergify: queued (200).
    Queued,
    /// GitHub: open; Mergify: dequeued (404 with its not-queued code).
    Dequeued,
    /// GitHub: open; Mergify: rejected the credential or its permission.
    MergifyRefused(&'static str),
    /// GitHub: merged.
    Merged,
    /// GitHub: HTTP 500.
    Failing,
}

/// A loopback stand-in for the GitHub and Mergify APIs the `github` / `pull_request.queue_settled`
/// condition reads: it serves `GET /repos/useful-machinery/platform/pulls/3958` and `GET
/// /v1/repos/useful-machinery/platform/merge-queue/pull/3958` as its answer says and records each
/// request's head. `command` points a `useful` invocation at it with the GitHub token `test` and
/// no `MERGIFY_TOKEN`.
pub(super) struct QueueStub {
    base: String,
    answer: std::sync::Arc<std::sync::Mutex<QueueAnswer>>,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl QueueStub {
    pub(super) fn start(answer: QueueAnswer) -> Self {
        use std::io::Write as _;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let answer = std::sync::Arc::new(std::sync::Mutex::new(answer));
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (served_answer, served_requests) = (answer.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                // As in `LinearStub`: the thread is detached and holds the listener for the whole
                // test, so a connection it cannot read is skipped, where a panic would release
                // the address the test's `useful` processes still aim at.
                let request = match useful_test_support::try_read_request(&mut stream) {
                    Ok(request) => request,
                    Err(error) => {
                        eprintln!("QueueStub skipped an unreadable request: {error}");
                        continue;
                    }
                };
                let request = String::from_utf8_lossy(&request);
                let head = request
                    .split_once("\r\n\r\n")
                    .map_or(&*request, |(head, _)| head)
                    .to_owned();
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                served_requests.lock().unwrap().push(head);
                let answer = *served_answer.lock().unwrap();
                let (status, body) = match (path.as_str(), answer) {
                    (PULL_PATH, QueueAnswer::Failing) => {
                        ("500 Internal Server Error", serde_json::json!({}))
                    }
                    (PULL_PATH, answer) => (
                        "200 OK",
                        serde_json::json!({
                            "merged": matches!(answer, QueueAnswer::Merged),
                            "head": {"sha": "4f2a"},
                        }),
                    ),
                    (QUEUE_PATH, QueueAnswer::Dequeued) => (
                        "404 Not Found",
                        serde_json::json!({"error_code": "PULL_REQUEST_NOT_QUEUED"}),
                    ),
                    (QUEUE_PATH, QueueAnswer::MergifyRefused(status)) => {
                        (status, serde_json::json!({}))
                    }
                    (QUEUE_PATH, _) => ("200 OK", serde_json::json!({"number": 3958})),
                    _ => ("404 Not Found", serde_json::json!({})),
                };
                let body = serde_json::to_vec(&body).unwrap();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        Self {
            base,
            answer,
            requests,
        }
    }

    pub(super) fn answer(&self, answer: QueueAnswer) {
        *self.answer.lock().unwrap() = answer;
    }

    /// The head of every request served so far, in order.
    pub(super) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    /// The path and bearer token of every request served so far, in order.
    pub(super) fn bearers(&self) -> Vec<(String, String)> {
        self.requests()
            .iter()
            .map(|head| {
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                let bearer = head.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    let value = value.trim();
                    name.eq_ignore_ascii_case("authorization")
                        .then(|| {
                            value
                                .strip_prefix("Bearer ")
                                .or(value.strip_prefix("bearer "))
                        })
                        .flatten()
                });
                (path, bearer.unwrap_or_default().to_owned())
            })
            .collect()
    }

    /// `useful` with `args`, its GitHub token `test` in `GITHUB_TOKEN` and no other GitHub token
    /// name, no `MERGIFY_TOKEN`, no runner credential mode and both APIs at the stub.
    pub(super) fn command(&self, args: &[String]) -> std::process::Command {
        let mut command = isolated_command(args);
        command
            .env("GITHUB_TOKEN", "test")
            .env_remove("GH_TOKEN")
            .env_remove("GH_TOKEN_FILE")
            .env_remove("MERGIFY_TOKEN")
            .env_remove(CREDENTIAL_MODE.0)
            .env("USEFUL_GITHUB_API_URL", &self.base)
            .env("USEFUL_MERGIFY_API_URL", &self.base)
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        command
    }
}

const PULL_PATH: &str = "/repos/useful-machinery/platform/pulls/3958";
const QUEUE_PATH: &str = "/v1/repos/useful-machinery/platform/merge-queue/pull/3958";

// SC-CONTINUE-19: `merge` admitted to the queue waits for the pull request `design` exported;
// `resume` holds while it is queued, reading Mergify with `MERGIFY_TOKEN` when it is set and else
// with the GitHub token, refuses a condition it cannot read, and continues at `merge` once the pull
// request is merged.
#[test]
fn an_external_wait_holds_while_queued_and_continues_once_merged() {
    let stub = QueueStub::start(QueueAnswer::Queued);
    let (bundle, run) = admitted_to_the_queue(&stub);
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["kind"], "external", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["merge"]));
    assert_eq!(wait["then"], "merge");
    assert_eq!(
        wait["rule"],
        serde_json::json!({
            "source": "github",
            "event": ["pull_request.queue_settled"],
            "where": format!("event.pullRequest == \"{QUEUED_PULL_REQUEST}\""),
        })
    );
    assert!(stub.requests().is_empty(), "{:?}", stub.requests());

    // Queued: the wait holds and nothing changes.
    let state = fs::read(run.join("state.json")).unwrap();
    let held = completed(
        &stub
            .command(&continue_args(&run, &[]))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(held["wait"], wait);
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
    assert_eq!(attempt_count(&run), 1);
    let sent = |github: &str, mergify: &str| {
        vec![
            (PULL_PATH.to_owned(), github.to_owned()),
            (QUEUE_PATH.to_owned(), mergify.to_owned()),
        ]
    };
    assert_eq!(stub.bearers(), sent("test", "test"));

    // With `MERGIFY_TOKEN` in the CLI's environment, Mergify is read with it.
    let mut command = stub.command(&continue_args(&run, &[]));
    command.env("MERGIFY_TOKEN", "mergify-key");
    let held = completed(&command.candidate_output().unwrap());
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
    assert_eq!(stub.bearers()[2..], sent("test", "mergify-key"));

    let mut command = stub.command(&continue_args(&run, &[]));
    command.env("MERGIFY_TOKEN", " \t ");
    let held = completed(&command.candidate_output().unwrap());
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
    assert_eq!(stub.bearers()[4..], sent("test", "test"));

    // A condition the CLI cannot read is refused and changes nothing.
    stub.answer(QueueAnswer::Failing);
    let refused = stub
        .command(&continue_args(&run, &[]))
        .candidate_output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let refusal: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&refusal), "{refusal}");
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "wait_condition_unavailable"
    );
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
    assert_eq!(run_record(&run)["state"], "waiting");

    // Merged: `resume` continues at `merge`, which lands.
    stub.answer(QueueAnswer::Merged);
    decide(&bundle, "merge", "landed");
    let requests_before_merge = stub.requests().len();
    let output = stub
        .command(&continue_args(&run, &[]))
        .candidate_output()
        .unwrap();
    let documents = chained(&output);
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["outcome"], "succeeded", "{}", documents[0]);
    assert_eq!(documents[0]["attemptNumber"], 2);
    let continuation = &partition_event(&output)["continuation"];
    assert_eq!(continuation["reason"], "resume");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["attempts"], 2);
    assert_eq!(
        stub.bearers()[requests_before_merge..],
        [(PULL_PATH.to_owned(), "test".to_owned())],
    );
}

#[test]
fn an_external_wait_distinguishes_a_mergify_refusal_from_a_dequeue() {
    let stub = QueueStub::start(QueueAnswer::Queued);
    let (bundle, run) = admitted_to_the_queue(&stub);
    let state = fs::read(run.join("state.json")).unwrap();
    let args = continue_args(&run, &[]);

    for (answer, token, expected_calls) in [
        (QueueAnswer::Queued, "two tokens", &[][..]),
        (
            QueueAnswer::MergifyRefused("401 Unauthorized"),
            "mergify-key",
            &[(PULL_PATH, "test"), (QUEUE_PATH, "mergify-key")][..],
        ),
        (
            QueueAnswer::MergifyRefused("403 Forbidden"),
            "mergify-key",
            &[(PULL_PATH, "test"), (QUEUE_PATH, "mergify-key")][..],
        ),
    ] {
        stub.answer(answer);
        let previous = stub.requests().len();
        let output = stub
            .command(&args)
            .env("MERGIFY_TOKEN", token)
            .candidate_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let refusal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(workflow_run_schema().is_valid(&refusal), "{refusal}");
        assert_eq!(
            refusal["diagnostics"][0]["code"],
            "wait_condition_unavailable"
        );
        assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
        assert_eq!(run_record(&run)["state"], "waiting");
        assert_eq!(attempt_count(&run), 1);
        let sent = stub.bearers();
        let calls: Vec<_> = sent[previous..]
            .iter()
            .map(|(path, token)| (path.as_str(), token.as_str()))
            .collect();
        assert_eq!(calls, expected_calls);
    }

    stub.answer(QueueAnswer::Dequeued);
    decide(&bundle, "merge", "landed");
    let previous = stub.requests().len();
    let output = stub.command(&args).candidate_output().unwrap();
    let documents = chained(&output);
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["outcome"], "succeeded", "{}", documents[0]);
    assert_eq!(documents[0]["attemptNumber"], 2);
    let continuation = &partition_event(&output)["continuation"];
    assert_eq!(continuation["reason"], "resume");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        stub.bearers()[previous..],
        [
            (PULL_PATH.to_owned(), "test".to_owned()),
            (QUEUE_PATH.to_owned(), "test".to_owned())
        ],
    );
}

pub(super) const AWAITED: &str = "run_01m8a1zdqqy8bpr5pre4jkr2s8";

pub(super) fn cloud_wait_tree() -> TreeBundle {
    let root = LOOP_TREE_ROOT
        .replace(
            "    workflow: merge.yaml",
            "    workflow: merge.yaml\n    inputs:\n      awaited:\n        ref: wait.runId",
        )
        .replace("source: github", "source: cloud")
        .replace("event: pull_request.queue_settled", "event: run.ended")
        .replace(
            "event.pullRequest == outputs.design.pullRequest",
            r#"'event.runId == outputs.design.pullRequest and event.outcome == "ok"'"#,
        );
    let bundle = loop_tree_with(
        &root,
        "proceed, hand_back, failed",
        "admitted, landed, failed",
        WaitTreeWorkspace::Shared,
    );
    fs::write(
        bundle.execution_root().join("verdict-design-pullRequest"),
        AWAITED,
    )
    .unwrap();
    decide(&bundle, "design", "planned");
    decide(&bundle, "review", "proceed");
    decide(&bundle, "merge", "admitted");
    bundle
}

pub(super) fn cloud_event(
    delivery: &str,
    wait: &str,
    id: &str,
    outcome: &str,
) -> serde_json::Value {
    serde_json::json!({
        "delivery": delivery, "source": "cloud", "event": "run.ended",
        "wait": wait, "at": "2026-11-07T22:00:00Z",
        "payload": {"definitionId": "def_01jcf9a4r7t2m8k3v6x1z5n0pq", "runId": id, "attempt": 1, "outcome": outcome}
    })
}

#[test]
fn a_cloud_wait_continues_only_from_a_matching_delivery_to_the_current_wait() {
    let bundle = cloud_wait_tree();
    let run = bundle.result("cloud-wait");
    let stub = QueueStub::start(QueueAnswer::Failing);
    let created = chained(&stub.command(&bundle.args(&run)).candidate_output().unwrap());
    assert_eq!(created[0]["outcome"], "waiting");
    let run = fs::canonicalize(run).unwrap();
    let wait = read_json(&run.join("wait.json"));
    let current = format!("external@{}", wait["since"].as_str().unwrap());
    let seen = bundle.execution_root().join("seen-awaited");
    assert!(!seen.exists());
    let state = fs::read(run.join("state.json")).unwrap();
    let held = || {
        let result = completed(
            &stub
                .command(&continue_args(&run, &[]))
                .candidate_output()
                .unwrap(),
        );
        assert_eq!(result["outcome"], "waiting", "{result}");
        assert_eq!(attempt_count(&run), 1);
        assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
        assert!(stub.requests().is_empty());
    };
    held();
    let deliver = |delivery: &str, wait: &str, id: &str, outcome: &str, code: i32| {
        let path = bundle.result("event.json");
        fs::write(&path, cloud_event(delivery, wait, id, outcome).to_string()).unwrap();
        let result = isolated_command(&[
            "workflow".into(),
            "run".into(),
            "deliver".into(),
            run.to_str().unwrap().into(),
            "--event".into(),
            path.to_str().unwrap().into(),
            "--json".into(),
        ])
        .candidate_output()
        .unwrap();
        assert_eq!(result.status.code(), Some(code), "{result:?}");
        serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap()
    };
    let first = deliver("other", &current, "run_01jcf9a4r7t2m8k3v6x1z5n0pq", "ok", 0);
    assert_eq!(first["outcome"], "recorded");
    assert_eq!(first["path"], "events/0001-run_ended.json");
    assert_eq!(first["ordinal"], 1);
    let events = run.join("events");
    assert_eq!(
        fs::metadata(&events).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let event = run.join(first["path"].as_str().unwrap());
    assert_eq!(
        fs::metadata(&event).unwrap().permissions().mode() & 0o077,
        0
    );
    held();
    let corrupt = events.join("0002-run_ended.json");
    fs::write(&corrupt, b"{").unwrap();
    fs::set_permissions(&corrupt, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        deliver("corrupt", &current, AWAITED, "ok", 1)["diagnostics"][0]["code"],
        "run_directory_invalid"
    );
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
    assert_eq!(fs::read_dir(&events).unwrap().count(), 2);
    fs::remove_file(corrupt).unwrap();
    assert_eq!(
        deliver("failed", &current, AWAITED, "failed", 0)["outcome"],
        "recorded"
    );
    held();
    assert_eq!(
        deliver("failed", &current, AWAITED, "failed", 0)["outcome"],
        "unchanged"
    );
    let count = || fs::read_dir(run.join("events")).unwrap().count();
    assert_eq!(count(), 2);
    assert_eq!(
        deliver("stale", "external@2026-01-01T00:00:00Z", AWAITED, "ok", 1)["diagnostics"][0]["code"],
        "wait_not_current"
    );
    assert_eq!(count(), 2);
    assert_eq!(
        deliver("completed", &current, AWAITED, "ok", 0)["outcome"],
        "recorded"
    );
    decide(&bundle, "merge", "landed");
    let result = resume(&run);
    let documents = chained(&result);
    assert_eq!(documents[0]["attemptNumber"], 2);
    assert_eq!(documents[0]["outcome"], "succeeded");
    let continuation = &partition_event(&result)["continuation"];
    assert_eq!(continuation["reason"], "resume");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
    assert_eq!(fs::read_to_string(seen).unwrap(), AWAITED);
    assert_eq!(
        deliver("later", &current, AWAITED, "ok", 1)["diagnostics"][0]["code"],
        "wait_not_current"
    );
    assert_eq!(count(), 3);
}

/// The loop tree run through `merge` admitted to the queue for `QUEUED_PULL_REQUEST`, with
/// its run directory, which waits on the queue.
fn admitted_to_the_queue(stub: &QueueStub) -> (TreeBundle, std::path::PathBuf) {
    let bundle = loop_tree();
    fs::write(
        bundle.execution_root().join("verdict-design-pullRequest"),
        QUEUED_PULL_REQUEST,
    )
    .unwrap();
    decide(&bundle, "design", "planned");
    decide(&bundle, "review", "proceed");
    decide(&bundle, "merge", "admitted");
    let destination = bundle.result("queued");
    let documents = chained(
        &stub
            .command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["outcome"], "waiting", "{}", documents[0]);
    let run = fs::canonicalize(&destination).unwrap();
    (bundle, run)
}

/// The stub `gh` programs and token files the queue's token reads are given.
struct GhStubs {
    /// A directory holding a `gh` that records it ran in `ran` and fails.
    refusing: std::path::PathBuf,
    /// A directory holding a `gh` that records it ran in `ran` and answers `auth token` with
    /// ` gh-token`.
    answering: std::path::PathBuf,
    ran: std::path::PathBuf,
    /// A file holding the GitHub token ` grant-token`.
    grant: String,
    /// A path that names no file.
    missing: String,
}

impl GhStubs {
    fn new(tools: &Path) -> Self {
        let ran = tools.join("gh-ran");
        let refusing = tools.join("refusing");
        let answering = tools.join("answering");
        let record = format!("printf ran > '{}'", ran.display());
        for (directory, answer) in [
            (&refusing, "exit 1"),
            (
                &answering,
                "test \"$*\" = 'auth token' && printf ' gh-token\\n'",
            ),
        ] {
            fs::create_dir_all(directory).unwrap();
            let gh = directory.join("gh");
            fs::write(&gh, format!("#!/bin/sh\n{record}\n{answer}\n")).unwrap();
            fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let grant = tools.join("grant-token");
        fs::write(&grant, " grant-token\n").unwrap();
        Self {
            refusing,
            answering,
            ran,
            grant: grant.to_string_lossy().into_owned(),
            missing: tools.join("missing").to_string_lossy().into_owned(),
        }
    }
}

/// `resume` of `run`, with `gh` first on `PATH` from `gh_directory`, the stub's `GITHUB_TOKEN`
/// `test` and `set` applied over it.
fn read_the_queue(
    stub: &QueueStub,
    run: &Path,
    gh_directory: &Path,
    set: &[(&str, Option<&str>)],
) -> std::process::Output {
    let mut command = stub.command(&continue_args(run, &[]));
    let path = std::env::join_paths(std::iter::once(gh_directory.to_owned()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    command.env("PATH", path);
    for (name, value) in set {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command.candidate_output().unwrap()
}

/// The bearer each read of `read_the_queue` carries, GitHub's and then Mergify's, once the wait
/// held.
fn held_bearers(
    stub: &QueueStub,
    run: &Path,
    gh_directory: &Path,
    set: &[(&str, Option<&str>)],
) -> Vec<String> {
    let before = stub.bearers().len();
    let held = completed(&read_the_queue(stub, run, gh_directory, set));
    assert_eq!(held["outcome"], "waiting", "{held}");
    stub.bearers()[before..]
        .iter()
        .map(|(_, bearer)| bearer.clone())
        .collect()
}

/// `token` as GitHub's and then Mergify's bearer.
fn both(token: &str) -> Vec<String> {
    vec![token.to_owned(), token.to_owned()]
}

// the queue is read with the first GitHub token the CLI's environment offers:
// the trimmed token in the file `GH_TOKEN_FILE` names, else `GH_TOKEN`, else `GITHUB_TOKEN`,
// else `gh auth token`, which runs only when no variable answers; with no `MERGIFY_TOKEN`,
// Mergify is read with that same token.
#[test]
fn an_external_wait_reads_the_queue_with_the_offered_github_token_first() {
    let stub = QueueStub::start(QueueAnswer::Queued);
    let (bundle, run) = admitted_to_the_queue(&stub);
    let gh = GhStubs::new(&bundle.execution_root().join("tools"));
    let read = |gh_directory: &Path, set: &[(&str, Option<&str>)]| {
        held_bearers(&stub, &run, gh_directory, set)
    };

    assert_eq!(
        read(
            &gh.refusing,
            &[
                ("GH_TOKEN_FILE", Some(&gh.grant)),
                ("GH_TOKEN", Some("gh-variable")),
            ],
        ),
        both("grant-token")
    );
    assert_eq!(
        read(
            &gh.refusing,
            &[
                ("GH_TOKEN_FILE", Some(&gh.missing)),
                ("GH_TOKEN", Some("gh-variable")),
            ],
        ),
        both("gh-variable")
    );
    assert_eq!(read(&gh.refusing, &[]), both("test"));
    assert!(
        !gh.ran.exists(),
        "`gh` ran although a variable held a token"
    );
    assert_eq!(
        read(&gh.answering, &[("GITHUB_TOKEN", None)]),
        both("gh-token")
    );
}

/// The variable through which a runner tells a `useful` command it started that its
/// assignment was admitted in `cloud`.
const CREDENTIAL_MODE: (&str, Option<&str>) = ("USEFUL_RUNNER_CREDENTIAL_MODE", Some("cloud"));

// a `useful` command a runner started for an assignment admitted
// in `cloud` reads the queue with the token in the file `GH_TOKEN_FILE` names, else `GH_TOKEN`,
// as before; with neither it reads neither `GITHUB_TOKEN` nor `gh auth token`, sends nothing,
// and the wait stays held as a condition the CLI cannot read leaves it.
#[test]
fn a_cloud_runner_command_reads_the_queue_with_the_offered_github_token_alone() {
    let stub = QueueStub::start(QueueAnswer::Queued);
    let (bundle, run) = admitted_to_the_queue(&stub);
    let gh = GhStubs::new(&bundle.execution_root().join("tools"));
    let read = |set: &[(&str, Option<&str>)]| {
        held_bearers(
            &stub,
            &run,
            &gh.answering,
            &[[CREDENTIAL_MODE].as_slice(), set].concat(),
        )
    };

    assert_eq!(
        read(&[
            ("GH_TOKEN_FILE", Some(&gh.grant)),
            ("GH_TOKEN", Some("gh-variable")),
        ]),
        both("grant-token")
    );
    assert_eq!(
        read(&[
            ("GH_TOKEN_FILE", Some(&gh.missing)),
            ("GH_TOKEN", Some("gh-variable")),
        ]),
        both("gh-variable")
    );

    let state = fs::read(run.join("state.json")).unwrap();
    let requests = stub.requests().len();
    let refused = read_the_queue(&stub, &run, &gh.answering, &[CREDENTIAL_MODE]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let refusal: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&refusal), "{refusal}");
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "wait_condition_unavailable"
    );
    assert_eq!(stub.requests().len(), requests, "{:?}", stub.requests());
    assert!(!gh.ran.exists(), "`gh` ran for a command in `cloud`");
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
    assert_eq!(run_record(&run)["state"], "waiting");
    assert_eq!(attempt_count(&run), 1);
}

/// The engineering shape (SC-CONTINUE-8, SC-CONTINUE-19): the loop tree's root with `review`
/// handing back to `fix` under a limit of two and `merge` repairing itself under a limit of three,
/// each limit's `else` a repair wait, and `merge` admitted to the external wait for the queue.
const ENGINEERING_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: review
      blocked: exit.failed
      failed: exit.failed
  review:
    kind: workflow
    workflow: review.yaml
    on:
      proceed: merge
      approve:
        wait: approval
        then: merge
        onHandBack: fix
      hand_back:
        then: fix
        limit: 2
        else:
          wait: repair
          then: review
      failed: exit.failed
  fix:
    kind: workflow
    workflow: fix.yaml
    inputs:
      findings:
        ref: outputs.review.findings
    on:
      built: review
      failed: exit.failed
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      admitted:
        wait: external
        then: merge
        rule:
          source: github
          event: pull_request.queue_settled
          where: event.pullRequest == outputs.design.pullRequest
      landed: exit.landed
      repaired:
        then: merge
        limit: 3
        else:
          wait: repair
          then: merge
      dequeued:
        wait: repair
        then: merge
      failed: exit.failed
";

/// The outcome of every document a chaining command wrote, in order.
fn chained_outcomes(output: &std::process::Output) -> Vec<String> {
    chained(output)
        .iter()
        .map(|document| document["outcome"].as_str().unwrap().to_owned())
        .collect()
}

// SC-CONTINUE-8, SC-CONTINUE-19: the review hands back to `fix` twice under its limit and the third
// time waits for a repair; the retried review proceeds, `merge` repairs itself twice and is
// admitted to the queue with the inherited `design`'s pull request, and the run lands once it
// merges, every attempt shown with its reason and edge.
#[test]
fn the_engineering_shape_loops_repairs_and_lands_through_the_queue() {
    let bundle = loop_tree_with(
        ENGINEERING_TREE_ROOT,
        "proceed, approve, hand_back, failed",
        "admitted, landed, repaired, dequeued, failed",
        WaitTreeWorkspace::Separate,
    );
    let fixture = bundle.fixture_dir();
    let stub = QueueStub::start(QueueAnswer::Queued);
    fs::write(
        fixture.join("verdict-design-pullRequest"),
        QUEUED_PULL_REQUEST,
    )
    .unwrap();
    decide_at(&fixture, "design", "planned");
    decide_each_at(&fixture, "review", &["hand_back", "hand_back", "hand_back"]);
    decide_at(&fixture, "fix", "built");
    let destination = bundle.result("engineering");
    let outcomes = chained_outcomes(
        &stub
            .command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    // The limit is compared before the taking: two hand-backs reach `fix`, the third waits.
    assert_eq!(
        outcomes,
        [
            "continued",
            "continued",
            "continued",
            "continued",
            "waiting"
        ]
    );
    let run = fs::canonicalize(&destination).unwrap();
    assert_eq!(
        fs::read_to_string(fixture.join("seen-findings")).unwrap(),
        "the cache is stale"
    );
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["kind"], "repair", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["review"]));
    assert_eq!(wait["then"], "review");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 5);
    assert_eq!(record["edges"], serde_json::json!({"review.hand_back": 2}));

    // The retried review proceeds; `merge` repairs itself twice and is admitted.
    decide_each_at(&fixture, "review", &["proceed"]);
    decide_each_at(&fixture, "merge", &["repaired", "repaired", "admitted"]);
    let retry = stub
        .command(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "retry".to_owned(),
            run.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ])
        .candidate_output()
        .unwrap();
    assert_eq!(
        chained_outcomes(&retry),
        ["continued", "continued", "waiting"]
    );
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["kind"], "external", "{wait}");
    assert_eq!(wait["step"], serde_json::json!(["merge"]));
    assert_eq!(
        wait["rule"]["where"],
        format!("event.pullRequest == \"{QUEUED_PULL_REQUEST}\"")
    );
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 8);
    assert_eq!(
        record["edges"],
        serde_json::json!({"review.hand_back": 2, "merge.repaired": 2})
    );

    // Queued: `resume` holds and changes nothing.
    let state = fs::read(run.join("state.json")).unwrap();
    let held = completed(
        &stub
            .command(&continue_args(&run, &[]))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(fs::read(run.join("state.json")).unwrap(), state);

    // Merged: `resume` continues at `merge`, which lands.
    stub.answer(QueueAnswer::Merged);
    decide_at(&fixture, "merge", "landed");
    let output = stub
        .command(&continue_args(&run, &[]))
        .candidate_output()
        .unwrap();
    assert_eq!(chained_outcomes(&output), ["succeeded"]);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed");
    assert_eq!(record["attempts"], 9);
    assert_eq!(
        record["edges"],
        serde_json::json!({"review.hand_back": 2, "merge.repaired": 2})
    );

    let output = run_control(None, "show", &run, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(shown["record"], record);
    let edge = |step: &str, outcome: &str, target: &str, counted: bool| serde_json::json!({"step": step, "outcome": outcome, "target": target, "counted": counted});
    let hand_back = edge("review", "hand_back", "fix", true);
    let built = edge("fix", "built", "review", false);
    let repaired = edge("merge", "repaired", "merge", true);
    let none = serde_json::Value::Null;
    let expected = [
        (none.clone(), none.clone()),
        ("edge".into(), hand_back.clone()),
        ("edge".into(), built.clone()),
        ("edge".into(), hand_back),
        ("edge".into(), built),
        ("retry".into(), none.clone()),
        ("edge".into(), repaired.clone()),
        ("edge".into(), repaired),
        ("resume".into(), none),
    ];
    let attempts = shown["attempts"].as_array().unwrap();
    let actual = attempts
        .iter()
        .map(|attempt| (attempt["reason"].clone(), attempt["edge"].clone()))
        .collect::<Vec<_>>();
    assert_eq!(actual, expected, "{shown}");
    assert!(
        shown_plain(&run)
            .lines()
            .any(|line| line == "edges: merge.repaired=2, review.hand_back=2"),
        "{}",
        shown_plain(&run)
    );
}

/// `useful workflow run retry RUN --org ORGANIZATION --from STEP…` and `useful workflow run
/// resume RUN --org ORGANIZATION` of a Cloud run against the scripted Cloud the Cloud
/// continuation tests use.
mod cloud {
    use std::process::Output;

    use super::super::header_value;
    use super::super::run_command::RUN_ID;
    use super::super::run_command::RUNNER_UNREACHABLE_SINCE;
    use super::super::run_command::continuation_command_tests::{
        execute_after_runner_read, execute_with_env,
    };

    fn resume(steps: &[&str], from: &[&str], json: bool) -> (Output, Vec<String>) {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = resume_in(steps, from, json, home.path().to_str().unwrap());
        (output, requests)
    }

    /// `retry RUN --org acme --from STEP…`, or `resume RUN --org acme` with no step.
    fn resume_in(steps: &[&str], from: &[&str], json: bool, home: &str) -> (Output, Vec<String>) {
        let leaf = if from.is_empty() { "resume" } else { "retry" };
        let mut args = vec!["workflow", "run", leaf, RUN_ID, "--org", "acme"];
        for step in from {
            args.extend(["--from", step]);
        }
        if json {
            args.push("--json");
        }
        args.push("--allow-insecure-http");
        let environment = [("USEFUL_HOME", home)];
        if steps.is_empty() {
            execute_with_env(steps, &args, &environment)
        } else {
            execute_after_runner_read(steps, &args, &environment)
        }
    }

    fn body(request: &str) -> serde_json::Value {
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    }

    fn document(output: &Output) -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn cloud_command(
        steps: &[&str],
        verb: &str,
        run: &str,
        options: &[&str],
    ) -> (Output, Vec<String>) {
        let home = tempfile::tempdir().unwrap();
        let mut args = vec![
            "workflow",
            "run",
            verb,
            run,
            "--org",
            "acme",
            "--allow-insecure-http",
        ];
        args.extend_from_slice(options);
        let environment = [("USEFUL_HOME", home.path().to_str().unwrap())];
        execute_with_env(steps, &args, &environment)
    }

    // SC-HANDOVER-6, SC-HANDOVER-10, SC-CLOUDCONTINUE-10
    #[test]
    fn retry_reports_the_record_and_observes_the_replacement_attempt() {
        for wait in [false, true] {
            let mut options = vec!["--from", "build", "--json"];
            let mut replies = vec!["show-running", "submitted-record"];
            if wait {
                options.push("--wait");
                replies.push("submitted-succeeded");
            }
            let (output, requests) = cloud_command(&replies, "retry", RUN_ID, &options);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert_eq!(requests.len(), replies.len());
            assert!(requests[0].starts_with("GET "));
            assert!(requests[1].starts_with(&format!(
                "POST /api/v1/organizations/acme/runs/{RUN_ID}/continuation-requests "
            )));
            assert_eq!(
                body(&requests[1]),
                serde_json::json!({
                    "definition": "inherited", "fromSteps": ["build"]
                })
            );
            let result = document(&output);
            assert_eq!(result["operation"], "continue");
            assert_eq!(
                result["outcome"],
                if wait { "observed" } else { "accepted" }
            );
            assert_eq!(result["request"]["attemptNumber"], 2);
            assert!(result["request"].get("runner").is_none(), "{result}");
            assert_eq!(
                result["request"]["record"],
                serde_json::json!({
                    "attemptNumber": 1, "sequence": 4, "storedAt": "2026-08-10T11:59:00Z"
                })
            );
            assert_eq!(result["run"]["continuation"]["runner"], "replacement");
            if wait {
                let receipt = result["request"]["requestId"].as_str().unwrap();
                assert!(requests[2].starts_with(&format!(
                    "GET /api/v1/organizations/acme/runs/{RUN_ID}/continuation-requests/{receipt} "
                )));
                assert_eq!(result["run"]["state"], "succeeded");
                let continuation = &result["run"]["continuation"];
                assert_eq!(
                    continuation["request"]["fromSteps"],
                    serde_json::json!(["build"])
                );
                assert_eq!(continuation["resumedFrom"], serde_json::json!(["design"]));
            }
        }

        let (human, requests) = cloud_command(
            &["show-running", "submitted-record"],
            "retry",
            RUN_ID,
            &["--from", "build"],
        );
        assert_eq!(human.status.code(), Some(0), "{human:?}");
        assert_eq!(requests.len(), 2);
        let text = String::from_utf8(human.stdout).unwrap();
        for detail in [
            "number 2",
            "attempt 1",
            "sequence 4",
            "2026-08-10T11:59:00Z",
        ] {
            assert!(text.contains(detail), "{text}");
        }

        let (waited, _) = cloud_command(
            &["show-running", "submitted-record", "submitted-succeeded"],
            "retry",
            RUN_ID,
            &["--from", "build", "--wait"],
        );
        assert_eq!(waited.status.code(), Some(0), "{waited:?}");
        let text = String::from_utf8(waited.stdout).unwrap();
        assert!(
            text.lines()
                .any(|line| line.trim() == "resumed from: design"),
            "{text}"
        );
    }

    #[test]
    fn explicit_continuations_name_the_unreachable_runner_before_taking_the_run() {
        for (verb, options) in [
            ("retry", &["--from", "build", "--json"][..]),
            ("resume", &["--json"]),
        ] {
            let (output, requests) = cloud_command(
                &["show-unreachable-at-build", "submitted"],
                verb,
                RUN_ID,
                options,
            );
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let warning = String::from_utf8_lossy(&output.stderr);
            assert!(
                warning.lines().any(|line| {
                    line.contains("runner-b")
                        && line.contains("unreachable")
                        && line.contains(RUNNER_UNREACHABLE_SINCE)
                }),
                "{warning}"
            );
            assert!(
                requests[0].starts_with(&format!("GET /api/v1/organizations/acme/runs/{RUN_ID} "))
            );
            assert!(requests[1].starts_with(&format!(
                "POST /api/v1/organizations/acme/runs/{RUN_ID}/continuation-requests "
            )));
            assert!(body(&requests[1]).get("runner").is_none());
        }
    }

    #[test]
    fn retry_reports_admission_refusals_and_their_remedies() {
        let reply = "violation:continuation_attempt_unavailable";
        let (output, requests) = cloud_command(
            &["show-running", reply],
            "retry",
            RUN_ID,
            &["--from", "build", "--json"],
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 2);
        let result = document(&output);
        assert_eq!(result["code"], "continuation_admission_invalid");
        assert_eq!(
            result["diagnostic"][0]["code"],
            "continuation_attempt_unavailable"
        );
        let (human, _) = cloud_command(
            &["show-running", reply],
            "retry",
            RUN_ID,
            &["--from", "build"],
        );
        assert_eq!(human.status.code(), Some(1), "{human:?}");
        assert!(
            String::from_utf8(human.stderr)
                .unwrap()
                .contains("connected runner")
        );
    }

    #[test]
    fn cloud_retry_and_resume_refuse_the_local_handover_option() {
        for (verb, options) in [
            (
                "retry",
                &["--from", "build", "--handover", "--execution-root", "root"][..],
            ),
            ("resume", &["--handover", "--execution-root", "root"]),
        ] {
            let (output, requests) = cloud_command(&[], verb, RUN_ID, options);
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert!(requests.is_empty());
            let message = String::from_utf8(output.stderr).unwrap();
            assert!(message.contains("--handover"), "{message}");
            assert!(
                !message.contains("useful workflow run handover"),
                "{message}"
            );
        }
    }

    #[test]
    fn named_steps_post_one_inherited_continuation_and_report_its_receipt() {
        let (output, requests) = resume(&["submitted"], &["build", "review"], true);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].starts_with(&format!(
                "POST /api/v1/organizations/acme/runs/{RUN_ID}/continuation-requests "
            )),
            "{}",
            requests[0]
        );
        assert!(!header_value(&requests[0], "idempotency-key").is_empty());
        assert_eq!(
            body(&requests[0]),
            serde_json::json!({"definition": "inherited", "fromSteps": ["build", "review"]})
        );
        let result = document(&output);
        assert_eq!(result["operation"], "continue");
        assert_eq!(result["outcome"], "accepted");
        assert_eq!(result["runId"], RUN_ID);
        assert_eq!(
            result["request"]["reexecutedSteps"],
            serde_json::json!(["build", "review"])
        );

        let (human, requests) = resume(&["submitted"], &["build", "review"], false);
        assert_eq!(human.status.code(), Some(0), "{human:?}");
        assert_eq!(requests.len(), 1);
        let text = String::from_utf8(human.stdout).unwrap();
        for receipt in [
            &result["request"]["requestId"],
            &result["request"]["attemptId"],
        ] {
            assert!(text.contains(receipt.as_str().unwrap()), "{text}");
        }
    }

    // `resume` of a Cloud run sends the continuation request with no step.
    #[test]
    fn resume_requests_a_continuation_naming_no_step_and_the_home_stays_empty() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) =
            resume_in(&["submitted"], &[], true, home.path().to_str().unwrap());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 1);
        assert_eq!(
            body(&requests[0]),
            serde_json::json!({"definition": "inherited", "fromSteps": []})
        );
        assert_eq!(document(&output)["outcome"], "accepted");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // Cloud answers each refusal under a problem type of its own with no
    // violation list; the CLI still names it by the code of the same name.
    #[test]
    fn an_admission_refusal_names_its_violation() {
        let reply = "conflict:continuation-step-required";
        let (output, requests) = resume(&[reply], &[], true);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        let result = document(&output);
        assert_eq!(result["outcome"], "error");
        assert_eq!(result["code"], "continuation_admission_invalid");
        assert_eq!(
            result["diagnostic"].as_array().unwrap().len(),
            1,
            "{result}"
        );
        assert_eq!(
            result["diagnostic"][0]["code"],
            "continuation_step_required"
        );

        let (human, _) = resume(&[reply], &[], false);
        assert_eq!(human.status.code(), Some(1), "{human:?}");
        assert!(
            String::from_utf8(human.stderr)
                .unwrap()
                .contains("continuation_step_required")
        );
    }

    #[test]
    fn a_path_run_retired_answer_is_reported_as_path_run_retired() {
        for (step, code) in [
            ("gone:path-run-retired", "path_run_retired"),
            ("gone:run-input-content-gone", "submission_failed"),
        ] {
            let (output, requests) = resume(&[step], &["build"], true);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(requests.len(), 1);
            let result = document(&output);
            assert_eq!(result["outcome"], "error");
            assert_eq!(result["code"], code);
            assert!(result["request"].is_null());
        }
    }

    #[test]
    fn a_lost_response_leaves_acceptance_unknown_under_one_key() {
        let (output, requests) = resume(&["lost", "lost"], &["build"], true);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert_eq!(requests.len(), 2);
        let key = header_value(&requests[0], "idempotency-key");
        assert_eq!(header_value(&requests[1], "idempotency-key"), key);
        let result = document(&output);
        assert_eq!(result["outcome"], "acceptance_unknown");
        assert_eq!(result["idempotencyKey"], key);
        assert!(result["request"].is_null());
    }

    #[test]
    fn a_malformed_step_is_a_usage_error_before_any_request() {
        let (output, requests) = resume(&[], &["Build"], true);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(requests.is_empty());
    }
}

// A continuation inherits the files of its established workspace.
#[test]
fn a_continuation_keeps_an_established_workspace() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  first:
    kind: cmd
    workspace: new
    command: {argv: [sh, -c, 'touch kept.txt']}
  second:
    kind: cmd
    workspace: read
    dependsOn: [first]
    command: {argv: [sh, -c, 'test "$PHASE" = continuation && test -f kept.txt']}
"#,
    );
    let directory = bundle.result("continue-workspace");
    let first = isolated_command(&bundle.args(&directory))
        .env("PHASE", "initial")
        .candidate_output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1), "{first:?}");
    assert!(directory.join("workspaces/first/kept.txt").is_file());
    let output = isolated_command(&continue_args(&directory, &["second"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded");
    assert!(
        !terminal["result"]["continuation"]
            .as_object()
            .unwrap()
            .contains_key("rebuiltWorkspaces")
    );
    assert!(
        terminal["result"]["continuation"]
            .get("revalidatedSteps")
            .is_none()
    );
}

#[test]
fn a_continuation_rebuilds_a_missing_established_workspace() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  first: {kind: cmd, workspace: new, command: {argv: [touch, kept.txt]}}
  second:
    kind: cmd
    workspace: write
    dependsOn: [first]
    command: {argv: [sh, -c, 'test "$PHASE" = continuation && test -f kept.txt']}
"#,
    );
    let run = bundle.result("rebuild-workspace");
    let initial = isolated_command(&bundle.args(&run))
        .env("PHASE", "initial")
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let file = run.join("workspaces/first/kept.txt");
    assert!(file.is_file());
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = isolated_command(&continue_args(&run, &["second"]))
        .env("PHASE", "continuation")
        .candidate_output()
        .unwrap();
    let terminal = completed(&retry);
    assert_eq!(terminal["outcome"], "succeeded");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(run.join("state.json")).unwrap()).unwrap();
    let attempt = &state["attempts"][1];
    let event = partition_event(&retry);
    let show = status_document(&run);
    for record in [
        &event["continuation"],
        &attempt["continuation"],
        &terminal["result"]["continuation"],
        &show["state"]["attempts"][1]["continuation"],
    ] {
        assert_eq!(record["rebuiltWorkspaces"], serde_json::json!(["first"]));
    }
    assert_eq!(
        attempt["continuation"]["reexecutedSteps"],
        serde_json::json!(["first", "second"])
    );
    assert_eq!(attempt["progress"]["steps"][0]["state"], "succeeded");
    assert_eq!(attempt["progress"]["steps"][1]["state"], "succeeded");
    assert!(file.is_file());
}

fn workspace_rebuild_bundle(rebuild: &str, settings: &str) -> RunBundle {
    RunBundle::new(&format!(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, FIXTURE]
inputs:
  optional: {{kind: text, optional: true}}
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, '{rebuild}']
        environmentPassthrough: [FIXTURE]
{settings}    command:
      argv: [sh, -ec, 'test ! -e junk.txt; printf "base\n" > base.txt; printf x >> "$FIXTURE/prepare-count"']
  lead:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command:
      argv: [sh, -ec, 'printf "lead\n" >> base.txt; cp base.txt "$FIXTURE/saved.txt"; printf x >> "$FIXTURE/lead-count"']
  check:
    kind: cmd
    workspace: write
    dependsOn: [lead]
    command: {{argv: [sh, -ec, 'test "$PHASE" = continuation; test "$(cat base.txt)" = "$(printf "base\nlead")"']}}
"#,
    ))
}

fn workspace_rebuild_attempt(
    bundle: &RunBundle,
    args: &[String],
    phase: &str,
) -> std::process::Output {
    isolated_command(args)
        .env("PHASE", phase)
        .env("FIXTURE", bundle.initial_cwd())
        .candidate_output()
        .unwrap()
}

fn failed_workspace_rebuild_run(bundle: &RunBundle) -> std::path::PathBuf {
    let run = bundle.result("workspace-rebuild");
    let initial = workspace_rebuild_attempt(bundle, &bundle.args(&run), "initial");
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    assert!(run.join("workspaces/prepare/base.txt").is_file());
    run
}

fn retry_workspace_rebuild(bundle: &RunBundle, run: &Path, step: &str) -> std::process::Output {
    workspace_rebuild_attempt(bundle, &continue_args(run, &[step]), "continuation")
}

fn assert_workspace_rebuild_counts(bundle: &RunBundle, count: &str) {
    for file in ["prepare-count", "lead-count"] {
        assert_eq!(
            fs::read_to_string(bundle.initial_cwd().join(file)).unwrap(),
            count
        );
    }
}

// SC-STEPWS-5
#[test]
fn a_local_retry_restores_workspace_and_inherits_its_writers() {
    let bundle = workspace_rebuild_bundle(r#"cp "$FIXTURE/saved.txt" base.txt"#, "");
    let run = failed_workspace_rebuild_run(&bundle);
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = retry_workspace_rebuild(&bundle, &run, "check");
    let terminal = completed(&retry);
    assert_eq!(terminal["outcome"], "succeeded");
    let event = partition_event(&retry);
    assert_eq!(event["attemptNumber"], 2);
    let state = read_json(&run.join("state.json"));
    let attempt = &state["attempts"][1];
    let show = status_document(&run);
    for record in [
        &event["continuation"],
        &attempt["continuation"],
        &terminal["result"]["continuation"],
        &show["state"]["attempts"][1]["continuation"],
    ] {
        assert_eq!(
            record["workspaceRebuilds"],
            serde_json::json!([{"step": "prepare", "outcome": "rebuilt"}])
        );
        assert!(record.get("rebuiltWorkspaces").is_none(), "{record}");
    }
    assert_eq!(attempt["progress"]["steps"][0]["state"], "inherited");
    assert_eq!(attempt["progress"]["steps"][1]["state"], "inherited");
    assert_eq!(attempt["progress"]["steps"][2]["state"], "succeeded");
    assert_workspace_rebuild_counts(&bundle, "x");
}

#[test]
fn a_workspace_point_names_each_completed_writer_execution() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  prepare:
    kind: cmd
    workspace: new
    command: {argv: [touch, prepared.txt]}
  draft:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test -f prepared.txt; printf draft > draft.txt']}
    outputs:
      text: {kind: text, from: path, path: draft.txt}
  look:
    kind: cmd
    workspace: read
    dependsOn: [draft]
    command: {argv: [test, -f, draft.txt]}
  check:
    kind: cmd
    workspace: write
    dependsOn: [look]
    command: {argv: [sh, -ec, 'test "$PHASE" = pass']}
finalizers:
  note:
    kind: cmd
    workspace: write
    inputs:
      text: {ref: outputs.draft.text}
    command: {argv: [sh, -ec, 'test -f prepared.txt; cat "$USEFUL_STEP_INPUTS/values/text" > note.txt']}
"#,
    );
    let run = bundle.result("workspace-points");
    let state_path = run.join("state.json");
    let initial = isolated_command(&bundle.args(&run))
        .env("PHASE", "fail")
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let state = read_json(&state_path);
    let attempt = &state["attempts"][0];
    let steps = &attempt["progress"]["steps"];
    let note = &attempt["finalization"]["finalizers"][0];
    assert_eq!(note["state"], "succeeded");
    let prepare_point = &steps[0]["point"];
    let draft_point = &steps[1]["point"];
    let note_point = &note["point"];
    for (id, point) in [
        ("prepare", prepare_point),
        ("draft", draft_point),
        ("note", note_point),
    ] {
        let point = point
            .as_str()
            .unwrap_or_else(|| panic!("{id} has no workspace point"));
        assert_eq!(point.len(), 64, "{id}: {point}");
        assert!(
            point
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{id}: {point}"
        );
    }
    assert_ne!(prepare_point, draft_point);
    assert_ne!(prepare_point, note_point);
    assert_ne!(draft_point, note_point);
    assert_eq!(steps[2]["state"], "succeeded");
    assert!(steps[2].get("point").is_none());
    assert_eq!(steps[3]["state"], "failed");
    assert!(steps[3].get("point").is_none());

    let retry = isolated_command(&continue_args(&run, &["check"]))
        .env("PHASE", "fail")
        .candidate_output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(1), "{retry:?}");
    let second = read_json(&state_path);
    let steps = &second["attempts"][1]["progress"]["steps"];
    assert_eq!(steps[0]["state"], "inherited");
    assert_eq!(&steps[0]["point"], prepare_point);
    assert_eq!(steps[1]["state"], "inherited");
    assert_eq!(&steps[1]["point"], draft_point);
    assert_eq!(steps[3]["state"], "failed");

    let retry = isolated_command(&continue_args(&run, &["draft"]))
        .env("PHASE", "pass")
        .candidate_output()
        .unwrap();
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    let third = read_json(&state_path);
    let steps = &third["attempts"][2]["progress"]["steps"];
    assert_eq!(steps[0]["state"], "inherited");
    assert_eq!(&steps[0]["point"], prepare_point);
    assert_eq!(steps[1]["state"], "succeeded");
    let new_draft_point = steps[1]["point"].as_str().unwrap();
    assert_ne!(Some(new_draft_point), prepare_point.as_str());
    assert_ne!(Some(new_draft_point), draft_point.as_str());

    let show = status_document(&run);
    assert_eq!(
        show["state"]["attempts"][2]["progress"]["steps"][1]["point"],
        new_draft_point
    );
    assert_eq!(
        &show["state"]["attempts"][0]["finalization"]["finalizers"][0]["point"],
        note_point
    );
}

#[test]
fn workspace_checkpoint_serializes_sibling_writers() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [FIXTURE]
steps:
  prepare:
    kind: cmd
    workspace: {type: new, checkpoint: {argv: [touch, saved.txt]}}
    command: {argv: [touch, prepared.txt]}
  zeta:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'echo zeta-start >> "$FIXTURE/writers"; touch zeta.txt; echo zeta-end >> "$FIXTURE/writers"']}
  alpha:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command:
      argv:
        - sh
        - -ec
        - |
          echo alpha-start >> "$FIXTURE/writers"
          touch "$FIXTURE/alpha-ready"
          while [ ! -e "$FIXTURE/release-alpha" ]; do sleep 0.1; done
          touch alpha.txt
          echo alpha-end >> "$FIXTURE/writers"
  zzLook:
    kind: cmd
    workspace: read
    dependsOn: [prepare]
    command: {argv: [test, -f, prepared.txt]}
"#,
    );
    let run = bundle.result("serial-workspace-writers");
    let fixture = bundle.initial_cwd();
    let mut live = LiveRun {
        process: isolated_command(&super::workflow_scheduling::create_args(&bundle, &run, 2))
            .env("FIXTURE", fixture)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: fixture.join("release-alpha"),
    };
    super::workflow_scheduling::wait_for_file(&fixture.join("alpha-ready"));
    let state = read_json(&run.join("state.json"));
    let steps = state["attempts"][0]["progress"]["steps"]
        .as_array()
        .unwrap();
    let zeta = steps.iter().find(|step| step["id"] == "zeta").unwrap();

    fs::write(&live.release, "").unwrap();
    assert_eq!(completed(&live.output())["outcome"], "succeeded");
    assert_eq!(zeta["state"], "pending");
    assert_eq!(
        fs::read_to_string(fixture.join("writers")).unwrap(),
        "alpha-start\nalpha-end\nzeta-start\nzeta-end\n",
    );
}

#[test]
fn a_failed_workspace_checkpoint_keeps_the_writer_failed_and_blocks_its_dependants() {
    for (classified, recovers) in [(false, false), (true, false), (true, true)] {
        let codes = if classified {
            "        infrastructureExitCodes: [1]\n"
        } else {
            ""
        };
        let gate = if recovers {
            r#"test "$(cat "$FIXTURE/calls")" = xx;"#
        } else {
            ""
        };
        let retries = if recovers { 2 } else { 1 };
        let bundle = RunBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [FIXTURE]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      checkpoint:
        argv: [sh, -ec, 'test ! -f draft.txt']
{codes}    command: {{argv: [touch, prepared.txt]}}
  draft:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    recovery: {{retries: {retries}}}
    command: {{argv: [sh, -ec, 'printf x >> "$FIXTURE/calls"; {gate} echo draft > draft.txt']}}
    outputs:
      draft: {{kind: text, from: path, path: draft.txt}}
  check:
    kind: cmd
    workspace: read
    dependsOn: [draft]
    command: {{argv: [touch, checked.txt]}}
"#,
        ));
        let run = bundle.result("failed-workspace-checkpoint");
        let mut args = bundle.args(&run);
        args.push("--json".to_owned());
        let output = workspace_rebuild_attempt(&bundle, &args, "initial");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"));
        assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
        let draft = &terminal["result"]["steps"][1];
        assert_eq!(draft["id"], "draft");
        assert_eq!(draft["state"], "failed");
        assert_eq!(draft["detail"]["phase"], "checkpoint");
        assert_eq!(draft["detail"]["code"], "workspace_checkpoint_failed");
        assert_eq!(draft["detail"]["exitCode"], 1);
        assert_eq!(
            draft["failureClass"].as_str(),
            classified.then_some("infrastructure"),
        );
        if recovers {
            assert_eq!(draft["recovery"]["rounds"].as_array().unwrap().len(), 1);
            assert_eq!(
                draft["recovery"]["termination"],
                serde_json::json!({"kind": "checkpoint_failed", "executionNumber": 2}),
            );
        } else {
            assert!(draft.get("recovery").is_none(), "{draft}");
        }
        let state = status_document(&run);
        let progress = &state["state"]["attempts"][0]["progress"]["steps"][1];
        assert_eq!(progress["id"], "draft");
        assert!(progress.get("point").is_none(), "{progress}");
        assert_eq!(
            fs::read(bundle.initial_cwd().join("calls")).unwrap(),
            if recovers { "xx" } else { "x" }.as_bytes(),
        );
        assert!(!run.join("workspaces/prepare/checked.txt").exists());
    }
}

#[test]
fn a_workspace_checkpoint_that_cannot_start_keeps_the_launch_diagnostic() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      checkpoint:
        argv: [missing-workspace-checkpoint-fixture-program]
    command: {argv: [touch, prepared.txt]}
"#,
    );
    let run = bundle.result("workspace-checkpoint-launch-failed");
    let mut args = bundle.args(&run);
    args.push("--json".to_owned());
    let output = isolated_command(&args).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    let prepare = &terminal["result"]["steps"][0];
    assert_eq!(prepare["state"], "failed");
    assert_eq!(prepare["detail"]["phase"], "checkpoint");
    assert_eq!(prepare["detail"]["code"], "workspace_checkpoint_failed");
    assert!(prepare["detail"].get("exitCode").is_none());
    assert_eq!(
        prepare["diagnostic"]["launchFailure"],
        "executable_not_found"
    );
    assert!(run.join("workspaces/prepare/prepared.txt").is_file());
}

#[test]
fn a_workspace_checkpoint_leaves_a_command_step_its_own_output() {
    use base64::Engine as _;

    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      checkpoint:
        argv: [sh, -ec, 'echo saved; test ! -f draft.txt']
    command: {argv: [sh, -ec, 'echo prepared']}
  draft:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'echo drafted; touch draft.txt']}
"#,
    );
    let run = bundle.result("workspace-checkpoint-output");
    let mut args = bundle.args(&run);
    args.push("--json".to_owned());
    let output = isolated_command(&args).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let stdout = |step: usize| {
        let step = &terminal["result"]["steps"][step];
        base64::engine::general_purpose::STANDARD
            .decode(step["commandOutput"]["stdout"]["data"].as_str().unwrap())
            .unwrap()
    };
    // `prepare` succeeded, so its result holds its own command's output. `draft` failed at
    // its checkpoint, so its result holds the output of the command that failed.
    assert_eq!(stdout(0), b"prepared\n");
    assert_eq!(
        terminal["result"]["steps"][1]["detail"]["phase"],
        "checkpoint"
    );
    assert_eq!(stdout(1), b"saved\n");
}

#[test]
fn a_writing_finalizers_workspace_checkpoint_can_select_the_infrastructure_outcome() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
outcomes: [ok, failed, host_failed]
outcome:
  from: outputs.prepare.verdict
  onFailure: failed
  onInfrastructure: host_failed
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      checkpoint:
        argv: [sh, -ec, 'if test -f final.txt; then exit 71; fi']
        infrastructureExitCodes: [71]
    command: {argv: [sh, -ec, 'printf ok > verdict.txt']}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
finalizers:
  finish:
    kind: cmd
    workspace: write
    inputs: {verdict: {ref: outputs.prepare.verdict}}
    command: {argv: [touch, final.txt]}
"#,
    );
    let output = isolated_command(&[])
        .args(["workflow", "run", "create", "--path"])
        .arg(bundle.source_root())
        .arg("--execution-root")
        .arg(bundle.execution_root())
        .arg("--json")
        .env(
            "USEFUL_HOME",
            bundle.execution_root().with_file_name("home"),
        )
        .candidate_output()
        .unwrap();
    let terminal: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"));
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    assert_eq!(terminal["outcome"], "failed", "{terminal}");
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "finish");
    let finish = &terminal["result"]["finalization"]["finalizers"][0];
    assert_eq!(finish["state"], "failed", "{finish}");
    assert_eq!(finish["detail"]["code"], "workspace_checkpoint_failed");
    assert_eq!(finish["detail"]["exitCode"], 71);
    assert_eq!(finish["failureClass"], "infrastructure");
    let run = Path::new(terminal["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(run)["outcome"], "host_failed");
    let state = status_document(run);
    let finish = &state["state"]["attempts"][0]["finalization"]["finalizers"][0];
    assert_eq!(finish["failureClass"], "infrastructure", "{finish}");
    assert!(finish.get("point").is_none(), "{finish}");
}

#[test]
fn a_revalidated_workspace_creator_keeps_its_point() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  seed:
    kind: cmd
    command: {argv: [sh, -ec, 'printf seed > seed.txt']}
    outputs:
      text: {kind: text, from: path, path: seed.txt}
  make:
    kind: cmd
    workspace: new
    inputs:
      text: {ref: outputs.seed.text}
    command: {argv: [sh, -ec, 'cp "$USEFUL_STEP_INPUTS/values/text" made.txt']}
  gate:
    kind: cmd
    workspace: none
    dependsOn: [make]
    command: {argv: ["false"]}
"#,
    );
    let run = bundle.result("revalidated-point");
    let initial = isolated_command(&bundle.args(&run))
        .candidate_output()
        .unwrap();
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    let retry = isolated_command(&continue_args(&run, &["seed"]))
        .candidate_output()
        .unwrap();
    assert_eq!(retry.status.code(), Some(1), "{retry:?}");

    let state = read_json(&run.join("state.json"));
    let made = &state["attempts"][0]["progress"]["steps"][1];
    let kept = &state["attempts"][1]["progress"]["steps"][1];
    assert_eq!(
        state["attempts"][1]["continuation"]["revalidatedSteps"],
        serde_json::json!(["make"])
    );
    assert_eq!(kept["state"], "inherited");
    assert!(made["point"].is_string(), "{made}");
    assert_eq!(kept["point"], made["point"]);
}

// SC-CONTINUE-26
#[test]
fn a_local_retry_replays_writers_after_a_workspace_rebuild_fails() {
    let bundle = workspace_rebuild_bundle("touch junk.txt; exit 1", "");
    let run = failed_workspace_rebuild_run(&bundle);
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = retry_workspace_rebuild(&bundle, &run, "check");
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    let event = partition_event(&retry);
    assert_eq!(event["attemptNumber"], 2);
    let continuation = &event["continuation"];
    assert_eq!(
        continuation["rebuiltWorkspaces"],
        serde_json::json!(["prepare"])
    );
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([{
            "step": "prepare", "outcome": "replayed", "failure": {"code": "command_exit", "exitCode": 1}
        }])
    );
    let state = read_json(&run.join("state.json"));
    let steps = state["attempts"][1]["progress"]["steps"]
        .as_array()
        .unwrap();
    assert_eq!(steps.len(), 3);
    assert!(
        steps.iter().all(|step| step["state"] == "succeeded"),
        "{steps:?}"
    );
    assert_workspace_rebuild_counts(&bundle, "xx");
}

#[test]
fn a_local_retry_refuses_a_workspace_rebuild_host_failure_before_an_attempt() {
    let bundle = workspace_rebuild_bundle(
        "touch junk.txt; exit 75",
        "        infrastructureExitCodes: [75]\n",
    );
    let run = failed_workspace_rebuild_run(&bundle);
    fs::remove_dir_all(run.join("workspaces")).unwrap();
    let before = file_tree(&run);

    let retry = retry_workspace_rebuild(&bundle, &run, "check");
    assert_eq!(retry.status.code(), Some(1), "{retry:?}");
    let rejection: serde_json::Value = serde_json::from_slice(&retry.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&rejection), "{rejection}");
    assert_eq!(rejection["outcome"], "rejected");
    assert_eq!(rejection["phase"], "continuation");
    assert_eq!(
        rejection["diagnostics"][0]["code"],
        "continuation_workspace_rebuild_host_failed"
    );
    assert_eq!(file_tree(&run), before);
    assert!(!run.join("workspaces").exists());
}

#[test]
fn a_local_retry_does_not_rebuild_a_workspace_still_in_place() {
    let bundle = workspace_rebuild_bundle(r#"touch "$FIXTURE/rebuild-ran""#, "");
    let run = failed_workspace_rebuild_run(&bundle);

    let retry = retry_workspace_rebuild(&bundle, &run, "check");
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    assert!(!bundle.initial_cwd().join("rebuild-ran").exists());
    assert!(
        partition_event(&retry)["continuation"]
            .get("workspaceRebuilds")
            .is_none()
    );
}

#[test]
fn a_local_retry_does_not_rebuild_a_workspace_no_selected_step_uses() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, FIXTURE]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'touch "$FIXTURE/rebuild-ran"']
        environmentPassthrough: [FIXTURE]
    command: {argv: [touch, base.txt]}
  notify:
    kind: cmd
    workspace: none
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation']}
"#,
    );
    let run = failed_workspace_rebuild_run(&bundle);
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = retry_workspace_rebuild(&bundle, &run, "notify");
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    assert!(!bundle.initial_cwd().join("rebuild-ran").exists());
    assert!(
        partition_event(&retry)["continuation"]
            .get("workspaceRebuilds")
            .is_none()
    );
}

#[test]
fn a_workspace_rebuild_reads_an_omitted_optional_input_as_its_empty_value() {
    let bundle = workspace_rebuild_bundle(
        r#"test -f "$USEFUL_STEP_INPUTS/values/bound"; test ! -s "$USEFUL_STEP_INPUTS/values/bound"; cp "$FIXTURE/saved.txt" base.txt"#,
        "        inputs: {bound: {ref: inputs.optional}}\n",
    );
    let run = failed_workspace_rebuild_run(&bundle);
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = retry_workspace_rebuild(&bundle, &run, "check");
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    assert_eq!(
        partition_event(&retry)["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"step": "prepare", "outcome": "rebuilt"}])
    );
}

#[test]
fn a_local_retry_replays_writers_when_a_workspace_rebuild_input_is_missing() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, FIXTURE]
steps:
  gate:
    kind: cmd
    command: {argv: [sh, -c, 'printf no > flag.txt']}
    outputs:
      flag: {kind: text, from: path, path: flag.txt}
  probe:
    kind: cmd
    condition:
      equals:
        - ref: outputs.gate.flag
        - value: "yes"
    command: {argv: [sh, -c, 'printf made > made.txt']}
    outputs:
      made: {kind: text, from: path, path: made.txt}
  prepare:
    kind: cmd
    dependsOn: [probe]
    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'touch "$FIXTURE/rebuild-ran"']
        inputs: {bound: {ref: outputs.probe.made}}
        environmentPassthrough: [FIXTURE]
    command: {argv: [touch, base.txt]}
  check:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation; test -e base.txt']}
"#,
    );
    let run = failed_workspace_rebuild_run(&bundle);
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = retry_workspace_rebuild(&bundle, &run, "check");
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    assert_eq!(
        partition_event(&retry)["continuation"]["workspaceRebuilds"],
        serde_json::json!([{
            "step": "prepare", "outcome": "replayed", "failure": {"code": "input_source_unavailable", "input": "bound"}
        }])
    );
    assert!(!bundle.initial_cwd().join("rebuild-ran").exists());
}

#[test]
fn a_failed_workspace_rebuild_replays_the_workspaces_built_on_its_creator() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, FIXTURE]
steps:
  source:
    kind: cmd
    workspace:
      type: new
      rebuild: {argv: [sh, -ec, 'exit 1']}
    command: {argv: [sh, -ec, 'touch source.txt; printf x >> "$FIXTURE/source-count"']}
  build:
    kind: cmd
    dependsOn: [source]
    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'touch "$FIXTURE/build-rebuild-ran" built.txt']
        environmentPassthrough: [FIXTURE]
    command: {argv: [sh, -ec, 'touch built.txt; printf x >> "$FIXTURE/build-count"']}
  lint:
    kind: cmd
    workspace: write
    dependsOn: [source]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation; test -e source.txt']}
  package:
    kind: cmd
    workspace: write
    dependsOn: [build]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation; test -e built.txt']}
"#,
    );
    let run = bundle.result("workspace-rebuild-chain");
    let initial = workspace_rebuild_attempt(&bundle, &bundle.args(&run), "initial");
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    fs::remove_dir_all(run.join("workspaces")).unwrap();

    let retry = workspace_rebuild_attempt(
        &bundle,
        &continue_args(&run, &["lint", "package"]),
        "continuation",
    );
    assert_eq!(completed(&retry)["outcome"], "succeeded", "{retry:?}");
    // `build` depends on `source`, which is replayed, so its own rebuild is never tried.
    assert_eq!(
        partition_event(&retry)["continuation"]["workspaceRebuilds"],
        serde_json::json!([{
            "step": "source", "outcome": "replayed", "failure": {"code": "command_exit", "exitCode": 1}
        }])
    );
    assert!(!bundle.initial_cwd().join("build-rebuild-ran").exists());
    for file in ["source-count", "build-count"] {
        assert_eq!(
            fs::read_to_string(bundle.initial_cwd().join(file)).unwrap(),
            "xx"
        );
    }
}

// SC-CONTINUE-17
#[test]
fn a_revalidated_step_runs_again_only_when_its_input_changes() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, LOG, INPUT_PATH]
steps:
  plan:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'cp "$INPUT_PATH" planned.txt']}
    outputs:
      value: {kind: text, from: path, path: planned.txt}
  notify:
    kind: cmd
    workspace: none
    inputs:
      value: {ref: outputs.plan.value}
    command: {argv: [sh, -c, 'cat "$USEFUL_STEP_INPUTS/values/value" >> "$LOG"']}
  finish:
    kind: cmd
    workspace: none
    dependsOn: [notify]
    command: {argv: [sh, -c, 'test "$PHASE" = pass']}
"#,
    );
    let run = bundle.result("revalidate");
    let log = bundle.result("notifications");
    let input = bundle.result("input.txt");
    fs::write(&input, "one\n").unwrap();
    let execute = |args: Vec<String>, phase: &str| {
        isolated_command(&args)
            .env("PHASE", phase)
            .env("LOG", &log)
            .env("INPUT_PATH", &input)
            .candidate_output()
            .unwrap()
    };
    let initial = execute(bundle.args(&run), "initial");
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");
    assert_eq!(fs::read_to_string(&log).unwrap(), "one\n");

    let retry = execute(continue_args(&run, &["plan"]), "initial");
    assert_eq!(retry.status.code(), Some(1), "{retry:?}");
    let show = status_document(&run);
    let attempt = &show["state"]["attempts"][1];
    assert_eq!(attempt["progress"]["steps"][1]["state"], "inherited");
    assert_eq!(attempt["progress"]["steps"][2]["state"], "failed");
    assert_eq!(
        attempt["continuation"]["revalidatedSteps"],
        serde_json::json!(["notify"])
    );
    assert_eq!(
        attempt["continuation"]["reexecutedSteps"],
        serde_json::json!(["plan", "finish"])
    );
    assert_eq!(fs::read_to_string(&log).unwrap(), "one\n");

    fs::write(&input, "two\n").unwrap();
    let retry = execute(continue_args(&run, &["plan"]), "pass");
    assert_eq!(completed(&retry)["outcome"], "succeeded");
    let show = status_document(&run);
    let attempts = show["state"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 3);
    assert_eq!(attempts[2]["progress"]["steps"][1]["state"], "succeeded");
    assert_eq!(fs::read_to_string(log).unwrap(), "one\ntwo\n");
}

#[test]
fn a_kept_steps_attempt_stays_readable_and_continuable() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  base:
    kind: cmd
    command: {argv: [sh, -c, 'printf base > base.txt']}
    outputs:
      value: {kind: text, from: path, path: base.txt}
  plan:
    kind: cmd
    workspace: new
    command: {argv: [sh, -c, 'printf plan > plan.txt']}
    outputs:
      value: {kind: text, from: path, path: plan.txt}
  notify:
    kind: cmd
    workspace: none
    inputs:
      base: {ref: outputs.base.value}
      plan: {ref: outputs.plan.value}
    command: {argv: [sh, -c, 'printf sent > receipt.txt']}
    outputs:
      receipt: {kind: text, from: path, path: receipt.txt}
  finish:
    kind: cmd
    workspace: none
    dependsOn: [notify]
    command: {argv: [sh, -c, 'test "$PHASE" = pass']}
"#,
    );
    let run = bundle.result("kept");
    let execute = |args: Vec<String>, phase: &str| {
        isolated_command(&args)
            .env("PHASE", phase)
            .candidate_output()
            .unwrap()
    };
    let initial = execute(bundle.args(&run), "initial");
    assert_eq!(initial.status.code(), Some(1), "{initial:?}");

    // `notify` is kept, first from its own success and then from the kept result. It holds
    // an output no step that runs reads, and it alone reads the inherited `base`.
    for attempt in [1, 2] {
        let retry = execute(continue_args(&run, &["plan"]), "initial");
        assert_eq!(retry.status.code(), Some(1), "{retry:?}");
        let show = status_document(&run);
        let steps = &show["state"]["attempts"][attempt]["progress"]["steps"];
        assert_eq!(steps[2]["state"], "inherited", "{steps}");
        assert_run_view_accepts(&run);
    }

    let retry = execute(continue_args(&run, &["finish"]), "pass");
    assert_eq!(completed(&retry)["outcome"], "succeeded", "{retry:?}");
    assert_run_view_accepts(&run);
}
