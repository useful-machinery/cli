use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use tempfile::TempDir;

use super::grant::Git;
use super::{CREDENTIALS_FILE_VARIABLE, run, run_with_env, run_with_env_from};

const WORKFLOW_PATH: &str = "workflows/complete.yaml";
const WORKFLOW_SENTINEL: &str = "unique-workflow-static-content-sentinel";
const SYSTEM_SENTINEL: &str = "unique-system-prompt-content-sentinel";
const MESSAGE_SENTINEL: &str = "unique-message-content-sentinel";
const ATTACHMENT_SENTINEL: &str = "unique-attachment-content-sentinel";
const SCHEMA_SENTINEL: &str = "unique-result-schema-content-sentinel";

struct WorkflowBundle {
    _temporary: TempDir,
    root: PathBuf,
    marker: PathBuf,
}

impl WorkflowBundle {
    fn valid() -> Self {
        let temporary = tempfile::tempdir().expect("temporary workflow directory should exist");
        let root = temporary.path().join("source");
        for directory in ["workflows", "prompts", "attachments", "schemas", "scripts"] {
            fs::create_dir_all(root.join(directory)).expect("workflow directory should exist");
        }
        let marker = temporary.path().join("executed");
        let command = root.join("scripts/should-not-run");
        fs::write(
            &command,
            format!("#!/bin/sh\nprintf invoked > '{}'\n", marker.display()),
        )
        .expect("command sentinel should be written");
        let mut permissions = fs::metadata(&command)
            .expect("command sentinel metadata should be available")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&command, permissions).expect("command sentinel should be executable");

        let workflow = format!(
            r#"schemaVersion: 1
description: {WORKFLOW_SENTINEL}
inputs:
  request:
    kind: text
agentProfiles:
  coding:
    harness:
      kind: pi
      config:
        model: openai/gpt-5
        thinking: high
steps:
  prepare:
    kind: cmd
    command:
      argv: ["{}"]
    outputs:
      artifact:
        kind: file
        from: path
        path: artifact.txt
        mediaType: text/plain
  agent:
    kind: agent
    agent:
      profile: coding
      systemPrompt: ../prompts/system.md
      message:
        text:
          - file: ../prompts/message.md
          - ref: inputs.request
        attachments:
          - file: ../attachments/data.txt
          - ref: outputs.prepare.artifact
    outputs:
      result:
        kind: json
        from: agent_result
        schema: ../schemas/result.schema.json
  consume:
    kind: cmd
    inputs:
      result:
        ref: outputs.agent.result
    command:
      argv: ["true"]
exports:
  result:
    ref: outputs.agent.result
"#,
            command.display()
        );
        fs::write(root.join(WORKFLOW_PATH), workflow).expect("workflow should be written");
        fs::write(root.join("prompts/system.md"), SYSTEM_SENTINEL)
            .expect("system prompt should be written");
        fs::write(root.join("prompts/message.md"), MESSAGE_SENTINEL)
            .expect("message should be written");
        fs::write(root.join("attachments/data.txt"), ATTACHMENT_SENTINEL)
            .expect("attachment should be written");
        fs::write(
            root.join("schemas/result.schema.json"),
            format!(
                r#"{{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","description":"{SCHEMA_SENTINEL}"}}"#
            ),
        )
        .expect("result schema should be written");

        Self {
            _temporary: temporary,
            root,
            marker,
        }
    }

    fn workflow_path(&self) -> PathBuf {
        self.root.join(WORKFLOW_PATH)
    }

    fn replace_workflow(&self, workflow: &str) {
        fs::write(self.workflow_path(), workflow).expect("workflow should be replaced");
    }

    fn root_argument(&self) -> &str {
        self.root
            .to_str()
            .expect("temporary source root should be UTF-8")
    }
}

fn validate(bundle: &WorkflowBundle, json: bool) -> std::process::Output {
    validate_with_arguments(bundle, json, &[])
}

fn validate_with_arguments(
    bundle: &WorkflowBundle,
    json: bool,
    arguments: &[&str],
) -> std::process::Output {
    let listener = TcpListener::bind("127.0.0.1:0").expect("network sentinel should bind");
    listener
        .set_nonblocking(true)
        .expect("network sentinel should be nonblocking");
    let api_url = format!("http://{}/api", listener.local_addr().unwrap());
    let workflow_file = bundle.workflow_path();
    let workflow_file = workflow_file
        .to_str()
        .expect("temporary workflow path should be UTF-8");
    let mut args = vec![
        "workflow",
        "validate",
        "--source-root",
        bundle.root_argument(),
        workflow_file,
    ];
    if json {
        args.push("--json");
    }
    args.extend_from_slice(arguments);
    let output = run_with_env(
        &args,
        &[
            (
                CREDENTIALS_FILE_VARIABLE,
                "/dev/null/workflow-validation-credentials.json",
            ),
            ("USEFUL_API_URL", &api_url),
            (
                "USEFUL_AUTH_ISSUER",
                "http://auth.workflow-validation.invalid/",
            ),
            (
                "USEFUL_AUTH_AUDIENCE",
                "https://api.workflow-validation.invalid",
            ),
            ("USEFUL_AUTH_CLIENT_ID", "workflow-validation-client"),
        ],
    );

    assert!(
        !bundle.marker.exists(),
        "validation must not execute a step"
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "validation must not open a network connection"
    );
    output
}

#[test]
fn checked_in_workflow_examples_remain_valid() {
    let root = crate::fixture_root().join("examples/workflows");
    for relative_path in ["README.md", "attachments/aurora-brief.txt"] {
        assert!(
            root.join(relative_path).is_file(),
            "workflow example asset should exist: {relative_path}"
        );
    }

    let mut workflows = fs::read_dir(&root)
        .expect("workflow examples directory should be readable")
        .map(|entry| {
            entry
                .expect("workflow example entry should be readable")
                .path()
        })
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "yaml")
        })
        .collect::<Vec<_>>();
    workflows.sort();
    assert!(
        !workflows.is_empty(),
        "workflow examples should not be empty"
    );

    let source_root = root
        .to_str()
        .expect("workflow examples path should be UTF-8");
    for workflow in workflows {
        let workflow_path = workflow
            .to_str()
            .expect("workflow example path should be UTF-8");
        let output = run(&[
            "workflow",
            "validate",
            "--source-root",
            source_root,
            workflow_path,
            "--json",
        ]);
        assert!(
            output.status.success(),
            "workflow example should validate: {}\nstdout: {}\nstderr: {}",
            workflow.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .expect("workflow example validation output should be JSON");
        assert_eq!(
            report["outcome"],
            "valid",
            "workflow: {}",
            workflow.display()
        );
    }
}

fn assert_static_contents_absent(output: &std::process::Output) {
    for sentinel in [
        WORKFLOW_SENTINEL,
        SYSTEM_SENTINEL,
        MESSAGE_SENTINEL,
        ATTACHMENT_SENTINEL,
        SCHEMA_SENTINEL,
    ] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(sentinel));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(sentinel));
    }
}

#[test]
fn valid_bundle_reports_provenance_without_executing_or_exposing_static_sources() {
    let bundle = WorkflowBundle::valid();

    let human = validate(&bundle, false);
    assert!(human.status.success());
    assert!(!human.stdout.is_empty());
    assert!(human.stderr.is_empty());
    assert_static_contents_absent(&human);

    let json = validate(&bundle, true);
    assert!(json.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("validation output should be JSON");
    assert_eq!(report["schemaVersion"], 1);
    assert_eq!(report["command"], "useful workflow validate");
    assert_eq!(report["outcome"], "valid");
    assert_eq!(report["workflow"]["path"], WORKFLOW_PATH);
    assert_eq!(report["digest"]["algorithm"], "sha256");
    let digest = report["digest"]["value"]
        .as_str()
        .expect("digest should be a string");
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_eq!(report["stepCount"], 3);
    assert_eq!(report["finalizerCount"], 0);
    assert_eq!(
        report["requiredInputs"],
        serde_json::json!({"request": "text"})
    );
    assert!(report.get("diagnostics").is_none());
    assert!(json.stdout.ends_with(b"\n"));
    assert!(json.stderr.is_empty());
    assert_static_contents_absent(&json);
}

#[test]
fn valid_finalizers_are_resolved_without_execution() {
    let bundle = WorkflowBundle::valid();
    let source = fs::read_to_string(bundle.workflow_path()).expect("workflow should be readable");
    bundle.replace_workflow(&source.replace(
        "exports:\n",
        "finalizers:\n  cleanup:\n    kind: cmd\n    inputs:\n      result: { ref: outputs.agent.result }\n      context: { ref: finalization.context }\n    command:\n      argv: [\"true\"]\nexports:\n",
    ));

    let human = validate(&bundle, false);
    assert!(human.status.success());
    assert!(!human.stdout.is_empty());

    let json = validate(&bundle, true);
    assert!(json.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("validation output should be JSON");
    assert_eq!(report["stepCount"], 3);
    assert_eq!(report["finalizerCount"], 1);
}

#[test]
fn finalizer_diagnostics_preserve_the_node_role() {
    let bundle = WorkflowBundle::valid();
    let workflow = |profile: &str, system_prompt: &str| {
        format!(
            "schemaVersion: 1\nagentProfiles:\n  coding:\n    harness:\n      kind: pi\n      config: {{ model: openai/gpt-5, thinking: high }}\nsteps:\n  work:\n    kind: cmd\n    command: {{ argv: [\"true\"] }}\nfinalizers:\n  report:\n    kind: agent\n    agent:\n      profile: {profile}\n      systemPrompt: {system_prompt}\n      message:\n        text: [{{ file: ../prompts/message.md }}]\n"
        )
    };

    let actual_roles = [
        (
            workflow("missing", "../prompts/system.md"),
            "unknown_agent_profile",
        ),
        (
            workflow("coding", "../prompts/missing-finalizer-system.md"),
            "source_unavailable",
        ),
    ]
    .map(|(source, expected_code)| {
        bundle.replace_workflow(&source);
        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], expected_code);
        (
            diagnostic["location"]["finalizer"]
                .as_str()
                .map(str::to_owned),
            diagnostic["location"]["step"].as_str().map(str::to_owned),
        )
    });

    assert_eq!(
        actual_roles,
        [
            (Some("report".to_owned()), None),
            (Some("report".to_owned()), None)
        ]
    );
}

#[test]
fn outcome_diagnostics_name_the_outcome_location() {
    let bundle = WorkflowBundle::valid();
    let workflow = |from: &str, on_failure: &str| {
        format!(
            "schemaVersion: 1\noutcomes: [planned, failed]\noutcome: {{ from: {from}, onFailure: {on_failure} }}\nsteps:\n  decide:\n    kind: cmd\n    command: {{ argv: [\"true\"] }}\n    outputs:\n      verdict: {{ kind: text, from: path, path: verdict.txt }}\n  advise:\n    kind: cmd\n    failurePolicy: advisory\n    command: {{ argv: [\"true\"] }}\n    outputs:\n      verdict: {{ kind: text, from: path, path: advice.txt }}\n"
        )
    };

    for (source, expected_code) in [
        (
            workflow("outputs.decide.verdict", "shipped"),
            "invalid_outcome_declaration",
        ),
        (
            workflow("outputs.advise.verdict", "failed"),
            "invalid_outcome_source",
        ),
    ] {
        bundle.replace_workflow(&source);
        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0]["code"], expected_code);
        assert_eq!(diagnostics[0]["location"]["kind"], "outcome");
    }

    bundle.replace_workflow(&workflow("outputs.decide.verdict", "failed"));
    assert!(validate(&bundle, true).status.success());
}

#[test]
fn edge_diagnostics_name_the_step_and_the_outcome() {
    let bundle = WorkflowBundle::valid();
    fs::write(
        bundle.root.join("design.yaml"),
        "schemaVersion: 1\noutcomes: [planned, blocked, failed]\noutcome: { from: outputs.decide.verdict, onFailure: failed }\nsteps:\n  decide:\n    kind: cmd\n    command: { argv: [\"true\"] }\n    outputs:\n      verdict: { kind: text, from: path, path: verdict.txt }\n",
    )
    .expect("child workflow should be written");
    bundle.replace_workflow(
        "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned: exit.landed\n      failed: exit.failed\n",
    );

    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "edge_outcome_missing");
    let location = &diagnostics[0]["location"];
    assert_eq!(location["kind"], "step_edge");
    assert_eq!(location["step"], "design");
    assert_eq!(location["outcome"], "blocked");

    bundle.replace_workflow(
        "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned:\n        wait: approval\n        then: exit.landed\n      blocked: exit.failed\n      failed: exit.failed\n",
    );
    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "wait_hand_back_required");
    let location = &diagnostics[0]["location"];
    assert_eq!(location["kind"], "step_edge");
    assert_eq!(location["step"], "design");
    assert_eq!(location["outcome"], "planned");
}

// A child may carry a `requires` override without `tools`, whatever its parent declares,
// and still no `requires` holding `tools`.
#[test]
fn a_child_may_carry_a_requires_override_without_tools() {
    const CHILD: &str =
        "schemaVersion: 1\nsteps:\n  decide:\n    kind: cmd\n    command: { argv: [\"true\"] }\n";
    const PARENT: &str = "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      succeeded: exit.landed\n      failed: exit.failed\n";
    let bundle = WorkflowBundle::valid();
    let write_child = |requires: &str| {
        fs::write(
            bundle.root.join("design.yaml"),
            format!("{CHILD}requires:\n{requires}"),
        )
        .expect("child workflow should be written");
    };

    write_child("  integrations: {linear: {as: org}}\n");
    for parent in [
        PARENT.to_owned(),
        format!("{PARENT}requires:\n  integrations: {{github: {{}}}}\n"),
    ] {
        bundle.replace_workflow(&parent);
        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
    }

    write_child("  tools: [git]\n");
    bundle.replace_workflow(PARENT);
    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(diagnostics[0]["code"], "child_workflow_root_blocks");
    let location = &diagnostics[0]["location"];
    assert_eq!(location["kind"], "step_workflow");
    assert_eq!(location["step"], "design");
}

#[test]
fn structural_diagnostics_name_the_field_and_the_rule_without_the_value() {
    let bundle = WorkflowBundle::valid();
    let source = fs::read_to_string(bundle.workflow_path()).expect("workflow should be readable");
    bundle.replace_workflow(&format!("{source}name: grant-e2e\n"));
    let pattern = "^[a-z][A-Za-z0-9]*$";

    let json = validate(&bundle, true);
    assert_eq!(json.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "invalid_workflow_structure");
    assert_eq!(
        diagnostics[0]["location"],
        serde_json::json!({
            "kind": "workflow",
            "field": "name",
            "rule": "pattern",
            "expected": pattern,
        })
    );

    let human = validate(&bundle, false);
    assert_eq!(human.status.code(), Some(1));
    let human_text = String::from_utf8(human.stdout.clone()).unwrap();
    let location = human_text
        .lines()
        .find_map(|line| line.strip_prefix("location: "))
        .unwrap_or_else(|| panic!("{human_text:?}"));
    assert!(location.contains("name"), "{location}");
    assert!(location.contains(pattern), "{location}");
    let (_, remedy) = human_text
        .split_once("No workflow steps were executed.\n\n")
        .unwrap_or_else(|| panic!("{human_text:?}"));
    assert!(remedy.contains("`name`"), "{remedy}");
    assert!(remedy.contains(pattern), "{remedy}");

    for output in [&json, &human] {
        assert!(output.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("grant-e2e"));
        assert_static_contents_absent(output);
    }
}

#[test]
fn a_requires_integrations_declaration_validates_and_reports_nothing_more() {
    const BLOCK: &str = "requires:\n  as: member\n  integrations:\n    linear:\n      as: org\n      bindings:\n        team: {kind: team}\n    github: {}\n    claude_code: {}\n";
    let without_digest = |output: &std::process::Output| {
        let mut report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report.as_object_mut().unwrap().remove("digest");
        report
    };
    let bundle = WorkflowBundle::valid();
    let plain = validate(&bundle, true);
    assert_eq!(plain.status.code(), Some(0));
    let source = fs::read_to_string(bundle.workflow_path()).expect("workflow should be readable");

    bundle.replace_workflow(&format!("{source}{BLOCK}"));
    let declared = validate(&bundle, true);
    assert_eq!(declared.status.code(), Some(0), "{declared:?}");
    assert_eq!(without_digest(&declared), without_digest(&plain));

    bundle.replace_workflow(&format!(
        "{source}{}",
        BLOCK.replace("github: {}", "jira: {}")
    ));
    let json = validate(&bundle, true);
    assert_eq!(json.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "invalid_workflow_structure");
    assert_eq!(
        diagnostics[0]["location"],
        serde_json::json!({
            "kind": "workflow",
            "field": "requires.integrations.jira",
            "rule": "enum",
            "expected": [
                "github",
                "gitlab.com",
                "linear",
                "claude_code",
                "codex",
                "mergify",
                "buildkite",
                "cloudflare"
            ],
        })
    );

    let human = validate(&bundle, false);
    assert_eq!(human.status.code(), Some(1));
    let human_text = String::from_utf8(human.stdout).unwrap();
    let (_, remedy) = human_text
        .split_once("No workflow steps were executed.\n\n")
        .unwrap_or_else(|| panic!("{human_text:?}"));
    assert!(remedy.contains("requires.integrations.jira"), "{remedy}");
}

#[test]
fn an_integration_binding_takes_a_kind_its_provider_lists_and_an_optional_default() {
    let block = |binding: &str| {
        format!(
            "requires:\n  integrations:\n    linear:\n      bindings:\n        team: {binding}\n"
        )
    };
    let bundle = WorkflowBundle::valid();
    let source = fs::read_to_string(bundle.workflow_path()).expect("workflow should be readable");

    bundle.replace_workflow(&format!("{source}{}", block("{kind: repository}")));
    let refused = validate(&bundle, true);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "invalid_workflow_structure");
    assert_eq!(
        diagnostics[0]["location"],
        serde_json::json!({
            "kind": "workflow",
            "field": "requires.integrations.linear.bindings.team.kind",
            "rule": "enum",
            "expected": ["team", "state"],
        })
    );

    bundle.replace_workflow(&format!("{source}{}", block("{kind: team, default: AUTO}")));
    let accepted = validate(&bundle, true);
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
}

#[test]
fn undeclared_node_environment_passthrough_names_the_step() {
    let bundle = WorkflowBundle::valid();
    bundle.replace_workflow(
        "schemaVersion: 1\nenvironmentPassthrough: [TRACKER_TOKEN]\nsteps:\n  inspect:\n    kind: cmd\n    environmentPassthrough: [OTHER_TOKEN]\n    command: { argv: [\"true\"] }\n",
    );

    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "environment_passthrough_undeclared");
    let location = &diagnostics[0]["location"];
    assert_eq!(location["kind"], "environment_passthrough");
    assert_eq!(location["step"], "inspect");
}

#[test]
fn first_of_diagnostics_name_the_step_and_its_input() {
    let bundle = WorkflowBundle::valid();
    let workflow = |sources: &str| {
        format!(
            "schemaVersion: 1\ninputs:\n  branch: {{kind: text}}\nsteps:\n  a:\n    kind: cmd\n    condition: {{equals: [{{ref: inputs.branch}}, {{value: a}}]}}\n    command: {{argv: [\"true\"]}}\n    outputs:\n      result: {{kind: text, from: path, path: a.txt}}\n      data: {{kind: json, from: path, path: a.json, schema: ../schemas/result.schema.json}}\n  b:\n    kind: cmd\n    command: {{argv: [\"true\"]}}\n    outputs:\n      result: {{kind: text, from: path, path: b.txt}}\n  join:\n    kind: cmd\n    inputs:\n      value: {{firstOf: {sources}}}\n    command: {{argv: [\"true\"]}}\n"
        )
    };
    for (sources, code) in [
        (
            "[outputs.a.data, outputs.b.result]",
            "incompatible_reference_sources",
        ),
        (
            "[outputs.b.result, outputs.a.result]",
            "unreachable_reference_source",
        ),
    ] {
        bundle.replace_workflow(&workflow(sources));

        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(1), "{code}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{code}");
        assert_eq!(diagnostics[0]["code"], code);
        let location = &diagnostics[0]["location"];
        assert_eq!(location["kind"], "step_input");
        assert_eq!(location["step"], "join");
        assert_eq!(location["input"], "value");
    }
}

#[test]
fn first_of_export_diagnostics_name_the_export() {
    let bundle = WorkflowBundle::valid();
    bundle.replace_workflow(
        "schemaVersion: 1\ninputs:\n  branch: {kind: text}\nsteps:\n  a:\n    kind: cmd\n    condition: {equals: [{ref: inputs.branch}, {value: a}]}\n    command: {argv: [\"true\"]}\n    outputs:\n      data: {kind: json, from: path, path: a.json, schema: ../schemas/result.schema.json}\n  b:\n    kind: cmd\n    command: {argv: [\"true\"]}\n    outputs:\n      result: {kind: text, from: path, path: b.txt}\nexports:\n  joined:\n    firstOf: [outputs.a.data, outputs.b.result]\n",
    );

    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(diagnostics[0]["code"], "incompatible_reference_sources");
    let location = &diagnostics[0]["location"];
    assert_eq!(location["kind"], "export");
    assert_eq!(location["export"], "joined");
}

#[test]
fn for_each_diagnostics_name_the_step_and_its_input() {
    let bundle = WorkflowBundle::valid();
    let child = |outcomes: &str, inputs: &str| {
        format!(
            "schemaVersion: 1\n{inputs}outcomes: [{outcomes}]\noutcome: {{ from: outputs.decide.verdict, onFailure: failed }}\nsteps:\n  decide:\n    kind: cmd\n    command: {{ argv: [\"true\"] }}\n    outputs:\n      verdict: {{ kind: text, from: path, path: verdict.txt }}\n      plan: {{ kind: text, from: path, path: plan.txt }}\nexports:\n  plan: {{ ref: outputs.decide.plan }}\n"
        )
    };
    fs::write(
        bundle.root.join("design.yaml"),
        child("planned, failed", ""),
    )
    .expect("child workflow should be written");
    fs::write(
        bundle.root.join("build.yaml"),
        child(
            "built, failed",
            "inputs:\n  part: { kind: text, optional: true }\n",
        ),
    )
    .expect("child workflow should be written");
    let root = |for_each: &str| {
        format!(
            "schemaVersion: 1\ninputs:\n  parts: {{ kind: json }}\noutcomes: [landed, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on:\n      planned: build\n      failed: exit.failed\n  build:\n    kind: workflow\n    workflow: build.yaml\n{for_each}    inputs:\n      part: {{ ref: item }}\n    on:\n      built: exit.landed\n      failed: exit.failed\n"
        )
    };

    for (for_each, code, location) in [
        (
            "    forEach: outputs.design.plan\n",
            "for_each_reference_invalid",
            serde_json::json!({ "kind": "step_for_each", "step": "build" }),
        ),
        (
            "    forEach: { items: inputs.parts, empty: shipped }\n",
            "for_each_empty_undeclared",
            serde_json::json!({ "kind": "step_for_each", "step": "build" }),
        ),
        (
            "",
            "item_reference_requires_for_each",
            serde_json::json!({ "kind": "step_input", "step": "build", "input": "part" }),
        ),
    ] {
        bundle.replace_workflow(&root(for_each));
        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(1), "{for_each}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_eq!(diagnostics[0]["code"], code, "{report}");
        assert_eq!(diagnostics[0]["location"], location, "{report}");
    }

    bundle.replace_workflow(&root(
        "    forEach: { items: inputs.parts, empty: built }\n",
    ));
    assert!(validate(&bundle, true).status.success());
}

#[test]
fn an_external_wait_without_a_rule_is_reported_at_its_edge() {
    let bundle = WorkflowBundle::valid();
    fs::write(
        bundle.root.join("merge.yaml"),
        "schemaVersion: 1\noutcomes: [admitted, landed, failed]\noutcome: { from: outputs.decide.verdict, onFailure: failed }\nsteps:\n  decide:\n    kind: cmd\n    command: { argv: [\"true\"] }\n    outputs:\n      verdict: { kind: text, from: path, path: verdict.txt }\n",
    )
    .expect("child workflow should be written");
    bundle.replace_workflow(
        "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  merge:\n    kind: workflow\n    workflow: merge.yaml\n    on:\n      admitted:\n        wait: external\n        then: merge\n      landed: exit.landed\n      failed: exit.failed\n",
    );

    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "wait_rule_required");
    let location = &diagnostics[0]["location"];
    assert_eq!(location["kind"], "step_edge");
    assert_eq!(location["step"], "merge");
    assert_eq!(location["outcome"], "admitted");
}

#[test]
fn a_host_wait_at_another_step_or_without_a_limit_is_reported_at_its_edge() {
    let bundle = WorkflowBundle::valid();
    fs::write(
        bundle.root.join("build.yaml"),
        "schemaVersion: 1\noutcomes: [built, host_failed]\noutcome: { from: outputs.decide.verdict, onFailure: host_failed }\nsteps:\n  decide:\n    kind: cmd\n    command: { argv: [\"true\"] }\n    outputs:\n      verdict: { kind: text, from: path, path: verdict.txt }\n",
    )
    .expect("child workflow should be written");
    let root = |host_wait: &str| {
        format!(
            "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  build:\n    kind: workflow\n    workflow: build.yaml\n    on:\n      built: review\n      host_failed:\n        wait: host\n{host_wait}  review:\n    kind: workflow\n    workflow: build.yaml\n    on:\n      built: exit.landed\n      host_failed: exit.failed\n"
        )
    };
    for (host_wait, code) in [
        (
            "        then: review\n        limit: 2\n        else: exit.failed\n",
            "wait_host_target_invalid",
        ),
        (
            "        then: build\n        else: exit.failed\n",
            "wait_limit_required",
        ),
    ] {
        bundle.replace_workflow(&root(host_wait));
        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(1), "{host_wait}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_eq!(diagnostics[0]["code"], code, "{report}");
        assert_eq!(
            diagnostics[0]["location"],
            serde_json::json!({"kind": "step_edge", "step": "build", "outcome": "host_failed"}),
            "{report}"
        );
    }
    bundle.replace_workflow(&root(
        "        then: build\n        limit: 2\n        else: exit.failed\n",
    ));
    assert!(validate(&bundle, true).status.success());
}

#[test]
fn malformed_semantic_missing_escaping_and_schema_failures_are_bounded_results() {
    let malformed = WorkflowBundle::valid();
    malformed.replace_workflow("schemaVersion: [\n");

    let oversized = WorkflowBundle::valid();
    let source =
        fs::read_to_string(oversized.workflow_path()).expect("workflow should be readable");
    let over_limit = 1024 * 1024 + 1;
    let padded = format!("{source}#{}\n", "x".repeat(over_limit - source.len() - 2));
    assert_eq!(padded.len(), over_limit);
    oversized.replace_workflow(&padded);

    let deeply_nested = WorkflowBundle::valid();
    let source =
        fs::read_to_string(deeply_nested.workflow_path()).expect("workflow should be readable");
    deeply_nested.replace_workflow(&source.replace(
        &format!("description: {WORKFLOW_SENTINEL}"),
        &format!("description: {}{}", "[".repeat(101), "]".repeat(101)),
    ));

    let semantic = WorkflowBundle::valid();
    semantic.replace_workflow(
        "schemaVersion: 1\nsteps:\n  consumer:\n    kind: cmd\n    dependsOn: [missing]\n    command:\n      argv: [\"true\"]\n",
    );

    let conflicting_agent_values = WorkflowBundle::valid();
    let source = fs::read_to_string(conflicting_agent_values.workflow_path())
        .expect("workflow should be readable");
    conflicting_agent_values.replace_workflow(&source.replace(
        "    outputs:\n      result:",
        "    outputs:\n      response:\n        kind: text\n        from: agent_response\n      result:",
    ));

    let missing = WorkflowBundle::valid();
    fs::remove_file(missing.root.join("prompts/system.md"))
        .expect("system prompt should be removed");

    let escaping = WorkflowBundle::valid();
    let source = fs::read_to_string(escaping.workflow_path()).expect("workflow should be readable");
    escaping.replace_workflow(&source.replace("../prompts/system.md", "../../outside.md"));

    let invalid_schema = WorkflowBundle::valid();
    fs::write(
        invalid_schema.root.join("schemas/result.schema.json"),
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":42}"#,
    )
    .expect("invalid result schema should be written");

    let mut remedies = std::collections::BTreeSet::new();
    let missing_message_output = WorkflowBundle::valid();
    let source = fs::read_to_string(missing_message_output.workflow_path())
        .expect("workflow should be readable");
    missing_message_output
        .replace_workflow(&source.replace("ref: inputs.request", "ref: outputs.missing.response"));

    for (bundle, expected_code, expected_location) in [
        (malformed, "malformed_yaml", "workflow"),
        (oversized, "workflow_file_too_large", "workflow"),
        (deeply_nested, "workflow_nesting_too_deep", "workflow"),
        (semantic, "missing_dependency", "step_dependency"),
        (
            conflicting_agent_values,
            "conflicting_agent_value_outputs",
            "step_output",
        ),
        (missing, "source_unavailable", "system_prompt"),
        (escaping, "source_path_escape", "system_prompt"),
        (invalid_schema, "invalid_result_schema", "result_schema"),
        (
            missing_message_output,
            "unknown_output_step",
            "message_text",
        ),
    ] {
        let human = validate(&bundle, false);
        assert_eq!(human.status.code(), Some(1));
        assert!(!human.stdout.is_empty());
        assert!(human.stdout.len() < 1024);
        let human_text = String::from_utf8(human.stdout.clone()).unwrap();
        let (_, remedy) = human_text
            .split_once("No workflow steps were executed.\n\n")
            .unwrap_or_else(|| panic!("{expected_code}: {human_text:?}"));
        assert!(!remedy.trim().is_empty(), "{expected_code}");
        assert!(
            remedies.insert(remedy.to_owned()),
            "{expected_code} repeats another failure's remedy"
        );
        assert!(human.stderr.is_empty());
        assert_static_contents_absent(&human);

        let json = validate(&bundle, true);
        assert_eq!(json.status.code(), Some(1));
        let report: serde_json::Value =
            serde_json::from_slice(&json.stdout).expect("invalid result should be JSON");
        assert_eq!(report["schemaVersion"], 1);
        assert_eq!(report["outcome"], "invalid");
        assert_eq!(report["workflow"]["path"], WORKFLOW_PATH);
        let diagnostics = report["diagnostics"]
            .as_array()
            .expect("invalid result should contain diagnostics");
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0]["code"], expected_code);
        assert!(diagnostics[0]["message"].as_str().unwrap().len() <= 128);
        assert_eq!(diagnostics[0]["location"]["kind"], expected_location);
        assert!(report.get("digest").is_none());
        assert!(report.get("stepCount").is_none());
        assert!(report.get("finalizerCount").is_none());
        assert!(report.get("requiredInputs").is_none());
        assert!(json.stdout.len() < 2048);
        assert!(json.stdout.ends_with(b"\n"));
        assert!(json.stderr.is_empty());
        assert_static_contents_absent(&json);
    }
}

#[test]
fn missing_source_remedy_names_the_resolved_path() {
    let bundle = WorkflowBundle::valid();
    let missing_source = bundle.root.join("prompts/system.md");
    fs::remove_file(&missing_source).expect("system prompt should be removed");
    let resolved_missing_source = fs::canonicalize(&bundle.root)
        .expect("source root should resolve")
        .join("prompts/system.md");

    let output = validate(&bundle, false);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("human output should be UTF-8");
    assert!(stdout.contains(&resolved_missing_source.display().to_string()));
    assert!(output.stderr.is_empty());
}

#[test]
fn relative_workflow_file_is_cwd_relative_without_root_relative_fallback() {
    let bundle = WorkflowBundle::valid();
    let initial_cwd = bundle.root.parent().unwrap();
    let execute = |workflow_file: &str| {
        std::process::Command::new(crate::executable())
            .current_dir(initial_cwd)
            .args([
                "workflow",
                "validate",
                "--source-root",
                "source",
                workflow_file,
                "--json",
            ])
            .output()
            .unwrap()
    };

    let natural = execute("source/workflows/complete.yaml");
    assert!(natural.status.success());
    let report: serde_json::Value = serde_json::from_slice(&natural.stdout).unwrap();
    assert_eq!(report["workflow"]["path"], WORKFLOW_PATH);

    let superseded = execute(WORKFLOW_PATH);
    assert_eq!(superseded.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&superseded.stdout).unwrap();
    assert_eq!(report["outcome"], "invalid");
    assert_eq!(report["diagnostics"][0]["code"], "source_unavailable");
}

#[cfg(target_os = "linux")]
#[test]
fn absolute_workflow_paths_do_not_require_a_named_current_directory() {
    let bundle = WorkflowBundle::valid();
    let removed_cwd = tempfile::tempdir().unwrap();
    let removed_cwd = removed_cwd.keep();
    let output = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "cd \"$1\" && rmdir \"$1\" && exec \"$2\" workflow validate --source-root \"$3\" \"$4\" --json",
            "sh",
            removed_cwd.to_str().unwrap(),
            crate::executable().to_str().unwrap(),
            bundle.root_argument(),
            bundle.workflow_path().to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_file_without_source_root_is_bounded_by_its_git_repository() {
    let bundle = WorkflowBundle::valid();
    fs::create_dir(bundle.root.join(".git")).expect("Git marker should be created");
    let git = Git::new();
    let elsewhere = tempfile::tempdir().expect("another working directory should exist");
    let selected_path = bundle.workflow_path();
    let selected = selected_path
        .to_str()
        .expect("temporary workflow path should be UTF-8");
    let validate = || {
        run_with_env_from(
            &["workflow", "validate", selected, "--json"],
            &[(
                "PATH",
                git.0
                    .path()
                    .to_str()
                    .expect("fake Git path should be UTF-8"),
            )],
            Some(elsewhere.path()),
        )
    };

    let found = validate();

    assert_eq!(found.status.code(), Some(0), "{found:?}");
    let report: serde_json::Value = serde_json::from_slice(&found.stdout).unwrap();
    assert_eq!(report["outcome"], "valid");
    assert_eq!(report["workflow"]["path"], WORKFLOW_PATH);

    fs::remove_dir(bundle.root.join(".git")).expect("Git marker should be removed");
    let refused = validate();

    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--source-root"),
        "{refused:?}"
    );
    assert!(!bundle.marker.exists());
}

#[test]
fn selected_workflow_must_remain_within_the_explicit_source_root() {
    let bundle = WorkflowBundle::valid();
    let outside = bundle.root.parent().unwrap().join("outside.yaml");
    fs::write(&outside, "schemaVersion: 1\nsteps: {}\n")
        .expect("outside workflow should be written");

    let output = run(&[
        "workflow",
        "validate",
        "--source-root",
        bundle.root_argument(),
        outside.to_str().expect("fixture path should be UTF-8"),
        "--json",
    ]);

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["outcome"], "invalid");
    assert!(report["workflow"].is_null());
    assert_eq!(report["diagnostics"][0]["code"], "source_path_escape");
    assert!(output.stderr.is_empty());
    assert!(!bundle.marker.exists());
}

#[test]
fn agent_profile_replacement_is_applied_and_reported_without_retention() {
    let bundle = WorkflowBundle::valid();
    let document = bundle.root.join("profiles.yaml");
    fs::write(
        &document,
        "schemaVersion: 1\nagentProfiles:\n  coding:\n    harness:\n      kind: claude_code\n      config:\n        model: example/claude\n        effort: high\n",
    )
    .expect("replacement document should be written");
    let document = document.to_str().unwrap();

    let baseline = validate(&bundle, true);
    assert!(baseline.status.success());
    let baseline: serde_json::Value = serde_json::from_slice(&baseline.stdout).unwrap();

    let json = validate_with_arguments(&bundle, true, &["--agent-profiles", document]);
    assert!(
        json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["outcome"], "valid");
    assert_eq!(
        report["replacedAgentProfiles"],
        serde_json::json!({
            "coding": {
                "harness": {
                    "kind": "claude_code",
                    "config": {"model": "example/claude", "effort": "high"}
                }
            }
        })
    );
    assert_eq!(report["digest"], baseline["digest"]);
    assert!(baseline.get("replacedAgentProfiles").is_none());

    let human = validate_with_arguments(&bundle, false, &["--agent-profiles", document]);
    assert!(human.status.success());
    assert!(
        String::from_utf8_lossy(&human.stdout).contains("replaced agent profiles: coding"),
        "{}",
        String::from_utf8_lossy(&human.stdout)
    );

    fs::write(
        document,
        "schemaVersion: 1\nagentProfiles:\n  missing:\n    harness:\n      kind: claude_code\n      config:\n        model: example/claude\n        effort: high\n",
    )
    .unwrap();
    let rejected = validate_with_arguments(&bundle, true, &["--agent-profiles", document]);
    assert_eq!(rejected.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(report["outcome"], "invalid");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "unknown_replacement_profile"
    );
    assert_eq!(
        report["diagnostics"][0]["location"],
        serde_json::json!({"kind": "agent_profile_replacement", "profile": "missing"})
    );
}

#[test]
fn optional_and_defaulted_inputs_are_not_required_and_a_default_file_joins_the_digest() {
    let bundle = WorkflowBundle::valid();
    bundle.replace_workflow(
        r#"schemaVersion: 1
inputs:
  ticket: {kind: text}
  baseBranch: {kind: text, default: main}
  policy: {kind: json, default: policy/engineering.json}
  branch: {kind: text, optional: true}
steps:
  work:
    kind: cmd
    command:
      argv: ["true"]
"#,
    );
    let policy = bundle.root.join("workflows/policy/engineering.json");
    fs::create_dir_all(policy.parent().unwrap()).expect("policy directory should exist");
    fs::write(&policy, br#"{"reviewers": 1}"#).expect("policy should be written");

    let digest = |bundle: &WorkflowBundle| {
        let json = validate(bundle, true);
        assert!(
            json.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&json.stdout),
            String::from_utf8_lossy(&json.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(
            report["requiredInputs"],
            serde_json::json!({"ticket": "text"})
        );
        report["digest"]["value"].clone()
    };
    let first = digest(&bundle);
    fs::write(&policy, br#"{"reviewers": 2}"#).expect("policy should be rewritten");
    assert_ne!(digest(&bundle), first);
}

#[test]
fn a_step_workspace_validates_and_an_ambiguous_one_names_its_step() {
    let valid = include_str!("../fixtures/workflow/v1/valid/step-workspace.yaml");
    let bundle = WorkflowBundle::valid();
    bundle.replace_workflow(valid);
    let file = validate(&bundle, true);

    let tree = tempfile::tempdir().unwrap();
    fs::write(
        tree.path().join("workflow.yaml"),
        "schemaVersion: 1\nname: workspaces\nversion: '1'\nsteps:\n  stage:\n    kind: workflow\n    workflow: stage.yaml\n    on: {succeeded: exit.succeeded, failed: exit.failed}\n",
    )
    .unwrap();
    fs::write(tree.path().join("stage.yaml"), valid).unwrap();
    let directory = run(&[
        "workflow",
        "validate",
        tree.path().to_str().unwrap(),
        "--json",
    ]);
    for output in [file, directory] {
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["outcome"], "valid");
    }

    bundle.replace_workflow(include_str!(
        "../fixtures/workflow/v1/resolution-invalid/workspace-ambiguous/workflow.yaml"
    ));
    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "workspace_ambiguous");
    assert_eq!(diagnostic["location"]["kind"], "step");
    assert_eq!(diagnostic["location"]["step"], "join");
}

#[test]
fn a_tree_rejection_names_no_source_root_option() {
    let scratch = tempfile::tempdir().unwrap();
    let tree = scratch.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(scratch.path().join("outside.yaml"), "").unwrap();
    std::os::unix::fs::symlink("../outside.yaml", tree.join("workflow.yaml")).unwrap();

    let output = run(&["workflow", "validate", tree.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("symbolic_link_escape"), "{stdout}");
    assert!(!stdout.contains("--source-root"), "{stdout}");
}

#[test]
fn tree_validation_reports_the_step_and_transition_of_an_invalid_slack_message() {
    let tree = tempfile::tempdir().unwrap();
    let workflow = tree.path().join("workflow.yaml");
    fs::write(
        &workflow,
        r#"schemaVersion: 1
steps:
  deploy: {kind: cmd, command: {argv: ["true"]}}
slack:
  onStep:
    deploy:
      failed: {message: "{{operator}}"}
"#,
    )
    .unwrap();

    let file = run(&[
        "workflow",
        "validate",
        "--source-root",
        tree.path().to_str().unwrap(),
        workflow.to_str().unwrap(),
        "--json",
    ]);
    assert!(file.status.success(), "{file:?}");
    let directory = run(&[
        "workflow",
        "validate",
        tree.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(directory.status.code(), Some(1), "{directory:?}");
    let report: serde_json::Value = serde_json::from_slice(&directory.stdout).unwrap();
    assert_eq!(report["outcome"], "invalid");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "slack_variable_unknown");
    assert_eq!(
        diagnostic["location"],
        serde_json::json!({"kind": "slack", "step": "deploy", "key": "onStep.failed"})
    );
}
