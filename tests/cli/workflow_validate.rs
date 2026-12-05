use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::grant::Git;
use super::workflow_run::{RunBundle, workflow_run_schema};
use super::{CREDENTIALS_FILE_VARIABLE, CandidateCommand, run, run_with_env, run_with_env_from};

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

const RETRY_TEN: &str = "{retries: 10}";

fn capacity_workflow(recovering_steps: usize, plain_steps: usize, recovery: &str) -> String {
    let mut workflow = String::from("schemaVersion: 1\nsteps:\n");
    for step in 0..recovering_steps + plain_steps {
        writeln!(
            workflow,
            "  step{step}:\n    kind: cmd\n    command: {{argv: ['true']}}"
        )
        .unwrap();
        if step < recovering_steps {
            writeln!(workflow, "    recovery: {recovery}").unwrap();
        }
    }
    workflow
}

#[test]
fn validation_enforces_general_and_cloud_transition_capacity() {
    let bundle = WorkflowBundle::valid();
    for (recovery, accepted, plain, refused, code) in [
        (
            RETRY_TEN,
            23,
            3,
            24,
            "workflow_transition_capacity_exceeded",
        ),
        (
            "{retries: 10, handler: {kind: cmd, command: {argv: ['true']}}}",
            18,
            0,
            19,
            "cloud_transition_capacity_exceeded",
        ),
    ] {
        bundle.replace_workflow(&capacity_workflow(accepted, plain, recovery));
        let output = validate(&bundle, true);
        assert!(output.status.success(), "{code}: {output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["outcome"], "valid", "{report}");

        bundle.replace_workflow(&capacity_workflow(refused, 0, recovery));
        let output = validate(&bundle, true);
        assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{report}");
        assert_eq!(diagnostics[0]["code"], code, "{report}");
        assert_eq!(diagnostics[0]["location"]["kind"], "capacity", "{report}");
    }
}

#[test]
fn run_create_rejects_transition_capacity_before_creating_the_run() {
    let bundle = RunBundle::new(&capacity_workflow(24, 0, RETRY_TEN));
    let destination = bundle.result("capacity-refused");
    let mut args = bundle.args(&destination);
    args.insert(args.len() - 1, "--json".to_owned());
    let output = super::workflow_run::run(&args);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&report), "{report}");
    assert_eq!(report["outcome"], "rejected");
    assert_eq!(report["phase"], "resolution");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "workflow_transition_capacity_exceeded"
    );
    assert!(!destination.exists());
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

fn validation_report(output: &Output, case: &str) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{case}: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    })
}

fn sole_validation_diagnostic<'a>(report: &'a Value, case: &str) -> &'a Value {
    assert_eq!(report["outcome"], "invalid", "{case}: {report}");
    let diagnostics = report["diagnostics"]
        .as_array()
        .unwrap_or_else(|| panic!("{case}: expected diagnostics in {report}"));
    assert_eq!(diagnostics.len(), 1, "{case}: {report}");
    &diagnostics[0]
}

fn refused_validation_location(output: &Output, case: &str, code: &str) -> Value {
    let report = validation_report(output, case);
    assert_eq!(output.status.code(), Some(1), "{case}: {report}");
    let diagnostic = sole_validation_diagnostic(&report, case);
    assert_eq!(diagnostic["code"], code, "{case}: {report}");
    diagnostic["location"].clone()
}

fn validate_fixture(path: &Path, source_root: Option<&Path>) -> Output {
    let mut args = vec!["workflow", "validate", "--json"];
    if let Some(source_root) = source_root {
        args.extend(["--source-root", source_root.to_str().unwrap()]);
    }
    args.push(path.to_str().unwrap());
    run(&args)
}

fn fixture_entries(directory: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()))
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(!paths.is_empty(), "{} is empty", directory.display());
    paths.sort();
    paths
}

#[test]
fn the_fixture_corpus_is_accepted_and_refused_by_directory() {
    let root = crate::fixture_root().join("tests/fixtures/workflow/v1");
    let mut directories = Vec::new();
    let mut json_files = Vec::new();
    for path in fixture_entries(&root) {
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if path.is_dir() {
            directories.push(name);
        } else {
            assert!(path.is_file(), "unexpected entry: {}", path.display());
            json_files.push(name);
        }
    }
    assert_eq!(
        directories,
        [
            "closure",
            "invalid",
            "resolution-invalid",
            "valid",
            "yaml-forbidden"
        ]
    );
    assert_eq!(
        json_files,
        [
            "capacity-contract.json",
            "recovery-capacity-vectors.json",
            "trigger-rule-grammar.json"
        ]
    );

    assert_structurally_invalid_fixtures(&root.join("invalid"));

    for path in fixture_entries(&root.join("yaml-forbidden")) {
        let output = validate_fixture(&path, path.parent());
        assert_eq!(
            refused_validation_location(&output, &path.display().to_string(), "forbidden_yaml"),
            json!({"kind": "workflow"}),
            "{}",
            path.display(),
        );
    }

    for path in fixture_entries(&root.join("valid")) {
        let case = path.display().to_string();
        let output = validate_fixture(&path, path.parent());
        let report = validation_report(&output, &case);
        if output.status.success() {
            assert_eq!(report["outcome"], "valid", "{case}: {report}");
            assert!(report.get("diagnostics").is_none(), "{case}: {report}");
        } else {
            assert_eq!(output.status.code(), Some(1), "{case}: {report}");
            let diagnostic = sole_validation_diagnostic(&report, &case);
            assert!(
                matches!(
                    diagnostic["code"].as_str(),
                    Some("source_unavailable" | "child_workflow_unavailable")
                ),
                "{case}: {report}"
            );
        }
    }

    assert_resolution_invalid_fixtures(&root.join("resolution-invalid"));
    assert_closure_digest(&root.join("closure"));
}

fn assert_structurally_invalid_fixtures(directory: &Path) {
    let mut exact_diagnostics: BTreeMap<_, _> = [
        (
            "unknown-step-field.yaml",
            "steps.prepare.timeout",
            "unknown_field",
            None,
        ),
        ("recovery-at-root.yaml", "recovery", "unknown_field", None),
        (
            "starting-workspace.yaml",
            "startingWorkspace",
            "unknown_field",
            None,
        ),
        (
            "codex-extra-config.yaml",
            "agentProfiles.invalid.harness.config.modelProvider",
            "unknown_field",
            None,
        ),
        (
            "missing-agent-profile.yaml",
            "steps.implement.agent.profile",
            "missing_field",
            None,
        ),
        (
            "workspace-unknown-value.yaml",
            "steps.work.workspace",
            "enum",
            Some(json!(["new", "write", "read", "none"])),
        ),
        (
            "unknown-failure-policy.yaml",
            "steps.lint.failurePolicy",
            "enum",
            Some(json!(["required", "advisory"])),
        ),
        (
            "empty-command-program.yaml",
            "steps.prepare.command.argv[0]",
            "length",
            None,
        ),
        ("identifier-too-long.yaml", "steps.?", "length", None),
        (
            "input-optional-false.yaml",
            "inputs.branch.optional",
            "enum",
            Some(json!([true])),
        ),
        (
            "output-unlisted-pair.yaml",
            "steps.produce.outputs.summary",
            "form",
            None,
        ),
        (
            "root-integration-unknown-provider.yaml",
            "requires.integrations.jira",
            "enum",
            Some(json!([
                "github",
                "gitlab.com",
                "linear",
                "claude_code",
                "codex"
            ])),
        ),
        (
            "root-integration-as-unknown.yaml",
            "requires.integrations.linear.as",
            "enum",
            Some(json!(["member", "org", "any"])),
        ),
        (
            "root-requires-as-unknown.yaml",
            "requires.as",
            "enum",
            Some(json!(["member", "org", "any"])),
        ),
        (
            "root-integration-unknown-field.yaml",
            "requires.integrations.linear.scopes",
            "unknown_field",
            None,
        ),
        (
            "root-integration-binding-unknown-kind.yaml",
            "requires.integrations.linear.bindings.team.kind",
            "enum",
            Some(json!(["team", "state"])),
        ),
        (
            "root-integration-bindings-without-kinds.yaml",
            "requires.integrations.claude_code.bindings",
            "unknown_field",
            None,
        ),
        (
            "root-integration-binding-default-not-text.yaml",
            "requires.integrations.linear.bindings.team.default",
            "type",
            Some(json!(["string"])),
        ),
        (
            "root-slack-unknown-transition.yaml",
            "slack.onStep.deploy.finished",
            "unknown_field",
            None,
        ),
        (
            "root-slack-unknown-key.yaml",
            "slack.onStep.deploy.started.channel",
            "unknown_field",
            None,
        ),
        (
            "root-slack-long-message.yaml",
            "slack.onStep.deploy.started.message",
            "length",
            None,
        ),
        (
            "root-slack-empty-message.yaml",
            "slack.onStep.deploy.started.message",
            "length",
            None,
        ),
        ("root-slack-empty-block.yaml", "slack", "count", None),
        (
            "root-slack-literal-channel.yaml",
            "slack.channel",
            "pattern",
            Some(json!(r"^\$([a-z][a-z0-9_.]*\.)?[a-z][A-Za-z0-9]*$")),
        ),
    ]
    .into_iter()
    .map(|(name, field, rule, expected)| (name, (field, rule, expected)))
    .collect();
    let rules = [
        "unknown_field",
        "missing_field",
        "pattern",
        "enum",
        "type",
        "length",
        "count",
        "range",
        "duplicate",
        "forbidden",
        "form",
    ];
    for path in fixture_entries(directory) {
        let case = path.file_name().unwrap().to_str().unwrap();
        let output = validate_fixture(&path, Some(directory));
        let location = refused_validation_location(&output, case, "invalid_workflow_structure");
        assert_eq!(location["kind"], "workflow", "{case}: {location}");
        assert!(location["field"].is_string(), "{case}: {location}");
        assert!(
            rules.contains(&location["rule"].as_str().unwrap()),
            "{case}: {location}"
        );
        if let Some((field, rule, expected)) = exact_diagnostics.remove(case) {
            assert_eq!(location["field"], field, "{case}: {location}");
            assert_eq!(location["rule"], rule, "{case}: {location}");
            assert_eq!(
                location.get("expected"),
                expected.as_ref(),
                "{case}: {location}"
            );
        }
    }
    assert!(
        exact_diagnostics.is_empty(),
        "fixtures missing: {exact_diagnostics:?}"
    );
}

fn assert_resolution_invalid_fixtures(directory: &Path) {
    let mut codes = BTreeMap::from([
        ("attachments-as-text", "message_type_mismatch"),
        (
            "environment-passthrough-undeclared",
            "environment_passthrough_undeclared",
        ),
        (
            "established-workspace-git-branch",
            "established_workspace_git_branch",
        ),
        ("illegal-input-reference", "unknown_input"),
        ("message-input-reference", "unknown_input"),
        (
            "nested-result-schema-resource",
            "invalid_result_schema_reference",
        ),
        ("new-workspace-cwd", "new_workspace_cwd"),
        ("none-workspace-cwd", "none_workspace_cwd"),
        ("undeclared-input-reference", "unknown_input"),
        ("unknown-dependency", "missing_dependency"),
        ("workspace-ambiguous", "workspace_ambiguous"),
        (
            "workspace-checkpoint-input-unavailable",
            "workspace_checkpoint_input_unavailable",
        ),
        (
            "workspace-checkpoint-without-new",
            "workspace_checkpoint_without_new",
        ),
        (
            "workspace-rebuild-input-unavailable",
            "workspace_rebuild_input_unavailable",
        ),
        (
            "workspace-rebuild-without-new",
            "workspace_rebuild_without_new",
        ),
    ]);
    for path in fixture_entries(directory) {
        assert!(
            path.is_dir(),
            "expected a case directory: {}",
            path.display()
        );
        let case = path.file_name().unwrap().to_str().unwrap();
        let code = codes
            .remove(case)
            .unwrap_or_else(|| panic!("code missing for {case}"));
        let output = validate_fixture(&path, None);
        assert_eq!(
            refused_validation_location(&output, case, code),
            json!({"kind": "workflow", "path": "workflow.yaml"}),
            "{case}",
        );
    }
    assert!(codes.is_empty(), "fixtures missing: {codes:?}");
}

fn assert_closure_digest(directory: &Path) {
    let case = directory.join("complete");
    assert_eq!(
        fixture_entries(directory).as_slice(),
        std::slice::from_ref(&case)
    );
    let expected: Value =
        serde_json::from_slice(&fs::read(case.join("expected.json")).unwrap()).unwrap();
    let workflow_path = expected["workflowPath"].as_str().unwrap();
    let digest = json!({"algorithm": expected["algorithm"], "value": expected["value"]});

    let temporary = tempfile::tempdir().expect("temporary workflow directory should exist");
    let relocated_case = temporary.path().join("complete");
    copy_fixture_directory(&case, &relocated_case);
    for case in [case, relocated_case] {
        let output = validate_fixture(&case.join(workflow_path), Some(&case));
        let description = case.display().to_string();
        let report = validation_report(&output, &description);
        assert!(output.status.success(), "{description}: {report}");
        assert_eq!(report["outcome"], "valid", "{description}: {report}");
        assert_eq!(report["digest"], digest, "{description}: {report}");
    }
}

fn copy_fixture_directory(source: &Path, destination: &Path) {
    fs::create_dir(destination).unwrap();
    for path in fixture_entries(source) {
        let target = destination.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_fixture_directory(&path, &target);
        } else {
            fs::copy(&path, target).unwrap();
        }
    }
}

fn copy_complete_workflow_fixture(destination: &Path) {
    let fixture = crate::fixture_root().join("tests/fixtures/workflow/v1/closure/complete");
    copy_fixture_directory(&fixture, destination);
}

#[test]
fn source_refusals_name_their_code() {
    fn assert_refusal(
        case: &str,
        path: &str,
        code: &str,
        location: Value,
        change: impl FnOnce(&Path),
    ) {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("source");
        copy_complete_workflow_fixture(&root);
        change(&root);
        let output = validate_fixture(&root.join(path), Some(&root));
        assert_eq!(refused_validation_location(&output, case, code), location);
    }

    let prompt = "prompts/system.md";
    let attachment = "attachments/data.bin";
    let prompt_location = json!({"kind": "system_prompt", "step": "agent"});
    let attachment_location = json!({"kind": "message_attachment", "step": "agent", "index": 0});
    for (path, location) in [
        (prompt, &prompt_location),
        (attachment, &attachment_location),
    ] {
        assert_refusal(
            path,
            WORKFLOW_PATH,
            "source_not_regular_file",
            location.clone(),
            |root| {
                let path = root.join(path);
                fs::remove_file(&path).unwrap();
                fs::create_dir(path).unwrap();
            },
        );
    }
    assert_refusal(
        "oversized attachment",
        WORKFLOW_PATH,
        "source_closure_too_large",
        attachment_location,
        |root| {
            fs::File::create(root.join(attachment))
                .unwrap()
                .set_len(64 * 1024 * 1024 + 1)
                .unwrap();
        },
    );
    assert_refusal(
        "prompt symlink escaping the source root",
        WORKFLOW_PATH,
        "symbolic_link_escape",
        prompt_location.clone(),
        |root| {
            let outside = root.with_file_name("outside.md");
            fs::rename(root.join(prompt), &outside).unwrap();
            symlink(outside, root.join(prompt)).unwrap();
        },
    );
    assert_refusal(
        "workflow path traversing a symlink and its parent",
        "detour/../workflows/complete.yaml",
        "symbolic_link_escape",
        json!({"kind": "workflow"}),
        |root| {
            let outside = root.with_file_name("outside");
            copy_complete_workflow_fixture(&outside);
            let detour = outside.join("child");
            fs::create_dir(&detour).unwrap();
            symlink(detour, root.join("detour")).unwrap();
        },
    );
    #[cfg(target_os = "linux")]
    assert_refusal(
        "prompt symlink with a non-UTF-8 canonical path",
        WORKFLOW_PATH,
        "invalid_canonical_path",
        prompt_location,
        |root| {
            use std::os::unix::ffi::OsStrExt;

            let directory = std::ffi::OsStr::from_bytes(b"non\xffutf");
            fs::create_dir(root.join(directory)).unwrap();
            let target = Path::new(directory).join("system.md");
            fs::rename(root.join(prompt), root.join(&target)).unwrap();
            symlink(Path::new("..").join(target), root.join(prompt)).unwrap();
        },
    );
}

#[test]
fn schema_refusals_name_their_code() {
    const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("source");
    copy_complete_workflow_fixture(&root);
    let workflow = root.join(WORKFLOW_PATH);
    let result_schema = root.join("schemas/result.schema.json");
    let original_result_schema = fs::read(&result_schema).unwrap();
    for (case, schema, code) in [
        (
            "external result schema reference",
            json!({"$schema": DIALECT, "$ref": "other.json"}),
            "invalid_result_schema_reference",
        ),
        (
            "dynamic result schema reference",
            json!({"$schema": DIALECT, "$dynamicRef": "#node"}),
            "invalid_result_schema_reference",
        ),
        (
            "nested result schema resource",
            json!({"$schema": DIALECT, "$defs": {"nested": {"$id": "other.json", "type": "string"}}}),
            "invalid_result_schema_reference",
        ),
        (
            "unsupported result schema dialect",
            json!({"$schema": "https://json-schema.org/draft/2019-09/schema", "type": "object"}),
            "invalid_result_schema_dialect",
        ),
        (
            "result schema pattern with a backreference",
            json!({"$schema": DIALECT, "type": "string", "pattern": r"^(a+)\1$"}),
            "invalid_result_schema",
        ),
    ] {
        fs::write(&result_schema, schema.to_string()).unwrap();
        let output = validate_fixture(&workflow, Some(&root));
        assert_eq!(
            refused_validation_location(&output, case, code),
            json!({"kind": "result_schema", "step": "agent", "output": "result"})
        );
    }
    fs::write(result_schema, original_result_schema).unwrap();
    fs::write(root.join("prompts/system.md"), [0xff]).unwrap();
    let output = validate_fixture(&workflow, Some(&root));
    assert_eq!(
        refused_validation_location(&output, "non-UTF-8 system prompt", "invalid_text_encoding"),
        json!({"kind": "system_prompt", "step": "agent"})
    );

    let bundle = WorkflowBundle::valid();
    bundle.replace_workflow(
        r#"schemaVersion: 1
inputs:
  request: {kind: json, schema: ../schemas/request.schema.json}
steps:
  consume: {kind: cmd, command: {argv: ["true"]}}
"#,
    );
    let input_schema = bundle.root.join("schemas/request.schema.json");
    let nested_schema = |depth: usize| {
        format!(
            r#"{{"$schema":"{DIALECT}","not":{}true{}"#,
            r#"{"not":"#.repeat(depth - 1),
            "}".repeat(depth)
        )
    };
    fs::write(&input_schema, nested_schema(127)).unwrap();
    let output = validate(&bundle, true);
    let report = validation_report(&output, "input schema nested 127 levels");
    assert!(output.status.success(), "{report}");
    assert_eq!(report["outcome"], "valid", "{report}");

    for (case, schema, code) in [
        (
            "input schema nested 128 levels",
            nested_schema(128),
            "invalid_input_schema_json",
        ),
        (
            "external input schema reference",
            json!({"$schema": DIALECT, "$ref": "other.json"}).to_string(),
            "invalid_input_schema_reference",
        ),
    ] {
        fs::write(&input_schema, schema).unwrap();
        let output = validate(&bundle, true);
        assert_eq!(
            refused_validation_location(&output, case, code),
            json!({"kind": "input_schema", "input": "request"})
        );
    }
}

#[test]
fn json_input_default_refusals_name_the_input() {
    let bundle = WorkflowBundle::valid();
    fs::write(
        bundle.root.join("schemas/policy.schema.json"),
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"reviewers":{"type":"integer"}},"required":["reviewers"]}"#,
    )
    .unwrap();
    fs::write(
        bundle.root.join("workflows/duplicate.json"),
        r#"{"reviewers":1,"reviewers":2}"#,
    )
    .unwrap();
    fs::write(
        bundle.root.join("workflows/wrong.json"),
        r#"{"reviewers":"many"}"#,
    )
    .unwrap();
    let workflow = |default: &str| {
        format!(
            r#"schemaVersion: 1
inputs:
  policy:
    kind: json
    schema: ../schemas/policy.schema.json
    default: {default}
steps:
  work: {{kind: cmd, command: {{argv: ["true"]}}}}
"#,
        )
    };
    bundle.replace_workflow(&workflow("{reviewers: 3}"));
    let output = validate(&bundle, true);
    let report = validation_report(&output, "valid literal default");
    assert!(output.status.success(), "{report}");
    assert_eq!(report["outcome"], "valid", "{report}");

    for (default, code) in [
        ("../../outside.json", "source_path_escape"),
        ("missing.json", "source_unavailable"),
        ("duplicate.json", "invalid_input_default_json"),
        ("wrong.json", "invalid_input_default"),
        ("{reviewers: many}", "invalid_input_default"),
        ("null", "invalid_input_default"),
    ] {
        bundle.replace_workflow(&workflow(default));
        let output = validate(&bundle, true);
        assert_eq!(
            refused_validation_location(&output, default, code),
            json!({"kind": "input_default", "input": "policy"})
        );
    }
}

#[test]
fn child_workflow_refusals_name_the_step() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path();
    let workflow = |step: &str, child: &str| {
        format!(
            "schemaVersion: 1\nsteps:\n  {step}:\n    kind: workflow\n    workflow: {child}\n    on:\n      succeeded: exit.succeeded\n      failed: exit.failed\n"
        )
    };
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(
        root.join("sub/design.yaml"),
        r#"schemaVersion: 1
steps:
  decide: {kind: cmd, command: {argv: ["true"]}}
"#,
    )
    .unwrap();
    fs::write(
        root.join("invalid.yaml"),
        r#"schemaVersion: 1
steps:
  decide:
    kind: cmd
    inputs:
      missing: {ref: inputs.missing}
    command: {argv: ["true"]}
"#,
    )
    .unwrap();
    let main = root.join("workflow.yaml");
    for (child, code) in [
        ("sub/design.yaml", "child_workflow_not_in_tree"),
        ("missing.yaml", "child_workflow_unavailable"),
        ("invalid.yaml", "child_workflow_invalid"),
    ] {
        fs::write(&main, workflow("design", child)).unwrap();
        let output = validate_fixture(&main, Some(root));
        assert_eq!(
            refused_validation_location(&output, child, code),
            json!({"kind": "step_workflow", "step": "design"})
        );
    }

    let ping = root.join("ping.yaml");
    fs::write(&ping, workflow("ping", "pong.yaml")).unwrap();
    fs::write(root.join("pong.yaml"), workflow("pong", "ping.yaml")).unwrap();
    let output = validate_fixture(&ping, Some(root));
    assert_eq!(
        refused_validation_location(&output, "child workflow cycle", "child_workflow_nested"),
        json!({"kind": "step_workflow", "step": "ping"})
    );
}

#[test]
fn the_yaml_profile_refuses_and_accepts_as_written() {
    const STEP: &str = r#"prepare: {kind: cmd, command: {argv: ["true"]}}"#;
    let bundle = WorkflowBundle::valid();
    for (case, source) in [
        (
            "duplicate mapping key",
            format!("schemaVersion: 1\nschemaVersion: 1\nsteps: {{{STEP}}}\n"),
        ),
        (
            "duplicate step id",
            format!("schemaVersion: 1\nsteps: {{{STEP}, {STEP}}}\n"),
        ),
        (
            "non-string key",
            "schemaVersion: 1\nsteps: {1: {kind: cmd, command: {argv: [\"true\"]}}}\n"
                .to_owned(),
        ),
        (
            "anchor",
            format!("schemaVersion: 1\ndescription: &description text\nsteps: {{{STEP}}}\n"),
        ),
        (
            "merge key",
            "schemaVersion: 1\nsteps: {prepare: {<<: {cwd: work}, kind: cmd, command: {argv: [\"true\"]}}}\n".to_owned(),
        ),
        (
            "second document",
            format!("schemaVersion: 1\nsteps: {{{STEP}}}\n---\nschemaVersion: 1\nsteps: {{{STEP}}}\n"),
        ),
        (
            "non-JSON floating point",
            format!("schemaVersion: 1\ndescription: .nan\nsteps: {{{STEP}}}\n"),
        ),
        (
            "plain float description",
            format!("schemaVersion: 1\ndescription: 1.\nsteps: {{{STEP}}}\n"),
        ),
    ] {
        bundle.replace_workflow(&source);
        let output = validate(&bundle, true);
        assert_eq!(
            refused_validation_location(&output, case, "forbidden_yaml"),
            json!({"kind": "workflow"}),
            "{case}",
        );
    }

    for (case, source) in [
        (
            "leading zero and legacy boolean spelling",
            format!("schemaVersion: 01\ndescription: yes\nsteps: {{{STEP}}}\n"),
        ),
        (
            "hexadecimal integer",
            format!("schemaVersion: 0x1\ndescription: +.nan\nsteps: {{{STEP}}}\n"),
        ),
        (
            "tag directive",
            format!("%TAG !e! tag:example.com,2026:\n---\nschemaVersion: 1\nsteps: {{{STEP}}}\n"),
        ),
        (
            "byte-order mark",
            format!("\u{feff}schemaVersion: 1\nsteps: {{{STEP}}}\n"),
        ),
        (
            "explicit core tags",
            "schemaVersion: !!int 1\ndescription: !!str true\nsteps: !!map {prepare: !!map {kind: cmd, command: !!map {argv: !!seq [\"true\"]}}}\n".to_owned(),
        ),
    ] {
        bundle.replace_workflow(&source);
        let output = validate(&bundle, true);
        let report = validation_report(&output, case);
        assert!(output.status.success(), "{case}: {report}");
        assert_eq!(report["outcome"], "valid", "{case}: {report}");
    }
}

#[test]
fn file_output_media_type_parameters_allow_horizontal_separators_and_unicode() {
    let bundle = WorkflowBundle::valid();
    let source = fs::read_to_string(bundle.workflow_path()).expect("workflow should be readable");
    for (parameters, accepted) in [
        (";version=1", true),
        (" ;\tversion=雪", true),
        (";version=one\u{0001}two", false),
        ("\u{000b};version=1", false),
    ] {
        let media_type = format!("application/octet-stream{parameters}");
        let quoted = json!(media_type).to_string();
        bundle.replace_workflow(
            &source.replace("mediaType: text/plain", &format!("mediaType: {quoted}")),
        );
        let output = validate(&bundle, true);
        if accepted {
            let report = validation_report(&output, &quoted);
            assert!(output.status.success(), "{quoted}: {report}");
            assert_eq!(report["outcome"], "valid", "{quoted}: {report}");
        } else {
            let location =
                refused_validation_location(&output, &quoted, "invalid_workflow_structure");
            assert_eq!(location["kind"], "workflow", "{quoted}: {location}");
            assert_eq!(
                location["field"], "steps.prepare.outputs.artifact.mediaType",
                "{quoted}: {location}"
            );
            assert_eq!(location["rule"], "pattern", "{quoted}: {location}");
        }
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
fn semantic_refusals_name_their_code_and_location() {
    let bundle = WorkflowBundle::valid();
    const WORK: &str = "schemaVersion: 1\nsteps:\n  work: {kind: cmd, command: {argv: ['true']}}\n";
    const PRODUCER: &str = r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: ["true"]}
    outputs:
      report: {kind: text, from: path, path: report.txt}
"#;
    const FINALIZER: &str = r#"finalizers:
  cleanup:
    kind: cmd
    when: [failed]
    command: {argv: ["true"]}
    outputs:
      report: {kind: text, from: path, path: report.txt}
"#;
    let subject = |input| format!("{WORK}inputs: {{payload: {{kind: json}}}}\nsubject: {input}\n");
    let condition = |predicate: &str| {
        format!(
            "schemaVersion: 1\ninputs: {{request: {{kind: text}}}}\nsteps:\n  work:\n    kind: cmd\n    command: {{argv: ['true']}}\n    condition: {predicate}\n"
        )
    };
    // The comparison under the negations is one more level of the condition.
    let negated = |negations: usize| {
        condition(&format!(
            "{}{{equals: [{{ref: inputs.request}}, {{value: x}}]}}{}",
            "{not: ".repeat(negations),
            "}".repeat(negations),
        ))
    };

    fs::write(
        bundle.root.join("stage.yaml"),
        format!(
            "{WORK}inputs: {{ticket: {{kind: text}}, evidence: {{kind: attachments, optional: true}}}}\n"
        ),
    )
    .expect("child workflow should be written");
    fs::write(
        bundle.root.join("reserved.yaml"),
        format!("{PRODUCER}exports: {{outcome: {{ref: outputs.work.report}}}}\n"),
    )
    .expect("child workflow with a reserved export should be written");
    let parent = |child, inputs, on| {
        format!(
            "schemaVersion: 1\ninputs: {{ticket: {{kind: text}}, policy: {{kind: json}}}}\nsteps:\n  design:\n    kind: workflow\n    workflow: {child}\n    inputs: {inputs}\n    on: {on}\n"
        )
    };
    let routes = "{succeeded: exit.succeeded, failed: exit.failed}";
    let ticket = "{ticket: {ref: inputs.ticket}}";
    let edge_location =
        |outcome| json!({"kind": "step_edge", "step": "design", "outcome": outcome});
    let child_input_location =
        |input| json!({"kind": "step_input", "step": "design", "input": input});

    let mut at_node_limit = capacity_workflow(0, 128, "");
    at_node_limit.push_str("finalizers:\n");
    for index in 0..128 {
        writeln!(
            at_node_limit,
            "  finalizer{index}: {{kind: cmd, command: {{argv: ['true']}}}}"
        )
        .unwrap();
    }
    let namespace = json!({"kind": "workflow_namespace"});
    let export = json!({"kind": "export", "export": "report"});
    let step_input = json!({"kind": "step_input", "step": "work", "input": "report"});
    let subject_location = json!({"kind": "workflow", "key": "subject"});
    let condition_location = json!({"kind": "step_condition", "step": "work"});
    for (source, code, location) in [
        (
            "schemaVersion: 1\nsteps:\n  work: {kind: cmd, command: {argv: ['true']}, dependsOn: [work]}\n".to_owned(),
            "self_dependency",
            json!({"kind": "step_dependency", "step": "work", "index": 0}),
        ),
        (
            "schemaVersion: 1\nsteps:\n  first: {kind: cmd, command: {argv: ['true']}, dependsOn: [second]}\n  second: {kind: cmd, command: {argv: ['true']}, dependsOn: [first]}\n".to_owned(),
            "dependency_cycle",
            json!({"kind": "workflow_graph"}),
        ),
        (
            format!("{PRODUCER}      second: {{kind: text, from: path, path: report.txt}}\n"),
            "duplicate_output_path",
            json!({"kind": "step_output", "step": "work", "output": "second"}),
        ),
        (
            format!("{PRODUCER}    failurePolicy: advisory\nexports: {{report: {{ref: outputs.work.report}}}}\n"),
            "advisory_export_target",
            export.clone(),
        ),
        (
            format!("{WORK}exports: {{report: {{ref: outputs.work.missing}}}}\n"),
            "invalid_export_target",
            export.clone(),
        ),
        (
            format!("{WORK}  consumer: {{kind: cmd, command: {{argv: ['true']}}, inputs: {{report: {{ref: outputs.work.missing}}}}}}\n"),
            "unknown_output",
            json!({"kind": "step_input", "step": "consumer", "input": "report"}),
        ),
        (
            format!("schemaVersion: 1\nsteps:\n  work: {{kind: cmd, command: {{argv: ['true']}}, inputs: {{report: {{ref: outputs.cleanup.report}}}}}}\n{FINALIZER}"),
            "cross_phase_output_reference",
            step_input,
        ),
        (
            format!("{WORK}{FINALIZER}exports: {{report: {{ref: outputs.cleanup.report}}}}\n"),
            "finalizer_export_trigger",
            export,
        ),
        (subject("missing"), "subject_input_undeclared", subject_location.clone()),
        (subject("payload"), "subject_input_not_text", subject_location),
        (condition("{equals: [{value: x}, {value: x}]}"), "invalid_condition", condition_location.clone()),
        (negated(16), "condition_limit_exceeded", condition_location),
        (
            parent("stage.yaml", ticket, "{succeeded: review, failed: exit.failed}"),
            "edge_target_unknown",
            edge_location("succeeded"),
        ),
        (
            parent("stage.yaml", ticket, "{succeeded: exit.succeeded, failed: exit.failed, shipped: exit.failed}"),
            "edge_outcome_undeclared",
            edge_location("shipped"),
        ),
        (
            parent("stage.yaml", ticket, "{succeeded: exit.shipped, failed: exit.failed}"),
            "edge_exit_undeclared",
            edge_location("succeeded"),
        ),
        (
            format!("{}  finish: {{kind: workflow, workflow: stage.yaml, inputs: {ticket}, on: {routes}}}\n", parent("stage.yaml", ticket, routes)),
            "step_unreachable",
            json!({"kind": "step", "step": "finish"}),
        ),
        (
            format!("{at_node_limit}  extra: {{kind: cmd, command: {{argv: ['true']}}}}\n"),
            "too_many_workflow_nodes",
            namespace.clone(),
        ),
        (
            format!("{WORK}finalizers:\n  work: {{kind: cmd, command: {{argv: ['true']}}}}\n"),
            "duplicate_workflow_node_id",
            namespace,
        ),
        (
            parent("stage.yaml", "{extra: {ref: inputs.ticket}}", routes),
            "child_input_undeclared",
            child_input_location("extra"),
        ),
        (
            parent("stage.yaml", "{}", routes),
            "child_input_missing",
            child_input_location("ticket"),
        ),
        (
            parent("stage.yaml", "{ticket: {ref: inputs.policy}}", routes),
            "child_input_type_mismatch",
            child_input_location("ticket"),
        ),
        (
            parent("stage.yaml", "{evidence: {ref: inputs.ticket}, ticket: {ref: inputs.ticket}}", routes),
            "child_input_unsupported",
            child_input_location("evidence"),
        ),
        (
            parent("reserved.yaml", "{}", routes),
            "child_export_reserved",
            json!({"kind": "step_workflow", "step": "design"}),
        ),
    ] {
        bundle.replace_workflow(&source);
        let output = validate(&bundle, true);
        assert_eq!(refused_validation_location(&output, code, code), location, "{code}");
    }

    bundle.replace_workflow(&negated(15));
    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    bundle.replace_workflow(&at_node_limit);
    let output = validate(&bundle, true);
    let report = validation_report(&output, "combined workflow node limit");
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["outcome"], "valid");
    assert_eq!(report["stepCount"], 128);
    assert_eq!(report["finalizerCount"], 128);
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

    for (case, workflow, expected) in [
        (
            "unknown step kind",
            "schemaVersion: 1\nsteps:\n  build:\n    kind: shell\n    command: {argv: [\"true\"]}\n",
            json!({"kind": "workflow", "field": "steps.build.kind", "rule": "enum", "expected": ["cmd", "agent", "workflow"]}),
        ),
        (
            "invalid outcome edge",
            "schemaVersion: 1\noutcomes: [done, failed]\nsteps:\n  design:\n    kind: workflow\n    workflow: design.yaml\n    on: {done: 5, failed: exit.failed}\n",
            json!({"kind": "workflow", "field": "steps.design.on.done", "rule": "type", "expected": ["string", "object"]}),
        ),
        (
            "missing steps",
            "schemaVersion: 1\n",
            json!({"kind": "workflow", "field": "steps", "rule": "missing_field"}),
        ),
    ] {
        bundle.replace_workflow(workflow);
        let output = validate(&bundle, true);
        assert_eq!(
            refused_validation_location(&output, case, "invalid_workflow_structure"),
            expected,
            "{case}",
        );
    }
}

#[test]
fn tree_validation_reports_the_roots_effective_secrets() {
    let tree = tempfile::tempdir().expect("temporary tree should be created");
    let root = tree.path().join("workflow.yaml");
    let tree_path = tree.path().to_str().expect("tree path should be UTF-8");
    let validate_tree = || {
        let output = run(&["workflow", "validate", tree_path, "--json"]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let source = "schemaVersion: 1\nsteps:\n  prepare: {kind: cmd, command: {argv: [\"true\"]}}\n";
    fs::write(&root, source).expect("root workflow should be written");
    assert!(validate_tree().get("requiresSecrets").is_none());

    fs::write(
        &root,
        format!("{source}requires:\n  secrets: {{DEPLOY_KEY: {{}}, SIGNING_KEY: {{as: org}}}}\n"),
    )
    .expect("root workflow should declare its secrets");
    fs::write(
        tree.path().join("stage.yaml"),
        format!("{source}requires:\n  secrets: {{DEPLOY_KEY: {{as: member}}}}\n"),
    )
    .expect("stage workflow should narrow its secrets");
    assert_eq!(
        validate_tree()["requiresSecrets"],
        serde_json::json!({"DEPLOY_KEY": {"as": "any"}, "SIGNING_KEY": {"as": "org"}})
    );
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
                "codex"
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
fn a_retired_integration_is_refused_in_a_root_workflow() {
    let bundle = WorkflowBundle::valid();
    let source = fs::read_to_string(bundle.workflow_path()).expect("workflow should be readable");
    bundle.replace_workflow(&format!(
        "{source}requires:\n  integrations:\n    buildkite: {{}}\n"
    ));

    let output = validate(&bundle, true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "invalid_workflow_structure");
    assert_eq!(
        diagnostics[0]["location"]["field"],
        "requires.integrations.buildkite"
    );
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
fn private_environment_passthrough_names_are_refused_at_root_and_node() {
    let bundle = WorkflowBundle::valid();
    let workflow = |root: &str, node: &str| {
        format!(
            "schemaVersion: 1\nenvironmentPassthrough: [{root}]\nsteps:\n  inspect:\n    kind: cmd\n    environmentPassthrough: [{node}]\n    command: {{argv: [\"true\"]}}\n"
        )
    };
    let allowed = "USEFUL_LINEAR_ACCESS_TOKEN";
    bundle.replace_workflow(&workflow(allowed, allowed));
    let output = validate(&bundle, true);
    assert!(output.status.success(), "{output:?}");

    for name in [
        "GITHUB_TOKEN",
        "SSH_AUTH_SOCK",
        "GIT_TRACE_CURL",
        "GIT_CONFIG_KEY_0",
        "USEFUL_RUNNER_X",
        "SCHERZO_CONTINUATION_CONTEXT",
    ] {
        for (source, field) in [
            (workflow(name, ""), "environmentPassthrough[0]"),
            (
                workflow(allowed, name),
                "steps.inspect.environmentPassthrough[0]",
            ),
        ] {
            bundle.replace_workflow(&source);
            let output = validate(&bundle, true);
            assert_eq!(
                output.status.code(),
                Some(1),
                "{name} at {field}: {output:?}"
            );
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            let diagnostics = report["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 1, "{name} at {field}: {report}");
            assert_eq!(diagnostics[0]["code"], "invalid_workflow_structure");
            assert_eq!(
                diagnostics[0]["location"],
                serde_json::json!({"kind": "workflow", "field": field, "rule": "form"}),
                "{name} at {field}"
            );
        }
    }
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
fn an_external_wait_with_a_missing_or_invalid_rule_is_reported_at_its_edge() {
    let bundle = WorkflowBundle::valid();
    fs::write(
        bundle.root.join("merge.yaml"),
        r#"schemaVersion: 1
outcomes: [admitted, landed, failed]
outcome: {from: outputs.decide.verdict, onFailure: failed}
steps:
  decide:
    kind: cmd
    command: {argv: ["true"]}
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
      pullRequest: {kind: text, from: path, path: pull-request.txt}
exports:
  pullRequest: {ref: outputs.decide.pullRequest}
"#,
    )
    .expect("child workflow should be written");
    let workflow = |wait_rule: &str| {
        format!(
            r#"schemaVersion: 1
outcomes: [landed, failed]
inputs:
  ticket: {{kind: text}}
  policy: {{kind: json}}
steps:
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      admitted:
        wait: external
        then: merge
{wait_rule}      landed: exit.landed
      failed: exit.failed
"#
        )
    };
    let rule = |source, condition| {
        format!(
            "        rule:\n          source: {source}\n          event: pull_request.queue_settled\n          where: '{condition}'\n"
        )
    };
    let text_input = "event.pullRequest == inputs.ticket";
    let location = json!({"kind": "step_edge", "step": "merge", "outcome": "admitted"});
    for (case, wait_rule, code) in [
        ("missing rule", String::new(), "wait_rule_required"),
        (
            "invalid source",
            rule("um", text_input),
            "wait_rule_invalid",
        ),
        (
            "invalid expression",
            rule("github", "event.x != run.id"),
            "wait_rule_invalid",
        ),
        (
            "JSON input reference",
            rule("github", "event.pullRequest == inputs.policy"),
            "wait_rule_reference_invalid",
        ),
        (
            "waiting step output reference",
            rule("github", "event.pullRequest == outputs.merge.pullRequest"),
            "wait_rule_reference_invalid",
        ),
    ] {
        bundle.replace_workflow(&workflow(&wait_rule));
        let output = validate(&bundle, true);
        assert_eq!(
            refused_validation_location(&output, case, code),
            location,
            "{case}"
        );
    }

    bundle.replace_workflow(&workflow(&rule("github", text_input)));
    let output = validate(&bundle, true);
    let report = validation_report(&output, "wait rule referring to a text input");
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["outcome"], "valid");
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

    let invalid_utf8 = WorkflowBundle::valid();
    fs::write(invalid_utf8.workflow_path(), b"schemaVersion: \xff\n")
        .expect("workflow should be replaced with invalid UTF-8");
    let output = validate(&invalid_utf8, true);
    assert_eq!(
        refused_validation_location(&output, "invalid UTF-8", "malformed_yaml"),
        json!({"kind": "workflow"}),
    );

    let oversized = WorkflowBundle::valid();
    let source =
        fs::read_to_string(oversized.workflow_path()).expect("workflow should be readable");
    let size_limit = 1024 * 1024;
    let padded = format!("{source}#{}\n", "x".repeat(size_limit - source.len() - 2));
    assert_eq!(padded.len(), size_limit);
    oversized.replace_workflow(&padded);
    let output = validate(&oversized, true);
    let report = validation_report(&output, "1 MiB workflow");
    assert!(output.status.success(), "{report}");
    assert_eq!(report["outcome"], "valid", "{report}");
    oversized.replace_workflow(&format!("{padded}#"));

    let deeply_nested = WorkflowBundle::valid();
    let source =
        fs::read_to_string(deeply_nested.workflow_path()).expect("workflow should be readable");
    let nested = |depth| {
        source.replace(
            &format!("description: {WORKFLOW_SENTINEL}"),
            &format!("description: {}{}", "[".repeat(depth), "]".repeat(depth)),
        )
    };
    deeply_nested.replace_workflow(&nested(100));
    let output = validate(&deeply_nested, true);
    let location =
        refused_validation_location(&output, "nesting depth 100", "invalid_workflow_structure");
    assert_eq!(location["kind"], "workflow", "{location}");
    deeply_nested.replace_workflow(&nested(101));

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
            .candidate_output()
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
        .candidate_output()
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
fn agent_profile_replacement_document_refusals_name_the_field() {
    let bundle = WorkflowBundle::valid();
    let document = bundle.root.join("profiles.yaml");
    let document = document.to_str().unwrap();
    for (case, source, location) in [
        (
            "extra steps member",
            "schemaVersion: 1\nagentProfiles:\n  coding:\n    harness:\n      kind: pi\n      config: {model: example/pi, thinking: low}\nsteps: {}\n",
            json!({"kind": "agent_profile_replacement", "field": "steps", "rule": "unknown_field"}),
        ),
        (
            "Claude Code config missing its model",
            "schemaVersion: 1\nagentProfiles:\n  coding:\n    harness:\n      kind: claude_code\n      config: {effort: high}\n",
            json!({"kind": "agent_profile_replacement", "field": "agentProfiles.coding.harness.config.model", "rule": "missing_field"}),
        ),
        (
            "empty profile mapping",
            "schemaVersion: 1\nagentProfiles: {}\n",
            json!({"kind": "agent_profile_replacement", "field": "agentProfiles", "rule": "count"}),
        ),
        (
            "malformed YAML",
            "schemaVersion: 1\nagentProfiles: [\n",
            json!({"kind": "agent_profile_replacement"}),
        ),
    ] {
        fs::write(document, source).expect("replacement document should be written");
        let output = validate_with_arguments(&bundle, true, &["--agent-profiles", document]);
        assert_eq!(
            refused_validation_location(&output, case, "invalid_replacement_document"),
            location,
            "{case}",
        );
    }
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
