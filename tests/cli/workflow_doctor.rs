use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::grant::{
    ENDED_RUNNER_ID, Git, IDENTITY_ID, LIST_FIRST_PAGE, NATIVE_GRANT_ID, OAUTH_GRANT_ID,
    ORGANIZATION_ID, READ_ACME, READ_SERVED, REVOKED_OAUTH_GRANT_ID, RUNNER_ID, SENTINEL,
    native_grant_in_use, oauth_grant, organization, page, predating_served,
    serving_organization_providers,
};
use super::{
    CREDENTIALS_FILE_VARIABLE, ScriptedServer, assert_no_secret_output,
    deployment_environment_with_issuer, fake_git, header_value, json_http_response,
    private_credential_directory, problem_http_response, run_with_env_from,
    write_credential_fixture_for_deployment,
};

// An edge-scheduled workflow holds only `workflow` steps, so the root file's agent and
// command nodes are finalizers.
const MAIN_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [LINEAR_API_KEY, MERGIFY_TOKEN, CARGO_TARGET_DIR, CLAUDE_CONFIG_DIR]
agentProfiles:
  reviewing:
    harness:
      kind: claude_code
      config:
        model: claude-opus-4-1
        effort: xhigh
steps:
  stage:
    kind: workflow
    workflow: stage.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
finalizers:
  review:
    kind: agent
    agent:
      profile: reviewing
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
  summarize:
    kind: agent
    after: [review]
    agent:
      profile: reviewing
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
  notify:
    kind: cmd
    command:
      argv: ["./notify"]
"#;

const STAGE_WORKFLOW: &str = r#"schemaVersion: 1
agentProfiles:
  coding:
    harness:
      kind: codex
      config:
        model: gpt-5.4
        effort: xhigh
  repairing:
    harness:
      kind: pi
      config:
        model: openai/gpt-5
        thinking: high
steps:
  implement:
    kind: agent
    recovery:
      retries: 1
      handler:
        kind: agent
        profile: repairing
        prompt: prompts/recovery.md
    agent:
      profile: coding
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
  check:
    kind: cmd
    dependsOn: [implement]
    command:
      argv: ["./check"]
finalizers:
  cleanup:
    kind: cmd
    command:
      argv: ["./cleanup"]
"#;

// A root workflow's blocks: required tools, bindings of every kind and a Linear mirror.
const ROOT_WORKFLOW: &str = r#"schemaVersion: 1
requires:
  tools: [git, gh, glab, python3]
bindings:
  connection: {kind: connection}
  linearTeam: {kind: linear.team}
  done: {kind: linear.state, default: Done}
  repository: {kind: github.repository}
mirror:
  linear:
    issue: inputs.ticket
    onOutcome:
      succeeded: {state: $done}
environmentPassthrough: [LINEAR_API_KEY]
inputs:
  ticket:
    kind: text
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

// The scenario's root workflow: Linear and GitHub from its root blocks, two stage files.
const SCENARIO_ROOT_WORKFLOW: &str = r#"schemaVersion: 1
requires:
  tools: [git, gh]
bindings:
  linearTeam: {kind: linear.team}
  done: {kind: linear.state, default: Done}
  repository: {kind: github.repository}
mirror:
  linear:
    issue: inputs.ticket
    onOutcome:
      succeeded: {state: $done}
environmentPassthrough: [LINEAR_API_KEY, BUILDKITE_API_TOKEN]
inputs:
  ticket:
    kind: text
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      succeeded: build
      failed: exit.failed
  build:
    kind: workflow
    workflow: build.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
"#;

// A stage file of the scenario: a Claude Code agent step and a command step.
const SCENARIO_STAGE_WORKFLOW: &str = r#"schemaVersion: 1
agentProfiles:
  writing:
    harness:
      kind: claude_code
      config:
        model: claude-opus-4-1
        effort: xhigh
steps:
  draft:
    kind: agent
    agent:
      profile: writing
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
  check:
    kind: cmd
    dependsOn: [draft]
    command:
      argv: ["./check"]
"#;

// An `origin` address carrying a credential, which no report may repeat.
const SECRET_ORIGIN: &str = "https://user:synthetic-secret@github.com/o/r.git";

struct WorkflowTree {
    _temporary: TempDir,
    root: PathBuf,
}

impl WorkflowTree {
    /// `main.yaml` running `stage.yaml`, with the prompts their agents read.
    fn new() -> Self {
        Self::with_files(&[
            ("main.yaml", MAIN_WORKFLOW),
            ("stage.yaml", STAGE_WORKFLOW),
            ("prompts/system.md", "System prompt."),
            ("prompts/message.md", "Message."),
            ("prompts/recovery.md", "Recovery prompt."),
        ])
    }

    /// A source root holding the given files by source-root-relative path.
    fn with_files(files: &[(&str, &str)]) -> Self {
        let temporary = tempfile::tempdir().expect("temporary source root should exist");
        let root = temporary.path().join("source");
        fs::create_dir_all(root.join("prompts")).expect("prompt directory should exist");
        for &(path, contents) in files {
            fs::write(root.join(path), contents).expect("workflow source should be written");
        }
        Self {
            _temporary: temporary,
            root,
        }
    }

    fn root_argument(&self) -> &str {
        self.root
            .to_str()
            .expect("temporary source root should be UTF-8")
    }

    fn run(&self, arguments: &[&str]) -> Output {
        run_in_source_root(&self.root, arguments)
    }
}

/// Runs `useful` from the source root with no stored session and no deployment named, so the
/// production deployment is loaded and nothing can be read from it.
fn run_in_source_root(root: &Path, arguments: &[&str]) -> Output {
    run_with_env_from(arguments, &[], Some(root))
}

/// The doctor of `tree`'s `main.yaml`, run by a caller who is not signed in.
fn doctor(tree: &WorkflowTree, json: bool) -> Output {
    let mut arguments = vec![
        "workflow",
        "doctor",
        "main.yaml",
        "--source-root",
        tree.root_argument(),
    ];
    if json {
        arguments.push("--json");
    }
    tree.run(&arguments)
}

/// Asserts that the doctor said, in one line on standard error, that Cloud was not asked and how
/// to sign in.
fn assert_not_asked(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("useful account login"), "{stderr}");
}

fn step(id: &str) -> Value {
    json!({"kind": "step", "id": id})
}

fn finalizer(id: &str) -> Value {
    json!({"kind": "finalizer", "id": id})
}

fn recovery_handler(id: &str) -> Value {
    json!({"kind": "recovery_handler", "id": id})
}

#[test]
fn workflow_doctor_reports_tree_credentials_as_json() {
    let tree = WorkflowTree::new();

    let output = doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    assert!(!stdout.contains("CARGO_TARGET_DIR"));
    let report: Value = serde_json::from_str(&stdout).expect("report should be JSON");
    assert_eq!(report["schemaVersion"], 1);
    assert_eq!(report["command"], "useful workflow doctor");
    assert_eq!(report["deployment"], Value::Null);
    assert!(report.get("checks").is_none());
    assert_eq!(report["workflows"], json!(["main.yaml", "stage.yaml"]));

    let requirements = report["requirements"]
        .as_array()
        .expect("requirements should be an array");
    let kinds = requirements
        .iter()
        .map(|requirement| requirement["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["linear", "claude_code", "codex"]);
    for requirement in requirements {
        assert_eq!(requirement["state"], "unverified");
        let expected_code = if requirement["kind"] == "linear" {
            "not_checked"
        } else {
            "runner_unverified"
        };
        assert_eq!(requirement["code"], expected_code);
        assert!(
            !requirement["nextAction"]
                .as_str()
                .expect("next action should be text")
                .is_empty()
        );
    }
    assert_eq!(
        requirements[0]["origins"],
        json!([
            {"declaration": "forwarded_variable", "workflow": "main.yaml", "name": "LINEAR_API_KEY"},
        ])
    );
    assert_eq!(
        requirements[1]["origins"],
        json!([
            {"declaration": "agent_profile", "workflow": "main.yaml", "node": finalizer("review"), "name": "reviewing"},
            {"declaration": "agent_profile", "workflow": "main.yaml", "node": finalizer("summarize"), "name": "reviewing"},
            {"declaration": "forwarded_variable", "workflow": "main.yaml", "name": "CLAUDE_CONFIG_DIR"},
        ])
    );
    assert_eq!(
        requirements[2]["origins"],
        json!([
            {"declaration": "agent_profile", "workflow": "stage.yaml", "node": step("implement"), "name": "coding"},
        ])
    );
    let action = next_action(&requirements[2]);
    assert!(
        action.contains("useful account credential connect openai"),
        "{action}"
    );

    assert_eq!(
        report["unknown"],
        json!([
            {"declaration": "command", "workflow": "main.yaml", "node": finalizer("notify")},
            {"declaration": "agent", "workflow": "main.yaml", "node": finalizer("review")},
            {"declaration": "agent", "workflow": "main.yaml", "node": finalizer("summarize")},
            {"declaration": "forwarded_variable", "workflow": "main.yaml", "name": "MERGIFY_TOKEN"},
            {"declaration": "command", "workflow": "stage.yaml", "node": step("check")},
            {"declaration": "command", "workflow": "stage.yaml", "node": finalizer("cleanup")},
            {"declaration": "agent", "workflow": "stage.yaml", "node": step("implement")},
            {"declaration": "agent", "workflow": "stage.yaml", "node": recovery_handler("implement")},
            {"declaration": "pi_harness", "workflow": "stage.yaml", "node": recovery_handler("implement")},
            {"declaration": "repository", "name": "origin"},
        ])
    );
    assert_eq!(
        report["summary"],
        json!({"met": 0, "missing": 0, "needsAttention": 0, "unverified": 3, "unknown": 10})
    );
}

#[test]
fn workflow_doctor_human_report_names_requirements_and_origins() {
    let tree = WorkflowTree::new();

    let output = doctor(&tree, false);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    assert!(!stdout.contains("CARGO_TARGET_DIR"));
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    for field in [
        "kind: linear",
        "kind: claude_code",
        "kind: codex",
        "state: unverified",
        "code: not_checked",
        "code: runner_unverified",
        "── summary ──",
        "unverified: 3",
        "unknown: 10",
    ] {
        assert!(lines.contains(&field), "{field} missing from:\n{stdout}");
    }
    assert!(!lines.contains(&"kind: github"));
    assert!(!lines.contains(&"kind: gitlab"));
    for (workflow, node) in [
        ("main.yaml", "finalizer review"),
        ("main.yaml", "finalizer summarize"),
        ("main.yaml", "CLAUDE_CONFIG_DIR"),
        ("main.yaml", "LINEAR_API_KEY"),
        ("stage.yaml", "step implement"),
    ] {
        assert!(
            lines.iter().any(|line| line.starts_with("needed by:")
                && line.contains(workflow)
                && line.contains(node)),
            "origin {workflow} {node} missing from:\n{stdout}"
        );
    }
    for entry in [
        "finalizer notify",
        "MERGIFY_TOKEN",
        "step check",
        "finalizer cleanup",
        "recovery handler implement",
    ] {
        assert!(
            stdout.contains(entry),
            "unknown {entry} missing from:\n{stdout}"
        );
    }
}

#[test]
fn workflow_doctor_reads_root_bindings_mirror_and_tools() {
    let tree = WorkflowTree::with_files(&[("main.yaml", ROOT_WORKFLOW)]);

    let output = doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let report: Value = serde_json::from_slice(&output.stdout).expect("report should be JSON");
    assert_eq!(report["workflows"], json!(["main.yaml"]));
    let requirements = report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .map(|requirement| (requirement["kind"].clone(), requirement["origins"].clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        requirements,
        [
            (
                json!("github"),
                json!([
                    {"declaration": "binding", "workflow": "main.yaml", "name": "repository"},
                    {"declaration": "required_tool", "workflow": "main.yaml", "name": "gh"},
                ])
            ),
            (
                json!("gitlab"),
                json!([
                    {"declaration": "required_tool", "workflow": "main.yaml", "name": "glab"},
                ])
            ),
            (
                json!("linear"),
                json!([
                    {"declaration": "forwarded_variable", "workflow": "main.yaml", "name": "LINEAR_API_KEY"},
                    {"declaration": "binding", "workflow": "main.yaml", "name": "done"},
                    {"declaration": "binding", "workflow": "main.yaml", "name": "linearTeam"},
                    {"declaration": "mirror", "workflow": "main.yaml"},
                ])
            ),
        ]
    );
    assert_eq!(
        report["unknown"],
        json!([
            {"declaration": "command", "workflow": "main.yaml", "node": step("build")},
            {"declaration": "connection_binding", "workflow": "main.yaml", "name": "connection"},
            {"declaration": "repository", "name": "origin"},
        ])
    );
    assert_eq!(
        report["summary"],
        json!({"met": 0, "missing": 0, "needsAttention": 0, "unverified": 3, "unknown": 3})
    );

    let human = doctor(&tree, false);

    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    for field in ["kind: github", "kind: gitlab", "kind: linear"] {
        assert!(lines.contains(&field), "{field} missing from:\n{stdout}");
    }
    for origin in ["repository", "gh", "glab", "done", "linearTeam", "mirror"] {
        assert!(
            lines.iter().any(|line| line.starts_with("needed by:")
                && line.contains("main.yaml")
                && line.split_whitespace().any(|word| word == origin)),
            "origin {origin} missing from:\n{stdout}"
        );
    }
    assert!(
        lines
            .iter()
            .any(|line| !line.starts_with("needed by:") && line.ends_with("connection")),
        "connection binding missing from:\n{stdout}"
    );
    for tool in ["git", "python3"] {
        assert!(
            !stdout.split_whitespace().any(|word| word == tool),
            "{tool} should not be reported:\n{stdout}"
        );
    }
}

#[test]
fn workflow_doctor_rejects_a_child_that_does_not_resolve() {
    let tree = WorkflowTree::new();
    fs::write(
        tree.root.join("stage.yaml"),
        "schemaVersion: 1\nsteps:\n  broken:\n    kind: cmd\n",
    )
    .expect("broken child should be written");

    for json in [false, true] {
        let mut doctor_arguments = vec![
            "workflow",
            "doctor",
            "main.yaml",
            "--source-root",
            tree.root_argument(),
        ];
        let mut validate_arguments = vec![
            "workflow",
            "validate",
            "--source-root",
            tree.root_argument(),
            "main.yaml",
        ];
        if json {
            doctor_arguments.push("--json");
            validate_arguments.push("--json");
        }

        let rejected = tree.run(&doctor_arguments);
        let validation = tree.run(&validate_arguments);

        assert_eq!(rejected.status.code(), Some(1), "{rejected:?}");
        assert_eq!(validation.status.code(), Some(1), "{validation:?}");
        assert!(!rejected.stdout.is_empty());
        assert_eq!(rejected.stdout, validation.stdout);
        assert_eq!(rejected.stderr, validation.stderr);
    }
}

#[test]
fn workflow_doctor_bounds_its_files_by_their_git_repository() {
    let tree = WorkflowTree::new();
    fs::create_dir(tree.root.join(".git")).expect("Git marker should be created");
    let git = Git::new();
    let doctor = |options: &[&str]| {
        let mut arguments = vec!["workflow", "doctor", "main.yaml"];
        arguments.extend_from_slice(options);
        arguments.push("--json");
        run_with_env_from(&arguments, &[("PATH", git_path(&git.0))], Some(&tree.root))
    };
    let bounded = doctor(&["--source-root", tree.root_argument()]);
    assert_eq!(bounded.status.code(), Some(0), "{bounded:?}");
    assert!(
        !git.invocations()
            .contains(&"rev-parse --show-toplevel".to_owned()),
        "Git was asked for a root --source-root names"
    );

    let found = doctor(&[]);

    assert_eq!(found.status.code(), Some(0), "{found:?}");
    assert_not_asked(&found);
    assert!(
        git.invocations()
            .contains(&"rev-parse --show-toplevel".to_owned()),
        "Git was not asked for the root"
    );
    let (bounded, found) = (json_report(&bounded), json_report(&found));
    for field in ["workflows", "requirements", "unknown"] {
        assert_eq!(found[field], bounded[field], "{field}");
    }

    fs::remove_dir(tree.root.join(".git")).expect("Git marker should be removed");
    let refused = doctor(&[]);

    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--source-root"),
        "{refused:?}"
    );
}

#[test]
fn workflow_doctor_of_a_directory_derives_its_tree_from_its_workflow_yaml() {
    let tree = WorkflowTree::with_files(&[
        ("workflow.yaml", MAIN_WORKFLOW),
        ("stage.yaml", STAGE_WORKFLOW),
        ("prompts/system.md", "System prompt."),
        ("prompts/message.md", "Message."),
        ("prompts/recovery.md", "Recovery prompt."),
    ]);
    let elsewhere = tempfile::tempdir().expect("working directory should exist");

    // From another directory, in no repository, and with no --source-root: the directory is its
    // own boundary.
    let output = run_with_env_from(
        &["workflow", "doctor", tree.root_argument(), "--json"],
        &[],
        Some(elsewhere.path()),
    );

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(report["workflows"], json!(["stage.yaml", "workflow.yaml"]));
    let kinds = report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .map(|requirement| requirement["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["linear", "claude_code", "codex"]);
}

/// Runs the scenario's doctor from its source root with a Git whose `origin` remote is
/// `SECRET_ORIGIN`, by a caller who is not signed in.
fn scenario_doctor(json: bool) -> Output {
    let tree = WorkflowTree::with_files(&[
        ("workflow.yaml", SCENARIO_ROOT_WORKFLOW),
        ("design.yaml", SCENARIO_STAGE_WORKFLOW),
        ("build.yaml", SCENARIO_STAGE_WORKFLOW),
        ("prompts/system.md", "System prompt."),
        ("prompts/message.md", "Message."),
    ]);
    let git = fake_git(&format!(
        "if [ \"$1 $2 $3\" = 'remote get-url origin' ]; then echo '{SECRET_ORIGIN}'; else exit 1; fi"
    ));
    let mut arguments = vec!["workflow", "doctor", "workflow.yaml", "--source-root", "."];
    if json {
        arguments.push("--json");
    }
    run_with_env_from(
        &arguments,
        &[(
            "PATH",
            git.path().to_str().expect("fake Git path should be UTF-8"),
        )],
        Some(&tree.root),
    )
}

fn assert_no_origin_address(report: &str) {
    for fragment in ["synthetic-secret", "github.com", "o/r.git"] {
        assert!(
            !report.contains(fragment),
            "{fragment} leaked into:\n{report}"
        );
    }
}

// SC-CREDREADY-1
#[test]
fn workflow_doctor_names_the_repository_provider_from_origin() {
    let output = scenario_doctor(true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    assert_no_origin_address(&stdout);
    let report: Value = serde_json::from_str(&stdout).expect("report should be JSON");
    assert_eq!(
        report["workflows"],
        json!(["build.yaml", "design.yaml", "workflow.yaml"])
    );
    let requirements = report["requirements"]
        .as_array()
        .expect("requirements should be an array");
    for requirement in requirements {
        assert_eq!(requirement["state"], "unverified");
        assert!(
            !requirement["nextAction"]
                .as_str()
                .expect("next action should be text")
                .is_empty()
        );
    }
    let requirements = requirements
        .iter()
        .map(|requirement| (requirement["kind"].clone(), requirement["origins"].clone()))
        .collect::<Vec<_>>();
    assert_eq!(
        requirements,
        [
            (
                json!("github"),
                json!([
                    {"declaration": "binding", "workflow": "workflow.yaml", "name": "repository"},
                    {"declaration": "required_tool", "workflow": "workflow.yaml", "name": "gh"},
                    {"declaration": "repository", "name": "origin"},
                ])
            ),
            (
                json!("linear"),
                json!([
                    {"declaration": "forwarded_variable", "workflow": "workflow.yaml", "name": "LINEAR_API_KEY"},
                    {"declaration": "binding", "workflow": "workflow.yaml", "name": "done"},
                    {"declaration": "binding", "workflow": "workflow.yaml", "name": "linearTeam"},
                    {"declaration": "mirror", "workflow": "workflow.yaml"},
                ])
            ),
            (
                json!("claude_code"),
                json!([
                    {"declaration": "agent_profile", "workflow": "build.yaml", "node": step("draft"), "name": "writing"},
                    {"declaration": "agent_profile", "workflow": "design.yaml", "node": step("draft"), "name": "writing"},
                ])
            ),
        ]
    );
    assert_eq!(
        report["unknown"],
        json!([
            {"declaration": "command", "workflow": "build.yaml", "node": step("check")},
            {"declaration": "agent", "workflow": "build.yaml", "node": step("draft")},
            {"declaration": "command", "workflow": "design.yaml", "node": step("check")},
            {"declaration": "agent", "workflow": "design.yaml", "node": step("draft")},
            {"declaration": "forwarded_variable", "workflow": "workflow.yaml", "name": "BUILDKITE_API_TOKEN"},
        ])
    );

    let human = scenario_doctor(false);

    assert_eq!(human.status.code(), Some(0), "{human:?}");
    assert_not_asked(&human);
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    assert_no_origin_address(&stdout);
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    assert!(lines.contains(&"kind: github"), "{stdout}");
    for absent in ["kind: gitlab", "kind: codex"] {
        assert!(!lines.contains(&absent), "{absent} in:\n{stdout}");
    }
    assert!(
        lines.iter().any(|line| line.starts_with("needed by:")
            && !line.contains(".yaml")
            && line.split_whitespace().any(|word| word == "origin")),
        "repository origin missing from:\n{stdout}"
    );
}

// A tree that needs Linear, by a forwarded key, and Claude Code, by an agent step.
const LINEAR_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [LINEAR_API_KEY]
agentProfiles:
  reviewing:
    harness:
      kind: claude_code
      config:
        model: claude-opus-4-1
        effort: xhigh
steps:
  review:
    kind: agent
    agent:
      profile: reviewing
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
"#;

const SESSION_TOKEN: &str = "doctor-readiness-session-token";
const SERVICE_API_KEY: &str =
    "crd_01k0z6r1w8f4jy2m7q9v3x5abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ORGANIZATION: &str = "acme";

/// A tree of one file, `main.yaml`, holding `workflow`.
fn single_file_tree(workflow: &str) -> WorkflowTree {
    WorkflowTree::with_files(&[
        ("main.yaml", workflow),
        ("prompts/system.md", "System prompt."),
        ("prompts/message.md", "Message."),
    ])
}

/// A Linear connection as Cloud lists it; it requires the `read` scope.
fn linear_connection(status: &str, granted_scopes: &[&str]) -> Value {
    json!({
        "id": "lcn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
        "status": status,
        "credential": super::connection::oauth_integration_credential(status),
        "workspaceId": "workspace-1",
        "workspaceName": "Research",
        "requiredScopes": ["read"],
        "grantedScopes": granted_scopes,
        "stateUpdatesConsented": false,
        "lifecycleGeneration": 1,
        "createdAt": "2026-09-05T12:00:00Z",
        "updatedAt": "2026-09-05T12:01:00Z"
    })
}

/// A GitLab connection as Cloud lists it, in `state` for `credential_reason`.
fn gitlab_connection(state: &str, credential_reason: Option<&str>) -> Value {
    json!({
        "id": "glc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
        "instanceUrl": "https://gitlab.com",
        "state": state,
        "credential": super::connection::integration_credential(
            if state == "disconnected" { "revoked" } else { state },
            credential_reason, "stored", "platform",
        ),
        "version": 3,
        "providerUser": null,
        "token": null,
        "selectedRepositoryIds": [],
        "support": {"state": "unverified", "observedVersion": null},
        "createdAt": "2026-09-05T12:00:00Z",
        "updatedAt": "2026-09-05T12:01:00Z"
    })
}

/// A GitHub App installation as Cloud lists it.
fn github_installation(state: &str) -> Value {
    json!({
        "id": "ghi_01k0z6r1w8f4jy2m7q9v3x5abc",
        "providerInstallationId": "713",
        "providerAccountId": "829",
        "providerAccountLogin": "acme",
        "providerAccountType": "Organization",
        "state": state,
        "credential": super::github::installation_credential(state, false),
        "createdAt": "2026-09-05T12:00:00Z",
        "updatedAt": "2026-09-05T12:01:00Z",
        "authorityVerifiedAt": null
    })
}

fn forbidden() -> Vec<u8> {
    problem_http_response(
        "403 Forbidden",
        json!({
            "type": "https://api.usefulmachinery.com/problems/forbidden",
            "title": "Forbidden",
            "status": 403
        }),
    )
}

pub(super) fn connection_page(items: &[Value], next_cursor: Option<&str>) -> Vec<u8> {
    let mut body = json!({"items": items});
    if let Some(cursor) = next_cursor {
        body["nextCursor"] = cursor.into();
    }
    json_http_response("200 OK", body)
}

/// A deployment answering with `responses` and, unless `signed_in` is false, a stored
/// session for it.
struct Deployment {
    server: ScriptedServer,
    _directory: TempDir,
    credential: PathBuf,
}

impl Deployment {
    fn new(responses: Vec<Vec<u8>>, signed_in: bool) -> Self {
        let server = ScriptedServer::respond(responses);
        let directory = private_credential_directory();
        let credential = directory.path().join("credentials.json");
        if signed_in {
            write_credential_fixture_for_deployment(
                &credential,
                &server.api_url,
                &server.issuer,
                SESSION_TOKEN,
                "2999-01-01T00:00:00Z",
            );
        }
        Self {
            server,
            _directory: directory,
            credential,
        }
    }

    fn signed_in(responses: Vec<Vec<u8>>) -> Self {
        Self::new(responses, true)
    }

    /// Runs the doctor of `tree` in the organization `acme` against this deployment.
    fn doctor(&self, tree: &WorkflowTree, json: bool) -> Output {
        self.doctor_at(&self.server.api_url, tree, json)
    }

    fn doctor_at(&self, api_url: &str, tree: &WorkflowTree, json: bool) -> Output {
        self.doctor_with(api_url, tree, json, &[], &[])
    }

    /// Runs the doctor in the organization `acme` with `options` after `--org` and
    /// `environment` beside the deployment's.
    fn doctor_with(
        &self,
        api_url: &str,
        tree: &WorkflowTree,
        json: bool,
        options: &[&str],
        environment: &[(&str, &str)],
    ) -> Output {
        let organization = ["--org", ORGANIZATION];
        self.run_doctor(api_url, tree, json, &[&organization, options], environment)
    }

    /// Runs the doctor in the organization `acme`, judging each requirement on `runner`.
    fn doctor_on(&self, tree: &WorkflowTree, json: bool, runner: &str) -> Output {
        self.doctor_with(&self.server.api_url, tree, json, &["--runner", runner], &[])
    }

    /// Runs the doctor of `tree` against the deployment at `api_url` with `options` in order
    /// after the source root.
    fn run_doctor(
        &self,
        api_url: &str,
        tree: &WorkflowTree,
        json: bool,
        options: &[&[&str]],
        environment: &[(&str, &str)],
    ) -> Output {
        let mut arguments = vec![
            "workflow",
            "doctor",
            "main.yaml",
            "--source-root",
            tree.root_argument(),
            "--allow-insecure-http",
        ];
        arguments.extend(options.iter().flat_map(|options| options.iter().copied()));
        if json {
            arguments.push("--json");
        }
        let mut deployment_environment = deployment_environment_with_issuer(
            api_url,
            &self.server.issuer,
            self.credential
                .to_str()
                .expect("credential path should be UTF-8"),
        )
        .to_vec();
        deployment_environment.extend_from_slice(environment);
        run_with_env_from(&arguments, &deployment_environment, Some(&tree.root))
    }

    /// The requests the deployment saw, in order, each carrying the session's bearer token.
    fn requests(self) -> Vec<String> {
        let requests = self.server.finish();
        for request in &requests {
            assert_eq!(
                header_value(request, "authorization"),
                format!("Bearer {SESSION_TOKEN}")
            );
        }
        requests
    }

    /// The requests before the member's credential reads and any served-provider read in `acme`.
    fn connection_requests(self) -> Vec<String> {
        let mut requests = self.requests();
        for read in [READ_SERVED, SIGN_INS_READ] {
            if requests
                .last()
                .is_some_and(|request| request.starts_with(read))
            {
                requests.pop();
            }
        }
        let grants = requests.split_off(
            requests
                .len()
                .checked_sub(2)
                .unwrap_or_else(|| panic!("no grants read")),
        );
        assert!(grants[0].starts_with(READ_ACME), "{}", grants[0]);
        assert!(grants[1].starts_with(LIST_FIRST_PAGE), "{}", grants[1]);
        requests
    }

    /// The connection reads the deployment saw, each of which must be a Linear connection list
    /// for the organization carrying the session's bearer token.
    fn linear_list_requests(self) -> Vec<String> {
        let requests = self.connection_requests();
        for request in &requests {
            assert!(request.starts_with(LINEAR_LIST), "{request}");
        }
        requests
    }
}

/// The answers to the member's grants read in `acme`: the organization's ID for its slug, then
/// `grants`.
fn grants_read(grants: Vec<u8>) -> [Vec<u8>; 2] {
    [organization(), grants]
}

/// The same read for a GitHub requirement, on a deployment that predates the served read.
fn github_grants_read(grants: Vec<u8>) -> [Vec<u8>; 3] {
    let [organization, grants] = grants_read(grants);
    [organization, grants, predating_served()]
}

/// `responses`, then the answers to a grants read of a member who holds none.
fn with_no_grants(mut responses: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    responses.extend(grants_read(page(&[], None)));
    responses
}

/// The responses followed by empty grant and sign-in lists.
fn with_no_member_credentials(responses: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut responses = with_no_grants(responses);
    responses.push(connection_page(&[], None));
    responses
}

fn with_no_grants_for_github(mut responses: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    responses.extend(github_grants_read(page(&[], None)));
    responses
}

/// The same reads for a workflow that also requires GitHub, on a deployment that predates the
/// served read.
fn with_no_member_credentials_for_github(responses: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut responses = with_no_member_credentials(responses);
    responses.push(predating_served());
    responses
}
/// The request lines of the organization's connection lists, up to the query or the version.
pub(super) const LINEAR_LIST: &str = "GET /api/v1/organizations/acme/integrations/linear?limit=100";
const GITLAB_LIST: &str = "GET /api/v1/organizations/acme/integrations/gitlab?limit=100";
const GITHUB_LIST: &str = "GET /api/v1/organizations/acme/github/installations HTTP/1.1\r\n";

fn json_report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("report should be JSON")
}

/// The requirement of `kind` in a JSON report.
pub(super) fn requirement<'a>(report: &'a Value, kind: &str) -> &'a Value {
    report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .find(|requirement| requirement["kind"] == kind)
        .unwrap_or_else(|| panic!("{kind} missing from {report}"))
}

fn next_action(requirement: &Value) -> &str {
    requirement["nextAction"]
        .as_str()
        .expect("next action should be text")
}

#[test]
fn workflow_doctor_reports_a_ready_linear_connection_as_met() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![connection_page(
        &[linear_connection("active", &["read"])],
        None,
    )]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_no_secret_output(&output, &[SESSION_TOKEN]);
    let report = json_report(&output);
    assert_eq!(report["deployment"], deployment.server.api_url.as_str());
    let linear = requirement(&report, "linear");
    assert_eq!(linear["state"], "met");
    assert_eq!(linear["metBy"], "integration");
    assert_eq!(linear["code"], "integration_ready");
    assert_eq!(linear["cloud"], "ready");
    // Without --runner a coding agent is not judged.
    let claude_code = requirement(&report, "claude_code");
    assert_eq!(claude_code["state"], "unverified");
    assert_eq!(claude_code["code"], "runner_unverified");
    assert!(claude_code.get("cloud").is_none(), "{claude_code}");
    assert!(claude_code.get("metBy").is_none(), "{claude_code}");
    assert_eq!(
        report["summary"],
        json!({"met": 1, "missing": 0, "needsAttention": 0, "unverified": 1, "unknown": 2})
    );
    // The Linear list, and none for GitLab or GitHub, then the member's grants and sign-ins.
    assert_eq!(deployment.linear_list_requests().len(), 1);
}

#[test]
fn workflow_doctor_reports_a_linear_connection_that_is_not_ready() {
    for (connections, state, code) in [
        (vec![], "missing", "not_connected"),
        (
            vec![linear_connection("deleted", &["read"])],
            "missing",
            "not_connected",
        ),
        (
            vec![linear_connection("needs_attention", &["read"])],
            "needs_attention",
            "integration_inactive",
        ),
        (
            vec![linear_connection("active", &[])],
            "needs_attention",
            "scope_missing",
        ),
    ] {
        let tree = single_file_tree(LINEAR_WORKFLOW);
        let deployment = Deployment::signed_in(with_no_member_credentials(vec![connection_page(
            &connections,
            None,
        )]));

        let output = deployment.doctor(&tree, true);

        assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report = json_report(&output);
        let linear = requirement(&report, "linear");
        assert_eq!(linear["state"], state, "{linear}");
        assert_eq!(linear["code"], code, "{linear}");
        assert_eq!(linear["cloud"], state, "{linear}");
        if code == "scope_missing" {
            assert_eq!(report["summary"]["needsAttention"], 1);
        }
        let remedy = if code == "not_connected" {
            format!("useful org credential connect linear --org {ORGANIZATION}")
        } else {
            format!("useful org credential reconnect CREDENTIAL --org {ORGANIZATION}")
        };
        assert!(next_action(linear).contains(&remedy), "{linear}");
        assert_eq!(deployment.linear_list_requests().len(), 1);
    }
}

#[test]
fn workflow_doctor_human_report_marks_a_failing_requirement() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let deployment =
        Deployment::signed_in(with_no_member_credentials(vec![connection_page(&[], None)]));

    let output = deployment.doctor(&tree, false);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    for field in [
        "✗ Linear",
        "state: missing",
        "code: not_connected",
        "cloud: missing",
        "! Claude Code",
        "missing: 1",
    ] {
        assert!(lines.contains(&field), "{field} missing from:\n{stdout}");
    }
    // Only the provider requirement carries a `cloud` field.
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("cloud:"))
            .count(),
        1,
        "{stdout}"
    );
    deployment.linear_list_requests();
}

#[test]
fn workflow_doctor_reads_every_page_of_linear_connections() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![
        connection_page(
            &[linear_connection("disconnected", &["read"])],
            Some("opaque-second-page"),
        ),
        connection_page(&[linear_connection("active", &["read"])], None),
    ]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(requirement(&report, "linear")["cloud"], "ready");
    let requests = deployment.linear_list_requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[1].starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/integrations/linear?limit=100&cursor=opaque-second-page "
        )),
        "{}",
        requests[1]
    );
}

#[test]
fn workflow_doctor_reports_a_refused_read_as_not_permitted() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![forbidden()]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(&output);
    let linear = requirement(&report, "linear");
    assert_eq!(linear["state"], "unverified");
    assert_eq!(linear["code"], "not_permitted");
    assert_eq!(linear["cloud"], "unverified");
    assert!(!next_action(linear).contains("useful "), "{linear}");
    assert_eq!(deployment.linear_list_requests().len(), 1);
}

#[test]
fn workflow_doctor_not_signed_in_asks_nothing_and_needs_a_session_for_a_runner() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let signed_out = Deployment::new(Vec::new(), false);

    // With no organization named, the memberships would be read first; nothing is sent.
    let offline = signed_out.run_doctor(&signed_out.server.api_url, &tree, true, &[], &[]);

    assert_eq!(offline.status.code(), Some(0), "{offline:?}");
    assert_not_asked(&offline);
    let report = json_report(&offline);
    assert_eq!(report["deployment"], Value::Null);
    for requirement in report["requirements"]
        .as_array()
        .expect("requirements should be an array")
    {
        assert_eq!(requirement["state"], "unverified", "{requirement}");
    }
    let linear = requirement(&report, "linear");
    assert_eq!(linear["code"], "not_checked");
    assert_eq!(linear["cloud"], "not_checked");
    for command in [
        "useful account login",
        "useful org credential list --provider linear",
    ] {
        assert!(next_action(linear).contains(command), "{linear}");
    }
    assert!(
        next_action(requirement(&report, "claude_code")).contains("--runner RUNNER"),
        "{report}"
    );

    let runner = ["--runner", RUNNER_ID];
    let unauthenticated =
        signed_out.run_doctor(&signed_out.server.api_url, &tree, true, &[&runner], &[]);

    assert_eq!(
        unauthenticated.status.code(),
        Some(3),
        "{unauthenticated:?}"
    );
    let failure = json_report(&unauthenticated);
    assert_eq!(failure["outcome"], "unauthenticated");
    assert!(failure.get("requirements").is_none(), "{failure}");
    let human = signed_out.run_doctor(&signed_out.server.api_url, &tree, false, &[&runner], &[]);
    assert_eq!(human.status.code(), Some(3), "{human:?}");
    assert!(human.stdout.is_empty(), "{human:?}");
    let stderr = String::from_utf8(human.stderr).expect("error should be UTF-8");
    assert!(stderr.contains("useful account login"), "{stderr}");
    assert!(signed_out.server.finish().is_empty());
}

#[test]
fn workflow_doctor_ends_without_a_report_when_cloud_cannot_be_reached() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    // Keep the port reserved so connections are refused throughout the request.
    let refused = useful_test_support::RefusedPort::hold();
    let unreachable_url = format!("http://{}/api", refused.address());
    let signed_in = Deployment::new(Vec::new(), false);
    write_credential_fixture_for_deployment(
        &signed_in.credential,
        &unreachable_url,
        &signed_in.server.issuer,
        SESSION_TOKEN,
        "2999-01-01T00:00:00Z",
    );

    let unreachable = signed_in.doctor_at(&unreachable_url, &tree, true);

    assert_eq!(unreachable.status.code(), Some(4), "{unreachable:?}");
    let failure = json_report(&unreachable);
    assert_eq!(failure["outcome"], "unreachable");
    assert!(failure.get("requirements").is_none(), "{failure}");
    assert!(signed_in.server.finish().is_empty());
}

#[test]
fn workflow_doctor_with_a_service_key_reads_the_connections_alone() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let directory = private_credential_directory();
    let key = directory.path().join("service.key");
    fs::write(&key, format!("{SERVICE_API_KEY}\n")).expect("service API key should be written");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))
        .expect("service API key should be private");
    let key = key.to_str().expect("key path should be UTF-8");
    let deployment = Deployment::new(
        vec![connection_page(
            &[linear_connection("active", &["read"])],
            None,
        )],
        false,
    );

    // A runner is judged by the member's own grants, so the key is refused with it before any
    // request.
    let refused = deployment.doctor_with(
        &deployment.server.api_url,
        &tree,
        true,
        &["--api-key-file", key, "--runner", RUNNER_ID],
        &[],
    );

    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(refused.stdout.is_empty(), "{refused:?}");

    let output = deployment.doctor_with(
        &deployment.server.api_url,
        &tree,
        true,
        &["--api-key-file", key],
        &[],
    );

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(requirement(&report, "linear")["metBy"], "integration");
    for requirement in report["requirements"]
        .as_array()
        .expect("requirements should be an array")
    {
        assert!(requirement.get("credential").is_none(), "{requirement}");
    }
    let requests = deployment.server.finish();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with(LINEAR_LIST), "{}", requests[0]);
    assert_eq!(
        header_value(&requests[0], "authorization"),
        format!("Bearer {SERVICE_API_KEY}")
    );
}

/// A tree that needs GitLab, by a forwarded key, and Claude Code.
fn gitlab_tree() -> WorkflowTree {
    single_file_tree(&LINEAR_WORKFLOW.replace("LINEAR_API_KEY", "GITLAB_TOKEN"))
}

/// A tree that needs GitHub, by a required tool, and Claude Code.
fn github_tree() -> WorkflowTree {
    single_file_tree(&LINEAR_WORKFLOW.replace(
        "environmentPassthrough: [LINEAR_API_KEY]",
        "requires: {tools: [gh]}",
    ))
}

fn rate_limited() -> Vec<u8> {
    problem_http_response(
        "429 Too Many Requests",
        json!({
            "type": "https://api.usefulmachinery.com/problems/rate-limit-exceeded",
            "title": "Too Many Requests",
            "status": 429
        }),
    )
}

// The Linear read alone: the GitLab and GitHub clients of `useful-api` know no rate-limited
// answer, and the public contract lists none for their lists.
#[test]
fn workflow_doctor_ends_without_a_report_when_cloud_rate_limits_the_linear_read() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let deployment = Deployment::signed_in(vec![rate_limited()]);

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let failure = json_report(&output);
    assert_eq!(failure["outcome"], "rate_limited", "{failure}");
    assert!(failure.get("requirements").is_none(), "{failure}");
    let requests = deployment.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with(LINEAR_LIST), "{}", requests[0]);
}

/// Asserts that the doctor failed on the requirement of `kind`, Cloud showing
/// `state` with `code`, and that the next action names `remedy` for the organization.
fn assert_fails_on(output: &Output, kind: &str, state: &str, code: &str, remedy: &str) {
    assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(output);
    let requirement = requirement(&report, kind);
    assert_eq!(requirement["state"], state, "{requirement}");
    assert_eq!(requirement["code"], code, "{requirement}");
    assert_eq!(requirement["cloud"], state, "{requirement}");
    assert!(
        next_action(requirement).contains(&format!("{remedy} {ORGANIZATION}")),
        "{requirement}"
    );
}

#[test]
fn workflow_doctor_reports_a_gitlab_connection_that_is_not_ready() {
    for (connections, state, code, remedy) in [
        (
            vec![],
            "missing",
            "not_connected",
            "useful org credential connect gitlab --token-file PATH --kind KIND --org",
        ),
        (
            vec![gitlab_connection(
                "needs_attention",
                Some("unverified_authority"),
            )],
            "missing",
            "not_connected",
            "useful org credential connect gitlab --token-file PATH --kind KIND --org",
        ),
        (
            vec![gitlab_connection("needs_attention", Some("expired"))],
            "needs_attention",
            "credential_expired",
            "useful org credential reconnect CREDENTIAL --token-file PATH --kind KIND --org",
        ),
        (
            vec![gitlab_connection("needs_attention", Some("refused"))],
            "needs_attention",
            "integration_inactive",
            "useful org credential reconnect CREDENTIAL --token-file PATH --kind KIND --org",
        ),
        (
            vec![gitlab_connection("disconnected", None)],
            "needs_attention",
            "integration_inactive",
            "useful org credential reconnect CREDENTIAL --token-file PATH --kind KIND --org",
        ),
    ] {
        let tree = gitlab_tree();
        let deployment = Deployment::signed_in(with_no_member_credentials(vec![connection_page(
            &connections,
            None,
        )]));

        let output = deployment.doctor(&tree, true);

        assert_fails_on(&output, "gitlab", state, code, remedy);
        let requests = deployment.connection_requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(requests[0].starts_with(GITLAB_LIST), "{}", requests[0]);
    }
}

#[test]
fn workflow_doctor_reports_an_active_gitlab_connection_as_met() {
    let tree = gitlab_tree();
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![
        connection_page(
            &[gitlab_connection("disconnected", None)],
            Some("opaque-second-page"),
        ),
        connection_page(&[gitlab_connection("active", None)], None),
    ]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    let gitlab = requirement(&report, "gitlab");
    assert_eq!(gitlab["state"], "met");
    assert_eq!(gitlab["metBy"], "integration");
    assert_eq!(gitlab["code"], "integration_ready");
    assert_eq!(gitlab["cloud"], "ready");
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(
        requests[1].starts_with(&format!("{GITLAB_LIST}&cursor=opaque-second-page ")),
        "{}",
        requests[1]
    );
}

#[test]
fn workflow_doctor_reports_github_installations() {
    for (installations, state, code) in [
        (vec![], "missing", "not_connected"),
        (
            vec![
                github_installation("revoked"),
                github_installation("disconnected"),
            ],
            "needs_attention",
            "integration_inactive",
        ),
        (
            vec![
                github_installation("revoked"),
                github_installation("active"),
                github_installation("disconnected"),
            ],
            "met",
            "integration_ready",
        ),
    ] {
        let tree = github_tree();
        let deployment = Deployment::signed_in(with_no_member_credentials_for_github(vec![
            connection_page(&installations, None),
        ]));

        let output = deployment.doctor(&tree, true);

        if code == "integration_ready" {
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let report = json_report(&output);
            let github = requirement(&report, "github");
            assert_eq!(github["state"], state);
            assert_eq!(github["code"], code);
            assert_eq!(github["cloud"], "ready");
            // A runner uses the connection only through a connection authorization.
            assert!(
                next_action(github)
                    .contains("useful org credential authorize github --runner RUNNER --org acme"),
                "{github}"
            );
        } else {
            assert_fails_on(
                &output,
                "github",
                state,
                code,
                "useful org credential connect github --org",
            );
        }
        let requests = deployment.connection_requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(requests[0].starts_with(GITHUB_LIST), "{}", requests[0]);
    }
}

#[test]
fn workflow_doctor_reports_a_refused_github_read_as_not_permitted() {
    let tree = github_tree();
    let deployment =
        Deployment::signed_in(with_no_member_credentials_for_github(vec![forbidden()]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(&output);
    let github = requirement(&report, "github");
    assert_eq!(github["state"], "unverified");
    assert_eq!(github["code"], "not_permitted");
    assert_eq!(github["cloud"], "unverified");
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with(GITHUB_LIST), "{}", requests[0]);
}

#[test]
fn workflow_doctor_matches_github_grants_to_the_organizations_row() {
    let tree = github_tree();
    for (replaces, grant_organization) in
        [(true, None), (true, Some(ORGANIZATION_ID)), (false, None)]
    {
        let mut github = oauth_grant(OAUTH_GRANT_ID, "github", "active");
        if let Some(organization) = grant_organization {
            github["organizationId"] = json!(organization);
        }
        let served = if replaces {
            serving_organization_providers(&[("github", ORGANIZATION_ID)])
        } else {
            json_http_response(
                "200 OK",
                json!({"items": [{"provider": "github", "kind": "oauth"}]}),
            )
        };
        let deployment = Deployment::signed_in(
            [
                vec![connection_page(&[], None), connection_page(&[], None)],
                grants_read(page(&[github], None)).to_vec(),
                vec![
                    connection_page(&[claude_sign_in(RUNNER_ID, "build-1")], None),
                    served,
                ],
            ]
            .concat(),
        );

        let output = deployment.doctor_on(&tree, true, RUNNER_ID);
        let report = json_report(&output);
        let github = requirement(&report, "github");
        assert_eq!(github["cloud"], "missing");
        if replaces && grant_organization.is_none() {
            assert_eq!(output.status.code(), Some(1), "{report}");
            assert_judged(
                &report,
                "github",
                "missing",
                "credential_not_connected",
                None,
            );
            assert_eq!(github["credential"]["credentials"], json!([]));
            assert!(
                next_action(github).contains("useful account credential connect github --org acme"),
                "{github}"
            );
        } else {
            assert_eq!(output.status.code(), Some(0), "{report}");
            assert_judged(
                &report,
                "github",
                "met",
                "credential_usable",
                Some("credential"),
            );
            assert_eq!(
                held(&report, "github")
                    .get("organizationId")
                    .and_then(Value::as_str),
                grant_organization
            );
        }
        assert_read_paths(
            deployment,
            &[
                GITHUB_LIST,
                AUTHORIZATIONS_READ,
                READ_ACME,
                LIST_FIRST_PAGE,
                SIGN_INS_READ,
                READ_SERVED,
            ],
        );
    }
}

// SC-CREDREADY-2
#[test]
fn workflow_doctor_finds_an_expired_gitlab_credential_beside_a_ready_linear() {
    let tree = single_file_tree(
        &LINEAR_WORKFLOW.replace("[LINEAR_API_KEY]", "[LINEAR_API_KEY, GITLAB_TOKEN]"),
    );
    // The reads are made in kind order: GitLab, then Linear.
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![
        connection_page(
            &[gitlab_connection("needs_attention", Some("expired"))],
            None,
        ),
        connection_page(&[linear_connection("active", &["read"])], None),
    ]));

    let output = deployment.doctor(&tree, true);

    assert_fails_on(
        &output,
        "gitlab",
        "needs_attention",
        "credential_expired",
        "useful org credential reconnect CREDENTIAL --token-file PATH --kind KIND --org",
    );
    let report = json_report(&output);
    let linear = requirement(&report, "linear");
    assert_eq!(linear["state"], "met");
    assert_eq!(linear["metBy"], "integration");
    assert_eq!(linear["cloud"], "ready");
    let claude_code = requirement(&report, "claude_code");
    assert_eq!(claude_code["code"], "runner_unverified");
    assert!(claude_code.get("cloud").is_none(), "{claude_code}");
    assert_eq!(
        report["summary"],
        json!({"met": 1, "missing": 0, "needsAttention": 1, "unverified": 1, "unknown": 2})
    );
    // Exactly the GitLab and Linear lists: nothing for GitHub.
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[0].starts_with(GITLAB_LIST), "{}", requests[0]);
    assert!(requests[1].starts_with(LINEAR_LIST), "{}", requests[1]);
}

const PROJECT_ID: &str = "prj_01k0z6r1w8f4jy2m7q9v3x5abc";
const PROJECT_READ: &str =
    "GET /api/v1/organizations/acme/projects/prj_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1\r\n";

/// A tree of one agent step on Claude Code, which needs no provider of its own.
fn claude_code_tree() -> WorkflowTree {
    single_file_tree(&LINEAR_WORKFLOW.replace("environmentPassthrough: [LINEAR_API_KEY]\n", ""))
}

const CLAUDE_SIGN_IN_ID: &str = "rsi_00000000000000000000000001";
const SIGN_INS_READ: &str = "GET /api/v2/me/runner-sign-ins?limit=200 HTTP/1.1";

fn claude_sign_in(runner: &str, name: &str) -> Value {
    json!({
        "id": CLAUDE_SIGN_IN_ID,
        "runnerId": runner,
        "runnerName": name,
        "organizationId": ORGANIZATION_ID,
        "provider": "claude_code",
        "generation": 1,
        "state": "active",
        "owner": "member",
        "custody": "facilitated",
        "audience": "owner_runs",
        "signedInAt": "2026-12-04T01:00:30Z"
    })
}

// SC-CREDREADY-4
#[test]
fn workflow_doctor_judges_claude_code_by_the_members_sign_in_on_the_named_runner() {
    let tree = claude_code_tree();
    let active = claude_sign_in(RUNNER_ID, "build-1");
    let mut expired = active.clone();
    expired["state"] = json!("needs_attention");
    expired["reason"] = json!("expired");
    expired["report"] = json!({
        "state": "signed_out",
        "reportedAt": "2026-12-04T02:00:00Z"
    });
    let elsewhere = claude_sign_in(ENDED_RUNNER_ID, "build-2");
    let runner =
        super::grant::registration((RUNNER_ID, ORGANIZATION_ID, "build-1"), "online", "enabled");
    for (sign_ins, state, code, met_by, step) in [
        (
            vec![active.clone()],
            "met",
            "credential_usable",
            Some("credential"),
            None,
        ),
        (
            vec![expired],
            "needs_attention",
            "credential_needs_attention",
            None,
            Some("useful account credential reconnect claude_code --runner build-1"),
        ),
        (
            vec![],
            "missing",
            "credential_not_connected",
            None,
            Some("useful account credential connect claude_code --runner"),
        ),
        (
            vec![elsewhere],
            "missing",
            "credential_not_connected",
            None,
            Some("useful account credential connect claude_code --runner"),
        ),
    ] {
        let mut responses = with_no_grants(vec![
            super::grant::memberships(&[(ORGANIZATION_ID, ORGANIZATION)]),
            super::grant::registrations(std::slice::from_ref(&runner)),
        ]);
        responses.push(connection_page(&sign_ins, None));
        let deployment = Deployment::signed_in(responses);
        let output = deployment.doctor_on(&tree, true, "build-1");
        let report = json_report(&output);
        assert_judged(&report, "claude_code", state, code, met_by);
        assert_eq!(
            output.status.code(),
            Some(i32::from(met_by.is_none())),
            "{output:?}"
        );
        if let Some(step) = step {
            let action = next_action(requirement(&report, "claude_code"));
            assert!(action.contains(step), "{action}");
        } else {
            let credential = held(&report, "claude_code");
            assert_eq!(credential["id"], CLAUDE_SIGN_IN_ID);
            assert_eq!(credential["runnerId"], RUNNER_ID);
            assert_eq!(credential["runnerState"], "pending");
        }
        let requests = deployment.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert!(requests[4].starts_with(SIGN_INS_READ), "{requests:?}");
    }

    let mut responses = with_no_grants(Vec::new());
    responses.extend([
        connection_page(&[], Some("next-sign-ins")),
        connection_page(&[active], None),
    ]);
    let deployment = Deployment::signed_in(responses);
    let output = deployment.doctor(&tree, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_judged(
        &report,
        "claude_code",
        "unverified",
        "runner_unverified",
        None,
    );
    assert_eq!(held(&report, "claude_code")["id"], CLAUDE_SIGN_IN_ID);
    assert_read_paths(
        deployment,
        &[
            READ_ACME,
            LIST_FIRST_PAGE,
            SIGN_INS_READ,
            "GET /api/v2/me/runner-sign-ins?limit=200&cursor=next-sign-ins HTTP/1.1",
        ],
    );
}

/// A Git whose `origin` remote is at `gitlab.com` and which leaves a file named `invoked`
/// beside itself whenever it runs.
fn recording_gitlab_git() -> TempDir {
    fake_git(
        "echo invoked > \"${0%/*}/invoked\"\n\
         if [ \"$1 $2 $3\" = 'remote get-url origin' ]; then echo 'https://gitlab.com/g/p.git'; else exit 1; fi",
    )
}

fn git_path(git: &TempDir) -> &str {
    git.path().to_str().expect("fake Git path should be UTF-8")
}

/// A GitHub repository as a project carries it.
fn github_repository(availability: &str) -> Value {
    json!({
        "connectionId": "rpc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "providerKind": "github",
        "installationBindingId": "ghi_01k0z6r1w8f4jy2m7q9v3x5abc",
        "providerRepositoryId": "123456789",
        "fullName": "acme/widget",
        "defaultBranch": "main",
        "availability": availability
    })
}

/// A GitLab repository as a project carries it, with the deployment's admission diagnostic.
fn gitlab_repository(availability: &str, admission_diagnostic: Option<&str>) -> Value {
    let mut repository = json!({
        "connectionId": "rpc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "providerKind": "gitlab",
        "gitlabIntegrationId": "glc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "instanceUrl": "https://gitlab.com",
        "providerRepositoryId": "123456789",
        "fullName": "acme/widget",
        "defaultBranch": "main",
        "availability": availability
    });
    if let Some(diagnostic) = admission_diagnostic {
        repository["admissionDiagnostic"] = diagnostic.into();
    }
    repository
}

/// The project `PROJECT_ID`, with a runner pool and `repository`.
fn project(repository: Option<Value>) -> Vec<u8> {
    let blockers = match &repository {
        Some(repository) if repository["availability"] == "unavailable" => {
            json!(["repository_unavailable"])
        }
        _ => json!([]),
    };
    json_http_response(
        "200 OK",
        json!({
            "id": PROJECT_ID,
            "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
            "name": "widget",
            "runnerPool": {"id": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc", "name": "builders"},
            "repository": repository,
            "executionReadiness": {
                "ready": blockers.as_array().is_some_and(Vec::is_empty),
                "blockers": blockers
            },
            "createdAt": "2026-09-05T12:00:00Z",
            "updatedAt": "2026-09-05T12:01:00Z"
        }),
    )
}

impl Deployment {
    /// Runs the doctor of `tree` in the project `PROJECT_ID` with `git` on the path.
    fn doctor_for_project(&self, tree: &WorkflowTree, git: &TempDir) -> Output {
        self.doctor_with(
            &self.server.api_url,
            tree,
            true,
            &["--project", PROJECT_ID],
            &[("PATH", git_path(git))],
        )
    }
}

#[test]
fn workflow_doctor_takes_the_repository_provider_from_the_project() {
    let tree = claude_code_tree();
    let git = recording_gitlab_git();
    // Without a project the `origin` remote names GitLab, which shows the fake Git runs.
    let offline = run_with_env_from(
        &[
            "workflow",
            "doctor",
            "main.yaml",
            "--source-root",
            tree.root_argument(),
            "--json",
        ],
        &[("PATH", git_path(&git))],
        Some(&tree.root),
    );
    assert_eq!(offline.status.code(), Some(0), "{offline:?}");
    requirement(&json_report(&offline), "gitlab");
    assert!(
        git.path().join("invoked").exists(),
        "the fake Git should have run"
    );
    let deployment = Deployment::signed_in(with_no_member_credentials_for_github(vec![
        project(Some(github_repository("active"))),
        connection_page(&[github_installation("active")], None),
    ]));

    let output = deployment.doctor_for_project(&tree, &git);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(&output);
    let github = requirement(&report, "github");
    assert_eq!(github["state"], "met");
    assert_eq!(github["code"], "integration_ready");
    assert_eq!(github["cloud"], "ready");
    assert_eq!(
        github["origins"],
        json!([{"declaration": "repository", "name": "project"}])
    );
    let kinds = report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .map(|requirement| requirement["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["github", "claude_code"]);
    assert!(
        !report["unknown"]
            .as_array()
            .expect("unknown should be an array")
            .iter()
            .any(|entry| entry["declaration"] == "repository"),
        "{report}"
    );
    // The project first, since it can add a kind, then the GitHub installations; the GitLab
    // that `origin` names is not asked about.
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[0].starts_with(PROJECT_READ), "{}", requests[0]);
    assert!(requests[1].starts_with(GITHUB_LIST), "{}", requests[1]);
}

#[test]
fn workflow_doctor_reports_an_unavailable_project_repository() {
    // An unavailable repository needs reconnecting whether an installation is active or
    // the list is refused. With no installation at all the connection is missing instead.
    for installations in [
        connection_page(&[github_installation("active")], None),
        forbidden(),
    ] {
        let tree = claude_code_tree();
        let git = recording_gitlab_git();
        let deployment = Deployment::signed_in(with_no_member_credentials_for_github(vec![
            project(Some(github_repository("unavailable"))),
            installations,
        ]));

        let output = deployment.doctor_for_project(&tree, &git);

        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report = json_report(&output);
        let github = requirement(&report, "github");
        assert_eq!(github["state"], "needs_attention", "{github}");
        assert_eq!(github["code"], "repository_unavailable", "{github}");
        assert!(
            next_action(github).contains(&format!(
                "useful project show {PROJECT_ID} --org {ORGANIZATION}"
            )),
            "{github}"
        );
        assert_eq!(deployment.connection_requests().len(), 2);
    }

    // A closed GitLab admission is the deployment's, which no reconnection fixes.
    let tree = claude_code_tree();
    let git = recording_gitlab_git();
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![
        project(Some(gitlab_repository(
            "unavailable",
            Some("gitlab_admission_closed"),
        ))),
        connection_page(&[gitlab_connection("active", None)], None),
    ]));

    let output = deployment.doctor_for_project(&tree, &git);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    let gitlab = requirement(&report, "gitlab");
    assert_eq!(gitlab["state"], "unverified", "{gitlab}");
    assert_eq!(gitlab["code"], "provider_unavailable", "{gitlab}");
    assert_eq!(gitlab["cloud"], "unverified", "{gitlab}");
    assert!(
        next_action(gitlab).contains("useful project show"),
        "{gitlab}"
    );
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[1].starts_with(GITLAB_LIST), "{}", requests[1]);
}

#[test]
fn workflow_doctor_lists_a_project_without_a_repository_as_unknown() {
    let tree = claude_code_tree();
    let git = recording_gitlab_git();
    let deployment = Deployment::signed_in(with_no_member_credentials(vec![project(None)]));

    let output = deployment.doctor_for_project(&tree, &git);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    let kinds = report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .map(|requirement| requirement["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["claude_code"]);
    let repositories = report["unknown"]
        .as_array()
        .expect("unknown should be an array")
        .iter()
        .filter(|entry| entry["declaration"] == "repository")
        .collect::<Vec<_>>();
    assert_eq!(
        repositories,
        [&json!({"declaration": "repository", "name": "project"})]
    );
    assert_eq!(report["deployment"], deployment.server.api_url.as_str());
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with(PROJECT_READ), "{}", requests[0]);
}

#[test]
fn workflow_doctor_ends_as_project_show_does_for_an_unknown_project() {
    let not_found = || {
        problem_http_response(
            "404 Not Found",
            json!({
                "type": "https://api.usefulmachinery.com/problems/not-found",
                "title": "Not Found",
                "status": 404
            }),
        )
    };
    let tree = claude_code_tree();
    let git = recording_gitlab_git();
    let deployment = Deployment::signed_in(vec![not_found()]);

    let output = deployment.doctor_for_project(&tree, &git);

    let shown = Deployment::signed_in(vec![not_found()]);
    let credential = shown
        .credential
        .to_str()
        .expect("credential path should be UTF-8");
    let show = run_with_env_from(
        &[
            "project",
            "show",
            PROJECT_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
            "--json",
        ],
        &deployment_environment_with_issuer(
            &shown.server.api_url,
            &shown.server.issuer,
            credential,
        ),
        None,
    );
    assert_eq!(show.status.code(), Some(1), "{show:?}");
    assert_eq!(output.status.code(), show.status.code(), "{output:?}");
    let without_deployment = |output: &Output| {
        let mut document = json_report(output);
        document
            .as_object_mut()
            .expect("failure should be an object")
            .remove("deployment");
        document
    };
    let failure = without_deployment(&output);
    assert_eq!(failure, without_deployment(&show));
    assert_eq!(failure["outcome"], "not_found");
    assert!(failure.get("requirements").is_none(), "{failure}");
    let requests = deployment.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with(PROJECT_READ), "{}", requests[0]);
    shown.requests();
}

/// A tree that needs GitHub, by a required tool, Linear, by a forwarded key, and Codex, by an
/// agent step.
fn grants_tree() -> WorkflowTree {
    single_file_tree(&codex_workflow(LINEAR_WORKFLOW).replace(
        "environmentPassthrough: [LINEAR_API_KEY]",
        "environmentPassthrough: [LINEAR_API_KEY]\nrequires: {tools: [gh]}",
    ))
}

fn codex_workflow(workflow: &str) -> String {
    workflow
        .replace("kind: claude_code", "kind: codex")
        .replace("model: claude-opus-4-1", "model: gpt-5.4")
}

/// The member's grants list: an active GitHub grant authorized for `RUNNER_ID`, a Codex grant
/// that runner reported delivered and accepted at its last use, and a revoked Linear grant.
fn held_grants() -> Vec<u8> {
    page(
        &[
            oauth_grant(OAUTH_GRANT_ID, "github", "active"),
            oauth_grant(REVOKED_OAUTH_GRANT_ID, "linear", "revoked"),
            native_grant_in_use(),
        ],
        None,
    )
}

/// The connection reads of `grants_tree()`: no GitHub installation, then a ready Linear
/// connection.
fn grants_tree_connections() -> Vec<Vec<u8>> {
    vec![
        connection_page(&[], None),
        connection_page(&[linear_connection("active", &["read"])], None),
    ]
}

/// The scripted connection and grant reads for `grants_tree()` in `acme`.
fn grants_tree_reads(grants: Vec<u8>, named_runner: bool) -> Vec<Vec<u8>> {
    let mut responses = grants_tree_connections();
    if named_runner {
        responses.push(connection_page(&[], None));
    }
    responses.extend(github_grants_read(grants));
    responses
}

fn assert_grants_tree_requests(deployment: Deployment, runners: &[Option<&str>]) {
    let requests = deployment.requests();
    let mut expected = Vec::new();
    for runner in runners {
        expected.extend([GITHUB_LIST.to_owned(), LINEAR_LIST.to_owned()]);
        if runner.is_some() {
            expected.push(AUTHORIZATIONS_READ.to_owned());
        }
        expected.extend([READ_ACME, LIST_FIRST_PAGE, READ_SERVED].map(str::to_owned));
    }
    assert_eq!(requests.len(), expected.len(), "{requests:?}");
    for (request, expected) in requests.iter().zip(expected) {
        assert!(request.starts_with(&expected), "{request}");
    }
}

/// The one grant a requirement of `kind` reports.
pub(super) fn held<'a>(report: &'a Value, kind: &str) -> &'a Value {
    let grants = requirement(report, kind)["credential"]["credentials"]
        .as_array()
        .unwrap_or_else(|| panic!("{kind} carries no grants in {report}"));
    assert_eq!(grants.len(), 1, "{kind}: {grants:?}");
    &grants[0]
}

/// Asserts that the requirement of `kind` in `report` reads `state` with `code`, and that it
/// is met by `met_by` exactly when `met_by` names something.
fn assert_judged(report: &Value, kind: &str, state: &str, code: &str, met_by: Option<&str>) {
    let requirement = requirement(report, kind);
    assert_eq!(requirement["state"], state, "{kind}: {requirement}");
    assert_eq!(requirement["code"], code, "{kind}: {requirement}");
    match met_by {
        Some(met_by) => assert_eq!(requirement["metBy"], met_by, "{kind}: {requirement}"),
        None => assert!(requirement.get("metBy").is_none(), "{kind}: {requirement}"),
    }
}

#[test]
fn workflow_doctor_shows_the_members_grants_beside_each_requirement() {
    let tree = grants_tree();
    let deployment = Deployment::signed_in(
        [
            grants_tree_reads(held_grants(), false),
            grants_tree_reads(held_grants(), false),
        ]
        .concat(),
    );

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_no_secret_output(&output, &[SENTINEL, SESSION_TOKEN]);
    let report = json_report(&output);
    assert_eq!(report["deployment"], deployment.server.api_url.as_str());
    // Without --runner a grant judges nothing: GitHub stays as its connection read left it,
    // though a GitHub grant is available on a runner, and Codex stays unverified.
    assert_judged(&report, "github", "missing", "not_connected", None);
    assert_judged(
        &report,
        "linear",
        "met",
        "integration_ready",
        Some("integration"),
    );
    assert_judged(&report, "codex", "unverified", "runner_unverified", None);
    for (kind, id, generation, account, account_id) in [
        ("github", OAUTH_GRANT_ID, 1, "identityId", IDENTITY_ID),
        (
            "codex",
            NATIVE_GRANT_ID,
            2,
            "organizationId",
            ORGANIZATION_ID,
        ),
    ] {
        assert_eq!(requirement(&report, kind)["credential"]["provider"], kind);
        let grant = held(&report, kind);
        assert_eq!(grant["id"], id, "{kind}");
        assert_eq!(grant["state"], "active", "{kind}");
        assert_eq!(grant["generation"], generation, "{kind}");
        assert_eq!(grant[account], account_id, "{kind}");
        assert_eq!(
            grant["authorizations"],
            json!([{"runnerId": RUNNER_ID, "access": "direct", "runnerState": "ready", "nextAction": "none"}]),
            "{kind}"
        );
        assert!(grant.get("runnerState").is_none(), "{grant}");
    }
    // The revoked Linear grant is not held.
    assert_eq!(
        requirement(&report, "linear")["credential"],
        json!({"provider": "linear", "credentials": [], "runnerState": "not_delivered", "nextAction": "connect"})
    );

    let human = deployment.doctor(&tree, false);

    assert_eq!(human.status.code(), Some(1), "{human:?}");
    assert_no_secret_output(&human, &[SENTINEL, SESSION_TOKEN]);
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    for fragment in [
        "credentials of github:",
        &format!("credential {OAUTH_GRANT_ID} ·"),
        &format!("credential {NATIVE_GRANT_ID} ·"),
        RUNNER_ID,
        "useful account credential connect linear",
        deployment.server.api_url.as_str(),
    ] {
        assert!(
            stdout.contains(fragment),
            "{fragment} missing from:\n{stdout}"
        );
    }
    assert_grants_tree_requests(deployment, &[None, None]);
}

#[test]
fn workflow_doctor_keeps_the_coding_agent_grants_of_the_organization_in_effect() {
    let tree = grants_tree();
    let deployment = Deployment::signed_in(
        [
            grants_tree_connections(),
            vec![held_grants(), predating_served()],
        ]
        .concat(),
    );

    let output = deployment.run_doctor(
        &deployment.server.api_url,
        &tree,
        true,
        &[&["--org", "org_01k0z6r1w8f4jy2m7q9v3x5abd"]],
        &[],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    assert_eq!(held(&report, "github")["id"], OAUTH_GRANT_ID);
    assert_eq!(
        requirement(&report, "codex")["credential"],
        json!({"provider": "codex", "credentials": [], "runnerState": "not_delivered", "nextAction": "connect"})
    );
    // An organization named by ID is not read before the grants.
    let requests = deployment.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert!(requests[2].starts_with(LIST_FIRST_PAGE), "{}", requests[2]);
    assert!(requests[3].starts_with(READ_SERVED), "{}", requests[3]);
}

#[test]
fn workflow_doctor_reports_each_grant_on_the_named_runner() {
    let tree = grants_tree();
    let mut github = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    github["authorizations"]
        .as_array_mut()
        .expect("authorizations should be an array")
        .push(json!({
            "id": "pga_01k0z6r1w8f4jy2m7q9v3x5abd",
            "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abe",
            "organizationId": ORGANIZATION_ID,
            "createdAt": "2026-11-01T08:06:00Z"
        }));
    let grants = || page(&[github.clone(), native_grant_in_use()], None);
    let deployment = Deployment::signed_in(
        [
            grants_tree_reads(grants(), true),
            grants_tree_reads(grants(), true),
        ]
        .concat(),
    );

    let named = deployment.doctor_on(&tree, true, RUNNER_ID);
    // The runner whose authorization of the Codex grant ended holds neither grant.
    let other = deployment.doctor_on(&tree, true, ENDED_RUNNER_ID);

    assert_eq!(named.status.code(), Some(0), "{named:?}");
    assert_eq!(other.status.code(), Some(1), "{other:?}");
    let (named, other) = (json_report(&named), json_report(&other));
    for kind in ["github", "codex"] {
        let grant = held(&named, kind);
        assert_eq!(
            grant["authorizations"],
            json!([{"runnerId": RUNNER_ID, "access": "direct", "runnerState": "ready", "nextAction": "none"}]),
            "{kind}"
        );
        assert!(grant.get("runnerState").is_none(), "{grant}");
        assert_judged(&named, kind, "met", "credential_usable", Some("credential"));
        let grant = held(&other, kind);
        assert_eq!(grant["authorizations"], json!([]), "{kind}");
        assert_eq!(grant["runnerState"], "not_delivered", "{kind}");
        assert_eq!(grant["nextAction"], "authorize_runner", "{kind}");
    }
    // On the other runner GitHub keeps the code its connection read gave it, and Codex takes
    // its grant's.
    assert_judged(&other, "github", "missing", "not_connected", None);
    assert_judged(
        &other,
        "codex",
        "missing",
        "credential_not_authorized",
        None,
    );
    assert_grants_tree_requests(deployment, &[Some(RUNNER_ID), Some(ENDED_RUNNER_ID)]);

    let report = |state: &str, last_use: Option<&str>| {
        let mut report =
            json!({"state": state, "generation": 2, "reportedAt": "2026-11-02T10:07:00Z"});
        if let Some(last_use) = last_use {
            report["lastUse"] = last_use.into();
        }
        report
    };
    for (runner_report, runner_state, next_action, state, code) in [
        (
            None,
            "pending",
            "wait_for_runner",
            "met",
            "credential_usable",
        ),
        (
            Some(report("delivered", Some("refused"))),
            "refused",
            "reconnect",
            "needs_attention",
            "credential_needs_attention",
        ),
        (
            Some(report("install_failed", None)),
            "not_delivered",
            "sync_runner",
            "missing",
            "credential_not_ready",
        ),
    ] {
        let mut codex = native_grant_in_use();
        let authorization = codex["authorizations"][0]
            .as_object_mut()
            .expect("authorization should be an object");
        match &runner_report {
            None => authorization.remove("report"),
            Some(runner_report) => authorization.insert("report".to_owned(), runner_report.clone()),
        };
        let deployment = Deployment::signed_in(grants_tree_reads(page(&[codex], None), true));

        let output = deployment.doctor_on(&tree, true, RUNNER_ID);
        // GitHub is still missing even when the Codex credential meets its requirement.
        assert_eq!(output.status.code(), Some(1), "{output:?}");

        let report = json_report(&output);
        assert_eq!(
            held(&report, "codex")["authorizations"],
            json!([{"runnerId": RUNNER_ID, "access": "direct", "runnerState": runner_state, "nextAction": next_action}]),
            "{runner_report:?}"
        );
        assert_judged(
            &report,
            "codex",
            state,
            code,
            (state == "met").then_some("credential"),
        );
        assert_grants_tree_requests(deployment, &[Some(RUNNER_ID)]);
    }
}

const LINEAR_GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abe";

/// An active Linear grant authorized for `runner` alone.
fn linear_grant_for(runner: &str) -> Value {
    let mut linear = oauth_grant(LINEAR_GRANT_ID, "linear", "active");
    linear["authorizations"][0]["runnerId"] = runner.into();
    linear
}

/// A Codex grant authorized for `RUNNER_ID`, whose runner made `report`, or none.
fn codex_grant_with_report(report: Option<Value>) -> Value {
    let mut grant = native_grant_in_use();
    let authorization = grant["authorizations"][0]
        .as_object_mut()
        .expect("authorization should be an object");
    match report {
        None => authorization.remove("report"),
        Some(report) => authorization.insert("report".to_owned(), report),
    };
    grant
}

/// A second Codex grant, authorized for no runner.
fn unauthorized_codex_grant() -> Value {
    let mut grant = codex_grant_with_report(None);
    grant["id"] = "agl_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    grant["authorizations"] = json!([]);
    grant
}

/// A runner's report of a coding agent grant at its generation.
fn runner_report(state: &str, last_use: Option<&str>) -> Value {
    let mut report = json!({"state": state, "generation": 2, "reportedAt": "2026-11-02T10:07:00Z"});
    if let Some(last_use) = last_use {
        report["lastUse"] = last_use.into();
    }
    report
}

/// The reads of one doctor of a tree that needs Linear in `acme`: a ready Linear connection,
/// then the grants read answered with `grants`.
fn ready_linear_reads(grants: &[Value]) -> Vec<Vec<u8>> {
    [
        vec![connection_page(
            &[linear_connection("active", &["read"])],
            None,
        )],
        grants_read(page(grants, None)).to_vec(),
    ]
    .concat()
}

fn ready_linear_and_sign_in_reads(grants: &[Value], sign_ins: &[Value]) -> Vec<Vec<u8>> {
    let mut reads = ready_linear_reads(grants);
    reads.push(connection_page(sign_ins, None));
    reads
}

/// Asserts that the requirement of `kind` reads `state` with `code` and that its next action
/// is the grant status's `next_action`, with `command` when it names one.
fn assert_grant_fails(
    report: &Value,
    kind: &str,
    state: &str,
    code: &str,
    next_action: &str,
    command: &str,
) {
    assert_judged(report, kind, state, code, None);
    let text = self::next_action(requirement(report, kind));
    assert!(text.starts_with(next_action), "{kind}: {text}");
    assert!(text.contains(command), "{kind}: {text}");
}

/// The doctor's requests, which must be reads alone.
fn assert_only_reads(deployment: Deployment) {
    for request in deployment.requests() {
        assert!(request.starts_with("GET "), "{request}");
    }
}

const KEY_READS: [&str; 2] = [
    "GET /api/v1/me/token-credentials?limit=200 HTTP/1.1",
    "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1",
];
const DECLARATION_READ: &str = "GET /api/v1/organizations/acme/host-credentials?limit=200 HTTP/1.1";

fn assert_read_paths(deployment: Deployment, expected: &[&str]) {
    let requests = deployment.requests();
    assert_eq!(requests.len(), expected.len(), "{requests:?}");
    for (request, expected) in requests.iter().zip(expected) {
        assert!(request.starts_with(expected), "{request}");
    }
}

fn anthropic_key(owner: &str, runner_id: &str) -> Value {
    let mut key = json!({
        "id": "itk_01k0z6r1w8f4jy2m7q9v3x5abc",
        "provider": "anthropic",
        "owner": owner,
        "state": "active",
        "custody": "stored",
        "audience": "owner_runs",
        "version": 1,
        "connectedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "connectedAt": "2026-11-18T09:00:00Z",
        "createdAt": "2026-11-18T09:00:00Z",
        "authorizations": [{
            "id": "ita_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerId": runner_id,
            "runnerName": "build-1",
            "organizationId": ORGANIZATION_ID,
            "createdAt": "2026-11-18T09:05:00Z"
        }]
    });
    if owner == "organization" {
        key["organizationId"] = ORGANIZATION_ID.into();
        key["audience"] = "all_runs".into();
    }
    key
}

fn pool_authorization(mut authorization: Value, runners: &[&str]) -> Value {
    let target = authorization.as_object_mut().unwrap();
    target.remove("runnerId");
    target.remove("runnerName");
    authorization["runnerPoolId"] = super::runner_administration::POOL_ID.into();
    authorization["runnerPoolName"] = "builders".into();
    authorization["runners"] = json!(
        runners
            .iter()
            .map(|id| json!({"runnerId": id, "runnerName": "builder"}))
            .collect::<Vec<_>>()
    );
    authorization
}

fn declared_bedrock(state: Option<&str>) -> Value {
    let mut declaration = json!({
        "id": "hcd_01k0z6r1w8f4jy2m7q9v3x5abc",
        "codingAgent": "claude_code",
        "cloudProvider": "bedrock",
        "runnerId": RUNNER_ID,
        "runnerName": "build-1",
        "organizationId": ORGANIZATION_ID,
        "state": "active",
        "owner": "organization",
        "custody": "facilitated",
        "audience": "all_runs",
        "declaredBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "declaredAt": "2026-11-18T09:00:00Z",
        "createdAt": "2026-11-18T09:00:00Z"
    });
    if let Some(state) = state {
        declaration["runnerReport"] = json!({
            "state": state,
            "reportedAt": "2026-11-18T09:10:00Z"
        });
    }
    declaration
}

// SC-CREDREADY-8
#[test]
fn workflow_doctor_judges_keys_and_declarations_on_the_runner() {
    let inferring = LINEAR_WORKFLOW.replace("environmentPassthrough: [LINEAR_API_KEY]\n", "");
    let tree = single_file_tree(&declaring(&inferring, &["claude_code"]));
    let mut refused_key = anthropic_key("organization", RUNNER_ID);
    refused_key["state"] = "needs_attention".into();
    refused_key["reason"] = "refused".into();
    let mut refused_declaration = declared_bedrock(Some("found"));
    refused_declaration["runnerReport"]["lastUse"] = "refused".into();
    let empty = || page(&[], None);
    let cases = [
        (
            [empty(), empty(), empty()],
            (
                "missing",
                "credential_not_connected",
                None,
                1,
                Some("useful account credential connect claude_code --runner"),
            ),
        ),
        (
            [
                empty(),
                page(&[anthropic_key("organization", RUNNER_ID)], None),
                empty(),
            ],
            (
                "met",
                "organization_key_usable",
                Some("organization"),
                0,
                None,
            ),
        ),
        (
            [
                empty(),
                {
                    let mut key = anthropic_key("organization", RUNNER_ID);
                    key["authorizations"][0] =
                        pool_authorization(key["authorizations"][0].clone(), &[RUNNER_ID]);
                    page(&[key], None)
                },
                empty(),
            ],
            (
                "met",
                "organization_key_usable",
                Some("organization"),
                0,
                None,
            ),
        ),
        (
            [
                page(&[anthropic_key("member", RUNNER_ID)], None),
                empty(),
                empty(),
            ],
            ("met", "credential_usable", Some("credential"), 0, None),
        ),
        (
            [empty(), page(&[refused_key], None), empty()],
            (
                "needs_attention",
                "credential_needs_attention",
                None,
                1,
                Some("useful org credential reconnect anthropic"),
            ),
        ),
        (
            [
                empty(),
                empty(),
                page(&[declared_bedrock(Some("found"))], None),
            ],
            ("met", "declared_host_ready", Some("organization"), 0, None),
        ),
        (
            [empty(), empty(), page(&[declared_bedrock(None)], None)],
            ("met", "declared_host_ready", Some("organization"), 0, None),
        ),
        (
            [
                empty(),
                empty(),
                page(&[declared_bedrock(Some("not_found"))], None),
            ],
            (
                "needs_attention",
                "declared_host_not_ready",
                None,
                1,
                Some("useful runner sync"),
            ),
        ),
        (
            [empty(), empty(), page(&[refused_declaration], None)],
            (
                "needs_attention",
                "declared_host_not_ready",
                None,
                1,
                Some("CLAUDE_CODE_USE_BEDROCK"),
            ),
        ),
        (
            [
                empty(),
                page(&[anthropic_key("organization", ENDED_RUNNER_ID)], None),
                empty(),
            ],
            (
                "missing",
                "credential_not_authorized",
                None,
                1,
                Some("useful org credential authorize anthropic --runner"),
            ),
        ),
        (
            [
                empty(),
                {
                    let mut key = anthropic_key("organization", ENDED_RUNNER_ID);
                    key["authorizations"][0] =
                        pool_authorization(key["authorizations"][0].clone(), &[ENDED_RUNNER_ID]);
                    page(&[key], None)
                },
                empty(),
            ],
            (
                "missing",
                "credential_not_authorized",
                None,
                1,
                Some("useful org credential authorize anthropic --runner"),
            ),
        ),
    ];

    for (reads, (state, code, met_by, exit, command)) in cases {
        let mut responses = with_no_member_credentials(Vec::new());
        responses.extend(reads);
        let deployment = Deployment::signed_in(responses);

        let output = deployment.doctor_on(&tree, true, RUNNER_ID);

        assert_eq!(output.status.code(), Some(exit), "{code}: {output:?}");
        let report = json_report(&output);
        assert_judged(&report, "claude_code", state, code, met_by);
        if let Some(command) = command {
            let action = next_action(requirement(&report, "claude_code"));
            assert!(action.contains(command), "{code}: {action}");
            if code == "credential_not_connected" {
                assert!(
                    action.contains("useful account credential connect anthropic"),
                    "{action}"
                );
            }
        }
        assert_read_paths(
            deployment,
            &[
                READ_ACME,
                LIST_FIRST_PAGE,
                SIGN_INS_READ,
                KEY_READS[0],
                KEY_READS[1],
                DECLARATION_READ,
            ],
        );
    }

    let mut responses = with_no_grants(Vec::new());
    responses.push(connection_page(
        &[claude_sign_in(RUNNER_ID, "build-1")],
        None,
    ));
    let deployment = Deployment::signed_in(responses);

    let output = deployment.doctor_on(&tree, true, RUNNER_ID);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_judged(
        &json_report(&output),
        "claude_code",
        "met",
        "credential_usable",
        Some("credential"),
    );
    assert_read_paths(deployment, &[READ_ACME, LIST_FIRST_PAGE, SIGN_INS_READ]);

    // A runner asks for a key only where the workflow declares the coding agent, so the same
    // steps without the declaration read no key or declaration, whatever Acme holds.
    let deployment = Deployment::signed_in(with_no_member_credentials(Vec::new()));

    let output = deployment.doctor_on(&single_file_tree(&inferring), true, RUNNER_ID);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    assert_judged(
        &report,
        "claude_code",
        "missing",
        "credential_not_connected",
        None,
    );
    let action = next_action(requirement(&report, "claude_code"));
    for named in [
        "requires.integrations",
        "useful account credential connect anthropic",
    ] {
        assert!(action.contains(named), "{named}: {action}");
    }
    assert_read_paths(deployment, &[READ_ACME, LIST_FIRST_PAGE, SIGN_INS_READ]);
}

#[test]
fn workflow_doctor_names_the_openai_key_for_codex_on_a_runner() {
    let tree = WorkflowTree::with_files(&[
        ("main.yaml", &declaring(STAGE_WORKFLOW, &["codex"])),
        ("prompts/system.md", "System prompt."),
        ("prompts/message.md", "Message."),
        ("prompts/recovery.md", "Recovery prompt."),
    ]);
    let mut responses = with_no_grants(Vec::new());
    responses.extend([page(&[], None), page(&[], None)]);
    let deployment = Deployment::signed_in(responses);

    let output = deployment.doctor_on(&tree, true, RUNNER_ID);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    assert_judged(
        &report,
        "codex",
        "missing",
        "credential_not_connected",
        None,
    );
    let action = next_action(requirement(&report, "codex"));
    assert!(
        action.contains("`useful account credential connect openai`"),
        "{action}"
    );
    assert_read_paths(
        deployment,
        &[READ_ACME, LIST_FIRST_PAGE, KEY_READS[0], KEY_READS[1]],
    );
}

#[test]
fn workflow_doctor_requires_a_declaration_in_every_workflow_that_calls_for_an_agent() {
    let inferring = LINEAR_WORKFLOW.replace("environmentPassthrough: [LINEAR_API_KEY]\n", "");
    let tree = single_file_tree(&declaring(&inferring, &["claude_code"]));
    fs::write(tree.root.join("other.yaml"), &inferring).expect("second named workflow");
    let deployment = Deployment::signed_in(with_no_member_credentials(Vec::new()));

    let output = deployment.doctor_with(
        &deployment.server.api_url,
        &tree,
        true,
        &["other.yaml", "--runner", RUNNER_ID],
        &[],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    assert_judged(
        &report,
        "claude_code",
        "missing",
        "credential_not_connected",
        None,
    );
    let claude_code = requirement(&report, "claude_code");
    assert_eq!(
        claude_code["origins"],
        json!([
            {"declaration": "integration", "workflow": "main.yaml", "name": "claude_code"},
            {"declaration": "agent_profile", "workflow": "other.yaml", "node": step("review"), "name": "reviewing"},
        ])
    );
    let action = next_action(claude_code);
    assert!(action.contains("`requires.integrations`"), "{action}");
    assert!(
        action.contains("`useful account credential connect anthropic`"),
        "{action}"
    );
    assert_read_paths(deployment, &[READ_ACME, LIST_FIRST_PAGE, SIGN_INS_READ]);
}

#[test]
fn workflow_doctor_on_a_runner_reports_what_meets_each_requirement() {
    // Linear, Claude Code and Codex.
    let tree = WorkflowTree::new();
    let mut codex = native_grant_in_use();
    codex["authorizations"][0]["report"] = runner_report("foreign_login", None);
    let reads = ready_linear_and_sign_in_reads(&[codex], &[claude_sign_in(RUNNER_ID, "build-1")]);
    let deployment = Deployment::signed_in([reads.clone(), reads].concat());

    let output = deployment.doctor_on(&tree, true, RUNNER_ID);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_judged(
        &report,
        "linear",
        "met",
        "integration_ready",
        Some("integration"),
    );
    // The host's own Codex login, which the runner reported on the grant's authorization.
    assert_judged(&report, "codex", "met", "host_login", Some("host"));
    // A Claude Code sign-in pending on the runner.
    assert_judged(
        &report,
        "claude_code",
        "met",
        "credential_usable",
        Some("credential"),
    );
    assert_eq!(
        report["summary"],
        json!({"met": 3, "missing": 0, "needsAttention": 0, "unverified": 0, "unknown": 10})
    );

    let human = deployment.doctor_on(&tree, false, RUNNER_ID);

    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    for field in [
        "met by: integration",
        "met by: host",
        "met by: credential",
        "met: 3",
    ] {
        assert!(lines.contains(&field), "{field} missing from:\n{stdout}");
    }
    assert_only_reads(deployment);
}

#[test]
fn workflow_doctor_ignores_a_legacy_claude_code_grant() {
    let tree = WorkflowTree::new();
    let mut codex = native_grant_in_use();
    codex["authorizations"][0]["report"] = runner_report("foreign_login", None);
    let mut legacy = codex_grant_with_report(Some(runner_report("foreign_login", None)));
    legacy["provider"] = json!("claude_code");
    legacy["id"] = json!("agl_01k0z6r1w8f4jy2m7q9v3x5abe");
    let deployment = Deployment::signed_in(ready_linear_and_sign_in_reads(&[codex, legacy], &[]));

    let output = deployment.doctor_on(&tree, true, RUNNER_ID);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    assert_grant_fails(
        &report,
        "claude_code",
        "missing",
        "credential_not_connected",
        "connect",
        "useful account credential connect claude_code --runner",
    );
    assert_judged(&report, "codex", "met", "host_login", Some("host"));
    assert_eq!(report["summary"]["missing"], 1);
    assert_only_reads(deployment);
}

#[test]
fn workflow_doctor_on_a_runner_fails_a_coding_agent_no_grant_serves() {
    let tree = single_file_tree(&codex_workflow(LINEAR_WORKFLOW));
    let cases = [
        (
            vec![],
            "missing",
            "credential_not_connected",
            "connect",
            "useful account credential connect codex",
        ),
        (
            vec![codex_grant_with_report(Some(runner_report(
                "delivered",
                Some("refused"),
            )))],
            "needs_attention",
            "credential_needs_attention",
            "reconnect",
            "useful account credential reconnect",
        ),
        (
            vec![codex_grant_with_report(Some(runner_report(
                "install_failed",
                None,
            )))],
            "missing",
            "credential_not_ready",
            "sync_runner",
            "useful runner sync",
        ),
        // A grant authorized for the runner is reported before one that is not.
        (
            vec![
                unauthorized_codex_grant(),
                codex_grant_with_report(Some(runner_report("install_failed", None))),
            ],
            "missing",
            "credential_not_ready",
            "sync_runner",
            "useful runner sync",
        ),
    ];
    for (grants, state, code, next_action, command) in cases {
        let deployment = Deployment::signed_in(ready_linear_reads(&grants));

        let output = deployment.doctor_on(&tree, true, RUNNER_ID);

        assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
        let report = json_report(&output);
        assert_grant_fails(&report, "codex", state, code, next_action, command);
        assert_judged(
            &report,
            "linear",
            "met",
            "integration_ready",
            Some("integration"),
        );
        assert_eq!(deployment.linear_list_requests().len(), 1);
    }

    let deployment = Deployment::signed_in(ready_linear_reads(&[]));
    let human = deployment.doctor_on(&tree, false, RUNNER_ID);

    assert_eq!(human.status.code(), Some(1), "{human:?}");
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    for field in ["✗ Codex", "code: credential_not_connected", "missing: 1"] {
        assert!(lines.contains(&field), "{field} missing from:\n{stdout}");
    }
    deployment.linear_list_requests();
}

#[test]
fn workflow_doctor_on_a_runner_meets_a_need_with_a_grant_it_can_use() {
    let tree = single_file_tree(&codex_workflow(LINEAR_WORKFLOW));
    // Available, unverified at its generation and pending the runner's report.
    for codex in [
        codex_grant_with_report(Some(runner_report("delivered", Some("accepted")))),
        codex_grant_with_report(Some(runner_report("delivered", None))),
        codex_grant_with_report(None),
    ] {
        let grants = [
            linear_grant_for(ENDED_RUNNER_ID),
            oauth_grant(OAUTH_GRANT_ID, "github", "active"),
            linear_grant_for(RUNNER_ID),
            codex,
        ];
        // No Linear connection: the grant meets the need before the connection would.
        let deployment = Deployment::signed_in(
            [
                vec![connection_page(&[], None)],
                grants_read(page(&grants, None)).to_vec(),
            ]
            .concat(),
        );

        let output = deployment.doctor_on(&tree, true, RUNNER_ID);

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_report(&output);
        for kind in ["linear", "codex"] {
            assert_judged(
                &report,
                kind,
                "met",
                "credential_usable",
                Some("credential"),
            );
        }
        assert_eq!(deployment.linear_list_requests().len(), 1);
    }
}

#[test]
fn workflow_doctor_judges_a_pool_runners_login_and_conflict() {
    let tree = single_file_tree(&codex_workflow(LINEAR_WORKFLOW));
    for (conflict, report, expected) in [
        (
            false,
            Some(runner_report("delivered", Some("accepted"))),
            "credential",
        ),
        (true, None, "conflict"),
        (false, Some(runner_report("foreign_login", None)), "host"),
    ] {
        let mut grant = codex_grant_with_report(None);
        let mut pool =
            super::grant::pool_authorization("aga_01k0z6r1w8f4jy2m7q9v3x5abf", ORGANIZATION_ID);
        let mut runner = json!({"runnerId": RUNNER_ID, "conflict": conflict});
        if let Some(report) = report {
            runner["report"] = report;
        }
        pool["runners"] = json!([runner]);
        grant["authorizations"] = json!([pool]);
        let deployment = Deployment::signed_in(ready_linear_reads(&[grant]));
        let output = deployment.doctor_on(&tree, true, RUNNER_ID);
        let report = json_report(&output);
        assert_eq!(
            held(&report, "codex")["authorizations"][0]["access"],
            "pool"
        );
        match expected {
            "conflict" => assert_grant_fails(
                &report,
                "codex",
                "missing",
                "credential_not_ready",
                "resolve_runner_conflict",
                "useful account credential deauthorize",
            ),
            "host" => assert_judged(&report, "codex", "met", "host_login", Some("host")),
            _ => assert_judged(
                &report,
                "codex",
                "met",
                "credential_usable",
                Some("credential"),
            ),
        }
        assert_only_reads(deployment);
    }
}

#[test]
fn workflow_doctor_on_a_runner_keeps_a_failing_connection_code() {
    let tree = single_file_tree(LINEAR_WORKFLOW);
    let deployment = Deployment::signed_in(
        [
            vec![connection_page(&[], None)],
            grants_read(page(&[linear_grant_for(ENDED_RUNNER_ID)], None)).to_vec(),
            vec![connection_page(&[], None)],
        ]
        .concat(),
    );

    let output = deployment.doctor_on(&tree, true, RUNNER_ID);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    assert_judged(&report, "linear", "missing", "not_connected", None);
    assert!(
        next_action(requirement(&report, "linear"))
            .contains("useful org credential connect linear"),
        "{report}"
    );
    assert_judged(
        &report,
        "claude_code",
        "missing",
        "credential_not_connected",
        None,
    );
    deployment.linear_list_requests();
}

// A tree of one command step, which calls for no kind.
const COMMAND_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

#[test]
fn workflow_doctor_recognizes_forwarded_credential_names() {
    let tree = single_file_tree(&format!(
        "{COMMAND_WORKFLOW}environmentPassthrough:
  - GITHUB_PUBLISH_TOKEN
  - GITHUB_PUBLISH_TOKEN_FILE
  - GH_TOKEN
  - GH_TOKEN_FILE
  - GITLAB_TOKEN_FILE
  - USEFUL_LINEAR_ACCESS_TOKEN
  - USEFUL_LINEAR_ACCESS_TOKEN_FILE
  - ANTHROPIC_API_KEY
  - OPENAI_API_KEY
  - CODEX_HOME
  - LINEAR_PROXY_URL
  - PI_CODING_AGENT_DIR
  - KEYBOARD_LAYOUT
",
    ));
    let output = doctor(&tree, true);
    assert!(output.status.success(), "{output:?}");
    let report = json_report(&output);
    let names: [(&str, &[&str]); 5] = [
        (
            "github",
            &[
                "GH_TOKEN",
                "GH_TOKEN_FILE",
                "GITHUB_PUBLISH_TOKEN",
                "GITHUB_PUBLISH_TOKEN_FILE",
            ],
        ),
        ("gitlab", &["GITLAB_TOKEN_FILE"]),
        (
            "linear",
            &[
                "USEFUL_LINEAR_ACCESS_TOKEN",
                "USEFUL_LINEAR_ACCESS_TOKEN_FILE",
            ],
        ),
        ("claude_code", &["ANTHROPIC_API_KEY"]),
        ("codex", &["CODEX_HOME", "OPENAI_API_KEY"]),
    ];
    assert_eq!(
        report["requirements"].as_array().unwrap().len(),
        names.len(),
        "{report}"
    );
    for (kind, names) in names {
        let origins: Vec<_> = names
            .iter()
            .map(|name| json!({"declaration": "forwarded_variable", "workflow": "main.yaml", "name": name}))
            .collect();
        assert_eq!(
            requirement(&report, kind)["origins"],
            json!(origins),
            "{kind}: {report}"
        );
    }
    assert_eq!(
        report["unknown"],
        json!([
            {"declaration": "command", "workflow": "main.yaml", "node": step("build")},
            {"declaration": "repository", "name": "origin"},
        ]),
        "{report}"
    );
}

#[test]
fn workflow_doctor_classifies_origin_hosts_and_handles_unavailable_git() {
    let tree = single_file_tree(COMMAND_WORKFLOW);
    let origin = json!({"declaration": "repository", "name": "origin"});
    let command = json!({"declaration": "command", "workflow": "main.yaml", "node": step("build")});
    for (address, status, kind) in [
        (
            Some("git@github.com:owner/repository.git"),
            0,
            Some("github"),
        ),
        (
            Some("ssh://git@gitlab.com:2222/owner/repository.git"),
            0,
            Some("gitlab"),
        ),
        (
            Some("https://GITLAB.COM/owner/repository.git"),
            0,
            Some("gitlab"),
        ),
        (Some("git@other.example.test:owner/repository.git"), 0, None),
        (Some("git@github.com:owner/repository.git"), 1, None),
        (None, 0, None),
    ] {
        let git = match address {
            Some(address) => fake_git(&format!(
                "test \"$*\" = 'remote get-url origin' || exit 2\n\
                 printf '%s\\n' '{address}'\nexit {status}"
            )),
            None => tempfile::tempdir().unwrap(),
        };
        let output = run_with_env_from(
            &[
                "workflow",
                "doctor",
                "main.yaml",
                "--source-root",
                tree.root_argument(),
                "--json",
            ],
            &[("PATH", git.path().to_str().unwrap())],
            Some(&tree.root),
        );
        assert!(output.status.success(), "{address:?}: {output:?}");
        let report = json_report(&output);
        if let Some(kind) = kind {
            assert_eq!(
                report["requirements"].as_array().unwrap().len(),
                1,
                "{report}"
            );
            assert_eq!(
                requirement(&report, kind)["origins"],
                json!([origin]),
                "{report}"
            );
            assert_eq!(report["unknown"], json!([command]), "{report}");
        } else {
            assert_eq!(report["requirements"], json!([]), "{report}");
            assert_eq!(report["unknown"], json!([command, origin]), "{report}");
        }
    }
}

#[test]
fn workflow_doctor_loads_nothing_when_no_kind_is_needed() {
    let tree = single_file_tree(COMMAND_WORKFLOW);

    // The deployment this environment names cannot load, so the report shows none was.
    let output = run_with_env_from(
        &[
            "workflow",
            "doctor",
            "main.yaml",
            "--source-root",
            tree.root_argument(),
            "--org",
            ORGANIZATION,
            "--runner",
            "builder-one",
            "--json",
        ],
        &[
            ("USEFUL_API_URL", "partial-override-is-ignored"),
            (CREDENTIALS_FILE_VARIABLE, "/dev/null/credentials.json"),
        ],
        Some(&tree.root),
    );

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(&output);
    assert_eq!(report["requirements"], json!([]));
    assert_eq!(report["deployment"], Value::Null);
}

#[test]
fn workflow_doctor_names_the_grant_commands_for_each_coding_agent() {
    let report = json_report(&doctor(&WorkflowTree::new(), true));
    let claude = next_action(requirement(&report, "claude_code"));
    assert!(
        claude.contains("useful account credential connect claude_code --runner RUNNER"),
        "{claude}"
    );
    assert!(
        !claude.contains("useful account credential authorize CREDENTIAL"),
        "{claude}"
    );
    let codex = next_action(requirement(&report, "codex"));
    assert!(
        codex.contains("useful account credential connect codex"),
        "{codex}"
    );
    assert!(
        codex.contains("useful account credential authorize CREDENTIAL"),
        "{codex}"
    );
}

/// `workflow` declaring `integrations` under `requires`, which is the one root block it adds.
fn declaring(workflow: &str, integrations: &[&str]) -> String {
    let mut declared = format!("{workflow}requires:\n  integrations:\n");
    for integration in integrations {
        declared.push_str(&format!("    {integration}: {{}}\n"));
    }
    declared
}

#[test]
fn does_not_read_integrations_from_a_step_named_child() {
    let tree = WorkflowTree::with_files(&[
        (
            "main.yaml",
            &MAIN_WORKFLOW.replace("stage.yaml", "child.yaml"),
        ),
        ("child.yaml", &declaring(STAGE_WORKFLOW, &["gitlab.com"])),
        ("prompts/system.md", "System prompt."),
        ("prompts/message.md", "Message."),
        ("prompts/recovery.md", "Recovery prompt."),
    ]);

    let output = doctor(&tree, true);
    assert!(output.status.success(), "{output:?}");
    let report = json_report(&output);
    assert_eq!(report["workflows"], json!(["child.yaml", "main.yaml"]));
    assert_eq!(
        requirement(&report, "codex")["origins"],
        json!([
            {"declaration": "agent_profile", "workflow": "child.yaml", "node": step("implement"), "name": "coding"}
        ])
    );
    assert!(
        report["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .all(|requirement| requirement["kind"] != "gitlab"),
        "{report}"
    );
    assert!(report.get("differences").is_none(), "{report}");
}

#[test]
fn workflow_doctor_reports_a_declaring_workflow_by_its_integrations() {
    let tree = single_file_tree(&declaring(LINEAR_WORKFLOW, &["linear", "gitlab.com"]));

    let output = doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let report = json_report(&output);
    let kinds = report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .map(|requirement| requirement["kind"].clone())
        .collect::<Vec<_>>();
    assert_eq!(kinds, [json!("gitlab"), json!("linear")]);
    for kind in ["gitlab", "linear"] {
        let declared = requirement(&report, kind);
        assert_eq!(declared["state"], "unverified", "{declared}");
        assert_eq!(declared["code"], "not_checked", "{declared}");
        assert_eq!(declared["cloud"], "not_checked", "{declared}");
        assert!(
            next_action(declared).contains("useful account login"),
            "{declared}"
        );
    }
    assert_eq!(
        requirement(&report, "gitlab")["origins"],
        json!([{"declaration": "integration", "workflow": "main.yaml", "name": "gitlab.com"}])
    );
    assert_eq!(report["unknown"], json!([]));
    assert_eq!(report["summary"]["unknown"], 0);
    assert_eq!(report["summary"]["unverified"], 2);

    let output = doctor(&tree, false);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    let lines = stdout.lines().map(str::trim).collect::<Vec<_>>();
    assert!(!lines.contains(&"── unknown ──"), "{stdout}");
    assert!(!lines.contains(&"kind: claude_code"), "{stdout}");
    assert!(lines.contains(&"kind: gitlab"), "{stdout}");
}

#[test]
fn workflow_doctor_asks_only_about_the_declared_integrations() {
    let tree = single_file_tree(&declaring(
        &LINEAR_WORKFLOW.replace("LINEAR_API_KEY", "GITLAB_TOKEN"),
        &["linear"],
    ));
    let deployment = Deployment::signed_in(with_no_grants(vec![connection_page(&[], None)]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(&output);
    let linear = requirement(&report, "linear");
    assert_eq!(linear["state"], "missing", "{linear}");
    assert_eq!(linear["code"], "not_connected", "{linear}");
    assert_eq!(report["requirements"].as_array().map(Vec::len), Some(1));
    // The Linear list is the one read; the inferred GitLab is not asked about.
    assert_eq!(deployment.linear_list_requests().len(), 1);
}

/// `github_tree()`'s workflow, which calls for GitHub by the tool `gh` and for Claude Code by an
/// agent profile, declaring Linear alone.
fn github_tree_declaring_linear() -> WorkflowTree {
    single_file_tree(&LINEAR_WORKFLOW.replace(
        "environmentPassthrough: [LINEAR_API_KEY]",
        "requires: {tools: [gh], integrations: {linear: {}}}",
    ))
}

#[test]
fn workflow_doctor_reports_where_the_declaration_and_the_inference_differ() {
    let tree = github_tree_declaring_linear();

    let output = doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let report = json_report(&output);
    let kinds = report["requirements"]
        .as_array()
        .expect("requirements should be an array")
        .iter()
        .map(|requirement| requirement["kind"].clone())
        .collect::<Vec<_>>();
    assert_eq!(kinds, [json!("linear")]);
    assert_eq!(
        report["differences"],
        json!([
            {
                "difference": "inferred_not_declared",
                "workflow": "main.yaml",
                "kind": "github",
                "integration": "github",
                "origins": [{"declaration": "required_tool", "workflow": "main.yaml", "name": "gh"}],
            },
            {
                "difference": "declared_not_inferred",
                "workflow": "main.yaml",
                "kind": "linear",
                "integration": "linear",
            },
            {
                "difference": "inferred_not_declared",
                "workflow": "main.yaml",
                "kind": "claude_code",
                "integration": "claude_code",
                "origins": [
                    {"declaration": "agent_profile", "workflow": "main.yaml", "node": step("review"), "name": "reviewing"},
                ],
            },
        ])
    );
    assert_eq!(report["summary"]["differences"], 3);
    assert_eq!(report["summary"]["unknown"], 0);

    let output = doctor(&tree, false);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    let (_, differences) = stdout
        .split_once("── differences ──\n")
        .unwrap_or_else(|| panic!("no differences section in {stdout}"));
    let (differences, summary) = differences
        .split_once("── summary ──\n")
        .unwrap_or_else(|| panic!("no summary after the differences in {stdout}"));
    let marked = differences
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("! "))
        .collect::<Vec<_>>();
    assert_eq!(marked.len(), 3, "{stdout}");
    for (line, kind) in marked.iter().zip(["github", "linear", "claude_code"]) {
        assert!(line.contains(kind), "{kind}: {line}");
    }
    assert!(marked[0].contains("required tool gh"), "{stdout}");
    assert_eq!(summary.lines().last(), Some("differences: 3"), "{stdout}");
}

#[test]
fn workflow_doctor_asks_nothing_about_a_kind_only_the_inference_finds() {
    let tree = github_tree_declaring_linear();
    let deployment = Deployment::signed_in(with_no_grants(vec![connection_page(
        &[linear_connection("active", &["read"])],
        None,
    )]));

    let output = deployment.doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(json_report(&output)["summary"]["differences"], 3);
    // The Linear list is the one read; the GitHub installations are not asked about.
    assert_eq!(deployment.linear_list_requests().len(), 1);
}

#[test]
fn workflow_doctor_without_the_block_reports_no_differences() {
    let tree = github_tree();

    let output = doctor(&tree, true);
    let human = doctor(&tree, false);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert!(report.get("differences").is_none(), "{report}");
    assert!(report["summary"].get("differences").is_none(), "{report}");
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    assert!(!stdout.contains("── differences ──"), "{stdout}");
    assert!(!stdout.contains("differences:"), "{stdout}");
}

#[test]
fn workflow_doctor_names_the_provider_id_to_declare_for_an_undeclared_kind() {
    // The tool `glab` calls for the kind `gitlab`, which is declared as `gitlab.com`.
    let tree = single_file_tree(&LINEAR_WORKFLOW.replace(
        "environmentPassthrough: [LINEAR_API_KEY]",
        "requires: {tools: [glab], integrations: {claude_code: {}}}",
    ));

    let output = doctor(&tree, true);
    let human = doctor(&tree, false);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(report["summary"]["differences"], 1, "{report}");
    let difference = &report["differences"][0];
    assert_eq!(difference["difference"], "inferred_not_declared");
    assert_eq!(difference["kind"], "gitlab");
    assert_eq!(difference["integration"], "gitlab.com");
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    let (_, differences) = stdout
        .split_once("── differences ──\n")
        .unwrap_or_else(|| panic!("no differences section in {stdout}"));
    let marked = differences
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("! "))
        .collect::<Vec<_>>();
    assert_eq!(marked.len(), 1, "{stdout}");
    assert!(marked[0].contains("gitlab.com"), "{stdout}");
}

#[test]
fn workflow_doctor_reports_required_secrets_after_provider_kinds() {
    let providers = ["github", "gitlab.com", "linear", "claude_code", "codex"];
    let tree = single_file_tree(&format!(
        "{}  secrets: {{SIGNING_KEY: {{}}, DEPLOY_KEY: {{}}}}\n",
        declaring(COMMAND_WORKFLOW, &providers),
    ));

    let output = doctor(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    let requirements = report["requirements"]
        .as_array()
        .expect("requirements should be an array");
    let kinds = requirements
        .iter()
        .map(|requirement| requirement["kind"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        [
            "github",
            "gitlab",
            "linear",
            "claude_code",
            "codex",
            "secret",
            "secret",
        ],
    );
    let keys = requirements
        .iter()
        .filter_map(|requirement| requirement["key"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(keys, ["DEPLOY_KEY", "SIGNING_KEY"]);
    assert_eq!(report["summary"]["unverified"], requirements.len());
}

#[test]
fn workflow_doctor_asks_cloud_nothing_for_required_secrets() {
    let tree = single_file_tree(&format!(
        "{COMMAND_WORKFLOW}requires: {{secrets: {{SIGNING_KEY: {{as: org}}, DEPLOY_KEY: {{}}}}}}\n",
    ));
    let deployment = Deployment::signed_in(Vec::new());
    let outputs = [
        deployment.doctor(&tree, true),
        deployment.doctor_on(&tree, true, RUNNER_ID),
    ];
    let human = deployment.doctor(&tree, false);
    assert!(deployment.requests().is_empty());
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let stdout = String::from_utf8(human.stdout).expect("report should be UTF-8");
    for key in ["DEPLOY_KEY", "SIGNING_KEY"] {
        let heading = format!("! {key}");
        assert!(stdout.lines().any(|line| line == heading), "{stdout}");
    }

    for output in &outputs {
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_report(output);
        let requirements = report["requirements"]
            .as_array()
            .expect("requirements should be an array");
        assert_eq!(requirements.len(), 2, "{report}");
        for (requirement, key) in requirements.iter().zip(["DEPLOY_KEY", "SIGNING_KEY"]) {
            assert_eq!(requirement["kind"], "secret");
            assert_eq!(requirement["key"], key);
            assert_eq!(requirement["state"], "unverified");
            assert_eq!(requirement["code"], "runner_unverified");
            assert!(requirement.get("cloud").is_none(), "{requirement}");
            assert!(requirement.get("credential").is_none(), "{requirement}");
            for scope in ["account", "org"] {
                let action = next_action(requirement);
                assert!(
                    action.contains(&format!("useful {scope} credential connect --secret {key}")),
                    "{action}"
                );
                assert!(
                    action.contains(&format!(
                        "useful {scope} credential authorize --secret {key} --runner RUNNER"
                    )),
                    "{action}"
                );
            }
        }
    }
}

#[test]
fn workflow_doctor_reports_a_required_secret_beside_providers_without_another_cloud_read() {
    let plain = single_file_tree(LINEAR_WORKFLOW);
    let tree = single_file_tree(&format!(
        "{LINEAR_WORKFLOW}requires: {{secrets: {{DEPLOY_KEY: {{}}}}}}\n"
    ));

    for runner in [None, Some(RUNNER_ID)] {
        let read = |tree: &WorkflowTree| {
            let deployment = Deployment::signed_in(ready_linear_and_sign_in_reads(&[], &[]));
            let output = match runner {
                Some(runner) => deployment.doctor_on(tree, true, runner),
                None => deployment.doctor(tree, true),
            };
            let request_lines = deployment
                .requests()
                .iter()
                .map(|request| request.lines().next().unwrap_or_default().to_owned())
                .collect::<Vec<_>>();
            (json_report(&output), request_lines)
        };
        let (expected, expected_requests) = read(&plain);
        let (report, requests) = read(&tree);

        assert!(!requests.is_empty(), "{report}");
        assert_eq!(requests, expected_requests);
        let requirements = report["requirements"]
            .as_array()
            .expect("requirements should be an array");
        let (secret, providers) = requirements
            .split_last()
            .expect("the report should list requirements");
        assert_eq!(
            providers,
            expected["requirements"]
                .as_array()
                .expect("requirements should be an array")
                .as_slice(),
        );
        assert_eq!(secret["kind"], "secret", "{report}");
        assert_eq!(secret["key"], "DEPLOY_KEY");
        assert_eq!(secret["state"], "unverified");
        assert_eq!(secret["code"], "runner_unverified");
    }
}

const CONNECTION_AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";

/// A GitHub installation authorization in force on `RUNNER_ID` covering `runs`.
fn github_authorization(runs: &str) -> Value {
    json!({
        "id": CONNECTION_AUTHORIZATION_ID,
        "organizationId": ORGANIZATION_ID,
        "provider": "github",
        "runnerId": RUNNER_ID,
        "runnerName": "builder",
        "integrationId": "ghi_01k0z6r1w8f4jy2m7q9v3x5abc",
        "integrationAccount": "acme",
        "runs": runs,
        "authorizedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "createdAt": "2026-11-19T09:00:00Z",
        "scope": {"state": "current"}
    })
}

/// The reads of one doctor of `claude_code_tree()` in the project `PROJECT_ID` on `RUNNER_ID`:
/// the project, on an active GitHub repository, the organization's active GitHub App
/// installation, the connection authorization read answered with `authorizations`, then the
/// member's grants and a Claude Code sign-in pending on the runner.
fn authorization_reads(authorizations: Vec<u8>) -> Vec<Vec<u8>> {
    [
        vec![
            project(Some(github_repository("active"))),
            connection_page(&[github_installation("active")], None),
            authorizations,
        ],
        grants_read(page(&[], None)).to_vec(),
        vec![
            connection_page(&[claude_sign_in(RUNNER_ID, "build-1")], None),
            predating_served(),
        ],
    ]
    .concat()
}

/// The request line for the organization's GitHub integration authorizations.
pub(super) const AUTHORIZATIONS_READ: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&provider=github HTTP/1.1\r\n";

impl Deployment {
    /// Runs the doctor of `tree` in the project `PROJECT_ID`, judging each requirement on
    /// `RUNNER_ID`.
    fn doctor_for_runner(&self, tree: &WorkflowTree, json: bool) -> Output {
        self.doctor_with(
            &self.server.api_url,
            tree,
            json,
            &["--project", PROJECT_ID, "--runner", RUNNER_ID],
            &[],
        )
    }
}

/// Asserts that the requests of one doctor of `claude_code_tree()` read the project, the GitHub
/// installations, connection authorizations, the member's grants and sign-ins and the served
/// providers, in that order.
fn assert_authorization_requests(requests: &[String]) {
    assert_eq!(requests.len(), 7, "{requests:?}");
    for (request, expected) in requests.iter().zip([
        PROJECT_READ,
        GITHUB_LIST,
        AUTHORIZATIONS_READ,
        READ_ACME,
        LIST_FIRST_PAGE,
        SIGN_INS_READ,
        READ_SERVED,
    ]) {
        assert!(request.starts_with(expected), "{request}");
    }
}

#[test]
fn workflow_doctor_on_a_runner_shows_github_integration_authorizations() {
    let tree = claude_code_tree();
    let other_id = "cna_01k0z6r1w8f4jy2m7q9v3x5abd";
    let mut other = github_authorization("app");
    other["id"] = json!(other_id);
    other["integrationId"] = json!("ghi_01k0z6r1w8f4jy2m7q9v3x5abd");
    other["integrationAccount"] = json!("globex");
    let mut responses = authorization_reads(connection_page(
        &[github_authorization("all")],
        Some("next-page"),
    ));
    responses.insert(3, connection_page(&[other], None));
    let deployment = Deployment::signed_in(responses);

    let output = deployment.doctor_for_runner(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let report = json_report(&output);
    let github = requirement(&report, "github");
    assert_eq!(
        github["integrationAuthorizations"],
        json!([
            {"id": CONNECTION_AUTHORIZATION_ID, "runs": "all", "integrationAccount": "acme"},
            {"id": other_id, "runs": "app", "integrationAccount": "globex"}
        ])
    );
    // The authorization changes no requirement's state, code or `metBy`.
    assert_judged(
        &report,
        "github",
        "met",
        "integration_ready",
        Some("integration"),
    );
    assert!(
        next_action(github)
            .contains("useful org credential authorize github --runner RUNNER --org acme"),
        "{github}"
    );
    assert!(
        requirement(&report, "claude_code")
            .get("integrationAuthorizations")
            .is_none(),
        "{report}"
    );
    let mut requests = deployment.requests();
    let next = requests.remove(3);
    assert!(next.starts_with(&format!(
        "GET /api/v1/organizations/{ORGANIZATION}/integration-authorizations?limit=200&cursor=next-page&provider=github HTTP/1.1\r\n"
    )), "{next}");
    assert_authorization_requests(&requests);

    // None in force.
    let deployment = Deployment::signed_in(authorization_reads(connection_page(&[], None)));

    let output = deployment.doctor_for_runner(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(
        requirement(&report, "github").get("integrationAuthorizations"),
        Some(&json!([])),
        "{report}"
    );
    assert_authorization_requests(&deployment.requests());

    // Without a project, the human report still shows the runner's installation account.
    let mut authorization = github_authorization("all");
    authorization["integrationAccount"] = json!("acme\nother");
    let deployment = Deployment::signed_in(with_no_grants_for_github(vec![
        connection_page(&[github_installation("active")], None),
        connection_page(&[authorization], None),
    ]));

    let output = deployment.doctor_with(
        &deployment.server.api_url,
        &single_file_tree(&declaring(COMMAND_WORKFLOW, &["github"])),
        false,
        &["--runner", RUNNER_ID],
        &[],
    );

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    assert!(
        stdout.contains(CONNECTION_AUTHORIZATION_ID) && stdout.contains(r"acme\x0aother"),
        "authorization missing from:\n{stdout}"
    );
    let requests = deployment.requests();
    assert!(requests[0].starts_with(GITHUB_LIST), "{requests:?}");
    assert!(requests[1].starts_with(AUTHORIZATIONS_READ), "{requests:?}");
}

#[test]
fn workflow_doctor_shows_only_pool_authorizations_covering_the_runner() {
    let covered = pool_authorization(github_authorization("all"), &[RUNNER_ID]);
    let mut elsewhere = pool_authorization(github_authorization("app"), &[]);
    elsewhere["id"] = "cna_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    // The read is the organization's, so another runner's own authorization is in it too.
    let mut another_runner = github_authorization("all");
    another_runner["id"] = "cna_01k0z6r1w8f4jy2m7q9v3x5abe".into();
    another_runner["runnerId"] = ENDED_RUNNER_ID.into();
    let deployment = Deployment::signed_in(authorization_reads(connection_page(
        &[covered, elsewhere, another_runner],
        None,
    )));

    let output = deployment.doctor_for_runner(&claude_code_tree(), true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(
        requirement(&report, "github")["integrationAuthorizations"],
        json!([{"id": CONNECTION_AUTHORIZATION_ID, "runs": "all", "integrationAccount": "acme"}])
    );
}

#[test]
fn workflow_doctor_passes_over_a_refused_authorization_read() {
    let tree = claude_code_tree();
    let server_error = || {
        problem_http_response(
            "500 Internal Server Error",
            json!({
                "type": "https://api.usefulmachinery.com/problems/internal",
                "title": "Internal Server Error",
                "status": 500
            }),
        )
    };
    for refusal in [forbidden(), server_error()] {
        let deployment = Deployment::signed_in(authorization_reads(refusal));

        let output = deployment.doctor_for_runner(&tree, true);

        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let report = json_report(&output);
        let github = requirement(&report, "github");
        assert!(
            github.get("integrationAuthorizations").is_none(),
            "{github}"
        );
        assert_judged(
            &report,
            "github",
            "met",
            "integration_ready",
            Some("integration"),
        );
        assert_authorization_requests(&deployment.requests());
    }

    // Any other failure ends the command as any readiness read does.
    let deployment = Deployment::signed_in(vec![
        project(Some(github_repository("active"))),
        connection_page(&[github_installation("active")], None),
        rate_limited(),
    ]);

    let output = deployment.doctor_for_runner(&tree, true);

    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let failure = json_report(&output);
    assert_eq!(failure["outcome"], "rate_limited", "{failure}");
    assert!(failure.get("requirements").is_none(), "{failure}");
    assert_eq!(deployment.requests().len(), 3);
}

#[test]
fn workflow_doctor_reads_no_authorization_without_a_github_requirement() {
    let tree = claude_code_tree();
    let deployment = Deployment::signed_in(
        [
            vec![
                project(Some(gitlab_repository("active", None))),
                connection_page(&[gitlab_connection("active", None)], None),
            ],
            grants_read(page(&[], None)).to_vec(),
            vec![connection_page(
                &[claude_sign_in(RUNNER_ID, "build-1")],
                None,
            )],
        ]
        .concat(),
    );

    let output = deployment.doctor_for_runner(&tree, true);

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert!(
        requirement(&report, "gitlab")
            .get("integrationAuthorizations")
            .is_none(),
        "{report}"
    );
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert!(requests[1].starts_with(GITLAB_LIST), "{}", requests[1]);
}

const SLACK_HOOK: &str = "  onStep:\n    build:\n      started: {message: Build started}\n";
const SLACK_CONNECTION: &str = "scn_01k0z6r1w8f4jy2m7q9v3x5abc";
const SLACK_LIST: &str = "GET /api/v1/organizations/acme/integrations/slack?limit=100";
const SLACK_SCOPES: &[&str] = &["chat:write", "users:read", "users:read.email"];
const SLACK_CHANNEL_SCOPES: &[&str] = &[
    "chat:write",
    "users:read",
    "users:read.email",
    "chat:write.public",
    "channels:read",
    "groups:read",
];

fn slack_tree(linear: bool, channel: bool, default: Option<&str>) -> WorkflowTree {
    let mut root = COMMAND_WORKFLOW.to_owned();
    if linear {
        root.push_str("environmentPassthrough: [LINEAR_API_KEY]\n");
    }
    if channel {
        root.push_str("bindings:\n  runsChannel:\n    kind: slack.channel\n");
        if let Some(value) = default {
            root.push_str(&format!("    default: \"{value}\"\n"));
        }
    }
    root.push_str("slack:\n");
    if channel {
        root.push_str("  channel: $runsChannel\n");
    }
    root.push_str(SLACK_HOOK);
    single_file_tree(&root)
}

fn slack_connection(status: &str, granted_scopes: &[&str]) -> Value {
    json!({
        "id": SLACK_CONNECTION,
        "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
        "workspaceId": "T12345678",
        "workspaceName": "Research",
        "status": status,
        "credential": super::connection::oauth_integration_credential(status),
        "grantedScopes": granted_scopes,
        "lifecycleGeneration": 1,
        "createdAt": "2026-09-05T12:00:00Z",
        "updatedAt": "2026-09-05T12:01:00Z"
    })
}

fn slack_linear_page() -> Vec<u8> {
    connection_page(&[linear_connection("active", &["read"])], None)
}

fn slack_channel_request(channel: &str) -> String {
    format!(
        "GET /api/v1/organizations/acme/integrations/slack/{SLACK_CONNECTION}/channel-check?channel=%23{channel} HTTP/1.1\r\n"
    )
}

fn assert_slack_finding(finding: &Value, state: &str, code: &str) {
    assert_eq!(finding["state"], state, "{finding}");
    assert_eq!(finding["code"], code, "{finding}");
}

#[test]
fn workflow_doctor_slack_missing_changes_no_credential_result() {
    let without_slack = single_file_tree(&format!(
        "{COMMAND_WORKFLOW}environmentPassthrough: [LINEAR_API_KEY]\n"
    ));
    let baseline = Deployment::signed_in(with_no_grants(vec![slack_linear_page()]));
    let without = baseline.doctor(&without_slack, true);
    let without_report = json_report(&without);
    assert!(without_report.get("slack").is_none(), "{without_report}");
    assert_eq!(baseline.linear_list_requests().len(), 1);

    let tree = slack_tree(true, true, Some("#runs"));
    let deployment = Deployment::signed_in(with_no_grants(vec![
        slack_linear_page(),
        connection_page(&[], None),
    ]));
    let output = deployment.doctor(&tree, true);
    assert_eq!(output.status.code(), without.status.code(), "{output:?}");
    let report = json_report(&output);
    assert_eq!(report["summary"], without_report["summary"]);
    let slack = &report["slack"][0];
    assert_eq!(slack["workflow"], "main.yaml");
    assert_slack_finding(&slack["integration"], "missing", "not_connected");
    assert!(
        next_action(&slack["integration"])
            .contains("useful org credential connect slack --org acme")
    );
    assert_slack_finding(&slack["channel"], "not_checked", "integration_not_ready");
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with(LINEAR_LIST), "{requests:?}");
    assert!(requests[1].starts_with(SLACK_LIST), "{requests:?}");
}

#[test]
fn workflow_doctor_slack_reports_integrations_that_need_attention() {
    let tree = slack_tree(true, true, Some("#runs"));
    for (status, code) in [
        ("needs_attention", "integration_inactive"),
        ("active", "channel_access_missing"),
    ] {
        let deployment = Deployment::signed_in(with_no_grants(vec![
            slack_linear_page(),
            connection_page(&[slack_connection(status, SLACK_SCOPES)], None),
        ]));
        let output = deployment.doctor(&tree, true);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_report(&output);
        let slack = &report["slack"][0];
        assert_slack_finding(&slack["integration"], "needs_attention", code);
        assert!(next_action(&slack["integration"]).contains(&format!(
            "useful org credential reconnect {SLACK_CONNECTION} --org acme"
        )));
        assert_slack_finding(&slack["channel"], "not_checked", "integration_not_ready");
        assert_eq!(deployment.connection_requests().len(), 2);
    }
}

#[test]
fn workflow_doctor_slack_checks_the_default_and_an_option() {
    // SC-CREDREADY-7
    let tree = slack_tree(true, true, Some("#runs"));
    for (options, channel, from, state, code, answer) in [
        (
            &[][..],
            "runs",
            "default",
            "unusable",
            "channel_archived",
            json!({"channel": "#runs", "state": "unusable", "reason": "channel_archived"}),
        ),
        (
            &["--binding", "runsChannel=#deploys"],
            "deploys",
            "option",
            "usable",
            "channel_usable",
            json!({"channel": "#deploys", "state": "usable", "channelId": "C12345678"}),
        ),
    ] {
        let deployment = Deployment::signed_in(with_no_grants(vec![
            slack_linear_page(),
            connection_page(&[slack_connection("active", SLACK_CHANNEL_SCOPES)], None),
            json_http_response("200 OK", answer),
        ]));
        let output = deployment.doctor_with(&deployment.server.api_url, &tree, true, options, &[]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_report(&output);
        let slack = &report["slack"][0];
        assert_slack_finding(&slack["integration"], "ready", "integration_ready");
        let checked = &slack["channel"];
        assert_slack_finding(checked, state, code);
        assert_eq!(checked["binding"], "runsChannel");
        assert_eq!(checked["value"], format!("#{channel}"));
        assert_eq!(checked["from"], from);
        let requests = deployment.connection_requests();
        assert_eq!(requests.len(), 3);
        assert!(
            requests[2].starts_with(&slack_channel_request(channel)),
            "{requests:?}"
        );
    }
}

#[test]
fn workflow_doctor_slack_refuses_unknown_and_duplicate_binding_options() {
    let tree = slack_tree(true, true, Some("#runs"));
    for options in [
        &["--binding", "other=#x"][..],
        &["--binding", "runsChannel=#x", "--binding", "runsChannel=#y"],
    ] {
        let deployment = Deployment::signed_in(Vec::new());
        let output = deployment.doctor_with(&deployment.server.api_url, &tree, true, options, &[]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(deployment.requests().is_empty());
    }
}

#[test]
fn workflow_doctor_slack_skips_a_channel_check_without_a_value_or_reference() {
    for channel in [true, false] {
        let tree = slack_tree(true, channel, None);
        let scopes = if channel {
            SLACK_CHANNEL_SCOPES
        } else {
            SLACK_SCOPES
        };
        let deployment = Deployment::signed_in(with_no_grants(vec![
            slack_linear_page(),
            connection_page(&[slack_connection("active", scopes)], None),
        ]));
        let output = deployment.doctor(&tree, true);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report = json_report(&output);
        let slack = &report["slack"][0];
        assert_slack_finding(&slack["integration"], "ready", "integration_ready");
        if channel {
            assert_slack_finding(&slack["channel"], "not_checked", "no_value");
            assert!(slack["channel"].get("value").is_none(), "{slack}");
            assert!(slack["channel"].get("from").is_none(), "{slack}");
        } else {
            assert!(slack.get("channel").is_none(), "{slack}");
        }
        assert_eq!(deployment.connection_requests().len(), 2);
    }
}

#[test]
fn workflow_doctor_slack_only_reads_slack_and_reports_when_signed_out() {
    let tree = slack_tree(false, true, Some("#runs"));
    let deployment = Deployment::signed_in(vec![
        connection_page(&[slack_connection("active", SLACK_CHANNEL_SCOPES)], None),
        json_http_response(
            "200 OK",
            json!({"channel": "#runs", "state": "usable", "channelId": "C12345678"}),
        ),
    ]);
    let output = deployment.doctor_with(
        &deployment.server.api_url,
        &tree,
        true,
        &["--runner", "unused-runner", "--project", "unused-project"],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(report["requirements"], json!([]));
    assert_eq!(report["deployment"], deployment.server.api_url.as_str());
    assert_slack_finding(
        &report["slack"][0]["integration"],
        "ready",
        "integration_ready",
    );
    assert_slack_finding(&report["slack"][0]["channel"], "usable", "channel_usable");
    let requests = deployment.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with(SLACK_LIST), "{requests:?}");
    assert!(
        requests[1].starts_with(&slack_channel_request("runs")),
        "{requests:?}"
    );

    let signed_out = Deployment::new(Vec::new(), false);
    let output = signed_out.doctor(&tree, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_not_asked(&output);
    let report = json_report(&output);
    let slack = &report["slack"][0];
    assert_slack_finding(&slack["integration"], "unverified", "not_signed_in");
    assert_slack_finding(&slack["channel"], "unverified", "not_signed_in");
    assert_eq!(slack["channel"]["value"], "#runs");
    assert!(signed_out.requests().is_empty());
}

#[test]
fn workflow_doctor_slack_human_report_carries_the_findings() {
    let tree = slack_tree(true, true, Some("#runs"));
    let deployment = Deployment::signed_in(with_no_grants(vec![
        slack_linear_page(),
        connection_page(&[], None),
    ]));
    let output = deployment.doctor(&tree, false);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("report should be UTF-8");
    let (_, slack) = stdout.split_once("── slack ──").expect("Slack section");
    for finding in [
        "main.yaml",
        "not_connected",
        "#runs",
        "integration_not_ready",
    ] {
        assert!(slack.contains(finding), "{stdout}");
    }
    assert_eq!(deployment.connection_requests().len(), 2);
}

#[test]
fn workflow_doctor_slack_pages_and_checks_a_shared_value_once() {
    let tree = slack_tree(false, true, Some("#runs"));
    fs::copy(tree.root.join("main.yaml"), tree.root.join("other.yaml"))
        .expect("second named workflow should exist");
    let deployment = Deployment::signed_in(vec![
        connection_page(
            &[slack_connection("disconnected", SLACK_CHANNEL_SCOPES)],
            Some("older-connections"),
        ),
        connection_page(&[slack_connection("active", SLACK_CHANNEL_SCOPES)], None),
        forbidden(),
    ]);
    let output = deployment.doctor_with(
        &deployment.server.api_url,
        &tree,
        true,
        &["other.yaml", "--binding", "runsChannel=#deploys"],
        &[],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    let findings = report["slack"].as_array().expect("Slack findings");
    assert_eq!(findings.len(), 2);
    for (finding, workflow) in findings.iter().zip(["main.yaml", "other.yaml"]) {
        assert_eq!(finding["workflow"], workflow);
        assert_slack_finding(&finding["integration"], "ready", "integration_ready");
        assert_slack_finding(&finding["channel"], "unverified", "not_permitted");
        assert_eq!(finding["channel"]["value"], "#deploys");
        assert_eq!(finding["channel"]["from"], "option");
    }
    let requests = deployment.requests();
    assert_eq!(requests.len(), 3);
    assert!(requests[1].starts_with(&format!("{SLACK_LIST}&cursor=older-connections ")));
    assert!(requests[2].starts_with(&slack_channel_request("deploys")));
}

#[test]
fn workflow_doctor_slack_list_refusal_leaves_credential_status_intact() {
    let tree = slack_tree(true, true, Some("#runs"));
    let deployment = Deployment::signed_in(with_no_grants(vec![slack_linear_page(), forbidden()]));
    let output = deployment.doctor(&tree, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    assert_eq!(requirement(&report, "linear")["state"], "met");
    let slack = &report["slack"][0];
    assert_slack_finding(&slack["integration"], "unverified", "not_permitted");
    assert_slack_finding(&slack["channel"], "not_checked", "integration_not_ready");
    assert_eq!(deployment.connection_requests().len(), 2);
}

#[test]
fn workflow_doctor_classifies_slack_channel_checks_with_conflicting_facts() {
    let tree = slack_tree(true, true, Some("#runs"));
    let deployment = Deployment::signed_in(with_no_grants(vec![
        slack_linear_page(),
        connection_page(&[slack_connection("active", SLACK_CHANNEL_SCOPES)], None),
        json_http_response(
            "200 OK",
            json!({"channel": "#runs", "state": "usable", "channelId": "C12345678", "reason": "channel_archived"}),
        ),
    ]));
    let output = deployment.doctor(&tree, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = json_report(&output);
    let slack = &report["slack"][0];
    assert_slack_finding(&slack["integration"], "ready", "integration_ready");
    assert_slack_finding(&slack["channel"], "unverified", "invalid_response");
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 3);
    assert!(requests[2].starts_with(&slack_channel_request("runs")));
}

#[test]
fn workflow_doctor_classifies_mixed_connection_lists_by_precedence() {
    let linear_tree = single_file_tree(LINEAR_WORKFLOW);
    let mut disconnected = linear_connection("disconnected", &["read"]);
    disconnected["id"] = "lcn_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    let mut deleted = linear_connection("deleted", &["read"]);
    deleted["id"] = "lcn_01k0z6r1w8f4jy2m7q9v3x5abe".into();
    let linear = Deployment::signed_in(with_no_member_credentials(vec![connection_page(
        &[disconnected, linear_connection("active", &[]), deleted],
        None,
    )]));
    let output = linear.doctor(&linear_tree, true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    let finding = requirement(&report, "linear");
    assert_eq!(finding["code"], "scope_missing");
    assert_eq!(finding["state"], "needs_attention");
    assert_eq!(linear.linear_list_requests().len(), 1);

    let mut refused = gitlab_connection("needs_attention", Some("refused"));
    refused["id"] = "glc_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    let mut disconnected = gitlab_connection("disconnected", None);
    disconnected["id"] = "glc_01k0z6r1w8f4jy2m7q9v3x5abe".into();
    let mut unverified = gitlab_connection("needs_attention", Some("unverified_authority"));
    unverified["id"] = "glc_01k0z6r1w8f4jy2m7q9v3x5abf".into();
    let gitlab = Deployment::signed_in(with_no_member_credentials(vec![connection_page(
        &[
            refused,
            disconnected,
            gitlab_connection("needs_attention", Some("expired")),
            unverified,
        ],
        None,
    )]));
    let output = gitlab.doctor(&gitlab_tree(), true);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    let finding = requirement(&report, "gitlab");
    assert_eq!(finding["code"], "credential_expired");
    assert_eq!(finding["state"], "needs_attention");
    let requests = gitlab.connection_requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(GITLAB_LIST));
}

#[test]
fn workflow_doctor_classifies_a_missing_connection_with_an_unavailable_repository() {
    let tree = claude_code_tree();
    let git = recording_gitlab_git();
    let deployment = Deployment::signed_in(with_no_member_credentials_for_github(vec![
        project(Some(github_repository("unavailable"))),
        connection_page(&[], None),
    ]));
    let output = deployment.doctor_for_project(&tree, &git);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = json_report(&output);
    let github = requirement(&report, "github");
    assert_eq!(github["code"], "not_connected");
    assert_eq!(github["state"], "missing");
    let requests = deployment.connection_requests();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with(PROJECT_READ));
    assert!(requests[1].starts_with(GITHUB_LIST));
}
