use crate::CandidateCommand;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

use super::pi_installation::{COMPLETE_HELP, PiFixture};
use super::poll_until;
use super::workflow_run::{RunBundle, fixture_path_with_host_tools, isolated_command, run};

fn json_run_args(bundle: &RunBundle, run_directory: &Path) -> Vec<String> {
    let mut args = bundle.args(run_directory);
    args.insert(args.len() - 1, "--json".to_owned());
    args
}

fn read_json(path: impl AsRef<Path>) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn fixture_source(name: &str) -> String {
    fs::read_to_string(
        crate::fixture_root()
            .join("tests/fixtures/workflow-run")
            .join(name),
    )
    .unwrap()
}

fn schema(path: &str) -> jsonschema::Validator {
    let path = crate::fixture_root().join(path);
    let schema: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    jsonschema::draft202012::new(&schema).unwrap()
}

fn retry_args(run_directory: &Path, execution_root: &Path) -> Vec<String> {
    vec![
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        "--json".to_owned(),
        "--all".to_owned(),
        "--execution-root".to_owned(),
        execution_root.to_string_lossy().into_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]
}

fn assert_closed_recovery_step(
    step: &serde_json::Value,
    expected_handler: Option<&str>,
    expected_invocations: usize,
) {
    let recovery = step["recovery"].as_object().unwrap();
    let expected_recovery_keys = if expected_handler.is_some() {
        vec![
            "configuredRetries",
            "handlerKind",
            "rounds",
            "schemaVersion",
            "termination",
        ]
    } else {
        vec![
            "configuredRetries",
            "rounds",
            "schemaVersion",
            "termination",
        ]
    };
    assert_eq!(
        recovery.keys().cloned().collect::<Vec<_>>(),
        expected_recovery_keys
    );
    assert_eq!(recovery["schemaVersion"], 1);
    assert_eq!(
        recovery
            .get("handlerKind")
            .and_then(serde_json::Value::as_str),
        expected_handler
    );
    let invocations = step["invocations"].as_array().unwrap();
    assert_eq!(invocations.len(), expected_invocations);
    for invocation in invocations {
        assert_eq!(
            invocation["usage"],
            serde_json::json!({
                "inputTokens": 0,
                "outputTokens": 0
            })
        );
        assert_eq!(invocation["diagnostics"].as_array().unwrap().len(), 2);
    }
}

#[test]
fn local_handlerless_and_command_repair_publish_exact_recovery_evidence() {
    for (name, source, handler, invocations) in [
        (
            "handlerless",
            fixture_source("recovery-handlerless.yaml"),
            None,
            2,
        ),
        (
            "command",
            fixture_source("recovery-command-handler.yaml"),
            Some("cmd"),
            3,
        ),
    ] {
        let bundle = RunBundle::new(&source);
        let run_directory = bundle.result(name);
        let output = run(&json_run_args(&bundle, &run_directory));
        assert!(
            output.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let live = String::from_utf8(output.stderr).unwrap();
        assert!(live.contains("target execution 2"));
        if handler.is_some() {
            assert!(live.contains("recovery_handler cmd"));
            assert!(live.contains("decision recheck"));
        }
        assert!(!live.contains("advisory issue"));
        assert!(live.contains("command_exit"));
        let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(terminal["outcome"], "succeeded");
        let step = &terminal["result"]["steps"][0];
        assert_eq!(step["state"], "succeeded");
        assert_eq!(
            step["recovery"]["termination"],
            serde_json::json!({
                "kind": "recovered",
                "executionNumber": 2
            })
        );
        assert_closed_recovery_step(step, handler, invocations);
        assert_eq!(
            fs::read(bundle.execution_root().join("target-runs")).unwrap(),
            b"xx"
        );
        assert!(
            step["commandOutput"]["stderr"]["data"]
                .as_str()
                .unwrap()
                .is_empty()
        );
        assert!(!bundle.execution_root().join("decision.json").exists());

        let state = read_json(run_directory.join("state.json"));
        assert_eq!(
            state["attempts"][0]["progress"]["steps"][0]["recovery"],
            step["recovery"]
        );
        assert_eq!(
            state["attempts"][0]["progress"]["accounting"]["observedInvocations"],
            u64::try_from(invocations).unwrap()
        );

        let status = run(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "show".to_owned(),
            "--json".to_owned(),
            run_directory.to_string_lossy().into_owned(),
        ]);
        assert!(status.status.success());
        let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
        assert!(schema("schemas/workflow-status-result-v1.schema.json").is_valid(&status));
        assert_eq!(
            status["state"]["attempts"][0]["progress"]["steps"][0]["recovery"],
            step["recovery"]
        );
        let view = run(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "view".to_owned(),
            "--json".to_owned(),
            run_directory.to_string_lossy().into_owned(),
        ]);
        assert!(view.status.success());
        let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
        assert!(schema("schemas/workflow-view-result-v1.schema.json").is_valid(&view));
        assert_eq!(view["result"]["steps"][0], *step);
        let plain_status = run(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "show".to_owned(),
            "--plain".to_owned(),
            "--color".to_owned(),
            "never".to_owned(),
            run_directory.to_string_lossy().into_owned(),
        ]);
        let plain_status = String::from_utf8(plain_status.stdout).unwrap();
        assert!(plain_status.contains("step recovery: verify · recovered"));
        assert!(plain_status.contains(&format!("invocations: {invocations} observed")));
        let plain_view = run(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "view".to_owned(),
            "--plain".to_owned(),
            "--color".to_owned(),
            "never".to_owned(),
            run_directory.to_string_lossy().into_owned(),
        ]);
        let plain_view = String::from_utf8(plain_view.stdout).unwrap();
        assert!(plain_view.contains("recovery recovered at target execution 2"));
        assert!(plain_view.contains("latest target failure execution · command_exit · exit 75"));
        assert!(plain_view.contains(&format!("{invocations} invocations")));

        let result_directory = run_directory.join("attempts/000001/result");
        let artifact = run(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "artifact".to_owned(),
            "validate".to_owned(),
            "--json".to_owned(),
            result_directory.to_string_lossy().into_owned(),
        ]);
        assert!(artifact.status.success());
    }
}

#[test]
fn semantic_outputs_output_capture_failure_runs_command_repair_before_recheck() {
    let source = r#"schemaVersion: 1
steps:
  repair:
    kind: cmd
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - /bin/sh
            - -c
            - |
              test ! -e artifact.txt
              printf repaired > repaired.marker
              printf '%s' '{"schemaVersion":1,"decision":"recheck","summary":"restored generation precondition","reason":"rerun the complete target"}' > "$USEFUL_RECOVERY_RESULT"
    command:
      argv:
        - /bin/sh
        - -c
        - |
          printf x >> target-runs.txt
          if test -f repaired.marker; then
            printf 'captured only from execution 2' > artifact.txt
          fi
    outputs:
      artifact:
        kind: file
        from: path
        path: artifact.txt
        mediaType: text/plain
exports:
  artifact:
    ref: outputs.repair.artifact
"#;
    let bundle = RunBundle::new(source);
    let run_directory = bundle.result("output-capture-repair");
    let output = run(&json_run_args(&bundle, &run_directory));
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], "succeeded");
    let step = &terminal["result"]["steps"][0];
    assert_eq!(step["state"], "succeeded");
    assert_closed_recovery_step(step, Some("cmd"), 3);
    assert_eq!(
        step["recovery"]["rounds"][0]["failedExecution"]["failure"]["phase"],
        "output_capture"
    );
    assert_eq!(
        step["recovery"]["rounds"][0]["failedExecution"]["failure"]["cause"]["code"],
        "output_missing"
    );
    assert_eq!(
        fs::read(bundle.execution_root().join("target-runs.txt")).unwrap(),
        b"xx"
    );
    assert_eq!(
        fs::read(bundle.execution_root().join("artifact.txt")).unwrap(),
        b"captured only from execution 2"
    );
}

#[test]
fn durable_recovery_is_authoritative_before_handler_and_recheck_launch() {
    let source = "schemaVersion: 1\nsteps:\n  verify:\n    kind: cmd\n    recovery:\n      retries: 1\n      handler:\n        kind: cmd\n        command:\n          argv:\n            - /bin/sh\n            - -c\n            - |\n              set -eu\n              role=false\n              active=false\n              while IFS= read -r line; do\n                case \"$line\" in *'\"role\": \"recovery_handler\"'*) role=true ;; esac\n                case \"$line\" in *'\"state\": \"active\"'*) active=true ;; esac\n              done < \"$RECOVERY_STATE\"\n              $role\n              $active\n              : > handler-observed-durable-state\n              : > repaired\n              printf '%s' '{\"schemaVersion\":1,\"decision\":\"recheck\",\"summary\":\"Durable handler state observed.\",\"reason\":\"The recheck can verify its own durable authorization.\"}' > \"$USEFUL_RECOVERY_RESULT\"\n    command:\n      argv:\n        - /bin/sh\n        - -c\n        - |\n          set -eu\n          if [ ! -f repaired ]; then exit 75; fi\n          decision=false\n          execution=false\n          while IFS= read -r line; do\n            case \"$line\" in *'\"decision\": \"recheck\"'*) decision=true ;; esac\n            case \"$line\" in *'\"targetExecution\": 2'*) execution=true ;; esac\n          done < \"$RECOVERY_STATE\"\n          $decision\n          $execution\n          : > recheck-observed-durable-state\n";
    let bundle = RunBundle::new(source);
    let run_directory = bundle.result("durability-boundaries");
    let output = isolated_command(&json_run_args(&bundle, &run_directory))
        .env("RECOVERY_STATE", run_directory.join("state.json"))
        .candidate_output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        bundle
            .execution_root()
            .join("handler-observed-durable-state")
            .is_file()
    );
    assert!(
        bundle
            .execution_root()
            .join("recheck-observed-durable-state")
            .is_file()
    );
    let state = read_json(run_directory.join("state.json"));
    let progress = &state["attempts"][0]["progress"];
    assert_eq!(progress["accounting"]["observedInvocations"], 3);
    assert_eq!(progress["accounting"]["settledInvocations"], 3);
    assert!(
        progress["invocations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|invocation| {
                invocation["startedAt"].is_string()
                    && invocation["finishedAt"].is_string()
                    && invocation["usage"].is_object()
                    && invocation["diagnostics"].is_array()
            })
    );
}

#[test]
fn advisory_exhaustion_is_one_terminal_issue_after_all_target_executions() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  lint:\n    kind: cmd\n    failurePolicy: advisory\n    recovery:\n      retries: 1\n    command:\n      argv: [/bin/sh, -c, 'printf x >> lint-runs; exit 75']\n  package:\n    kind: cmd\n    dependsOn: [lint]\n    command:\n      argv: [/bin/sh, -c, 'printf package > package-ran']\n",
    );
    let run_directory = bundle.result("advisory");
    let output = run(&json_run_args(&bundle, &run_directory));
    assert!(output.status.success());
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], "succeeded");
    assert_eq!(terminal["result"]["steps"][0]["state"], "failed");
    assert_eq!(
        terminal["result"]["steps"][0]["recovery"]["termination"]["kind"],
        "exhausted"
    );
    assert_eq!(terminal["result"]["steps"][1]["state"], "succeeded");
    assert_eq!(
        fs::read(bundle.execution_root().join("lint-runs")).unwrap(),
        b"xx"
    );
    assert_eq!(
        fs::read(bundle.execution_root().join("package-ran")).unwrap(),
        b"package"
    );
    let plain = String::from_utf8(output.stderr).unwrap();
    assert!(plain.contains("1 advisory issues"));
}

#[test]
fn gave_up_and_handler_failure_preserve_the_raw_target_failure() {
    let scenarios = [
        (
            "gave-up",
            "printf '%s' '{\"schemaVersion\":1,\"decision\":\"gave_up\",\"summary\":\"Inspected the failure.\",\"reason\":\"Automatic repair is unsafe.\"}' > \"$USEFUL_RECOVERY_RESULT\"",
            "gave_up",
            "gave_up",
        ),
        ("handler-failed", "exit 9", "handler_failed", "failed"),
        (
            "infrastructure",
            "printf '%s' '{\"schemaVersion\":1,\"decision\":\"infrastructure\",\"summary\":\"Inspected the failure.\",\"reason\":\"The host is out of disk.\"}' > \"$USEFUL_RECOVERY_RESULT\"",
            "infrastructure",
            "infrastructure",
        ),
    ];
    for (name, handler_command, termination, handler_outcome) in scenarios {
        let bundle = RunBundle::new(&format!(
            "schemaVersion: 1\nsteps:\n  verify:\n    kind: cmd\n    recovery:\n      retries: 1\n      handler:\n        kind: cmd\n        command:\n          argv: [/bin/sh, -c, {}]\n    command:\n      argv: [/bin/sh, -c, 'exit 75']\n",
            serde_json::to_string(handler_command).unwrap(),
        ));
        let run_directory = bundle.result(name);
        let output = run(&json_run_args(&bundle, &run_directory));
        assert_eq!(output.status.code(), Some(1));
        let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let step = &terminal["result"]["steps"][0];
        assert_eq!(step["state"], "failed");
        assert_eq!(step["detail"]["code"], "command_exit");
        assert_eq!(step["detail"]["exitCode"], 75);
        assert_eq!(step["recovery"]["termination"]["kind"], termination);
        assert_eq!(
            step["recovery"]["rounds"][0]["handler"]["outcome"],
            handler_outcome
        );
        assert_eq!(step["invocations"].as_array().unwrap().len(), 2);
        let failure_class = (name == "infrastructure").then_some("infrastructure");
        assert_failure_class_is_published(step, &run_directory, failure_class);
        if name == "infrastructure" {
            assert_infrastructure_decision_is_published(step, &run_directory);
        }
    }
}

fn inspect_run(run_directory: &Path, command: &str, format: &[&str]) -> Vec<u8> {
    let mut args = vec!["workflow".to_owned(), "run".to_owned(), command.to_owned()];
    args.extend(format.iter().map(|argument| (*argument).to_owned()));
    args.push(run_directory.to_string_lossy().into_owned());
    let output = run(&args);
    assert!(output.status.success(), "{command} {format:?}");
    output.stdout
}

/// Asserts that `step`, its `state.json` progress entry and its `status --json` and
/// `view --json` entries carry `failureClass` exactly as `expected` says, and that the plain
/// status and view name it the same way.
fn assert_failure_class_is_published(
    step: &serde_json::Value,
    run_directory: &Path,
    expected: Option<&str>,
) {
    let status: serde_json::Value =
        serde_json::from_slice(&inspect_run(run_directory, "show", &["--json"])).unwrap();
    assert!(schema("schemas/workflow-status-result-v1.schema.json").is_valid(&status));
    let view: serde_json::Value =
        serde_json::from_slice(&inspect_run(run_directory, "view", &["--json"])).unwrap();
    assert!(schema("schemas/workflow-view-result-v1.schema.json").is_valid(&view));
    let state = read_json(run_directory.join("state.json"));
    for (document, entry) in [
        ("result", step),
        ("state.json", &state["attempts"][0]["progress"]["steps"][0]),
        (
            "status",
            &status["state"]["attempts"][0]["progress"]["steps"][0],
        ),
        ("view", &view["result"]["steps"][0]),
    ] {
        assert_eq!(
            entry
                .get("failureClass")
                .and_then(serde_json::Value::as_str),
            expected,
            "{document}: {entry}"
        );
    }
    let plain = ["--plain", "--color", "never"];
    let plain_status = String::from_utf8(inspect_run(run_directory, "show", &plain)).unwrap();
    let plain_view = String::from_utf8(inspect_run(run_directory, "view", &plain)).unwrap();
    let id = step["id"].as_str().unwrap();
    let failed_line = plain_view
        .lines()
        .find(|line| line.contains(id) && line.contains("command_exit"))
        .unwrap_or_else(|| panic!("no failed line for {id}:\n{plain_view}"));
    match expected {
        Some(class) => {
            assert!(
                plain_status.contains(&format!("failure class: {id} · {class}")),
                "{plain_status}"
            );
            assert!(failed_line.contains(class), "{failed_line}");
        }
        None => {
            assert!(!plain_status.contains("failure class:"), "{plain_status}");
            assert!(!failed_line.contains("infrastructure"), "{failed_line}");
        }
    }
}

fn assert_infrastructure_decision_is_published(step: &serde_json::Value, run_directory: &Path) {
    assert_eq!(
        step["recovery"]["termination"],
        serde_json::json!({"kind": "infrastructure", "round": 1})
    );
    let handler = &step["recovery"]["rounds"][0]["handler"];
    assert_eq!(handler["summary"], "Inspected the failure.");
    assert_eq!(handler["reason"], "The host is out of disk.");
    let plain = ["--plain", "--color", "never"];
    let plain_status = String::from_utf8(inspect_run(run_directory, "show", &plain)).unwrap();
    assert!(plain_status.contains("step recovery: verify · infrastructure · round 1"));
    let plain_view = String::from_utf8(inspect_run(run_directory, "view", &plain)).unwrap();
    assert!(plain_view.contains("recovery infrastructure at round 1"));
    let artifact = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "artifact".to_owned(),
        "validate".to_owned(),
        "--json".to_owned(),
        run_directory
            .join("attempts/000001/result")
            .to_string_lossy()
            .into_owned(),
    ]);
    assert!(artifact.status.success());
}

#[test]
fn handler_launch_refusal_is_classified_like_a_step_command() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  verify:\n    kind: cmd\n    recovery:\n      retries: 1\n      handler:\n        kind: cmd\n        cwd: elsewhere\n        command:\n          argv: [./repairs/handler.sh]\n    command:\n      argv: [/bin/sh, -c, 'exit 75']\n",
    );
    fs::create_dir(bundle.execution_root().join("elsewhere")).unwrap();
    let run_directory = bundle.result("handler-not-found");
    let output = run(&json_run_args(&bundle, &run_directory));
    assert_eq!(output.status.code(), Some(1));
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let step = &terminal["result"]["steps"][0];
    assert_eq!(step["detail"]["code"], "command_exit");
    let termination = &step["recovery"]["termination"];
    assert_eq!(termination["kind"], "handler_failed");
    assert_eq!(
        termination["handlerFailure"],
        serde_json::json!({
            "phase": "start",
            "cause": {"code": "command_launch_not_found"}
        })
    );
    assert_eq!(
        step["recovery"]["rounds"][0]["handler"]["failure"],
        termination["handlerFailure"]
    );
    let handler = &step["invocations"][1];
    assert_eq!(handler["role"], "recovery_handler");
    let streams = handler["diagnostics"].as_array().unwrap();
    assert_eq!(streams.len(), 2);
    assert!(streams.iter().all(|stream| stream["stream"]["data"] == ""));

    let view = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        "--json".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert!(view.status.success());
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert!(schema("schemas/workflow-view-result-v1.schema.json").is_valid(&view));
    assert_eq!(view["result"]["steps"][0], *step);
}

#[test]
fn a_recheck_that_cannot_be_launched_publishes_without_the_earlier_output() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  verify:
    kind: cmd
    recovery: {retries: 1}
    command:
      argv: ["./target.sh"]
"#,
    );
    let target = bundle.execution_root().join("target.sh");
    fs::write(&target, "#!/bin/sh\necho first\nrm -- \"$0\"\nexit 3\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    let run_directory = bundle.result("recheck-not-found");

    let output = run(&json_run_args(&bundle, &run_directory));
    assert_eq!(output.status.code(), Some(1));
    let terminal: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "{error}\nstderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let step = &terminal["result"]["steps"][0];
    assert_eq!(
        step["detail"],
        serde_json::json!({"phase": "start", "code": "command_launch_not_found"})
    );
    assert!(step.get("commandOutput").is_none(), "{step}");
    assert_eq!(
        step["recovery"]["termination"],
        serde_json::json!({"kind": "exhausted", "executionNumber": 2})
    );
    let first_target = &step["invocations"][0];
    assert_eq!(first_target["role"], "target");
    let stdout = first_target["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["kind"] == "command_stdout")
        .unwrap();
    assert_eq!(stdout["stream"]["data"], "Zmlyc3QK");
}

// SC-WFRECOVERY-6, SC-WFRECOVERY-7
#[test]
fn listed_exit_code_classifies_the_failure_without_a_recovery_round() {
    for (name, command) in [
        ("listed-first", "printf x >> target-runs; exit 71"),
        (
            "listed-after-a-round",
            "printf x >> target-runs; [ \"$(wc -c < target-runs)\" -ge 2 ] && exit 71; exit 1",
        ),
    ] {
        let bundle = RunBundle::new(&format!(
            "schemaVersion: 1\nsteps:\n  check:\n    kind: cmd\n    infrastructureExitCodes: [71]\n    recovery:\n      retries: 2\n    command:\n      argv: [/bin/sh, -c, {}]\n",
            serde_json::to_string(command).unwrap(),
        ));
        let run_directory = bundle.result(name);
        let output = run(&json_run_args(&bundle, &run_directory));
        assert_eq!(output.status.code(), Some(1), "{name}");
        let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let step = &terminal["result"]["steps"][0];
        assert_eq!(step["state"], "failed", "{name}");
        assert_eq!(step["detail"]["code"], "command_exit", "{name}");
        assert_eq!(step["detail"]["exitCode"], 71, "{name}");
        assert_eq!(step["failureClass"], "infrastructure", "{name}");
        if name == "listed-first" {
            assert!(step.get("recovery").is_none(), "{step}");
            assert!(step.get("invocations").is_none(), "{step}");
            assert_eq!(
                fs::read(bundle.execution_root().join("target-runs")).unwrap(),
                b"x"
            );
        } else {
            assert_eq!(
                step["recovery"]["termination"],
                serde_json::json!({"kind": "infrastructure", "executionNumber": 2})
            );
            assert_eq!(step["recovery"]["rounds"].as_array().unwrap().len(), 1);
            assert_eq!(
                fs::read(bundle.execution_root().join("target-runs")).unwrap(),
                b"xx"
            );
        }
        assert_failure_class_is_published(step, &run_directory, Some("infrastructure"));
        let artifact = run(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "artifact".to_owned(),
            "validate".to_owned(),
            "--json".to_owned(),
            run_directory
                .join("attempts/000001/result")
                .to_string_lossy()
                .into_owned(),
        ]);
        assert!(artifact.status.success(), "{name}");
    }
}

#[test]
fn exhaustion_remains_terminal_until_retry_starts_fresh_execution_one() {
    let bundle = RunBundle::new(&fixture_source("recovery-exhausted.yaml"));
    let run_directory = bundle.result("exhausted");
    let initial = run(&json_run_args(&bundle, &run_directory));
    assert_eq!(initial.status.code(), Some(1));
    let initial: serde_json::Value = serde_json::from_slice(&initial.stdout).unwrap();
    let failed = &initial["result"]["steps"][0];
    assert_eq!(failed["state"], "failed");
    assert_eq!(failed["detail"]["exitCode"], 75);
    assert_eq!(
        failed["recovery"]["termination"],
        serde_json::json!({
            "kind": "exhausted",
            "executionNumber": 3
        })
    );
    assert_closed_recovery_step(failed, None, 3);
    assert!(!bundle.execution_root().join("recovered.txt").exists());

    let retry_root = bundle.result("retry-execution");
    fs::create_dir(&retry_root).unwrap();
    fs::write(retry_root.join("retry-success"), b"").unwrap();
    let retried = run(&retry_args(&run_directory, &retry_root));
    assert!(retried.status.success());
    let retried: serde_json::Value = serde_json::from_slice(&retried.stdout).unwrap();
    let retried_step = &retried["result"]["steps"][0];
    assert_eq!(retried["attemptNumber"], 2);
    assert_eq!(retried_step["state"], "succeeded");
    assert!(retried_step.get("recovery").is_none());
    assert!(retried_step.get("invocations").is_none());
    assert_eq!(fs::read(retry_root.join("target-runs")).unwrap(), b"x");

    let state = read_json(run_directory.join("state.json"));
    assert!(
        state["attempts"][1]["progress"]
            .get("invocations")
            .is_none()
    );
    assert!(
        state["attempts"][1]["progress"]["steps"][0]
            .get("recovery")
            .is_none()
    );
}

/// Whether the run's state records the first step's recovery handler as running.
fn handler_is_running(run_directory: &Path) -> bool {
    fs::read(run_directory.join("state.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|state| {
            state
                .pointer("/attempts/0/progress/steps/0/recovery/active/handlerState")
                .and_then(serde_json::Value::as_str)
                == Some("running")
        })
}

#[test]
fn active_status_reports_handler_kind_and_recheck_decision() {
    let source = "schemaVersion: 1\nsteps:\n  verify:\n    kind: cmd\n    recovery:\n      retries: 1\n      handler:\n        kind: cmd\n        command:\n          argv:\n            - /bin/sh\n            - -c\n            - |\n              set -eu\n              mkfifo handler-release\n              : > handler-ready\n              read -r ignored < handler-release\n              printf '%s' '{\"schemaVersion\":1,\"decision\":\"recheck\",\"summary\":\"The handler authorized a recheck.\",\"reason\":\"The status projection must retain this decision.\"}' > \"$USEFUL_RECOVERY_RESULT\"\n    command:\n      argv:\n        - /bin/sh\n        - -c\n        - |\n          set -eu\n          if [ ! -f first-target-failed ]; then\n            : > first-target-failed\n            exit 75\n          fi\n          mkfifo target-release\n          : > target-ready\n          read -r ignored < target-release\n";
    let bundle = RunBundle::new(source);
    let run_directory = bundle.result("active-status");
    let child = isolated_command(&json_run_args(&bundle, &run_directory))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();

    poll_until(
        "recovery handler status readiness",
        || {
            (
                bundle.execution_root().join("handler-ready").exists(),
                handler_is_running(&run_directory),
            )
        },
        |(ready, running)| *ready && *running,
    );
    let handler_status = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        "--plain".to_owned(),
        "--color".to_owned(),
        "never".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert!(handler_status.status.success());
    assert!(
        String::from_utf8(handler_status.stdout)
            .unwrap()
            .contains("recovery_handler cmd running · round 1")
    );
    fs::write(
        bundle.execution_root().join("handler-release"),
        b"continue\n",
    )
    .unwrap();

    poll_until(
        "target recheck status readiness",
        || bundle.execution_root().join("target-ready").exists(),
        |ready| *ready,
    );
    let target_status = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        "--plain".to_owned(),
        "--color".to_owned(),
        "never".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert!(target_status.status.success());
    let target_status = String::from_utf8(target_status.stdout).unwrap();
    assert!(target_status.contains("target execution 2"));
    assert!(target_status.contains("decision recheck"));
    fs::write(
        bundle.execution_root().join("target-release"),
        b"continue\n",
    )
    .unwrap();

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// SIGINT interrupts the step while its handler runs; the handler is cancelled and quiesces, no
// recheck runs, and the step fails `interrupted`.
#[test]
fn cancellation_quiesces_the_ready_handler_and_publishes_no_recheck() {
    let bundle = RunBundle::new(&fixture_source("recovery-cancellation.yaml"));
    let run_directory = bundle.result("cancelled");
    let child = isolated_command(&json_run_args(&bundle, &run_directory))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    let ready = bundle.execution_root().join("recovery-handler-ready");
    // The handler can be ready before the run records it running. The signal waits for that
    // record, so the progress the interrupted run reports is the same on every run.
    poll_until(
        "recovery handler readiness",
        || ready.exists() && handler_is_running(&run_directory),
        |ready| *ready,
    );

    let owner = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(owner, Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();
    // The run's files live in a temporary directory the panic removes, so the message is the
    // only record of why the exit status was wrong.
    assert_eq!(
        output.status.code(),
        Some(130),
        "stdout={} stderr={} state={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(run_directory.join("state.json"))
            .unwrap_or_else(|error| format!("<unreadable: {error}>"))
    );
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let step = &terminal["result"]["steps"][0];
    assert_eq!(terminal["outcome"], "failed");
    assert_eq!(step["state"], "failed");
    assert_eq!(step["detail"]["phase"], "execution");
    assert_eq!(step["detail"]["code"], "interrupted");
    assert_eq!(step["recovery"]["termination"]["kind"], "cancelled");
    assert_eq!(
        step["recovery"]["termination"]["activeRole"],
        "recovery_handler"
    );
    assert_eq!(step["invocations"][1]["state"], "cancelled");
    assert!(!bundle.execution_root().join("unexpected-recheck").exists());

    let state = read_json(run_directory.join("state.json"));
    assert!(
        state["attempts"][0]["processGuards"]
            .as_array()
            .unwrap()
            .iter()
            .all(|guard| guard["state"] == "quiesced")
    );
}

#[test]
fn status_and_view_dispatch_unsupported_recovery_versions_without_rewriting() {
    let bundle = RunBundle::new(&fixture_source("recovery-handlerless.yaml"));
    let run_directory = bundle.result("unsupported");
    assert!(
        run(&json_run_args(&bundle, &run_directory))
            .status
            .success()
    );

    let mut state = read_json(run_directory.join("state.json"));
    state["attempts"][0]["progress"]["steps"][0]["recovery"]["schemaVersion"] =
        serde_json::json!(2);
    write_json(run_directory.join("state.json"), &state);
    let unsupported_state_bytes = fs::read(run_directory.join("state.json")).unwrap();
    let status = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        "--json".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert_eq!(status.status.code(), Some(1));
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["error"]["code"], "recovery_schema_unsupported");
    assert_eq!(
        fs::read(run_directory.join("state.json")).unwrap(),
        unsupported_state_bytes
    );

    state["attempts"][0]["progress"]["steps"][0]["recovery"]["schemaVersion"] =
        serde_json::json!(1);
    write_json(run_directory.join("state.json"), &state);
    let result_path = run_directory.join("attempts/000001/result/result.json");
    let mut published = read_json(&result_path);
    published["steps"][0]["recovery"]["schemaVersion"] = serde_json::json!(2);
    write_json(&result_path, &published);
    let bytes_before = fs::read(&result_path).unwrap();
    let artifact = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "artifact".to_owned(),
        "validate".to_owned(),
        "--json".to_owned(),
        result_path.parent().unwrap().to_string_lossy().into_owned(),
    ]);
    assert_eq!(artifact.status.code(), Some(1));
    let artifact: serde_json::Value = serde_json::from_slice(&artifact.stdout).unwrap();
    assert!(
        artifact["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["code"] == "recovery_schema_unsupported")
    );

    let view = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        "--json".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert_eq!(view.status.code(), Some(1));
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert_eq!(view["error"]["code"], "recovery_schema_unsupported");
    assert_eq!(fs::read(result_path).unwrap(), bytes_before);
}

#[test]
fn terminal_pending_publication_reconciles_the_committed_result() {
    let bundle = RunBundle::new(&fixture_source("recovery-handlerless.yaml"));
    let run_directory = bundle.result("publication-reconciliation");
    assert!(
        run(&json_run_args(&bundle, &run_directory))
            .status
            .success()
    );

    let result_path = run_directory.join("attempts/000001/result/result.json");
    let result_bytes = fs::read(&result_path).unwrap();
    let mut state = read_json(run_directory.join("state.json"));
    state["attempts"][0]["result"] = serde_json::json!({
        "status": "not_published",
        "reason": "publication_pending"
    });
    write_json(run_directory.join("state.json"), &state);

    let status = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        "--json".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert!(status.status.success());
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(
        status["state"]["attempts"][0]["result"],
        serde_json::json!({
            "status": "published",
            "relativeDirectory": "attempts/000001/result"
        })
    );

    let view = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        "--json".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert!(view.status.success());
    assert_eq!(fs::read(result_path).unwrap(), result_bytes);
}

#[test]
fn archived_view_rejects_invocation_bytes_that_disagree_with_durable_evidence() {
    let bundle = RunBundle::new(&fixture_source("recovery-handlerless.yaml"));
    let run_directory = bundle.result("diagnostic-parity");
    assert!(
        run(&json_run_args(&bundle, &run_directory))
            .status
            .success()
    );

    let result_path = run_directory.join("attempts/000001/result/result.json");
    let mut published = read_json(&result_path);
    let stream = &mut published["steps"][0]["invocations"][0]["diagnostics"][1]["stream"];
    let mut bytes = BASE64_STANDARD
        .decode(stream["data"].as_str().unwrap())
        .unwrap();
    assert!(!bytes.is_empty());
    bytes[0] ^= 1;
    stream["data"] = serde_json::Value::String(BASE64_STANDARD.encode(bytes));
    write_json(&result_path, &published);

    let view = run(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        "--json".to_owned(),
        run_directory.to_string_lossy().into_owned(),
    ]);
    assert_eq!(
        view.status.code(),
        Some(1),
        "archived view accepted invocation bytes that differ from the immutable durable stream"
    );
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert_eq!(view["error"]["code"], "published_result_invalid");
}

/// Runs a workflow whose only agent use is an agent recovery handler on its one command step
/// `check`, with an admitted Pi fixture on `PATH` that answers only its probes.
fn run_agent_recovery_only(name: &str, command: &str) -> (RunBundle, std::process::Output) {
    let pi = PiFixture::new("0.84.2", COMPLETE_HELP, true);
    let bundle = RunBundle::new(&format!(
        r#"schemaVersion: 1
agentProfiles:
  repair:
    harness:
      kind: pi
      config:
        model: fixture/model
        thinking: off
steps:
  check:
    kind: cmd
    recovery:
      retries: 1
      handler:
        kind: agent
        profile: repair
        prompt: recovery.md
    command:
      argv: ["/bin/sh", "-c", {}]
"#,
        serde_json::to_string(command).unwrap(),
    ));
    fs::write(bundle.source_root().join("recovery.md"), "Repair the step.").unwrap();
    let run_directory = bundle.result(name);
    let output = isolated_command(&json_run_args(&bundle, &run_directory))
        .env("PATH", fixture_path_with_host_tools(&[pi.path_directory()]))
        .candidate_output()
        .unwrap();
    (bundle, output)
}

#[test]
fn agent_recovery_handler_without_agent_steps_runs_the_command_step() {
    let (bundle, output) =
        run_agent_recovery_only("agent-recovery-only", "printf ran > command-ran");

    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let terminal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], "succeeded");
    assert_eq!(terminal["result"]["steps"][0]["state"], "succeeded");
    assert_eq!(
        fs::read(bundle.execution_root().join("command-ran")).unwrap(),
        b"ran"
    );
}

#[test]
fn agent_recovery_handler_without_agent_steps_is_invoked_when_the_step_fails() {
    let (_bundle, output) = run_agent_recovery_only("agent-recovery-only-failed", "exit 75");

    assert_eq!(output.status.code(), Some(1));
    let terminal: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "no terminal document ({error}); stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    let step = &terminal["result"]["steps"][0];
    assert_eq!(step["state"], "failed");
    assert_eq!(step["detail"]["code"], "command_exit");
    assert_eq!(step["detail"]["exitCode"], 75);
    assert_eq!(step["recovery"]["termination"]["kind"], "handler_failed");
    assert_eq!(step["invocations"][1]["role"], "recovery_handler");
}

fn write_json(path: impl AsRef<Path>, value: &serde_json::Value) {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    fs::write(path, bytes).unwrap();
}

fn failed_recovery_step(output: &std::process::Output) -> Value {
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "no terminal document ({error}); stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let step = terminal
        .pointer("/result/steps/0")
        .unwrap_or_else(|| panic!("no step result: {terminal}"));
    assert_eq!(step["state"], "failed");
    step.clone()
}

fn assert_command_handler_failure(step: &Value, phase: &str, cause: Value) {
    let recovery = &step["recovery"];
    let failure = json!({"phase": phase, "cause": cause});
    assert_eq!(
        recovery["termination"],
        json!({"kind": "handler_failed", "round": 1, "handlerFailure": failure})
    );
    let rounds = recovery["rounds"].as_array().unwrap();
    assert_eq!(rounds.len(), 1);
    assert_eq!(rounds[0]["handler"]["outcome"], "failed");
    assert_eq!(rounds[0]["handler"]["failure"], failure);
    let invocations = step["invocations"].as_array().unwrap();
    assert_eq!(invocations.len(), 2);
    assert_eq!(invocations[1]["role"], "recovery_handler");
}

fn give_up_decision(reason: &str) -> Value {
    json!({"schemaVersion": 1, "decision": "gave_up", "summary": "Inspected", "reason": reason})
}

#[test]
fn command_handler_classifies_result_files_and_decisions() {
    let valid = give_up_decision("Unable to repair").to_string();
    let oversized = format!("{valid}{}", " ".repeat(16 * 1024 + 1 - valid.len()));
    let copy_result = r#"cat decision-input > "$USEFUL_RECOVERY_RESULT""#;
    let file_rejections = [
        (":", "result_missing", valid.as_bytes()),
        (
            r#"ln -s "$PWD/decision-input" "$USEFUL_RECOVERY_RESULT""#,
            "result_symbolic_link",
            valid.as_bytes(),
        ),
        (
            r#"mkdir "$USEFUL_RECOVERY_RESULT""#,
            "result_not_regular",
            valid.as_bytes(),
        ),
        (copy_result, "result_too_large", oversized.as_bytes()),
    ];

    let long_summary = json!({
        "schemaVersion": 1,
        "decision": "gave_up",
        "summary": "s".repeat(4097),
        "reason": "r",
    })
    .to_string();
    let long_reason = give_up_decision(&"é".repeat(4097)).to_string();
    let decision_rejections: [(&str, &[u8]); 10] = [
        ("invalid_utf8", &[0xff]),
        ("invalid_json", b"{"),
        ("duplicate_key", br#"{"schemaVersion":1,"schemaVersion":1,"decision":"gave_up","summary":"s","reason":"r"}"#),
        ("unknown_field", br#"{"schemaVersion":1,"decision":"gave_up","summary":"s","reason":"r","extra":true}"#),
        ("unsupported_schema_version", br#"{"schemaVersion":2,"decision":"gave_up","summary":"s","reason":"r"}"#),
        ("unknown_decision", br#"{"schemaVersion":1,"decision":"retry","summary":"s","reason":"r"}"#),
        ("empty_summary", br#"{"schemaVersion":1,"decision":"gave_up","summary":"","reason":"r"}"#),
        ("summary_too_long", long_summary.as_bytes()),
        ("empty_reason", br#"{"schemaVersion":1,"decision":"gave_up","summary":"s","reason":""}"#),
        ("reason_too_long", long_reason.as_bytes()),
    ];

    let run_handler = |name: &str, handler: &str, input: &[u8]| {
        let bundle = RunBundle::new(&format!(
            r#"schemaVersion: 1
steps:
  verify:
    kind: cmd
    recovery:
      retries: 2
      handler:
        kind: cmd
        command:
          argv: ["/bin/sh", "-c", {}]
    command:
      argv: [/bin/sh, -c, 'printf x >> target-runs; exit 75']
"#,
            serde_json::to_string(handler).unwrap()
        ));
        fs::write(bundle.execution_root().join("decision-input"), input).unwrap();
        let output = run(&json_run_args(&bundle, &bundle.result(name)));
        let step = failed_recovery_step(&output);
        assert_eq!(step["detail"]["code"], "command_exit", "{name}");
        assert_eq!(step["detail"]["exitCode"], 75, "{name}");
        assert_eq!(
            fs::read(bundle.execution_root().join("target-runs")).unwrap(),
            b"x",
            "{name}"
        );
        step
    };

    for (handler, code, input) in file_rejections {
        let step = run_handler(code, handler, input);
        assert_command_handler_failure(&step, "execution", json!({"code": code}));
    }
    for (kind, input) in decision_rejections {
        let step = run_handler(kind, copy_result, input);
        assert_command_handler_failure(
            &step,
            "execution",
            json!({"code": "decision_invalid", "decisionRejection": kind}),
        );
    }

    let reason = "é".repeat(3000);
    let decision = give_up_decision(&reason).to_string();
    let step = run_handler("unicode-reason", copy_result, decision.as_bytes());
    let recovery = &step["recovery"];
    assert_eq!(
        recovery["termination"],
        json!({"kind": "gave_up", "round": 1})
    );
    assert_eq!(recovery["rounds"][0]["handler"]["reason"], reason);
}

#[test]
fn command_handler_receives_staged_context_and_target_cwd_with_narrowed_environment_and_eof() {
    use std::path::Component;

    let bundle = RunBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [TEST_RECOVERY_SHARED, TEST_RECOVERY_TARGET_ONLY]
steps:
  verify:
    kind: cmd
    cwd: target
    recovery:
      retries: 2
      handler:
        kind: cmd
        environmentPassthrough: [TEST_RECOVERY_SHARED]
        command:
          argv:
            - /bin/sh
            - -ec
            - |
              printf '%s\n' "$TEST_RECOVERY_SHARED" "${TEST_RECOVERY_TARGET_ONLY-unset}" > handler-env
              if IFS= read -r line; then exit 81; fi
              printf '%s\n' "$USEFUL_RECOVERY_CONTEXT" "$USEFUL_RECOVERY_RESULT" > staged-paths
              cp "$USEFUL_RECOVERY_CONTEXT" observed-context.json
              cp -R "${USEFUL_RECOVERY_CONTEXT%/*}" observed-attachments
              cat decision-input > "$USEFUL_RECOVERY_RESULT"
    command:
      argv:
        - /bin/sh
        - -ec
        - |
          printf '%s\n' "$TEST_RECOVERY_SHARED" "$TEST_RECOVERY_TARGET_ONLY" > target-env
          printf target-out
          printf target-err >&2
          exit 75
"#,
    );
    let target = bundle.execution_root().join("target");
    fs::create_dir(&target).unwrap();
    write_json(
        target.join("decision-input"),
        &give_up_decision("Unable to repair"),
    );
    let tmpdir = bundle.initial_cwd().join("staging");
    fs::create_dir(&tmpdir).unwrap();
    let stdin_path = bundle.initial_cwd().join("stdin");
    fs::write(&stdin_path, b"input for the CLI only\n").unwrap();
    let output = isolated_command(&json_run_args(&bundle, &bundle.result("handler-staging")))
        .env("TEST_RECOVERY_SHARED", "shared")
        .env("TEST_RECOVERY_TARGET_ONLY", "target-only")
        .env("TMPDIR", &tmpdir)
        .stdin(fs::File::open(stdin_path).unwrap())
        .candidate_output()
        .unwrap();
    let step = failed_recovery_step(&output);
    let recovery = &step["recovery"];
    assert_eq!(
        recovery["termination"],
        json!({"kind": "gave_up", "round": 1})
    );
    assert_eq!(
        fs::read(target.join("target-env")).unwrap(),
        b"shared\ntarget-only\n"
    );
    assert_eq!(
        fs::read(target.join("handler-env")).unwrap(),
        b"shared\nunset\n"
    );
    let context = read_json(target.join("observed-context.json"));
    let [stdout_path, stderr_path] = [0, 1].map(|index| {
        let path = context["diagnostics"][index]["path"].as_str().unwrap();
        assert!(!path.is_empty());
        assert!(
            Path::new(path)
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        );
        path
    });
    let attachments = target.join("observed-attachments");
    assert_eq!(
        fs::read(attachments.join(stdout_path)).unwrap(),
        b"target-out"
    );
    assert_eq!(
        fs::read(attachments.join(stderr_path)).unwrap(),
        b"target-err"
    );
    let invocation = &recovery["rounds"][0]["failedExecution"]["invocationId"];
    assert!(invocation.is_u64());
    assert_eq!(
        context,
        json!({
            "schemaVersion": 1,
            "target": {"id": "verify", "kind": "cmd", "failurePolicy": "required"},
            "recoveryRound": 1,
            "maxRecoveryRounds": 2,
            "failedExecution": {
                "executionNumber": 1,
                "invocationId": invocation,
                "phase": "execution",
                "cause": {"kind": "command_exit", "exitCode": 75},
            },
            "priorRounds": [],
            "diagnostics": [
                {"kind": "command_stdout", "mediaType": "application/octet-stream", "byteCount": 10, "trust": "untrusted", "path": stdout_path},
                {"kind": "command_stderr", "mediaType": "application/octet-stream", "byteCount": 10, "trust": "untrusted", "path": stderr_path},
            ],
        })
    );
    let paths = fs::read_to_string(target.join("staged-paths")).unwrap();
    let paths: Vec<_> = paths.lines().map(Path::new).collect();
    assert_eq!(paths.len(), 2);
    assert_ne!(paths[0], paths[1]);
    let tmpdir = tmpdir.canonicalize().unwrap();
    for path in paths {
        assert!(path.starts_with(&tmpdir), "{}", path.display());
        assert_eq!(
            path.symlink_metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
}

#[test]
fn command_handler_refuses_cwd_escaping_the_execution_root() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  verify:
    kind: cmd
    recovery:
      retries: 2
      handler:
        kind: cmd
        cwd: escape
        command:
          argv: [/bin/sh, -c, 'printf escaped > handler-ran']
    command:
      argv: [/bin/sh, -c, 'exit 75']
"#,
    );
    let outside = bundle.initial_cwd().join("outside");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, bundle.execution_root().join("escape")).unwrap();
    let output = run(&json_run_args(
        &bundle,
        &bundle.result("handler-cwd-escape"),
    ));
    let step = failed_recovery_step(&output);
    assert_command_handler_failure(
        &step,
        "start",
        json!({"code": "working_directory_unavailable"}),
    );
    assert!(!outside.join("handler-ran").exists());
}

#[test]
fn command_handler_receives_projected_pi_failure_causes() {
    let assistant = json!({
        "role": "assistant",
        "content": [],
        "api": "fixture-api",
        "provider": "fixture-provider",
        "model": "fixture-model",
        "usage": {
            "input": 1, "output": 0, "cacheRead": 0, "cacheWrite": 0, "totalTokens": 1,
            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "total": 0},
        },
        "stopReason": "error",
        "errorMessage": "provider payload that stays out of the recovery context",
        "timestamp": 2,
        "diagnostics": [{"type": "provider", "timestamp": 2, "error": {
            "message": "provider rate limit reached", "code": "rate_limit", "status": 429,
        }}],
    });
    let cases = [
        (
            "start",
            "printf '%s\\n' '{}'".to_owned(),
            json!({
                "kind": "agent_failure", "code": "harness_start_failed", "rejectionReason": "session_header_invalid",
            }),
        ),
        (
            "protocol",
            "session; printf '%s\\n' '{\"type\":\"agent_start\"}'; session".to_owned(),
            json!({
                "kind": "agent_failure", "code": "harness_protocol_failed", "rejectionReason": "session_event_repeated",
            }),
        ),
        (
            "rate-limit",
            format!(
                "session; printf '%s\\n' '{}' '{}' '{}' '{}' '{}' '{}' '{}'",
                json!({"type": "agent_start"}),
                json!({"type": "turn_start"}),
                json!({"type": "message_start", "message": assistant}),
                json!({"type": "message_end", "message": assistant}),
                json!({"type": "turn_end", "message": assistant, "toolResults": []}),
                json!({"type": "agent_end", "messages": [assistant], "willRetry": false}),
                json!({"type": "agent_settled"}),
            ),
            json!({
                "kind": "agent_failure", "code": "harness_failed", "harnessError": "rate_limited", "httpStatus": 429,
            }),
        ),
    ];
    for (name, script, cause) in cases {
        let bundle = RunBundle::new(
            r#"schemaVersion: 1
agentProfiles:
  local:
    harness:
      kind: pi
      config:
        model: fixture/model
        thinking: off
steps:
  verify:
    kind: agent
    agent:
      profile: local
      systemPrompt: system.md
      message:
        text:
          - file: message.md
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - /bin/sh
            - -ec
            - |
              cp "$USEFUL_RECOVERY_CONTEXT" observed-context.json
              cat decision-input > "$USEFUL_RECOVERY_RESULT"
"#,
        );
        bundle.write_source("message.md", "Run the check.");
        bundle.write_source("system.md", "You run fixture checks.");
        write_json(
            bundle.execution_root().join("decision-input"),
            &give_up_decision("Unable to repair"),
        );
        let session = r#"session() { printf '{"type":"session","version":3,"id":"00000000-0000-4000-8000-000000000004","timestamp":"2026-07-30T12:00:00Z","cwd":"%s"}\n' "$PWD"; }"#;
        let pi = PiFixture::with_execution(
            "0.84.2",
            COMPLETE_HELP,
            true,
            &format!("{session}\n{script}"),
        );
        let output = isolated_command(&json_run_args(&bundle, &bundle.result(name)))
            .env("PATH", fixture_path_with_host_tools(&[pi.path_directory()]))
            .candidate_output()
            .unwrap();
        let step = failed_recovery_step(&output);
        assert_eq!(
            step["recovery"]["termination"]["kind"], "gave_up",
            "{name}: {step}"
        );
        let context = read_json(bundle.execution_root().join("observed-context.json"));
        assert_eq!(context["target"]["kind"], "agent", "{name}");
        assert_eq!(context["failedExecution"]["cause"], cause, "{name}");
    }
}
