use std::env;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf, absolute};
use std::process::{Output, Stdio};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustix::process::{Pid, Signal, geteuid, kill_process};
use serde_json::{Value, json};

use super::harness::assert_exit;
use super::workflow_run::{
    RunBundle, isolated_command, result_step, run, succeeded, workflow_run_schema,
};
use super::{CandidateCommand as _, poll_until};

fn create_args(bundle: &RunBundle, destination: &Path, options: &[&str]) -> Vec<String> {
    let mut args = bundle.args(destination);
    args.splice(
        args.len() - 1..args.len() - 1,
        ["--json"]
            .into_iter()
            .chain(options.iter().copied())
            .map(str::to_owned),
    );
    args
}

fn set_execution_root(args: &mut [String], root: &Path) {
    let index = args
        .iter()
        .position(|arg| arg == "--execution-root")
        .unwrap();
    args[index + 1] = root.to_str().unwrap().to_owned();
}

fn write_tool(path: &Path, label: &str, mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\npwd -P > {label}.cwd\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn command_arguments_arrive_without_shell_expansion() {
    let printf = PathBuf::from("/usr/bin/printf");
    // Nix build sandboxes supply the external printf through PATH.
    let printf = if printf.is_file() {
        printf
    } else {
        let on_path = env::split_paths(&env::var_os("PATH").unwrap())
            .map(|directory| directory.join("printf"))
            .find(|path| path.is_file())
            .expect("external printf on PATH");
        // A multicall binary selects printf by the basename it was invoked with.
        absolute(on_path).unwrap()
    };
    let literal = "literal * $HOME; [not-a-glob]";
    let argv = json!([printf, "%s", literal]);
    let bundle = RunBundle::new(&format!(
        "schemaVersion: 1\nsteps:\n  inspect:\n    kind: cmd\n    command: {{argv: {argv}}}\n"
    ));
    let destination = bundle.result("literal-argv");

    let terminal = succeeded(&run(&create_args(&bundle, &destination, &[])));

    let stdout = &result_step(&terminal, "inspect")["commandOutput"]["stdout"];
    assert_eq!(
        STANDARD.decode(stdout["data"].as_str().unwrap()).unwrap(),
        literal.as_bytes()
    );
}

#[test]
fn bare_relative_and_absolute_executables_run_in_their_canonical_working_directories() {
    let source = r#"schemaVersion: 1
steps:
  bare:
    kind: cmd
    command: {argv: [tool]}
  relative:
    kind: cmd
    cwd: project
    command: {argv: [./bin/tool]}
  absolute:
    kind: cmd
    command: {argv: [/bin/sh, -c, 'pwd -P > absolute.cwd']}
"#;
    let bundle = RunBundle::new(source);
    let path_dir = bundle.initial_cwd().join("host-tools");
    let project = bundle.execution_root().join("project");
    write_tool(&path_dir.join("tool"), "bare", 0o755);
    write_tool(&project.join("bin/tool"), "relative", 0o755);

    let root_alias = bundle.initial_cwd().join("execution-alias");
    symlink(bundle.execution_root(), &root_alias).unwrap();
    let destination = bundle.result("command-paths");
    let mut args = create_args(&bundle, &destination, &[]);
    set_execution_root(&mut args, &root_alias);
    let output = isolated_command(&args)
        .env("PATH", path_dir)
        .candidate_output()
        .unwrap();
    succeeded(&output);

    let root = bundle.execution_root();
    for (kind, expected_cwd) in [("bare", root), ("relative", &project), ("absolute", root)] {
        assert_eq!(
            fs::read(expected_cwd.join(format!("{kind}.cwd"))).unwrap(),
            format!("{}\n", expected_cwd.canonicalize().unwrap().display()).as_bytes()
        );
    }
}

#[test]
fn path_lookup_skips_a_tool_without_execute_permission() {
    if geteuid().is_root() {
        return;
    }
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  inspect:\n    kind: cmd\n    command: {argv: [tool]}\n",
    );
    let first = bundle.initial_cwd().join("first");
    let second = bundle.initial_cwd().join("second");
    write_tool(&first.join("tool"), "first", 0o644);
    write_tool(&second.join("tool"), "second", 0o755);
    let destination = bundle.result("path-search");

    let output = isolated_command(&create_args(&bundle, &destination, &[]))
        .env("PATH", env::join_paths([first, second]).unwrap())
        .candidate_output()
        .unwrap();
    succeeded(&output);
    let root = bundle.execution_root().canonicalize().unwrap();
    assert_eq!(
        fs::read(root.join("second.cwd")).unwrap(),
        format!("{}\n", root.display()).as_bytes()
    );
    assert!(!root.join("first.cwd").exists());
}

fn assert_start_failure(output: &Output, code: &str) {
    assert_exit(output, 1);
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "missing JSON result for {code}: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let step = result_step(&terminal, "inspect");
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["phase"], "start", "{step}");
    assert_eq!(step["detail"]["code"], code, "{step}");
}

#[test]
fn missing_and_escaping_working_directories_fail_at_start() {
    for (cwd, code) in [
        ("missing", "working_directory_unavailable"),
        ("escape", "working_directory_escape"),
    ] {
        let bundle = RunBundle::new(&format!(
            "schemaVersion: 1\nsteps:\n  inspect:\n    kind: cmd\n    cwd: {cwd}\n    command: {{argv: [/bin/sh, -c, 'printf started > marker']}}\n"
        ));
        let outside = bundle.initial_cwd().join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, bundle.execution_root().join("escape")).unwrap();
        let destination = bundle.result(code);

        let output = run(&create_args(&bundle, &destination, &[]));
        assert!(!bundle.execution_root().join("marker").exists());
        assert!(!bundle.execution_root().join("missing").exists());
        assert!(fs::read_dir(outside).unwrap().next().is_none());
        assert_start_failure(&output, code);
    }
}

#[test]
fn a_missing_executable_publishes_the_start_failure() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  inspect:\n    kind: cmd\n    command: {argv: [./missing-executable]}\n",
    );
    let initial = bundle.initial_cwd();
    write_tool(&initial.join("missing-executable"), "outside", 0o755);
    let destination = bundle.result("missing-executable");

    let output = isolated_command(&create_args(&bundle, &destination, &[]))
        .current_dir(initial)
        .candidate_output()
        .unwrap();

    assert!(!initial.join("outside.cwd").exists());
    assert!(
        fs::read_dir(bundle.execution_root())
            .unwrap()
            .next()
            .is_none()
    );
    assert_start_failure(&output, "command_launch_not_found");
}

fn input_view_bundle(after_recording: &str) -> RunBundle {
    let script = format!(
        "test -f \"$USEFUL_STEP_INPUTS/values/request\"\nprintf '%s' \"$USEFUL_STEP_INPUTS\" > input-view.tmp\nmv input-view.tmp input-view\n{after_recording}"
    );
    let argv = json!(["sh", "-ec", script]);
    RunBundle::new(&format!(
        r#"schemaVersion: 1
inputs:
  request: {{kind: text}}
steps:
  inspect:
    kind: cmd
    inputs:
      request: {{ref: inputs.request}}
    command: {{argv: {argv}}}
"#,
    ))
}

fn recorded_input_view(root: &Path, file: &str) -> PathBuf {
    let path = PathBuf::from(fs::read_to_string(root.join(file)).unwrap());
    assert!(path.is_absolute(), "{path:?}");
    path
}

#[test]
fn private_input_views_are_removed_after_success_and_nonzero_exit() {
    for status in [0, 7] {
        let bundle = input_view_bundle(&format!("exit {status}"));
        let destination = bundle.result("input-cleanup");
        let args = create_args(
            &bundle,
            &destination,
            &["--input-text", "request", "fixture"],
        );

        assert_exit(&run(&args), i32::from(status != 0));
        let view = recorded_input_view(bundle.execution_root(), "input-view");
        assert!(!view.exists(), "{view:?}");
    }
}

#[test]
fn a_private_input_view_is_removed_after_sigint() {
    let bundle = input_view_bundle(r#"while [ -d "$PWD" ]; do sleep 0.05; done"#);
    let destination = bundle.result("interrupted-input-cleanup");
    let args = create_args(
        &bundle,
        &destination,
        &["--input-text", "request", "fixture"],
    );
    let child = isolated_command(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    poll_until(
        "the command records its input view",
        || bundle.execution_root().join("input-view").exists(),
        |ready| *ready,
    );
    let view = recorded_input_view(bundle.execution_root(), "input-view");
    assert!(view.is_dir(), "{view:?}");

    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    kill_process(pid, Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();

    assert_exit(&output, 130);
    assert!(!view.exists(), "{view:?}");
}

#[test]
fn two_consumers_get_independent_copies_of_one_committed_output() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  produce:
    kind: cmd
    command: {argv: [sh, -ec, 'printf original > report.bin']}
    outputs:
      report: {kind: file, from: path, path: report.bin, mediaType: application/octet-stream}
  alter:
    kind: cmd
    dependsOn: [produce]
    inputs:
      report: {ref: outputs.produce.report}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s' "$USEFUL_STEP_INPUTS" > alter-view
          while [ ! -e reader-ready ]; do sleep 0.05; done
          input="$USEFUL_STEP_INPUTS/values/report"
          chmod u+w "$input"
          printf altered > "$input"
          : > altered
  read:
    kind: cmd
    dependsOn: [produce]
    inputs:
      report: {ref: outputs.produce.report}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s' "$USEFUL_STEP_INPUTS" > read-view
          : > reader-ready
          while [ ! -e altered ]; do sleep 0.05; done
          cp "$USEFUL_STEP_INPUTS/values/report" observed.bin
exports:
  report: {ref: outputs.produce.report}
"#,
    );
    let destination = bundle.result("distinct-views");

    let terminal = succeeded(&run(&create_args(
        &bundle,
        &destination,
        &["--max-parallel=2"],
    )));

    let root = bundle.execution_root();
    assert_ne!(
        recorded_input_view(root, "alter-view"),
        recorded_input_view(root, "read-view")
    );
    assert_eq!(fs::read(root.join("observed.bin")).unwrap(), b"original");
    let export = &terminal["result"]["exports"]["report"];
    assert_eq!(export["state"], "available");
    let carrier = destination
        .join("attempts/000001/result")
        .join(export["path"].as_str().unwrap());
    assert_eq!(fs::read(carrier).unwrap(), b"original");
}

fn input_bundle(root_inputs: &str) -> RunBundle {
    RunBundle::new(&format!(
        r#"schemaVersion: 1
{root_inputs}
steps:
  inspect:
    kind: cmd
    inputs:
      request: {{ref: inputs.request}}
    command: {{argv: [sh, -ec, 'cp "$USEFUL_STEP_INPUTS/values/request" observed']}}
"#,
        root_inputs = root_inputs.trim(),
    ))
}

fn assert_admission_refusal(output: &Output, bundle: &RunBundle, destination: &Path, code: &str) {
    assert_exit(output, 1);
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
    assert_eq!(terminal["outcome"], "rejected", "{terminal}");
    assert_eq!(terminal["phase"], "admission", "{terminal}");
    assert!(
        terminal["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["code"] == code),
        "{terminal}"
    );
    assert!(!destination.exists());
    assert!(!bundle.execution_root().join("observed").exists());
}

#[test]
fn json_input_admission_checks_the_schema_and_delivers_unconstrained_null() {
    let bundle = input_bundle(
        r#"
inputs:
  request: {kind: json, schema: request.schema.json}
"#,
    );
    bundle.write_source(
        "request.schema.json",
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    );
    let destination = bundle.result("schema-mismatch");
    let input = ["--input-json", "request", "null"];
    let output = run(&create_args(&bundle, &destination, &input));
    assert_admission_refusal(&output, &bundle, &destination, "input_schema_mismatch");

    let bundle = input_bundle(
        r#"
inputs:
  request: {kind: json}
"#,
    );
    let destination = bundle.result("unconstrained-null");
    succeeded(&run(&create_args(&bundle, &destination, &input)));
    assert_eq!(
        fs::read(bundle.execution_root().join("observed")).unwrap(),
        b"null"
    );
}

#[test]
fn file_input_admission_checks_media_type_and_delivers_exact_bytes() {
    let bundle = input_bundle(
        r#"
inputs:
  request: {kind: file, mediaType: application/octet-stream}
"#,
    );
    let input = bundle.initial_cwd().join("request.bin");
    let bytes = b"binary\x00\xff\r\n";
    fs::write(&input, bytes).unwrap();

    for (media_type, code) in [
        ("text/plain", "input_media_type_mismatch"),
        ("not-a-media-type", "invalid_file_media_type"),
    ] {
        let destination = bundle.result(code);
        let args = create_args(
            &bundle,
            &destination,
            &[
                "--input-file",
                "request",
                media_type,
                input.to_str().unwrap(),
            ],
        );
        assert_admission_refusal(&run(&args), &bundle, &destination, code);
    }

    let destination = bundle.result("binary-input");
    let args = create_args(
        &bundle,
        &destination,
        &[
            "--input-file",
            "request",
            "application/octet-stream",
            input.to_str().unwrap(),
        ],
    );
    succeeded(&run(&args));
    assert_eq!(
        fs::read(bundle.execution_root().join("observed")).unwrap(),
        bytes
    );
}

#[test]
fn admission_refuses_an_undeclared_input_and_an_execution_root_that_is_a_file() {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  inspect:\n    kind: cmd\n    command: {argv: [sh, -ec, ': > observed']}\n",
    );
    let destination = bundle.result("undeclared-input");
    let args = create_args(
        &bundle,
        &destination,
        &["--input-text", "undeclared", "value"],
    );
    assert_admission_refusal(&run(&args), &bundle, &destination, "unexpected_input");

    let file = bundle.initial_cwd().join("file-root");
    fs::write(&file, b"ordinary file").unwrap();
    let destination = bundle.result("file-root");
    let mut args = create_args(&bundle, &destination, &[]);
    set_execution_root(&mut args, &file);
    let output = isolated_command(&args)
        .current_dir(bundle.execution_root())
        .candidate_output()
        .unwrap();
    assert_admission_refusal(
        &output,
        &bundle,
        &destination,
        "execution_root_not_directory",
    );
}
