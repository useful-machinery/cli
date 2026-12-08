use crate::CandidateCommand;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

use super::workflow_continue::{
    AWAITED, attempt_count, chained, cloud_event, cloud_wait_tree, completed, decide, decide_each,
    loop_tree, ordinals_of, partition_event, read_json, status_document, wait_tree,
};
use super::workflow_definition::Home;
use super::workflow_run::{
    TreeBundle, git, initialize_git_repository, isolated_command, run_record, tree_rejection,
};
use super::workflow_run_control::{
    LiveRun, OPERATOR, PublishedWaitTree, attempt_result, control_command, file_tree, recorded_as,
    refused, states, step_states,
};
use super::workflow_status::{run_files, signed_out};
use super::workflow_view::workflow_view_schema;

fn run_command(home: &Path, args: &[&str]) -> Command {
    let mut command = isolated_command(&[]);
    command.args(["workflow", "run"]).args(args).arg("--json");
    command.env("USEFUL_HOME", home).env("USER", OPERATOR);
    command
}

fn run(home: &Path, args: &[&str]) -> Output {
    signed_out(run_command(home, args))
}

fn success(output: Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn create(home: &Path, target: &str, record: &Path) -> Output {
    run(
        home,
        &[
            "record",
            "create",
            target,
            "--output",
            record.to_str().unwrap(),
        ],
    )
}

fn restore(home: &Path, record: &Path) -> Output {
    run(home, &["record", "restore", record.to_str().unwrap()])
}

fn assert_entry_missing(path: &Path) {
    assert_eq!(
        fs::symlink_metadata(path).unwrap_err().kind(),
        ErrorKind::NotFound,
        "{path:?}"
    );
}

fn assert_create_refused(home: &Path, run: &Path, record: &Path, code: &str) {
    refused(
        &create(home, run.to_str().unwrap(), record),
        "record create",
        code,
    );
    assert_entry_missing(record);
}

fn path_command(bundle: &TreeBundle, home: &Path) -> Command {
    path_command_at(bundle, home, bundle.execution_root())
}

fn path_command_at(bundle: &TreeBundle, home: &Path, execution_root: &Path) -> Command {
    let mut command = isolated_command(&[]);
    command
        .args(["workflow", "run", "create", "--path"])
        .arg(bundle.source_root())
        .arg("--execution-root")
        .arg(execution_root)
        .arg("--json")
        .env("USEFUL_HOME", home)
        .env("USER", OPERATOR);
    command
}

fn path_run(bundle: &TreeBundle, home: &Path) -> Value {
    completed(&signed_out(path_command(bundle, home)))
}

fn id(terminal: &Value) -> &str {
    Path::new(terminal["runDirectory"].as_str().unwrap())
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
}

#[test]
fn a_restored_run_shows_as_it_did() {
    let bundle = wait_tree();
    let root = bundle
        .execution_root()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let record = root.join("record");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    assert_eq!(terminal["wait"]["kind"], "answer");
    let id = id(&terminal);
    let created = success(create(&home, id, &record));
    assert_eq!(created["outcome"], "created");
    assert_eq!(created["run"], id);
    assert_eq!(created["record"], record.to_str().unwrap());
    for count in ["files", "bytes"] {
        assert!(created[count].as_u64().unwrap() > 0);
    }
    let restored = success(restore(&other, &record));
    assert_eq!(restored["outcome"], "restored");
    assert_eq!(restored["run"], id);
    let directory = other.join("runs").join(id);
    assert_eq!(restored["runDirectory"], directory.to_str().unwrap());
    let private = directory.join(".private");
    let private_metadata = fs::symlink_metadata(&private).unwrap();
    assert!(private_metadata.is_dir());
    assert_eq!(private_metadata.permissions().mode() & 0o7777, 0o700);
    assert!(fs::read_dir(private).unwrap().next().is_none());
    let lock_metadata = fs::symlink_metadata(directory.join("run.lock")).unwrap();
    assert!(lock_metadata.is_file());
    assert_eq!(lock_metadata.permissions().mode() & 0o7777, 0o600);

    let show = |home: &Path| {
        success(run(home, &["show", id]))
            .to_string()
            .replace(home.to_str().unwrap(), "HOME")
    };
    assert_eq!(show(&home), show(&other));
    let listed = success(run(&other, &["list"]));
    assert_eq!(listed["runs"][0]["id"], id);
    assert_eq!(listed["runs"][0]["state"], "waiting");
    success(run(&other, &["view", id]));
    refused(&restore(&other, &record), "record restore", "run_exists");
    refused(
        &create(&home, id, &record),
        "record create",
        "destination_exists",
    );
}

#[test]
fn a_record_leaves_the_hosts_private_entries_behind() {
    const HOST_ENTRIES: [&str; 5] = [
        "run.lock",
        ".private",
        "workspaces",
        "diagnostics",
        "continuation-context.json",
    ];

    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let record = root.join("record");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let run = Path::new(terminal["runDirectory"].as_str().unwrap());
    // The stage's child run is a run directory of its own inside the record.
    for run in [run.to_owned(), run.join("children/design/000001")] {
        assert!(run.join("run.lock").is_file());
        for relative in [
            ".private/x",
            "workspaces/w/x",
            "attempts/000001/diagnostics/x",
            "attempts/000001/continuation-context.json",
        ] {
            let path = run.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"host data").unwrap();
        }
    }

    success(create(&home, id(&terminal), &record));
    let manifest = read_json(&record.join("record.json"));
    let listed = manifest["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| PathBuf::from(entry["path"].as_str().unwrap()));
    let copied = record.join("run");
    let written = run_files(&copied).into_keys();
    let carried = listed
        .chain(written)
        .filter(|path| {
            path.components()
                .any(|name| HOST_ENTRIES.iter().any(|entry| name.as_os_str() == *entry))
        })
        .collect::<Vec<_>>();
    assert!(carried.is_empty(), "{carried:?}");
    assert!(copied.join("children/design/000001/run.json").is_file());
}

#[test]
fn record_create_refuses_child_runs_and_invalid_run_directories() {
    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let record = root.join("record");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let run = Path::new(terminal["runDirectory"].as_str().unwrap());
    let child = run.join("children/design/000001");
    assert_create_refused(&home, &child, &record, "child_run");

    let summary = run.join("run.json");
    let moved = root.join("moved-run.json");
    fs::rename(&summary, &moved).unwrap();
    assert_create_refused(&home, run, &record, "run_record_missing");
    symlink(&moved, &summary).unwrap();
    assert_create_refused(&home, run, &record, "run_directory_invalid");
}

#[test]
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
fn record_create_refuses_a_locked_run() {
    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let record = root.join("record");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let run = Path::new(terminal["runDirectory"].as_str().unwrap());
    let _held = crate::HeldRuns::hold(&[run]);
    assert_create_refused(&home, run, &record, "run_locked");
}

#[test]
fn publishing_with_the_records_definition_id_restores_the_run_under_that_definition() {
    let published = PublishedWaitTree::new();
    let root = published.bundle.execution_root().parent().unwrap();
    let record = root.join("record");
    let other = root.join("home-b");
    let (_, run, _) = published.run("blocked");
    success(create(Path::new(published.home.path()), &run, &record));

    let publish = || {
        let mut command = isolated_command(&[]);
        command
            .args(["workflow", "definition", "publish"])
            .arg(published.bundle.source_root())
            .args(["--id", &published.definition, "--on", "local", "--json"])
            .env("USEFUL_HOME", &other);
        signed_out(command)
    };
    let report = success(publish());
    assert_eq!(report["definition"]["id"], published.definition);
    assert_eq!(report["revision"]["n"], 1);
    let definition = other.join("workflows").join(&published.definition);
    let restored = success(restore(&other, &record));
    let directory = definition.join("runs").join(&run);
    assert_eq!(restored["runDirectory"], directory.to_str().unwrap());
    assert!(directory.is_dir());
    assert!(!other.join("runs").join(&run).exists());

    let before = fs::read(definition.join("definition.json")).unwrap();
    let refused = publish();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let report: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(report["diagnostics"][0]["code"], "definition_exists");
    assert_eq!(
        fs::read(definition.join("definition.json")).unwrap(),
        before
    );
    assert!(!definition.join("revisions/2").exists());
}

#[test]
fn a_restored_live_run_takes_its_subject() {
    let published = PublishedWaitTree::with_subject();
    let root = published.bundle.execution_root().parent().unwrap();
    let source = Path::new(published.home.path());
    let other = root.join("home-b");
    let busy = root.join("home-c");
    for destination in [&other, &busy] {
        assert!(
            Command::new("cp")
                .arg("-R")
                .arg(source)
                .arg(destination)
                .status()
                .unwrap()
                .success()
        );
    }
    let subject = "AUTO-1";
    let (_, id) = published.waiting_for(&published.definition, subject);
    let record = root.join("record");
    success(create(source, &id, &record));
    let restored = success(restore(&other, &record));
    let definition = PathBuf::from("workflows").join(&published.definition);
    let run_path = definition.join("runs").join(&id);
    assert_eq!(
        restored["runDirectory"],
        other.join(&run_path).to_str().unwrap()
    );
    assert_eq!(
        fs::read_to_string(other.join(&definition).join("subjects").join(subject))
            .unwrap()
            .trim(),
        id
    );
    assert_eq!(success(run(&other, &["show", subject]))["record"]["id"], id);
    let mut command =
        published.create_command(&published.definition, &["--input-text", "ticket", subject]);
    let holder = completed(
        &command
            .env("USEFUL_HOME", &busy)
            .candidate_output()
            .unwrap(),
    );
    let holder = Path::new(holder["runDirectory"].as_str().unwrap())
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    let refusal = refused(&restore(&busy, &record), "record restore", "subject_busy");
    assert!(
        refusal["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains(holder)
    );
    assert!(!busy.join(run_path).exists());
    let empty = root.join("empty");
    let restored = success(restore(&empty, &record));
    assert_eq!(
        restored["runDirectory"],
        empty.join("runs").join(id).to_str().unwrap()
    );
    assert!(!empty.join("workflows").exists());
}

// SC-RECORD-1
#[test]
fn a_damaged_record_is_refused() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  write:
    kind: cmd
    command: {argv: [sh, -c, "echo hello > greeting.txt"]}
    outputs:
      greeting: {kind: text, from: path, path: greeting.txt}
exports:
  greeting: {ref: outputs.write.greeting}
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let record = root.join("record");
    let terminal = path_run(&bundle, &home);
    let id = id(&terminal);
    success(create(&home, id, &record));
    let relative = "attempts/000001/result/exports/0001";
    let carrier = record.join("run").join(relative);
    let mut bytes = fs::read(&carrier).unwrap();
    bytes[0] ^= 1;
    fs::write(carrier, bytes).unwrap();
    let refusal = refused(
        &restore(&other, &record),
        "record restore",
        "record_altered",
    );
    assert!(
        refusal["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains(relative)
    );
    assert!(!other.join("runs").join(id).exists());
}

#[test]
fn restore_refuses_missing_or_unexpected_entries_and_unsupported_versions() {
    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let id = id(&terminal);

    let cases: [(_, _, fn(&Path)); 6] = [
        ("missing_file", "record_incomplete", |record| {
            fs::remove_file(record.join("run/state.json")).unwrap();
        }),
        ("stray_payload_file", "record_altered", |record| {
            fs::write(record.join("run/stray"), b"stray").unwrap();
        }),
        ("stray_root_file", "record_altered", |record| {
            fs::write(record.join("stray"), b"stray").unwrap();
        }),
        ("diagnostics", "record_altered", |record| {
            fs::create_dir(record.join("run/attempts/000001/diagnostics")).unwrap();
        }),
        ("symbolic_link", "record_altered", |record| {
            let state = record.join("run/state.json");
            let moved = record.with_file_name("moved-state.json");
            fs::rename(&state, &moved).unwrap();
            symlink(&moved, &state).unwrap();
        }),
        ("schema_version", "record_invalid", |record| {
            let path = record.join("record.json");
            let mut manifest = read_json(&path);
            manifest["schemaVersion"] = 2.into();
            fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        }),
    ];
    for (damage, code, damage_record) in cases {
        let record = root.join(damage);
        success(create(&home, id, &record));
        damage_record(&record);
        refused(&restore(&other, &record), "record restore", code);
        assert_entry_missing(&other.join("runs").join(id));
    }
}

/// Carry the record between isolated homes. Once it is restored, discard everything on
/// host A, including the original workflow source, before running another command.
fn move_run(bundle: &TreeBundle, home: &Path, id: &str) -> (PathBuf, PathBuf) {
    let root = bundle.execution_root().parent().unwrap();
    let record = root.join("record");
    let other = root.join("home-b");
    let new = root.join("execution-b");
    fs::create_dir(&other).unwrap();
    fs::create_dir(&new).unwrap();
    success(create(home, id, &record));
    success(restore(&other, &record));
    discard_source_host(bundle, home);
    (other, new)
}

fn discard_source_host(bundle: &TreeBundle, home: &Path) {
    // A captured workflow tree in the old run has read-only directories.
    assert!(
        Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(home)
            .status()
            .unwrap()
            .success()
    );
    for path in [home, bundle.execution_root(), bundle.source_root()] {
        fs::remove_dir_all(path).unwrap();
    }
}

fn binary_output_tree() -> TreeBundle {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
programs: [bin]
steps:
  first:
    kind: cmd
    command: {argv: [produce]}
    outputs:
      bytes: {kind: file, from: path, path: first.bin, mediaType: application/octet-stream}
  second:
    kind: cmd
    inputs:
      bytes: {ref: outputs.first.bytes}
    command: {argv: [consume]}
"#,
    );
    bundle.write_program(
        "bin/produce",
        r#"#!/bin/sh
set -eu
echo first >> calls
printf '\000\377\200' > first.bin
"#,
    );
    bundle.write_program(
        "bin/consume",
        r#"#!/bin/sh
set -eu
echo second >> calls
cp "$USEFUL_STEP_INPUTS/values/bytes" copy.bin
if test -e hold; then
    touch held
    while test ! -e release; do sleep 0.1; done
fi
test -e ready
"#,
    );
    bundle
}

fn check_binary_copy(root: &Path) {
    assert_eq!(fs::read(root.join("copy.bin")).unwrap(), [0, 255, 128]);
    assert_eq!(fs::read_to_string(root.join("calls")).unwrap(), "second\n");
}

fn restored_retry(bundle: &TreeBundle, failed_at: &str, from: &str) -> (Command, PathBuf, PathBuf) {
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let counter = root.join("check-base-calls");
    let mut initial = path_command(bundle, &home);
    initial.env("PHASE", "initial").env("COUNTER", &counter);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(
        terminal["result"]["primaryIssue"]["node"]["id"], failed_at,
        "{terminal}"
    );
    let id = id(&terminal);
    let (other, new) = move_run(bundle, &home, id);
    let mut retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--from",
            from,
            "--execution-root",
            new.to_str().unwrap(),
        ],
    );
    retry.env("PHASE", "continuation").env("COUNTER", &counter);
    (retry, other.join("runs").join(id), new)
}

fn retry_after_move(bundle: &TreeBundle, from: &str) -> (Output, PathBuf) {
    let (retry, run, _) = restored_retry(bundle, from, from);
    let workspace = run.join("workspaces/candidate");
    assert!(!workspace.exists());
    (signed_out(retry), workspace)
}

// SC-HANDOVER-1
#[test]
fn handover_rebuilds_the_checkout_in_an_empty_root() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  checkout:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'printf base > file.txt']}
  edit:
    kind: cmd
    dependsOn: [checkout]
    command: {argv: [sh, -ec, 'printf edited >> file.txt']}
  test:
    kind: cmd
    dependsOn: [edit]
    command: {argv: [sh, -ec, 'test "$(cat file.txt)" = baseedited && test "$PHASE" = continuation']}
"#,
    );
    let (mut retry, _, new) = restored_retry(&bundle, "test", "test");
    retry.arg("--handover");
    let output = signed_out(retry);
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(terminal["outcome"], "succeeded");
    assert_eq!(
        partition_event(&output)["continuation"]["rebuiltWorkspaces"],
        serde_json::json!(["checkout"])
    );
    assert_eq!(
        step_states(&terminal["result"]),
        states(&[
            ("checkout", "succeeded"),
            ("edit", "succeeded"),
            ("test", "succeeded")
        ])
    );
    assert_eq!(fs::read_dir(new).unwrap().count(), 0);
}

// SC-HANDOVER-19
#[test]
fn handover_restores_workspace_and_inherits_its_writers() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'cp "$COUNTER-saved" base.txt']
    command: {argv: [sh, -ec, 'printf "base\n" > base.txt; printf x >> "$COUNTER-prepare"']}
  lead:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command:
      argv: [sh, -ec, 'printf "lead\n" >> base.txt; cp base.txt "$COUNTER-saved"; printf x >> "$COUNTER-lead"']
  check:
    kind: cmd
    workspace: write
    dependsOn: [lead]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation; test "$(cat base.txt)" = "$(printf "base\nlead")"']}
"#,
    );
    let (mut retry, _, new) = restored_retry(&bundle, "check", "check");
    retry.arg("--handover");
    let output = signed_out(retry);
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(terminal["outcome"], "succeeded");
    let event = partition_event(&output);
    let continuation = &event["continuation"];
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([{"step": "prepare", "outcome": "rebuilt"}])
    );
    assert!(
        continuation.get("rebuiltWorkspaces").is_none(),
        "{continuation}"
    );
    assert_eq!(
        step_states(&terminal["result"]),
        states(&[
            ("prepare", "inherited"),
            ("lead", "inherited"),
            ("check", "succeeded")
        ])
    );
    for step in ["prepare", "lead"] {
        let counter = new.with_file_name(format!("check-base-calls-{step}"));
        assert_eq!(fs::read_to_string(&counter).unwrap(), "x", "{counter:?}");
    }
    assert_eq!(fs::read_dir(new).unwrap().count(), 0);
}

// SC-STEPWS-7
#[test]
fn handover_rebuild_binds_the_last_inherited_workspace_point() {
    for (from, last_writer) in [("check", "polish"), ("draft", "prepare")] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      rebuild:
        argv:
          - sh
          - -ec
          - |
            point=$(cat "$USEFUL_STEP_INPUTS/values/point")
            printf '%s\n' "$point" >> "$COUNTER-point"
            cp "$COUNTER-$point" brief.txt
        inputs:
          point: {ref: workspace.point}
        environmentPassthrough: [COUNTER]
    command:
      argv: [sh, -ec, 'printf "prepare\n" > brief.txt; cp brief.txt "$COUNTER-prepare"']
  draft:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command:
      argv: [sh, -ec, 'printf "draft\n" >> brief.txt; cp brief.txt "$COUNTER-draft"; printf x >> "$COUNTER-draft-calls"']
  polish:
    kind: cmd
    workspace: write
    dependsOn: [draft]
    command:
      argv: [sh, -ec, 'printf "polish\n" >> brief.txt; cp brief.txt "$COUNTER-polish"; printf x >> "$COUNTER-polish-calls"']
  check:
    kind: cmd
    workspace: read
    dependsOn: [polish]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation; test "$(cat brief.txt)" = "$(printf "prepare\ndraft\npolish")"']}
"#,
        );
        let (mut retry, run, new) = restored_retry(&bundle, "check", from);
        let state = read_json(&run.join("state.json"));
        let prior_steps = state["attempts"][0]["progress"]["steps"]
            .as_array()
            .unwrap();
        let point = |step: &str| {
            prior_steps.iter().find(|node| node["id"] == step).unwrap()["point"]
                .as_str()
                .unwrap()
        };
        let inherited_point = point(last_writer);
        fs::copy(
            new.with_file_name(format!("check-base-calls-{last_writer}")),
            new.with_file_name(format!("check-base-calls-{inherited_point}")),
        )
        .unwrap();

        retry.arg("--handover");
        let output = signed_out(retry);
        let terminal = completed(&output);
        assert_eq!(terminal["attemptNumber"], 2);
        assert_eq!(terminal["outcome"], "succeeded");
        assert_eq!(
            fs::read_to_string(new.with_file_name("check-base-calls-point")).unwrap(),
            format!("{inherited_point}\n")
        );
        assert_eq!(
            partition_event(&output)["continuation"]["workspaceRebuilds"],
            serde_json::json!([{"step": "prepare", "outcome": "rebuilt", "point": inherited_point}])
        );
        let (writer_state, calls) = if from == "check" {
            ("inherited", "x")
        } else {
            ("succeeded", "xx")
        };
        assert_eq!(
            step_states(&terminal["result"]),
            states(&[
                ("prepare", "inherited"),
                ("draft", writer_state),
                ("polish", writer_state),
                ("check", "succeeded")
            ])
        );
        let state = read_json(&run.join("state.json"));
        let continued_steps = state["attempts"][1]["progress"]["steps"]
            .as_array()
            .unwrap();
        for step in ["draft", "polish"] {
            let counter = new.with_file_name(format!("check-base-calls-{step}-calls"));
            assert_eq!(fs::read_to_string(counter).unwrap(), calls);
            let continued = continued_steps
                .iter()
                .find(|node| node["id"] == step)
                .unwrap();
            let continued_point = continued["point"].as_str().unwrap();
            if from == "check" {
                assert_eq!(continued_point, point(step));
            } else {
                assert_ne!(continued_point, point(step));
            }
        }
    }
}

fn workspace_checkpoint_bundle() -> TreeBundle {
    TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, BACKUP, FAIL_REBUILD]
steps:
  prepare:
    kind: cmd
    workspace:
      type: new
      checkpoint:
        inputs: {point: {ref: workspace.point}, origin: {ref: outputs.prepare.origin}}
        environmentPassthrough: [COUNTER, BACKUP, PHASE]
        argv:
          - sh
          - -ec
          - |
            base=${COUNTER:-$BACKUP/calls}
            point=$(cat "$USEFUL_STEP_INPUTS/values/point")
            test "$(cat "$USEFUL_STEP_INPUTS/values/origin")" = prepare
            printf 'save %s\n' "$point" >> "$base"
            if test -n "${BACKUP:-}" && test "${PHASE:-}" != retry && grep -qx draft brief.txt; then
              touch "$BACKUP/ready"
              while test ! -e "$BACKUP/release"; do sleep 0.1; done
            fi
            cp brief.txt "$base-$point"
      rebuild:
        inputs: {point: {ref: workspace.point}}
        environmentPassthrough: [COUNTER, BACKUP, FAIL_REBUILD]
        argv:
          - sh
          - -ec
          - |
            base=${COUNTER:-$BACKUP/calls}
            point=$(cat "$USEFUL_STEP_INPUTS/values/point")
            printf 'restore %s\n' "$point" >> "$base"
            test "${FAIL_REBUILD:-}" != yes
            cp "$base-$point" brief.txt
    command: {argv: [sh, -ec, 'echo prepare > brief.txt']}
    outputs:
      origin: {kind: text, from: path, path: brief.txt}
  draft:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'echo draft >> brief.txt']}
    outputs:
      brief: {kind: text, from: path, path: brief.txt}
  polish:
    kind: cmd
    workspace: write
    dependsOn: [draft]
    command: {argv: [sh, -ec, 'echo polish >> brief.txt']}
  check:
    kind: cmd
    workspace: read
    dependsOn: [draft, polish]
    command: {argv: [sh, -ec, 'test "$PHASE" != initial; grep -qx prepare brief.txt; grep -qx draft brief.txt']}
"#,
    )
}

fn checkpoint_step<'a>(state: &'a Value, attempt: usize, step: &str) -> &'a Value {
    state["attempts"][attempt]["progress"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == step)
        .unwrap()
}

fn assert_checkpoint_retry(from: &str, failed_rebuild: bool) {
    let bundle = workspace_checkpoint_bundle();
    let (mut retry, run, new) = restored_retry(&bundle, "check", from);
    retry.arg("--handover");
    if failed_rebuild {
        retry.env("FAIL_REBUILD", "yes");
    }
    let terminal = completed(&signed_out(retry));
    assert_eq!(terminal["attemptNumber"], 2);
    let state = read_json(&run.join("state.json"));
    let point = |attempt, step| {
        checkpoint_step(&state, attempt, step)["point"]
            .as_str()
            .unwrap()
    };
    let last_inherited = if from == "draft" { "prepare" } else { "polish" };
    let mut calls = String::new();
    for writer in ["prepare", "draft", "polish"] {
        calls.push_str(&format!("save {}\n", point(0, writer)));
    }
    calls.push_str(&format!("restore {}\n", point(0, last_inherited)));
    for writer in ["prepare", "draft", "polish"] {
        let rerun = failed_rebuild || (from == "draft" && writer != "prepare");
        if rerun {
            assert_ne!(point(0, writer), point(1, writer));
            calls.push_str(&format!("save {}\n", point(1, writer)));
        } else {
            assert_eq!(point(0, writer), point(1, writer));
        }
        assert_eq!(
            checkpoint_step(&state, 1, writer)["state"],
            if rerun { "succeeded" } else { "inherited" },
        );
    }
    assert_eq!(checkpoint_step(&state, 1, "check")["state"], "succeeded");
    assert_eq!(
        fs::read_to_string(new.with_file_name("check-base-calls")).unwrap(),
        calls
    );
}

// SC-STEPWS-9
#[test]
fn handover_restores_the_last_workspace_checkpoint_or_replays() {
    assert_checkpoint_retry("check", false);
    assert_checkpoint_retry("check", true);
}

// SC-STEPWS-10
#[test]
fn handover_replays_a_writer_interrupted_during_its_workspace_checkpoint() {
    let bundle = workspace_checkpoint_bundle();
    let (resume, run, calls) = stage_workspace_resume_abandoned(&bundle);
    let terminal = completed(&signed_out(resume));
    assert_eq!(terminal["attemptNumber"], 2);
    let state = read_json(&run.join("state.json"));
    let prepare = &checkpoint_step(&state, 0, "prepare")["point"];
    let draft = &checkpoint_step(&state, 1, "draft")["point"];
    let polish = &checkpoint_step(&state, 1, "polish")["point"];
    let calls = fs::read_to_string(calls).unwrap();
    let calls: Vec<_> = calls.lines().collect();
    assert_eq!(calls[0], format!("save {}", prepare.as_str().unwrap()));
    let interrupted = calls[1].strip_prefix("save ").unwrap();
    assert_ne!(interrupted, draft.as_str().unwrap());
    assert_eq!(calls[2], format!("restore {}", prepare.as_str().unwrap()));
    assert_eq!(calls[3], format!("save {}", draft.as_str().unwrap()));
    assert_eq!(calls[4], format!("save {}", polish.as_str().unwrap()));
    assert_eq!(calls.len(), 5);
    assert!(checkpoint_step(&state, 0, "draft").get("point").is_none());
    assert_eq!(checkpoint_step(&state, 1, "prepare")["state"], "inherited");
    assert_eq!(checkpoint_step(&state, 1, "draft")["state"], "succeeded");
    assert_eq!(checkpoint_step(&state, 1, "polish")["state"], "succeeded");
    assert_eq!(checkpoint_step(&state, 1, "check")["state"], "succeeded");
}

// SC-STEPWS-11
#[test]
fn retry_from_an_earlier_writer_restores_its_predecessors_workspace_checkpoint() {
    assert_checkpoint_retry("draft", false);
}

// SC-HANDOVER-13
#[test]
fn continuation_rebuilds_a_declared_workspace_at_selected_entry() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  seed:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'test ! -e file.txt; printf original > file.txt']}
  inspect:
    kind: cmd
    workspace: read
    dependsOn: [seed]
    command: {argv: [sh, -ec, 'cat file.txt > "inspected-$PHASE.txt"']}
  edit:
    kind: cmd
    workspace: write
    dependsOn: [inspect]
    command: {argv: [sh, -ec, 'printf updated > file.txt']}
  stop:
    kind: cmd
    workspace: none
    dependsOn: [edit]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation']}
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let new = root.join("execution-b");
    let record = root.join("record");
    fs::create_dir(&new).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial");
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "stop");
    let id = id(&terminal);
    success(create(&home, id, &record));
    success(restore(&other, &record));

    let checkout_file = Path::new("runs").join(id).join("workspaces/seed/file.txt");
    assert_eq!(
        fs::read_to_string(home.join(&checkout_file)).unwrap(),
        "updated"
    );
    assert!(!other.join(&checkout_file).exists());
    fs::remove_dir(bundle.execution_root()).unwrap();
    let mut retained = run_command(&home, &["retry", id, "--from", "inspect"]);
    retained.env("PHASE", "continuation");
    assert_eq!(completed(&signed_out(retained))["outcome"], "succeeded");

    let mut restored = run_command(
        &other,
        &[
            "retry",
            id,
            "--from",
            "inspect",
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    restored.env("PHASE", "continuation");
    assert_eq!(completed(&signed_out(restored))["outcome"], "succeeded");

    let inspected = |home: &Path| {
        fs::read_to_string(
            home.join("runs")
                .join(id)
                .join("workspaces/seed/inspected-continuation.txt"),
        )
        .unwrap()
    };
    assert_eq!(
        [inspected(&home), inspected(&other)],
        ["updated", "original"]
    );
}

#[test]
fn continuation_replays_workspace_writes_in_recorded_order() {
    use std::process::Stdio;

    let mut replayed = Vec::new();
    let gated = "    inputs:\n      gate: {ref: outputs.zGate.gate}\n";
    // The gate releases the reader after the writer settled. Without it the reader waits
    // for the writer's slot, and one commit settles the writer and starts the reader.
    // Ready steps start in id order, so the ungated reader sorts after the writer.
    for (workspace, seed_workspace, inspect, inspect_inputs) in [
        ("declared", "    workspace: new\n", "aInspect", gated),
        ("shared", "", "aInspect", gated),
        ("freed slot", "", "cInspect", ""),
    ] {
        let bundle = TreeBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, EVIDENCE, GATE]
steps:
  seed:
    kind: cmd
{seed_workspace}    command: {{argv: [sh, -ec, 'printf original > value']}}
  bEdit:
    kind: cmd
    workspace: write
    dependsOn: [seed]
    command: {{argv: [sh, -ec, 'printf updated > value']}}
  zGate:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$GATE/ready"
          while test ! -e "$GATE/release"; do sleep 0.1; done
          printf open > gate
    outputs:
      gate: {{kind: text, from: path, path: gate}}
  {inspect}:
    kind: cmd
    workspace: read
    dependsOn: [seed]
{inspect_inputs}    command: {{argv: [sh, -ec, 'cat value >> "$EVIDENCE"; printf "\n" >> "$EVIDENCE"']}}
  stop:
    kind: cmd
    workspace: none
    dependsOn: [{inspect}, bEdit]
    command: {{argv: [sh, -ec, 'test "$PHASE" = continuation']}}
"#,
        ));
        let root = bundle.execution_root().parent().unwrap();
        let home = root.join("home-a");
        let other = root.join("home-b");
        let new = root.join("execution-b");
        let record = root.join("record");
        let evidence = root.join("inspected");
        let gate = root.join("gate");
        fs::create_dir(&new).unwrap();
        fs::create_dir(&gate).unwrap();
        let mut initial = LiveRun {
            process: path_command(&bundle, &home)
                .args(["--max-parallel", "2"])
                .env("PHASE", "initial")
                .env("EVIDENCE", &evidence)
                .env("GATE", &gate)
                .env("USEFUL_CREDENTIALS_FILE", home.join("empty-credentials"))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_buffered()
                .unwrap(),
            release: gate.join("release"),
        };
        super::poll_until(
            "zGate to start",
            || gate.join("ready").exists(),
            |ready| *ready,
        );
        let list = success(run(&home, &["list"]));
        let initial_id = list["runs"][0]["id"].as_str().unwrap();
        let state = home.join("runs").join(initial_id).join("state.json");
        // Hold the gate outside the workflow graph so replay must learn the order from this run.
        super::poll_until(
            "bEdit to settle before zGate is released",
            || step_states(&read_json(&state)["attempts"][0]["progress"]),
            |steps| {
                steps
                    .iter()
                    .any(|(id, state)| id == "bEdit" && state == "succeeded")
            },
        );
        fs::write(&initial.release, "").unwrap();
        let failed = initial.output();
        assert_eq!(failed.status.code(), Some(1), "{failed:?}");
        let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
        assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "stop");
        assert_eq!(fs::read_to_string(&evidence).unwrap(), "updated\n");
        let id = id(&terminal);
        success(create(&home, id, &record));
        success(restore(&other, &record));

        let mut retained = run_command(&home, &["retry", id, "--from", inspect]);
        retained
            .env("PHASE", "continuation")
            .env("EVIDENCE", &evidence)
            .env("GATE", &gate);
        let terminal = completed(&signed_out(retained));
        assert_eq!(terminal["outcome"], "succeeded");
        assert_eq!(
            step_states(&terminal["result"]),
            states(&[
                ("seed", "inherited"),
                ("bEdit", "inherited"),
                ("zGate", "inherited"),
                (inspect, "succeeded"),
                ("stop", "succeeded"),
            ])
        );
        assert_eq!(fs::read_to_string(&evidence).unwrap(), "updated\nupdated\n");

        let mut restored = run_command(
            &other,
            &[
                "retry",
                id,
                "--from",
                inspect,
                "--execution-root",
                new.to_str().unwrap(),
                "--handover",
            ],
        );
        restored
            .env("PHASE", "continuation")
            .env("EVIDENCE", &evidence)
            .env("GATE", &gate);
        let terminal = completed(&signed_out(restored));
        assert_eq!(terminal["outcome"], "succeeded");
        assert_eq!(
            step_states(&terminal["result"]),
            states(&[
                ("seed", "succeeded"),
                ("bEdit", "succeeded"),
                ("zGate", "inherited"),
                (inspect, "succeeded"),
                ("stop", "succeeded"),
            ])
        );
        let restored_state = read_json(&other.join("runs").join(id).join("state.json"));
        let steps = restored_state["attempts"][1]["progress"]["steps"]
            .as_array()
            .unwrap();
        let started = |id| {
            let step = steps.iter().find(|step| step["id"] == id).unwrap();
            time::OffsetDateTime::parse(
                step["startedAt"].as_str().unwrap(),
                &time::format_description::well_known::Rfc3339,
            )
            .unwrap()
        };
        let edit = started("bEdit");
        let read = started(inspect);
        assert!(
            edit < read,
            "{workspace} writer started at {edit}, reader at {read}"
        );
        replayed.push((workspace, fs::read_to_string(&evidence).unwrap()));
    }
    assert_eq!(
        replayed,
        [
            ("declared", "updated\nupdated\nupdated\n".to_owned()),
            ("shared", "updated\nupdated\nupdated\n".to_owned()),
            ("freed slot", "updated\nupdated\nupdated\n".to_owned()),
        ]
    );
}

// A writer that started before the selected reader and wrote after it read left the
// retained workspace past the reader's entry. Each wait is bounded, so a replay that put
// the writer first reads `later` instead of hanging.
#[test]
fn retry_rebuilds_a_workspace_whose_writer_overlapped_the_reader() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, EVIDENCE, GATE]
steps:
  seed:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'printf original > value']}
  aWriter:
    kind: cmd
    workspace: write
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          touch "$GATE/started-$PHASE"
          waited=0
          while test ! -e "$GATE/read-$PHASE" && test "$waited" -lt 100; do
            sleep 0.1
            waited=$((waited + 1))
          done
          printf later > value
  zGate:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          waited=0
          while test ! -e "$GATE/started-$PHASE" && test "$waited" -lt 100; do
            sleep 0.1
            waited=$((waited + 1))
          done
          printf open > gate
    outputs:
      gate: {kind: text, from: path, path: gate}
  inspect:
    kind: cmd
    workspace: read
    dependsOn: [seed]
    inputs:
      gate: {ref: outputs.zGate.gate}
    command:
      argv:
        - sh
        - -ec
        - |
          cat value >> "$EVIDENCE"
          printf "\n" >> "$EVIDENCE"
          touch "$GATE/read-$PHASE"
  stop:
    kind: cmd
    workspace: none
    dependsOn: [inspect, aWriter]
    command: {argv: [sh, -ec, 'test "$PHASE" != initial']}
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let new = root.join("execution-b");
    let record = root.join("record");
    let evidence = root.join("inspected");
    let gate = root.join("gate");
    fs::create_dir(&new).unwrap();
    fs::create_dir(&gate).unwrap();

    let mut initial = path_command(&bundle, &home);
    initial
        .args(["--max-parallel", "3"])
        .env("PHASE", "initial")
        .env("EVIDENCE", &evidence)
        .env("GATE", &gate);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "stop");
    assert_eq!(fs::read_to_string(&evidence).unwrap(), "original\n");
    let id = id(&terminal);
    success(create(&home, id, &record));
    success(restore(&other, &record));

    for (phase, home, handover) in [("retained", &home, false), ("handover", &other, true)] {
        let mut retry = run_command(home, &["retry", id, "--from", "inspect"]);
        if handover {
            retry.args(["--execution-root", new.to_str().unwrap(), "--handover"]);
        }
        retry
            .env("PHASE", phase)
            .env("EVIDENCE", &evidence)
            .env("GATE", &gate);
        let terminal = completed(&signed_out(retry));
        assert_eq!(terminal["outcome"], "succeeded", "{phase}: {terminal}");
        assert_eq!(
            step_states(&terminal["result"]),
            states(&[
                ("seed", if handover { "succeeded" } else { "inherited" }),
                ("aWriter", if handover { "succeeded" } else { "inherited" }),
                ("zGate", "inherited"),
                ("inspect", "succeeded"),
                ("stop", "succeeded"),
            ]),
            "{phase}"
        );
        let read = fs::read_to_string(&evidence).unwrap();
        assert_eq!(
            read.lines().last(),
            Some(if handover { "original" } else { "later" }),
            "{phase}: {read}"
        );
    }
}

#[test]
fn failed_write_retry_preserves_live_files_and_recreates_lost_files() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  build:
    kind: cmd
    workspace: write
    command:
      argv:
        - sh
        - -ec
        - |
          if test "$PHASE" = initial; then
            touch partial.txt
            exit 75
          fi
          partial=absent
          if test -e partial.txt; then partial=present; fi
          printf 'plan=%s partial=%s\n' "$(cat tracked.txt)" "$partial" > "$OBSERVE"
          test "$(cat tracked.txt)" = baseline
"#,
    );
    let original = bundle.source_root();
    let root = original.parent().unwrap();
    let home = root.join("home-a");
    let record = root.join("record");
    initialize_git_repository(original);
    git(original, &["add", "workflow.yaml"]);
    git(original, &["commit", "--quiet", "-m", "workflow"]);

    let mut initial = run_command(&home, &["create", "--path", original.to_str().unwrap()]);
    initial
        .args(["--execution-root", original.to_str().unwrap()])
        .env("PHASE", "initial");
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "build");
    assert!(original.join("partial.txt").is_file());
    let id = id(&terminal);
    success(create(&home, id, &record));

    for (mode, from, handover) in [
        ("ended", false, false),
        ("explicit", true, false),
        ("ended-handover", false, true),
        ("explicit-handover", true, true),
    ] {
        let replay_home = root.join(format!("home-{mode}"));
        let clean = root.join(format!("checkout-{mode}"));
        if handover {
            success(restore(&replay_home, &record));
            git(
                original,
                &["clone", "--quiet", ".", clean.to_str().unwrap()],
            );
        } else {
            // Preserve the saved run's local evidence for both no-handover legs.
            let copy = Command::new("cp")
                .arg("-a")
                .arg(&home)
                .arg(&replay_home)
                .output()
                .unwrap();
            assert!(copy.status.success(), "{copy:?}");
        }
        let observation = root.join(format!("{mode}.log"));
        let mut retry = run_command(&replay_home, &["retry", id]);
        if from {
            retry.args(["--from", "build"]);
        }
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        } else if from {
            retry.args(["--execution-root", original.to_str().unwrap()]);
        }
        retry.env("PHASE", "retry").env("OBSERVE", &observation);
        let output = signed_out(retry);
        assert_eq!(
            fs::read_to_string(observation).as_deref().ok(),
            Some(if handover {
                "plan=baseline partial=absent\n"
            } else {
                "plan=baseline partial=present\n"
            }),
            "{mode}: {output:?}"
        );
        let outcome = completed(&output);
        assert_eq!(outcome["attemptNumber"], 2, "{mode}: {outcome}");
        assert_eq!(outcome["outcome"], "succeeded", "{mode}: {outcome}");
        let event = partition_event(&output);
        let continuation = &event["continuation"];
        assert_eq!(continuation["fromSteps"], serde_json::json!(["build"]));
        let selected = Path::new(continuation["workspace"]["executionRoot"].as_str().unwrap());
        if handover {
            assert_eq!(selected, clean.canonicalize().unwrap());
        } else {
            assert_eq!(selected, original.canonicalize().unwrap());
        }
        assert!(original.join("partial.txt").is_file());
    }
}

#[test]
fn retry_inherits_recorded_input_when_the_old_root_is_missing() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [COUNTER, OBSERVE, PHASE]
steps:
  save:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'test -r revision; echo saved >> "$COUNTER"']}
    outputs:
      revision: {kind: text, from: path, path: revision}
  checkout:
    kind: cmd
    workspace: new
    inputs:
      revision: {ref: outputs.save.revision}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/revision" > checked-out']}
  verify:
    kind: cmd
    workspace: read
    dependsOn: [checkout]
    command: {argv: [sh, -ec, 'cat checked-out > "$OBSERVE"; test "$PHASE" = retry']}
"#,
    );
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home");
    let other = root.join("restored");
    let record = root.join("record");
    let clean = root.join("clean");
    let counter = root.join("count");
    let observation = root.join("initial.log");
    fs::write(original.join("revision"), "rev-1").unwrap();
    fs::create_dir(&clean).unwrap();

    let mut initial = path_command(&bundle, &home);
    initial
        .env("COUNTER", &counter)
        .env("OBSERVE", &observation)
        .env("PHASE", "initial");
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(
        terminal["result"]["primaryIssue"]["node"]["id"], "verify",
        "{terminal}"
    );
    assert_eq!(fs::read(&observation).unwrap(), b"rev-1");
    let id = id(&terminal);
    success(create(&home, id, &record));
    success(restore(&other, &record));
    fs::remove_dir_all(original).unwrap();

    for (home, handover) in [(&home, false), (&other, true)] {
        let observation = home.with_extension("log");
        let mut retry = run_command(home, &["retry", id, "--from", "checkout"]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        retry
            .env("COUNTER", &counter)
            .env("OBSERVE", &observation)
            .env("PHASE", "retry");
        let output = signed_out(retry);
        let terminal = completed(&output);
        assert_eq!(terminal["attemptNumber"], 2);
        assert_eq!(
            step_states(&terminal["result"]),
            states(&[
                ("save", "inherited"),
                ("checkout", "succeeded"),
                ("verify", "succeeded"),
            ])
        );
        assert_eq!(fs::read(&observation).unwrap(), b"rev-1");
        assert_eq!(fs::read(&counter).unwrap(), b"saved\n");
    }
}

#[test]
fn workspace_replay_preserves_starting_hard_links() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  build:
    kind: cmd
    workspace: write
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat b.txt)" = baseline
          printf changed > a.txt
          cat b.txt > "$OBSERVE"
          test "$(cat b.txt)" = changed
          test "$PHASE" = retry
"#,
    );
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home");
    let handover_home = root.join("home-handover");
    let record = root.join("record");
    let supplied = root.join("supplied");
    let clean = root.join("clean");

    for checkout in [original, supplied.as_path(), clean.as_path()] {
        fs::create_dir_all(checkout).unwrap();
        fs::write(checkout.join("a.txt"), "baseline").unwrap();
        fs::hard_link(checkout.join("a.txt"), checkout.join("b.txt")).unwrap();
    }

    let observation = root.join("initial.log");
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial").env("OBSERVE", &observation);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(fs::read(&observation).unwrap(), b"changed");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    let id = id(&terminal);
    let state = home.join("runs").join(id).join("state.json");
    let before = fs::read(&state).unwrap();

    success(create(&home, id, &record));
    success(restore(&handover_home, &record));

    let lost = root.join("lost");
    fs::rename(original, &lost).unwrap();
    let observation = root.join("refused.log");
    let mut retry = run_command(&home, &["retry", id]);
    retry.env("PHASE", "retry").env("OBSERVE", &observation);
    let output = signed_out(retry);
    let rejection: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rejection["outcome"], "rejected", "{output:?}");
    assert_eq!(rejection["attemptNumber"], 1);
    let diagnostic = &rejection["diagnostics"][0];
    assert_eq!(
        diagnostic["code"],
        "continuation_execution_root_unavailable"
    );
    let error = diagnostic["message"].as_str().unwrap();
    assert!(
        error.contains("--execution-root") && error.contains("--handover"),
        "{output:?}"
    );
    assert_eq!(fs::read(&state).unwrap(), before);
    assert!(!observation.exists());

    for (home, checkout, name) in [(&home, supplied, "local"), (&handover_home, clean, "clean")] {
        let observation = root.join(format!("{name}.log"));
        let mut retry = run_command(
            home,
            &[
                "retry",
                id,
                "--execution-root",
                checkout.to_str().unwrap(),
                "--handover",
            ],
        );
        retry.env("PHASE", "retry").env("OBSERVE", &observation);
        let output = signed_out(retry);
        assert_eq!(completed(&output)["attemptNumber"], 2);
        assert_eq!(fs::read(&observation).unwrap(), b"changed", "{output:?}");
        assert_eq!(fs::read(checkout.join("b.txt")).unwrap(), b"changed");
    }
    assert_eq!(fs::read(lost.join("a.txt")).unwrap(), b"changed");
    assert_eq!(fs::read(lost.join("b.txt")).unwrap(), b"changed");
}

// SC-HANDOVER-14
#[test]
fn continuation_rebuilds_the_shared_root_at_selected_entry() {
    let finalizer = r#"
finalizers:
  approve:
    kind: cmd
    when: [failed]
    command: {argv: [sh, -ec, 'printf approved > plan.txt']}
"#;
    let handler = r#"
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - sh
            - -ec
            - |
              touch partial.txt
              printf '%s' '{"schemaVersion":1,"decision":"gave_up","summary":"Stopped","reason":"Check failed"}' > "$USEFUL_RECOVERY_RESULT"
"#;
    for (effect, command, recovery, finalizers) in [
        ("finalizer", "test \"$PHASE\" != initial", "", finalizer),
        (
            "command",
            "if test \"$PHASE\" = initial; then touch partial.txt; exit 75; fi",
            "",
            "",
        ),
        ("handler", "test \"$PHASE\" != initial", handler, ""),
    ] {
        let bundle = TreeBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  test:
    kind: cmd{recovery}
    command:
      argv:
        - sh
        - -ec
        - |
          if test "$PHASE" != retained; then test "$(cat plan.txt)" = baseline && test ! -e partial.txt; fi
          {command}
          touch ran
{finalizers}
"#
        ));
        let original = bundle.execution_root();
        let root = original.parent().unwrap();
        let home = root.join("home-a");
        let other = root.join("home-b");
        let clean = root.join("execution-b");
        let record = root.join("record");
        fs::write(original.join("plan.txt"), "baseline").unwrap();
        initialize_git_repository(original);
        git(original, &["add", "plan.txt"]);
        git(original, &["commit", "--quiet", "-m", "plan"]);
        git(
            original,
            &["clone", "--quiet", ".", clean.to_str().unwrap()],
        );
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial");
        let failed = signed_out(initial);
        assert_eq!(failed.status.code(), Some(1), "{effect}: {failed:?}");
        let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
        assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "test");
        let id = id(&terminal);
        success(create(&home, id, &record));
        success(restore(&other, &record));
        let contaminated = if effect == "finalizer" {
            "plan.txt"
        } else {
            "partial.txt"
        };
        let retained_bytes = fs::read(original.join(contaminated)).unwrap();
        if effect == "finalizer" {
            assert_eq!(retained_bytes, b"approved");
        }

        // The restored record has no proof of the starting checkout and the
        // original root has changed since the requested entry.
        let mut retained = run_command(&other, &["retry", id, "--from", "test"]);
        retained.env("PHASE", "continuation");
        let output = signed_out(retained);
        assert_eq!(output.status.code(), Some(1), "{effect}: {output:?}");
        let rejection: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(rejection["attemptNumber"], 1);
        assert_eq!(rejection["outcome"], "rejected", "{rejection}");
        assert_eq!(
            rejection["diagnostics"][0]["code"],
            "continuation_execution_root_unavailable"
        );
        let message = rejection["diagnostics"][0]["message"].as_str().unwrap();
        assert!(message.contains("--execution-root") && message.contains("--handover"));
        assert_eq!(
            fs::read(original.join(contaminated)).unwrap(),
            retained_bytes
        );
        assert!(!original.join("ran").exists());

        for (home, destination) in [(&home, None), (&other, Some(clean.as_path()))] {
            let mut retry = run_command(home, &["retry", id, "--from", "test"]);
            if let Some(destination) = destination {
                retry.args([
                    "--execution-root",
                    destination.to_str().unwrap(),
                    "--handover",
                ]);
            }
            retry.env(
                "PHASE",
                if destination.is_some() {
                    "continuation"
                } else {
                    "retained"
                },
            );
            let output = signed_out(retry);
            let outcome = completed(&output);
            assert_eq!(outcome["attemptNumber"], 2, "{effect}: {outcome}");
            assert_eq!(outcome["outcome"], "succeeded", "{effect}: {outcome}");
            let event = partition_event(&output);
            let selected = Path::new(
                event["continuation"]["workspace"]["executionRoot"]
                    .as_str()
                    .unwrap(),
            );
            if let Some(destination) = destination {
                assert_eq!(selected, destination.canonicalize().unwrap());
            } else {
                assert_eq!(selected, original.canonicalize().unwrap());
            }
            assert!(selected.join("ran").is_file());
            assert_eq!(
                fs::read(original.join(contaminated)).unwrap(),
                retained_bytes
            );
            assert!(original.join("ran").is_file());
        }
    }
}

#[test]
fn root_retry_adopts_independently_repaired_child_workspace() {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    use rustix::process::{Pid, Signal, kill_process_group};

    for mode in ["repair", "abandoned", "separate-edited", "fan-out"] {
        let root_definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, READY, OBSERVATION]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: {wait: repair, then: design}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#;
        let root_definition = if mode == "fan-out" {
            root_definition
                .replace("steps:\n", "inputs: {parts: {kind: json}}\nsteps:\n")
                .replace(
                    "workflow: design.yaml",
                    "workflow: design.yaml\n    forEach: inputs.parts",
                )
        } else {
            root_definition.to_owned()
        };
        let bundle = TreeBundle::new(&root_definition);
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, READY]
steps:
  plan:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s' "$PHASE" > plan.txt
          if test "$PHASE" = initial; then
            printf partial > partial.txt
            if test -n "${READY:-}"; then
              touch "$READY"
              while test ! -e "$READY.release"; do sleep 1; done
            fi
            exit 1
          fi
"#,
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [OBSERVATION]
steps:
  check:
    kind: cmd
    workspace: read
    command:
      argv:
        - sh
        - -ec
        - |
          test -s plan.txt
          printf '%s\n' "$PWD" "$(cat plan.txt)" > "$OBSERVATION"
          if test -f partial.txt; then echo partial >> "$OBSERVATION"; fi
"#,
        );
        let original = bundle.execution_root();
        let root = original.parent().unwrap();
        let home = root.join("home");
        let observation = root.join("observation");
        let mut initial = path_command(&bundle, &home);
        initial
            .env("PHASE", "initial")
            .env("OBSERVATION", &observation);
        let (directory, leaf) = if mode == "abandoned" {
            let ready = root.join("ready");
            let mut live = LiveRun {
                process: initial
                    .env("READY", &ready)
                    .env("USEFUL_CREDENTIALS_FILE", home.join("empty-credentials"))
                    .process_group(0)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn_buffered()
                    .unwrap(),
                release: root.join("ready.release"),
            };
            super::poll_until(
                "the child to write partial.txt",
                || ready.exists(),
                |ready| *ready,
            );
            let group = Pid::from_raw(i32::try_from(live.process.id()).unwrap()).unwrap();
            kill_process_group(group, Signal::KILL).unwrap();
            assert!(!live.output().status.success());
            let runs = success(run(&home, &["list"]));
            (
                home.join("runs")
                    .join(runs["runs"][0]["id"].as_str().unwrap()),
                "resume",
            )
        } else {
            if mode == "fan-out" {
                initial.args(["--input-json", "parts", "[1,2]"]);
            }
            let waiting = completed(&signed_out(initial));
            assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
            (
                PathBuf::from(waiting["runDirectory"].as_str().unwrap()),
                "retry",
            )
        };
        let stage_dir = if mode == "fan-out" {
            directory.join("children/design/000001")
        } else {
            directory.join("children/design")
        };
        let child = stage_dir.join("000001");
        let child_arg = child.to_str().unwrap();
        let mut repair = if mode == "abandoned" {
            run_command(&home, &["resume", child_arg])
        } else {
            run_command(&home, &["retry", child_arg, "--from", "plan"])
        };
        repair.env("PHASE", "retry");
        let separate = root.join("child-checkout");
        if mode != "repair" {
            fs::create_dir(&separate).unwrap();
            if mode == "separate-edited" {
                fs::write(separate.join("operator-note"), "keep").unwrap();
            }
            repair.args(["--execution-root", separate.to_str().unwrap()]);
        }
        let repaired = signed_out(repair);
        let child_result = completed(&repaired);
        assert_eq!(child_result["attemptNumber"], 2);
        let child_event = partition_event(&repaired);
        let repair_root = child_event["continuation"]["workspace"]["executionRoot"]
            .as_str()
            .unwrap();
        let expected_root = if mode == "repair" {
            original
        } else {
            &separate
        };
        assert_eq!(
            Path::new(repair_root),
            expected_root.canonicalize().unwrap()
        );
        assert_eq!(
            fs::read(Path::new(repair_root).join("plan.txt")).unwrap(),
            b"retry"
        );
        assert_eq!(
            Path::new(repair_root).join("partial.txt").exists(),
            mode == "repair"
        );

        if mode == "separate-edited" {
            fs::write(Path::new(repair_root).join("plan.txt"), "edited").unwrap();
        }
        let mut retry = run_command(&home, &[leaf, directory.to_str().unwrap()]);
        retry.env("OBSERVATION", &observation);
        let output = signed_out(retry);
        if mode == "fan-out" {
            assert_eq!(output.status.code(), Some(1), "{mode}: {output:?}");
            let refusal: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(refusal["outcome"], "rejected", "{mode}: {refusal}");
            let diagnostic = &refusal["diagnostics"][0];
            assert_eq!(
                diagnostic["code"], "continuation_execution_root_unavailable",
                "{mode}: {refusal}"
            );
            assert!(
                diagnostic["message"]
                    .as_str()
                    .unwrap()
                    .contains("--execution-root NEW --handover")
            );
            assert_eq!(attempt_count(&directory), 1);
            assert_eq!(run_record(&directory)["state"], "waiting");
            assert!(!observation.exists());
        } else {
            let result = completed(&output);
            assert_eq!(result["attemptNumber"], 2);
            assert_eq!(
                run_record(&directory)["outcome"],
                "landed",
                "{mode}: {result}"
            );
            assert_eq!(
                partition_event(&output)["continuation"]["workspace"]["executionRoot"],
                repair_root
            );
            let expected = match mode {
                "repair" => format!("{repair_root}\nretry\npartial\n"),
                "separate-edited" => format!("{repair_root}\nedited\n"),
                _ => format!("{repair_root}\nretry\n"),
            };
            assert_eq!(fs::read_to_string(&observation).unwrap(), expected);
            if mode == "separate-edited" {
                assert_eq!(fs::read(separate.join("operator-note")).unwrap(), b"keep");
            }
        }
        assert_eq!(ordinals_of(&stage_dir), ["000001"]);
        assert_eq!(attempt_count(&child), 2);
        if mode != "repair" {
            assert_eq!(fs::read(original.join("plan.txt")).unwrap(), b"initial");
        }
        assert_eq!(fs::read(original.join("partial.txt")).unwrap(), b"partial");
    }
}

#[test]
fn root_retry_uses_its_checkout_after_an_independent_child_retry_fails() {
    for mode in ["live", "lost-empty-start", "lost-unsupported-start"] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [landed, failed]
steps:
  prepare: {kind: workflow, workflow: prepare.yaml, on: {succeeded: design, failed: exit.failed}}
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: {wait: repair, then: design}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
        );
        bundle.write_source(
            "prepare.yaml",
            r#"schemaVersion: 1
steps:
  clean: {kind: cmd, command: {argv: [rm, -f, operator.txt]}}
"#,
        );
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  plan:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          if test "$PHASE" != success; then
            touch "$PHASE.txt"
            exit 1
          fi
          printf complete > plan.txt
"#,
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
steps:
  check:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'test "$(cat plan.txt)" = complete && test ! -e standalone.txt']}
"#,
        );
        let original = bundle.execution_root();
        let home = original.parent().unwrap().join("home");
        if mode == "lost-unsupported-start" {
            fs::write(original.join("operator.txt"), "starting file").unwrap();
        }
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial");
        let waiting = completed(&signed_out(initial));
        assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
        let directory = Path::new(waiting["runDirectory"].as_str().unwrap());
        let child = directory.join("children/design/000001");
        let separate = original.with_file_name("standalone-checkout");
        fs::create_dir(&separate).unwrap();
        let mut standalone = run_command(
            &home,
            &[
                "retry",
                child.to_str().unwrap(),
                "--from",
                "plan",
                "--execution-root",
                separate.to_str().unwrap(),
            ],
        );
        standalone.env("PHASE", "standalone");
        let failed = signed_out(standalone);
        assert_eq!(failed.status.code(), Some(1), "{failed:?}");
        let child_partition = partition_event(&failed);
        let child_root = Path::new(
            child_partition["continuation"]["workspace"]["executionRoot"]
                .as_str()
                .unwrap(),
        );
        assert_eq!(child_root, separate.canonicalize().unwrap());
        assert!(child_root.join("standalone.txt").exists());
        let failed_attempt = attempt_result(&child, 2);
        assert_eq!(failed_attempt["outcome"], "failed");

        let displaced = original.with_file_name("lost-checkout");
        if mode != "live" {
            fs::rename(original, &displaced).unwrap();
        }
        let mut retry = run_command(&home, &["retry", directory.to_str().unwrap()]);
        retry.env("PHASE", "success");
        let output = signed_out(retry);
        if mode != "lost-unsupported-start" {
            chained(&output);
            assert_eq!(run_record(directory)["outcome"], "landed");
            let parent_attempt = attempt_result(directory, 2);
            let parent_root = Path::new(
                parent_attempt["continuation"]["workspace"]["executionRoot"]
                    .as_str()
                    .unwrap(),
            );
            if mode == "live" {
                assert_eq!(parent_root, original.canonicalize().unwrap());
                assert_eq!(
                    ordinals_of(&directory.join("children/design")),
                    ["000001", "000002"]
                );
                assert_eq!(attempt_count(&child), 2);
            }
            assert_ne!(parent_root, child_root);
            assert_eq!(parent_root.join("initial.txt").is_file(), mode == "live");
            assert!(!parent_root.join("standalone.txt").exists());
            assert_eq!(fs::read(parent_root.join("plan.txt")).unwrap(), b"complete");
        } else {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let refusal: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!("{error}: {}", String::from_utf8_lossy(&output.stdout))
            });
            assert_eq!(refusal["outcome"], "rejected", "{refusal}");
            assert_eq!(
                refusal["diagnostics"][0]["code"], "continuation_execution_root_unavailable",
                "{refusal}"
            );
            assert!(
                refusal["diagnostics"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("--execution-root NEW --handover")
            );
            assert_eq!(attempt_count(directory), 1);
            assert_eq!(attempt_count(&child), 2);
            assert_eq!(run_record(directory)["state"], "waiting");
        }
        assert_eq!(attempt_result(&child, 2), failed_attempt);
        let initial_checkout = if mode == "live" { original } else { &displaced };
        assert!(initial_checkout.join("initial.txt").is_file());
        assert!(child_root.join("standalone.txt").exists());
    }
}

#[test]
fn retry_keeps_the_workspace_of_a_continued_or_adopted_stage() {
    for mode in ["continued", "adopted"] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, STOP, OBSERVATION]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: {wait: repair, then: design}}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: design}}
"#,
        );
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, STOP, OBSERVATION]
steps:
  plan:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          if test -e plan.txt; then echo present; else echo absent; fi >> "$OBSERVATION"
          printf planned > plan.txt
          if test "$PHASE" = initial && test "$STOP" = plan; then
            printf partial > partial.txt
            exit 1
          fi
  verify:
    kind: cmd
    workspace: read
    dependsOn: [plan]
    command: {argv: [sh, -ec, 'test "$PHASE" != initial']}
"#,
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  check:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'test "$(cat plan.txt)" = planned && test "$PHASE" = final']}
"#,
        );
        let original = bundle.execution_root();
        let root = original.parent().unwrap();
        let home = root.join("home");
        let observation = root.join("observation");
        let stop = if mode == "adopted" { "plan" } else { "verify" };
        let mut initial = path_command(&bundle, &home);
        initial
            .env("PHASE", "initial")
            .env("STOP", stop)
            .env("OBSERVATION", &observation);
        let waiting = completed(&signed_out(initial));
        assert_eq!(waiting["wait"]["step"][0], "design", "{mode}: {waiting}");
        let directory = PathBuf::from(waiting["runDirectory"].as_str().unwrap());
        let retry = |target: &Path, phase: &str| {
            let mut retry = run_command(&home, &["retry", target.to_str().unwrap()]);
            retry
                .env("PHASE", phase)
                .env("STOP", stop)
                .env("OBSERVATION", &observation);
            signed_out(retry)
        };
        if mode == "adopted" {
            // Independently continue the child whose work the parent will adopt.
            let repaired = retry(&directory.join("children/design/000001"), "retry");
            assert_eq!(completed(&repaired)["outcome"], "succeeded", "{mode}");
        }
        // The stage settles from its recorded child, and the next stage sends the run back.
        let returned = chained(&retry(&directory, "retry"));
        let returned = returned.last().unwrap();
        assert_eq!(returned["wait"]["step"][0], "build", "{mode}: {returned}");
        assert_eq!(ordinals_of(&directory.join("children/design")), ["000001"]);

        let landed = retry(&directory, "final");
        chained(&landed);
        assert_eq!(run_record(&directory)["outcome"], "landed", "{mode}");
        // Later visits see the partial write in the same checkout.
        let entries = fs::read_to_string(&observation).unwrap();
        let expected = if mode == "adopted" {
            vec!["absent", "present", "present"]
        } else {
            vec!["absent", "present"]
        };
        assert_eq!(entries.lines().collect::<Vec<_>>(), expected, "{mode}");
    }
}

#[test]
fn repair_wait_handover_preserves_the_failed_child_publication() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt.txt
    outputs:
      receipt: {kind: text, from: path, path: receipt.txt}
  check:
    kind: cmd
    workspace: read
    inputs:
      receipt: {ref: outputs.publish.receipt}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s %s\n' "$(cat plan.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" > "$OBSERVE"
          test "$PHASE" = retry
"#,
    );
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let clean = root.join("execution-b");
    let record = root.join("record");
    let publications = root.join("publications");
    let observation = root.join("observation");
    fs::create_dir(&clean).unwrap();
    for entry in [original, clean.as_path()] {
        fs::write(entry.join("plan.txt"), "baseline").unwrap();
    }

    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("PUBLICATIONS", &publications)
        .env("OBSERVE", &observation);
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(
        fs::read_to_string(&observation).unwrap(),
        "baseline receipt-1\n"
    );
    let id = id(&waiting);
    success(create(&home, id, &record));
    success(restore(&other, &record));

    let replaced = root.join("home-c");
    let replacement_root = root.join("execution-c");
    fs::create_dir(&replacement_root).unwrap();
    fs::write(replacement_root.join("plan.txt"), "baseline").unwrap();
    success(restore(&replaced, &record));
    let definition = bundle.source_root().join("workflow.yaml");
    for (home, flags) in [
        (&home, vec![]),
        (
            &other,
            vec!["--execution-root", clean.to_str().unwrap(), "--handover"],
        ),
        (
            &replaced,
            vec![
                "--execution-root",
                replacement_root.to_str().unwrap(),
                "--handover",
                "--workflow",
                definition.to_str().unwrap(),
            ],
        ),
    ] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        retry
            .args(flags)
            .env("PHASE", "retry")
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        assert_eq!(completed(&output)["outcome"], "succeeded", "{output:?}");
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "baseline receipt-1\n",
            "{output:?}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\n",
            "{output:?}"
        );
    }
}

#[test]
fn repair_wait_replays_completed_child_writes_without_republishing() {
    // SC-HANDOVER-16
    #[derive(Clone, Copy, Debug)]
    enum FinalizerOwner {
        Leaf,
        Descendant,
        Edge,
    }
    let finalizer = r#"finalizers:
  materialize:
    kind: cmd
    workspace: write
    when: [succeeded]
    inputs:
      receipt: {ref: outputs.publish.receipt}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" > plan.txt']}
"#;
    let view_schema = workflow_view_schema();
    for (workspace, owner) in [
        ("read", FinalizerOwner::Leaf),
        ("write", FinalizerOwner::Leaf),
        ("write", FinalizerOwner::Descendant),
        ("write", FinalizerOwner::Edge),
    ] {
        let nested = !matches!(owner, FinalizerOwner::Leaf);
        let edge_finalizer = matches!(owner, FinalizerOwner::Edge);
        let design_outcome = if edge_finalizer {
            "published"
        } else {
            "succeeded"
        };
        let bundle = TreeBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, READS, OBSERVE]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {{{design_outcome}: stamp, failed: exit.failed}}
  stamp:
    kind: workflow
    workflow: stamp.yaml
    inputs: {{receipt: {{ref: outputs.design.receipt}}}}
    on: {{succeeded: build, failed: exit.failed}}
  build: {{kind: workflow, workflow: build.yaml, on: {{succeeded: exit.landed, failed: {{wait: repair, then: build}}}}}}
"#,
        ));
        if edge_finalizer {
            bundle.write_source(
                "design.yaml",
                &format!(
                    r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
outcomes: [published, failed]
steps:
  publish: {{kind: workflow, workflow: publish.yaml, on: {{succeeded: exit.published, failed: unused}}}}
  unused: {{kind: workflow, workflow: publish.yaml, on: {{succeeded: exit.published, failed: exit.failed}}}}
exports:
  receipt: {{ref: outputs.publish.receipt}}
{finalizer}"#,
                ),
            );
        } else if nested {
            bundle.write_source(
                "design.yaml",
                r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  publish: {kind: workflow, workflow: publish.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
exports:
  receipt: {ref: outputs.publish.receipt}
"#,
            );
        }
        let mut publish = r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$COUNTER"
          printf 'receipt-%s' "$(wc -l < "$COUNTER" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
exports:
  receipt: {ref: outputs.publish.receipt}
"#
        .to_owned();
        if !edge_finalizer {
            publish.push_str(finalizer);
        }
        bundle.write_source(
            if nested {
                "publish.yaml"
            } else {
                "design.yaml"
            },
            &publish,
        );
        bundle.write_source(
            "stamp.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [READS]
inputs: {receipt: {kind: text}}
steps:
  inspect:
    kind: cmd
    workspace: read
    inputs: {expected: {ref: inputs.receipt}}
    command: {argv: [sh, -ec, 'echo inspected >> "$READS"; cmp plan.txt "$USEFUL_STEP_INPUTS/values/expected"']}
    outputs:
      receipt: {kind: text, from: path, path: plan.txt}
  stamp:
    kind: cmd
    workspace: write
    inputs: {receipt: {ref: outputs.inspect.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" > stamped.txt']}
"#,
        );
        let partial_write = if workspace == "write" {
            "touch partial.txt"
        } else {
            ":"
        };
        bundle.write_source(
            "build.yaml",
            &format!(
                r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check:
    kind: cmd
    workspace: {workspace}
    command:
      argv:
        - sh
        - -ec
        - |
          test ! -e partial.txt
          cmp plan.txt stamped.txt
          cat plan.txt > "$OBSERVE"
          if test "$PHASE" = initial; then
            {partial_write}
            exit 75
          fi
"#,
            ),
        );
        let original = bundle.execution_root();
        let home = original.with_file_name("home-a");
        let restored = original.with_file_name("home-b");
        let clean = original.with_file_name("execution-b");
        let record = original.with_file_name("record");
        let counter = original.with_file_name("publications");
        let reads = original.with_file_name("reads");
        let observation = original.with_file_name("observation");
        fs::create_dir(&clean).unwrap();

        let mut initial = path_command(&bundle, &home);
        initial
            .env("PHASE", "initial")
            .env("COUNTER", &counter)
            .env("READS", &reads)
            .env("OBSERVE", &observation);
        let waiting = completed(&signed_out(initial));
        assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
        assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
        assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1");
        assert_eq!(original.join("partial.txt").exists(), workspace == "write");
        let id = id(&waiting);
        success(create(&home, id, &record));
        success(restore(&restored, &record));
        let lost = original.with_file_name("lost-checkout");
        if workspace == "write" {
            fs::rename(original, &lost).unwrap();
        }
        let mut inspection_count = 1;

        for (home, handover) in [(&home, false), (&restored, true)] {
            fs::remove_file(&observation).unwrap();
            let mut retry = run_command(home, &["retry", id]);
            if handover {
                retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
            }
            retry
                .env("PHASE", "retry")
                .env("COUNTER", &counter)
                .env("READS", &reads)
                .env("OBSERVE", &observation);
            let output = signed_out(retry);
            chained(&output);
            let run_directory = home.join("runs").join(id);
            assert_eq!(
                run_record(&run_directory)["outcome"],
                "landed",
                "{owner:?}, {workspace}, handover={handover}: {output:?}"
            );
            assert_eq!(
                fs::read_to_string(&observation).unwrap(),
                "receipt-1",
                "{owner:?}, {workspace}, handover={handover}"
            );
            assert_eq!(
                fs::read_to_string(&counter).unwrap(),
                "published\n",
                "{owner:?}, {workspace}, handover={handover}"
            );
            let rebuilt = handover || workspace == "write";
            if rebuilt {
                inspection_count += 1;
            }
            assert_eq!(
                fs::read_to_string(&reads).unwrap(),
                "inspected\n".repeat(inspection_count),
                "{owner:?}, {workspace}, handover={handover}"
            );
            let children = run_directory.join("children/design");
            assert_eq!(ordinals_of(&children), ["000001"]);
            let mut child = children.join("000001");
            if nested {
                assert_eq!(attempt_count(&child), if rebuilt { 2 } else { 1 });
                let nested = child.join("children/publish");
                assert_eq!(ordinals_of(&nested), ["000001"]);
                let descendant = nested.join("000001");
                if edge_finalizer {
                    assert_eq!(attempt_count(&descendant), 1);
                    assert!(!child.join("children/unused").exists());
                    assert_eq!(run_record(&child)["outcome"], "published");
                } else {
                    child = descendant;
                }
            }
            let status = status_document(&child);
            assert_eq!(
                status["state"]["attempts"].as_array().unwrap().len(),
                if rebuilt { 2 } else { 1 }
            );
            if rebuilt {
                let partition = &status["state"]["attempts"][1]["continuation"];
                assert_eq!(partition["inheritedSteps"][0]["id"], "publish");
                assert_eq!(partition["fromSteps"], serde_json::json!([]));
                let expected = if edge_finalizer {
                    let steps = status["state"]["attempts"][1]["progress"]["steps"]
                        .as_array()
                        .unwrap();
                    let unused = steps.iter().find(|step| step["id"] == "unused").unwrap();
                    assert_eq!(unused["state"], "not_run");
                    assert_eq!(unused["detail"]["code"], "not_reached");
                    serde_json::json!(["unused"])
                } else {
                    serde_json::json!([])
                };
                assert_eq!(partition["reexecutedSteps"], expected);
                let view = success(run(home, &["view", child.to_str().unwrap()]));
                assert!(view_schema.is_valid(&view), "{view}");
                assert_eq!(view["result"]["continuation"], *partition);
            }
            assert_eq!(
                ordinals_of(&run_directory.join("children/build")),
                ["000001"]
            );

            let partition = partition_event(&output);
            let continuation = &partition["continuation"];
            let selected = Path::new(continuation["workspace"]["executionRoot"].as_str().unwrap());
            if handover {
                assert_eq!(selected, clean.canonicalize().unwrap());
            } else if workspace == "write" {
                assert!(lost.join("partial.txt").is_file());
                assert!(!selected.join("partial.txt").exists());
            } else {
                assert_eq!(selected, original.canonicalize().unwrap());
            }
            assert_eq!(
                fs::read_to_string(selected.join("plan.txt")).unwrap(),
                "receipt-1"
            );
            assert_eq!(
                fs::read_to_string(selected.join("stamped.txt")).unwrap(),
                "receipt-1"
            );
        }
    }
}

#[test]
fn repair_wait_replays_each_completed_stage_visit_without_republishing() {
    for nested in [false, true] {
        let after_loop = if nested { "exit.succeeded" } else { "build" };
        let design_steps = format!(
            r#"
  design:
    kind: workflow
    workflow: design.yaml
    on: {{succeeded: repeat, failed: exit.failed}}
  repeat:
    kind: workflow
    workflow: repeat.yaml
    on: {{succeeded: {{then: design, limit: 1, else: {after_loop}}}, failed: exit.failed}}
"#,
        );
        let root_design = if nested {
            r#"
  designLoop:
    kind: workflow
    workflow: design-loop.yaml
    on: {succeeded: build, failed: exit.failed}
"#
        } else {
            &design_steps
        };
        let bundle = TreeBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:{root_design}
  build:
    kind: workflow
    workflow: build.yaml
    on: {{succeeded: exit.landed, failed: {{wait: repair, then: build}}}}
"#,
        ));
        if nested {
            bundle.write_source(
                "design-loop.yaml",
                &format!(
                    "schemaVersion: 1\nenvironmentPassthrough: [PUBLICATIONS]\nsteps:{design_steps}"
                ),
            );
        }
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
finalizers:
  materialize:
    kind: cmd
    workspace: write
    when: [succeeded]
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" >> plan.txt']}
"#,
        );
        bundle.write_source(
            "repeat.yaml",
            r#"schemaVersion: 1
steps:
  complete: {kind: cmd, workspace: none, command: {argv: ["true"]}}
"#,
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check:
    kind: cmd
    workspace: read
    command:
      argv:
        - sh
        - -ec
        - |
          paste -sd ' ' plan.txt > "$OBSERVE"
          test "$PHASE" = retry
"#,
        );
        let original = bundle.execution_root();
        let home = original.with_file_name("home-a");
        let restored = original.with_file_name("home-b");
        let clean = original.with_file_name("execution-b");
        let record = original.with_file_name("record");
        let publications = original.with_file_name("publications");
        let observation = original.with_file_name("observation");
        fs::create_dir(&clean).unwrap();
        let mut initial = path_command(&bundle, &home);
        initial
            .env("PHASE", "initial")
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let waiting_output = signed_out(initial);
        let results = chained(&waiting_output);
        let waiting = results.last().unwrap();
        assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
        assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "receipt-1 receipt-2\n"
        );
        let id = id(waiting);
        success(create(&home, id, &record));
        success(restore(&restored, &record));

        for (home, handover) in [(&home, false), (&restored, true)] {
            fs::remove_file(&observation).unwrap();
            let mut retry = run_command(home, &["retry", id]);
            if handover {
                retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
            }
            retry
                .env("PHASE", "retry")
                .env("PUBLICATIONS", &publications)
                .env("OBSERVE", &observation);
            let output = signed_out(retry);
            chained(&output);
            assert_eq!(
                run_record(&home.join("runs").join(id))["outcome"],
                "landed",
                "{output:?}"
            );
            assert_eq!(
                fs::read_to_string(&observation).unwrap(),
                "receipt-1 receipt-2\n",
                "nested={nested}, handover={handover}"
            );
            assert_eq!(
                fs::read_to_string(&publications).unwrap(),
                "published\npublished\n"
            );
        }
    }
}

#[test]
fn repair_wait_on_a_revisited_stage_keeps_each_visit_publication() {
    check_revisited_stage_publications(&[], "receipt-1 receipt-2\n", 2);
}

#[test]
fn explicit_retry_on_a_revisited_stage_repeats_only_the_selected_visit() {
    check_revisited_stage_publications(&["--from", "design"], "receipt-1 receipt-3\n", 3);
}

fn check_revisited_stage_publications(
    selection: &[&str],
    expected_plan: &str,
    expected_count: usize,
) {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      succeeded: {then: design, limit: 1, else: exit.landed}
      failed: {wait: repair, then: design}
"#,
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
  check:
    kind: cmd
    workspace: read
    dependsOn: [publish]
    command:
      argv:
        - sh
        - -ec
        - |
          if test -f plan.txt; then
            test "$PHASE" = retry
          fi
finalizers:
  materialize:
    kind: cmd
    workspace: write
    when: [succeeded]
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command:
      argv:
        - sh
        - -ec
        - |
          cat "$USEFUL_STEP_INPUTS/values/receipt" >> plan.txt
          paste -sd ' ' plan.txt > "$OBSERVE"
"#,
    );
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let restored = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let record = original.with_file_name("record");
    let publications = original.with_file_name("publications");
    let observation = original.with_file_name("observation");
    fs::create_dir(&clean).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("PUBLICATIONS", &publications)
        .env("OBSERVE", &observation);
    let waiting_output = signed_out(initial);
    let results = chained(&waiting_output);
    let waiting = results.last().unwrap();
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["design"]));
    assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1\n");
    let publications_before_retry = fs::read_to_string(&publications).unwrap();
    assert_eq!(publications_before_retry, "published\npublished\n");
    let id = id(waiting);
    success(create(&home, id, &record));
    success(restore(&restored, &record));

    for (home, handover) in [(&home, false), (&restored, true)] {
        fs::remove_file(&observation).unwrap();
        fs::write(&publications, &publications_before_retry).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        retry.args(selection);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        retry
            .env("PHASE", "retry")
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        chained(&output);
        assert_eq!(
            run_record(&home.join("runs").join(id))["outcome"],
            "landed",
            "{output:?}"
        );
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            expected_plan,
            "handover={handover}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap().lines().count(),
            expected_count,
            "handover={handover}"
        );
    }
}

#[test]
fn plain_retry_rebuilds_from_the_commit_used_by_the_last_full_retry() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [READY, OBSERVE]
steps:
  check:
    kind: cmd
    workspace: write
    command:
      argv:
        - sh
        - -ec
        - |
          cat tracked.txt >> "$OBSERVE"
          test -e "$READY"
          touch partial
          test "$(cat tracked.txt)" = baseline
"#,
    );
    let checkout = bundle.execution_root();
    initialize_git_repository(checkout);
    let home = checkout.with_file_name("home");
    let ready = checkout.with_file_name("ready");
    let observation = checkout.with_file_name("observed");
    let execute = |mut command: Command| {
        command.env("READY", &ready).env("OBSERVE", &observation);
        signed_out(command)
    };
    let first = execute(path_command(&bundle, &home));
    assert_eq!(first.status.code(), Some(1), "{first:?}");
    let first: Value = serde_json::from_slice(&first.stdout).unwrap();
    let id = id(&first);

    fs::write(checkout.join("tracked.txt"), "broken\n").unwrap();
    git(checkout, &["commit", "-qam", "broken revision"]);
    fs::write(&ready, "").unwrap();
    let full = execute(run_command(&home, &["retry", id, "--all"]));
    assert_eq!(full.status.code(), Some(1), "{full:?}");
    let retry = execute(run_command(&home, &["retry", id]));
    assert_eq!(
        fs::read_to_string(observation).unwrap(),
        "baseline\nbroken\nbroken\n",
        "{retry:?}"
    );
    assert_eq!(retry.status.code(), Some(1), "{retry:?}");
}

#[test]
fn retry_of_a_read_step_keeps_its_recovery_write_only_on_the_live_checkout() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  setup:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo unapproved > decision']}
  check:
    kind: cmd
    workspace: read
    dependsOn: [setup]
    command: {argv: [sh, -ec, 'test "$(cat decision)" = approved']}
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - sh
            - -ec
            - |
              echo approved > decision
              echo '{"schemaVersion":1,"decision":"gave_up","summary":"Stopped","reason":"Check failed"}' > "$USEFUL_RECOVERY_RESULT"
"#,
    );
    let home = bundle.execution_root().with_file_name("home");
    let fresh_home = home.with_file_name("fresh-home");
    let fresh_root = home.with_file_name("fresh-root");
    fs::create_dir(&fresh_root).unwrap();
    let record = home.with_file_name("record");
    let failed = signed_out(path_command(&bundle, &home));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    let id = id(&terminal);
    success(create(&home, id, &record));
    success(restore(&fresh_home, &record));
    let local = completed(&run(&home, &["retry", id]));
    assert_eq!(local["outcome"], "succeeded");
    let handover = run(
        &fresh_home,
        &[
            "retry",
            id,
            "--handover",
            "--execution-root",
            fresh_root.to_str().unwrap(),
        ],
    );
    let terminal: Value = serde_json::from_slice(&handover.stdout).unwrap();
    assert_eq!(terminal["outcome"], "failed", "{handover:?}");
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "check");
    assert_eq!(handover.status.code(), Some(1), "{handover:?}");
}

#[test]
fn repair_handover_after_retry_all_uses_only_the_restarted_walk() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  setup:
    kind: workflow
    workflow: setup.yaml
    on: {succeeded: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
finalizers:
  verify: {kind: cmd, workspace: none, when: [succeeded], command: {argv: [sh, -ec, 'test "$PHASE" != initial']}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs: {receipt: {kind: text, from: path, path: receipt}}
  writePlan:
    kind: cmd
    workspace: write
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" > plan.txt']}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check: {kind: cmd, workspace: read, command: {argv: [sh, -ec, 'cat plan.txt > "$OBSERVE"; test "$PHASE" = initial']}}
"#,
    );
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let restored = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let record = original.with_file_name("record");
    let publications = original.with_file_name("publications");
    let observation = original.with_file_name("observation");
    let execute = |mut command: Command, phase: &str| {
        command
            .env("PHASE", phase)
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        signed_out(command)
    };
    let first = execute(path_command(&bundle, &home), "initial");
    let terminal: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(terminal["outcome"], "failed", "{first:?}");
    assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1\n");
    let id = id(&terminal);
    let restart = execute(run_command(&home, &["retry", id, "--all"]), "restarted");
    let assert_waiting_on_build = |output: &Output| {
        let documents = chained(output);
        let last = documents.last().unwrap();
        assert_eq!(last["outcome"], "waiting", "{last}");
        assert_eq!(last["wait"]["kind"], "repair");
        assert_eq!(last["wait"]["step"], serde_json::json!(["build"]));
        assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-2\n");
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\npublished\n"
        );
    };
    assert_waiting_on_build(&restart);
    success(create(&home, id, &record));
    success(restore(&restored, &record));
    fs::create_dir(&clean).unwrap();

    for (home, handover) in [(&home, false), (&restored, true)] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        assert_waiting_on_build(&execute(retry, "restarted"));
        assert_eq!(run_record(&home.join("runs").join(id))["state"], "waiting");
    }
}

#[test]
fn repair_wait_replays_a_failed_stage_finalizer_without_republishing() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, CHECKS, OBSERVE]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: exit.landed, failed: build}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
"#,
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, CHECKS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
  check:
    kind: cmd
    workspace: none
    dependsOn: [publish]
    command:
      argv:
        - sh
        - -ec
        - |
          echo checked >> "$CHECKS"
          test "$PHASE" = retry
finalizers:
  materialize:
    kind: cmd
    workspace: write
    when: [failed]
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" > plan.txt']}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check:
    kind: cmd
    workspace: read
    command:
      argv:
        - sh
        - -ec
        - |
          cat plan.txt > "$OBSERVE"
          test "$PHASE" = retry
"#,
    );
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let restored = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let record = original.with_file_name("record");
    let publications = original.with_file_name("publications");
    let checks = original.with_file_name("checks");
    let observation = original.with_file_name("observation");
    fs::create_dir(&clean).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("PUBLICATIONS", &publications)
        .env("CHECKS", &checks)
        .env("OBSERVE", &observation);
    let waiting_output = signed_out(initial);
    let results = chained(&waiting_output);
    let waiting = results.last().unwrap();
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
    assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1\n");
    let id = id(waiting);
    success(create(&home, id, &record));
    success(restore(&restored, &record));

    for (home, handover) in [(&home, false), (&restored, true)] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        retry
            .env("PHASE", "retry")
            .env("PUBLICATIONS", &publications)
            .env("CHECKS", &checks)
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        chained(&output);
        let directory = home.join("runs").join(id);
        assert_eq!(run_record(&directory)["outcome"], "landed", "{output:?}");
        assert_eq!(
            fs::read_to_string(&checks).unwrap(),
            "checked\n",
            "handover={handover} {output:?}"
        );
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "receipt-1\n",
            "handover={handover} {output:?}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\n",
            "handover={handover} {output:?}"
        );
        if handover {
            let child = directory.join("children/design/000001");
            let archived = success(run(home, &["view", child.to_str().unwrap()]));
            assert_eq!(archived["result"]["outcome"], "failed");
            assert_eq!(archived["result"]["finalization"]["trigger"], "failed");
            let check = archived["result"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["id"] == "check")
                .unwrap();
            assert_eq!(check["state"], "failed");
            assert!(check.get("startedAt").is_none(), "{check}");
        }
    }
}

#[test]
fn repair_wait_handover_continues_a_stage_the_operator_entered_again() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: {wait: repair, then: design}}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
"#,
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
  check:
    kind: cmd
    workspace: read
    dependsOn: [publish]
    command: {argv: [sh, -ec, 'test "$PHASE" != design-fails']}
finalizers:
  materialize:
    kind: cmd
    workspace: write
    when: [succeeded]
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" > plan.txt']}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check:
    kind: cmd
    workspace: read
    command:
      argv:
        - sh
        - -ec
        - |
          cat plan.txt > "$OBSERVE"
          test "$PHASE" = retry
"#,
    );
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let restored = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let record = original.with_file_name("record");
    let publications = original.with_file_name("publications");
    let observation = original.with_file_name("observation");
    fs::create_dir(&clean).unwrap();
    let environment = |command: &mut Command, phase: &str| {
        command
            .env("PHASE", phase)
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
    };
    let waiting_at = |output: &Output, step: &str| {
        let results = chained(output);
        let waiting = results.last().unwrap();
        assert_eq!(waiting["wait"]["kind"], "repair", "{output:?}");
        assert_eq!(waiting["wait"]["step"], serde_json::json!([step]));
        id(waiting).to_owned()
    };
    let mut initial = path_command(&bundle, &home);
    environment(&mut initial, "initial");
    let id = waiting_at(&signed_out(initial), "build");
    assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1\n");

    // The operator runs the completed stage again, and this time it fails.
    let mut again = run_command(&home, &["retry", &id, "--from", "design"]);
    environment(&mut again, "design-fails");
    waiting_at(&signed_out(again), "design");
    success(create(&home, &id, &record));
    success(restore(&restored, &record));

    for (home, handover) in [(&home, false), (&restored, true)] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", &id]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        environment(&mut retry, "retry");
        let output = signed_out(retry);
        chained(&output);
        assert_eq!(
            run_record(&home.join("runs").join(&id))["outcome"],
            "landed",
            "{output:?}"
        );
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "receipt-2\n",
            "handover={handover}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\npublished\n",
            "handover={handover}"
        );
    }
}

#[test]
fn repair_wait_handover_keeps_the_reentered_stages_receipt() {
    for rebuild_entry in [false, true] {
        check_reentered_stage_receipt(rebuild_entry);
    }
}

fn check_reentered_stage_receipt(rebuild_entry: bool) {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [READY, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  setup:
    kind: workflow
    workflow: setup.yaml
    on: {succeeded: announce, failed: exit.failed}
  announce:
    kind: workflow
    workflow: announce.yaml
    on: {succeeded: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    inputs: {receipt: {ref: outputs.announce.receipt}}
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
steps:
  write: {kind: cmd, command: {argv: [sh, -ec, 'printf approved > plan.txt']}}
"#,
    );
    bundle.write_source(
        "announce.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
exports: {receipt: {ref: outputs.publish.receipt}}
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [READY, OBSERVE]
inputs: {receipt: {kind: text}}
steps:
  check:
    kind: cmd
    workspace: read
    inputs: {receipt: {ref: inputs.receipt}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s %s\n' "$(cat plan.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" > "$OBSERVE"
          test "$READY" = yes
"#,
    );
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let restored = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let reentry = original.with_file_name("execution-reentry");
    let record = original.with_file_name("record");
    let publications = original.with_file_name("publications");
    let observation = original.with_file_name("observation");
    fs::create_dir(&clean).unwrap();
    let execute = |mut command: Command, ready: &str| {
        command
            .env("READY", ready)
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        signed_out(command)
    };
    let check_wait = |output: Output, expected: &str| {
        let results = chained(&output);
        let waiting = results.last().unwrap();
        assert_eq!(waiting["wait"]["kind"], "repair", "{output:?}");
        assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
        assert_eq!(fs::read_to_string(&observation).unwrap(), expected);
        id(waiting).to_owned()
    };
    let id = check_wait(
        execute(path_command(&bundle, &home), "no"),
        "approved receipt-1\n",
    );
    let mut retry = run_command(&home, &["retry", &id, "--from", "announce"]);
    if rebuild_entry {
        fs::create_dir(&reentry).unwrap();
        retry.args(["--execution-root", reentry.to_str().unwrap(), "--handover"]);
    }
    let reentered = execute(retry, "no");
    if rebuild_entry {
        assert_eq!(
            partition_event(&reentered)["continuation"]["fromSteps"],
            serde_json::json!(["setup"])
        );
    }
    check_wait(reentered, "approved receipt-2\n");
    success(create(&home, &id, &record));
    success(restore(&restored, &record));

    for (home, handover) in [(&home, false), (&restored, true)] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", &id]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        let output = execute(retry, "yes");
        chained(&output);
        assert_eq!(
            run_record(&home.join("runs").join(&id))["outcome"],
            "landed",
            "{output:?}"
        );
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "approved receipt-2\n",
            "handover={handover}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\npublished\n",
            "handover={handover}"
        );
    }
}

#[test]
fn carried_repair_wait_reuses_completed_nested_publication() {
    carried_wait_reuses_completed_nested_publication(
        "repair",
        "{succeeded: exit.succeeded, failed: {wait: repair, then: build}}",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
inputs: {receipt: {kind: text}}
steps:
  check:
    kind: cmd
    workspace: read
    inputs: {receipt: {ref: inputs.receipt}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s %s\n' "$(cat plan.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" > "$OBSERVE"
          test "$PHASE" = retry
"#,
    );
}

// The failed stage leaves a file behind, so the retry in place rebuilds its entry too.
#[test]
fn carried_host_wait_reuses_completed_nested_publication() {
    carried_wait_reuses_completed_nested_publication(
        "host",
        "{succeeded: exit.succeeded, failed: exit.failed, \
         host_failed: {wait: host, then: build, limit: 2, else: exit.failed}}",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
outcomes: [succeeded, failed, host_failed]
outcome: {from: outputs.check.verdict, onFailure: failed, onInfrastructure: host_failed}
inputs: {receipt: {kind: text}}
steps:
  check:
    kind: cmd
    infrastructureExitCodes: [71]
    inputs: {receipt: {ref: inputs.receipt}}
    outputs: {verdict: {kind: text, from: path, path: verdict.txt}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s %s\n' "$(cat plan.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" > "$OBSERVE"
          touch partial
          test "$PHASE" = retry || exit 71
          printf succeeded > verdict.txt
"#,
    );
}

/// One saved run whose nested `build` stage enters a wait of `kind` that the root carries,
/// retried in place and by clean handover: each retry reads the first publication's receipt
/// and nothing publishes again.
fn carried_wait_reuses_completed_nested_publication(kind: &str, build_edges: &str, build: &str) {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  stage: {kind: workflow, workflow: stage.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "stage.yaml",
        &format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
steps:
  setup: {{kind: workflow, workflow: setup.yaml, on: {{succeeded: announce, failed: exit.failed}}}}
  announce: {{kind: workflow, workflow: announce.yaml, on: {{succeeded: build, failed: exit.failed}}}}
  build:
    kind: workflow
    workflow: build.yaml
    inputs: {{receipt: {{ref: outputs.announce.receipt}}}}
    on: {build_edges}
"#
        ),
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
steps:
  write: {kind: cmd, workspace: write, command: {argv: [sh, -ec, 'printf approved > plan.txt']}}
"#,
    );
    bundle.write_source(
        "announce.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
exports:
  receipt: {ref: outputs.publish.receipt}
"#,
    );
    bundle.write_source("build.yaml", build);
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let restored = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let record = original.with_file_name("record");
    let publications = original.with_file_name("publications");
    let observation = original.with_file_name("observation");
    fs::create_dir(&clean).unwrap();

    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("PUBLICATIONS", &publications)
        .env("OBSERVE", &observation);
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], kind, "{waiting}");
    assert_eq!(
        waiting["wait"]["step"],
        serde_json::json!(["stage", "build"])
    );
    assert_eq!(
        fs::read_to_string(&observation).unwrap(),
        "approved receipt-1\n"
    );
    let id = id(&waiting);
    success(create(&home, id, &record));
    success(restore(&restored, &record));

    for (home, handover) in [(&home, false), (&restored, true)] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        retry
            .env("PHASE", "retry")
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        chained(&output);
        assert_eq!(
            run_record(&home.join("runs").join(id))["outcome"],
            "landed",
            "{output:?}"
        );
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "approved receipt-1\n",
            "handover={handover}"
        );
        assert_eq!(fs::read_to_string(&publications).unwrap(), "published\n");
    }
    assert_eq!(
        fs::read_to_string(clean.join("plan.txt")).unwrap(),
        "approved"
    );
}

#[test]
fn repair_wait_reuses_completed_stage_without_shared_writes() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  setup:
    kind: workflow
    workflow: setup.yaml
    on: {succeeded: announce, failed: exit.failed}
  announce:
    kind: workflow
    workflow: announce.yaml
    on: {succeeded: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    inputs: {receipt: {ref: outputs.announce.receipt}}
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
"#;
    let bundle = TreeBundle::new(definition);
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
steps:
  write: {kind: cmd, command: {argv: [sh, -ec, 'printf approved > plan.txt']}}
  independent: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'echo setup >> "$PUBLICATIONS.setup"']}}
"#,
    );
    bundle.write_source(
        "announce.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
exports:
  receipt: {ref: outputs.publish.receipt}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
inputs: {receipt: {kind: text}}
steps:
  check:
    kind: cmd
    workspace: read
    inputs: {receipt: {ref: inputs.receipt}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s %s\n' "$(cat plan.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" > "$OBSERVE"
          test "$PHASE" = land
"#,
    );
    // Replacing the workflow can change a sibling while keeping the published child.
    let replacement = definition
        .replace("workflow: setup.yaml", "workflow: revised-setup.yaml")
        .replace(
            "[PHASE, PUBLICATIONS, OBSERVE]",
            "[PHASE, PUBLICATIONS, OBSERVE, SETUP_ONLY]",
        );
    let setup = fs::read_to_string(bundle.source_root().join("setup.yaml")).unwrap();
    bundle.write_source(
        "revised-setup.yaml",
        &setup.replace("printf approved", "touch revised; printf approved"),
    );
    bundle.write_source("replacement.yaml", &replacement);
    let announce = fs::read_to_string(bundle.source_root().join("announce.yaml")).unwrap();
    bundle.write_source(
        "revised-announce.yaml",
        &announce.replace("receipt-%s", "revised-%s"),
    );
    bundle.write_source(
        "changed.yaml",
        &replacement.replace("workflow: announce.yaml", "workflow: revised-announce.yaml"),
    );
    let original = bundle.execution_root();
    let sibling = |name: &str| original.with_file_name(name);
    let publications = sibling("publications");
    let observation = sibling("observation");
    let execute = |mut command: Command, phase: &str| {
        if observation.exists() {
            fs::remove_file(&observation).unwrap();
        }
        command
            .env("PHASE", phase)
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let output = signed_out(command);
        chained(&output).pop().unwrap()
    };
    let assert_observed = |visit: &str| {
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "approved receipt-1\n",
            "{visit}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\n",
            "{visit}"
        );
    };
    let home_a = sibling("home-a");
    let home_b = sibling("home-b");
    let home_c = sibling("home-c");
    let record_a = sibling("record-a");
    let record_b = sibling("record-b");
    let waiting = execute(path_command(&bundle, &home_a), "fail");
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
    assert_observed("initial run");
    let id = id(&waiting);
    success(create(&home_a, id, &record_a));
    success(restore(&home_b, &record_a));

    let in_place = execute(run_command(&home_a, &["retry", id]), "land");
    assert_eq!(in_place["outcome"], "succeeded", "{in_place}");
    assert_observed("in-place retry");

    let handover = |home: &Path, root: &Path| {
        fs::create_dir(root).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        retry.args(["--execution-root", root.to_str().unwrap(), "--handover"]);
        retry
    };
    let waiting = execute(handover(&home_b, &sibling("execution-b")), "fail");
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
    assert_observed("first clean handover");
    success(create(&home_b, id, &record_b));
    success(restore(&home_c, &record_b));

    let landed = execute(handover(&home_c, &sibling("execution-c")), "land");
    assert_eq!(landed["outcome"], "succeeded", "{landed}");
    assert_observed("second clean handover");
    assert_eq!(
        fs::read_to_string(publications.with_extension("setup")).unwrap(),
        "setup\n"
    );

    for (file, expected, count) in [
        ("replacement.yaml", "approved receipt-1\n", 1),
        ("changed.yaml", "approved revised-2\n", 2),
    ] {
        let home = sibling(&format!("home-{file}"));
        let checkout = sibling(&format!("checkout-{file}"));
        success(restore(&home, &record_a));
        let mut retry = handover(&home, &checkout);
        retry
            .args(["--from", "build", "--workflow"])
            .arg(bundle.source_root().join(file));
        let result = execute(retry, "land");
        assert_eq!(result["outcome"], "succeeded", "{file}: {result}");
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            expected,
            "{file}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap().lines().count(),
            count,
            "{file}"
        );
        assert!(checkout.join("revised").is_file(), "{file}");
    }
}

#[test]
fn a_failed_build_routes_directly_to_a_new_workspace_on_either_host() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [CALLS]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: fix}}
  fix:
    kind: workflow
    workflow: fix.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [CALLS]
steps:
  compile:
    kind: cmd
    command: {argv: [sh, -ec, 'echo build >> "$CALLS"; touch partial; exit 1']}
"#,
    );
    bundle.write_source(
        "fix.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [CALLS]
steps:
  prepare:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'test ! -e partial; echo fix >> "$CALLS"']}
"#,
    );
    let root = bundle.execution_root();
    let home = root.with_file_name("home");
    let calls = root.with_file_name("calls");
    let execute = |mut command: Command| {
        command.env("CALLS", &calls);
        chained(&signed_out(command)).pop().unwrap()
    };
    let waiting = execute(path_command(&bundle, &home));
    assert_eq!(waiting["wait"]["then"], "fix");
    let id = id(&waiting);
    let restored = root.with_file_name("restored-home");
    let fresh = root.with_file_name("fresh-root");
    let record = root.with_file_name("record");
    fs::create_dir(&fresh).unwrap();
    success(create(&home, id, &record));
    success(restore(&restored, &record));
    let retained = run_command(&home, &["retry", id]);
    let handover = run_command(
        &restored,
        &[
            "retry",
            id,
            "--execution-root",
            fresh.to_str().unwrap(),
            "--handover",
        ],
    );
    for retry in [retained, handover] {
        let done = execute(retry);
        assert_eq!(
            done["result"]["continuation"]["fromSteps"],
            serde_json::json!(["fix"]),
            "{done}"
        );
    }
    assert_eq!(fs::read_to_string(calls).unwrap(), "build\nfix\nfix\n");
}

#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn resuming_before_child_dispatch_does_not_adopt_the_previous_visit() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [READY]
outcomes: [landed, failed]
steps:
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, then: build}}}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [READY]
steps:
  check: {kind: cmd, workspace: none, command: {argv: [sh, -ec, 'test -e "$READY"']}}
"#,
    );
    let home = bundle.execution_root().with_file_name("home");
    let ready = home.with_file_name("ready");
    let with_ready = |mut command: Command| {
        command.env("READY", &ready);
        command
    };
    let waiting = completed(&signed_out(with_ready(path_command(&bundle, &home))));
    let id = id(&waiting);
    fs::write(&ready, "").unwrap();
    let stopped = super::workflow_run_control::signalled_at_child_start_gate(
        with_ready(run_command(&home, &["retry", id, "--from", "build"])),
        &home.with_file_name("gate"),
        rustix::process::Signal::KILL,
        || {},
    );
    assert!(!stopped.status.success());
    let resumed = signed_out(with_ready(run_command(&home, &["resume", id])));
    chained(&resumed);
    let run = home.join("runs").join(id);
    assert_eq!(run_record(&run)["outcome"], "landed", "{resumed:?}");
    assert_eq!(
        ordinals_of(&run.join("children/build")),
        ["000001", "000002"]
    );
}

#[test]
fn a_second_rebuild_replays_the_visits_of_the_first() {
    // The wait is at the first stage after a limited edge returned to it, so the request
    // and the stage a rebuild starts at are the same.
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
steps:
  check:
    kind: workflow
    workflow: check.yaml
    on: {succeeded: publish, failed: {wait: repair, then: check}}
  publish:
    kind: workflow
    workflow: publish.yaml
    on: {succeeded: {then: check, limit: 1, else: exit.landed}, failed: exit.failed}
"#,
    );
    bundle.write_source(
        "check.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  read:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          if test -e plan.txt; then paste -sd ' ' plan.txt; else echo none; fi > "$OBSERVE"
          test ! -e plan.txt || test "$PHASE" = retry
"#,
    );
    bundle.write_source(
        "publish.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PUBLICATIONS]
steps:
  publish:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
finalizers:
  materialize:
    kind: cmd
    workspace: write
    when: [succeeded]
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" >> plan.txt']}
"#,
    );
    let original = bundle.execution_root();
    let sibling = |name: &str| original.with_file_name(name);
    let publications = sibling("publications");
    let observation = sibling("observation");
    let published = || fs::read_to_string(&publications).unwrap().lines().count();
    let run = |mut command: Command, phase: &str| {
        command
            .env("PHASE", phase)
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let output = signed_out(command);
        chained(&output).pop().unwrap()
    };
    let handover = |home: &Path, id: &str, root: &Path| {
        fs::create_dir(root).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        retry.args(["--execution-root", root.to_str().unwrap(), "--handover"]);
        retry
    };
    let waits_having_read_the_first_receipt = |waiting: &Value| {
        assert_eq!(waiting["wait"]["step"], serde_json::json!(["check"]));
        assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1\n");
        assert_eq!(published(), 1);
    };

    let waiting = run(path_command(&bundle, &sibling("home-a")), "initial");
    waits_having_read_the_first_receipt(&waiting);
    let id = id(&waiting);
    success(create(&sibling("home-a"), id, &sibling("record-a")));
    success(restore(&sibling("home-b"), &sibling("record-a")));
    let rebuilt = handover(&sibling("home-b"), id, &sibling("execution-b"));
    waits_having_read_the_first_receipt(&run(rebuilt, "initial"));
    success(create(&sibling("home-b"), id, &sibling("record-b")));
    success(restore(&sibling("home-c"), &sibling("record-b")));

    for retry in [
        run_command(&sibling("home-b"), &["retry", id]),
        handover(&sibling("home-c"), id, &sibling("execution-c")),
    ] {
        let before = published();
        let landed = run(retry, "retry");
        assert_eq!(landed["outcome"], "succeeded", "{landed}");
        // The second visit to `check` reads what the first visit to `publish` left, and
        // the second visit to `publish` is the one new publication.
        assert_eq!(fs::read_to_string(&observation).unwrap(), "receipt-1\n");
        assert_eq!(published(), before + 1);
    }
}

#[test]
fn repair_wait_retry_reuses_partial_files_or_rebuilds_a_lost_empty_start() {
    for lost_checkout in [false, true] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [landed, failed]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, then: build}}}
"#,
        );
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
steps:
  plan: {kind: cmd, command: {argv: [sh, -ec, 'test ! -e plan.txt; printf designed > plan.txt']}}
"#,
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  work:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat plan.txt)" = designed
          if test "$PHASE" = initial; then
            test ! -e partial.txt
            printf interrupted > partial.txt
            exit 75
          fi
          if test "$PHASE" = live; then
            test -f partial.txt
          else
            test ! -e partial.txt
          fi
"#,
        );
        let original = bundle.execution_root();
        let home = original.with_file_name("home");
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial");
        let terminal = completed(&signed_out(initial));
        assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
        assert_eq!(fs::read(original.join("plan.txt")).unwrap(), b"designed");
        assert_eq!(
            fs::read(original.join("partial.txt")).unwrap(),
            b"interrupted"
        );
        let original_path = original.canonicalize().unwrap();
        let displaced = original.with_file_name("lost-checkout");
        if lost_checkout {
            fs::rename(original, &displaced).unwrap();
        }

        let mut retry = run_command(&home, &["retry", id(&terminal)]);
        retry.env("PHASE", if lost_checkout { "rebuilt" } else { "live" });
        let output = signed_out(retry);
        let outcome = completed(&output);
        let run_directory = Path::new(outcome["runDirectory"].as_str().unwrap());
        assert_eq!(run_record(run_directory)["outcome"], "landed", "{output:?}");
        let event = partition_event(&output);
        let continuation = &event["continuation"];
        let selected = Path::new(continuation["workspace"]["executionRoot"].as_str().unwrap());
        if lost_checkout {
            assert_eq!(
                step_states(&attempt_result(run_directory, 2)),
                states(&[("design", "succeeded"), ("build", "succeeded")])
            );
            assert_eq!(
                fs::read(displaced.join("partial.txt")).unwrap(),
                b"interrupted"
            );
        } else {
            assert_eq!(selected, original_path);
            assert_eq!(
                step_states(&attempt_result(run_directory, 2)),
                states(&[("design", "inherited"), ("build", "succeeded")])
            );
        }
        assert_eq!(fs::read(selected.join("plan.txt")).unwrap(), b"designed");
        assert_eq!(selected.join("partial.txt").exists(), !lost_checkout);
    }
}

#[test]
fn host_wait_retry_keeps_live_partial_files_and_rebuilds_on_handover() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
requires: {check: {argv: ["false"]}}
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on:
      built: exit.landed
      failed: exit.failed
      host_failed: {wait: host, then: build, limit: 2, else: exit.failed}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
outcomes: [built, failed, host_failed]
outcome: {from: outputs.work.verdict, onFailure: failed, onInfrastructure: host_failed}
steps:
  work:
    kind: cmd
    infrastructureExitCodes: [71]
    command:
      argv:
        - sh
        - -ec
        - |
          if test -e partial; then echo present; else echo absent; fi >> "$OBSERVE"
          if test "$PHASE" = initial; then
            touch partial
            exit 71
          fi
          printf built > verdict.txt
    outputs:
      verdict: {kind: text, from: path, path: verdict.txt}
"#,
    );
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let clean = root.join("execution-b");
    let record = root.join("record");
    let observation = root.join("observation");
    fs::create_dir(&clean).unwrap();

    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial").env("OBSERVE", &observation);
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "host", "{waiting}");
    assert!(original.join("partial").is_file());
    assert_eq!(fs::read_to_string(&observation).unwrap(), "absent\n");
    let id = id(&waiting);
    success(create(&home, id, &record));
    success(restore(&other, &record));

    for (home, expected, flags) in [
        (&home, "present\n", vec![]),
        (
            &other,
            "absent\n",
            vec!["--execution-root", clean.to_str().unwrap(), "--handover"],
        ),
    ] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        retry
            .args(flags)
            .env("PHASE", "retry")
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        let terminal = completed(&output);
        assert_eq!(terminal["outcome"], "succeeded", "{output:?}");
        assert_eq!(terminal["attemptNumber"], 2, "{terminal}");
        assert_eq!(fs::read_to_string(&observation).unwrap(), expected);
        let run_directory = Path::new(terminal["runDirectory"].as_str().unwrap());
        assert_eq!(
            ordinals_of(&run_directory.join("children/build")),
            ["000001"]
        );
        assert!(original.join("partial").is_file());
    }
}

#[test]
fn repair_wait_retry_uses_the_live_failed_child_or_reconstructs_it_on_handover() {
    let (bundle, id) = fan_out_repair_wait();
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let new = root.join("execution-b");
    for (mode, home, expected, roots) in [
        ("local", &home, "plan=approved partial=present\n", vec![]),
        (
            "handover",
            &other,
            "plan=baseline partial=absent\n",
            vec!["--execution-root", new.to_str().unwrap(), "--handover"],
        ),
    ] {
        let observation = root.join(format!("{mode}.log"));
        let mut retry = run_command(home, &["retry", &id]);
        retry
            .args(roots)
            .env("PHASE", mode)
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        assert_eq!(
            fs::read_to_string(observation).unwrap(),
            expected,
            "{mode}: {output:?}"
        );
        let outcome = completed(&output);
        assert_eq!(outcome["attemptNumber"], 2);
        assert_eq!(outcome["outcome"], "succeeded");
        assert_eq!(fs::read(original.join("plan.txt")).unwrap(), b"approved");
        assert_eq!(
            fs::read(original.join("partial.txt")).unwrap(),
            b"interrupted"
        );
    }
}

fn fan_out_repair_wait() -> (TreeBundle, String) {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
outcomes: [landed, failed]
inputs: {parts: {kind: json}}
steps:
  build:
    kind: workflow
    workflow: build.yaml
    forEach: inputs.parts
    inputs: {part: {ref: item.name}}
    on: {succeeded: merge, failed: {wait: repair, then: build}}
  merge: {kind: workflow, workflow: merge.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "merge.yaml",
        "schemaVersion: 1\nsteps:\n  merge: {kind: cmd, workspace: none, command: {argv: ['true']}}\n",
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
inputs: {part: {kind: text}}
steps:
  work:
    kind: cmd
    workspace: write
    inputs: {part: {ref: inputs.part}}
    command:
      argv:
        - sh
        - -ec
        - |
          if test "$(cat "$USEFUL_STEP_INPUTS/values/part")" = prepare; then
            touch prepared.txt
            exit 0
          fi
          partial=absent
          if test -e partial.txt; then partial=present; fi
          printf 'plan=%s partial=%s\n' "$(cat plan.txt)" "$partial" >> "$OBSERVE"
          test -f prepared.txt
          if test "$PHASE" = initial; then
            printf interrupted > partial.txt
            exit 75
          fi
          if test "$PHASE" = local; then
            test "$(cat plan.txt)" = approved
            test "$partial" = present
          else
            test "$(cat plan.txt)" = baseline
            test "$partial" = absent
          fi
finalizers:
  approve:
    kind: cmd
    workspace: write
    when: [failed]
    command: {argv: [sh, -ec, 'printf approved > plan.txt']}
"#,
    );
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    let new = root.join("execution-b");
    let record = root.join("record");
    let initial_observation = root.join("initial.log");
    fs::create_dir(&new).unwrap();
    for entry in [original, new.as_path()] {
        fs::write(entry.join("plan.txt"), "baseline").unwrap();
    }
    initialize_git_repository(original);
    git(original, &["add", "plan.txt"]);
    git(original, &["commit", "--quiet", "-m", "starting plan"]);

    let mut initial = path_command(&bundle, &home);
    initial
        .args([
            "--input-json",
            "parts",
            r#"[{"name":"prepare"},{"name":"work"}]"#,
        ])
        .env("PHASE", "initial")
        .env("OBSERVE", &initial_observation);
    let terminal = completed(&signed_out(initial));
    assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
    assert_eq!(
        terminal["wait"]["step"],
        serde_json::json!(["build", {"item": 2}])
    );
    assert_eq!(
        fs::read_to_string(initial_observation).unwrap(),
        "plan=baseline partial=absent\n"
    );
    let id = id(&terminal);
    success(create(&home, id, &record));
    success(restore(&other, &record));
    (bundle, id.to_owned())
}

#[test]
fn only_a_local_run_records_its_reproducible_workspace_source() {
    let bundle = TreeBundle::new(
        "schemaVersion: 1\noutcomes: [landed, failed]\nsteps:\n  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: exit.failed}}\n",
    );
    bundle.write_source(
        "build.yaml",
        "schemaVersion: 1\nsteps:\n  work: {kind: cmd, command: {argv: ['true']}}\n",
    );
    let execution = bundle.execution_root();
    initialize_git_repository(execution);
    let commit = git(execution, &["rev-parse", "HEAD"]);
    let root = execution.parent().unwrap();
    for (name, runner_managed, mode) in [
        ("local", false, None),
        ("local-cloud-credentials", false, Some("cloud")),
        ("runner-default", true, None),
        ("runner-cloud-credentials", true, Some("cloud")),
    ] {
        let mut create = path_command(&bundle, &root.join(name));
        create
            .env_remove("USEFUL_RUNNER_MANAGED_WORKFLOW")
            .env_remove("USEFUL_RUNNER_CREDENTIAL_MODE");
        if runner_managed {
            create.env("USEFUL_RUNNER_MANAGED_WORKFLOW", "1");
        }
        if let Some(mode) = mode {
            create.env("USEFUL_RUNNER_CREDENTIAL_MODE", mode);
        }
        let terminal = completed(&signed_out(create));
        let run = Path::new(terminal["runDirectory"].as_str().unwrap());
        let private = run.join(".private");
        let sources = private.join("workspace-sources");
        if runner_managed {
            assert!(!sources.exists(), "{terminal}");
        } else {
            let state = read_json(&run.join("state.json"));
            let attempt = state["attempts"][0]["attemptId"].as_str().unwrap();
            assert_eq!(read_json(&sources.join(attempt))["commit"], commit.trim());
        }
    }
}

#[test]
fn abandoned_child_resume_reuses_live_files_and_rebuilds_them_on_handover() {
    abandoned_child_resume(false);
    abandoned_child_resume(true);
}

fn abandoned_child_resume(write_partial: bool) {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    use rustix::process::{Pid, Signal, kill_process_group};

    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [MARKERS]
outcomes: [landed, failed]
inputs: {parts: {kind: json}}
steps:
  build:
    kind: workflow
    workflow: build.yaml
    forEach: inputs.parts
    inputs: {part: {ref: item.name}}
    on: {succeeded: merge, failed: exit.failed}
  merge: {kind: workflow, workflow: merge.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "merge.yaml",
        "schemaVersion: 1\nsteps:\n  merge: {kind: cmd, workspace: none, command: {argv: ['true']}}\n",
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [MARKERS]
inputs: {part: {kind: text}}
steps:
  check:
    kind: cmd
    workspace: write
    command: {argv: [sh, -ec, 'printf verified > check.txt']}
    outputs: {check: {kind: text, from: path, path: check.txt}}
  work:
    kind: cmd
    workspace: write
    inputs: {part: {ref: inputs.part}, check: {ref: outputs.check.check}}
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat "$USEFUL_STEP_INPUTS/values/check")" = verified
          if test "$(cat "$USEFUL_STEP_INPUTS/values/part")" = prepare; then
            touch prepared.txt
            exit 0
          fi
          partial=absent
          if test -e partial.txt; then partial=present; fi
          printf 'plan=%s partial=%s\n' "$(cat plan.txt)" "$partial" >> "$MARKERS/observations"
          test -f prepared.txt
          if test ! -e "$MARKERS/ready"; then
            if test -e "$MARKERS/write-partial"; then printf abandoned > partial.txt; fi
            touch "$MARKERS/ready"
            while test ! -e "$MARKERS/release"; do sleep 1; done
          fi
"#,
    );
    let original = bundle.execution_root();
    let root = original.parent().unwrap();
    let home = root.join("home");
    let markers = root.join("markers");
    fs::create_dir(&markers).unwrap();
    if write_partial {
        fs::write(markers.join("write-partial"), "").unwrap();
    }
    fs::write(original.join("plan.txt"), "baseline").unwrap();
    initialize_git_repository(original);
    git(original, &["add", "plan.txt"]);
    git(original, &["commit", "--quiet", "-m", "starting plan"]);

    let mut initial = LiveRun {
        process: path_command(&bundle, &home)
            .args([
                "--input-json",
                "parts",
                r#"[{"name":"prepare"},{"name":"work"}]"#,
            ])
            .env("MARKERS", &markers)
            .env("USEFUL_CREDENTIALS_FILE", home.join("empty-credentials"))
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_buffered()
            .unwrap(),
        release: markers.join("release"),
    };
    super::poll_until(
        "the child to reach the interruption marker",
        || markers.join("ready").exists(),
        |ready| *ready,
    );
    let group = Pid::from_raw(i32::try_from(initial.process.id()).unwrap()).unwrap();
    kill_process_group(group, Signal::KILL).unwrap();
    assert!(!initial.output().status.success());

    let list = success(run(&home, &["list"]));
    let id = list["runs"][0]["id"].as_str().unwrap();
    let restored = root.join("restored");
    let fresh = root.join("fresh");
    if write_partial {
        let record = root.join("abandoned-record");
        success(create(&home, id, &record));
        success(restore(&restored, &record));
        git(
            original,
            &["clone", "--quiet", ".", fresh.to_str().unwrap()],
        );
    }
    let mut resume = run_command(&home, &["resume", id]);
    resume.env("MARKERS", &markers);
    let output = signed_out(resume);
    assert_eq!(
        fs::read_to_string(markers.join("observations")).unwrap(),
        if write_partial {
            "plan=baseline partial=absent\nplan=baseline partial=present\n"
        } else {
            "plan=baseline partial=absent\nplan=baseline partial=absent\n"
        },
        "{output:?}"
    );
    let outcome = completed(&output);
    assert_eq!(outcome["attemptNumber"], 2);
    assert_eq!(outcome["outcome"], "succeeded");
    let directory = Path::new(outcome["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(directory)["outcome"], "landed");
    assert_eq!(fs::read(original.join("plan.txt")).unwrap(), b"baseline");
    let first = directory.join("children/build/000001");
    let second = directory.join("children/build/000002");
    assert_eq!(original.join("partial.txt").exists(), write_partial);
    assert_eq!(ordinals_of(&first), ["000001"]);
    assert_eq!(ordinals_of(&second), ["000001"]);
    assert_eq!(
        step_states(&attempt_result(&second.join("000001"), 2)),
        states(&[("check", "inherited"), ("work", "succeeded")])
    );
    if write_partial {
        fs::rename(original, root.join("lost-checkout")).unwrap();
        fs::remove_file(markers.join("observations")).unwrap();
        let mut handover = run_command(
            &restored,
            &[
                "resume",
                id,
                "--handover",
                "--execution-root",
                fresh.to_str().unwrap(),
            ],
        );
        handover.env("MARKERS", &markers);
        let output = signed_out(handover);
        let terminal = completed(&output);
        let run_directory = Path::new(terminal["runDirectory"].as_str().unwrap());
        assert_eq!(run_record(run_directory)["outcome"], "landed");
        assert_eq!(
            fs::read_to_string(markers.join("observations")).unwrap(),
            "plan=baseline partial=absent\n"
        );
        assert!(fresh.join("prepared.txt").is_file());
        assert!(!fresh.join("partial.txt").exists());
    }
}

#[test]
fn handover_replays_a_stage_workspace_from_its_creator() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
outcomes: [landed, failed]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: design, failed: exit.failed}}
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: design}}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP]
steps:
  check:
    kind: cmd
    command: {argv: [touch, start.txt]}
  open:
    kind: cmd
    workspace: new
    dependsOn: [check]
    command: {argv: [sh, -ec, 'touch brief.txt; echo open >> "$BACKUP/calls"']}
"#,
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
steps:
  draft:
    kind: cmd
    command: {argv: [sh, -ec, 'test -f brief.txt; touch draft.txt; echo draft >> "$BACKUP/calls"']}
  test:
    kind: cmd
    dependsOn: [draft]
    command: {argv: [sh, -ec, 'test -f brief.txt && test -f draft.txt && test "$PHASE" = retry']}
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("BACKUP", &backup).env("PHASE", "initial");
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    assert_eq!(waiting["wait"]["release"]["resumesFrom"], "setup");
    let id = id(&waiting);
    let (other, new) = move_run(&bundle, &home, id);
    let mut retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    retry.env("BACKUP", &backup).env("PHASE", "retry");
    let output = signed_out(retry);
    chained(&output);
    let run = other.join("runs").join(id);
    assert_eq!(run_record(&run)["outcome"], "landed", "{output:?}");
    assert_eq!(
        attempt_result(&run, 2)["continuation"]["fromSteps"],
        serde_json::json!(["setup"])
    );
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\ndraft\nopen\ndraft\n"
    );
}

const RESTORE_STAGE_WORKSPACE: &str = r#"cp "$BACKUP/brief.txt" .; if test -f "$BACKUP/draft.txt"; then cp "$BACKUP/draft.txt" .; fi; echo rebuild >> "$BACKUP/calls""#;

fn marker_gated_stage_workspace_rebuild() -> String {
    format!(
        r#"if test -e "$BACKUP/fail-rebuild"; then touch "$BACKUP/rebuild-failed"; exit 1; fi; {RESTORE_STAGE_WORKSPACE}"#
    )
}

const STAGE_WORKSPACE_TEST: &str =
    r#"test -f brief.txt && test -f draft.txt && test "$PHASE" = retry"#;

/// Holds `test` until the runner is killed, then passes once resumed.
const STAGE_WORKSPACE_ABANDONED_TEST: &str = r#"test -f brief.txt; test -f draft.txt; if test ! -e "$BACKUP/ready"; then touch "$BACKUP/ready"; while test ! -e "$BACKUP/release"; do sleep 1; done; fi"#;

// SC-STEPWS-6
#[test]
fn handover_rebuilds_a_stage_workspace_and_continues_the_failed_child() {
    let (_bundle, retry, run, calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Command(RESTORE_STAGE_WORKSPACE)),
        true,
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
    );
    chained(&signed_out(retry));
    assert_stage_workspace_rebuilt(&run, &calls, StageWorkspaceDesign::Direct, None);
}

// SC-STEPWS-8
#[test]
fn handover_stage_workspace_rebuild_binds_the_failed_childs_last_writer() {
    assert_failed_child_workspace_point(StageWorkspaceDesign::Direct);
}

#[test]
fn handover_stage_workspace_rebuild_binds_the_nested_childs_last_writer() {
    assert_failed_child_workspace_point(StageWorkspaceDesign::Nested);
}

fn assert_failed_child_workspace_point(design: StageWorkspaceDesign) {
    let (_bundle, retry, run, calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Point),
        true,
        WorkspaceCreator::Direct,
        design,
    );
    let point = stage_workspace_point(&run.join(design.writer_run()), "draft");
    chained(&signed_out(retry));
    assert_stage_workspace_rebuilt(&run, &calls, design, Some(&point));
}

// SC-STEPWS-12
#[test]
fn handover_stage_workspace_rebuild_uses_the_checkpoint_from_the_failed_child() {
    assert_stage_workspace_checkpoint_handover(StageWorkspaceDesign::Direct);
}

// SC-STEPWS-13
#[test]
fn handover_stage_workspace_rebuild_uses_the_checkpoint_from_the_nested_child() {
    assert_stage_workspace_checkpoint_handover(StageWorkspaceDesign::Nested);
}

fn assert_stage_workspace_checkpoint_handover(design: StageWorkspaceDesign) {
    let (_bundle, retry, run, calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        true,
        WorkspaceCreator::Direct,
        design,
    );
    let open = stage_workspace_point(&run.join("children/setup/000001"), "open");
    let child = run.join(design.writer_run());
    let draft = stage_workspace_point(&child, "draft");
    let checkpoints = calls.with_file_name("checkpoints");
    assert_eq!(
        fs::read_to_string(&checkpoints).unwrap(),
        format!("{open} creator brief\n{draft} creator brief\n")
    );

    chained(&signed_out(retry));
    assert_stage_workspace_rebuilt(&run, &calls, design, Some(&draft));
    let test = stage_workspace_attempt_point(&child, 2, "test");
    assert_ne!(test, draft);
    assert_eq!(
        fs::read_to_string(&checkpoints).unwrap(),
        format!("{open} creator brief\n{draft} creator brief\n{test} creator brief\n")
    );
}

fn published_stage_workspace(
    rebuild: Option<StageWorkspaceRebuild<'_>>,
) -> (PublishedWaitTree, PathBuf) {
    let bundle = stage_workspace_tree(
        rebuild,
        STAGE_WORKSPACE_TEST,
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
    );
    let root = fs::read_to_string(bundle.source_root().join("workflow.yaml")).unwrap();
    bundle.write_source("workflow.yaml", &format!("name: stageWorkspace\n{root}"));
    let backup = bundle.execution_root().with_file_name("backup");
    fs::create_dir(&backup).unwrap();
    let home = Home::new();
    let report = home.json(&["publish", bundle.source_root().to_str().unwrap()]);
    assert_eq!(report["outcome"], "published", "{report}");
    let definition = report["definition"]["id"].as_str().unwrap().to_owned();
    (
        PublishedWaitTree {
            home,
            bundle,
            definition,
        },
        backup,
    )
}

fn stage_workspace_command(mut command: Command, backup: &Path, phase: &str) -> Output {
    command
        .env("BACKUP", backup)
        .env("CREATOR", "creator")
        .env("PHASE", phase);
    signed_out(command)
}

// SC-STEPWS-15
#[test]
fn upgrade_rebuilds_the_imported_stage_workspace_when_the_successor_resumes() {
    let (published, backup) = published_stage_workspace(Some(StageWorkspaceRebuild::Checkpoint {
        fail_after_draft: false,
    }));
    let home = Some(&published.home);
    let waiting = completed(&stage_workspace_command(
        published.create_command(&published.definition, &["--pause-before", "design"]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "stop", "{waiting}");
    assert_eq!(waiting["wait"]["then"], "design", "{waiting}");
    let predecessor = Path::new(waiting["runDirectory"].as_str().unwrap());
    let creator = "children/setup/000001";
    let open = stage_workspace_point(&predecessor.join(creator), "open");
    let upgraded = completed(&stage_workspace_command(
        control_command(home, "upgrade", id(&waiting), &["--from", "design"]),
        &backup,
        "retry",
    ));
    assert_eq!(upgraded["wait"]["kind"], "stop", "{upgraded}");
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    recorded_as(
        &stage_workspace_command(
            control_command(home, "unpause", id(&upgraded), &[]),
            &backup,
            "retry",
        ),
        "unpause",
        "recorded",
        successor,
    );
    let resumed = stage_workspace_command(
        control_command(home, "resume", id(&upgraded), &[]),
        &backup,
        "retry",
    );
    assert_eq!(run_record(successor)["outcome"], "landed", "{resumed:?}");
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\nrebuild\ndraft\n"
    );
    assert_eq!(
        fs::read_to_string(backup.join("points")).unwrap(),
        format!("{open}\n")
    );
    let state = read_json(&successor.join("state.json"));
    let rebuilds: Vec<_> = state["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|attempt| attempt.get("imported").is_none())
        .filter_map(|attempt| attempt["continuation"].get("workspaceRebuilds"))
        .collect();
    assert_eq!(
        rebuilds,
        [
            &serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt", "point": open}])
        ]
    );
    let workspace = Path::new(creator).join("workspaces/open");
    assert!(successor.join(&workspace).join("draft.txt").is_file());
    assert!(predecessor.join(&workspace).join("brief.txt").is_file());
    assert!(!predecessor.join(&workspace).join("draft.txt").exists());
    for name in ["brief.txt", "draft.txt"] {
        assert!(!published.bundle.execution_root().join(name).exists());
    }
    let design = successor.join("children/design/000001");
    let draft = stage_workspace_point(&design, "draft");
    let test = stage_workspace_point(&design, "test");
    assert_eq!(
        fs::read_to_string(backup.join("checkpoints")).unwrap(),
        format!("{open} creator brief\n{draft} creator brief\n{test} creator brief\n")
    );
}

// SC-STEPWS-16
#[test]
fn successor_handover_rebuilds_the_imported_workspace_at_the_draft_checkpoint() {
    let DirectStageWorkspace {
        _bundle,
        home,
        run,
        child,
        new,
        backup,
    } = moved_stage_workspace_successor();
    let setup = run.join("children/setup/000001");
    let open = stage_workspace_point(&setup, "open");
    let draft = stage_workspace_point(&child, "draft");
    let resumed_attempts = u64::try_from(attempt_count(&run)).unwrap();
    let retry = run_command(
        &home,
        &[
            "retry",
            run.file_name().unwrap().to_str().unwrap(),
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    let output = stage_workspace_command(retry, &backup, "retry");
    chained(&output);
    assert_eq!(run_record(&run)["outcome"], "landed", "{output:?}");
    assert_eq!(
        fs::read_to_string(backup.join("points")).unwrap(),
        format!("{open}\n{draft}\n")
    );
    assert_eq!(
        attempt_result(&run, resumed_attempts + 1)["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt", "point": draft}])
    );
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\nrebuild\ndraft\nrebuild\n"
    );
    assert_eq!(attempt_count(&setup), 1);
    assert_eq!(attempt_count(&child), 2);
    assert_eq!(
        step_states(&attempt_result(&child, 2)),
        states(&[("draft", "inherited"), ("test", "succeeded")])
    );
    let test = stage_workspace_attempt_point(&child, 2, "test");
    assert_ne!(test, draft);
    assert_ne!(test, open);
    assert_eq!(
        fs::read_to_string(backup.join("checkpoints")).unwrap(),
        format!("{open} creator brief\n{draft} creator brief\n{test} creator brief\n")
    );
    for name in ["brief.txt", "draft.txt"] {
        assert_entry_missing(&new.join(name));
    }
}

fn moved_stage_workspace_successor() -> DirectStageWorkspace {
    let (published, backup, upgraded) =
        stage_workspace_successor_at_repair(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        });
    let successor_id = id(&upgraded);
    let (home, new) = move_run(
        &published.bundle,
        Path::new(published.home.path()),
        successor_id,
    );
    let run = home.join("runs").join(successor_id);
    DirectStageWorkspace {
        _bundle: published.bundle,
        home,
        child: run.join("children/design/000001"),
        run,
        new,
        backup,
    }
}

#[test]
fn successor_handover_replays_an_imported_stage_in_a_fresh_child_when_rebuild_fails() {
    let rebuild = marker_gated_stage_workspace_rebuild();
    let (published, backup, upgraded) =
        stage_workspace_successor_at_repair(StageWorkspaceRebuild::Command(&rebuild));
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    let attempts = u64::try_from(attempt_count(successor)).unwrap();
    let calls = backup.join("calls");
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        "open\nrebuild\ndraft\n"
    );
    fs::write(backup.join("fail-rebuild"), "").unwrap();
    let new = published
        .bundle
        .execution_root()
        .with_file_name("execution-b");
    fs::create_dir(&new).unwrap();
    let retry = stage_workspace_command(
        control_command(
            Some(&published.home),
            "retry",
            id(&upgraded),
            &["--execution-root", new.to_str().unwrap(), "--handover"],
        ),
        &backup,
        "retry",
    );
    chained(&retry);
    assert_eq!(run_record(successor)["outcome"], "landed", "{retry:?}");
    assert!(backup.join("rebuild-failed").is_file());
    let result = attempt_result(successor, attempts + 1);
    let rebuilds = result["continuation"]["workspaceRebuilds"]
        .as_array()
        .unwrap();
    assert_eq!(rebuilds.len(), 1, "{result}");
    assert_eq!(rebuilds[0]["stage"], "setup");
    assert_eq!(rebuilds[0]["step"], "open");
    assert_eq!(rebuilds[0]["outcome"], "replayed");
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        "open\nrebuild\ndraft\nopen\ndraft\n"
    );
    assert_eq!(attempt_count(&successor.join("children/setup/000001")), 1);
    let setup = successor.join("children/setup/000002");
    assert_eq!(
        step_states(&attempt_result(&setup, 1)),
        states(&[("open", "succeeded")])
    );
}

fn stage_workspace_successor_at_repair(
    rebuild: StageWorkspaceRebuild<'_>,
) -> (PublishedWaitTree, PathBuf, Value) {
    let (published, backup) = published_stage_workspace(Some(rebuild));
    let home = Some(&published.home);
    let paused = completed(&stage_workspace_command(
        published.create_command(&published.definition, &["--pause-before", "design"]),
        &backup,
        "initial",
    ));
    assert_eq!(paused["wait"]["kind"], "stop", "{paused}");
    assert_eq!(paused["wait"]["then"], "design", "{paused}");
    let design_source = published.bundle.source_root().join("design.yaml");
    let changed = format!(
        "{}# revision 2\n",
        fs::read_to_string(design_source).unwrap()
    );
    published.bundle.write_source("design.yaml", &changed);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);

    let upgraded = completed(&stage_workspace_command(
        control_command(home, "upgrade", id(&paused), &["--from", "design"]),
        &backup,
        "initial",
    ));
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    let successor_id = id(&upgraded);
    recorded_as(
        &stage_workspace_command(
            control_command(home, "unpause", successor_id, &[]),
            &backup,
            "initial",
        ),
        "unpause",
        "recorded",
        successor,
    );
    let waiting = completed(&stage_workspace_command(
        control_command(home, "resume", successor_id, &[]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["then"], "design", "{waiting}");
    assert_eq!(run_record(successor)["revision"], 2);
    (published, backup, upgraded)
}

#[test]
fn upgrade_rebuilds_the_imported_stage_workspace_and_runs_a_fresh_design_child() {
    let (published, backup) = published_stage_workspace(Some(StageWorkspaceRebuild::Checkpoint {
        fail_after_draft: false,
    }));
    let waiting = completed(&stage_workspace_command(
        published.create_command(&published.definition, &[]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    let predecessor = Path::new(waiting["runDirectory"].as_str().unwrap());
    let open = stage_workspace_point(&predecessor.join("children/setup/000001"), "open");
    let first_design = "children/design/000001";
    let first_draft = stage_workspace_point(&predecessor.join(first_design), "draft");
    assert_eq!(
        fs::read_to_string(backup.join("checkpoints")).unwrap(),
        format!("{open} creator brief\n{first_draft} creator brief\n")
    );
    let upgraded = completed(&stage_workspace_command(
        control_command(
            Some(&published.home),
            "upgrade",
            id(&waiting),
            &["--from", "design"],
        ),
        &backup,
        "retry",
    ));
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(successor)["outcome"], "landed", "{upgraded}");
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\ndraft\nrebuild\ndraft\n"
    );
    assert_eq!(
        fs::read_to_string(backup.join("points")).unwrap(),
        format!("{open}\n")
    );
    assert_eq!(attempt_count(&successor.join(first_design)), 1);
    let design = successor.join("children/design/000002");
    assert_eq!(
        step_states(&attempt_result(&design, 1)),
        states(&[("draft", "succeeded"), ("test", "succeeded")])
    );
}

#[test]
fn retry_rebuilds_the_stage_workspace_for_a_successors_carried_wait() {
    let (published, backup) = published_stage_workspace(Some(StageWorkspaceRebuild::Checkpoint {
        fail_after_draft: false,
    }));
    let home = Some(&published.home);
    let waiting = completed(&stage_workspace_command(
        published.create_command(&published.definition, &[]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    let predecessor = Path::new(waiting["runDirectory"].as_str().unwrap());
    let creator = "children/setup/000001";
    let open = stage_workspace_point(&predecessor.join(creator), "open");
    let first_draft = stage_workspace_point(&predecessor.join("children/design/000001"), "draft");
    let calls = backup.join("calls");
    let checkpoints = backup.join("checkpoints");
    let initial_checkpoints = format!("{open} creator brief\n{first_draft} creator brief\n");
    assert_eq!(
        fs::read_to_string(&checkpoints).unwrap(),
        initial_checkpoints
    );

    let design_source = published.bundle.source_root().join("design.yaml");
    let changed = format!(
        "{}# revision 2\n",
        fs::read_to_string(design_source).unwrap()
    );
    published.bundle.write_source("design.yaml", &changed);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let upgraded = completed(&stage_workspace_command(
        control_command(home, "upgrade", id(&waiting), &[]),
        &backup,
        "retry",
    ));
    assert_eq!(upgraded["outcome"], "upgraded", "{upgraded}");
    assert_eq!(upgraded["wait"], waiting["wait"], "{upgraded}");
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    assert_eq!(attempt_count(successor), attempt_count(predecessor));
    assert_eq!(fs::read_to_string(&calls).unwrap(), "open\ndraft\n");
    assert_entry_missing(&successor.join(creator).join("workspaces"));

    // The open checkpoint can restore the brief. The fresh design child writes the draft.
    fs::remove_file(backup.join("draft.txt")).unwrap();
    let retry = stage_workspace_command(
        control_command(home, "retry", id(&upgraded), &[]),
        &backup,
        "retry",
    );
    chained(&retry);
    assert_eq!(run_record(successor)["outcome"], "landed", "{retry:?}");
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        "open\ndraft\nrebuild\ndraft\n"
    );
    assert_eq!(
        fs::read_to_string(backup.join("points")).unwrap(),
        format!("{open}\n")
    );
    let design = successor.join("children/design/000002");
    assert_eq!(
        step_states(&attempt_result(&design, 1)),
        states(&[("draft", "succeeded"), ("test", "succeeded")])
    );
    let draft = stage_workspace_point(&design, "draft");
    let test = stage_workspace_point(&design, "test");
    assert_eq!(
        fs::read_to_string(&checkpoints).unwrap(),
        format!("{initial_checkpoints}{draft} creator brief\n{test} creator brief\n")
    );
    let workspace = successor.join(creator).join("workspaces/open");
    for name in ["brief.txt", "draft.txt"] {
        assert!(workspace.join(name).is_file());
        assert_entry_missing(&published.bundle.execution_root().join(name));
    }
}

#[test]
fn upgrade_refuses_an_unrebuildable_stage_workspace_before_creating_a_successor() {
    let (published, backup) = published_stage_workspace(None);
    let home = Some(&published.home);
    let waiting = completed(&stage_workspace_command(
        published.create_command(&published.definition, &[]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    let predecessor = Path::new(waiting["runDirectory"].as_str().unwrap());
    let paths = [predecessor.join("run.json"), predecessor.join("state.json")];
    let before = paths.each_ref().map(|path| fs::read(path).unwrap());

    let rejected = tree_rejection(&stage_workspace_command(
        control_command(home, "upgrade", id(&waiting), &["--from", "design"]),
        &backup,
        "retry",
    ));
    assert_eq!(rejected["command"], "useful workflow run upgrade");
    assert_eq!(rejected["phase"], "successor", "{rejected}");
    let diagnostics = rejected["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{rejected}");
    assert_eq!(diagnostics[0]["code"], "workspace_unresolved", "{rejected}");
    assert!(
        diagnostics[0]["message"]
            .as_str()
            .unwrap()
            .contains("setup"),
        "{rejected}"
    );
    let directories = fs::read_dir(predecessor.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    assert_eq!(directories, [predecessor]);
    assert_eq!(paths.each_ref().map(|path| fs::read(path).unwrap()), before);

    let upgraded = completed(&stage_workspace_command(
        control_command(home, "upgrade", id(&waiting), &["--from", "setup"]),
        &backup,
        "retry",
    ));
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(successor)["outcome"], "landed", "{upgraded}");
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\ndraft\nopen\ndraft\n"
    );
}

#[test]
fn upgrade_with_a_failed_stage_workspace_rebuild_can_retry_from_the_creator() {
    let (published, backup) =
        published_stage_workspace(Some(StageWorkspaceRebuild::Command("false")));
    let home = Some(&published.home);
    let waiting = completed(&stage_workspace_command(
        published.create_command(&published.definition, &[]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    let predecessor = Path::new(waiting["runDirectory"].as_str().unwrap());

    let rejected = tree_rejection(&stage_workspace_command(
        control_command(home, "upgrade", id(&waiting), &["--from", "design"]),
        &backup,
        "retry",
    ));
    assert_eq!(rejected["phase"], "continuation", "{rejected}");
    let diagnostic = &rejected["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "continuation_execution_root_unavailable",
        "{rejected}"
    );
    let predecessor_record = run_record(predecessor);
    let successor_id = predecessor_record["successor"].as_str().unwrap();
    let successor = predecessor.with_file_name(successor_id);
    assert!(
        diagnostic["message"].as_str().unwrap().contains(&format!(
            "useful workflow run retry {successor_id} --from setup"
        )),
        "{rejected}"
    );
    let state = read_json(&successor.join("state.json"));
    assert!(
        state["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|attempt| attempt.get("imported").is_some()),
        "{state}"
    );
    assert_entry_missing(&successor.join("children/setup/000001/workspaces/open"));
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\ndraft\n"
    );

    let retry = stage_workspace_command(
        control_command(home, "retry", successor_id, &["--from", "setup"]),
        &backup,
        "retry",
    );
    chained(&retry);
    assert_eq!(run_record(&successor)["outcome"], "landed", "{retry:?}");
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\ndraft\nopen\ndraft\n"
    );
}

#[test]
fn retry_rebuilds_an_imported_stage_workspace_under_a_successor_child_it_continues() {
    let (published, backup, upgraded) =
        missing_imported_workspace_successor(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        });
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    let design = successor.join("children/design/000002");
    let open = stage_workspace_point(&successor.join("children/setup/000001"), "open");
    let draft = stage_workspace_point(&design, "draft");
    assert_ne!(open, draft);
    let calls = backup.join("calls");
    let calls_before = fs::read_to_string(&calls).unwrap();

    let retry = stage_workspace_command(
        control_command(Some(&published.home), "retry", id(&upgraded), &[]),
        &backup,
        "retry",
    );
    chained(&retry);
    assert_eq!(run_record(successor)["outcome"], "landed", "{retry:?}");
    assert_eq!(
        fs::read_to_string(backup.join("points")).unwrap(),
        format!("{open}\n{draft}\n")
    );
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        format!("{calls_before}rebuild\n")
    );
    assert_eq!(attempt_count(&design), 2);
    assert_eq!(
        step_states(&attempt_result(&design, 2)),
        states(&[("draft", "inherited"), ("test", "succeeded")])
    );
}

#[test]
fn retry_refuses_a_failed_imported_stage_workspace_rebuild_under_a_successor_child() {
    let rebuild = marker_gated_stage_workspace_rebuild();
    let (published, backup, upgraded) =
        missing_imported_workspace_successor(StageWorkspaceRebuild::Command(&rebuild));
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    let design = successor.join("children/design/000002");
    let attempts = attempt_count(successor);
    let home = Some(&published.home);
    fs::write(backup.join("fail-rebuild"), "").unwrap();

    let rejected = tree_rejection(&stage_workspace_command(
        control_command(home, "retry", id(&upgraded), &[]),
        &backup,
        "retry",
    ));
    assert_eq!(rejected["phase"], "continuation", "{rejected}");
    assert_eq!(
        rejected["diagnostics"][0]["code"], "continuation_execution_root_unavailable",
        "{rejected}"
    );
    assert!(backup.join("rebuild-failed").is_file());
    assert_eq!(attempt_count(successor), attempts);
    assert_eq!(attempt_count(&design), 1);

    let retry = stage_workspace_command(
        control_command(home, "retry", id(&upgraded), &["--from", "setup"]),
        &backup,
        "retry",
    );
    chained(&retry);
    assert_eq!(run_record(successor)["outcome"], "landed", "{retry:?}");
}

fn missing_imported_workspace_successor(
    rebuild: StageWorkspaceRebuild<'_>,
) -> (PublishedWaitTree, PathBuf, Value) {
    let (published, backup) = published_stage_workspace(Some(rebuild));
    let home = Some(&published.home);
    let waiting = completed(&stage_workspace_command(
        published.create_command(&published.definition, &[]),
        &backup,
        "initial",
    ));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    let upgraded = completed(&stage_workspace_command(
        control_command(home, "upgrade", id(&waiting), &["--from", "design"]),
        &backup,
        "initial",
    ));
    assert_eq!(upgraded["wait"]["kind"], "repair", "{upgraded}");
    let successor = Path::new(upgraded["runDirectory"].as_str().unwrap());
    let design = successor.join("children/design/000002");
    assert_eq!(
        step_states(&attempt_result(&design, 1)),
        states(&[("draft", "succeeded"), ("test", "failed")])
    );
    let workspaces = successor.join("children/setup/000001/workspaces");
    fs::remove_dir_all(&workspaces).unwrap();
    (published, backup, upgraded)
}

#[test]
fn stage_workspace_checkpoint_failure_prevents_the_next_child_step() {
    let bundle = stage_workspace_tree(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: true,
        }),
        r#"touch "$BACKUP/test-started"; false"#,
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("BACKUP", &backup).env("CREATOR", "creator");
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    let child = home
        .join("runs")
        .join(id(&waiting))
        .join(StageWorkspaceDesign::Direct.writer_run());
    let state = read_json(&child.join("state.json"));
    let steps = &state["attempts"][0]["progress"]["steps"];
    let draft = &steps[0];
    assert_eq!(draft["id"], "draft");
    assert_eq!(draft["state"], "failed");
    assert_eq!(draft["detail"]["phase"], "checkpoint");
    assert_eq!(draft["detail"]["code"], "workspace_checkpoint_failed");
    assert_eq!(draft["detail"]["exitCode"], 1);
    assert!(!backup.join("test-started").exists());
}

#[test]
fn stage_workspace_checkpoint_runs_after_a_writing_edge_finalizer() {
    let design = StageWorkspaceDesign::NestedWithFinalizer;
    let bundle = stage_workspace_tree(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        STAGE_WORKSPACE_TEST,
        WorkspaceCreator::Direct,
        design,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .env("BACKUP", &backup)
        .env("PHASE", "retry")
        .env("CREATOR", "creator");
    let finished = completed(&signed_out(initial));
    assert_eq!(finished["outcome"], "succeeded");
    let run = home.join("runs").join(id(&finished));
    assert_eq!(run_record(&run)["outcome"], "landed");
    let open = stage_workspace_point(&run.join("children/setup/000001"), "open");
    let inner = run.join(design.writer_run());
    let draft = stage_workspace_point(&inner, "draft");
    let test = stage_workspace_point(&inner, "test");
    let seal = stage_workspace_point(&run.join("children/design/000001"), "seal");
    let publish = stage_workspace_point(&run, "publish");
    assert!(
        run.join("children/setup/000001/workspaces/open/published.txt")
            .is_file()
    );
    assert_eq!(
        fs::read_to_string(backup.join("checkpoints")).unwrap(),
        format!(
            "{open} creator brief\n{draft} creator brief\n{test} creator brief\n{seal} creator brief\n{publish} creator brief\n"
        )
    );
}

#[test]
fn edge_finalizers_without_a_workspace_checkpoint_write_one_at_a_time() {
    use std::process::Stdio;

    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [GATE]
outcomes: [landed, failed]
steps:
  work: {kind: workflow, workflow: work.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
finalizers:
  alpha:
    kind: cmd
    when: [succeeded]
    command:
      argv:
        - sh
        - -ec
        - |
          echo alpha-start >> "$GATE/writers"
          touch "$GATE/ready"
          while [ ! -e "$GATE/release" ]; do sleep 0.1; done
          echo alpha-end >> "$GATE/writers"
  zeta:
    kind: cmd
    when: [succeeded]
    command: {argv: [sh, -ec, 'echo zeta >> "$GATE/writers"']}
"#,
    );
    bundle.write_source(
        "work.yaml",
        "schemaVersion: 1\nsteps:\n  only: {kind: cmd, command: {argv: [\"true\"]}}\n",
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    let gate = root.join("gate");
    fs::create_dir(&gate).unwrap();
    let mut live = LiveRun {
        process: path_command(&bundle, &home)
            .args(["--max-parallel", "2"])
            .env("GATE", &gate)
            .env("USEFUL_CREDENTIALS_FILE", home.join("empty-credentials"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: gate.join("release"),
    };
    super::workflow_scheduling::wait_for_file(&gate.join("ready"));
    fs::write(&live.release, "").unwrap();
    assert_eq!(completed(&live.output())["outcome"], "succeeded");
    assert_eq!(
        fs::read_to_string(gate.join("writers")).unwrap(),
        "alpha-start\nalpha-end\nzeta\n"
    );
}

#[test]
fn stage_workspace_checkpoint_runs_when_retry_enters_the_child_directly() {
    let design = StageWorkspaceDesign::Direct;
    let bundle = stage_workspace_tree(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        STAGE_WORKSPACE_TEST,
        WorkspaceCreator::Direct,
        design,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .env("BACKUP", &backup)
        .env("PHASE", "initial")
        .env("CREATOR", "creator");
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    let run = home.join("runs").join(id(&waiting));
    let open = stage_workspace_point(&run.join("children/setup/000001"), "open");
    let child = run.join(design.writer_run());
    let draft = stage_workspace_point(&child, "draft");
    let mut retry = run_command(&home, &["retry", child.to_str().unwrap()]);
    retry
        .env("BACKUP", &backup)
        .env("PHASE", "retry")
        .env("CREATOR", "direct");
    assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
    let test = stage_workspace_attempt_point(&child, 2, "test");
    assert_ne!(test, draft);
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "open\ndraft\n"
    );
    assert_eq!(
        fs::read_to_string(backup.join("checkpoints")).unwrap(),
        format!("{open} creator brief\n{draft} creator brief\n{test} direct brief\n")
    );
}

#[test]
fn direct_child_handover_on_a_renamed_restored_record_is_refused_before_any_writer() {
    let restored = restored_direct_stage_workspace(None, StageWorkspaceDesign::Direct);
    assert_direct_child_handover_refused(
        signed_out(restored.retry(None, "retry")),
        &restored,
        "continuation_execution_root_unavailable",
    );
}

// SC-STEPWS-14
#[test]
fn direct_child_handover_rebuilds_the_inherited_workspace_on_a_restored_record() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        StageWorkspaceDesign::Direct,
    );
    assert_direct_child_workspace_rebuilt(&restored, Some("test"), false);
}

#[test]
fn direct_child_handover_rebuilds_an_imported_creator_on_a_restored_successor() {
    let restored = moved_stage_workspace_successor();
    assert_direct_child_workspace_rebuilt(&restored, Some("test"), true);
}

#[test]
fn direct_child_handover_runs_a_rebuild_program_from_the_restored_tree() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Programs),
        StageWorkspaceDesign::Direct,
    );
    assert_direct_child_workspace_rebuilt(&restored, Some("test"), false);

    completed(&signed_out(restored.parent_handover()));
    assert_eq!(run_record(&restored.run)["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(restored.backup.join("calls")).unwrap(),
        "open\ndraft\nrebuild\nrebuild\n"
    );
    assert_eq!(
        attempt_count(&restored.run.join("children/setup/000001")),
        1
    );
    assert_eq!(attempt_count(&restored.child), 2);
}

#[test]
fn direct_child_handover_rebuilds_the_inherited_workspace_in_place() {
    let (bundle, home, backup, waiting) = direct_stage_workspace(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        None,
        StageWorkspaceDesign::Direct,
    );
    let run = home.join("runs").join(id(&waiting));
    let new = home.with_file_name("execution-b");
    fs::create_dir(&new).unwrap();
    let in_place = DirectStageWorkspace {
        _bundle: bundle,
        home,
        child: run.join("children/design/000001"),
        run,
        new,
        backup,
    };
    assert_direct_child_workspace_rebuilt(&in_place, None, false);
}

#[test]
fn direct_child_handover_is_refused_when_the_inherited_workspace_rebuild_fails() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Command("exit 1")),
        StageWorkspaceDesign::Direct,
    );
    assert_direct_child_handover_refused(
        signed_out(restored.retry(Some("test"), "retry")),
        &restored,
        "continuation_execution_root_unavailable",
    );
}

#[test]
fn direct_child_handover_keeps_the_host_failure_code_of_the_inherited_workspace_rebuild() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Command("exit 75")),
        StageWorkspaceDesign::Direct,
    );
    assert_direct_child_handover_refused(
        signed_out(restored.retry(Some("test"), "retry")),
        &restored,
        "continuation_workspace_rebuild_host_failed",
    );
}

/// The nested run wrote the draft, so a rebuild bound for the stage-calling child
/// alone would restore the creator's point and lose it.
#[test]
fn direct_child_handover_is_refused_for_a_child_that_calls_workflows() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        StageWorkspaceDesign::Nested,
    );
    assert_direct_child_handover_refused(
        signed_out(restored.retry(None, "retry")),
        &restored,
        "continuation_execution_root_unavailable",
    );
}

#[test]
fn direct_child_handover_binds_the_writer_before_the_child_when_it_inherits_none() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        StageWorkspaceDesign::Direct,
    );
    let open = stage_workspace_point(&restored.run.join("children/setup/000001"), "open");
    let first_draft = stage_workspace_point(&restored.child, "draft");
    let points = restored.backup.join("points");

    let output = signed_out(restored.retry(Some("draft"), "initial"));
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], "failed", "{terminal}");
    assert_eq!(fs::read_to_string(&points).unwrap(), format!("{open}\n"));
    let result = attempt_result(&restored.child, 2);
    assert_eq!(
        result["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt", "point": open}])
    );
    assert_eq!(
        step_states(&result),
        states(&[("draft", "succeeded"), ("test", "failed")])
    );
    let draft = stage_workspace_attempt_point(&restored.child, 2, "draft");
    assert_ne!(draft, first_draft);
    assert!(
        fs::read_to_string(restored.backup.join("checkpoints"))
            .unwrap()
            .ends_with(&format!("{draft} direct brief\n"))
    );
    assert!(fs::read_dir(&restored.new).unwrap().next().is_none());

    completed(&signed_out(restored.parent_handover()));
    assert_eq!(run_record(&restored.run)["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(points).unwrap(),
        format!("{open}\n{draft}\n")
    );
    assert_eq!(
        step_states(&attempt_result(&restored.child, 3)),
        states(&[("draft", "inherited"), ("test", "succeeded")])
    );
}

#[test]
fn parent_handover_after_a_direct_child_handover_rebuilds_from_the_childs_last_writer() {
    let restored = restored_direct_stage_workspace(
        Some(StageWorkspaceRebuild::Snapshot),
        StageWorkspaceDesign::DirectWithVerify,
    );
    let draft = stage_workspace_point(&restored.child, "draft");
    let terminal = completed(&signed_out(restored.retry(Some("test"), "retry")));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let test = stage_workspace_attempt_point(&restored.child, 2, "test");
    assert_ne!(test, draft);

    completed(&signed_out(restored.parent_handover()));
    let parent_record = run_record(&restored.run);
    assert_eq!(
        fs::read_to_string(restored.backup.join("points")).unwrap(),
        format!("{draft}\n{test}\n"),
        "parent run record: {parent_record}"
    );
    assert_eq!(parent_record["outcome"], "landed");
    let result = attempt_result(&restored.run, 2);
    assert_eq!(
        result["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt", "point": test}])
    );
    assert_eq!(
        step_states(&result),
        states(&[
            ("setup", "inherited"),
            ("design", "succeeded"),
            ("verify", "succeeded"),
        ])
    );
    assert_eq!(
        fs::read_to_string(restored.backup.join("calls")).unwrap(),
        "open\ndraft\nrebuild\nrebuild\n"
    );
    assert_eq!(
        ordinals_of(&restored.run.join("children/design")),
        ["000001"]
    );
    assert_eq!(attempt_count(&restored.child), 2);
}

struct DirectStageWorkspace {
    _bundle: TreeBundle,
    home: PathBuf,
    run: PathBuf,
    child: PathBuf,
    new: PathBuf,
    backup: PathBuf,
}

impl DirectStageWorkspace {
    fn retry(&self, from: Option<&str>, phase: &str) -> Command {
        let mut retry = run_command(
            &self.home,
            &[
                "retry",
                self.child.to_str().unwrap(),
                "--execution-root",
                self.new.to_str().unwrap(),
                "--handover",
            ],
        );
        if let Some(step) = from {
            retry.args(["--from", step]);
        }
        retry
            .env("BACKUP", &self.backup)
            .env("PHASE", phase)
            .env("CREATOR", "direct");
        retry
    }

    fn parent_handover(&self) -> Command {
        let new = self.new.with_file_name("execution-c");
        fs::create_dir(&new).unwrap();
        let mut retry = run_command(
            &self.home,
            &[
                "retry",
                self.run.to_str().unwrap(),
                "--execution-root",
                new.to_str().unwrap(),
                "--handover",
            ],
        );
        retry
            .env("BACKUP", &self.backup)
            .env("PHASE", "retry")
            .env("CREATOR", "creator");
        retry
    }
}

fn direct_stage_workspace(
    rebuild: Option<StageWorkspaceRebuild<'_>>,
    run_name: Option<&str>,
    design: StageWorkspaceDesign,
) -> (TreeBundle, PathBuf, PathBuf, Value) {
    let bundle = stage_workspace_tree(
        rebuild,
        STAGE_WORKSPACE_TEST,
        WorkspaceCreator::Direct,
        design,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    fs::create_dir(&home).unwrap();
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    if let Some(name) = run_name {
        initial.arg("--run-dir").arg(root.join(name));
    }
    initial
        .env("BACKUP", &backup)
        .env("PHASE", "initial")
        .env("CREATOR", "creator");
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    (bundle, home, backup, waiting)
}

fn restored_direct_stage_workspace(
    rebuild: Option<StageWorkspaceRebuild<'_>>,
    design: StageWorkspaceDesign,
) -> DirectStageWorkspace {
    let (bundle, home, backup, _) = direct_stage_workspace(rebuild, Some("run"), design);
    let root = bundle.execution_root().parent().unwrap();
    let run = root.join("run");
    let record = root.join("record");
    let other = root.join("home-b");
    let new = root.join("execution-b");
    fs::create_dir(&other).unwrap();
    fs::create_dir(&new).unwrap();
    success(create(&home, run.to_str().unwrap(), &record));
    let restored = success(restore(&other, &record));
    let restored_run = PathBuf::from(restored["runDirectory"].as_str().unwrap());
    assert_ne!(restored_run.file_name(), run.file_name());
    discard_source_host(&bundle, &home);
    assert!(
        Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&run)
            .status()
            .unwrap()
            .success()
    );
    fs::remove_dir_all(run).unwrap();

    DirectStageWorkspace {
        _bundle: bundle,
        home: other,
        child: restored_run.join("children/design/000001"),
        run: restored_run,
        new,
        backup,
    }
}

fn assert_direct_child_workspace_rebuilt(
    workspace: &DirectStageWorkspace,
    from: Option<&str>,
    rebuilt_before_handover: bool,
) {
    let creator = workspace.run.join("children/setup/000001");
    let open = stage_workspace_point(&creator, "open");
    let draft = stage_workspace_point(&workspace.child, "draft");

    let output = signed_out(workspace.retry(from, "retry"));
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        fs::read_to_string(workspace.backup.join("points")).unwrap(),
        if rebuilt_before_handover {
            format!("{open}\n{draft}\n")
        } else {
            format!("{draft}\n")
        }
    );
    let result = attempt_result(&workspace.child, 2);
    assert_eq!(
        result["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt", "point": draft}])
    );
    assert_eq!(
        step_states(&result),
        states(&[("draft", "inherited"), ("test", "succeeded")])
    );
    let test = stage_workspace_attempt_point(&workspace.child, 2, "test");
    assert_ne!(test, draft);
    assert_eq!(
        fs::read_to_string(workspace.backup.join("checkpoints")).unwrap(),
        format!("{open} creator brief\n{draft} creator brief\n{test} direct brief\n")
    );
    assert_eq!(
        fs::read_to_string(workspace.backup.join("calls")).unwrap(),
        if rebuilt_before_handover {
            "open\nrebuild\ndraft\nrebuild\n"
        } else {
            "open\ndraft\nrebuild\n"
        }
    );
    assert_eq!(attempt_count(&workspace.child), 2);
    assert_eq!(attempt_count(&creator), 1);
    assert!(fs::read_dir(&workspace.new).unwrap().next().is_none());
}

fn assert_direct_child_handover_refused(
    output: std::process::Output,
    workspace: &DirectStageWorkspace,
    code: &str,
) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["outcome"], "rejected", "{terminal}");
    assert_eq!(terminal["diagnostics"][0]["code"], code, "{terminal}");
    assert_eq!(attempt_count(&workspace.child), 1);
    assert_eq!(
        fs::read_to_string(workspace.backup.join("calls")).unwrap(),
        "open\ndraft\n"
    );
}

#[test]
fn an_unresolved_stage_workspace_checkpoint_fails_the_next_writer() {
    let design = StageWorkspaceDesign::Direct;
    let bundle = stage_workspace_tree(
        Some(StageWorkspaceRebuild::Checkpoint {
            fail_after_draft: false,
        }),
        STAGE_WORKSPACE_TEST,
        WorkspaceCreator::Direct,
        design,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .env("BACKUP", &backup)
        .env("PHASE", "initial")
        .env("CREATOR", "creator");
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    let run = home.join("runs").join(id(&waiting));
    let child = run.join(design.writer_run());
    // The creating run's tree copy no longer matches its record.
    let copy = run.join("children/setup/000001/workflow/tree");
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(copy.join("added.yaml"), "").unwrap();
    let saved = fs::read_to_string(backup.join("checkpoints")).unwrap();

    let mut retry = run_command(&home, &["retry", child.to_str().unwrap()]);
    retry
        .env("BACKUP", &backup)
        .env("PHASE", "retry")
        .env("CREATOR", "creator");
    let output = signed_out(retry);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    let test = terminal["result"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "test")
        .unwrap();
    assert_eq!(test["state"], "failed", "{terminal}");
    assert_eq!(test["detail"]["phase"], "checkpoint");
    assert_eq!(test["detail"]["code"], "workspace_checkpoint_failed");
    assert_eq!(test["diagnostic"]["launchFailure"], "tree_copy_modified");
    assert_eq!(
        fs::read_to_string(backup.join("checkpoints")).unwrap(),
        saved
    );
}

#[test]
fn handover_stage_workspace_rebuild_binds_the_creator_while_the_failed_writer_was_running() {
    assert_abandoned_child_workspace_point(
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Interrupted,
        "children/setup/000001",
        "open",
    );
}

#[test]
fn handover_stage_workspace_rebuild_binds_a_creator_in_a_nested_child() {
    assert_abandoned_child_workspace_point(
        WorkspaceCreator::Nested,
        StageWorkspaceDesign::Interrupted,
        "children/setup/000001/children/inner/000001",
        "open",
    );
}

#[test]
fn handover_stage_workspace_rebuild_binds_the_writer_between_creator_and_failed_child() {
    assert_abandoned_child_workspace_point(
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::InterruptedAfterPolish,
        "children/polish/000001",
        "seal",
    );
}

#[test]
fn handover_stage_workspace_rebuild_binds_the_writer_the_abandoned_child_inherits() {
    assert_abandoned_child_workspace_point(
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
        "children/design/000001",
        "draft",
    );
}

/// The runner is lost in the design child: inside `draft` for an interrupted design,
/// otherwise inside `test`, after `draft` completed.
fn assert_abandoned_child_workspace_point(
    creator: WorkspaceCreator,
    design: StageWorkspaceDesign,
    writer_run: &str,
    writer: &str,
) {
    let design_test = match design {
        StageWorkspaceDesign::Direct => STAGE_WORKSPACE_ABANDONED_TEST,
        _ => STAGE_WORKSPACE_TEST,
    };
    let bundle = stage_workspace_tree(
        Some(StageWorkspaceRebuild::Point),
        design_test,
        creator,
        design,
    );
    let (resume, run, calls) = stage_workspace_resume_abandoned(&bundle);
    let point = stage_workspace_point(&run.join(writer_run), writer);
    assert_eq!(completed(&signed_out(resume))["attemptNumber"], 2);
    assert_stage_workspace_rebuilt(&run, &calls, design, Some(&point));
}

#[test]
fn handover_stage_workspace_rebuild_binds_the_writer_of_a_kept_fan_out_element() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
outcomes: [landed, failed]
inputs: {parts: {kind: json}}
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: build, failed: exit.failed}}
  build:
    kind: workflow
    workflow: build.yaml
    forEach: inputs.parts
    inputs: {part: {ref: item.name}}
    on: {succeeded: merge, failed: {wait: repair, runner: release, then: build}}
  merge: {kind: workflow, workflow: merge.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "merge.yaml",
        "schemaVersion: 1\nsteps:\n  merge: {kind: cmd, workspace: none, command: {argv: ['true']}}\n",
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP]
steps:
  open:
    kind: cmd
    workspace: {type: new, rebuild: {inputs: {point: {ref: workspace.point}}, environmentPassthrough: [BACKUP], argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/point" >> "$BACKUP/points"; echo >> "$BACKUP/points"; cp "$BACKUP/brief.txt" "$BACKUP/first.txt" .']}}
    command: {argv: [sh, -ec, 'touch brief.txt; cp brief.txt "$BACKUP"']}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
inputs: {part: {kind: text}}
steps:
  work:
    kind: cmd
    inputs: {part: {ref: inputs.part}}
    command:
      argv:
        - sh
        - -ec
        - |
          part=$(cat "$USEFUL_STEP_INPUTS/values/part")
          test -f brief.txt
          if test "$part" = second; then test -f first.txt; test "$PHASE" = retry; fi
          touch "$part.txt"; cp "$part.txt" "$BACKUP"; echo "$part" >> "$BACKUP/calls"
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .args([
            "--input-json",
            "parts",
            r#"[{"name":"first"},{"name":"second"}]"#,
        ])
        .env("BACKUP", &backup)
        .env("PHASE", "initial");
    let waiting = completed(&signed_out(initial));
    assert_eq!(
        waiting["wait"]["step"],
        serde_json::json!(["build", {"item": 2}])
    );
    let id = id(&waiting);
    let (other, new) = move_run(&bundle, &home, id);
    let run = other.join("runs").join(id);
    let point = stage_workspace_point(&run.join("children/build/000001/000001"), "work");
    let mut retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    retry.env("BACKUP", &backup).env("PHASE", "retry");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        attempt_result(&run, 2)["continuation"]["workspaceRebuilds"],
        serde_json::json!([{"stage": "setup", "step": "open", "outcome": "rebuilt", "point": point}])
    );
    // The first element keeps its attempt; only the failed element's writer runs again.
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "first\nsecond\n"
    );
    assert_eq!(attempt_count(&run.join("children/build/000001/000001")), 1);
}

/// The key the first attempt of `run` recorded for `writer`, a step or a finalizer.
fn stage_workspace_point(run: &Path, writer: &str) -> String {
    stage_workspace_attempt_point(run, 1, writer)
}

fn stage_workspace_attempt_point(run: &Path, number: usize, writer: &str) -> String {
    let state = read_json(&run.join("state.json"));
    let attempt = &state["attempts"][number - 1];
    [
        &attempt["progress"]["steps"],
        &attempt["finalization"]["finalizers"],
    ]
    .into_iter()
    .filter_map(Value::as_array)
    .flatten()
    .find(|node| node["id"] == writer)
    .unwrap()["point"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn handover_rebuilds_a_stage_workspace_and_continues_the_abandoned_child() {
    let bundle = stage_workspace_tree(
        Some(StageWorkspaceRebuild::Command(RESTORE_STAGE_WORKSPACE)),
        STAGE_WORKSPACE_ABANDONED_TEST,
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
    );
    let (resume, run, calls) = stage_workspace_resume_abandoned(&bundle);
    assert_eq!(completed(&signed_out(resume))["attemptNumber"], 2);
    assert_stage_workspace_rebuilt(&run, &calls, StageWorkspaceDesign::Direct, None);
}

fn stage_workspace_resume_abandoned(bundle: &TreeBundle) -> (Command, PathBuf, PathBuf) {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    use rustix::process::{Pid, Signal, kill_process_group};

    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = LiveRun {
        process: path_command(bundle, &home)
            .env("BACKUP", &backup)
            .env("USEFUL_CREDENTIALS_FILE", home.join("empty-credentials"))
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_buffered()
            .unwrap(),
        release: backup.join("release"),
    };
    super::poll_until(
        "the design child to reach the interruption marker",
        || backup.join("ready").is_file(),
        |ready| *ready,
    );
    let group = Pid::from_raw(i32::try_from(initial.process.id()).unwrap()).unwrap();
    kill_process_group(group, Signal::KILL).unwrap();
    assert!(!initial.output().status.success());

    let list = success(run(&home, &["list"]));
    let id = list["runs"][0]["id"].as_str().unwrap();
    let (other, new) = move_run(bundle, &home, id);
    let mut resume = run_command(
        &other,
        &[
            "resume",
            id,
            "--handover",
            "--execution-root",
            new.to_str().unwrap(),
        ],
    );
    resume.env("BACKUP", &backup).env("PHASE", "retry");
    (resume, other.join("runs").join(id), backup.join("calls"))
}

#[test]
fn handover_replays_the_creating_stage_when_its_workspace_rebuild_fails() {
    assert_failed_stage_workspace_rebuild_replays(WorkspaceCreator::Direct);
}

#[test]
fn handover_replays_the_creating_stage_when_its_nested_workspace_rebuild_fails() {
    assert_failed_stage_workspace_rebuild_replays(WorkspaceCreator::Nested);
}

fn assert_failed_stage_workspace_rebuild_replays(creator: WorkspaceCreator) {
    let (_control_bundle, retry, control, control_calls) =
        stage_workspace_retry(None, true, creator, StageWorkspaceDesign::Direct);
    chained(&signed_out(retry));
    let (_bundle, retry, run, calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Command("exit 1")),
        true,
        creator,
        StageWorkspaceDesign::Direct,
    );
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(calls).unwrap(),
        fs::read_to_string(control_calls).unwrap()
    );
    let continuation = &attempt_result(&run, 2)["continuation"];
    let control_continuation = &attempt_result(&control, 2)["continuation"];
    assert_eq!(continuation["fromSteps"], serde_json::json!(["setup"]));
    assert_eq!(continuation["fromSteps"], control_continuation["fromSteps"]);
    assert_eq!(
        continuation["reexecutedSteps"],
        control_continuation["reexecutedSteps"]
    );
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([{
            "stage": "setup", "step": "open", "outcome": "replayed",
            "failure": {"code": "command_exit", "exitCode": 1}
        }])
    );
    assert_eq!(attempt_count(&run), attempt_count(&control));
    for stage in ["setup", "design"] {
        let stage_path = Path::new("children").join(stage);
        let ordinals =
            assert_child_attempts_match(&run.join(&stage_path), &control.join(&stage_path));
        if stage == "setup" && matches!(creator, WorkspaceCreator::Nested) {
            for ordinal in ordinals {
                let nested_path = stage_path.join(ordinal).join("children/inner");
                assert_child_attempts_match(&run.join(&nested_path), &control.join(&nested_path));
            }
        }
    }
}

fn assert_child_attempts_match(children: &Path, control_children: &Path) -> Vec<String> {
    let ordinals = ordinals_of(children);
    assert_eq!(ordinals, ordinals_of(control_children));
    for ordinal in &ordinals {
        assert_eq!(
            attempt_count(&children.join(ordinal)),
            attempt_count(&control_children.join(ordinal))
        );
    }
    ordinals
}

#[test]
fn a_stage_workspace_rebuild_host_failure_refuses_the_handover() {
    let (_bundle, retry, run, _calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Command("touch partial.txt; exit 75")),
        true,
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
    );
    let output = signed_out(retry);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refusal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refusal["outcome"], "rejected");
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "continuation_workspace_rebuild_host_failed"
    );
    assert_eq!(attempt_count(&run), 1);
    for stage in ["setup", "design"] {
        let children = run.join("children").join(stage);
        assert_eq!(ordinals_of(&children), ["000001"]);
        assert_eq!(attempt_count(&children.join("000001")), 1);
    }
    assert_entry_missing(&run.join("children/setup/000001/workspaces/open"));
}

#[test]
fn retry_rebuilds_a_removed_stage_workspace_and_continues_the_failed_child() {
    let (_bundle, retry, run, calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Command(RESTORE_STAGE_WORKSPACE)),
        false,
        WorkspaceCreator::Direct,
        StageWorkspaceDesign::Direct,
    );
    chained(&signed_out(retry));
    assert_stage_workspace_rebuilt(&run, &calls, StageWorkspaceDesign::Direct, None);
}

#[test]
fn retry_rebuilds_a_removed_stage_workspace_created_in_a_nested_child() {
    assert_nested_stage_workspace_rebuilt(false);
}

#[test]
fn handover_rebuilds_a_stage_workspace_created_in_a_nested_child() {
    assert_nested_stage_workspace_rebuilt(true);
}

fn assert_nested_stage_workspace_rebuilt(handover: bool) {
    let (_bundle, retry, run, calls) = stage_workspace_retry(
        Some(StageWorkspaceRebuild::Command(RESTORE_STAGE_WORKSPACE)),
        handover,
        WorkspaceCreator::Nested,
        StageWorkspaceDesign::Direct,
    );
    chained(&signed_out(retry));
    assert_stage_workspace_rebuilt(&run, &calls, StageWorkspaceDesign::Direct, None);
    let inner = run.join("children/setup/000001/children/inner");
    assert_eq!(ordinals_of(&inner), ["000001"]);
    assert_eq!(attempt_count(&inner.join("000001")), 1);
}

// `review` routes back to `plan`, which reads the workspace `build` created. Entering at
// `plan` runs `build` again, so its rebuild cannot stand in for it.
#[test]
fn retry_replays_a_stage_workspace_whose_creating_stage_runs_again() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
outcomes: [landed, failed]
steps:
  plan: {kind: workflow, workflow: plan.yaml, on: {succeeded: build, failed: {wait: repair, runner: release, then: plan}}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: review, failed: exit.failed}}
  review: {kind: workflow, workflow: review.yaml, on: {succeeded: exit.landed, failed: {then: plan, limit: 2, else: exit.failed}}}
"#,
    );
    bundle.write_source(
        "plan.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
steps:
  think:
    kind: cmd
    command: {argv: [sh, -ec, 'echo plan >> "$BACKUP/calls"; if test -e "$BACKUP/planned"; then test -f built.txt; test "$PHASE" = retry; else touch "$BACKUP/planned"; fi']}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP]
steps:
  open:
    kind: cmd
    workspace: {type: new, rebuild: {environmentPassthrough: [BACKUP], argv: [sh, -ec, 'cp "$BACKUP/built.txt" .; echo rebuild >> "$BACKUP/calls"']}}
    command: {argv: [sh, -ec, 'touch built.txt; cp built.txt "$BACKUP"; echo open >> "$BACKUP/calls"']}
"#,
    );
    bundle.write_source(
        "review.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
steps:
  check:
    kind: cmd
    command: {argv: [sh, -ec, 'echo review >> "$BACKUP/calls"; test -f built.txt; test "$PHASE" = retry']}
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("BACKUP", &backup).env("PHASE", "initial");
    let attempts = chained(&signed_out(initial));
    let waiting = attempts.last().unwrap();
    assert_eq!(waiting["wait"]["kind"], "repair");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["plan"]));
    assert_eq!(waiting["wait"]["release"]["resumesFrom"], "build");
    let id = id(waiting);
    let run = home.join("runs").join(id);
    fs::remove_dir_all(run.join("children/build/000001/workspaces")).unwrap();

    let mut retry = run_command(&home, &["retry", id]);
    retry.env("BACKUP", &backup).env("PHASE", "retry");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(backup.join("calls")).unwrap(),
        "plan\nopen\nreview\nplan\nopen\nreview\n"
    );
    let continuation = &attempt_result(&run, 3)["continuation"];
    assert_eq!(continuation["fromSteps"], serde_json::json!(["build"]));
    assert_eq!(continuation.get("workspaceRebuilds"), None);
}

fn assert_stage_workspace_rebuilt(
    run: &Path,
    calls: &Path,
    design: StageWorkspaceDesign,
    point: Option<&str>,
) {
    assert_eq!(run_record(run)["outcome"], "landed");
    let result = attempt_result(run, 2);
    let continuation = &result["continuation"];
    let mut rebuild = serde_json::json!({"stage": "setup", "step": "open", "outcome": "rebuilt"});
    if let Some(point) = point {
        rebuild["point"] = point.into();
    }
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([rebuild])
    );
    if let Some(point) = point {
        assert_eq!(
            fs::read_to_string(calls.with_file_name("points")).unwrap(),
            format!("{point}\n")
        );
    }
    let (expected_calls, draft_state) = match design {
        StageWorkspaceDesign::Direct
        | StageWorkspaceDesign::DirectWithVerify
        | StageWorkspaceDesign::Nested
        | StageWorkspaceDesign::NestedWithFinalizer => ("open\ndraft\nrebuild\n", "inherited"),
        StageWorkspaceDesign::Interrupted => ("open\nrebuild\ndraft\n", "succeeded"),
        StageWorkspaceDesign::InterruptedAfterPolish => {
            ("open\npolish\nrebuild\ndraft\n", "succeeded")
        }
    };
    assert_eq!(fs::read_to_string(calls).unwrap(), expected_calls);
    let setup = run.join("children/setup");
    assert_eq!(ordinals_of(&setup), ["000001"]);
    assert_eq!(attempt_count(&setup.join("000001")), 1);
    let design_children = run.join("children/design");
    assert_eq!(ordinals_of(&design_children), ["000001"]);
    assert_eq!(attempt_count(&design_children.join("000001")), 2);
    let child = run.join(design.writer_run());
    assert_eq!(ordinals_of(child.parent().unwrap()), ["000001"]);
    assert_eq!(attempt_count(&child), 2);
    assert_eq!(
        step_states(&attempt_result(&child, 2)),
        states(&[("draft", draft_state), ("test", "succeeded")])
    );
    let mut root_steps = vec![("setup", "inherited")];
    if matches!(design, StageWorkspaceDesign::InterruptedAfterPolish) {
        root_steps.push(("polish", "inherited"));
    }
    root_steps.push(("design", "succeeded"));
    assert_eq!(step_states(&result), states(&root_steps));
    assert_eq!(continuation["fromSteps"], serde_json::json!(["design"]));
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["design"])
    );
}

#[derive(Clone, Copy)]
enum WorkspaceCreator {
    Direct,
    Nested,
}

enum StageWorkspaceRebuild<'a> {
    Command(&'a str),
    Point,
    Checkpoint { fail_after_draft: bool },
    Programs,
    Snapshot,
}

#[derive(Clone, Copy)]
enum StageWorkspaceDesign {
    Direct,
    DirectWithVerify,
    Nested,
    NestedWithFinalizer,
    Interrupted,
    InterruptedAfterPolish,
}

impl StageWorkspaceDesign {
    fn writer_run(self) -> &'static str {
        match self {
            Self::Nested | Self::NestedWithFinalizer => {
                "children/design/000001/children/inner/000001"
            }
            _ => "children/design/000001",
        }
    }
}

fn stage_workspace_retry(
    rebuild: Option<StageWorkspaceRebuild<'_>>,
    handover: bool,
    creator: WorkspaceCreator,
    design: StageWorkspaceDesign,
) -> (TreeBundle, Command, PathBuf, PathBuf) {
    let rebuild_declared = rebuild.is_some();
    let bundle = stage_workspace_tree(rebuild, STAGE_WORKSPACE_TEST, creator, design);
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let backup = root.join("backup");
    fs::create_dir(&backup).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial
        .env("BACKUP", &backup)
        .env("PHASE", "initial")
        .env("CREATOR", "creator");
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    assert_eq!(
        waiting["wait"]["release"]["resumesFrom"],
        if rebuild_declared { "design" } else { "setup" }
    );
    let id = id(&waiting);
    let (mut retry, run) = if handover {
        let (other, new) = move_run(&bundle, &home, id);
        (
            run_command(
                &other,
                &[
                    "retry",
                    id,
                    "--execution-root",
                    new.to_str().unwrap(),
                    "--handover",
                ],
            ),
            other.join("runs").join(id),
        )
    } else {
        let run = home.join("runs").join(id);
        let creator_run = match creator {
            WorkspaceCreator::Direct => "children/setup/000001",
            WorkspaceCreator::Nested => "children/setup/000001/children/inner/000001",
        };
        fs::remove_dir_all(run.join(creator_run).join("workspaces")).unwrap();
        (run_command(&home, &["retry", id]), run)
    };
    retry
        .env("BACKUP", &backup)
        .env("PHASE", "retry")
        .env("CREATOR", "creator");
    (bundle, retry, run, backup.join("calls"))
}

fn stage_workspace_tree(
    rebuild: Option<StageWorkspaceRebuild<'_>>,
    design_test: &str,
    creator: WorkspaceCreator,
    design: StageWorkspaceDesign,
) -> TreeBundle {
    let setup_outcome = match creator {
        WorkspaceCreator::Direct => "succeeded",
        WorkspaceCreator::Nested => "opened",
    };
    let (after_setup, polish_stage) = if matches!(
        design,
        StageWorkspaceDesign::InterruptedAfterPolish
    ) {
        (
            "polish",
            "  polish: {kind: workflow, workflow: polish.yaml, on: {succeeded: design, failed: exit.failed}}\n",
        )
    } else {
        ("design", "")
    };
    let (design_outcome, design_failure) = match design {
        StageWorkspaceDesign::Nested | StageWorkspaceDesign::NestedWithFinalizer => {
            ("checked", "exit.failed")
        }
        _ => ("succeeded", "{wait: repair, runner: release, then: design}"),
    };
    let verify = matches!(design, StageWorkspaceDesign::DirectWithVerify);
    let (after_design, verify_stage) = if verify {
        (
            "verify",
            "  verify: {kind: workflow, workflow: verify.yaml, on: {succeeded: exit.landed, failed: exit.failed}}\n",
        )
    } else {
        ("exit.landed", "")
    };
    let root_finalizers = if matches!(design, StageWorkspaceDesign::NestedWithFinalizer) {
        r#"finalizers:
  publish:
    kind: cmd
    when: [succeeded]
    command: {argv: [sh, -ec, 'test -f seal.txt; touch published.txt']}
"#
    } else {
        ""
    };
    let programs = if matches!(rebuild, Some(StageWorkspaceRebuild::Programs)) {
        "programs: [bin]\n"
    } else {
        ""
    };
    let bundle = TreeBundle::new(&format!(
        r#"schemaVersion: 1
{programs}environmentPassthrough: [BACKUP, PHASE, CREATOR]
outcomes: [landed, failed]
steps:
  setup: {{kind: workflow, workflow: setup.yaml, on: {{{setup_outcome}: {after_setup}, failed: exit.failed}}}}
{polish_stage}  design: {{kind: workflow, workflow: design.yaml, on: {{{design_outcome}: {after_design}, failed: {design_failure}}}}}
{verify_stage}{root_finalizers}
"#,
    ));
    if verify {
        bundle.write_source(
            "verify.yaml",
            r#"schemaVersion: 1
steps:
  check:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'test -f brief.txt; test -f draft.txt; test -f tested.txt']}
"#,
        );
    }
    let checkpoint_command = r#"test -f brief.txt; printf "%s %s %s\n" "$(cat "$USEFUL_STEP_INPUTS/values/point")" "$CREATOR" "$(cat "$USEFUL_STEP_INPUTS/values/brief")" >> "$BACKUP/checkpoints""#;
    let brief_checkpoint = |argv: String| {
        format!(
            ", checkpoint: {{inputs: {{point: {{ref: workspace.point}}, brief: {{ref: outputs.open.brief}}}}, environmentPassthrough: [BACKUP, CREATOR], argv: [{argv}]}}",
        )
    };
    let checkpoint = match &rebuild {
        Some(StageWorkspaceRebuild::Checkpoint { fail_after_draft }) => {
            let gate = if *fail_after_draft {
                "test ! -f draft.txt; "
            } else {
                ""
            };
            brief_checkpoint(format!("sh, -ec, '{gate}{checkpoint_command}'"))
        }
        Some(StageWorkspaceRebuild::Programs) => {
            bundle.write_program(
                "bin/save-stage-workspace",
                &format!("#!/bin/sh\nset -eu\n{checkpoint_command}\n"),
            );
            brief_checkpoint("save-stage-workspace".to_owned())
        }
        Some(StageWorkspaceRebuild::Snapshot) => r#", checkpoint: {inputs: {point: {ref: workspace.point}}, environmentPassthrough: [BACKUP], argv: [sh, -ec, 'point=$(cat "$USEFUL_STEP_INPUTS/values/point"); mkdir -p "$BACKUP/saved/$point"; cp -R . "$BACKUP/saved/$point"']}"#.to_owned(),
        _ => String::new(),
    };
    let workspace = rebuild.map_or_else(
        || "new".to_owned(),
        |rebuild| {
            let point_inputs = "inputs: {point: {ref: workspace.point}}, ";
            let record_point = r#"cat "$USEFUL_STEP_INPUTS/values/point" >> "$BACKUP/points"; echo >> "$BACKUP/points""#;
            let (argv, inputs) = match rebuild {
                StageWorkspaceRebuild::Command(command) => (format!("sh, -ec, '{command}'"), ""),
                StageWorkspaceRebuild::Snapshot => (
                    r#"sh, -ec, 'point=$(cat "$USEFUL_STEP_INPUTS/values/point"); echo "$point" >> "$BACKUP/points"; cp -R "$BACKUP/saved/$point/." .; echo rebuild >> "$BACKUP/calls"'"#.to_owned(),
                    point_inputs,
                ),
                StageWorkspaceRebuild::Point | StageWorkspaceRebuild::Checkpoint { .. } => (
                    format!("sh, -ec, '{record_point}; {RESTORE_STAGE_WORKSPACE}'"),
                    point_inputs,
                ),
                StageWorkspaceRebuild::Programs => {
                    bundle.write_program(
                        "bin/restore-stage-workspace",
                        &format!(
                            r#"#!/bin/sh
set -eu
test -x "$USEFUL_WORKFLOW_ROOT/bin/restore-stage-workspace"
{record_point}
{RESTORE_STAGE_WORKSPACE}
"#,
                        ),
                    );
                    ("restore-stage-workspace".to_owned(), point_inputs)
                }
            };
            format!(
                "{{type: new, rebuild: {{{inputs}environmentPassthrough: [BACKUP], argv: [{argv}], infrastructureExitCodes: [75]}}{checkpoint}}}",
            )
        },
    );
    let creator_source = match creator {
        WorkspaceCreator::Direct => "setup.yaml",
        WorkspaceCreator::Nested => {
            bundle.write_source(
                "setup.yaml",
                r#"schemaVersion: 1
environmentPassthrough: [BACKUP]
outcomes: [opened, failed]
steps:
  inner: {kind: workflow, workflow: open.yaml, on: {succeeded: exit.opened, failed: exit.failed}}
"#,
            );
            "open.yaml"
        }
    };
    bundle.write_source(
        creator_source,
        &format!(
            r#"schemaVersion: 1
environmentPassthrough: [BACKUP, CREATOR]
steps:
  open:
    kind: cmd
    workspace: {workspace}
    command: {{argv: [sh, -ec, 'printf brief > brief.txt; cp brief.txt "$BACKUP"; echo open >> "$BACKUP/calls"']}}
    outputs: {{brief: {{kind: text, from: path, path: brief.txt}}}}
"#,
        ),
    );
    if !polish_stage.is_empty() {
        bundle.write_source(
            "polish.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [BACKUP]
steps:
  polish:
    kind: cmd
    command: {argv: [sh, -ec, 'echo polished > brief.txt; cp brief.txt "$BACKUP"; echo polish >> "$BACKUP/calls"']}
finalizers:
  seal:
    kind: cmd
    workspace: write
    when: [succeeded]
    command: {argv: [sh, -ec, 'touch seal.txt']}
"#,
        );
    }
    let design_source = if matches!(
        design,
        StageWorkspaceDesign::Nested | StageWorkspaceDesign::NestedWithFinalizer
    ) {
        let finalizers = if matches!(design, StageWorkspaceDesign::NestedWithFinalizer) {
            r#"finalizers:
  seal:
    kind: cmd
    when: [succeeded]
    command: {argv: [sh, -ec, 'test -f draft.txt; touch seal.txt']}
"#
        } else {
            ""
        };
        bundle.write_source(
            "design.yaml",
            &format!(
                r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
outcomes: [checked, failed]
steps:
  inner: {{kind: workflow, workflow: inner.yaml, on: {{succeeded: exit.checked, failed: {{wait: repair, runner: release, then: inner}}}}}}
{finalizers}
"#,
            ),
        );
        "inner.yaml"
    } else {
        "design.yaml"
    };
    let interrupt_draft = match design {
        StageWorkspaceDesign::Interrupted | StageWorkspaceDesign::InterruptedAfterPolish => {
            r#"if test ! -e "$BACKUP/ready"; then touch "$BACKUP/ready"; while test ! -e "$BACKUP/release"; do sleep 1; done; fi; "#
        }
        _ => "",
    };
    let check_polish = if matches!(design, StageWorkspaceDesign::InterruptedAfterPolish) {
        r#"test "$(cat brief.txt)" = polished; "#
    } else {
        ""
    };
    let write_verified = if verify { " && touch tested.txt" } else { "" };
    bundle.write_source(
        design_source,
        &format!(
            r#"schemaVersion: 1
environmentPassthrough: [BACKUP, PHASE]
steps:
  draft:
    kind: cmd
    command: {{argv: [sh, -ec, 'test -f brief.txt; {check_polish}touch draft.txt; cp draft.txt "$BACKUP"; {interrupt_draft}echo draft >> "$BACKUP/calls"']}}
  test:
    kind: cmd
    dependsOn: [draft]
    command: {{argv: [sh, -ec, '{design_test}{write_verified}']}}
"#,
        ),
    );
    bundle
}

#[test]
fn continuation_rebuilds_the_shared_root_at_selected_entry_keeps_predecessor_effects() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [landed, failed]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, then: build}}}
"#,
    );
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
steps:
  design: {kind: cmd, command: {argv: ["true"]}}
finalizers:
  approve: {kind: cmd, command: {argv: [sh, -ec, 'printf approved > plan.txt']}}
"#,
    );
    bundle.write_source("build.yaml", r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  build: {kind: cmd, command: {argv: [sh, -ec, 'test "$(cat plan.txt)" = approved; test "$PHASE" = continuation']}}
"#);
    let home = bundle.execution_root().parent().unwrap().join("home");
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial");
    let terminal = completed(&signed_out(initial));
    assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
    assert_eq!(terminal["wait"]["step"], serde_json::json!(["build"]));
    assert_eq!(
        fs::read(bundle.execution_root().join("plan.txt")).unwrap(),
        b"approved"
    );

    let mut retry = run_command(&home, &["retry", id(&terminal), "--from", "build"]);
    retry.env("PHASE", "continuation");
    let outcome = signed_out(retry);
    assert_eq!(completed(&outcome)["outcome"], "succeeded");
    assert_eq!(
        partition_event(&outcome)["continuation"]["fromSteps"],
        serde_json::json!(["build"])
    );
}

// SC-HANDOVER-7
#[test]
fn handover_reruns_the_steps_that_used_the_execution_root() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  prepare:
    kind: cmd
    command: {argv: [sh, -ec, 'touch prepared']}
  test:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation && test -f prepared && touch ran']}
"#,
    );
    let (mut retry, _, new) = restored_retry(&bundle, "test", "test");
    retry.arg("--handover");
    let output = signed_out(retry);
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(terminal["outcome"], "succeeded");
    let event = partition_event(&output);
    let continuation = &event["continuation"];
    assert_eq!(
        continuation["request"]["fromSteps"],
        serde_json::json!(["test"])
    );
    assert_eq!(
        continuation["fromSteps"],
        serde_json::json!(["prepare", "test"])
    );
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["prepare", "test"])
    );
    assert!(new.join("ran").is_file());
}

fn retry_with_missing_execution_root(bundle: &TreeBundle) -> (Command, PathBuf, PathBuf) {
    let execution = bundle.execution_root();
    let home = execution.with_file_name("home");
    let counter = execution.with_file_name("check-base-calls");
    let mut initial = path_command(bundle, &home);
    initial.env("PHASE", "initial").env("COUNTER", &counter);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(
        terminal["result"]["primaryIssue"]["node"]["id"], "test",
        "{terminal}"
    );
    let run = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    fs::remove_dir_all(execution).unwrap();

    let mut retry = run_command(&home, &["retry", id(&terminal), "--from", "test"]);
    retry.env("PHASE", "continuation").env("COUNTER", &counter);
    (retry, run, counter)
}

#[test]
fn retry_recreating_the_execution_root_keeps_a_retained_named_workspace() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  named:
    kind: cmd
    workspace: new
    command: {argv: [touch, named-file]}
  namedCheck:
    kind: cmd
    workspace: read
    dependsOn: [named]
    command: {argv: [sh, -ec, 'test -f named-file; if test "$PHASE" = continuation; then test -f operator-file; fi']}
  prepare:
    kind: cmd
    command: {argv: [sh, -ec, 'echo prepare >> "$COUNTER"; touch prepared']}
  test:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation && test -f prepared && touch ran']}
"#,
    );
    let (mut retry, run, counter) = retry_with_missing_execution_root(&bundle);
    let named = run.join("workspaces/named");
    assert!(named.join("named-file").is_file());
    fs::write(named.join("operator-file"), []).unwrap();
    retry.args(["--from", "namedCheck"]);

    let output = signed_out(retry);
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(terminal["outcome"], "succeeded");
    let continuation = &partition_event(&output)["continuation"];
    assert!(
        continuation.get("workspaceRebuilds").is_none(),
        "{continuation}"
    );
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["namedCheck", "prepare", "test"])
    );
    assert_eq!(
        step_states(&attempt_result(&run, 2)),
        states(&[
            ("named", "inherited"),
            ("namedCheck", "succeeded"),
            ("prepare", "succeeded"),
            ("test", "succeeded"),
        ])
    );
    assert_eq!(fs::read_to_string(counter).unwrap(), "prepare\nprepare\n");
}

#[test]
fn handover_can_retry_a_stage_whose_success_would_revisit_the_execution_root() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {succeeded: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: design, failed: {wait: repair, then: build}}
"#,
    );
    bundle.write_source(
        "design.yaml",
        "schemaVersion: 1\nsteps:\n  prepare: {kind: cmd, command: {argv: [touch, prepared]}}\n",
    );
    bundle.write_source(
        "build.yaml",
        "schemaVersion: 1\nsteps:\n  compile: {kind: cmd, workspace: new, command: {argv: ['false']}}\n",
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let terminal = path_run(&bundle, &home);
    assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
    let id = id(&terminal);
    let (other, new) = move_run(&bundle, &home, id);
    let retry = run(
        &other,
        &[
            "retry",
            id,
            "--from",
            "build",
            "--handover",
            "--execution-root",
            new.to_str().unwrap(),
        ],
    );
    let retried = completed(&retry);
    assert_eq!(retried["attemptNumber"], 2, "{retried}");
    assert_eq!(retried["wait"]["step"], serde_json::json!(["build"]));
}

// SC-CONTINUE-16
#[test]
fn retry_rebuilds_the_restored_runs_workspace() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
steps:
  candidate:
    kind: cmd
    workspace: new
    command: {argv: [sh, -c, 'printf base > file.txt']}
  checkBase:
    kind: cmd
    workspace: read
    dependsOn: [candidate]
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat file.txt)" = base
          echo "$PHASE" >> "$COUNTER"
          printf 'base-%s' "$PHASE" > base-result
    outputs:
      result: {kind: text, from: path, path: base-result}
  edit:
    kind: cmd
    dependsOn: [checkBase]
    command: {argv: [sh, -c, 'printf -- "-edited" >> file.txt']}
  checkEdit:
    kind: cmd
    workspace: read
    dependsOn: [edit]
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat file.txt)" = base-edited
          printf 'edit-%s' "$PHASE" > edit-result
    outputs:
      result: {kind: text, from: path, path: edit-result}
  publish:
    kind: cmd
    dependsOn: [checkEdit]
    inputs:
      base: {ref: outputs.checkBase.result}
      edit: {ref: outputs.checkEdit.result}
    command:
      argv:
        - sh
        - -ec
        - |
          test "$(cat file.txt)" = base-edited
          test "$(cat "$USEFUL_STEP_INPUTS/values/base")" = base-continuation
          test "$(cat "$USEFUL_STEP_INPUTS/values/edit")" = edit-continuation
          test "$PHASE" = continuation
"#,
    );
    let (output, workspace) = retry_after_move(&bundle, "publish");
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2);
    assert_eq!(terminal["outcome"], "succeeded");
    let partition = &partition_event(&output)["continuation"];
    assert_eq!(
        partition["rebuiltWorkspaces"],
        serde_json::json!(["candidate"])
    );
    assert_eq!(
        partition["reexecutedSteps"],
        serde_json::json!(["candidate", "checkBase", "edit", "checkEdit", "publish"])
    );
    let steps = terminal["result"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 5);
    for step in steps {
        assert_eq!(step["state"], "succeeded", "{step}");
    }
    assert_eq!(
        fs::read_to_string(workspace.join("file.txt")).unwrap(),
        "base-edited"
    );
    let counter = bundle.execution_root().with_file_name("check-base-calls");
    assert_eq!(
        fs::read_to_string(counter).unwrap(),
        "initial\ncontinuation\n"
    );
}

// SC-CONTINUE-21
#[test]
fn retry_of_a_none_step_leaves_the_restored_workspace_absent() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  candidate:
    kind: cmd
    workspace: new
    command: {argv: [sh, -c, 'printf base > file.txt']}
  notify:
    kind: cmd
    workspace: none
    dependsOn: [candidate]
    command: {argv: [sh, -c, 'test "$PHASE" = continuation']}
"#,
    );
    let (output, workspace) = retry_after_move(&bundle, "notify");
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2);
    let steps = &terminal["result"]["steps"];
    assert_eq!(steps[0]["state"], "inherited");
    assert_eq!(steps[1]["state"], "succeeded");
    let partition = &partition_event(&output)["continuation"];
    assert_eq!(partition["reexecutedSteps"], serde_json::json!(["notify"]));
    assert!(partition.get("rebuiltWorkspaces").is_none());
    assert!(!workspace.exists());
}

enum BuildWorkspace {
    Checkout,
    AmendedCheckout,
    ExecutionRoot,
}

fn repair_tree(workspace: BuildWorkspace, release: bool) -> TreeBundle {
    let root = r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {planned: build, failed: exit.failed}
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      commit: {ref: outputs.design.commit}
    on: {built: exit.landed, failed: {wait: repair, then: build}}
exports:
  package: {ref: outputs.build.package}
"#;
    let bundle = if release {
        TreeBundle::new(&root.replace("wait: repair", "wait: repair, runner: release"))
    } else {
        TreeBundle::new(root)
    };
    bundle.write_source(
        "design.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
outcomes: [planned, failed]
outcome: {from: outputs.plan.verdict, onFailure: failed}
steps:
  plan:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo design >> "$COUNTER"
          printf abc123 > commit
          printf planned > verdict
    outputs:
      commit: {kind: text, from: path, path: commit}
      verdict: {kind: text, from: path, path: verdict}
exports:
  commit: {ref: outputs.plan.commit}
"#,
    );
    let build = r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
inputs:
  commit: {kind: text}
outcomes: [built, failed]
outcome: {from: outputs.package.verdict, onFailure: failed}
steps:
  prepare:
    kind: cmd
    workspace: new
    inputs:
      commit: {ref: inputs.commit}
    command:
      argv:
        - sh
        - -ec
        - |
          echo prepare >> "$COUNTER"
          cp "$USEFUL_STEP_INPUTS/values/commit" checkout.txt
  check:
    kind: cmd
    workspace: read
    dependsOn: [prepare]
    command:
      argv:
        - sh
        - -ec
        - |
          echo check >> "$COUNTER"
          test "$(cat checkout.txt)" = abc123
          printf "checked-%s" "$PHASE" > check-result
    outputs:
      result: {kind: text, from: path, path: check-result}
  package:
    kind: cmd
    dependsOn: [check]
    inputs:
      check: {ref: outputs.check.result}
    command:
      argv:
        - sh
        - -ec
        - |
          echo package >> "$COUNTER"
          test "$PHASE" = continuation
          printf "%s+%s" "$(cat checkout.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/check")" > package.txt
          printf built > verdict
    outputs:
      package: {kind: text, from: path, path: package.txt}
      verdict: {kind: text, from: path, path: verdict}
exports:
  package: {ref: outputs.package.package}
"#;
    let build = match workspace {
        BuildWorkspace::Checkout => build.to_owned(),
        BuildWorkspace::AmendedCheckout => build
            .replace(
                "  check:\n",
                r#"  amend:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'echo amend >> "$COUNTER"; printf %s "$PHASE" > amended.txt']}
  check:
"#,
            )
            .replace(
                "workspace: read\n    dependsOn: [prepare]",
                "workspace: read\n    dependsOn: [amend]",
            )
            .replace(
                r#"test "$(cat checkout.txt)" = abc123"#,
                r#"test "$(cat checkout.txt)" = abc123; test "$(cat amended.txt)" = "$PHASE""#,
            ),
        BuildWorkspace::ExecutionRoot => build
            .replace("dependsOn: [prepare]", "dependsOn: [checkout]")
            .replace(
                "  prepare:\n    kind: cmd",
                "  prepare:\n    kind: cmd\n    command: {argv: [touch, prepared]}\n  checkout:\n    kind: cmd\n    dependsOn: [prepare]",
            ),
    };
    bundle.write_source("build.yaml", &build);
    bundle
}

fn restored_stage_retry(
    bundle: &TreeBundle,
    release: Option<Value>,
) -> (Command, PathBuf, PathBuf, PathBuf) {
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let counter = root.join("calls");
    let mut initial = path_command(bundle, &home);
    initial.env("PHASE", "initial").env("COUNTER", &counter);
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair");
    assert_eq!(waiting["wait"]["payload"]["child"], "children/build/000001");
    let run = Path::new(waiting["runDirectory"].as_str().unwrap());
    assert_eq!(waiting["wait"].get("release"), release.as_ref());
    assert_eq!(
        read_json(&run.join("wait.json")).get("release"),
        release.as_ref()
    );
    let id = id(&waiting);
    let (other, new) = move_run(bundle, &home, id);
    let mut retry = run_command(
        &other,
        &["retry", id, "--execution-root", new.to_str().unwrap()],
    );
    retry.env("PHASE", "continuation").env("COUNTER", &counter);
    (retry, other.join("runs").join(id), new, counter)
}

fn retry_restored_stage(bundle: &TreeBundle) -> (PathBuf, PathBuf, String) {
    let (retry, restored, new, counter) = restored_stage_retry(bundle, None);
    chained(&signed_out(retry));
    assert_eq!(run_record(&restored)["outcome"], "landed");
    (restored, new, fs::read_to_string(counter).unwrap())
}

// SC-HANDOVER-1, SC-HANDOVER-7
#[test]
fn repair_wait_handover_judges_the_stage_by_its_child_workspaces() {
    let bundle = repair_tree(BuildWorkspace::ExecutionRoot, true);
    let (mut retry, run, _, _) =
        restored_stage_retry(&bundle, Some(serde_json::json!({"resumesFrom": "build"})));
    retry.arg("--handover");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001"]);
    assert_eq!(attempt_count(&build.join("000001")), 2);

    let bundle = repair_tree(BuildWorkspace::Checkout, true);
    let (mut retry, run, _, _) =
        restored_stage_retry(&bundle, Some(serde_json::json!({"resumesFrom": "build"})));
    retry.arg("--handover");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001"]);
    assert_eq!(attempt_count(&build.join("000001")), 2);
}

// SC-HANDOVER-12
#[test]
fn handover_restarts_the_last_workspace_creator_on_the_recorded_route() {
    for requested in ["build", "review"] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [FAIL_STAGE, COUNTER]
outcomes: [landed, failed]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: review, failed: exit.failed}}
  review: {kind: workflow, workflow: review.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
finalizers:
  requireReview:
    kind: cmd
    command: {argv: [test, -f, reviewed]}
"#,
        );
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  prepare:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'echo design >> "$COUNTER"']}
"#,
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [FAIL_STAGE]
steps:
  build: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'test "$FAIL_STAGE" != build; touch package']}}
"#,
        );
        bundle.write_source(
            "review.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [FAIL_STAGE]
steps:
  review: {kind: cmd, command: {argv: [sh, -ec, 'test "$FAIL_STAGE" != review; test -f package; touch reviewed']}}
"#,
        );
        let base = bundle.execution_root().parent().unwrap();
        let home = base.join("home-a");
        let counter = base.join("calls");
        let mut initial = path_command(&bundle, &home);
        initial
            .env("FAIL_STAGE", requested)
            .env("COUNTER", &counter);
        // An exit edge names the run's outcome. The finalizer makes this a failed attempt too.
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(terminal["outcome"], "failed", "{terminal}");
        assert_eq!(
            run_record(Path::new(terminal["runDirectory"].as_str().unwrap()))["outcome"],
            "failed"
        );
        let id = id(&terminal);
        let (other, new) = move_run(&bundle, &home, id);
        let mut retry = run_command(
            &other,
            &[
                "retry",
                id,
                "--from",
                requested,
                "--execution-root",
                new.to_str().unwrap(),
                "--handover",
            ],
        );
        retry.env("FAIL_STAGE", "").env("COUNTER", &counter);
        let output = signed_out(retry);
        let terminal = completed(&output);

        assert_eq!(
            step_states(&terminal["result"]),
            states(&[
                ("design", "inherited"),
                ("build", "succeeded"),
                ("review", "succeeded")
            ])
        );
        let run = other.join("runs").join(id);
        assert_eq!(run_record(&run)["outcome"], "landed");
        assert_eq!(
            ordinals_of(&run.join("children/build")),
            ["000001", "000002"]
        );
        let partition = &partition_event(&output)["continuation"];
        assert_eq!(
            partition["request"]["fromSteps"],
            serde_json::json!([requested])
        );
        assert_eq!(partition["fromSteps"], serde_json::json!(["build"]));
        assert_eq!(
            partition["reexecutedSteps"],
            serde_json::json!(["build", "review"])
        );
        let inherited = partition["inheritedSteps"].as_array().unwrap();
        assert_eq!(inherited.len(), 1);
        assert_eq!(inherited[0]["id"], "design");
        assert_eq!(fs::read_to_string(counter).unwrap(), "design\n");
    }
}

// SC-HANDOVER-17
#[test]
fn handover_replays_a_reopening_from_the_visit_it_followed() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, OBSERVATIONS]
outcomes: [landed, failed]
steps:
  work:
    kind: workflow
    workflow: work.yaml
    on:
      blocked: {wait: answer, then: capture}
      ready: exit.landed
      failed: {wait: repair, then: work}
  capture:
    kind: workflow
    workflow: capture.yaml
    inputs: {answers: {ref: controls.answers}}
    on: {succeeded: open, failed: exit.failed}
  open:
    kind: workflow
    workflow: open.yaml
    inputs:
      checkpoint: {ref: outputs.work.checkpoint}
      answers: {ref: outputs.capture.answers}
    on: {succeeded: work, failed: exit.failed}
"#,
    );
    write_reopening_work(&bundle);
    bundle.write_source(
        "capture.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
inputs: {answers: {kind: json, optional: true}}
steps:
  save:
    kind: cmd
    workspace: none
    inputs: {answers: {ref: inputs.answers}}
    command: {argv: [sh, -ec, 'echo capture >> "$COUNTER"; cp "$USEFUL_STEP_INPUTS/values/answers" answers']}
    outputs: {answers: {kind: json, from: path, path: answers, schema: answers.schema.json}}
exports:
  answers: {ref: outputs.save.answers}
"#,
    );
    bundle.write_source(
        "answers.schema.json",
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    );
    bundle.write_source(
        "open.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [COUNTER, OBSERVATIONS]
inputs:
  checkpoint: {kind: text}
  answers: {kind: json}
steps:
  reopen:
    kind: cmd
    workspace: new
    inputs:
      checkpoint: {ref: inputs.checkpoint}
      answers: {ref: inputs.answers}
    command:
      argv:
        - sh
        - -ec
        - |
          echo open >> "$COUNTER"
          cp "$USEFUL_STEP_INPUTS/values/checkpoint" "$OBSERVATIONS/seen-checkpoint"
          cp "$USEFUL_STEP_INPUTS/values/answers" "$OBSERVATIONS/seen-answers"
          touch workspace-ready
"#,
    );

    let root = bundle.execution_root().parent().unwrap();
    let counter = root.join("calls");
    let checkpoint = root.join("seen-checkpoint");
    let answers = root.join("seen-answers");
    let (output, other, id) =
        retry_reopening(&bundle, &["seen-checkpoint", "seen-answers"], "retry");
    let replayed = chained(&output);
    assert_eq!(replayed[0]["attemptNumber"], 4);
    assert!(
        step_states(&replayed[0]["result"])
            .iter()
            .any(|(step, state)| step == "open" && state == "succeeded"),
        "{}",
        replayed[0]
    );
    assert_eq!(
        fs::read_to_string(checkpoint).unwrap(),
        "initial-checkpoint"
    );
    assert_eq!(read_json(&answers), serde_json::json!({"1": "keep it"}));
    assert_eq!(
        fs::read_to_string(counter).unwrap(),
        "capture\nopen\nopen\n"
    );
    let partition = &partition_event(&output)["continuation"];
    assert_eq!(partition["fromSteps"], serde_json::json!(["open"]));
    let inherited = partition["inheritedSteps"].as_array().unwrap();
    for step in ["work", "capture"] {
        assert!(
            inherited.iter().any(|entry| entry["id"] == step),
            "{partition}"
        );
    }
    assert_eq!(partition["inheritedFromAttempt"], 2);
    let shown = success(run(&other, &["show", &id]));
    assert_eq!(shown["record"]["outcome"], "landed");
}

/// `open` maps the checkpoint, `controls.answers` and `wait.text`, and fails while `PHASE` is
/// `reopen-fails`, before it records what it read.
fn reopening_with_controls() -> TreeBundle {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, OBSERVATIONS]
outcomes: [landed, failed]
steps:
  work:
    kind: workflow
    workflow: work.yaml
    on:
      blocked: {wait: answer, then: open}
      ready: exit.landed
      failed: {wait: repair, then: work}
  open:
    kind: workflow
    workflow: open.yaml
    inputs:
      checkpoint: {ref: outputs.work.checkpoint}
      answers: {ref: controls.answers}
      note: {ref: wait.text}
    on:
      succeeded: work
      failed: {wait: repair, then: open}
"#,
    );
    write_reopening_work(&bundle);
    write_reopening_with_controls_child(&bundle);
    bundle
}

fn write_reopening_with_controls_child(bundle: &TreeBundle) {
    bundle.write_source(
        "open.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, OBSERVATIONS]
inputs:
  checkpoint: {kind: text}
  answers: {kind: json, optional: true}
  note: {kind: text, optional: true}
steps:
  reopen:
    kind: cmd
    workspace: new
    inputs:
      checkpoint: {ref: inputs.checkpoint}
      answers: {ref: inputs.answers}
      note: {ref: inputs.note}
    command:
      argv:
        - sh
        - -ec
        - |
          test "$PHASE" != reopen-fails
          echo open >> "$COUNTER"
          cp "$USEFUL_STEP_INPUTS/values/checkpoint" "$OBSERVATIONS/seen-checkpoint"
          cp "$USEFUL_STEP_INPUTS/values/answers" "$OBSERVATIONS/seen-answers"
          cp "$USEFUL_STEP_INPUTS/values/note" "$OBSERVATIONS/seen-note"
          touch workspace-ready
"#,
    );
}

/// The run of `reopening_with_controls` at `home` landed, and the latest `open`, its second
/// to finish, read the first checkpoint and the answer and text recorded before its first visit.
fn assert_reopened_with_recorded_controls(bundle: &TreeBundle, home: &Path, id: &str) {
    let root = bundle.execution_root().parent().unwrap();
    let shown = success(run(home, &["show", id]));
    assert_eq!(shown["record"]["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(root.join("seen-checkpoint")).unwrap(),
        "initial-checkpoint"
    );
    assert_eq!(
        read_json(&root.join("seen-answers")),
        serde_json::json!({"1": "keep it"})
    );
    assert_eq!(
        fs::read_to_string(root.join("seen-note")).unwrap(),
        "keep it"
    );
    assert_eq!(
        fs::read_to_string(root.join("calls")).unwrap(),
        "open\nopen\n"
    );
}

const REOPENING_CONTROL_OBSERVATIONS: [&str; 3] = ["seen-checkpoint", "seen-answers", "seen-note"];

// SC-HANDOVER-18
#[test]
fn handover_replays_a_reopening_with_the_controls_it_read() {
    let bundle = reopening_with_controls();
    let (output, other, id) = retry_reopening(&bundle, &REOPENING_CONTROL_OBSERVATIONS, "retry");
    chained(&output);
    assert_reopened_with_recorded_controls(&bundle, &other, &id);
    let partition = &partition_event(&output)["continuation"];
    assert_eq!(partition["fromSteps"], serde_json::json!(["open"]));
    assert_eq!(partition["inheritedFromAttempt"], 2);
}

/// A replayed stage that fails and is retried in place keeps the `wait.<field>` values the
/// replay gave it, as any retried step keeps the ones it started with.
#[test]
fn retry_keeps_the_controls_a_replayed_reopening_read() {
    let bundle = reopening_with_controls();
    let root = bundle.execution_root().parent().unwrap();
    let (output, other, id) =
        retry_reopening(&bundle, &REOPENING_CONTROL_OBSERVATIONS, "reopen-fails");
    let replayed = chained(&output);
    assert_eq!(replayed[0]["attemptNumber"], 4);
    assert_eq!(replayed[0]["wait"]["kind"], "repair");
    assert_eq!(replayed[0]["wait"]["step"], serde_json::json!(["open"]));

    let mut retry = run_command(&other, &["retry", &id]);
    retry
        .env("PHASE", "retry")
        .env("COUNTER", root.join("calls"))
        .env("OBSERVATIONS", root);
    chained(&signed_out(retry));
    assert_reopened_with_recorded_controls(&bundle, &other, &id);
}

/// The stage a handover restarts keeps the `wait.<field>` values and answers its visit
/// received when that visit and the stage that then failed ran in the same attempt, so no
/// earlier attempt supplies them.
#[test]
fn handover_replays_a_reopening_of_the_failed_attempt_with_its_controls() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, OBSERVATIONS]
outcomes: [landed, failed]
steps:
  work:
    kind: workflow
    workflow: work.yaml
    on:
      blocked: {wait: answer, then: open}
      ready: exit.landed
      failed: exit.failed
  open:
    kind: workflow
    workflow: open.yaml
    inputs:
      checkpoint: {ref: outputs.work.checkpoint}
      answers: {ref: controls.answers}
      note: {ref: wait.text}
    on:
      succeeded: finish
      failed: exit.failed
  finish:
    kind: workflow
    workflow: finish.yaml
    on:
      ready: exit.landed
      failed: {wait: repair, then: finish}
"#,
    );
    write_reopening_work(&bundle);
    write_reopening_with_controls_child(&bundle);
    bundle.write_source(
        "finish.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [ready, failed]
outcome: {from: outputs.decide.verdict, onFailure: failed}
steps:
  decide:
    kind: cmd
    command: {argv: [sh, -ec, 'test "$PHASE" = retry; test -f workspace-ready; printf ready > verdict']}
    outputs: {verdict: {kind: text, from: path, path: verdict}}
"#,
    );
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let execute = |mut command: Command, phase: &str| {
        command
            .env("PHASE", phase)
            .env("COUNTER", root.join("calls"))
            .env("OBSERVATIONS", root);
        signed_out(command)
    };
    let waiting = completed(&execute(path_command(&bundle, &home), "initial"));
    assert_eq!(waiting["wait"]["kind"], "answer");
    let id = id(&waiting);
    success(run(
        &home,
        &["answer", id, "--text", "keep it", "--record-only"],
    ));
    let resumed = chained(&execute(run_command(&home, &["resume", id]), "fail"));
    assert_eq!(resumed[0]["attemptNumber"], 2);
    assert_eq!(resumed[0]["wait"]["kind"], "repair");
    assert_eq!(resumed[0]["wait"]["step"], serde_json::json!(["finish"]));
    for observation in REOPENING_CONTROL_OBSERVATIONS {
        fs::remove_file(root.join(observation)).unwrap();
    }

    let (other, new) = move_run(&bundle, &home, id);
    let retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    let output = execute(retry, "retry");
    chained(&output);
    assert_reopened_with_recorded_controls(&bundle, &other, id);
    let partition = &partition_event(&output)["continuation"];
    assert_eq!(partition["fromSteps"], serde_json::json!(["open"]));
    assert!(partition.get("inheritedFromAttempt").is_none());
}

/// Runs the reopening tree until `work` waits for repair after `open` ran once, removes what
/// `open` left in `observations`, moves the run and retries it as a handover with `PHASE` set
/// to `phase`.
fn retry_reopening(
    bundle: &TreeBundle,
    observations: &[&str],
    phase: &str,
) -> (Output, PathBuf, String) {
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let counter = root.join("calls");
    let execute = |mut command: Command, phase: &str| {
        command
            .env("PHASE", phase)
            .env("COUNTER", &counter)
            .env("OBSERVATIONS", root);
        signed_out(command)
    };
    let waiting = completed(&execute(path_command(bundle, &home), "initial"));
    assert_eq!(waiting["wait"]["kind"], "answer");
    let id = id(&waiting);
    success(run(
        &home,
        &["answer", id, "--text", "keep it", "--record-only"],
    ));
    let resumed = chained(&execute(run_command(&home, &["resume", id]), "fail"));
    assert_eq!(resumed[0]["attemptNumber"], 2);
    assert_eq!(resumed[1]["attemptNumber"], 3);
    assert_eq!(resumed[1]["wait"]["kind"], "repair");
    assert_eq!(resumed[1]["wait"]["step"], serde_json::json!(["work"]));
    for observation in observations {
        fs::remove_file(root.join(observation)).unwrap();
    }

    let (other, new) = move_run(bundle, &home, id);
    let retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    (execute(retry, phase), other, id.to_owned())
}

fn write_reopening_work(bundle: &TreeBundle) {
    bundle.write_source(
        "work.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [blocked, ready, failed]
outcome: {from: outputs.decide.verdict, onFailure: failed}
steps:
  decide:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          case "$PHASE" in
            initial) printf blocked > verdict ;;
            fail) exit 1 ;;
            retry) test -f workspace-ready; printf ready > verdict ;;
          esac
          printf '%s-checkpoint' "$PHASE" > checkpoint
          printf '1. keep the cache?' > questions
    outputs:
      verdict: {kind: text, from: path, path: verdict}
      checkpoint: {kind: text, from: path, path: checkpoint}
      questions: {kind: text, from: path, path: questions}
exports:
  checkpoint: {ref: outputs.decide.checkpoint}
  questions: {ref: outputs.decide.questions}
"#,
    );
}

// SC-HANDOVER-15
#[test]
fn continuation_counts_actual_finalizer_writes() {
    for (workspace, trigger) in [
        ("write", "failed"),
        ("read", "succeeded"),
        ("none", "succeeded"),
    ] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER]
outcomes: [landed, failed]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      receipt: {ref: outputs.design.receipt}
    on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: build}}
"#,
        );
        bundle.write_source(
            "design.yaml",
            &format!(
                r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  publish:
    kind: cmd
    workspace: none
    command: {{argv: [sh, -ec, 'echo published >> "$COUNTER"; printf published > receipt']}}
    outputs:
      receipt: {{kind: text, from: path, path: receipt}}
exports:
  receipt: {{ref: outputs.publish.receipt}}
finalizers:
  cleanup:
    kind: cmd
    workspace: {workspace}
    when: [{trigger}]
    command: {{argv: ["true"]}}
"#,
            ),
        );
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
inputs:
  receipt: {kind: text}
steps:
  check:
    kind: cmd
    inputs:
      receipt: {ref: inputs.receipt}
    command: {argv: [sh, -ec, 'test "$PHASE" = retry; test "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" = published']}
"#,
        );
        let execution = bundle.execution_root();
        let home = execution.with_file_name("home-a");
        let other = execution.with_file_name("home-b");
        let record = execution.with_file_name("record");
        let new = execution.with_file_name("execution-b");
        let counter = execution.with_file_name("publications");
        fs::create_dir(&new).unwrap();
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial").env("COUNTER", &counter);
        let waiting = completed(&signed_out(initial));
        assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
        let id = id(&waiting);
        let run = home.join("runs").join(id);
        let design = run.join("children/design/000001");
        let expected = if trigger == "failed" {
            "not_run"
        } else {
            "succeeded"
        };
        assert_eq!(
            attempt_result(&design, 1)["finalization"]["finalizers"][0]["state"],
            expected,
            "{workspace}, {trigger}"
        );
        assert_eq!(
            read_json(&run.join("wait.json"))["release"]["resumesFrom"],
            "build"
        );
        success(create(&home, id, &record));

        let mut retry = run_command(&home, &["retry", id]);
        retry.env("PHASE", "retry").env("COUNTER", &counter);
        chained(&signed_out(retry));
        assert_eq!(fs::read_to_string(&counter).unwrap(), "published\n");

        success(restore(&other, &record));
        discard_source_host(&bundle, &home);
        let mut handover = run_command(
            &other,
            &[
                "retry",
                id,
                "--execution-root",
                new.to_str().unwrap(),
                "--handover",
            ],
        );
        handover.env("PHASE", "retry").env("COUNTER", &counter);
        let output = signed_out(handover);
        chained(&output);
        let restored = other.join("runs").join(id);
        assert_eq!(run_record(&restored)["outcome"], "landed");
        assert_eq!(
            fs::read_to_string(&counter).unwrap(),
            "published\n",
            "{workspace}, {trigger}"
        );
        assert_eq!(
            partition_event(&output)["continuation"]["fromSteps"],
            serde_json::json!(["build"])
        );
        assert_eq!(ordinals_of(&restored.join("children/design")), ["000001"]);
    }
}

#[test]
fn a_finalizer_uses_live_files_and_rebuilds_a_lost_workspace() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PACKAGE]
steps:
  prepare:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'printf seed > checkout']}
  edit:
    kind: cmd
    workspace: write
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'printf edited >> checkout; printf ready > status']}
    outputs:
      status: {kind: text, from: path, path: status}
  test:
    kind: cmd
    workspace: none
    dependsOn: [edit]
    command: {argv: [sh, -ec, 'test "$PHASE" = continuation']}
finalizers:
  cleanup:
    kind: cmd
    workspace: write
    when: [failed]
    inputs:
      status: {ref: outputs.edit.status}
    command: {argv: [sh, -ec, 'rm -f checkout']}
  package:
    kind: cmd
    workspace: read
    when: [succeeded]
    inputs:
      status: {ref: outputs.edit.status}
    command: {argv: [sh, -ec, 'tar -cf "$PACKAGE" .']}
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial");
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let first: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(first["result"]["primaryIssue"]["node"]["id"], "test");
    compare_saved_retries(&home, id(&first), &["--from", "test"], |mut retry, home| {
        let package = home.join("package.tar");
        retry.env("PHASE", "continuation").env("PACKAGE", &package);
        let output = signed_out(retry);
        let terminal = completed(&output);
        assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
        let archived = Command::new("tar")
            .arg("-xOf")
            .arg(package)
            .arg("./checkout")
            .output()
            .unwrap();
        if home.ends_with("home-a") {
            assert!(
                !archived.status.success(),
                "cleanup removed checkout before retry"
            );
            assert_eq!(
                partition_event(&output)["continuation"]["reexecutedSteps"],
                serde_json::json!(["test"])
            );
            return;
        }
        assert!(archived.status.success());
        assert_eq!(archived.stdout, b"seededited", "{home:?}: {archived:?}");
        let continuation = &partition_event(&output)["continuation"];
        assert_eq!(
            continuation["reexecutedSteps"],
            serde_json::json!(["prepare", "edit", "test"])
        );
        assert_eq!(continuation["fromSteps"], continuation["reexecutedSteps"]);
    });
    assert_eq!(
        fs::read_dir(home.with_file_name("fresh")).unwrap().count(),
        0
    );
}

fn compare_saved_retries(
    home: &Path,
    id: &str,
    args: &[&str],
    mut check: impl FnMut(Command, &Path),
) {
    let other = home.with_file_name("home-b");
    let record = home.with_file_name("record");
    let fresh = home.with_file_name("fresh");
    fs::create_dir(&fresh).unwrap();
    success(create(home, id, &record));
    success(restore(&other, &record));
    for (home, handover) in [(home, false), (other.as_path(), true)] {
        let mut retry = run_command(home, &["retry", id]);
        retry.args(args);
        if handover {
            retry.arg("--handover").arg("--execution-root").arg(&fresh);
        }
        check(retry, home);
    }
}

#[test]
fn replacement_retry_discards_a_removed_writers_files() {
    for declared in [false, true] {
        let setup = if declared { "workspace: new, " } else { "" };
        let seed = format!("  setup: {{kind: cmd, {setup}command: {{argv: [touch, baseline]}}}}\n");
        let writer =
            "  paint: {kind: cmd, dependsOn: [setup], command: {argv: [touch, removed]}}\n";
        let definition = format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
{seed}{writer}  check:
    kind: cmd
    workspace: read
    dependsOn: [paint]
    command: {{argv: [sh, -ec, 'test -f baseline; if test -e removed; then echo stale; else echo clean; fi > "$OBSERVE"; test "$PHASE" = retry']}}
"#
        );
        let bundle = TreeBundle::new(&definition);
        bundle.write_source(
            "replacement.yaml",
            &definition.replace(writer, "").replace("[paint]", "[setup]"),
        );
        let replacement = bundle.source_root().join("replacement.yaml");
        let home = bundle.execution_root().with_file_name("home-a");
        let observe = home.with_file_name("initial-observation");
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial").env("OBSERVE", &observe);
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(fs::read_to_string(&observe).unwrap(), "stale\n");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        compare_saved_retries(
            &home,
            id(&terminal),
            &[
                "--from",
                "check",
                "--workflow",
                replacement.to_str().unwrap(),
            ],
            |mut retry, home| {
                let observe = home.join("observation");
                retry.env("PHASE", "retry").env("OBSERVE", &observe);
                let output = signed_out(retry);
                assert_eq!(completed(&output)["outcome"], "succeeded");
                assert_eq!(
                    fs::read_to_string(observe).unwrap(),
                    "clean\n",
                    "declared={declared}, home={home:?}"
                );
            },
        );
    }
}

#[test]
fn stage_retry_uses_live_edits_and_rebuilds_a_replacement_stage_entry() {
    // At a new position the last settlement supplies the evidence. At an existing
    // position a replacement can remove the stage that supplied its old entry.
    for removed in [false, true] {
        let route = if removed {
            "build"
        } else {
            "{wait: repair, then: build}"
        };
        let design = format!(
            "  design: {{kind: workflow, workflow: design.yaml, on: {{succeeded: {route}, failed: exit.failed}}}}\n"
        );
        let definition = format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
outcomes: [done, failed]
steps:
{design}  build: {{kind: workflow, workflow: build.yaml, on: {{succeeded: exit.done, failed: {{wait: repair, then: build}}}}}}
"#
        );
        let bundle = TreeBundle::new(&definition);
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
steps:
  write: {kind: cmd, command: {argv: [sh, -ec, 'echo wanted > marker']}}
"#,
        );
        bundle.write_source("build.yaml", r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check: {kind: cmd, workspace: read, command: {argv: [sh, -ec, 'if test -e marker; then cat marker; else echo absent; fi > "$OBSERVE"; test "$PHASE" = retry']}}
"#);
        bundle.write_source("replacement.yaml", &definition.replace(&design, ""));
        let replacement = bundle.source_root().join("replacement.yaml");
        let home = bundle.execution_root().with_file_name("home-a");
        let observe = home.with_file_name("initial-observation");
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial").env("OBSERVE", &observe);
        let documents = chained(&signed_out(initial));
        let terminal = documents.last().unwrap();
        assert_eq!(terminal["wait"]["kind"], "repair");
        let marker = bundle.execution_root().join("marker");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "wanted\n");
        let args = if removed {
            vec![
                "--from",
                "build",
                "--workflow",
                replacement.to_str().unwrap(),
            ]
        } else {
            Vec::new()
        };
        compare_saved_retries(&home, id(terminal), &args, |mut retry, location| {
            if !removed && location == home {
                fs::write(&marker, "changed\n").unwrap();
            }
            let observe = location.join("observation");
            retry.env("PHASE", "retry").env("OBSERVE", &observe);
            let output = signed_out(retry);
            assert_eq!(chained(&output).last().unwrap()["outcome"], "succeeded");
            let wanted = if removed {
                "absent\n"
            } else if location == home {
                "changed\n"
            } else {
                "wanted\n"
            };
            assert_eq!(
                fs::read_to_string(observe).unwrap(),
                wanted,
                "removed={removed}, home={location:?}"
            );
        });
    }
}

#[derive(Clone, Copy)]
enum SiblingWorkspaceRun {
    Uninterrupted,
    RetainedRetry,
    DirectChildRetry,
    DirectNestedFullRetry,
    UntouchedRetry,
    IndependentlyRetriedChild,
    MissingCheckout,
    Handover,
}

#[test]
fn an_explicit_execution_root_supplies_the_selected_stage_and_its_successors() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: check, failed: exit.failed}}
  check: {kind: workflow, workflow: check.yaml, on: {succeeded: finish, failed: {wait: repair, then: check}}}
  finish: {kind: workflow, workflow: finish.yaml, on: {succeeded: exit.succeeded, failed: {wait: repair, then: finish}}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
steps:
  seed: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'printf original > note']}}
"#,
    );
    bundle.write_source("check.yaml", r#"schemaVersion: 1
steps:
  edit: {kind: cmd, command: {argv: [sh, -ec, 'test "$(cat note)" = supplied && printf checked >> note']}}
"#);
    bundle.write_source("finish.yaml", r#"schemaVersion: 1
steps:
  read: {kind: cmd, workspace: read, command: {argv: [sh, -ec, 'test "$(cat note)" = suppliedchecked && test -f ready']}}
"#);
    let root = bundle.execution_root();
    let home = root.with_file_name("home");
    let initial = path_run(&bundle, &home);
    let rid = id(&initial);
    assert_eq!(initial["wait"]["then"], "check");

    let alternate = root.with_file_name("alternate");
    fs::create_dir(&alternate).unwrap();
    fs::write(alternate.join("note"), "supplied").unwrap();
    let retried = completed(&run(
        &home,
        &[
            "retry",
            rid,
            "--execution-root",
            alternate.to_str().unwrap(),
        ],
    ));
    assert_eq!(retried["wait"]["then"], "finish");
    assert!(super::workflow_status::status_schema().is_valid(&success(run(&home, &["show", rid]))));
    assert_eq!(
        fs::read_to_string(alternate.join("note")).unwrap(),
        "suppliedchecked"
    );
    let directory = home.join("runs").join(rid);
    assert_eq!(
        fs::read_to_string(directory.join("children/setup/000001/workspaces/seed/note")).unwrap(),
        "original"
    );

    let record = root.with_file_name("record");
    success(create(&home, rid, &record));
    fs::write(alternate.join("ready"), "").unwrap();
    assert_eq!(
        completed(&run(&home, &["retry", rid]))["outcome"],
        "succeeded"
    );

    let restored = root.with_file_name("restored");
    success(restore(&restored, &record));
    let fresh = root.with_file_name("fresh");
    fs::create_dir(&fresh).unwrap();
    fs::write(fresh.join("note"), "supplied").unwrap();
    fs::write(fresh.join("ready"), "").unwrap();
    let handover = run(
        &restored,
        &[
            "retry",
            rid,
            "--execution-root",
            fresh.to_str().unwrap(),
            "--handover",
        ],
    );
    assert_eq!(chained(&handover).last().unwrap()["outcome"], "succeeded");
    assert_eq!(
        fs::read_to_string(fresh.join("note")).unwrap(),
        "suppliedchecked"
    );
}

#[test]
fn sibling_workspace_is_preserved_on_an_uninterrupted_run() {
    check_sibling_workspace(SiblingWorkspaceRun::Uninterrupted);
}

#[test]
fn sibling_workspace_keeps_uncommitted_repairs_on_live_retry() {
    check_sibling_workspace(SiblingWorkspaceRun::RetainedRetry);
}

#[test]
fn sibling_workspace_is_preserved_when_retrying_a_child_directly() {
    check_sibling_workspace(SiblingWorkspaceRun::DirectChildRetry);
    check_sibling_workspace(SiblingWorkspaceRun::DirectNestedFullRetry);
}

#[test]
fn sibling_workspace_keeps_the_failed_childs_own_writes() {
    check_sibling_workspace(SiblingWorkspaceRun::UntouchedRetry);
}

#[test]
fn sibling_workspace_keeps_an_independently_retried_childs_failed_writes() {
    check_sibling_workspace(SiblingWorkspaceRun::IndependentlyRetriedChild);
}

#[test]
fn sibling_workspace_replays_from_its_creator_on_handover() {
    check_sibling_workspace(SiblingWorkspaceRun::Handover);
}

#[test]
fn sibling_workspace_replays_a_missing_creator_on_the_retaining_runner() {
    check_sibling_workspace(SiblingWorkspaceRun::MissingCheckout);
}

fn check_sibling_workspace(placement: SiblingWorkspaceRun) {
    let nested = matches!(placement, SiblingWorkspaceRun::DirectNestedFullRetry);
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, LOG]
outcomes: [done, failed]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: design, failed: exit.failed}}
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: reset, failed: {wait: repair, then: design}}}
  reset: {kind: workflow, workflow: reset.yaml, on: {succeeded: exit.done, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  checkout:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'pwd -P >> "$LOG/setups"; printf original > brief']}
"#,
    );
    if nested {
        bundle.write_source(
            "design.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, LOG]
steps:
  nested: {kind: workflow, workflow: inspect.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        );
    }
    bundle.write_source(
        if nested {
            "inspect.yaml"
        } else {
            "design.yaml"
        },
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, LOG]
steps:
  inspect:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          if test -f brief; then cat brief; else printf missing; fi >> "$LOG/observations"
          echo >> "$LOG/observations"
          if test "$PHASE" = fail_before_writing; then exit 1; fi
          if test "$PHASE" != finish; then touch partial; exit 1; fi
          if test -f partial; then echo partial >> "$LOG/live"; fi
"#,
    );
    bundle.write_source(
        "reset.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  clean:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'test ! -e brief; echo empty >> "$LOG/reset"']}
"#,
    );
    let root = bundle.execution_root();
    let home = root.with_file_name("home");
    let log = root.with_file_name("observations");
    fs::create_dir(&log).unwrap();
    let finish = matches!(placement, SiblingWorkspaceRun::Uninterrupted);
    let mut start = path_command(&bundle, &home);
    start
        .env(
            "PHASE",
            match placement {
                SiblingWorkspaceRun::Uninterrupted => "finish",
                SiblingWorkspaceRun::IndependentlyRetriedChild
                | SiblingWorkspaceRun::DirectChildRetry
                | SiblingWorkspaceRun::DirectNestedFullRetry => "fail_before_writing",
                _ => "wait",
            },
        )
        .env("LOG", &log);
    let first = signed_out(start);
    let first = chained(&first).pop().unwrap();
    let mut expected = vec!["original"];
    let mut expected_setups = 1;
    if finish {
        assert_eq!(first["outcome"], "succeeded");
    } else {
        assert_eq!(first["wait"]["kind"], "repair", "{first}");
        let id = id(&first);
        let setup = fs::read_to_string(log.join("setups")).unwrap();
        let brief = Path::new(setup.trim_end()).join("brief");
        assert_eq!(fs::read_to_string(&brief).unwrap(), "original");
        if matches!(placement, SiblingWorkspaceRun::IndependentlyRetriedChild) {
            let child =
                Path::new(first["runDirectory"].as_str().unwrap()).join("children/design/000001");
            let mut retry_child = run_command(
                &home,
                &["retry", child.to_str().unwrap(), "--from", "inspect"],
            );
            retry_child.env("PHASE", "wait").env("LOG", &log);
            assert_eq!(signed_out(retry_child).status.code(), Some(1));
            assert!(brief.with_file_name("partial").is_file());
            expected.push("original");
        }
        if nested || matches!(placement, SiblingWorkspaceRun::DirectChildRetry) {
            fs::write(&brief, "operator repair").unwrap();
            expected.push("operator repair");
            let published = Path::new(first["runDirectory"].as_str().unwrap());
            let mut child = published.join("children/design/000001");
            if nested {
                child = child.join("children/nested/000001");
            }
            assert_eq!(run_record(&child)["outcome"], "failed");
            if !nested {
                let replacement = root.with_file_name("child-replacement");
                fs::create_dir(&replacement).unwrap();
                let mut handover = run_command(
                    &home,
                    &[
                        "retry",
                        child.to_str().unwrap(),
                        "--execution-root",
                        replacement.to_str().unwrap(),
                        "--handover",
                    ],
                );
                handover.env("PHASE", "finish").env("LOG", &log);
                let output = signed_out(handover);
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                let rejection: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(rejection["outcome"], "rejected");
                assert_eq!(rejection["attemptNumber"], 1);
                assert_eq!(
                    rejection["diagnostics"][0]["code"],
                    "continuation_execution_root_unavailable"
                );
                assert_eq!(run_record(&child)["outcome"], "failed");
                assert_eq!(
                    fs::read_to_string(log.join("observations")).unwrap(),
                    "original\n"
                );
            }
            let mut retry = run_command(&home, &["retry", child.to_str().unwrap()]);
            if nested {
                retry.arg("--all");
            }
            retry.env("PHASE", "finish").env("LOG", &log);
            let result = signed_out(retry);
            assert!(result.status.success(), "{result:?}");
            assert_eq!(chained(&result).last().unwrap()["outcome"], "succeeded");
            let observations = fs::read_to_string(log.join("observations")).unwrap();
            assert_eq!(observations.lines().collect::<Vec<_>>(), expected);
            assert_eq!(fs::read_to_string(log.join("setups")).unwrap(), setup);
            if nested {
                return;
            }
        }
        let mut retry = if matches!(
            placement,
            SiblingWorkspaceRun::RetainedRetry
                | SiblingWorkspaceRun::DirectChildRetry
                | SiblingWorkspaceRun::UntouchedRetry
                | SiblingWorkspaceRun::IndependentlyRetriedChild
                | SiblingWorkspaceRun::MissingCheckout
        ) {
            if matches!(placement, SiblingWorkspaceRun::RetainedRetry) {
                fs::write(brief, "operator repair").unwrap();
                expected.push("operator repair");
            } else if !matches!(placement, SiblingWorkspaceRun::DirectChildRetry) {
                expected.push("original");
                if matches!(placement, SiblingWorkspaceRun::MissingCheckout) {
                    expected_setups = 2;
                    fs::rename(brief.parent().unwrap(), log.join("lost-checkout")).unwrap();
                }
            }
            run_command(&home, &["retry", id])
        } else {
            let record = root.with_file_name("record");
            let replacement = root.with_file_name("replacement");
            let fresh = root.with_file_name("fresh");
            fs::create_dir(&fresh).unwrap();
            success(create(&home, id, &record));
            success(restore(&replacement, &record));
            discard_source_host(&bundle, &home);
            expected.push("original");
            expected_setups = 2;
            run_command(
                &replacement,
                &[
                    "retry",
                    id,
                    "--execution-root",
                    fresh.to_str().unwrap(),
                    "--handover",
                ],
            )
        };
        retry.env("PHASE", "finish").env("LOG", &log);
        let result = signed_out(retry);
        assert_eq!(chained(&result).last().unwrap()["outcome"], "succeeded");
    }
    assert_eq!(
        log.join("live").exists(),
        matches!(
            placement,
            SiblingWorkspaceRun::RetainedRetry
                | SiblingWorkspaceRun::UntouchedRetry
                | SiblingWorkspaceRun::IndependentlyRetriedChild
        )
    );
    assert_eq!(fs::read_to_string(log.join("reset")).unwrap(), "empty\n");
    let observations = fs::read_to_string(log.join("observations")).unwrap();
    assert_eq!(observations.lines().collect::<Vec<_>>(), expected);
    assert_eq!(
        fs::read_to_string(log.join("setups"))
            .unwrap()
            .lines()
            .count(),
        expected_setups
    );
}

#[test]
fn nested_failure_before_a_new_step_keeps_the_incoming_workspace_on_start_and_replay() {
    for wait in [false, true] {
        let route = if wait {
            "{wait: repair, then: nested}"
        } else {
            "nested"
        };
        let bundle = TreeBundle::new(&format!(
            r#"schemaVersion: 1
environmentPassthrough: [OBSERVE]
steps:
  setup: {{kind: workflow, workflow: setup.yaml, on: {{succeeded: gate, failed: exit.failed}}}}
  gate: {{kind: workflow, workflow: gate.yaml, on: {{succeeded: {route}, failed: exit.failed}}}}
  nested: {{kind: workflow, workflow: nested.yaml, on: {{succeeded: exit.succeeded, failed: exit.failed}}}}
"#
        ));
        bundle.write_source("setup.yaml", "schemaVersion: 1\nsteps:\n  create: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'test ! -e brief; printf established > brief']}}\n");
        bundle.write_source("gate.yaml", "schemaVersion: 1\nsteps:\n  gate: {kind: cmd, workspace: none, command: {argv: [sh, -c, 'exit 0']}}\n");
        bundle.write_source(
            "nested.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [OBSERVE]
steps:
  attempt: {kind: workflow, workflow: attempt.yaml, on: {succeeded: read, failed: read}}
  read: {kind: workflow, workflow: read.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
        );
        bundle.write_source(
            "attempt.yaml",
            r#"schemaVersion: 1
steps:
  abort: {kind: cmd, workspace: none, command: {argv: [sh, -c, 'exit 1']}}
  reset: {kind: cmd, workspace: new, command: {argv: [sh, -c, 'printf replacement > brief']}}
"#,
        );
        bundle.write_source("read.yaml", "schemaVersion: 1\nenvironmentPassthrough: [OBSERVE]\nsteps:\n  inspect: {kind: cmd, command: {argv: [sh, -ec, 'cat brief > \"$OBSERVE\"']}}\n");
        let home = bundle.execution_root().with_file_name("home-a");
        let observation = home.with_file_name("observation");
        let mut start = path_command(&bundle, &home);
        start
            .args(["--max-parallel", "1"])
            .env("OBSERVE", &observation);
        let output = signed_out(start);
        let terminal = chained(&output).pop().unwrap();
        if wait {
            assert_eq!(terminal["wait"]["kind"], "repair");
            compare_saved_retries(&home, id(&terminal), &[], |mut retry, host| {
                let observation = host.join("observation");
                retry.env("OBSERVE", &observation);
                let result = signed_out(retry);
                assert!(result.status.success(), "{result:?}");
                assert_eq!(fs::read_to_string(observation).unwrap(), "established");
            });
        } else {
            assert_eq!(fs::read_to_string(observation).unwrap(), "established");
        }
    }
}

#[test]
fn live_retry_keeps_the_failed_writers_files_and_runs_its_creator_once() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  setup:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'echo setup >> "$LOG/started"; echo original > brief']}
  design:
    kind: cmd
    dependsOn: [setup]
    command:
      argv:
        - sh
        - -ec
        - |
          cat brief >> "$LOG/seen"
          if test ! -f "$LOG/retry"; then
            echo partial > brief
            exit 1
          fi
"#,
    );
    for override_definition in ["pinned", "identical", "changed-design"] {
        let home = bundle
            .execution_root()
            .with_file_name(format!("home-{override_definition}"));
        let log = home.with_file_name(format!("log-{override_definition}"));
        fs::create_dir(&log).unwrap();
        let mut start = path_command(&bundle, &home);
        start.env("LOG", &log);
        let failed = signed_out(start);
        assert_eq!(failed.status.code(), Some(1));
        let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
        assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "design");
        fs::write(log.join("retry"), "").unwrap();
        let mut retry = run_command(&home, &["retry", id(&terminal)]);
        if override_definition != "pinned" {
            let source = bundle.source_root().join("workflow.yaml");
            let contents = fs::read_to_string(&source).unwrap();
            let override_file = bundle.source_root().join("override.yaml");
            let contents = if override_definition == "identical" {
                contents
            } else {
                contents.replace("cat brief >>", "test -f brief; cat brief >>")
            };
            fs::write(&override_file, contents).unwrap();
            retry
                .args(["--from", "design", "--workflow"])
                .arg(override_file);
        }
        retry.env("LOG", &log);
        assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
        assert_eq!(
            fs::read_to_string(log.join("seen")).unwrap(),
            "original\npartial\n"
        );
        assert_eq!(fs::read_to_string(log.join("started")).unwrap(), "setup\n");
    }
}

#[test]
fn dataflow_retry_rebuilds_only_the_missing_selected_workspace() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  left: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'echo left > note; pwd -P >> "$LOG/left"']}}
  right: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'echo right > note; pwd -P >> "$LOG/right"']}}
  amendLeft: {kind: cmd, dependsOn: [left], command: {argv: [sh, -ec, 'cat note >> "$LOG/saw-left"; echo partial >> note']}}
  amendRight: {kind: cmd, dependsOn: [right], command: {argv: [sh, -ec, 'cat note >> "$LOG/saw-right"; echo partial >> note']}}
  stop: {kind: cmd, dependsOn: [amendLeft, amendRight], workspace: none, command: {argv: [sh, -ec, 'test -f "$LOG/proceed"']}}
"#,
    );
    for replace_directory in [false, true] {
        let home = bundle
            .execution_root()
            .with_file_name(format!("home-{replace_directory}"));
        let log = home.with_file_name(format!("log-{replace_directory}"));
        fs::create_dir(&log).unwrap();
        let mut start = path_command(&bundle, &home);
        start.env("LOG", &log);
        let output = signed_out(start);
        assert_eq!(output.status.code(), Some(1));
        let first: Value = serde_json::from_slice(&output.stdout).unwrap();
        let left = fs::read_to_string(log.join("left")).unwrap();
        let left = Path::new(left.trim());
        if replace_directory {
            fs::rename(left, log.join("old-checkout")).unwrap();
        } else {
            fs::write(left.join("note"), "repair\n").unwrap();
        }
        fs::write(log.join("proceed"), "").unwrap();
        let mut retry = run_command(
            &home,
            &[
                "retry",
                id(&first),
                "--from",
                "amendLeft",
                "--from",
                "amendRight",
            ],
        );
        retry.env("LOG", &log);
        assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
        let expected = if replace_directory {
            "left\nleft\n"
        } else {
            "left\nrepair\n"
        };
        assert_eq!(fs::read_to_string(log.join("saw-left")).unwrap(), expected);
        assert_eq!(
            fs::read_to_string(log.join("saw-right")).unwrap(),
            "right\nright\npartial\n"
        );
    }
}

#[test]
fn a_named_retry_keeps_repairs_only_in_the_checkout_of_the_selected_stage() {
    for edit_selected in [false, true] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  first: {kind: workflow, workflow: first.yaml, on: {succeeded: amend, failed: exit.failed}}
  amend: {kind: workflow, workflow: amend.yaml, on: {succeeded: reset, failed: exit.failed}}
  reset: {kind: workflow, workflow: reset.yaml, on: {succeeded: finish, failed: exit.failed}}
  finish: {kind: workflow, workflow: finish.yaml, on: {succeeded: exit.succeeded, failed: {wait: repair, then: finish}}}
"#,
        );
        for (file, declaration, command) in [
            (
                "first",
                "workspace: new, ",
                r#"printf base > file; pwd -P > "$LOG/first""#,
            ),
            (
                "amend",
                "",
                r#"cat file >> "$LOG/seen"; echo >> "$LOG/seen"; printf :owned >> file"#,
            ),
            (
                "reset",
                "workspace: new, ",
                r#"printf last > file; pwd -P > "$LOG/reset""#,
            ),
            ("finish", "", r#"test -f "$LOG/proceed""#),
        ] {
            bundle.write_source(&format!("{file}.yaml"), &format!(
                "schemaVersion: 1\nenvironmentPassthrough: [LOG]\nsteps:\n  work: {{kind: cmd, {declaration}command: {{argv: [sh, -ec, '{command}']}}}}\n"
            ));
        }
        let home = bundle.execution_root().with_file_name("home");
        let log = home.with_file_name("log");
        fs::create_dir(&log).unwrap();
        let mut create = path_command(&bundle, &home);
        create.env("LOG", &log);
        let first = chained(&signed_out(create)).pop().unwrap();
        assert_eq!(first["wait"]["kind"], "repair");
        let edited = if edit_selected { "first" } else { "reset" };
        let checkout = fs::read_to_string(log.join(edited)).unwrap();
        fs::write(Path::new(checkout.trim_end()).join("file"), "repair").unwrap();
        fs::write(log.join("proceed"), "").unwrap();
        let mut retry = run_command(&home, &["retry", id(&first), "--from", "amend"]);
        retry.env("LOG", &log);
        let result = chained(&signed_out(retry)).pop().unwrap();
        assert_eq!(result["outcome"], "succeeded", "{result}");
        let expected = if edit_selected {
            "base\nrepair\n"
        } else {
            "base\nbase:owned\n"
        };
        assert_eq!(fs::read_to_string(log.join("seen")).unwrap(), expected);
    }
}

#[test]
fn a_sibling_inherits_the_workspace_created_during_finalization() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
outcomes: [done, failed]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: inspect, failed: exit.failed}}
  inspect: {kind: workflow, workflow: inspect.yaml, on: {succeeded: exit.done, failed: {wait: repair, then: inspect}}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
steps:
  prepare: {kind: cmd, command: {argv: [sh, -ec, 'echo old > brief']}}
finalizers:
  checkout: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'test ! -e brief; echo fresh > brief']}}
"#,
    );
    bundle.write_source(
        "inspect.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  read: {kind: cmd, command: {argv: [sh, -ec, 'cat brief >> "$LOG/seen"; test -f "$LOG/ready"']}}
"#,
    );

    let home = bundle.execution_root().with_file_name("home");
    let log = home.with_file_name("log");
    fs::create_dir(&log).unwrap();
    let mut start = path_command(&bundle, &home);
    start.env("LOG", &log);
    let first = completed(&signed_out(start));
    assert_eq!(first["wait"]["then"], "inspect");
    assert_eq!(fs::read_to_string(log.join("seen")).unwrap(), "fresh\n");

    fs::write(log.join("ready"), "").unwrap();
    compare_saved_retries(&home, id(&first), &[], |mut retry, retry_home| {
        retry.env("LOG", &log);
        chained(&signed_out(retry));
        assert_eq!(
            run_record(&retry_home.join("runs").join(id(&first)))["outcome"],
            "done"
        );
    });
    assert_eq!(
        fs::read_to_string(log.join("seen")).unwrap(),
        "fresh\nfresh\nfresh\n"
    );
}

#[test]
fn a_completed_child_rebuilds_its_checkout_from_the_saved_revision() {
    let save = r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  save:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'if test -f "$LOG/proceed"; then echo revised; else echo approved; fi > revision; echo save >> "$LOG/steps"']}
    outputs: {revision: {kind: text, from: path, path: revision}}
"#;
    let checkout = r#"  checkout:
    kind: cmd
    workspace: new
    inputs: {revision: {ref: outputs.save.revision}}
    command: {argv: [sh, -ec, 'cp "$USEFUL_STEP_INPUTS/values/revision" brief; echo checkout >> "$LOG/steps"']}
"#;
    for section in ["", "finalizers:\n"] {
        check_child_checkout_replay(
            &[save, section, checkout].concat(),
            None,
            "seed\nsave\ncheckout\ncheckout\n",
            "approved\napproved\n",
            None,
        );
    }
}

#[test]
fn a_nested_finalizer_recreates_its_checkout_from_the_files_its_input_reader_needs() {
    check_child_checkout_replay(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  collect: {kind: workflow, workflow: collect.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
finalizers:
  checkout:
    kind: cmd
    workspace: new
    inputs: {plan: {ref: outputs.collect.plan}}
    command: {argv: [sh, -ec, 'test ! -e seed; cp "$USEFUL_STEP_INPUTS/values/plan" brief; echo checkout >> "$LOG/steps"']}
"#,
        Some(
            r#"schemaVersion: 1
steps:
  read:
    kind: cmd
    workspace: read
    command: {argv: [test, -f, seed]}
    outputs: {plan: {kind: text, from: path, path: seed}}
exports: {plan: {ref: outputs.read.plan}}
"#,
        ),
        "seed\ncheckout\nseed\ncheckout\n",
        "brief\nbrief\n",
        None,
    );
}

#[test]
fn a_reader_finalizer_rebuilds_its_incoming_files_before_the_next_finalizer_creates_a_checkout() {
    check_child_checkout_replay(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  checked: {kind: cmd, workspace: none, command: {argv: ['true']}}
finalizers:
  inspect:
    kind: cmd
    workspace: read
    command: {argv: [test, -s, seed]}
    outputs: {plan: {kind: text, from: path, path: seed}}
  checkout:
    kind: cmd
    workspace: new
    inputs: {plan: {ref: outputs.inspect.plan}}
    command: {argv: [sh, -ec, 'cp "$USEFUL_STEP_INPUTS/values/plan" brief; echo checkout >> "$LOG/steps"']}
"#,
        None,
        "seed\ncheckout\nseed\ncheckout\n",
        "brief\nbrief\n",
        None,
    );
}

#[test]
fn an_edge_finalizer_replays_in_its_childs_outgoing_checkout() {
    check_outgoing_stage_finalizer(None);
}

#[test]
fn a_separately_repaired_child_rebuilds_from_its_selected_workspace() {
    check_outgoing_stage_finalizer(Some("collect"));
}

fn check_outgoing_stage_finalizer(repair_stage: Option<&str>) {
    check_child_checkout_replay(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  first: {kind: workflow, workflow: collect.yaml, on: {succeeded: collect, failed: exit.failed}}
  collect: {kind: workflow, workflow: collect.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
finalizers:
  stamp:
    kind: cmd
    command: {argv: [sh, -ec, 'test "$(cat brief)" = brief; echo stamped > brief; echo stamp >> "$LOG/steps"; test ! -e "$LOG/pause-stamp"']}
"#,
        Some(
            r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  checkout: {kind: cmd, workspace: new, command: {argv: [sh, -ec, 'test ! -e seed; echo brief > brief; echo checkout >> "$LOG/steps"']}}
"#,
        ),
        if repair_stage.is_some() {
            "seed\ncheckout\ncheckout\nstamp\ncheckout\nstamp\ncheckout\nstamp\n"
        } else {
            "seed\ncheckout\ncheckout\nstamp\ncheckout\nstamp\n"
        },
        "stamped\nstamped\n",
        repair_stage,
    );
}

fn check_child_checkout_replay(
    setup: &str,
    child: Option<&str>,
    expected_steps: &str,
    expected_reads: &str,
    repair_stage: Option<&str>,
) {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  bootstrap: {kind: workflow, workflow: bootstrap.yaml, on: {succeeded: setup, failed: exit.failed}}
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: design, failed: {wait: repair, then: setup}}}
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: exit.succeeded, failed: {wait: repair, then: design}}}
"#,
    );
    bundle.write_source(
        "bootstrap.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  seed: {kind: cmd, command: {argv: [sh, -ec, 'echo brief > seed; echo seed >> "$LOG/steps"']}}
"#,
    );
    bundle.write_source("setup.yaml", setup);
    if let Some(child) = child {
        bundle.write_source("collect.yaml", child);
    }
    bundle.write_source("design.yaml", r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  read: {kind: cmd, workspace: read, command: {argv: [sh, -ec, 'cat brief >> "$LOG/seen"; test -f "$LOG/proceed"']}}
"#);
    let root = bundle.execution_root();
    let home = root.with_file_name("home-a");
    let log = root.with_file_name("log");
    fs::create_dir(&log).unwrap();
    if repair_stage.is_some() {
        fs::write(log.join("pause-stamp"), "").unwrap();
    }
    let mut create = path_command(&bundle, &home);
    create.env("LOG", &log);
    let initial = chained(&signed_out(create)).pop().unwrap();
    assert_eq!(initial["wait"]["kind"], "repair");
    let id = id(&initial);
    if let Some(selected) = repair_stage {
        assert_eq!(initial["wait"]["then"], "setup");
        fs::remove_file(log.join("pause-stamp")).unwrap();
        let package = home.join("runs").join(id).join("children/setup/000001");
        let mut repair = run_command(
            &home,
            &[
                "retry",
                package.to_str().unwrap(),
                "--from",
                selected,
                "--execution-root",
                root.to_str().unwrap(),
            ],
        );
        repair.env("LOG", &log);
        assert_eq!(completed(&signed_out(repair))["outcome"], "succeeded");
        let mut retry = run_command(&home, &["retry", id]);
        retry.env("LOG", &log);
        assert_eq!(completed(&signed_out(retry))["wait"]["then"], "design");
    } else {
        assert_eq!(initial["wait"]["then"], "design");
    }
    let (other, fresh) = move_run(&bundle, &home, id);
    fs::write(log.join("proceed"), "").unwrap();
    let mut retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            fresh.to_str().unwrap(),
            "--handover",
        ],
    );
    retry.env("LOG", &log);
    let final_run = chained(&signed_out(retry)).pop().unwrap();
    assert_eq!(final_run["outcome"], "succeeded", "{final_run}");
    assert_eq!(
        run_record(&other.join("runs").join(id))["outcome"],
        "succeeded"
    );
    assert_eq!(
        fs::read_to_string(log.join("steps")).unwrap(),
        expected_steps
    );
    assert_eq!(
        fs::read_to_string(log.join("seen")).unwrap(),
        expected_reads
    );
}

#[test]
fn a_reader_runs_again_when_its_workspace_is_rebuilt() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, VALUE, OBSERVE]
steps:
  aSetup:
    kind: cmd
    command: {argv: [sh, -ec, 'printf original > plan']}
  bEdit:
    kind: cmd
    dependsOn: [aSetup]
    command: {argv: [sh, -ec, 'printf %s "$VALUE" > plan']}
  cInspect:
    kind: cmd
    dependsOn: [aSetup]
    workspace: read
    command: {argv: [test, -f, plan]}
    outputs:
      plan: {kind: text, from: path, path: plan}
  verify:
    kind: cmd
    dependsOn: [bEdit]
    workspace: read
    inputs:
      saved: {ref: outputs.cInspect.plan}
    command:
      argv:
        - sh
        - -ec
        - |
          file=$(cat plan)
          saved=$(cat "$USEFUL_STEP_INPUTS/values/saved")
          printf '%s/%s\n' "$file" "$saved" >> "$OBSERVE"
          test "$PHASE" = finish
          test "$file" = "$saved"
"#,
    );
    let home = bundle.execution_root().with_file_name("initial");
    let observe = home.with_file_name("observed");
    let mut initial = path_command(&bundle, &home);
    initial
        .args(["--max-parallel", "1"])
        .env("PHASE", "first")
        .env("VALUE", "original")
        .env("OBSERVE", &observe);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    let id = id(&terminal);
    let record = home.with_file_name("initial-record");
    let second = home.with_file_name("second");
    let checkout = home.with_file_name("second-checkout");
    fs::create_dir(&checkout).unwrap();
    success(create(&home, id, &record));
    success(restore(&second, &record));
    let mut retry = run_command(
        &second,
        &[
            "retry",
            id,
            "--from",
            "verify",
            "--execution-root",
            checkout.to_str().unwrap(),
            "--handover",
        ],
    );
    retry
        .env("PHASE", "second")
        .env("VALUE", "original")
        .env("OBSERVE", &observe);
    let failed = signed_out(retry);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let result = read_json(
        &second
            .join("runs")
            .join(id)
            .join("attempts/000002/result/result.json"),
    );
    let reader = result["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "cInspect")
        .unwrap();
    assert_eq!(reader["state"], "succeeded");
    compare_saved_retries(&second, id, &["--from", "bEdit"], |mut retry, home| {
        let observe = home.join("observed");
        retry
            .env("PHASE", "finish")
            .env("VALUE", "revised")
            .env("OBSERVE", &observe);
        let result = signed_out(retry);
        assert_eq!(fs::read_to_string(observe).unwrap(), "revised/revised\n");
        assert_eq!(completed(&result)["outcome"], "succeeded");
    });
}

#[test]
fn rebuilding_a_shared_writer_reuses_a_private_publication_by_its_actual_inputs() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [CALLS, PHASE, VALUE]
steps:
  setup:
    kind: cmd
    command: {argv: [sh, -ec, 'printf approved > plan; printf %s "$VALUE" > value']}
    outputs: {value: {kind: text, from: path, path: value}}
  announce:
    kind: cmd
    workspace: new
    inputs: {value: {ref: outputs.setup.value}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/value" >> "$CALLS"; echo >> "$CALLS"']}
  verify:
    kind: cmd
    dependsOn: [setup]
    condition: {any: [{disposition: {node: announce, is: succeeded}}, {disposition: {node: announce, is: inherited}}]}
    workspace: read
    command: {argv: [sh, -ec, 'test "$(cat plan)" = approved; test "$PHASE" = retry']}
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let calls = home.with_file_name("initial-calls");
    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "first")
        .env("VALUE", "original")
        .env("CALLS", &calls);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(fs::read_to_string(calls).unwrap(), "original\n");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    let id = id(&terminal);
    compare_saved_retries(&home, id, &["--from", "verify"], |mut retry, home| {
        let calls = home.join("calls");
        retry
            .env("PHASE", "retry")
            .env("VALUE", "original")
            .env("CALLS", &calls);
        assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
        assert!(!calls.exists(), "publication repeated in {home:?}");
    });
    let changed = home.with_file_name("changed");
    let checkout = home.with_file_name("changed-checkout");
    fs::create_dir(&checkout).unwrap();
    success(restore(&changed, &home.with_file_name("record")));
    let calls = changed.join("calls");
    let mut retry = run_command(
        &changed,
        &[
            "retry",
            id,
            "--from",
            "verify",
            "--execution-root",
            checkout.to_str().unwrap(),
            "--handover",
        ],
    );
    retry
        .env("PHASE", "retry")
        .env("VALUE", "revised")
        .env("CALLS", &calls);
    assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
    assert_eq!(fs::read_to_string(calls).unwrap(), "revised\n");
}

#[test]
fn local_repairs_belong_to_the_checkout_the_attempt_kept() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [OBSERVE]
steps:
  check: {kind: cmd, command: {argv: [sh, -ec, 'cat plan > "$OBSERVE"; test "$(cat plan)" = repaired']}}
"#,
    );
    let root = bundle.execution_root();
    fs::write(root.join("plan"), "original").unwrap();
    let home = root.with_file_name("home");
    let other = root.with_file_name("restored");
    let record = root.with_file_name("record");
    let observe = root.with_file_name("observed");
    let mut initial = path_command(&bundle, &home);
    initial.env("OBSERVE", &observe);
    let failed = signed_out(initial);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    let id = id(&terminal);
    success(create(&home, id, &record));
    success(restore(&other, &record));
    let retained = root.with_file_name("held-aside");
    fs::rename(root, &retained).unwrap();
    fs::create_dir(root).unwrap();
    fs::write(root.join("plan"), "repaired").unwrap();
    for home in [&home, &other] {
        let mut retry = run_command(home, &["retry", id]);
        retry.env("OBSERVE", &observe);
        let output = signed_out(retry);
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "rejected", "{output:?}");
        assert_eq!(fs::read_to_string(&observe).unwrap(), "original");
    }
    fs::remove_dir_all(root).unwrap();
    fs::rename(retained, root).unwrap();
    fs::write(root.join("plan"), "repaired").unwrap();
    let mut retry = run_command(&home, &["retry", id]);
    retry.env("OBSERVE", &observe);
    assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
    assert_eq!(fs::read_to_string(observe).unwrap(), "repaired");
}

#[test]
fn replacement_replays_a_writer_whose_effective_environment_changes() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [LOG]
steps:
  setup: {kind: cmd, command: {argv: [sh, -ec, 'printf %s "${MODE:-original}" > state']}}
  check: {kind: cmd, workspace: read, dependsOn: [setup], command: {argv: [sh, -ec, 'cat state > "$LOG"; test "$(cat state)" = revised']}}
"#;
    let bundle = TreeBundle::new(definition);
    bundle.write_source(
        "replacement.yaml",
        &definition.replace("[LOG]", "[LOG, MODE]"),
    );
    let replacement = bundle.source_root().join("replacement.yaml");
    let home = bundle.execution_root().with_file_name("home-a");
    let log = home.with_file_name("initial-log");
    let mut initial = path_command(&bundle, &home);
    initial.env("MODE", "revised").env("LOG", &log);
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(fs::read_to_string(log).unwrap(), "original");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    compare_saved_retries(
        &home,
        id(&terminal),
        &[
            "--from",
            "check",
            "--workflow",
            replacement.to_str().unwrap(),
        ],
        |mut retry, home| {
            let log = home.join("seen");
            retry.env("MODE", "revised").env("LOG", &log);
            let output = signed_out(retry);
            assert_eq!(fs::read_to_string(log).unwrap(), "revised");
            assert_eq!(completed(&output)["outcome"], "succeeded");
        },
    );
}

#[test]
fn retry_replays_a_write_between_two_selected_workspace_entries() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, LOG]
steps:
  early: {kind: cmd, workspace: read, command: {argv: [sh, -ec, 'test ! -e marker']}}
  paint: {kind: cmd, command: {argv: [sh, -ec, 'touch marker; echo paint >> "$LOG"']}}
  late: {kind: cmd, workspace: read, dependsOn: [early, paint], command: {argv: [test, -f, marker]}}
  stop: {kind: cmd, workspace: none, dependsOn: [late], command: {argv: [sh, -ec, 'test "$PHASE" = retry']}}
finalizers:
  reset: {kind: cmd, command: {argv: [rm, -f, marker]}}
"#;
    for selection in [
        &["--from", "early"][..],
        &["--from", "early", "--from", "late"][..],
    ] {
        let bundle = TreeBundle::new(definition);
        let home = bundle.execution_root().with_file_name("home-a");
        let mut initial = path_command(&bundle, &home);
        initial
            .args(["--max-parallel", "1"])
            .env("PHASE", "initial")
            .env("LOG", home.with_file_name("initial-log"));
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "stop");
        assert!(!bundle.execution_root().join("marker").exists());
        fs::rename(bundle.execution_root(), home.join("lost-execution")).unwrap();
        compare_saved_retries(&home, id(&terminal), selection, |mut retry, home| {
            let log = home.join("writes");
            retry.env("PHASE", "retry").env("LOG", &log);
            let output = signed_out(retry);
            assert_eq!(completed(&output)["outcome"], "succeeded");
            assert_eq!(fs::read_to_string(log).unwrap(), "paint\n");
        });
    }
}

#[test]
fn retry_rechecks_a_reader_that_overlapped_the_selected_writer() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [VERSION, OBSERVE]
steps:
  seed: {kind: cmd, command: {argv: [sh, -ec, 'printf original > plan']}}
  edit:
    kind: cmd
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          printf %s "$VERSION" > plan
          touch "$OBSERVE.written"
          if test "$VERSION" = original; then
            i=0
            while test ! -f "$OBSERVE.read" && test "$i" -lt 100; do sleep 0.1; i=$((i+1)); done
            test -f "$OBSERVE.read"
          fi
  inspect:
    kind: cmd
    workspace: read
    dependsOn: [seed]
    command:
      argv:
        - sh
        - -ec
        - |
          i=0
          while test ! -f "$OBSERVE.written" && test "$i" -lt 100; do sleep 0.1; i=$((i+1)); done
          test -f "$OBSERVE.written"
          touch "$OBSERVE.read"
    outputs: {plan: {kind: text, from: path, path: plan}}
  verify:
    kind: cmd
    workspace: read
    dependsOn: [edit]
    inputs: {saved: {ref: outputs.inspect.plan}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s/%s' "$(cat plan)" "$(cat "$USEFUL_STEP_INPUTS/values/saved")" > "$OBSERVE"
          test "$(cat "$OBSERVE")" = revised/revised
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let observe = home.with_file_name("initial-observation");
    let mut initial = path_command(&bundle, &home);
    initial
        .args(["--max-parallel", "2"])
        .env("VERSION", "original")
        .env("OBSERVE", &observe);
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "verify");
    assert_eq!(fs::read_to_string(&observe).unwrap(), "original/original");
    compare_saved_retries(
        &home,
        id(&terminal),
        &["--from", "edit"],
        |mut retry, home| {
            let observe = home.join("observation");
            retry.env("VERSION", "revised").env("OBSERVE", &observe);
            let output = signed_out(retry);
            assert_eq!(fs::read_to_string(observe).unwrap(), "revised/revised");
            assert_eq!(completed(&output)["outcome"], "succeeded");
        },
    );
}

#[test]
fn replacement_retry_rebuilds_workspace_observed_only_by_finalizer() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  setup: {kind: cmd, command: {argv: [sh, -ec, 'printf original > plan']}}
  build: {kind: cmd, workspace: none, dependsOn: [setup], command: {argv: [sh, -ec, 'test "$PHASE" = retry']}}
finalizers:
  inspect:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'cat plan > "$OBSERVE"']}
"#;
    let bundle = TreeBundle::new(definition);
    let revised = definition.replace("printf original", "printf revised");
    bundle.write_source("replacement.yaml", &revised);
    let replacement = bundle.source_root().join("replacement.yaml");
    let home = bundle.execution_root().with_file_name("home-a");
    let observe = home.with_file_name("initial-observation");
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial").env("OBSERVE", &observe);
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "build");
    assert_eq!(fs::read_to_string(&observe).unwrap(), "original");

    let fresh = TreeBundle::new(&revised);
    let fresh_home = fresh.execution_root().with_file_name("home");
    let fresh_observation = fresh_home.with_file_name("observation");
    let mut create = path_command(&fresh, &fresh_home);
    create
        .env("PHASE", "retry")
        .env("OBSERVE", &fresh_observation);
    let output = signed_out(create);
    assert_eq!(completed(&output)["outcome"], "succeeded");
    let expected = fs::read_to_string(fresh_observation).unwrap();
    assert_eq!(expected, "revised");

    compare_saved_retries(
        &home,
        id(&terminal),
        &[
            "--from",
            "build",
            "--workflow",
            replacement.to_str().unwrap(),
        ],
        |mut retry, home| {
            let observe = home.join("observation");
            retry.env("PHASE", "retry").env("OBSERVE", &observe);
            let output = signed_out(retry);
            assert_eq!(completed(&output)["outcome"], "succeeded");
            assert_eq!(fs::read_to_string(observe).unwrap(), expected, "{home:?}");
        },
    );
}

#[test]
fn retry_rechecks_readers_of_rebuilt_workspaces() {
    for (sibling_writer, replace_definition, shared_root) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, false, true),
    ] {
        let (writer, prerequisite, selection) = if sibling_writer {
            (
                r#"  bWrite:
    kind: cmd
    workspace: write
    dependsOn: [seed]
    command: {argv: [sh, -ec, 'printf %s "$VERSION" > plan.txt']}
"#,
                "seed",
                "bWrite",
            )
        } else {
            ("", "seed", "seed")
        };
        let definition = format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, VERSION, OBSERVE]
steps:
  seed:
    kind: cmd
    workspace: new
    command: {{argv: [sh, -ec, 'printf %s "$VERSION" > plan.txt']}}
{writer}  cDigest:
    kind: cmd
    workspace: read
    dependsOn: [{prerequisite}]
    command: {{argv: [test, -s, plan.txt]}}
    outputs: {{plan: {{kind: text, from: path, path: plan.txt}}}}
  verify:
    kind: cmd
    workspace: read
    inputs: {{digest: {{ref: outputs.cDigest.plan}}}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s/%s' "$(cat "$USEFUL_STEP_INPUTS/values/digest")" "$(cat plan.txt)" > "$OBSERVE"
          test "$PHASE" = retry
"#
        );
        // The same writer and reader as siblings in the execution root, with no `new` step.
        let definition = if shared_root {
            let (steps, rest) = definition.split_once("  seed:\n").unwrap();
            let (_, rest) = rest.split_once("  bWrite:\n").unwrap();
            format!("{steps}  bWrite:\n{rest}").replace("    dependsOn: [seed]\n", "")
        } else {
            definition
        };
        let bundle = TreeBundle::new(&definition);
        let replacement = bundle.source_root().join("replacement.yaml");
        if replace_definition {
            let rewritten = writer.replace("printf %s \"$VERSION\"", "printf revised");
            bundle.write_source("replacement.yaml", &definition.replace(writer, &rewritten));
        }
        let home = bundle.execution_root().with_file_name("home-a");
        let initial_observation = home.with_file_name("initial-observation");
        let mut initial = path_command(&bundle, &home);
        initial
            .args(["--max-parallel", "1"])
            .env("VERSION", "original")
            .env("PHASE", "initial")
            .env("OBSERVE", &initial_observation);
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            terminal["result"]["primaryIssue"]["node"]["id"], "verify",
            "{terminal}"
        );
        assert_eq!(
            fs::read_to_string(initial_observation).unwrap(),
            "original/original"
        );

        let mut observations = Vec::new();
        // Selecting the reader leaves the changed writer for continuation to discover.
        let entry = if replace_definition {
            "cDigest"
        } else {
            selection
        };
        let mut args = vec!["--from", entry];
        if shared_root {
            // The failed verifier does not depend on the writer, so the retry names it too.
            args.extend(["--from", "verify"]);
        }
        if replace_definition {
            args.extend(["--workflow", replacement.to_str().unwrap()]);
        }
        let retry_version = if replace_definition {
            "wrong"
        } else {
            "revised"
        };
        compare_saved_retries(&home, id(&terminal), &args, |mut retry, home| {
            let observation = home.join("observation");
            retry
                .env("VERSION", retry_version)
                .env("PHASE", "retry")
                .env("OBSERVE", &observation);
            assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
            observations.push(fs::read_to_string(observation).unwrap());
        });
        if replace_definition {
            let clean = home.with_file_name("fresh-run-root");
            fs::create_dir(&clean).unwrap();
            let observation = home.with_file_name("fresh-observation");
            let mut fresh =
                path_command_at(&bundle, &home.with_file_name("fresh-run-home"), &clean);
            fresh
                .args(["--workflow", "replacement.yaml", "--max-parallel", "1"])
                .env("VERSION", retry_version)
                .env("PHASE", "retry")
                .env("OBSERVE", &observation);
            assert_eq!(completed(&signed_out(fresh))["outcome"], "succeeded");
            observations.push(fs::read_to_string(observation).unwrap());
        }
        assert!(
            observations
                .iter()
                .all(|observation| observation == "revised/revised"),
            "sibling writer: {sibling_writer}, replaced definition: {replace_definition}, \
             shared root: {shared_root}, reader: {observations:?}"
        );
    }
}

#[test]
fn retry_rechecks_readers_of_rebuilt_git_workspaces() {
    let mut observations = Vec::new();
    for replace_definition in [false, true] {
        let version = if replace_definition {
            "original"
        } else {
            "$VERSION"
        };
        let definition = format!(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE, VERSION, OBSERVE]
steps:
  aSetup:
    kind: cmd
    workspace: write
    command: {{argv: [sh, -ec, 'printf %s "{version}" > plan.txt']}}
  bDigest:
    kind: cmd
    workspace: read
    command: {{argv: [test, -s, plan.txt]}}
    outputs: {{plan: {{kind: text, from: path, path: plan.txt}}}}
  cMirror:
    kind: cmd
    workspace: write
    command: {{argv: [cp, plan.txt, mirror.txt]}}
  verify:
    kind: cmd
    workspace: read
    inputs: {{digest: {{ref: outputs.bDigest.plan}}}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s/%s' "$(cat "$USEFUL_STEP_INPUTS/values/digest")" "$(cat plan.txt)" > "$OBSERVE"
          test "$PHASE" = retry
"#
        );
        let bundle = TreeBundle::new(&definition);
        let original = bundle.execution_root();
        initialize_git_repository(original);
        fs::write(original.join("plan.txt"), "original").unwrap();
        fs::write(original.join("mirror.txt"), "original").unwrap();
        git(original, &["add", "plan.txt", "mirror.txt"]);
        git(original, &["commit", "--quiet", "-m", "original plan"]);
        let handover_root = original.with_file_name("handover-root");
        let fresh_run_root = original.with_file_name("fresh-run-root");
        for root in [&handover_root, &fresh_run_root] {
            git(
                original,
                &[
                    "clone",
                    "--quiet",
                    "--no-hardlinks",
                    ".",
                    root.to_str().unwrap(),
                ],
            );
        }
        let replacement = bundle.source_root().join("replacement.yaml");
        if replace_definition {
            bundle.write_source(
                "replacement.yaml",
                &definition.replace("printf %s \"original\"", "printf %s \"revised\""),
            );
        }

        let home = original.with_file_name("home-a");
        let initial_observation = original.with_file_name("initial-observation");
        let mut initial = path_command(&bundle, &home);
        initial
            .args(["--max-parallel", "1"])
            .env("VERSION", "original")
            .env("PHASE", "initial")
            .env("OBSERVE", &initial_observation);
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "verify");
        assert_eq!(
            fs::read_to_string(initial_observation).unwrap(),
            "original/original"
        );

        let other = original.with_file_name("home-b");
        let record = original.with_file_name("record");
        let run = id(&terminal);
        success(create(&home, run, &record));
        success(restore(&other, &record));
        for (leg, host, root) in [
            ("retained", &home, original),
            ("handover", &other, handover_root.as_path()),
        ] {
            let observation = host.join("observation");
            let mut retry = run_command(host, &["retry", run]);
            if replace_definition {
                retry.args([
                    "--from",
                    "bDigest",
                    "--workflow",
                    replacement.to_str().unwrap(),
                ]);
            } else {
                retry.args(["--from", "aSetup", "--from", "verify"]);
            }
            if host == &other {
                retry.arg("--handover").arg("--execution-root").arg(root);
            }
            retry
                .env(
                    "VERSION",
                    if replace_definition {
                        "wrong"
                    } else {
                        "revised"
                    },
                )
                .env("PHASE", "retry")
                .env("OBSERVE", &observation);
            let output = signed_out(retry);
            assert_eq!(completed(&output)["outcome"], "succeeded");
            let partition = partition_event(&output);
            let selected_root = Path::new(
                partition["continuation"]["workspace"]["executionRoot"]
                    .as_str()
                    .unwrap(),
            );
            if !replace_definition || host == &other {
                assert_eq!(selected_root, root.canonicalize().unwrap(), "{host:?}");
            }
            observations.push((
                replace_definition,
                leg,
                fs::read_to_string(observation).unwrap(),
                fs::read_to_string(selected_root.join("mirror.txt")).unwrap(),
            ));
        }
        if replace_definition {
            let observation = original.with_file_name("fresh-observation");
            let mut fresh = path_command_at(
                &bundle,
                &home.with_file_name("fresh-run-home"),
                &fresh_run_root,
            );
            fresh
                .args(["--workflow", "replacement.yaml", "--max-parallel", "1"])
                .env("VERSION", "wrong")
                .env("PHASE", "retry")
                .env("OBSERVE", &observation);
            assert_eq!(completed(&signed_out(fresh))["outcome"], "succeeded");
            observations.push((
                replace_definition,
                "fresh",
                fs::read_to_string(observation).unwrap(),
                fs::read_to_string(fresh_run_root.join("mirror.txt")).unwrap(),
            ));

            let vouched_home = original.with_file_name("home-vouched");
            let vouched_root = original.with_file_name("vouched");
            fs::create_dir(&vouched_root).unwrap();
            fs::write(vouched_root.join("plan.txt"), "vouched").unwrap();
            success(restore(&vouched_home, &record));
            let observation = original.with_file_name("vouched-observation");
            let mut retry = run_command(&vouched_home, &["retry", run]);
            retry
                .args(["--from", "bDigest", "--workflow"])
                .arg(&replacement)
                .arg("--execution-root")
                .arg(&vouched_root)
                .env("PHASE", "retry")
                .env("OBSERVE", &observation);
            let output = signed_out(retry);
            assert_eq!(completed(&output)["outcome"], "succeeded");
            assert_eq!(fs::read_to_string(observation).unwrap(), "vouched/vouched");
            assert!(!vouched_root.join("mirror.txt").exists());
        }
    }
    assert!(
        observations
            .iter()
            .all(|(_, _, reader, writer)| reader == "revised/revised" && writer == "revised"),
        "replaced definition, leg, reader, writer: {observations:?}"
    );
}

#[test]
fn repair_replays_a_changed_setup_child_before_the_reader() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
outcomes: [landed, failed]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: build, failed: exit.failed}}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: build}}
"#;
    let setup = r#"schemaVersion: 1
steps:
  write:
    kind: cmd
    command: {argv: [sh, -ec, 'printf %s original > plan.txt']}
"#;
    let bundle = TreeBundle::new(definition);
    bundle.write_source("setup.yaml", setup);
    bundle.write_source("revised-setup.yaml", &setup.replace("original", "revised"));
    bundle.write_source(
        "replacement.yaml",
        &definition.replace("setup.yaml", "revised-setup.yaml"),
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  check:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'cat plan.txt > "$OBSERVE"; test "$PHASE" = retry']}
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let initial_observation = home.with_file_name("initial-observation");
    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("OBSERVE", &initial_observation);
    let waiting = chained(&signed_out(initial)).pop().unwrap();
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["then"], "build", "{waiting}");
    assert_eq!(fs::read_to_string(initial_observation).unwrap(), "original");
    let run = id(&waiting);

    let mut observations = Vec::new();
    let replacement = bundle.source_root().join("replacement.yaml");
    compare_saved_retries(
        &home,
        run,
        &[
            "--from",
            "build",
            "--workflow",
            replacement.to_str().unwrap(),
        ],
        |mut retry, host| {
            let observation = host.join("observation");
            retry.env("PHASE", "retry").env("OBSERVE", &observation);
            let output = signed_out(retry);
            chained(&output);
            let continuation = &partition_event(&output)["continuation"];
            assert_eq!(
                continuation["request"]["fromSteps"],
                serde_json::json!(["build"])
            );
            assert_eq!(
                run_record(&host.join("runs").join(run))["outcome"],
                "landed"
            );
            observations.push(fs::read_to_string(observation).unwrap());
        },
    );

    let clean = home.with_file_name("fresh-run-root");
    fs::create_dir(&clean).unwrap();
    let observation = home.with_file_name("fresh-observation");
    let mut fresh = path_command_at(&bundle, &home.with_file_name("fresh-run-home"), &clean);
    fresh
        .args(["--workflow", "replacement.yaml"])
        .env("PHASE", "retry")
        .env("OBSERVE", &observation);
    let done = chained(&signed_out(fresh)).pop().unwrap();
    let run = Path::new(done["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(run)["outcome"], "landed");
    observations.push(fs::read_to_string(observation).unwrap());
    assert_eq!(observations, ["revised", "revised", "revised"]);
}

#[test]
fn repair_rechecks_a_reader_across_a_completed_child() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [VERSION, PHASE, OBSERVE]
outcomes: [landed, failed]
steps:
  prepare: {kind: workflow, workflow: prepare.yaml, on: {succeeded: digest, failed: exit.failed}}
  digest: {kind: workflow, workflow: digest.yaml, on: {succeeded: verify, failed: exit.failed}}
  verify:
    kind: workflow
    workflow: verify.yaml
    inputs: {digest: {ref: outputs.digest.plan}}
    on: {succeeded: exit.landed, failed: {wait: repair, then: verify}}
"#,
    );
    bundle.write_source(
        "prepare.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [VERSION]
steps:
  resolve:
    kind: cmd
    workspace: write
    command: {argv: [sh, -ec, 'printf %s "$VERSION" > resolved']}
    outputs: {version: {kind: text, from: path, path: resolved}}
  store:
    kind: cmd
    workspace: write
    inputs: {version: {ref: outputs.resolve.version}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/version" > plan.txt']}
"#,
    );
    bundle.write_source(
        "digest.yaml",
        r#"schemaVersion: 1
steps:
  read:
    kind: cmd
    workspace: read
    command: {argv: [test, -s, plan.txt]}
    outputs: {plan: {kind: text, from: path, path: plan.txt}}
  store:
    kind: cmd
    workspace: none
    inputs: {plan: {ref: outputs.read.plan}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/plan" > digest']}
    outputs: {plan: {kind: text, from: path, path: digest}}
exports: {plan: {ref: outputs.store.plan}}
"#,
    );
    bundle.write_source(
        "verify.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
inputs: {digest: {kind: text}}
steps:
  verify:
    kind: cmd
    workspace: write
    inputs: {digest: {ref: inputs.digest}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s/%s' "$(cat "$USEFUL_STEP_INPUTS/values/digest")" "$(cat plan.txt)" > "$OBSERVE"
          if test "$PHASE" = initial; then
            touch partial.txt
            exit 75
          fi
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let initial_observation = home.with_file_name("initial-observation");
    let mut initial = path_command(&bundle, &home);
    initial
        .env("VERSION", "old")
        .env("PHASE", "initial")
        .env("OBSERVE", &initial_observation);
    let terminal = completed(&signed_out(initial));
    assert_eq!(terminal["wait"]["kind"], "repair", "{terminal}");
    assert_eq!(fs::read_to_string(initial_observation).unwrap(), "old/old");

    fs::rename(
        bundle.execution_root(),
        home.with_file_name("lost-checkout"),
    )
    .unwrap();
    let mut observations = Vec::new();
    compare_saved_retries(&home, id(&terminal), &[], |mut retry, home| {
        let observation = home.join("observation");
        retry
            .env("VERSION", "new")
            .env("PHASE", "retry")
            .env("OBSERVE", &observation);
        chained(&signed_out(retry));
        assert_eq!(
            run_record(&home.join("runs").join(id(&terminal)))["outcome"],
            "landed"
        );
        observations.push(fs::read_to_string(observation).unwrap());
        let child = home
            .join("runs")
            .join(id(&terminal))
            .join("children/digest/000001");
        let status = success(run(home, &["show", child.to_str().unwrap()]));
        assert!(
            super::workflow_status::status_schema().is_valid(&status),
            "{status}"
        );
        let view = success(run(home, &["view", child.to_str().unwrap()]));
        assert!(workflow_view_schema().is_valid(&view), "{view}");
        assert_eq!(
            view["result"]["continuation"]["fromSteps"],
            serde_json::json!(["read"])
        );
        assert_eq!(
            view["result"]["continuation"]["reexecutedSteps"],
            serde_json::json!(["read"])
        );
        assert_eq!(
            view["result"]["continuation"]["revalidatedSteps"],
            serde_json::json!(["store"])
        );
    });
    assert_eq!(observations, ["new/new", "new/new"]);
}

#[test]
fn retry_preserves_matching_publication_inputs() {
    let guarded = "    condition: {equals: [{ref: outputs.gate.value}, {value: \"yes\"}]}\n";
    for (condition, winner, preferred, guard, fallback, expected) in [
        (
            "",
            "stable",
            "yes",
            "yes",
            "unused-revised",
            "initial:stable\n",
        ),
        (
            guarded,
            "stable",
            "yes",
            "yes",
            "unused-revised",
            "initial:stable\n",
        ),
        (
            guarded,
            "changed",
            "yes",
            "yes",
            "unused-revised",
            "initial:stable\nretry:changed\n",
        ),
        (
            guarded,
            "stable",
            "yes",
            "no",
            "unused-revised",
            "initial:stable\n",
        ),
        (
            guarded,
            "stable",
            "no",
            "yes",
            "stable",
            "initial:stable\nretry:stable\n",
        ),
    ] {
        let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, WINNER, PREFERRED, GUARD, FALLBACK, COUNTER]
steps:
  gate:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'printf %s "$GUARD" > guard; printf %s "$PREFERRED" > preferred']}
    outputs:
      value: {kind: text, from: path, path: guard}
      preferred: {kind: text, from: path, path: preferred}
  skipped:
    kind: cmd
    workspace: none
    condition: {equals: [{ref: outputs.gate.value}, {value: never}]}
    command: {argv: ["false"]}
  winner:
    kind: cmd
    workspace: none
    condition: {equals: [{ref: outputs.gate.preferred}, {value: "yes"}]}
    command: {argv: [sh, -ec, 'printf %s "$WINNER" > value']}
    outputs: {value: {kind: text, from: path, path: value}}
  fallback:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'printf %s "$FALLBACK" > value']}
    outputs: {value: {kind: text, from: path, path: value}}
  publish:
    kind: cmd
    workspace: none
    dependsOn: [skipped]
PUBLISH_GUARD    inputs: {value: {firstOf: [outputs.winner.value, outputs.fallback.value]}}
    command: {argv: [sh, -ec, 'printf "%s:%s\n" "$PHASE" "$(cat "$USEFUL_STEP_INPUTS/values/value")" >> "$COUNTER"']}
  verify:
    kind: cmd
    workspace: none
    dependsOn: [publish]
    command: {argv: [sh, -ec, 'test "$PHASE" = retry']}
"#;
        let bundle = TreeBundle::new(&definition.replace("PUBLISH_GUARD", condition));
        let home = bundle.execution_root().with_file_name("home-a");
        let original_count = home.with_file_name("initial-publications");
        let mut initial = path_command(&bundle, &home);
        initial
            .env("PHASE", "initial")
            .env("WINNER", "stable")
            .env("PREFERRED", "yes")
            .env("FALLBACK", "unused-original")
            .env("GUARD", "yes")
            .env("COUNTER", &original_count);
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            terminal["result"]["primaryIssue"]["node"]["id"], "verify",
            "{terminal}"
        );
        assert_eq!(
            fs::read_to_string(&original_count).unwrap(),
            "initial:stable\n"
        );

        let mut counts = Vec::new();
        compare_saved_retries(
            &home,
            id(&terminal),
            &["--from", "gate", "--from", "fallback", "--from", "winner"],
            |mut retry, home| {
                let counter = home.join("publications");
                fs::copy(&original_count, &counter).unwrap();
                retry
                    .env("PHASE", "retry")
                    .env("WINNER", winner)
                    .env("PREFERRED", preferred)
                    .env("FALLBACK", fallback)
                    .env("GUARD", guard)
                    .env("COUNTER", &counter);
                assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
                counts.push(fs::read_to_string(counter).unwrap());
            },
        );
        assert_eq!(
            counts,
            [expected, expected],
            "winner {winner}, preferred {preferred}, guard {guard}, condition {condition}"
        );
    }
}

#[test]
fn retry_keeps_a_guarded_publication_when_its_writer_is_replayed() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, OBSERVE]
steps:
  setup:
    kind: cmd
    workspace: write
    command: {argv: [sh, -ec, 'printf approved > plan.txt']}
  publish:
    kind: cmd
    workspace: none
    dependsOn: [setup]
    condition:
      any:
        - {disposition: {node: setup, is: succeeded}}
        - {disposition: {node: setup, is: inherited}}
    outputs: {receipt: {kind: text, from: path, path: receipt}}
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$COUNTER"
          printf 'receipt-%s' "$(wc -l < "$COUNTER" | tr -d ' ')" > receipt
  build:
    kind: cmd
    workspace: read
    dependsOn: [setup]
    inputs: {receipt: {ref: outputs.publish.receipt}}
    command:
      argv:
        - sh
        - -ec
        - |
          printf '%s/%s' "$(cat plan.txt)" "$(cat "$USEFUL_STEP_INPUTS/values/receipt")" > "$OBSERVE"
          test "$PHASE" = retry
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let original_count = home.with_file_name("initial-publications");
    let initial_observation = home.with_file_name("initial-observation");
    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("COUNTER", &original_count)
        .env("OBSERVE", &initial_observation);
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        terminal["result"]["primaryIssue"]["node"]["id"], "build",
        "{terminal}"
    );
    assert_eq!(
        fs::read_to_string(initial_observation).unwrap(),
        "approved/receipt-1"
    );

    // The handover replays `setup`, so the guard reads `succeeded` there and `inherited`
    // in place. Neither leg publishes again.
    let mut observations = Vec::new();
    compare_saved_retries(
        &home,
        id(&terminal),
        &["--from", "build"],
        |mut retry, home| {
            let counter = home.join("publications");
            fs::copy(&original_count, &counter).unwrap();
            let observation = home.join("observation");
            retry
                .env("PHASE", "retry")
                .env("COUNTER", &counter)
                .env("OBSERVE", &observation);
            assert_eq!(completed(&signed_out(retry))["outcome"], "succeeded");
            observations.push((
                fs::read_to_string(observation).unwrap(),
                fs::read_to_string(counter).unwrap(),
            ));
        },
    );
    let kept = ("approved/receipt-1".to_owned(), "published\n".to_owned());
    assert_eq!(observations, [kept.clone(), kept]);
}

#[test]
fn retry_preserves_a_live_file_deletion_and_replays_the_file_on_handover() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  seed:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'printf approved > plan.txt; touch marker']}
  verify:
    kind: cmd
    workspace: read
    dependsOn: [seed]
    command: {argv: [sh, -ec, 'test -f marker; if test -f plan.txt; then cat plan.txt; else printf removed; fi > "$OBSERVE"; test "$PHASE" = retry']}
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let initial_observation = home.with_file_name("initial-observation");
    let mut initial = path_command(&bundle, &home);
    initial
        .env("PHASE", "initial")
        .env("OBSERVE", &initial_observation);
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        terminal["result"]["primaryIssue"]["node"]["id"], "verify",
        "{terminal}"
    );
    assert_eq!(fs::read_to_string(initial_observation).unwrap(), "approved");
    let run = id(&terminal);
    let mut observations = Vec::new();
    compare_saved_retries(&home, run, &["--from", "verify"], |mut retry, host| {
        if host == home {
            let seed = home.join("runs").join(run).join("workspaces/seed");
            fs::remove_file(seed.join("plan.txt")).unwrap();
            assert!(seed.join("marker").is_file());
        }
        let observation = host.join("observation");
        retry.env("PHASE", "retry").env("OBSERVE", &observation);
        let output = signed_out(retry);
        observations.push((
            output.status.code(),
            fs::read_to_string(observation).unwrap_or_default(),
        ));
    });
    assert_eq!(
        observations,
        [
            (Some(0), "removed".to_owned()),
            (Some(0), "approved".to_owned())
        ]
    );
}

#[test]
fn retry_rebuilds_each_workspace_at_the_entry_its_selected_writer_needs() {
    let definition = r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
steps:
  setupA:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'printf A > data']}
  editA:
    kind: cmd
    workspace: write
    dependsOn: [setupA]
    command: {argv: [sh, -ec, 'printf x >> data']}
    outputs:
      data: {kind: text, from: path, path: data}
  setupB:
    kind: cmd
    workspace: B_WORKSPACE
    command: {argv: [sh, -ec, 'printf B > data']}
  editB:
    kind: cmd
    workspace: write
    dependsOn: [setupB]
    condition: {disposition: {node: editA, is: succeeded}}
    command: {argv: [sh, -ec, 'printf x >> data']}
    outputs:
      data: {kind: text, from: path, path: data}
  test:
    kind: cmd
    workspace: none
    inputs:
      product: {ref: outputs.editB.data}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/product" > "$OBSERVE"; test "$PHASE" = retry']}
finalizers:
  cleanup:
    kind: cmd
    workspace: write
    when: [failed]
    inputs:
      receipt: {ref: outputs.editA.data}
    command: {argv: [sh, -ec, 'rm -f data']}
  package:
    kind: cmd
    workspace: read
    when: [succeeded]
    inputs:
      receipt: {ref: outputs.editA.data}
    command: {argv: [sh, -ec, 'test "$(cat data)" = Ax']}
"#;
    for workspace in ["new", "write"] {
        let bundle = TreeBundle::new(&definition.replace("B_WORKSPACE", workspace));
        let home = bundle.execution_root().with_file_name("home-a");
        let observed = bundle
            .execution_root()
            .with_file_name("initial-observation");
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial").env("OBSERVE", &observed);
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let first: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(first["result"]["primaryIssue"]["node"]["id"], "test");
        assert_eq!(fs::read_to_string(observed).unwrap(), "Bx");

        fs::rename(
            home.join("runs").join(id(&first)).join("workspaces/setupA"),
            home.join("lost-a"),
        )
        .unwrap();
        compare_saved_retries(&home, id(&first), &["--from", "test"], |mut retry, home| {
            let observed = home.join("observation");
            retry.env("PHASE", "retry").env("OBSERVE", &observed);
            let output = signed_out(retry);
            assert_eq!(
                fs::read_to_string(observed).unwrap(),
                if home.ends_with("home-a") {
                    "Bxx"
                } else {
                    "Bx"
                },
                "{workspace} {home:?}"
            );
            assert_eq!(completed(&output)["outcome"], "succeeded");
        });
    }
}

#[test]
fn retry_replays_a_read_steps_recovery_write_and_keeps_its_dependents_receipt() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, COUNTER, OBSERVE]
outcomes: [landed, failed]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build:
    kind: workflow
    workflow: build.yaml
    inputs:
      receipt: {ref: outputs.design.receipt}
    on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: build}}
"#,
    );
    bundle.write_source("design.yaml", r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  check:
    kind: cmd
    workspace: read
    command: {argv: [sh, -ec, 'test -e repaired']}
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - sh
            - -ec
            - |
              touch repaired
              echo '{"schemaVersion":1,"decision":"recheck","summary":"Fixed","reason":"Check failed"}' > "$USEFUL_RECOVERY_RESULT"
  publish:
    kind: cmd
    workspace: none
    dependsOn: [check]
    command: {argv: [sh, -ec, 'echo published >> "$COUNTER"; wc -l < "$COUNTER" | tr -d " " > receipt']}
    outputs:
      receipt: {kind: text, from: path, path: receipt}
exports:
  receipt: {ref: outputs.publish.receipt}
"#);
    bundle.write_source("build.yaml", r#"schemaVersion: 1
environmentPassthrough: [PHASE, OBSERVE]
inputs:
  receipt: {kind: text}
steps:
  check:
    kind: cmd
    workspace: read
    inputs:
      receipt: {ref: inputs.receipt}
    command: {argv: [sh, -ec, 'test -f repaired; cat "$USEFUL_STEP_INPUTS/values/receipt" > "$OBSERVE"; test "$PHASE" = retry']}
"#);
    let home = bundle.execution_root().with_file_name("home-a");
    let count = home.with_file_name("publications");
    let observed = home.with_file_name("observation");
    let execute = |mut command: Command, phase: &str| {
        command
            .env("PHASE", phase)
            .env("COUNTER", &count)
            .env("OBSERVE", &observed);
        signed_out(command)
    };
    let first = completed(&execute(path_command(&bundle, &home), "initial"));
    assert_eq!(first["wait"]["kind"], "repair");
    assert_eq!(fs::read_to_string(&observed).unwrap(), "1\n");
    compare_saved_retries(&home, id(&first), &[], |retry, _| {
        fs::remove_file(&observed).unwrap();
        let output = execute(retry, "retry");
        chained(&output);
        assert_eq!(fs::read_to_string(&observed).unwrap(), "1\n");
        assert_eq!(fs::read_to_string(&count).unwrap(), "published\n");
    });
}

#[test]
fn retry_rebuilds_a_recovery_handlers_files_and_rereads_them_when_the_handler_ran() {
    for (from, prefilled, version) in [
        ("check", "no", "v1"),
        ("seed", "no", "v2"),
        ("repair", "no", "v2"),
        ("repair", "yes", "v2"),
        ("repair", "yes", "v1"),
    ] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PREFILLED, VERSION, PHASE, OBSERVE]
steps:
  seed:
    kind: cmd
    workspace: new
    command: {argv: [sh, -ec, 'if test "$PREFILLED" = yes; then printf v1 > repaired; fi']}
  repair:
    kind: cmd
    workspace: read
    dependsOn: [seed]
    command: {argv: [sh, -ec, 'test -f repaired && test "$(cat repaired)" = "$VERSION"']}
    recovery:
      retries: 1
      handler:
        kind: cmd
        command:
          argv:
            - sh
            - -ec
            - |
              printf %s "$VERSION" > repaired
              echo '{"schemaVersion":1,"decision":"recheck","summary":"Fixed","reason":"Missing file"}' > "$USEFUL_RECOVERY_RESULT"
  digest:
    kind: cmd
    workspace: read
    dependsOn: [repair]
    command: {argv: [test, -f, repaired]}
    outputs: {version: {kind: text, from: path, path: repaired}}
  check:
    kind: cmd
    workspace: read
    inputs: {version: {ref: outputs.digest.version}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/version" > "$OBSERVE"; cmp "$OBSERVE" repaired; test "$PHASE" = retry']}
"#,
        );
        let home = bundle.execution_root().with_file_name("home-a");
        let observed = home.with_file_name("initial-observation");
        let mut initial = path_command(&bundle, &home);
        initial
            .env("PHASE", "initial")
            .env("VERSION", "v1")
            .env("PREFILLED", prefilled)
            .env("OBSERVE", &observed);
        let output = signed_out(initial);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let first: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(first["result"]["primaryIssue"]["node"]["id"], "check");
        assert_eq!(fs::read_to_string(observed).unwrap(), "v1");

        compare_saved_retries(&home, id(&first), &["--from", from], |mut retry, home| {
            let observed = home.join("observation");
            retry
                .env("PHASE", "retry")
                .env("VERSION", version)
                .env("PREFILLED", prefilled)
                .env("OBSERVE", &observed);
            let output = signed_out(retry);
            assert_eq!(
                fs::read_to_string(observed).unwrap(),
                version,
                "{from} {home:?}"
            );
            let terminal = completed(&output);
            assert_eq!(terminal["outcome"], "succeeded");
            if prefilled == "yes" && version == "v1" {
                let digest = terminal["result"]["steps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|step| step["id"] == "digest")
                    .unwrap();
                assert_eq!(digest["state"], "succeeded");
            }
        });
    }
}

#[test]
fn handover_replays_a_child_that_wrote_from_a_finalizer() {
    for descendant in [false, true] {
        let bundle = TreeBundle::new(
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [landed, failed]
steps:
  design: {kind: workflow, workflow: design.yaml, on: {succeeded: build, failed: exit.failed}}
  build: {kind: workflow, workflow: build.yaml, on: {succeeded: exit.landed, failed: {wait: repair, then: build}}}
"#,
        );
        let approval = r#"schemaVersion: 1
steps:
  draft: {kind: cmd, workspace: none, command: {argv: [touch, draft.txt]}}
finalizers:
  approve:
    kind: cmd
    command: {argv: [sh, -ec, 'test "$(cat plan.txt)" = baseline; printf approved > plan.txt']}
"#;
        if descendant {
            bundle.write_source(
                "design.yaml",
                r#"schemaVersion: 1
steps:
  approval: {kind: workflow, workflow: approval.yaml, on: {succeeded: exit.succeeded, failed: exit.failed}}
"#,
            );
            bundle.write_source("approval.yaml", approval);
        } else {
            bundle.write_source("design.yaml", approval);
        }
        bundle.write_source(
            "build.yaml",
            r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  verify:
    kind: cmd
    command: {argv: [sh, -ec, 'test "$PHASE" = retry; cp plan.txt built-from; test "$(cat built-from)" = approved']}
"#,
        );

        let execution = bundle.execution_root();
        let home = execution.with_file_name("home-a");
        let other = execution.with_file_name("home-b");
        let record = execution.with_file_name("record");
        let new = execution.with_file_name("execution-b");
        fs::create_dir(&new).unwrap();
        for root in [execution, &new] {
            fs::write(root.join("plan.txt"), "baseline").unwrap();
        }
        let mut initial = path_command(&bundle, &home);
        initial.env("PHASE", "initial");
        let waiting = completed(&signed_out(initial));
        assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
        assert_eq!(waiting["wait"]["step"], serde_json::json!(["build"]));
        let id = id(&waiting);
        success(create(&home, id, &record));

        let mut retry = run_command(&home, &["retry", id]);
        retry.env("PHASE", "retry");
        chained(&signed_out(retry));
        let run = home.join("runs").join(id);
        assert_eq!(run_record(&run)["outcome"], "landed");
        assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
        assert_eq!(
            fs::read_to_string(execution.join("built-from")).unwrap(),
            "approved"
        );

        success(restore(&other, &record));
        discard_source_host(&bundle, &home);
        let mut handover = run_command(
            &other,
            &[
                "retry",
                id,
                "--execution-root",
                new.to_str().unwrap(),
                "--handover",
            ],
        );
        handover.env("PHASE", "retry");
        let output = signed_out(handover);
        chained(&output);
        let restored = other.join("runs").join(id);
        let partition = partition_event(&output);
        assert_eq!(
            partition["continuation"]["fromSteps"],
            serde_json::json!(["design"]),
            "descendant: {descendant}, partition: {partition}"
        );
        let design = restored.join("children/design/000001");
        let author = if descendant {
            design.join("children/approval/000001")
        } else {
            design
        };
        let replay = read_json(&author.join("attempts/000002/result/result.json"));
        let draft = replay["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["id"] == "draft")
            .unwrap();
        assert_eq!(draft["state"], "inherited", "{replay}");
        assert_eq!(run_record(&restored)["outcome"], "landed");
        assert_eq!(
            fs::read_to_string(new.join("built-from")).unwrap(),
            "approved"
        );
    }
}

#[test]
fn handover_rebuilds_the_execution_root_for_own_finalizers_in_steps() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  provision: {kind: cmd, command: {argv: [sh, -ec, 'echo ready >> resource.lock']}}
  test:
    kind: cmd
    workspace: new
    dependsOn: [provision]
    command: {argv: [sh, -ec, 'test "$PHASE" = retry']}
finalizers:
  cleanup: {kind: cmd, command: {argv: [sh, -ec, 'test "$(cat resource.lock)" = ready']}}
"#,
    );
    let execution = bundle.execution_root();
    let home = execution.with_file_name("home-a");
    let other = execution.with_file_name("home-b");
    let record = execution.with_file_name("record");
    let new = execution.with_file_name("execution-b");
    fs::create_dir(&new).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial");
    let output = signed_out(initial);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let terminal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(terminal["result"]["primaryIssue"]["node"]["id"], "test");
    let id = id(&terminal);
    success(create(&home, id, &record));

    let mut retry = run_command(&home, &["retry", id, "--from", "test"]);
    retry.env("PHASE", "retry");
    let retried = completed(&signed_out(retry));
    assert_eq!(retried["outcome"], "succeeded");
    assert_eq!(
        retried["result"]["finalization"]["finalizers"][0]["state"],
        "succeeded"
    );
    assert_eq!(
        fs::read_to_string(execution.join("resource.lock")).unwrap(),
        "ready\n"
    );

    success(restore(&other, &record));
    discard_source_host(&bundle, &home);
    let mut handover = run_command(
        &other,
        &[
            "retry",
            id,
            "--from",
            "test",
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    handover.env("PHASE", "retry");
    let output = signed_out(handover);
    let retried = completed(&output);
    assert_eq!(retried["outcome"], "succeeded");
    assert_eq!(
        retried["result"]["finalization"]["finalizers"][0]["state"],
        "succeeded"
    );
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["provision", "test"])
    );
    assert_eq!(
        fs::read_to_string(new.join("resource.lock")).unwrap(),
        "ready\n"
    );
}

#[test]
fn handover_rebuilds_the_execution_root_for_own_finalizers_in_edges() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [landed, failed]
steps:
  setup: {kind: workflow, workflow: setup.yaml, on: {succeeded: build, failed: exit.failed}}
  build:
    kind: workflow
    workflow: build.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, runner: release, then: build}}
finalizers:
  cleanup: {kind: cmd, command: {argv: [sh, -ec, 'test "$(cat resource.lock)" = ready']}}
"#,
    );
    bundle.write_source(
        "setup.yaml",
        r#"schemaVersion: 1
steps:
  provision: {kind: cmd, command: {argv: [sh, -ec, 'echo ready >> resource.lock']}}
"#,
    );
    bundle.write_source(
        "build.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  test: {kind: cmd, workspace: none, command: {argv: [sh, -ec, 'test "$PHASE" = retry']}}
"#,
    );
    let execution = bundle.execution_root();
    let home = execution.with_file_name("home-a");
    let other = execution.with_file_name("home-b");
    let record = execution.with_file_name("record");
    let new = execution.with_file_name("execution-b");
    fs::create_dir(&new).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial");
    let output = signed_out(initial);
    // Inspect the durable repair wait even when create fails to render a waiting run
    // whose root has finalizers.
    let runs = home.join("runs");
    let mut entries = fs::read_dir(runs).unwrap();
    let run = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["kind"], "repair", "{output:?}");
    let id = run.file_name().unwrap().to_str().unwrap();
    success(create(&home, id, &record));

    let mut retry = run_command(&home, &["retry", id]);
    retry.env("PHASE", "retry");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(
        attempt_result(&run, 2)["finalization"]["finalizers"][0]["state"],
        "succeeded"
    );
    assert_eq!(
        fs::read_to_string(execution.join("resource.lock")).unwrap(),
        "ready\n"
    );

    success(restore(&other, &record));
    discard_source_host(&bundle, &home);
    let mut handover = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    handover.env("PHASE", "retry");
    let output = signed_out(handover);
    chained(&output);
    let restored = other.join("runs").join(id);
    assert_eq!(run_record(&restored)["outcome"], "landed");
    assert_eq!(
        attempt_result(&restored, 2)["finalization"]["finalizers"][0]["state"],
        "succeeded"
    );
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["setup"])
    );
    assert_eq!(wait["release"]["resumesFrom"], "setup");
    assert_eq!(
        fs::read_to_string(new.join("resource.lock")).unwrap(),
        "ready\n"
    );
}

#[test]
fn handover_preserves_an_explicit_request_on_a_backward_route() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [P_OUTCOME]
outcomes: [landed, failed]
steps:
  a: {kind: workflow, workflow: own.yaml, on: {ready: x, landed: x, failed: exit.failed}}
  p:
    kind: workflow
    workflow: own.yaml
    on: {ready: {wait: repair, then: x}, landed: exit.landed, failed: exit.failed}
  x: {kind: workflow, workflow: root-step.yaml, on: {succeeded: p, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "own.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [P_OUTCOME]
outcomes: [ready, landed, failed]
outcome: {from: outputs.work.verdict, onFailure: failed}
steps:
  work:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'printf "%s" "$P_OUTCOME" > verdict']}
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#,
    );
    bundle.write_source(
        "root-step.yaml",
        r#"schemaVersion: 1
steps:
  work: {kind: cmd, command: {argv: [touch, rebuilt]}}
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let mut initial = path_command(&bundle, &home);
    initial.env("P_OUTCOME", "ready");
    let documents = chained(&signed_out(initial));
    assert_eq!(documents.len(), 2);
    let terminal = &documents[1];
    assert_eq!(terminal["wait"]["kind"], "repair");
    assert!(step_states(&terminal["result"]).contains(&("p".to_owned(), "succeeded".to_owned())));
    let id = id(terminal);
    let (other, new) = move_run(&bundle, &home, id);

    let mut retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--from",
            "p",
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    retry.env("P_OUTCOME", "landed");
    let documents = chained(&signed_out(retry));
    assert_eq!(documents.len(), 2);
    assert_eq!(documents[0]["attemptNumber"], 3);
    assert_eq!(documents[0]["outcome"], "continued");
    assert_eq!(documents[1]["attemptNumber"], 4);
    assert_eq!(documents[1]["outcome"], "succeeded");
    assert!(
        step_states(&documents[1]["result"]).contains(&("p".to_owned(), "succeeded".to_owned()))
    );

    let run = other.join("runs").join(id);
    let result = attempt_result(&run, 3);
    assert_eq!(
        result["continuation"]["request"]["fromSteps"],
        serde_json::json!(["p"])
    );
    assert_eq!(
        result["continuation"]["fromSteps"],
        serde_json::json!(["x"])
    );
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert!(new.join("rebuilt").is_file());
}

#[test]
fn handover_replays_a_root_writer_before_a_revisited_stage() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [P_OUTCOME]
outcomes: [landed, failed]
steps:
  p:
    kind: workflow
    workflow: choose.yaml
    on:
      repeat: {then: s, limit: 1, else: {wait: repair, runner: release, then: p}}
      consume: r
      failed: exit.failed
  s: {kind: workflow, workflow: prepare.yaml, on: {succeeded: p, failed: exit.failed}}
  r: {kind: workflow, workflow: consume.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "choose.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [P_OUTCOME]
outcomes: [repeat, consume, failed]
outcome: {from: outputs.choose.verdict, onFailure: failed}
steps:
  choose:
    kind: cmd
    workspace: none
    command: {argv: [sh, -ec, 'printf "%s" "$P_OUTCOME" > verdict']}
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#,
    );
    bundle.write_source(
        "prepare.yaml",
        r#"schemaVersion: 1
steps:
  write: {kind: cmd, command: {argv: [touch, package]}}
"#,
    );
    bundle.write_source(
        "consume.yaml",
        r#"schemaVersion: 1
steps:
  check: {kind: cmd, command: {argv: [test, -f, package]}}
"#,
    );
    let execution = bundle.execution_root();
    let home = execution.with_file_name("home-a");
    let other = execution.with_file_name("home-b");
    let record = execution.with_file_name("record");
    let new = execution.with_file_name("execution-b");
    fs::create_dir(&new).unwrap();
    let mut initial = path_command(&bundle, &home);
    initial.env("P_OUTCOME", "repeat");
    let documents = chained(&signed_out(initial));
    let waiting = documents.last().unwrap();
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["p"]));
    let next_attempt = waiting["attemptNumber"].as_u64().unwrap() + 1;
    let id = id(waiting);
    let run = home.join("runs").join(id);
    let wait = read_json(&run.join("wait.json"));
    success(create(&home, id, &record));

    let mut retry = run_command(&home, &["retry", id]);
    retry.env("P_OUTCOME", "consume");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/s")), ["000001"]);

    success(restore(&other, &record));
    discard_source_host(&bundle, &home);
    let mut handover = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    handover.env("P_OUTCOME", "consume");
    let output = signed_out(handover);
    let restored = other.join("runs").join(id);
    let continuation = &attempt_result(&restored, next_attempt)["continuation"];
    assert_eq!(
        continuation["request"]["fromSteps"],
        serde_json::json!(["p"])
    );
    assert_eq!(continuation["fromSteps"], serde_json::json!(["s"]));
    assert_eq!(wait["release"]["resumesFrom"], continuation["fromSteps"][0]);
    chained(&output);
    assert_eq!(run_record(&restored)["outcome"], "landed");
    assert_eq!(
        ordinals_of(&restored.join("children/s")),
        ["000001", "000002"]
    );
    assert!(new.join("package").is_file());
}

#[test]
fn handover_replays_a_limited_edge_to_rebuild_the_execution_root() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
outcomes: [landed, failed]
steps:
  enter: {kind: workflow, workflow: pass.yaml, on: {succeeded: choose, failed: exit.failed}}
  prepare: {kind: workflow, workflow: prepare.yaml, on: {succeeded: choose, failed: exit.failed}}
  choose:
    kind: workflow
    workflow: pass.yaml
    on:
      succeeded: {then: prepare, limit: 1, else: consume}
      failed: exit.failed
  consume:
    kind: workflow
    workflow: consume.yaml
    on: {succeeded: exit.landed, failed: {wait: repair, then: consume}}
"#,
    );
    bundle.write_source(
        "pass.yaml",
        r#"schemaVersion: 1
steps:
  pass: {kind: cmd, command: {argv: ["true"]}}
"#,
    );
    bundle.write_source(
        "prepare.yaml",
        r#"schemaVersion: 1
steps:
  write: {kind: cmd, command: {argv: [touch, package]}}
"#,
    );
    bundle.write_source(
        "consume.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE]
steps:
  check: {kind: cmd, command: {argv: [sh, -ec, 'test -f package; test "$PHASE" = handover']}}
"#,
    );
    let home = bundle.execution_root().with_file_name("home-a");
    let mut initial = path_command(&bundle, &home);
    initial.env("PHASE", "initial");
    let documents = chained(&signed_out(initial));
    let waiting = documents.last().unwrap();
    assert_eq!(waiting["wait"]["kind"], "repair");
    assert_eq!(waiting["wait"]["step"], serde_json::json!(["consume"]));
    assert!(bundle.execution_root().join("package").is_file());
    let id = id(waiting);
    let edges = serde_json::json!({"choose.succeeded": 1});
    assert_eq!(success(run(&home, &["show", id]))["record"]["edges"], edges);
    let (other, new) = move_run(&bundle, &home, id);
    assert_eq!(fs::read_dir(&new).unwrap().count(), 0);

    let mut retry = run_command(
        &other,
        &[
            "retry",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    );
    retry.env("PHASE", "handover");
    let documents = chained(&signed_out(retry));
    let restored = other.join("runs").join(id);
    assert_eq!(
        ordinals_of(&restored.join("children/prepare")),
        ["000001", "000002"]
    );
    assert!(new.join("package").is_file());
    assert_eq!(documents.last().unwrap()["outcome"], "succeeded");
    assert_eq!(run_record(&restored)["outcome"], "landed");
    assert_eq!(
        success(run(&other, &["show", id]))["record"]["edges"],
        edges
    );
}

#[test]
fn a_release_wait_checks_the_execution_root_of_its_hand_back_target() {
    for on_hand_back in ["merge", "design"] {
        let bundle = repair_tree(BuildWorkspace::Checkout, false);
        bundle.write_source(
            "workflow.yaml",
            &format!(
                r#"schemaVersion: 1
environmentPassthrough: [COUNTER]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on: {{planned: review, failed: exit.failed}}
  review:
    kind: workflow
    workflow: ready.yaml
    on: {{succeeded: {{wait: approval, runner: release, then: merge, onHandBack: {on_hand_back}}}, failed: exit.failed}}
  merge:
    kind: workflow
    workflow: ready.yaml
    on: {{succeeded: exit.succeeded, failed: exit.failed}}
"#
            ),
        );
        let design = fs::read_to_string(bundle.source_root().join("design.yaml")).unwrap();
        bundle.write_source("design.yaml", &design.replace("    workspace: none\n", ""));
        bundle.write_source(
            "ready.yaml",
            "schemaVersion: 1\nsteps:\n  check: {kind: cmd, workspace: none, command: {argv: ['true']}}\n",
        );
        let root = bundle.execution_root().parent().unwrap();
        let mut initial = path_command(&bundle, &root.join("home-a"));
        initial.env("COUNTER", root.join("calls"));
        let terminal = completed(&signed_out(initial));
        let wait = &terminal["wait"];
        assert_eq!(wait["kind"], "approval");
        assert_eq!(wait["then"], "merge");
        assert_eq!(wait["onHandBack"], on_hand_back);
        let expected =
            serde_json::json!({"resumesFrom": "merge", "handBackResumesFrom": on_hand_back});
        assert_eq!(wait["release"], expected);
        let run = Path::new(terminal["runDirectory"].as_str().unwrap());
        assert_eq!(read_json(&run.join("wait.json"))["release"], expected);
    }
}

// SC-CONTINUE-18
#[test]
fn a_restored_stage_rebuilds_its_workspace_in_the_same_child() {
    let bundle = repair_tree(BuildWorkspace::Checkout, false);
    let (run, new, calls) = retry_restored_stage(&bundle);
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001"], "{calls}");
    assert_eq!(
        calls,
        "design\nprepare\ncheck\npackage\nprepare\ncheck\npackage\n"
    );
    let child = build.join("000001");
    assert_eq!(attempt_count(&child), 2);
    let result = attempt_result(&child, 2);
    let continuation = &result["continuation"];
    assert_eq!(continuation["reason"], "retry");
    assert_eq!(
        continuation["rebuiltWorkspaces"],
        serde_json::json!(["prepare"])
    );
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["prepare", "check", "package"])
    );
    assert_eq!(
        step_states(&result),
        states(&[
            ("prepare", "succeeded"),
            ("check", "succeeded"),
            ("package", "succeeded")
        ])
    );
    assert_eq!(
        fs::read_to_string(run.join("attempts/000002/result/exports/0001")).unwrap(),
        "abc123+checked-continuation"
    );
    assert_eq!(fs::read_dir(new).unwrap().count(), 0);
}

fn repair_tree_with_declared_rebuild(release: bool) -> TreeBundle {
    let bundle = repair_tree(BuildWorkspace::AmendedCheckout, release);
    let build = fs::read_to_string(bundle.source_root().join("build.yaml")).unwrap();
    bundle.write_source(
        "build.yaml",
        &build.replace(
            "    workspace: new",
            r#"    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'echo rebuild >> "$COUNTER"; printf abc123 > checkout.txt']
        environmentPassthrough: [COUNTER]"#,
        ),
    );
    bundle
}

// SC-CONTINUE-27
#[test]
fn a_restored_stage_tries_its_declared_workspace_rebuild() {
    let bundle = repair_tree_with_declared_rebuild(false);
    let (run, new, calls) = retry_restored_stage(&bundle);
    assert_eq!(
        calls,
        "design\nprepare\namend\ncheck\npackage\nrebuild\npackage\n"
    );
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001"]);
    let child = build.join("000001");
    assert_eq!(attempt_count(&child), 2);
    let result = attempt_result(&child, 2);
    let continuation = &result["continuation"];
    assert_eq!(continuation["reason"], "retry");
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([{"step": "prepare", "outcome": "rebuilt"}])
    );
    assert!(continuation.get("rebuiltWorkspaces").is_none());
    assert_eq!(
        continuation["reexecutedSteps"],
        serde_json::json!(["package"])
    );
    assert_eq!(
        fs::read_to_string(run.join("attempts/000002/result/exports/0001")).unwrap(),
        "abc123+checked-initial"
    );
    assert_eq!(fs::read_dir(new).unwrap().count(), 0);
}

#[test]
fn a_restored_stage_replays_its_workspace_after_a_failed_rebuild() {
    let bundle = repair_tree(BuildWorkspace::AmendedCheckout, false);
    let build = fs::read_to_string(bundle.source_root().join("build.yaml")).unwrap();
    bundle.write_source(
        "build.yaml",
        &build
            .replace(
                "    workspace: new",
                r#"    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'echo rebuild >> "$COUNTER"; printf junk > junk.txt; exit 1']
        environmentPassthrough: [COUNTER]"#,
            )
            .replace(
                "          cp \"$USEFUL_STEP_INPUTS/values/commit\" checkout.txt",
                "          test ! -e junk.txt\n          cp \"$USEFUL_STEP_INPUTS/values/commit\" checkout.txt",
            ),
    );

    let (run, _, calls) = retry_restored_stage(&bundle);
    assert_eq!(
        calls,
        "design\nprepare\namend\ncheck\npackage\nrebuild\nprepare\namend\ncheck\npackage\n"
    );
    let result = attempt_result(&run.join("children/build/000001"), 2);
    let continuation = &result["continuation"];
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
}

#[test]
fn a_restored_stage_rejects_a_workspace_rebuild_host_failure_before_an_attempt() {
    let bundle = repair_tree(BuildWorkspace::AmendedCheckout, false);
    let build = fs::read_to_string(bundle.source_root().join("build.yaml")).unwrap();
    bundle.write_source(
        "build.yaml",
        &build.replace(
            "    workspace: new",
            r#"    workspace:
      type: new
      rebuild:
        argv: [sh, -ec, 'touch junk.txt; exit 75']
        infrastructureExitCodes: [75]"#,
        ),
    );

    let (retry, run, _, _) = restored_stage_retry(&bundle, None);
    let output = signed_out(retry);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refusal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refusal["outcome"], "rejected");
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "continuation_workspace_rebuild_host_failed"
    );
    assert_eq!(attempt_count(&run), 1);
    let child = run.join("children/build/000001");
    assert_eq!(attempt_count(&child), 1);
    assert_entry_missing(&child.join("workspaces/prepare"));
}

#[test]
fn a_restored_stage_tries_its_declared_workspace_rebuild_on_handover() {
    let bundle = repair_tree_with_declared_rebuild(true);
    let (mut retry, run, _, counter) =
        restored_stage_retry(&bundle, Some(serde_json::json!({"resumesFrom": "build"})));
    retry.arg("--handover");
    chained(&signed_out(retry));
    assert_eq!(run_record(&run)["outcome"], "landed");
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001"]);
    let child = build.join("000001");
    assert_eq!(attempt_count(&child), 2);
    let result = attempt_result(&child, 2);
    let continuation = &result["continuation"];
    assert_eq!(
        continuation["workspaceRebuilds"],
        serde_json::json!([{"step": "prepare", "outcome": "rebuilt"}])
    );
    assert!(continuation.get("rebuiltWorkspaces").is_none());
    assert_eq!(
        fs::read_to_string(counter).unwrap(),
        "design\nprepare\namend\ncheck\npackage\nrebuild\npackage\n"
    );
}

// SC-CONTINUE-22
#[test]
fn a_restored_stage_rechecks_a_replayed_write() {
    let bundle = repair_tree(BuildWorkspace::AmendedCheckout, false);
    let (run, _, calls) = retry_restored_stage(&bundle);
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001"]);
    assert_eq!(attempt_count(&build.join("000001")), 2);
    assert_eq!(
        calls,
        "design\nprepare\namend\ncheck\npackage\nprepare\namend\ncheck\npackage\n"
    );
}

// SC-CONTINUE-23
#[test]
fn a_restored_stage_using_the_execution_root_starts_a_new_child() {
    let bundle = repair_tree(BuildWorkspace::ExecutionRoot, false);
    let (run, _, _) = retry_restored_stage(&bundle);
    let build = run.join("children/build");
    assert_eq!(ordinals_of(&build), ["000001", "000002"]);
    assert_eq!(attempt_count(&build.join("000001")), 1);
}

// SC-RECORD-2
#[test]
fn retry_restores_binary_outputs_from_the_prior_attempt() {
    let bundle = binary_output_tree();
    let home = bundle.execution_root().parent().unwrap().join("home-a");
    let failed = signed_out(path_command(&bundle, &home));
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let terminal: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(terminal["outcome"], "failed", "{terminal}");
    let id = id(&terminal);
    let (other, new) = move_run(&bundle, &home, id);
    let restored = other.join("runs").join(id);
    let before = file_tree(&restored);
    let unavailable = run(&other, &["retry", id, "--from", "second"]);
    assert_eq!(unavailable.status.code(), Some(1));
    let refusal: Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert_eq!(
        refusal["diagnostics"][0]["code"], "continuation_execution_root_unavailable",
        "{refusal}"
    );
    assert_eq!(file_tree(&restored), before);
    fs::write(new.join("ready"), "").unwrap();
    let retried = completed(&run(
        &other,
        &[
            "retry",
            id,
            "--from",
            "second",
            "--execution-root",
            new.to_str().unwrap(),
        ],
    ));
    assert_eq!(retried["attemptNumber"], 2);
    let status = success(run(&other, &["show", id]));
    let first = &status["state"]["attempts"][1]["progress"]["steps"][0];
    assert_eq!(first["state"], "inherited");
    assert_eq!(first["outputs"][0]["producer"]["attemptNumber"], 1);
    check_binary_copy(&new);
}

fn hold_second_step(bundle: &TreeBundle, home: &Path) -> LiveRun {
    let root = bundle.execution_root();
    fs::write(root.join("hold"), "").unwrap();
    let live = LiveRun {
        process: path_command(bundle, home)
            .env("USEFUL_CREDENTIALS_FILE", home.join("empty-credentials"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn_buffered()
            .unwrap(),
        release: root.join("release"),
    };
    super::poll_until(
        "second to be held",
        || root.join("held").exists(),
        |ready| *ready,
    );
    live
}

// SC-RECORD-6
#[test]
fn resume_settles_the_restored_abandoned_attempt() {
    use rustix::process::Signal;
    let bundle = binary_output_tree();
    let home = bundle.execution_root().parent().unwrap().join("home-a");
    let mut live = hold_second_step(&bundle, &home);
    assert!(!live.signal(Signal::KILL).status.success());
    drop(live);
    let list = success(run(&home, &["list"]));
    let id = list["runs"][0]["id"].as_str().unwrap();
    let (other, new) = move_run(&bundle, &home, id);
    check_resumed_second_step(&other, &new, id);
}

fn check_resumed_second_step(other: &Path, new: &Path, id: &str) {
    let status = success(run(other, &["show", id]));
    assert_eq!(status["recovery"]["status"], "abandoned");
    let restored = other.join("runs").join(id);
    let before = file_tree(&restored);
    let unavailable = run(other, &["resume", id]);
    assert_eq!(unavailable.status.code(), Some(1));
    let refusal: Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert_eq!(
        refusal["diagnostics"][0]["code"], "continuation_execution_root_unavailable",
        "{refusal}"
    );
    assert_eq!(file_tree(&restored), before);
    let after_refusal = success(run(other, &["show", id]));
    assert_eq!(after_refusal["recovery"]["status"], "abandoned");
    assert_eq!(
        after_refusal["state"]["attempts"][0],
        status["state"]["attempts"][0]
    );
    fs::write(new.join("ready"), "").unwrap();
    let resumed = completed(&run(
        other,
        &["resume", id, "--execution-root", new.to_str().unwrap()],
    ));
    assert_eq!(resumed["attemptNumber"], 2);
    let status = success(run(other, &["show", id]));
    assert_eq!(status["state"]["attempts"][0]["state"], "interrupted");
    check_binary_copy(new);
}

// SC-RECORD-3
#[test]
fn retry_preserves_the_number_of_hand_backs() {
    let bundle = loop_tree();
    bundle.write_source(
        "workflow.yaml",
        r#"schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  review:
    kind: workflow
    workflow: review.yaml
    on:
      proceed: exit.landed
      hand_back: {then: fix, limit: 2, else: {wait: repair, then: review}}
      failed: exit.failed
  fix:
    kind: workflow
    workflow: fix.yaml
    inputs:
      findings: {ref: outputs.review.findings}
    on:
      built: review
      failed: {wait: repair, then: fix}
"#,
    );
    let home = bundle.execution_root().parent().unwrap().join("home-a");
    decide_each(&bundle, "review", &["hand_back", "hand_back"]);
    decide_each(&bundle, "fix", &["built", "failed"]);
    let documents = chained(&signed_out(path_command(&bundle, &home)));
    let terminal = documents.last().unwrap();
    let id = id(terminal);
    assert_eq!(terminal["wait"]["step"], serde_json::json!(["fix"]));
    let edges = serde_json::json!({"review.hand_back": 2});
    assert_eq!(success(run(&home, &["show", id]))["record"]["edges"], edges);
    let (other, new) = move_run(&bundle, &home, id);
    // A sentinel at the tail of each queue proves each child ran exactly once.
    fs::write(new.join("verdicts-fix"), "built\nfailed\n").unwrap();
    fs::write(new.join("verdicts-review"), "hand_back\nproceed\n").unwrap();
    fs::write(new.join("findings.txt"), "again").unwrap();
    let documents = chained(&run(
        &other,
        &["retry", id, "--execution-root", new.to_str().unwrap()],
    ));
    let wait = &documents.last().unwrap()["wait"];
    assert_eq!(wait["kind"], "repair");
    assert_eq!(wait["step"], serde_json::json!(["review"]));
    assert_eq!(
        success(run(&other, &["show", id]))["record"]["edges"],
        edges
    );
    assert_eq!(
        fs::read_to_string(new.join("verdicts-fix")).unwrap(),
        "failed\n"
    );
    assert_eq!(
        fs::read_to_string(new.join("verdicts-review")).unwrap(),
        "proceed\n"
    );
}

// SC-RECORD-4
#[test]
fn answer_resolves_the_restored_design_wait() {
    let bundle = wait_tree();
    let home = bundle.execution_root().parent().unwrap().join("home-a");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let id = id(&terminal);
    let wait = &terminal["wait"];
    assert_eq!(wait["kind"], "answer");
    assert_eq!(wait["payload"]["questions"], "1. keep the cache?");
    let (other, new) = move_run(&bundle, &home, id);
    assert_eq!(&success(run(&other, &["show", id]))["wait"], wait);
    success(run(
        &other,
        &["answer", id, "--text", "keep it", "--record-only"],
    ));
    fs::write(new.join("questions.txt"), "").unwrap();
    fs::write(new.join("verdict-design"), "planned").unwrap();
    fs::write(new.join("verdict-review"), "approve").unwrap();
    let resumed = completed(&run(
        &other,
        &["resume", id, "--execution-root", new.to_str().unwrap()],
    ));
    assert_eq!(resumed["attemptNumber"], 2);
    assert_eq!(
        resumed["result"]["continuation"]["fromSteps"],
        serde_json::json!(["design"])
    );
    assert_eq!(resumed["wait"]["kind"], "approval");
    assert_eq!(
        read_json(&new.join("seen-answers")),
        serde_json::json!({"1": "keep it"})
    );
}

#[test]
fn a_delivered_cloud_event_resolves_the_restored_wait() {
    let bundle = cloud_wait_tree();
    let (other, new, id) = move_run_with_delivered_cloud_event(&bundle);
    fs::write(new.join("verdict-merge"), "landed").unwrap();
    let resumed = completed(&run(
        &other,
        &["resume", &id, "--execution-root", new.to_str().unwrap()],
    ));
    assert_eq!(resumed["attemptNumber"], 2);
    assert_eq!(resumed["outcome"], "succeeded");
    assert_eq!(
        resumed["result"]["continuation"]["fromSteps"],
        serde_json::json!(["merge"])
    );
    assert_eq!(
        fs::read_to_string(new.join("seen-awaited")).unwrap(),
        AWAITED
    );
}

fn move_run_with_delivered_cloud_event(bundle: &TreeBundle) -> (PathBuf, PathBuf, String) {
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home-a");
    let terminal = path_run(bundle, &home);
    assert_eq!(terminal["wait"]["kind"], "external");
    let id = id(&terminal);
    let wait = format!("external@{}", terminal["wait"]["since"].as_str().unwrap());
    let event = cloud_event("completed", &wait, AWAITED, "ok");
    let path = root.join("event.json");
    fs::write(&path, event.to_string()).unwrap();
    let delivered = success(run(
        &home,
        &["deliver", id, "--event", path.to_str().unwrap()],
    ));
    assert_eq!(delivered["outcome"], "recorded");

    let (other, new) = move_run(bundle, &home, id);
    let run_dir = other.join("runs").join(id);
    assert_eq!(fs::read_dir(run_dir.join("events")).unwrap().count(), 1);
    assert_eq!(
        read_json(&run_dir.join(delivered["path"].as_str().unwrap())),
        event
    );
    (other, new, id.to_owned())
}

/// Writes into `new` what `cloud_wait_tree`'s stages read when a handover runs them again,
/// `design` awaiting the run `awaited`.
fn write_replayed_stages(new: &Path, awaited: &str) {
    for (name, value) in [
        ("verdict-design", "planned"),
        ("verdict-design-pullRequest", awaited),
        ("questions.txt", "keep the cache?"),
        ("verdict-review", "proceed"),
        ("findings.txt", "reviewed"),
        ("verdicts-merge", "admitted\nlanded\n"),
    ] {
        fs::write(new.join(name), value).unwrap();
    }
}

fn handover_resume(home: &Path, id: &str, new: &Path) -> Command {
    run_command(
        home,
        &[
            "resume",
            id,
            "--execution-root",
            new.to_str().unwrap(),
            "--handover",
        ],
    )
}

// SC-CONTINUE-25
#[test]
fn a_handover_replays_a_delivered_event_only_when_the_closed_rule_matches() {
    let changed = "run_01jcf9a4r7t2m8k3v6x1z5n0pq";
    for awaited in [AWAITED, changed] {
        let bundle = cloud_wait_tree();
        let (other, new, id) = move_run_with_delivered_cloud_event(&bundle);
        let run_dir = other.join("runs").join(&id);
        write_replayed_stages(&new, awaited);
        let resumed = chained(&signed_out(handover_resume(&other, &id, &new)));
        let continuation = &resumed[0]["result"]["continuation"];
        assert_eq!(resumed[0]["attemptNumber"], 2);
        assert_eq!(continuation["fromSteps"], serde_json::json!(["design"]));
        assert_eq!(
            continuation["request"]["fromSteps"],
            serde_json::json!(["merge"])
        );
        let copy = run_dir.join("attempts/000002/wait.json");
        assert!(copy.is_file(), "{resumed:?}");
        let wait = read_json(&copy);
        assert_eq!(wait["step"], serde_json::json!(["merge"]));
        assert_eq!(wait["then"], "merge");
        assert!(wait["rule"]["where"].as_str().unwrap().contains(awaited));
        if awaited == AWAITED {
            assert_eq!(resumed.len(), 2, "{resumed:?}");
            assert_eq!(resumed[0]["outcome"], "continued");
            assert_eq!(resumed[1]["attemptNumber"], 3);
            assert_eq!(resumed[1]["outcome"], "succeeded");
            let continuation = &resumed[1]["result"]["continuation"];
            assert_eq!(continuation["reason"], "resume");
            assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
            assert_eq!(
                fs::read_to_string(new.join("seen-awaited")).unwrap(),
                AWAITED
            );
            assert!(!run_dir.join("wait.json").exists());
            success(run(&other, &["view", &id, "--attempt", "2"]));
            // The replaying attempt took no edge, and the run's status still fits its schema.
            let replaying = &status_document(&run_dir)["state"]["attempts"][1];
            assert_eq!(replaying["state"], "continued");
            assert!(replaying.get("takenEdge").is_none(), "{replaying}");
        } else {
            assert_eq!(resumed.len(), 1, "{resumed:?}");
            assert_eq!(resumed[0]["outcome"], "waiting");
            assert_eq!(read_json(&run_dir.join("wait.json")), wait);
            assert!(!new.join("seen-awaited").exists());
        }
    }
}

// A process that dies between the attempt that replayed a wait and the attempt it chains
// leaves the run `running` with no wait record. `resume` continues at the wait's target with
// the recorded event's fields.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn resume_continues_a_replayed_wait_whose_process_died_before_the_next_attempt() {
    use rustix::process::{Pid, Signal, kill_process};
    let bundle = cloud_wait_tree();
    let (other, new, id) = move_run_with_delivered_cloud_event(&bundle);
    let run_dir = other.join("runs").join(&id);
    write_replayed_stages(&new, AWAITED);
    // The gate holds each continuation before it takes the run lock: the command's own, then
    // the one the replaying attempt chains.
    let gate = new.with_extension("gate");
    let inspected = gate.with_extension("inspected");
    let mut process = handover_resume(&other, &id, &new)
        .env("USEFUL_TEST_RUN_LOCK_GATE", &gate)
        .env("USEFUL_CREDENTIALS_FILE", other.join("empty-credentials"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    super::poll_until(
        "the command's continuation to reach the gate",
        || inspected.exists(),
        |held| *held,
    );
    fs::remove_file(&inspected).unwrap();
    fs::write(&gate, "").unwrap();
    super::poll_until(
        "the replaying attempt to begin",
        || run_dir.join("attempts/000002").exists(),
        |begun| *begun,
    );
    fs::remove_file(&gate).unwrap();
    super::poll_until(
        "the chained continuation to reach the gate",
        || inspected.exists(),
        |held| *held,
    );
    kill_process(
        Pid::from_raw(i32::try_from(process.id()).unwrap()).unwrap(),
        Signal::KILL,
    )
    .unwrap();
    assert!(!process.wait().unwrap().success());
    let record = run_record(&run_dir);
    assert_eq!(record["state"], "running", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert!(!run_dir.join("wait.json").exists());

    let resumed = completed(&run(&other, &["resume", &id]));
    assert_eq!(resumed["attemptNumber"], 3);
    assert_eq!(resumed["outcome"], "succeeded");
    let continuation = &resumed["result"]["continuation"];
    assert_eq!(continuation["reason"], "resume");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
    assert_eq!(
        fs::read_to_string(new.join("seen-awaited")).unwrap(),
        AWAITED
    );
}

#[test]
fn fan_out_repair_wait_reuses_each_element_publication() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
outcomes: [landed, failed]
inputs: {parts: {kind: json}}
steps:
  publish:
    kind: workflow
    workflow: item.yaml
    forEach: inputs.parts
    inputs: {part: {ref: item.name}}
    on: {succeeded: finish, failed: {wait: repair, then: publish}}
  finish: {kind: workflow, workflow: finish.yaml, on: {succeeded: exit.landed, failed: exit.failed}}
"#,
    );
    bundle.write_source(
        "item.yaml",
        r#"schemaVersion: 1
environmentPassthrough: [PHASE, PUBLICATIONS, OBSERVE]
inputs: {part: {kind: text}}
steps:
  announce:
    kind: cmd
    workspace: none
    command:
      argv:
        - sh
        - -ec
        - |
          echo published >> "$PUBLICATIONS"
          printf 'receipt-%s\n' "$(wc -l < "$PUBLICATIONS" | tr -d ' ')" > receipt
    outputs:
      receipt: {kind: text, from: path, path: receipt}
  record:
    kind: cmd
    workspace: write
    inputs: {receipt: {ref: outputs.announce.receipt}}
    command: {argv: [sh, -ec, 'cat "$USEFUL_STEP_INPUTS/values/receipt" >> receipts.txt']}
  check:
    kind: cmd
    workspace: read
    dependsOn: [record]
    inputs: {part: {ref: inputs.part}}
    command:
      argv:
        - sh
        - -ec
        - |
          part=$(cat "$USEFUL_STEP_INPUTS/values/part")
          receipts=$(paste -sd ' ' receipts.txt)
          if test "$part" = two; then
            printf '%s\n' "$receipts" > "$OBSERVE"
            test "$PHASE" != initial
          fi
"#,
    );
    bundle.write_source(
        "finish.yaml",
        r#"schemaVersion: 1
steps:
  finish: {kind: cmd, workspace: none, command: {argv: ["true"]}}
"#,
    );
    let original = bundle.execution_root();
    let home = original.with_file_name("home-a");
    let publications = original.with_file_name("publications");
    let observation = original.with_file_name("observation");
    let mut initial = path_command(&bundle, &home);
    initial
        .args([
            "--input-json",
            "parts",
            r#"[{"name":"one"},{"name":"two"}]"#,
        ])
        .env("PHASE", "initial")
        .env("PUBLICATIONS", &publications)
        .env("OBSERVE", &observation);
    let waiting = completed(&signed_out(initial));
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    assert_eq!(
        waiting["wait"]["step"],
        serde_json::json!(["publish", {"item": 2}])
    );
    assert_eq!(
        fs::read_to_string(&observation).unwrap(),
        "receipt-1 receipt-2\n"
    );
    let id = id(&waiting);
    let other = original.with_file_name("home-b");
    let clean = original.with_file_name("execution-b");
    let record = original.with_file_name("record");
    fs::create_dir(&clean).unwrap();
    success(create(&home, id, &record));
    success(restore(&other, &record));

    for (home, handover) in [(&home, false), (&other, true)] {
        fs::remove_file(&observation).unwrap();
        let mut retry = run_command(home, &["retry", id]);
        if handover {
            retry.args(["--execution-root", clean.to_str().unwrap(), "--handover"]);
        }
        retry
            .env("PHASE", "retry")
            .env("PUBLICATIONS", &publications)
            .env("OBSERVE", &observation);
        let output = signed_out(retry);
        completed(&output);
        assert_eq!(
            run_record(&home.join("runs").join(id))["outcome"],
            "landed",
            "handover={handover}: {output:?}"
        );
        assert_eq!(
            fs::read_to_string(&observation).unwrap(),
            "receipt-1 receipt-2\n",
            "handover={handover}"
        );
        assert_eq!(
            fs::read_to_string(&publications).unwrap(),
            "published\npublished\n",
            "handover={handover}"
        );
    }
}

// SC-RECORD-5
#[test]
fn retry_continues_the_fan_out_and_reads_the_finished_childs_export() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
inputs:
  parts: {kind: json}
outcomes: [landed, failed]
steps:
  plan:
    kind: workflow
    workflow: plan.yaml
    on: {planned: design, failed: exit.failed}
  design:
    kind: workflow
    workflow: design.yaml
    forEach: inputs.parts
    inputs:
      part: {ref: item.name}
    on: {built: merge, failed: {wait: repair, then: design}}
  merge:
    kind: workflow
    workflow: merge.yaml
    inputs:
      note: {ref: outputs.plan.note}
    on: {landed: exit.landed, failed: exit.failed}
"#,
    );
    bundle.write_source("plan.yaml", r#"schemaVersion: 1
outcomes: [planned, failed]
outcome: {from: outputs.plan.verdict, onFailure: failed}
steps:
  plan:
    kind: cmd
    command: {argv: [sh, -c, 'echo plan >> calls && cp note-input note && printf planned > verdict']}
    outputs:
      note: {kind: text, from: path, path: note}
      verdict: {kind: text, from: path, path: verdict}
exports:
  note: {ref: outputs.plan.note}
"#);
    bundle.write_source("design.yaml", r#"schemaVersion: 1
inputs:
  part: {kind: text}
outcomes: [built, failed]
outcome: {from: outputs.design.verdict, onFailure: failed}
steps:
  design:
    kind: cmd
    inputs:
      part: {ref: inputs.part}
    command:
      argv: [sh, -c, 'part=$(cat "$USEFUL_STEP_INPUTS/values/part") && echo "$part" >> calls && cat "verdict-$part" > verdict']
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#);
    bundle.write_source("merge.yaml", r#"schemaVersion: 1
inputs:
  note: {kind: text}
outcomes: [landed, failed]
outcome: {from: outputs.merge.verdict, onFailure: failed}
steps:
  merge:
    kind: cmd
    inputs:
      note: {ref: inputs.note}
    command:
      argv: [sh, -c, 'echo merge >> calls && cp "$USEFUL_STEP_INPUTS/values/note" received && printf landed > verdict']
    outputs:
      verdict: {kind: text, from: path, path: verdict}
"#);
    let root = bundle.execution_root();
    let home = root.parent().unwrap().join("home-a");
    let note = "written on A";
    fs::write(root.join("note-input"), note).unwrap();
    fs::write(root.join("verdict-a"), "built").unwrap();
    fs::write(root.join("verdict-b"), "failed").unwrap();
    let mut command = path_command(&bundle, &home);
    command.args([
        "--input-json",
        "parts",
        r#"[{"name":"a"},{"name":"b"},{"name":"c"}]"#,
    ]);
    let terminal = completed(&signed_out(command));
    let id = id(&terminal);
    assert_eq!(terminal["wait"]["kind"], "repair");
    assert_eq!(
        terminal["wait"]["step"],
        serde_json::json!(["design", {"item": 2}])
    );
    assert_eq!(
        fs::read_to_string(root.join("calls")).unwrap(),
        "plan\na\nb\n"
    );
    let (other, new) = move_run(&bundle, &home, id);
    fs::write(new.join("verdict-b"), "built").unwrap();
    fs::write(new.join("verdict-c"), "built").unwrap();
    completed(&run(
        &other,
        &["retry", id, "--execution-root", new.to_str().unwrap()],
    ));
    let status = success(run(&other, &["show", id]));
    assert_eq!(status["record"]["outcome"], "landed");
    assert_eq!(
        fs::read_to_string(new.join("calls")).unwrap(),
        "b\nc\nmerge\n"
    );
    assert_eq!(fs::read_to_string(new.join("received")).unwrap(), note);
}

#[derive(Clone, Copy, PartialEq)]
enum RecordResponse {
    Kept,
    Altered,
    Expiring,
    Absent,
    Gone,
    ReorderedCapabilities,
    WrongCapabilitySize,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the mock download server issues and expires links against the CLI process's wall clock"
)]
fn server_now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// Answer each request by route, with the same record layout the CLI wrote to disk.
fn cloud_download(record: &Path, destination: &Path, response: RecordResponse) -> (Output, usize) {
    use super::run_command::{ORGANIZATION, RUN_ID, TOKEN, hex_digest};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};

    let manifest = fs::read(record.join("record.json")).unwrap();
    let manifest_sha = hex_digest(&manifest);
    let index: Value = serde_json::from_slice(&manifest).unwrap();
    let mut files = BTreeMap::new();
    let mut count = 0;
    let mut total = 0;
    for entry in index["entries"].as_array().unwrap() {
        if let Some(sha) = entry["sha256"].as_str() {
            let bytes = fs::read(record.join("run").join(entry["path"].as_str().unwrap())).unwrap();
            count += 1;
            total += bytes.len();
            files.insert(sha.to_owned(), bytes);
        }
    }
    let facts = json!({
        "runId": RUN_ID, "engineRunId": index["run"], "attemptNumber": 2, "sequence": 7,
        "storedAt": "2026-09-15T12:00:00Z", "expiresAt": null,
        "fileCount": count, "totalSizeBytes": total,
        "manifest": {"sha256": manifest_sha, "sizeBytes": manifest.len()}
    });
    files.insert(manifest_sha.clone(), manifest);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let api_url = format!("http://{address}/api");
    let credentials = super::private_credential_directory();
    let path = credentials.path().join("credentials.json");
    super::write_credential_fixture(&path, &api_url, TOKEN, "2999-01-01T00:00:00Z");
    let endpoint = format!("/api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/record");
    let server = std::thread::spawn(move || {
        let mut requests = 0;
        // Under `Expiring`, the first two requests for the listed files answer links that
        // expire while their first file is in transit.
        let mut asked = Vec::new();
        let mut held = None;
        let private = |value: &Value| {
            super::http_response_with_headers(
                "200 OK",
                Some("application/json"),
                &[("Cache-Control", "private, no-store")],
                &serde_json::to_vec(value).unwrap(),
            )
        };
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut first = [0_u8];
            if stream.peek(&mut first).unwrap() == 0 {
                break;
            }
            let raw = useful_test_support::read_request(&mut stream);
            let (header, body) = useful_test_support::split_request(&raw).unwrap();
            let header = std::str::from_utf8(header).unwrap();
            let mut line = header.split_ascii_whitespace();
            let method = line.next().unwrap();
            let route = line.next().unwrap();
            requests += 1;
            let bytes = if method == "GET" && route == endpoint {
                match response {
                    RecordResponse::Absent | RecordResponse::Gone => {
                        let (status, code, slug) = if response == RecordResponse::Absent {
                            ("404 Not Found", 404, "run-record-absent")
                        } else {
                            ("410 Gone", 410, "run-record-gone")
                        };
                        super::problem_http_response(
                            status,
                            json!({"status": code, "title": slug,
                            "type": format!("https://api.usefulmachinery.com/problems/{slug}")}),
                        )
                    }
                    _ => private(&facts),
                }
            } else if method == "POST" && route == format!("{endpoint}/download-capabilities") {
                let request: Value = serde_json::from_slice(body).unwrap();
                let requested = request["files"].as_array().unwrap();
                assert!((1..=100).contains(&requested.len()));
                if requests == 2 {
                    assert_eq!(requested, &[json!(manifest_sha)]);
                }
                let mut links: Vec<_> = requested
                    .iter()
                    .map(|sha| {
                        let sha = sha.as_str().unwrap();
                        json!({"sha256": sha, "sizeBytes": files[sha].len(),
                        "url": format!("http://{address}/objects/{sha}?signed=yes")})
                    })
                    .collect();
                if response == RecordResponse::ReorderedCapabilities && requests > 2 {
                    assert!(links.len() > 1);
                    links.reverse();
                }
                if response == RecordResponse::WrongCapabilitySize {
                    links[0]["sizeBytes"] = (links[0]["sizeBytes"].as_u64().unwrap() + 1).into();
                }
                let mut expiry = "2999-01-01T00:00:00Z".to_owned();
                if response == RecordResponse::Expiring && requests > 2 {
                    asked.push(requested.len());
                    if asked.len() <= 2 {
                        let soon = (server_now() + time::Duration::seconds(2))
                            .replace_nanosecond(0)
                            .unwrap();
                        expiry = soon
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap();
                        held = Some(soon);
                    }
                }
                private(&json!({"capabilityExpiresAt": expiry, "files": links}))
            } else {
                assert_eq!(method, "GET");
                assert!(useful_test_support::request_header(header, "authorization").is_none());
                let sha = route
                    .strip_prefix("/objects/")
                    .unwrap()
                    .strip_suffix("?signed=yes")
                    .unwrap();
                if let Some(expiry) = held.take() {
                    while server_now() <= expiry {
                        super::sleep(std::time::Duration::from_millis(20));
                    }
                }
                let mut bytes = files[sha].clone();
                if response == RecordResponse::Altered && sha != manifest_sha && !bytes.is_empty() {
                    bytes[0] ^= 1;
                }
                super::http_response("200 OK", Some("application/octet-stream"), &bytes)
            };
            stream.write_all(&bytes).unwrap();
        }
        if response == RecordResponse::Expiring {
            let listed = files.len() - 1;
            assert!((3..=100).contains(&listed), "{listed} files");
            assert_eq!(asked, [listed, listed - 1, listed - 2]);
        }
        requests
    });
    let output = super::run_with_env(
        &[
            "workflow",
            "run",
            "record",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            destination.to_str().unwrap(),
            "--json",
            "--allow-insecure-http",
        ],
        &super::deployment_environment(&api_url, path.to_str().unwrap()),
    );
    drop(TcpStream::connect(address).unwrap());
    (output, server.join().unwrap())
}

#[test]
fn download_writes_a_record_that_restores_as_the_source_showed() {
    let bundle = wait_tree();
    let root = bundle
        .execution_root()
        .parent()
        .unwrap()
        .canonicalize()
        .unwrap();
    let home = root.join("home-a");
    let other = root.join("home-b");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let id = id(&terminal);
    let record = root.join("record");
    let created = success(create(&home, id, &record));
    let destination = root.join("download");
    let (output, _) = cloud_download(&record, &destination, RecordResponse::Kept);
    let result = success(output);
    assert_eq!(result["outcome"], "downloaded");
    assert_eq!(result["runId"], super::run_command::RUN_ID);
    assert_eq!(result["engineRunId"], id);
    assert_eq!(result["destination"], destination.to_str().unwrap());
    assert_eq!(result["attemptNumber"], 2);
    assert_eq!(result["sequence"], 7);
    assert_eq!(result["fileCount"], created["files"]);
    assert_eq!(result["totalSizeBytes"], created["bytes"]);
    success(restore(&other, &destination));
    let show = |path: &Path| {
        success(run(path, &["show", id]))
            .to_string()
            .replace(path.to_str().unwrap(), "HOME")
    };
    assert_eq!(show(&home), show(&other));
}

#[test]
fn download_asks_again_for_the_files_left_each_time_links_expire() {
    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let record = root.join("record");
    let created = success(create(&home, id(&terminal), &record));
    let destination = root.join("download");
    let (output, _) = cloud_download(&record, &destination, RecordResponse::Expiring);
    let result = success(output);
    assert_eq!(result["outcome"], "downloaded");
    assert_eq!(result["fileCount"], created["files"]);
}

#[test]
fn download_refusals_leave_nothing_behind() {
    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let record = root.join("record");
    success(create(&home, id(&terminal), &record));
    let parent = tempfile::tempdir().unwrap();
    let existing = parent.path().join("existing");
    fs::write(&existing, b"preserve").unwrap();
    for (response, relative, outcome, local) in [
        (
            RecordResponse::Altered,
            "download",
            "integrity_mismatch",
            false,
        ),
        (RecordResponse::Absent, "download", "record_absent", false),
        (RecordResponse::Gone, "download", "record_gone", false),
        (RecordResponse::Kept, "existing", "destination_exists", true),
        (
            RecordResponse::Kept,
            "missing/download",
            "invalid_destination",
            true,
        ),
    ] {
        let destination = parent.path().join(relative);
        let (output, requests) = cloud_download(&record, &destination, response);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], outcome, "{result}");
        assert_eq!(result["destination"], destination.to_str().unwrap());
        assert_eq!(requests == 0, local);
        let entries: Vec<_> = fs::read_dir(parent.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(entries, std::slice::from_ref(&existing));
        assert_eq!(fs::read(&existing).unwrap(), b"preserve");
    }
}

#[test]
fn workflow_run_record_classifies_malformed_download_capabilities() {
    let bundle = wait_tree();
    let root = bundle.execution_root().parent().unwrap();
    let home = root.join("home");
    decide(&bundle, "design", "blocked");
    let terminal = path_run(&bundle, &home);
    let record = root.join("record");
    success(create(&home, id(&terminal), &record));

    let destination = root.join("download");
    for (response, expected_requests) in [
        (RecordResponse::ReorderedCapabilities, 4),
        (RecordResponse::WrongCapabilitySize, 2),
    ] {
        let (output, requests) = cloud_download(&record, &destination, response);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["outcome"], "invalid_response");
        assert_eq!(requests, expected_requests);
        assert_entry_missing(&destination);
    }
}
