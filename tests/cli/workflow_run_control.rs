use crate::CandidateCommand;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use super::poll_until;
use rustix::process::{Pid, Signal, kill_process};

use super::claude_code_installation::{COMPLETE_HELP, ClaudeCodeFixture};
#[cfg(target_os = "linux")]
use super::terminal::TerminalSession;
use super::workflow_continue::{
    COMMAND_TREE_ROOT, FAN_OUT_TREE_ROOT, WAIT_TREE_ROOT, append_control, attempt_count, chained,
    completed, control, decide, decide_at, decide_each, fan_out_tree, host_check_tree, ordinals_of,
    partition_event, read_json, resume, status_document, wait_tree, wait_tree_for_repair,
    wait_tree_with_json_questions, waiting_repair_tree_run, waiting_run,
};
use super::workflow_definition::{Home, NESTED_ROOT, nested_bindings};
use super::workflow_mirror::{LinearStub, nested_resolution, resolution, write_resolution};
use super::workflow_run::{
    RunBundle, TreeBundle, assert_usage_error, fixture_path_with_host_tools, git,
    initialize_git_repository, isolated_command, progress_position, progress_records, run_record,
    tree_rejection, workflow_run_schema,
};
use super::workflow_run_list::shown_plain;
use super::workflow_status::{RunFileDamage, run_files, show_error, status_schema};
use super::workflow_view::{
    assert_view_error, json_view_error, view_args, workflow_view_schema, write_attempt_json,
};

/// The login name every control command in these tests runs as.
pub(super) const OPERATOR: &str = "control-operator";

/// `cancel`'s hidden option that records a withdrawal whatever the run's state, as the runner
/// passes it.
pub(super) const WITHDRAW: [&str; 2] = ["--control", "withdraw"];

/// `useful workflow run LEAF RUN ARGS --json` as `OPERATOR`, with `USEFUL_HOME` set when `home` is.
pub(super) fn run_control(
    home: Option<&Home>,
    leaf: &str,
    run: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
) -> Output {
    control_command(home, leaf, run, args)
        .candidate_output()
        .unwrap()
}

/// The command `run_control` runs, to spawn.
pub(super) fn control_command(
    home: Option<&Home>,
    leaf: &str,
    run: impl AsRef<std::ffi::OsStr>,
    args: &[&str],
) -> std::process::Command {
    let mut command = isolated_command(&["workflow".to_owned(), "run".to_owned(), leaf.to_owned()]);
    command
        .arg(run)
        .args(args)
        .arg("--json")
        .env("USER", OPERATOR);
    if let Some(home) = home {
        command.env("USEFUL_HOME", home.path());
    }
    command
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// The document of a control `leaf` that exited 0 with `outcome`, checked against the
/// facts every recorded control carries.
pub(super) fn recorded_as(
    output: &Output,
    leaf: &str,
    outcome: &str,
    run: &Path,
) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let document = json(output);
    assert_eq!(document["schemaVersion"], 1, "{document}");
    assert_eq!(document["command"], format!("useful workflow run {leaf}"));
    assert_eq!(document["outcome"], outcome, "{document}");
    assert_eq!(document["exitStatus"], 0);
    assert_eq!(document["runDirectory"], run.to_str().unwrap());
    assert_eq!(document["run"], run_record(run)["id"]);
    document
}

fn recorded(output: &Output, leaf: &str, run: &Path) -> serde_json::Value {
    recorded_as(output, leaf, "recorded", run)
}

/// The one diagnostic of a control `leaf` refused with `code`, exit 1.
pub(super) fn refused(output: &Output, leaf: &str, code: &str) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let document = json(output);
    assert_eq!(document["schemaVersion"], 1, "{document}");
    assert_eq!(document["command"], format!("useful workflow run {leaf}"));
    assert_eq!(document["outcome"], "refused", "{document}");
    assert_eq!(document["exitStatus"], 1);
    let diagnostics = document["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{document}");
    assert_eq!(diagnostics[0]["code"], code, "{document}");
    assert!(diagnostics[0]["message"].is_string(), "{document}");
    document
}

/// The control file a recorded document names, checked against the published schema.
pub(super) fn control_file(run: &Path, document: &serde_json::Value) -> serde_json::Value {
    let control = read_json(&run.join(document["control"]["path"].as_str().unwrap()));
    assert!(
        super::workflow_definition::schema("workflow-run-control-v1.schema.json")
            .is_valid(&control),
        "{control}"
    );
    assert_eq!(control["source"], "um");
    assert_eq!(control["event"], document["control"]["event"]);
    assert_eq!(control["run"], document["run"]);
    assert_eq!(control["by"], OPERATOR);
    assert_eq!(
        control.get("wait").unwrap_or(&serde_json::Value::Null),
        &document["control"]["wait"]
    );
    control
}

pub(super) fn control_count(run: &Path) -> usize {
    fs::read_dir(run.join("controls")).map_or(0, Iterator::count)
}

#[test]
fn retry_and_resume_refuse_a_damaged_wait_record_and_change_nothing() {
    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "damaged-wait", "failed");
    let wait_path = run.join("wait.json");
    let relocated = run.join("relocated-wait.json");
    fs::rename(&wait_path, &relocated).unwrap();
    let mut unknown_member = terminal["wait"].clone();
    unknown_member["unexpected"] = serde_json::json!(true);
    let mut unknown_kind = terminal["wait"].clone();
    unknown_kind["kind"] = serde_json::json!("unexpected");
    let state = fs::read(run.join("state.json")).unwrap();
    let record = fs::read(run.join("run.json")).unwrap();
    for (damage, bytes) in [
        ("truncated", Some(b"{".to_vec())),
        (
            "unknown-member",
            Some(serde_json::to_vec(&unknown_member).unwrap()),
        ),
        (
            "unknown-kind",
            Some(serde_json::to_vec(&unknown_kind).unwrap()),
        ),
        ("symlink", None),
    ] {
        if let Some(bytes) = bytes {
            fs::write(&wait_path, bytes).unwrap();
        } else {
            std::os::unix::fs::symlink(&relocated, &wait_path).unwrap();
        }
        for leaf in ["resume", "retry"] {
            let output = run_control(None, leaf, &run, &[]);
            let document = refused(&output, leaf, "run_directory_invalid");
            assert!(
                document["diagnostics"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("wait.json"),
                "{damage}, {leaf}: {document}"
            );
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_eq!(fs::read(run.join("state.json")).unwrap(), state);
            assert_eq!(fs::read(run.join("run.json")).unwrap(), record);
            assert_eq!(attempt_count(&run), 1);
            assert!(!run.join("controls").exists());
        }
        fs::remove_file(&wait_path).unwrap();
    }
}

fn failed_control_run(name: &str) -> (RunBundle, PathBuf) {
    let bundle = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  fail:\n    kind: cmd\n    command: {argv: [\"false\"]}\n",
    );
    let run = bundle.result(name);
    let mut initial = bundle.args(&run);
    initial.insert(initial.len() - 1, "--json".to_owned());
    let output = isolated_command(&initial).candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    (bundle, fs::canonicalize(run).unwrap())
}

#[test]
fn retry_and_resume_refuse_a_damaged_state_or_local_run_file_naming_it() {
    let (_bundle, run) = failed_control_run("damaged-run");
    let state_path = run.join("state.json");
    let original_state = fs::read(&state_path).unwrap();
    fs::write(&state_path, b"{").unwrap();

    let assert_refuses_file = |output: &Output, leaf, path: &Path| {
        let document = refused(output, leaf, "run_directory_invalid");
        assert!(
            document["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains(path.to_str().unwrap()),
            "{document}"
        );
    };
    for args in [&["--from", "fail"][..], &["--all"], &[]] {
        let output = run_control(None, "retry", &run, args);
        assert_refuses_file(&output, "retry", &state_path);
    }
    let output = isolated_command(&["workflow".to_owned(), "run".to_owned(), "retry".to_owned()])
        .arg(&run)
        .args(["--from", "fail"])
        .env("USER", OPERATOR)
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("run_directory_invalid"), "{stderr}");
    assert!(stderr.contains(state_path.to_str().unwrap()), "{stderr}");
    assert!(!run.join("attempts/000002").exists());

    fs::write(&state_path, original_state).unwrap();
    let local_run_path = run.join("local-run.json");
    fs::remove_file(&local_run_path).unwrap();
    fs::write(&local_run_path, b"{").unwrap();
    let output = run_control(None, "retry", &run, &["--from", "fail"]);
    assert_refuses_file(&output, "retry", &local_run_path);

    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "damaged-state", "failed");
    append_control(
        &run,
        &control(
            &run,
            "control.retry",
            Some(&terminal["wait"]),
            serde_json::json!({}),
        ),
    );
    let state_path = run.join("state.json");
    fs::write(&state_path, b"{").unwrap();
    let output = run_control(None, "resume", &run, &[]);
    assert_refuses_file(&output, "resume", &state_path);
    assert_eq!(control_count(&run), 1);
    assert_eq!(attempt_count(&run), 1);
}

#[test]
fn retry_refuses_a_pending_publication_it_cannot_finish() {
    struct RestoreRunDirectoryPermissions<'a>(&'a Path);

    impl Drop for RestoreRunDirectoryPermissions<'_> {
        fn drop(&mut self) {
            fs::set_permissions(self.0, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let (_bundle, run) = failed_control_run("pending-publication");
    let state_path = run.join("state.json");
    let mut state = read_json(&state_path);
    state["attempts"][0]["result"] =
        serde_json::json!({"status": "not_published", "reason": "publication_pending"});
    let mut state_bytes = serde_json::to_vec_pretty(&state).unwrap();
    state_bytes.push(b'\n');
    fs::write(&state_path, &state_bytes).unwrap();

    {
        let _restore_permissions = RestoreRunDirectoryPermissions(&run);
        fs::set_permissions(&run, fs::Permissions::from_mode(0o555)).unwrap();
        for args in [&["--from", "fail"][..], &["--all"], &[]] {
            let output = run_control(None, "retry", &run, args);
            refused(&output, "retry", "publication_finalization_failed");
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_eq!(fs::read(&state_path).unwrap(), state_bytes);
        }
        let output =
            isolated_command(&["workflow".to_owned(), "run".to_owned(), "retry".to_owned()])
                .arg(&run)
                .args(["--from", "fail"])
                .env("USER", OPERATOR)
                .candidate_output()
                .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("publication_finalization_failed"),
            "{stderr}"
        );
        assert_eq!(fs::read(&state_path).unwrap(), state_bytes);
    }

    fs::write(run.join("attempts/000001/result/result.json"), b"invalid").unwrap();
    let output = run_control(None, "retry", &run, &["--from", "fail"]);
    refused(&output, "retry", "published_result_invalid");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(&state_path).unwrap(), state_bytes);
}

#[test]
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
fn a_held_run_reads_active_until_its_holder_releases_or_is_killed() {
    let bundle = wait_tree();
    let (run, _) = waiting_run(&bundle, "held", "blocked");
    let read_records =
        || ["run.json", "state.json", "wait.json"].map(|name| fs::read(run.join(name)).unwrap());
    let show = || {
        let output = run_control(None, "show", &run, &[]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        json(&output)
    };
    let await_release = || {
        crate::poll_candidate(
            "the run to show released ownership",
            || control_command(None, "show", &run, &[]),
            |output| {
                assert_eq!(output.status.code(), Some(0), "{output:?}");
                json(output)["recovery"]["status"]
                    .as_str()
                    .is_some_and(|state| state != "active")
            },
        );
    };
    let before = read_records();
    assert!(!crate::run_is_owned(&run));

    let mut holder = crate::HeldRuns::hold(&[&run]);
    let status = show();
    assert_eq!(status["recovery"]["status"], "active", "{status}");
    assert_eq!(
        status["retry"],
        serde_json::json!({"eligible": false, "reason": "run_locked"}),
        "{status}"
    );
    assert_eq!(read_records(), before);
    fs::write(&holder.release, "").unwrap();
    assert_eq!(holder.process.wait().unwrap().code(), Some(0));
    await_release();
    assert_eq!(read_records(), before);

    let mut holder = crate::HeldRuns::hold(&[&run]);
    assert_eq!(show()["recovery"]["status"], "active");
    kill_process(holder.pid(), Signal::KILL).unwrap();
    assert_eq!(
        holder.process.wait().unwrap().signal(),
        Some(Signal::KILL.as_raw())
    );
    await_release();
    assert_eq!(read_records(), before);
}

fn wait_id(wait: &serde_json::Value) -> String {
    format!(
        "{}@{}",
        wait["kind"].as_str().unwrap(),
        wait["since"].as_str().unwrap()
    )
}

/// Records the answer to the wait tree's text question, whose payload has no question list,
/// leaving the run for `resume`.
fn answer_the_one_question(run: &Path) {
    let output = run_control(
        None,
        "answer",
        run,
        &["--question", "1", "--text", "keep", "--record-only"],
    );
    let document = recorded(&output, "answer", run);
    assert_eq!(control_file(run, &document)["payload"]["complete"], true);
}

// Answers accumulate per question and only the complete set resolves the wait.
#[test]
fn answers_accumulate_until_every_question_is_answered() {
    let questions = serde_json::json!([
        {"id": "q1", "text": "keep the cache?"},
        {"id": "q2", "text": "name?"},
    ]);
    let bundle = wait_tree_with_json_questions(&questions);
    let (run, terminal) = waiting_run(&bundle, "answered", "blocked");
    let wait = terminal["wait"].clone();
    assert_eq!(wait["kind"], "answer", "{terminal}");
    assert_eq!(wait["payload"]["questions"], questions);

    let output = run_control(None, "answer", &run, &["--question", "q1", "--text", "yes"]);
    let document = recorded(&output, "answer", &run);
    assert_eq!(document["control"]["ordinal"], 1);
    assert_eq!(document["control"]["event"], "control.answer");
    assert_eq!(document["control"]["path"], "controls/0001-answer.json");
    assert_eq!(document["control"]["wait"], wait_id(&wait));
    assert_eq!(document["wait"], wait);
    let control = control_file(&run, &document);
    assert_eq!(
        control["payload"],
        serde_json::json!({
            "question": "q1",
            "text": "yes",
            "answers": {"q1": "yes"},
            "complete": false,
        })
    );
    let held = completed(&resume(&run));
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert_eq!(attempt_count(&run), 1);

    let unknown = run_control(None, "answer", &run, &["--question", "q3", "--text", "x"]);
    refused(&unknown, "answer", "question_unknown");
    assert_eq!(control_count(&run), 1);

    let output = run_control(
        None,
        "answer",
        &run,
        &["--question", "q2", "--text", "no", "--record-only"],
    );
    let document = recorded(&output, "answer", &run);
    assert_eq!(document["control"]["path"], "controls/0002-answer.json");
    let control = control_file(&run, &document);
    assert_eq!(
        control["payload"],
        serde_json::json!({
            "question": "q2",
            "text": "no",
            "answers": {"q1": "yes", "q2": "no"},
            "complete": true,
        })
    );
    // A recorded control resolves the wait: the person resumes the run instead.
    let resolved = run_control(
        None,
        "answer",
        &run,
        &["--question", "q1", "--text", "again"],
    );
    refused(&resolved, "answer", "wait_resolved");
    assert_eq!(control_count(&run), 2);

    decide(&bundle, "design", "planned");
    decide(&bundle, "review", "approve");
    let output = resume(&run);
    let terminal = completed(&output);
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["design"])
    );
    assert_eq!(
        read_json(&bundle.execution_root().join("seen-answers")),
        serde_json::json!({"q1": "yes", "q2": "no"})
    );
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
}

#[test]
fn numbered_answers_complete_legacy_and_mixed_question_lists() {
    for (questions, ids) in [
        (
            serde_json::json!([
                {"question": "First question?", "default": "first default"},
                {"question": "Second question?", "default": "second default"},
            ]),
            &["1", "2"][..],
        ),
        (
            serde_json::json!([
                "A plain question?",
                {"id": 7, "text": "A question with a numeric id?"},
                {"id": "named", "text": "A question with a string id?"},
                {"default": "last default"},
            ]),
            &["1", "2", "named", "4"][..],
        ),
    ] {
        let bundle = wait_tree_with_json_questions(&questions);
        let (run, terminal) = waiting_run(&bundle, "numbered", "blocked");
        assert_eq!(terminal["wait"]["payload"]["questions"], questions);
        if ids.contains(&"named") {
            let output = run_control(None, "answer", &run, &["--question", "3", "--text", "x"]);
            refused(&output, "answer", "question_unknown");
            assert_eq!(control_count(&run), 0);
        }

        let mut answers = serde_json::Map::new();
        for (index, id) in ids.iter().rev().enumerate() {
            let text = format!("answer to {id}");
            let output = run_control(
                None,
                "answer",
                &run,
                &["--question", id, "--text", &text, "--record-only"],
            );
            let document = recorded(&output, "answer", &run);
            let control = control_file(&run, &document);
            answers.insert((*id).to_owned(), serde_json::json!(text));
            assert_eq!(control["payload"]["question"], *id);
            assert_eq!(control["payload"]["answers"], serde_json::json!(answers));
            assert_eq!(control["payload"]["complete"], index + 1 == ids.len());
        }
        assert_eq!(attempt_count(&run), 1);
        decide(&bundle, "design", "planned");
        decide(&bundle, "review", "approve");
        let resumed = completed(&resume(&run));
        assert_eq!(resumed["wait"]["kind"], "approval", "{resumed}");
        assert_eq!(
            read_json(&bundle.execution_root().join("seen-answers")),
            serde_json::json!(answers)
        );
    }
}

#[test]
fn controls_are_private_and_a_corrupt_control_blocks_the_next_answer() {
    let bundle = wait_tree_with_json_questions(&serde_json::json!([
        {"id": "first", "text": "First question?"},
        {"id": "second", "text": "Second question?"},
    ]));
    let (run, _) = waiting_run(&bundle, "corrupt-control", "blocked");
    let output = run_control(
        None,
        "answer",
        &run,
        &["--question", "first", "--text", "one"],
    );
    let document = recorded(&output, "answer", &run);
    let controls = run.join("controls");
    let path = run.join(document["control"]["path"].as_str().unwrap());
    assert_eq!(
        fs::metadata(&controls).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);

    let before = fs::read(run.join("run.json")).unwrap();
    let corrupt = controls.join("0002-answer.json");
    fs::write(&corrupt, b"{").unwrap();
    fs::set_permissions(&corrupt, fs::Permissions::from_mode(0o600)).unwrap();
    let rejected = run_control(
        None,
        "answer",
        &run,
        &["--question", "second", "--text", "two"],
    );
    refused(&rejected, "answer", "run_directory_invalid");
    assert_eq!(control_count(&run), 2);
    assert_eq!(fs::read(run.join("run.json")).unwrap(), before);
    assert_eq!(attempt_count(&run), 1);
}

#[test]
fn a_damaged_wait_record_refuses_every_control_and_writes_nothing() {
    let published = PublishedWaitTree::new();
    let (run, _, _) = published.run("blocked");
    let current_wait = run.join("wait.json");
    for damage in [
        RunFileDamage::Truncated,
        RunFileDamage::UnknownMember,
        RunFileDamage::UnknownWaitKind,
        RunFileDamage::Symlink,
    ] {
        damage.with(&current_wait, || {
            let before = run_files(&run);
            for (verb, args) in [
                ("answer", &["--text", "answer"][..]),
                ("approve", &[][..]),
                ("hand-back", &["--notes", "try again"][..]),
                ("cancel", &[][..]),
            ] {
                refused(
                    &run_control(None, verb, &run, args),
                    verb,
                    "run_directory_invalid",
                );
            }
            assert_eq!(resume(&run).status.code(), Some(1), "{damage:?}");
            assert!(run_files(&run) == before, "{damage:?}: run files changed");
        });
    }

    let archived_wait = run.join("attempts/000001/wait.json");
    RunFileDamage::Truncated.with(&archived_wait, || {
        assert_view_error(
            &json_view_error(&run),
            &workflow_view_schema(),
            "published_result_invalid",
            None,
        );
    });
}

// `answer` with no `--question` answers the one open question, and an answer that completes
// the wait continues the run in the answering command; `--record-only`, and an answer that
// leaves a question open, records the control alone for `resume`.
#[test]
fn an_answer_that_completes_the_wait_continues_the_run() {
    let bundle = wait_tree();
    decide(&bundle, "review", "approve");
    let (run, terminal) = waiting_run(&bundle, "continued", "blocked");
    assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
    decide(&bundle, "design", "planned");
    let output = run_control(None, "answer", &run, &["--text", "keep"]);
    let continued = completed(&output);
    assert_eq!(continued["command"], "useful workflow run answer");
    assert_eq!(continued["wait"]["kind"], "approval", "{continued}");
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["design"])
    );
    assert_eq!(attempt_count(&run), 2);
    let shown = status_document(&run);
    assert_eq!(shown["wait"]["kind"], "approval", "{shown}");
    let controls = shown["controls"].as_array().unwrap();
    assert!(
        controls
            .iter()
            .any(|control| control["event"] == "control.answer"
                && control["payload"]["question"] == "1"),
        "{shown}"
    );

    let (run, _) = waiting_run(&bundle, "recorded", "blocked");
    decide(&bundle, "design", "planned");
    let output = run_control(None, "answer", &run, &["--text", "keep", "--record-only"]);
    let document = recorded(&output, "answer", &run);
    assert_eq!(control_file(&run, &document)["payload"]["complete"], true);
    assert_eq!(run_record(&run)["state"], "waiting");
    assert_eq!(attempt_count(&run), 1);
    let resumed = completed(&resume(&run));
    assert_eq!(resumed["command"], "useful workflow run resume");
    assert_eq!(resumed["wait"]["kind"], "approval", "{resumed}");

    let questions = serde_json::json!([
        {"id": "q1", "text": "keep the cache?"},
        {"id": "q2", "text": "name?"},
    ]);
    let bundle = wait_tree_with_json_questions(&questions);
    decide(&bundle, "review", "approve");
    let (run, _) = waiting_run(&bundle, "two-questions", "blocked");
    let ambiguous = refused(
        &run_control(None, "answer", &run, &["--text", "x"]),
        "answer",
        "question_ambiguous",
    );
    let message = ambiguous["diagnostics"][0]["message"].as_str().unwrap();
    assert!(
        message.contains("q1") && message.contains("q2"),
        "{message}"
    );
    assert_eq!(control_count(&run), 0);
    let output = run_control(None, "answer", &run, &["--question", "q1", "--text", "x"]);
    let document = recorded(&output, "answer", &run);
    assert_eq!(control_file(&run, &document)["payload"]["complete"], false);
    decide(&bundle, "design", "planned");
    let output = run_control(None, "answer", &run, &["--text", "y"]);
    let continued = completed(&output);
    assert_eq!(continued["command"], "useful workflow run answer");
    assert_eq!(continued["wait"]["kind"], "approval", "{continued}");
    assert_eq!(
        read_json(&bundle.execution_root().join("seen-answers")),
        serde_json::json!({"q1": "x", "q2": "y"})
    );
}

// `approve` continues the run at the approval's `then` and `hand-back` at its `onHandBack`
// with the notes, each in the calling command; with `--record-only` each records its
// control alone.
#[test]
fn an_approval_wait_is_approved_or_handed_back() {
    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "handed-back", "blocked");
    refused(
        &run_control(None, "approve", &run, &[]),
        "approve",
        "wait_kind_mismatch",
    );
    assert_eq!(control_count(&run), 0);
    assert_eq!(terminal["wait"]["kind"], "answer");
    decide(&bundle, "design", "planned");
    decide(&bundle, "review", "approve");
    let approval =
        completed(&run_control(None, "answer", &run, &["--text", "keep"]))["wait"].clone();
    assert_eq!(approval["kind"], "approval", "{approval}");

    decide(&bundle, "fix", "built");
    decide(&bundle, "merge", "landed");
    let output = run_control(None, "hand-back", &run, &["--notes", "tighten it"]);
    let terminal = completed(&output);
    assert_eq!(terminal["command"], "useful workflow run hand-back");
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["fix"])
    );
    let hand_back = read_json(&run.join("controls/0002-hand_back.json"));
    assert_eq!(hand_back["event"], "control.hand_back");
    assert_eq!(hand_back["wait"], wait_id(&approval));
    assert_eq!(
        hand_back["payload"],
        serde_json::json!({"notes": "tighten it"})
    );
    assert_eq!(
        fs::read_to_string(bundle.execution_root().join("seen-notes")).unwrap(),
        "tighten it"
    );
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");

    let (run, terminal) = waiting_run(&bundle, "approved", "planned");
    let approval = &terminal["wait"];
    assert_eq!(approval["kind"], "approval", "{terminal}");
    let output = run_control(None, "approve", &run, &[]);
    let terminal = completed(&output);
    assert_eq!(terminal["command"], "useful workflow run approve");
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["merge"])
    );
    let approve = read_json(&run.join("controls/0001-approve.json"));
    assert_eq!(approve["event"], "control.approve");
    assert_eq!(approve["wait"], wait_id(approval));
    assert!(approve.get("payload").is_none());
    assert_eq!(run_record(&run)["outcome"], "landed", "{terminal}");

    for (leaf, args) in [
        ("approve", &["--record-only"][..]),
        ("hand-back", &["--notes", "again", "--record-only"][..]),
    ] {
        let (run, _) = waiting_run(&bundle, &format!("{leaf}-recorded"), "planned");
        let document = recorded(&run_control(None, leaf, &run, args), leaf, &run);
        control_file(&run, &document);
        assert_eq!(run_record(&run)["state"], "waiting");
        assert_eq!(attempt_count(&run), 1);
    }
}

// `retry` on a repair wait records the retry with the replacement and runs the continuation itself.
#[test]
fn a_repair_wait_is_retried_by_the_retry_command() {
    let bundle = wait_tree_for_repair();
    let fixture = bundle.fixture_dir();
    let (run, terminal) = waiting_repair_tree_run(&bundle, "retried", "failed");
    let wait = terminal["wait"].clone();
    assert_eq!(wait["kind"], "repair", "{terminal}");
    let profiles = serde_json::json!({
        "unused": {
            "harness": {
                "kind": "claude_code",
                "config": {"model": "fixture/claude", "effort": "low"}
            }
        }
    });
    let replacement = bundle.result("replacement.json");
    fs::create_dir_all(replacement.parent().unwrap()).unwrap();
    fs::write(
        &replacement,
        serde_json::to_vec(&serde_json::json!({"schemaVersion": 1, "agentProfiles": profiles}))
            .unwrap(),
    )
    .unwrap();
    decide_at(&fixture, "design", "planned");
    decide_at(&fixture, "review", "approve");
    let output = run_control(
        None,
        "retry",
        &run,
        &["--agent-profiles", replacement.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let last = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<serde_json::Value>()
        .map(Result::unwrap)
        .last()
        .unwrap();
    assert!(workflow_run_schema().is_valid(&last), "{last}");
    assert_eq!(last["command"], "useful workflow run retry", "{last}");
    assert_eq!(last["result"]["continuation"]["reason"], "retry", "{last}");
    assert_eq!(last["wait"]["kind"], "approval", "{last}");
    assert_eq!(partition_event(&output)["continuation"]["reason"], "retry");
    let control = read_json(&run.join("controls/0001-retry.json"));
    assert_eq!(control["event"], "control.retry");
    assert_eq!(control["by"], OPERATOR);
    assert_eq!(control["wait"], wait_id(&wait));
    assert_eq!(control["payload"]["agentProfiles"], profiles);
    assert_eq!(attempt_count(&run), 2);
    let child = read_json(&run.join("children/design/000002/attempts/000001/result/result.json"));
    assert_eq!(
        child["workflow"]["agentProfileReplacement"]["profiles"]["unused"]["harness"]["kind"],
        "claude_code",
        "{child}"
    );

    let (run, _) = waiting_repair_tree_run(&bundle, "not-repair", "blocked");
    refused(
        &run_control(None, "retry", &run, &[]),
        "retry",
        "wait_kind_mismatch",
    );
    assert_eq!(control_count(&run), 0);
    assert_eq!(attempt_count(&run), 1);
}

// `retry` on a run waiting for its host records the retry naming the wait and continues it as for a
// repair wait, without running the root's `requires.check`; `cancel` ends such a run.
#[test]
fn a_host_wait_is_retried_without_reading_its_check() {
    let bundle = host_check_tree();
    bundle.write_program(
        "bin/host-check",
        "#!/bin/sh\ntouch checked\ntest -e healthy\n",
    );
    bundle.write_fixture_program(
        "bin/decide",
        "#!/bin/sh\nfixture=FIXTURE_DIR\ntest -e \"$fixture/ready\" || exit 71\nprintf planned > verdict.txt\n",
    );
    let start_waiting = |name| {
        let destination = bundle.result(name);
        let terminal = completed(
            &isolated_command(&bundle.args(&destination))
                .output()
                .unwrap(),
        );
        assert_eq!(terminal["wait"]["kind"], "host", "{terminal}");
        destination.canonicalize().unwrap()
    };
    let root = bundle.execution_root();
    let checked = root.join("checked");
    let ready = bundle.fixture_dir().join("ready");
    let run = start_waiting("host-retried");
    let wait = read_json(&run.join("wait.json"));
    // The marker is what a run of the check leaves: a `resume` that holds the wait writes it.
    let held = super::workflow_continue::completed(&super::workflow_continue::resume(&run));
    assert_eq!(held["outcome"], "waiting", "{held}");
    assert!(checked.exists());
    fs::remove_file(&checked).unwrap();
    fs::write(&ready, "").unwrap();
    let output = run_control(None, "retry", &run, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let last = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<serde_json::Value>()
        .map(Result::unwrap)
        .last()
        .unwrap();
    assert!(workflow_run_schema().is_valid(&last), "{last}");
    assert_eq!(last["command"], "useful workflow run retry", "{last}");
    assert_eq!(last["outcome"], "succeeded", "{last}");
    assert_eq!(last["result"]["continuation"]["reason"], "retry", "{last}");
    let control = read_json(&run.join("controls/0001-retry.json"));
    assert_eq!(control["event"], "control.retry");
    assert_eq!(control["wait"], wait_id(&wait));
    assert!(wait_id(&wait).starts_with("host@"), "{wait}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(attempt_count(&run), 2);
    assert!(!checked.exists());

    fs::remove_file(&ready).unwrap();
    let run = start_waiting("host-withdrawn");
    let output = run_control(None, "cancel", &run, &[]);
    let document = recorded_as(&output, "cancel", "withdrawn", &run);
    assert_eq!(
        document["control"]["wait"],
        wait_id(&read_json(&run.join("attempts/000001/wait.json")))
    );
    let record = run_record(&run);
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert!(!checked.exists());
}

const CREDENTIAL_WAIT_AGENT: &str = "schemaVersion: 1
environmentPassthrough: [CLAUDE_CONFIG_DIR]
agentProfiles:
  local:
    harness:
      kind: claude_code
      config:
        model: fixture/claude
        effort: high
steps:
  prepare:
    kind: cmd
    command: {argv: ['true']}
  answer:
    kind: agent
    dependsOn: [prepare]
    agent:
      profile: local
      systemPrompt: system.md
      message:
        text:
          - file: message.md
    outputs:
      response:
        kind: text
        from: agent_response
  followup:
    kind: cmd
    inputs:
      response: {ref: outputs.answer.response}
    command: {argv: ['true']}
  audit:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: ['true']}
";
const CREDENTIAL_WAIT_ROOT: &str = "schemaVersion: 1
environmentPassthrough: [CLAUDE_CONFIG_DIR]
outcomes: [landed]
steps:
  stage:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded: exit.landed
      failed:
        wait: repair
        then: stage
";
const CREDENTIAL_WAIT_FAN_OUT: &str = "schemaVersion: 1
name: credentialWait
environmentPassthrough: [CLAUDE_CONFIG_DIR]
inputs:
  parts: {kind: json}
outcomes: [landed, failed]
steps:
  parts:
    kind: workflow
    workflow: middle.yaml
    forEach: inputs.parts
    on:
      landed: finish
  finish:
    kind: workflow
    workflow: finish.yaml
    on:
      succeeded: exit.landed
      failed: exit.failed
";
const CREDENTIAL_WAIT_FINISH: &str = "schemaVersion: 1
steps:
  finish:
    kind: cmd
    command: {argv: ['true']}
";
const CREDENTIAL_WAIT_CLAUDE: &str = r#"set -eu
model=
session=
previous=
for argument in "$@"; do
  if [ "$previous" = --model ]; then model=$argument; fi
  if [ "$previous" = --session-id ]; then session=$argument; fi
  previous=$argument
done
IFS= read -r _ || :
printf '{"type":"system","subtype":"init","cwd":"%s","session_id":"%s","model":"%s","permissionMode":"auto","claude_code_version":"2.1.300"}\n' "$PWD" "$session" "$model"
sessions="$CLAUDE_CONFIG_DIR/sessions"
if rm "$CLAUDE_CONFIG_DIR/usable-once" 2>/dev/null || [ -s "$sessions" ]; then
  if [ -s "$sessions" ]; then printf '%s\n' "$session" >> "$sessions"; fi
  printf '{"type":"assistant","message":{"id":"msg-fixture","type":"message","role":"assistant","content":[{"type":"text","text":"continued"}],"model":"%s"},"parent_tool_use_id":null,"session_id":"%s"}\n' "$model" "$session"
  printf '{"type":"result","subtype":"success","is_error":false,"terminal_reason":"completed","result":"continued","session_id":"%s"}\n' "$session"
else
  printf '%s\n' "$session" > "$sessions"
  IFS= read -r reset < "$CLAUDE_CONFIG_DIR/reset"
  if [ "$reset" = refused ]; then
    reason=unauthorized
  else
    reason=usage_limit_exceeded
    printf '{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":%s}}\n' "$reset"
  fi
  printf '{"type":"result","subtype":"error_during_execution","is_error":true,"terminal_reason":"%s","session_id":"%s"}\n' "$reason" "$session"
fi
"#;

const CREDENTIAL_FUTURE_RESET: &str = "1893456000";
const CREDENTIAL_PAST_RESET: &str = "946735200";

struct CredentialWaitFixture {
    _bundle: TreeBundle,
    _claude: ClaudeCodeFixture,
    run: PathBuf,
    config: PathBuf,
    path: std::ffi::OsString,
    wait: serde_json::Value,
}

impl CredentialWaitFixture {
    fn enter(depth: usize, reset: &str) -> Self {
        let bundle = match depth {
            0 => TreeBundle::new(CREDENTIAL_WAIT_AGENT),
            1 => TreeBundle::new(CREDENTIAL_WAIT_ROOT),
            2 => {
                let bundle = TreeBundle::new(CREDENTIAL_WAIT_FAN_OUT);
                bundle.write_source("middle.yaml", CREDENTIAL_WAIT_ROOT);
                bundle.write_source("finish.yaml", CREDENTIAL_WAIT_FINISH);
                bundle
            }
            _ => panic!("unsupported credential wait fixture depth {depth}"),
        };
        if depth > 0 {
            bundle.write_source("child.yaml", CREDENTIAL_WAIT_AGENT);
        }
        bundle.write_source("system.md", "system");
        bundle.write_source("message.md", "prompt");
        let claude = ClaudeCodeFixture::with_execution(
            "2.1.300 (Claude Code)",
            COMPLETE_HELP,
            true,
            CREDENTIAL_WAIT_CLAUDE,
        );
        let config = bundle.execution_root().join("claude");
        fs::create_dir(&config).unwrap();
        fs::write(config.join("reset"), format!("{reset}\n")).unwrap();
        if depth == 2 {
            // The first element's call succeeds, so the wait is entered at the second.
            fs::write(config.join("usable-once"), "").unwrap();
        }
        let path = fixture_path_with_host_tools(&[claude.path_directory()]);
        let run = bundle.result("credential-wait");
        let mut command = isolated_command(&bundle.args(&run));
        if depth == 2 {
            command.args(["--input-json", "parts", "[1, 2]"]);
        }
        let output = command
            .env("PATH", &path)
            .env("CLAUDE_CONFIG_DIR", &config)
            .output()
            .unwrap();
        let terminal = completed(&output);
        assert_eq!(terminal["outcome"], "waiting", "{terminal}");
        let run = fs::canonicalize(run).unwrap();
        let wait = read_json(&run.join("wait.json"));
        assert_eq!(terminal["wait"], wait);
        assert_eq!(wait["kind"], "credential", "{wait}");
        Self {
            _bundle: bundle,
            _claude: claude,
            run,
            config,
            path,
            wait,
        }
    }

    fn control(&self, leaf: &str) -> Output {
        control_command(None, leaf, &self.run, &[])
            .env("PATH", &self.path)
            .env("CLAUDE_CONFIG_DIR", &self.config)
            .output()
            .unwrap()
    }

    fn assert_step_reran(&self, run: &Path, reason: &str) {
        assert_eq!(attempt_count(run), 2);
        let result = attempt_result(run, 2);
        assert_eq!(result["continuation"]["reason"], reason, "{result}");
        assert_eq!(result["outcome"], "succeeded", "{result}");
        assert_eq!(
            step_states(&result),
            states(&[
                ("prepare", "inherited"),
                ("answer", "succeeded"),
                ("followup", "succeeded"),
                ("audit", "succeeded"),
            ]),
            "{result}"
        );
        let answer = step(&result["steps"], "answer");
        assert_eq!(
            answer["invocations"].as_array().unwrap().len(),
            1,
            "{answer}"
        );
        let sessions = fs::read_to_string(self.config.join("sessions")).unwrap();
        let sessions = sessions.lines().collect::<Vec<_>>();
        assert_eq!(sessions.len(), 2, "{sessions:?}");
        assert!(
            !sessions[0].is_empty() && !sessions[1].is_empty(),
            "{sessions:?}"
        );
        assert_ne!(sessions[0], sessions[1]);
    }
}

#[test]
fn a_credential_failure_waits_without_spending_a_recovery_round() {
    let workflow = CREDENTIAL_WAIT_AGENT.replacen(
        "  answer:\n    kind: agent\n",
        "  answer:\n    kind: agent\n    recovery: {retries: 1}\n",
        1,
    );
    let bundle = TreeBundle::new(&workflow);
    bundle.write_source("system.md", "system");
    bundle.write_source("message.md", "prompt");
    let claude = ClaudeCodeFixture::with_execution(
        "2.1.300 (Claude Code)",
        COMPLETE_HELP,
        true,
        CREDENTIAL_WAIT_CLAUDE,
    );
    let config = bundle.execution_root().join("claude");
    fs::create_dir(&config).unwrap();
    fs::write(config.join("reset"), "refused\n").unwrap();
    let path = fixture_path_with_host_tools(&[claude.path_directory()]);
    let with_claude = |mut command: std::process::Command| {
        command
            .env("PATH", &path)
            .env("CLAUDE_CONFIG_DIR", &config)
            .candidate_output()
            .unwrap()
    };
    let run = bundle.result("credential-wait-before-recovery");
    let sessions = config.join("sessions");

    let terminal = completed(&with_claude(isolated_command(&bundle.args(&run))));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "credential", "{terminal}");
    assert_eq!(fs::read_to_string(&sessions).unwrap().lines().count(), 1);

    let retried = last_document(&with_claude(control_command(None, "retry", &run, &[])));
    assert_eq!(retried["outcome"], "succeeded", "{retried}");
    assert_eq!(fs::read_to_string(&sessions).unwrap().lines().count(), 2);
}

#[test]
fn a_credential_wait_lets_a_running_sibling_finish_and_runs_no_finalizer() {
    // The agent uses scratch so retry does not invalidate a writer in the shared workspace.
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
environmentPassthrough: [CLAUDE_CONFIG_DIR]
agentProfiles:
  local:
    harness:
      kind: claude_code
      config:
        model: fixture/claude
        effort: high
steps:
  answer:
    kind: agent
    workspace: none
    agent:
      profile: local
      systemPrompt: system.md
      message:
        text:
          - file: message.md
  sibling:
    kind: cmd
    command:
      argv:
        - sh
        - -ec
        - |
          echo ran >> sibling-ran
          until [ -f sibling-release ]; do
            [ -d "$PWD" ] || exit 1
            sleep 0.01
          done
finalizers:
  record:
    kind: cmd
    command: {argv: [sh, -ec, 'echo ran >> finalizer-ran']}
"#,
    );
    bundle.write_source("system.md", "system");
    bundle.write_source("message.md", "prompt");
    let claude = ClaudeCodeFixture::with_execution(
        "2.1.300 (Claude Code)",
        COMPLETE_HELP,
        true,
        CREDENTIAL_WAIT_CLAUDE,
    );
    let root = bundle.execution_root();
    let config = root.join("claude");
    fs::create_dir(&config).unwrap();
    fs::write(config.join("reset"), "refused\n").unwrap();
    let path = fixture_path_with_host_tools(&[claude.path_directory()]);
    let run = bundle.result("credential-wait-with-sibling");
    let sibling = root.join("sibling-ran");
    let finalizer = root.join("finalizer-ran");

    let mut live = LiveRun {
        process: isolated_command(&bundle.args(&run))
            .arg("--max-parallel=2")
            .env("PATH", &path)
            .env("CLAUDE_CONFIG_DIR", &config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: root.join("sibling-release"),
    };
    super::workflow_scheduling::wait_for_file(&sibling);
    poll_until(
        "the agent's failure while its sibling is held",
        || read_json(&run.join("state.json")),
        |state| {
            let steps = &state["attempts"][0]["progress"]["steps"];
            step(steps, "answer")["state"] == "failed"
        },
    );
    assert!(live.process.try_wait().unwrap().is_none());
    fs::write(&live.release, "").unwrap();

    let output = live.output();
    assert!(
        !finalizer.exists(),
        "a finalizer ran during the credential wait"
    );
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "credential", "{terminal}");
    let first = attempt_result(&run, 1);
    assert_eq!(
        step(&first["steps"], "sibling")["state"],
        "succeeded",
        "{first}"
    );

    let retried = last_document(
        &control_command(None, "retry", &run, &[])
            .env("PATH", &path)
            .env("CLAUDE_CONFIG_DIR", &config)
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(retried["outcome"], "succeeded", "{retried}");
    let second = attempt_result(&run, 2);
    assert_eq!(
        step(&second["steps"], "sibling")["state"],
        "inherited",
        "{second}"
    );
    assert_eq!(fs::read_to_string(&sibling).unwrap(), "ran\n");
    assert_eq!(fs::read_to_string(&finalizer).unwrap(), "ran\n");
}

#[test]
fn a_credential_wait_is_recorded_locally_and_carried_through_a_stage() {
    let facts = serde_json::json!({
        "requirements": [{
            "provider": "claude_code",
            "met": false,
            "reason": "exhausted",
            "repairers": ["host"],
            "resetsAt": "2030-01-01T00:00:00Z",
        }],
    });
    for (depth, step, then) in [
        (0, serde_json::json!(["answer"]), "answer"),
        (1, serde_json::json!(["stage", "answer"]), "stage"),
    ] {
        let fixture = CredentialWaitFixture::enter(depth, CREDENTIAL_FUTURE_RESET);
        let wait = &fixture.wait;
        assert_eq!(wait["step"], step, "{wait}");
        assert_eq!(wait["then"], then, "{wait}");
        assert_eq!(wait["payload"]["credential"], facts, "{wait}");
        assert!(wait.get("release").is_none(), "{wait}");
        let summary = wait["payload"]["summary"].as_str().unwrap();
        for value in ["claude_code", "exhausted", "2030-01-01T00:00:00Z", "host"] {
            assert!(summary.contains(value), "{summary}");
        }
        if depth == 0 {
            let viewed = fixture.control("view");
            assert!(viewed.status.success(), "{viewed:?}");
            let view = json(&viewed);
            let followup = view["result"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["id"] == "followup")
                .unwrap();
            assert_eq!(followup["detail"]["code"], "not_reached", "{followup}");

            let shown = shown_plain(&fixture.run);
            let wait_report = shown.split_once("wait: credential").unwrap().1;
            let wait_report = wait_report.split_once("  payload:").unwrap().0;
            let record = run_record(&fixture.run);
            let run_id = record["id"].as_str().unwrap();
            for expected in [
                "claude_code",
                "exhausted",
                "2030-01-01T00:00:00Z",
                "the runner's host",
                &format!("useful workflow run resume {run_id}"),
                &format!("useful workflow run retry {run_id}"),
            ] {
                assert!(
                    wait_report.contains(expected),
                    "missing {expected:?} in {shown}"
                );
            }
        }
    }
}

#[test]
fn a_credential_wait_is_retried_without_waiting_for_its_reset() {
    let fixture = CredentialWaitFixture::enter(0, CREDENTIAL_FUTURE_RESET);
    let terminal = last_document(&fixture.control("retry"));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        terminal["result"]["continuation"]["reason"], "retry",
        "{terminal}"
    );
    let control = read_json(&fixture.run.join("controls/0001-retry.json"));
    assert_eq!(control["event"], "control.retry", "{control}");
    assert_eq!(control["wait"], wait_id(&fixture.wait), "{control}");
    fixture.assert_step_reran(&fixture.run, "retry");
}

// SC-AGENTOUTCOME-5
#[test]
fn resume_retries_a_credential_wait_after_its_reported_reset() {
    for (reset, reason) in [
        (CREDENTIAL_FUTURE_RESET, "exhausted"),
        ("refused", "refused"),
    ] {
        let fixture = CredentialWaitFixture::enter(0, reset);
        assert_eq!(
            fixture.wait["payload"]["credential"]["requirements"][0]["reason"],
            reason
        );
        let held = completed(&fixture.control("resume"));
        assert_eq!(held["outcome"], "waiting", "{held}");
        assert_eq!(held["wait"], fixture.wait, "{held}");
        assert_eq!(attempt_count(&fixture.run), 1);
        assert_eq!(control_count(&fixture.run), 0);
    }

    let fixture = CredentialWaitFixture::enter(0, CREDENTIAL_PAST_RESET);
    assert_eq!(
        fixture.wait["payload"]["credential"]["requirements"][0]["resetsAt"],
        "2000-01-01T14:00:00Z"
    );
    let terminal = last_document(&fixture.control("resume"));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        terminal["result"]["continuation"]["reason"], "resume",
        "{terminal}"
    );
    assert_eq!(control_count(&fixture.run), 0);
    fixture.assert_step_reran(&fixture.run, "resume");
}

#[test]
fn a_credential_wait_can_be_withdrawn() {
    let fixture = CredentialWaitFixture::enter(0, CREDENTIAL_FUTURE_RESET);
    let document = recorded_as(
        &fixture.control("cancel"),
        "cancel",
        "withdrawn",
        &fixture.run,
    );
    assert_eq!(
        document["control"]["wait"],
        wait_id(&fixture.wait),
        "{document}"
    );
    let run = run_record(&fixture.run);
    assert_eq!(run["state"], "exited", "{run}");
    assert_eq!(run["outcome"], "withdrawn", "{run}");
    assert_eq!(attempt_count(&fixture.run), 1);
}

#[test]
fn retry_continues_the_child_that_entered_a_credential_wait() {
    let fixture = CredentialWaitFixture::enter(1, CREDENTIAL_FUTURE_RESET);
    let children = fixture.run.join("children/stage");
    assert_eq!(ordinals_of(&children), ["000001"]);
    let child = children.join("000001");
    let id = run_record(&child)["id"].clone();
    let terminal = last_document(&fixture.control("retry"));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        terminal["result"]["continuation"]["reason"], "retry",
        "{terminal}"
    );
    assert_eq!(ordinals_of(&children), ["000001"]);
    assert_eq!(run_record(&child)["id"], id);
    fixture.assert_step_reran(&child, "retry");
}

fn credential_wait_descendants(root: &Path) -> (PathBuf, PathBuf) {
    let middle_children = root.join("children/parts/000002");
    assert_eq!(ordinals_of(&middle_children), ["000001"]);
    let middle = middle_children.join("000001");
    let leaf_children = middle.join("children/stage");
    assert_eq!(ordinals_of(&leaf_children), ["000001"]);
    let leaf = leaf_children.join("000001");
    (middle, leaf)
}

#[test]
fn retry_continues_a_credential_wait_through_two_nested_workflows() {
    let fixture = CredentialWaitFixture::enter(2, "refused");
    let (middle, leaf) = credential_wait_descendants(&fixture.run);
    let middle_id = run_record(&middle)["id"].clone();
    let leaf_id = run_record(&leaf)["id"].clone();
    let since = |wait: &serde_json::Value| {
        time::OffsetDateTime::parse(
            wait["since"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
    };
    assert_eq!(
        fixture.wait["payload"]["credential"]["requirements"][0]["reason"],
        "refused"
    );
    assert_eq!(
        fixture.wait["step"],
        serde_json::json!(["parts", {"item": 2}, "stage", "answer"]),
        "{}",
        fixture.wait
    );
    let middle_wait = read_json(&middle.join("wait.json"));
    assert_eq!(middle_wait["step"], serde_json::json!(["stage", "answer"]));

    fs::write(fixture.config.join("sessions"), "").unwrap();
    fs::write(
        fixture.config.join("reset"),
        format!("{CREDENTIAL_FUTURE_RESET}\n"),
    )
    .unwrap();
    let terminal = last_document(&fixture.control("retry"));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    let wait = read_json(&fixture.run.join("wait.json"));
    assert_eq!(wait["kind"], "credential", "{wait}");
    assert!(since(&wait) > since(&fixture.wait), "{wait}");
    assert_eq!(
        wait["payload"]["credential"]["requirements"][0]["reason"],
        "exhausted"
    );
    assert_eq!(wait["step"], fixture.wait["step"], "{wait}");

    let terminal = last_document(&fixture.control("retry"));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        credential_wait_descendants(&fixture.run),
        (middle.clone(), leaf.clone())
    );
    assert_eq!(run_record(&middle)["id"], middle_id);
    assert_eq!(run_record(&leaf)["id"], leaf_id);
    // The element that finished before the wait is inherited, not run again.
    let finished = fixture.run.join("children/parts/000001");
    assert_eq!(ordinals_of(&finished), ["000001"]);
    assert_eq!(attempt_count(&finished.join("000001")), 1);
    assert_eq!(attempt_count(&leaf), 3);
    let result = attempt_result(&leaf, 3);
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_eq!(result["continuation"]["reason"], "retry", "{result}");
    assert_eq!(
        step(&result["steps"], "prepare")["state"],
        "inherited",
        "{result}"
    );
    assert_eq!(
        step(&result["steps"], "answer")["state"],
        "succeeded",
        "{result}"
    );
}

#[test]
fn resume_continues_a_credential_wait_through_two_nested_workflows() {
    let fixture = CredentialWaitFixture::enter(2, CREDENTIAL_PAST_RESET);
    let (middle, leaf) = credential_wait_descendants(&fixture.run);
    let terminal = last_document(&fixture.control("resume"));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        credential_wait_descendants(&fixture.run),
        (middle, leaf.clone())
    );
    fixture.assert_step_reran(&leaf, "resume");
}

#[test]
fn cancel_withdraws_a_credential_wait_through_two_nested_workflows() {
    let fixture = CredentialWaitFixture::enter(2, CREDENTIAL_FUTURE_RESET);
    let (middle, leaf) = credential_wait_descendants(&fixture.run);
    recorded_as(
        &fixture.control("cancel"),
        "cancel",
        "withdrawn",
        &fixture.run,
    );
    for directory in [&fixture.run, &middle, &leaf] {
        let run = run_record(directory);
        assert_eq!(run["state"], "exited", "{run}");
        assert_eq!(run["outcome"], "withdrawn", "{run}");
    }
}

// An upgraded run keeps its credential wait, and the successor's retry reruns the failed step
// with the steps the wait left unstarted.
#[test]
fn a_credential_wait_is_carried_by_an_upgrade_and_retried() {
    let bundle = TreeBundle::new(CREDENTIAL_WAIT_AGENT);
    bundle.write_source("system.md", "system");
    bundle.write_source("message.md", "prompt");
    let root = CREDENTIAL_WAIT_AGENT.replacen("schemaVersion: 1\n", WAIT_TREE_HEADER, 1);
    let published = PublishedWaitTree::publish_root(bundle, &root);
    let claude = ClaudeCodeFixture::with_execution(
        "2.1.300 (Claude Code)",
        COMPLETE_HELP,
        true,
        CREDENTIAL_WAIT_CLAUDE,
    );
    let config = published.bundle.execution_root().join("claude");
    fs::create_dir(&config).unwrap();
    fs::write(config.join("reset"), format!("{CREDENTIAL_FUTURE_RESET}\n")).unwrap();
    let path = fixture_path_with_host_tools(&[claude.path_directory()]);
    let with_claude = |mut command: std::process::Command| {
        command
            .env("PATH", &path)
            .env("CLAUDE_CONFIG_DIR", &config)
            .output()
            .unwrap()
    };
    let terminal = completed(&with_claude(
        published.create_command(&published.definition, &[]),
    ));
    assert_eq!(terminal["wait"]["kind"], "credential", "{terminal}");
    let predecessor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    let predecessor_id = run_record(&predecessor)["id"].as_str().unwrap().to_owned();

    published
        .bundle
        .write_source("message.md", "prompt, revised");
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let home = Some(&published.home);
    let upgraded = completed(&with_claude(control_command(
        home,
        "upgrade",
        &predecessor_id,
        &[],
    )));
    assert_eq!(upgraded["outcome"], "upgraded", "{upgraded}");
    assert_eq!(upgraded["wait"], terminal["wait"], "{upgraded}");
    let successor = PathBuf::from(upgraded["runDirectory"].as_str().unwrap());
    assert_ne!(successor, predecessor);

    let retried = last_document(&with_claude(control_command(
        home,
        "retry",
        &successor,
        &[],
    )));
    assert_eq!(retried["outcome"], "succeeded", "{retried}");
    assert_eq!(
        retried["result"]["continuation"]["reason"], "retry",
        "{retried}"
    );
    assert_eq!(
        step_states(&retried["result"]),
        states(&[
            ("prepare", "inherited"),
            ("answer", "succeeded"),
            ("followup", "succeeded"),
            ("audit", "succeeded"),
        ]),
        "{retried}"
    );
}

#[test]
fn an_upgrade_carries_a_credential_wait_entered_in_a_nested_run() {
    let bundle = TreeBundle::new(CREDENTIAL_WAIT_ROOT);
    bundle.write_source("child.yaml", CREDENTIAL_WAIT_AGENT);
    bundle.write_source("system.md", "system");
    bundle.write_source("message.md", "prompt");
    let root = CREDENTIAL_WAIT_ROOT.replacen("schemaVersion: 1\n", WAIT_TREE_HEADER, 1);
    let published = PublishedWaitTree::publish_root(bundle, &root);
    let claude = ClaudeCodeFixture::with_execution(
        "2.1.300 (Claude Code)",
        COMPLETE_HELP,
        true,
        CREDENTIAL_WAIT_CLAUDE,
    );
    let config = published.bundle.execution_root().join("claude");
    fs::create_dir(&config).unwrap();
    fs::write(config.join("reset"), format!("{CREDENTIAL_FUTURE_RESET}\n")).unwrap();
    let path = fixture_path_with_host_tools(&[claude.path_directory()]);
    let with_claude = |mut command: std::process::Command| {
        command
            .env("PATH", &path)
            .env("CLAUDE_CONFIG_DIR", &config)
            .output()
            .unwrap()
    };
    let terminal = completed(&with_claude(
        published.create_command(&published.definition, &[]),
    ));
    assert_eq!(terminal["wait"]["kind"], "credential", "{terminal}");
    assert_eq!(
        terminal["wait"]["step"],
        serde_json::json!(["stage", "answer"]),
        "{terminal}"
    );
    let predecessor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    let predecessor_id = run_record(&predecessor)["id"].as_str().unwrap().to_owned();
    let home = Some(&published.home);
    let upgrade = || with_claude(control_command(home, "upgrade", &predecessor_id, &[]));

    published.bundle.write_source(
        "child.yaml",
        &CREDENTIAL_WAIT_AGENT.replace("answer", "reply"),
    );
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    upgrade_refused(&upgrade(), "successor", &["wait_target_unresolved"]);
    assert_eq!(run_record(&predecessor)["state"], "waiting");

    published.bundle.write_source(
        "child.yaml",
        &format!("{CREDENTIAL_WAIT_AGENT}# revision 3\n"),
    );
    assert_eq!(published.republish(&[])["revision"]["n"], 3);
    let upgraded = completed(&upgrade());
    assert_eq!(upgraded["outcome"], "upgraded", "{upgraded}");
    assert_eq!(upgraded["wait"], terminal["wait"], "{upgraded}");
    let successor = PathBuf::from(upgraded["runDirectory"].as_str().unwrap());
    assert_ne!(successor, predecessor);
    assert_eq!(run_record(&predecessor)["outcome"], "superseded");

    let retried = last_document(&with_claude(control_command(
        home,
        "retry",
        &successor,
        &[],
    )));
    assert_eq!(retried["outcome"], "succeeded", "{retried}");
    assert_eq!(
        retried["result"]["continuation"]["reason"], "retry",
        "{retried}"
    );
    let children = successor.join("children/stage");
    assert_eq!(ordinals_of(&children), ["000001", "000002"]);
    assert_eq!(run_record(&children.join("000001"))["state"], "waiting");
    let retried_child = run_record(&children.join("000002"));
    assert_eq!(retried_child["outcome"], "succeeded", "{retried_child}");
    assert_eq!(retried_child["revision"], 3, "{retried_child}");
}

// `pause` parks the run before its step until `unpause` names it, and `create --pause-before` sets
// a stop before the first step starts.
#[test]
fn a_stop_parks_a_run_until_it_is_lifted() {
    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "stopped", "blocked");
    let output = run_control(
        None,
        "pause",
        &run,
        &["--before", "review", "--reason", "freeze"],
    );
    let document = recorded(&output, "pause", &run);
    assert_eq!(document["control"]["event"], "control.stop");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    assert_eq!(document["wait"], terminal["wait"]);
    let stop = control_file(&run, &document);
    assert_eq!(
        stop["payload"],
        serde_json::json!({"before": "review", "reason": "freeze"})
    );
    refused(
        &run_control(
            None,
            "pause",
            &run,
            &["--before", "review", "--reason", "x"],
        ),
        "pause",
        "stop_in_force",
    );
    refused(
        &run_control(
            None,
            "pause",
            &run,
            &["--before", "nowhere", "--reason", "x"],
        ),
        "pause",
        "step_unknown",
    );
    assert_eq!(control_count(&run), 1);

    answer_the_one_question(&run);
    decide(&bundle, "design", "planned");
    let parked = completed(&resume(&run));
    assert_eq!(parked["outcome"], "waiting", "{parked}");
    let wait = &parked["wait"];
    assert_eq!(wait["kind"], "stop", "{parked}");
    assert_eq!(wait["step"], serde_json::json!(["review"]));
    let recorded_wait = read_json(&run.join("wait.json"));
    assert_eq!(&recorded_wait, wait);
    assert_eq!(
        recorded_wait["rule"],
        serde_json::json!({
            "source": "um",
            "event": ["control.lift"],
            "where": "event.run == run.id and event.payload.before == wait.then and event.payload.stop == wait.payload.at",
        })
    );

    let output = run_control(None, "unpause", &run, &[]);
    let document = recorded(&output, "unpause", &run);
    assert_eq!(document["control"]["event"], "control.lift");
    assert_eq!(document["control"]["wait"], wait_id(wait));
    assert_eq!(
        control_file(&run, &document)["payload"],
        serde_json::json!({"before": "review", "stop": stop["at"]})
    );
    refused(
        &run_control(None, "unpause", &run, &[]),
        "unpause",
        "stop_not_in_force",
    );
    decide(&bundle, "review", "approve");
    let output = resume(&run);
    let terminal = completed(&output);
    assert_eq!(
        partition_event(&output)["continuation"]["fromSteps"],
        serde_json::json!(["review"])
    );
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");

    for (step, reason) in [("fix", "hold fix"), ("merge", "hold merge")] {
        recorded(
            &run_control(None, "pause", &run, &["--before", step, "--reason", reason]),
            "pause",
            &run,
        );
    }
    refused(
        &run_control(None, "unpause", &run, &[]),
        "unpause",
        "stop_ambiguous",
    );
    let lifted = recorded(
        &run_control(None, "unpause", &run, &["--before", "merge"]),
        "unpause",
        &run,
    );
    assert_eq!(lifted["control"]["wait"], serde_json::Value::Null);
    assert_eq!(control_file(&run, &lifted)["payload"]["before"], "merge");

    // `create --pause-before` parks the first attempt before `review`.
    decide(&bundle, "design", "planned");
    let destination = bundle.result("created-stopped");
    let mut args = bundle.args(&destination);
    args.splice(
        args.len() - 1..args.len() - 1,
        ["--pause-before".to_owned(), "review".to_owned()],
    );
    let terminal = completed(
        &isolated_command(&args)
            .env("USER", OPERATOR)
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "stop", "{terminal}");
    assert_eq!(terminal["wait"]["then"], "review");
    let created = fs::canonicalize(&destination).unwrap();
    let stop = read_json(&created.join("controls/0001-stop.json"));
    assert_eq!(stop["event"], "control.stop");
    assert_eq!(stop["by"], OPERATOR);
    assert_eq!(stop["payload"], serde_json::json!({"before": "review"}));
    assert!(stop.get("wait").is_none(), "{stop}");

    // A step the workflow does not have is a usage error.
    let destination = bundle.result("stop-nowhere");
    let mut args = bundle.args(&destination);
    args.splice(
        args.len() - 1..args.len() - 1,
        ["--pause-before".to_owned(), "nowhere".to_owned()],
    );
    assert_usage_error(&args);
    assert!(!destination.exists());
}

// `pause` before a step of the run's workflow that is not a `workflow` step, which the engine never
// holds before, is refused `step_not_holdable` with nothing appended, and `unpause` still clears
// such a stop an earlier release recorded.
#[test]
fn a_stop_before_a_step_the_engine_does_not_hold_is_refused() {
    let tree = EngineeringWaitTree::publish_root(COMMAND_TREE_ROOT);
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", "landed");

    let document = refused(
        &tree.run(
            &stub,
            &[
                "pause", "AUTO-1", "--before", "decide", "--reason", "x", "--json",
            ],
        ),
        "pause",
        "step_not_holdable",
    );
    let run = PathBuf::from(document["runDirectory"].as_str().unwrap());
    assert_eq!(control_count(&run), 0);

    let earlier = super::workflow_continue::control(
        &run,
        "control.stop",
        None,
        serde_json::json!({"before": "decide"}),
    );
    super::workflow_continue::append_control(&run, &earlier);
    let lifted = recorded(
        &tree.run(&stub, &["unpause", "AUTO-1", "--json"]),
        "unpause",
        &run,
    );
    assert_eq!(control_file(&run, &lifted)["payload"]["before"], "decide");

    fs::write(&live.release, "").unwrap();
    assert!(live.process.wait().unwrap().success());
    assert_eq!(run_record(&run)["state"], "exited");
}

// `create --pause-before` a step of the workflow that is not a `workflow` step is a
// `definition`-phase rejection, the document the runner's refusal reads, printed before the run
// directory exists and before any step runs.
#[test]
fn create_refuses_a_stop_before_a_step_the_engine_does_not_hold() {
    let tree = EngineeringWaitTree::publish_root(COMMAND_TREE_ROOT);
    let stub = LinearStub::start();
    decide(&tree.bundle, "design", "landed");
    let execution = tree.bundle.execution_root();

    let rejection = tree_rejection(&tree.run(
        &stub,
        &[
            "create",
            &tree.definition,
            "--execution-root",
            execution.to_str().unwrap(),
            "--input-text",
            "ticket",
            "AUTO-1",
            "--pause-before",
            "decide",
            "--json",
        ],
    ));
    assert_eq!(rejection["phase"], "definition", "{rejection}");
    let diagnostics = rejection["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{rejection}");
    assert_eq!(diagnostics[0]["code"], "step_not_holdable");
    assert_eq!(diagnostics[0]["definition"], tree.definition.as_str());

    let runs = PathBuf::from(tree.home.path())
        .join("workflows")
        .join(&tree.definition)
        .join("runs");
    assert!(
        !runs.exists() || fs::read_dir(&runs).unwrap().next().is_none(),
        "a run directory was created under {}",
        runs.display()
    );
    assert!(!execution.join("verdict-design.txt").exists());
}

// `cancel` ends a waiting run `withdrawn` itself, `--control cancel` ends one `canceled`, `--force`
// is a Cloud run's, and `release` records an exited run's release once.
#[test]
fn cancel_and_release_end_and_release_runs() {
    let bundle = wait_tree();
    let (run, terminal) = waiting_run(&bundle, "withdrawn", "blocked");
    let forced = run_control(None, "cancel", &run, &["--force"]);
    assert_eq!(forced.status.code(), Some(2), "{forced:?}");
    assert!(forced.stdout.is_empty(), "{forced:?}");
    assert_eq!(control_count(&run), 0);
    assert_eq!(run_record(&run)["state"], "waiting");
    let output = run_control(None, "cancel", &run, &[]);
    let document = recorded_as(&output, "cancel", "withdrawn", &run);
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], wait_id(&terminal["wait"]));
    assert_eq!(document["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited");
    assert_eq!(record["outcome"], "withdrawn");
    assert_eq!(record["attempts"], 1);
    assert!(!run.join("wait.json").exists());
    assert_eq!(attempt_count(&run), 1);
    refused(
        &run_control(None, "cancel", &run, &[]),
        "cancel",
        "run_exited",
    );
    refused(
        &run_control(
            None,
            "pause",
            &run,
            &["--before", "review", "--reason", "x"],
        ),
        "pause",
        "run_exited",
    );

    let (canceled, terminal) = waiting_run(&bundle, "canceled", "blocked");
    refused(
        &run_control(None, "release", &canceled, &[]),
        "release",
        "run_live",
    );
    let output = run_control(None, "cancel", &canceled, &["--control", "cancel"]);
    let document = recorded_as(&output, "cancel", "canceled", &canceled);
    assert_eq!(document["control"]["event"], "control.cancel");
    assert_eq!(document["control"]["wait"], wait_id(&terminal["wait"]));
    control_file(&canceled, &document);
    let record = run_record(&canceled);
    assert_eq!(record["state"], "exited");
    assert_eq!(record["outcome"], "canceled");
    assert!(!canceled.join("wait.json").exists());

    let output = run_control(None, "release", &run, &[]);
    let document = recorded(&output, "release", &run);
    assert_eq!(document["control"]["event"], "control.release");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    let release = control_file(&run, &document);
    assert!(release.get("payload").is_none(), "{release}");
    refused(
        &run_control(None, "release", &run, &[]),
        "release",
        "run_released",
    );
}

/// Kills the `useful` process it holds if a test leaves it running, and lets a held step go.
pub(super) struct LiveRun {
    pub(super) process: crate::BufferedCandidate,
    pub(super) release: PathBuf,
}

impl LiveRun {
    /// Sends `signal` to the `useful` process alone and returns its output once it exits.
    pub(super) fn signal(&mut self, signal: Signal) -> Output {
        kill_process(self.pid(), signal).unwrap();
        self.output()
    }

    fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.process.id()).unwrap()).unwrap()
    }

    /// The `useful` process's output once it exits.
    pub(super) fn output(&mut self) -> Output {
        use std::io::Read as _;
        let stderr = self.process.stderr.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                pipe.read_to_end(&mut bytes).unwrap();
                bytes
            })
        });
        let mut stdout = Vec::new();
        if let Some(mut pipe) = self.process.stdout.take() {
            pipe.read_to_end(&mut stdout).unwrap();
        }
        let output = Output {
            status: self.process.wait().unwrap(),
            stdout,
            stderr: stderr
                .map(|reader| reader.join().unwrap())
                .unwrap_or_default(),
        };
        self.process.record(&output);
        output
    }
}

impl Drop for LiveRun {
    fn drop(&mut self) {
        let _ = fs::write(&self.release, "");
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

// `cancel` signals the process that holds a live run, which cancels its step and marks
// the record `exited` `canceled`.
#[test]
fn cancel_ends_a_live_run() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "live");

    let output = run_control(None, "cancel", &run, &[]);
    let document = recorded_as(&output, "cancel", "canceled", &run);
    assert_eq!(document["control"]["event"], "control.cancel");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");
    let exited = poll_until(
        "the live run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert!(exited.is_some());
}

#[test]
fn cancel_reports_recorded_when_the_run_keeps_its_failure() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
steps:
  work:
    kind: cmd
    command: {argv: [sh, -c, 'exit 1']}
finalizers:
  release:
    kind: cmd
    when: [failed]
    command:
      argv:
        - sh
        - -ec
        - |
          touch release.ready
          while [ -d "$PWD" ]; do sleep 0.01; done
"#,
    );
    let destination = bundle.result("failed-before-cancel");
    let run = isolated_command(&bundle.args(&destination))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    super::workflow_scheduling::wait_for_file(&bundle.execution_root().join("release.ready"));
    let destination = fs::canonicalize(destination).unwrap();
    let cancel = run_control(None, "cancel", &destination, &[]);
    let result = super::workflow_scheduling::assert_result(
        run.wait_with_output().unwrap(),
        &destination,
        1,
        "failed",
    );
    assert_eq!(
        result["finalization"]["cancellation"]["reason"],
        "termination_request"
    );
    let record = run_record(&destination);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "failed", "{record}");
    let document = recorded_as(&cancel, "cancel", "recorded", &destination);
    let control = control_file(&destination, &document);
    assert!(control.get("payload").is_none(), "{control}");
}

/// Starts the wait tree with its `design` stage held and planned, and waits until a live
/// process holds the run at that stage: the live run and its run directory.
pub(super) fn live_run_held_at_design(bundle: &TreeBundle, name: &str) -> (LiveRun, PathBuf) {
    hold_design(bundle, name, bundle.execution_root())
}

fn hold_design(bundle: &TreeBundle, name: &str, execution: &Path) -> (LiveRun, PathBuf) {
    fs::write(execution.join("hold-design"), "").unwrap();
    decide_at(execution, "design", "planned");
    let destination = bundle.result(name);
    let live = LiveRun {
        process: isolated_command(&bundle.args(&destination))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_buffered()
            .unwrap(),
        release: execution.join("release-design"),
    };
    poll_until(
        "the live run's held step",
        || execution.join("held-design").exists() && crate::probe_run_ownership(&destination),
        |held| *held,
    );
    (live, fs::canonicalize(&destination).unwrap())
}

/// The step `id` of a published result or a `state.json` attempt's `progress`.
fn step<'a>(steps: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    steps
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == id)
        .unwrap_or_else(|| panic!("{steps}"))
}

// `withdraw` of a live run records the control and lets the running stage finish; before the
// next `workflow` step starts the attempt ends as a cancellation, so the finished stage keeps
// its outcome and outputs, the rest is `cancelled` `user_request`, and the record reads
// `exited` `withdrawn`.
#[test]
fn withdraw_ends_a_live_run_after_its_running_stage() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "live-withdrawn");

    let output = run_control(None, "cancel", &run, &WITHDRAW);
    let document = recorded(&output, "cancel", &run);
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    assert_eq!(document["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    assert_eq!(run_record(&run)["state"], "running");
    refused(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        "withdraw_pending",
    );
    assert_eq!(control_count(&run), 1);

    fs::write(&live.release, "").unwrap();
    let status = poll_until(
        "the withdrawn run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert!(status.is_some());
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 1, "{record}");
    assert_eq!(attempt_count(&run), 1);

    // Publication validated the result before writing it.
    let result = read_json(&run.join("attempts/000001/result/result.json"));
    assert_eq!(result["outcome"], "cancelled", "{result}");
    assert_eq!(result["cancellation"]["reason"], "user_request", "{result}");
    assert!(result.get("finalization").is_none(), "{result}");
    assert_eq!(step(&result["steps"], "design")["state"], "succeeded");
    for id in ["review", "fix", "merge"] {
        let step = step(&result["steps"], id);
        assert_eq!(step["state"], "cancelled", "{result}");
        assert_eq!(step["detail"]["code"], "user_request", "{result}");
    }
    assert!(!run.join("children/review").exists());
    let state = read_json(&run.join("state.json"));
    let names = step(&state["attempts"][0]["progress"]["steps"], "design")["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|output| output["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    for name in ["outcome", "questions", "pullRequest"] {
        assert!(names.iter().any(|kept| kept == name), "{state}");
    }
    // The archived attempt reads back as the cancellation it is.
    let shown = json(&run_control(None, "show", &run, &[]));
    assert_eq!(shown["attempts"][0]["state"], "cancelled", "{shown}");
    refused(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        "run_exited",
    );

    // The withdrawal is honored once: a retry of the withdrawn run runs the stage it cancelled.
    decide(&bundle, "review", "approve");
    let retried = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "retry".to_owned(),
        run.to_str().unwrap().to_owned(),
        "--all".to_owned(),
        "--execution-root".to_owned(),
        bundle.execution_root().to_str().unwrap().to_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    let terminal = completed(&retried);
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
}

// A `withdraw` that finds the run held by a command that has not begun its attempt yet (a
// `retry` preparing one, which the test holder stands for) reads as
// pending only what that attempt would honor: the withdrawal the earlier attempt honored does
// not refuse it, so it is `recorded`, and a second one before it is honored is
// `withdraw_pending`. The attempt the retry then begins honors it before its stage starts, and
// spends it: one more retry is not withdrawn.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_while_a_command_prepares_an_attempt_reads_only_what_it_honors() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "preparing-withdrawn");
    recorded(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        &run,
    );
    fs::write(&live.release, "").unwrap();
    let status = poll_until(
        "the withdrawn run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert!(status.is_some());
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");

    let held = crate::HeldRuns::hold(&[&run]);
    let document = recorded(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        &run,
    );
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    assert_eq!(control_count(&run), 2);
    refused(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        "withdraw_pending",
    );
    assert_eq!(control_count(&run), 2);
    drop(held);

    let retry = || {
        isolated_command(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "retry".to_owned(),
            run.to_str().unwrap().to_owned(),
            "--all".to_owned(),
            "--execution-root".to_owned(),
            bundle.execution_root().to_str().unwrap().to_owned(),
            "--json".to_owned(),
        ])
        .candidate_output()
        .unwrap()
    };
    let withdrawn = retry();
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record} {withdrawn:?}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(attempt_count(&run), 2);
    assert!(!run.join("children/review").exists());

    decide(&bundle, "review", "approve");
    let terminal = completed(&retry());
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 3, "{record}");
    assert_eq!(control_count(&run), 2);
}

// A withdrawal recorded for a command that held the run and ended without beginning an attempt
// (an evaluation of a held wait, which the test holder stands for) stays
// pending on the waiting run, and does not refuse the next `withdraw`: that one ends the run
// `withdrawn` at its wait with the outcome's write. The runner relies on this to finish a
// withdrawal it reported `recorded`.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_ends_a_waiting_run_whose_recorded_withdrawal_no_attempt_honored() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let run = tree.waiting(&stub, "AUTO-1");
    let wait = read_json(&run.join("wait.json"));
    let withdraw = || {
        tree.run(
            &stub,
            &[
                "cancel",
                run.to_str().unwrap(),
                "--control",
                "withdraw",
                "--json",
            ],
        )
    };

    let held = crate::HeldRuns::hold(&[&run]);
    let pending = recorded(&withdraw(), "cancel", &run);
    assert_eq!(pending["control"]["wait"], serde_json::Value::Null);
    drop(held);
    assert_eq!(run_record(&run)["state"], "waiting");
    assert_eq!(control_count(&run), 1);

    let ended = recorded_as(&withdraw(), "cancel", "withdrawn", &run);
    assert_eq!(ended["control"]["wait"], wait_id(&wait));
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert!(!run.join("wait.json").exists());
    assert_eq!(control_count(&run), 2);
    let outcomes = super::workflow_mirror::mirror_writes(&run)
        .into_iter()
        .filter(|(name, _)| name.ends_with("-outcome.json"))
        .count();
    assert_eq!(outcomes, 1);
}

// A live run a withdrawal reaches while the stage that ends its attempt in a wait runs is not left
// waiting: the attempt ends `withdrawn` with no wait record and no `onWait`, the stage keeps its
// outputs, and `onOutcome.withdrawn` fires once.
#[test]
fn withdraw_ends_a_live_run_whose_running_stage_ends_in_a_wait() {
    withdraw_ends_a_live_run_at_its_running_stage(WAIT_TREE_ROOT, "blocked", "waiting");
}

// A live run a withdrawal reaches while its last stage runs ends `withdrawn`, not with the exit the
// stage's outcome leads to, and fires `onOutcome.withdrawn` once in place of that exit's.
#[test]
fn withdraw_ends_a_live_run_whose_running_stage_is_its_last() {
    let (design, _) = WAIT_TREE_ROOT.split_once("  review:\n").unwrap();
    let root = design.replacen("      planned: review\n", "      planned: exit.landed\n", 1);
    withdraw_ends_a_live_run_at_its_running_stage(&root, "planned", "succeeded");
}

/// Publishes the wait tree with `root` under the engineering mirror, withdraws a run whose
/// `design` stage is held, lets the stage decide `verdict`, which ends the attempt with the
/// published `result` outcome, and checks the run ends `withdrawn` there.
fn withdraw_ends_a_live_run_at_its_running_stage(root: &str, verdict: &str, result: &str) {
    let tree = EngineeringWaitTree::publish_root(root);
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", verdict);
    let run = withdrawn_live(&tree, &stub);

    fs::write(&live.release, "").unwrap();
    let published = ended_withdrawn_once(&tree, &stub, &mut live, &run, 0);
    assert_eq!(published["outcome"], result, "{published}");
    assert_eq!(step(&published["steps"], "design")["state"], "succeeded");
    let state = read_json(&run.join("state.json"));
    let names = step(&state["attempts"][0]["progress"]["steps"], "design")["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|output| output["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    for name in ["outcome", "questions", "pullRequest"] {
        assert!(names.iter().any(|kept| kept == name), "{state}");
    }
}

// A live run whose root has no `workflow` step, withdrawn while its command step runs, ends
// `withdrawn` where the attempt settles, not with the outcome the step chose, and fires
// `onOutcome.withdrawn` once in place of that one's.
#[test]
fn withdraw_ends_a_live_run_whose_root_has_no_workflow_step() {
    let tree = EngineeringWaitTree::publish_root(COMMAND_TREE_ROOT);
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", "landed");
    let run = withdrawn_live(&tree, &stub);

    fs::write(&live.release, "").unwrap();
    let published = ended_withdrawn_once(&tree, &stub, &mut live, &run, 0);
    assert_eq!(published["outcome"], "succeeded", "{published}");
    assert_eq!(step(&published["steps"], "decide")["state"], "succeeded");
}

// A withdrawal recorded after the attempt ended in a wait, while its `onWait` write is in
// flight, still ends the run `withdrawn` as the attempt writes its final record: the wait
// record is removed, the `onWait` write stays and `onOutcome.withdrawn` follows it once. The
// settlement that honored it spent it: a retry of the withdrawn run is not withdrawn again.
#[test]
fn withdraw_ends_a_live_run_withdrawn_while_its_attempt_finishes() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", "blocked");
    stub.hold_mutation("Waiting for");
    fs::write(&live.release, "").unwrap();
    poll_until(
        "the held onWait write",
        || stub.holding_mutation(),
        |held| *held,
    );
    let run = withdrawn_live(&tree, &stub);
    assert!(live.process.try_wait().unwrap().is_none());
    assert_eq!(run_record(&run)["state"], "running");

    stub.release_mutation();
    let published = ended_withdrawn_once(&tree, &stub, &mut live, &run, 1);
    assert_eq!(published["outcome"], "waiting", "{published}");

    let terminal = retried(&tree, &stub, &run);
    assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(control_count(&run), 1);
}

// A withdrawal recorded while a canceled attempt finishes, after it settled and before it
// ends the run, is answered `recorded` and spent by that ending: the run still ends
// `canceled`, `cancel` exits 0, and a retry of the run is not withdrawn by it.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdrawal_recorded_while_a_canceled_attempt_finishes_is_spent() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let gate = tree.files.path().join("settled-gate");
    let mut live = tree.held_with(
        &stub,
        "AUTO-1",
        "blocked",
        Some(("USEFUL_TEST_SETTLED_GATE", &gate)),
    );
    let settled = gate.with_extension("settled");
    let (cancel, run) = std::thread::scope(|scope| {
        let cancel = scope.spawn(|| tree.run(&stub, &["cancel", "AUTO-1", "--json"]));
        poll_until(
            "the canceled attempt's settlement",
            || settled.exists() || cancel.is_finished(),
            |ended| *ended,
        );
        assert!(settled.exists(), "{:?}", cancel.join());
        let run = withdrawn_live(&tree, &stub);
        assert_eq!(run_record(&run)["state"], "running");
        fs::write(&gate, "").unwrap();
        (cancel.join().unwrap(), run)
    });

    let document = recorded_as(&cancel, "cancel", "canceled", &run);
    assert_eq!(document["control"]["event"], "control.cancel");
    let status = poll_until(
        "the canceled run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert!(status.is_some());
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");
    assert_eq!(record["attempts"], 1, "{record}");
    assert_eq!(control_count(&run), 2);

    fs::remove_file(tree.bundle.execution_root().join("hold-design")).unwrap();
    let terminal = retried(&tree, &stub, &run);
    assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_ne!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(control_count(&run), 2);
}

// A `withdraw` that arrives after a live process's last read of the withdrawals, while it ends its
// attempt in a wait, waits on the run's controls lock until the process released the run, appending
// nothing on that process's account, and then ends the run as the waiting run it finds: one control
// naming the wait.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_waits_for_a_process_releasing_the_run_after_its_last_read() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let gate = tree.files.path().join("release-gate");
    let mut live = tree.held_with(
        &stub,
        "AUTO-1",
        "blocked",
        Some(("USEFUL_TEST_RELEASE_GATE", &gate)),
    );
    fs::write(&live.release, "").unwrap();
    poll_until(
        "the attempt's release",
        || gate.with_extension("releasing").exists(),
        |releasing| *releasing,
    );
    let run = tree.only_run();
    let wait = read_json(&run.join("wait.json"));

    // The withdraw's own seam is open: it marks the point where it takes the controls lock.
    let inspected = tree.files.path().join("withdraw-lock-gate");
    fs::write(&inspected, "").unwrap();
    let mut withdraw = withdraw_at_lock_gate(&tree, &stub, &inspected, true);
    poll_until(
        "the withdraw's inspection",
        || {
            inspected.with_extension("inspected").exists()
                || withdraw.process.try_wait().unwrap().is_some()
        },
        |reached| *reached,
    );
    crate::sleep(std::time::Duration::from_millis(500));
    assert!(
        withdraw.process.try_wait().unwrap().is_none(),
        "the withdraw did not wait for the release: {:?}",
        withdraw.output()
    );
    assert_eq!(control_count(&run), 0);
    assert_eq!(run_record(&run)["state"], "running");

    fs::write(&gate, "").unwrap();
    let output = withdraw.output();
    let document = recorded_as(&output, "cancel", "withdrawn", &run);
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], wait_id(&wait));
    control_file(&run, &document);
    let published = ended_withdrawn_once(&tree, &stub, &mut live, &run, 1);
    assert_eq!(published["outcome"], "waiting", "{published}");
}

// A withdrawal recorded after a live attempt settled and before its first read of the
// withdrawals ends the run `withdrawn` at that read, and the attempt spends it as it ends
// the run: a retry is not withdrawn again.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdrawal_honored_at_the_first_read_is_spent() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let gate = tree.files.path().join("settled-gate");
    let mut live = tree.held_with(
        &stub,
        "AUTO-1",
        "blocked",
        Some(("USEFUL_TEST_SETTLED_GATE", &gate)),
    );
    fs::write(&live.release, "").unwrap();
    poll_until(
        "the attempt's settlement",
        || gate.with_extension("settled").exists(),
        |settled| *settled,
    );
    let run = withdrawn_live(&tree, &stub);
    fs::write(&gate, "").unwrap();
    let published = ended_withdrawn_once(&tree, &stub, &mut live, &run, 0);
    assert_eq!(published["outcome"], "waiting", "{published}");

    let terminal = retried(&tree, &stub, &run);
    assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(control_count(&run), 1);
}

// A live process that releases the run `waiting` before `withdraw` finds it held leaves
// `withdraw` to end the run as it ends a waiting run: one `control.withdraw` naming the wait,
// the run `exited` `withdrawn` with no wait record, and `onOutcome.withdrawn` after the `onWait`
// once. That control is honored once: a retry of the withdrawn run is not withdrawn at its first
// boundary.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn withdraw_ends_a_live_run_its_process_releases_waiting() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", "blocked");
    let mut wait = None;
    let (output, run) = withdrawn_across_release(&tree, &stub, &mut live, true, |run| {
        assert_eq!(run_record(run)["state"], "waiting");
        wait = Some(read_json(&run.join("wait.json")));
    });

    let document = recorded_as(&output, "cancel", "withdrawn", &run);
    assert_eq!(document["control"]["event"], "control.withdraw");
    assert_eq!(document["control"]["wait"], wait_id(&wait.unwrap()));
    assert_eq!(document["control"]["path"], "controls/0001-withdraw.json");
    assert_eq!(document["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    let published = ended_withdrawn_once(&tree, &stub, &mut live, &run, 1);
    assert_eq!(published["outcome"], "waiting", "{published}");

    let terminal = retried(&tree, &stub, &run);
    assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(control_count(&run), 1);
}

// A live process that releases the run `exited` with the outcome its attempt reached before
// `withdraw` finds it held leaves `withdraw` to answer as it does for an exited run:
// `run_exited`, with no control appended and the record and the mirror's writes unchanged, so
// the next retry of that `failed` run is not withdrawn.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn withdraw_of_a_live_run_its_process_releases_exited_is_run_exited() {
    let tree = EngineeringWaitTree::publish_root(COMMAND_TREE_ROOT);
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", "landed");
    // Without its verdict the held step fails once released, and the run exits `failed`.
    fs::remove_file(tree.bundle.execution_root().join("verdict-design")).unwrap();
    let mut released = None;
    let (output, run) = withdrawn_across_release(&tree, &stub, &mut live, true, |run| {
        let record = run_record(run);
        assert_eq!(record["state"], "exited", "{record}");
        assert_eq!(record["outcome"], "failed", "{record}");
        released = Some((record, super::workflow_mirror::mirror_writes(run)));
    });

    refused(&output, "cancel", "run_exited");
    assert_eq!(control_count(&run), 0);
    let (record, writes) = released.unwrap();
    assert_eq!(run_record(&run), record);
    assert_eq!(super::workflow_mirror::mirror_writes(&run), writes);

    decide(&tree.bundle, "design", "landed");
    let terminal = retried(&tree, &stub, &run);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(control_count(&run), 0);
}

// A mirrored live run its process releases `waiting` before a `withdraw` without
// `LINEAR_API_KEY` finds it held is refused `mirror_credentials_unavailable` as a waiting
// run is, with no control appended; the same command again appends none, and with the key
// it ends the run `withdrawn` on one control.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_refused_credentials_across_release_appends_nothing() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let mut live = tree.held(&stub, "AUTO-1", "blocked");
    let (output, run) = withdrawn_across_release(&tree, &stub, &mut live, false, |run| {
        assert_eq!(run_record(run)["state"], "waiting");
    });

    refused(&output, "cancel", "mirror_credentials_unavailable");
    assert_eq!(control_count(&run), 0);
    let mut command = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "cancel".to_owned(),
        "AUTO-1".to_owned(),
        "--control".to_owned(),
        "withdraw".to_owned(),
        "--json".to_owned(),
    ]);
    command.env("USEFUL_HOME", tree.home.path());
    let output = stub
        .point(&mut command)
        .env("USER", OPERATOR)
        .env_remove("LINEAR_API_KEY")
        .candidate_output()
        .unwrap();
    refused(&output, "cancel", "mirror_credentials_unavailable");
    assert_eq!(control_count(&run), 0);
    assert_eq!(run_record(&run)["state"], "waiting");

    recorded_as(
        &tree.run(
            &stub,
            &["cancel", "AUTO-1", "--control", "withdraw", "--json"],
        ),
        "cancel",
        "withdrawn",
        &run,
    );
    ended_withdrawn_once(&tree, &stub, &mut live, &run, 1);
}

// `withdraw` of a waiting run refused `run_locked`, because a process took the run between the
// inspection and the run lock, or `wait_changed`, because the run's wait changed there, appends
// nothing.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_refused_at_the_run_lock_appends_nothing() {
    let bundle = wait_tree();
    let (run, _) = waiting_run(&bundle, "locked", "blocked");
    let mut held = None;
    let output = withdrawn_at_the_lock(&bundle, &run, || {
        held = Some(crate::HeldRuns::hold(&[&run]));
    });
    refused(&output, "cancel", "run_locked");
    assert_eq!(control_count(&run), 0);
    drop(held);
    assert_eq!(run_record(&run)["state"], "waiting");

    let (run, terminal) = waiting_run(&bundle, "changed", "blocked");
    let mut before = 0;
    let output = withdrawn_at_the_lock(&bundle, &run, || {
        answer_the_one_question(&run);
        let resumed = completed(&resume(&run));
        assert_ne!(
            resumed["wait"]["since"], terminal["wait"]["since"],
            "{resumed}"
        );
        before = control_count(&run);
    });
    refused(&output, "cancel", "wait_changed");
    assert_eq!(control_count(&run), before);
    assert_eq!(before, 1);
    assert_eq!(run_record(&run)["state"], "waiting");
}

/// `useful workflow run cancel RUN --control withdraw` of the waiting run `run`, held between its inspection and
/// the run lock (`USEFUL_TEST_RUN_LOCK_GATE`) while `between` acts on the run: its output.
fn withdrawn_at_the_lock(bundle: &TreeBundle, run: &Path, between: impl FnOnce()) -> Output {
    let gate = bundle.result("withdraw-lock-gate");
    fs::create_dir_all(gate.parent().unwrap()).unwrap();
    let _ = fs::remove_file(&gate);
    let _ = fs::remove_file(gate.with_extension("inspected"));
    let withdraw = control_command(None, "cancel", run, &WITHDRAW)
        .env("USEFUL_TEST_RUN_LOCK_GATE", &gate)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
    poll_until(
        "the withdraw's inspection",
        || gate.with_extension("inspected").exists(),
        |inspected| *inspected,
    );
    between();
    fs::write(&gate, "").unwrap();
    withdraw.wait_with_output().unwrap()
}

/// `useful workflow run retry --all` of `run` in the tree's execution root, as `OPERATOR` pointed at
/// `stub`: its terminal document.
fn retried(tree: &EngineeringWaitTree, stub: &LinearStub, run: &Path) -> serde_json::Value {
    let execution_root = tree.bundle.execution_root();
    completed(&tree.run(
        stub,
        &[
            "retry",
            run.to_str().unwrap(),
            "--all",
            "--execution-root",
            execution_root.to_str().unwrap(),
            "--json",
        ],
    ))
}

/// `useful workflow run cancel AUTO-1 --control withdraw` of the run `live` holds, held after its inspection
/// (`USEFUL_TEST_RUN_LOCK_GATE`) while `live`'s held step is released and its process exits, with
/// `LINEAR_API_KEY` set when `key` is; calls `released` with the run directory before opening
/// the gate. The command's output and the run directory.
fn withdrawn_across_release(
    tree: &EngineeringWaitTree,
    stub: &LinearStub,
    live: &mut LiveRun,
    key: bool,
    released: impl FnOnce(&Path),
) -> (Output, PathBuf) {
    let gate = tree.files.path().join("withdraw-lock-gate");
    let mut withdraw = withdraw_at_lock_gate(tree, stub, &gate, key);
    let inspected = gate.with_extension("inspected");
    poll_until(
        "the withdraw's inspection",
        || inspected.exists() || withdraw.process.try_wait().unwrap().is_some(),
        |held| *held,
    );
    assert!(
        inspected.exists(),
        "the withdraw ended before its seam: {:?}",
        withdraw.output()
    );

    fs::write(&live.release, "").unwrap();
    let status = poll_until(
        "the live run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert!(status.is_some());
    let run = tree.only_run();
    released(&run);

    fs::write(&gate, "").unwrap();
    (withdraw.output(), run)
}

/// `useful workflow run cancel AUTO-1 --control withdraw` spawned under the tree's home as `OPERATOR` pointed at
/// `stub`, with `LINEAR_API_KEY` set when `key` is, held after its inspection until `gate`
/// exists (`USEFUL_TEST_RUN_LOCK_GATE`); dropping it opens the gate.
fn withdraw_at_lock_gate(
    tree: &EngineeringWaitTree,
    stub: &LinearStub,
    gate: &Path,
    key: bool,
) -> LiveRun {
    let mut command = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "cancel".to_owned(),
        "AUTO-1".to_owned(),
        "--control".to_owned(),
        "withdraw".to_owned(),
        "--json".to_owned(),
    ]);
    command
        .env("USEFUL_HOME", tree.home.path())
        .env("USEFUL_TEST_RUN_LOCK_GATE", gate)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    stub.point(&mut command).env("USER", OPERATOR);
    if !key {
        command.env_remove("LINEAR_API_KEY");
    }
    LiveRun {
        process: command.spawn_buffered().unwrap(),
        release: gate.to_owned(),
    }
}

/// `useful workflow run cancel AUTO-1 --control withdraw` of the run a live process holds, once
/// it answers `recorded`: the run directory.
fn withdrawn_live(tree: &EngineeringWaitTree, stub: &LinearStub) -> PathBuf {
    let output = crate::poll_candidate(
        "the live run's withdraw",
        || {
            tree.command(
                stub,
                &["cancel", "AUTO-1", "--control", "withdraw", "--json"],
            )
        },
        |output| output.status.code() == Some(0),
    );
    let document = json(&output);
    assert_eq!(document["outcome"], "recorded", "{document}");
    PathBuf::from(document["runDirectory"].as_str().unwrap())
}

/// Waits for the live run's process to exit and checks the run ended `withdrawn` on its one
/// attempt with its one withdrawal honored: no wait record, `waits` `onWait` writes and one
/// `onOutcome.withdrawn` write after them, and a later `cancel` refused `run_exited`. The
/// attempt's published result, the one it reached.
fn ended_withdrawn_once(
    tree: &EngineeringWaitTree,
    stub: &LinearStub,
    live: &mut LiveRun,
    run: &Path,
    waits: usize,
) -> serde_json::Value {
    let status = poll_until(
        "the withdrawn run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert!(status.is_some());
    let record = run_record(run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 1, "{record}");
    assert!(!run.join("wait.json").exists());
    assert_eq!(control_count(run), 1);

    let writes = super::workflow_mirror::mirror_writes(run);
    let kinds = writes
        .iter()
        .filter_map(|(name, _)| {
            ["-wait.json", "-outcome.json"]
                .into_iter()
                .find(|kind| name.ends_with(kind))
        })
        .collect::<Vec<_>>();
    let mut expected = vec!["-wait.json"; waits];
    expected.push("-outcome.json");
    assert_eq!(kinds, expected, "{writes:?}");
    let (_, outcome) = writes
        .iter()
        .find(|(name, _)| name.ends_with("-outcome.json"))
        .unwrap();
    assert_eq!(
        outcome["action"],
        serde_json::json!({"kind": "state", "state": "Backlog", "binding": "backlog"}),
        "{writes:?}"
    );
    refused(
        &tree.run(stub, &["cancel", run.to_str().unwrap(), "--json"]),
        "cancel",
        "run_exited",
    );
    read_json(&run.join("attempts/000001/result/result.json"))
}

// A withdrawal the live process never honored ends the run when the abandoned attempt
// is resumed, without another attempt.
#[test]
fn resume_ends_an_abandoned_run_whose_withdrawal_is_pending() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "abandoned-withdrawn");
    recorded(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        &run,
    );
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    fs::write(&live.release, "").unwrap();

    // Until the orphaned step process ends, the attempt's ownership is unproven.
    let output = crate::poll_candidate(
        "the abandoned run's resume",
        || super::workflow_continue::resume_command(&run),
        |output| output.status.code() == Some(0),
    );
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "withdrawn", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 1, "{record}");
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(control_count(&run), 1);
}

#[test]
fn a_refused_continuation_of_an_abandoned_run_writes_nothing() {
    let bundle = wait_tree_for_repair();
    let controls = bundle.fixture_dir();
    decide_at(&controls, "review", "approve");
    let (mut live, run) = hold_design(&bundle, "abandoned-invalid-selection", &controls);
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    fs::remove_file(controls.join("hold-design")).unwrap();
    fs::write(&live.release, "").unwrap();
    let before = records(&run);

    let output = run_control(None, "retry", &run, &["--from", "missing"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let rejection = json(&output);
    assert!(workflow_run_schema().is_valid(&rejection), "{rejection}");
    assert_eq!(rejection["outcome"], "rejected", "{rejection}");
    assert_eq!(
        rejection["diagnostics"][0]["code"], "continuation_definition_invalid",
        "{rejection}"
    );
    assert_eq!(
        rejection["diagnostics"][0]["location"],
        serde_json::json!({"kind": "from_step", "id": "missing"})
    );
    assert_eq!(records(&run), before);
    assert_eq!(attempt_count(&run), 1);
    assert!(run.join("attempts/000001").is_dir());
    let shown = status_document(&run);
    assert_eq!(shown["attempts"][0]["number"], 1, "{shown}");
    assert_eq!(shown["attempts"][0]["state"], "running", "{shown}");

    let output = resume(&run);
    let terminal = completed(&output);
    assert_eq!(terminal["attemptNumber"], 2, "{terminal}");
    let status = status_document(&run);
    let predecessor = &status["state"]["attempts"][0];
    let successor = &status["state"]["attempts"][1];
    assert_eq!(predecessor["state"], "interrupted", "{status}");
    assert_eq!(
        predecessor["settlementSnapshot"]["settledBy"], "abandonment_recovery",
        "{status}"
    );
    assert_eq!(successor["continuation"]["reason"], "resume", "{status}");
    assert_eq!(
        successor["continuation"]["fromSteps"],
        serde_json::json!(["design"]),
        "{status}"
    );
}

#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_continuation_refused_at_the_lock_keeps_the_withdrawal_pending() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "abandoned-locked-withdrawal");
    recorded(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        &run,
    );
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    fs::write(&live.release, "").unwrap();

    let holder = crate::HeldRuns::hold(&[&run]);
    let before = run_files(&run);
    for (leaf, args) in [
        ("retry", &["--from", "design"][..]),
        ("retry", &["--from", "missing"][..]),
        ("retry", &["--all"][..]),
        ("resume", &[][..]),
    ] {
        let output = run_control(None, leaf, &run, args);
        assert_eq!(output.status.code(), Some(1), "{leaf} {args:?}: {output:?}");
        let rejection = json(&output);
        assert_eq!(
            rejection["diagnostics"][0]["code"], "run_locked",
            "{rejection}"
        );
        assert!(run_files(&run) == before, "{leaf} {args:?} changed the run");
    }
    assert_eq!(control_count(&run), 1);
    let status = status_document(&run);
    assert_eq!(status["attempts"][0]["state"], "running", "{status}");
    drop(holder);

    let output = crate::poll_candidate(
        "the abandoned run's resume after the hold",
        || control_command(None, "resume", &run, &[]),
        |output| output.status.success(),
    );
    ended_withdrawn_unattempted(&output, "resume", &run);
}

// A withdrawal the live process never honored ends the run when the abandoned attempt is
// retried, as resume ends it: no second attempt starts, and the withdrawal is spent, so a
// later retry is not withdrawn by it.
#[test]
fn retry_ends_an_abandoned_run_whose_withdrawal_is_pending() {
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "abandoned-retried");
    recorded(
        &run_control(None, "cancel", &run, &WITHDRAW),
        "cancel",
        &run,
    );
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    fs::write(&live.release, "").unwrap();
    let execution_root = bundle.execution_root();
    let retry = [
        "--all",
        "--execution-root",
        execution_root.to_str().unwrap(),
    ];

    // Until the orphaned step process ends, the attempt's ownership is unproven.
    let output = crate::poll_candidate(
        "the abandoned run's retry",
        || control_command(None, "retry", &run, &retry),
        |output| output.status.code() == Some(0),
    );
    ended_withdrawn_unattempted(&output, "retry", &run);

    decide(&bundle, "review", "approve");
    let terminal = completed(&run_control(None, "retry", &run, &retry));
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert_eq!(control_count(&run), 1);
}

// A withdrawal that finds an abandoned run held by a `retry --all`, or a `retry --from`, that
// has not begun its attempt is answered `recorded`, and that command then ends the run
// `withdrawn` instead of beginning an attempt, so no stage starts after the withdrawal was
// answered.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_withdraw_before_a_continuation_begins_ends_the_abandoned_run() {
    for (name, all) in [("retry-all", true), ("retry-from", false)] {
        let bundle = wait_tree();
        let (mut live, run) = live_run_held_at_design(&bundle, name);
        live.process.kill().unwrap();
        live.process.wait().unwrap();
        fs::write(&live.release, "").unwrap();
        let clean_root = tempfile::tempdir().unwrap();
        let execution_root = clean_root.path().to_str().unwrap();
        let args = if all {
            vec!["--all", "--execution-root", execution_root]
        } else {
            vec!["--from", "design", "--execution-root", execution_root]
        };

        let gate = bundle.result(&format!("{name}-begin-gate"));
        let mut command = held_at_begin_gate(&run, "retry", &args, &gate);
        recorded(
            &run_control(None, "cancel", &run, &WITHDRAW),
            "cancel",
            &run,
        );
        fs::write(&gate, "").unwrap();
        ended_withdrawn_unattempted(&command.output(), "retry", &run);
    }
}

/// `leaf` of the abandoned `run` with `args`, spawned with the begin gate `gate`
/// (`USEFUL_TEST_BEGIN_GATE`) and held there; a command that ends before it, refused while the
/// abandoned attempt's orphaned step process still runs, is spawned again.
fn held_at_begin_gate(run: &Path, leaf: &str, args: &[&str], gate: &Path) -> LiveRun {
    fs::create_dir_all(gate.parent().unwrap()).unwrap();
    let marker = gate.with_extension("beginning");
    let process = poll_until(
        &format!("the {leaf}'s begin gate"),
        || {
            let mut process = control_command(None, leaf, run, args)
                .env("USEFUL_TEST_BEGIN_GATE", gate)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_buffered()
                .unwrap();
            poll_until(
                &format!("the {leaf}'s seam or exit"),
                || marker.exists() || process.try_wait().unwrap().is_some(),
                |reached| *reached,
            );
            assert!(
                marker.exists() || attempt_count(run) == 1,
                "the {leaf} began an attempt without its seam: {:?}",
                process.wait_with_output()
            );
            marker.exists().then_some(process)
        },
        Option::is_some,
    );
    LiveRun {
        process: process.unwrap(),
        release: gate.to_owned(),
    }
}

/// Checks that `output`, of `leaf` over the abandoned `run`, exited 0 with outcome `withdrawn`
/// and ended the run `exited` `withdrawn` on its one attempt and one control, with no attempt
/// directory or child run beyond the first attempt's.
fn ended_withdrawn_unattempted(output: &Output, leaf: &str, run: &Path) {
    let terminal = completed(output);
    assert_eq!(
        terminal["command"],
        format!("useful workflow run {leaf}"),
        "{terminal}"
    );
    assert_eq!(terminal["outcome"], "withdrawn", "{terminal}");
    let record = run_record(run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 1, "{record}");
    assert_eq!(attempt_count(run), 1);
    assert_eq!(control_count(run), 1);
    assert!(!run.join("children/review").exists());
    let shown = json(&run_control(None, "show", run, &[]));
    assert_eq!(shown["attempts"][0]["state"], "interrupted", "{shown}");
}

// `cancel` of a `running` run whose process is gone settles the abandoned attempt and marks
// the record `exited` `canceled` without an attempt.
#[test]
fn cancel_ends_an_abandoned_run() {
    ends_an_abandoned_run(&[], "cancel", "canceled");
}

// `cancel --control withdraw` of a `running` run whose process is gone settles the
// abandoned attempt and marks the record `exited` `withdrawn` without an attempt.
#[test]
fn a_withdrawal_ends_an_abandoned_run() {
    ends_an_abandoned_run(&WITHDRAW, "withdraw", "withdrawn");
}

/// Runs the wait tree until its `design` step holds, kills the `useful` process, and ends the
/// abandoned run with `cancel` and `args`, which records `control.<event>` and exits the run
/// `outcome`.
fn ends_an_abandoned_run(args: &[&str], event: &str, outcome: &str) {
    let leaf = "cancel";
    let bundle = wait_tree();
    let (mut live, run) = live_run_held_at_design(&bundle, "abandoned");
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    assert_eq!(run_record(&run)["state"], "running");
    fs::write(&live.release, "").unwrap();

    // The orphaned step process ends first; until it does, the attempt's ownership is
    // unproven and the command fails without recording anything.
    let output = crate::poll_candidate(
        &format!("the abandoned run's {leaf}"),
        || control_command(None, leaf, &run, args),
        |output| output.status.code() == Some(0),
    );
    let document = recorded_as(&output, leaf, outcome, &run);
    assert_eq!(document["control"]["event"], format!("control.{event}"));
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    assert_eq!(
        document["control"]["path"],
        format!("controls/0001-{event}.json")
    );
    assert_eq!(document["wait"], serde_json::Value::Null);
    control_file(&run, &document);
    assert_eq!(control_count(&run), 1);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], outcome, "{record}");
    assert_eq!(record["attempts"], 1, "{record}");
    assert_eq!(attempt_count(&run), 1);
    let shown = json(&run_control(None, "show", &run, &[]));
    assert_eq!(shown["attempts"][0]["state"], "interrupted", "{shown}");
    refused(&run_control(None, leaf, &run, &[]), leaf, "run_exited");
}

/// The first line of the wait tree's root as a definition publishes it, naming the tree.
const WAIT_TREE_HEADER: &str = "schemaVersion: 1\nname: waits\n";

/// The wait tree's header naming its `ticket` input as its `subject`.
const SUBJECT_HEADER: &str =
    "schemaVersion: 1\nname: waits\nsubject: ticket\ninputs:\n  ticket:\n    kind: text\n";

/// The wait tree root's `design` edge for `failed`, and the limited edge that replaces it.
const DESIGN_REPAIR_EDGE: &str = "      failed:\n        wait: repair\n        then: design\n";
const DESIGN_LIMITED_EDGE: &str =
    "      failed:\n        then: design\n        limit: 2\n        else: exit.failed\n";

/// The wait tree's root, its first line replaced by `header`.
fn wait_tree_root(header: &str) -> String {
    WAIT_TREE_ROOT.replacen("schemaVersion: 1\n", header, 1)
}

/// The fan-out tree root's `build` lines that map its parts over `forEach`.
const FAN_OUT_FOR_EACH: &str = "    forEach: outputs.design.parts\n";
const FAN_OUT_PART_INPUT: &str = "      part:\n        ref: item.name\n";

/// The fan-out tree's `root` named as a definition publishes it.
fn fan_out_root(root: &str) -> String {
    root.replacen("schemaVersion: 1\n", "schemaVersion: 1\nname: fanout\n", 1)
}

/// The wait tree published as a definition under a fresh `useful` home, with its execution
/// root.
pub(super) struct PublishedWaitTree {
    pub(super) home: Home,
    pub(super) bundle: TreeBundle,
    pub(super) definition: String,
}

impl PublishedWaitTree {
    pub(super) fn new() -> Self {
        Self::publish(wait_tree())
    }

    /// The wait tree whose `design` asks `questions` as JSON, published as `new` does.
    pub(super) fn with_json_questions(questions: &serde_json::Value) -> Self {
        Self::publish(wait_tree_with_json_questions(questions))
    }

    /// The wait tree whose root names its `ticket` input as its `subject`, published as `new`
    /// does.
    pub(super) fn with_subject() -> Self {
        Self::publish_root(wait_tree(), &wait_tree_root(SUBJECT_HEADER))
    }

    /// The subject's wait tree whose `design` continues at `design` over a limited `failed`
    /// edge instead of waiting for a repair, published as `new` does.
    pub(super) fn with_subject_retrying_design() -> Self {
        let root = wait_tree_root(SUBJECT_HEADER);
        assert!(root.contains(DESIGN_REPAIR_EDGE), "{root}");
        Self::publish_root(
            wait_tree(),
            &root.replacen(DESIGN_REPAIR_EDGE, DESIGN_LIMITED_EDGE, 1),
        )
    }

    /// The fan-out tree, which names no `subject`, published as `new` does.
    pub(super) fn fan_out() -> Self {
        Self::publish_root(fan_out_tree(), &fan_out_root(FAN_OUT_TREE_ROOT))
    }

    fn publish(bundle: TreeBundle) -> Self {
        Self::publish_root(bundle, &wait_tree_root(WAIT_TREE_HEADER))
    }

    /// Publishes `bundle` with `root` as its `workflow.yaml`.
    fn publish_root(bundle: TreeBundle, root: &str) -> Self {
        bundle.write_source("workflow.yaml", root);
        let home = Home::new();
        let report = home.json(&["publish", bundle.source_root().to_str().unwrap()]);
        assert_eq!(report["outcome"], "published", "{report}");
        let definition = report["definition"]["id"].as_str().unwrap().to_owned();
        Self {
            home,
            bundle,
            definition,
        }
    }

    /// A run of the definition whose `design` decides `verdict`: its directory under the
    /// home, its id and its `--json` document.
    pub(super) fn run(&self, verdict: &str) -> (PathBuf, String, serde_json::Value) {
        decide(&self.bundle, "design", verdict);
        let terminal = completed(&self.create(&[]));
        let directory = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
        let id = run_record(&directory)["id"].as_str().unwrap().to_owned();
        (directory, id, terminal)
    }

    /// `useful workflow run create` of the definition with `args` as `OPERATOR`.
    pub(super) fn create(&self, args: &[&str]) -> Output {
        self.create_in(&self.definition, args)
    }

    /// `useful workflow run create` of `definition` under this home with `args` as `OPERATOR`.
    pub(super) fn create_in(&self, definition: &str, args: &[&str]) -> Output {
        self.create_command(definition, args)
            .candidate_output()
            .unwrap()
    }

    /// The command `create_in` runs, to spawn.
    pub(super) fn create_command(&self, definition: &str, args: &[&str]) -> std::process::Command {
        let mut command = isolated_command(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "create".to_owned(),
            definition.to_owned(),
            "--execution-root".to_owned(),
            self.bundle.execution_root().to_str().unwrap().to_owned(),
            "--json".to_owned(),
        ]);
        command
            .args(args)
            .env("USEFUL_HOME", self.home.path())
            .env("USER", OPERATOR);
        command
    }

    /// Publishes the tree again with `args`: a new revision of the definition, or with
    /// `--new` a second definition; the report.
    pub(super) fn republish(&self, args: &[&str]) -> serde_json::Value {
        let source = self.bundle.source_root();
        let report = self
            .home
            .json(&[&["publish", source.to_str().unwrap()], args].concat());
        assert_eq!(report["outcome"], "published", "{report}");
        report
    }

    /// A run of `definition` for `subject` whose `design` waits on an answer: its directory
    /// and id.
    pub(super) fn waiting_for(&self, definition: &str, subject: &str) -> (PathBuf, String) {
        decide(&self.bundle, "design", "blocked");
        let terminal = completed(&self.create_in(definition, &["--input-text", "ticket", subject]));
        assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
        let directory = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
        let id = run_record(&directory)["id"].as_str().unwrap().to_owned();
        (directory, id)
    }
}

// A subject that names no path addresses the run its definition's slot holds, live and then exited;
// a subject two definitions' slots hold is `subject_ambiguous` naming both runs, and one no slot
// holds is `run_not_found`.
#[test]
fn run_commands_address_a_run_by_its_subject() {
    let published = PublishedWaitTree::with_subject();
    let home = Some(&published.home);
    let (run, id) = published.waiting_for(&published.definition, "AUTO-1");

    let shown = json(&run_control(home, "show", "AUTO-1", &[]));
    assert_eq!(shown["outcome"], "shown", "{shown}");
    assert_eq!(shown["runDirectory"], run.to_str().unwrap(), "{shown}");
    assert_eq!(shown["record"]["id"], id.as_str());
    assert_eq!(shown["record"]["state"], "waiting");
    refused(
        &run_control(home, "release", "AUTO-1", &[]),
        "release",
        "run_live",
    );
    recorded_as(
        &run_control(home, "cancel", "AUTO-1", &[]),
        "cancel",
        "withdrawn",
        &run,
    );
    let shown = json(&run_control(home, "show", "AUTO-1", &[]));
    assert_eq!(shown["record"]["state"], "exited", "{shown}");
    let released = recorded(
        &run_control(home, "release", "AUTO-1", &[]),
        "release",
        &run,
    );
    assert_eq!(released["control"]["event"], "control.release");

    // A second definition published from the same tree holds its own slot for the subject.
    let canary = published.republish(&["--new"]);
    let canary = canary["definition"]["id"].as_str().unwrap().to_owned();
    let (_, canary_run) = published.waiting_for(&canary, "AUTO-1");
    let shown = show_error(
        &run_control(home, "show", "AUTO-1", &[]),
        "subject_ambiguous",
    );
    assert!(
        super::workflow_status::status_schema().is_valid(&shown),
        "{shown}"
    );
    let refusal = refused(
        &run_control(home, "release", "AUTO-1", &[]),
        "release",
        "subject_ambiguous",
    );
    for (document, message) in [
        (&shown, &shown["error"]["message"]),
        (&refusal, &refusal["diagnostics"][0]["message"]),
    ] {
        assert!(document.get("runDirectory").is_none(), "{document}");
        let message = message.as_str().unwrap();
        assert!(
            message.contains(&id) && message.contains(&canary_run),
            "{document}"
        );
    }

    let unknown = show_error(
        &super::workflow_status::signed_out(control_command(home, "show", "AUTO-9", &[])),
        "run_not_found",
    );
    assert!(unknown.get("runDirectory").is_none(), "{unknown}");
}

// A second run for a subject whose run waits is refused `subject_busy` with the
// waiting run's id, and no run directory is created.
#[test]
fn a_second_run_for_a_waiting_subject_is_busy() {
    let published = PublishedWaitTree::with_subject();
    decide(&published.bundle, "design", "blocked");
    let ticket = ["--input-text", "ticket", "AUTO-1"];
    let first = completed(&published.create(&ticket));
    assert_eq!(first["wait"]["kind"], "answer", "{first}");
    let directory = PathBuf::from(first["runDirectory"].as_str().unwrap());
    let record = run_record(&directory);
    assert_eq!(record["subject"], "AUTO-1");
    assert_eq!(record["state"], "waiting");

    let rejection = tree_rejection(&published.create(&ticket));
    assert_eq!(rejection["phase"], "definition", "{rejection}");
    let diagnostics = rejection["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{rejection}");
    assert_eq!(diagnostics[0]["code"], "subject_busy", "{rejection}");
    assert_eq!(diagnostics[0]["run"], record["id"], "{rejection}");
    assert_eq!(diagnostics[0]["definition"], published.definition.as_str());
    assert_eq!(
        fs::read_dir(directory.parent().unwrap())
            .unwrap()
            .filter(|entry| !entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.'))
            .count(),
        1
    );
}

// A control command addresses a run under the home by its id, and refuses an unknown id and a run
// without a run record.
#[test]
fn control_commands_address_a_run_by_its_id() {
    let published = PublishedWaitTree::new();
    let (run, id, terminal) = published.run("blocked");
    assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
    let home = Some(&published.home);
    let output = run_control(
        home,
        "answer",
        &id,
        &["--question", "1", "--text", "yes", "--record-only"],
    );
    let document = recorded(&output, "answer", &run);
    assert_eq!(document["run"], id.as_str());
    assert_eq!(control_file(&run, &document)["payload"]["complete"], true);

    let unknown = super::workflow_status::signed_out(control_command(
        home,
        "approve",
        "run_7zzzzzzzzzzzzzzzzzzzzzzzzz",
        &[],
    ));
    let refusal = refused(&unknown, "approve", "run_not_found");
    assert!(refusal.get("runDirectory").is_none(), "{refusal}");

    // A run admitted from a workflow file's closure has no run record.
    let closure = RunBundle::new(
        "schemaVersion: 1\nsteps:\n  complete:\n    kind: cmd\n    command:\n      argv: [\"true\"]\n",
    );
    let destination = closure.result("closure");
    let created = isolated_command(&closure.args(&destination))
        .candidate_output()
        .unwrap();
    assert!(created.status.success(), "{created:?}");
    let output = run_control(
        None,
        "answer",
        &destination,
        &["--question", "1", "--text", "x"],
    );
    refused(&output, "answer", "run_record_missing");
    assert!(!destination.join("controls").exists());
}

// A control command missing a required option, `retry` given `--from` with `--all`, and an
// option of a Cloud run given a run under the home are usage errors.
#[test]
fn control_command_usage_errors_exit_two() {
    let bundle = wait_tree();
    let (run, _) = waiting_run(&bundle, "usage", "blocked");
    let run = run.to_str().unwrap();
    for args in [
        vec!["answer", run, "--question", "1"],
        vec!["hand-back", run],
        vec!["pause", run, "--before", "review"],
        vec!["pause", run, "--reason", "x"],
        vec!["approve", run, "--execution-root", run],
        vec!["retry", run, "--all", "--from", "design"],
        vec!["retry", run, "--wait"],
        vec!["retry", run, "--expected-version", "3"],
        vec!["cancel", run, "--wait"],
        vec!["cancel", run, "--idempotency-key", "key-1"],
    ] {
        let args = ["workflow", "run"]
            .into_iter()
            .chain(args)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_usage_error(&args);
    }
    assert!(!Path::new(run).join("controls").exists());
}

/// A subject's waiting run upgraded from a step onto a changed revision: the wait tree
/// published with `subject: ticket`, a run for `AUTO-1` waiting on `answer` after `design` on
/// revision 1, revision 2 publishing a changed `review.yaml`, and `useful workflow run upgrade
/// <predecessor id> --from review --json` run to its `approval` wait.
pub(super) struct RestartedSubject {
    pub(super) published: PublishedWaitTree,
    pub(super) predecessor: PathBuf,
    pub(super) predecessor_id: String,
    pub(super) successor: PathBuf,
    pub(super) successor_id: String,
    /// The upgrade's `--json` document, checked against the run-result schema.
    pub(super) terminal: serde_json::Value,
    /// The upgrade's `continuation_partition` event.
    pub(super) partition: serde_json::Value,
}

impl RestartedSubject {
    pub(super) fn new() -> Self {
        let published = PublishedWaitTree::with_subject();
        decide(&published.bundle, "review", "approve");
        let (predecessor, predecessor_id) = published.waiting_for(&published.definition, "AUTO-1");
        let review = published.bundle.source_root().join("review.yaml");
        let changed = format!("{}# revision 2\n", fs::read_to_string(&review).unwrap());
        published.bundle.write_source("review.yaml", &changed);
        assert_eq!(published.republish(&[])["revision"]["n"], 2);
        let output = run_control(
            Some(&published.home),
            "upgrade",
            &predecessor_id,
            &["--from", "review"],
        );
        let terminal = completed(&output);
        let partition = partition_event(&output);
        let successor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
        let successor_id = run_record(&successor)["id"].as_str().unwrap().to_owned();
        Self {
            published,
            predecessor,
            predecessor_id,
            successor,
            successor_id,
            terminal,
            partition,
        }
    }
}

/// The bytes of a run's `run.json` and `state.json`, which a refused command leaves as they
/// are.
fn records(run: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        fs::read(run.join("run.json")).unwrap(),
        fs::read(run.join("state.json")).unwrap(),
    )
}

/// The run directories under a definition's `runs/`, staging entries aside.
fn run_directories(runs: &Path) -> usize {
    fs::read_dir(runs)
        .unwrap()
        .filter(|entry| {
            !entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')
        })
        .count()
}

/// A successor command `leaf` refused before anything was created: the document at `phase`
/// naming `useful workflow run <leaf>`.
fn successor_command_refused(output: &Output, leaf: &str, phase: &str) -> serde_json::Value {
    let rejection = tree_rejection(output);
    assert_eq!(
        rejection["command"],
        format!("useful workflow run {leaf}"),
        "{rejection}"
    );
    assert_eq!(rejection["phase"], phase, "{rejection}");
    rejection
}

/// An `upgrade --from` refused before anything was created: the document at `phase` naming
/// the command, with its first diagnostic's `code`.
fn upgrade_from_refused(output: &Output, phase: &str, code: &str) -> serde_json::Value {
    let rejection = successor_command_refused(output, "upgrade", phase);
    assert_eq!(rejection["diagnostics"][0]["code"], code, "{rejection}");
    rejection
}

/// An `upgrade` refused before anything was created: the document at `phase` whose
/// diagnostics carry exactly `codes`, in order.
fn upgrade_refused(output: &Output, phase: &str, codes: &[&str]) -> serde_json::Value {
    let rejection = successor_command_refused(output, "upgrade", phase);
    let found = rejection["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(found, codes, "{rejection}");
    rejection
}

// SC-RUNCONTROL-2, SC-RUNCONTROL-6, SC-RUNCONTROL-7: a restart creates a successor on the current
// revision that inherits `design` and runs from `review` under revision 2, supersedes the waiting
// predecessor and moves the subject's slot; a refused restart leaves both runs as they were.
#[test]
fn a_restart_moves_a_waiting_subject_to_the_current_revision() {
    let restarted = RestartedSubject::new();
    let home = Some(&restarted.published.home);
    let (predecessor, successor) = (&restarted.predecessor, &restarted.successor);
    let (predecessor_id, successor_id) = (&restarted.predecessor_id, &restarted.successor_id);

    let terminal = &restarted.terminal;
    assert_eq!(
        terminal["command"], "useful workflow run upgrade",
        "{terminal}"
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    assert_ne!(successor, predecessor);
    assert_eq!(successor.parent(), predecessor.parent());
    let continuation = &restarted.partition["continuation"];
    assert_eq!(continuation["reason"], "restart", "{continuation}");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["review"]));
    assert_eq!(continuation["inheritedSteps"][0]["id"], "design");
    assert_eq!(
        continuation["inheritedSteps"][0]["definitionChanged"],
        false
    );
    let source = &continuation["definitionSource"];
    assert_eq!(source["kind"], "replaced", "{continuation}");
    assert_ne!(source["priorManifestDigest"], source["manifestDigest"]);

    let record = run_record(successor);
    assert_eq!(record["predecessor"], predecessor_id.as_str(), "{record}");
    assert_eq!(record["successor"], serde_json::Value::Null);
    assert_eq!(record["revision"], 2);
    assert_eq!(record["attempts"], 2);
    assert_eq!(record["subject"], "AUTO-1");
    assert_eq!(record["state"], "waiting");
    let state = read_json(&successor.join("state.json"));
    assert_eq!(
        state["attempts"][0]["imported"]["run"],
        predecessor_id.as_str()
    );
    assert_eq!(state["attempts"][1]["trigger"], "continuation", "{state}");
    assert!(state["attempts"][1].get("imported").is_none(), "{state}");

    let record = run_record(predecessor);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "superseded", "{record}");
    assert_eq!(record["successor"], successor_id.as_str(), "{record}");
    assert_eq!(record["attempts"], 1);
    assert!(!predecessor.join("wait.json").exists());
    assert_eq!(control_count(predecessor), 0);
    assert!(!predecessor.join("mirror").exists());
    let shown = json(&run_control(home, "show", "AUTO-1", &[]));
    assert_eq!(
        shown["runDirectory"],
        successor.to_str().unwrap(),
        "{shown}"
    );

    let before = (records(predecessor), records(successor));
    let unchanged = || {
        assert_eq!((records(predecessor), records(successor)), before);
        assert_eq!(run_directories(predecessor.parent().unwrap()), 2);
    };
    let refusal = upgrade_from_refused(
        &run_control(home, "upgrade", predecessor_id, &["--from", "review"]),
        "successor",
        "run_exited",
    );
    assert_eq!(refusal["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(refusal["diagnostics"][0]["run"], predecessor_id.as_str());
    unchanged();
    upgrade_from_refused(
        &run_control(home, "upgrade", successor_id, &["--from", "nosuch"]),
        "continuation",
        "continuation_definition_invalid",
    );
    unchanged();
    assert_eq!(run_record(successor)["state"], "waiting");
    // `--input-text` and `--execution-root` name what the successor runs again, so each is a
    // usage error without `--from`.
    for options in [
        ["--input-text", "note", "hello"].as_slice(),
        &["--execution-root", "."],
    ] {
        let args = ["workflow", "run", "upgrade", successor.to_str().unwrap()]
            .into_iter()
            .chain(options.iter().copied())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_usage_error(&args);
    }
    unchanged();

    // A live process holds the successor while it runs `merge`.
    let bundle = &restarted.published.bundle;
    let execution = bundle.execution_root();
    recorded(
        &run_control(home, "approve", successor_id, &["--record-only"]),
        "approve",
        successor,
    );
    fs::write(execution.join("hold-merge"), "").unwrap();
    decide(bundle, "merge", "landed");
    let mut live = LiveRun {
        process: isolated_command(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "resume".to_owned(),
            successor.to_str().unwrap().to_owned(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn_buffered()
        .unwrap(),
        release: execution.join("release-merge"),
    };
    poll_until(
        "the successor's held merge",
        || execution.join("held-merge").exists() && crate::probe_run_ownership(successor),
        |held| *held,
    );
    let before = (records(predecessor), records(successor));
    let refusal = upgrade_from_refused(
        &run_control(home, "upgrade", successor_id, &["--from", "review"]),
        "successor",
        "run_locked",
    );
    assert_eq!(refusal["diagnostics"][0]["run"], successor_id.as_str());
    assert_eq!((records(predecessor), records(successor)), before);
    fs::write(&live.release, "").unwrap();
    assert!(live.process.wait().unwrap().success());
    assert_eq!(run_record(successor)["outcome"], "landed");
}

// A move the command died in, the successor published and named in the slot while the
// predecessor still waits, is completed by the successor's next continuation; when the
// predecessor moved on without it, the successor is withdrawn, the slot given back and the
// command refused `successor_abandoned`.
#[test]
fn an_unfinished_move_is_completed_or_undone_by_the_successors_continuation() {
    let restarted = RestartedSubject::new();
    let home = Some(&restarted.published.home);
    let (predecessor, successor) = (&restarted.predecessor, &restarted.successor);
    let (predecessor_id, successor_id) = (&restarted.predecessor_id, &restarted.successor_id);
    let slot = PathBuf::from(restarted.published.home.path())
        .join("workflows")
        .join(&restarted.published.definition)
        .join("subjects")
        .join("AUTO-1");
    let holder = || fs::read_to_string(&slot).unwrap();
    assert_eq!(holder(), format!("{successor_id}\n"));

    // The predecessor as a death before `supersede` leaves it: waiting, naming no successor,
    // its root wait record in place, while the successor exists and the slot names it.
    let unsupersede = |state: &str| {
        let mut record = run_record(predecessor);
        record["state"] = serde_json::Value::String(state.to_owned());
        record["outcome"] = serde_json::Value::Null;
        record["successor"] = serde_json::Value::Null;
        fs::write(
            predecessor.join("run.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
    };
    unsupersede("waiting");
    fs::copy(
        predecessor.join("attempts/000001/wait.json"),
        predecessor.join("wait.json"),
    )
    .unwrap();

    let waiting = completed(&run_control(home, "resume", successor_id, &[]));
    assert_eq!(waiting["outcome"], "waiting", "{waiting}");
    let record = run_record(predecessor);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "superseded", "{record}");
    assert_eq!(record["successor"], successor_id.as_str(), "{record}");
    assert!(!predecessor.join("wait.json").exists());
    assert_eq!(run_record(successor)["state"], "waiting");
    assert_eq!(holder(), format!("{successor_id}\n"));

    // The predecessor continued without the successor: the successor is abandoned.
    unsupersede("running");
    let before = records(predecessor);
    let refusal = tree_rejection(&run_control(home, "resume", successor_id, &[]));
    assert_eq!(
        refusal["command"], "useful workflow run resume",
        "{refusal}"
    );
    assert_eq!(refusal["phase"], "continuation", "{refusal}");
    assert_eq!(
        refusal["diagnostics"][0]["code"], "successor_abandoned",
        "{refusal}"
    );
    let record = run_record(successor);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "withdrawn", "{record}");
    assert_eq!(record["attempts"], 2, "{record}");
    assert!(!successor.join("wait.json").exists());
    assert_eq!(control_count(successor), 0);
    assert_eq!(holder(), format!("{predecessor_id}\n"));
    assert_eq!(records(predecessor), before);
    upgrade_from_refused(
        &run_control(home, "upgrade", successor_id, &["--from", "review"]),
        "successor",
        "run_exited",
    );
}

// A superseded predecessor keeps its last attempt `waiting`, yet `resume` with or without
// `--from` and `retry` refuse it with `continuation_disposition_ineligible` naming the
// successor, leaving it as it was, and `status` reports its continuation and retry
// ineligible with that code.
#[test]
fn a_superseded_predecessor_is_not_continued_or_retried() {
    let restarted = RestartedSubject::new();
    let home = Some(&restarted.published.home);
    let predecessor = &restarted.predecessor;
    let (predecessor_id, successor_id) = (&restarted.predecessor_id, &restarted.successor_id);
    let runs = predecessor.parent().unwrap();
    let before = records(predecessor);
    let directories = run_directories(runs);
    let unchanged = || {
        assert_eq!(records(predecessor), before);
        assert_eq!(run_directories(runs), directories);
    };
    let refused = |output: &Output, command: &str, phase: &str| {
        let rejection = tree_rejection(output);
        assert_eq!(rejection["command"], command, "{rejection}");
        assert_eq!(rejection["phase"], phase, "{rejection}");
        let diagnostic = &rejection["diagnostics"][0];
        assert_eq!(
            diagnostic["code"], "continuation_disposition_ineligible",
            "{rejection}"
        );
        rejection
    };
    let names_the_successor = |rejection: &serde_json::Value| {
        let message = rejection["diagnostics"][0]["message"].as_str().unwrap();
        assert!(message.contains(successor_id.as_str()), "{rejection}");
        assert!(message.contains("superseded"), "{rejection}");
    };

    let rejection = refused(
        &run_control(home, "retry", predecessor_id, &["--from", "review"]),
        "useful workflow run retry",
        "continuation",
    );
    names_the_successor(&rejection);
    unchanged();

    let execution_root = tempfile::tempdir().unwrap();
    let rejection = refused(
        &run_control(
            home,
            "retry",
            predecessor_id,
            &[
                "--all",
                "--execution-root",
                execution_root.path().to_str().unwrap(),
            ],
        ),
        "useful workflow run retry",
        "retry",
    );
    names_the_successor(&rejection);
    unchanged();

    let rejection = refused(
        &run_control(home, "resume", predecessor_id, &[]),
        "useful workflow run resume",
        "continuation",
    );
    names_the_successor(&rejection);
    unchanged();

    let output = run_control(home, "show", predecessor_id, &[]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let status = json(&output);
    assert!(
        super::workflow_status::status_schema().is_valid(&status),
        "{status}"
    );
    let ineligible = serde_json::json!({
        "eligible": false,
        "reason": "continuation_disposition_ineligible",
    });
    assert_eq!(status["retry"], ineligible, "{status}");
    assert_eq!(
        status["continuation"]["eligible"], ineligible["eligible"],
        "{status}"
    );
    assert_eq!(
        status["continuation"]["reason"], ineligible["reason"],
        "{status}"
    );
    unchanged();
}

// The answers a person gave on the predecessor reach a successor step that maps
// `controls.answers`, since the copied control still resolves the imported attempt's wait
// it resolved on the predecessor.
#[test]
fn a_restarted_successors_design_receives_the_predecessors_answers() {
    let published = PublishedWaitTree::with_subject();
    let home = Some(&published.home);
    let bundle = &published.bundle;
    let (predecessor, predecessor_id) = published.waiting_for(&published.definition, "AUTO-1");
    answer_the_one_question(&predecessor);
    decide(bundle, "design", "planned");
    decide(bundle, "review", "approve");
    let terminal = completed(&resume(&predecessor));
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let seen = bundle.execution_root().join("seen-answers");
    let answers = read_json(&seen);
    assert!(answers.is_object(), "{answers}");
    let clean_root = tempfile::tempdir().unwrap();
    for name in ["questions.txt", "verdict-design", "verdict-review"] {
        fs::copy(
            bundle.execution_root().join(name),
            clean_root.path().join(name),
        )
        .unwrap();
    }

    let review = bundle.source_root().join("review.yaml");
    let changed = format!("{}# revision 2\n", fs::read_to_string(&review).unwrap());
    bundle.write_source("review.yaml", &changed);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let output = run_control(
        home,
        "upgrade",
        &predecessor_id,
        &[
            "--from",
            "design",
            "--execution-root",
            clean_root.path().to_str().unwrap(),
        ],
    );
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let successor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    assert_ne!(successor, predecessor);
    assert_eq!(read_json(&clean_root.path().join("seen-answers")), answers);
    assert_eq!(control_count(&successor), 1);
}

// SC-RUNCONTROL-2: after a restart, `list --all` names each run's lineage after its outcome,
// `list` the live successor alone, and `show` prints the predecessor and successor and
// marks the attempts the successor imported.
#[test]
fn list_and_show_print_a_restarted_runs_lineage() {
    let restarted = RestartedSubject::new();
    let home = &restarted.published.home;
    let (predecessor, successor) = (&restarted.predecessor, &restarted.successor);
    let (predecessor_id, successor_id) = (&restarted.predecessor_id, &restarted.successor_id);
    let list = |args: &[&str]| {
        let output = super::workflow_status::signed_out({
            let mut command = isolated_command(
                &["workflow", "run", "list"]
                    .iter()
                    .chain(args)
                    .map(|arg| (*arg).to_owned())
                    .collect::<Vec<_>>(),
            );
            command
                .env("USEFUL_HOME", home.path())
                .env("USER", OPERATOR);
            command
        });
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        output
    };

    let live = json(&list(&["--json"]));
    let live = live["runs"].as_array().unwrap();
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(live[0]["id"], successor_id.as_str(), "{live:?}");

    let listed = json(&list(&["--all", "--json"]));
    let runs = listed["runs"].as_array().unwrap();
    let entry = |id: &str| {
        runs.iter()
            .find(|run| run["id"] == id)
            .unwrap_or_else(|| panic!("{id} in {listed}"))
    };
    let old = entry(predecessor_id);
    assert_eq!(old["successor"], successor_id.as_str(), "{old}");
    assert_eq!(old["predecessor"], serde_json::Value::Null, "{old}");
    let new = entry(successor_id);
    assert_eq!(new["predecessor"], predecessor_id.as_str(), "{new}");
    assert_eq!(new["successor"], serde_json::Value::Null, "{new}");
    let plain = String::from_utf8(list(&["--all"]).stdout).unwrap();
    let line = |id: &str| {
        plain
            .lines()
            .find(|line| line.starts_with(&format!("local · {id}")))
            .unwrap_or_else(|| panic!("{id} in {plain}"))
            .to_owned()
    };
    let old = line(predecessor_id);
    assert!(
        old.contains(&format!(" · superseded · succ {successor_id}")),
        "{old}"
    );
    assert!(!old.contains(" · pred "), "{old}");
    let new = line(successor_id);
    assert!(new.contains(&format!(" · pred {predecessor_id}")), "{new}");
    assert!(!new.contains(" · succ "), "{new}");

    let shown = json(&run_control(Some(home), "show", successor_id, &[]));
    assert_eq!(
        shown["record"]["predecessor"],
        predecessor_id.as_str(),
        "{shown}"
    );
    let attempts = shown["attempts"].as_array().unwrap();
    assert_eq!(
        attempts[0]["imported"],
        serde_json::json!({"run": predecessor_id})
    );
    assert!(attempts[1].get("imported").is_none(), "{shown}");
    assert_eq!(attempts[1]["reason"], "restart", "{shown}");
    let plain = shown_plain(successor);
    let lines: Vec<&str> = plain.lines().collect();
    assert!(
        lines.contains(&format!("predecessor: {predecessor_id}").as_str()),
        "{plain}"
    );
    assert!(lines.contains(&"successor: -"), "{plain}");
    let first = lines
        .iter()
        .find(|line| line.trim_start().starts_with("1 "))
        .unwrap_or_else(|| panic!("attempt 1 in {plain}"));
    assert!(
        first.ends_with(&format!("imported from {predecessor_id}")),
        "{plain}"
    );
    let second = lines
        .iter()
        .find(|line| line.trim_start().starts_with("2 "))
        .unwrap_or_else(|| panic!("attempt 2 in {plain}"));
    assert!(!second.contains("imported from"), "{plain}");
    let plain = shown_plain(predecessor);
    assert!(
        plain
            .lines()
            .any(|line| line == format!("successor: {successor_id}")),
        "{plain}"
    );
}

// A restart carries the predecessor's inputs onto the current revision with each
// `--input-text` on top, retained in the successor's own `workflow/`; a revision that declares
// a new text input is refused at phase `continuation` until `--input-text` supplies it, and an
// `--input-text` naming the workflow's `subject` is a usage error, each leaving both the run
// and the home as they were.
#[test]
fn a_restart_sets_text_inputs_of_the_current_revision() {
    let published = PublishedWaitTree::with_subject();
    let home = Some(&published.home);
    decide(&published.bundle, "review", "approve");
    let (predecessor, predecessor_id) = published.waiting_for(&published.definition, "AUTO-1");
    published.bundle.write_source(
        "workflow.yaml",
        &WAIT_TREE_ROOT.replacen(
            "schemaVersion: 1\n",
            "schemaVersion: 1\nname: waits\nsubject: ticket\ninputs:\n  ticket:\n    kind: text\n  note:\n    kind: text\n",
            1,
        ),
    );
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let runs = predecessor.parent().unwrap();
    let before = records(&predecessor);
    let unchanged = || {
        assert_eq!(records(&predecessor), before);
        assert_eq!(run_directories(runs), 1);
        assert_eq!(run_record(&predecessor)["state"], "waiting");
    };

    // Revision 2's `note` has no value in the predecessor's retained inputs.
    let refusal = upgrade_from_refused(
        &run_control(home, "upgrade", &predecessor_id, &["--from", "review"]),
        "continuation",
        "continuation_inputs_unsatisfied",
    );
    assert_eq!(refusal["diagnostics"][0]["location"]["input"], "note");
    unchanged();
    let subject_binding = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "upgrade".to_owned(),
        predecessor_id.clone(),
        "--from".to_owned(),
        "review".to_owned(),
        "--input-text".to_owned(),
        "ticket".to_owned(),
        "AUTO-2".to_owned(),
    ])
    .env("USEFUL_HOME", published.home.path())
    .env("USER", OPERATOR)
    .candidate_output()
    .unwrap();
    assert_eq!(
        subject_binding.status.code(),
        Some(2),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&subject_binding.stdout),
        String::from_utf8_lossy(&subject_binding.stderr)
    );
    unchanged();

    let terminal = completed(&run_control(
        home,
        "upgrade",
        &predecessor_id,
        &["--from", "review", "--input-text", "note", "hello"],
    ));
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let successor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    assert_eq!(run_record(&successor)["subject"], "AUTO-1");
    let manifest = read_json(&successor.join("workflow").join("manifest.json"));
    let retained = |name: &str| {
        let input = &manifest["inputs"][name];
        assert_eq!(input["kind"], "text", "{manifest}");
        fs::read_to_string(
            successor
                .join("workflow")
                .join(input["relativeFile"].as_str().unwrap()),
        )
        .unwrap()
    };
    assert_eq!(retained("note"), "hello");
    assert_eq!(retained("ticket"), "AUTO-1");
}

// SC-RUNCONTROL-3: an upgrade moves a subject's run waiting on `approval` to the current revision
// with its wait, position, edge counts and attempts carried and no attempt started; the approval
// recorded on the successor resumes it from `merge` under revision 2 with `design` and `review`
// inherited.
#[test]
fn an_upgrade_moves_a_waiting_subject_with_its_wait() {
    let published = PublishedWaitTree::with_subject_retrying_design();
    let home = Some(&published.home);
    let bundle = &published.bundle;
    decide_each(bundle, "design", &["failed", "planned"]);
    decide(bundle, "review", "approve");
    let documents = chained(&published.create(&["--input-text", "ticket", "AUTO-1"]));
    let outcomes = documents
        .iter()
        .map(|document| document["outcome"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(outcomes, ["continued", "waiting"]);
    let waiting = &documents[1];
    assert_eq!(waiting["wait"]["kind"], "approval", "{waiting}");
    let predecessor = PathBuf::from(waiting["runDirectory"].as_str().unwrap());
    let record = run_record(&predecessor);
    let predecessor_id = record["id"].as_str().unwrap().to_owned();
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(
        record["position"],
        serde_json::json!(["review"]),
        "{record}"
    );
    let edges = serde_json::json!({"design.failed": 1});
    assert_eq!(record["edges"], edges, "{record}");
    let attempts = record["attempts"].clone();
    let wait = fs::read(predecessor.join("wait.json")).unwrap();
    let runs = predecessor.parent().unwrap();
    assert_eq!(run_directories(runs), 1);

    let merge = bundle.source_root().join("merge.yaml");
    let changed = format!("{}# revision 2\n", fs::read_to_string(&merge).unwrap());
    bundle.write_source("merge.yaml", &changed);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let document = completed(&run_control(home, "upgrade", &predecessor_id, &[]));
    assert_eq!(
        document["command"], "useful workflow run upgrade",
        "{document}"
    );
    assert_eq!(document["outcome"], "upgraded", "{document}");
    assert_eq!(document["exitStatus"], 0);
    assert_eq!(document["predecessor"], predecessor_id.as_str());
    assert_eq!(
        document["wait"],
        serde_json::from_slice::<serde_json::Value>(&wait).unwrap()
    );
    let successor = PathBuf::from(document["runDirectory"].as_str().unwrap());
    assert_eq!(successor.parent(), Some(runs));
    let record = run_record(&successor);
    let successor_id = record["id"].as_str().unwrap().to_owned();
    assert_eq!(document["run"], successor_id.as_str());
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["revision"], 2, "{record}");
    assert_eq!(
        record["position"],
        serde_json::json!(["review"]),
        "{record}"
    );
    assert_eq!(record["edges"], edges, "{record}");
    assert_eq!(record["attempts"], attempts, "{record}");
    assert_eq!(record["predecessor"], predecessor_id.as_str(), "{record}");
    assert_eq!(record["subject"], "AUTO-1", "{record}");
    assert_eq!(fs::read(successor.join("wait.json")).unwrap(), wait);
    assert_eq!(
        attempt_count(&successor) as u64,
        attempts.as_u64().unwrap(),
        "the upgrade started no attempt"
    );
    let record = run_record(&predecessor);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "superseded", "{record}");
    assert_eq!(record["successor"], successor_id.as_str(), "{record}");
    assert!(!predecessor.join("wait.json").exists());
    assert_eq!(run_directories(runs), 2);
    let shown = json(&run_control(home, "show", "AUTO-1", &[]));
    assert_eq!(
        shown["runDirectory"],
        successor.to_str().unwrap(),
        "{shown}"
    );
    assert!(!predecessor.join("mirror").exists());
    assert!(!successor.join("mirror").exists());

    recorded(
        &run_control(home, "approve", &successor_id, &["--record-only"]),
        "approve",
        &successor,
    );
    decide(bundle, "merge", "landed");
    let output = resume(&successor);
    let terminal = completed(&output);
    assert_eq!(
        terminal["command"], "useful workflow run resume",
        "{terminal}"
    );
    let continuation = &partition_event(&output)["continuation"];
    assert_eq!(continuation["reason"], "resume", "{continuation}");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["merge"]));
    let source = &continuation["definitionSource"];
    assert_eq!(source["kind"], "replaced", "{continuation}");
    assert_ne!(source["priorManifestDigest"], source["manifestDigest"]);
    let inherited = continuation["inheritedSteps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(
        inherited.contains(&"design") && inherited.contains(&"review"),
        "{continuation}"
    );
    let record = run_record(&successor);
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(record["revision"], 2, "{record}");
}

// An upgrade of a run waiting on `approval` is refused with every carried piece the current
// revision does not resolve, on a run already on the current revision and on a wait a recorded
// control resolves, each refusal leaving the run and the home as they were; an execution option is
// a usage error.
#[test]
fn an_upgrade_is_refused_with_every_miss_and_changes_nothing() {
    let published = PublishedWaitTree::new();
    let home = Some(&published.home);
    let bundle = &published.bundle;
    decide(bundle, "review", "approve");
    let (run, id, terminal) = published.run("planned");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let runs = run.parent().unwrap();
    let before = records(&run);
    let unchanged = || {
        assert_eq!(records(&run), before);
        assert_eq!(run_directories(runs), 1);
        assert_eq!(run_record(&run)["state"], "waiting");
    };
    let upgrade = || run_control(home, "upgrade", &id, &[]);

    let refusal = upgrade_refused(&upgrade(), "successor", &["revision_current"]);
    assert_eq!(refusal["diagnostics"][0]["run"], id.as_str(), "{refusal}");
    unchanged();

    // Revision 2 renames `merge`, the approval's `then`, and `design`'s outcome `planned`,
    // which `design` retained.
    let root = wait_tree_root(WAIT_TREE_HEADER)
        .replacen("      planned: review\n", "      ready: review\n", 1)
        .replace("  merge:\n", "  land:\n")
        .replace(": merge\n", ": land\n");
    bundle.write_source("workflow.yaml", &root);
    let design = fs::read_to_string(bundle.source_root().join("design.yaml")).unwrap();
    bundle.write_source(
        "design.yaml",
        &design.replacen("[planned, blocked, failed]", "[ready, blocked, failed]", 1),
    );
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let refusal = upgrade_refused(
        &upgrade(),
        "successor",
        &["wait_target_unresolved", "outcome_unrouted"],
    );
    for diagnostic in refusal["diagnostics"].as_array().unwrap() {
        assert_eq!(diagnostic["run"], id.as_str(), "{refusal}");
    }
    assert_eq!(refusal["runDirectory"], run.to_str().unwrap(), "{refusal}");
    unchanged();

    for option in [
        &["--input-text", "note", "x"][..],
        &["--execution-root", "."][..],
    ] {
        let args = ["workflow", "run", "upgrade", run.to_str().unwrap()]
            .iter()
            .chain(option)
            .map(|arg| (*arg).to_owned())
            .collect::<Vec<_>>();
        assert_usage_error(&args);
    }
    unchanged();

    recorded(
        &run_control(home, "approve", &id, &["--record-only"]),
        "approve",
        &run,
    );
    let refusal = upgrade_refused(&upgrade(), "successor", &["wait_resolved"]);
    assert_eq!(refusal["diagnostics"][0]["run"], id.as_str(), "{refusal}");
    unchanged();
}

// `upgrade` looks under the home alone, so an ID the home lacks is `run_not_found` saying
// that a Cloud run has no upgrade, with or without `--from`, and nothing is sent to the
// deployment in effect.
#[test]
fn an_upgrade_of_a_run_the_home_lacks_is_not_found_and_asks_no_cloud() {
    let home = Home::new();
    let server = super::ScriptedServer::respond(Vec::new());
    let credentials = super::private_credential_directory();
    let credential_path = credentials.path().join("credentials.json");
    for args in [&[][..], &["--from", "review"]] {
        let mut command = control_command(
            Some(&home),
            "upgrade",
            "run_7zzzzzzzzzzzzzzzzzzzzzzzzz",
            args,
        );
        command.env("USEFUL_ORG", "acme-research");
        for (name, value) in
            super::deployment_environment(&server.api_url, credential_path.to_str().unwrap())
        {
            command.env(name, value);
        }
        let output = command.candidate_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("run_not_found"), "{args:?}: {stderr}");
        assert!(stderr.contains("Cloud run"), "{args:?}: {stderr}");
    }
    assert!(server.finish().is_empty());
}

// An approval recorded on the predecessor after the upgrade inspected it and before it took
// the lock refuses the upgrade `wait_resolved` under the lock, instead of being copied to a
// successor it would not resolve; the predecessor is unchanged, and resuming it takes the
// approval.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn an_upgrade_refuses_a_wait_resolved_between_its_inspection_and_the_lock() {
    approval_prevents_upgrade(true);
}

// This ordering also runs against release builds.
#[test]
fn a_recorded_approval_stays_with_the_wait_when_upgrade_is_refused() {
    approval_prevents_upgrade(false);
}

fn approval_prevents_upgrade(pause_after_inspection: bool) {
    let published = PublishedWaitTree::new();
    let home = Some(&published.home);
    let bundle = &published.bundle;
    decide(bundle, "review", "approve");
    let (run, id, terminal) = published.run("planned");
    assert_eq!(terminal["wait"]["kind"], "approval", "{terminal}");
    let runs = run.parent().unwrap();
    let merge = bundle.source_root().join("merge.yaml");
    let changed = format!("{}# revision 2\n", fs::read_to_string(&merge).unwrap());
    bundle.write_source("merge.yaml", &changed);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let before = records(&run);

    let gate = bundle.result("upgrade-lock-gate");
    let upgrade = pause_after_inspection.then(|| {
        fs::create_dir_all(gate.parent().unwrap()).unwrap();
        let process = control_command(home, "upgrade", &id, &[])
            .env("USEFUL_TEST_RUN_LOCK_GATE", &gate)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap();
        poll_until(
            "the upgrade's inspection",
            || gate.with_extension("inspected").exists(),
            |inspected| *inspected,
        );
        process
    });
    recorded(
        &run_control(home, "approve", &id, &["--record-only"]),
        "approve",
        &run,
    );
    let controls = || fs::read_dir(run.join("controls")).unwrap().count();
    assert_eq!(controls(), 1);
    let output = if let Some(process) = upgrade {
        fs::write(&gate, "").unwrap();
        process.wait_with_output().unwrap()
    } else {
        run_control(home, "upgrade", &id, &[])
    };

    let refusal = upgrade_refused(&output, "successor", &["wait_resolved"]);
    assert_eq!(refusal["diagnostics"][0]["run"], id.as_str(), "{refusal}");
    assert_eq!(refusal["runDirectory"], run.to_str().unwrap(), "{refusal}");
    assert_eq!(records(&run), before);
    assert_eq!(controls(), 1);
    assert_eq!(run_directories(runs), 1);
    assert_eq!(run_record(&run)["state"], "waiting");
    decide(bundle, "merge", "landed");
    let resumed = completed(&resume(&run));
    assert_eq!(resumed["outcome"], "succeeded", "{resumed}");
    let record = run_record(&run);
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(record["revision"], 1, "{record}");
}

#[test]
fn an_upgrade_refuses_to_fan_out_over_a_copied_plain_child() {
    let root = fan_out_root(FAN_OUT_TREE_ROOT);
    let plain = root
        .replacen(
            "name: fanout\n",
            "name: fanout\ninputs:\n  part: {kind: text}\n",
            1,
        )
        .replacen(FAN_OUT_FOR_EACH, "", 1)
        .replacen(FAN_OUT_PART_INPUT, "      part: {ref: inputs.part}\n", 1);
    let published = PublishedWaitTree::publish_root(fan_out_tree(), &plain);
    let terminal = completed(&published.create(&["--input-text", "part", "b"]));
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["step"], serde_json::json!(["build"]));
    let run = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    let record = run_record(&run);
    let id = record["id"].as_str().unwrap();
    let runs = run.parent().unwrap();
    let children = run.join("children/build");
    let child = children.join("000001");
    assert_eq!(run_record(&child)["outcome"], "blocked");
    let before = records(&run);
    let wait = fs::read(run.join("wait.json")).unwrap();
    let child_before = records(&child);
    let directories = run_directories(runs);

    published.bundle.write_source("workflow.yaml", &root);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let refusal = upgrade_refused(
        &run_control(Some(&published.home), "upgrade", id, &["--from", "build"]),
        "successor",
        &["child_layout_conflict"],
    );
    assert_eq!(refusal["diagnostics"][0]["run"], id, "{refusal}");
    assert!(
        refusal["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("`build`"),
        "{refusal}"
    );
    assert_eq!(run_directories(runs), directories);
    assert_eq!(records(&run), before);
    assert_eq!(fs::read(run.join("wait.json")).unwrap(), wait);
    assert_eq!(ordinals_of(&children), ["000001"]);
    assert_eq!(records(&child), child_before);
}

// An upgrade of a fan-out waiting at element 2 carries that position, and the answered successor
// resumes at element 2 under the current revision: element 1 does not run again, element 2 and
// element 3 run as the successor's own children, and the predecessor's children stay as they were.
// A revision whose `build` no longer fans out is refused with the position and the items it cannot
// resolve.
#[test]
fn an_upgraded_fan_out_resumes_at_its_element() {
    let published = PublishedWaitTree::fan_out();
    let home = Some(&published.home);
    let bundle = &published.bundle;
    let root = bundle.execution_root();
    let element = serde_json::json!(["build", {"item": 2}]);
    let waiting_at_element = || {
        let terminal = completed(&published.create(&[]));
        assert_eq!(terminal["outcome"], "waiting", "{terminal}");
        let run = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
        let wait = read_json(&run.join("wait.json"));
        assert_eq!(wait["kind"], "answer", "{wait}");
        assert_eq!(wait["step"], element, "{wait}");
        let record = run_record(&run);
        assert_eq!(record["position"], element, "{record}");
        assert_eq!(record["subject"], serde_json::Value::Null, "{record}");
        let id = record["id"].as_str().unwrap().to_owned();
        (run, id)
    };
    let (predecessor, predecessor_id) = waiting_at_element();
    let runs = predecessor.parent().unwrap().to_owned();
    let elements = |run: &Path| ordinals_of(&run.join("children/build"));
    let ordinals =
        |run: &Path, element: &str| ordinals_of(&run.join("children/build").join(element));
    assert_eq!(elements(&predecessor), ["000001", "000002"]);
    let wait = fs::read(predecessor.join("wait.json")).unwrap();

    let merge = bundle.source_root().join("merge.yaml");
    let changed = format!("{}# revision 2\n", fs::read_to_string(&merge).unwrap());
    bundle.write_source("merge.yaml", &changed);
    assert_eq!(published.republish(&[])["revision"]["n"], 2);
    let document = completed(&run_control(home, "upgrade", &predecessor_id, &[]));
    assert_eq!(document["outcome"], "upgraded", "{document}");
    assert_eq!(document["predecessor"], predecessor_id.as_str());
    let successor = PathBuf::from(document["runDirectory"].as_str().unwrap());
    let record = run_record(&successor);
    let successor_id = record["id"].as_str().unwrap().to_owned();
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["revision"], 2, "{record}");
    assert_eq!(record["position"], element, "{record}");
    assert_eq!(fs::read(successor.join("wait.json")).unwrap(), wait);
    assert_eq!(elements(&successor), ["000001", "000002"]);
    assert_eq!(ordinals(&successor, "000001"), ["000001"]);
    assert_eq!(ordinals(&successor, "000002"), ["000001"]);
    assert_eq!(run_record(&predecessor)["outcome"], "superseded");

    let output = run_control(
        home,
        "answer",
        &successor_id,
        &["--question", "1", "--text", "split", "--record-only"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    fs::write(root.join("verdict-build-b"), "built").unwrap();
    let output = resume(&successor);
    let terminal = completed(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    let continuation = &partition_event(&output)["continuation"];
    assert_eq!(continuation["reason"], "resume", "{continuation}");
    assert_eq!(continuation["fromSteps"], serde_json::json!(["build"]));
    let record = run_record(&successor);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "landed", "{record}");
    assert_eq!(record["revision"], 2, "{record}");
    // Element 1 kept its copied child. Element 2 ran with the answers in a fresh child,
    // followed by element 3, while the predecessor kept the children it ran.
    assert_eq!(elements(&successor), ["000001", "000002", "000003"]);
    assert_eq!(ordinals(&successor, "000001"), ["000001"]);
    assert_eq!(ordinals(&successor, "000002"), ["000001", "000002"]);
    assert_eq!(ordinals(&successor, "000003"), ["000001"]);
    assert_eq!(elements(&predecessor), ["000001", "000002"]);
    assert_eq!(ordinals(&predecessor, "000001"), ["000001"]);
    assert_eq!(ordinals(&predecessor, "000002"), ["000001"]);
    let answers = serde_json::json!({"1": "split"});
    assert_eq!(read_json(&root.join("seen-answers-b")), answers);
    assert_eq!(read_json(&root.join("seen-answers-c")), answers);
    assert!(!root.join("seen-answers-a").exists());

    // Revision 3's `build` is a plain step, so neither element 2 nor its items resolve; the
    // child's `part`, no longer mapped, becomes optional.
    fs::write(root.join("verdict-build-b"), "blocked").unwrap();
    let (second, second_id) = waiting_at_element();
    let plain = fan_out_root(FAN_OUT_TREE_ROOT);
    assert!(plain.contains(FAN_OUT_FOR_EACH) && plain.contains(FAN_OUT_PART_INPUT));
    bundle.write_source(
        "workflow.yaml",
        &plain
            .replacen(FAN_OUT_FOR_EACH, "", 1)
            .replacen(FAN_OUT_PART_INPUT, "", 1),
    );
    let build = fs::read_to_string(bundle.source_root().join("build.yaml")).unwrap();
    let part = "  part:\n    kind: text\n";
    assert!(build.contains(part), "{build}");
    bundle.write_source(
        "build.yaml",
        &build.replacen(part, "  part:\n    kind: text\n    optional: true\n", 1),
    );
    assert_eq!(published.republish(&[])["revision"]["n"], 3);
    let before = records(&second);
    let directories = run_directories(&runs);
    let refusal = upgrade_refused(
        &run_control(home, "upgrade", &second_id, &[]),
        "successor",
        &["position_unresolved", "items_unresolved"],
    );
    for diagnostic in refusal["diagnostics"].as_array().unwrap() {
        assert_eq!(diagnostic["run"], second_id.as_str(), "{refusal}");
    }
    assert_eq!(records(&second), before);
    assert_eq!(run_directories(&runs), directories);
    assert_eq!(run_record(&second)["state"], "waiting");
}

// A restart at the fan-out a run waits inside at element 2 runs the step again from its first
// element and advises `upgrade` on standard error, its `--json` document unchanged on standard
// output; a restart at another step, a refused restart and a restart of a run waiting at the
// fan-out's first element write no advisory, and the refusal leaves the run waiting.
#[test]
fn a_restart_at_a_fan_out_waiting_past_its_first_element_advises_upgrade() {
    let published = PublishedWaitTree::fan_out();
    let home = Some(&published.home);
    let waits_at_element = |run: &Path, item: u64| {
        assert_eq!(run_record(run)["state"], "waiting");
        let wait = read_json(&run.join("wait.json"));
        assert_eq!(wait["kind"], "answer", "{wait}");
        assert_eq!(
            wait["step"],
            serde_json::json!(["build", {"item": item}]),
            "{wait}"
        );
    };
    let restarted_at = |output: &Output, item: u64| {
        let terminal = completed(output);
        assert_eq!(
            terminal["command"], "useful workflow run upgrade",
            "{terminal}"
        );
        assert_eq!(terminal["outcome"], "waiting", "{terminal}");
        let successor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
        waits_at_element(&successor, item);
        (successor, String::from_utf8(output.stderr.clone()).unwrap())
    };
    let restart = |id: &str, step: &str, first_verdict: &str| {
        let original_root = published.bundle.execution_root();
        let clean_root = original_root.with_file_name(format!("restart-{id}"));
        fs::create_dir(&clean_root).unwrap();
        for name in [
            "verdict-design.txt",
            "parts.json",
            "verdict-build-b",
            "verdict-build-c",
            "verdict-merge.txt",
        ] {
            fs::copy(original_root.join(name), clean_root.join(name)).unwrap();
        }
        fs::write(clean_root.join("verdict-build-a"), first_verdict).unwrap();
        run_control(
            home,
            "upgrade",
            id,
            &[
                "--from",
                step,
                "--execution-root",
                clean_root.to_str().unwrap(),
            ],
        )
    };
    let restarted = |output: &Output| restarted_at(output, 2);
    let advises = |stderr: &str| stderr.contains("useful workflow run upgrade");
    let terminal = completed(&published.create(&[]));
    let predecessor = PathBuf::from(terminal["runDirectory"].as_str().unwrap());
    waits_at_element(&predecessor, 2);
    let predecessor_id = run_record(&predecessor)["id"].as_str().unwrap().to_owned();

    let (successor, stderr) = restarted(&restart(&predecessor_id, "build", "built"));
    assert_eq!(
        ordinals_of(&successor.join("children/build")),
        ["000001", "000002"]
    );
    let advisory = stderr
        .lines()
        .find(|line| advises(line))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(advisory.contains("build"), "{advisory}");
    assert!(advisory.contains('2'), "{advisory}");
    assert_eq!(stderr.lines().filter(|line| advises(line)).count(), 1);

    let successor_id = run_record(&successor)["id"].as_str().unwrap().to_owned();
    let before = records(&successor);
    let refused = run_control(home, "upgrade", &successor_id, &["--from", "nosuch"]);
    upgrade_from_refused(&refused, "continuation", "continuation_definition_invalid");
    assert!(!advises(&String::from_utf8_lossy(&refused.stderr)));
    assert_eq!(records(&successor), before);
    waits_at_element(&successor, 2);

    let (third, stderr) = restarted(&restart(&successor_id, "design", "built"));
    assert!(!advises(&stderr), "{stderr}");

    // A run waiting at the first element is where the restart starts anyway: once the first
    // part blocks, the restart that leaves element 2 advises and the one that leaves element 1
    // does not.
    let restart_at_build = |run: &Path| {
        let id = run_record(run)["id"].as_str().unwrap().to_owned();
        restarted_at(&restart(&id, "build", "blocked"), 1)
    };
    let (fourth, stderr) = restart_at_build(&third);
    assert!(advises(&stderr), "{stderr}");
    let (_, stderr) = restart_at_build(&fourth);
    assert!(!advises(&stderr), "{stderr}");
}

/// A root whose `design` stage child plans and then routes, and whose physically failed
/// child waits for a repair at `design` itself (SC-CONTINUE-10). `design` maps the resolving
/// control's `notes`, and the root exports the child's `plan`.
pub(super) const STAGE_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    inputs:
      notes:
        ref: wait.notes
    on:
      planned: exit.landed
      failed:
        wait: repair
        then: design
exports:
  plan:
    ref: outputs.design.plan
";

/// The stage tree's root fanning `design` out over its `parts` input, one element per part,
/// each continuing to `merge` once it plans.
const STAGE_FAN_OUT_ROOT: &str = "schemaVersion: 1
programs: [bin]
inputs:
  parts:
    kind: json
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    forEach: inputs.parts
    inputs:
      part:
        ref: item.name
    on:
      planned: merge
      failed:
        wait: repair
        then: design
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      landed: exit.landed
      failed: exit.failed
";

/// The stage tree's root whose failed `design` waits for a repair that continues at an
/// earlier `setup` stage instead.
const STAGE_SETUP_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  setup:
    kind: workflow
    workflow: merge.yaml
    on:
      landed: design
      failed: exit.failed
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: exit.landed
      failed:
        wait: repair
        then: setup
";

/// The stage tree's root whose first `review` stage waits for an approval that a hand-back
/// continues at `design`, which maps the hand-back's `notes` and whose physically failed child
/// waits for a repair at `design` itself (SC-CONTINUE-14).
const STAGE_HAND_BACK_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  review:
    kind: workflow
    workflow: merge.yaml
    on:
      landed:
        wait: approval
        then: merge
        onHandBack: design
      failed: exit.failed
  design:
    kind: workflow
    workflow: design.yaml
    inputs:
      notes:
        ref: wait.notes
    on:
      planned: merge
      failed:
        wait: repair
        then: design
  merge:
    kind: workflow
    workflow: merge.yaml
    on:
      landed: exit.landed
      failed: exit.failed
";

/// The stage child: `read` and `plan` produce text outputs, `route` reads the plan and
/// succeeds only once the workspace's plan file reads `fenced`, `effect` runs after it, and
/// the `close` finalizer fails while `close-fails` exists. `findings` is an optional
/// object-schema JSON input no root maps, and `unused` a profile no step uses.
const STAGE_TREE_DESIGN: &str = "schemaVersion: 1
agentProfiles:
  unused:
    harness:
      kind: pi
      config:
        model: fixture/model
        thinking: low
inputs:
  part:
    kind: text
    optional: true
  notes:
    kind: text
    optional: true
  findings:
    kind: json
    optional: true
    schema: findings.schema.json
outcomes: [planned, failed]
outcome:
  from: outputs.route.verdict
  onFailure: failed
steps:
  read:
    kind: cmd
    command:
      argv: [stage, read]
    outputs:
      text:
        kind: text
        from: path
        path: read.txt
  plan:
    kind: cmd
    inputs:
      read:
        ref: outputs.read.text
    command:
      argv: [stage, plan]
    outputs:
      text:
        kind: text
        from: path
        path: plan.txt
  route:
    kind: cmd
    inputs:
      plan:
        ref: outputs.plan.text
      part:
        ref: inputs.part
      findings:
        ref: inputs.findings
      notes:
        ref: inputs.notes
    command:
      argv: [stage, route]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict.txt
  effect:
    kind: cmd
    dependsOn: [route]
    inputs:
      part:
        ref: inputs.part
    command:
      argv: [stage, effect]
finalizers:
  close:
    kind: cmd
    command:
      argv: [stage, close]
exports:
  plan:
    ref: outputs.plan.text
";

const STAGE_TREE_MERGE: &str = "schemaVersion: 1
outcomes: [landed, failed]
outcome:
  from: outputs.decide.verdict
  onFailure: failed
steps:
  decide:
    kind: cmd
    command:
      argv: [sh, -c, printf landed > verdict-merge.txt]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict-merge.txt
";

/// `stage STEP` counts its runs in `count-<STEP>`; `plan` and `route` record the value they
/// received as `seen-read[-<part>]` and `seen-plan[-<part>]`, and `route` the `notes` it
/// received, when it has any, as `seen-notes[-<part>]`; `route` then exits 71 while
/// `host-down[-<part>]` exists, and requires the omitted `findings` to read `null` and
/// `plan[-<part>].md` to read `fenced`; `effect` appends one line to `effects`. Counts,
/// observations and the `route-blocked[-<part>]` signal live outside the execution root.
const STAGE_TREE_PROGRAM: &str = "#!/bin/sh
set -eu
fixture=FIXTURE_DIR
count=$(($(cat \"$fixture/count-$1\" 2>/dev/null || printf 0) + 1))
printf '%s' \"$count\" > \"$fixture/count-$1\"
part=$(cat \"${USEFUL_STEP_INPUTS:-/nonexistent}/values/part\" 2>/dev/null || true)
suffix=${part:+-$part}
case \"$1\" in
  read) printf 'read-%s' \"$count\" > read.txt ;;
  plan)
    cat \"$USEFUL_STEP_INPUTS/values/read\" > \"$fixture/seen-read$suffix\"
    printf 'plan-%s' \"$count\" > plan.txt ;;
  route)
    cat \"$USEFUL_STEP_INPUTS/values/plan\" > \"$fixture/seen-plan$suffix\"
    test ! -e \"$USEFUL_STEP_INPUTS/values/notes\" ||
      cat \"$USEFUL_STEP_INPUTS/values/notes\" > \"$fixture/seen-notes$suffix\"
    test ! -e \"$fixture/host-down$suffix\" || exit 71
    test \"$(cat \"$USEFUL_STEP_INPUTS/values/findings\")\" = null
    test ! -e \"$fixture/route-blocked$suffix\"
    grep -qx fenced \"plan$suffix.md\"
    printf planned > verdict.txt ;;
  effect) printf 'effect%s\\n' \"$suffix\" >> effects ;;
  close) test ! -e \"$fixture/close-fails\" ;;
esac
";

pub(super) fn stage_tree(root: &str) -> TreeBundle {
    let bundle = TreeBundle::new(root);
    bundle.write_source("design.yaml", STAGE_TREE_DESIGN);
    bundle.write_source("merge.yaml", STAGE_TREE_MERGE);
    bundle.write_source(
        "findings.schema.json",
        r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}"#,
    );
    bundle.write_fixture_program("bin/stage", STAGE_TREE_PROGRAM);
    bundle
}

/// The stage tree under `root`, one of the stage roots, whose `design` routes `host_failed`
/// to `{wait: host, then: design, limit: 2, else: {wait: repair, then: design}}` and whose
/// `requires.check` is `host-check`, healthy once the fixture holds `healthy`
/// (SC-CONTINUE-15). The child's `route` exits 71, an infrastructure exit code, while
/// `host-down[-<part>]` exists, after `read` and `plan` succeeded.
fn host_stage_tree(root: &str) -> TreeBundle {
    const PROGRAMS: &str = "programs: [bin]\n";
    const REPAIR: &str = "      failed:\n        wait: repair\n        then: design\n";
    assert!(root.contains(PROGRAMS) && root.contains(REPAIR), "{root}");
    let root = root
        .replacen(
            PROGRAMS,
            "programs: [bin]\nrequires:\n  check:\n    argv: [host-check]\n",
            1,
        )
        .replacen(
            REPAIR,
            &format!(
                "{REPAIR}      host_failed:\n        wait: host\n        then: design\n        limit: 2\n        else:\n          wait: repair\n          then: design\n"
            ),
            1,
        );
    let bundle = stage_tree(&root);
    bundle.write_source(
        "design.yaml",
        &STAGE_TREE_DESIGN
            .replacen(
                "outcomes: [planned, failed]\n",
                "outcomes: [planned, failed, host_failed]\n",
                1,
            )
            .replacen(
                "  onFailure: failed\n",
                "  onFailure: failed\n  onInfrastructure: host_failed\n",
                1,
            )
            .replacen(
                "  route:\n    kind: cmd\n",
                "  route:\n    kind: cmd\n    infrastructureExitCodes: [71]\n",
                1,
            ),
    );
    bundle.write_fixture_program(
        "bin/host-check",
        "#!/bin/sh\nfixture=FIXTURE_DIR\ntest -e \"$fixture/healthy\"\n",
    );
    bundle
}

/// A root whose `design` stage waits for a repair when its child fails, and whose child
/// fails at `plan`, the step its one export `plan` reads: `route`, which writes the child's
/// verdict, is blocked behind it. The stage declares `outcome` and `plan` and commits
/// `outcome` alone.
pub(super) fn unexported_stage_tree() -> TreeBundle {
    let bundle = TreeBundle::new(
        "schemaVersion: 1
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: exit.landed
      failed:
        wait: repair
        then: design
",
    );
    bundle.write_source(
        "design.yaml",
        "schemaVersion: 1
outcomes: [planned, failed]
outcome:
  from: outputs.route.verdict
  onFailure: failed
steps:
  plan:
    kind: cmd
    command:
      argv: [sh, -c, exit 1]
    outputs:
      text:
        kind: text
        from: path
        path: plan.txt
  route:
    kind: cmd
    dependsOn: [plan]
    command:
      argv: [sh, -c, printf planned > verdict.txt]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict.txt
exports:
  plan:
    ref: outputs.plan.text
",
    );
    bundle
}

fn finalizing_stage_tree(failed_edge: &str, route_command: &str) -> TreeBundle {
    let bundle = TreeBundle::new(&format!(
        "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  design:
    kind: workflow
    workflow: design.yaml
    on:
      planned: exit.landed
      failed: {failed_edge}
finalizers:
  cleanup:
    kind: cmd
    command:
      argv: [cleanup]
"
    ));
    bundle.write_fixture_program(
        "bin/cleanup",
        "#!/bin/sh\nprintf cleaned >> FIXTURE_DIR/cleanup.txt\n",
    );
    bundle.write_fixture_program(
        "bin/is-repaired",
        "#!/bin/sh\ntest -f FIXTURE_DIR/repaired\n",
    );
    bundle.write_source(
        "design.yaml",
        &format!(
            "schemaVersion: 1
outcomes: [planned, failed]
outcome:
  from: outputs.route.verdict
  onFailure: failed
steps:
  route:
    kind: cmd
    command:
      argv: [sh, -c, '{route_command}']
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict.txt
"
        ),
    );
    bundle
}

#[test]
fn a_repair_wait_of_a_workflow_with_finalizers_publishes_no_finalization_and_runs_no_cleanup() {
    let bundle = finalizing_stage_tree(
        "{wait: repair, then: design}",
        "is-repaired && printf planned > verdict.txt",
    );
    let marker = bundle.fixture_dir().join("cleanup.txt");
    let destination = bundle.result("wait-before-finalization");
    let output = isolated_command(&bundle.args(&destination))
        .candidate_output()
        .unwrap();
    let waiting = completed(&output);
    assert_eq!(waiting["outcome"], "waiting", "{waiting}");
    assert_eq!(waiting["wait"]["kind"], "repair", "{waiting}");
    let result = &waiting["result"];
    assert!(result.get("finalization").is_none(), "{result}");
    assert_eq!(step_states(result), states(&[("design", "succeeded")]));
    let run = fs::canonicalize(&destination).unwrap();
    let published = attempt_result(&run, 1);
    assert!(published.get("finalization").is_none(), "{published}");
    assert!(!marker.exists());

    let mut plain_args = bundle.args(&bundle.result("plain-wait-before-finalization"));
    let format = plain_args.iter_mut().find(|arg| *arg == "--json").unwrap();
    *format = "--plain".to_owned();
    let plain = isolated_command(&plain_args).candidate_output().unwrap();
    assert!(plain.status.success(), "{plain:?}");
    let summary = String::from_utf8(plain.stdout).unwrap();
    assert!(summary.contains("ordinary phase"), "{summary}");
    assert!(!summary.contains("finalization phase"), "{summary}");
    assert!(!marker.exists());

    fs::write(bundle.fixture_dir().join("repaired"), "").unwrap();
    let finished = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(finished["outcome"], "succeeded", "{finished}");
    assert_eq!(finished["result"]["finalization"]["trigger"], "succeeded");
    assert_eq!(fs::read_to_string(marker).unwrap(), "cleaned");
}

#[test]
fn a_continued_attempt_of_a_workflow_with_finalizers_publishes_no_finalization() {
    let bundle = finalizing_stage_tree("{then: design, limit: 1, else: exit.failed}", "exit 1");
    let destination = bundle.result("continue-before-finalization");
    let output = isolated_command(&bundle.args(&destination))
        .candidate_output()
        .unwrap();
    let documents = chained(&output);
    assert_eq!(documents.len(), 2, "{documents:?}");
    assert_eq!(documents[0]["outcome"], "continued");
    assert!(documents[0]["result"].get("finalization").is_none());
    assert_eq!(documents[1]["attemptNumber"], 2);
    assert_eq!(
        documents[1]["result"]["finalization"]["trigger"],
        "succeeded"
    );
    assert_eq!(
        fs::read_to_string(bundle.fixture_dir().join("cleanup.txt")).unwrap(),
        "cleaned"
    );
}

/// How often each of `read`, `plan` and `route` ran.
fn stage_counts(fixture: &Path) -> [u32; 3] {
    ["read", "plan", "route"].map(|step| {
        fs::read_to_string(fixture.join(format!("count-{step}")))
            .map_or(0, |count| count.parse().unwrap())
    })
}

/// Creates the stage tree's run with `args`, which waits for a repair: its directory and wait.
fn repair_waiting_stage(
    bundle: &TreeBundle,
    name: &str,
    args: &[&str],
) -> (PathBuf, serde_json::Value) {
    stage_waiting_on(bundle, name, args, "repair")
}

/// `repair_waiting_stage` for a run that waits on a wait of `kind`.
fn stage_waiting_on(
    bundle: &TreeBundle,
    name: &str,
    args: &[&str],
    kind: &str,
) -> (PathBuf, serde_json::Value) {
    let destination = bundle.result(name);
    let terminal = completed(
        &isolated_command(&bundle.args(&destination))
            .args(args)
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(terminal["outcome"], "waiting", "{terminal}");
    assert_eq!(terminal["wait"]["kind"], kind, "{terminal}");
    (
        fs::canonicalize(&destination).unwrap(),
        terminal["wait"].clone(),
    )
}

/// The last document a chaining `retry` or `resume` wrote; it exited 0.
fn last_document(output: &Output) -> serde_json::Value {
    chained(output).pop().unwrap()
}

/// The published result of attempt `attempt` of the run at `run`.
pub(super) fn attempt_result(run: &Path, attempt: u64) -> serde_json::Value {
    read_json(&run.join(format!("attempts/{attempt:06}/result/result.json")))
}

/// Each step's id and state in a published result.
pub(super) fn step_states(result: &serde_json::Value) -> Vec<(String, String)> {
    result["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            (
                step["id"].as_str().unwrap().to_owned(),
                step["state"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

pub(super) fn states(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(id, state)| ((*id).to_owned(), (*state).to_owned()))
        .collect()
}

/// Every file under `directory` but the run lock, by relative path, with its bytes.
pub(super) fn file_tree(directory: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                pending.push(path);
            } else if path.file_name().is_some_and(|name| name != "run.lock") {
                let relative = path.strip_prefix(directory).unwrap().to_owned();
                files.insert(relative, fs::read(&path).unwrap_or_default());
            }
        }
    }
    files
}

// SC-CONTINUE-10: a repair retry continues the physically failed child in place: the same
// child's next attempts inherit `read` and `plan` from attempt 1, re-execute `route` and
// `effect` with reason `retry`, and the parent lands with the child's export; the profile
// replacement of the last retry resolves the child's re-executed attempt.
#[test]
fn a_repair_retry_continues_the_failed_child_without_repeating_its_completed_steps() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    fs::write(root.join("plan.md"), "fenced").unwrap();
    fs::write(fixture.join("route-blocked"), "").unwrap();
    let (run, wait) = repair_waiting_stage(&bundle, "repaired", &[]);
    assert_eq!(wait["payload"]["child"], "children/design/000001", "{wait}");
    let child = run.join("children/design/000001");
    let child_id = run_record(&child)["id"].clone();
    let first_attempt = file_tree(&child.join("attempts/000001"));
    assert_eq!(stage_counts(&fixture), [1, 1, 1]);

    // Unrepaired, the retry continues the same child, whose route fails again.
    let waiting = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(waiting["outcome"], "waiting", "{waiting}");
    assert_eq!(
        waiting["wait"]["payload"]["child"],
        "children/design/000001"
    );
    assert_eq!(stage_counts(&fixture), [1, 1, 2]);
    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(attempt_count(&child), 2);

    // Remove the external failure signal. The checkout still matches the entry and
    // `route` receives the inherited output.
    fs::remove_file(fixture.join("route-blocked")).unwrap();
    let replacement = bundle.result("replacement.json");
    fs::create_dir_all(replacement.parent().unwrap()).unwrap();
    fs::write(
        &replacement,
        serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 1,
            "agentProfiles": {"unused": {"harness": {
                "kind": "claude_code",
                "config": {"model": "fixture/claude", "effort": "low"}
            }}}
        }))
        .unwrap(),
    )
    .unwrap();
    let output = run_control(
        None,
        "retry",
        &run,
        &["--agent-profiles", replacement.to_str().unwrap()],
    );
    let terminal = last_document(&output);
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(terminal["result"]["continuation"]["reason"], "retry");
    let export = Path::new(terminal["resultDirectory"].as_str().unwrap()).join(
        terminal["result"]["exports"]["plan"]["path"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(fs::read_to_string(export).unwrap(), "plan-1", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(attempt_count(&run), 3);

    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(run_record(&child)["id"], child_id);
    assert_eq!(run_record(&child)["outcome"], "planned");
    assert_eq!(attempt_count(&child), 3);
    for attempt in [2, 3] {
        let result = attempt_result(&child, attempt);
        assert_eq!(result["continuation"]["reason"], "retry", "{result}");
        assert_eq!(
            result["continuation"]["reexecutedSteps"],
            serde_json::json!(["route", "effect"]),
            "{result}"
        );
    }
    let last = attempt_result(&child, 3);
    assert_eq!(last["outcome"], "succeeded", "{last}");
    assert_eq!(
        step_states(&last),
        states(&[
            ("read", "inherited"),
            ("plan", "inherited"),
            ("route", "succeeded"),
            ("effect", "succeeded"),
        ])
    );
    assert_eq!(
        last["workflow"]["agentProfileReplacement"]["profiles"]["unused"]["harness"]["kind"],
        "claude_code",
        "{last}"
    );
    assert_eq!(stage_counts(&fixture), [1, 1, 3]);
    assert_eq!(
        fs::read_to_string(fixture.join("seen-read")).unwrap(),
        "read-1"
    );
    assert_eq!(
        fs::read_to_string(fixture.join("seen-plan")).unwrap(),
        "plan-1"
    );
    assert_eq!(
        fs::read_to_string(root.join("effects")).unwrap(),
        "effect\n"
    );
    // The child's first attempt and its retained outputs are unchanged.
    assert_eq!(file_tree(&child.join("attempts/000001")), first_attempt);
}

// SC-CONTINUE-15: a stage whose later step fails on its host waits for the host; while the
// check fails `resume` holds the wait and changes nothing, and once it passes the same child's
// attempt 2 inherits `read` and `plan` and re-executes `route` and `effect` with reason `host`,
// and the run lands. A `retry` of the host wait continues the same child with reason `retry`.
#[test]
fn a_resolved_host_wait_continues_the_failed_child_without_repeating_its_completed_steps() {
    for leaf in ["resume", "retry"] {
        let bundle = host_stage_tree(STAGE_TREE_ROOT);
        let root = bundle.execution_root();
        let fixture = bundle.fixture_dir();
        fs::write(root.join("plan.md"), "fenced").unwrap();
        fs::write(fixture.join("host-down"), "").unwrap();
        let (run, wait) = stage_waiting_on(&bundle, leaf, &[], "host");
        assert_eq!(wait["payload"]["child"], "children/design/000001", "{wait}");
        assert_eq!(
            run_record(&run)["edges"],
            serde_json::json!({"design.host_failed": 1})
        );
        let child = run.join("children/design/000001");
        let child_id = run_record(&child)["id"].clone();
        assert_eq!(stage_counts(&fixture), [1, 1, 1]);
        fs::remove_file(fixture.join("host-down")).unwrap();

        let terminal = if leaf == "resume" {
            // While the check fails the wait holds and the run directory is unchanged.
            let before = file_tree(&run);
            let output = resume(&run);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let held = last_document(&output);
            assert_eq!(held["outcome"], "waiting", "{held}");
            assert_eq!(file_tree(&run), before);
            fs::write(fixture.join("healthy"), "").unwrap();
            completed(&resume(&run))
        } else {
            last_document(&run_control(None, "retry", &run, &[]))
        };
        let reason = if leaf == "resume" { "host" } else { "retry" };
        assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
        assert_eq!(terminal["result"]["continuation"]["reason"], reason);
        assert_eq!(run_record(&run)["outcome"], "landed");
        assert_eq!(attempt_count(&run), 2);

        assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
        assert_eq!(run_record(&child)["id"], child_id);
        assert_eq!(run_record(&child)["outcome"], "planned");
        assert_eq!(attempt_count(&child), 2);
        let result = attempt_result(&child, 2);
        assert_eq!(result["continuation"]["reason"], reason, "{result}");
        assert_eq!(
            result["continuation"]["reexecutedSteps"],
            serde_json::json!(["route", "effect"]),
            "{result}"
        );
        assert_eq!(
            step_states(&result),
            states(&[
                ("read", "inherited"),
                ("plan", "inherited"),
                ("route", "succeeded"),
                ("effect", "succeeded"),
            ])
        );
        assert_eq!(stage_counts(&fixture), [1, 1, 2]);
        assert_eq!(
            fs::read_to_string(fixture.join("seen-plan")).unwrap(),
            "plan-1"
        );
    }
}

// SC-CONTINUE-20: at a fan-out's second element the retry continues that element's child; the
// first element is not run again and the third runs once, after the repaired second plans.
#[test]
fn a_repair_retry_continues_the_failed_fan_out_element_before_the_next() {
    let bundle = stage_tree(STAGE_FAN_OUT_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    for part in ["a", "b", "c"] {
        fs::write(root.join(format!("plan-{part}.md")), "fenced").unwrap();
    }
    fs::write(fixture.join("route-blocked-b"), "").unwrap();
    let (run, wait) = repair_waiting_stage(
        &bundle,
        "fan-out",
        &[
            "--input-json",
            "parts",
            r#"[{"name":"a"},{"name":"b"},{"name":"c"}]"#,
        ],
    );
    assert_eq!(wait["step"], serde_json::json!(["design", {"item": 2}]));
    assert_eq!(wait["payload"]["child"], "children/design/000002/000001");
    assert!(!run.join("children/design/000003").exists());
    assert_eq!(stage_counts(&fixture), [2, 2, 2]);

    fs::remove_file(fixture.join("route-blocked-b")).unwrap();
    let terminal = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    let element = |n: &str| run.join("children/design").join(n);
    for n in ["000001", "000002", "000003"] {
        assert_eq!(ordinals_of(&element(n)), ["000001"], "element {n}");
    }
    assert_eq!(attempt_count(&element("000001").join("000001")), 1);
    assert_eq!(attempt_count(&element("000002").join("000001")), 2);
    assert_eq!(attempt_count(&element("000003").join("000001")), 1);
    assert_eq!(stage_counts(&fixture), [3, 3, 4]);
    assert_eq!(
        fs::read_to_string(fixture.join("seen-plan-b")).unwrap(),
        "plan-2"
    );
    assert_eq!(
        fs::read_to_string(root.join("effects")).unwrap(),
        "effect-a\neffect-b\neffect-c\n"
    );
}

// A host wait at a fan-out's second element, resolved by the condition, continues that
// element's failed child in place before the third element runs; the first element is not
// run again.
#[test]
fn a_resolved_host_wait_continues_the_failed_fan_out_element_before_the_next() {
    let bundle = host_stage_tree(STAGE_FAN_OUT_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    for part in ["a", "b", "c"] {
        fs::write(root.join(format!("plan-{part}.md")), "fenced").unwrap();
    }
    fs::write(fixture.join("host-down-b"), "").unwrap();
    let (run, wait) = stage_waiting_on(
        &bundle,
        "host-fan-out",
        &[
            "--input-json",
            "parts",
            r#"[{"name":"a"},{"name":"b"},{"name":"c"}]"#,
        ],
        "host",
    );
    assert_eq!(wait["step"], serde_json::json!(["design", {"item": 2}]));
    assert_eq!(wait["payload"]["child"], "children/design/000002/000001");
    assert!(!run.join("children/design/000003").exists());
    assert_eq!(stage_counts(&fixture), [2, 2, 2]);

    fs::remove_file(fixture.join("host-down-b")).unwrap();
    fs::write(fixture.join("healthy"), "").unwrap();
    let terminal = completed(&resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    let element = |n: &str| run.join("children/design").join(n);
    for n in ["000001", "000002", "000003"] {
        assert_eq!(ordinals_of(&element(n)), ["000001"], "element {n}");
    }
    assert_eq!(attempt_count(&element("000001").join("000001")), 1);
    assert_eq!(attempt_count(&element("000002").join("000001")), 2);
    assert_eq!(attempt_count(&element("000003").join("000001")), 1);
    let result = attempt_result(&element("000002").join("000001"), 2);
    assert_eq!(result["continuation"]["reason"], "host", "{result}");
    assert_eq!(stage_counts(&fixture), [3, 3, 4]);
    assert_eq!(
        fs::read_to_string(fixture.join("seen-plan-b")).unwrap(),
        "plan-2"
    );
    assert_eq!(
        fs::read_to_string(root.join("effects")).unwrap(),
        "effect-a\neffect-b\neffect-c\n"
    );
}

/// The `failedChild` of a run of the stage tree that waits for a repair at `design`, whose
/// child at `child` failed at `route`: the step's entries in the run document's result and in
/// `state.json`, the wait's payload in the document and in `wait.json`, and the status and
/// view documents, which validate against their schemas, carry the one record, `succeeded`
/// beside it.
fn failed_stage_record(
    bundle: &TreeBundle,
    name: &str,
    args: &[&str],
    child: &str,
) -> serde_json::Value {
    let destination = bundle.result(name);
    let document = completed(
        &isolated_command(&bundle.args(&destination))
            .args(args)
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(document["outcome"], "waiting", "{document}");
    assert_eq!(document["wait"]["kind"], "repair", "{document}");
    let run = fs::canonicalize(&destination).unwrap();
    let wait = &document["wait"];
    let child = read_json(&run.join(child).join("attempts/000001/result/result.json"));
    assert_eq!(child["outcome"], "failed", "{child}");
    assert_eq!(child["primaryIssue"]["node"]["id"], "route", "{child}");

    let entry = step(&document["result"]["steps"], "design");
    assert_eq!(entry["state"], "succeeded", "{entry}");
    let record = entry["failedChild"].clone();
    assert_eq!(record["outcome"], "failed", "{record}");
    assert_eq!(record["primaryIssue"], child["primaryIssue"], "{record}");

    let state = read_json(&run.join("state.json"));
    let progress = step(&state["attempts"][0]["progress"]["steps"], "design");
    assert_eq!(progress["state"], "succeeded", "{progress}");
    assert_eq!(progress["failedChild"], record, "{progress}");
    assert_eq!(wait["payload"]["failedChild"], record, "{wait}");
    assert_eq!(&read_json(&run.join("wait.json")), wait);

    let (_, status) = super::workflow_status::status_json(&run);
    assert!(
        super::workflow_status::status_schema().is_valid(&status),
        "{status}"
    );
    assert_eq!(
        step(
            &status["state"]["attempts"][0]["progress"]["steps"],
            "design"
        )["failedChild"],
        record
    );
    // The schema bounds the closed record to a `succeeded` entry.
    let position = status["state"]["attempts"][0]["progress"]["steps"]
        .as_array()
        .unwrap()
        .iter()
        .position(|entry| entry["id"] == "design")
        .unwrap();
    let pointer = format!("/state/attempts/0/progress/steps/{position}");
    for (member, value) in [
        ("state", serde_json::json!("running")),
        ("failedChild", {
            let mut open = record.clone();
            open["unknown"] = serde_json::json!(1);
            open
        }),
    ] {
        let mut invalid = status.clone();
        invalid.pointer_mut(&pointer).unwrap()[member] = value;
        assert!(
            !super::workflow_status::status_schema().is_valid(&invalid),
            "{member}"
        );
    }
    let view = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert!(view.status.success(), "{view:?}");
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert!(
        super::workflow_view::workflow_view_schema().is_valid(&view),
        "{view}"
    );
    assert_eq!(
        step(&view["result"]["steps"], "design")["failedChild"],
        record
    );
    record
}

// A stage whose child's result is `failed` stays `succeeded` and records the child's outcome and
// primary issue; a fan-out's record names the element whose child ended the step, and a plain
// step's names none.
#[test]
fn a_stage_whose_child_failed_records_the_childs_primary_issue() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    fs::write(bundle.execution_root().join("plan.md"), "unfenced").unwrap();
    let record = failed_stage_record(&bundle, "failed-stage", &[], "children/design/000001");
    assert!(record.get("item").is_none(), "{record}");

    let bundle = stage_tree(STAGE_FAN_OUT_ROOT);
    let root = bundle.execution_root();
    fs::write(root.join("plan-a.md"), "fenced").unwrap();
    fs::write(root.join("plan-b.md"), "unfenced").unwrap();
    let record = failed_stage_record(
        &bundle,
        "failed-element",
        &["--input-json", "parts", r#"[{"name":"a"},{"name":"b"}]"#],
        "children/design/000002/000001",
    );
    assert_eq!(record["item"], 2, "{record}");
}

/// The words of the summary row whose first column is `node` in the human stream `stream`;
/// progress records, which start with their timestamp, are not rows.
pub(super) fn summary_row(stream: &[u8], node: &str) -> Vec<String> {
    let stream = String::from_utf8_lossy(stream);
    let summary = stream
        .rsplit_once("── summary")
        .unwrap_or_else(|| panic!("no summary in {stream}"))
        .1;
    summary
        .lines()
        .map(|line| {
            line.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .find(|words| words.first().is_some_and(|word| word == node))
        .unwrap_or_else(|| panic!("no {node} row in {summary}"))
}

/// The words of the summary's `wait:` line in the human stream `stream`.
pub(super) fn summary_wait_line(stream: &[u8]) -> Vec<String> {
    let stream = String::from_utf8_lossy(stream);
    stream
        .lines()
        .find(|line| line.starts_with("wait:"))
        .unwrap_or_else(|| panic!("no wait line in {stream}"))
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

// A stage whose child's result is `failed` completes with a `failed` record naming the child's
// failing node after that node's own `failed` record, its summary row reads `failed`, and the wait
// line names the failed stage's failing node; a fan-out names the element.
#[test]
fn a_stage_whose_child_failed_is_shown_failed_in_the_stream_and_summary() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    fs::write(bundle.execution_root().join("plan.md"), "unfenced").unwrap();
    let destination = bundle.result("failed-stage");
    let output = isolated_command(&bundle.args(&destination))
        .candidate_output()
        .unwrap();
    let document = completed(&output);
    assert_eq!(document["wait"]["kind"], "repair", "{document}");
    let records = progress_records(&output.stderr);
    assert!(
        !records
            .iter()
            .any(|record| record.scope == "design" && record.token == "done"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let child = progress_position(&records, "design.route", "failed");
    let stage = progress_position(&records, "design", "failed");
    assert!(child < stage, "{child} {stage}");
    assert!(
        records[stage]
            .detail
            .iter()
            .any(|word| word == "design.route"),
        "{:?}",
        records[stage].detail
    );
    let row = summary_row(&output.stderr, "design");
    assert_eq!(row.get(2).map(String::as_str), Some("failed"), "{row:?}");
    let wait = summary_wait_line(&output.stderr);
    for word in ["repair", "design.route"] {
        assert!(wait.iter().any(|seen| seen == word), "{word} {wait:?}");
    }

    let bundle = stage_tree(STAGE_FAN_OUT_ROOT);
    let root = bundle.execution_root();
    fs::write(root.join("plan-a.md"), "fenced").unwrap();
    fs::write(root.join("plan-b.md"), "unfenced").unwrap();
    let destination = bundle.result("failed-element");
    let output = isolated_command(&bundle.args(&destination))
        .args(["--input-json", "parts", r#"[{"name":"a"},{"name":"b"}]"#])
        .candidate_output()
        .unwrap();
    completed(&output);
    let records = progress_records(&output.stderr);
    let stage = progress_position(&records, "design", "failed");
    assert!(
        records[stage]
            .detail
            .iter()
            .any(|word| word == "design[2].route"),
        "{:?}",
        records[stage].detail
    );
    let row = summary_row(&output.stderr, "design");
    assert_eq!(row.get(2).map(String::as_str), Some("failed"), "{row:?}");
    let wait = summary_wait_line(&output.stderr);
    assert!(
        wait.iter().any(|seen| seen == "design[2].route"),
        "{wait:?}"
    );
}

/// The plain output of `useful workflow run show` of the run at `run`, which exits 0.
pub(super) fn plain_status(run: &Path) -> String {
    let status = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        run.to_string_lossy().into_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    String::from_utf8(status.stdout).unwrap()
}

/// The words of the line directly under the `wait:` line of the plain status `status`, which
/// starts with the key `failed stage:`.
pub(super) fn failed_stage_line(status: &str) -> Vec<String> {
    let mut lines = status.lines().skip_while(|line| !line.starts_with("wait:"));
    assert!(lines.next().is_some(), "no wait line in {status}");
    let line = lines.next().unwrap_or_default();
    assert!(line.starts_with("failed stage:"), "{status}");
    line.split_whitespace().map(str::to_owned).collect()
}

// The plain status of a run waiting at a stage whose child failed names, under its wait
// line, the stage, the child's outcome and its failing node with the node's phase and
// code; a fan-out names the element.
#[test]
fn run_status_names_the_failed_stage_under_its_wait_line() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    fs::write(bundle.execution_root().join("plan.md"), "unfenced").unwrap();
    let (run, _) = repair_waiting_stage(&bundle, "failed-stage-status", &[]);
    let line = failed_stage_line(&plain_status(&run));
    for word in ["design", "design.route", "execution", "command_exit"] {
        assert!(line.iter().any(|seen| seen == word), "{word} {line:?}");
    }

    let bundle = stage_tree(STAGE_FAN_OUT_ROOT);
    let root = bundle.execution_root();
    fs::write(root.join("plan-a.md"), "fenced").unwrap();
    fs::write(root.join("plan-b.md"), "unfenced").unwrap();
    let (run, _) = repair_waiting_stage(
        &bundle,
        "failed-element-status",
        &["--input-json", "parts", r#"[{"name":"a"},{"name":"b"}]"#],
    );
    let line = failed_stage_line(&plain_status(&run));
    assert!(
        line.iter().any(|seen| seen == "design[2].route"),
        "{line:?}"
    );
}

/// The plain output of `useful workflow run view` of the run at `run`, which exits 0.
pub(super) fn plain_view(run: &Path) -> String {
    let view = isolated_command(&[
        "workflow".to_owned(),
        "run".to_owned(),
        "view".to_owned(),
        run.to_string_lossy().into_owned(),
        "--plain".to_owned(),
    ])
    .candidate_output()
    .unwrap();
    assert_eq!(view.status.code(), Some(0), "{view:?}");
    String::from_utf8(view.stdout).unwrap()
}

fn checked_json_view(
    run: &Path,
    options: &[&str],
    schema: &jsonschema::Validator,
) -> serde_json::Value {
    let output = isolated_command(&view_args(run, options))
        .candidate_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let view = json(&output);
    assert!(schema.is_valid(&view), "{view}");
    view
}

/// The fields, split on ` · `, of the plain view's row for the node `node`.
pub(super) fn view_row(view: &str, node: &str) -> Vec<String> {
    let prefix = format!("- node {node} ·");
    view.lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no {node} row in {view}"))
        .split(" · ")
        .map(str::to_owned)
        .collect()
}

/// The count of the state `state` on the plain view's `terminal counts:` line.
fn terminal_count(view: &str, state: &str) -> usize {
    let line = view
        .lines()
        .find_map(|line| line.strip_prefix("terminal counts: "))
        .unwrap_or_else(|| panic!("no terminal counts in {view}"));
    line.split(" · ")
        .find_map(|field| {
            let (count, name) = field.split_once(' ')?;
            (name == state).then(|| count.parse().unwrap())
        })
        .unwrap_or_else(|| panic!("no {state} count in {line}"))
}

/// Whether some field of the view row `row` has the word `word`.
fn row_names(row: &[String], word: &str) -> bool {
    row.iter()
        .any(|field| field.split_whitespace().any(|seen| seen == word))
}

// The plain view of a run waiting at a stage whose child failed shows the stage `failed`,
// names the child's failing node in its detail and counts the stage failed, not succeeded;
// a fan-out names the element.
#[test]
fn run_view_shows_a_stage_whose_child_failed_as_failed() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    fs::write(bundle.execution_root().join("plan.md"), "unfenced").unwrap();
    let (run, _) = repair_waiting_stage(&bundle, "failed-stage-view", &[]);
    let view = plain_view(&run);
    let row = view_row(&view, "design");
    assert!(row.iter().any(|field| field == "state failed"), "{row:?}");
    assert!(row_names(&row, "design.route"), "{row:?}");
    assert_eq!(terminal_count(&view, "failed"), 1, "{view}");
    assert_eq!(terminal_count(&view, "succeeded"), 0, "{view}");

    let bundle = stage_tree(STAGE_FAN_OUT_ROOT);
    let root = bundle.execution_root();
    fs::write(root.join("plan-a.md"), "fenced").unwrap();
    fs::write(root.join("plan-b.md"), "unfenced").unwrap();
    let (run, _) = repair_waiting_stage(
        &bundle,
        "failed-element-view",
        &["--input-json", "parts", r#"[{"name":"a"},{"name":"b"}]"#],
    );
    let row = view_row(&plain_view(&run), "design");
    assert!(row.iter().any(|field| field == "state failed"), "{row:?}");
    assert!(row_names(&row, "design[2].route"), "{row:?}");
}

// The plain view counts the outputs a stage committed, not the ones it declares: a stage
// whose child failed at the step its one export reads committed its outcome alone.
#[test]
fn run_view_counts_the_outputs_a_stage_committed() {
    let bundle = unexported_stage_tree();
    let (run, _) = repair_waiting_stage(&bundle, "unexported-stage-view", &[]);
    let row = view_row(&plain_view(&run), "design");
    assert!(row.iter().any(|field| field == "state failed"), "{row:?}");
    assert!(
        row.iter().any(|field| field == "1 output committed"),
        "{row:?}"
    );
}

/// Runs the terminal interface until the run is released, then quits and reads its summary.
#[cfg(target_os = "linux")]
fn terminal_attempt_summary(bundle: &TreeBundle, destination: &Path) -> String {
    let args = bundle
        .args(destination)
        .into_iter()
        .filter(|arg| arg != "--json")
        .collect::<Vec<_>>();
    let mut terminal = TerminalSession::start(&args);

    let status_args = [
        "workflow".to_owned(),
        "run".to_owned(),
        "show".to_owned(),
        destination.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ];
    let settled = poll_until(
        "the result to be published and the run released, or the interface to exit",
        || {
            if let Some(exit) = terminal.try_wait() {
                return Err(format!("the interface exited on its own with {exit}"));
            }
            let mut command = isolated_command(&status_args);
            let output = command.output().unwrap();
            let settled = output
                .status
                .success()
                .then(|| serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap())
                .is_some_and(|status| {
                    status["recovery"] == serde_json::json!({"status": "settled"})
                });
            if settled {
                crate::record_command(&command, None, &output);
            }
            Ok(settled)
        },
        |observation| !matches!(observation, Ok(false)),
    );
    if let Err(error) = settled {
        let exit = terminal.finish();
        panic!("{error}: {exit:?}");
    }

    terminal.wait_for("the released interface offers q", |screen| {
        screen.alternate() && screen.contains("q quit")
    });
    terminal.press(b"q");
    let exit = terminal.finish();
    assert_eq!(exit.status.code(), Some(0), "{exit:?}");
    assert!(exit.last_alternate.is_some(), "{exit:?}");
    assert!(!exit.primary.alternate(), "{exit:?}");
    exit.primary.text()
}

// The terminal interface finishes a run whose stage committed its outcome and left its
// declared export unavailable: the result is published, the run is released and `q` ends the
// command with 0 and the plain summary.
#[cfg(target_os = "linux")]
#[test]
fn terminal_interface_finishes_a_run_whose_stage_left_an_export_uncommitted() {
    let bundle = unexported_stage_tree();
    let destination = bundle.result("unexported-stage-tui");
    let summary = terminal_attempt_summary(&bundle, &destination);
    let row = summary_row(summary.as_bytes(), "design");
    assert_eq!(row.get(2).map(String::as_str), Some("failed"), "{row:?}");
    assert!(
        destination
            .join("attempts/000001/result/result.json")
            .is_file()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_interface_finishes_a_repair_wait_of_a_workflow_with_finalizers() {
    let bundle = finalizing_stage_tree(
        "{wait: repair, then: design}",
        "is-repaired && printf planned > verdict.txt",
    );
    let destination = bundle.result("wait-before-finalization-tui");
    let summary = terminal_attempt_summary(&bundle, &destination);
    let row = summary_row(summary.as_bytes(), "design");
    assert_eq!(row.get(2).map(String::as_str), Some("failed"), "{row:?}");
    assert!(!bundle.fixture_dir().join("cleanup.txt").exists());
    let published = attempt_result(&destination, 1);
    assert!(published.get("finalization").is_none(), "{published}");
}

// Each fan-out element's child steps reach the parent's progress stream scoped by the
// element, the first element's before the second's.
#[test]
fn a_fan_out_childs_step_states_are_scoped_by_their_element() {
    let bundle = stage_tree(STAGE_FAN_OUT_ROOT);
    for part in ["a", "b"] {
        fs::write(
            bundle.execution_root().join(format!("plan-{part}.md")),
            "fenced",
        )
        .unwrap();
    }
    let destination = bundle.result("scoped");
    let output = isolated_command(&bundle.args(&destination))
        .args(["--input-json", "parts", r#"[{"name":"a"},{"name":"b"}]"#])
        .candidate_output()
        .unwrap();
    assert_eq!(completed(&output)["outcome"], "succeeded");
    let records = progress_records(&output.stderr);
    assert!(
        progress_position(&records, "design[1].read", "start")
            < progress_position(&records, "design[2].read", "start")
    );
}

/// What a refused repair continuation must leave as it was: the parent's records, its child
/// directories, the child's attempts, the counters and the workspace's files.
struct StageSnapshot {
    attempts: usize,
    children: Vec<String>,
    child: std::collections::BTreeMap<PathBuf, Vec<u8>>,
    workspace: std::collections::BTreeMap<PathBuf, Vec<u8>>,
    fixture: std::collections::BTreeMap<PathBuf, Vec<u8>>,
}

impl StageSnapshot {
    fn take(run: &Path, root: &Path, fixture: &Path) -> Self {
        Self {
            attempts: attempt_count(run),
            children: ordinals_of(&run.join("children/design")),
            child: file_tree(&run.join("children/design/000001/attempts")),
            workspace: file_tree(root),
            fixture: file_tree(fixture),
        }
    }

    fn assert_unchanged(&self, run: &Path, root: &Path, fixture: &Path, case: &str) {
        assert_eq!(attempt_count(run), self.attempts, "{case}");
        assert_eq!(
            ordinals_of(&run.join("children/design")),
            self.children,
            "{case}"
        );
        assert_eq!(
            file_tree(&run.join("children/design/000001/attempts")),
            self.child,
            "{case}"
        );
        assert_eq!(file_tree(root), self.workspace, "{case}");
        assert_eq!(file_tree(fixture), self.fixture, "{case}");
        assert_eq!(run_record(run)["state"], "waiting", "{case}");
        assert!(run.join("wait.json").exists(), "{case}");
    }
}

/// Rewrites the JSON file at `path` with `change`, making it writable first.
fn rewrite_json(path: &Path, change: impl FnOnce(&mut serde_json::Value)) {
    let mut document = read_json(path);
    change(&mut document);
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
}

/// The retained carrier of the child's first `plan` output, the one value of its first
/// attempt that holds exactly `plan-1`.
fn plan_carrier(child: &Path) -> PathBuf {
    let attempt = child.join("attempts/000001");
    let carriers = file_tree(&attempt)
        .into_iter()
        .filter(|(path, bytes)| path.starts_with("values") && bytes == b"plan-1")
        .map(|(path, _)| attempt.join(path))
        .collect::<Vec<_>>();
    assert_eq!(carriers.len(), 1, "{carriers:?}");
    carriers.into_iter().next().unwrap()
}

// A retry whose wait names a child the run does not own for that step, or whose child's
// record, tree or retained outputs do not match, is refused before the parent's wait is
// consumed: no child step runs, no attempt begins and no file changes, and the recorded
// retry control still resolves the wait for a later resume.
#[test]
fn a_repair_retry_refuses_an_unowned_or_altered_child() {
    type Alteration = fn(&Path, &Path);
    let cases: [(&str, Alteration, Option<&str>); 7] = [
        (
            "another ordinal",
            |run, _| {
                rewrite_json(&run.join("wait.json"), |wait| {
                    wait["payload"]["child"] = "children/design/000002".into();
                });
            },
            Some("continuation_definition_invalid"),
        ),
        (
            "an escaping locator",
            |run, _| {
                rewrite_json(&run.join("wait.json"), |wait| {
                    wait["payload"]["child"] = "children/design/../design/000001".into();
                });
            },
            Some("continuation_definition_invalid"),
        ),
        (
            "another parent step",
            |_, child| {
                rewrite_json(&child.join("run.json"), |record| {
                    record["parent"]["step"] = "review".into();
                });
            },
            Some("continuation_definition_invalid"),
        ),
        (
            "another child workflow",
            |_, child| {
                rewrite_json(&child.join("run.json"), |record| {
                    record["workflow"] = "merge.yaml".into();
                });
            },
            Some("continuation_definition_invalid"),
        ),
        (
            "a changed tree copy",
            |_, child| {
                let design = child.join("workflow/tree/design.yaml");
                fs::set_permissions(design.parent().unwrap(), fs::Permissions::from_mode(0o700))
                    .unwrap();
                fs::set_permissions(&design, fs::Permissions::from_mode(0o600)).unwrap();
                let mut bytes = fs::read(&design).unwrap();
                bytes.extend_from_slice(b"# changed\n");
                fs::write(&design, bytes).unwrap();
            },
            Some("tree_copy_modified"),
        ),
        (
            "a changed retained output",
            |_, child| {
                let carrier = plan_carrier(child);
                fs::set_permissions(&carrier, fs::Permissions::from_mode(0o600)).unwrap();
                fs::write(&carrier, "plan-9").unwrap();
            },
            None,
        ),
        (
            "a missing retained output",
            |_, child| {
                let carrier = plan_carrier(child);
                fs::set_permissions(carrier.parent().unwrap(), fs::Permissions::from_mode(0o700))
                    .unwrap();
                fs::remove_file(carrier).unwrap();
            },
            None,
        ),
    ];
    for (case, alter, code) in cases {
        let (bundle, run) = repair_retry_refusal_fixture(case);
        alter(&run, &run.join("children/design/000001"));
        assert_repair_retry_refused(
            &run,
            bundle.execution_root(),
            &bundle.fixture_dir(),
            case,
            code,
        );
    }
}

#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_repair_retry_refuses_a_live_child_until_its_owner_releases_it() {
    let case = "a live child lock";
    let (bundle, run) = repair_retry_refusal_fixture(case);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    let child = run.join("children/design/000001");
    let held = crate::HeldRuns::hold(&[&child]);
    assert_repair_retry_refused(&run, root, &fixture, case, Some("run_locked"));

    // Once the lock is released, the recorded control continues the same child.
    drop(held);
    let terminal = completed(&resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{case}: {terminal}");
    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(attempt_count(&child), 2, "{case}");
    assert_eq!(stage_counts(&fixture), [1, 1, 2], "{case}");
}

fn repair_retry_refusal_fixture(case: &str) -> (TreeBundle, PathBuf) {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    fs::write(root.join("plan.md"), "fenced").unwrap();
    fs::write(fixture.join("route-blocked"), "").unwrap();
    fs::write(root.join("sentinel"), case).unwrap();
    let (run, _) = repair_waiting_stage(&bundle, "refused", &[]);
    fs::remove_file(fixture.join("route-blocked")).unwrap();
    (bundle, run)
}

fn assert_repair_retry_refused(
    run: &Path,
    root: &Path,
    fixture: &Path,
    case: &str,
    code: Option<&str>,
) {
    let before = StageSnapshot::take(run, root, fixture);
    let output = run_control(None, "retry", run, &[]);
    assert_eq!(output.status.code(), Some(1), "{case}: {output:?}");
    if let Some(code) = code {
        let document = json(&output);
        assert_eq!(document["outcome"], "rejected", "{case}: {document}");
        assert_eq!(
            document["diagnostics"][0]["code"], code,
            "{case}: {document}"
        );
    }
    before.assert_unchanged(run, root, fixture, case);
    assert_eq!(stage_counts(fixture), [1, 1, 1], "{case}");
    assert_eq!(control_count(run), 1, "{case}");
}

// The inputs the waiting step would map for the child must be the ones its run retained; a
// resolving control whose `notes` change them is refused before the parent's wait is consumed,
// and once the inputs are restored the recorded control continues the same child.
#[test]
fn a_repair_continuation_refuses_changed_mapped_inputs() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    fs::write(root.join("plan.md"), "fenced").unwrap();
    fs::write(fixture.join("route-blocked"), "").unwrap();
    let (run, wait) = repair_waiting_stage(&bundle, "changed-inputs", &[]);
    let child = run.join("children/design/000001");
    let mut control = serde_json::json!({
        "source": "um",
        "event": "control.retry",
        "run": run_record(&run)["id"],
        "by": OPERATOR,
        "at": "2026-11-07T12:00:00Z",
        "wait": wait_id(&wait),
        "payload": {"notes": "changed"},
    });
    assert_eq!(control_count(&run), 0);
    fs::create_dir(run.join("controls")).unwrap();
    fs::set_permissions(run.join("controls"), fs::Permissions::from_mode(0o700)).unwrap();
    let control_path = run.join("controls/0001-retry.json");
    fs::write(&control_path, serde_json::to_vec(&control).unwrap()).unwrap();
    fs::remove_file(fixture.join("route-blocked")).unwrap();
    let before = StageSnapshot::take(&run, root, &fixture);

    let output = resume(&run);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refusal = json(&output);
    assert_eq!(refusal["outcome"], "rejected", "{refusal}");
    assert_eq!(
        refusal["diagnostics"][0]["code"], "continuation_inputs_unsatisfied",
        "{refusal}"
    );
    before.assert_unchanged(&run, root, &fixture, "changed inputs");
    assert_eq!(stage_counts(&fixture), [1, 1, 1]);
    assert_eq!(control_count(&run), 1);

    control["payload"] = serde_json::json!({});
    fs::write(&control_path, serde_json::to_vec(&control).unwrap()).unwrap();
    let terminal = completed(&resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(attempt_count(&child), 2);
    assert_eq!(stage_counts(&fixture), [1, 1, 2]);
}

/// The notes `handed_back_repair_waiting` hands back: several lines, the last ended.
const HAND_BACK_NOTES: &str = "Tighten the plan.\n\n- keep the fence\n- name the part\n";

/// Creates the hand-back stage tree's run, which waits for approval after `review`, hands it
/// back with `HAND_BACK_NOTES` and resumes it, so that the `design` child receives the notes,
/// fails at `route` while the external failure signal is set, and the run waits for a
/// repair naming that child: the run's directory and that wait.
fn handed_back_repair_waiting(bundle: &TreeBundle, name: &str) -> (PathBuf, serde_json::Value) {
    fs::write(bundle.execution_root().join("plan.md"), "fenced").unwrap();
    fs::write(bundle.fixture_dir().join("route-blocked"), "").unwrap();
    handed_back_waiting(bundle, name, "repair")
}

/// `handed_back_repair_waiting` for a `design` child that fails as the execution root
/// leaves it, the run waiting on a wait of `kind` naming that child.
fn handed_back_waiting(
    bundle: &TreeBundle,
    name: &str,
    kind: &str,
) -> (PathBuf, serde_json::Value) {
    let fixture = bundle.fixture_dir();
    let destination = bundle.result(name);
    let approval = completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    assert_eq!(approval["wait"]["kind"], "approval", "{approval}");
    let run = fs::canonicalize(&destination).unwrap();
    recorded(
        &run_control(
            None,
            "hand-back",
            &run,
            &["--notes", HAND_BACK_NOTES, "--record-only"],
        ),
        "hand-back",
        &run,
    );
    let waiting = completed(&resume(&run));
    assert_eq!(waiting["outcome"], "waiting", "{waiting}");
    assert_eq!(waiting["wait"]["kind"], kind, "{waiting}");
    assert_eq!(waiting["wait"]["then"], "design", "{waiting}");
    assert_eq!(
        waiting["wait"]["payload"]["child"], "children/design/000001",
        "{waiting}"
    );
    assert_eq!(stage_counts(&fixture), [1, 1, 1]);
    assert_eq!(
        fs::read(fixture.join("seen-notes")).unwrap(),
        HAND_BACK_NOTES.as_bytes()
    );
    (run, waiting["wait"].clone())
}

/// Asserts that the hand-back stage tree's run at `run` landed after continuing its one
/// `design` child in place: the child's last attempt, `attempts`, with `read` and `plan`
/// inherited, re-ran only `route` and `effect` with continuation `reason`, and `route` read
/// the hand-back's notes again.
fn continued_with_the_hand_back_notes(run: &Path, fixture: &Path, reason: &str, attempts: u64) {
    assert_eq!(run_record(run)["outcome"], "landed");
    let child = run.join("children/design/000001");
    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(attempt_count(&child), usize::try_from(attempts).unwrap());
    let result = attempt_result(&child, attempts);
    assert_eq!(result["continuation"]["reason"], reason, "{result}");
    assert_eq!(
        step_states(&result),
        states(&[
            ("read", "inherited"),
            ("plan", "inherited"),
            ("route", "succeeded"),
            ("effect", "succeeded"),
        ])
    );
    assert_eq!(
        stage_counts(fixture),
        [1, 1, u32::try_from(attempts).unwrap()]
    );
    assert_eq!(
        fs::read(fixture.join("seen-notes")).unwrap(),
        HAND_BACK_NOTES.as_bytes()
    );
}

// SC-CONTINUE-14, SC-CONTINUE-24: a repair retry of a stage a hand-back started keeps the
// hand-back's `wait.notes` for that stage, so the step maps the inputs its failed child retained
// and the same child continues, re-running only its failed step, which reads the notes again; a
// retry whose own payload carries other notes is still refused before the wait is consumed, and
// continues the same child once they are gone.
#[test]
fn a_repair_retry_of_a_handed_back_stage_keeps_the_hand_back_notes() {
    let bundle = stage_tree(STAGE_HAND_BACK_ROOT);
    let fixture = bundle.fixture_dir();
    let (run, _) = handed_back_repair_waiting(&bundle, "retried");
    fs::remove_file(fixture.join("seen-notes")).unwrap();
    fs::remove_file(fixture.join("route-blocked")).unwrap();
    let terminal = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    continued_with_the_hand_back_notes(&run, &fixture, "retry", 2);

    // A retry recorded with other notes changes the step's mapped inputs.
    let bundle = stage_tree(STAGE_HAND_BACK_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    let (run, wait) = handed_back_repair_waiting(&bundle, "changed");
    fs::remove_file(fixture.join("seen-notes")).unwrap();
    fs::remove_file(fixture.join("route-blocked")).unwrap();
    append_control(
        &run,
        &control(
            &run,
            "control.retry",
            Some(&wait),
            serde_json::json!({"notes": "Something else entirely."}),
        ),
    );
    let controls = control_count(&run);
    assert_eq!(controls, 2);
    let control_path = run.join("controls/0002-retry.json");
    assert!(control_path.is_file());
    let before = StageSnapshot::take(&run, root, &fixture);

    let output = resume(&run);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let refusal = json(&output);
    assert_eq!(refusal["outcome"], "rejected", "{refusal}");
    assert_eq!(
        refusal["diagnostics"][0]["code"], "continuation_inputs_unsatisfied",
        "{refusal}"
    );
    before.assert_unchanged(&run, root, &fixture, "other notes");
    assert_eq!(stage_counts(&fixture), [1, 1, 1]);
    assert_eq!(control_count(&run), controls);

    rewrite_json(&control_path, |control| {
        control["payload"] = serde_json::json!({});
    });
    let terminal = completed(&resume(&run));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    continued_with_the_hand_back_notes(&run, &fixture, "retry", 2);
}

// A host wait at a stage a hand-back started, resolved by the condition, keeps the hand-back's
// `wait.notes` for that stage, so the step maps the inputs its failed child retained and the same
// child continues rather than being refused `continuation_inputs_unsatisfied`; so it does after two
// host waits in a row.
#[test]
fn a_resolved_host_wait_of_a_handed_back_stage_keeps_the_hand_back_notes() {
    for waits in [1, 2] {
        let bundle = host_stage_tree(STAGE_HAND_BACK_ROOT);
        let root = bundle.execution_root();
        let fixture = bundle.fixture_dir();
        fs::write(root.join("plan.md"), "fenced").unwrap();
        fs::write(fixture.join("host-down"), "").unwrap();
        let (run, _) = handed_back_waiting(&bundle, &format!("host-{waits}"), "host");
        fs::write(fixture.join("healthy"), "").unwrap();
        if waits == 2 {
            // The host is healthy but the step fails on it again: the same child waits again.
            let waiting = completed(&resume(&run));
            assert_eq!(waiting["wait"]["kind"], "host", "{waiting}");
            assert_eq!(
                waiting["wait"]["payload"]["child"], "children/design/000001",
                "{waiting}"
            );
            assert_eq!(
                run_record(&run)["edges"],
                serde_json::json!({"design.host_failed": 2})
            );
        }
        fs::remove_file(fixture.join("seen-notes")).unwrap();
        fs::remove_file(fixture.join("host-down")).unwrap();
        let terminal = completed(&resume(&run));
        assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
        continued_with_the_hand_back_notes(&run, &fixture, "host", waits + 1);
    }
}

// This child's steps run in the execution root. If its path resolves elsewhere, automatic
// continuation refuses. Naming the new root starts a fresh child there.
#[test]
fn a_repair_retry_in_another_execution_root_starts_a_fresh_child() {
    let bundle = stage_tree(STAGE_TREE_ROOT);
    let root = bundle.execution_root().to_owned();
    fs::write(root.join("plan.md"), "unfenced").unwrap();
    let (run, _) = repair_waiting_stage(&bundle, "other-root", &[]);
    fs::write(root.join("sentinel"), "original").unwrap();
    let original = root.with_file_name("execution-original");
    let replacement = root.with_file_name("execution-replacement");
    fs::rename(&root, &original).unwrap();
    fs::create_dir(&replacement).unwrap();
    fs::write(replacement.join("plan.md"), "fenced").unwrap();
    std::os::unix::fs::symlink(&replacement, &root).unwrap();
    let workspace = file_tree(&original);

    let output = run_control(None, "retry", &run, &[]);
    let refusal = json(&output);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        refusal["diagnostics"][0]["code"], "continuation_execution_root_unavailable",
        "{refusal}"
    );
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(ordinals_of(&run.join("children/design")), ["000001"]);
    assert_eq!(stage_counts(&bundle.fixture_dir()), [1, 1, 1]);

    let mut args = continue_command(&run);
    args.extend([
        "--execution-root".to_owned(),
        replacement.to_string_lossy().into_owned(),
    ]);
    let terminal = completed(&isolated_command(&args).candidate_output().unwrap());
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        ordinals_of(&run.join("children/design")),
        ["000001", "000002"]
    );
    assert_eq!(stage_counts(&bundle.fixture_dir()), [2, 2, 2]);
    assert_eq!(file_tree(&original), workspace);
    assert_eq!(
        fs::read_to_string(original.join("sentinel")).unwrap(),
        "original"
    );
}

/// `useful workflow run resume RUN --json`.
fn continue_command(run: &Path) -> Vec<String> {
    vec![
        "workflow".to_owned(),
        "run".to_owned(),
        "resume".to_owned(),
        run.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ]
}

// A repair wait that continues at another step runs that step and the failed stage afresh,
// as a new stage evaluation.
#[test]
fn a_repair_retry_targeting_another_step_runs_fresh_children() {
    let bundle = stage_tree(STAGE_SETUP_ROOT);
    let root = bundle.execution_root();
    let fixture = bundle.fixture_dir();
    fs::write(root.join("plan.md"), "fenced").unwrap();
    initialize_git_repository(root);
    git(root, &["add", "plan.md"]);
    git(root, &["commit", "--quiet", "-m", "starting plan"]);
    fs::write(fixture.join("route-blocked"), "").unwrap();
    let (run, wait) = repair_waiting_stage(&bundle, "setup", &[]);
    assert_eq!(wait["then"], "setup");
    fs::remove_file(fixture.join("route-blocked")).unwrap();
    let terminal = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(
        ordinals_of(&run.join("children/setup")),
        ["000001", "000002"]
    );
    assert_eq!(
        ordinals_of(&run.join("children/design")),
        ["000001", "000002"]
    );
    assert_eq!(stage_counts(&fixture), [2, 2, 2]);
}

// A child whose ordinary steps all succeeded and whose required finalizer failed leaves no
// unfinished step to continue from, so the retry is refused rather than starting the stage
// afresh or continuing nothing.
#[test]
fn a_repair_retry_refuses_a_child_that_failed_only_in_its_finalizer() {
    for handover in [false, true] {
        let bundle = stage_tree(STAGE_TREE_ROOT);
        let root = bundle.execution_root();
        let fixture = bundle.fixture_dir();
        fs::write(root.join("plan.md"), "fenced").unwrap();
        fs::write(fixture.join("close-fails"), "").unwrap();
        let (run, _) = repair_waiting_stage(&bundle, "finalizer", &[]);
        let before = StageSnapshot::take(&run, root, &fixture);
        let replacement = tempfile::tempdir().unwrap();
        fs::write(replacement.path().join("plan.md"), "fenced").unwrap();
        let starting_files = file_tree(replacement.path());
        let args: &[&str] = if handover {
            &[
                "--execution-root",
                replacement.path().to_str().unwrap(),
                "--handover",
            ]
        } else {
            &[]
        };
        let output = run_control(None, "retry", &run, args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(
            json(&output)["diagnostics"][0]["code"],
            "continuation_definition_invalid"
        );
        before.assert_unchanged(&run, root, &fixture, "finalizer");
        assert_eq!(file_tree(replacement.path()), starting_files);
        assert_eq!(
            fs::read_to_string(root.join("effects")).unwrap(),
            "effect\n"
        );
    }
}

/// The root workflow fixture of the engineering lifecycle, whose `release` control trigger
/// cancels on a departure to `$canceled` and withdraws otherwise.
const ENGINEERING_ROOT: &str = include_str!("../fixtures/workflow/v1/valid/root-workflow.yaml");

/// The claim's admission observation `updatedAt`, T.
const ADMITTED_AT: &str = "2026-11-10T10:00:00Z";

/// The wait tree under the engineering root's `bindings`, `triggers` and `mirror` blocks,
/// published with the engineering bindings and given the revision's resolution record, as
/// the Cloud runner materializes a revision.
struct EngineeringWaitTree {
    home: Home,
    bundle: TreeBundle,
    definition: String,
    files: tempfile::TempDir,
}

impl EngineeringWaitTree {
    fn publish() -> Self {
        Self::publish_root(WAIT_TREE_ROOT)
    }

    /// The wait tree with `root`, a root of its children, as its `workflow.yaml`, published
    /// as `publish` does.
    fn publish_root(root: &str) -> Self {
        Self::publish_under(root, ENGINEERING_ROOT)
    }

    /// `publish` with the `release` control trigger's conditional action replaced by the
    /// bare `action`.
    fn publish_releasing(action: &str) -> Self {
        let conditional = "action: {when: \"event.to == $canceled\", then: cancel, else: withdraw}";
        assert!(ENGINEERING_ROOT.contains(conditional));
        Self::publish_under(
            WAIT_TREE_ROOT,
            &ENGINEERING_ROOT.replacen(conditional, &format!("action: {action}"), 1),
        )
    }

    /// `publish_root` with the header built from `engineering`'s blocks.
    fn publish_under(root: &str, engineering: &str) -> Self {
        let (_, blocks) = engineering.split_once("\nbindings:").unwrap();
        let (blocks, _) = blocks.split_once("\ninputs:").unwrap();
        Self::publish_blocks(
            root,
            &format!("bindings:{blocks}"),
            &serde_json::json!({
                "connection": "local",
                "linearTeam": "AUTO",
                "repository": "useful-machinery/platform",
            }),
            &resolution(&[]),
        )
    }

    /// The wait tree under the nested root's integrations, `triggers` and `mirror` blocks,
    /// without its `requires.tools`, published with the nested bindings file and given the
    /// nested resolution record.
    fn publish_nested() -> Self {
        let (_, blocks) = NESTED_ROOT.split_once("\n  integrations:").unwrap();
        let (blocks, _) = blocks.split_once("\ninputs:").unwrap();
        Self::publish_blocks(
            WAIT_TREE_ROOT,
            &format!("requires:\n  integrations:{blocks}"),
            &nested_bindings(),
            &nested_resolution(),
        )
    }

    /// The wait tree with `root` as its `workflow.yaml` under a header of `blocks`, published
    /// with the bindings file `bindings` and given the resolution record `resolution`.
    fn publish_blocks(
        root: &str,
        blocks: &str,
        bindings: &serde_json::Value,
        resolution: &serde_json::Value,
    ) -> Self {
        let header = format!(
            "schemaVersion: 1\nname: engineering\nsubject: ticket\n{blocks}\ninputs:\n  ticket:\n    kind: text\n  baseBranch:\n    kind: text\n    default: main\n"
        );
        let bundle = wait_tree();
        bundle.write_source(
            "workflow.yaml",
            &root.replacen("schemaVersion: 1\n", &header, 1),
        );
        let files = tempfile::tempdir().unwrap();
        let bindings_file = files.path().join("bindings.json");
        fs::write(&bindings_file, bindings.to_string()).unwrap();
        let home = Home::new();
        let report = home.json(&[
            "publish",
            bundle.source_root().to_str().unwrap(),
            "--bindings",
            bindings_file.to_str().unwrap(),
        ]);
        assert_eq!(report["outcome"], "published", "{report}");
        let definition = report["definition"]["id"].as_str().unwrap().to_owned();
        write_resolution(&home, &definition, resolution);
        Self {
            home,
            bundle,
            definition,
            files,
        }
    }

    /// `useful workflow run ARGS` under the home as `OPERATOR`, pointed at `stub`.
    fn run(&self, stub: &LinearStub, args: &[&str]) -> Output {
        self.command(stub, args).candidate_output().unwrap()
    }

    fn command(&self, stub: &LinearStub, args: &[&str]) -> std::process::Command {
        let mut full = vec!["workflow".to_owned(), "run".to_owned()];
        full.extend(args.iter().map(|arg| (*arg).to_owned()));
        let mut command = isolated_command(&full);
        command.env("USEFUL_HOME", self.home.path());
        stub.point(&mut command).env("USER", OPERATOR);
        command
    }

    /// The directory of the definition's one run.
    fn only_run(&self) -> PathBuf {
        let runs = PathBuf::from(self.home.path())
            .join("workflows")
            .join(&self.definition)
            .join("runs");
        let mut directories = fs::read_dir(&runs).unwrap();
        let run = fs::canonicalize(directories.next().unwrap().unwrap().path()).unwrap();
        assert!(directories.next().is_none());
        run
    }

    /// A run for `ticket` whose `design` waits on an answer.
    fn waiting(&self, stub: &LinearStub, ticket: &str) -> PathBuf {
        decide(&self.bundle, "design", "blocked");
        let execution_root = self.bundle.execution_root().to_str().unwrap().to_owned();
        let terminal = completed(&self.run(
            stub,
            &[
                "create",
                &self.definition,
                "--execution-root",
                &execution_root,
                "--input-text",
                "ticket",
                ticket,
                "--json",
            ],
        ));
        assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
        PathBuf::from(terminal["runDirectory"].as_str().unwrap())
    }

    /// A run for `ticket` whose `design` decides `verdict` once its held step is released:
    /// the live process, holding the run at that step.
    fn held(&self, stub: &LinearStub, ticket: &str, verdict: &str) -> LiveRun {
        self.held_with(stub, ticket, verdict, None)
    }

    /// `held` with `seam`'s variable set to its gate on the live process, when given.
    fn held_with(
        &self,
        stub: &LinearStub,
        ticket: &str,
        verdict: &str,
        seam: Option<(&str, &Path)>,
    ) -> LiveRun {
        let execution = self.bundle.execution_root();
        fs::write(execution.join("hold-design"), "").unwrap();
        decide(&self.bundle, "design", verdict);
        let execution_root = execution.to_str().unwrap().to_owned();
        let mut command = isolated_command(&[
            "workflow".to_owned(),
            "run".to_owned(),
            "create".to_owned(),
            self.definition.clone(),
            "--execution-root".to_owned(),
            execution_root,
            "--input-text".to_owned(),
            "ticket".to_owned(),
            ticket.to_owned(),
            "--json".to_owned(),
        ]);
        command
            .env("USEFUL_HOME", self.home.path())
            .env("USER", OPERATOR)
            .envs(seam)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let live = LiveRun {
            process: stub.point(&mut command).spawn_buffered().unwrap(),
            release: execution.join("release-design"),
        };
        poll_until(
            "the live run's held step",
            || execution.join("held-design").exists(),
            |held| *held,
        );
        live
    }

    /// `useful workflow run event RUN --event FILE --claim FILE --json` for a departure of
    /// `issue-1` from `Engineering` towards `to` at `updated_at`, under the claim admitted at
    /// `ADMITTED_AT` in `Engineering`.
    fn event(&self, stub: &LinearStub, run: &Path, updated_at: &str, to: &str) -> Output {
        self.event_of(stub, run, "issue-1", updated_at, to)
    }

    /// `event` for a departure of `issue` under the same claim for `issue-1`.
    fn event_of(
        &self,
        stub: &LinearStub,
        run: &Path,
        issue: &str,
        updated_at: &str,
        to: &str,
    ) -> Output {
        let claim = serde_json::json!({
            "connection": "lc_1",
            "issue": "issue-1",
            "observation": {
                "team": "team-auto",
                "state": "state-engineering",
                "updatedAt": ADMITTED_AT,
            },
        });
        self.event_under(stub, run, issue, updated_at, to, &claim)
    }

    /// `event_of` under the claim document `claim`.
    fn event_under(
        &self,
        stub: &LinearStub,
        run: &Path,
        issue: &str,
        updated_at: &str,
        to: &str,
        claim: &serde_json::Value,
    ) -> Output {
        let event = self.files.path().join("event.json");
        fs::write(
            &event,
            serde_json::json!({
                "source": "linear",
                "event": "issue.state_left",
                "at": updated_at,
                "payload": {
                    "issue": {"id": issue, "identifier": "AUTO-1"},
                    "issueUpdatedAt": updated_at,
                    "team": "team-auto",
                    "state": "state-engineering",
                    "to": to,
                    "actor": {"id": "user-1", "type": "user"},
                },
            })
            .to_string(),
        )
        .unwrap();
        let claim_file = self.files.path().join("claim.json");
        fs::write(&claim_file, claim.to_string()).unwrap();
        self.run(
            stub,
            &[
                "event",
                run.to_str().unwrap(),
                "--event",
                event.to_str().unwrap(),
                "--claim",
                claim_file.to_str().unwrap(),
                "--json",
            ],
        )
    }
}

/// The document of `useful workflow run event` applying `action` with `outcome`, exit 0.
fn applied(output: &Output, run: &Path, action: &str, outcome: &str) -> serde_json::Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let document = json(output);
    assert_eq!(document["schemaVersion"], 1, "{document}");
    assert_eq!(document["command"], "useful workflow run event");
    assert_eq!(document["outcome"], "applied", "{document}");
    assert_eq!(document["exitStatus"], 0);
    assert_eq!(document["runDirectory"], run.to_str().unwrap());
    assert_eq!(document["run"], run_record(run)["id"]);
    assert_eq!(document["trigger"], "release", "{document}");
    assert_eq!(document["action"], action, "{document}");
    assert_eq!(document["actionOutcome"], outcome, "{document}");
    assert_eq!(document["control"]["event"], format!("control.{action}"));
    document
}

// A delivered departure acts only when it is later than the claim's admission observation, from a
// fresh read of the issue in the bound team outside the owned state, and the fresh state, not the
// event's `to`, chooses `cancel` or `withdraw`.
#[test]
fn a_delivered_departure_is_applied_from_the_fresh_issue_state() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let later = "2026-11-10T10:00:01Z";

    let run = tree.waiting(&stub, "AUTO-1");
    let controls = control_count(&run);
    stub.clear();
    let refusal = refused(
        &tree.event(&stub, &run, ADMITTED_AT, "state-canceled"),
        "event",
        "event_not_later",
    );
    assert_eq!(refusal["runDirectory"], run.to_str().unwrap());
    assert_eq!(refusal["observation"], serde_json::Value::Null, "{refusal}");
    assert_eq!(stub.operations(), Vec::<String>::new());

    let refusal = refused(
        &tree.event(&stub, &run, later, "state-canceled"),
        "event",
        "issue_in_owned_state",
    );
    assert_eq!(refusal["observation"]["state"], "state-engineering");
    assert_eq!(stub.operations(), ["IssueState"]);
    assert_eq!(control_count(&run), controls);
    assert_eq!(run_record(&run)["state"], "waiting");

    // The event says Backlog; the issue is now Canceled, so the run is canceled.
    stub.issue_state("Canceled");
    let document = applied(
        &tree.event(&stub, &run, later, "state-backlog"),
        &run,
        "cancel",
        "canceled",
    );
    assert_eq!(
        document["observation"],
        serde_json::json!({
            "team": "team-auto",
            "state": "state-canceled",
            "updatedAt": super::workflow_mirror::ISSUE_UPDATED_AT,
        })
    );
    control_file(&run, &document);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited");
    assert_eq!(record["outcome"], "canceled");

    // The event says Canceled; the issue is now in Backlog, so the run is withdrawn.
    stub.issue_state("Backlog");
    let withdrawn = tree.waiting(&stub, "AUTO-2");
    applied(
        &tree.event(&stub, &withdrawn, later, "state-canceled"),
        &withdrawn,
        "withdraw",
        "withdrawn",
    );
    assert_eq!(run_record(&withdrawn)["outcome"], "withdrawn");

    // An issue moved to another team is not the claim's to act on.
    let moved = tree.waiting(&stub, "AUTO-3");
    stub.issue_team("team-other");
    stub.issue_state("Canceled");
    let refusal = refused(
        &tree.event(&stub, &moved, later, "state-canceled"),
        "event",
        "issue_unavailable",
    );
    assert_eq!(refusal["observation"]["team"], "team-other", "{refusal}");
    assert_eq!(run_record(&moved)["state"], "waiting");
}

// A control trigger's `when` that names `$linear.canceled` reads the integration binding's
// id from the resolution record's `linear` member, so the fresh state still chooses
// `cancel` or `withdraw`.
#[test]
fn a_delivered_departure_reads_an_integration_binding_from_the_fresh_issue_state() {
    let tree = EngineeringWaitTree::publish_nested();
    let stub = LinearStub::start();
    let later = "2026-11-10T10:00:01Z";

    let run = tree.waiting(&stub, "AUTO-1");
    stub.issue_state("Canceled");
    applied(
        &tree.event(&stub, &run, later, "state-backlog"),
        &run,
        "cancel",
        "canceled",
    );
    assert_eq!(run_record(&run)["outcome"], "canceled");

    stub.issue_state("Backlog");
    let withdrawn = tree.waiting(&stub, "AUTO-2");
    applied(
        &tree.event(&stub, &withdrawn, later, "state-canceled"),
        &withdrawn,
        "withdraw",
        "withdrawn",
    );
    assert_eq!(run_record(&withdrawn)["outcome"], "withdrawn");
}

// A delivered departure acts only for the claim's issue; one whose `issue.id` is another
// issue is refused before the issue is read or the run is touched.
#[test]
fn a_delivered_departure_of_another_issue_is_refused_before_any_read() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let later = "2026-11-10T10:00:01Z";
    let run = tree.waiting(&stub, "AUTO-1");
    let controls = control_count(&run);
    // Were the event applied, the fresh state would cancel the run.
    stub.issue_state("Canceled");
    stub.clear();

    let refusal = refused(
        &tree.event_of(&stub, &run, "issue-2", later, "state-canceled"),
        "event",
        "claim_mismatch",
    );
    assert_eq!(refusal["observation"], serde_json::Value::Null, "{refusal}");
    assert_eq!(stub.operations(), Vec::<String>::new());
    assert_eq!(control_count(&run), controls);
    assert_eq!(run_record(&run)["state"], "waiting");
}

// A manual start's claim is carried with the event's own issue and no admission
// observation, so the issue comparison cannot refuse it; the missing observation does,
// `claim_invalid`, before the issue is read or the run is touched.
#[test]
fn a_delivered_departure_under_a_claim_with_no_observation_is_refused_before_any_read() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let later = "2026-11-10T10:00:01Z";
    let run = tree.waiting(&stub, "AUTO-1");
    let controls = control_count(&run);
    // Were the event applied, the fresh state would cancel the run.
    stub.issue_state("Canceled");
    stub.clear();

    let claim = serde_json::json!({"connection": "lc_1", "issue": "issue-1"});
    let refusal = refused(
        &tree.event_under(&stub, &run, "issue-1", later, "state-canceled", &claim),
        "event",
        "claim_invalid",
    );
    assert_eq!(refusal["observation"], serde_json::Value::Null, "{refusal}");
    assert_eq!(stub.operations(), Vec::<String>::new());
    assert_eq!(control_count(&run), controls);
    assert_eq!(run_record(&run)["state"], "waiting");
}

// A revision that cannot be read is `control_unavailable`, and the refusal's diagnostic keeps the
// class of its cause: a resolution record that cannot be read, one that is not of its shape, or a
// retained tree whose root does not resolve.
#[test]
fn an_unreadable_revision_refuses_the_event_with_the_class_of_its_cause() {
    let tree = EngineeringWaitTree::publish();
    let stub = LinearStub::start();
    let later = "2026-11-10T10:00:01Z";
    let run = tree.waiting(&stub, "AUTO-1");
    let controls = control_count(&run);
    stub.clear();
    let cause = |output: &Output| {
        let refusal = refused(output, "event", "control_unavailable");
        assert_eq!(refusal["observation"], serde_json::Value::Null, "{refusal}");
        refusal["diagnostics"][0]["cause"].clone()
    };

    let resolution = Path::new(tree.home.path())
        .join("workflows")
        .join(&tree.definition)
        .join("revisions/1/resolution.json");
    fs::write(&resolution, "{\"linearTeam\": ").unwrap();
    assert_eq!(
        cause(&tree.event(&stub, &run, later, "state-canceled")),
        "parse"
    );

    fs::remove_file(&resolution).unwrap();
    fs::create_dir(&resolution).unwrap();
    assert_eq!(
        cause(&tree.event(&stub, &run, later, "state-canceled")),
        "read"
    );
    fs::remove_dir(&resolution).unwrap();

    let trees = Path::new(tree.home.path()).join("trees/sha256");
    let copies = fs::read_dir(&trees)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(copies.len(), 1, "{copies:?}");
    let root = copies[0].join("workflow.yaml");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&root, "schemaVersion: 1\nsteps: [").unwrap();
    assert_eq!(
        cause(&tree.event(&stub, &run, later, "state-canceled")),
        "resolve"
    );

    assert_eq!(stub.operations(), Vec::<String>::new());
    assert_eq!(control_count(&run), controls);
    assert_eq!(run_record(&run)["state"], "waiting");
}

// A control trigger whose action is the bare `release`, not `cancel` or `withdraw`,
// refuses a departure `control_unavailable` and writes nothing.
#[test]
fn a_bare_release_action_refuses_the_event_control_unavailable_and_changes_nothing() {
    let tree = EngineeringWaitTree::publish_releasing("release");
    let stub = LinearStub::start();
    let run = tree.waiting(&stub, "AUTO-1");
    let controls = control_count(&run);
    let record = fs::read(run.join("run.json")).unwrap();
    let wait = fs::read(run.join("wait.json")).unwrap();
    // The issue has left the owned state, so the departure reaches the action.
    stub.issue_state("Backlog");

    refused(
        &tree.event(&stub, &run, "2026-11-10T10:00:01Z", "state-backlog"),
        "event",
        "control_unavailable",
    );
    assert_eq!(control_count(&run), controls);
    assert_eq!(fs::read(run.join("run.json")).unwrap(), record);
    assert_eq!(fs::read(run.join("wait.json")).unwrap(), wait);
}

/// A root whose `build` stage child runs `prepare` and then the long-running `work`, and whose
/// failed child waits for a repair at `build` itself (SC-RUNCONTROL-4, SC-CONTINUE-11).
const INTERRUPT_TREE_ROOT: &str = "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on:
      built: exit.landed
      failed:
        wait: repair
        then: build
";

const INTERRUPT_TREE_BUILD: &str = "schemaVersion: 1
outcomes: [built, failed]
outcome:
  from: outputs.work.verdict
  onFailure: failed
steps:
  prepare:
    kind: cmd
    command:
      argv: [build-step, prepare]
  work:
    kind: cmd
    dependsOn: [prepare]
    command:
      argv: [build-step, work]
    outputs:
      verdict:
        kind: text
        from: path
        path: verdict.txt
";

/// `build-step STEP` counts its runs in `count-<STEP>`; `prepare` writes the workspace file
/// `prepared`; `work`, while the fixture holds `hold-work`, writes `held-work` and
/// sleeps until `release-work` appears, then reports `built`.
const INTERRUPT_TREE_PROGRAM: &str = "#!/bin/sh
set -eu
fixture=FIXTURE_DIR
count=$(($(cat \"$fixture/count-$1\" 2>/dev/null || printf 0) + 1))
printf '%s' \"$count\" > \"$fixture/count-$1\"
case \"$1\" in
  prepare) printf 'prepared-%s' \"$count\" > prepared ;;
  work)
    if [ -e \"$fixture/hold-work\" ]; then
      : > \"$fixture/held-work\"
      while [ ! -e \"$fixture/release-work\" ]; do sleep 0.1; done
    fi
    printf built > verdict.txt ;;
esac
";

/// The interrupt tree, its `work` held.
fn interrupt_tree() -> TreeBundle {
    let bundle = TreeBundle::new(INTERRUPT_TREE_ROOT);
    bundle.write_source("build.yaml", INTERRUPT_TREE_BUILD);
    bundle.write_fixture_program("bin/build-step", INTERRUPT_TREE_PROGRAM);
    fs::write(bundle.fixture_dir().join("hold-work"), "").unwrap();
    bundle
}

/// How often `prepare` and `work` ran.
fn build_counts(fixture: &Path) -> [u32; 2] {
    ["prepare", "work"].map(|step| {
        fs::read_to_string(fixture.join(format!("count-{step}")))
            .map_or(0, |count| count.parse().unwrap())
    })
}

/// Starts the interrupt tree's run and returns its directory once its stage's `work` holds.
fn held_stage(bundle: &TreeBundle, name: &str) -> (PathBuf, LiveRun) {
    let fixture = bundle.fixture_dir();
    let destination = bundle.result(name);
    let live = LiveRun {
        process: isolated_command(&bundle.args(&destination))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: fixture.join("release-work"),
    };
    poll_until(
        "the stage's held step",
        || fixture.join("held-work").exists() && crate::probe_run_ownership(&destination),
        |held| *held,
    );
    (fs::canonicalize(&destination).unwrap(), live)
}

/// Starts a later attempt of the interrupt tree's `run` with `leaf`, once the earlier
/// attempt's process has ended, and returns it once its stage's `work` holds again.
fn held_again(fixture: &Path, leaf: &str, run: &Path, args: &[&str]) -> LiveRun {
    let held_marker = fixture.join("held-work");
    if held_marker.exists() {
        fs::remove_file(&held_marker).unwrap();
    }
    let mut later = LiveRun {
        process: control_command(None, leaf, run, args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: fixture.join("release-work"),
    };
    let held = poll_until(
        "the later attempt's held step",
        || fixture.join("held-work").exists() || later.process.try_wait().unwrap().is_some(),
        |held| *held,
    );
    assert!(
        held && fixture.join("held-work").exists(),
        "{:?}",
        later.output()
    );
    later
}

/// A published step of `result` by id.
fn result_step<'a>(result: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    result["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == id)
        .unwrap()
}

// SC-RUNCONTROL-4, SC-CONTINUE-11: SIGINT or SIGTERM to the process of a staged run interrupts
// it: the stage's running step fails `interrupted`, the root waits for a repair at the stage
// with the interruption in its payload, no control is recorded and the command exits 130 or 143;
// `retry` continues the same child from the interrupted step, `prepare` inherited and the
// workspace kept, to the run's outcome.
#[test]
fn a_signal_interrupts_a_staged_run_and_retry_continues_its_stage() {
    for (signal, status, reason) in [
        (Signal::INT, 130, "user_request"),
        (Signal::TERM, 143, "termination_request"),
    ] {
        let bundle = interrupt_tree();
        let fixture = bundle.fixture_dir();
        let (run, mut live) = held_stage(&bundle, reason);
        let output = live.signal(signal);
        assert_eq!(output.status.code(), Some(status), "{reason}: {output:?}");
        let terminal = json(&output);
        assert_eq!(terminal["outcome"], "waiting", "{terminal}");
        assert_eq!(terminal["exitStatus"], status, "{terminal}");
        let record = run_record(&run);
        assert_eq!(record["state"], "waiting", "{record}");
        assert_eq!(record["outcome"], serde_json::Value::Null, "{record}");
        let wait = read_json(&run.join("wait.json"));
        assert_eq!(wait["kind"], "repair", "{wait}");
        assert_eq!(wait["step"], serde_json::json!(["build"]), "{wait}");
        assert_eq!(
            wait["payload"]["interrupted"],
            serde_json::json!({"reason": reason, "step": "work"}),
            "{wait}"
        );
        assert_eq!(wait["payload"]["child"], "children/build/000001", "{wait}");
        assert_eq!(control_count(&run), 0);

        let child = run.join("children/build/000001");
        let child_id = run_record(&child)["id"].clone();
        assert_eq!(
            status_document(&child)["state"]["attempts"][0]["state"],
            "workflow_failed"
        );
        let first = attempt_result(&child, 1);
        let work = result_step(&first, "work");
        assert_eq!(work["state"], "failed", "{first}");
        assert_eq!(work["detail"]["phase"], "execution", "{first}");
        assert_eq!(work["detail"]["code"], "interrupted", "{first}");
        assert_eq!(build_counts(&fixture), [1, 1]);

        // SC-CONTINUE-11: the retry continues the same child at `work`.
        fs::remove_file(fixture.join("hold-work")).unwrap();
        let terminal = last_document(&run_control(None, "retry", &run, &[]));
        assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
        assert_eq!(run_record(&run)["outcome"], "landed");
        assert_eq!(ordinals_of(&run.join("children/build")), ["000001"]);
        assert_eq!(run_record(&child)["id"], child_id);
        assert_eq!(attempt_count(&child), 2);
        let second = attempt_result(&child, 2);
        assert_eq!(second["continuation"]["reason"], "retry", "{second}");
        assert_eq!(
            step_states(&second),
            states(&[("prepare", "inherited"), ("work", "succeeded")])
        );
        assert_eq!(build_counts(&fixture), [1, 2]);
        assert_eq!(
            fs::read_to_string(bundle.execution_root().join("prepared")).unwrap(),
            "prepared-1"
        );
    }
}

#[test]
fn an_attempt_interrupted_into_a_wait_stays_viewable() {
    let bundle = TreeBundle::new(
        "schemaVersion: 1
programs: [bin]
outcomes: [landed, failed]
steps:
  outer:
    kind: workflow
    workflow: outer.yaml
    on:
      done: exit.landed
      failed: exit.failed
",
    );
    bundle.write_source(
        "outer.yaml",
        "schemaVersion: 1
outcomes: [done, failed]
steps:
  build:
    kind: workflow
    workflow: build.yaml
    on:
      built: exit.done
      failed:
        wait: repair
        then: build
",
    );
    bundle.write_source("build.yaml", INTERRUPT_TREE_BUILD);
    bundle.write_fixture_program("bin/build-step", INTERRUPT_TREE_PROGRAM);
    let hold_work = bundle.fixture_dir().join("hold-work");
    fs::write(&hold_work, "").unwrap();

    let (run, mut live) = held_stage(&bundle, "interrupted-into-a-wait");
    let output = live.signal(Signal::INT);
    assert_eq!(output.status.code(), Some(130), "{output:?}");

    let outer = run.join("children/outer/000001");
    let schema = workflow_view_schema();
    for dir in [&run, &outer] {
        let state = read_json(&dir.join("state.json"));
        assert_eq!(
            state["attempts"][0]["cancellation"]["reason"],
            "user_request"
        );
        assert!(attempt_result(dir, 1)["cancellation"].is_null());

        let view = checked_json_view(dir, &["--json"], &schema);
        assert_eq!(view["attemptNumber"], 1, "{view}");
        assert_eq!(view["result"]["outcome"], "waiting", "{view}");
        assert!(view["result"].get("cancellation").is_none(), "{view}");
        plain_view(dir);
    }

    let leaf = outer.join("children/build/000001");
    let view = checked_json_view(&leaf, &["--json"], &schema);
    assert_eq!(view["attemptNumber"], 1, "{view}");
    assert_eq!(view["result"]["outcome"], "failed", "{view}");
    assert_eq!(
        view["result"]["cancellation"]["reason"], "user_request",
        "{view}"
    );
    let result_path = leaf.join("attempts/000001/result/result.json");
    let original_result = fs::read(&result_path).unwrap();
    let mut result = attempt_result(&leaf, 1);
    result.as_object_mut().unwrap().remove("cancellation");
    write_attempt_json(&result_path, &result);
    assert_view_error(
        &json_view_error(&leaf),
        &schema,
        "published_result_invalid",
        None,
    );
    fs::write(result_path, original_result).unwrap();

    fs::remove_file(hold_work).unwrap();
    let terminal = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    for dir in [&run, &outer] {
        let view = checked_json_view(dir, &["--json", "--attempt", "1"], &schema);
        assert_eq!(view["attemptNumber"], 1, "{view}");
        assert_eq!(view["result"]["outcome"], "waiting", "{view}");
    }

    let state_path = run.join("state.json");
    let mut state = read_json(&state_path);
    state["attempts"][1]["cancellation"] = state["attempts"][0]["cancellation"].clone();
    write_attempt_json(&state_path, &state);
    let view = checked_json_view(&run, &["--json"], &schema);
    assert_eq!(view["attemptNumber"], 2, "{view}");
    assert_eq!(view["result"]["outcome"], "succeeded", "{view}");
}

// SIGINT or SIGTERM to an `upgrade`, with or without `--from`, before its successor's run
// directory exists ends the command with 130 or 143 and creates no successor, so none is left
// `canceled`: the predecessor still waits, unchanged and holding its subject, and the same
// command later moves it. The command is held between its inspection and the predecessor's
// lock.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_signal_before_a_successor_exists_leaves_the_predecessor_waiting() {
    let from: &[&str] = &["--from", "review"];
    for (leaf, args, signal, status) in [
        ("upgrade", from, Signal::INT, 130),
        ("upgrade", &[], Signal::TERM, 143),
    ] {
        let published = PublishedWaitTree::with_subject();
        let home = Some(&published.home);
        decide(&published.bundle, "review", "approve");
        let (predecessor, id) = published.waiting_for(&published.definition, "AUTO-1");
        let review = published.bundle.source_root().join("review.yaml");
        let changed = format!("{}# revision 2\n", fs::read_to_string(&review).unwrap());
        published.bundle.write_source("review.yaml", &changed);
        assert_eq!(published.republish(&[])["revision"]["n"], 2);
        let before = records(&predecessor);

        let gate = published.bundle.result("successor-lock-gate");
        let output =
            signalled_at_lock_gate(control_command(home, leaf, &id, args), &gate, signal, || {});

        assert_eq!(output.status.code(), Some(status), "{leaf}: {output:?}");
        assert_eq!(run_directories(predecessor.parent().unwrap()), 1);
        assert_eq!(records(&predecessor), before);
        assert_eq!(run_record(&predecessor)["state"], "waiting");
        assert_eq!(control_count(&predecessor), 0);

        let moved = run_control(home, leaf, &id, args);
        assert!(moved.status.success(), "{leaf}: {moved:?}");
        assert_eq!(run_record(&predecessor)["outcome"], "superseded");
    }
}

/// Spawns `command` held at the run lock gate `gate` (`USEFUL_TEST_RUN_LOCK_GATE`); once it has
/// inspected the run, calls `at_gate`, sends it `signal`, opens the gate and returns its
/// output.
fn signalled_at_lock_gate(
    command: std::process::Command,
    gate: &Path,
    signal: Signal,
    at_gate: impl FnOnce(),
) -> Output {
    signalled_at_gate(
        command,
        ("USEFUL_TEST_RUN_LOCK_GATE", "inspected"),
        gate,
        signal,
        at_gate,
    )
}

/// Spawns `command` held at the child start gate `gate` (`USEFUL_TEST_CHILD_START_GATE`); once
/// its attempt is about to prepare a stage's child, calls `at_gate`, sends it `signal`, opens
/// the gate and returns its output.
pub(super) fn signalled_at_child_start_gate(
    command: std::process::Command,
    gate: &Path,
    signal: Signal,
    at_gate: impl FnOnce(),
) -> Output {
    signalled_at_gate(
        command,
        ("USEFUL_TEST_CHILD_START_GATE", "starting"),
        gate,
        signal,
        at_gate,
    )
}

/// Spawns `command` with the test seam `variable` set to `gate`; once the seam has written
/// its `marker` beside the gate, calls `at_gate`, sends `signal`, gives the command's signal
/// observer time to take it, opens the gate and returns the command's output.
fn signalled_at_gate(
    mut command: std::process::Command,
    (variable, marker): (&str, &str),
    gate: &Path,
    signal: Signal,
    at_gate: impl FnOnce(),
) -> Output {
    fs::create_dir_all(gate.parent().unwrap()).unwrap();
    let mut command = LiveRun {
        process: command
            .env(variable, gate)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap(),
        release: gate.to_owned(),
    };
    poll_until(
        "the command's held seam",
        || gate.with_extension(marker).exists() || command.process.try_wait().unwrap().is_some(),
        |held| *held,
    );
    assert!(
        gate.with_extension(marker).exists(),
        "the command ended before its seam: {:?}",
        command.output()
    );
    at_gate();
    kill_process(command.pid(), signal).unwrap();
    // The process is idle at the gate; give its observer time to take the signal.
    crate::sleep(std::time::Duration::from_millis(500));
    fs::write(gate, "").unwrap();
    command.output()
}

#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_run_killed_at_each_gate_reads_whole_and_continues() {
    let status_schema = status_schema();
    let view_schema = workflow_view_schema();
    // Each gate holds the command between two commits, so the record a kill leaves is fixed:
    // the state of attempt 1 and the code `view` refuses it with, none where it is published.
    for (variable, marker, retry_before_claim, state, unviewable) in [
        (
            "USEFUL_TEST_RUN_LOCK_GATE",
            "inspected",
            true,
            "workflow_failed",
            None,
        ),
        (
            "USEFUL_TEST_CHILD_START_GATE",
            "starting",
            false,
            "running",
            Some("attempt_nonterminal"),
        ),
        (
            "USEFUL_TEST_SETTLED_GATE",
            "settled",
            false,
            "workflow_failed",
            Some("attempt_unpublished"),
        ),
        (
            "USEFUL_TEST_RELEASE_GATE",
            "releasing",
            false,
            "workflow_failed",
            None,
        ),
        (
            "USEFUL_TEST_BEGIN_GATE",
            "beginning",
            true,
            "workflow_failed",
            None,
        ),
    ] {
        let work = "schemaVersion: 1\nenvironmentPassthrough: [PHASE]\nsteps:\n  work:\n    kind: cmd\n    command: {argv: [sh, -c, 'test \"$PHASE\" = final']}\n";
        let bundle = if marker == "starting" {
            let tree = TreeBundle::new(
                "schemaVersion: 1\nenvironmentPassthrough: [PHASE]\nsteps:\n  work:\n    kind: workflow\n    workflow: child.yaml\n    on:\n      succeeded: exit.succeeded\n      failed: exit.failed\n",
            );
            tree.write_source("child.yaml", work);
            tree
        } else {
            TreeBundle::new(work)
        };
        let run = bundle.result("run");
        let mut create = isolated_command(&bundle.args(&run));
        let retry = || control_command(None, "retry", &run, &["--from", "work"]);
        let mut command = if retry_before_claim {
            let failed = create.candidate_output().unwrap();
            assert_eq!(failed.status.code(), Some(1), "{failed:?}");
            assert_eq!(json(&failed)["outcome"], "failed");
            retry()
        } else {
            create
        };

        let gate = bundle.execution_root().with_file_name("gate");
        let mut child = command
            .env(variable, &gate)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_buffered()
            .unwrap();
        let reached = poll_until(
            variable,
            || {
                (
                    gate.with_extension(marker).exists(),
                    child.try_wait().unwrap(),
                )
            },
            |(reached, status)| *reached || status.is_some(),
        );
        if !reached.0 {
            panic!("{variable} was not reached: {:?}", child.wait_with_output());
        }
        child.kill().unwrap();
        let killed = child.wait_with_output().unwrap();
        assert_eq!(
            killed.status.signal(),
            Some(Signal::KILL.as_raw()),
            "{variable}: {killed:?}"
        );

        let shown = run_control(None, "show", &run, &[]);
        assert_eq!(shown.status.code(), Some(0), "{variable}: {shown:?}");
        let shown = json(&shown);
        assert!(status_schema.is_valid(&shown), "{variable}: {shown}");
        let attempts = shown["attempts"].as_array().unwrap();
        assert_eq!(attempts.len(), 1, "{variable}: {shown}");
        let claimed = attempts[0]["number"].as_u64().unwrap();
        assert_eq!(claimed, 1, "{variable}: {shown}");
        assert_eq!(attempts[0]["state"], state, "{variable}: {shown}");

        let viewed = json_view_error(&run);
        if let Some(code) = unviewable {
            assert_view_error(&viewed, &view_schema, code, Some(claimed));
        } else {
            assert_eq!(viewed.status.code(), Some(0), "{variable}: {viewed:?}");
            let view = json(&viewed);
            assert!(view_schema.is_valid(&view), "{variable}: {view}");
        }

        let mut continuation = if marker == "starting" {
            control_command(None, "resume", &run, &[])
        } else {
            retry()
        };
        let output = continuation
            .env("PHASE", "final")
            .candidate_output()
            .unwrap();
        let continued = completed(&output);
        assert_eq!(continued["outcome"], "succeeded", "{variable}: {continued}");
        assert_eq!(
            continued["attemptNumber"],
            claimed + 1,
            "{variable}: {continued}"
        );
    }
}

// SIGINT or SIGTERM a `retry` holds before its attempt begins starts no attempt and ends the
// command with 130 or 143. A retry of a run waiting for a repair keeps the `control.retry`
// it recorded and leaves the run, its wait and its stage's child as they were, so `resume`
// continues the same child; a retry from the start of a run that ended `failed` leaves it
// `exited` `failed` for a later retry. The command is held between its inspection and the
// run's lock.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_signal_before_a_continuation_begins_starts_no_attempt() {
    let bundle = interrupt_tree();
    let fixture = bundle.fixture_dir();
    let (run, mut live) = held_stage(&bundle, "repair");
    assert_eq!(live.signal(Signal::INT).status.code(), Some(130));
    assert_eq!(run_record(&run)["state"], "waiting");
    let child = run.join("children/build/000001");
    let child_id = run_record(&child)["id"].clone();
    fs::remove_file(fixture.join("hold-work")).unwrap();

    let mut before = None;
    let output = signalled_at_lock_gate(
        control_command(None, "retry", &run, &[]),
        &bundle.result("retry-lock-gate"),
        Signal::INT,
        || before = Some((records(&run), fs::read(run.join("wait.json")).unwrap())),
    );
    assert_eq!(output.status.code(), Some(130), "{output:?}");
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(
        (records(&run), fs::read(run.join("wait.json")).unwrap()),
        before.unwrap()
    );
    assert_eq!(run_record(&run)["state"], "waiting");
    assert_eq!(control_count(&run), 1);
    assert_eq!(attempt_count(&child), 1);
    assert_eq!(build_counts(&fixture), [1, 1]);

    // The recorded retry still resolves the wait: `resume` continues the same child.
    let terminal = last_document(&run_control(None, "resume", &run, &[]));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/build")), ["000001"]);
    assert_eq!(run_record(&child)["id"], child_id);
    assert_eq!(attempt_count(&child), 2);
    assert_eq!(build_counts(&fixture), [1, 2]);

    let flat = TreeBundle::new(
        "schemaVersion: 1\nsteps:\n  fail:\n    kind: cmd\n    command:\n      argv: [\"false\"]\n",
    );
    let destination = flat.result("failed");
    let created = isolated_command(&flat.args(&destination))
        .candidate_output()
        .unwrap();
    assert_eq!(created.status.code(), Some(1), "{created:?}");
    let run = fs::canonicalize(&destination).unwrap();
    let before = records(&run);
    let retry = [
        "--all",
        "--execution-root",
        flat.execution_root().to_str().unwrap(),
    ];
    let output = signalled_at_lock_gate(
        control_command(None, "retry", &run, &retry),
        &flat.result("retry-lock-gate"),
        Signal::TERM,
        || {},
    );
    assert_eq!(output.status.code(), Some(143), "{output:?}");
    assert_eq!(attempt_count(&run), 1);
    assert_eq!(records(&run), before);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "failed", "{record}");

    let output = run_control(None, "retry", &run, &retry);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(attempt_count(&run), 2);
}

// SC-CONTINUE-12: SIGINT or SIGTERM to a `retry` whose attempt has begun but has not yet
// prepared its stage's child keeps the repair wait it continued from: the command exits 130 or
// 143, the run still waits on the same record, written again as attempt 2's copy, `build` is
// `not_run` `not_reached`, and the child gets no attempt. The recorded `control.retry` still
// resolves the wait, so a second `retry` is refused and `resume` continues the same child to
// the run's outcome. The command is held before its child dispatcher prepares the child.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn an_interrupted_retry_keeps_the_wait_it_continued_from() {
    for (signal, status, reason) in [
        (Signal::INT, 130, "user_request"),
        (Signal::TERM, 143, "termination_request"),
    ] {
        let bundle = interrupt_tree();
        let fixture = bundle.fixture_dir();
        let (run, mut live) = held_stage(&bundle, reason);
        assert_eq!(live.signal(signal).status.code(), Some(status));
        let kept = read_json(&run.join("wait.json"));
        assert_eq!(kept["kind"], "repair", "{kept}");
        let child = run.join("children/build/000001");
        let child_id = run_record(&child)["id"].clone();
        let workspace = file_tree(bundle.execution_root());
        fs::remove_file(fixture.join("hold-work")).unwrap();

        let output = signalled_at_child_start_gate(
            control_command(None, "retry", &run, &[]),
            &bundle.result(&format!("{reason}-child-start-gate")),
            signal,
            || {},
        );
        assert_eq!(output.status.code(), Some(status), "{reason}: {output:?}");
        let terminal = json(&output);
        assert!(workflow_run_schema().is_valid(&terminal), "{terminal}");
        assert_eq!(terminal["outcome"], "waiting", "{terminal}");
        assert_eq!(terminal["exitStatus"], status, "{terminal}");
        assert_eq!(run_record(&run)["state"], "waiting");
        assert_eq!(attempt_count(&run), 2);
        assert_eq!(read_json(&run.join("wait.json")), kept);
        assert_eq!(read_json(&run.join("attempts/000002/wait.json")), kept);
        let second = attempt_result(&run, 2);
        let build = result_step(&second, "build");
        assert_eq!(build["state"], "not_run", "{second}");
        assert_eq!(build["detail"]["code"], "not_reached", "{second}");
        assert!(second["cancellation"].is_null(), "{second}");
        let view = checked_json_view(&run, &["--json"], &workflow_view_schema());
        assert_eq!(view["attemptNumber"], 2, "{view}");
        assert_eq!(view["result"]["outcome"], "waiting", "{view}");
        assert_eq!(attempt_count(&child), 1);
        assert_eq!(file_tree(bundle.execution_root()), workspace);
        assert_eq!(build_counts(&fixture), [1, 1]);
        assert_eq!(control_count(&run), 1);

        // The recorded retry still resolves the kept wait.
        refused(
            &run_control(None, "retry", &run, &[]),
            "retry",
            "wait_resolved",
        );
        let terminal = last_document(&run_control(None, "resume", &run, &[]));
        assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
        assert_eq!(run_record(&run)["outcome"], "landed");
        assert_eq!(ordinals_of(&run.join("children/build")), ["000001"]);
        assert_eq!(run_record(&child)["id"], child_id);
        assert_eq!(attempt_count(&child), 2);
        let continued = attempt_result(&child, 2);
        assert_eq!(continued["continuation"]["reason"], "retry", "{continued}");
        assert_eq!(
            step_states(&continued),
            states(&[("prepare", "inherited"), ("work", "succeeded")])
        );
        assert_eq!(build_counts(&fixture), [1, 2]);
    }
}

// An attempt that continues from no wait keeps none. SIGINT to a `create` whose first attempt has
// not yet prepared its stage's child creates no child and gives it no attempt: `build` fails at
// `start` with `interrupted`, the run ends `failed` with no wait and the command exits 130. The
// command is held before its child dispatcher prepares the child.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn an_interrupted_first_attempt_creates_no_child_and_fails_its_stage() {
    let bundle = interrupt_tree();
    let destination = bundle.result("unprepared");
    let output = signalled_at_child_start_gate(
        isolated_command(&bundle.args(&destination)),
        &bundle.result("unprepared-child-start-gate"),
        Signal::INT,
        || {},
    );
    assert_eq!(output.status.code(), Some(130), "{output:?}");
    let run = fs::canonicalize(&destination).unwrap();
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "failed", "{record}");
    assert!(!run.join("wait.json").exists());
    assert_eq!(attempt_count(&run), 1);
    let first = attempt_result(&run, 1);
    let build = result_step(&first, "build");
    assert_eq!(build["state"], "failed", "{first}");
    assert_eq!(build["detail"]["phase"], "start", "{first}");
    assert_eq!(build["detail"]["code"], "interrupted", "{first}");
    assert_eq!(first["cancellation"]["reason"], "user_request", "{first}");
    assert!(
        !run.join("children/build").exists(),
        "the interrupted stage's child was created"
    );
    assert_eq!(build_counts(&bundle.fixture_dir()), [0, 0]);
}

// `cancel` on a live staged run records the cancel its signal carries, so the run and its child end
// `canceled`; that recorded cancel does not make a signal to a later attempt of the run a cancel; a
// run an interruption left waiting for a repair is cancelled from its wait.
#[test]
fn cancel_still_cancels_a_live_staged_run_and_an_interrupted_one() {
    let bundle = interrupt_tree();
    let (run, mut live) = held_stage(&bundle, "canceled");
    let output = run_control(None, "cancel", &run, &[]);
    let document = recorded_as(&output, "cancel", "canceled", &run);
    assert_eq!(document["control"]["event"], "control.cancel");
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");
    let child = run_record(&run.join("children/build/000001"));
    assert_eq!(child["state"], "exited", "{child}");
    assert_eq!(child["outcome"], "canceled", "{child}");
    let exited = poll_until(
        "the live run's process exit",
        || live.process.try_wait().unwrap(),
        Option::is_some,
    );
    assert_eq!(exited.unwrap().code(), Some(143));

    // The cancel that ended that attempt is not a later attempt's: a signal to the process
    // of a retry of the run interrupts it, with the `control.cancel` still in its journal.
    let clean_root = tempfile::tempdir().unwrap();
    let root = clean_root.path();
    let mut later = held_again(
        &bundle.fixture_dir(),
        "retry",
        &run,
        &["--execution-root", root.to_str().unwrap()],
    );
    assert_eq!(later.signal(Signal::INT).status.code(), Some(130));
    let record = run_record(&run);
    assert_eq!(record["state"], "waiting", "{record}");
    assert_eq!(record["outcome"], serde_json::Value::Null, "{record}");
    let wait = read_json(&run.join("wait.json"));
    assert_eq!(wait["payload"]["interrupted"]["reason"], "user_request");
    assert_eq!(ordinals_of(&run.join("controls")), ["0001-cancel.json"]);

    let bundle = interrupt_tree();
    let (run, mut live) = held_stage(&bundle, "interrupted");
    assert_eq!(live.signal(Signal::INT).status.code(), Some(130));
    assert_eq!(run_record(&run)["state"], "waiting");
    let output = run_control(None, "cancel", &run, &["--control", "cancel"]);
    recorded_as(&output, "cancel", "canceled", &run);
    let record = run_record(&run);
    assert_eq!(record["state"], "exited", "{record}");
    assert_eq!(record["outcome"], "canceled", "{record}");
}

// SC-RUNCONTROL-5: `interrupt` records `control.interrupt` and wakes the one process that holds the
// run, which interrupts its stage with `termination_request` and parks the root on its repair wait
// naming the control; another live run is untouched, and `retry` continues the same child from the
// interrupted step.
#[test]
fn interrupt_parks_one_live_run_and_retry_continues_its_stage() {
    let bundle = interrupt_tree();
    let fixture = bundle.fixture_dir();
    let (run, mut live) = held_stage(&bundle, "first");
    let other_bundle = interrupt_tree();
    let (other, mut other_live) = held_stage(&other_bundle, "second");

    let output = run_control(None, "interrupt", &run, &["--reason", "pausing"]);
    let document = recorded_as(&output, "interrupt", "interrupted", &run);
    assert_eq!(document["control"]["event"], "control.interrupt");
    assert_eq!(document["control"]["wait"], serde_json::Value::Null);
    let control = control_file(&run, &document);
    assert_eq!(control["payload"], serde_json::json!({"reason": "pausing"}));
    let wait = &document["wait"];
    assert_eq!(wait["kind"], "repair", "{document}");
    assert_eq!(wait["step"], serde_json::json!(["build"]), "{document}");
    assert_eq!(
        wait["payload"]["interrupted"],
        serde_json::json!({
            "reason": "termination_request",
            "step": "work",
            "control": {"by": OPERATOR, "at": control["at"], "payload": {"reason": "pausing"}},
        }),
        "{document}"
    );
    assert_eq!(&read_json(&run.join("wait.json")), wait);

    let interrupted = live.output();
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    assert_eq!(json(&interrupted)["outcome"], "waiting");
    assert_eq!(run_record(&run)["state"], "waiting");
    let child = run.join("children/build/000001");
    let child_id = run_record(&child)["id"].clone();
    assert_eq!(control_count(&child), 0);

    // The other run's process still holds it, running, with nothing recorded on it.
    assert_eq!(run_record(&other)["state"], "running");
    assert!(crate::run_is_owned(&other));
    assert!(other_live.process.try_wait().unwrap().is_none());
    assert_eq!(control_count(&other), 0);
    assert_eq!(control_count(&other.join("children/build/000001")), 0);
    drop(other_live);

    fs::remove_file(fixture.join("hold-work")).unwrap();
    let terminal = last_document(&run_control(None, "retry", &run, &[]));
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("children/build")), ["000001"]);
    assert_eq!(run_record(&child)["id"], child_id);
    let second = attempt_result(&child, 2);
    assert_eq!(
        step_states(&second),
        states(&[("prepare", "inherited"), ("work", "succeeded")])
    );
    assert_eq!(build_counts(&fixture), [1, 2]);
}

/// `interrupt` on `run` refused with `code`, with no control written.
fn interrupt_refused(run: &Path, code: &str) {
    let before = control_count(run);
    let output = run_control(None, "interrupt", run, &["--reason", "pausing"]);
    refused(&output, "interrupt", code);
    assert_eq!(control_count(run), before, "{code}");
}

// `interrupt` refuses, before writing anything, an exited run, a waiting run of any kind and
// a `running` run whose process is gone.
#[test]
fn interrupt_refuses_a_run_it_cannot_interrupt() {
    let bundle = interrupt_tree();
    fs::remove_file(bundle.fixture_dir().join("hold-work")).unwrap();
    let destination = bundle.result("exited");
    completed(
        &isolated_command(&bundle.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    interrupt_refused(&fs::canonicalize(&destination).unwrap(), "run_exited");

    let bundle = wait_tree();
    decide(&bundle, "review", "approve");
    for (name, verdict) in [
        ("answer", "blocked"),
        ("repair", "failed"),
        ("approval", "planned"),
    ] {
        let (run, terminal) = waiting_run(&bundle, name, verdict);
        assert_eq!(terminal["wait"]["kind"], name, "{terminal}");
        interrupt_refused(&run, "run_not_running");
    }
    let (answered, _) = waiting_run(&bundle, "answered", "blocked");
    answer_the_one_question(&answered);
    interrupt_refused(&answered, "run_not_running");

    let bundle = interrupt_tree();
    let (abandoned, mut live) = held_stage(&bundle, "abandoned");
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    assert_eq!(run_record(&abandoned)["state"], "running");
    interrupt_refused(&abandoned, "run_not_live");
}

#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn interrupt_refuses_a_live_run_between_stages() {
    // A live root whose position names `design`, whose latest child exited, or `review`,
    // which has no child.
    let bundle = wait_tree();
    let (run, _) = waiting_run(&bundle, "between-stages", "blocked");
    let held = crate::HeldRuns::hold(&[&run]);
    assert_eq!(run_record(&run)["position"], serde_json::json!(["design"]));
    interrupt_refused(&run, "child_not_live");
    rewrite_json(&run.join("run.json"), |record| {
        record["position"] = serde_json::json!(["review"]);
    });
    interrupt_refused(&run, "child_not_live");
    drop(held);
}

/// `leaf ARGS` on `run`, a run under the home, refused for the run's state with `code`, exit
/// 1, its one diagnostic's message naming every verb of `verbs`, and nothing written.
fn refused_in_state(run: &Path, leaf: &str, args: &[&str], code: &str, verbs: &[&str]) {
    let before = (records(run), control_count(run));
    let output = run_control(None, leaf, run, args);
    assert_eq!(output.status.code(), Some(1), "{leaf}: {output:?}");
    let document = json(&output);
    assert_eq!(document["command"], format!("useful workflow run {leaf}"));
    assert_eq!(document["exitStatus"], 1, "{leaf}: {document}");
    let diagnostic = &document["diagnostics"][0];
    assert_eq!(diagnostic["code"], code, "{leaf}: {document}");
    let message = diagnostic["message"].as_str().unwrap();
    for verb in verbs {
        assert!(
            message.contains(verb),
            "{leaf}: {verb} missing from {message}"
        );
    }
    assert_eq!((records(run), control_count(run)), before, "{leaf}");
}

// A control verb given a run in a state it does not apply in is refused, exit 1, with the
// code it always had and a message naming the verbs the state takes, and nothing is written.
#[test]
fn a_control_verb_refused_for_the_runs_state_names_the_verbs_that_apply() {
    const ANSWER: &[&str] = &["--text", "keep"];
    const PAUSE: &[&str] = &["--before", "review", "--reason", "hold"];
    const INTERRUPT: &[&str] = &["--reason", "hold"];
    let bundle = wait_tree();
    decide(&bundle, "review", "approve");
    let (answer, _) = waiting_run(&bundle, "state-answer", "blocked");
    let (approval, _) = waiting_run(&bundle, "state-approval", "planned");
    let (repair, _) = waiting_run(&bundle, "state-repair", "failed");
    let (resolved, _) = waiting_run(&bundle, "state-resolved", "blocked");
    answer_the_one_question(&resolved);
    let (ended, _) = waiting_run(&bundle, "state-ended", "blocked");
    recorded_as(
        &run_control(None, "cancel", &ended, &[]),
        "cancel",
        "withdrawn",
        &ended,
    );
    decide(&bundle, "design", "planned");
    let destination = bundle.result("state-paused");
    let mut args = bundle.args(&destination);
    args.splice(
        args.len() - 1..args.len() - 1,
        ["--pause-before".to_owned(), "review".to_owned()],
    );
    let terminal = completed(&isolated_command(&args).candidate_output().unwrap());
    assert_eq!(terminal["wait"]["kind"], "stop", "{terminal}");
    let paused = fs::canonicalize(&destination).unwrap();
    let succeeding = interrupt_tree();
    fs::remove_file(succeeding.fixture_dir().join("hold-work")).unwrap();
    let destination = succeeding.result("state-succeeded");
    completed(
        &isolated_command(&succeeding.args(&destination))
            .candidate_output()
            .unwrap(),
    );
    let succeeded = fs::canonicalize(&destination).unwrap();

    let waiting_for_answer = ["answer", "upgrade", "pause", "cancel"];
    let ended_verbs = ["retry", "release"];
    let abandoned = ["resume", "pause", "cancel"];
    for (run, leaf, args, code, verbs) in [
        (
            &answer,
            "approve",
            &[][..],
            "wait_kind_mismatch",
            &waiting_for_answer[..],
        ),
        (
            &answer,
            "retry",
            &[][..],
            "wait_kind_mismatch",
            &waiting_for_answer[..],
        ),
        (
            &answer,
            "interrupt",
            INTERRUPT,
            "run_not_running",
            &waiting_for_answer[..],
        ),
        (
            &approval,
            "answer",
            ANSWER,
            "wait_kind_mismatch",
            &["approve", "hand-back", "upgrade", "pause", "cancel"][..],
        ),
        (
            &paused,
            "answer",
            ANSWER,
            "wait_kind_mismatch",
            &["unpause", "upgrade", "cancel"][..],
        ),
        (
            &repair,
            "approve",
            &[][..],
            "wait_kind_mismatch",
            &["retry", "upgrade", "pause", "cancel"][..],
        ),
        (
            &ended,
            "answer",
            ANSWER,
            "run_not_waiting",
            &ended_verbs[..],
        ),
        (&ended, "pause", PAUSE, "run_exited", &ended_verbs[..]),
        (
            &ended,
            "interrupt",
            INTERRUPT,
            "run_exited",
            &ended_verbs[..],
        ),
        (
            &ended,
            "resume",
            &[][..],
            "continuation_disposition_ineligible",
            &ended_verbs[..],
        ),
        (&ended, "cancel", &[][..], "run_exited", &ended_verbs[..]),
        (
            &succeeded,
            "retry",
            &[][..],
            "continuation_disposition_ineligible",
            &["release"][..],
        ),
        (&resolved, "answer", ANSWER, "wait_resolved", &abandoned[..]),
        (
            &resolved,
            "retry",
            &[][..],
            "wait_kind_mismatch",
            &abandoned[..],
        ),
    ] {
        refused_in_state(run, leaf, args, code, verbs);
    }
}

#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn a_control_verb_refused_for_a_held_run_names_the_running_verbs() {
    // A run a live process holds is running.
    let bundle = wait_tree();
    decide(&bundle, "review", "approve");
    let (answer, _) = waiting_run(&bundle, "state-answer", "blocked");
    let held = crate::HeldRuns::hold(&[&answer]);
    refused_in_state(
        &answer,
        "approve",
        &[],
        "run_locked",
        &["interrupt", "pause", "cancel"],
    );
    drop(held);
}

// `interrupt` looks under the home alone, so an ID the home lacks is `run_not_found`, saying
// that Cloud carries no interrupt and naming `cancel`, and nothing is sent to the deployment
// in effect.
#[test]
fn an_interrupt_of_a_run_the_home_lacks_is_not_found_and_asks_no_cloud() {
    let home = Home::new();
    let server = super::ScriptedServer::respond(Vec::new());
    let credentials = super::private_credential_directory();
    let credential_path = credentials.path().join("credentials.json");
    let mut command = control_command(
        Some(&home),
        "interrupt",
        "run_7zzzzzzzzzzzzzzzzzzzzzzzzz",
        &["--reason", "x"],
    );
    command.env("USEFUL_ORG", "acme-research");
    for (name, value) in
        super::deployment_environment(&server.api_url, credential_path.to_str().unwrap())
    {
        command.env(name, value);
    }
    let output = command.candidate_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let document = json(&output);
    assert_eq!(document["command"], "useful workflow run interrupt");
    assert_eq!(
        document["diagnostics"][0]["code"], "run_not_found",
        "{document}"
    );
    let message = document["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("Cloud"), "{message}");
    assert!(message.contains("cancel"), "{message}");
    assert!(server.finish().is_empty());
}

// A process that does not act on the wake-up leaves the interrupt `interrupt_pending` after the
// wait, recorded and the process alive; a later attempt of the run, woken, does not act on that
// earlier control.
#[cfg_attr(
    not(feature = "candidate-checkpoints"),
    ignore = "requires workflow qualification checkpoints"
)]
#[test]
fn an_unanswered_interrupt_is_pending_and_no_later_attempt_acts_on_it() {
    let bundle = interrupt_tree();
    let fixture = bundle.fixture_dir();
    let (run, mut live) = held_stage(&bundle, "pending");
    let child = run.join("children/build/000001");
    live.process.kill().unwrap();
    live.process.wait().unwrap();
    let mut holder = crate::HeldRuns::hold(&[&run, &child]);

    // A shortened polling cadence shortens the wait for the release with it.
    let output = control_command(None, "interrupt", &run, &["--reason", "pausing"])
        .env("USEFUL_TEST_POLL_INTERVAL_MILLISECONDS", "10")
        .candidate_output()
        .unwrap();
    refused(&output, "interrupt", "interrupt_pending");
    let controls = ordinals_of(&run.join("controls"));
    assert_eq!(controls, ["0001-interrupt.json"]);
    assert!(
        holder.process.try_wait().unwrap().is_none(),
        "the holder exited"
    );
    assert_eq!(run_record(&run)["state"], "running");
    drop(holder);

    // The killed process's guard stopped `work` when the control pipe reached end of file,
    // so a later attempt holds at `work` again.
    let mut later = held_again(&fixture, "resume", &run, &[]);
    kill_process(later.pid(), Signal::URG).unwrap();
    crate::sleep(std::time::Duration::from_millis(500));
    fs::write(&later.release, "").unwrap();
    let output = later.output();
    let terminal = chained(&output).pop().unwrap();
    assert_eq!(terminal["outcome"], "succeeded", "{terminal}");
    assert_eq!(run_record(&run)["outcome"], "landed");
    assert_eq!(ordinals_of(&run.join("controls")), ["0001-interrupt.json"]);
}
