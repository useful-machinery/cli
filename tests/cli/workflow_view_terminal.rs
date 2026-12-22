use std::fs;
use std::path::Path;

use rustix::process::Signal;
use useful_test_support::screen::Screen;

use super::terminal::{TerminalExit, TerminalSession};
use super::workflow_run::{RunBundle, TreeBundle, isolated_command, run};
use super::workflow_view::{assert_view_restored, retry_args, view_args};

fn open(run_directory: &Path, options: &[&str]) -> TerminalSession {
    TerminalSession::spawn(
        isolated_command(&view_args(run_directory, options)),
        (40, 300),
        false,
        true,
    )
}

fn checkpoint(view: &mut TerminalSession, description: &str, expected: &[&str]) -> Screen {
    super::terminal::checkpoint(view, description, |screen| {
        screen.alternate() && expected.iter().all(|text| screen.contains(text))
    })
}

fn assert_restored(exit: TerminalExit, code: i32) {
    assert_eq!(exit.status.code(), Some(code), "{exit:?}");
    assert_view_restored(&exit);
    assert!(exit.stderr.is_empty(), "{exit:?}");
}

fn write_long_lines(path: &Path) {
    use std::fmt::Write as _;

    let mut lines = String::new();
    let long_payload = "x".repeat(400);
    for index in 0..90 {
        writeln!(lines, "discard line-{index:03} {long_payload}").unwrap();
    }
    fs::write(path, lines).unwrap();
}

fn winch_pending_in_status(status: &Path, field: &str) -> bool {
    let status = match fs::read_to_string(status) {
        Ok(status) => status,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => panic!("read {}: {error}", status.display()),
    };
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .unwrap();
    u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGWINCH - 1)) != 0
}

fn winch_pending(process: &Path) -> bool {
    winch_pending_in_status(&process.join("status"), "ShdPnd:")
        || fs::read_dir(process.join("task"))
            .unwrap()
            .any(|task| winch_pending_in_status(&task.unwrap().path().join("status"), "SigPnd:"))
}

fn archive_timestamp(timestamp: &serde_json::Value) -> String {
    // The archive shows UTC to the second. The retained record can have fractional seconds.
    format!("{}Z", timestamp.as_str().unwrap()[..19].replace('T', " "))
}

fn assert_duration_after(screen: &Screen, label: &str) {
    let duration = screen.rows().find_map(|row| {
        let (_, rest) = row.split_once(label)?;
        rest.split_whitespace().next().map(str::to_owned)
    });
    let duration = duration.as_deref().unwrap_or_default();
    assert!(
        duration.ends_with('s')
            && duration.starts_with(|character: char| character.is_ascii_digit()),
        "missing {label:?} duration in {screen:?}"
    );
}

#[test]
fn historical_retry_draws_run_context_graph_and_selected_step_facts() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  prepare:
    kind: cmd
    command:
      argv: [sh, -c, 'printf payload > report.txt']
    outputs:
      report:
        kind: file
        from: path
        path: report.txt
        mediaType: text/plain
  verify:
    kind: cmd
    dependsOn: [prepare]
    command:
      argv: [sh, -c, 'test -f ready || exit 17']
"#,
    );
    let directory = bundle.result("archive-history");
    let retry = retry_args(&directory, bundle.execution_root());
    for args in [&bundle.args(&directory), &retry] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
    }
    fs::write(bundle.execution_root().join("ready"), b"").unwrap();
    let output = run(&retry);
    assert!(output.status.success(), "{output:?}");

    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.join("state.json")).unwrap()).unwrap();
    let result_directory = directory.join("attempts/000002/result");
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(result_directory.join("result.json")).unwrap()).unwrap();
    let attempt = &state["attempts"][1];
    let timing = &result["execution"];
    let execution_label = format!(
        "execution {} → {} · ",
        archive_timestamp(&timing["startedAt"]),
        archive_timestamp(&timing["finishedAt"])
    );
    let result_label = "attempt state workflow_failed · outcome failed · result ";
    let step_timing_label = "succeeded · required · ";
    let mut view = open(&directory, &["--attempt", "2"]);
    let prepare = checkpoint(
        &mut view,
        "historical retry summary and selected prepare step",
        &[
            &format!("run {}", fs::canonicalize(&directory).unwrap().display()),
            "attempt 2 of 3 · historical · explicit retry",
            &format!(
                "workflow main.yaml · 2 steps · concurrency {}",
                timing["maximumParallelSteps"]
            ),
            result_label,
            &format!(
                "created {} · started {} · settled {}",
                archive_timestamp(&attempt["createdAt"]),
                archive_timestamp(&attempt["startedAt"]),
                archive_timestamp(&attempt["settledAt"])
            ),
            &execution_label,
            "primary issue step verify · Failed · execution · command_exit · exit 17",
            "▏ ✓ prepare",
            "× verify",
            "prepare   cmd",
            step_timing_label,
            "command",
            "printf payload",
            "report  file",
            "1 output committed",
            "q quit",
        ],
    );
    assert_duration_after(&prepare, &execution_label);
    assert_duration_after(&prepare, step_timing_label);
    let result_row = prepare
        .rows()
        .find_map(|row| {
            row.split_once(result_label)
                .and_then(|(_, tail)| tail.split_once('│'))
                .map(|(path, _)| path.trim_end().to_owned())
        })
        .unwrap();
    let resolved = fs::canonicalize(result_directory).unwrap();
    if let Some(prefix) = result_row.strip_suffix('…') {
        assert!(
            resolved.to_str().unwrap().starts_with(prefix),
            "{result_row}"
        );
    } else {
        assert_eq!(result_row, resolved.to_str().unwrap());
    }
    for absent in ["captured", "pending", "unavailable"] {
        assert!(!prepare.contains(absent), "{prepare:?}");
    }

    view.press(b"j");
    view.wait_for("selected verify and its failure/dependency", |screen| {
        screen
            .rows()
            .any(|row| row.starts_with('▏') && row.contains("× verify"))
            && screen.rows().any(|row| {
                row.contains("failure") && row.contains("execution · command_exit · exit 17")
            })
            && screen
                .rows()
                .any(|row| row.contains("depends on") && row.contains("prepare"))
            && screen.contains("test -f ready")
    });
    view.record_screen();
    view.press(b"q");
    assert_restored(view.finish(), 0);
}

#[test]
fn a_workflow_step_with_a_failed_child_draws_the_failure_and_missing_output() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
outcomes: [landed, broken]
steps:
  stage:
    kind: workflow
    workflow: stage.yaml
    on:
      succeeded: exit.landed
      failed: exit.broken
"#,
    );
    bundle.write_source(
        "stage.yaml",
        "schemaVersion: 1\nsteps:\n  check:\n    kind: cmd\n    command: {argv: [sh, -c, 'exit 17']}\n",
    );
    let directory = bundle.result("archive-failed-stage");
    let output = run(&bundle.args(&directory));
    assert!(output.status.success(), "{output:?}");

    let result: serde_json::Value = serde_json::from_slice(
        &fs::read(directory.join("attempts/000001/result/result.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(result["steps"][0]["state"], "succeeded", "{result}");
    assert_eq!(
        result["steps"][0]["failedChild"]["primaryIssue"]["node"]["id"], "check",
        "{result}"
    );
    let mut view = open(&directory, &[]);
    checkpoint(
        &mut view,
        "failed stage and child issue",
        &["× stage", "stage.check", "command_exit", "q quit"],
    );

    view.press(b"\r");
    let missing = checkpoint(
        &mut view,
        "the stage has no command streams",
        &[
            "RETAINED OUTPUT · stage",
            "No durable command-stream prefixes exist",
            "q quit",
        ],
    );
    assert!(!missing.contains("RETAINED STDOUT PREFIX"), "{missing:?}");
    assert!(!missing.contains("0 B"), "{missing:?}");
    view.press(b"q");
    assert_restored(view.finish(), 0);
}

#[test]
fn retained_output_shows_stream_order_controls_boundary_truncation_and_empty_prefixes() {
    const CAP: usize = 4 * 1024 * 1024;
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  emit:
    kind: cmd
    command:
      argv: [sh, -c, 'cat out; cat err >&2']
  empty:
    kind: cmd
    dependsOn: [emit]
    command:
      argv: ["true"]
"#,
    );
    fs::write(
        bundle.execution_root().join("out"),
        b"stdout \x1b[31mred\x1b[0m\xff \t end",
    )
    .unwrap();
    let mut stderr = b"stderr\0warning\n".to_vec();
    stderr.resize(CAP + 9, b'x');
    fs::write(bundle.execution_root().join("err"), stderr).unwrap();
    let directory = bundle.result("archive-streams");
    let output = run(&bundle.args(&directory));
    assert!(output.status.success(), "{output:?}");

    let mut view = open(&directory, &[]);
    checkpoint(&mut view, "selected emit", &["▏ ✓ emit", "q quit"]);
    view.press(b"\r");
    let full = checkpoint(
        &mut view,
        "full retained output and the two streams' facts",
        &[
            "RETAINED OUTPUT · emit",
            "cross-stream order is unavailable",
            "RETAINED STDOUT PREFIX",
            "discarded 0 B · truncated no · fully drained yes",
            "stdout red\\xff",
            "retained-prefix boundary",
            "RETAINED STDERR PREFIX",
            "retained 4194304 B · discarded 9 B · truncated yes · fully drained yes",
            "stderr\\x00warning",
            "q quit",
        ],
    );
    let text = full.text();
    assert!(text.find("RETAINED STDOUT PREFIX") < text.find("RETAINED STDERR PREFIX"));
    assert!(!full.contains("[31m"), "{full:?}");
    assert!(!full.contains("F follow"), "{full:?}");
    view.press(b"G");
    view.wait_for(
        "truncated stderr's own retained-prefix boundary",
        |screen| {
            screen.contains("retained-prefix boundary")
                && screen.contains("RETAINED OUTPUT · emit")
                && !screen.contains("RETAINED STDOUT PREFIX")
        },
    );
    view.record_screen();

    view.press(b"\x1b");
    checkpoint(&mut view, "return to graph", &["▏ ✓ emit", "q quit"]);
    view.press(b"j");
    checkpoint(
        &mut view,
        "select empty command",
        &["empty   cmd", "q quit"],
    );
    view.press(b"\r");
    let empty = view.wait_for(
        "the empty command retained two zero-byte prefixes",
        |screen| {
            screen.contains("RETAINED OUTPUT · empty")
                && screen.contains("RETAINED STDERR PREFIX")
                && screen.text().matches("empty retained prefix").count() == 2
                && screen.contains("q quit")
        },
    );
    view.record_screen();
    assert_eq!(empty.text().matches("empty retained prefix").count(), 2);
    assert_eq!(
        empty
            .text()
            .matches("retained 0 B · discarded 0 B · truncated no · fully drained yes")
            .count(),
        2
    );

    view.press(b"q");
    assert_restored(view.finish(), 0);
}

#[test]
fn argv_navigation_pan_and_help_survive_resize_and_sigterm_restores() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  first:
    kind: cmd
    command:
      argv: ["true"]
  inspect:
    kind: cmd
    dependsOn: [first]
    command:
      argv: ["sh", "-c", "cat lines", "line\nbreak", "line\\x0abreak"]
"#,
    );
    write_long_lines(&bundle.execution_root().join("lines"));
    let directory = bundle.result("archive-resize");
    let output = run(&bundle.args(&directory));
    assert!(output.status.success(), "{output:?}");

    let mut view = open(&directory, &[]);
    checkpoint(&mut view, "first selected", &["▏ ✓ first", "q quit"]);
    view.press(b"j");
    checkpoint(
        &mut view,
        "real newline and literal escape are distinct argv values",
        &[
            r"'line\x0abreak' 'line\\x0abreak'",
            "inspect   cmd",
            "q quit",
        ],
    );
    view.press(b"\r");
    checkpoint(
        &mut view,
        "selected step has its full output",
        &[
            "RETAINED OUTPUT · inspect",
            "discard line-000",
            "OUTPUT  Esc back",
        ],
    );

    view.press(b"f");
    view.wait_for("page down in the retained output", |screen| {
        screen.contains("RETAINED OUTPUT · inspect")
            && screen.contains("discard line-")
            && !screen.contains("discard line-000")
    });
    view.press(b"l");
    let panned = view.wait_for("pan right in the retained output", |screen| {
        screen
            .rows()
            .any(|row| row.trim_start().starts_with("iscard line-"))
            && !screen.contains("discard line-")
    });
    view.record_screen();
    let first_panned_row = panned
        .rows()
        .find(|row| row.trim_start().starts_with("iscard line-"))
        .unwrap();
    view.press(b"?");
    let help = checkpoint(
        &mut view,
        "archived output help",
        &[
            "? — all commands",
            "MOVE",
            "JUMP",
            "PgDn/f/Space",
            "top",
            "bottom",
            "VIEWER",
            "interrupt",
        ],
    );
    assert!(!help.contains("follow latest"), "{help:?}");
    assert!(!help.contains("FILTER"), "{help:?}");

    view.resize(8, 40);
    checkpoint(
        &mut view,
        "too small with help open",
        &["Terminal too small"],
    );
    view.resize(40, 300);
    checkpoint(
        &mut view,
        "help preserved after resize",
        &["? — all commands", "VIEWER", "q quit"],
    );
    view.press(b"\x1b");
    view.wait_for(
        "help dismissal keeps the selected step and exact viewport",
        |screen| {
            screen.contains("RETAINED OUTPUT · inspect")
                && !screen.contains("? — all commands")
                && screen
                    .rows()
                    .find(|row| row.trim_start().starts_with("iscard line-"))
                    .is_some_and(|row| row.trim_end() == first_panned_row.trim_end())
        },
    );
    view.record_screen();

    view.resize(8, 40);
    checkpoint(
        &mut view,
        "too small with help closed",
        &["Terminal too small"],
    );
    view.press(b"?");
    super::poll_until(
        "archived viewer reads the help key at 40×8",
        || rustix::io::ioctl_fionread(view.slave()).unwrap(),
        |pending| *pending == 0,
    );
    // The key and the resize can reach the viewer together, which can cost it the
    // resize notification.
    view.resize_until(
        (24, 80),
        "help requested at 40×8 opens on the 80×24 redraw",
        |screen| {
            screen.alternate()
                && ["? — all commands", "VIEWER", "q quit"]
                    .iter()
                    .all(|text| screen.contains(text))
        },
    );
    view.record_screen();
    view.press(b"\x1b");
    checkpoint(
        &mut view,
        "output redrawn at the usable size",
        &["RETAINED OUTPUT · inspect", "q quit"],
    );
    view.signal(Signal::TERM);
    assert_restored(view.finish(), 143);
}

#[test]
fn a_key_behind_a_resize_notification_is_read() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  inspect:
    kind: cmd
    command:
      argv: [cat, lines]
"#,
    );
    write_long_lines(&bundle.execution_root().join("lines"));
    let directory = bundle.result("archive-resize-key");
    let output = run(&bundle.args(&directory));
    assert!(output.status.success(), "{output:?}");

    let mut view = open(&directory, &[]);
    checkpoint(&mut view, "inspect selected", &["▏ ✓ inspect", "q quit"]);
    view.press(b"\r");
    checkpoint(
        &mut view,
        "retained output before resize",
        &["RETAINED OUTPUT · inspect", "discard line-000"],
    );

    let process = Path::new("/proc").join(view.pid().as_raw_pid().to_string());
    view.resize_with_output_paused(100, 500, |view| {
        // At this size the retained lines cannot fit in the PTY's output queue.
        super::poll_until(
            "the viewer starts the resize redraw",
            || view.pending_output_bytes(),
            |pending| *pending > 0,
        );
        // Deliver the second notification before the key, while the viewer is
        // still drawing and cannot poll for either one.
        view.signal(Signal::WINCH);
        super::poll_until(
            "the second resize signal is delivered",
            || winch_pending(&process),
            |pending| !pending,
        );
        view.press(b"?");
    });

    view.wait_for("help opens after the resize", |screen| {
        screen.size() == (100, 500) && screen.contains("? — all commands")
    });
    view.press(b"\x1b");
    view.wait_for("help closes on Escape", |screen| {
        screen.contains("RETAINED OUTPUT · inspect") && !screen.contains("? — all commands")
    });
    view.press(b"q");
    assert_restored(view.finish(), 0);
}
