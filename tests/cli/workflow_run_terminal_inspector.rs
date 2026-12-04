use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use useful_test_support::screen::Screen;

use super::CandidateCommand;
use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::codex_harness::{CodexScript, CodexStandIn};
use super::harness::{PiScript, PiStandIn};
use super::terminal::{TerminalSession, checkpoint};
use super::workflow_definition::read_json;
use super::workflow_run::{RunBundle, TreeBundle, fixture_path_with_host_tools, isolated_command};
use super::workflow_run_control::{STAGE_TREE_ROOT, stage_tree, unexported_stage_tree};
use super::workflow_run_terminal::RUNNING;

const WIDE: (u16, u16) = (32, 180);

const COMMAND_STATES: &str = r#"schemaVersion: 1
steps:
  aPrepare:
    kind: cmd
    command: {argv: [sh, -c, 'while [ -e prepare-hold ]; do sleep 0.05; done']}
  bReport:
    kind: cmd
    dependsOn: [aPrepare]
    cwd: work
    command:
      argv: [sh, -c, 'while [ -e report-hold ]; do sleep 0.05; done; echo "$0" > report.txt', 'hello world']
    outputs:
      report: {kind: file, from: path, path: work/report.txt, mediaType: text/plain}
  cFailure:
    kind: cmd
    dependsOn: [bReport]
    command: {argv: [sh, -c, 'while [ -e failure-hold ]; do sleep 0.05; done; exit 17']}
    outputs:
      failureReport: {kind: file, from: path, path: report.txt, mediaType: text/plain}
  dBlocked:
    kind: cmd
    dependsOn: [cFailure]
    command: {argv: ["true"]}
    outputs:
      blockedReport: {kind: file, from: path, path: report.txt, mediaType: text/plain}
  eStopped:
    kind: cmd
    dependsOn: [bReport]
    command: {argv: ["true"]}
    outputs:
      stoppedReport: {kind: file, from: path, path: report.txt, mediaType: text/plain}
"#;

fn start(command: Command) -> TerminalSession {
    TerminalSession::spawn(command, WIDE, false, true)
}

fn row(screen: &Screen, text: &str) -> String {
    screen
        .rows()
        .find(|row| row.contains(text))
        .unwrap_or_else(|| panic!("missing {text:?}\n{screen:?}"))
}

// Until the next frame completes, the panel still holds rows for the previous selection.
fn has_row(screen: &Screen, marker: &str, detail: &str) -> bool {
    screen.rows().any(|row| {
        row.split_once(marker)
            .is_some_and(|(_, tail)| tail.contains(detail))
    })
}

fn row_index(screen: &Screen, text: &str) -> u16 {
    let index = screen
        .rows()
        .position(|row| row.contains(text))
        .unwrap_or_else(|| panic!("missing {text:?}\n{screen:?}"));
    u16::try_from(index).unwrap()
}

fn has_inspector(screen: &Screen, step: &str, kind: &str, state: &str) -> bool {
    let title = format!("{step}   {kind}");
    screen.rows().any(|row| {
        row.split_once(&title)
            .is_some_and(|(_, details)| details.split_whitespace().next() == Some(state))
    })
}

// The duration widens into a fixed four-character range. Recording there keeps
// the amount of visible text beside the timer independent of process startup.
fn single_digit_seconds(row: &str) -> bool {
    row.split_whitespace().next_back().is_some_and(|duration| {
        matches!(duration.as_bytes(), [b'1'..=b'9', b'.', b'0'..=b'9', b's'])
    })
}

fn assert_field(screen: &Screen, label: &str, value: &str) {
    let padded = format!("│  {label:<14}");
    let field = row(screen, &padded);
    let (_, content) = field.split_once(&padded).unwrap();
    assert!(content.trim_start().starts_with(value), "{field}");
}

fn quit(mut terminal: TerminalSession, code: i32) {
    terminal.wait_for("quit after publication", |screen| screen.contains("q quit"));
    terminal.press(b"q");
    let exit = terminal.finish();
    assert_eq!(exit.status.code(), Some(code), "{exit:?}");
    assert_eq!(exit.alternate_entries, 1, "{exit:?}");
    assert!(!exit.primary.alternate(), "{exit:?}");
    assert!(!exit.primary.cursor_hidden(), "{exit:?}");
}

#[test]
fn live_inspector_shows_command_states_output_dispositions_and_empty_logs() {
    let bundle = RunBundle::new(COMMAND_STATES);
    let root = bundle.execution_root();
    let work = root.join("work");
    fs::create_dir(&work).unwrap();
    let prepare_hold = root.join("prepare-hold");
    let report_hold = work.join("report-hold");
    let failure_hold = root.join("failure-hold");
    for path in [&prepare_hold, &report_hold, &failure_hold] {
        fs::write(path, "").unwrap();
    }
    let destination = bundle.result("command-states");
    let mut terminal = TerminalSession::spawn(
        isolated_command(&bundle.args(&destination)),
        (32, 210),
        false,
        true,
    );
    let no_outputs = checkpoint(&mut terminal, "prepare is running", |screen| {
        has_inspector(screen, "aPrepare", "cmd", "running")
            && screen.contains("none declared")
            && single_digit_seconds(&screen.row(0))
    });
    assert!(row(&no_outputs, "none declared").contains("·  —"));

    terminal.press(b"j");
    let pending = checkpoint(&mut terminal, "report is selected but pending", |screen| {
        has_inspector(screen, "bReport", "cmd", "pending")
            && screen.contains("Waiting for this step to start.")
            && has_row(screen, "│  command", "'hello world'")
            && has_row(screen, "│  cwd", "work")
            && has_row(screen, "│  depends on", "aPrepare")
            && has_row(screen, "○  report  file", "pending")
    });
    assert!(row(&pending, "○  report  file").contains("pending"));
    assert!(
        pending
            .row(row_index(&pending, "○  report  file") + 1)
            .contains('—')
    );
    assert!(!pending.contains("started"));
    assert_field(&pending, "command", "sh -c 'while");
    assert!(row(&pending, "command").contains("'hello world'"));
    assert_field(&pending, "cwd", "work");
    assert_field(&pending, "depends on", "aPrepare");

    fs::remove_file(prepare_hold).unwrap();
    let running = checkpoint(
        &mut terminal,
        "report is running without output",
        |screen| {
            has_inspector(screen, "bReport", "cmd", "running")
                && screen.contains("Waiting for output…")
                && single_digit_seconds(&screen.row(0))
                && screen.contains("│  command")
                && screen.contains("│  cwd")
                && has_row(screen, "│  started", "Z")
                && screen.contains("│  depends on")
                && screen.contains("OUTPUTS")
        },
    );
    let command = row_index(&running, "command");
    assert_eq!(row_index(&running, "cwd"), command + 1);
    let started = row_index(&running, "started");
    assert_eq!(started, command + 2);
    assert!(running.row(started).contains('Z'), "{running:?}");
    let dependencies = row_index(&running, "depends on");
    assert_eq!(dependencies, started + 1);
    let outputs = row_index(&running, "OUTPUTS");
    assert!(dependencies < outputs);
    assert!(running.row(outputs - 1).contains('─'));

    fs::remove_file(report_hold).unwrap();
    let succeeded = checkpoint(
        &mut terminal,
        "report captured with no log output",
        |screen| {
            // The summary counts a starting step as running. Wait for the next step's
            // running mark and four-character timer in the steps panel.
            has_inspector(screen, "bReport", "cmd", "succeeded")
                && screen.contains("No output received.")
                && screen.contains("OUTPUTS")
                && has_row(screen, "✓  report  file", "captured")
                && screen.contains("2 ok")
                && screen.contains("1 running")
                && screen.rows().any(|row| {
                    row.split_once("cFailure  cmd")
                        .is_some_and(|(mark, details)| {
                            mark.chars().any(|glyph| RUNNING.contains(glyph))
                                && details
                                    .split_whitespace()
                                    .next()
                                    .is_some_and(single_digit_seconds)
                        })
                })
        },
    );
    let summary = row_index(&succeeded, "✓  report  file");
    assert_eq!(summary, row_index(&succeeded, "OUTPUTS") + 2);
    assert!(succeeded.row(summary).contains("captured"));
    assert!(succeeded.row(summary + 1).contains('—'));

    terminal.press(b"j");
    terminal.wait_for("selected command before its exit", |screen| {
        has_inspector(screen, "cFailure", "cmd", "running") && single_digit_seconds(&screen.row(0))
    });
    fs::remove_file(failure_hold).unwrap();
    let failed = checkpoint(
        &mut terminal,
        "failed command and published result",
        |screen| {
            has_inspector(screen, "cFailure", "cmd", "failed")
                && screen.contains("q quit")
                && has_row(screen, "│  failure", "command_exit")
                && has_row(screen, "failureReport", "unavailable (failed)")
        },
    );
    assert_field(&failed, "failure", "execution · command_exit · exit 17");
    assert!(row(&failed, "failureReport").contains("unavailable (failed)"));

    terminal.press(b"j");
    let blocked = checkpoint(&mut terminal, "blocked dependent", |screen| {
        has_inspector(screen, "dBlocked", "cmd", "blocked")
            && has_row(screen, "│  prerequisites", "prerequisites_unsatisfied")
            && has_row(screen, "blockedReport", "unavailable (blocked)")
    });
    assert_field(
        &blocked,
        "prerequisites",
        "prerequisites_unsatisfied · control cFailure",
    );
    assert!(row(&blocked, "blockedReport").contains("unavailable (blocked)"));
    assert!(!blocked.contains("started"));

    terminal.press(b"j");
    let not_run = checkpoint(
        &mut terminal,
        "otherwise runnable step after failure stop",
        |screen| {
            has_inspector(screen, "eStopped", "cmd", "not-run")
                && has_row(screen, "│  not run", "failure_stop")
                && has_row(screen, "stoppedReport", "unavailable (not-run)")
        },
    );
    assert_field(&not_run, "not run", "failure_stop");
    assert!(row(&not_run, "stoppedReport").contains("unavailable (not-run)"));
    assert!(!not_run.contains("started"));
    quit(terminal, 1);
}

#[test]
fn live_inspector_names_user_cancellation_and_unavailable_output() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  hold:
    kind: cmd
    command: {argv: [sh, -c, 'echo cancellation-ready; while [ -e hold ]; do sleep 0.05; done']}
  report:
    kind: cmd
    dependsOn: [hold]
    command: {argv: ["true"]}
    outputs:
      report: {kind: file, from: path, path: report.txt, mediaType: text/plain}
"#,
    );
    fs::write(bundle.execution_root().join("hold"), "").unwrap();
    let mut terminal = start(isolated_command(&bundle.args(&bundle.result("cancelled"))));
    terminal.wait_for("held command emitted its ready marker", |screen| {
        screen.contains("stdout │ cancellation-ready")
    });
    terminal.press(b"j");
    terminal.wait_for("pending report command is selected", |screen| {
        has_inspector(screen, "report", "cmd", "pending")
    });
    terminal.press(b"\x03");
    let screen = checkpoint(
        &mut terminal,
        "cancelled command and published result",
        |screen| {
            has_inspector(screen, "report", "cmd", "cancelled")
                && screen.contains("q quit")
                && has_row(screen, "│  cancellation", "user_request")
                && has_row(screen, "report  file", "unavailable (cancelled)")
        },
    );
    assert_field(&screen, "cancellation", "user_request");
    assert!(row(&screen, "report  file").contains("unavailable (cancelled)"));
    quit(terminal, 130);
}

#[test]
fn compact_inspector_ellipsizes_unicode_and_keeps_an_omission_count() {
    const STEP: &str = "reportWithAnIntentionallyLongIdentifier";
    let dependencies = (1..=8)
        .map(|index| format!("dependencyNumber{index}"))
        .collect::<Vec<_>>();
    let mut workflow = String::from("schemaVersion: 1\nsteps:\n");
    for dependency in &dependencies {
        writeln!(
            workflow,
            "  {dependency}:\n    kind: cmd\n    command: {{argv: [\"true\"]}}"
        )
        .unwrap();
    }
    writeln!(
        workflow,
        r#"  {STEP}:
    kind: cmd
    dependsOn: [{}]
    command: {{argv: [sh, -c, 'echo "{}" > report.txt; cp report.txt second.txt; while [ -e hold ]; do sleep 0.05; done']}}
    outputs:
      report: {{kind: file, from: path, path: report.txt, mediaType: text/plain}}
      second: {{kind: file, from: path, path: second.txt, mediaType: text/plain}}
"#,
        dependencies.join(", "),
        "構築工程の日本語を省略しても文字の途中で分割しない".repeat(4),
    )
    .unwrap();
    let bundle = RunBundle::new(&workflow);
    let hold = bundle.execution_root().join("hold");
    fs::write(&hold, "").unwrap();
    let mut terminal = TerminalSession::spawn(
        isolated_command(&bundle.args(&bundle.result("compact"))),
        (20, 64),
        false,
        true,
    );
    terminal.wait_for("compact graph reaches the held report command", |screen| {
        screen.contains("OUTPUTS") && screen.row(1).contains("8 ok")
    });
    terminal.press(b"jjjjjjjj");
    let compact = checkpoint(&mut terminal, "compact report inspector", |screen| {
        screen.contains("Waiting for output…")
            && screen.contains("OUTPUTS")
            && screen.contains("+2 more outputs")
            && screen.rows().any(|row| {
                row.contains("reportWithAn")
                    && row.contains("cmd")
                    && row.contains("running · required")
                    && single_digit_seconds(&row)
            })
    });
    assert!(compact.contains("OUTPUTS"), "{compact:?}");
    let title = row(&compact, "running · required");
    assert!(title.contains('…') && !title.contains(STEP), "{title}");
    assert!(!compact.contains("\u{fffd}"), "{compact:?}");
    assert!(compact.contains("+2 more outputs"), "{compact:?}");

    terminal.resize(32, 100);
    let wide = checkpoint(
        &mut terminal,
        "command and shortened dependency list",
        |screen| {
            screen.size() == (32, 100)
                && screen.contains("running · required")
                && single_digit_seconds(&screen.row(0))
                && has_row(screen, "│  command", "…")
                && has_row(screen, "│  depends on", " more")
        },
    );
    let command = row(&wide, "command");
    assert!(command.contains('構') && command.contains('…'), "{command}");
    let depends_on = row(&wide, "depends on");
    let shown_dependencies = dependencies
        .iter()
        .filter(|dependency| depends_on.contains(dependency.as_str()))
        .count();
    let omitted_dependencies = dependencies.len() - shown_dependencies;
    assert!(
        depends_on.contains(&dependencies[0])
            && omitted_dependencies > 0
            && depends_on.contains(&format!("+{omitted_dependencies} more")),
        "{depends_on}"
    );
    assert!(!wide.contains("\u{fffd}"), "{wide:?}");

    fs::remove_file(hold).unwrap();
    quit(terminal, 0);
}

#[test]
fn live_inspector_describes_each_agent_profile_and_harness() {
    let pi = PiStandIn::new(&PiScript::response());
    let claude = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let codex = CodexStandIn::new(&CodexScript::response());
    let path = fixture_path_with_host_tools(&[
        pi.path_directory(),
        claude.path_directory(),
        codex.path_directory(),
    ]);
    let bundle = RunBundle::new(include_str!(
        "../fixtures/workflow/v1/valid/mixed-agent-harnesses.yaml"
    ));
    for path in [
        "prompts/plan-system.md",
        "prompts/plan-message.md",
        "prompts/implement-system.md",
        "prompts/review-system.md",
    ] {
        bundle.write_source(path, "fixture");
    }
    let destination = bundle.result("agent-profiles");
    fs::create_dir(bundle.initial_cwd().join(".codex")).unwrap();
    let mut command = isolated_command(&bundle.args(&destination));
    command
        .env("PATH", path)
        .env("HOME", bundle.initial_cwd())
        .env("CLAUDE_CONFIG_DIR", bundle.claude_config())
        .env_remove("CODEX_HOME");
    let mut terminal = start(command);

    for (step, profile, harness, depends_on) in [
        (
            "plan",
            "piCoding",
            "pi · openai/gpt-5 · thinking=high",
            "none",
        ),
        (
            "implement",
            "claudeCoding",
            "claude code · claude-opus-4-1 · effort=xhigh",
            "plan",
        ),
        (
            "review",
            "codexCoding",
            "codex · gpt-5.4 · effort=xhigh",
            "implement",
        ),
    ] {
        let screen = checkpoint(&mut terminal, step, |screen| {
            screen.contains("q quit")
                && has_inspector(screen, step, "agent", "succeeded")
                && has_row(screen, "│  profile", profile)
                && has_row(screen, "│  harness", harness)
                && has_row(screen, "│  depends on", depends_on)
        });
        assert_field(&screen, "profile", profile);
        assert_field(&screen, "harness", harness);
        assert_field(&screen, "depends on", depends_on);
        assert!(
            !screen.contains("command       ") && !screen.contains("cwd           "),
            "{screen:?}"
        );
        if step != "review" {
            terminal.press(b"j");
        }
    }
    quit(terminal, 0);
}

fn stage_screen(bundle: &TreeBundle, destination: &Path) -> TerminalSession {
    let args = bundle
        .args(destination)
        .into_iter()
        .filter(|argument| argument != "--json")
        .collect::<Vec<_>>();
    start(isolated_command(&args))
}

#[test]
fn live_steps_and_inspector_present_a_stage_with_failed_child_as_failed() {
    let ordinary = stage_tree(STAGE_TREE_ROOT);
    fs::write(ordinary.execution_root().join("plan.md"), "unfenced").unwrap();
    for (bundle, missing_plan_export) in [(ordinary, false), (unexported_stage_tree(), true)] {
        let destination = bundle.result("failed-child");
        let mut terminal = stage_screen(&bundle, &destination);
        let plan_disposition = if missing_plan_export {
            "unavailable (absent)"
        } else {
            "captured"
        };
        let screen = checkpoint(
            &mut terminal,
            "failed child and published parent result",
            |screen| {
                screen.contains("q quit")
                    && has_inspector(screen, "design", "workflow", "failed")
                    && screen.row(1).contains("1 failed")
                    && screen.row(3).contains("× design")
                    && has_row(screen, "│  workflow", "design.yaml")
                    && has_row(screen, "│  failure", "child")
                    && has_row(screen, "outcome  text", "captured")
                    && has_row(screen, "plan  text", plan_disposition)
            },
        );
        assert!(screen.row(1).contains("1 failed"), "{screen:?}");
        let steps = screen.row(3);
        assert!(
            steps.split_once('│').unwrap().0.contains("× design"),
            "{steps}"
        );
        assert_field(&screen, "workflow", "design.yaml");
        assert!(
            row(&screen, "failure       ").contains("child"),
            "{screen:?}"
        );
        assert!(
            row(&screen, "outcome  text").contains("captured"),
            "{screen:?}"
        );
        let plan = row(&screen, "plan  text");
        let state = read_json(&destination.join("state.json"));
        let committed = state["attempts"][0]["progress"]["steps"][0]["outputs"]
            .as_array()
            .unwrap();
        let committed_output = |name: &str| committed.iter().any(|output| output["name"] == name);
        assert!(committed_output("outcome"), "{state}");
        assert!(plan.contains(plan_disposition), "{plan}");
        if missing_plan_export {
            assert!(!committed_output("plan"), "{state}");
        } else {
            assert!(committed_output("plan"), "{state}");
        }
        quit(terminal, 0);
    }
}

#[test]
fn live_inspector_reports_the_active_recovery_handler_round_and_state() {
    let workflow = include_str!("../fixtures/workflow-run/recovery-command-handler.yaml").replace(
        ": > command-repair-applied",
        "while [ -e handler-hold ]; do sleep 0.05; done\n              : > command-repair-applied",
    );
    let bundle = RunBundle::new(&workflow);
    let hold = bundle.execution_root().join("handler-hold");
    fs::write(&hold, "").unwrap();
    let mut terminal = start(isolated_command(
        &bundle.args(&bundle.result("recovery-round")),
    ));
    let screen = checkpoint(
        &mut terminal,
        "recovery handler actively running",
        |screen| {
            has_row(
                screen,
                "│  recovery",
                "recovery_handler cmd running · round 1/1",
            ) && single_digit_seconds(&screen.row(0))
        },
    );
    assert_field(
        &screen,
        "recovery",
        "recovery_handler cmd running · round 1/1",
    );
    fs::remove_file(hold).unwrap();
    checkpoint(
        &mut terminal,
        "the recovered step committed its output",
        |screen| {
            screen.contains("q quit")
                && has_inspector(screen, "verify", "cmd", "succeeded")
                && screen.contains("captured")
        },
    );
    quit(terminal, 0);
}

#[test]
fn live_retry_and_plain_view_agree_on_the_inherited_step() {
    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  report:
    kind: cmd
    command: {argv: [sh, -c, 'printf report > report.txt']}
    outputs:
      report: {kind: file, from: path, path: report.txt, mediaType: text/plain}
  verify:
    kind: cmd
    inputs:
      report:
        ref: outputs.report.report
    command: {argv: [test, -e, repaired]}
"#,
    );
    let destination = bundle.result("retry-inherits-report");
    let first = isolated_command(&bundle.args(&destination))
        .arg("--json")
        .candidate_output()
        .unwrap();
    assert_eq!(first.status.code(), Some(1), "{first:?}");
    fs::write(bundle.execution_root().join("repaired"), "").unwrap();
    let arguments = |operation: &str, options: &[&str]| {
        let mut args = vec![
            "workflow".to_owned(),
            "run".to_owned(),
            operation.to_owned(),
            destination.to_string_lossy().into_owned(),
        ];
        args.extend(options.iter().map(|option| (*option).to_owned()));
        args
    };
    let mut terminal = start(isolated_command(&arguments("retry", &["--from", "verify"])));
    let inherited = checkpoint(
        &mut terminal,
        "inherited report reconciled with the published attempt",
        |screen| {
            screen.contains("q quit")
                && has_inspector(screen, "report", "cmd", "inherited")
                && has_row(screen, "│  inheritance", "prior attempt 1 (Succeeded)")
                && has_row(screen, "✓  report  file", "captured")
        },
    );
    let inheritance = row(&inherited, "inheritance");
    let (_, detail) = inheritance.split_once("inheritance").unwrap();
    let detail = detail.trim();
    assert!(
        detail.contains("prior attempt 1 (Succeeded)"),
        "{inheritance}"
    );
    assert!(row(&inherited, "✓  report  file").contains("captured"));
    quit(terminal, 0);
    let plain = isolated_command(&arguments("view", &["--plain", "--color", "never"]))
        .candidate_output()
        .unwrap();
    assert!(plain.status.success(), "{plain:?}");
    let view = String::from_utf8(plain.stdout).unwrap();
    let step = view
        .lines()
        .find(|line| line.starts_with("- node report "))
        .unwrap_or_else(|| panic!("{view}"));
    assert!(
        step.contains("state inherited") && step.ends_with(detail),
        "{step}"
    );
}
