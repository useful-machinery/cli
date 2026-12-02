use std::fs;
use std::process::Command;

use rustix::process::{Pid, Signal, kill_process};
use serde_json::json;

use crate::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use crate::codex_harness::{CodexProtocol, CodexScript, CodexStandIn, LEAD_THREAD, TURN_ID};
use crate::harness::activity_observations;
use crate::workflow_nested::{asking_tree, nested_command};
use crate::workflow_run::{
    RunBundle, fixture_path_with_host_tools, isolated_command, progress_position, progress_records,
    response_claude_code_agent_source, response_codex_agent_source,
};
use crate::{CandidateCommand as _, poll_until};

fn create(bundle: &RunBundle, result: &str, options: &[&str]) -> Command {
    let mut args = bundle.args(&bundle.result(result));
    let workflow = args.pop().unwrap();
    args.extend(options.iter().map(|option| (*option).to_owned()));
    args.push(workflow);
    isolated_command(&args)
}

#[test]
fn redirected_progress_frames_and_normalizes_child_output_before_cancellation() {
    use std::process::Stdio;

    let bundle = RunBundle::new(
        r#"schemaVersion: 1
steps:
  emit:
    kind: cmd
    command:
      argv: [sh, -c, 'printf "%s\n" "$1" >&2; cat payload', emit, 'two words']
  pending:
    kind: cmd
    dependsOn: [emit]
    command:
      argv: [sh, -c, ': > ready; exec sleep 30']
"#,
    );
    let long = "long-record-".repeat(100);
    let safety_boundary = "x".repeat(16_384);
    let oversized_osc = "a".repeat(4_094);
    let mut payload = format!("{long}\n{safety_boundary}z\n").into_bytes();
    payload.extend_from_slice(
        b"a\r\n\rB\rC\tD\x1b[31mred\x1b[0m\x1b]title\x07\x1bPprivate\x1b\\\x1b7\xff\xe2\x80\xae\x1b]incomplete\n",
    );
    payload.extend_from_slice(b"\x1b[\xc2\xa2\n");
    payload.extend_from_slice(format!("\x1b]{oversized_osc}z\ntail-without-newline").as_bytes());
    fs::write(bundle.execution_root().join("payload"), payload).unwrap();

    let child = create(
        &bundle,
        "run",
        &["--plain", "--color", "never", "--max-parallel", "2"],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn_buffered()
    .unwrap();
    let pid = Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    let drain = std::thread::spawn(move || child.wait_with_output().unwrap());
    let started = bundle.execution_root().join("ready");
    poll_until(
        "dependent step to start",
        || (started.exists(), drain.is_finished()),
        |&(ready, exited)| ready || exited,
    );
    if !drain.is_finished() {
        kill_process(pid, Signal::INT).unwrap();
    }
    let output = drain.join().unwrap();

    assert_eq!(output.status.code(), Some(130), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let records = progress_records(&output.stdout);
    let log = String::from_utf8(output.stdout).unwrap();
    let destination = fs::canonicalize(bundle.result("run")).unwrap();
    assert_eq!(
        log.lines().next().unwrap(),
        format!(
            "run {} · main.yaml · 2 steps · concurrency 2",
            destination.display()
        )
    );
    let start = progress_position(&records, "emit", "start");
    assert!(
        records[start]
            .detail
            .join(" ")
            .ends_with("emit 'two words'")
    );
    let stderr = progress_position(&records, "emit", "stderr");
    assert_eq!(records[stderr].detail, ["two", "words"]);

    let stdout = log
        .lines()
        .filter_map(|line| {
            let (_, rest) = line.strip_prefix('[')?.split_once("] ")?;
            let rest = rest.strip_prefix("emit ")?.trim_start();
            Some(rest.strip_prefix("stdout")?.trim_start())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        stdout,
        [
            long.as_str(),
            safety_boundary.as_str(),
            "↪ z",
            "a",
            "",
            "B",
            r"C       Dred\xff\u{202e}\x1b]incomplete",
            r"\x1b[\xc2\xa2",
            &format!("\\x1b]{oversized_osc}z"),
            "tail-without-newline",
        ]
    );
    assert!(!log.contains('\u{1b}') && !log.contains('↳'), "{log}");
    let acknowledgement = progress_position(&records, "@workflow", "cancelling");
    let step = progress_position(&records, "pending", "cancelling");
    assert!(acknowledgement < step);
    assert_eq!(records[acknowledgement].detail[0], "user_request");
    assert_eq!(records[step].detail, ["user_request"]);
    assert_eq!(
        records
            .iter()
            .filter(|record| record.scope == "@workflow" && record.token == "cancelling")
            .count(),
        1
    );
}

#[test]
fn redirected_plain_progress_keeps_the_full_scope_of_a_nested_stage() {
    let bundle = asking_tree();
    let fixture = nested_command(&bundle, "run");
    let mut command = Command::new(fixture.get_program());
    command.args(fixture.get_args().map(|arg| {
        if arg == "--json" {
            std::ffi::OsStr::new("--plain")
        } else {
            arg
        }
    }));
    for (name, value) in fixture.get_envs() {
        if let Some(value) = value {
            command.env(name, value);
        } else {
            command.env_remove(name);
        }
    }
    let output = command.candidate_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let records = progress_records(&output.stdout);
    let order = [
        progress_position(&records, "outer", "start"),
        progress_position(&records, "outer[2].work.prep", "done"),
        progress_position(&records, "outer[2].work.decide", "start"),
        progress_position(&records, "outer[2].work.decide", "done"),
        progress_position(&records, "outer", "done"),
    ];
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
    assert_eq!(
        records[order[2]].detail,
        ["cmd", "·", "nested-step", "work", "worked"]
    );
}

#[test]
fn plain_claude_code_events_expose_normalized_text_and_hide_native_payloads() {
    let mut script = ClaudeCodeScript::response();
    script.frames = script.frames.replacen(
        r#""text":"claude response""#,
        r#""text":"visible\u001b[2J\nsecond\u202e""#,
        1,
    );
    let events = [
        json!({"type": "future_event", "nativeSecret": "private-harness-payload"}),
        json!({"type": "system", "subtype": "hook_started", "nativeSecret": "private-harness-payload"}),
        json!({"type": "system", "subtype": "hostile \u{1b}[2J", "nativeSecret": "private-harness-payload"}),
    ];
    let init_end = script.frames.find('\n').unwrap() + 1;
    for event in events.into_iter().rev() {
        script.frames.insert_str(init_end, &format!("{event}\n"));
    }
    let bundle = agent_bundle(response_claude_code_agent_source());
    let stand_in = ClaudeCodeStandIn::new(&script);
    let output = create(&bundle, "run", &["--plain"])
        .env(
            "PATH",
            fixture_path_with_host_tools(&[stand_in.path_directory()]),
        )
        .env("HOME", bundle.initial_cwd())
        .env("CLAUDE_CONFIG_DIR", bundle.claude_config())
        .candidate_output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let log = String::from_utf8_lossy(&output.stdout);
    assert!(!log.contains("private-harness-payload") && !log.contains("hostile"));
    assert!(!log.contains('\u{1b}') && !log.contains('\u{202e}'));
    assert_eq!(
        activity_observations(&output.stdout, "assistant"),
        ["visible", r"second\u{202e}"]
    );
    let events = activity_observations(&output.stdout, "harness_event");
    assert_eq!(events.len(), 3, "{log}");
    assert!(events[0].ends_with(" · future_event"), "{events:?}");
    assert!(
        events[1].ends_with(" · system · hook_started"),
        "{events:?}"
    );
    assert!(
        events[2].starts_with("unrecognized harness event") && !events[2].contains('·'),
        "{events:?}"
    );
}

#[test]
fn plain_codex_events_expose_normalized_text_and_hide_native_payloads() {
    let mut protocol = CodexProtocol::default();
    protocol.turn.extend([
        json!({"method": "future/notice", "params": {"nativeSecret": "private-harness-payload"}})
            .into(),
        json!({"method": "item/agentMessage/delta", "params": {
            "threadId": LEAD_THREAD, "turnId": TURN_ID,
            "itemId": "final", "delta": "visible\u{1b}[2J\nsecond\u{202e}"
        }})
        .into(),
        json!({"method": "item/completed", "params": {
            "threadId": LEAD_THREAD, "turnId": TURN_ID,
            "item": {"type": "agentMessage", "id": "final", "phase": "final_answer",
                     "text": "visible\u{1b}[2J\nsecond\u{202e}"}
        }})
        .into(),
        json!({"method": "turn/completed", "params": {
            "threadId": LEAD_THREAD,
            "turn": {"id": TURN_ID, "items": [], "status": "completed"}
        }})
        .into(),
    ]);
    let script = CodexScript {
        protocol: Some(protocol),
        ..CodexScript::response()
    };
    let stand_in = CodexStandIn::new(&script);
    let bundle = agent_bundle(response_codex_agent_source());
    fs::create_dir(bundle.initial_cwd().join(".codex")).unwrap();
    let output = create(&bundle, "run", &["--plain"])
        .env(
            "PATH",
            fixture_path_with_host_tools(&[stand_in.path_directory()]),
        )
        .env("HOME", bundle.initial_cwd())
        .env_remove("CODEX_HOME")
        .candidate_output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let log = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!log.contains("private-harness-payload"));
    assert!(!log.contains('\u{1b}') && !log.contains('\u{202e}'));
    assert_eq!(
        activity_observations(&output.stdout, "assistant"),
        ["visible", r"second\u{202e}"],
        "{log}"
    );
    let events = activity_observations(&output.stdout, "harness_event");
    assert_eq!(events.len(), 1, "{log}");
    assert!(events[0].ends_with(" · future/notice"), "{events:?}");
}

fn agent_bundle(source: &str) -> RunBundle {
    let bundle = RunBundle::new(source);
    bundle.write_source("system.md", "system");
    bundle.write_source("message.md", "prompt");
    bundle
}

#[cfg(target_os = "linux")]
mod terminal {
    use std::fs::File;
    use std::io::Read as _;
    use std::process::{Command, Output, Stdio};

    use rustix::termios::Winsize;
    use useful_test_support::screen::{Color, Screen};

    use super::{RunBundle, create};
    use crate::terminal::TerminalSession;
    use crate::{TestPty, open_test_pty, poll_until, record_command};

    const COMMAND: &str = "schemaVersion: 1\nsteps:\n  show:\n    kind: cmd\n    command: {argv: [echo, plain-payload]}\n";

    #[test]
    fn wrapping_preserves_alignment_and_wide_cells_on_the_primary_screen() {
        let wide = "界".repeat(65);
        let bundle = RunBundle::new(&format!(
            "schemaVersion: 1\nsteps:\n  expectedFailure:\n    kind: cmd\n    command: {{argv: [printf, '%s', '{wide}']}}\n"
        ));
        for (columns, color, name) in [
            (70, false, "hanging"),
            (70, true, "hanging-color"),
            (60, false, "stacked"),
            (60, true, "stacked-color"),
        ] {
            let exit = TerminalSession::spawn(
                create(&bundle, name, &["--plain", "--color", "auto"]),
                (40, columns),
                color,
                true,
            )
            .finish();
            assert!(exit.status.success(), "{exit:?}");
            assert_eq!(exit.alternate_entries, 0);
            assert!(exit.stderr.is_empty(), "{exit:?}");
            let screen = exit.primary;
            let lines = screen.rows().collect::<Vec<_>>();
            let start = lines
                .iter()
                .position(|line| line.contains("expectedFailure") && line.contains("start"))
                .unwrap();
            let output = lines
                .iter()
                .position(|line| line.contains("expectedFailure") && line.contains("stdout"))
                .unwrap();
            let done = lines
                .iter()
                .position(|line| line.contains("expectedFailure") && line.contains("done"))
                .unwrap();
            let raw = String::from_utf8(exit.output).unwrap();

            let marker_column = if columns == 70 {
                lines[start].find("cmd ·").unwrap()
            } else {
                assert!(
                    lines[start].ends_with("expectedFailure start"),
                    "{screen:?}"
                );
                assert!(lines[start + 1].starts_with("  cmd ·"), "{screen:?}");
                assert!(lines[output + 1].starts_with("  界"), "{screen:?}");
                4
            };
            for (first, end) in [(start, output), (output, done)] {
                let detail = first + usize::from(columns == 60);
                assert!(end > detail + 1, "{screen:?}");
                for (index, line) in lines.iter().enumerate().take(end).skip(detail + 1) {
                    assert_eq!(line.find('↳'), Some(marker_column), "{screen:?}");
                    let cell = screen
                        .cell(
                            u16::try_from(index).unwrap(),
                            u16::try_from(marker_column).unwrap(),
                        )
                        .unwrap();
                    assert_eq!(matches!(cell.fgcolor(), Color::Rgb(..)), color, "{cell:?}");
                }
                assert_wide_cells(&screen, detail..end, columns);
                assert_eq!(
                    lines[detail..end]
                        .iter()
                        .map(|line| line.matches('界').count())
                        .sum::<usize>(),
                    wide.chars().count(),
                    "{screen:?}"
                );
            }
            // The screen rows above establish that the terminal never wraps a record by
            // itself. The terminal bytes only check whether the renderer emitted color.
            assert_eq!(raw.contains("\x1b[38;2;"), color);
        }
    }

    fn assert_wide_cells(screen: &Screen, rows: std::ops::Range<usize>, columns: u16) {
        for row in rows {
            let row = u16::try_from(row).unwrap();
            for col in 0..columns {
                if screen.cell(row, col).unwrap().contents() == "界" {
                    assert!(
                        screen
                            .cell(row, col + 1)
                            .is_some_and(|cell| cell.is_wide_continuation()),
                        "split wide character at {row},{col}\n{screen:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn reserving_a_terminal_stdin_for_text_input_selects_plain_mode() {
        let bundle = RunBundle::new(
            "schemaVersion: 1\ninputs:\n  request: {kind: text}\nsteps:\n  show:\n    kind: cmd\n    inputs:\n      request: {ref: inputs.request}\n    command: {argv: [sh, -c, 'cat \"$USEFUL_STEP_INPUTS/values/request\"']}\n",
        );
        let mut terminal = TerminalSession::spawn(
            create(&bundle, "run", &["--input-text-file", "request", "-"]),
            (30, 100),
            false,
            false,
        );
        terminal.press(b"reserved-input\n\x04");
        let exit = terminal.finish();
        assert!(exit.status.success(), "{exit:?}");
        assert_eq!(exit.alternate_entries, 0);
        assert!(
            exit.primary
                .rows()
                .any(|line| line.contains("stdout") && line.ends_with("reserved-input")),
            "{exit:?}"
        );
    }

    #[test]
    fn automatic_color_follows_the_selected_human_destination() {
        let bundle = RunBundle::new(COMMAND);
        let json = run_with_terminal(
            create(&bundle, "json", &["--json", "--color", "auto"]),
            Some("xterm-256color"),
            false,
        );
        assert!(json.status.success(), "{json:?}");
        let result: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(result["result"]["outcome"], "succeeded", "{result}");
        assert!(!json.stdout.contains(&0x1b));
        let stderr = String::from_utf8(json.stderr).unwrap();
        assert!(
            stderr.contains("\x1b[38;2;") && stderr.contains("plain-payload"),
            "{stderr:?}"
        );

        let plain = run_with_terminal(
            create(&bundle, "plain", &["--plain", "--color", "auto"]),
            Some("xterm-256color"),
            false,
        );
        assert!(plain.status.success(), "{plain:?}");
        let stdout = std::str::from_utf8(&plain.stdout).unwrap();
        assert!(
            stdout.contains("plain-payload") && !stdout.contains('\u{1b}'),
            "{stdout:?}"
        );
        assert!(plain.stderr.is_empty(), "{plain:?}");
    }

    #[test]
    fn missing_empty_or_dumb_term_disables_the_interface_and_color() {
        let bundle = RunBundle::new(COMMAND);
        for (name, term) in [("unset", None), ("empty", Some("")), ("dumb", Some("dumb"))] {
            let output = run_with_terminal(create(&bundle, name, &["--color", "auto"]), term, true);
            assert!(output.status.success(), "{name}: {output:?}");
            let stdout = std::str::from_utf8(&output.stdout).unwrap();
            assert!(
                stdout.starts_with("run ") && stdout.contains("plain-payload"),
                "{name}: {stdout:?}"
            );
            assert!(!stdout.contains('\u{1b}'), "{name}: {stdout:?}");
            assert!(output.stderr.is_empty(), "{name}: {output:?}");
        }
    }

    /// Run with terminal stdin and exactly one terminal output, leaving the other on a pipe.
    /// TerminalSession supplies its own TERM and always connects stdout to the terminal.
    fn run_with_terminal(
        mut command: Command,
        term: Option<&str>,
        stdout_terminal: bool,
    ) -> Output {
        let TestPty { master, slave } = open_test_pty(Some(&Winsize {
            ws_row: 30,
            ws_col: 100,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }))
        .unwrap();
        command.env_remove("NO_COLOR");
        if let Some(term) = term {
            command.env("TERM", term);
        } else {
            command.env_remove("TERM");
        }
        let terminal = Stdio::from(rustix::io::dup(&slave).unwrap());
        let pipe = Stdio::piped();
        let (stdout, stderr) = if stdout_terminal {
            (terminal, pipe)
        } else {
            (pipe, terminal)
        };
        let mut child = command
            .stdin(Stdio::from(slave))
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .unwrap();
        // Command holds its configured descriptors. Keep only its arguments for the transcript.
        let arguments = command
            .get_args()
            .map(std::ffi::OsStr::to_owned)
            .collect::<Vec<_>>();
        drop(command);
        // With the short fixture, both destinations fit in their buffers before reading.
        poll_until(
            "noninteractive run to exit",
            || child.try_wait().unwrap(),
            Option::is_some,
        );
        let mut output = child.wait_with_output().unwrap();
        let mut bytes = Vec::new();
        if let Err(error) = File::from(master).read_to_end(&mut bytes) {
            assert_eq!(error.raw_os_error(), Some(libc::EIO), "{error}");
        }
        if stdout_terminal {
            output.stdout = bytes;
        } else {
            output.stderr = bytes;
        }
        let mut invocation = Command::new(crate::executable());
        invocation.args(arguments);
        record_command(&invocation, None, &output);
        output
    }
}
