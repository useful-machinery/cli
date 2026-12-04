use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use rustix::process::Signal;
use useful_test_support::screen::Screen;
use useful_test_support::watchdog::{FIXTURE_WAIT_BASE, host_scaled_duration};

use super::terminal::{TerminalExit, TerminalSession, checkpoint};
use super::workflow_run::{
    RunBundle, finalizer_signal_bundle, isolated_command, result_json, signal_bundle,
};

const WIDE: (u16, u16) = (24, 140);
const MINIMUM: (u16, u16) = (20, 64);
const TOO_SMALL: (u16, u16) = (12, 50);
const CTRL_C: &[u8] = b"\x03";
const ESC: &[u8] = b"\x1b";
const RESULT: &str = "attempts/000001/result";

const WATCH_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  prepare:
    kind: cmd
    command:
      argv: [sh, -c, 'touch prepare-started; printf "prepare-one\n"; until [ -e append ]; do sleep 0.05; done; printf "prepare-two\n"; until [ -e next ]; do sleep 0.05; done']
  consume:
    kind: cmd
    dependsOn: [prepare]
    command:
      argv: [sh, consume.sh, inspect-argument]
"#;

const HOLD_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  held:
    kind: cmd
    command: {argv: [sh, run.sh]}
  next:
    kind: cmd
    dependsOn: [held]
    command: {argv: ["true"]}
"#;

fn footer(screen: &Screen) -> String {
    screen.row(screen.size().0 - 1).trim_end().to_owned()
}

fn selected(screen: &Screen, step: &str) -> bool {
    screen
        .rows()
        .any(|row| row.starts_with('▏') && row.split_whitespace().nth(2) == Some(step))
}

fn step_duration_is_in_seconds(screen: &Screen) -> bool {
    // Hold the step until its duration has the width that the graph uses after release.
    screen
        .row(0)
        .split_whitespace()
        .next_back()
        .is_some_and(|duration| {
            matches!(duration.as_bytes(), [b'1'..=b'9', b'.', b'0'..=b'9', b's'])
        })
}

fn has_help(screen: &Screen) -> bool {
    screen.contains("? — all commands")
}

fn has_complete_help(screen: &Screen) -> bool {
    // The RUN group comes last in both layouts. Its command is distinct from the footer.
    has_help(screen) && screen.contains("→ cancel run")
}

fn assert_offers(screen: &Screen, controls: &[&str]) {
    let footer = footer(screen);
    for control in controls {
        assert!(footer.contains(control), "missing {control:?}\n{screen:?}");
    }
}

fn quit_offered(screen: &Screen) -> bool {
    footer(screen).contains("q quit") || screen.contains("Press q to quit.")
}

fn published(terminal: &mut TerminalSession, destination: &Path) -> Screen {
    let screen = checkpoint(terminal, "quit is available after release", quit_offered);
    assert!(destination.join(RESULT).join("result.json").is_file());
    assert!(
        !crate::probe_run_ownership(destination),
        "q was offered before release"
    );
    screen
}

fn start(bundle: &RunBundle, destination: &Path) -> TerminalSession {
    TerminalSession::spawn(
        isolated_command(&bundle.args(destination)),
        WIDE,
        true,
        false,
    )
}

fn finish(terminal: TerminalSession, code: i32) -> TerminalExit {
    let exit = terminal.finish();
    assert_eq!(exit.status.code(), Some(code), "{exit:?}");
    assert_eq!(exit.alternate_entries, 1, "{exit:?}");
    assert!(
        exit.last_alternate
            .as_ref()
            .is_some_and(Screen::cursor_hidden),
        "{exit:?}"
    );
    assert!(
        !exit.primary.alternate() && !exit.primary.cursor_hidden(),
        "{exit:?}"
    );
    exit
}

fn consume_keys(terminal: &mut TerminalSession, keys: &[u8]) {
    terminal.press(keys);
    crate::poll_until(
        "terminal reads the typed keys",
        || rustix::io::ioctl_fionread(terminal.slave()).unwrap(),
        |unread| *unread == 0,
    );
}

fn wait_for_small_redraw(
    terminal: &mut TerminalSession,
    (rows, cols): (u16, u16),
    on_surface: impl Fn(&Screen) -> bool,
) -> Screen {
    terminal.resize_until(
        (rows, cols),
        "small surface redraws after early q",
        |screen| {
            on_surface(screen)
                && screen
                    .cell(rows - 1, cols - 1)
                    .is_some_and(|cell| cell.contents() == "┘")
        },
    )
}

fn release(bundle: &RunBundle, gate: &str) {
    fs::write(bundle.execution_root().join(gate), []).unwrap();
}

// SC-LOCALREAD-1
#[test]
fn watches_a_dependent_step_and_leaves_the_published_summary_in_scrollback() {
    let bundle = RunBundle::new(WATCH_WORKFLOW);
    fs::write(
        bundle.execution_root().join("consume.sh"),
        r#"
        touch consume-started
        for word in $(seq 1 40); do printf 'consume-%02d\n' "$word"; done
        until [ -e finish ]; do sleep 0.05; done
    "#,
    )
    .unwrap();
    let destination = bundle.result("scenario");

    // Holding the first command back until the graph shows would take a kernel lock on
    // the runner's step fence, which a candidate without native code cannot honour. The
    // first command holds itself after its first record instead, so the interface is
    // seen open with the dependent command not started.
    let mut terminal = start(&bundle, &destination);
    let initial = terminal.wait_for("interface opens with both commands listed", |screen| {
        let footer = footer(screen);
        screen.alternate()
            && selected(screen, "prepare")
            && screen.row(5).contains("consume")
            && footer.contains("↵ open")
            && footer.contains("^C cancel run")
            && footer.contains("? help")
    });
    assert!(!bundle.execution_root().join("consume-started").exists());
    assert!(!quit_offered(&initial), "{initial:?}");

    checkpoint(
        &mut terminal,
        "preview follows the first record",
        |screen| {
            selected(screen, "prepare")
                && screen.contains("stdout │ prepare-one")
                && screen.contains("● following · 1 line")
                && step_duration_is_in_seconds(screen)
        },
    );
    release(&bundle, "append");
    checkpoint(&mut terminal, "preview follows the next record", |screen| {
        selected(screen, "prepare")
            && screen.contains("stdout │ prepare-two")
            && screen.contains("● following · 2 lines")
    });
    terminal.press(b"j");
    checkpoint(&mut terminal, "inspect the dependent command", |screen| {
        selected(screen, "consume")
            && screen.contains("inspect-argument")
            && screen
                .rows()
                .any(|row| row.contains("depends on") && row.contains("prepare"))
    });
    assert!(!bundle.execution_root().join("consume-started").exists());

    release(&bundle, "next");
    let running = terminal.wait_for("dependent step produces its last record", |screen| {
        screen.contains("stdout │ consume-40") && step_duration_is_in_seconds(screen)
    });
    assert!(
        !quit_offered(&running) && !destination.join(RESULT).exists(),
        "{running:?}"
    );
    release(&bundle, "finish");
    let settled = published(&mut terminal, &destination);
    assert!(settled.row(1).contains("2 ok"), "{settled:?}");
    assert_eq!(result_json(&destination)["outcome"], "succeeded");

    terminal.press(b"\r");
    checkpoint(
        &mut terminal,
        "Enter opens the selected step's log",
        |screen| {
            screen.row(0).contains("consume")
                && footer(screen).contains("LOG")
                && screen.contains("● following")
                && screen.contains("stdout │ consume-40")
        },
    );
    terminal.press(b"k");
    checkpoint(&mut terminal, "k moves up and pauses following", |screen| {
        screen.contains("paused · 1 line behind") && !screen.contains("stdout │ consume-40")
    });
    terminal.press(b"F");
    checkpoint(&mut terminal, "F follows the tail again", |screen| {
        screen.contains("● following") && screen.contains("stdout │ consume-40")
    });
    terminal.press(ESC);
    checkpoint(
        &mut terminal,
        "Escape returns with the dependent step selected",
        |screen| selected(screen, "consume") && footer(screen).contains("DAG"),
    );
    terminal.press(b"q");
    let exit = finish(terminal, 0);
    let path = fs::canonicalize(destination.join(RESULT)).unwrap();
    assert!(exit.primary.contains(path.to_str().unwrap()), "{exit:?}");
    assert!(exit.primary.contains("result succeeded"), "{exit:?}");
    assert!(
        !exit
            .last_alternate
            .unwrap()
            .contains(path.to_str().unwrap())
    );
}

fn held_workflow(exit_status: i32) -> RunBundle {
    let bundle = RunBundle::new(HOLD_WORKFLOW);
    fs::write(
        bundle.execution_root().join("run.sh"),
        format!(
            r#"
        for word in $(seq 1 40); do printf 'held-%02d %0140d\n' "$word" 0; done
        until [ -e finish ]; do sleep 0.05; done
        exit {exit_status}
    "#
        ),
    )
    .unwrap();
    bundle
}

fn wait_for_held(terminal: &mut TerminalSession) {
    terminal.wait_for(
        "held step is selected after emitting every record",
        |screen| {
            selected(screen, "held")
                && screen.contains("stdout │ held-40")
                && footer(screen).contains("^C cancel run")
        },
    );
}

fn assert_help(screen: &Screen, full_log: bool) {
    for text in [
        "? — all commands",
        "esc to dismiss",
        "MOVE",
        "VIEW",
        "FILTER",
        "RUN",
    ] {
        assert!(screen.contains(text), "missing {text:?}\n{screen:?}");
    }
    let (present, absent) = if full_log {
        ("JUMP", "OPEN")
    } else {
        ("OPEN", "JUMP")
    };
    assert!(
        screen.contains(present) && !screen.contains(absent),
        "{screen:?}"
    );
}

#[test]
fn contextual_help_and_footers_keep_their_keys_at_wide_and_minimum_sizes() {
    let bundle = held_workflow(0);
    let destination = bundle.result("help");
    let mut terminal = start(&bundle, &destination);
    wait_for_held(&mut terminal);
    terminal.wait_for(
        "held step fills the duration column",
        step_duration_is_in_seconds,
    );
    for (key, step) in [(b"j".as_slice(), "next"), (b"k".as_slice(), "held")] {
        terminal.press(key);
        terminal.wait_for("selection moves to the boundary", |screen| {
            selected(screen, step)
        });
        terminal.press(key);
        terminal.press(b"?");
        let help = terminal.wait_for("redraw after pressing the key again", has_help);
        assert!(selected(&help, step), "{help:?}");
        terminal.press(ESC);
        terminal.wait_for("return from the boundary check", |screen| !has_help(screen));
    }

    for (rows, cols) in [WIDE, MINIMUM] {
        if (rows, cols) != WIDE {
            terminal.resize(rows, cols);
        }
        let split = checkpoint(&mut terminal, "split footer", |screen| {
            screen.size() == (rows, cols)
                && selected(screen, "held")
                && footer(screen).contains("DAG")
                && !has_help(screen)
        });
        assert_offers(
            &split,
            &["↑/k up", "↓/j down", "↵ open", "^C cancel run", "? help"],
        );
        terminal.press(b"?");
        let help = checkpoint(&mut terminal, "split help groups", has_complete_help);
        assert_help(&help, false);
        assert_eq!(footer(&help), footer(&split));
        // The final j would also move the selection if ? dismissed the overlay.
        terminal.press(b"jj\r12FfgGllx?j");
        terminal.press(ESC);
        let split = checkpoint(
            &mut terminal,
            "Escape dismisses split help only",
            |screen| {
                !has_help(screen) && footer(screen).contains("DAG") && selected(screen, "held")
            },
        );
        assert!(!split.contains("hidden"), "{split:?}");

        terminal.press(b"\r");
        let full_log_footer_end = if cols == WIDE.1 {
            "F follow  ^C cancel run  ? help"
        } else {
            "F  ^C  ? help"
        };
        let full_log = checkpoint(&mut terminal, "full-log footer", |screen| {
            let footer = footer(screen);
            footer.contains("LOG")
                && footer.ends_with(full_log_footer_end)
                && screen.row(0).contains("held")
        });
        assert_offers(&full_log, &["Esc", "↑/k", "↓/j", "F", "^C", "? help"]);
        if cols == WIDE.1 {
            assert_offers(
                &full_log,
                &[
                    "PgUp/b",
                    "PgDn/f",
                    "←/h",
                    "→/l",
                    "F follow",
                    "^C cancel run",
                ],
            );
        }
        terminal.press(b"k");
        let paused = terminal.wait_for("log pauses before opening help", |screen| {
            screen.contains("paused · 1 line behind") || screen.contains("● 1 behind")
        });
        terminal.press(b"?");
        let help = checkpoint(&mut terminal, "full-log help groups", has_complete_help);
        assert_help(&help, true);
        assert_eq!(footer(&help), footer(&full_log));
        terminal.press(b"j\r12gbfllxF?F");
        terminal.press(ESC);
        let log = checkpoint(
            &mut terminal,
            "Escape dismisses full-log help only",
            |screen| !has_help(screen) && footer(screen).contains("LOG"),
        );
        assert!(
            log.contains("paused · 1 line behind") || log.contains("● 1 behind"),
            "{log:?}"
        );
        let records = |screen: &Screen| {
            screen
                .rows()
                .filter(|row| row.contains("│ held-"))
                .map(|row| row.trim_end().to_owned())
                .collect::<Vec<_>>()
        };
        let before = records(&paused);
        assert!(!before.is_empty(), "{paused:?}");
        assert_eq!(records(&log), before);
        terminal.press(ESC);
        terminal.wait_for("Escape returns to split", |screen| {
            footer(screen).contains("DAG")
        });
    }

    release(&bundle, "finish");
    let completed = published(&mut terminal, &destination);
    assert_offers(&completed, &["q quit", "? help"]);
    assert!(!footer(&completed).contains("^C"), "{completed:?}");
    terminal.press(b"?");
    let help = checkpoint(&mut terminal, "completed help offers quit", |screen| {
        has_help(screen) && screen.contains("→ quit")
    });
    assert_help(&help, false);
    assert!(!help.contains("^C"), "{help:?}");
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn quit_is_inert_until_publication_on_every_surface() {
    for (surface, keys, size, expected_exit) in [
        ("split", b"".as_slice(), WIDE, 0),
        ("full log", b"\r".as_slice(), WIDE, 1),
        ("split help", b"?".as_slice(), WIDE, 0),
        ("full-log help", b"\r?".as_slice(), WIDE, 0),
        ("too small", b"".as_slice(), TOO_SMALL, 0),
    ] {
        let bundle = held_workflow(if expected_exit == 1 { 23 } else { 0 });
        let destination = bundle.result("quit");
        let mut terminal = start(&bundle, &destination);
        wait_for_held(&mut terminal);
        terminal.wait_for(
            "held step fills the duration column",
            step_duration_is_in_seconds,
        );
        if size != WIDE {
            terminal.resize(size.0, size.1);
        }
        if !keys.is_empty() {
            terminal.press(keys);
        }
        let on_surface = |screen: &Screen| match surface {
            "split" => footer(screen).contains("DAG") && !has_help(screen),
            "full log" => footer(screen).contains("LOG") && !has_help(screen),
            "split help" => footer(screen).contains("DAG") && has_help(screen),
            "full-log help" => footer(screen).contains("LOG") && has_help(screen),
            _ => screen.contains("Terminal too small") && screen.contains("64x20"),
        };
        let active = checkpoint(
            &mut terminal,
            "surface before the run is finished",
            on_surface,
        );
        assert!(
            !quit_offered(&active) && !destination.join(RESULT).exists(),
            "{surface}\n{active:?}"
        );
        if surface == "too small" {
            assert!(
                active.contains("Ctrl-C cancels the workflow."),
                "{active:?}"
            );
        }
        consume_keys(&mut terminal, b"q");
        let still_active = if surface == "too small" {
            wait_for_small_redraw(&mut terminal, (size.0, size.1 + 1), on_surface)
        } else {
            let had_help = has_help(&active);
            let (open, close) = if had_help {
                (ESC, b"?".as_slice())
            } else {
                (b"?".as_slice(), ESC)
            };
            terminal.press(open);
            terminal.wait_for(
                "early q leaves the underlying interface responsive",
                |screen| has_help(screen) != had_help && screen.alternate(),
            );
            terminal.press(close);
            terminal.wait_for("surface remains open after early q", on_surface)
        };
        assert!(!quit_offered(&still_active), "{surface}\n{still_active:?}");
        release(&bundle, "finish");
        let completed = published(&mut terminal, &destination);
        assert!(on_surface(&completed), "{surface}\n{completed:?}");
        assert!(!footer(&completed).contains("^C"), "{completed:?}");
        terminal.press(b"q");
        finish(terminal, expected_exit);
        assert_eq!(
            result_json(&destination)["outcome"],
            if expected_exit == 0 {
                "succeeded"
            } else {
                "failed"
            }
        );
    }
}

fn start_signal_fixture(
    bundle: &RunBundle,
    destination: &Path,
    mode: &str,
) -> (TerminalSession, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut command = isolated_command(&bundle.args(destination));
    command
        .env(
            "WORKFLOW_RUN_FIXTURE_SOCKET",
            listener.local_addr().unwrap().to_string(),
        )
        .env("WORKFLOW_RUN_FIXTURE_MODE", mode);
    let mut terminal = TerminalSession::spawn(command, WIDE, true, false);
    let (mut control, _) = crate::poll_until_with_timeout(
        "signal fixture opens its control socket",
        host_scaled_duration(FIXTURE_WAIT_BASE),
        || match listener.accept() {
            Ok(connection) => Some(connection),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    terminal.try_wait().is_none(),
                    "candidate exited before launching its signal fixture"
                );
                None
            }
            Err(error) => panic!("accept signal fixture: {error}"),
        },
        Option::is_some,
    )
    .unwrap();
    control
        .set_read_timeout(Some(host_scaled_duration(FIXTURE_WAIT_BASE)))
        .unwrap();
    if mode == "signal-hold" {
        let mut pid = [0; 4];
        control.read_exact(&mut pid).unwrap();
        assert_ne!(u32::from_be_bytes(pid), 0);
    }
    expect_event(&mut control, 1);
    (terminal, control)
}

fn expect_event(control: &mut TcpStream, value: u8) {
    let mut event = [0];
    control.read_exact(&mut event).unwrap();
    assert_eq!(event, [value]);
}

#[test]
fn ctrl_c_in_help_cancels_the_running_step_and_another_ctrl_c_is_inert() {
    let bundle = signal_bundle();
    let destination = bundle.result("interrupted");
    let (mut terminal, mut control) = start_signal_fixture(&bundle, &destination, "signal-hold");
    terminal.wait_for("running step offers cancellation", |screen| {
        selected(screen, "active")
            && screen.row(0).contains("running · required")
            && step_duration_is_in_seconds(screen)
            && footer(screen).contains("^C cancel run")
    });
    terminal.press(b"?");
    checkpoint(&mut terminal, "help is open over running step", has_help);
    terminal.press(CTRL_C);
    expect_event(&mut control, 2);
    let cancelling = checkpoint(
        &mut terminal,
        "cancellation removes its key from help and footer",
        |screen| screen.row(0).contains("cancelling") && has_help(screen) && !screen.contains("^C"),
    );
    assert!(!quit_offered(&cancelling), "{cancelling:?}");
    consume_keys(&mut terminal, CTRL_C);
    terminal.press(ESC);
    checkpoint(
        &mut terminal,
        "second Ctrl-C leaves cancellation in progress",
        |screen| screen.row(0).contains("cancelling") && !has_help(screen),
    );
    control.write_all(&[1]).unwrap();
    published(&mut terminal, &destination);
    terminal.press(b"q");
    finish(terminal, 130);
    let result = result_json(&destination);
    assert_eq!(result["cancellation"]["reason"], "user_request");
    assert_eq!(result["steps"][0]["detail"]["code"], "interrupted");
    assert!(result["forceAbort"].is_null(), "{result}");
}

#[test]
fn ctrl_c_during_finalization_can_cancel_gracefully_or_force_abort() {
    for force in [false, true] {
        let bundle = finalizer_signal_bundle();
        let destination = bundle.result("finalizer");
        let (mut terminal, mut control) =
            start_signal_fixture(&bundle, &destination, "signal-hold");
        // The finalizer's own row and the header's later statuses are still in
        // motion at both waits below, so neither screen is recorded.
        terminal.wait_for("finalizer is active and Ctrl-C is offered", |screen| {
            screen.row(0).contains("finalizing") && footer(screen).contains("^C cancel run")
        });
        terminal.press(CTRL_C);
        expect_event(&mut control, 2);
        if force {
            terminal.press(CTRL_C);
            let aborted = terminal.wait_for("second Ctrl-C is shown as force aborted", |screen| {
                screen.row(0).contains("force aborted")
            });
            assert!(!footer(&aborted).contains("^C"), "{aborted:?}");
            consume_keys(&mut terminal, CTRL_C);
        } else {
            control.write_all(&[1]).unwrap();
        }
        published(&mut terminal, &destination);
        let finalization = &result_json(&destination)["finalization"];
        assert_eq!(finalization["cancellation"]["reason"], "user_request");
        assert_eq!(finalization["forceAbort"], force);
        if force {
            assert_eq!(
                finalization["finalizers"][0]["detail"]["code"],
                "force_abort"
            );
        }
        terminal.press(b"q");
        finish(terminal, if force { 1 } else { 130 });
    }
}

#[test]
fn ctrl_c_after_settlement_leaves_the_screen_result_and_success_status_unchanged() {
    let bundle = held_workflow(0);
    let destination = bundle.result("finished");
    let mut terminal = start(&bundle, &destination);
    wait_for_held(&mut terminal);
    release(&bundle, "finish");
    let settled = published(&mut terminal, &destination);
    let result_path = destination.join(RESULT).join("result.json");
    let before = fs::read(&result_path).unwrap();
    consume_keys(&mut terminal, CTRL_C);
    terminal.press(b"?");
    checkpoint(
        &mut terminal,
        "the finished interface still responds",
        has_help,
    );
    terminal.press(ESC);
    let after = terminal.wait_for("return to the finished interface", |screen| {
        !has_help(screen) && quit_offered(screen)
    });
    assert_eq!(after, settled);
    assert_eq!(fs::read(result_path).unwrap(), before);
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn sigterm_settles_the_run_with_status_143_and_quit_restores_the_terminal() {
    let bundle = signal_bundle();
    let destination = bundle.result("terminated");
    let (mut terminal, _control) = start_signal_fixture(&bundle, &destination, "wait");
    terminal.wait_for("a running interface before SIGTERM", |screen| {
        screen.alternate() && selected(screen, "active") && footer(screen).contains("^C cancel run")
    });
    terminal.signal(Signal::TERM);
    published(&mut terminal, &destination);
    terminal.press(b"q");
    finish(terminal, 143);
    assert_eq!(
        result_json(&destination)["cancellation"]["reason"],
        "termination_request"
    );
}
