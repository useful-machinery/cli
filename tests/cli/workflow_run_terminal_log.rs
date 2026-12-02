use std::fs;
use std::process::Command;

use time::{OffsetDateTime, Time, format_description};
use useful_test_support::screen::{Cell, Color, Screen};

use super::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use super::terminal::{TerminalSession, checkpoint};
use super::workflow_run::{RunBundle, fixture_path_with_host_tools, isolated_command};

const SINGLE_STEP: &str = r#"schemaVersion: 1
steps:
  output:
    kind: cmd
    command: {argv: [sh, output.sh]}
"#;

const TWO_STEPS: &str = r#"schemaVersion: 1
steps:
  other:
    kind: cmd
    command: {argv: [sh, -c, 'printf "%s\n" other-step-output']}
  output:
    kind: cmd
    dependsOn: [other]
    command: {argv: [sh, output.sh]}
"#;

const AGENT_STEP: &str = r#"schemaVersion: 1
agentProfiles:
  reader:
    harness:
      kind: claude_code
      config: {model: claude-opus-4-1, effort: xhigh}
steps:
  agent:
    kind: agent
    agent:
      profile: reader
      systemPrompt: prompt.md
      message:
        text:
          - file: prompt.md
"#;

const UP: &[u8] = b"\x1b[A";
const DOWN: &[u8] = b"\x1b[B";
const RIGHT: &[u8] = b"\x1b[C";
const LEFT: &[u8] = b"\x1b[D";
const PAGE_UP: &[u8] = b"\x1b[5~";
const PAGE_DOWN: &[u8] = b"\x1b[6~";
const ESCAPE: &[u8] = b"\x1b";

fn log_workflow(workflow: &str, script: &str) -> RunBundle {
    let bundle = RunBundle::new(workflow);
    fs::write(
        bundle.execution_root().join("output.sh"),
        format!(
            "set -eu\nwait_for_file() {{ while [ ! -e \"$1\" ]; do sleep 0.05; done; }}\n{script}"
        ),
    )
    .unwrap();
    bundle
}

fn release(bundle: &RunBundle, gate: &str) {
    fs::write(bundle.execution_root().join(gate), "").unwrap();
}

fn command(bundle: &RunBundle) -> Command {
    isolated_command(&bundle.args(&bundle.result("logs")))
}

fn quit(mut terminal: TerminalSession) {
    terminal.wait_for("published workflow result", |screen| {
        screen.contains("q quit")
    });
    terminal.press(b"q");
    let exit = terminal.finish();
    assert_eq!(exit.status.code(), Some(0), "{exit:?}");
    assert_eq!(exit.alternate_entries, 1, "{exit:?}");
    assert!(!exit.primary.alternate(), "{exit:?}");
    assert!(!exit.primary.cursor_hidden(), "{exit:?}");
}

fn is_full_log(screen: &Screen, step: &str, kind: &str) -> bool {
    let title = screen.row(0);
    let mut fields = title.split_whitespace().skip(1);
    fields.next() == Some(step) && fields.next() == Some(kind)
}

fn row_with(screen: &Screen, text: &str) -> String {
    screen
        .rows()
        .find(|row| row.contains(text))
        .unwrap_or_else(|| panic!("missing {text:?}\n{screen:?}"))
}

fn cell_at_text<'a>(screen: &'a Screen, text: &str) -> &'a Cell {
    for (row, line) in screen.rows().enumerate() {
        if let Some(index) = line.find(text) {
            // The log headings and records where this helper is used have no wide
            // glyphs before the cells we inspect.
            let col = line[..index].chars().count();
            return screen
                .cell(u16::try_from(row).unwrap(), u16::try_from(col).unwrap())
                .unwrap();
        }
    }
    panic!("missing {text:?}\n{screen:?}");
}

fn numbered_rows(screen: &Screen) -> impl Iterator<Item = (usize, String)> + '_ {
    screen.rows().filter_map(|row| {
        let (_, tail) = row.split_once("record ")?;
        let (number, _) = tail.split_once(' ')?;
        Some((number.parse().ok()?, row))
    })
}

fn top_record(screen: &Screen) -> Option<usize> {
    numbered_rows(screen).next().map(|(number, _)| number)
}

fn log_at(terminal: &mut TerminalSession, number: usize, status: &str) -> Screen {
    checkpoint(
        terminal,
        &format!("{status} at record {number}"),
        |screen| top_record(screen) == Some(number) && screen.contains(status),
    )
}

#[test]
fn preview_wraps_the_newest_visual_rows_and_full_log_reopens_at_pan_zero() {
    let bundle = log_workflow(
        TWO_STEPS,
        r#"
printf 'ANCIENT\nSTART-%0600d-END\n' 0
wait_for_file finish
"#,
    );
    let mut terminal = TerminalSession::spawn(command(&bundle), (24, 120), false, false);
    terminal.wait_for("other step is selected and has output", |screen| {
        screen.contains("▏ ✓ other") && screen.contains("other-step-output")
    });
    terminal.press(b"j");
    let preview = checkpoint(
        &mut terminal,
        "newest visual rows of the preview",
        |screen| {
            screen.contains("↳")
                && screen.contains("-END")
                && screen.contains("● following · 2 lines")
        },
    );
    assert!(
        !preview.contains("ANCIENT") && !preview.contains("START-"),
        "{preview:?}"
    );

    terminal.press(b"\r");
    let full = checkpoint(
        &mut terminal,
        "selected inspector and one row per record",
        |screen| {
            is_full_log(screen, "output", "cmd")
                && screen.contains("stdout │ ANCIENT")
                && screen.contains("stdout │ START-")
        },
    );
    assert!(full.contains("● following · 2 lines"), "{full:?}");
    assert_eq!(
        full.rows().filter(|row| row.contains("stdout │")).count(),
        2
    );
    assert!(!full.contains("↳") && !full.contains("-END"), "{full:?}");

    let unpanned = row_with(&full, "START-");
    terminal.press(b"kl");
    terminal.wait_for("paused with one column of pan", |screen| {
        screen.contains("paused")
            && screen
                .rows()
                .any(|row| row.contains("START-") && row != unpanned)
    });
    terminal.press(ESCAPE);
    checkpoint(
        &mut terminal,
        "split view with output still selected",
        |screen| {
            screen
                .rows()
                .skip(3)
                .any(|row| row.starts_with("▏ ") && row.contains("output"))
                && screen.contains("-END")
        },
    );
    terminal.press(b"\r");
    checkpoint(
        &mut terminal,
        "reopened in follow mode without pan",
        |screen| {
            is_full_log(screen, "output", "cmd")
                && screen.contains("● following · 2 lines")
                && screen.rows().any(|row| row == unpanned)
        },
    );
    release(&bundle, "finish");
    quit(terminal);
}

#[test]
fn every_full_log_motion_uses_the_visible_record_page() {
    let bundle = log_workflow(
        SINGLE_STEP,
        r#"
i=1
while [ "$i" -le 50 ]; do
    printf 'record %02d %0140d\n' "$i" 0
    i=$((i + 1))
done
"#,
    );
    let mut terminal = TerminalSession::spawn(command(&bundle), (20, 80), false, false);
    terminal.wait_for("50 records and a published workflow result", |screen| {
        screen.contains("q quit") && screen.contains("50 lines")
    });
    terminal.press(b"\r");
    let full = checkpoint(&mut terminal, "followed records at the end", |screen| {
        is_full_log(screen, "output", "cmd") && screen.contains("record 50")
    });
    let page = numbered_rows(&full).count();
    assert!(page > 1 && page < 25, "{full:?}");
    let bottom = 51 - page;
    let half = page / 2;
    assert_eq!(top_record(&full), Some(bottom), "{full:?}");

    for (key, expected) in [
        (UP, bottom - 1),
        (b"k", bottom - 1),
        (DOWN, bottom),
        (b"j", bottom),
        (PAGE_UP, bottom - page),
        (b"b", bottom - page),
        (b"u", bottom - half),
        (b"\x15", bottom - half),
        (b"g", 1),
    ] {
        terminal.press(key);
        log_at(&mut terminal, expected, "paused");
        terminal.press(b"F");
        log_at(&mut terminal, bottom, "following");
    }
    for (key, expected) in [
        (PAGE_DOWN, 1 + page),
        (b"f", 1 + page),
        (b" ", 1 + page),
        (b"d", 1 + half),
        (b"\x04", 1 + half),
        (b"G", bottom),
    ] {
        terminal.press(b"g");
        log_at(&mut terminal, 1, "paused");
        terminal.press(key);
        log_at(&mut terminal, expected, "paused");
    }

    let (_, row) = numbered_rows(&full).next().unwrap();
    let payload = row.trim_start();
    for (right, left) in [(RIGHT, LEFT), (b"l", b"h")] {
        terminal.press(right);
        terminal.wait_for("panned one column right", |screen| {
            numbered_rows(screen)
                .next()
                .is_some_and(|(_, row)| row.trim_start().starts_with(&payload[1..]))
        });
        terminal.press(left);
        checkpoint(&mut terminal, "panned back to column zero", |screen| {
            numbered_rows(screen)
                .next()
                .is_some_and(|(_, actual)| actual == row)
        });
    }
    quit(terminal);
}

#[test]
fn paused_log_keeps_its_top_and_pan_through_appends_and_resize() {
    let bundle = log_workflow(
        SINGLE_STEP,
        r#"
numbers() {
    i=$1
    while [ "$i" -le "$2" ]; do
        printf 'record %02d %0140d\n' "$i" 0
        i=$((i + 1))
    done
}
numbers 1 30
wait_for_file append
numbers 31 34
wait_for_file finish
"#,
    );
    let mut terminal = TerminalSession::spawn(command(&bundle), (20, 80), false, false);
    terminal.wait_for("first batch of output settles", |screen| {
        screen.contains("30 lines")
    });
    terminal.press(b"\r");
    let followed = checkpoint(&mut terminal, "following the initial batch", |screen| {
        is_full_log(screen, "output", "cmd") && screen.contains("record 30")
    });
    let anchor = top_record(&followed).unwrap() - 1;
    terminal.press(b"k");
    let unpanned = log_at(&mut terminal, anchor, "paused · 1 line behind");
    let unpanned_row = numbered_rows(&unpanned).next().unwrap().1;
    let shifted_prefix = &unpanned_row.trim_start()[3..];
    terminal.press(b"lll");
    // Panning three cells exposes a partial clock in every row.
    let paused = terminal.wait_for("paused anchor panned three columns", |screen| {
        numbered_rows(screen).next().is_some_and(|(number, row)| {
            number == anchor && row.trim_start().starts_with(shifted_prefix)
        })
    });
    release(&bundle, "append");
    let appended = terminal.wait_for("paused five lines behind after appending", |screen| {
        screen.contains("paused · 5 lines behind") && top_record(screen) == Some(anchor)
    });
    assert_eq!(
        numbered_rows(&paused).next(),
        numbered_rows(&appended).next()
    );

    terminal.resize(24, 100);
    let resized = terminal.wait_for("paused viewport resized", |screen| {
        screen.size() == (24, 100)
            && top_record(screen) == Some(anchor)
            && screen.contains("paused")
            && screen.contains("34 lines")
            && numbered_rows(screen).count() > numbered_rows(&appended).count()
    });
    let page = numbered_rows(&resized).count();
    let resized_line = numbered_rows(&resized).next().unwrap().1;
    assert!(
        resized_line.trim_start().starts_with(shifted_prefix),
        "{resized:?}"
    );
    terminal.press(b"F");
    let following = terminal.wait_for("following the latest records with pan kept", |screen| {
        screen.contains("following · 34 lines") && top_record(screen) == Some(35 - page)
    });
    let new_top = numbered_rows(&following).next().unwrap().1;
    let shifted_clock = new_top.split_whitespace().next().unwrap();
    assert_eq!(shifted_clock.len(), 9, "{following:?}");
    assert!(following.contains("record 34"), "{following:?}");
    terminal.press(b"hhh");
    checkpoint(
        &mut terminal,
        "following with the clock fully visible",
        |screen| {
            screen.contains("following · 34 lines")
                && numbered_rows(screen).next().is_some_and(|(_, row)| {
                    row.split_whitespace()
                        .next()
                        .is_some_and(|clock| clock.len() == 12)
                })
        },
    );
    release(&bundle, "finish");
    quit(terminal);
}

#[test]
fn command_channels_toggle_with_distinct_label_and_payload_styles() {
    let bundle = log_workflow(
        SINGLE_STEP,
        r#"
printf 'first stdout\n'
wait_for_file stderr
printf 'middle stderr\n' >&2
wait_for_file stdout
printf 'last stdout\n'
"#,
    );
    let mut terminal = TerminalSession::spawn(command(&bundle), (30, 120), true, false);
    terminal.wait_for("first stdout arrives", |screen| {
        screen.contains("first stdout")
    });
    release(&bundle, "stderr");
    terminal.wait_for("stderr arrives", |screen| screen.contains("middle stderr"));
    release(&bundle, "stdout");
    terminal.wait_for("two streams finish", |screen| {
        screen.contains("q quit") && screen.contains("last stdout")
    });
    terminal.press(b"\r");
    let all = checkpoint(&mut terminal, "ordered merged log", |screen| {
        is_full_log(screen, "output", "cmd") && screen.contains("stdout │ last stdout")
    });
    let records: Vec<_> = all
        .rows()
        .filter_map(|row| {
            row.split_once(" │ ")
                .map(|(_, payload)| payload.trim_end().to_owned())
        })
        .collect();
    assert_eq!(
        records,
        ["first stdout", "middle stderr", "last stdout"],
        "{all:?}"
    );
    assert_eq!(
        cell_at_text(&all, "stderr │").fgcolor(),
        Color::Rgb(250, 179, 135)
    );
    assert_eq!(
        cell_at_text(&all, "middle stderr").fgcolor(),
        Color::Rgb(186, 194, 222)
    );
    assert!(cell_at_text(&all, "1 stdout").underline());
    assert!(cell_at_text(&all, "2 stderr").underline());

    terminal.press(b"2");
    let only_stdout = checkpoint(&mut terminal, "stderr hidden", |screen| {
        screen.contains("1 hidden") && !screen.contains("middle stderr")
    });
    assert!(
        only_stdout.contains("first stdout") && only_stdout.contains("last stdout"),
        "{only_stdout:?}"
    );
    assert!(cell_at_text(&only_stdout, "1 stdout").underline());
    assert!(cell_at_text(&only_stdout, "2 stderr").dim());

    terminal.press(b"13456789");
    let none = checkpoint(&mut terminal, "both channels hidden", |screen| {
        screen.contains("3 hidden") && screen.contains("All log channels hidden.")
    });
    assert!(cell_at_text(&none, "1 stdout").dim());
    assert!(cell_at_text(&none, "2 stderr").dim());
    terminal.press(b"2");
    let only_stderr = checkpoint(&mut terminal, "stderr enabled again", |screen| {
        screen.contains("2 hidden") && screen.contains("stderr │ middle stderr")
    });
    assert!(
        !only_stderr.contains("first stdout") && !only_stderr.contains("last stdout"),
        "{only_stderr:?}"
    );
    quit(terminal);
}

#[test]
fn agent_channels_filter_assistant_reasoning_tools_and_system_observations() {
    let mut script = ClaudeCodeScript::response();
    script.frames = script.frames.replace(
        r#"{"type":"text","text":"claude response"}"#,
        concat!(
            r#"{"type":"thinking","thinking":"reason fixture"},"#,
            r#"{"type":"tool_use","id":"tool-fixture","name":"FixtureTool","input":{}},"#,
            r#"{"type":"text","text":"claude response"}"#
        ),
    );
    script.frames = script.frames.replace(
        r#"{"type":"result""#,
        concat!(
            r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool-fixture","content":"result fixture"}]},"session_id":"$CLAUDE_SESSION","parent_tool_use_id":null}"#,
            "\n",
            r#"{"type":"future_fixture_event","session_id":"$CLAUDE_SESSION"}"#,
            "\n",
            r#"{"type":"result""#
        ),
    );
    let stand_in = ClaudeCodeStandIn::new(&script);
    let bundle = RunBundle::new(AGENT_STEP);
    bundle.write_source("prompt.md", "agent fixture");
    let mut command = command(&bundle);
    command
        .env(
            "PATH",
            fixture_path_with_host_tools(&[stand_in.path_directory()]),
        )
        .env("HOME", bundle.initial_cwd())
        .env("CLAUDE_CONFIG_DIR", bundle.claude_config());
    let mut terminal = TerminalSession::spawn(command, (40, 160), true, false);
    terminal.wait_for("agent step and workflow finish", |screen| {
        screen.contains("q quit")
    });
    terminal.press(b"\r");
    let all = checkpoint(&mut terminal, "all agent channels", |screen| {
        is_full_log(screen, "agent", "agent")
            && screen.contains("future_fixture_event")
            && screen.contains("LOG  Esc back")
    });

    let groups: [(u8, &str, &[&str]); 4] = [
        (b'1', "1 agent", &["agent  │ claude response"]),
        (b'2', "2 reasoning", &["reason │ reason fixture"]),
        (b'3', "3 tools", &["FixtureTool", "result fixture"]),
        (b'4', "4 system", &["future_fixture_event"]),
    ];
    for (_, label, contents) in groups {
        assert!(cell_at_text(&all, label).underline());
        for content in contents {
            assert!(all.contains(content), "missing {content}\n{all:?}");
        }
    }
    assert!(cell_at_text(&all, "reason fixture").dim());
    assert!(cell_at_text(&all, "result fixture").dim());

    for (key, label, contents) in groups {
        terminal.press(&[key]);
        let filtered = checkpoint(&mut terminal, label, |screen| {
            cell_at_text(screen, label).dim()
                && contents.iter().all(|content| !screen.contains(content))
        });
        assert!(filtered.contains("hidden"), "{filtered:?}");
        for (_, other_label, other_contents) in groups {
            if label != other_label {
                assert!(cell_at_text(&filtered, other_label).underline());
                for content in other_contents {
                    assert!(
                        filtered.contains(content),
                        "missing {content}\n{filtered:?}"
                    );
                }
            }
        }
        terminal.press(&[key]);
        checkpoint(&mut terminal, "agent channel restored", |screen| {
            cell_at_text(screen, label).underline()
                && contents.iter().all(|content| screen.contains(content))
        });
    }
    terminal.press(b"1234");
    checkpoint(&mut terminal, "all agent channels disabled", |screen| {
        screen.contains("All log channels hidden.")
            && groups
                .iter()
                .all(|(_, label, _)| cell_at_text(screen, label).dim())
    });
    quit(terminal);
}

#[test]
fn eviction_clamps_the_paused_anchor_and_wide_pan_and_preserves_other_logs() {
    let wide = format!("WIDE-{}-END", "界".repeat(72));
    let bundle = log_workflow(
        TWO_STEPS,
        &format!(
            r#"
printf '%s\n' '{wide}'
wait_for_file first_hidden
printf 'first hidden\n' >&2
wait_for_file fill
i=3
while [ "$i" -le 4096 ]; do
    printf 'record %04d short\n' "$i"
    i=$((i + 1))
done
wait_for_file second_hidden
printf 'second hidden\n' >&2
wait_for_file evict_hidden
printf 'record 4098 short\n'
wait_for_file finish
"#
        ),
    );
    let mut terminal = TerminalSession::spawn(command(&bundle), (24, 140), false, false);
    terminal.wait_for(
        "other step logs before starting the output step",
        |screen| screen.contains("▏ ✓ other") && screen.contains("other-step-output"),
    );
    terminal.press(b"j");
    terminal.wait_for("wide log preview selected", |screen| {
        screen
            .rows()
            .skip(3)
            .any(|row| row.starts_with("▏ ") && row.contains("output"))
            && screen.contains("-END")
    });
    terminal.press(b"\r");
    let initial = checkpoint(&mut terminal, "wide record at pan zero", |screen| {
        is_full_log(screen, "output", "cmd")
            && screen.contains("stdout │ WIDE-")
            && !screen.contains("-END")
    });
    assert!(initial.contains("● following · 1 line"), "{initial:?}");

    terminal.press(b"g");
    terminal.press(&b"l".repeat(160));
    let far_right = checkpoint(&mut terminal, "far-right end of wide record", |screen| {
        screen.contains("paused") && screen.contains("界-END")
    });
    let rightmost = row_with(&far_right, "界-END");
    assert!(!rightmost.contains("WIDE-"), "{far_right:?}");
    // At the right bound, another right followed by a left must move left.
    terminal.press(b"lh");
    checkpoint(&mut terminal, "left from the rightmost bound", |screen| {
        screen
            .rows()
            .any(|row| row.contains("界-E") && !row.contains("-END"))
    });
    terminal.press(b"l");
    checkpoint(&mut terminal, "back at the horizontal bound", |screen| {
        screen.rows().any(|row| row == rightmost)
    });

    release(&bundle, "first_hidden");
    terminal.wait_for("both initial records are accepted", |screen| {
        screen.contains("2 lines")
    });
    terminal.press(b"2");
    checkpoint(
        &mut terminal,
        "stderr hidden while the wide record is anchored",
        |screen| screen.contains("1 hidden") && screen.contains("界-END"),
    );
    release(&bundle, "fill");
    let full = checkpoint(
        &mut terminal,
        "ring filled with the paused wide record retained",
        |screen| {
            screen.contains("1 hidden")
                && screen.contains("paused · 4088 lines behind")
                && screen.contains("界-END")
        },
    );
    assert!(!full.contains("discarded"), "{full:?}");

    release(&bundle, "second_hidden");
    let evicted = checkpoint(
        &mut terminal,
        "evicted wide record clamps anchor and pan",
        |screen| {
            screen.contains("2 hidden")
                && screen.contains("clamped to retained top")
                && top_record(screen) == Some(3)
        },
    );
    assert!(
        evicted.contains(&format!(
            "↑ 1 older line / {} bytes discarded | clamped to retained top",
            wide.len()
        )),
        "{evicted:?}"
    );
    assert!(
        evicted.contains("stdout │ record 0003 short"),
        "{evicted:?}"
    );

    release(&bundle, "evict_hidden");
    let retained = checkpoint(
        &mut terminal,
        "an evicted stderr record reduces the hidden count",
        |screen| screen.contains("1 hidden") && screen.contains("↑ 2 older lines"),
    );
    assert!(
        retained.contains(&format!(
            "↑ 2 older lines / {} bytes discarded",
            wide.len() + "first hidden".len()
        )),
        "{retained:?}"
    );
    terminal.press(b"2");
    checkpoint(
        &mut terminal,
        "all channels and full retention counters",
        |screen| screen.contains("4096 retained / 4098 total"),
    );
    terminal.resize(20, 64);
    checkpoint(
        &mut terminal,
        "compact retention counters after resize",
        |screen| screen.size() == (20, 64) && screen.contains("● 4096/4098 kept"),
    );

    terminal.press(ESCAPE);
    terminal.wait_for("returned to selected output in the split view", |screen| {
        screen
            .rows()
            .skip(3)
            .any(|row| row.starts_with("▏ ") && row.contains("output"))
    });
    terminal.press(b"k");
    terminal.wait_for("other step selected", |screen| screen.contains("▏ ✓ other"));
    terminal.press(b"\r");
    let other = checkpoint(
        &mut terminal,
        "other step retains its own complete log",
        |screen| {
            is_full_log(screen, "other", "cmd")
                && screen.contains("stdout │ other-step-output")
                && screen.contains("1 line")
        },
    );
    assert!(
        !other.contains("discarded") && !other.contains("4098"),
        "{other:?}"
    );
    release(&bundle, "finish");
    quit(terminal);
}

#[expect(
    clippy::disallowed_methods,
    reason = "the executable under test timestamps observations against the host wall clock"
)]
fn wall_clock_now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn timestamp(row: &str, before: OffsetDateTime, after: OffsetDateTime) -> OffsetDateTime {
    let clock = row.split_whitespace().next().unwrap();
    let format =
        format_description::parse_borrowed::<2>("[hour]:[minute]:[second].[subsecond digits:3]")
            .unwrap();
    let clock = Time::parse(clock, &format).unwrap();
    let earliest = before
        .replace_nanosecond(u32::from(before.millisecond()) * 1_000_000)
        .unwrap();
    [before.date(), after.date()]
        .into_iter()
        .map(|date| date.with_time(clock).assume_utc())
        .find(|observed| (earliest..=after).contains(observed))
        .unwrap_or_else(|| panic!("{row:?} has no UTC timestamp between {earliest} and {after}"))
}

#[test]
fn safety_continuation_has_its_own_utc_timestamp_under_a_non_utc_tz() {
    let bundle = log_workflow(
        SINGLE_STEP,
        r#"
printf 'BEGIN%016379d' 0
wait_for_file continue_line
sleep 0.05
printf 'continuation-tail\n'
wait_for_file finish
"#,
    );
    let mut command = command(&bundle);
    command.env("TZ", "UTC-12");
    let before = wall_clock_now();
    let mut terminal = TerminalSession::spawn(command, (24, 120), false, false);
    terminal.wait_for("the first 16 KiB have been emitted", |screen| {
        screen.contains("● following · 1 line")
    });
    terminal.press(b"\r");
    let first = checkpoint(
        &mut terminal,
        "first full-width record of the child line",
        |screen| is_full_log(screen, "output", "cmd") && screen.contains("stdout │ BEGIN"),
    );
    let first_timestamp = timestamp(
        &row_with(&first, "stdout │ BEGIN"),
        before,
        wall_clock_now(),
    );

    let before_continuation = wall_clock_now();
    release(&bundle, "continue_line");
    let continued = checkpoint(
        &mut terminal,
        "safety continuation gets a separate displayed record",
        |screen| {
            screen.contains("● following · 2 lines")
                && screen.contains("stdout ↪ continuation-tail")
        },
    );
    let continuation = row_with(&continued, "stdout ↪ continuation-tail");
    let second_timestamp = timestamp(&continuation, before_continuation, wall_clock_now());
    assert!(second_timestamp > first_timestamp, "{continued:?}");
    assert!(continued.contains("stdout │ BEGIN"), "{continued:?}");
    assert!(!continued.contains("↳"), "{continued:?}");
    release(&bundle, "finish");
    quit(terminal);
}
