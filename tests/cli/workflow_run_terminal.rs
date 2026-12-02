use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Duration;

use useful_test_support::screen::{Color, Screen};

use super::terminal::{TerminalSession, checkpoint};
use super::workflow_run::{RunBundle, TreeBundle, isolated_command, result_json};

pub(super) const RUNNING: &str = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏";
const WIDE: (u16, u16) = (24, 120);
const PAYLOAD: &str = "abcdefghijklmnopqrstuvwxyz";
const LAYOUT_STEM: &str = "check-layout";
const LAYOUT_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  prepare:
    kind: cmd
    command: {argv: ["true"]}
  heldStep:
    kind: cmd
    dependsOn: [prepare]
    command:
      argv: [sh, -c, 'printf "%s\n" abcdefghijklmnopqrstuvwxyz; while [ -e hold ]; do sleep 0.05; done']
"#;

fn start(bundle: &RunBundle, destination: &Path, size: (u16, u16), color: bool) -> TerminalSession {
    TerminalSession::spawn(
        isolated_command(&bundle.args(destination)),
        size,
        color,
        false,
    )
}

// All text preceding the asserted positions in these fixtures occupies one cell per glyph.
fn column(line: &str, text: &str) -> u16 {
    u16::try_from(line[..line.find(text).unwrap()].chars().count()).unwrap()
}

fn row_of(screen: &Screen, text: &str) -> u16 {
    let row = screen
        .rows()
        .position(|row| row.contains(text))
        .unwrap_or_else(|| panic!("missing {text:?}\n{screen:?}"));
    u16::try_from(row).unwrap()
}

fn cell_text(screen: &Screen, row: u16, col: u16) -> &str {
    screen.cell(row, col).unwrap().contents()
}

fn wait_for_selection(terminal: &mut TerminalSession) -> Screen {
    terminal.press(b"j");
    checkpoint(
        terminal,
        "selected running step and its preview",
        |screen| {
            screen.row(5).starts_with('▏')
                && is_running_at(screen, 5, 2)
                && screen.contains("stdout │ abcdefghijklmnopqrstuvwxyz")
        },
    )
}

fn is_running_at(screen: &Screen, row: u16, col: u16) -> bool {
    let mark = cell_text(screen, row, col);
    !mark.is_empty() && RUNNING.contains(mark)
}

fn assert_header(screen: &Screen) {
    let header = screen.row(0);
    let fields = header[..header.find('│').unwrap_or(header.len())]
        .split_whitespace()
        .collect::<Vec<_>>();
    assert_eq!(fields.len(), 3, "{screen:?}");
    assert_eq!(&fields[..2], [LAYOUT_STEM, "running"], "{screen:?}");
    assert!(
        fields[2].ends_with('s') && fields[2].starts_with(|ch: char| ch.is_ascii_digit()),
        "{screen:?}"
    );
    let counts = screen.row(1);
    assert!(counts.starts_with("  2 steps · "), "{screen:?}");
    assert!(
        counts.contains("1 running") && counts.contains("1 ok"),
        "{screen:?}"
    );
}

fn assert_stacked(screen: &Screen) {
    assert_header(screen);
    let step = row_of(screen, "heldStep");
    let inspector = row_of(screen, "  heldStep   cmd");
    let outputs = row_of(screen, "OUTPUTS");
    let log = row_of(screen, "LOG");
    assert!(
        step < inspector && inspector < outputs && outputs < log,
        "{screen:?}"
    );
    assert!(is_running_at(screen, inspector, 2), "{screen:?}");
    assert_eq!(column(&screen.row(log), "LOG"), 2, "{screen:?}");
    assert!(
        screen.row(screen.size().0 - 1).contains("? help"),
        "{screen:?}"
    );
}

fn notice(terminal: &mut TerminalSession, rows: u16, cols: u16, action: &str) {
    let screen = checkpoint(terminal, action, |screen| {
        screen.size() == (rows, cols)
            && screen.contains("Terminal too small")
            && screen.contains(action)
            && cell_text(screen, rows - 1, cols - 1) == "┘"
    });
    assert!(
        screen.row(0).contains(" Useful Machinery workflow run "),
        "{screen:?}"
    );
    assert!(
        screen.row(2).contains("Resize to at least 64x20."),
        "{screen:?}"
    );
    for (row, col, corner) in [
        (0, 0, "┌"),
        (0, cols - 1, "┐"),
        (rows - 1, 0, "└"),
        (rows - 1, cols - 1, "┘"),
    ] {
        assert_eq!(cell_text(&screen, row, col), corner, "{screen:?}");
    }
}

fn finish(terminal: TerminalSession, code: i32) {
    let exit = terminal.finish();
    assert_eq!(exit.status.code(), Some(code), "{exit:?}");
    assert_eq!(exit.alternate_entries, 1, "{exit:?}");
    assert!(!exit.primary.alternate(), "{exit:?}");
    assert!(!exit.primary.cursor_hidden(), "{exit:?}");
}

#[test]
fn live_layout_reflows_and_draws_the_available_action_below_minimum() {
    let bundle = RunBundle::new(LAYOUT_WORKFLOW);
    let workflow = format!("plans/{LAYOUT_STEM}.yaml");
    bundle.write_source(&workflow, LAYOUT_WORKFLOW);
    let hold = bundle.execution_root().join("hold");
    fs::write(&hold, "").unwrap();
    let mut args = bundle.args(&bundle.result("layout"));
    *args.last_mut().unwrap() = format!("--workflow={workflow}");
    let mut terminal = TerminalSession::spawn(isolated_command(&args), WIDE, false, false);
    terminal.wait_for("first step finishes before the held step", |screen| {
        screen.row(3).starts_with("▏ ✓ prepare") && screen.row(5).contains("heldStep")
    });
    let wide = wait_for_selection(&mut terminal);
    assert_header(&wide);
    assert!(wide.row(0).contains("heldStep"), "{wide:?}");
    assert!(column(&wide.row(0), "heldStep") > 39, "{wide:?}");
    assert!(column(&wide.row(5), "heldStep") < 39, "{wide:?}");
    assert_eq!(column(&wide.row(row_of(&wide, "LOG")), "LOG"), 42);
    for (row, junction) in [
        (0, "│"),
        (1, "│"),
        (2, "┼"),
        (row_of(&wide, "OUTPUTS") - 1, "├"),
        (row_of(&wide, "LOG") - 1, "├"),
        (22, "┴"),
    ] {
        assert_eq!(cell_text(&wide, row, 39), junction, "{wide:?}");
    }
    for row in 0..24 {
        for col in 0..120 {
            let cell = wide.cell(row, col).unwrap();
            assert_eq!(cell.fgcolor(), Color::Default, "row {row}, column {col}");
            assert_eq!(cell.bgcolor(), Color::Default, "row {row}, column {col}");
        }
    }
    assert!(wide.cell(5, 38).unwrap().inverse());
    assert!(!wide.cell(6, 38).unwrap().inverse());
    let indicator = cell_text(&wide, 5, 2);
    terminal.wait_for(
        "running indicator advances while the step is held",
        |screen| is_running_at(screen, 5, 2) && cell_text(screen, 5, 2) != indicator,
    );
    terminal.wait_for(
        "running indicator cycles back to its first observed frame",
        |screen| cell_text(screen, 5, 2) == indicator,
    );

    for (rows, cols) in [(24, 90), (20, 64)] {
        terminal.resize(rows, cols);
        let stacked = checkpoint(&mut terminal, "stacked layout redraw", |screen| {
            screen.size() == (rows, cols)
                && screen.row(5).starts_with('▏')
                && screen.row(5).contains("heldStep")
                && screen.row(rows - 1).contains("? help")
                && screen
                    .rows()
                    .skip(6)
                    .any(|row| row.contains("  heldStep   cmd"))
                && screen.rows().any(|row| row.starts_with("  OUTPUTS"))
                && screen.rows().any(|row| row.starts_with("  LOG"))
        });
        assert_stacked(&stacked);
    }

    for (rows, cols) in [(12, 50), (8, 40)] {
        terminal.resize(rows, cols);
        notice(&mut terminal, rows, cols, "Ctrl-C cancels the workflow.");
    }
    fs::remove_file(hold).unwrap();
    notice(&mut terminal, 8, 40, "Press q to quit.");
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn live_layout_applies_color_to_the_cells_it_styles() {
    let bundle = RunBundle::new(LAYOUT_WORKFLOW);
    let hold = bundle.execution_root().join("hold");
    fs::write(&hold, "").unwrap();
    let mut terminal = start(&bundle, &bundle.result("color"), WIDE, true);
    terminal.wait_for("held step starts", |screen| is_running_at(screen, 5, 2));
    let screen = wait_for_selection(&mut terminal);

    let primary = Color::Rgb(205, 214, 244);
    let neutral = Color::Rgb(186, 194, 222);
    let muted = Color::Rgb(127, 132, 156);
    let active = Color::Rgb(137, 180, 250);
    let selection = Color::Rgb(49, 50, 68);
    let separator = Color::Rgb(69, 71, 90);
    let accent = Color::Rgb(203, 166, 247);
    let inspector = screen.row(0);
    let step = screen.row(5);
    let title = screen.cell(0, column(&inspector, "heldStep")).unwrap();
    assert_eq!(title.fgcolor(), primary);
    assert!(title.bold());
    let badge = screen.cell(0, column(&inspector, "cmd")).unwrap();
    assert_eq!(badge.fgcolor(), muted);
    assert_eq!(badge.bgcolor(), selection);
    assert_eq!(screen.cell(1, 39).unwrap().fgcolor(), separator);
    assert_eq!(screen.cell(5, 38).unwrap().bgcolor(), selection);
    assert_eq!(screen.cell(5, 2).unwrap().fgcolor(), active);
    let inspector_duration = inspector.split_whitespace().last().unwrap();
    let inspector_duration_x = u16::try_from(
        inspector[..inspector.rfind(inspector_duration).unwrap()]
            .chars()
            .count(),
    )
    .unwrap();
    assert_eq!(
        screen.cell(0, inspector_duration_x).unwrap().fgcolor(),
        active
    );
    let step_cells = step[..step.find('│').unwrap()]
        .split_whitespace()
        .collect::<Vec<_>>();
    assert_eq!(
        screen
            .cell(5, column(&step, step_cells[4]))
            .unwrap()
            .fgcolor(),
        active
    );
    let payload = row_of(&screen, "stdout │ abcdefghijklmnopqrstuvwxyz");
    assert_eq!(
        screen
            .cell(payload, column(&screen.row(payload), PAYLOAD))
            .unwrap()
            .fgcolor(),
        neutral
    );
    assert_eq!(
        screen
            .cell(23, column(&screen.row(23), "DAG"))
            .unwrap()
            .fgcolor(),
        accent
    );

    fs::remove_file(hold).unwrap();
    checkpoint(&mut terminal, "colored workflow finishes", |screen| {
        screen.contains("q quit")
    });
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn live_resize_keeps_the_selected_full_log_its_viewport_and_help() {
    const PAN: usize = 24;
    let padding = "0123456789".repeat(14);
    let source = format!(
        r#"schemaVersion: 1
steps:
  prepare:
    kind: cmd
    command: {{argv: ["true"]}}
  heldStep:
    kind: cmd
    dependsOn: [prepare]
    command:
      argv: [sh, -c, 'i=1; while [ "$i" -le 40 ]; do printf "abcdefghijklmnopqrstuvwxyz record-%02d %s\n" "$i" "{padding}"; i=$((i+1)); done; while [ -e hold ]; do sleep 0.05; done']
"#
    );
    let bundle = RunBundle::new(&source);
    let hold = bundle.execution_root().join("hold");
    fs::write(&hold, "").unwrap();
    let mut terminal = start(&bundle, &bundle.result("resize"), WIDE, false);
    terminal.wait_for("held step is drawing", |screen| is_running_at(screen, 5, 2));
    terminal.press(b"j");
    checkpoint(
        &mut terminal,
        "held step is selected and its output is ready",
        |screen| screen.row(5).starts_with('▏') && screen.contains("record-40"),
    );

    terminal.resize(8, 40);
    notice(&mut terminal, 8, 40, "Ctrl-C cancels the workflow.");
    send_ignored_keys(&mut terminal, b"k\r?q");
    terminal.resize(WIDE.0, WIDE.1);
    checkpoint(
        &mut terminal,
        "hidden split ignores navigation, opening and help",
        |screen| screen.row(5).starts_with('▏') && screen.row(23).contains("DAG"),
    );
    terminal.press(b"\r");
    let following = checkpoint(
        &mut terminal,
        "full log follows the last record",
        |screen| {
            screen.row(0).contains("heldStep")
                && screen.contains("following")
                && screen.row(23).starts_with("  LOG")
                && screen.row(21).contains("record-40")
        },
    );
    let last_row = row_of(&following, "record-40");
    let panned_col = usize::from(column(&following.row(last_row), "record-40")) - PAN;
    terminal.press(b"k");
    terminal.press(&[b'l'; PAN]);
    let paused = checkpoint(&mut terminal, "full log is paused and panned", |screen| {
        screen.contains("paused")
            && screen.row(last_row).contains("record-39")
            && screen
                .rows()
                .filter_map(|row| record_start(&row))
                .all(|col| col == panned_col)
    });
    let record_row = u16::try_from(
        paused
            .rows()
            .position(|row| record_start(&row).is_some())
            .unwrap(),
    )
    .unwrap();
    let record = paused.row(record_row);

    terminal.press(b"?");
    checkpoint(&mut terminal, "help is open over the full log", |screen| {
        screen.contains("? — all commands")
    });
    terminal.resize(20, 90);
    checkpoint(&mut terminal, "help is redrawn at the new size", |screen| {
        screen.size() == (20, 90)
            && screen.row(19).contains("LOG")
            && screen.contains("? — all commands")
    });
    terminal.resize(8, 40);
    notice(&mut terminal, 8, 40, "Ctrl-C cancels the workflow.");
    send_ignored_keys(&mut terminal, b"jfhFq\x1b");
    terminal.resize(WIDE.0, WIDE.1);
    checkpoint(&mut terminal, "help returns over the full log", |screen| {
        screen.size() == WIDE
            && screen.row(23).contains("LOG")
            && screen.contains("? — all commands")
    });
    terminal.press(b"\x1b");
    checkpoint(
        &mut terminal,
        "full log returns paused with its panned record",
        |screen| {
            !screen.contains("? — all commands")
                && screen.row(0).contains("heldStep")
                && screen.contains("paused")
                && screen.row(record_row) == record
        },
    );

    terminal.resize(8, 40);
    notice(&mut terminal, 8, 40, "Ctrl-C cancels the workflow.");
    send_ignored_keys(&mut terminal, b"jfhFq?");
    terminal.resize(WIDE.0, WIDE.1);
    checkpoint(
        &mut terminal,
        "hidden full log ignores scrolling, panning, following and help",
        |screen| {
            screen.row(23).starts_with("  LOG")
                && !screen.contains("? — all commands")
                && screen.contains("paused")
                && screen.row(record_row) == record
        },
    );

    terminal.press(b"\x1b");
    checkpoint(
        &mut terminal,
        "the same step remains selected on returning to the graph",
        |screen| screen.row(5).starts_with('▏') && screen.row(23).contains("DAG"),
    );
    fs::remove_file(hold).unwrap();
    checkpoint(&mut terminal, "resized workflow finishes", |screen| {
        screen.contains("q quit")
    });
    terminal.press(b"q");
    finish(terminal, 0);
}

fn record_start(row: &str) -> Option<usize> {
    row.find("record-")
        .filter(|index| {
            row.as_bytes()
                .get(index + "record-".len())
                .is_some_and(u8::is_ascii_digit)
        })
        .map(|index| row[..index].chars().count())
}

fn send_ignored_keys(terminal: &mut TerminalSession, keys: &[u8]) {
    terminal.press(keys);
    crate::poll_until(
        "the interface reads the keys while too small",
        || rustix::io::ioctl_fionread(terminal.slave()).unwrap(),
        |unread| *unread == 0,
    );
    // A lone Escape has an input timeout. Leave the notice up until it is dispatched.
    crate::sleep(Duration::from_millis(150));
    assert!(terminal.try_wait().is_none());
}

#[test]
fn a_key_redraw_discovers_a_resize_without_a_signal() {
    let bundle = RunBundle::new(LAYOUT_WORKFLOW);
    let hold = bundle.execution_root().join("hold");
    fs::write(&hold, "").unwrap();
    let mut terminal = start(
        &bundle,
        &bundle.result("resize-without-signal"),
        WIDE,
        false,
    );
    checkpoint(
        &mut terminal,
        "wide layout with the first step selected",
        |screen| {
            screen.row(3).starts_with("▏ ✓ prepare")
                && is_running_at(screen, 5, 2)
                && cell_text(screen, 2, 39) == "┼"
        },
    );

    terminal.resize_without_signal(24, 90);
    terminal.press(b"j");
    checkpoint(
        &mut terminal,
        "key selects the running step and the grid redraws in the stacked layout",
        |screen| {
            screen.size() == (24, 90)
                && screen.row(5).starts_with('▏')
                && screen.row(5).contains("heldStep")
                && screen.rows().any(|row| row.starts_with("  LOG"))
        },
    );

    fs::remove_file(hold).unwrap();
    checkpoint(&mut terminal, "resized workflow finishes", |screen| {
        screen.contains("q quit")
    });
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn zero_size_during_a_run_cancels_for_caller_output_failure() {
    let bundle = RunBundle::new(LAYOUT_WORKFLOW);
    fs::write(bundle.execution_root().join("hold"), "").unwrap();
    let destination = bundle.result("zero-size");
    let mut terminal = start(&bundle, &destination, WIDE, false);
    checkpoint(
        &mut terminal,
        "workflow is running before the zero-size resize",
        |screen| is_running_at(screen, 5, 2),
    );
    terminal.resize(0, 0);
    finish(terminal, 1);
    let result = result_json(&destination);
    assert_eq!(result["outcome"], "cancelled", "{result}");
    assert_eq!(
        result["cancellation"]["reason"], "caller_output_failure",
        "{result}"
    );
}

#[test]
fn ctrl_c_still_cancels_from_the_small_terminal_notice() {
    let bundle = RunBundle::new(LAYOUT_WORKFLOW);
    fs::write(bundle.execution_root().join("hold"), "").unwrap();
    let destination = bundle.result("cancel-small");
    let mut terminal = start(&bundle, &destination, WIDE, false);
    terminal.wait_for("workflow runs before the resize", |screen| {
        is_running_at(screen, 5, 2)
    });
    terminal.resize(8, 40);
    notice(&mut terminal, 8, 40, "Ctrl-C cancels the workflow.");
    terminal.press(b"\x03");
    notice(&mut terminal, 8, 40, "Press q to quit.");
    terminal.press(b"q");
    finish(terminal, 130);
    assert_eq!(
        result_json(&destination)["cancellation"]["reason"],
        "user_request"
    );
}

fn graph_workflow(nodes: &[(&str, &[&str])]) -> String {
    let mut source = String::from("schemaVersion: 1\nsteps:\n");
    for (index, (id, dependencies)) in nodes.iter().enumerate() {
        let argv = if index == 0 {
            r#"[sh, -c, 'while [ -e hold ]; do sleep 0.05; done']"#
        } else {
            r#"["true"]"#
        };
        write!(
            source,
            "  {id}:\n    kind: cmd\n    dependsOn: [{}]\n    command: {{argv: {argv}}}\n",
            dependencies.join(", ")
        )
        .unwrap();
    }
    source
}

// Replace the changing state mark at each node with a dot and read only the graph cells.
fn graph_cells(screen: &Screen, id: &str, row: u16) -> (String, String) {
    let line = screen.row(row);
    let end = usize::from(column(&line, id)) - 1;
    let node = line
        .chars()
        .skip(2)
        .take(end - 2)
        .map(|ch| {
            if RUNNING.contains(ch) || matches!(ch, '○' | '✓' | '↷') {
                '●'
            } else {
                ch
            }
        })
        .collect();
    let connector = (2..u16::try_from(end).unwrap())
        .map(|col| {
            let text = cell_text(screen, row + 1, col);
            if text.is_empty() { " " } else { text }
        })
        .collect();
    (node, connector)
}

fn expect_graph(screen: &Screen, nodes: &[(&str, &[&str])], gutters: &[(&str, &str)]) {
    for (index, ((id, _), (node, connector))) in nodes.iter().zip(gutters).enumerate() {
        let row = 3 + 2 * u16::try_from(index).unwrap();
        let (actual_node, actual_connector) = graph_cells(screen, id, row);
        assert_eq!(actual_node, *node, "{id}\n{screen:?}");
        assert_eq!(actual_connector.trim_end(), *connector, "{id}\n{screen:?}");
    }
}

#[test]
fn live_graph_shows_dependency_lanes_consistently_before_and_after_completion() {
    type Node<'a> = (&'a str, &'a [&'a str]);
    type Gutter<'a> = (&'a str, &'a str);
    let cases: &[(&str, &[Node<'_>], &[Gutter<'_>])] = &[
        (
            "chain",
            &[("first", &[]), ("next", &["first"]), ("last", &["next"])],
            &[("●", "│"), ("●", "│"), ("●", "")],
        ),
        (
            "independent",
            &[("root", &[]), ("other", &[]), ("child", &["root"])],
            &[("●  ", "│"), ("│ ●", "│"), ("●  ", "")],
        ),
        (
            "redundant",
            &[
                ("root", &[]),
                ("middle", &["root"]),
                ("last", &["root", "middle"]),
            ],
            &[("●", "│"), ("●", "│"), ("●", "")],
        ),
        (
            "fan-out",
            &[
                ("root", &[]),
                ("first", &["root"]),
                ("second", &["root"]),
                ("third", &["root"]),
            ],
            &[
                ("●    ", "┌─┬─┐"),
                ("● │ │", "  │ │"),
                ("  ● │", "    │"),
                ("    ●", ""),
            ],
        ),
        (
            "fan-in",
            &[("left", &[]), ("right", &[]), ("join", &["right", "left"])],
            &[("●  ", "│"), ("│ ●", "│ │"), ("●─┘", "")],
        ),
        (
            "diamond",
            &[
                ("root", &[]),
                ("left", &["root"]),
                ("right", &["root"]),
                ("join", &["right", "left"]),
            ],
            &[("●  ", "┌─┐"), ("● │", "│ │"), ("│ ●", "│ │"), ("●─┘", "")],
        ),
    ];
    for (label, nodes, gutters) in cases {
        let bundle = RunBundle::new(&graph_workflow(nodes));
        let hold = bundle.execution_root().join("hold");
        fs::write(&hold, "").unwrap();
        let mut terminal = start(&bundle, &bundle.result(label), WIDE, false);
        let running = checkpoint(&mut terminal, label, |screen| {
            is_running_at(screen, 3, 2)
                && screen
                    .row(3 + 2 * u16::try_from(nodes.len() - 1).unwrap())
                    .contains(nodes.last().unwrap().0)
        });
        expect_graph(&running, nodes, gutters);
        fs::remove_file(hold).unwrap();
        let complete = checkpoint(&mut terminal, "graph after workflow completion", |screen| {
            screen.contains("q quit")
        });
        expect_graph(&complete, nodes, gutters);
        terminal.press(b"q");
        finish(terminal, 0);
    }
}

#[test]
fn live_graph_folds_excess_fan_out_into_the_sixth_lane() {
    let nodes = [
        ("root", &[] as &[_]),
        ("first", &["root"]),
        ("second", &["root"]),
        ("third", &["root"]),
        ("fourth", &["root"]),
        ("fifth", &["root"]),
        ("sixth", &["root"]),
        ("seventh", &["root"]),
    ];
    let bundle = RunBundle::new(&graph_workflow(&nodes));
    let hold = bundle.execution_root().join("hold");
    fs::write(&hold, "").unwrap();
    let mut terminal = start(&bundle, &bundle.result("overflow"), WIDE, false);
    let running = checkpoint(
        &mut terminal,
        "fan-out reaches the overflow lane",
        |screen| is_running_at(screen, 3, 2) && screen.row(17).contains("seventh"),
    );
    assert!(
        graph_cells(&running, "root", 3).1.ends_with("…┊"),
        "{running:?}"
    );
    for (row, id) in [(15, "sixth"), (17, "seventh")] {
        let (node, _) = graph_cells(&running, id, row);
        assert_eq!(node.chars().count(), 11, "{running:?}");
        assert!(node.ends_with('●'), "{running:?}");
    }
    fs::remove_file(hold).unwrap();
    let complete = checkpoint(
        &mut terminal,
        "overflow is stable after completion",
        |screen| screen.contains("q quit"),
    );
    for (index, (id, _)) in nodes.iter().enumerate() {
        let row = 3 + 2 * u16::try_from(index).unwrap();
        assert_eq!(
            graph_cells(&complete, id, row),
            graph_cells(&running, id, row)
        );
    }
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn live_graph_reduces_the_maximum_dense_graph_to_one_lane() {
    let ids = (0..256)
        .map(|index| format!("node{index:03}"))
        .collect::<Vec<_>>();
    let ids_ref = ids.iter().map(String::as_str).collect::<Vec<_>>();
    let nodes = ids_ref
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, &ids_ref[..index]))
        .collect::<Vec<_>>();
    // Skipping the commands still exercises the maximum graph through admission,
    // rendering and settlement without launching 256 subprocesses.
    let source = graph_workflow(&nodes)
        .replace(
            "steps:",
            "inputs: {choice: {kind: text, default: skip}}\nsteps:",
        )
        .replace(
            "    command:",
            "    condition: {equals: [{ref: inputs.choice}, {value: launch}]}\n    command:",
        );
    let bundle = RunBundle::new(&source);
    let start_time = crate::monotonic_now();
    let mut terminal = start(&bundle, &bundle.result("dense"), WIDE, false);
    let complete = checkpoint(&mut terminal, "maximum dense graph settles", |screen| {
        screen.contains("q quit")
    });
    assert!(crate::monotonic_now() - start_time < Duration::from_secs(30));
    assert!(complete.row(1).contains("256 skipped"), "{complete:?}");
    for row in (3..21).step_by(2) {
        let id = format!("node{:03}", (row - 3) / 2);
        assert_eq!(graph_cells(&complete, &id, row), ("●".into(), "│".into()));
    }
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn live_step_rows_drop_detail_then_kind_then_elide_the_id() {
    let id = "assembleTheReleaseArtifactsForTheLocalWorkflow";
    let source = format!(
        "schemaVersion: 1\nsteps:\n  {id}:\n    kind: cmd\n    command: {{argv: [\"true\"]}}\n"
    );
    let bundle = RunBundle::new(&source);
    let mut terminal = start(&bundle, &bundle.result("columns"), (24, 252), false);
    checkpoint(
        &mut terminal,
        "wide row has its id, kind and detail",
        |screen| {
            let row = screen.row(3);
            screen.contains("q quit")
                && row.contains(id)
                && row.contains(" cmd ")
                && row.contains("exit 0")
        },
    );
    for (cols, has_kind) in [(204, true), (174, false)] {
        terminal.resize(24, cols);
        checkpoint(
            &mut terminal,
            "row loses optional columns before its id",
            |screen| {
                let row = screen.row(3);
                screen.size() == (24, cols)
                    && row.contains(id)
                    && !row.contains("exit 0")
                    && row.contains(" cmd ") == has_kind
                    && cell_text(screen, 3, cols / 3 - 1) == "│"
            },
        );
    }
    terminal.resize(24, 141);
    checkpoint(
        &mut terminal,
        "row elides its id only when it must",
        |screen| {
            let row = screen.row(3);
            screen.size() == (24, 141)
                && row.contains("assembleTheReleaseArtifacts")
                && row.contains('…')
                && !row.contains(id)
                && !row.contains(" cmd ")
                && cell_text(screen, 3, 46) == "│"
        },
    );
    terminal.press(b"q");
    finish(terminal, 0);
}

#[test]
fn live_step_kind_column_fits_a_workflow_beside_a_command_finalizer() {
    let bundle = TreeBundle::new(
        r#"schemaVersion: 1
outcomes: [succeeded, failed]
steps:
  stage:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
finalizers:
  finishCommand:
    kind: cmd
    when: [succeeded]
    command: {argv: ["true"]}
"#,
    );
    bundle.write_source(
        "child.yaml",
        "schemaVersion: 1\nsteps:\n  work:\n    kind: cmd\n    command: {argv: [\"true\"]}\n",
    );
    let mut args = bundle.args(&bundle.result("columns-with-workflow"));
    args.retain(|arg| arg != "--json");
    let mut terminal = TerminalSession::spawn(isolated_command(&args), (24, 200), false, false);
    let screen = checkpoint(
        &mut terminal,
        "workflow and command finalizer have both finished",
        |screen| screen.contains("q quit") && screen.contains("finishCommand"),
    );
    let row = screen.row(row_of(&screen, "finishCommand"));
    let finalizer_kind = column(&row, "cmd");
    let stage = screen.row(row_of(&screen, "✓ stage"));
    let workflow_kind = column(&stage, "workflow");
    assert_eq!(workflow_kind, finalizer_kind, "{screen:?}");
    for (row, kind) in [(&stage, "workflow"), (&row, "cmd")] {
        let duration = row
            .split_once(kind)
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        assert!(duration.ends_with('s'), "{row}");
        assert_eq!(column(row, duration), column(row, kind) + 8 + 2, "{row}");
    }
    terminal.press(b"q");
    finish(terminal, 0);
}
