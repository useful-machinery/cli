use super::*;

use std::os::unix::net::UnixListener;

use super::runner_status::write_status_config;

// Without a terminal the command reads no configuration's socket, asks the runner
// nothing and names `useful runner show`.
#[test]
fn runner_watch_without_a_terminal_names_runner_status_and_asks_nothing() {
    let directory = private_credential_directory();
    let runtime = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = runtime.path().join("runner.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let config = write_status_config(&directory, &socket_path);

    let output = run(&["runner", "watch", "--config", &config]);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("useful runner show"));
    assert_eq!(
        listener.accept().map(|_| ()).unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "the command connected to the control socket"
    );
}

#[cfg(target_os = "linux")]
pub(super) mod terminal {
    use super::*;

    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    use rustix::process::Signal;
    use serde_json::{Value, json};
    use useful_test_support::screen::{Color, Screen};

    use super::super::poll_until;
    use super::super::runner_control_answers::{LARGE_ANSWER_LIMIT, fixture, padded_fixture};
    use super::super::runner_prune::{INVALID_REQUEST_RESPONSE, answer_bytes};
    use super::super::terminal::TerminalSession;
    use super::super::workflow_run::isolated_command;

    /// The boot ID of the serving process that answers after the fixture's went away.
    const SECOND_BOOT_ID: &str = "rbt_7nnnnnnnnnnnnnnnnnnnnnnnnn";

    /// The control socket request `useful runner watch` sends for an overview.
    fn overview_request() -> Vec<u8> {
        fixture("valid/overview-request.json")
    }

    /// A serving runner's control socket. A held answer does not block other connections.
    pub(crate) struct ControlServer {
        socket_path: PathBuf,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl ControlServer {
        /// Answers every connection with `answer`.
        pub(crate) fn start(socket_path: &Path, answer: Vec<u8>) -> Self {
            Self::answering(socket_path, move |_| answer.clone())
        }

        pub(crate) fn answering(
            socket_path: &Path,
            answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
        ) -> Self {
            let listener = UnixListener::bind(socket_path).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread = thread::spawn({
                let requests = Arc::clone(&requests);
                let stop = Arc::clone(&stop);
                move || {
                    thread::scope(|scope| {
                        for stream in listener.incoming() {
                            if stop.load(Ordering::SeqCst) {
                                break;
                            }
                            let Ok(stream) = stream else { continue };
                            let answer = &answer;
                            let requests = &requests;
                            scope.spawn(move || {
                                let timeout = Some(Duration::from_secs(5));
                                stream.set_read_timeout(timeout).unwrap();
                                stream.set_write_timeout(timeout).unwrap();
                                let mut reader = BufReader::new(stream);
                                let mut line = Vec::new();
                                if !matches!(reader.read_until(b'\n', &mut line), Ok(n) if n > 0) {
                                    return;
                                }
                                requests.lock().unwrap().push(line.clone());
                                let _ = reader.get_mut().write_all(&answer(&line));
                            });
                        }
                    })
                }
            });
            Self {
                socket_path: socket_path.to_owned(),
                requests,
                stop,
                thread: Some(thread),
            }
        }

        pub(crate) fn requests(&self) -> Vec<Vec<u8>> {
            self.requests.lock().unwrap().clone()
        }

        pub(crate) fn wait_for_requests(&self, count: usize) {
            self.wait_until(|requests| requests.len() >= count);
        }

        pub(crate) fn wait_until(&self, wanted: impl Fn(&[Vec<u8>]) -> bool) {
            poll_until(
                "runner watch requests",
                || self.requests(),
                |requests| wanted(requests),
            );
        }

        /// Stops answering and removes the socket, as a serving process that went away.
        pub(crate) fn stop(mut self) -> Vec<Vec<u8>> {
            self.shut_down();
            self.requests()
        }

        fn shut_down(&mut self) {
            let Some(thread) = self.thread.take() else {
                return;
            };
            self.stop.store(true, Ordering::SeqCst);
            drop(UnixStream::connect(&self.socket_path));
            thread.join().unwrap();
            let _ = fs::remove_file(&self.socket_path);
        }
    }

    impl Drop for ControlServer {
        fn drop(&mut self) {
            self.shut_down();
        }
    }

    pub(crate) struct Watch {
        _directory: tempfile::TempDir,
        _runtime: tempfile::TempDir,
        pub(crate) socket_path: PathBuf,
        config: String,
    }

    impl Watch {
        pub(crate) fn new() -> Self {
            let directory = private_credential_directory();
            let runtime = tempfile::tempdir_in("/tmp").unwrap();
            let socket_path = runtime.path().join("runner.sock");
            let config = write_status_config(&directory, &socket_path);
            Self {
                _directory: directory,
                _runtime: runtime,
                socket_path,
                config,
            }
        }

        pub(crate) fn spawn(&self) -> TerminalSession {
            TerminalSession::start(&self.args())
        }

        pub(crate) fn spawn_at(&self, rows: u16, cols: u16) -> TerminalSession {
            TerminalSession::spawn(isolated_command(&self.args()), (rows, cols), false, false)
        }

        fn args(&self) -> [String; 4] {
            ["runner", "watch", "--config", &self.config].map(str::to_owned)
        }
    }

    /// Waits until the viewer has drawn the overview and continues reading the runner.
    pub(crate) fn wait_until_watching(terminal: &mut TerminalSession, server: &ControlServer) {
        terminal.wait_for("runner overview", |screen| {
            screen.alternate() && screen.contains("ASSIGNMENTS")
        });
        server.wait_for_requests(2);
        assert!(
            terminal.try_wait().is_none(),
            "runner watch ended while the runner answered"
        );
    }

    pub(crate) fn finish(terminal: TerminalSession, code: i32) -> Screen {
        let exit = terminal.finish();
        assert_eq!(exit.status.code(), Some(code), "{exit:?}");
        assert_eq!(exit.alternate_entries, 1, "{exit:?}");
        assert!(!exit.primary.alternate(), "{exit:?}");
        assert!(!exit.primary.cursor_hidden(), "{exit:?}");
        exit.last_alternate.unwrap()
    }

    /// A request line's operation.
    pub(crate) fn operation(request: &[u8]) -> String {
        let request: serde_json::Value = serde_json::from_slice(request).unwrap();
        request["operation"].as_str().unwrap_or_default().to_owned()
    }

    // An absent socket is unreachable, exit 4, and the terminal is never taken over.
    #[test]
    fn runner_watch_exits_unreachable_before_taking_the_terminal_when_no_runner_answers() {
        let watch = Watch::new();

        let exit = watch.spawn().finish();
        assert_eq!(exit.status.code(), Some(4), "{exit:?}");
        assert_eq!(exit.alternate_entries, 0, "{exit:?}");
    }

    // A serving process of an earlier release refuses the overview, and the command says
    // to restart it.
    #[test]
    fn runner_watch_names_runner_serve_when_an_earlier_release_refuses_the_overview() {
        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, INVALID_REQUEST_RESPONSE.to_vec());

        let exit = watch.spawn().finish();
        assert_eq!(exit.status.code(), Some(1), "{exit:?}");
        assert_eq!(exit.alternate_entries, 0, "{exit:?}");
        assert!(
            exit.primary.text().contains("useful runner serve"),
            "{exit:?}"
        );
        assert_eq!(server.stop(), [overview_request()]);
    }

    fn assert_initial_refusal(label: &str, answer: Vec<u8>) -> String {
        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, answer);
        let exit = TerminalSession::spawn(isolated_command(&watch.args()), (30, 100), false, true)
            .finish();
        let errors = String::from_utf8(exit.stderr).unwrap();

        assert_eq!(server.stop(), [overview_request()], "{label}");
        assert_eq!(exit.status.code(), Some(1), "{label}: {errors}");
        assert_eq!(exit.alternate_entries, 0, "{label}");
        assert!(exit.output.is_empty(), "{label}: {:?}", exit.output);
        assert!(!errors.is_empty(), "{label}");
        errors
    }

    #[test]
    fn runner_watch_refuses_invalid_initial_overviews_without_writing_to_the_terminal() {
        assert_initial_refusal("non-JSON answer", b"not-json\n".to_vec());
        for path in [
            "invalid/overview-entry-without-assignment-id.json",
            "invalid/overview-event-without-kind.json",
            "invalid/overview-recent-assignment-without-result.json",
            "invalid/overview-without-runner.json",
            "invalid/version-one-overview-response.json",
        ] {
            assert_initial_refusal(path, fixture(path));
        }
    }

    #[test]
    fn runner_watch_reports_an_initial_overview_refusal() {
        let path = "valid/error-response.json";
        let errors = assert_initial_refusal(path, fixture(path));
        assert!(errors.contains("pending_authentication_failed"), "{errors}");
    }

    fn watch_overview_and_quit(answer: Vec<u8>) -> Screen {
        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, answer);
        let mut terminal = watch.spawn();
        wait_until_watching(&mut terminal, &server);
        terminal.press(b"q");
        let screen = finish(terminal, 0);
        assert!(
            server
                .stop()
                .iter()
                .all(|request| *request == overview_request())
        );
        screen
    }

    #[test]
    fn runner_watch_reads_overview_at_the_large_answer_bound_and_refuses_one_byte_more() {
        let path = "valid/overview-response.json";
        let screen = watch_overview_and_quit(padded_fixture(path, LARGE_ANSWER_LIMIT));
        assert!(screen.row(0).contains("0.83.0"), "{screen:#?}");
        assert_initial_refusal(path, padded_fixture(path, LARGE_ANSWER_LIMIT + 1));
    }

    #[test]
    fn runner_watch_draws_unknown_overview_words_despite_unknown_members() {
        let mut answer: Value =
            serde_json::from_slice(&fixture("valid/overview-response.json")).unwrap();
        answer["laterMember"] = json!({"nested": [1, "two"]});
        answer["overview"]["connection"]["laterMember"] = true.into();
        answer["overview"]["connection"]["state"] = "probing".into();
        let overview = &mut answer["overview"];
        overview["assignments"][0]["phase"] = "thawing".into();
        overview["recentAssignments"][0]["result"] = "superseded".into();
        overview["events"][0]["kind"] = "eclipsed".into();
        overview["credentials"]["providers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"provider": "gemini", "state": "paused"}));
        let screen = watch_overview_and_quit(answer_bytes(&answer));
        for word in ["probing", "thawing", "superseded", "eclipsed"] {
            assert!(screen.contains(word), "{word}: {screen:#?}");
        }
        assert_facts(&row_with(&screen, "gemini").1, &["paused"]);
    }

    #[test]
    fn runner_watch_keeps_the_last_assignment_after_a_malformed_read_and_quits() {
        const SUBJECT: &str = "watch-test-assignment";
        for path in [
            "invalid/assignment-without-entry.json",
            "invalid/assignment-log-record-without-text.json",
        ] {
            let watch = Watch::new();
            let overview = fixture("valid/overview-response.json");
            let mut assignment: Value =
                serde_json::from_slice(&fixture("valid/assignment-response.json")).unwrap();
            assignment["assignment"]["entry"]["subject"] = SUBJECT.into();
            let assignment = answer_bytes(&assignment);
            let invalid = fixture(path);
            let seen_assignment = AtomicBool::new(false);
            let server = ControlServer::answering(&watch.socket_path, move |request| {
                if operation(request) != "assignment" {
                    overview.clone()
                } else if seen_assignment.swap(true, Ordering::SeqCst) {
                    invalid.clone()
                } else {
                    assignment.clone()
                }
            });
            let mut terminal = watch.spawn();
            wait_until_watching(&mut terminal, &server);
            terminal.press(b"\r");
            terminal.wait_for("settled assignment header", |screen| {
                screen.row(0).contains(SUBJECT)
            });
            // The next poll follows the first malformed answer and its redraw.
            wait_for_request_line(&server, &fixture("valid/assignment-root-request.json"), 3);
            terminal.wait_for("status above retained assignment", |screen| {
                !screen.row(0).trim().is_empty()
                    && !screen.row(0).contains(SUBJECT)
                    && screen.row(1).contains(SUBJECT)
                    && screen.contains("plan")
            });
            terminal.press(b"q");
            finish(terminal, 0);
        }
    }

    pub(crate) fn wait_for_request_line(server: &ControlServer, line: &[u8], count: usize) {
        server.wait_until(|requests| {
            requests
                .iter()
                .filter(|request| request.as_slice() == line)
                .count()
                >= count
        });
    }

    // The viewer draws the runner's overview, sends nothing but overview reads, and `q`
    // leaves it with exit 0.
    #[test]
    fn runner_watch_draws_the_overview_and_quits_on_q_having_sent_only_reads() {
        let screen = watch_overview_and_quit(fixture("valid/overview-cloud-wait-response.json"));
        assert!(screen.row(0).contains("0.83.0"), "{screen:?}");
        assert!(screen.row(3).contains("codex ✓ unverified"), "{screen:?}");
        assert_facts(
            &row_with(&screen, "agl_01k0z6r1w8f4jy2m7q9v3x5abc").1,
            &["codex", "unverified"],
        );
        assert!(
            screen
                .rows()
                .any(|row| row.contains("Cloud") && row.contains("fetch-dependencies")),
            "{screen:?}"
        );
        let first_assignment = row_with(&screen, "ASSIGNMENTS").0 + 1;
        let selected = screen.cell(first_assignment, 1).unwrap();
        assert_eq!(selected.contents(), "▸", "{screen:?}");
        assert!(selected.inverse(), "{screen:?}");
        assert!(
            screen.cell(first_assignment, 7).unwrap().inverse(),
            "{screen:?}"
        );
    }

    fn overview_document() -> Value {
        serde_json::from_slice(&fixture("valid/overview-response.json")).unwrap()
    }

    fn assert_default_colors(screen: &Screen) {
        let (rows, cols) = screen.size();
        for row in 0..rows {
            for col in 0..cols {
                let cell = screen.cell(row, col).unwrap();
                assert_eq!(cell.fgcolor(), Color::Default, "row {row}, column {col}");
                assert_eq!(cell.bgcolor(), Color::Default, "row {row}, column {col}");
            }
        }
    }

    fn assert_facts(row: &str, facts: &[&str]) {
        for fact in facts {
            assert!(row.contains(fact), "missing {fact:?} in {row:?}");
        }
    }

    fn row_with(screen: &Screen, text: &str) -> (u16, String) {
        screen
            .rows()
            .zip(0..)
            .find_map(|(row, index)| row.contains(text).then_some((index, row)))
            .unwrap_or_else(|| panic!("missing {text:?}: {screen:#?}"))
    }

    #[test]
    fn runner_watch_preserves_overview_facts_at_the_minimum_size() {
        let mut answer = overview_document();
        let overview = &mut answer["overview"];
        overview["runner"]["processState"] = "running".into();
        overview["runner"]
            .as_object_mut()
            .unwrap()
            .remove("stopTimeLeftMilliseconds");
        overview["connection"] = json!({
            "state": "backing_off", "lastFailure": "network",
            "attemptsSinceConnected": 3, "nextAttemptInMilliseconds": 4000
        });
        overview["unacknowledgedReports"] = 0.into();
        overview["assignmentCounts"]["waiting"] = 2.into();
        overview
            .as_object_mut()
            .unwrap()
            .remove("assignmentsOmitted");
        overview["assignments"][0]["subject"] = "AUTO-751".into();
        overview["assignments"][0]["workflowPath"] = "workflows/engineering.yaml".into();
        overview["assignments"][0]["runningSteps"][0]["run"][0]
            .as_object_mut()
            .unwrap()
            .remove("item");
        overview["assignments"][1]["subject"] = "AUTO-644".into();
        let mut approval = overview["assignments"][1].clone();
        approval["assignmentId"] = "asn_01k0z6r1w8f4jy2m7q9v3x5abj".into();
        approval["runId"] = "run_01k0z6r1w8f4jy2m7q9v3x5abj".into();
        approval.as_object_mut().unwrap().remove("subject");
        approval["wait"] = json!({"kind": "approval", "step": ["review"]});
        overview["assignments"]
            .as_array_mut()
            .unwrap()
            .push(approval);

        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, answer_bytes(&answer));
        let mut terminal = watch.spawn_at(20, 64);
        wait_until_watching(&mut terminal, &server);
        let screen = terminal.wait_for("overview at 64 by 20", |screen| {
            screen.size() == (20, 64) && screen.contains("EVENTS") && screen.contains("?")
        });
        assert_default_colors(&screen);
        assert_facts(
            &row_with(&screen, "ASSIGNMENTS").1,
            &["1 working · 2 waiting"],
        );
        assert_facts(
            &row_with(&screen, "backing_off").1,
            &["last failure network", "attempt 3", "next in 4s"],
        );
        let (working, row) = row_with(&screen, "AUTO-751");
        assert_facts(&row, &["●", "engineering", "running", "18m"]);
        assert_facts(&screen.row(working + 1), &["build › implement", "+2 more"]);
        let (external, row) = row_with(&screen, "AUTO-644");
        assert_facts(&row, &["◌", "waiting"]);
        assert!(!row.contains('●'), "{row:?}");
        assert_facts(
            &screen.row(external + 1),
            &["waits for external", "at review[0] › queue"],
        );
        let (approval, row) = row_with(&screen, "x5abj");
        assert_facts(&row, &["◌", "waiting"]);
        assert_facts(
            &screen.row(approval + 1),
            &["waits for approval", "at review"],
        );
        assert_facts(
            &row_with(&screen, "AUTO-740").1,
            &["succeeded", "merged", "12m"],
        );
        terminal.record_screen();

        terminal.resize(20, 63);
        let small = terminal.wait_for("size notice below 64 columns", |screen| {
            screen.size() == (20, 63) && screen.contains("64x20")
        });
        for hidden in ["ASSIGNMENTS", "AUTO-751", "AUTO-644", "x5abj"] {
            assert!(!small.contains(hidden), "{small:#?}");
        }
        terminal.press(b"q");
        finish(terminal, 0);
        assert!(
            server
                .stop()
                .iter()
                .all(|request| *request == overview_request())
        );
    }

    #[test]
    fn runner_watch_reaches_the_last_assignment_in_a_crowded_overview() {
        let mut answer = overview_document();
        let overview = &mut answer["overview"];
        let first = overview["assignments"][0].clone();
        overview["assignments"] = Value::Array(
            "abcdefghjkmn"
                .chars()
                .zip(101..=112)
                .map(|(suffix, number)| {
                    let mut assignment = first.clone();
                    assignment["assignmentId"] =
                        format!("asn_01k0z6r1w8f4jy2m7q9v3x5ab{suffix}").into();
                    assignment["runId"] = format!("run_01k0z6r1w8f4jy2m7q9v3x5ab{suffix}").into();
                    assignment["subject"] = format!("AUTO-{number}").into();
                    assignment
                })
                .collect(),
        );
        overview["assignmentCounts"]["running"] = 12.into();
        overview["assignmentCounts"]["waiting"] = 0.into();
        overview
            .as_object_mut()
            .unwrap()
            .remove("assignmentsOmitted");
        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, answer_bytes(&answer));
        let mut terminal = watch.spawn_at(20, 64);
        wait_until_watching(&mut terminal, &server);
        let initial = terminal.wait_for("first assignment", |screen| {
            screen.contains("▸ ● AUTO-101") && screen.contains("EVENTS") && screen.contains("?")
        });
        assert!(!initial.contains("AUTO-112"), "{initial:#?}");
        assert_facts(
            &row_with(&initial, "ASSIGNMENTS").1,
            &["12 working", "of 12"],
        );
        assert_facts(
            &initial.row(row_with(&initial, "RECENT").0 + 1),
            &["AUTO-740"],
        );
        assert_facts(
            &initial.row(row_with(&initial, "EVENTS").0 + 1),
            &["14:12:00"],
        );
        terminal.record_screen();

        terminal.press(b"G");
        terminal.wait_for("last assignment selected", |screen| {
            screen.contains("▸ ● AUTO-112")
        });
        terminal.press(b"q");
        finish(terminal, 0);
    }

    #[test]
    fn runner_watch_recent_entry_keeps_the_result_and_duration_when_narrow() {
        let mut answer = overview_document();
        let mut recent = answer["overview"]["recentAssignments"][2].take();
        let cause = "runner_session_shutdown";
        recent["subject"] = "AUTO-733".into();
        recent["workflowPath"] = "workflows/engineering.yaml".into();
        recent["interruptionCause"] = cause.into();
        recent["heldMilliseconds"] = 41_000.into();
        answer["overview"]["recentAssignments"] = json!([recent]);

        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, answer_bytes(&answer));
        let mut terminal = watch.spawn_at(20, 64);
        wait_until_watching(&mut terminal, &server);
        let narrow = terminal.wait_for("recent interruption cause", |screen| {
            screen.contains(cause) && screen.contains("?")
        });
        let (_, row) = row_with(&narrow, "AUTO-733");
        assert_facts(&row, &["interrupted", cause, "41s"]);
        assert!(!row.contains("engineering"), "{row:?}");
        terminal.record_screen();

        terminal.resize(30, 100);
        let side_by_side = terminal.wait_for("recent and events side by side", |screen| {
            screen.size() == (30, 100)
                && screen
                    .rows()
                    .any(|row| row.contains("RECENT") && row.contains("EVENTS"))
                && screen
                    .rows()
                    .any(|row| row.contains("AUTO-733") && row.contains("engineering"))
        });
        let (_, row) = row_with(&side_by_side, "AUTO-733");
        assert_facts(&row, &["engineering", "interrupted", "41s"]);
        assert!(!row.contains(cause), "{row:?}");
        terminal.press(b"q");
        finish(terminal, 0);
    }

    // The caller owns the reply sender and can drop it to release the fixture on failure.
    fn hold_credential_setup(watch: &Watch) -> (ControlServer, mpsc::Sender<Vec<u8>>) {
        let overview = fixture("valid/overview-response.json");
        let reload = fixture("valid/reloaded-response.json");
        let (reply, held) = mpsc::channel();
        let held = Mutex::new(held);
        let server =
            ControlServer::answering(&watch.socket_path, move |request| {
                match operation(request).as_str() {
                    "overview" => overview.clone(),
                    "reload_credential" => reload.clone(),
                    "sync_credentials" => held.lock().unwrap().recv().unwrap_or_default(),
                    other => panic!("unexpected operation {other}"),
                }
            });
        (server, reply)
    }

    fn footer_has(screen: &Screen, key: &str) -> bool {
        screen
            .row(screen.size().0 - 1)
            .split_whitespace()
            .any(|word| word == key)
    }

    #[test]
    fn runner_watch_draws_the_reload_refusal_with_its_code() {
        let watch = Watch::new();
        let overview = fixture("valid/overview-response.json");
        let server =
            ControlServer::answering(&watch.socket_path, move |request| {
                match operation(request).as_str() {
                    "overview" => overview.clone(),
                    "reload_credential" => answer_bytes(&json!({
                        "schemaVersion": 1,
                        "outcome": "error",
                        "error": "no_pending_credential",
                    })),
                    other => panic!("unexpected operation {other}"),
                }
            });
        let mut terminal = watch.spawn();
        wait_until_watching(&mut terminal, &server);
        terminal.press(b"C");
        terminal.wait_for("reload refusal with its code", |screen| {
            screen.contains("reload credential · not done")
                && screen
                    .rows()
                    .any(|row| row.contains("(no_pending_credential)"))
                && footer_has(screen, "C")
        });
        terminal.press(b"q");
        finish(terminal, 0);
        let operations: Vec<_> = server
            .stop()
            .into_iter()
            .filter(|line| *line != overview_request())
            .collect();
        assert_eq!(
            operations,
            [fixture("valid/reload-credential-request.json")]
        );
    }

    #[test]
    fn runner_watch_keeps_reading_while_one_operation_waits_and_replaces_its_outcome() {
        let watch = Watch::new();
        let (server, reply) = hold_credential_setup(&watch);
        let mut terminal = watch.spawn();
        wait_until_watching(&mut terminal, &server);
        terminal.wait_for("operations offered in the footer", |screen| {
            footer_has(screen, "C") && footer_has(screen, "L")
        });

        terminal.press(b"L");
        let setup_request = fixture("valid/sync-credentials-request.json");
        wait_for_request_line(&server, &setup_request, 1);
        terminal.wait_for(
            "in-flight notice and footer without operation keys",
            |screen| {
                screen.contains("waiting for the runner")
                    && footer_has(screen, "q")
                    && !footer_has(screen, "C")
                    && !footer_has(screen, "L")
            },
        );
        terminal.press(b"LLCL");
        let overview_request = overview_request();
        let reads = server
            .requests()
            .iter()
            .filter(|line| **line == overview_request)
            .count();
        wait_for_request_line(&server, &overview_request, reads + 2);
        let waiting = terminal.wait_for("operation still waiting", |screen| {
            screen.contains("waiting for the runner") && screen.contains("ASSIGNMENTS")
        });
        assert!(
            !footer_has(&waiting, "C") && !footer_has(&waiting, "L"),
            "{waiting:#?}"
        );
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|line| **line == setup_request)
                .count(),
            1
        );
        let reload_request = fixture("valid/reload-credential-request.json");
        assert!(!requests.contains(&reload_request));

        reply
            .send(fixture("valid/runner-busy-response.json"))
            .unwrap();
        let refused = terminal.wait_for("busy outcome", |screen| {
            screen.contains("runner_busy") && footer_has(screen, "C") && footer_has(screen, "L")
        });
        assert!(
            refused.contains("set up credentials · not done"),
            "{refused:#?}"
        );
        assert!(!refused.contains("waiting for the runner"), "{refused:#?}");
        terminal.record_screen();

        terminal.press(b"C");
        let reloaded = terminal.wait_for("reload outcome", |screen| {
            screen.contains("credential now rrc_01k0z6r1w8f4jy2m7q9v3x5abd")
                && footer_has(screen, "C")
        });
        assert!(
            reloaded.contains("reload credential · done"),
            "{reloaded:#?}"
        );
        assert!(!reloaded.contains("runner_busy"), "{reloaded:#?}");
        terminal.press(b"q");
        finish(terminal, 0);
        drop(reply);
        let operations: Vec<_> = server
            .stop()
            .into_iter()
            .filter(|line| *line != overview_request)
            .collect();
        assert_eq!(operations, [setup_request, reload_request]);
    }

    #[test]
    fn runner_watch_quits_while_setup_waits_for_an_answer() {
        let watch = Watch::new();
        let (server, reply) = hold_credential_setup(&watch);
        let mut terminal = watch.spawn();
        wait_until_watching(&mut terminal, &server);
        terminal.press(b"L");
        wait_for_request_line(&server, &fixture("valid/sync-credentials-request.json"), 1);
        terminal.wait_for("setup is in flight", |screen| {
            screen.contains("waiting for the runner")
        });

        terminal.press(b"q");
        let final_screen = finish(terminal, 0);
        assert!(
            final_screen.contains("waiting for the runner"),
            "{final_screen:#?}"
        );
        drop(reply);
        let requests = server.stop();
        assert_eq!(
            requests
                .iter()
                .filter(|line| operation(line) == "sync_credentials")
                .count(),
            1
        );
    }

    #[test]
    fn runner_watch_counts_the_setup_facts_that_do_not_fit() {
        let mut answer: Value =
            serde_json::from_slice(&fixture("valid/credentials-unanswered-check-response.json"))
                .unwrap();
        let mut claude = answer["credentials"]["providers"][0].clone();
        claude["provider"] = "claude_code".into();
        answer["credentials"]["providers"]
            .as_array_mut()
            .unwrap()
            .push(claude);
        answer["unansweredChecks"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "provider": "claude_code", "cause": "program_unavailable"
            }));
        let setup = answer_bytes(&answer);
        let overview = fixture("valid/overview-response.json");
        let watch = Watch::new();
        let server =
            ControlServer::answering(&watch.socket_path, move |request| {
                match operation(request).as_str() {
                    "sync_credentials" => setup.clone(),
                    "overview" => overview.clone(),
                    other => panic!("unexpected operation {other}"),
                }
            });
        let mut terminal = watch.spawn_at(20, 64);
        wait_until_watching(&mut terminal, &server);
        terminal.press(b"L");
        let screen = terminal.wait_for("completed setup outcome and footer", |screen| {
            screen.contains("set up credentials · done") && footer_has(screen, "L")
        });
        let facts = [
            "codex unverified",
            "codex agl_01k0z6r1w8f4jy2m7q9v3x5abc unverified",
            "github not_delivered",
            "gitlab not_delivered",
            "linear not_delivered",
            "claude_code unverified",
            "codex check gave no answer (timed_out)",
            "claude_code check gave no answer (program_unavailable)",
        ];
        let outcome = row_with(&screen, "set up credentials · done").0;
        let notice = (outcome..screen.size().0 - 2)
            .map(|row| screen.row(row))
            .collect::<Vec<_>>();
        let missing = facts
            .iter()
            .filter(|fact| !notice.iter().any(|row| row.contains(*fact)))
            .count();
        assert!((1..facts.len()).contains(&missing), "{notice:#?}");
        assert!(
            notice
                .iter()
                .any(|row| row.contains(&format!("+{missing} more"))),
            "{notice:#?}"
        );
        assert_facts(
            &screen.row(row_with(&screen, "RECENT").0 + 1),
            &["AUTO-740"],
        );
        assert_facts(
            &screen.row(row_with(&screen, "EVENTS").0 + 1),
            &["14:12:00"],
        );
        terminal.press(b"q");
        finish(terminal, 0);
    }

    #[test]
    fn runner_watch_draws_a_disk_reading_and_warns_when_space_is_low() {
        let low = fixture("valid/overview-disk-response.json");
        let mut healthy: Value = serde_json::from_slice(&low).unwrap();
        healthy["overview"]["disk"]["low"] = false.into();
        healthy["overview"]["disk"]["availableBytes"] = (120_u64 << 30).into();
        let healthy = answer_bytes(&healthy);
        let low_disk = Arc::new(AtomicBool::new(false));
        let watch = Watch::new();
        let server = ControlServer::answering(&watch.socket_path, {
            let low_disk = Arc::clone(&low_disk);
            move |_| {
                if low_disk.load(Ordering::SeqCst) {
                    low.clone()
                } else {
                    healthy.clone()
                }
            }
        });
        let mut terminal = watch.spawn_at(20, 64);
        wait_until_watching(&mut terminal, &server);
        let narrow = terminal.wait_for("narrow identity row", |screen| {
            screen.row(0).contains("disk 120 GiB free") && footer_has(screen, "q")
        });
        assert_default_colors(&narrow);
        assert!(!narrow.row(0).contains("394 GiB"), "{narrow:#?}");
        assert!(!narrow.contains("disk low"), "{narrow:#?}");
        terminal.record_screen();

        terminal.resize(30, 120);
        terminal.wait_for("wide identity row", |screen| {
            screen.size() == (30, 120)
                && screen.row(0).contains("disk 120 GiB free of 394 GiB")
                && footer_has(screen, "q")
        });
        terminal.record_screen();

        low_disk.store(true, Ordering::SeqCst);
        let low = terminal.wait_for("low disk warning", |screen| {
            screen.row(1).contains("disk low") && footer_has(screen, "q")
        });
        assert_default_colors(&low);
        assert!(!low.row(0).contains("disk"), "{low:#?}");
        assert_facts(
            &low.row(1),
            &["✗ disk low", "5.9 MiB free of 394 GiB", "minimum 5.0 GiB"],
        );
        terminal.press(b"q");
        finish(terminal, 0);
    }

    #[test]
    fn runner_watch_lists_all_disk_events() {
        let watch = Watch::new();
        let server = ControlServer::start(
            &watch.socket_path,
            fixture("valid/overview-disk-events-response.json"),
        );
        let mut terminal = watch.spawn_at(20, 99);
        wait_until_watching(&mut terminal, &server);
        let screen = terminal.wait_for("five disk events", |screen| {
            screen.contains("14:00:30") && footer_has(screen, "q")
        });
        let events = row_with(&screen, "EVENTS").0;
        let rows: [(u16, &[&str]); 5] = [
            (1, &["14:01:00", "disk recovered, 8.0 GiB free"]),
            (2, &["14:00:59", "disk reclaimed, 10 GiB removed"]),
            (
                3,
                &[
                    "14:00:58",
                    "disk reclaim fell short, 2.0 GiB free, minimum 5.0 GiB, cause steps_running",
                ],
            ),
            (
                4,
                &[
                    "14:00:45",
                    "run declined, disk low",
                    "run_01k0z6r1w8f4jy2m7q9v3x5abg",
                ],
            ),
            (5, &["14:00:30", "disk low, 1.0 GiB free, minimum 5.0 GiB"]),
        ];
        for (offset, facts) in rows {
            assert_facts(&screen.row(events + offset), facts);
        }
        terminal.press(b"q");
        finish(terminal, 0);
    }

    #[test]
    fn runner_watch_draws_an_unknown_disk_reclaim_cause_as_received() {
        let mut answer: Value =
            serde_json::from_slice(&fixture("valid/overview-disk-events-response.json")).unwrap();
        answer["overview"]["events"][2]["reclaimCause"] = "future_cause".into();
        let watch = Watch::new();
        let server = ControlServer::start(&watch.socket_path, answer_bytes(&answer));
        let mut terminal = watch.spawn_at(20, 99);
        wait_until_watching(&mut terminal, &server);
        let screen = terminal.wait_for("disk events", |screen| {
            screen.contains("14:00:30") && footer_has(screen, "q")
        });
        let (_, event) = row_with(&screen, "future_cause");
        assert_facts(&event, &["14:00:58", "2.0 GiB", "5.0 GiB"]);
        terminal.press(b"q");
        finish(terminal, 0);
    }

    // SIGTERM ends the viewer with 143 and Ctrl-C with 130, each having restored the
    // terminal.
    #[test]
    fn runner_watch_ends_with_143_on_sigterm_and_130_on_ctrl_c() {
        for (end, expected) in [("SIGTERM", 143), ("Ctrl-C", 130)] {
            let watch = Watch::new();
            let server =
                ControlServer::start(&watch.socket_path, fixture("valid/overview-response.json"));
            let mut terminal = watch.spawn();
            wait_until_watching(&mut terminal, &server);

            if end == "SIGTERM" {
                terminal.signal(Signal::TERM);
            } else {
                terminal.press(b"\x03");
            }
            finish(terminal, expected);
            assert!(
                server
                    .stop()
                    .iter()
                    .all(|request| *request == overview_request())
            );
        }
    }

    // The viewer outlives the serving process and draws the next one that answers at the
    // same socket, by its boot ID.
    #[test]
    fn runner_watch_stays_up_while_the_runner_restarts_and_draws_the_new_boot() {
        let watch = Watch::new();
        let first =
            ControlServer::start(&watch.socket_path, fixture("valid/overview-response.json"));
        let mut terminal = watch.spawn();
        wait_until_watching(&mut terminal, &first);
        first.stop();
        let away = terminal.wait_for("last known runner overview", |screen| {
            screen.row(0).contains("last known")
                && screen.row(1).contains("rbt_01k0z6r1w8f4jy2m7q9v3x5abc")
                && screen.contains("ASSIGNMENTS")
        });
        assert!(!away.contains(SECOND_BOOT_ID), "{away:#?}");
        terminal.record_screen();

        let restarted = String::from_utf8(fixture("valid/overview-response.json"))
            .unwrap()
            .replace("rbt_01k0z6r1w8f4jy2m7q9v3x5abc", SECOND_BOOT_ID);
        let second = ControlServer::start(&watch.socket_path, restarted.into_bytes());
        wait_until_watching(&mut terminal, &second);

        let back = terminal.wait_for("the new runner boot ID", |screen| {
            screen.row(0).contains("runner restarted") && screen.row(1).contains(SECOND_BOOT_ID)
        });
        assert!(!back.contains("last known"), "{back:#?}");
        terminal.press(b"q");
        finish(terminal, 0);
        assert!(
            second
                .stop()
                .iter()
                .all(|request| *request == overview_request())
        );
    }
}
