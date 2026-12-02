use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use serde_json::{Value, json};
use useful_test_support::screen::Screen;

use super::runner_control_answers::fixture;
use super::runner_prune::{INVALID_REQUEST_RESPONSE, answer_bytes};
use super::runner_watch::terminal::{
    ControlServer, Watch, finish, operation, wait_for_request_line, wait_until_watching,
};
use super::terminal::TerminalSession;

const ASSIGNMENT_ID: &str = "asn_01k0z6r1w8f4jy2m7q9v3x5abc";
const RUN_URL: &str = "https://cloud.example.test/runs/run_01k0z6r1w8f4jy2m7q9v3x5abc";
const SUBJECT: &str = "AUTO-751";
const RUN_LOG_TEXT: &str = "waiting for the queue";
const ESCAPE: &[u8] = b"\x1b";

fn document(name: &str) -> Value {
    serde_json::from_slice(&fixture(&format!("valid/{name}.json"))).unwrap()
}

fn run_log() -> Value {
    document("assignment-run-log-response")["assignment"]["log"].clone()
}

fn root_assignment() -> Value {
    let mut answer = document("assignment-response");
    let assignment = &mut answer["assignment"];
    let entry = &mut assignment["entry"];
    entry["subject"] = SUBJECT.into();
    entry["runUrl"] = RUN_URL.into();
    entry["workflowPath"] = "workflows/engineering.yaml".into();
    let run = &mut assignment["run"];
    run.as_object_mut().unwrap().remove("path");
    run.as_object_mut().unwrap().remove("wait");
    run["workflowPath"] = "workflows/engineering.yaml".into();
    let steps = run["steps"].as_array_mut().unwrap();
    steps[1]["childRuns"] = json!([
        {"ordinal": 1, "state": "running"},
        {"ordinal": 2, "state": "exited", "outcome": "approved"}
    ]);
    steps[1].as_object_mut().unwrap().remove("childRunsOmitted");
    steps[2]["role"] = "step".into();
    steps[2]["needs"] = json!(["implement"]);
    steps.extend([
        json!({
            "id": "odd", "kind": "script", "role": "step",
            "state": "paused_by_moon", "failurePolicy": "required"
        }),
        json!({
            "id": "cleanup", "kind": "cmd", "role": "finalizer",
            "state": "pending", "failurePolicy": "required",
            "command": {"argv": ["scripts/cleanup"]}
        }),
    ]);
    assignment["log"] = run_log();
    answer
}

fn with_log(answer: &Value, log: Value) -> Vec<u8> {
    let mut answer = answer.clone();
    answer["assignment"]["log"] = log;
    answer_bytes(&answer)
}

fn answering(
    watch: &Watch,
    answer: impl Fn(Value) -> Vec<u8> + Send + Sync + 'static,
) -> ControlServer {
    let overview = fixture("valid/overview-response.json");
    ControlServer::answering(&watch.socket_path, move |line| {
        if operation(line) == "overview" {
            overview.clone()
        } else {
            answer(serde_json::from_slice(line).unwrap())
        }
    })
}

fn field_row(screen: &Screen, words: &[&str]) -> bool {
    screen
        .rows()
        .any(|row| words.iter().all(|word| row.contains(word)))
}

fn wait_for_text(terminal: &mut TerminalSession, text: &str) -> Screen {
    terminal.wait_for(text, |screen| screen.contains(text))
}

fn open_assignment(terminal: &mut TerminalSession, server: &ControlServer) {
    wait_until_watching(terminal, server);
    terminal.press(b"\r");
    wait_for_text(terminal, "implement.yaml");
}

fn overview_poll_count(server: &ControlServer) -> usize {
    server
        .requests()
        .iter()
        .filter(|line| operation(line) == "overview")
        .count()
}

fn wait_for_overviews(server: &ControlServer, count: usize) {
    wait_for_request_line(server, &fixture("valid/overview-request.json"), count);
}

fn watch_quit(mut terminal: TerminalSession) {
    terminal.press(b"q");
    finish(terminal, 0);
}

fn assert_facts(screen: &Screen, assignment_id: &str) {
    let row = screen.row(0);
    for fact in [
        SUBJECT,
        assignment_id,
        "attempt 2",
        "● running",
        "lease ok 42s",
    ] {
        assert!(row.contains(fact), "missing {fact}: {screen:?}");
    }
}

#[test]
fn watch_assignment_fits_whole_facts_and_the_url_at_its_required_width() {
    let watch = Watch::new();
    let mut answer = root_assignment();
    let short_answer = answer_bytes(&answer);
    let url = format!("{RUN_URL}{}", "/a".repeat(9));
    answer["assignment"]["entry"]["runUrl"] = url.clone().into();
    let long_answer = answer_bytes(&answer);
    let long = Arc::new(AtomicBool::new(true));
    let server = answering(&watch, {
        let long = Arc::clone(&long);
        move |_| {
            if long.load(Ordering::SeqCst) {
                long_answer.clone()
            } else {
                short_answer.clone()
            }
        }
    });
    let mut terminal = watch.spawn_at(20, 64);
    open_assignment(&mut terminal, &server);

    let minimum = wait_for_text(&mut terminal, "Cloud URL shows at 82 columns");
    assert_facts(&minimum, "asn_…3x5abc");
    assert!(!minimum.contains(RUN_URL), "{minimum:?}");
    assert!(minimum.contains("engineering"), "{minimum:?}");
    terminal.record_screen();

    terminal.resize(30, 120);
    let wide = wait_for_text(&mut terminal, &format!("cloud {url}"));
    assert_facts(&wide, ASSIGNMENT_ID);
    assert!(
        wide.row(0).contains("continues an earlier attempt"),
        "{wide:?}"
    );
    terminal.record_screen();

    terminal.resize(20, 63);
    terminal.wait_for("63-column refusal", |screen| {
        screen.contains("64x20") && !screen.contains("implement")
    });
    terminal.record_screen();

    long.store(false, Ordering::SeqCst);
    terminal.resize(20, 64);
    let fits = terminal.wait_for("the whole URL at 64 columns", |screen| {
        screen.size() == (20, 64) && screen.row(1).trim() == RUN_URL
    });
    assert_facts(&fits, "asn_…3x5abc");
    watch_quit(terminal);
}

#[test]
fn watch_assignment_asks_for_the_selected_step_and_keeps_it_when_a_step_is_inserted() {
    let watch = Watch::new();
    let root = root_assignment();
    let mut plan = document("assignment-response")["assignment"]["log"].clone();
    plan["stdout"]["text"] = "plan ready\n".into();
    let mut inserted = root.clone();
    let steps = inserted["assignment"]["run"]["steps"]
        .as_array_mut()
        .unwrap();
    steps[0]["state"] = "failed".into();
    steps.insert(
        0,
        json!({
            "id": "prep", "kind": "cmd", "role": "step",
            "state": "succeeded", "failurePolicy": "required"
        }),
    );
    let updated = with_log(&inserted, plan);
    let root_answer = answer_bytes(&root);
    let (reply, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let server = answering(&watch, move |query| match query["step"].as_str() {
        Some("plan") => {
            let _ = held.lock().unwrap().recv();
            updated.clone()
        }
        Some(step) => with_log(&root, record(Some(step), 0, vec![])),
        None => root_answer.clone(),
    });
    // Close the gate before the server joins its workers, even on assertion failure.
    let reply = reply;
    let mut terminal = watch.spawn_at(30, 120);
    open_assignment(&mut terminal, &server);
    let root_request = fixture("valid/assignment-root-request.json");
    wait_for_request_line(&server, &root_request, 2);
    let graph = wait_for_text(&mut terminal, RUN_LOG_TEXT);
    assert!(field_row(&graph, &["plan", "cmd", "✓"]), "{graph:?}");
    assert!(field_row(&graph, &["implement", "workflow"]), "{graph:?}");
    assert!(field_row(&graph, &["review", "agent"]), "{graph:?}");
    assert!(
        graph.rows().any(|row| {
            let dag = row.split_once('│').map_or(row.as_str(), |(left, _)| left);
            ["odd", "script", "·"].iter().all(|fact| dag.contains(fact)) && !dag.contains('○')
        }),
        "{graph:?}"
    );
    assert!(field_row(&graph, &["cleanup", "cmd"]), "{graph:?}");
    assert!(field_row(&graph, &["depends", "plan"]), "{graph:?}");
    terminal.record_screen();

    terminal.press(b"k");
    let pending = wait_for_text(&mut terminal, "OUTPUT plan · asked for");
    assert!(!pending.contains(RUN_LOG_TEXT), "{pending:?}");
    assert!(!pending.contains("plan ready"), "{pending:?}");
    let mut plan_request: Value = serde_json::from_slice(&root_request).unwrap();
    plan_request["step"] = "plan".into();
    let count_plan_requests = |requests: &[Vec<u8>]| {
        requests
            .iter()
            .filter(|line| serde_json::from_slice::<Value>(line).unwrap() == plan_request)
            .count()
    };
    server.wait_until(|requests| count_plan_requests(requests) >= 1);
    drop(reply);

    let updated = wait_for_text(&mut terminal, "plan ready");
    assert!(
        field_row(&updated, &["OUTPUT plan", "invocation 3"]),
        "{updated:?}"
    );
    assert!(
        field_row(&updated, &["plan", "failed", "required"]),
        "{updated:?}"
    );
    assert!(updated.contains("prep"), "{updated:?}");
    assert!(
        updated.contains("scripts/plan") && updated.contains("tools"),
        "{updated:?}"
    );
    assert!(!updated.contains(RUN_LOG_TEXT), "{updated:?}");
    server.wait_until(|requests| count_plan_requests(requests) >= 2);
    terminal.record_screen();

    terminal.press(b"jj");
    let review = terminal.wait_for("review inspector and output", |screen| {
        screen.contains("claude-opus-4")
            && screen.contains("OUTPUT review")
            && screen.contains("no output has been received")
    });
    for fact in ["reviewer", "high"] {
        assert!(review.contains(fact), "{review:?}");
    }
    terminal.record_screen();

    terminal.press(b"j");
    terminal.wait_for("unknown step state and output", |screen| {
        screen.contains("paused_by_moon")
            && screen.contains("OUTPUT odd")
            && screen.contains("no output has been received")
    });
    terminal.record_screen();
    terminal.press(b"j");
    terminal.wait_for("cleanup inspector and output", |screen| {
        screen.contains("scripts/cleanup")
            && screen.contains("OUTPUT cleanup")
            && screen.contains("no output has been received")
    });
    watch_quit(terminal);
}

// SC-RUNNERHOST-3: Enter opens the working assignment with its run and its Cloud URL,
// Enter again opens the stage's child run, Esc returns level by level to the overview,
// and `q` leaves having sent nothing but reads.
#[test]
fn watch_assignment_opens_the_child_and_stops_reading_at_the_overview() {
    let watch = Watch::new();
    let root = root_assignment();
    let path = json!([{"step": "implement", "ordinal": 1}]);
    let mut child = root.clone();
    let run = &mut child["assignment"]["run"];
    run["path"] = path.clone();
    run["workflowPath"] = "implement.yaml".into();
    run["steps"] = json!([{
        "id": "draft", "kind": "cmd", "role": "step", "state": "running",
        "failurePolicy": "required", "command": {"argv": ["scripts/draft"]}
    }]);
    child["assignment"]["log"]["text"] = "draft is running\n".into();
    let root = answer_bytes(&root);
    let child = answer_bytes(&child);
    let server = answering(&watch, move |query| {
        if query["run"] == path {
            child.clone()
        } else {
            root.clone()
        }
    });
    let mut terminal = watch.spawn_at(30, 120);
    open_assignment(&mut terminal, &server);
    wait_for_text(&mut terminal, &format!("cloud {RUN_URL}"));
    terminal.press(b"\r");
    let inside = terminal.wait_for("child run with its own log", |screen| {
        screen.contains("scripts/draft") && screen.contains("draft is running")
    });
    assert!(inside.contains("› implement"), "{inside:?}");
    let child_reads: Vec<Value> = server
        .requests()
        .iter()
        .map(|line| serde_json::from_slice(line).unwrap())
        .filter(|query: &Value| query["run"].is_array())
        .collect();
    assert_eq!(
        child_reads.first(),
        Some(&json!({
            "schemaVersion": 1, "operation": "assignment", "assignmentId": ASSIGNMENT_ID,
            "run": [{"step": "implement", "ordinal": 1}]
        }))
    );
    terminal.record_screen();

    terminal.press(ESCAPE);
    let parent = terminal.wait_for("parent run with its own log", |screen| {
        screen.contains("implement.yaml") && screen.contains(RUN_LOG_TEXT)
    });
    assert!(
        field_row(&parent, &["implement", "running", "required"]),
        "{parent:?}"
    );
    assert!(!parent.contains("scripts/draft"), "{parent:?}");
    terminal.record_screen();

    terminal.press(ESCAPE);
    wait_for_text(&mut terminal, "ASSIGNMENTS");
    wait_for_overviews(&server, overview_poll_count(&server) + 1);
    let reads = server
        .requests()
        .iter()
        .filter(|line| operation(line) == "assignment")
        .count();
    wait_for_overviews(&server, overview_poll_count(&server) + 2);
    watch_quit(terminal);
    let requests = server.stop();
    assert_eq!(
        requests
            .iter()
            .filter(|line| operation(line) == "assignment")
            .count(),
        reads,
    );
    assert!(
        requests
            .iter()
            .all(|line| matches!(operation(line).as_str(), "overview" | "assignment"))
    );
}

#[test]
fn watch_assignment_keeps_the_last_run_and_shows_a_released_assignments_result() {
    let watch = Watch::new();
    let root = root_assignment();
    let mut no_run = root.clone();
    no_run["assignment"].as_object_mut().unwrap().remove("run");
    no_run["assignment"]["entry"]["lease"]["timeLeftMilliseconds"] = 39_000.into();
    let mut ended = document("overview-response");
    let overview = &mut ended["overview"];
    overview["assignments"].as_array_mut().unwrap().remove(0);
    overview["recentAssignments"][1]["assignmentId"] = ASSIGNMENT_ID.into();
    let ended = answer_bytes(&ended);
    let overview = fixture("valid/overview-response.json");
    let gone = fixture("valid/assignment-not-held-response.json");
    let stage = Arc::new(AtomicUsize::new(0));
    let server = ControlServer::answering(&watch.socket_path, {
        let stage = Arc::clone(&stage);
        let root = answer_bytes(&root);
        let no_run = answer_bytes(&no_run);
        move |query| match (operation(query).as_str(), stage.load(Ordering::SeqCst)) {
            ("overview", 0 | 1) => overview.clone(),
            ("overview", _) => ended.clone(),
            (_, 0) => root.clone(),
            (_, 1) => no_run.clone(),
            (_, _) => gone.clone(),
        }
    });
    let mut terminal = watch.spawn_at(30, 120);
    open_assignment(&mut terminal, &server);
    stage.store(1, Ordering::SeqCst);
    let retained = wait_for_text(&mut terminal, "lease ok 39s");
    for step in ["plan", "implement", "review", "odd", "cleanup"] {
        assert!(retained.contains(step), "{retained:?}");
    }
    terminal.record_screen();

    stage.store(2, Ordering::SeqCst);
    terminal.wait_for("ended assignment with retained run", |screen| {
        screen.contains("assignment ended · failed · step_failed")
            && screen.contains("implement.yaml")
    });
    terminal.record_screen();
    let reads = server
        .requests()
        .iter()
        .filter(|line| operation(line) == "assignment")
        .count();
    wait_for_overviews(&server, overview_poll_count(&server) + 2);
    watch_quit(terminal);
    assert_eq!(
        server
            .stop()
            .iter()
            .filter(|line| operation(line) == "assignment")
            .count(),
        reads,
    );
}

#[test]
fn watch_assignment_keeps_the_run_after_a_read_receives_no_answer() {
    let watch = Watch::new();
    let mut recovered = root_assignment();
    recovered["assignment"]["entry"]["lease"]["timeLeftMilliseconds"] = 39_000.into();
    let root = answer_bytes(&root_assignment());
    let recovered = answer_bytes(&recovered);
    let stage = Arc::new(AtomicUsize::new(0));
    let server = answering(&watch, {
        let stage = Arc::clone(&stage);
        move |_| match stage.load(Ordering::SeqCst) {
            0 => root.clone(),
            1 => Vec::new(),
            _ => recovered.clone(),
        }
    });
    let mut terminal = watch.spawn_at(30, 120);
    open_assignment(&mut terminal, &server);
    stage.store(1, Ordering::SeqCst);
    let away = terminal.wait_for("unanswered assignment with retained run", |screen| {
        screen.row(0).contains("last known")
            && screen.row(0).contains("the runner did not answer")
            && screen.contains("implement.yaml")
            && screen.contains(RUN_LOG_TEXT)
    });
    assert!(field_row(&away, &["odd", "script"]), "{away:?}");
    stage.store(2, Ordering::SeqCst);
    terminal.wait_for("assignment read resumes", |screen| {
        screen.row(0).contains("lease ok 39s") && !screen.contains("last known")
    });
    watch_quit(terminal);
}

#[test]
fn watch_assignment_keeps_the_run_after_an_earlier_runner_refuses_the_read() {
    let watch = Watch::new();
    let answer = answer_bytes(&root_assignment());
    let refused = Arc::new(AtomicBool::new(false));
    let server = answering(&watch, {
        let refused = Arc::clone(&refused);
        move |_| {
            if refused.load(Ordering::SeqCst) {
                INVALID_REQUEST_RESPONSE.to_vec()
            } else {
                answer.clone()
            }
        }
    });
    let mut terminal = watch.spawn_at(30, 120);
    open_assignment(&mut terminal, &server);
    refused.store(true, Ordering::SeqCst);
    let screen = terminal.wait_for("assignment refused by an earlier release", |screen| {
        screen.row(0).contains("last known")
            && screen.row(0).contains("release does not answer")
            && screen.contains("implement.yaml")
            && screen.contains(RUN_LOG_TEXT)
    });
    assert!(screen.row(1).contains(ASSIGNMENT_ID), "{screen:?}");
    watch_quit(terminal);
}

#[test]
fn watch_assignment_quits_with_a_reply_pending_and_sends_no_operation() {
    let watch = Watch::new();
    let (reply, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let server = answering(&watch, move |query| {
        if query["operation"] == "assignment" {
            let _ = held.lock().unwrap().recv();
        }
        Vec::new()
    });
    let reply = reply;
    let mut terminal = watch.spawn_at(30, 120);
    wait_until_watching(&mut terminal, &server);
    terminal.press(b"\r");
    wait_for_request_line(&server, &fixture("valid/assignment-root-request.json"), 1);
    wait_for_text(&mut terminal, "the run's steps are not available");
    terminal.press(b"CLq");
    // The control client times out after two seconds. Quitting must complete while
    // the unanswered read can still be pending.
    super::poll_until_with_timeout(
        "quit while the control reply is pending",
        Duration::from_millis(1500),
        || terminal.try_wait(),
        Option::is_some,
    );
    let final_screen = finish(terminal, 0);
    drop(reply);
    assert!(
        final_screen.contains("steps are not available"),
        "{final_screen:?}"
    );
    assert!(!final_screen.contains("last known"), "{final_screen:?}");
    assert!(
        server
            .stop()
            .iter()
            .all(|line| { matches!(operation(line).as_str(), "overview" | "assignment") })
    );
}

fn assignment_run_answer(
    run_path: Value,
    workflow: &str,
    step: Value,
    log: Option<Value>,
) -> Vec<u8> {
    let mut answer: Value =
        serde_json::from_slice(&fixture("valid/assignment-response.json")).unwrap();
    let assignment = &mut answer["assignment"];
    let run = &mut assignment["run"];
    run["path"] = run_path;
    run["workflowPath"] = workflow.into();
    run["steps"] = json!([step]);
    if let Some(log) = log {
        assignment["log"] = log;
    } else {
        assignment.as_object_mut().unwrap().remove("log");
    }
    answer_bytes(&answer)
}

#[test]
fn runner_watch_requests_a_running_child_step_and_draws_the_end_of_a_long_answer() {
    const LOG_END: &str = "final line of child output";
    let watch = Watch::new();
    let overview = fixture("valid/overview-response.json");
    let request = fixture("valid/assignment-request.json");
    let query: Value = serde_json::from_slice(&request).unwrap();
    let build = query["run"][0].clone();
    let workflow_step = |id: &str, children: Value| {
        json!({
            "id": id, "role": "step", "kind": "workflow", "state": "running",
            "failurePolicy": "required", "workflow": {"file": format!("{id}.yaml")},
            "childRuns": children
        })
    };
    let root = assignment_run_answer(
        json!([]),
        "engineering.yaml",
        workflow_step(
            "build",
            json!([{"item": 1, "ordinal": 2, "state": "running"}]),
        ),
        None,
    );
    let child = assignment_run_answer(
        json!([build]),
        "build.yaml",
        workflow_step("fix", json!([{"ordinal": 1, "state": "running"}])),
        None,
    );
    let implement = json!({
        "id": "implement", "role": "step", "kind": "cmd", "state": "running",
        "failurePolicy": "required", "command": {"argv": ["scripts/implement"]}
    });
    let mut records = vec![json!({"source": "stdout", "text": "child output while running"}); 1300];
    records.push(json!({"source": "stdout", "text": LOG_END}));
    let leaf = assignment_run_answer(query["run"].clone(), "fix.yaml", implement.clone(), None);
    let long_answer = assignment_run_answer(
        query["run"].clone(),
        "fix.yaml",
        implement,
        Some(json!({
            "source": "step_records", "step": "implement",
            "records": records
        })),
    );
    assert!(long_answer.len() > 65_536);
    let server = ControlServer::answering(&watch.socket_path, move |line| {
        let read: Value = serde_json::from_slice(line).unwrap();
        if read["operation"] == "overview" {
            return overview.clone();
        }
        match read["run"].as_array().map_or(0, Vec::len) {
            0 => root.clone(),
            1 => child.clone(),
            _ if read["step"] == "implement" => long_answer.clone(),
            _ => leaf.clone(),
        }
    });
    let mut terminal = watch.spawn();
    wait_until_watching(&mut terminal, &server);
    terminal.press(b"\r");
    wait_for_request_line(&server, &fixture("valid/assignment-root-request.json"), 2);
    terminal.press(b"\r");
    server.wait_until(|requests| {
        requests
            .iter()
            .filter(|line| {
                let read: Value = serde_json::from_slice(line).unwrap();
                read["run"]
                    .as_array()
                    .is_some_and(|run| run.as_slice() == std::slice::from_ref(&build))
            })
            .count()
            >= 2
    });
    terminal.press(b"\r");
    wait_for_request_line(&server, &request, 2);
    terminal.wait_for("the end of the running child output", |screen| {
        screen.contains(LOG_END)
    });
    terminal.press(b"q");
    finish(terminal, 0);
}

fn record(step: Option<&str>, omitted: usize, records: Vec<Value>) -> Value {
    let mut log = json!({"source": "step_records", "records": records});
    if let Some(step) = step {
        log["step"] = step.into();
    }
    if omitted > 0 {
        log["omittedRecords"] = omitted.into();
        log["omittedBytes"] = (omitted * 11).into();
    }
    log
}

fn numbered_records(first: usize, last: usize) -> Value {
    let mut records: Vec<Value> = (first..=last)
        .map(|number| json!({"source": "stdout", "text": format!("record {number:03}")}))
        .collect();
    records.last_mut().unwrap()["text"] =
        format!("record {last:03} {} right edge", "x".repeat(115)).into();
    record(Some("plan"), first - 1, records)
}

fn first_numbered_record(screen: &Screen) -> Option<usize> {
    screen
        .rows()
        .find_map(|row| row.split_once("record ")?.1.get(..3)?.parse().ok())
}

fn records_below(screen: &Screen) -> Option<usize> {
    screen.rows().find_map(|row| {
        let (_, remaining) = row.split_once("paused · ")?;
        remaining.trim_end().strip_suffix(" below")?.parse().ok()
    })
}

#[test]
fn watch_assignment_log_follows_pauses_pans_and_reopens_at_the_latest_record() {
    let watch = Watch::new();
    let root = root_assignment();
    let root_answer = answer_bytes(&root);
    let log = Arc::new(Mutex::new(numbered_records(13, 72)));
    let server = answering(&watch, {
        let log = Arc::clone(&log);
        move |query| {
            if query["step"] == "plan" {
                with_log(&root, log.lock().unwrap().clone())
            } else {
                root_answer.clone()
            }
        }
    });
    let mut terminal = watch.spawn_at(30, 120);
    open_assignment(&mut terminal, &server);
    terminal.press(b"k");
    wait_for_text(&mut terminal, "record 072");
    terminal.press(b"\r");
    terminal.wait_for("full output following its last record", |screen| {
        screen.contains("following") && screen.contains("record 072") && !screen.contains(SUBJECT)
    });
    terminal.record_screen();

    terminal.press(b"gjjjjj");
    let paused = terminal.wait_for("paused at record 18", |screen| {
        first_numbered_record(screen) == Some(18) && records_below(screen).is_some()
    });
    let below = records_below(&paused).unwrap();
    terminal.record_screen();

    *log.lock().unwrap() = numbered_records(13, 74);
    let appended = terminal.wait_for("new records below the paused row", |screen| {
        records_below(screen) == Some(below + 2)
    });
    assert_eq!(first_numbered_record(&appended), Some(18), "{appended:?}");
    terminal.record_screen();

    *log.lock().unwrap() = numbered_records(16, 76);
    let clipped = terminal.wait_for(
        "older records omitted below the same paused viewport",
        |screen| {
            screen.contains("15 older records not shown")
                && records_below(screen) == Some(below + 4)
        },
    );
    assert_eq!(first_numbered_record(&clipped), Some(18), "{clipped:?}");
    terminal.record_screen();

    terminal.press(b"F");
    terminal.wait_for("following up to record 76", |screen| {
        screen.contains("following")
            && screen.contains("record 076")
            && !screen.contains("right edge")
    });
    terminal.press(&[b'l'; 44]);
    let panned = wait_for_text(&mut terminal, "right edge");
    assert!(!panned.contains("record 076"), "{panned:?}");
    terminal.record_screen();
    terminal.press(&[b'h'; 44]);
    terminal.wait_for("restored left edge", |screen| {
        screen.contains("record 076") && !screen.contains("right edge")
    });

    terminal.press(b"g");
    terminal.wait_for("paused at the first retained record", |screen| {
        screen.contains("paused") && first_numbered_record(screen) == Some(16)
    });
    terminal.press(ESCAPE);
    wait_for_text(&mut terminal, SUBJECT);
    terminal.press(b"\r");
    terminal.wait_for("reopened following the newest record", |screen| {
        screen.contains("following")
            && screen.contains("record 076")
            && !screen.contains("record 016")
            && !screen.contains("right edge")
    });
    watch_quit(terminal);
}

#[test]
fn watch_assignment_opens_a_run_log_and_distinguishes_empty_or_unrelated_step_records() {
    let watch = Watch::new();
    let root = root_assignment();
    let logged = Arc::new(AtomicBool::new(true));
    let stage = Arc::new(AtomicUsize::new(0));
    let server = answering(&watch, {
        let logged = Arc::clone(&logged);
        let stage = Arc::clone(&stage);
        move |query| {
            let step = query["step"].as_str();
            let log = match (step, stage.load(Ordering::SeqCst)) {
                (None, 0) if logged.load(Ordering::SeqCst) => run_log(),
                (None, 0) => {
                    let mut absent = root.clone();
                    absent["assignment"].as_object_mut().unwrap().remove("log");
                    return answer_bytes(&absent);
                }
                (None, _) => record(None, 0, vec![]),
                (Some("plan"), 1) => record(
                    Some("plan"),
                    12,
                    vec![
                        json!({"source": "stdout", "text": "compiling core"}),
                        json!({"source": "stderr", "text": "unused import"}),
                        json!({"source": "assistant", "text": "the build is green"}),
                        json!({"source": "stdout", "text": "rest of a long line", "continuation": true}),
                        json!({"source": "telepathy", "text": "a future record"}),
                    ],
                ),
                (Some("plan"), 2) => {
                    let mut later = root.clone();
                    later["assignment"]["entry"]["lease"]["timeLeftMilliseconds"] = 39_000.into();
                    return with_log(
                        &later,
                        record(
                            Some("review"),
                            0,
                            vec![json!({"source": "stdout", "text": "belongs to review"})],
                        ),
                    );
                }
                (Some("plan"), _) => record(Some("plan"), 0, vec![]),
                _ => panic!("unexpected query {query}"),
            };
            with_log(&root, log)
        }
    });
    let mut terminal = watch.spawn_at(40, 120);
    open_assignment(&mut terminal, &server);

    terminal.press(b"o");
    let full = terminal.wait_for("run log full-screen", |screen| {
        screen.contains("following") && screen.contains(RUN_LOG_TEXT)
    });
    assert!(
        field_row(&full, &["RUN LOG", "4096 B left out"]),
        "{full:?}"
    );
    terminal.record_screen();
    terminal.press(ESCAPE);
    wait_for_text(&mut terminal, SUBJECT);

    logged.store(false, Ordering::SeqCst);
    wait_for_text(&mut terminal, "no run log yet");
    terminal.press(b"o");
    let without_log = terminal.wait_for("no run log full-screen", |screen| {
        screen.contains("following") && screen.contains("no run log yet")
    });
    assert!(!without_log.contains(RUN_LOG_TEXT), "{without_log:?}");
    terminal.record_screen();
    terminal.press(ESCAPE);
    wait_for_text(&mut terminal, SUBJECT);

    stage.store(1, Ordering::SeqCst);
    let no_step = wait_for_text(
        &mut terminal,
        "RUN LOG · this run has none; its output is shown by step",
    );
    assert!(!no_step.contains("asked for"), "{no_step:?}");
    terminal.record_screen();
    terminal.press(b"k");
    wait_for_text(&mut terminal, "a future record");
    terminal.press(b"\r");
    let records = terminal.wait_for("record labels in full-screen output", |screen| {
        screen.contains("following") && screen.contains("a future record")
    });
    assert!(
        field_row(
            &records,
            &[
                "OUTPUT plan",
                "12 older records not shown",
                "132 B left out"
            ]
        ),
        "{records:?}"
    );
    let rows: Vec<_> = records.rows().collect();
    let body: Vec<_> = rows
        .iter()
        .filter(|row| {
            [
                "compiling core",
                "unused import",
                "the build is green",
                "rest of a long line",
                "a future record",
            ]
            .iter()
            .any(|text| row.contains(text))
        })
        .map(|row| row.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        body,
        [
            "stdout │ compiling core",
            "stderr │ unused import",
            "agent │ the build is green",
            "stdout ↪ rest of a long line",
            "telepathy │ a future record",
        ],
        "{records:?}"
    );
    terminal.record_screen();

    terminal.press(ESCAPE);
    wait_for_text(&mut terminal, SUBJECT);
    stage.store(2, Ordering::SeqCst);
    let different_step = wait_for_text(&mut terminal, "lease ok 39s");
    assert!(
        different_step.contains("a future record"),
        "{different_step:?}"
    );
    assert!(
        !different_step.contains("belongs to review"),
        "{different_step:?}"
    );
    terminal.record_screen();

    stage.store(3, Ordering::SeqCst);
    let empty = wait_for_text(&mut terminal, "no output has been received");
    assert!(empty.contains("OUTPUT plan"), "{empty:?}");
    assert!(!empty.contains("a future record"), "{empty:?}");
    watch_quit(terminal);
}
