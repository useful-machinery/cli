use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{
    Message,
    handshake::server::{Request, Response},
    http::{HeaderValue, header},
};
use useful_test_support::watchdog::host_scaled_watchdog;

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, complete_records, effect,
    execution_transitions, release_step_gate, runner_status, wait_for_logged_record,
};
use super::gateway::{GatewayTask, accept_runner_connection, decode_runner_frame};
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_enrollment::{ConnectionWitness, ServeProcess, StandardInput, serve_command};
use super::runner_home::mode;
use super::runner_prune::backdate;
use super::runner_status::ServeStatusFixture;
use super::workflow_definition::read_json;
use super::{http_response, monotonic_now, poll_until, read_request, run};
use useful_test_support::{request_header, split_request};

const SDK_DISABLED: &str = "OTEL_SDK_DISABLED";
const TRACES_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT";
const TRACES_HEADERS: &str = "OTEL_EXPORTER_OTLP_TRACES_HEADERS";
const TRACES_TIMEOUT: &str = "OTEL_EXPORTER_OTLP_TRACES_TIMEOUT";
const SECRET_HEADER: &str = "test-collector-authorization-sentinel";
const SECRET_BODY: &str = "test-collector-response-body-sentinel";
const WORKFLOW_PATH: &str = "workflow.yaml";
const WORKFLOW: &str = r#"schemaVersion: 1
name: telemetry
steps:
  check:
    kind: cmd
    command: {argv: [sh, -ec, 'printf done']}
"#;
const RUNNER_RUN: &str = "runner.run";
const RUNNER_CHECKOUT: &str = "runner.run.checkout";
const RUNNER_STEP: &str = "runner.step_execution";
const RUNNER_TREE_STEP: &str = "runner.tree_step";
const RUNNER_STARTED: &str = "runner.started";
const GATEWAY_CONNECTION: &str = "runner.gateway_connection";
const LOG_DIAGNOSTIC: &str = "runner.telemetry_log";
const LOG_LIMIT: usize = 32 * 1024 * 1024;

struct Collector {
    origin: String,
    requests: mpsc::UnboundedReceiver<Vec<u8>>,
    _serve: GatewayTask,
}

impl Collector {
    // No reply leaves the request socket open until the fixture is dropped.
    async fn start(response: Option<Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (send, requests) = mpsc::unbounded_channel();
        let serve = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                // Use the suite's bounded Content-Length framing without blocking the Gateway.
                let (mut stream, request) = tokio::task::spawn_blocking(move || {
                    let mut stream = stream.into_std().unwrap();
                    stream.set_nonblocking(false).unwrap();
                    let request = read_request(&mut stream);
                    stream.set_nonblocking(true).unwrap();
                    (tokio::net::TcpStream::from_std(stream).unwrap(), request)
                })
                .await
                .unwrap();
                if let Some(response) = &response {
                    stream.write_all(response).await.unwrap();
                } else {
                    held.push(stream);
                }
                if send.send(request).is_err() {
                    break;
                }
            }
        });
        Self {
            origin,
            requests,
            _serve: GatewayTask(serve),
        }
    }

    async fn next_request(&mut self) -> Vec<u8> {
        host_scaled_watchdog("OTLP export request", WATCHDOG, self.requests.recv())
            .await
            .expect("collector should keep accepting requests")
    }
}

async fn workflow_records() -> RunRecordStore {
    RunRecordStore::start(&[TreeFile {
        path: WORKFLOW_PATH,
        bytes: WORKFLOW.as_bytes(),
        executable: false,
    }])
    .await
}

struct RunnerOutput {
    log: PathBuf,
    stderr: tempfile::NamedTempFile,
}

impl RunnerOutput {
    fn new() -> Self {
        Self {
            log: PathBuf::new(),
            stderr: tempfile::NamedTempFile::new().unwrap(),
        }
    }

    fn capture(&mut self, command: &mut Command) {
        let mut args = command.get_args();
        let config = args
            .find(|arg| *arg == "--config")
            .and_then(|_| args.next())
            .expect("assignment runner has an explicit configuration");
        self.log = log_directory(&read_json(config.as_ref())).join("runner.log");
        command.stderr(self.stderr.reopen().unwrap());
    }
}

fn log_directory(config: &Value) -> PathBuf {
    Path::new(config["runnerStatePath"].as_str().unwrap())
        .parent()
        .unwrap()
        .join("logs")
}

fn version() -> Value {
    let output = run(&["version", "--json"]);
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    document["version"].clone()
}

fn record_named<'a>(records: &'a [Value], name: &str) -> &'a Value {
    records
        .iter()
        .find(|record| record["event.name"] == name)
        .unwrap_or_else(|| {
            let names = records
                .iter()
                .filter_map(|record| record["event.name"].as_str())
                .collect::<std::collections::BTreeSet<_>>();
            panic!("missing {name} among {names:?}");
        })
}

fn records_in(bytes: &[u8]) -> Vec<Value> {
    let records = complete_records(bytes).collect::<Vec<_>>();
    assert!(!records.is_empty(), "expected telemetry records");
    assert!(bytes.ends_with(b"\n"), "incomplete telemetry line");
    assert_eq!(
        records.len(),
        bytes.iter().filter(|byte| **byte == b'\n').count(),
        "every telemetry line should be JSON"
    );
    for record in &records {
        let time = record["time"].as_str().unwrap();
        let (whole_seconds, fraction) = time.split_once('.').unwrap();
        assert_eq!(whole_seconds.len(), 19, "{record}");
        assert_eq!(whole_seconds.as_bytes()[10], b'T', "{record}");
        assert_eq!(fraction.len(), 4, "{record}");
        assert!(time.ends_with('Z'), "{record}");
        assert!(OffsetDateTime::parse(time, &Rfc3339).is_ok(), "{record}");
    }
    records
}

fn hex_bytes(value: &Value, size: usize) -> Vec<u8> {
    let hex = value.as_str().unwrap();
    assert_eq!(hex.len(), size * 2, "{hex}");
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect::<Vec<_>>();
    assert!(bytes.iter().any(|byte| *byte != 0), "{hex}");
    bytes
}

fn assert_main_records(records: &[Value], expected_version: &Value, boot_id: &Value) {
    for record in records
        .iter()
        .filter(|record| record["um.main"] == true || record.get("trace_id").is_some())
    {
        assert_eq!(record["um.main"], true, "{record}");
        assert_eq!(record["um.event.schema_version"], 1, "{record}");
        assert_eq!(record["service.name"], "um-runner", "{record}");
        assert_eq!(&record["service.version"], expected_version, "{record}");
        assert_eq!(&record["service.instance.id"], boot_id, "{record}");
        hex_bytes(&record["trace_id"], 16);
        hex_bytes(&record["span_id"], 8);
    }
}

fn includes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn assert_export<'a>(request: &'a [u8], path: &str) -> &'a [u8] {
    let (head, body) = split_request(request).unwrap();
    let head = std::str::from_utf8(head).unwrap();
    assert_eq!(
        head.lines().next().unwrap(),
        format!("POST {path} HTTP/1.1")
    );
    assert_eq!(
        request_header(head, "content-type"),
        Some("application/x-protobuf")
    );
    assert_eq!(request_header(head, "authorization"), Some(SECRET_HEADER));
    body
}

fn configure_trace_export(command: &mut Command, endpoint: &str) {
    command
        .env_remove(SDK_DISABLED)
        .env(TRACES_ENDPOINT, endpoint)
        .env(TRACES_HEADERS, format!("authorization={SECRET_HEADER}"));
}

async fn assert_exported_spans(collector: &mut Collector, path: &str, records: &[&Value]) {
    let boot_id = records[0]["service.instance.id"].as_str().unwrap();
    let mut remaining = records
        .iter()
        .map(|record| {
            let name = record["event.name"].as_str().unwrap();
            let trace_id = hex_bytes(&record["trace_id"], 16);
            let span_id = hex_bytes(&record["span_id"], 8);
            // Field 5 of the OTLP Span is its name, a length-delimited string.
            let mut name_field = vec![0x2a, u8::try_from(name.len()).unwrap()];
            name_field.extend_from_slice(name.as_bytes());
            (name_field, trace_id, span_id)
        })
        .collect::<Vec<_>>();
    host_scaled_watchdog(format!("OTLP spans for {records:?}"), WATCHDOG, async {
        while !remaining.is_empty() {
            let request = collector.next_request().await;
            let body = assert_export(&request, path);
            assert!(includes(body, b"um-runner"));
            assert!(includes(body, boot_id.as_bytes()));
            remaining.retain(|(name, trace_id, span_id)| {
                !(includes(body, name) && includes(body, trace_id) && includes(body, span_id))
            });
        }
    })
    .await;
}

async fn wait_for_log_records(log: &Path, names: &'static [&str]) -> Vec<Value> {
    let log = log.to_owned();
    tokio::task::spawn_blocking(move || {
        poll_until(
            &format!("log records for {names:?}"),
            || {
                complete_records(&fs::read(&log).unwrap_or_default())
                    .filter(|record| {
                        record["event.name"]
                            .as_str()
                            .is_some_and(|n| names.contains(&n))
                    })
                    .collect::<Vec<_>>()
            },
            |records| {
                names
                    .iter()
                    .all(|name| records.iter().any(|r| r["event.name"] == *name))
            },
        )
    })
    .await
    .unwrap()
}

async fn finish_tree(session: &mut AssignmentSession, offer: &Value) {
    session.finish_tree(offer, "succeeded").await;
    session.expect(offer, "workspace_retention_report").await;
}

#[tokio::test]
async fn exports_tree_span_ids_and_writes_the_same_main_records_to_both_sinks() {
    let mut collector = Collector::start(Some(http_response("200 OK", None, b""))).await;
    let records = workflow_records().await;
    let source = AssignmentFixture::with_workflow(WORKFLOW);
    let offer = records.offer(WORKFLOW_PATH, &source);
    let endpoint = format!("{}/explicit-traces", collector.origin);
    let mut output = RunnerOutput::new();
    let mut session = source
        .connect_answering_and_configuring(records.routes(), |command| {
            output.capture(command);
            configure_trace_export(command, &endpoint);
        })
        .await;

    session.start(&offer).await;
    finish_tree(&mut session, &offer).await;
    let records = wait_for_log_records(&output.log, &[RUNNER_RUN, RUNNER_CHECKOUT]).await;
    let spans = [
        record_named(&records, RUNNER_RUN),
        record_named(&records, RUNNER_CHECKOUT),
    ];
    assert_exported_spans(&mut collector, "/explicit-traces", &spans).await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    let log = fs::read(&output.log).unwrap();
    let log_records = records_in(&log);
    let stderr = fs::read(output.stderr.path()).unwrap();
    let stderr_records = records_in(&stderr);
    let run = record_named(&log_records, RUNNER_RUN);
    let checkout = record_named(&log_records, RUNNER_CHECKOUT);
    let boot_id = &run["service.instance.id"];
    let boot = boot_id.as_str().unwrap();
    assert!(boot.starts_with("rbt_"), "{boot}");
    let binary_version = version();
    assert_main_records(&log_records, &binary_version, boot_id);
    assert_main_records(&stderr_records, &binary_version, boot_id);
    assert_eq!(run["um.main"], true);
    assert_eq!(checkout["um.main"], true);
    assert_eq!(checkout["trace_id"], run["trace_id"]);
    assert_eq!(checkout["parent_span_id"], run["span_id"]);
    let stderr_lines = std::str::from_utf8(&stderr)
        .unwrap()
        .lines()
        .collect::<std::collections::BTreeSet<_>>();
    for line in std::str::from_utf8(&log).unwrap().lines() {
        assert!(
            stderr_lines.contains(line),
            "stderr is missing the exact log record {line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settled_tree_steps_are_recorded_once_as_children_of_the_run() {
    let workflows = RunRecordStore::start(&[
        TreeFile {
            path: WORKFLOW_PATH,
            bytes: br#"schemaVersion: 1
name: treeTelemetry
environmentPassthrough: [TREE_TELEMETRY_GATE]
outcomes: [succeeded, failed]
steps:
  build:
    kind: workflow
    workflow: child.yaml
    on: {succeeded: exit.succeeded, failed: exit.failed}
"#,
            executable: false,
        },
        TreeFile {
            path: "child.yaml",
            bytes: br#"schemaVersion: 1
environmentPassthrough: [TREE_TELEMETRY_GATE]
steps:
  prepare:
    kind: cmd
    command: {argv: [sh, -ec, 'printf prepared']}
  work:
    kind: cmd
    dependsOn: [prepare]
    command: {argv: [sh, -ec, 'read -r release < "$TREE_TELEMETRY_GATE"']}
finalizers:
  cleanup:
    kind: cmd
    when: [succeeded]
    command: {argv: [sh, -ec, 'printf cleanup']}
"#,
            executable: false,
        },
    ])
    .await;
    let work = tempfile::tempdir().unwrap();
    let gate = work.path().join("gate");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let offer = workflows.offer_without_source(WORKFLOW_PATH);
    let mut session = AssignmentSession::connect(
        None,
        None,
        workflows.routes(),
        &[("TREE_TELEMETRY_GATE", gate.as_os_str())],
    )
    .await;

    session.start(&offer).await;
    session
        .until("the first child step to succeed", |frame| {
            frame["type"] == "tree_progress"
                && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                && frame["payload"]["steps"].as_array().is_some_and(|steps| {
                    steps
                        .iter()
                        .any(|step| step["step"] == "prepare" && step["state"] == "succeeded")
                })
        })
        .await;
    tokio::task::block_in_place(|| release_step_gate(&gate));
    session.finish_tree(&offer, "succeeded").await;
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    let log = fs::read(session.log_path()).unwrap();
    let records = complete_records(&log).collect::<Vec<_>>();
    let run = record_named(&records, RUNNER_RUN);
    let trace_id = run["trace_id"].as_str().unwrap();
    let span_id = run["span_id"].as_str().unwrap();
    let mut steps = BTreeMap::new();
    for record in records
        .iter()
        .filter(|record| record["event.name"] == RUNNER_TREE_STEP)
    {
        assert_eq!(record["trace_id"], trace_id, "{record}");
        assert_eq!(record["parent_span_id"], span_id, "{record}");
        for (attribute, field) in [
            ("um.run.id", "runId"),
            ("um.assignment.id", "assignmentId"),
            ("um.attempt.id", "attemptId"),
        ] {
            assert_eq!(record[attribute], offer["payload"][field], "{record}");
        }
        assert!(record["duration_ms"].is_u64(), "{record}");

        let path = record
            .get("um.tree.run_path")
            .map(|path| path.as_str().unwrap());
        let key = (
            path,
            record["um.tree.run_attempt"].as_u64().unwrap(),
            record["um.step.role"].as_str().unwrap(),
            record["um.step.id"].as_str().unwrap(),
        );
        let depth = record["um.tree.run_depth"].as_u64().unwrap();
        let outcome = record["um.outcome"].as_str().unwrap();
        assert!(
            steps.insert(key, (depth, outcome)).is_none(),
            "duplicate step record: {record}"
        );
    }
    assert_eq!(
        steps,
        BTreeMap::from([
            ((None, 1, "ordinary", "build"), (0, "success")),
            ((Some("build.1"), 1, "ordinary", "prepare"), (1, "success")),
            ((Some("build.1"), 1, "ordinary", "work"), (1, "success")),
            ((Some("build.1"), 1, "finalizer", "cleanup"), (1, "success")),
        ])
    );

    for frame in session
        .observed
        .iter()
        .filter(|frame| frame["type"] == "tree_progress")
    {
        for step in frame["payload"]["steps"].as_array().unwrap() {
            let outcome = match step["state"].as_str().unwrap() {
                "succeeded" => "success",
                "failed" => "failure",
                "cancelled" => "cancelled",
                _ => continue,
            };
            let levels = step["run"].as_array().unwrap();
            let path = levels
                .iter()
                .map(|level| {
                    let step = level["step"].as_str().unwrap();
                    let ordinal = level["ordinal"].as_u64().unwrap();
                    match level["item"].as_u64() {
                        Some(item) => format!("{step}[{item}].{ordinal}"),
                        None => format!("{step}.{ordinal}"),
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let key = (
                (!path.is_empty()).then_some(path.as_str()),
                step["runAttempt"].as_u64().unwrap(),
                "ordinary",
                step["step"].as_str().unwrap(),
            );
            assert_eq!(
                steps.get(&key),
                Some(&(levels.len() as u64, outcome)),
                "{step}"
            );
        }
    }
}

#[tokio::test]
async fn a_boot_records_its_start_once_and_numbers_its_runs() {
    let workflows = workflow_records().await;
    let mut session = AssignmentSession::connect(None, None, workflows.routes(), &[]).await;
    let first = workflows.offer_without_source(WORKFLOW_PATH);
    let second = workflows.numbered_offer_without_source(WORKFLOW_PATH, 20);
    let third = workflows.numbered_offer_without_source(WORKFLOW_PATH, 30);

    session.start(&first).await;
    session.finish_tree(&first, "succeeded").await;
    session.wait_for_idle().await;
    let first_hello = session.hello.clone();

    session.reconnect().await;
    assert_eq!(session.hello["bootId"], first_hello["bootId"]);
    assert_eq!(session.hello["runnerId"], first_hello["runnerId"]);
    session.start_numbered(&second, 21).await;
    session.finish_tree(&second, "succeeded").await;
    session.wait_for_idle().await;

    session.restart().await;
    let second_hello = session.hello.clone();
    assert_ne!(second_hello["bootId"], first_hello["bootId"]);
    assert_eq!(second_hello["runnerId"], first_hello["runnerId"]);
    session.start_numbered(&third, 31).await;
    session.finish_tree(&third, "succeeded").await;
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    let log = fs::read(session.log_path()).unwrap();
    let records = complete_records(&log).collect::<Vec<_>>();
    let starts = records
        .iter()
        .enumerate()
        .filter(|(_, record)| record["event.name"] == RUNNER_STARTED)
        .collect::<Vec<_>>();
    assert_eq!(starts.len(), 2, "{starts:?}");
    for ((index, start), hello) in starts.into_iter().zip([&first_hello, &second_hello]) {
        assert_eq!(start["um.runner.id"], hello["runnerId"], "{start}");
        assert_eq!(start["um.runner.boot_id"], hello["bootId"], "{start}");
        let first_connection = records
            .iter()
            .position(|record| {
                record["event.name"] == GATEWAY_CONNECTION
                    && record["um.runner.boot_id"] == hello["bootId"]
            })
            .unwrap();
        assert!(index < first_connection, "{start}");
    }

    #[cfg(target_os = "linux")]
    let mut uptimes = Vec::new();
    for (offer, ordinal) in [(&first, 1), (&second, 2), (&third, 1)] {
        let id = &offer["payload"]["assignmentId"];
        let run_records = records
            .iter()
            .filter(|record| {
                record["um.assignment.id"] == *id
                    && matches!(
                        record["event.name"].as_str(),
                        Some(RUNNER_RUN | RUNNER_TREE_STEP)
                    )
            })
            .collect::<Vec<_>>();
        for name in [RUNNER_RUN, RUNNER_TREE_STEP] {
            assert!(
                run_records
                    .iter()
                    .any(|record| record["event.name"] == name),
                "{id} missing {name}"
            );
        }
        for record in &run_records {
            assert_eq!(record["um.runner.assignment_ordinal"], ordinal, "{record}");
        }
        #[cfg(target_os = "linux")]
        uptimes.push(
            run_records
                .iter()
                .map(|record| {
                    record["um.host.uptime_ms"]
                        .as_u64()
                        .unwrap_or_else(|| panic!("{record}"))
                })
                .collect::<Vec<_>>(),
        );
    }
    #[cfg(target_os = "linux")]
    assert!(
        uptimes[0].iter().max().unwrap() <= uptimes[1].iter().min().unwrap(),
        "{uptimes:?}"
    );
}

#[tokio::test]
async fn exports_the_step_execution_span_from_single_workflow_execution() {
    let mut collector = Collector::start(Some(http_response("200 OK", None, b""))).await;
    let endpoint = format!("{}/step-traces", collector.origin);
    let source = AssignmentFixture::new(false, Source::Available);
    let mut output = RunnerOutput::new();
    let mut session = source
        .connect_configuring_runner(|command| {
            output.capture(command);
            configure_trace_export(command, &endpoint);
        })
        .await;

    session.start(&source.offer).await;
    session.finish(&source.offer, "succeeded").await;
    session.wait_for_idle().await;
    let records = wait_for_log_records(&output.log, &[RUNNER_STEP]).await;
    assert_exported_spans(
        &mut collector,
        "/step-traces",
        &[record_named(&records, RUNNER_STEP)],
    )
    .await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    let log = fs::read(output.log).unwrap();
    let records = records_in(&log);
    let step = record_named(&records, RUNNER_STEP);
    assert_eq!(step["um.main"], true);
    let stderr = fs::read(output.stderr.path()).unwrap();
    assert_eq!(record_named(&records_in(&stderr), RUNNER_STEP), step);
}

async fn assert_step_execution_records(session: &mut AssignmentSession, expected: &[(&str, &str)]) {
    session.wait_for_idle().await;
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    let records = records_in(&fs::read(session.log_path()).unwrap());
    let steps = records
        .iter()
        .filter(|record| record["event.name"] == RUNNER_STEP)
        .map(|record| {
            (
                record["um.step.id"].as_str().unwrap(),
                record["um.outcome"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(steps, expected, "{records:?}");
}

#[tokio::test]
async fn reports_one_failed_step_record_and_no_records_for_blocked_or_skipped_steps() {
    let mut source = AssignmentFixture::with_workflow(
        r#"schemaVersion: 1
steps:
  analyze:
    kind: cmd
    failurePolicy: advisory
    command: {argv: ["false"]}
    outputs:
      report: {kind: text, from: path, path: report.txt}
  blocked:
    kind: cmd
    failurePolicy: advisory
    inputs:
      report: {ref: outputs.analyze.report}
    command: {argv: ["true"]}
  skipped:
    kind: cmd
    condition:
      disposition: {node: analyze, is: succeeded}
    command: {argv: ["true"]}
"#,
    );
    source.set_capacity(18, 15, 87_556_096, 3);
    source.set_small_condition_capacity();
    let mut session = source.connect(None).await;
    session.start(&source.offer).await;
    session.finish(&source.offer, "succeeded").await;

    for (step, state) in [
        ("analyze", "failed"),
        ("blocked", "blocked"),
        ("skipped", "skipped"),
    ] {
        assert!(
            execution_transitions(&session.observed).any(|payload| {
                let event = &payload["workflowEvent"];
                event["stepId"] == step && event["to"] == state
            }),
            "missing {step} transition to {state}: {:?}",
            session.observed
        );
    }
    assert_step_execution_records(&mut session, &[("analyze", "failure")]).await;
}

#[tokio::test]
async fn reports_one_cancelled_step_record() {
    let source = AssignmentFixture::new(true, Source::Available);
    let mut session = source.connect(None).await;
    session.start(&source.offer).await;
    source.step_pid();
    session.cancel_gracefully(&source.offer, 4).await;
    session.finish(&source.offer, "cancelled").await;

    assert_step_execution_records(&mut session, &[("check", "cancelled")]).await;
}

#[tokio::test]
async fn appends_the_trace_route_to_the_generic_collector_endpoint() {
    let mut collector = Collector::start(Some(http_response("200 OK", None, b""))).await;
    let records = workflow_records().await;
    let mut session =
        AssignmentSession::connect_configuring_runner(None, None, records.routes(), |command| {
            command
                .env_remove(SDK_DISABLED)
                .env(TRACES_ENDPOINT, "   ")
                .env(
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    format!("{}/generic", collector.origin),
                )
                .env(TRACES_HEADERS, format!("authorization={SECRET_HEADER}"));
        })
        .await;
    let offer = records.offer_without_source(WORKFLOW_PATH);
    session.start(&offer).await;
    finish_tree(&mut session, &offer).await;
    assert_export(&collector.next_request().await, "/generic/v1/traces");
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());
}

fn export_diagnostics(records: &[Value]) -> impl Iterator<Item = &Value> {
    records
        .iter()
        .filter(|record| record["diagnostic.name"] == "runner.telemetry_export")
}

#[test]
fn invalid_otlp_configuration_reports_one_classification_without_exporting() {
    const ENDPOINT_PATH: &str = "/test-invalid-otlp-endpoint-sentinel";
    let headers = format!("authorization={SECRET_HEADER}");
    let invalid_headers = format!("{headers}%zz");
    let cases = [
        (
            "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
            "grpc",
            "protocol_unsupported",
        ),
        (TRACES_TIMEOUT, "0", "timeout_invalid"),
        (TRACES_TIMEOUT, "30001", "timeout_invalid"),
        (TRACES_HEADERS, invalid_headers.as_str(), "headers_invalid"),
    ];
    for (variable, value, classification) in cases {
        let collector = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        collector.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}{ENDPOINT_PATH}", collector.local_addr().unwrap());
        let runner = LocalRunner::new();
        let mut command = runner.command();
        command
            .env_remove(SDK_DISABLED)
            .env(TRACES_ENDPOINT, &endpoint)
            .env(TRACES_HEADERS, &headers)
            .env(variable, value);
        let serve = runner.connect(command);
        let (status, stderr) = serve.terminate();
        assert!(status.success(), "{stderr}");
        let log = fs::read_to_string(runner.active_log()).unwrap();
        for (sink, output) in [("stderr", &stderr), ("runner.log", &log)] {
            assert!(
                !output.contains(ENDPOINT_PATH),
                "OTLP endpoint leaked to {sink} for {variable}={value}"
            );
            assert!(
                !output.contains(SECRET_HEADER),
                "OTLP header leaked to {sink} for {variable}={value}"
            );
            let records = records_in(output.as_bytes());
            let diagnostics = export_diagnostics(&records).collect::<Vec<_>>();
            assert_eq!(diagnostics.len(), 1, "diagnostics in {sink}: {output}");
            assert_eq!(diagnostics[0]["diagnostic.classification"], classification);
        }
        assert_eq!(
            collector.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn collector_failure_is_reported_once_without_leaking_request_or_response_data() {
    let mut collector = Collector::start(Some(http_response(
        "503 Service Unavailable",
        Some("text/plain"),
        SECRET_BODY.as_bytes(),
    )))
    .await;
    let endpoint = format!("{}/test-collector-endpoint-sentinel", collector.origin);
    let records = workflow_records().await;
    let mut output = RunnerOutput::new();
    let mut session =
        AssignmentSession::connect_configuring_runner(None, None, records.routes(), |command| {
            output.capture(command);
            configure_trace_export(command, &endpoint);
        })
        .await;

    for number in [100, 200, 300] {
        let offer = records.numbered_offer_without_source(WORKFLOW_PATH, number);
        session.start_numbered(&offer, number + 1).await;
        finish_tree(&mut session, &offer).await;
        assert_export(
            &collector.next_request().await,
            "/test-collector-endpoint-sentinel",
        );
    }
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());

    for bytes in [
        fs::read(output.log).unwrap(),
        fs::read(output.stderr.path()).unwrap(),
    ] {
        let records = records_in(&bytes);
        let failures = export_diagnostics(&records)
            .filter(|record| record["diagnostic.classification"] == "request_failed")
            .collect::<Vec<_>>();
        assert_eq!(failures.len(), 1, "{failures:?}");
        for secret in [
            &endpoint,
            "test-collector-endpoint-sentinel",
            SECRET_HEADER,
            SECRET_BODY,
        ] {
            assert!(
                !includes(&bytes, secret.as_bytes()),
                "telemetry exposed {secret}"
            );
        }
    }
}

#[tokio::test]
async fn a_stalled_collector_does_not_block_work_or_sigterm() {
    let mut collector = Collector::start(None).await;
    let records = workflow_records().await;
    let mut session =
        AssignmentSession::connect_configuring_runner(None, None, records.routes(), |command| {
            configure_trace_export(command, &format!("{}/stall", collector.origin));
            command.env(TRACES_TIMEOUT, "30000");
        })
        .await;

    let first = records.offer_without_source(WORKFLOW_PATH);
    session.start(&first).await;
    assert_export(&collector.next_request().await, "/stall");
    finish_tree(&mut session, &first).await;

    // The collector is already holding a request open as this second assignment starts.
    let second = records.numbered_offer_without_source(WORKFLOW_PATH, 100);
    session.start_numbered(&second, 101).await;
    finish_tree(&mut session, &second).await;
    session.wait_for_idle().await;
    session.signal_stop();
    let exit = host_scaled_watchdog(
        "runner exit while the OTLP export request is unanswered",
        Duration::from_secs(5),
        session.wait_for_exit(),
    )
    .await;
    assert!(exit.success(), "{exit}");
    assert_eq!(
        collector.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    let records = records_in(&fs::read(session.log_path()).unwrap());
    assert!(
        !export_diagnostics(&records).any(|r| r["diagnostic.classification"] == "request_failed"),
        "the initial export must still be pending through shutdown"
    );
}

#[tokio::test]
async fn a_saturated_export_queue_does_not_block_work_or_sigterm() {
    const QUEUE_CAPACITY: usize = 128;
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

    let mut collector = Collector::start(None).await;
    let records = workflow_records().await;
    let mut output = RunnerOutput::new();
    let started = monotonic_now();
    let mut session =
        AssignmentSession::connect_configuring_runner(None, None, records.routes(), |command| {
            output.capture(command);
            configure_trace_export(command, &format!("{}/stall", collector.origin));
            command.env(TRACES_TIMEOUT, REQUEST_TIMEOUT.as_millis().to_string());
        })
        .await;

    let first = records.offer_without_source(WORKFLOW_PATH);
    session.start(&first).await;
    assert_export(&collector.next_request().await, "/stall");
    finish_tree(&mut session, &first).await;
    session.wait_for_idle().await;

    // Each acknowledged release of the settled assignment ends a protocol span.
    let mut release_ids = Vec::new();
    for number in 100..236 {
        let release = effect(
            &first,
            "assignment_release",
            number,
            json!({"reason": "stale_or_invalid_acceptance"}),
        );
        let id = &release["payload"]["effectId"];
        session.socket.send_frame(&release).await;
        session
            .until("the release effect receipt", |frame| {
                frame["type"] == "effect_acknowledged" && frame["payload"]["effectId"] == *id
            })
            .await;
        release_ids.push(id.clone());
    }

    let pressure_log = output.log.clone();
    tokio::task::spawn_blocking(move || {
        poll_until(
            "release spans and the saturated export diagnostic",
            || {
                let bytes = fs::read(&pressure_log).unwrap_or_default();
                let records = complete_records(&bytes).collect::<Vec<_>>();
                let spans = records
                    .iter()
                    .filter(|record| {
                        record["event.name"] == "runner.effect_acknowledgement"
                            && record["span_id"].is_string()
                            && release_ids.contains(&record["um.effect.id"])
                    })
                    .count();
                let saturated = export_diagnostics(&records)
                    .any(|record| record["diagnostic.classification"] == "queue_saturated");
                (spans, saturated)
            },
            |(spans, saturated)| *spans > QUEUE_CAPACITY && *saturated,
        );
    })
    .await
    .unwrap();

    let after_saturation = records.numbered_offer_without_source(WORKFLOW_PATH, 300);
    session.start_numbered(&after_saturation, 301).await;
    finish_tree(&mut session, &after_saturation).await;
    session.wait_for_idle().await;

    session.signal_stop();
    let status = host_scaled_watchdog(
        "runner exit with a saturated span queue",
        Duration::from_secs(5),
        session.wait_for_exit(),
    )
    .await;
    assert!(status.success(), "{status}");
    assert!(
        monotonic_now().duration_since(started) < REQUEST_TIMEOUT,
        "the runner must stop while the first unanswered request is still pending"
    );
    assert_eq!(
        collector.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    for path in [&output.log, output.stderr.path()] {
        let records = records_in(&fs::read(path).unwrap());
        let saturated = export_diagnostics(&records)
            .filter(|record| record["diagnostic.classification"] == "queue_saturated")
            .collect::<Vec<_>>();
        assert_eq!(saturated.len(), 1, "{path:?}: {saturated:?}");
    }
}

struct LocalRunner {
    gateway: ConnectionWitness,
    config: ServeStatusFixture,
    logs: PathBuf,
}

impl LocalRunner {
    fn new() -> Self {
        let gateway = ConnectionWitness::new();
        let config = ServeStatusFixture::new(&gateway.url);
        let logs = config.state_directory().join("logs");
        Self {
            gateway,
            config,
            logs,
        }
    }

    fn command(&self) -> Command {
        serve_command(&["--config", &self.config.config])
    }

    fn connect(&self, command: Command) -> ServeProcess {
        let mut serve = ServeProcess::start(command, StandardInput::Null);
        let request = self.gateway.next_connection(&mut serve);
        assert!(
            request.is_some(),
            "runner did not connect: {}",
            serve.exited().unwrap()
        );
        serve
    }

    fn active_log(&self) -> PathBuf {
        self.logs.join("runner.log")
    }

    fn rotated_log(&self, number: u8) -> PathBuf {
        self.logs.join(format!("runner.log.{number}"))
    }

    fn serve_through_a_logged_connection(&self) -> String {
        let mut serve = self.connect(self.command());
        wait_for_logged_record(&self.active_log(), &mut serve, GATEWAY_CONNECTION);
        let (status, stderr) = serve.terminate();
        assert!(status.success(), "{stderr}");
        stderr
    }

    fn assert_open_failure(&self) {
        let serve = self.connect(self.command());
        let config = read_json(Path::new(&self.config.config));
        let socket = Path::new(config["controlSocketPath"].as_str().unwrap());
        let status = poll_until(
            "live runner status",
            || runner_status(socket),
            Result::is_ok,
        )
        .unwrap();
        assert_eq!(status["outcome"], "ok");
        assert!(status["status"].get("logPath").is_none(), "{status}");
        let show = run(&["runner", "show", "--config", &self.config.config]);
        assert!(show.status.success(), "{show:?}");
        let stdout = String::from_utf8(show.stdout).unwrap();
        assert!(
            !stdout.lines().any(|line| line.starts_with("log:")),
            "{stdout}"
        );

        let (status, stderr) = serve.terminate();
        assert!(status.success(), "{stderr}");
        assert_log_diagnostic(&stderr, "open_failed");
    }
}

fn assert_log_diagnostic(stderr: &str, classification: &str) {
    let records = records_in(stderr.as_bytes());
    let diagnostics = records
        .iter()
        .filter(|record| record["event.name"] == LOG_DIAGNOSTIC)
        .collect::<Vec<_>>();
    assert_eq!(diagnostics.len(), 1, "{stderr}");
    assert_eq!(diagnostics[0]["diagnostic.classification"], classification);
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

#[test]
fn refuses_linked_or_non_directory_log_paths_without_interrupting_serve() {
    let runner = LocalRunner::new();
    let target = tempfile::tempdir().unwrap();
    set_mode(target.path(), 0o755);
    symlink(target.path(), &runner.logs).unwrap();
    runner.assert_open_failure();
    assert_eq!(mode(target.path()), 0o755);
    assert_eq!(fs::read_dir(target.path()).unwrap().count(), 0);

    fs::remove_file(&runner.logs).unwrap();
    fs::write(&runner.logs, b"existing file").unwrap();
    runner.assert_open_failure();
    assert_eq!(fs::read(&runner.logs).unwrap(), b"existing file");

    fs::remove_file(&runner.logs).unwrap();
    fs::create_dir(&runner.logs).unwrap();
    let target = target.path().join("entry");
    fs::write(&target, b"existing log target").unwrap();
    set_mode(&target, 0o644);
    symlink(&target, runner.active_log()).unwrap();
    runner.assert_open_failure();
    assert_eq!(fs::read(&target).unwrap(), b"existing log target");
    assert_eq!(mode(&target), 0o644);
}

#[test]
fn makes_the_log_private_and_finishes_the_previous_partial_line() {
    let runner = LocalRunner::new();
    let log = runner.active_log();
    let partial = b"unfinished line";
    fs::create_dir(&runner.logs).unwrap();
    fs::write(&log, partial).unwrap();
    set_mode(&runner.logs, 0o755);
    set_mode(&log, 0o644);

    runner.serve_through_a_logged_connection();

    assert_eq!(mode(&runner.logs), 0o700);
    assert_eq!(mode(&log), 0o600);
    let bytes = fs::read(log).unwrap();
    let mut lines = bytes.splitn(2, |byte| *byte == b'\n');
    assert_eq!(lines.next(), Some(partial.as_slice()));
    records_in(lines.next().unwrap());
}

fn seed_full_log(path: &Path) -> Vec<u8> {
    let mut bytes = vec![b'x'; LOG_LIMIT];
    bytes[LOG_LIMIT - 1] = b'\n';
    fs::write(path, &bytes).unwrap();
    bytes
}

#[test]
fn rotates_a_full_log_byte_for_byte_and_keeps_seven_rotated_files() {
    let runner = LocalRunner::new();
    fs::create_dir(&runner.logs).unwrap();
    let seed = seed_full_log(&runner.active_log());
    for number in 1..=7 {
        fs::write(runner.rotated_log(number), [number]).unwrap();
    }

    runner.serve_through_a_logged_connection();

    assert!(fs::read(runner.rotated_log(1)).unwrap() == seed);
    for number in 2..=7 {
        assert_eq!(fs::read(runner.rotated_log(number)).unwrap(), [number - 1]);
    }
    assert!(!runner.rotated_log(8).exists());
    assert_eq!(mode(&runner.active_log()), 0o600);
    let bytes = fs::read(runner.active_log()).unwrap();
    record_named(&records_in(&bytes), GATEWAY_CONNECTION);
}

#[test]
fn opening_the_log_removes_only_numbered_files_past_the_age_or_count_limit() {
    let runner = LocalRunner::new();
    fs::create_dir(&runner.logs).unwrap();
    let kept_names = [
        "runner.log.",
        "runner.log.1a",
        "runner.log.old",
        "runner.log.-1",
        "runner.log.1.gz",
        "other.log.1",
    ];
    for path in kept_names
        .iter()
        .map(|name| runner.logs.join(name))
        .chain([runner.rotated_log(1), runner.rotated_log(2)])
    {
        fs::write(&path, b"seed").unwrap();
        let age = if path == runner.rotated_log(1) {
            29
        } else {
            31
        };
        backdate(&path, age);
    }
    for number in [8, 12] {
        fs::write(runner.rotated_log(number), b"above maximum").unwrap();
    }

    runner.serve_through_a_logged_connection();

    for number in [2, 8, 12] {
        assert!(!runner.rotated_log(number).exists());
    }
    assert_eq!(fs::read(runner.rotated_log(1)).unwrap(), b"seed");
    for name in kept_names {
        assert_eq!(fs::read(runner.logs.join(name)).unwrap(), b"seed");
    }
}

#[test]
fn reports_blocked_rotation_once_and_preserves_the_active_log() {
    let runner = LocalRunner::new();
    fs::create_dir(&runner.logs).unwrap();
    let seed = seed_full_log(&runner.active_log());
    for number in 1..=7 {
        let rotated = runner.rotated_log(number);
        fs::create_dir(&rotated).unwrap();
        fs::write(rotated.join("keep"), [number]).unwrap();
    }

    let stderr = runner.serve_through_a_logged_connection();

    assert_log_diagnostic(&stderr, "rotation_failed");
    let active = fs::read(runner.active_log()).unwrap();
    assert!(active.starts_with(&seed));
    record_named(&records_in(&active[seed.len()..]), GATEWAY_CONNECTION);
    for number in 1..=7 {
        assert_eq!(
            fs::read(runner.rotated_log(number).join("keep")).unwrap(),
            [number]
        );
    }
}

#[tokio::test]
#[expect(
    clippy::result_large_err,
    reason = "tungstenite's handshake callback exposes its response as the error type"
)]
async fn upgrade_traceparent_matches_its_connection_record_and_hello_matches_version() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let config = ServeStatusFixture::new(&endpoint);
    let log = config.state_directory().join("logs/runner.log");
    let mut serve = ServeProcess::start(
        serve_command(&["--config", &config.config]),
        StandardInput::Null,
    );
    let mut traceparent = None;
    let hello = host_scaled_watchdog("Runner websocket hello", WATCHDOG, async {
        let stream = accept_runner_connection(&listener).await;
        let mut socket = tokio_tungstenite::accept_hdr_async(
            stream,
            |request: &Request, mut response: Response| {
                traceparent = Some(
                    request.headers()["traceparent"]
                        .to_str()
                        .unwrap()
                        .to_owned(),
                );
                response.headers_mut().insert(
                    header::SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_static("um.runner.v1"),
                );
                Ok(response)
            },
        )
        .await
        .unwrap();
        let text = socket.next().await.unwrap().unwrap().into_text().unwrap();
        socket.send(Message::Close(None)).await.unwrap();
        decode_runner_frame(&text).unwrap()
    })
    .await;

    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["payload"]["runnerVersion"], version());
    #[cfg(target_os = "linux")]
    assert_eq!(hello["payload"]["isolatesSteps"], 1);
    let connection = wait_for_logged_record(&log, &mut serve, GATEWAY_CONNECTION);
    assert_eq!(connection["service.instance.id"], hello["bootId"]);
    let trace_id = connection["trace_id"].as_str().unwrap();
    let span_id = connection["span_id"].as_str().unwrap();
    assert_eq!(traceparent.unwrap(), format!("00-{trace_id}-{span_id}-01"));
    let (status, stderr) = serve.terminate();
    assert!(status.success(), "{stderr}");
}
