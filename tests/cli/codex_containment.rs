use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::stat::Mode;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use useful_test_support::watchdog::host_scaled_watchdog;

use crate::codex_harness::{
    APPROVAL, CodexContainment, CodexFrame, CodexInterrupt, CodexProtocol, CodexScript,
    CodexStandIn, TURN_ID, client_frames, lead_notification, lead_thread_id, terminal,
};
use crate::harness::{
    ContainmentDescendant, RecordedLaunch, activity_observations, assert_exit,
    only_recorded_launch, wait_for_containment_marker,
};
use crate::workflow_run::{
    RunBundle, process_is_live, response_codex_agent_source, result_codex_agent_source, result_json,
};
use crate::{monotonic_now, record_output};

const READY_BOUND: Duration = Duration::from_secs(15);
const CANCELLATION_GRACE: Duration = Duration::from_secs(10);
const CANCELLATION_BOUND: Duration = Duration::from_secs(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const WRITE_BOUND: Duration = Duration::from_secs(45);
const READY: &str = "ready-to-interrupt";
const RESPONSE: &str = "provisional Codex response";

struct Run {
    child: Child,
    started: Instant,
    arguments: Vec<OsString>,
    destination: PathBuf,
    control: tempfile::TempDir,
    stand_in: CodexStandIn,
    _bundle: RunBundle,
}

impl Run {
    fn start(mut protocol: CodexProtocol, descendant: Option<ContainmentDescendant>) -> Self {
        let control = tempfile::tempdir().unwrap();
        let result_step = protocol.stay_alive_after_eof;
        let bundle = RunBundle::new(if result_step {
            result_codex_agent_source()
        } else {
            response_codex_agent_source()
        });
        bundle.write_source("message.md", "prompt");
        bundle.write_source("system.md", "system");
        fs::create_dir(bundle.initial_cwd().join(".codex")).unwrap();
        if result_step {
            bundle.write_source(
                "result.schema.json",
                br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"integer"}"#,
            );
        }
        if protocol
            .turn
            .iter()
            .any(|frame| matches!(frame, CodexFrame::Hold))
        {
            nix::unistd::mkfifo(
                &control.path().join("release"),
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .unwrap();
        }
        protocol.containment = Some(CodexContainment {
            control: control.path().to_owned(),
            descendant,
        });
        let stand_in = CodexStandIn::new(&CodexScript {
            protocol: Some(protocol),
            ..CodexScript::response()
        });
        let destination = bundle.result("run");
        let mut command = stand_in.command(&bundle, &destination);
        let arguments = command.get_args().map(OsStr::to_owned).collect();
        command
            .stdin(Stdio::null())
            .stdout(File::create(control.path().join("useful.stdout")).unwrap())
            .stderr(File::create(control.path().join("useful.stderr")).unwrap());
        let started = monotonic_now();
        let child = command.spawn().unwrap();
        Self {
            child,
            started,
            arguments,
            destination,
            control,
            stand_in,
            _bundle: bundle,
        }
    }

    async fn ready(&self, marker: &str) {
        wait_for_containment_marker(self.control.path(), marker, READY_BOUND).await;
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the host-scaled watchdog bounds polling useful's activity file"
    )]
    async fn await_lifecycle(&self, milestone: &str) {
        let activity = self.control.path().join("useful.stderr");
        host_scaled_watchdog(format!("useful activity {milestone}"), READY_BOUND, async {
            loop {
                let bytes = fs::read(&activity).unwrap();
                let text = String::from_utf8_lossy(&bytes);
                if activity_observations(text.as_bytes(), "lifecycle").contains(&milestone) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    fn pid(&self, name: &str) -> Pid {
        recorded_pid(self.control.path(), name).unwrap()
    }

    fn launch(&self) -> RecordedLaunch {
        only_recorded_launch(self.stand_in.launches())
    }

    fn interrupt(&self) -> Instant {
        let child = Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap();
        let at = monotonic_now();
        kill_process(child, Signal::INT).unwrap();
        at
    }

    async fn release(&self) {
        host_scaled_watchdog("release the Codex stand-in", READY_BOUND, async {
            let mut release = tokio::net::unix::pipe::OpenOptions::new()
                .open_sender(self.control.path().join("release"))
                .unwrap();
            release.write_u8(1).await.unwrap();
        })
        .await;
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the host-scaled watchdog bounds polling useful's process exit"
    )]
    async fn wait(&mut self, bound: Duration) -> (Output, Value, Instant) {
        let status = host_scaled_watchdog("useful workflow run create exit", bound, async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let finished = monotonic_now();
        let output = Output {
            status,
            stdout: fs::read(self.control.path().join("useful.stdout")).unwrap(),
            stderr: fs::read(self.control.path().join("useful.stderr")).unwrap(),
        };
        record_output(
            self.arguments.iter().map(OsString::as_os_str),
            None,
            &output,
        );
        assert!(
            self.destination
                .join("attempts/000001/result/result.json")
                .is_file(),
            "exit: {}\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        (output, result_json(&self.destination), finished)
    }

    fn diagnostic_directory(&self) -> PathBuf {
        let [entry]: [_; 1] = fs::read_dir(
            self.destination
                .join("attempts/000001/diagnostics/codex-app-server-v1"),
        )
        .unwrap()
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
        entry.unwrap().path()
    }

    fn assert_rejection(&self, reason: &str) {
        let rejection: Value = serde_json::from_reader(
            File::open(self.diagnostic_directory().join("protocol-rejection.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(rejection["detail"]["reason"], reason, "{rejection}");
    }

    fn conversation_record(&self, pid: u32) -> (Value, Vec<Value>) {
        let session = self.diagnostic_directory().join("session");
        let summary: Value =
            serde_json::from_reader(File::open(session.join("conversations.json")).unwrap())
                .unwrap();
        let lead_id = lead_thread_id(pid);
        assert!(
            summary["conversations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|conversation| {
                    conversation["threadId"] == lead_id && conversation["lead"] == true
                }),
            "{summary}"
        );
        let stream = fs::read_to_string(session.join("stream.jsonl")).unwrap();
        let entries = stream
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (summary, entries)
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        for name in ["descendant", "leader"] {
            if let Some(pid) =
                recorded_pid(self.control.path(), name).filter(|&pid| process_is_live(pid))
            {
                let _ = kill_process(pid, Signal::KILL);
            }
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn recorded_pid(control: &Path, name: &str) -> Option<Pid> {
    fs::read_to_string(control.join(name))
        .ok()
        .and_then(|pid| Pid::from_raw(pid.parse().unwrap()))
}

fn running(frames: impl IntoIterator<Item = CodexFrame>) -> CodexProtocol {
    let mut protocol = CodexProtocol::default();
    protocol.turn.extend(frames);
    protocol
}

fn message(text: &str, asynchronous: bool) -> CodexFrame {
    let mut item =
        json!({"id": "final", "type": "agentMessage", "text": text, "phase": "final_answer"});
    if asynchronous {
        item["delivery"] = json!("async");
    }
    lead_notification("item/completed", json!({"item": item}))
}

fn approval(id: Value) -> CodexFrame {
    json!({
        "id": id,
        "method": APPROVAL,
        "params": {"threadId": crate::codex_harness::LEAD_THREAD, "turnId": TURN_ID, "itemId": "command"},
    })
    .into()
}

fn mark() -> CodexFrame {
    CodexFrame::Mark(READY.to_owned())
}

#[track_caller]
fn assert_failed(result: &Value, code: &str, export: &str) {
    let step = &result["steps"][0];
    assert_eq!(result["outcome"], "failed", "{result}");
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["code"], code, "{step}");
    assert_eq!(
        result["exports"][export],
        json!({"state": "unavailable", "reason": "source_failed"}),
        "{result}",
    );
}

#[track_caller]
fn assert_interrupted(output: &Output, result: &Value, export: &str) {
    assert_exit(output, 130);
    assert_failed(result, "interrupted", export);
}

#[track_caller]
fn assert_gone(pid: Pid) {
    assert!(
        !process_is_live(pid),
        "Codex process {pid:?} is still alive"
    );
}

fn interrupts(launch: &RecordedLaunch) -> Vec<Value> {
    client_frames(launch)
        .into_iter()
        .filter(|frame| frame["method"] == "turn/interrupt")
        .collect()
}

#[track_caller]
fn assert_interrupt(launch: &RecordedLaunch) {
    let [interrupt] = interrupts(launch).try_into().unwrap();
    assert_eq!(
        interrupt["params"],
        json!({"threadId": lead_thread_id(launch.process.pid), "turnId": TURN_ID}),
    );
}

#[tokio::test]
async fn sigint_before_start_closes_input_without_interrupting_a_turn() {
    for at_initialize in [true, false] {
        let mut protocol = CodexProtocol::default();
        let phase = if at_initialize {
            &mut protocol.initialize
        } else {
            &mut protocol.thread
        };
        *phase = vec![mark()];
        let mut run = Run::start(protocol, None);
        run.ready(READY).await;
        let leader = run.pid("leader");
        run.interrupt();
        let (output, result, _) = run.wait(CANCELLATION_BOUND).await;
        assert_interrupted(&output, &result, "response");
        let launch = run.launch();
        assert!(launch.directory.join("client-eof").exists());
        assert!(interrupts(&launch).is_empty());
        let method = if at_initialize {
            "initialize"
        } else {
            "thread/start"
        };
        assert_eq!(client_frames(&launch).last().unwrap()["method"], method);
        assert!(!activity_observations(&output.stderr, "lifecycle").contains(&"harness_started"));
        assert_gone(leader);
    }
}

#[tokio::test]
async fn sigint_during_a_turn_interrupts_it_and_discards_the_response() {
    let command = json!({"id": "command", "type": "commandExecution", "status": "inProgress"});
    for (frames, milestone) in [
        (vec![], "harness_started"),
        (vec![message(RESPONSE, false)], "message_completed"),
        (vec![message(RESPONSE, true)], "message_completed"),
        (
            vec![
                lead_notification("item/started", json!({"item": command})),
                approval(json!("pending-approval")),
            ],
            "harness_started",
        ),
    ] {
        let mut run = Run::start(
            running(
                frames
                    .into_iter()
                    .chain([mark(), CodexFrame::Interrupt(CodexInterrupt::Complete)]),
            ),
            None,
        );
        run.ready(READY).await;
        run.await_lifecycle(milestone).await;
        let leader = run.pid("leader");
        run.interrupt();
        let (output, result, _) = run.wait(CANCELLATION_BOUND).await;
        assert_interrupted(&output, &result, "response");
        let launch = run.launch();
        assert_interrupt(&launch);
        assert!(launch.directory.join("client-eof").exists());
        let (_, entries) = run.conversation_record(launch.process.pid);
        assert!(entries.iter().any(|entry| {
            entry["from"] == "client" && entry["frame"]["method"] == "turn/interrupt"
        }));
        assert_gone(leader);
    }
}

#[tokio::test]
async fn sigint_after_result_acceptance_discards_the_value_and_contains_the_leader() {
    let mut protocol = running([message(r#"{"result":"7"}"#, false), terminal("completed")]);
    protocol.stay_alive_after_eof = true;
    let mut run = Run::start(protocol, None);
    run.ready("leader").await;
    let leader = run.pid("leader");
    wait_for_containment_marker(&run.launch().directory, "client-eof", READY_BOUND).await;
    assert!(process_is_live(leader));
    run.interrupt();
    let (output, result, _) = run.wait(CANCELLATION_BOUND).await;
    assert_interrupted(&output, &result, "result");
    assert_gone(leader);
}

#[tokio::test]
async fn sigint_waits_out_grace_then_kills_the_leader_and_descendant() {
    let mut run = Run::start(
        running([mark(), CodexFrame::Interrupt(CodexInterrupt::Park)]),
        Some(ContainmentDescendant::Stubborn { holds_stdout: true }),
    );
    run.ready(READY).await;
    run.await_lifecycle("harness_started").await;
    let leader = run.pid("leader");
    let descendant = run.pid("descendant");
    assert!(process_is_live(leader));
    assert!(process_is_live(descendant));
    let interrupted = run.interrupt();
    let (output, result, finished) = run.wait(CANCELLATION_BOUND).await;
    assert!(finished.duration_since(interrupted) >= CANCELLATION_GRACE);
    assert_interrupted(&output, &result, "response");
    assert_interrupt(&run.launch());
    assert_gone(leader);
    assert_gone(descendant);
}

#[tokio::test]
async fn successful_step_contains_a_stubborn_descendant() {
    let mut run = Run::start(
        running([
            CodexFrame::Hold,
            message(RESPONSE, false),
            terminal("completed"),
            CodexFrame::Exit,
        ]),
        Some(ContainmentDescendant::Stubborn {
            holds_stdout: false,
        }),
    );
    run.ready("phase-reached").await;
    let descendant = run.pid("descendant");
    assert!(process_is_live(descendant));
    run.release().await;
    let (output, result, _) = run.wait(READY_BOUND).await;
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_exit(&output, 0);
    assert_eq!(result["steps"][0]["state"], "succeeded", "{result}");
    assert_eq!(
        result["exports"]["response"]["state"], "available",
        "{result}"
    );
    assert_gone(descendant);
}

#[tokio::test]
async fn malformed_output_after_a_candidate_rejects_the_protocol_and_discards_the_response() {
    const AFTER_REJECTION: &str = "notification-after-protocol-rejection";
    for (bytes, reason, exit) in [
        (&b"{malformed\n"[..], "frame_decode_failed", false),
        (&[0xff, b'\n'][..], "frame_decode_failed", false),
        (
            &b"{\"method\":\"turn/completed\""[..],
            "partial_frame_at_end_of_stream",
            true,
        ),
    ] {
        let mut output_bytes = bytes.to_vec();
        if !exit {
            let later = json!({"method": "error", "params": {"message": AFTER_REJECTION}});
            output_bytes.extend_from_slice(format!("{later}\n").as_bytes());
        }
        let mut protocol = running([message(RESPONSE, false), CodexFrame::Bytes(output_bytes)]);
        // The partial frame becomes detectable at EOF, so its sender exits.
        if exit {
            protocol.turn.push(CodexFrame::Exit);
        }
        let mut run = Run::start(protocol, None);
        let (output, result, _) = run.wait(READY_BOUND).await;
        assert_exit(&output, 1);
        assert_failed(&result, "harness_protocol_failed", "response");
        run.assert_rejection(reason);
        let launch = run.launch();
        let lead_id = lead_thread_id(launch.process.pid);
        let (summary, entries) = run.conversation_record(launch.process.pid);
        let expected_bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        assert_eq!(summary["stream"]["unreadableLines"], 1, "{reason}");
        let completed = entries
            .iter()
            .position(|entry| {
                let frame = &entry["frame"];
                entry["from"] == "server"
                    && frame["method"] == "item/completed"
                    && frame["params"]["threadId"] == lead_id
                    && frame["params"]["item"]["text"] == RESPONSE
            })
            .unwrap();
        assert_eq!(
            entries[completed + 1],
            json!({"from": "server", "unreadable": {
                "bytes": expected_bytes.len(), "text": String::from_utf8_lossy(expected_bytes)
            }}),
            "{reason}",
        );
        assert!(
            !entries
                .iter()
                .any(|entry| { entry["frame"]["params"]["message"] == AFTER_REJECTION })
        );
        if !exit {
            assert_interrupt(&launch);
            assert!(launch.directory.join("client-eof").exists());
        }
    }
}

#[tokio::test]
async fn codex_interruption_orders_a_completed_hook_before_terminal_quiescence() {
    let hook = |method, status| {
        lead_notification(
            method,
            json!({"run": {"id": "interrupt-hook", "eventName": "interrupt", "status": status}}),
        )
    };
    let mut run = Run::start(
        running([
            hook("hook/started", "running"),
            hook("hook/completed", "completed"),
            terminal("interrupted"),
        ]),
        None,
    );
    let (output, result, _) = run.wait(READY_BOUND).await;
    assert_exit(&output, 1);
    assert_failed(&result, "harness_failed", "response");
    assert_eq!(
        result["steps"][0]["diagnostic"]["harnessFailure"], "model_aborted",
        "{result}"
    );
    let activity = std::str::from_utf8(&output.stderr).unwrap();
    let position = |event: &str| {
        activity
            .find(event)
            .unwrap_or_else(|| panic!("missing {event}: {activity}"))
    };
    let started = position("started · hook:interrupt ·");
    let completed = position("completed · hook:interrupt ·");
    let terminal = position("turn_completed");
    let quiescent = position("harness_quiescent");
    assert!(
        started < completed && completed < terminal && terminal < quiescent,
        "{activity}"
    );
}

#[tokio::test]
async fn stalled_approval_writes_time_out_and_contain_the_leader() {
    let mut run = Run::start(running([CodexFrame::FloodApprovals]), None);
    run.ready("leader").await;
    let leader = run.pid("leader");
    let (output, result, finished) = run.wait(WRITE_BOUND).await;
    assert!(finished.duration_since(run.started) >= WRITE_TIMEOUT);
    assert_exit(&output, 1);
    assert_failed(&result, "harness_protocol_failed", "response");
    run.assert_rejection("standard_input_write_timed_out");
    assert_gone(leader);
}
