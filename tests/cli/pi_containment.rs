use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use nix::sys::stat::Mode;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use useful_test_support::watchdog::host_scaled_watchdog;

use crate::harness::{
    PiContainment, PiDescendant, PiInterrupt, PiResultAction, PiResultReply, PiScript, PiStandIn,
};
use crate::pi_result_bridge::{
    accepted_result_actions, pending_result_actions, result_bundle, result_script,
};
use crate::workflow_run::{RunBundle, process_is_live, response_agent_source, result_json};
use crate::{monotonic_now, record_output};

const READY_BOUND: Duration = Duration::from_secs(15);
const CANCELLATION_GRACE: Duration = Duration::from_secs(10);
const CANCELLATION_BOUND: Duration = Duration::from_secs(20);
const SETTLEMENT_GRACE: Duration = Duration::from_secs(30);
const SETTLEMENT_BOUND: Duration = Duration::from_secs(45);
const INITIAL_STDERR: &[u8] = b"Pi stderr before interrupt\n";
const RETAINED_STDERR: &[u8] = b"Pi stderr before interrupt\nPi stderr after interrupt\n";
const NATIVE_RETRY: &str = include_str!("../fixtures/pi-json-v1/native-recovery.jsonl");

struct Run {
    child: Option<tokio::process::Child>,
    arguments: Vec<OsString>,
    started: Instant,
    destination: PathBuf,
    control: tempfile::TempDir,
    stand_in: PiStandIn,
    _bundle: RunBundle,
}

impl Run {
    fn start(
        bundle: RunBundle,
        script: impl FnOnce(&Path) -> PiScript,
        interrupt: Option<PiInterrupt>,
        descendant: Option<PiDescendant>,
        hold: bool,
    ) -> Self {
        let control = tempfile::tempdir().unwrap();
        if hold {
            nix::unistd::mkfifo(
                &control.path().join("release"),
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .unwrap();
        }
        let mut script = script(control.path());
        script.containment = Some(PiContainment {
            control: control.path().to_owned(),
            interrupt,
            descendant,
            hold,
        });
        let stand_in = PiStandIn::new(&script);
        let destination = bundle.result("run");
        let command = stand_in.command(&bundle, &destination);
        let arguments = command.get_args().map(OsStr::to_owned).collect();
        let started = monotonic_now();
        let child = tokio::process::Command::from(command)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            arguments,
            started,
            destination,
            control,
            stand_in,
            _bundle: bundle,
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a host-scaled watchdog bounds polling the Pi fixture's readiness file"
    )]
    async fn ready(&self, marker: &str) {
        let path = self.control.path().join(marker);
        host_scaled_watchdog(format!("Pi marker {marker}"), READY_BOUND, async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    fn pid(&self, marker: &str) -> Pid {
        recorded_pid(&self.control.path().join(marker)).unwrap()
    }

    /// Interrupts `useful` once the stand-in reaches its phase, and returns the time just before.
    async fn interrupt(&self) -> Instant {
        self.ready("phase-reached").await;
        let pid = self.child.as_ref().unwrap().id().unwrap();
        let interrupted = monotonic_now();
        kill_process(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            Signal::INT,
        )
        .unwrap();
        interrupted
    }

    async fn release(&self) {
        host_scaled_watchdog("release the settled Pi process", READY_BOUND, async {
            let mut release = tokio::net::unix::pipe::OpenOptions::new()
                .open_sender(self.control.path().join("release"))
                .unwrap();
            release.write_u8(1).await.unwrap();
        })
        .await;
    }

    async fn wait(&mut self, code: i32, bound: Duration) -> Value {
        let output = host_scaled_watchdog(
            "useful workflow run create exit",
            bound,
            self.child.take().unwrap().wait_with_output(),
        )
        .await
        .unwrap();
        record_output(
            self.arguments.iter().map(OsString::as_os_str),
            None,
            &output,
        );
        assert_eq!(
            output.status.code(),
            Some(code),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        result_json(&self.destination)
    }

    fn assert_unpublished(&mut self) {
        assert!(self.child.as_mut().unwrap().try_wait().unwrap().is_none());
        assert!(
            !self
                .destination
                .join("attempts/000001/result/result.json")
                .exists()
        );
    }

    fn diagnostics(&self) -> PathBuf {
        let [launch] = self.stand_in.launches().try_into().unwrap();
        launch.pi_diagnostic_directory().to_owned()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        for name in ["leader", "descendant"] {
            if let Some(pid) =
                recorded_pid(&self.control.path().join(name)).filter(|p| process_is_live(*p))
            {
                let _ = kill_process(pid, Signal::KILL);
            }
        }
    }
}

fn recorded_pid(path: &Path) -> Option<Pid> {
    fs::read_to_string(path)
        .ok()
        .and_then(|pid| Pid::from_raw(pid.parse().unwrap()))
}

fn assert_failure(result: &Value, code: &str) {
    assert_eq!(result["outcome"], "failed", "{result}");
    let step = &result["steps"][0];
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["code"], code, "{step}");
}

fn assert_settlement_failed(result: &Value) {
    assert_failure(result, "result_settlement_failed");
    assert_eq!(
        result["exports"]["result"],
        json!({"state": "unavailable", "reason": "source_failed"})
    );
}

fn assert_committed(run: &Run, result: &Value) {
    assert_eq!(result["outcome"], "succeeded", "{result}");
    let export = &result["exports"]["result"];
    assert_eq!(export["state"], "available", "{export}");
    let path = run
        .destination
        .join("attempts/000001/result")
        .join(export["path"].as_str().unwrap());
    let retained: Value = serde_json::from_reader(File::open(path).unwrap()).unwrap();
    assert_eq!(retained, json!({"count": 1}));
}

fn response_bundle() -> RunBundle {
    let bundle = RunBundle::new(response_agent_source());
    bundle.write_source("message.md", "prompt");
    bundle.write_source("system.md", "system");
    bundle
}

fn through(transcript: &str, event: &str) -> String {
    let event = format!(r#"{{"type":"{event}""#);
    let offset = transcript.find(&event).unwrap();
    let length = transcript[offset..].find('\n').unwrap();
    transcript[..=offset + length].to_owned()
}

async fn assert_phase_interrupt(bundle: RunBundle, script: impl FnOnce(&Path) -> PiScript) {
    let mut run = Run::start(
        bundle,
        |control| PiScript {
            stderr: INITIAL_STDERR.to_vec(),
            ..script(control)
        },
        Some(PiInterrupt::ExitWithLateOutput),
        None,
        true,
    );
    run.interrupt().await;
    let result = run.wait(130, CANCELLATION_BOUND).await;
    assert_failure(&result, "interrupted");
    assert!(run.control.path().join("interrupted").is_file());
    assert!(!run.diagnostics().join("protocol-rejection.json").exists());
    let mut invocations =
        fs::read_dir(run.destination.join("attempts/000001/invocations")).unwrap();
    let invocation = invocations.next().unwrap().unwrap().path();
    assert!(invocations.next().is_none());
    assert_eq!(
        fs::read(invocation.join("stderr.bin")).unwrap(),
        RETAINED_STDERR
    );
}

#[tokio::test]
async fn interrupt_during_model_streaming_retains_late_stderr() {
    assert_phase_interrupt(response_bundle(), |_| PiScript {
        transcript: through(&PiScript::response().transcript, "message_update"),
        ..PiScript::default()
    })
    .await;
}

#[tokio::test]
async fn interrupt_during_an_ordinary_tool_retains_late_stderr() {
    let response = PiScript::response().transcript;
    let start = through(&response, "turn_start");
    let mut assistant = response
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|event| event["type"] == "message_start" && event["message"]["role"] == "assistant")
        .unwrap()["message"]
        .clone();
    assistant["stopReason"] = json!("toolUse");
    assistant["content"] =
        json!([{"type": "toolCall", "id": "ordinary", "name": "inspect", "arguments": {}}]);
    let message = json!({"type": "message_end", "message": assistant});
    let start_tool = json!({"type": "tool_execution_start", "toolCallId": "ordinary", "toolName": "inspect", "args": {}});
    assert_phase_interrupt(response_bundle(), |_| PiScript {
        transcript: format!("{start}{message}\n{start_tool}\n"),
        ..PiScript::default()
    })
    .await;
}

#[tokio::test]
async fn interrupt_during_retry_retains_late_stderr() {
    assert_phase_interrupt(response_bundle(), |_| PiScript {
        transcript: through(NATIVE_RETRY, "auto_retry_start"),
        ..PiScript::default()
    })
    .await;
}

#[tokio::test]
async fn interrupt_during_result_validation_retains_late_stderr() {
    assert_phase_interrupt(result_bundle(), |control| {
        let mut actions = pending_result_actions();
        let Some(PiResultAction::Request { reply, .. }) = actions.last_mut() else {
            panic!("pending actions must end with an unfinished request");
        };
        *reply = PiResultReply::HoldUntilInterrupted(control.to_owned());
        result_script(actions)
    })
    .await;
}

#[tokio::test]
async fn interrupt_after_agent_settled_retains_late_stderr() {
    assert_phase_interrupt(
        result_bundle(),
        |_| result_script(accepted_result_actions()),
    )
    .await;
}

#[tokio::test]
async fn interrupt_escalates_and_quiesces_a_stubborn_leader_and_descendant() {
    let mut run = Run::start(
        response_bundle(),
        |_| PiScript {
            transcript: through(&PiScript::response().transcript, "message_update"),
            ..PiScript::default()
        },
        Some(PiInterrupt::StayAlive),
        Some(PiDescendant::InGroup),
        true,
    );
    let interrupted = run.interrupt().await;
    let leader = run.pid("leader");
    let descendant = run.pid("descendant");
    let result = run.wait(130, CANCELLATION_BOUND).await;
    assert!(monotonic_now().duration_since(interrupted) >= CANCELLATION_GRACE);
    assert_failure(&result, "interrupted");
    assert!(run.control.path().join("interrupted").is_file());
    assert!(
        !process_is_live(leader),
        "Pi leader still alive after useful exited"
    );
    assert!(
        !process_is_live(descendant),
        "Pi descendant still alive after useful exited"
    );
}

#[tokio::test]
async fn successful_step_quiesces_the_in_group_descendant() {
    let mut run = Run::start(
        result_bundle(),
        |_| result_script(accepted_result_actions()),
        None,
        Some(PiDescendant::InGroup),
        true,
    );
    run.ready("phase-reached").await;
    let descendant = run.pid("descendant");
    assert!(process_is_live(descendant));
    run.release().await;
    let result = run.wait(0, READY_BOUND).await;
    assert_committed(&run, &result);
    assert!(
        !process_is_live(descendant),
        "Pi descendant still alive after successful run"
    );
}

#[tokio::test]
async fn accepted_result_is_published_after_the_leader_exits() {
    let mut run = Run::start(
        result_bundle(),
        |_| result_script(accepted_result_actions()),
        None,
        None,
        true,
    );
    run.ready("phase-reached").await;
    let leader = run.pid("leader");
    assert!(process_is_live(leader));
    run.assert_unpublished();
    run.release().await;
    let result = run.wait(0, READY_BOUND).await;
    assert_committed(&run, &result);
    assert!(!process_is_live(leader));
}

#[tokio::test]
async fn settlement_grace_kills_the_leader_and_discards_the_result() {
    let mut run = Run::start(
        result_bundle(),
        |_| result_script(accepted_result_actions()),
        None,
        None,
        true,
    );
    run.ready("phase-reached").await;
    let leader = run.pid("leader");
    let result = run.wait(1, SETTLEMENT_BOUND).await;
    assert!(monotonic_now().duration_since(run.started) >= SETTLEMENT_GRACE);
    assert_settlement_failed(&result);
    assert!(!process_is_live(leader));
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "a host-scaled watchdog bounds polling the detached holder after test cleanup"
)]
async fn settlement_grace_expires_when_a_detached_descendant_holds_stdout() {
    let mut run = Run::start(
        result_bundle(),
        |_| result_script(accepted_result_actions()),
        None,
        Some(PiDescendant::HoldsStdoutInNewSession),
        false,
    );
    run.ready("descendant").await;
    let leader = run.pid("leader");
    let descendant = run.pid("descendant");
    let result = run.wait(1, SETTLEMENT_BOUND).await;
    assert!(monotonic_now().duration_since(run.started) >= SETTLEMENT_GRACE);
    assert_settlement_failed(&result);
    assert!(!process_is_live(leader));
    assert!(
        process_is_live(descendant),
        "the detached stdout holder must outlive useful"
    );
    kill_process(descendant, Signal::KILL).unwrap();
    host_scaled_watchdog(
        "observe the detached Pi stdout holder exit",
        READY_BOUND,
        async {
            while process_is_live(descendant) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        },
    )
    .await;
}
