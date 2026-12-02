use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::stat::Mode;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use useful_test_support::mcp::tool_answer;
use useful_test_support::watchdog::host_scaled_watchdog;

use crate::claude_code_harness::{
    ClaudeCodeContainment, ClaudeCodePhase, ClaudeCodeScript, ClaudeCodeStandIn, LATE_STDERR, MIB,
    McpRequest, recorded_mcp_replies,
};
use crate::harness::{activity_observations, wait_for_containment_marker};
use crate::workflow_run::{
    RunBundle, process_is_live, response_claude_code_agent_source, result_claude_code_agent_source,
    result_json,
};
use crate::{monotonic_now, record_output};

const READY_BOUND: Duration = Duration::from_secs(15);
const CANCELLATION_GRACE: Duration = Duration::from_secs(10);
const CANCELLATION_BOUND: Duration = Duration::from_secs(20);
const QUIET_FORCE_GRACE: Duration = Duration::from_secs(30);
const QUIET_FORCE_WATCHDOG: Duration = Duration::from_secs(45);

struct Run {
    child: Option<tokio::process::Child>,
    arguments: Vec<OsString>,
    destination: PathBuf,
    control: tempfile::TempDir,
    stand_in: ClaudeCodeStandIn,
    _bundle: RunBundle,
}

impl Run {
    fn start(phase: ClaudeCodePhase) -> Self {
        use ClaudeCodePhase::*;

        let control = tempfile::tempdir().unwrap();
        if !matches!(phase, WideInitBeforeInput | DelayedInput) {
            nix::unistd::mkfifo(
                &control.path().join("release"),
                Mode::S_IRUSR | Mode::S_IWUSR,
            )
            .unwrap();
        }

        let result_step = matches!(phase, AfterSubmission | QuietAfterResult);
        let large_input = matches!(phase, BeforeInput | WideInitBeforeInput | DelayedInput);
        let source = if result_step {
            result_claude_code_agent_source().to_owned()
        } else if large_input {
            response_claude_code_agent_source()
                .replace("schemaVersion: 1\n", "schemaVersion: 1\ninputs:\n  evidence:\n    kind: attachments\n")
                .replace("          - file: message.md\n", "          - file: message.md\n        attachments:\n          - ref: inputs.evidence\n")
        } else {
            response_claude_code_agent_source().to_owned()
        };
        let bundle = RunBundle::new(&source);
        bundle.write_source("message.md", "prompt");
        bundle.write_source("system.md", "system");
        let mut script = ClaudeCodeScript::response();
        if result_step {
            bundle.write_source(
                "result.schema.json",
                br#"{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"integer"}"#,
            );
            script.result_tool_sessions = vec![vec![McpRequest {
                method: "tools/call".to_owned(),
                params: json!({"name": "submit", "arguments": {"submission": {"result": 7}}}),
            }]];
        }
        let mut options = Vec::new();
        if large_input {
            let attachment = bundle.initial_cwd().join("evidence.txt");
            fs::write(&attachment, vec![b'a'; MIB]).unwrap();
            options = vec![
                "--input-attachment".to_owned(),
                "evidence".to_owned(),
                "text/plain".to_owned(),
                attachment.to_str().unwrap().to_owned(),
            ];
        }

        let tests_quiet_bound = phase.tests_quiet_bound();
        script.containment = Some(ClaudeCodeContainment {
            control: control.path().to_owned(),
            phase,
        });
        let stand_in = ClaudeCodeStandIn::new(&script);
        let destination = bundle.result("run");
        let mut command = stand_in.command_with_args(&bundle, bundle.args(&destination), &options);
        if tests_quiet_bound {
            command.env("USEFUL_TEST_CLAUDE_CODE_QUIET_BOUND_MILLISECONDS", "2000");
        }
        let arguments = command.get_args().map(OsStr::to_owned).collect();
        let child = tokio::process::Command::from(command)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            arguments,
            destination,
            control,
            stand_in,
            _bundle: bundle,
        }
    }

    async fn ready(&self) {
        wait_for_containment_marker(self.control.path(), "phase-reached", READY_BOUND).await;
    }

    fn pid(&self, name: &str) -> Pid {
        recorded_pid(&self.control.path().join(name)).unwrap()
    }

    fn interrupt(&self) -> Instant {
        let child = self.child.as_ref().unwrap().id().unwrap();
        let at = monotonic_now();
        kill_process(
            Pid::from_raw(i32::try_from(child).unwrap()).unwrap(),
            Signal::INT,
        )
        .unwrap();
        at
    }

    async fn release(&self) {
        host_scaled_watchdog("release the Claude Code stand-in", READY_BOUND, async {
            let mut release = tokio::net::unix::pipe::OpenOptions::new()
                .open_sender(self.control.path().join("release"))
                .unwrap();
            release.write_u8(1).await.unwrap();
        })
        .await;
    }

    async fn wait(&mut self, code: i32, bound: Duration) -> (Output, Value) {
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
        (output, result_json(&self.destination))
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        for name in ["leader", "descendant"] {
            if let Some(pid) =
                recorded_pid(&self.control.path().join(name)).filter(|pid| process_is_live(*pid))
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

fn assert_interrupted(result: &Value) {
    assert_eq!(result["outcome"], "failed", "{result}");
    let step = &result["steps"][0];
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["code"], "interrupted", "{step}");
}

fn assert_succeeded(result: &Value) {
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_eq!(result["steps"][0]["state"], "succeeded", "{result}");
    assert_eq!(
        result["exports"]["response"]["state"], "available",
        "{result}"
    );
}

#[tokio::test]
async fn interrupt_while_initial_input_is_blocked_never_reports_start() {
    let mut run = Run::start(ClaudeCodePhase::BeforeInput);
    run.ready().await;
    let leader = run.pid("leader");
    run.interrupt();
    let (output, result) = run.wait(130, CANCELLATION_BOUND).await;
    assert_interrupted(&result);
    assert!(
        !process_is_live(leader),
        "Claude Code leader is still alive"
    );
    assert!(!activity_observations(&output.stderr, "lifecycle").contains(&"harness_started"));
}

#[tokio::test]
async fn interrupt_during_native_work_retains_late_stderr() {
    let mut run = Run::start(ClaudeCodePhase::NativeWork);
    run.ready().await;
    run.interrupt();
    let (_, result) = run.wait(130, CANCELLATION_BOUND).await;
    assert_interrupted(&result);
    assert!(run.control.path().join("interrupted").is_file());
    let mut invocations =
        fs::read_dir(run.destination.join("attempts/000001/invocations")).unwrap();
    let invocation = invocations.next().unwrap().unwrap().path();
    assert!(invocations.next().is_none());
    let stderr = fs::read(invocation.join("stderr.bin")).unwrap();
    assert_eq!(stderr, LATE_STDERR);
}

#[tokio::test]
async fn interrupt_after_an_accepted_submission_discards_the_result() {
    let mut run = Run::start(ClaudeCodePhase::AfterSubmission);
    run.ready().await;
    let [launch] = run.stand_in.launches().try_into().unwrap();
    let [session] = recorded_mcp_replies(&launch).try_into().unwrap();
    assert!(!tool_answer(&session[1]["result"]).unwrap().is_error);
    let leader = run.pid("leader");
    run.interrupt();
    let (_, result) = run.wait(130, CANCELLATION_BOUND).await;
    assert_interrupted(&result);
    assert_eq!(result["exports"]["result"]["state"], "unavailable");
    assert!(
        !process_is_live(leader),
        "Claude Code leader is still alive"
    );
}

#[tokio::test]
async fn interrupt_escalates_and_quiesces_a_stubborn_leader_and_descendant() {
    let mut run = Run::start(ClaudeCodePhase::StubbornGroup);
    run.ready().await;
    let leader = run.pid("leader");
    let descendant = run.pid("descendant");
    assert!(process_is_live(leader));
    assert!(process_is_live(descendant));
    let interrupted = run.interrupt();
    let (_, result) = run.wait(130, CANCELLATION_BOUND).await;
    assert!(monotonic_now().duration_since(interrupted) >= CANCELLATION_GRACE);
    assert_interrupted(&result);
    assert!(run.control.path().join("interrupted").is_file());
    assert!(
        !process_is_live(leader),
        "Claude Code leader is still alive"
    );
    assert!(
        !process_is_live(descendant),
        "Claude Code descendant is still alive"
    );
}

#[tokio::test]
async fn successful_step_quiesces_the_in_group_descendant() {
    let mut run = Run::start(ClaudeCodePhase::DescendantOnExit);
    run.ready().await;
    let descendant = run.pid("descendant");
    assert!(process_is_live(descendant));
    run.release().await;
    let (_, result) = run.wait(0, READY_BOUND).await;
    assert_succeeded(&result);
    assert!(
        !process_is_live(descendant),
        "Claude Code descendant is still alive"
    );
}

async fn assert_large_input_succeeded(phase: ClaudeCodePhase) {
    let mut run = Run::start(phase);
    let (_, result) = run.wait(0, READY_BOUND).await;
    assert_succeeded(&result);
    let [launch] = run.stand_in.launches().try_into().unwrap();
    let input = fs::read_to_string(launch.directory.join("stdin.jsonl")).unwrap();
    assert!(input.ends_with('\n') && input.len() > MIB);
}

#[tokio::test]
async fn drains_a_one_mib_init_line_before_the_harness_reads_input() {
    assert_large_input_succeeded(ClaudeCodePhase::WideInitBeforeInput).await;
}

#[tokio::test]
async fn allows_the_harness_to_delay_reading_input_for_three_seconds() {
    assert_large_input_succeeded(ClaudeCodePhase::DelayedInput).await;
}

fn assert_harness_failed(result: &Value) {
    assert_eq!(result["outcome"], "failed", "{result}");
    let step = &result["steps"][0];
    assert_eq!(step["state"], "failed", "{step}");
    assert_eq!(step["detail"]["code"], "harness_failed", "{step}");
}

#[tokio::test]
async fn quiet_bound_interrupts_a_harness_that_stops_after_init() {
    let mut run = Run::start(ClaudeCodePhase::QuietAfterInit);
    run.ready().await;
    let leader = run.pid("leader");
    let (output, result) = run.wait(1, READY_BOUND).await;
    assert!(run.control.path().join("interrupted").is_file());
    assert!(
        !process_is_live(leader),
        "Claude Code leader is still alive"
    );
    assert!(
        activity_observations(&output.stderr, "diagnostic")
            .iter()
            .any(|diagnostic| diagnostic.starts_with("warning ·")),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_harness_failed(&result);
    assert_eq!(
        result["steps"][0]["diagnostic"]["harnessFailure"], "unsuccessful_exit",
        "{result}"
    );
}

#[tokio::test]
async fn quiet_bound_restarts_as_the_harness_keeps_writing() {
    let mut run = Run::start(ClaudeCodePhase::PeriodicOutput);
    let (_, result) = run.wait(0, READY_BOUND).await;
    assert_succeeded(&result);
    assert!(!run.control.path().join("interrupted").exists());
}

#[tokio::test]
async fn quiet_bound_keeps_an_accepted_value_and_ignores_a_late_failure() {
    let mut run = Run::start(ClaudeCodePhase::QuietAfterResult);
    run.ready().await;
    let [launch] = run.stand_in.launches().try_into().unwrap();
    let [session] = recorded_mcp_replies(&launch).try_into().unwrap();
    assert!(!tool_answer(&session[1]["result"]).unwrap().is_error);

    let (_, result) = run.wait(0, READY_BOUND).await;
    assert!(run.control.path().join("interrupted").is_file());
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_eq!(result["steps"][0]["state"], "succeeded", "{result}");
    let export = &result["exports"]["result"];
    assert_eq!(export["state"], "available", "{export}");
    let path = export["path"].as_str().unwrap();
    let bytes = fs::read(run.destination.join("attempts/000001/result").join(path)).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), json!(7));
}

#[tokio::test]
async fn quiet_bound_forces_a_harness_that_ignores_the_interrupt() {
    let mut run = Run::start(ClaudeCodePhase::QuietIgnoringInterrupt);
    run.ready().await;
    // The stand-in wrote its last output before it reported this phase, so the quiet bound
    // ends, and the interrupt is sent, after this instant. The stand-in's own record of the
    // interrupt is later than the start of the force delay and cannot bound it from below.
    let quiet = monotonic_now();
    let leader = run.pid("leader");

    let (_, result) = run.wait(1, QUIET_FORCE_WATCHDOG).await;
    let since_quiet = monotonic_now().duration_since(quiet);
    assert!(
        since_quiet >= QUIET_FORCE_GRACE,
        "useful exited {since_quiet:?} after the harness went quiet"
    );
    assert!(run.control.path().join("interrupted").is_file());
    assert_harness_failed(&result);
    assert!(
        !process_is_live(leader),
        "Claude Code leader is still alive"
    );
}
