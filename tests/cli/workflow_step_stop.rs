use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::Value;
use useful_test_support::watchdog::host_scaled_watchdog;

use crate::claude_code_harness::{ClaudeCodeScript, ClaudeCodeStandIn};
use crate::harness::wait_for_containment_marker;
use crate::workflow_run::{
    RunBundle, isolated_command, process_is_live, response_claude_code_agent_source, result_json,
};
use crate::{CandidateCommand, monotonic_now, record_output};

const READY_BOUND: Duration = Duration::from_secs(15);
const CANCELLATION_GRACE: Duration = Duration::from_secs(10);
const CANCELLATION_BOUND: Duration = Duration::from_secs(20);
const LEAVE_DESCENDANT: &str = "sleep 60 &\nprintf '%s\\n' \"$!\" > descendant.pid";

struct CommandRun {
    child: Option<tokio::process::Child>,
    args: Vec<String>,
    destination: PathBuf,
    bundle: RunBundle,
}

impl CommandRun {
    fn start(steps: &str) -> Self {
        let bundle = RunBundle::new(&format!("schemaVersion: 1\nsteps:\n{steps}"));
        let destination = bundle.result("run");
        let mut args = bundle.args(&destination);
        args.insert(args.len() - 1, "--json".to_owned());
        let child = tokio::process::Command::from(isolated_command(&args))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        Self {
            child: Some(child),
            args,
            destination,
            bundle,
        }
    }

    async fn ready(&self) {
        wait_for_containment_marker(self.bundle.execution_root(), "ready", READY_BOUND).await;
    }

    fn pid(&self, name: &str) -> Pid {
        recorded_pid(&self.bundle.execution_root().join(name)).unwrap()
    }

    fn interrupt(&self) -> Instant {
        let child = self.child.as_ref().unwrap().id().unwrap();
        let interrupted = monotonic_now();
        kill_process(
            Pid::from_raw(i32::try_from(child).unwrap()).unwrap(),
            Signal::INT,
        )
        .unwrap();
        interrupted
    }

    async fn wait(&mut self, code: i32, bound: Duration) -> Value {
        let output = host_scaled_watchdog(
            "useful workflow run create exits",
            bound,
            self.child.take().unwrap().wait_with_output(),
        )
        .await
        .unwrap();
        record_output(self.args.iter().map(OsStr::new), None, &output);
        assert_eq!(
            output.status.code(),
            Some(code),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        result_json(&self.destination)
    }
}

impl Drop for CommandRun {
    fn drop(&mut self) {
        for name in ["leader.pid", "descendant.pid", "blocker.pid"] {
            if let Some(pid) = recorded_pid(&self.bundle.execution_root().join(name))
                .filter(|pid| process_is_live(*pid))
            {
                let _ = kill_process(pid, Signal::KILL);
            }
        }
    }
}

fn recorded_pid(path: &Path) -> Option<Pid> {
    fs::read_to_string(path)
        .ok()
        .and_then(|pid| Pid::from_raw(pid.trim().parse().ok()?))
}

fn shell_step(name: &str, body: &str) -> String {
    let argv = serde_json::to_string(&["sh", "-ec", body]).unwrap();
    format!("  {name}:\n    kind: cmd\n    command:\n      argv: {argv}\n")
}

#[tokio::test]
async fn interrupt_waits_the_grace_period_then_kills_a_stubborn_command_group() {
    let mut run = CommandRun::start(&shell_step(
        "execute",
        &format!(
            "trap '' INT\n{LEAVE_DESCENDANT}\nprintf '%s\\n' \"$$\" > leader.pid\n: > ready\nwait"
        ),
    ));
    run.ready().await;
    let leader = run.pid("leader.pid");
    let descendant = run.pid("descendant.pid");
    assert!(process_is_live(leader));
    assert!(process_is_live(descendant));

    let interrupted = run.interrupt();
    let result = run.wait(130, CANCELLATION_BOUND).await;
    // The host-scaled watchdog in `wait` is the upper bound.
    let elapsed = monotonic_now().duration_since(interrupted);
    assert!(elapsed >= CANCELLATION_GRACE, "{elapsed:?}");
    assert_eq!(result["outcome"], "failed", "{result}");
    assert_eq!(result["steps"][0]["state"], "failed", "{result}");
    assert_eq!(
        result["steps"][0]["detail"]["code"], "interrupted",
        "{result}"
    );
    assert!(
        !process_is_live(leader),
        "command leader {leader:?} is still live"
    );
    assert!(
        !process_is_live(descendant),
        "descendant {descendant:?} is still live"
    );
}

#[tokio::test]
async fn successful_command_cleans_up_its_left_behind_descendant() {
    let mut run = CommandRun::start(&shell_step("first", LEAVE_DESCENDANT));
    let result = run.wait(0, READY_BOUND).await;
    let descendant = run.pid("descendant.pid");
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_eq!(result["steps"][0]["state"], "succeeded", "{result}");
    assert!(
        !process_is_live(descendant),
        "descendant {descendant:?} is still live"
    );
}

#[tokio::test]
async fn interrupt_quiesces_a_descendant_left_by_an_earlier_command() {
    let mut steps = shell_step("first", LEAVE_DESCENDANT);
    steps.push_str(&shell_step(
        "second",
        "printf '%s\\n' \"$$\" > blocker.pid\n: > ready\nexec sleep 60",
    ));
    steps.push_str("    dependsOn: [first]\n");
    let mut run = CommandRun::start(&steps);
    run.ready().await;
    let descendant = run.pid("descendant.pid");

    run.interrupt();
    let result = run.wait(130, CANCELLATION_BOUND).await;
    assert_eq!(result["steps"][0]["state"], "succeeded", "{result}");
    assert_eq!(
        result["steps"][1]["detail"]["code"], "interrupted",
        "{result}"
    );
    assert!(
        !process_is_live(descendant),
        "descendant {descendant:?} is still live"
    );
}

#[tokio::test]
async fn command_run_finishes_promptly_when_a_descendant_changes_session() {
    let mut run = CommandRun::start(&shell_step(
        "execute",
        r#"python3 -c '
import os, time
os.setsid()
with open("descendant.tmp", "w") as pid:
    print(os.getpid(), file=pid)
os.replace("descendant.tmp", "descendant.pid")
time.sleep(60)
' >/dev/null 2>&1 &
while [ ! -f descendant.pid ]; do sleep 0.01; done"#,
    ));
    // The descendant sleeps for 60 s, so the watchdog fails a run that waits for it.
    let result = run.wait(0, READY_BOUND).await;
    assert_eq!(result["outcome"], "succeeded", "{result}");
}

#[test]
fn command_and_claude_code_steps_accept_a_long_tmpdir() {
    let command = shell_step("execute", "exit 0");
    let source =
        response_claude_code_agent_source().replace("steps:\n", &format!("steps:\n{command}"));
    let bundle = RunBundle::new(&source);
    bundle.write_source("message.md", "prompt");
    bundle.write_source("system.md", "system");
    let tmpdir = bundle
        .initial_cwd()
        .join("long-directory-component-".repeat(5));
    fs::create_dir(&tmpdir).unwrap();
    let stand_in = ClaudeCodeStandIn::new(&ClaudeCodeScript::response());
    let destination = bundle.result("run");

    let output = stand_in
        .command(&bundle, &destination)
        .env("TMPDIR", &tmpdir)
        .candidate_output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let result = result_json(&destination);
    assert_eq!(result["outcome"], "succeeded", "{result}");
    assert_eq!(result["steps"].as_array().unwrap().len(), 2, "{result}");
    for step in result["steps"].as_array().unwrap() {
        assert_eq!(step["state"], "succeeded", "{step}");
    }
}
