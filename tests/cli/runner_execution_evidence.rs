use std::path::{Path, PathBuf};

use rustix::process::test_kill_process;
use serde_json::{Value, json};

use super::assignment::{
    AssignmentFixture, AssignmentSession, execution_transitions, release_step_gate,
    wait_for_step_pid,
};
use super::poll_until;
use super::run_records::{RunRecordStore, TreeFile};

const CANCEL_REQUEST: u64 = 4;

fn transition<'a>(session: &'a AssignmentSession, step: &str, state: &str) -> &'a Value {
    execution_transitions(&session.observed)
        .find(|payload| {
            let event = &payload["workflowEvent"];
            event["stepId"] == step && event["to"] == state
        })
        .unwrap_or_else(|| {
            panic!(
                "missing {step} transition to {state}: {:?}",
                session.observed
            )
        })
}

fn finish(session: &AssignmentSession) -> &Value {
    &session
        .observed
        .iter()
        .find(|frame| frame["type"] == "execution_finished")
        .expect("execution finished")["payload"]
}

// The script opens its gate and installs its signal behavior before publishing its pid.
struct StepGate {
    gate: PathBuf,
    pid: PathBuf,
}

impl StepGate {
    fn new(root: &Path) -> Self {
        let gate = root.join("step-gate");
        nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
        Self {
            gate,
            pid: root.join("step-pid"),
        }
    }

    fn command(&self, on_interrupt: &str) -> Value {
        json!({
            "argv": [
                "sh", "-ec",
                r#"exec 3<> "$1"; trap "$3" INT; printf '%s\n' "$$" > "$2"; read -r release <&3"#,
                "hold", self.gate, self.pid, on_interrupt,
            ]
        })
    }

    fn release(&self) {
        release_step_gate(&self.gate);
    }
}

fn cmd(command: Value) -> Value {
    json!({"kind": "cmd", "command": command})
}

#[tokio::test]
async fn git_capture_diagnostic_stays_on_the_matching_transition_and_finish() {
    let fixture = AssignmentFixture::with_workflow_files(
        r#"schemaVersion: 1
steps:
  capture:
    kind: cmd
    command: {argv: [sh, -ec, 'printf dirty > tracked.txt']}
    outputs:
      change: {kind: git_branch, from: workspace}
"#,
        &[("tracked.txt", "clean")],
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "failed").await;

    let failure = transition(&session, "capture", "failed");
    assert_eq!(
        failure["workflowEvent"]["detail"]["code"],
        "git_workspace_dirty"
    );
    let diagnostic = json!({"stage": "git_capture"});
    assert_eq!(failure["diagnostic"], diagnostic);
    let report = finish(&session);
    assert_eq!(report["diagnostic"], diagnostic, "{report}");
    let issue = &report["outcome"]["primaryIssue"];
    assert_eq!(issue["detail"]["code"], "git_workspace_dirty");
    assert!(issue.get("diagnostic").is_none(), "{issue}");
}

#[tokio::test]
async fn a_plain_command_failure_has_no_git_capture_diagnostic() {
    let fixture = AssignmentFixture::with_workflow(
        r#"schemaVersion: 1
steps:
  check:
    kind: cmd
    command: {argv: ["false"]}
"#,
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "failed").await;

    let report = finish(&session);
    assert_eq!(
        report["outcome"]["primaryIssue"]["detail"]["code"],
        "command_exit"
    );
    assert!(report.get("diagnostic").is_none(), "{report}");
}

#[tokio::test]
async fn a_runner_step_reports_its_exit_code_and_a_fatal_signal() {
    for (script, exit_code) in [("exit 7", Some(7)), ("kill -TERM $$", None)] {
        let workflow = json!({
            "schemaVersion": 1,
            "steps": {"check": cmd(json!({"argv": ["sh", "-c", script]}))}
        });
        let fixture = AssignmentFixture::with_workflow(&workflow.to_string());
        let mut session = fixture.connect(None).await;
        #[cfg(target_os = "linux")]
        assert_eq!(session.hello["payload"]["isolatesSteps"], 1);
        session.start(&fixture.offer).await;
        session.finish(&fixture.offer, "failed").await;

        let detail = &finish(&session)["outcome"]["primaryIssue"]["detail"];
        if let Some(exit_code) = exit_code {
            assert_eq!(
                *detail,
                json!({"phase": "execution", "code": "command_exit", "exitCode": exit_code})
            );
        } else {
            assert_eq!(detail["code"], "command_exit", "{detail}");
            assert!(detail.get("exitCode").is_none(), "{detail}");
        }
    }
}

#[tokio::test]
async fn a_blocked_advisory_step_reports_its_failed_control_prerequisite() {
    let fixture = AssignmentFixture::two_invocation_workflow(
        r#"schemaVersion: 1
steps:
  analyze:
    kind: cmd
    command: {argv: ["false"]}
  followup:
    kind: cmd
    failurePolicy: advisory
    dependsOn: [analyze]
    command: {argv: ["true"]}
"#,
        false,
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "failed").await;

    let event = &transition(&session, "followup", "blocked")["workflowEvent"];
    assert_eq!(event["failurePolicy"], "advisory", "{event}");
    assert_eq!(
        event["detail"],
        json!({"code": "prerequisites_unsatisfied", "prerequisites": [{"kind": "control", "node": "analyze"}]}),
    );
}

#[tokio::test]
async fn cancelling_a_recovery_handler_preserves_both_invocations_evidence() {
    let work = tempfile::tempdir().unwrap();
    let gate = StepGate::new(work.path());
    let workflow = json!({
        "schemaVersion": 1,
        "steps": {"verify": {
            "kind": "cmd",
            "command": {"argv": ["false"]},
            "recovery": {"retries": 1, "handler": cmd(gate.command("exit 130"))}
        }}
    });
    let mut fixture = AssignmentFixture::with_workflow(&workflow.to_string());
    fixture.set_capacity(13, 12, 86_769_664, 3);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    wait_for_step_pid(&gate.pid);
    session
        .cancel_gracefully(&fixture.offer, CANCEL_REQUEST)
        .await;
    session.finish(&fixture.offer, "cancelled").await;

    let recovered = &transition(&session, "verify", "recovering")["workflowEvent"];
    assert_eq!(
        recovered["recoveryProgress"]["activeRole"],
        "recovery_handler"
    );
    assert_eq!(recovered["invocationEvidence"]["invocationId"], 1);
    assert_eq!(recovered["invocationEvidence"]["role"], "target");
    let evidence =
        &transition(&session, "verify", "cancelled")["workflowEvent"]["invocationEvidence"];
    assert_eq!(evidence["invocationId"], 3, "{evidence}");
    assert_eq!(evidence["invocationId"], recovered["transitionSequence"]);
    assert_eq!(evidence["role"], "recovery_handler", "{evidence}");
    assert_eq!(evidence["state"], "cancelled", "{evidence}");
    assert_eq!(evidence["recoveryRound"], 1, "{evidence}");
}

fn finalizer_workflow(ordinary: Value, cleanup: Value) -> AssignmentFixture {
    AssignmentFixture::two_invocation_workflow(
        &json!({
            "schemaVersion": 1,
            "steps": {"ordinary": ordinary},
            "finalizers": {"cleanup": cleanup},
        })
        .to_string(),
        true,
    )
}

#[tokio::test]
async fn graceful_cancellation_runs_the_cleanup_for_the_cancelled_outcome() {
    let work = tempfile::tempdir().unwrap();
    let gate = StepGate::new(work.path());
    let witness = work.path().join("cleaned");
    let fixture = finalizer_workflow(
        cmd(gate.command("exit 130")),
        json!({"kind": "cmd", "when": ["cancelled"], "command": {"argv": ["touch", witness]}}),
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    wait_for_step_pid(&gate.pid);
    session
        .cancel_gracefully(&fixture.offer, CANCEL_REQUEST)
        .await;
    session.finish(&fixture.offer, "cancelled").await;

    let finalization = &finish(&session)["outcome"]["finalization"];
    assert_eq!(finalization["trigger"], "cancelled");
    assert_eq!(finalization["finalizers"][0]["state"], "succeeded");
    assert!(witness.is_file());
}

#[tokio::test]
async fn cancelling_before_the_producer_starts_blocks_its_finalizer_consumer() {
    let work = tempfile::tempdir().unwrap();
    let gate = StepGate::new(work.path());
    let workflow = json!({
        "schemaVersion": 1,
        "steps": {
            "hold": cmd(gate.command("exit 130")),
            "produce": {
                "kind": "cmd",
                "dependsOn": ["hold"],
                "command": {"argv": ["sh", "-ec", "printf data > value.txt"]},
                "outputs": {"value": {"kind": "text", "from": "path", "path": "value.txt"}}
            }
        },
        "finalizers": {"cleanup": {
            "kind": "cmd",
            "inputs": {"value": {"ref": "outputs.produce.value"}},
            "command": {"argv": ["false"]}
        }}
    });
    let mut fixture = AssignmentFixture::with_workflow(&workflow.to_string());
    fixture.set_capacity(21, 18, 88_342_528, 3);
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    wait_for_step_pid(&gate.pid);
    session
        .cancel_gracefully(&fixture.offer, CANCEL_REQUEST)
        .await;
    session.finish(&fixture.offer, "cancelled").await;

    assert!(!execution_transitions(&session.observed).any(|payload| {
        let event = &payload["workflowEvent"];
        event["stepId"] == "produce" && matches!(event["to"].as_str(), Some("starting" | "running"))
    }));
    let finalization = &finish(&session)["outcome"]["finalization"];
    assert_eq!(finalization["trigger"], "cancelled");
    let cleanup = &finalization["finalizers"][0];
    assert_eq!(cleanup["state"], "blocked", "{cleanup}");
    assert_eq!(
        cleanup["detail"]["prerequisites"],
        json!([{"kind": "body", "ref": "outputs.produce.value"}])
    );
}

#[tokio::test]
async fn force_cancellation_suppresses_finalizers_and_keeps_an_earlier_graceful_reason() {
    for escalate in [false, true] {
        let work = tempfile::tempdir().unwrap();
        let gate = StepGate::new(work.path());
        let interrupted = work.path().join("interrupted");
        let witness = work.path().join("cleaned");
        let mut command = gate.command(r#"trap "" INT; touch "$4"; read -r release <&3"#);
        command["argv"]
            .as_array_mut()
            .unwrap()
            .push(json!(interrupted));
        let mut fixture =
            finalizer_workflow(cmd(command), cmd(json!({"argv": ["touch", witness]})));
        fixture.offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"] =
            30.into();
        let mut session = fixture.connect(None).await;
        session.start(&fixture.offer).await;
        wait_for_step_pid(&gate.pid);

        if escalate {
            session
                .cancel_gracefully(&fixture.offer, CANCEL_REQUEST)
                .await;
            poll_until(
                "ordinary step to handle graceful cancellation",
                || interrupted.is_file(),
                |seen| *seen,
            );
        }
        session
            .cancel_forcibly(&fixture.offer, CANCEL_REQUEST + 1)
            .await;
        session.finish(&fixture.offer, "cancelled").await;

        let outcome = &finish(&session)["outcome"];
        assert!(outcome["forceAbort"].is_object(), "{outcome}");
        if escalate {
            assert_eq!(outcome["reason"], "user_request", "{outcome}");
        }
        assert!(!witness.exists(), "{outcome}");
        assert!(
            !execution_transitions(&session.observed).any(|payload| {
                let event = &payload["workflowEvent"];
                event["stepId"] == "cleanup" && event["to"] == "starting"
            }),
            "{outcome}"
        );
    }
}

#[tokio::test]
async fn cancellation_after_an_advisory_failure_remains_cancelled() {
    let work = tempfile::tempdir().unwrap();
    let gate = StepGate::new(work.path());
    let mut fixture = AssignmentFixture::two_invocation_workflow(
        &json!({
            "schemaVersion": 1,
            "steps": {
                "advisory": {"kind": "cmd", "failurePolicy": "advisory", "command": {"argv": ["false"]}},
                "hold": {
                    "kind": "cmd",
                    "condition": {"disposition": {"node": "advisory", "is": "failed"}},
                    "command": gate.command("exit 130")
                }
            }
        }).to_string(),
        false,
    );
    fixture.set_small_condition_capacity();
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    wait_for_step_pid(&gate.pid);
    session
        .cancel_gracefully(&fixture.offer, CANCEL_REQUEST)
        .await;
    session.finish(&fixture.offer, "cancelled").await;

    assert_eq!(
        transition(&session, "advisory", "failed")["workflowEvent"]["failurePolicy"],
        "advisory"
    );
    assert_eq!(finish(&session)["outcome"]["reason"], "user_request");
}

#[tokio::test]
async fn graceful_cancellation_during_finalization_preserves_a_running_finalizer() {
    let work = tempfile::tempdir().unwrap();
    let gate = StepGate::new(work.path());
    let fixture = finalizer_workflow(
        cmd(json!({"argv": ["true"]})),
        cmd(gate.command("exit 130")),
    );
    let mut session = fixture.connect(None).await;
    session.start(&fixture.offer).await;
    wait_for_step_pid(&gate.pid);

    let applied = session
        .cancel_gracefully(&fixture.offer, CANCEL_REQUEST)
        .await;
    assert_eq!(
        applied["payload"]["disposition"], "finalizers_preserved",
        "{applied}"
    );
    gate.release();
    session.finish(&fixture.offer, "succeeded").await;
    assert_eq!(
        finish(&session)["outcome"]["finalization"]["finalizers"][0]["state"],
        "succeeded"
    );
}

#[tokio::test]
async fn force_escalation_reaps_a_tree_stage_process_that_ignores_sigint() {
    let work = tempfile::tempdir().unwrap();
    let gate = StepGate::new(work.path());
    let stage = json!({
        "schemaVersion": 1,
        "steps": {"hold": cmd(gate.command(""))}
    })
    .to_string();
    let records = RunRecordStore::start(&[
        TreeFile {
            path: "workflow.yaml",
            bytes: br#"schemaVersion: 1
name: cancellableStage
outcomes: [landed, failed]
steps:
  stage:
    kind: workflow
    workflow: stage.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#,
            executable: false,
        },
        TreeFile {
            path: "stage.yaml",
            bytes: stage.as_bytes(),
            executable: false,
        },
    ])
    .await;
    let mut offer = records.offer_without_source("workflow.yaml");
    offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"] = 30.into();
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    session.start(&offer).await;
    let pid = wait_for_step_pid(&gate.pid);
    assert_eq!(test_kill_process(pid), Ok(()));

    session.cancel_gracefully(&offer, CANCEL_REQUEST).await;
    assert_eq!(test_kill_process(pid), Ok(()));
    session.cancel_forcibly(&offer, CANCEL_REQUEST + 1).await;
    session.finish_tree(&offer, "cancelled").await;
    let _ = poll_until(
        "force-cancelled tree step process to disappear",
        || test_kill_process(pid),
        |state| *state == Err(rustix::io::Errno::SRCH),
    );
}
