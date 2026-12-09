use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use super::assignment::{AssignmentFixture, AssignmentSession};
use super::codex_harness::{CodexProtocol, CodexScript, CodexStandIn, LEAD_THREAD, TURN_ID};
use super::harness::{assert_exit, only_recorded_launch};
use super::pi_installation::quote;
use super::runner_agent_login::private_json_answer;
use super::runner_harness::assert_frames_omit;
use super::sign_in::{
    CodexDeviceProgram, DeviceOutcome, GENERATION, SESSION_ID, SIGN_IN_ID, SignInCloud,
};
use super::workflow_run::fixture_path_with_host_tools;

fn isolated_service(home: &Path, command: &mut Command, bin: &Path) {
    command
        .env_clear()
        .env("HOME", home)
        .env("OTEL_SDK_DISABLED", "true")
        .env("PATH", fixture_path_with_host_tools(&[bin]));
    if let Some(bundle) = std::env::var_os("SSL_CERT_FILE") {
        command.env("SSL_CERT_FILE", bundle);
    }
}

pub(super) fn codex_failed_turn(error: &str) -> CodexScript {
    let mut protocol = CodexProtocol::default();
    protocol.turn.push(
        json!({
            "method": "turn/completed",
            "params": {
                "threadId": LEAD_THREAD,
                "turn": {
                    "id": TURN_ID,
                    "items": [],
                    "status": "failed",
                    "error": {"message": "fixture provider error", "codexErrorInfo": error}
                }
            }
        })
        .into(),
    );
    CodexScript {
        protocol: Some(protocol),
        ..CodexScript::response()
    }
}

#[tokio::test]
async fn assignment_codex_turns_report_only_answered_uses_of_the_sign_in() {
    let workflow = json!({
        "schemaVersion": 1,
        "environmentPassthrough": ["CODEX_HOME"],
        "agentProfiles": {
            "codex": {"harness": {
                "kind": "codex", "config": {"model": "fixture/codex", "effort": "high"}
            }}
        },
        "steps": {
            "codex": {
                "kind": "agent",
                "agent": {
                    "profile": "codex",
                    "systemPrompt": "system.md",
                    "message": {"text": [{"file": "system.md"}]}
                }
            }
        }
    });
    let fixture = AssignmentFixture::with_workflow_files(
        &workflow.to_string(),
        &[("system.md", "fixture instructions")],
    );
    for (error, diagnostic, last_use) in [
        (None, None, Some("accepted")),
        (Some("unauthorized"), Some("unauthorized"), Some("refused")),
        (
            Some("usageLimitExceeded"),
            Some("usage_limit_exceeded"),
            Some("exhausted"),
        ),
        (Some("rateLimitExceeded"), Some("rate_limited"), None),
    ] {
        let script = error.map_or_else(CodexScript::response, codex_failed_turn);
        let codex = CodexStandIn::new(&script);
        let device = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
        let selection = tempfile::tempdir().unwrap();
        fs::create_dir(selection.path().join(".codex")).unwrap();
        let program = selection.path().join("codex");
        fs::write(
            &program,
            format!(
                r#"#!/bin/sh
case "$1" in
    login) exec {device} "$@" ;;
    *) exec {app_server} "$@" ;;
esac
"#,
                app_server = quote(codex.path_directory().join("codex").to_str().unwrap()),
                device = quote(device.path_directory().join("codex").to_str().unwrap()),
            ),
        )
        .unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let cloud = SignInCloud::session("codex", "device_code");
        let reports = cloud.clone();
        let mut session = fixture
            .connect_answering_and_configuring(
                move |route, request| match route {
                    b"/v1/runner/credentials/sign-in" => Some(
                        private_json_answer(&json!({
                            "schemaVersion": 1, "signInId": SIGN_IN_ID, "generation": GENERATION
                        }))
                        .into(),
                    ),
                    _ => cloud.answer(request),
                },
                |command| isolated_service(selection.path(), command, selection.path()),
            )
            .await;

        let initial = sync_sign_in(&session, &reports, None, None).await;
        assert!(initial.is_none());
        device.approve();
        let held = reports.clone();
        tokio::task::spawn_blocking(move || held.wait_for_report("signIns", "signed_in"))
            .await
            .unwrap();
        let home = session
            .state_directory()
            .join(".runner-agent-login/sign-ins")
            .join(SESSION_ID);

        session.start(&fixture.offer).await;
        if let Some(diagnostic) = diagnostic {
            let failed = session
                .expect_matching(&fixture.offer, "execution_transition", |frame| {
                    let event = &frame["payload"]["workflowEvent"];
                    event["eventType"] == "step_state_changed" && event["to"] == "failed"
                })
                .await;
            assert_eq!(failed["payload"]["diagnostic"]["harnessError"], diagnostic);
        }
        let outcome = if error.is_some() {
            "failed"
        } else {
            "succeeded"
        };
        session.finish(&fixture.offer, outcome).await;
        session.wait_for_idle().await;
        let launch = only_recorded_launch(codex.launches());
        let offered_home = launch
            .process
            .environment
            .iter()
            .find_map(|(name, value)| (name == "CODEX_HOME").then_some(Path::new(value)));
        assert_eq!(offered_home, Some(home.as_path()), "{error:?}");
        sync_sign_in(&session, &reports, Some(&home), last_use).await;
        session.flush_observations().await;
        assert_frames_omit(&session, &[home.to_str().unwrap()]);
    }
}

async fn sync_sign_in(
    session: &AssignmentSession,
    reports: &SignInCloud,
    home: Option<&Path>,
    last_use: Option<&str>,
) -> Option<Value> {
    let config = session.config_path().to_owned();
    let output = tokio::task::spawn_blocking(move || {
        super::poll_until(
            "sync against the live runner",
            || super::run(&["runner", "sync", "--json", "--config", &config]),
            |output| output.status.code() != Some(4),
        )
    })
    .await
    .unwrap();
    let needs_attention = matches!(last_use, Some("refused" | "exhausted"));
    assert_exit(&output, i32::from(needs_attention));
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    let entry = reply["credentials"]["signIns"]
        .as_array()
        .and_then(|entries| entries.first());
    if let Some(home) = home {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(home.to_str().unwrap()));
        let entry = entry.unwrap();
        assert_eq!(entry["id"], SIGN_IN_ID, "{reply}");
        assert_eq!(entry["generation"], GENERATION, "{reply}");
        assert_eq!(
            entry.get("lastUse"),
            last_use.map(Value::from).as_ref(),
            "{reply}"
        );
        let requests = reports.requests();
        let report = requests.last().unwrap()["signIns"]
            .as_array()
            .unwrap()
            .first()
            .unwrap();
        assert_eq!(report["id"], SIGN_IN_ID, "{report}");
        assert_eq!(report["generation"], GENERATION, "{report}");
        assert_eq!(
            report.get("lastUse"),
            last_use.map(Value::from).as_ref(),
            "{report}"
        );
    }
    entry.cloned()
}
