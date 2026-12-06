use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use super::assignment::{AssignmentFixture, AssignmentSession};
use super::codex_harness::{CodexProtocol, CodexScript, CodexStandIn, LEAD_THREAD, TURN_ID};
use super::codex_installation::CodexFixture;
use super::harness::{assert_exit, only_recorded_launch};
use super::pi_installation::quote;
use super::runner_agent_login::{AGENT_LOGIN_ID, CODEX_MATERIAL, private_json_answer};
use super::runner_agent_login_setup::{Cloud, authorized, readiness, sync};
use super::runner_harness::assert_frames_omit;
use super::workflow_run::fixture_path_with_host_tools;

const CODEX_VERSION: &str = "0.171.0";

fn isolated_service(home: &Path, command: &mut Command, bin: &Path) {
    command
        .env_clear()
        .env("HOME", home)
        .env("OTEL_SDK_DISABLED", "true")
        .env("PATH", fixture_path_with_host_tools(&[bin]));
    // The HTTP client needs a CA bundle in the Nix sandbox, even for loopback HTTP.
    if let Some(bundle) = std::env::var_os("SSL_CERT_FILE") {
        command.env("SSL_CERT_FILE", bundle);
    }
}

fn assert_accepted(reply: &Value, provider: &str) {
    assert_login_use(reply, provider, Some("accepted"), "ready");
    assert!(reply.get("unansweredChecks").is_none(), "{reply}");
}

fn assert_refused(reply: &Value, provider: &str) {
    assert_login_use(reply, provider, Some("refused"), "refused");
    assert!(reply.get("unansweredChecks").is_none(), "{reply}");
}

fn assert_login_use(reply: &Value, provider: &str, last_use: Option<&str>, state: &str) {
    assert_eq!(provider, "codex");
    let entry = &reply["credentials"]["logins"][0];
    assert_eq!(entry["state"], "delivered", "{reply}");
    assert_eq!(
        entry.get("lastUse"),
        last_use.map(Value::from).as_ref(),
        "{reply}"
    );
    assert_eq!(entry["runnerState"], state, "{reply}");
}

fn assert_unanswered(reply: &Value, provider: &str, cause: &str) {
    assert_login_use(reply, provider, None, "unverified");
    assert_eq!(
        reply["unansweredChecks"],
        json!([{"provider": provider, "cause": cause}]),
        "{reply}"
    );
}

#[test]
fn codex_that_cannot_start_reports_a_start_failure() {
    let executable = CodexFixture::with_execution(CODEX_VERSION);
    let cloud = Cloud::new(Vec::new());
    let runner = cloud.serve_with(None, |home, command| {
        isolated_service(home, command, executable.path_directory());
    });
    assert!(!executable.recorded_probes().is_empty());
    let program = fs::read_link(executable.path_directory().join("codex")).unwrap();
    fs::remove_file(program).unwrap();

    cloud.status(vec![authorized("codex", AGENT_LOGIN_ID, 1)]);
    assert_unanswered(&sync(&runner, 0), "codex", "start_failed");
}

#[test]
fn codex_turns_report_acceptance_refusal_and_overload() {
    let executable = CodexFixture::with_execution(CODEX_VERSION);
    for (scenario, exit) in [
        ("login-check-accepted", 0),
        ("login-check-refused", 1),
        ("login-check-overloaded", 0),
    ] {
        let cloud = Cloud::new(Vec::new());
        let runner = cloud.serve_with(None, |home, command| {
            isolated_service(home, command, executable.path_directory());
            command
                .env("CODEX_FIXTURE_HELPER", std::env::current_exe().unwrap())
                .env("CODEX_LOCAL_VERSION", CODEX_VERSION)
                .env("CODEX_LOCAL_SCENARIO", scenario);
        });
        cloud.status(vec![authorized("codex", AGENT_LOGIN_ID, 1)]);
        let reply = sync(&runner, exit);
        match scenario {
            "login-check-accepted" => assert_accepted(&reply, "codex"),
            "login-check-refused" => assert_refused(&reply, "codex"),
            _ => assert_unanswered(&reply, "codex", "harness_error"),
        }
    }
}

fn codex_failed_turn(error: &str) -> CodexScript {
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

async fn sync_assignment_login(
    session: &AssignmentSession,
    exit: i32,
    forbidden: &[&str],
) -> Value {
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
    assert_exit(&output, exit);
    for value in forbidden {
        assert!(!String::from_utf8_lossy(&output.stdout).contains(value));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(value));
    }
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    if reply["credentialMode"] == "host" {
        assert!(reply.get("unansweredChecks").is_none(), "{reply}");
    } else {
        assert_eq!(
            reply["unansweredChecks"],
            json!([{"provider": "codex", "cause": "harness_error"}])
        );
    }
    reply
}

#[tokio::test]
async fn assignment_codex_turns_report_only_answered_uses_of_the_delivered_login() {
    for (narrow_step, host_step) in [(false, false), (true, false), (false, true)] {
        let mut workflow = json!({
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
        if narrow_step {
            workflow["steps"]["codex"]["environmentPassthrough"] = json!([]);
        }
        let fixture = AssignmentFixture::with_workflow_files(
            &workflow.to_string(),
            &[("system.md", "fixture instructions")],
        );
        let selection = tempfile::tempdir().unwrap();
        // Codex still needs its default home to exist when the workflow omits CODEX_HOME.
        let service_codex_home = selection.path().join(".codex");
        fs::create_dir(&service_codex_home).unwrap();
        let active = selection.path().join("assignment-codex");
        let probe = CodexStandIn::new(&codex_failed_turn("rateLimitExceeded"));
        // Sync folds in the assignment's report, then runs a check of its own. Give the
        // check no answer so only a real assignment can establish or change last use.
        let execution = format!(
            r#"if [ -n "${{USEFUL_SOURCE_COMMIT_OID:-}}" ]; then
    exec {} "$@"
fi
exec {} "$@""#,
            quote(active.to_str().unwrap()),
            quote(probe.path_directory().join("codex").to_str().unwrap()),
        );
        let program =
            CodexFixture::with_execution_and_capability_hook(CODEX_VERSION, &execution, None);
        let encoded = STANDARD.encode(CODEX_MATERIAL);
        let delivery = private_json_answer(&json!({
            "schemaVersion": 1, "provider": "codex", "credentialId": AGENT_LOGIN_ID,
            "generation": 1, "recordSchemaVersion": 1, "material": encoded
        }));
        let status = private_json_answer(&json!({
            "schemaVersion": 2, "credentials": [authorized("codex", AGENT_LOGIN_ID, 1)]
        }));
        let mut session = fixture
            .connect_answering_and_configuring(
                move |route, _| match route {
                    b"/v1/runner/credentials/login" => Some(
                        private_json_answer(&json!({
                            "schemaVersion": 1, "credentialId": AGENT_LOGIN_ID, "generation": 1
                        }))
                        .into(),
                    ),
                    b"/v1/runner/credentials/status" => Some(status.clone().into()),
                    b"/v1/runner/credentials/delivery" => Some(delivery.clone().into()),
                    _ => None,
                },
                |command| {
                    isolated_service(selection.path(), command, program.path_directory());
                    if host_step {
                        command.env("CODEX_HOME", &service_codex_home);
                    }
                },
            )
            .await;
        let home = session
            .state_directory()
            .join(".runner-agent-login/codex-logins")
            .join(AGENT_LOGIN_ID);
        let material: Value = serde_json::from_str(CODEX_MATERIAL).unwrap();
        let token = material["tokens"]["access_token"].as_str().unwrap();
        let forbidden = [token, encoded.as_str(), home.to_str().unwrap()];
        let initial = sync_assignment_login(&session, 0, &forbidden).await;
        assert_login_use(&initial, "codex", None, "unverified");
        assert_eq!(
            fs::read_to_string(home.join("auth.json")).unwrap(),
            CODEX_MATERIAL
        );
        let mut last_refusal = None;
        let cases = if narrow_step || host_step {
            &[None][..]
        } else {
            &[
                None,
                Some(("unauthorized", "unauthorized")),
                Some(("rateLimitExceeded", "rate_limited")),
            ]
        };

        for (number, failure) in (10..).step_by(10).zip(cases.iter().copied()) {
            let script =
                failure.map_or_else(CodexScript::response, |(error, _)| codex_failed_turn(error));
            let codex = CodexStandIn::new(&script);
            symlink(codex.path_directory().join("codex"), &active).unwrap();
            let mut offer = fixture.offer.clone();
            offer["messageId"] = format!("cmsg_{number:026}").into();
            let payload = &mut offer["payload"];
            payload["effectId"] = format!("eff_{number:026}").into();
            payload["assignmentId"] = format!("asn_{number:026}").into();
            payload["attemptId"] = format!("atm_{number:026}").into();
            payload["runId"] = format!("run_{number:026}").into();
            if host_step {
                payload["credentialMode"] = "host".into();
            }
            session.start_numbered(&offer, number + 1).await;
            if let Some((_, error)) = failure {
                let failed = session
                    .expect_matching(&offer, "execution_transition", |frame| {
                        let event = &frame["payload"]["workflowEvent"];
                        event["eventType"] == "step_state_changed" && event["to"] == "failed"
                    })
                    .await;
                assert_eq!(failed["payload"]["diagnostic"]["harnessError"], error);
            }
            let outcome = if failure.is_some() {
                "failed"
            } else {
                "succeeded"
            };
            session.finish(&offer, outcome).await;
            session.wait_for_idle().await;
            fs::remove_file(&active).unwrap();

            let launch = only_recorded_launch(codex.launches());
            let offered_home = launch
                .process
                .environment
                .iter()
                .find_map(|(name, value)| (name == "CODEX_HOME").then_some(Path::new(value)));
            // A login refused at its last use is set aside: the next step starts without it.
            let expected_home = if host_step {
                Some(service_codex_home.as_path())
            } else {
                (!narrow_step && last_refusal.is_none()).then_some(home.as_path())
            };
            assert_eq!(offered_home, expected_home);

            let reply =
                sync_assignment_login(&session, i32::from(failure.is_some()), &forbidden).await;
            let entry = readiness(&reply, "codex");
            if host_step {
                assert_eq!(reply["credentialMode"], "host", "{reply}");
                assert_eq!(entry["state"], "foreign_login", "{entry}");
                assert!(entry.get("lastUse").is_none(), "{entry}");
            } else if narrow_step {
                assert_login_use(&reply, "codex", None, "unverified");
            } else if failure.is_none() {
                assert_login_use(&reply, "codex", Some("accepted"), "ready");
            } else {
                assert_login_use(&reply, "codex", Some("refused"), "refused");
                let refused_at = reply["credentials"]["logins"][0]["lastUseAt"]
                    .as_str()
                    .unwrap();
                if let Some(previous) = &last_refusal {
                    assert_eq!(refused_at, previous);
                }
                last_refusal = Some(refused_at.to_owned());
            }
        }
        session.flush_observations().await;
        assert_frames_omit(&session, &forbidden);
        session.signal_stop();
        assert_eq!(session.wait_for_exit().await.code(), Some(0));
        let log = fs::read_to_string(session.log_path()).unwrap();
        for value in forbidden {
            assert!(!log.contains(value), "runner log exposed the login");
        }
        // The private installation record identifies the login without storing its material.
        let retained = session.state_directory().join(".runner-agent-logins.json");
        let retained = fs::read_to_string(retained).unwrap();
        for value in [token, &encoded] {
            assert!(
                !retained.contains(value),
                "readiness record exposed the login"
            );
        }
    }
}
