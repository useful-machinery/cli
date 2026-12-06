use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use super::runner_agent_login::ServedRunner;
use super::sign_in::{
    CODE, GENERATION, LOGIN_EXPIRES_AT, MALFORMED_CODE, Outage, RENEWAL_ID, SESSION_ID, SIGN_IN_ID,
    SignInCloud, SignInProgram,
};
use super::{http_response, poll_until, run};

fn start(cloud: &SignInCloud, program: Option<&SignInProgram>) -> ServedRunner {
    let cloud = cloud.clone();
    let runner = ServedRunner::start(
        move |request| {
            cloud
                .answer(request)
                .unwrap_or_else(|| http_response("404 Not Found", None, b"").into())
        },
        Some("cloud"),
        |_, command| {
            if let Some(program) = program {
                command.env("PATH", program.path_directory());
            }
            command
                .env("CLAUDE_CODE_OAUTH_TOKEN", "ambient-oauth-token")
                .env("ANTHROPIC_API_KEY", "ambient-api-key")
                .env("CLAUDE_CODE_CLOUD_SELECTORS", "ambient-selectors")
                .env("CLAUDE_CODE_USE_BEDROCK", "1");
        },
    );
    let _ = runner.sync();
    runner
}

#[test]
fn signs_in_with_a_sealed_code_and_reports_the_cloud_generation() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    cloud.submit(CODE);

    let (staging, _, credentials) = program.environment();
    assert_eq!(
        staging.file_name().unwrap().to_str().unwrap(),
        format!(".staging-{SESSION_ID}")
    );
    assert_eq!(credentials, ["", "", "", ""]);

    let completed = cloud.wait_for_report("sessions", "completed");
    assert_eq!(completed.as_object().unwrap().len(), 2);
    let held = cloud.wait_for_report("signIns", "signed_in");
    assert_eq!(held["id"], SIGN_IN_ID);
    assert_eq!(held["generation"], GENERATION);
    assert_eq!(held["loginExpiresAt"], LOGIN_EXPIRES_AT);
    let destination = staging.parent().unwrap().join(SIGN_IN_ID);
    assert_eq!(
        fs::metadata(destination).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!staging.exists());
    assert!(!runner.stderr().contains(CODE));
    assert!(
        !serde_json::to_string(&cloud.requests())
            .unwrap()
            .contains(CODE)
    );
}

#[test]
fn signed_out_sign_ins_fail_sync_and_are_visible_without_paths() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    cloud.submit(CODE);
    cloud.wait_for_report("signIns", "signed_in");
    let (staging, _, _) = program.environment();
    let directory = staging.with_file_name(SIGN_IN_ID);
    fs::remove_file(directory.join("signed-in")).unwrap();

    let synced = super::runner_agent_login_setup::sync(&runner, 1);
    let held = cloud.wait_for_report("signIns", "signed_out");
    assert_eq!(held["id"], SIGN_IN_ID);
    assert!(held.get("loginExpiresAt").is_none());
    let sign_ins = synced["credentials"]["signIns"].as_array().unwrap();
    assert_eq!(sign_ins.len(), 1);
    assert_eq!(sign_ins[0]["id"], SIGN_IN_ID);
    assert_eq!(sign_ins[0]["state"], "signed_out");
    assert_eq!(sign_ins[0]["generation"], GENERATION);

    let config = &runner.fixture.config;
    let text = run(&["runner", "sync", "--config", config]);
    assert_eq!(text.status.code(), Some(1));
    let doctor = run(&[
        "runner",
        "doctor",
        "--json",
        "--check",
        "credentials.readiness",
        "--config",
        config,
    ]);
    for output in [
        synced.to_string(),
        String::from_utf8(runner.status().stdout).unwrap(),
        String::from_utf8(text.stdout).unwrap(),
        String::from_utf8(doctor.stdout).unwrap(),
    ] {
        assert!(output.contains(SIGN_IN_ID), "{output}");
        assert!(output.contains("signed_out"), "{output}");
        assert!(!output.contains(directory.to_str().unwrap()), "{output}");
    }
}

#[test]
fn a_removed_sign_in_is_logged_out_only_after_cloud_answers() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    cloud.submit(CODE);
    cloud.wait_for_report("signIns", "signed_in");
    let (staging, _, _) = program.environment();
    let directory = staging.with_file_name(SIGN_IN_ID);

    for outage in [Outage::Disconnected, Outage::NotFound] {
        cloud.set_outage(Some(outage));
        cloud.disconnect_sign_in();
        let _ = runner.sync();
        assert!(directory.join("signed-in").is_file());
        assert!(program.logouts().is_empty());
    }
    cloud.set_outage(None);
    let _ = runner.sync();
    assert!(!directory.exists());
    assert_eq!(program.logouts(), [directory]);
    let _ = runner.sync();
    assert_eq!(
        cloud.requests().last().unwrap()["signIns"],
        serde_json::json!([])
    );
}

#[test]
fn a_renewal_replaces_the_directory_at_clouds_new_generation() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    cloud.submit(CODE);
    cloud.wait_for_report("signIns", "signed_in");
    let (first_staging, _, _) = program.environment();
    let directory = first_staging.with_file_name(SIGN_IN_ID);
    let previous_inode = fs::metadata(&directory).unwrap().ino();

    cloud.renew();
    let _ = runner.sync();
    cloud.submit(CODE);
    let renewed =
        cloud.wait_for_matching("signIns", |report| report["generation"] == GENERATION + 1);
    assert_eq!(renewed["id"], SIGN_IN_ID);
    assert_eq!(renewed["state"], "signed_in");
    assert_ne!(fs::metadata(&directory).unwrap().ino(), previous_inode);
    assert!(
        !first_staging
            .with_file_name(format!(".previous-{RENEWAL_ID}"))
            .exists()
    );
}

#[test]
fn sync_lists_each_sign_ins_last_use_and_fails_only_for_a_pending_reset_or_refusal() {
    use super::runner_agent_login::{SYNC, ScriptedControlSocket};
    use serde_json::json;

    let other = "rsi_00000000000000000000000002";
    let used_at = "2026-02-01T01:00:00Z";
    for (last_use, reset, exit) in [
        ("refused", None, 1),
        ("exhausted", None, 1),
        ("exhausted", Some(LOGIN_EXPIRES_AT), 1),
        ("exhausted", Some("2026-02-01T02:00:00Z"), 0),
    ] {
        let mut sign_in = json!({
            "id": SIGN_IN_ID, "generation": GENERATION, "state": "signed_in",
            "lastUse": last_use, "lastUseAt": used_at,
        });
        if let Some(reset) = reset {
            sign_in["resetsAt"] = json!(reset);
        }
        let reply = json!({
            "schemaVersion": 1, "outcome": "synced", "credentials": {
                "updatedAt": used_at,
                "providers": [],
                "logins": [],
                "signIns": [
                    sign_in,
                    {"id": other, "generation": 1, "state": "signed_in", "lastUse": "accepted", "lastUseAt": used_at}
                ],
            },
        });
        let mut response = serde_json::to_vec(&reply).unwrap();
        response.push(b'\n');
        let (text, _) = ScriptedControlSocket::run(SYNC, response.clone(), &[]);
        assert_eq!(text.status.code(), Some(exit), "{text:?}");
        let text = String::from_utf8(text.stdout).unwrap();
        for (id, last_use) in [(SIGN_IN_ID, last_use), (other, "accepted")] {
            assert!(
                text.lines()
                    .any(|line| line.contains(id) && line.contains(last_use)),
                "{text}"
            );
        }
        let (json, _) = ScriptedControlSocket::run(SYNC, response, &["--json"]);
        assert_eq!(json.status.code(), Some(exit), "{json:?}");
        let output: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(
            output["credentials"]["signIns"],
            reply["credentials"]["signIns"]
        );
    }
}

#[test]
fn reports_a_rejected_code_without_logging_it() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    let wrong_code = "provider-fixture-rejected-code";
    cloud.submit(wrong_code);
    let failure = cloud.wait_for_report("sessions", "failed");
    assert_eq!(failure["failureReason"], "code_rejected");
    assert!(!runner.stderr().contains(wrong_code));
    assert!(
        !serde_json::to_string(&cloud.requests())
            .unwrap()
            .contains(wrong_code)
    );
}

#[test]
fn reports_a_malformed_code_as_rejected_while_claude_keeps_running() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    cloud.submit(MALFORMED_CODE);

    let failure = cloud.wait_for_report("sessions", "failed");
    assert_eq!(failure["failureReason"], "code_rejected");
    let (_, pid, _) = program.environment();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    poll_until(
        "the sign-in process to go away",
        || rustix::process::test_kill_process(pid).is_ok(),
        |running| !running,
    );
    assert!(!runner.stderr().contains(MALFORMED_CODE));
    assert!(
        !serde_json::to_string(&cloud.requests())
            .unwrap()
            .contains(MALFORMED_CODE)
    );
}

#[test]
fn reports_when_claude_is_unavailable_or_exits_before_the_address() {
    let program = SignInProgram::new(true);
    for (program, expected) in [
        (None, "program_unavailable"),
        (Some(&program), "start_failed"),
    ] {
        let cloud = SignInCloud::starting();
        let _runner = start(&cloud, program);
        let failure = cloud.wait_for_report("sessions", "failed");
        assert_eq!(failure["failureReason"], expected);
    }
}

#[test]
fn a_dropped_session_stops_claude_and_removes_its_staging_directory() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let _runner = start(&cloud, Some(&program));
    cloud.wait_for_report("sessions", "awaiting_code");
    let (staging, pid, _) = program.environment();
    assert!(staging.is_dir());
    assert!(
        rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap()).is_ok()
    );

    cloud.drop_session();

    poll_until(
        "the sign-in process and its staging directory to go away",
        || {
            (
                staging.exists(),
                rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid).unwrap())
                    .is_ok(),
            )
        },
        |(staging, running)| !staging && !running,
    );
}
