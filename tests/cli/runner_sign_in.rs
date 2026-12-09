use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use super::runner_agent_login::ServedRunner;
use super::sign_in::{
    CODE, ClaudeLoginExit, CodexBrowserProgram, CodexDeviceProgram, DEVICE_ADDRESS, DEVICE_CODE,
    DeviceOutcome, GENERATION, LOGIN_EXPIRES_AT, MALFORMED_CODE, Outage, RENEWAL_ID, SESSION_ID,
    SIGN_IN_ID, SignInCloud, SignInProgram,
};
use super::{http_response, poll_until, run};

fn start(cloud: &SignInCloud, program: Option<&SignInProgram>) -> ServedRunner {
    start_with_path(
        cloud,
        program.map(SignInProgram::path_directory),
        &[
            ("CLAUDE_CODE_OAUTH_TOKEN", "ambient-oauth-token"),
            ("ANTHROPIC_API_KEY", "ambient-api-key"),
            ("CLAUDE_CODE_CLOUD_SELECTORS", "ambient-selectors"),
            ("CLAUDE_CODE_USE_BEDROCK", "1"),
        ],
    )
}

fn start_with_path(
    cloud: &SignInCloud,
    path: Option<&Path>,
    environment: &[(&str, &str)],
) -> ServedRunner {
    let cloud = cloud.clone();
    let runner = ServedRunner::start(
        move |request| {
            cloud
                .answer(request)
                .unwrap_or_else(|| http_response("404 Not Found", None, b"").into())
        },
        Some("cloud"),
        |_, command| {
            if let Some(path) = path {
                command.env("PATH", path);
            }
            command.envs(environment.iter().copied());
        },
    );
    let _ = runner.sync();
    runner
}

fn start_codex_device(cloud: &SignInCloud, program: Option<&CodexDeviceProgram>) -> ServedRunner {
    start_with_path(
        cloud,
        program.map(CodexDeviceProgram::path_directory),
        &[
            ("OPENAI_API_KEY", "ambient-openai-key"),
            ("CODEX_HOME", "/ambient-codex-home"),
        ],
    )
}

// SC-SIGNIN-14
#[test]
fn codex_device_sign_in_waits_for_approval_and_installs_the_login() {
    let cloud = SignInCloud::session("codex", "device_code");
    let program = CodexDeviceProgram::new(DeviceOutcome::SignedIn);
    let runner = start_codex_device(&cloud, Some(&program));

    let awaiting = cloud.wait_for_matching("sessions", |_| true);
    assert_eq!(awaiting["state"], "awaiting_approval", "{awaiting}");
    assert_eq!(awaiting["authorizationUrl"], DEVICE_ADDRESS);
    assert_eq!(awaiting["userCode"], DEVICE_CODE);
    assert!(awaiting.get("runnerPublicKey").is_none());
    let (directory, api_key, codex_home) = program.environment();
    assert_eq!(directory.file_name().unwrap(), SESSION_ID);
    assert_eq!(api_key, "");
    let codex_home = Path::new(&codex_home);
    assert!(codex_home.is_absolute(), "{codex_home:?}");
    assert_eq!(codex_home.canonicalize().unwrap(), directory);
    assert_eq!(
        fs::read_to_string(directory.join("config.toml")).unwrap(),
        "cli_auth_credentials_store = \"file\"\n"
    );
    assert!(!directory.join("auth.json").exists());

    program.approve();
    let completed = cloud.wait_for_report("sessions", "completed");
    assert_eq!(completed.as_object().unwrap().len(), 2);
    let held = cloud.wait_for_report("signIns", "signed_in");
    assert_eq!(held["generation"], GENERATION);
    let synced = super::runner_agent_login_setup::sync(&runner, 0);
    let sign_ins = synced["credentials"]["signIns"].as_array().unwrap();
    assert_eq!(sign_ins.len(), 1);
    assert_eq!(sign_ins[0]["id"], SIGN_IN_ID);
    assert_eq!(sign_ins[0]["generation"], GENERATION);
    assert_eq!(sign_ins[0]["provider"], "codex");
    assert_eq!(sign_ins[0]["state"], "signed_in");
    assert!(directory.join("auth.json").is_file());
    assert_eq!(
        fs::metadata(directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!runner.stderr().contains(DEVICE_CODE));
}

#[test]
fn codex_device_sign_in_reports_installation_and_start_failures() {
    let silent = CodexDeviceProgram::new(DeviceOutcome::NoPrompt);
    for (program, expected) in [
        (None, "program_unavailable"),
        (Some(&silent), "start_failed"),
    ] {
        let cloud = SignInCloud::session("codex", "device_code");
        let _runner = start_codex_device(&cloud, program);
        let failure = cloud.wait_for_report("sessions", "failed");
        assert_eq!(failure["failureReason"], expected);
    }
}

#[test]
fn codex_device_sign_in_reports_incomplete_when_approval_leaves_no_login() {
    for outcome in [DeviceOutcome::SignedOut, DeviceOutcome::Refused] {
        let cloud = SignInCloud::session("codex", "device_code");
        let program = CodexDeviceProgram::new(outcome);
        let _runner = start_codex_device(&cloud, Some(&program));
        let awaiting = cloud.wait_for_matching("sessions", |_| true);
        assert_eq!(awaiting["state"], "awaiting_approval", "{awaiting}");
        program.approve();
        let failure = cloud.wait_for_report("sessions", "failed");
        assert_eq!(failure["failureReason"], "sign_in_incomplete");
    }
}

fn browser_prompt(cloud: &SignInCloud, id: &str) -> (String, url::Url) {
    let awaiting = cloud.wait_for_matching("sessions", |report| report["id"] == id);
    assert_eq!(awaiting["state"], "awaiting_code", "{awaiting}");
    assert!(awaiting["runnerPublicKey"].is_string());
    assert!(awaiting.get("userCode").is_none());
    let authorization = awaiting["authorizationUrl"].as_str().unwrap().to_owned();
    let url = url::Url::parse(&authorization).unwrap();
    assert_eq!(url.host_str(), Some("auth.openai.com"));
    let (_, address) = url
        .query_pairs()
        .find(|(key, _)| key == "redirect_uri")
        .unwrap();
    let callback = url::Url::parse(&address).unwrap();
    assert_eq!(callback.host_str(), Some("localhost"));
    assert_eq!(callback.path(), "/auth/callback");
    (authorization, callback)
}

fn start_codex_browser(cloud: &SignInCloud, program: &CodexBrowserProgram) -> ServedRunner {
    start_with_path(cloud, Some(program.path_directory()), &[])
}

// SC-SIGNIN-15
#[test]
fn codex_browser_sign_in_requests_the_callback_and_installs_the_login() {
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let cloud = SignInCloud::session("codex", "browser");
    let program = CodexBrowserProgram::new();
    program.set_redirect(
        SESSION_ID,
        &format!(
            "http://127.0.0.1:{}/success",
            other.local_addr().unwrap().port()
        ),
    );
    let runner = start_codex_browser(&cloud, &program);
    let (authorization, mut callback) = browser_prompt(&cloud, SESSION_ID);
    callback.set_host(Some("127.0.0.1")).unwrap();
    callback.set_query(Some("code=approved&state=fixture%2Dstate"));
    cloud.submit_to(SESSION_ID, &authorization, callback.as_str());

    assert_eq!(
        cloud.wait_for_report("sessions", "completed")["id"],
        SESSION_ID
    );
    assert_eq!(
        program.request(SESSION_ID).as_deref(),
        Some("GET /auth/callback?code=approved&state=fixture%2Dstate HTTP/1.1")
    );
    assert_eq!(
        cloud.wait_for_report("signIns", "signed_in")["id"],
        SIGN_IN_ID
    );
    assert!(!runner.stderr().contains("code=approved"));
    assert_eq!(
        other.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

// SC-SIGNIN-15
#[test]
fn codex_browser_sign_in_finishes_the_local_success_page_without_forwarding_its_query() {
    let cloud = SignInCloud::session("codex", "browser");
    let program = CodexBrowserProgram::new();
    let runner = start_codex_browser(&cloud, &program);
    let (authorization, mut callback) = browser_prompt(&cloud, SESSION_ID);
    callback.set_host(Some("127.0.0.1")).unwrap();
    callback.set_query(Some("code=approved-local&state=fixture%2Dstate"));
    cloud.submit_to(SESSION_ID, &authorization, callback.as_str());
    assert_eq!(
        cloud.wait_for_report("sessions", "completed")["id"],
        SESSION_ID
    );
    assert_eq!(
        program.request(SESSION_ID).as_deref(),
        Some("GET /auth/callback?code=approved-local&state=fixture%2Dstate HTTP/1.1")
    );
    assert_eq!(
        program.completion_request(SESSION_ID).as_deref(),
        Some("GET /success HTTP/1.1")
    );
    assert!(!runner.stderr().contains("fixture-token"));
}

#[test]
fn codex_browser_sign_in_ignores_a_non_loopback_redirect_on_the_callback_port() {
    let cloud = SignInCloud::session("codex", "browser");
    let program = CodexBrowserProgram::new();
    let _runner = start_codex_browser(&cloud, &program);
    let (authorization, mut callback) = browser_prompt(&cloud, SESSION_ID);
    program.set_redirect(
        SESSION_ID,
        &format!("http://localhost.:{}/success", callback.port().unwrap()),
    );
    callback.set_query(Some("code=approved&state=fixture-state"));
    cloud.submit_to(SESSION_ID, &authorization, callback.as_str());
    assert_eq!(
        cloud.wait_for_report("sessions", "completed")["id"],
        SESSION_ID
    );
    assert_eq!(program.completion_request(SESSION_ID), None);
}

// SC-SIGNIN-15
#[test]
fn codex_browser_sign_in_rejects_an_address_outside_its_callback_without_requesting_it() {
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    for mismatch in ["host", "port", "path", "user information"] {
        let cloud = SignInCloud::session("codex", "browser");
        let program = CodexBrowserProgram::new();
        let _runner = start_codex_browser(&cloud, &program);
        let (authorization, mut callback) = browser_prompt(&cloud, SESSION_ID);
        match mismatch {
            "host" => callback.set_host(Some("localhost.")).unwrap(),
            "port" => callback
                .set_port(Some(other.local_addr().unwrap().port()))
                .unwrap(),
            "path" => callback.set_path("/wrong/callback"),
            "user information" => callback.set_username("not-allowed").unwrap(),
            _ => panic!("unexpected fixture mismatch {mismatch}"),
        }
        callback.set_query(Some("code=approved&state=fixture-state"));
        cloud.submit_to(SESSION_ID, &authorization, callback.as_str());
        assert_eq!(
            cloud.wait_for_report("sessions", "failed")["failureReason"],
            "code_rejected"
        );
        assert_eq!(program.request(SESSION_ID), None, "{mismatch}");
        assert_eq!(
            other.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn codex_browser_sign_in_reports_a_rejected_callback() {
    let cloud = SignInCloud::session("codex", "browser");
    let program = CodexBrowserProgram::new();
    let _runner = start_codex_browser(&cloud, &program);
    let (authorization, mut callback) = browser_prompt(&cloud, SESSION_ID);
    callback.set_query(Some("code=refused&state=fixture-state"));
    cloud.submit_to(SESSION_ID, &authorization, callback.as_str());
    assert_eq!(
        cloud.wait_for_report("sessions", "failed")["failureReason"],
        "code_rejected"
    );
    assert_eq!(
        program.request(SESSION_ID).as_deref(),
        Some("GET /auth/callback?code=refused&state=fixture-state HTTP/1.1")
    );
}

#[test]
fn codex_browser_sign_ins_wait_for_the_previous_browser_while_device_sign_in_proceeds() {
    let cloud = SignInCloud::session("codex", "browser");
    let program = CodexBrowserProgram::new();
    let _runner = start_codex_browser(&cloud, &program);
    browser_prompt(&cloud, SESSION_ID);
    let device = "rss_00000000000000000000000004";
    cloud.add_codex_session(RENEWAL_ID, "rsi_00000000000000000000000003", "browser");
    cloud.add_codex_session(device, "rsi_00000000000000000000000004", "device_code");
    let approval = cloud.wait_for_matching("sessions", |report| report["id"] == device);
    assert_eq!(approval["state"], "awaiting_approval", "{approval}");
    for request in cloud.requests() {
        assert!(
            !request["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|report| report["id"] == RENEWAL_ID)
        );
    }

    // The first Codex process exits with a login from the host's browser.
    program.approve_locally(SESSION_ID);
    assert_eq!(
        cloud.wait_for_report("sessions", "completed")["id"],
        SESSION_ID
    );
    assert_eq!(program.request(SESSION_ID), None);
    browser_prompt(&cloud, RENEWAL_ID);
}

#[test]
fn codex_browser_sign_in_reports_the_prompt_even_if_the_host_finishes_immediately() {
    let cloud = SignInCloud::session("codex", "browser");
    let program = CodexBrowserProgram::new();
    program.approve_locally(SESSION_ID);
    let _runner = start_codex_browser(&cloud, &program);
    browser_prompt(&cloud, SESSION_ID);
    assert_eq!(
        cloud.wait_for_report("sessions", "completed")["id"],
        SESSION_ID
    );
    assert_eq!(program.request(SESSION_ID), None);
}

// SC-SIGNIN-24
#[test]
fn claude_sign_in_reports_the_prompt_and_installs_the_login_without_a_code() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::exit_after_prompt(ClaudeLoginExit::SignedIn);
    let _runner = start(&cloud, Some(&program));

    let terminal = cloud.wait_for_matching("sessions", |report| {
        matches!(report["state"].as_str(), Some("completed" | "failed"))
    });
    assert_eq!(terminal["id"], SESSION_ID);
    assert_eq!(terminal["state"], "completed", "{terminal}");
    let first = cloud.wait_for_matching("sessions", |report| report["id"] == SESSION_ID);
    assert_eq!(first["state"], "awaiting_code", "{first}");
    let held = cloud.wait_for_report("signIns", "signed_in");
    assert_eq!(held["id"], SIGN_IN_ID);
    assert_eq!(held["generation"], GENERATION);
    assert!(cloud.requests().iter().all(|request| {
        request["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|report| report["state"] != "failed")
    }));
}

#[test]
fn claude_sign_in_reports_incomplete_when_a_successful_exit_leaves_no_login() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::exit_after_prompt(ClaudeLoginExit::SignedOut);
    let _runner = start(&cloud, Some(&program));

    let failure = cloud.wait_for_report("sessions", "failed");
    assert_eq!(failure["id"], SESSION_ID);
    assert_eq!(failure["failureReason"], "sign_in_incomplete");
}

#[test]
fn claude_sign_in_reports_start_failed_when_the_login_exits_unsuccessfully_without_a_code() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::exit_after_prompt(ClaudeLoginExit::Failed);
    let _runner = start(&cloud, Some(&program));

    let failure = cloud.wait_for_report("sessions", "failed");
    assert_eq!(failure["id"], SESSION_ID);
    assert_eq!(failure["failureReason"], "start_failed");
}

#[test]
fn signs_in_with_a_sealed_code_and_reports_the_cloud_generation() {
    let cloud = SignInCloud::starting();
    let program = SignInProgram::new(false);
    let runner = start(&cloud, Some(&program));
    cloud.submit(CODE);

    let (directory, _, _, credentials) = program.environment();
    assert_eq!(directory.file_name().unwrap(), SESSION_ID);
    assert_eq!(credentials, ["", "", "", ""]);

    let completed = cloud.wait_for_report("sessions", "completed");
    assert_eq!(completed.as_object().unwrap().len(), 2);
    let held = cloud.wait_for_report("signIns", "signed_in");
    assert_eq!(held["id"], SIGN_IN_ID);
    assert_eq!(held["generation"], GENERATION);
    assert_eq!(held["loginExpiresAt"], LOGIN_EXPIRES_AT);
    assert_eq!(
        fs::metadata(directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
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
    let (directory, _, _, _) = program.environment();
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
    assert_eq!(sign_ins[0]["provider"], "claude_code");

    let config = &runner.fixture.config;
    let text = run(&["runner", "sync", "--config", config]);
    assert_eq!(text.status.code(), Some(1));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.lines()
            .any(|line| line.contains("Claude Code") && line.contains(SIGN_IN_ID))
    );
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
        text,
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
    let (directory, login_config_dir, _, _) = program.environment();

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
    assert!(login_config_dir.is_absolute(), "{login_config_dir:?}");
    assert_eq!(program.logouts(), [(directory, login_config_dir)]);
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
    let (original, _, _, _) = program.environment();
    assert_eq!(original.file_name().unwrap(), SESSION_ID);
    let previous_inode = fs::metadata(&original).unwrap().ino();

    cloud.renew();
    let _ = runner.sync();
    cloud.submit(CODE);
    let renewed =
        cloud.wait_for_matching("signIns", |report| report["generation"] == GENERATION + 1);
    assert_eq!(renewed["id"], SIGN_IN_ID);
    assert_eq!(renewed["state"], "signed_in");
    let (directory, _, _, _) = program.environment();
    assert_eq!(directory, original.with_file_name(RENEWAL_ID));
    assert_ne!(fs::metadata(&directory).unwrap().ino(), previous_inode);
    assert!(!original.exists());
    assert!(
        !directory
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
            "id": SIGN_IN_ID, "generation": GENERATION, "provider": "claude_code", "state": "signed_in",
            "lastUse": last_use, "lastUseAt": used_at,
        });
        if let Some(reset) = reset {
            sign_in["resetsAt"] = json!(reset);
        }
        let reply = json!({
            "schemaVersion": 1, "outcome": "synced", "credentials": {
                "updatedAt": used_at,
                "providers": [],
                "signIns": [
                    sign_in,
                    {"id": other, "generation": 1, "provider": "codex", "state": "signed_in", "lastUse": "accepted", "lastUseAt": used_at}
                ],
            },
        });
        let mut response = serde_json::to_vec(&reply).unwrap();
        response.push(b'\n');
        let (text, _) = ScriptedControlSocket::run(SYNC, response.clone(), &[]);
        assert_eq!(text.status.code(), Some(exit), "{text:?}");
        let text = String::from_utf8(text.stdout).unwrap();
        for (id, agent, last_use) in [
            (SIGN_IN_ID, "Claude Code", last_use),
            (other, "Codex", "accepted"),
        ] {
            assert!(
                text.lines().any(|line| line.contains(id)
                    && line.contains(agent)
                    && line.contains(last_use)),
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
    let (_, _, pid, _) = program.environment();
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
    let (staging, _, pid, _) = program.environment();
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
