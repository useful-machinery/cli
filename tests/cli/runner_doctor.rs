use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Output;
use std::time::Duration;

#[cfg(target_os = "linux")]
use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};

#[cfg(target_os = "linux")]
use super::workflow_run::process_is_live;
use super::{
    fake_git, monotonic_now, private_credential_directory, record_runner_readiness, run_with_env,
    runner_doctor_ids, write_runner_config,
};

const GIT: &str = "environment.command.git";
const READINESS: &str = "credentials.readiness";
const DISK_SPACE: &str = "environment.disk-space";
const INSTALL_TIME: &str = "2026-11-12T00:30:00Z";

fn doctor(arguments: &[&str], environment: &[(&str, &str)]) -> Output {
    let mut command = vec!["runner", "doctor", "--json"];
    command.extend(arguments);
    run_with_env(&command, environment)
}

fn single_check(output: &Output, id: &str, code: &str) -> Value {
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid doctor report ({error}): {output:?}"));
    let (exit, status) = if code == "ok" {
        (0, "pass")
    } else {
        (1, "fail")
    };
    assert_eq!(output.status.code(), Some(exit), "{report}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(runner_doctor_ids(&report, "checks"), [id], "{report}");
    let check = &report["checks"][0];
    assert_eq!(check["status"], status, "{check}");
    assert_eq!(check["code"], code, "{check}");
    check.clone()
}

fn git_check(path: &str, code: &str) -> Value {
    single_check(&doctor(&[], &[("PATH", path)]), GIT, code)
}

#[cfg(target_os = "linux")]
#[test]
fn step_isolation_passes_when_the_host_supports_it() {
    let id = "execution.step-isolation";
    single_check(&doctor(&["--check", id], &[]), id, "ok");
}

#[test]
fn git_checks_the_minimum_and_normalizes_vendor_versions() {
    for (observed, version, code) in [
        ("2.42.9", "2.42.9", "version_too_old"),
        ("2.43.0", "2.43.0", "ok"),
        ("0.0.0.vendor", "0.0.0", "version_too_old"),
        ("2.50.1 (Apple Git-155)", "2.50.1", "ok"),
        ("2.50.1.windows.1", "2.50.1", "ok"),
    ] {
        let git = fake_git(&format!(
            "printf '%s\\n' 'git version {observed} synthetic-stdout-marker'\n\
             printf '%s\\n' 'synthetic-stderr-marker' >&2"
        ));
        let check = git_check(git.path().to_str().unwrap(), code);
        assert_eq!(
            check["details"],
            json!({"minimumVersion": "2.43.0", "version": version}),
            "{observed}: {check}"
        );
        assert_git_output_is_private(&check);
    }
}

#[test]
fn git_rejects_invalid_or_oversized_version_output() {
    for body in [
        ":",
        "printf 'version 2.54.0 synthetic-stdout-marker\\n'",
        "printf 'git version 2.54 synthetic-stdout-marker\\n'",
        "printf 'git version two.54.0 synthetic-stdout-marker\\n'",
        "printf 'git version 18446744073709551616.54.0 synthetic-stdout-marker\\n'",
        "printf 'git version 2.54.0 synthetic-stdout-marker\\377\\n'",
        "printf 'git version 2.54.0 synthetic-stdout-marker%8192s\\n' ''",
    ] {
        let git = fake_git(&format!("{body}\nprintf 'synthetic-stderr-marker\\n' >&2"));
        let check = git_check(git.path().to_str().unwrap(), "invalid_version_output");
        assert_eq!(check["details"], json!({}), "{body}");
        assert_git_output_is_private(&check);
    }
}

#[test]
fn git_classifies_a_failed_probe_an_unexecutable_program_and_a_timeout() {
    let failed = fake_git(
        "printf 'git version 2.54.0 synthetic-stdout-marker\\n'\n\
         printf 'synthetic-stderr-marker\\n' >&2\nexit 7",
    );
    let unexecutable = fake_git("exit 0");
    fs::set_permissions(
        unexecutable.path().join("git"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    for (path, code) in [
        (failed.path().as_os_str(), "command_failed"),
        (unexecutable.path().as_os_str(), "command_probe_failed"),
    ] {
        let check = git_check(path.to_str().unwrap(), code);
        assert_eq!(check["details"], json!({}), "{check}");
        assert_git_output_is_private(&check);
    }

    let slow = fake_git(
        "printf 'git version 2.54.0 synthetic-stdout-marker\\n'\n\
         printf 'synthetic-stderr-marker\\n' >&2\n\
         sleep 30 &\nprintf '%s\\n' \"$!\" > \"$GIT_CHILD_PID\"\nwait",
    );
    let pid_file = slow.path().join("child.pid");
    let system_path = env::var_os("PATH").unwrap();
    let slow_path = env::join_paths(
        std::iter::once(slow.path().to_owned()).chain(env::split_paths(&system_path)),
    )
    .unwrap();
    let started = monotonic_now();
    let output = doctor(
        &[],
        &[
            ("PATH", slow_path.to_str().unwrap()),
            ("GIT_CHILD_PID", pid_file.to_str().unwrap()),
        ],
    );
    let elapsed = monotonic_now().duration_since(started);
    #[cfg(target_os = "linux")]
    {
        let pid = fs::read_to_string(pid_file).unwrap();
        let pid = Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
        if process_is_live(pid) {
            let _ = kill_process(pid, Signal::KILL);
            panic!("Git probe descendant {pid:?} is still live");
        }
    }
    assert!(elapsed < Duration::from_secs(15), "doctor took {elapsed:?}");
    let check = single_check(&output, GIT, "command_timed_out");
    assert_eq!(check["details"], json!({}), "{check}");
    assert_git_output_is_private(&check);
}

fn assert_git_output_is_private(check: &Value) {
    let message = check["message"].as_str().unwrap();
    let details = check["details"].to_string();
    for marker in ["synthetic-stdout-marker", "synthetic-stderr-marker"] {
        assert!(
            !message.contains(marker) && !details.contains(marker),
            "{check}"
        );
    }
}

#[test]
fn repeated_checks_run_once_each_in_registry_order() {
    let git = fake_git("printf invoked >> \"$MARKER\"\nprintf '%s\\n' 'git version 2.43.0'");
    let marker = git.path().join("invocations");
    let output = doctor(
        &[
            "--check", DISK_SPACE, "--check", READINESS, "--check", GIT, "--check", DISK_SPACE,
            "--check", GIT, "--check", READINESS,
        ],
        &[
            ("PATH", git.path().to_str().unwrap()),
            ("MARKER", marker.to_str().unwrap()),
        ],
    );
    let report: Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"));
    assert_eq!(
        runner_doctor_ids(&report, "checks"),
        [GIT, READINESS, DISK_SPACE]
    );
    assert_eq!(fs::read(marker).unwrap(), b"invoked");
}

#[cfg(target_os = "linux")]
#[test]
fn unknown_check_is_a_usage_error_when_the_diagnostic_cannot_be_written() {
    use std::process::{Command, Stdio};

    use super::{CandidateCommand as _, executable};

    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = Command::new(executable())
        .args(["runner", "doctor", "--check", "no.such.check"])
        .stderr(Stdio::from(full))
        .candidate_output()
        .unwrap();

    assert_eq!(output.status.code(), Some(2));
}

fn recorded_readiness(
    directory: &Path,
    config: &str,
    providers: &[Value],
    logins: &[Value],
    code: &str,
) -> Value {
    record_runner_readiness(directory, providers, logins);
    let check = single_check(
        &doctor(&["--check", READINESS, "--config", config], &[]),
        READINESS,
        code,
    );
    assert_eq!(check["title"], "Credential readiness", "{check}");
    check["details"].clone()
}

#[test]
fn readiness_passes_when_codex_is_not_authorized_revoked_or_legacy_selected() {
    let runner = private_credential_directory();
    let config = write_runner_config(&runner, "https://runner.example.test/v1/runner/connect");

    for codex in [
        json!({"provider": "codex", "state": "not_authorized"}),
        json!({"provider": "codex", "state": "revoked"}),
        json!({"provider": "codex", "state": "not_authorized", "selected": true}),
    ] {
        let providers = [
            codex,
            json!({"provider": "github", "state": "not_delivered"}),
            json!({"provider": "gitlab", "state": "not_delivered"}),
            json!({"provider": "linear", "state": "not_delivered"}),
        ];
        let details = recorded_readiness(runner.path(), &config, &providers, &[], "ok");
        for provider in ["codex", "github", "gitlab", "linear"] {
            assert_eq!(
                details[format!("{provider}_runner_state")],
                "not_delivered",
                "{details}"
            );
            assert_eq!(
                details[format!("{provider}_next_action")],
                "none",
                "{details}"
            );
        }
    }
}

#[test]
fn readiness_reports_the_last_use_of_a_delivered_login() {
    let runner = private_credential_directory();
    let config = write_runner_config(&runner, "https://runner.example.test/v1/runner/connect");

    for (last_use, state, code) in [
        (Some("refused"), "refused", "refused"),
        (Some("accepted"), "ready", "ok"),
        (None, "unverified", "ok"),
    ] {
        let id = super::runner_agent_login::AGENT_LOGIN_ID;
        let codex = json!({"provider": "codex", "state": "delivered", "source": "credential"});
        let mut login = json!({
            "state": "delivered",
            "credentialId": id,
            "generation": 1,
            "installedAt": INSTALL_TIME,
        });
        if let Some(last_use) = last_use {
            login["lastUse"] = json!(last_use);
            login["lastUseAt"] = json!("2026-11-12T00:45:00Z");
        }
        let details = recorded_readiness(runner.path(), &config, &[codex], &[login], code);
        assert_eq!(details[format!("{id}_runner_state")], state, "{details}");
        assert_eq!(details["codex_source"], "credential", "{details}");
        if state == "refused" {
            assert_eq!(details["credential_id"], id, "{details}");
            assert_eq!(
                details[format!("{id}_next_action")],
                "reconnect",
                "{details}"
            );

            let human = run_with_env(
                &[
                    "runner", "doctor", "--check", READINESS, "--config", &config,
                ],
                &[],
            );
            assert_eq!(human.status.code(), Some(1), "{human:?}");
            let report = String::from_utf8(human.stdout).unwrap();
            assert!(
                report.contains(&format!("useful account credential reconnect {id}")),
                "{report}"
            );
        }
    }
}

#[test]
fn readiness_reports_oauth_failures_without_failing_the_check() {
    let runner = private_credential_directory();
    let config = write_runner_config(&runner, "https://runner.example.test/v1/runner/connect");
    let mut providers = [
        json!({"provider": "codex", "state": "not_authorized"}),
        json!({"provider": "github", "state": "cloud_unavailable"}),
        json!({"provider": "gitlab", "state": "needs_attention"}),
        json!({"provider": "linear", "state": "install_failed"}),
    ];

    let details = recorded_readiness(runner.path(), &config, &providers, &[], "ok");
    for (provider, recorded, projected) in [
        ("github", "cloud_unavailable", "not_delivered"),
        ("gitlab", "needs_attention", "refused"),
        ("linear", "install_failed", "not_delivered"),
    ] {
        assert_eq!(details[provider], recorded, "{details}");
        assert_eq!(
            details[format!("{provider}_runner_state")],
            projected,
            "{details}"
        );
    }

    providers[0]["state"] = json!("cloud_unavailable");
    let details = recorded_readiness(runner.path(), &config, &providers, &[], "cloud_unavailable");
    assert_eq!(details["provider"], "codex", "{details}");
}

#[test]
fn readiness_reports_recorded_sources_and_the_end_of_an_assignment() {
    let runner = private_credential_directory();
    let config = write_runner_config(&runner, "https://runner.example.test/v1/runner/connect");
    let run_id = "run_01k0z6r1w8f4jy2m7q9v3x5abc";
    let ended_at = "2026-11-12T00:59:00Z";
    let providers = [
        json!({"provider": "codex", "state": "foreign_login", "source": "host"}),
        json!({
            "provider": "github",
            "state": "delivered",
            "credentialId": "pgr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "generation": 1,
            "expiresAt": "2026-11-12T01:30:00Z",
            "checkedAt": INSTALL_TIME,
            "source": "org_integration",
            "runId": run_id,
            "endedAt": ended_at,
        }),
    ];

    let details = recorded_readiness(runner.path(), &config, &providers, &[], "ok");
    assert_eq!(details["codex_source"], "host", "{details}");
    assert_eq!(details["github_source"], "org_integration", "{details}");
    assert_eq!(details["github_runner_state"], "unverified", "{details}");
    assert_eq!(details["github_run_id"], run_id, "{details}");
    assert_eq!(details["github_ended_at"], ended_at, "{details}");
}

#[test]
fn disk_space_reads_the_configured_work_root_without_creating_files() {
    let useful_home = private_credential_directory();
    let home = useful_home.path();
    let runner_home = home.join("runner");
    let disk_space = |code| {
        single_check(
            &doctor(
                &["--check", DISK_SPACE],
                &[("USEFUL_HOME", home.to_str().unwrap())],
            ),
            DISK_SPACE,
            code,
        )
    };

    disk_space("config_required");
    assert!(fs::read_dir(home).unwrap().next().is_none());

    fs::create_dir(&runner_home).unwrap();
    fs::set_permissions(&runner_home, fs::Permissions::from_mode(0o700)).unwrap();
    let config = runner_home.join("config.json");
    fs::write(&config, b"{").unwrap();
    disk_space("config_invalid");
    assert_eq!(fs::read(&config).unwrap(), b"{");

    let config_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "deploymentMode": "development",
        "runnerStatePath": runner_home.join("state.json"),
        "controlSocketPath": runner_home.join("control.sock"),
        "workRoot": runner_home.join("missing-work"),
    }))
    .unwrap();
    fs::write(&config, &config_bytes).unwrap();
    let check = disk_space("disk_space_unreadable");
    assert_eq!(check["details"], json!({"cause": "not_found"}), "{check}");
    assert_eq!(fs::read(&config).unwrap(), config_bytes);
    assert_eq!(fs::read_dir(&runner_home).unwrap().count(), 1);
    assert_eq!(fs::read_dir(home).unwrap().count(), 1);
}
