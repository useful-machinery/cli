use super::*;

use super::runner_agent_login::{ScriptedControlSocket, synced_with};
use super::runner_prune::answer_bytes;

pub(super) const LARGE_ANSWER_LIMIT: usize = 1_048_576;
pub(super) const OVERVIEW_REQUEST: &[u8] =
    include_bytes!("../fixtures/runner-control/v1/valid/overview-request.json");

pub(super) fn fixture(path: &str) -> Vec<u8> {
    let path = fixture_root()
        .join("tests/fixtures/runner-control/v1")
        .join(path);
    fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

pub(super) fn padded_fixture(path: &str, bytes: usize) -> Vec<u8> {
    let mut answer = fixture(path);
    assert_eq!(answer.pop(), Some(b'\n'), "{path}");
    assert!(answer.len() < bytes, "{path}");
    answer.resize(bytes - 1, b' ');
    answer.push(b'\n');
    answer
}

fn ask(command: &str, answer: Vec<u8>, options: &[&str], request: &str) -> Output {
    let (output, observed) = ScriptedControlSocket::run(["runner", command], answer, options);
    assert_eq!(observed, fixture(request), "runner {command}: {output:?}");
    output
}

fn assert_refused(output: Output, fixture: &str) {
    assert_eq!(output.status.code(), Some(1), "{fixture}: {output:?}");
    assert!(output.stdout.is_empty(), "{fixture}: {output:?}");
    assert!(!output.stderr.is_empty(), "{fixture}");
}

#[test]
fn show_refuses_invalid_status_answers() {
    for path in [
        "invalid/status-credential-mode-unknown.json",
        "invalid/status-disk-relative-path.json",
        "invalid/status-disk-unknown-member.json",
        "invalid/status-held-run-unknown-state.json",
        "invalid/status-log-path-relative.json",
    ] {
        assert_refused(
            ask(
                "show",
                fixture(path),
                &["--json"],
                "valid/status-request.json",
            ),
            path,
        );
    }
}

#[test]
fn show_refuses_status_above_262144_bytes() {
    let path = "valid/status-idle-response.json";
    let at_limit = ask(
        "show",
        padded_fixture(path, 262_144),
        &[],
        "valid/status-request.json",
    );
    let ordinary = ask("show", fixture(path), &[], "valid/status-request.json");
    assert!(at_limit.status.success(), "{at_limit:?}");
    assert!(ordinary.status.success(), "{ordinary:?}");
    assert!(!at_limit.stdout.is_empty());
    assert_eq!(at_limit.stdout, ordinary.stdout);
    assert_refused(
        ask(
            "show",
            padded_fixture(path, 262_145),
            &[],
            "valid/status-request.json",
        ),
        path,
    );
}

#[test]
fn show_explains_each_disk_reclaim_shortfall_only_while_low() {
    let path = "valid/status-disk-reclaim-short-response.json";
    let mut answer: serde_json::Value = serde_json::from_slice(&fixture(path)).unwrap();
    let show = |answer| ask("show", answer, &[], "valid/status-request.json");
    for (cause, explanation) in [
        ("no_build_caches", "No build caches"),
        ("caches_exhausted", "no more files"),
        ("steps_running", "still running"),
        ("reclaim_failed", "reclaim failed"),
    ] {
        answer["status"]["disk"]["reclaimShort"] = cause.into();
        let output = show(answer_bytes(&answer));
        assert!(output.status.success(), "{cause}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines = stdout.lines();
        let warning = lines
            .find(|line| line.starts_with("disk warning:"))
            .unwrap();
        let reclaim = lines.next().unwrap();
        assert!(warning.contains("5.0 GiB"), "{stdout}");
        assert!(reclaim.starts_with("disk reclaim:"), "{stdout}");
        assert!(reclaim.contains(explanation), "{cause}: {reclaim}");
    }

    let disk = &mut answer["status"]["disk"];
    disk["availableBytes"] = (120_u64 << 30).into();
    disk["low"] = false.into();
    let output = show(answer_bytes(&answer));
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.lines().any(|line| line.starts_with("disk:")),
        "{stdout}"
    );
    assert!(!stdout.contains("disk warning:"), "{stdout}");
    assert!(!stdout.contains("disk reclaim:"), "{stdout}");

    answer["status"]["disk"]["reclaimShort"] = "future_cause".into();
    assert_refused(show(answer_bytes(&answer)), "unknown reclaimShort");
}

#[test]
fn show_draws_the_log_path_directly_below_uptime() {
    let path = "valid/status-log-path-response.json";
    let output = ask("show", fixture(path), &[], "valid/status-request.json");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut lines = stdout.lines();
    lines.find(|line| line.starts_with("uptime:")).unwrap();
    let log = lines.next().unwrap();
    assert_eq!(
        log.strip_prefix("log:").map(str::trim),
        Some("/var/lib/runner/logs/runner.log")
    );
}

#[test]
fn sync_refuses_invalid_credential_answers() {
    for path in [
        "invalid/credential-last-use-at-without-last-use.json",
        "invalid/credential-last-use-without-install.json",
        "invalid/credential-org-integration-on-codex.json",
        "invalid/credentials-unanswered-check-unknown-cause.json",
        "invalid/credentials-with-installed-path.json",
        "invalid/brokered-credential-installation-not-delivered.json",
        "invalid/brokered-credential-installation-on-gitlab.json",
        "invalid/brokered-credential-installation-on-linear.json",
        "invalid/brokered-credential-delivered.json",
        "invalid/brokered-credential-end-without-check.json",
        "invalid/brokered-credential-org-integration-on-linear.json",
        "invalid/brokered-credential-source-without-run.json",
        "invalid/brokered-credential-with-token.json",
        "invalid/brokered-entry-with-both-ids.json",
        "invalid/brokered-entry-with-credential-id-not-delivered.json",
    ] {
        assert_refused(
            ask(
                "sync",
                fixture(path),
                &["--json"],
                "valid/sync-credentials-request.json",
            ),
            path,
        );
    }
}

#[test]
fn prune_refuses_invalid_kept_and_pruned_answers() {
    for path in [
        "invalid/kept-cache-measured-without-bytes.json",
        "invalid/kept-due-without-bound.json",
        "invalid/kept-in-use-with-bytes.json",
        "invalid/kept-unknown-state.json",
    ] {
        assert_refused(
            ask(
                "prune",
                fixture(path),
                &["--json"],
                "valid/kept-request.json",
            ),
            path,
        );
    }
    let path = "invalid/pruned-unknown-result.json";
    assert_refused(
        ask(
            "prune",
            fixture(path),
            &["--json", "--yes", "--all"],
            "valid/prune-request.json",
        ),
        path,
    );
}

#[test]
fn prune_reads_kept_at_the_large_answer_bound_and_refuses_one_byte_more() {
    let path = "valid/kept-response.json";
    let at_limit = ask(
        "prune",
        padded_fixture(path, LARGE_ANSWER_LIMIT),
        &["--json"],
        "valid/kept-request.json",
    );
    assert_eq!(at_limit.status.code(), Some(0), "{at_limit:?}");
    assert!(at_limit.stderr.is_empty(), "{at_limit:?}");
    let observed: serde_json::Value = serde_json::from_slice(&at_limit.stdout).unwrap();
    let expected: serde_json::Value = serde_json::from_slice(&fixture(path)).unwrap();
    assert_eq!(observed, expected);

    assert_refused(
        ask(
            "prune",
            padded_fixture(path, LARGE_ANSWER_LIMIT + 1),
            &["--json"],
            "valid/kept-request.json",
        ),
        path,
    );
}

#[test]
fn drain_refuses_a_drained_answer_with_an_extra_member() {
    let path = "invalid/drained-response-extra-member.json";
    assert_refused(
        ask(
            "drain",
            fixture(path),
            &[],
            "valid/drain-registration-request.json",
        ),
        path,
    );
}

#[test]
fn sync_reports_readiness_actions_and_only_fails_for_agent_logins() {
    for (provider, state, action, exit) in [
        ("codex", "unsupported_target", "check_target", 1),
        ("codex", "install_failed", "sync_runner", 1),
        ("codex", "stale_generation", "sync_runner", 1),
        ("github", "install_failed", "sync_runner", 0),
    ] {
        let mut entry = serde_json::json!({
            "provider": provider,
            "state": state,
            "checkedAt": "2026-11-12T01:00:00Z",
        });
        if provider == "codex" {
            entry["credentialId"] = "agl_01k0z6r1w8f4jy2m7q9v3x5abc".into();
        }
        let output = ask(
            "sync",
            synced_with(serde_json::json!([entry])),
            &["--json"],
            "valid/sync-credentials-request.json",
        );
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{provider}/{state}: {output:?}"
        );
        let document: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{provider}/{state}: {error}: {output:?}"));
        entry["runnerState"] = "not_delivered".into();
        entry["nextAction"] = action.into();
        let credentials = &document["credentials"];
        if provider == "codex" {
            let mut login = entry.clone();
            login.as_object_mut().unwrap().remove("checkedAt");
            login.as_object_mut().unwrap().remove("provider");
            assert_eq!(credentials["logins"], serde_json::json!([login]));
            entry.as_object_mut().unwrap().remove("credentialId");
        } else {
            assert_eq!(credentials["logins"], serde_json::json!([]));
        }
        assert_eq!(credentials["providers"], serde_json::json!([entry]));
    }
}
