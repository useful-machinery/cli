use super::*;

const SETTING_PATH: &str = "/api/v1/organizations/acme/memberships/me/slack-notifications";

fn notification(response: Vec<u8>, command: &[&str], json: bool) -> (ScriptedServer, Output) {
    let server = ScriptedServer::respond(vec![response]);
    let directory = private_credential_directory();
    let path = directory.path().join("credentials.json");
    write_credential_fixture(
        &path,
        &server.api_url,
        "fixture-token",
        "2999-01-01T00:00:00Z",
    );
    let mut args = vec!["org", "notification"];
    args.extend_from_slice(command);
    args.extend(["--org", "acme", "--allow-insecure-http"]);
    if json {
        args.push("--json");
    }
    let output = run_with_env(
        &args,
        &deployment_environment(&server.api_url, path.to_str().unwrap()),
    );
    (server, output)
}

fn setting_response(enabled: bool) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"enabled": enabled}))
}

fn assert_success(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_put(server: ScriptedServer, enabled: bool) {
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(request.starts_with(&format!("PUT {SETTING_PATH} ")));
    assert_eq!(header_value(request, "content-type"), "application/json");
    assert_eq!(header_value(request, "idempotency-key").len(), 64);
    let body: serde_json::Value =
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body, serde_json::json!({"enabled": enabled}));
}

#[test]
fn show_reads_the_callers_slack_notification_setting() {
    let (server, output) = notification(setting_response(false), &["show"], true);
    assert_success(&output);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["deployment"], server.api_url);
    assert_eq!(json["outcome"], "found");
    assert_eq!(json["slack"], "off");
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("GET {SETTING_PATH} ")));
}

#[test]
fn update_writes_the_requested_slack_notification_setting() {
    for (state, enabled) in [("on", true), ("off", false)] {
        let (server, output) = notification(
            setting_response(enabled),
            &["update", "--slack", state],
            true,
        );
        assert_success(&output);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "updated");
        assert_eq!(json["slack"], state);
        assert_put(server, enabled);
    }
}

#[test]
fn update_rejects_a_mismatched_setting_in_the_response() {
    let (server, output) =
        notification(setting_response(false), &["update", "--slack", "on"], true);
    assert!(!output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["outcome"], "invalid_response");
    assert_put(server, true);
}

#[test]
fn show_reports_forbidden_and_missing_notification_settings() {
    for (status, title, name, outcome) in [
        (403, "Forbidden", "forbidden", "forbidden"),
        (404, "Not Found", "not-found", "not_found"),
    ] {
        let response = problem_http_response(
            &format!("{status} {title}"),
            serde_json::json!({
                "type": format!("https://api.usefulmachinery.com/problems/{name}"),
                "title": title,
                "status": status,
            }),
        );
        let (server, output) = notification(response, &["show"], true);
        assert_eq!(output.status.code(), Some(1));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], outcome);
        assert_eq!(server.finish().len(), 1);
    }
}

#[test]
fn show_reports_the_state_in_human_output() {
    let (server, output) = notification(setting_response(false), &["show"], false);
    assert_success(&output);
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .split(|character: char| !character.is_ascii_alphabetic())
            .any(|word| word == "off")
    );
    assert_eq!(server.finish().len(), 1);
}
