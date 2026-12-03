use super::*;

const SETTINGS_PATH: &str = "/api/v1/me/notification-settings";
const UPDATE_PATH: &str = "/api/v1/me/notification-settings/acme/slack";

fn run_notification(api_url: &str, command: &[&str], extra_environment: &[(&str, &str)]) -> Output {
    let directory = private_credential_directory();
    let path = directory.path().join("credentials.json");
    write_credential_fixture(&path, api_url, "fixture-token", "2999-01-01T00:00:00Z");
    let mut args = vec!["account", "notification"];
    args.extend_from_slice(command);
    args.push("--allow-insecure-http");
    let mut environment = deployment_environment(api_url, path.to_str().unwrap()).to_vec();
    environment.extend_from_slice(extra_environment);
    run_with_env(&args, &environment)
}

fn notification(responses: Vec<Vec<u8>>, command: &[&str]) -> (ScriptedServer, Output) {
    let server = ScriptedServer::respond(responses);
    let output = run_notification(&server.api_url, command, &[]);
    (server, output)
}

fn setting_response(enabled: bool) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"enabled": enabled}))
}

fn settings_pages() -> Vec<Vec<u8>> {
    vec![
        json_http_response(
            "200 OK",
            serde_json::json!({
                "items": [{
                    "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
                    "organizationSlug": "beta",
                    "organizationDisplayName": "Beta",
                    "slack": {"enabled": true},
                }],
                "nextCursor": "settings-page-two",
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "items": [{
                    "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abd",
                    "organizationSlug": "acme",
                    "organizationDisplayName": "Acme Labs",
                    "slack": {"enabled": false},
                }],
            }),
        ),
    ]
}

fn assert_success(output: &Output) {
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_list_requests(server: ScriptedServer) {
    let base = url::Url::parse(&server.api_url).unwrap();
    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for (request, expected_cursor) in requests.iter().zip([None, Some("settings-page-two")]) {
        let mut request_line = request.lines().next().unwrap().split_whitespace();
        assert_eq!(request_line.next(), Some("GET"));
        let url = base.join(request_line.next().unwrap()).unwrap();
        assert_eq!(url.path(), SETTINGS_PATH);
        let query: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
        assert_eq!(query.get("limit").map(AsRef::as_ref), Some("200"));
        assert_eq!(query.get("cursor").map(AsRef::as_ref), expected_cursor);
    }
}

fn assert_put(server: ScriptedServer, enabled: bool) {
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert!(request.starts_with(&format!("PUT {UPDATE_PATH} ")));
    assert_eq!(header_value(request, "content-type"), "application/json");
    assert_eq!(header_value(request, "idempotency-key").len(), 64);
    let body: serde_json::Value =
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body, serde_json::json!({"enabled": enabled}));
}

#[test]
fn list_reads_every_page_in_api_order() {
    let (server, output) = notification(settings_pages(), &["list", "--json"]);
    assert_success(&output);
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["schemaVersion"], 1);
    assert_eq!(json["deployment"], server.api_url);
    assert_eq!(json["outcome"], "listed");
    assert_eq!(
        json["items"],
        serde_json::json!([
            {
                "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abc",
                "organizationSlug": "beta",
                "organizationDisplayName": "Beta",
                "slack": "on",
            },
            {
                "organizationId": "org_01k0z6r1w8f4jy2m7q9v3x5abd",
                "organizationSlug": "acme",
                "organizationDisplayName": "Acme Labs",
                "slack": "off",
            },
        ])
    );
    assert_list_requests(server);
}

#[test]
fn list_reports_each_organization_and_its_state_in_human_output() {
    let (server, output) = notification(settings_pages(), &["list"]);
    assert_success(&output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let organization_lines = stdout
        .lines()
        .filter(|line| line.contains("organization:"))
        .collect::<Vec<_>>();
    assert_eq!(organization_lines.len(), 2);
    assert!(organization_lines[0].contains("organization: beta"));
    assert!(organization_lines[0].contains("slack: on"));
    assert!(organization_lines[1].contains("organization: acme"));
    assert!(organization_lines[1].contains("slack: off"));
    assert_list_requests(server);
}

#[test]
fn update_writes_the_requested_slack_notification_setting() {
    for (state, enabled) in [("on", true), ("off", false)] {
        let (server, output) = notification(
            vec![setting_response(enabled)],
            &["update", "acme", "--slack", state, "--json"],
        );
        assert_success(&output);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["schemaVersion"], 1);
        assert_eq!(json["deployment"], server.api_url);
        assert_eq!(json["organizationRef"], "acme");
        assert_eq!(json["outcome"], "updated");
        assert_eq!(json["slack"], state);
        assert_put(server, enabled);
    }
}

#[test]
fn update_rejects_a_mismatched_setting_in_the_response() {
    let (server, output) = notification(
        vec![setting_response(false)],
        &["update", "acme", "--slack", "on", "--json"],
    );
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["outcome"], "invalid_response");
    assert_put(server, true);
}

#[test]
fn update_reports_forbidden_and_missing_notification_settings() {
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
        let (server, output) = notification(
            vec![response],
            &["update", "acme", "--slack", "on", "--json"],
        );
        assert_eq!(output.status.code(), Some(1));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], outcome);
        assert_put(server, true);
    }
}

#[test]
fn update_requires_a_positional_organization() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let api_url = format!("http://{}/api", listener.local_addr().unwrap());
    for (command, environment) in [
        (&["update", "--slack", "on", "--org", "acme"][..], &[][..]),
        (
            &["update", "--slack", "on"][..],
            &[("USEFUL_ORG", "acme")][..],
        ),
    ] {
        let output = run_notification(&api_url, command, environment);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
