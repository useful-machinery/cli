use std::io::{BufRead, BufReader};
use std::process::Stdio;

use super::*;

const FORCED_JSON_LOGIN_ARGS: &[&str] = &[
    "account",
    "login",
    "--force",
    "--json",
    "--allow-insecure-http",
];

fn login_environment<'a>(
    server: &'a ScriptedServer,
    credential_path: &'a str,
) -> [(&'static str, &'a str); 6] {
    deployment_environment_with_issuer(&server.api_url, &server.issuer, credential_path)
}

fn json_lines(output: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(output)
        .lines()
        .map(|line| serde_json::from_str(line).expect("output line should be JSON"))
        .collect()
}

pub(super) fn device_authorization_response(device_code: &str, user_code: &str) -> Vec<u8> {
    json_http_response("200 OK", device_authorization_body(device_code, user_code))
}

fn device_authorization_body(device_code: &str, user_code: &str) -> serde_json::Value {
    serde_json::json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": "https://auth.fixture.example/activate",
        "expires_in": 600,
        "interval": 1
    })
}

pub(super) fn issued_token_response(access_token: &str, refresh_token: &str) -> Vec<u8> {
    json_http_response("200 OK", issued_token_body(access_token, refresh_token))
}

fn issued_token_body(access_token: &str, refresh_token: &str) -> serde_json::Value {
    serde_json::json!({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": 300
    })
}

pub(super) fn principal_not_provisioned_response() -> Vec<u8> {
    problem_http_response(
        "403 Forbidden",
        serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/principal-not-provisioned",
            "title": "Principal not provisioned",
            "status": 403
        }),
    )
}

pub(super) fn denied_token_response() -> Vec<u8> {
    json_http_response(
        "400 Bad Request",
        serde_json::json!({ "error": "access_denied" }),
    )
}

#[test]
fn forced_login_emits_ndjson_persists_token_and_confirms_principal() {
    let access_token_prefix = "unique-new-access-token";
    let access_token = format!(
        "{access_token_prefix}{}",
        "x".repeat(65_536 - access_token_prefix.len())
    );
    let actions = serde_json::json!([{
        "id": "organization.create",
        "kind": "playbook",
        "guide": "https://docs.usefulmachinery.com/agent/actions/organization.create.md"
    }]);
    let server = ScriptedServer::respond(vec![
        json_http_response(
            "200 OK",
            serde_json::json!({
                "device_code": "unique-private-device-code",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://auth.fixture.example/activate",
                "verification_uri_complete": "https://auth.fixture.example/activate?user_code=ABCD-EFGH",
                "expires_in": 600,
                "interval": 1
            }),
        ),
        json_http_response(
            "400 Bad Request",
            serde_json::json!({ "error": "authorization_pending" }),
        ),
        issued_token_response(&access_token, "unique-issued-refresh-token"),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {
                    "id": "prn_fixture",
                    "type": "human",
                    "state": "active",
                    "displayName": "Ada Lovelace"
                },
                "actions": actions.clone()
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-replaced-access-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(FORCED_JSON_LOGIN_ARGS, &environment);

    assert!(output.status.success());
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0],
        serde_json::json!({
            "schemaVersion": 1,
            "event": "activation_required",
            "deployment": server.api_url,
            "verificationUri": "https://auth.fixture.example/activate",
            "verificationUriComplete": "https://auth.fixture.example/activate?user_code=ABCD-EFGH",
            "userCode": "ABCD-EFGH",
            "expiresAt": events[0]["expiresAt"]
        })
    );
    time::OffsetDateTime::parse(
        events[0]["expiresAt"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .expect("activation expiration should be RFC 3339");
    assert_eq!(
        events[1],
        serde_json::json!({
            "schemaVersion": 1,
            "event": "status",
            "status": {
                "schemaVersion": 1,
                "state": "authenticated",
                "deployment": server.api_url,
                "principal": {
                    "id": "prn_fixture",
                    "type": "human",
                    "state": "active",
                    "displayName": "Ada Lovelace"
                },
                "actions": actions
            }
        })
    );
    assert!(output.stderr.is_empty());
    assert_no_secret_output(
        &output,
        &[
            "unique-private-device-code",
            "unique-replaced-access-token",
            access_token_prefix,
            "unique-issued-refresh-token",
        ],
    );

    let requests = server.finish();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].starts_with("POST /auth/oauth/device/code HTTP/1.1\r\n"));
    assert_eq!(
        request_form(&requests[0]),
        [
            ("client_id", "fixture-public-client"),
            ("audience", "https://api.fixture.example"),
            ("scope", "openid profile email offline_access"),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .into()
    );
    for request in &requests[1..3] {
        assert!(request.starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
        assert_eq!(
            request_form(request),
            [
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", "unique-private-device-code"),
                ("client_id", "fixture-public-client"),
            ]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .into()
        );
    }
    assert!(requests[3].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    assert!(
        header_value(&requests[3], "authorization").strip_prefix("Bearer ")
            == Some(access_token.as_str()),
        "principal confirmation should carry the complete access token"
    );

    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(stored["schemaVersion"], 1);
    assert_eq!(stored["credentials"].as_array().unwrap().len(), 1);
    assert!(
        stored["credentials"][0]["accessToken"].as_str() == Some(access_token.as_str()),
        "the credential file should hold the complete access token"
    );
    time::OffsetDateTime::parse(
        stored["credentials"][0]["expiresAt"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .expect("stored expiration should be RFC 3339");
    assert_eq!(
        stored["credentials"][0]["refreshToken"],
        "unique-issued-refresh-token"
    );
    assert!(
        fs::read_dir(credential_directory.path())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp."))
    );
}

#[test]
fn existing_authenticated_credential_short_circuits_device_authorization() {
    let server = ScriptedServer::respond(vec![json_http_response(
        "200 OK",
        serde_json::json!({
            "principal": {
                "id": "prn_existing",
                "type": "human",
                "state": "active"
            }
        }),
    )]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-existing-access-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "status");
    assert_eq!(events[0]["status"]["state"], "authenticated");
    assert!(output.stderr.is_empty());
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
}

#[test]
fn existing_credential_of_a_refused_account_reports_forbidden_without_signing_in() {
    let server = ScriptedServer::respond(vec![forbidden_problem_response()]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-refused-existing-access-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "status");
    assert_eq!(events[0]["status"]["state"], "forbidden");
    assert!(output.stderr.is_empty());
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
}

#[test]
fn human_login_writes_activation_and_terminal_result_to_stdout() {
    let server = ScriptedServer::respond(vec![
        device_authorization_response("unique-human-private-device-code", "HUMAN-CODE"),
        denied_token_response(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--force", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        concat!(
            "Sign in to Useful Machinery\n",
            "\n",
            "  Open: https://auth.fixture.example/activate\n",
            "  Code: HUMAN-CODE\n",
            "\n",
            "Waiting for authorization...\n",
            "\n",
            "Sign-in failed during token_polling: denied.\n"
        )
    );
    assert!(
        !output
            .stdout
            .windows("unique-human-private-device-code".len())
            .any(|window| window == b"unique-human-private-device-code")
    );
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn human_login_prefers_the_direct_link_and_explains_required_signup() {
    let server = ScriptedServer::respond(vec![
        json_http_response(
            "200 OK",
            serde_json::json!({
                "device_code": "unique-human-signup-device-code",
                "user_code": "SIGNUP-CODE",
                "verification_uri": "https://auth.fixture.example/activate",
                "verification_uri_complete": "https://auth.fixture.example/activate?user_code=SIGNUP-CODE",
                "expires_in": 600,
                "interval": 1
            }),
        ),
        issued_token_response(
            "unique-human-signup-access-token",
            "unique-human-signup-refresh-token",
        ),
        principal_not_provisioned_response(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--force", "--allow-insecure-http"],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        concat!(
            "Sign in to Useful Machinery\n",
            "\n",
            "  Open: https://auth.fixture.example/activate?user_code=SIGNUP-CODE\n",
            "  Code: SIGNUP-CODE\n",
            "\n",
            "Waiting for authorization...\n",
            "\n",
            "✓ Signed in to Useful Machinery.\n",
            "! Your Useful Machinery account still needs to be set up.\n"
        )
    );
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn human_login_names_an_existing_authenticated_principal() {
    let server = ScriptedServer::respond(vec![json_http_response(
        "200 OK",
        serde_json::json!({
            "principal": {
                "id": "prn_ada",
                "type": "human",
                "state": "active",
                "displayName": "Ada Lovelace"
            }
        }),
    )]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-existing-human-access-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(&["account", "login", "--allow-insecure-http"], &environment);

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "✓ Signed in as Ada Lovelace.\n"
    );
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn unauthenticated_existing_check_starts_device_authorization() {
    let server = ScriptedServer::respond(vec![
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401
            }),
        ),
        device_authorization_response("private-expiring-device-code", "EXPIRE-CODE"),
        json_http_response(
            "400 Bad Request",
            serde_json::json!({ "error": "expired_token" }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "activation_required");
    assert_eq!(events[1]["event"], "failed");
    assert_eq!(events[1]["outcome"], "expired");
    assert_eq!(events[1]["phase"], "token_polling");
    assert!(output.stderr.is_empty());
    let requests = server.finish();
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    assert!(useful_test_support::request_header(&requests[0], "authorization").is_none());
    assert!(requests[1].starts_with("POST /auth/oauth/device/code HTTP/1.1\r\n"));
    assert!(requests[2].starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
}

#[test]
fn existing_status_unreachable_emits_failure_without_device_authorization() {
    let server = ScriptedServer::respond(vec![http_response("503 Service Unavailable", None, &[])]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(4));
    assert_eq!(
        json_lines(&output.stdout),
        vec![serde_json::json!({
            "schemaVersion": 1,
            "event": "failed",
            "deployment": server.api_url,
            "outcome": "unreachable",
            "phase": "existing_credential_check",
            "category": "server"
        })]
    );
    assert!(output.stderr.is_empty());
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
}

#[test]
fn existing_status_protocol_error_emits_failure_without_device_authorization() {
    let server = ScriptedServer::respond(vec![json_http_response("200 OK", serde_json::json!({}))]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &["account", "login", "--json", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        json_lines(&output.stdout),
        vec![serde_json::json!({
            "schemaVersion": 1,
            "event": "failed",
            "deployment": server.api_url,
            "outcome": "protocol_error",
            "phase": "existing_credential_check"
        })]
    );
    assert!(output.stderr.is_empty());
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
}

#[test]
fn human_existing_status_protocol_failure_uses_shared_renderer_with_reason() {
    let server = ScriptedServer::respond(vec![json_http_response("200 OK", serde_json::json!({}))]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(&["account", "login", "--allow-insecure-http"], &environment);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    server.finish();
}

#[test]
fn denied_forced_login_preserves_the_previous_credential() {
    let server = ScriptedServer::respond(vec![
        device_authorization_response("unique-denied-device-code", "DENY-CODE"),
        denied_token_response(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-previous-access-token",
        "2999-01-01T00:00:00Z",
    );
    let before = fs::read(&credential_path).unwrap();
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &[
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "activation_required");
    assert!(events[0].get("verificationUriComplete").is_none());
    assert_eq!(
        events[1],
        serde_json::json!({
            "schemaVersion": 1,
            "event": "failed",
            "deployment": server.api_url,
            "outcome": "denied",
            "phase": "token_polling"
        })
    );
    assert!(output.stderr.is_empty());
    assert_eq!(fs::read(&credential_path).unwrap(), before);
    server.finish();
}

#[test]
fn human_login_connection_failure_names_the_oauth_issuer_and_cause_on_stderr() {
    let refused = api_test_support::RefusedPort::hold();
    let api_url = "http://api.fixture.test/api";
    let issuer = format!("http://{}/auth/", refused.address());
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path = credential_path.to_str().unwrap();
    let environment = [
        (CREDENTIALS_FILE_VARIABLE, credential_path),
        ("USEFUL_API_URL", api_url),
        ("USEFUL_AUTH_ISSUER", issuer.as_str()),
        ("USEFUL_AUTH_AUDIENCE", "https://api.fixture.example"),
        ("USEFUL_AUTH_CLIENT_ID", "fixture-public-client"),
    ];

    let output = run_with_env(
        &["account", "login", "--force", "--allow-insecure-http"],
        &environment,
    );

    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn login_unreachable_failures_report_the_active_phase() {
    let cases = [
        (
            vec![http_response("503 Service Unavailable", None, &[])],
            "device_authorization",
            1,
            "server",
        ),
        (
            vec![http_response("429 Too Many Requests", None, &[])],
            "device_authorization",
            1,
            "rate_limited",
        ),
        (
            vec![
                device_authorization_response("private-device-code", "RETRY-CODE"),
                http_response("503 Service Unavailable", None, &[]),
            ],
            "token_polling",
            2,
            "server",
        ),
    ];

    for (responses, expected_phase, expected_events, expected_category) in cases {
        let server = ScriptedServer::respond(responses);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        let credential_path_string = credential_path.to_str().unwrap();
        let environment = login_environment(&server, credential_path_string);

        let output = run_with_env(FORCED_JSON_LOGIN_ARGS, &environment);

        assert_eq!(output.status.code(), Some(4));
        let events = json_lines(&output.stdout);
        assert_eq!(events.len(), expected_events);
        let failure = events.last().unwrap();
        assert_eq!(failure["event"], "failed");
        assert_eq!(failure["outcome"], "unreachable");
        assert_eq!(failure["phase"], expected_phase);
        assert_eq!(failure["category"], expected_category);
        assert!(output.stderr.is_empty());
        server.finish();
    }
}

#[test]
fn login_protocol_failures_report_the_active_phase() {
    let redirect_target = TcpListener::bind("127.0.0.1:0").unwrap();
    redirect_target.set_nonblocking(true).unwrap();
    let location = format!(
        "http://{}/redirected",
        redirect_target.local_addr().unwrap()
    );
    let redirect = http_response_with_headers("302 Found", None, &[("Location", &location)], &[]);

    let device_body = || device_authorization_body("private-device-code", "PROTO-CODE");
    let device_with = |field: &str, value| {
        let mut body = device_body();
        body[field] = value;
        json_http_response("200 OK", body)
    };
    let mut oversized_device = serde_json::to_vec(&device_body()).unwrap();
    oversized_device.resize(1024 * 1024 + 1, b' ');
    let device_cases = [
        (
            "missing device fields",
            json_http_response("200 OK", serde_json::json!({})),
        ),
        (
            "empty device code",
            device_with("device_code", serde_json::json!("")),
        ),
        (
            "unsafe activation URL",
            device_with("verification_uri", serde_json::json!("javascript:alert(1)")),
        ),
        (
            "zero device lifetime",
            device_with("expires_in", serde_json::json!(0)),
        ),
        (
            "zero polling interval",
            device_with("interval", serde_json::json!(0)),
        ),
        ("device redirect", redirect.clone()),
        (
            "oversized device body",
            http_response("200 OK", Some("application/json"), &oversized_device),
        ),
    ];

    let token_body = || issued_token_body("unique-protocol-token", "unique-protocol-refresh-token");
    let token_with = |field: &str, value| {
        let mut body = token_body();
        body[field] = value;
        json_http_response("200 OK", body)
    };
    let mut missing_refresh_token = token_body();
    missing_refresh_token
        .as_object_mut()
        .unwrap()
        .remove("refresh_token");
    let token_cases = [
        (
            "missing token fields",
            json_http_response("200 OK", serde_json::json!({})),
        ),
        (
            "missing refresh token",
            json_http_response("200 OK", missing_refresh_token),
        ),
        (
            "wrong token type",
            token_with("token_type", serde_json::json!("MAC")),
        ),
        (
            "zero token lifetime",
            token_with("expires_in", serde_json::json!(0)),
        ),
        (
            "empty access token",
            token_with("access_token", serde_json::json!("")),
        ),
        (
            "oversized access token",
            token_with("access_token", serde_json::json!("x".repeat(65_537))),
        ),
        ("token redirect", redirect),
    ];

    let cases = device_cases
        .into_iter()
        .map(|(case, response)| (case, vec![response], "device_authorization", 1))
        .chain(token_cases.into_iter().map(|(case, response)| {
            (
                case,
                vec![json_http_response("200 OK", device_body()), response],
                "token_polling",
                2,
            )
        }))
        .chain([(
            "missing principal fields",
            vec![
                json_http_response("200 OK", device_body()),
                json_http_response("200 OK", token_body()),
                json_http_response("200 OK", serde_json::json!({})),
            ],
            "principal_confirmation",
            2,
        )]);

    for (case, responses, expected_phase, expected_events) in cases {
        let server = ScriptedServer::respond(responses);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        write_credential_fixture_for_deployment(
            &credential_path,
            &server.api_url,
            &server.issuer,
            "unique-protocol-previous-token",
            "2999-01-01T00:00:00Z",
        );
        let before = fs::read(&credential_path).unwrap();
        let credential_path_string = credential_path.to_str().unwrap();
        let environment = login_environment(&server, credential_path_string);

        let output = run_with_env(FORCED_JSON_LOGIN_ARGS, &environment);

        assert_eq!(output.status.code(), Some(1), "{case}");
        let events = json_lines(&output.stdout);
        assert_eq!(events.len(), expected_events, "{case}");
        let failure = events.last().unwrap();
        assert_eq!(failure["event"], "failed", "{case}");
        assert_eq!(failure["outcome"], "protocol_error", "{case}");
        assert_eq!(failure["phase"], expected_phase, "{case}");
        assert!(output.stderr.is_empty(), "{case}");
        // The principal check happens after the issued token has been saved.
        if expected_phase != "principal_confirmation" {
            assert_eq!(fs::read(&credential_path).unwrap(), before, "{case}");
        }
        server.finish();
    }
    assert!(matches!(
        redirect_target.accept(),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock
    ));
}

fn login_with_provider_polling(
    server: &ScriptedServer,
    credential_path: &Path,
) -> BufferedCandidate {
    Command::new(crate::executable())
        .args(FORCED_JSON_LOGIN_ARGS)
        .envs(login_environment(server, credential_path.to_str().unwrap()))
        .env_remove("USEFUL_TEST_POLL_INTERVAL_MILLISECONDS")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .expect("login process should start")
}

#[test]
fn slow_down_lengthens_polling_and_does_not_end_login() {
    let mut server = ScriptedServer::start(
        vec![
            device_authorization_response("private-device-code", "SLOW-CODE"),
            json_http_response(
                "429 Too Many Requests",
                serde_json::json!({ "error": "slow_down" }),
            ),
            issued_token_response("unique-slow-down-token", "unique-slow-down-refresh-token"),
            json_http_response(
                "200 OK",
                serde_json::json!({
                    "principal": { "id": "prn_fixture", "type": "human", "state": "active" }
                }),
            ),
        ],
        Some(1),
    );
    let directory = private_credential_directory();
    let child = login_with_provider_polling(&server, &directory.path().join("credentials.json"));

    assert!(
        server
            .next_request()
            .starts_with("POST /auth/oauth/device/code ")
    );
    let device_requested = monotonic_now();
    assert!(server.next_request().starts_with("POST /auth/oauth/token "));
    let first_gap = monotonic_now().duration_since(device_requested);

    let releasing_slow_down = monotonic_now();
    server.release_paused_response();
    assert!(server.next_request().starts_with("POST /auth/oauth/token "));
    let second_gap = monotonic_now().duration_since(releasing_slow_down);

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "activation_required");
    assert_eq!(events[1]["event"], "status");
    assert_eq!(events[1]["status"]["state"], "authenticated");
    assert!(output.stderr.is_empty());
    assert!(server.finish()[0].starts_with("GET /api/v1/me "));

    // The first gap includes loopback and fixture scheduling. Compare it at the
    // provider's whole-second precision so that jitter does not subtract from
    // the five-second increase observed from release of the slow_down response.
    let first_gap_seconds = (first_gap + Duration::from_millis(500)).as_secs();
    assert_eq!(first_gap_seconds, 1, "initial polling gap: {first_gap:?}");
    assert!(
        second_gap >= Duration::from_secs(first_gap_seconds + 5),
        "polling gaps: {first_gap:?}, then {second_gap:?}"
    );
}

#[test]
fn device_code_lifetime_ends_login_as_expired() {
    let mut device = device_authorization_body("private-device-code", "EXPIRY-CODE");
    device["expires_in"] = serde_json::json!(2);
    let mut server = ScriptedServer::start(
        vec![
            json_http_response("200 OK", device),
            json_http_response(
                "400 Bad Request",
                serde_json::json!({ "error": "authorization_pending" }),
            ),
        ],
        Some(0),
    );
    let directory = private_credential_directory();
    let credential_path = directory.path().join("credentials.json");
    let child = login_with_provider_polling(&server, &credential_path);

    assert!(
        server
            .next_request()
            .starts_with("POST /auth/oauth/device/code ")
    );
    let releasing_device_code = monotonic_now();
    server.release_paused_response();
    let output = child.wait_with_output().unwrap();
    let elapsed = monotonic_now().duration_since(releasing_device_code);

    assert_eq!(output.status.code(), Some(1));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "activation_required");
    assert_eq!(events[1]["event"], "failed");
    assert_eq!(events[1]["outcome"], "expired");
    assert_eq!(events[1]["phase"], "token_polling");
    assert!(output.stderr.is_empty());
    assert!(
        elapsed >= Duration::from_secs(2),
        "device flow ended after {elapsed:?}"
    );
    assert!(!credential_path.exists());
    assert!(server.finish()[0].starts_with("POST /auth/oauth/token "));
}

#[test]
fn http_activation_url_is_accepted_with_the_opt_in() {
    let verification_uri = "http://auth.fixture.example/activate";
    let mut device = device_authorization_body("private-device-code", "HTTP-CODE");
    device["verification_uri"] = serde_json::json!(verification_uri);
    let server = ScriptedServer::respond(vec![
        json_http_response("200 OK", device),
        denied_token_response(),
    ]);
    let directory = private_credential_directory();
    let credential_path = directory.path().join("credentials.json");
    let environment = login_environment(&server, credential_path.to_str().unwrap());

    let output = run_with_env(FORCED_JSON_LOGIN_ARGS, &environment);

    assert_eq!(output.status.code(), Some(1));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "activation_required");
    assert_eq!(events[0]["verificationUri"], verification_uri);
    assert_eq!(events[1]["outcome"], "denied");
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn local_login_failure_emits_no_auth_event_or_network_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let api_url = format!("http://{address}/api");
    let issuer = format!("http://{address}/auth/");
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let malformed = br#"{"accessToken":"unique-local-login-secret""#;
    let mut credential_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&credential_path)
        .unwrap();
    credential_file.write_all(malformed).unwrap();
    drop(credential_file);
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = [
        (CREDENTIALS_FILE_VARIABLE, credential_path_string),
        ("USEFUL_API_URL", api_url.as_str()),
        ("USEFUL_AUTH_ISSUER", issuer.as_str()),
        ("USEFUL_AUTH_AUDIENCE", "https://api.fixture.example"),
        ("USEFUL_AUTH_CLIENT_ID", "fixture-public-client"),
    ];

    let output = run_with_env(
        &[
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("unique-local-login-secret"));
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(fs::read(&credential_path).unwrap(), malformed);
}

#[test]
fn interrupting_login_emits_cancellation_and_exits_130() {
    let server = ScriptedServer::respond(vec![json_http_response(
        "200 OK",
        serde_json::json!({
            "device_code": "unique-cancelled-device-code",
            "user_code": "CANCEL-CODE",
            "verification_uri": "https://auth.fixture.example/activate",
            "expires_in": 600,
            "interval": 60
        }),
    )]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        "unique-cancellation-previous-token",
        "2999-01-01T00:00:00Z",
    );
    let before = fs::read(&credential_path).unwrap();
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);
    let mut command = Command::new(crate::executable());
    command
        .args([
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    // The interrupt must arrive during the production device-flow poll wait.
    command.env_remove("USEFUL_TEST_POLL_INTERVAL_MILLISECONDS");
    let mut child = command.spawn().expect("login process should start");
    let stdout = child.stdout.take().unwrap();
    let mut stdout = BufReader::new(stdout);
    let mut first_line = String::new();
    stdout
        .read_line(&mut first_line)
        .expect("activation event should be readable");
    let activation: serde_json::Value = serde_json::from_str(first_line.trim()).unwrap();
    assert_eq!(activation["event"], "activation_required");

    let raw_pid = i32::try_from(child.id()).expect("child PID should fit in i32");
    let pid = rustix::process::Pid::from_raw(raw_pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    let status = child.wait().expect("login process should stop");
    let mut remaining_stdout = String::new();
    stdout.read_to_string(&mut remaining_stdout).unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();

    assert_eq!(status.code(), Some(130));
    let cancellation: serde_json::Value =
        serde_json::from_str(remaining_stdout.trim()).expect("cancellation event should be JSON");
    assert_eq!(
        cancellation,
        serde_json::json!({
            "schemaVersion": 1,
            "event": "cancelled",
            "deployment": server.api_url
        })
    );
    assert!(stderr.is_empty());
    assert!(!first_line.contains("unique-cancelled-device-code"));
    assert!(!remaining_stdout.contains("unique-cancelled-device-code"));
    assert!(!first_line.contains("unique-cancellation-previous-token"));
    assert!(!remaining_stdout.contains("unique-cancellation-previous-token"));
    assert_eq!(fs::read(&credential_path).unwrap(), before);
    server.finish();
}

#[test]
fn interrupt_after_persistence_does_not_report_cancellation() {
    let mut server = ScriptedServer::respond_with_paused_last_response(vec![
        device_authorization_response("private-committed-device-code", "COMMIT-CODE"),
        issued_token_response(
            "unique-committed-access-token",
            "unique-committed-refresh-token",
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "principal": {
                    "id": "prn_committed",
                    "type": "human",
                    "state": "active",
                    "displayName": "Committed Login"
                }
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);
    let mut command = Command::new(crate::executable());
    command
        .args([
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("login process should start");
    let stdout = child.stdout.take().unwrap();
    let mut stdout = BufReader::new(stdout);
    let mut activation_line = String::new();
    stdout
        .read_line(&mut activation_line)
        .expect("activation event should be readable");

    let device_request = server.next_request();
    let token_request = server.next_request();
    let principal_request = server.next_request();
    assert!(device_request.starts_with("POST /auth/oauth/device/code HTTP/1.1\r\n"));
    assert!(token_request.starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
    assert!(principal_request.starts_with("GET /api/v1/me HTTP/1.1\r\n"));

    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["accessToken"],
        "unique-committed-access-token"
    );

    let raw_pid = i32::try_from(child.id()).expect("child PID should fit in i32");
    let pid = rustix::process::Pid::from_raw(raw_pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    server.release_paused_response();

    let status = child.wait().expect("login process should stop");
    let mut remaining_stdout = String::new();
    stdout.read_to_string(&mut remaining_stdout).unwrap();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();

    assert!(status.success());
    let events = json_lines(format!("{activation_line}{remaining_stdout}").as_bytes());
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], "activation_required");
    assert_eq!(events[1]["event"], "status");
    assert_eq!(events[1]["status"]["state"], "authenticated");
    assert!(!remaining_stdout.contains("cancelled"));
    assert!(stderr.is_empty());
    assert!(server.finish().is_empty());
}

#[test]
fn issued_token_is_retained_when_principal_confirmation_is_unreachable() {
    let server = ScriptedServer::respond(vec![
        device_authorization_response("private-device-code", "WAIT-CODE"),
        issued_token_response(
            "unique-retained-access-token",
            "unique-retained-refresh-token",
        ),
        http_response("503 Service Unavailable", None, &[]),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &[
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(4));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[1],
        serde_json::json!({
            "schemaVersion": 1,
            "event": "failed",
            "deployment": server.api_url,
            "outcome": "unreachable",
            "phase": "principal_confirmation",
            "category": "server"
        })
    );
    assert!(output.stderr.is_empty());
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["accessToken"],
        "unique-retained-access-token"
    );
    server.finish();
}

#[test]
fn issued_token_is_retained_when_principal_confirmation_is_forbidden() {
    let server = ScriptedServer::respond(vec![
        device_authorization_response("private-device-code", "REFUSE-CODE"),
        issued_token_response(
            "unique-refused-new-access-token",
            "unique-refused-new-refresh-token",
        ),
        forbidden_problem_response(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &[
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    let events = json_lines(&output.stdout);
    let last = events.last().expect("login should emit a terminal event");
    assert_eq!(last["event"], "status");
    assert_eq!(last["status"]["state"], "forbidden");
    assert!(output.stderr.is_empty());
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert_eq!(
        stored["credentials"][0]["accessToken"],
        "unique-refused-new-access-token"
    );
    server.finish();
}

#[test]
fn unauthenticated_principal_confirmation_emits_status_and_removes_token() {
    let server = ScriptedServer::respond(vec![
        device_authorization_response("private-device-code", "REJECT-CODE"),
        issued_token_response(
            "unique-rejected-new-token",
            "unique-rejected-new-refresh-token",
        ),
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401
            }),
        ),
        json_http_response(
            "400 Bad Request",
            serde_json::json!({"error": "invalid_grant"}),
        ),
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &[
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(3));
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["event"], "status");
    assert_eq!(events[1]["status"]["state"], "unauthenticated");
    assert!(output.stderr.is_empty());
    let stored: serde_json::Value =
        serde_json::from_slice(&fs::read(&credential_path).unwrap()).unwrap();
    assert!(stored["credentials"].as_array().unwrap().is_empty());
    server.finish();
}

#[test]
fn signup_required_principal_confirmation_preserves_opaque_actions() {
    let actions = serde_json::json!([{
        "id": "future.action",
        "kind": "future-kind",
        "guide": "https://example.invalid/guide",
        "unknown": true
    }]);
    let server = ScriptedServer::respond(vec![
        device_authorization_response("private-device-code", "SIGNUP-CODE"),
        issued_token_response("unique-signup-token", "unique-signup-refresh-token"),
        problem_http_response(
            "403 Forbidden",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/principal-not-provisioned",
                "title": "Principal not provisioned",
                "status": 403,
                "actions": actions
            }),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    let credential_path_string = credential_path.to_str().unwrap();
    let environment = login_environment(&server, credential_path_string);

    let output = run_with_env(
        &[
            "account",
            "login",
            "--force",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    let events = json_lines(&output.stdout);
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["event"], "status");
    assert_eq!(events[1]["status"]["state"], "signup_required");
    assert_eq!(events[1]["status"]["actions"], actions);
    assert!(events[1]["status"].get("nextAction").is_none());
    assert!(output.stderr.is_empty());
    server.finish();
}
