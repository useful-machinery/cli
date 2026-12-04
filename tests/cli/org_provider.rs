use super::*;
use serde_json::{Value, json};

const TOKEN: &str = "unique-organization-provider-session";
const ISSUER: &str = "https://issuer.example";
const GITHUB_ISSUER: &str = "https://github.com";
const ROWS: &str = "/api/v1/organizations/acme/provider-rows";
const DISCOVERIES: &str = "/api/v1/organizations/acme/provider-discoveries";
const TEST_AUTHORIZATION_URL: &str = "https://issuer.example/authorize-test";

fn row(custody: &str) -> Value {
    json!({
        "provider": "jira-acme",
        "state": "enabled",
        "revision": 7,
        "row": { "displayName": "Jira for Acme", "issuer": ISSUER },
        "clientSetup": "configured",
        "client": { "stored": true, "clientId": "jira-client" },
        "lastTest": {
            "id": "opt_test",
            "status": "passed",
            "revision": 7,
            "custody": custody,
            "accessTokenLifetimeSeconds": 3600,
            "refreshTokenIssued": false,
            "createdAt": "2026-11-23T12:00:00Z",
            "expiresAt": "2026-11-23T12:15:00Z",
            "completedAt": "2026-11-23T12:04:00Z"
        },
        "createdAt": "2026-11-23T12:00:00Z",
        "updatedAt": "2026-11-23T12:04:00Z"
    })
}

fn run(args: &[&str], responses: Vec<Vec<u8>>) -> (Output, Vec<String>) {
    run_with_input(args, responses, b"")
}

fn run_with_input(args: &[&str], responses: Vec<Vec<u8>>, input: &[u8]) -> (Output, Vec<String>) {
    let (output, server) = run_against_server(args, responses, input);
    (output, server.finish())
}

fn test_command(args: &[&str], responses: Vec<Vec<u8>>, exit: i32) -> (Output, Vec<String>) {
    let (output, server) = run_against_server(args, responses, b"");
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    (output, server.finish())
}

fn run_against_server(
    args: &[&str],
    responses: Vec<Vec<u8>>,
    input: &[u8],
) -> (Output, ScriptedServer) {
    let (server, _directory, _path, credentials) =
        organization::prepared_organization(responses, TOKEN);
    let mut environment = deployment_environment(&server.api_url, &credentials).to_vec();
    environment.push(("USEFUL_ORG", "acme"));
    let mut command = vec!["org", "provider"];
    command.extend_from_slice(args);
    command.push("--allow-insecure-http");
    let output = run_with_stdin(&command, &environment, input);
    (output, server)
}

fn row_file() -> (tempfile::TempDir, Value) {
    let directory = tempfile::tempdir().unwrap();
    let row = json!({
        "provider": "jira-acme",
        "displayName": "Jira for Acme",
        "apiBaseUrl": ISSUER,
        "authorizationUrl": format!("{ISSUER}/owner-authorize"),
        "credential": { "apiScheme": "Bearer", "gitUsername": "" },
        "scopes": ["openid", "offline_access"],
        "subjectLookup": { "kind": "openid_userinfo", "path": "/userinfo" },
        "environment": {
            "token": "JIRA_ACME_TOKEN",
            "tokenFile": "JIRA_ACME_TOKEN_FILE"
        }
    });
    write_row_file(&directory, &row);
    (directory, row)
}

fn write_row_file(directory: &tempfile::TempDir, row: &Value) {
    fs::write(directory.path().join("row.json"), row.to_string()).unwrap();
}

fn discovery_response() -> Vec<u8> {
    json_http_response(
        "200 OK",
        json!({
            "issuer": ISSUER,
            "proposal": {
                "issuer": ISSUER,
                "authorizationUrl": format!("{ISSUER}/authorize"),
                "tokenUrl": format!("{ISSUER}/token"),
                "clientSetup": ["configured"],
                "tokenEndpointAuth": "client_secret_post"
            }
        }),
    )
}

fn github_discovery() -> Value {
    json!({
        "issuer": GITHUB_ISSUER,
        "row": {
            "provider": "github",
            "issuer": GITHUB_ISSUER,
            "authorizationUrl": "https://github.com/login/oauth/authorize",
            "tokenUrl": "https://github.com/login/oauth/access_token",
            "scopes": [],
            "clientSetup": ["configured"]
        }
    })
}

fn disabled_row() -> Value {
    let mut row = row("brokered");
    row["state"] = "disabled".into();
    row
}

fn conflict(kind: &str, members: Value) -> Vec<u8> {
    let mut problem = members;
    problem["status"] = 409.into();
    problem["title"] = "Conflict".into();
    problem["type"] = format!("https://api.usefulmachinery.com/problems/{kind}").into();
    http_response(
        "409 Conflict",
        Some("application/problem+json"),
        problem.to_string().as_bytes(),
    )
}

fn request_body(request: &str) -> Value {
    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
}

fn list_response(items: Vec<Value>) -> Vec<u8> {
    json_http_response("200 OK", json!({ "items": items }))
}

fn pending_test() -> Value {
    json!({
        "id": "opt_test",
        "status": "pending",
        "revision": 7,
        "createdAt": "2026-11-23T12:00:00Z",
        "expiresAt": "2026-11-23T12:15:00Z"
    })
}

fn start_test_response() -> Vec<u8> {
    json_http_response(
        "201 Created",
        json!({
            "provider": "jira-acme",
            "test": pending_test(),
            "authorizationUrl": TEST_AUTHORIZATION_URL
        }),
    )
}

fn test_row(test: Value) -> Value {
    let mut row = disabled_row();
    row["lastTest"] = test;
    row
}

#[test]
fn list_reads_organization_provider_rows_with_the_owner_session() {
    let mut conflicting = row("brokered");
    conflicting["provider"] = "wiki-acme".into();
    conflicting["state"] = "disabled".into();
    conflicting["revision"] = 11.into();
    conflicting["conflict"] = json!({ "kind": "issuer", "with": "deployment-wiki" });
    let (output, requests) = run(
        &["list", "--org", "acme"],
        vec![list_response(vec![row("brokered"), conflicting])],
    );

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for value in [
        "jira-acme",
        "enabled",
        "7",
        "wiki-acme",
        "disabled",
        "11",
        "issuer",
        "deployment-wiki",
    ] {
        assert!(stdout.contains(value), "{stdout}");
    }
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("GET {ROWS} HTTP/1.1\r\n")));
    assert_eq!(
        header_value(&requests[0], "authorization"),
        format!("Bearer {TOKEN}")
    );
}

#[test]
fn show_returns_the_provider_row_client_metadata_and_last_test_as_json() {
    let mut row = row("stored");
    row["client"]["clientSecret"] = "unexpected-secret-member".into();
    let (output, _) = run(
        &["show", "jira-acme", "--json"],
        vec![list_response(vec![row])],
    );

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let answer: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(answer["state"], "enabled");
    assert_eq!(answer["revision"], 7);
    assert_eq!(
        answer["client"],
        json!({ "stored": true, "clientId": "jira-client" })
    );
    assert_eq!(answer["lastTest"]["custody"], "stored");
    assert_eq!(answer["row"]["displayName"], "Jira for Acme");
    assert!(!stdout.contains("clientSecret"));
    assert!(!stdout.contains("unexpected-secret-member"));
}

#[test]
fn show_explains_durable_runner_tokens_only_for_a_passed_stored_test() {
    for (custody, durable) in [("stored", true), ("brokered", false)] {
        let (output, _) = run(
            &["show", "jira-acme"],
            vec![list_response(vec![row(custody)])],
        );

        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(custody), "{stdout}");
        assert_eq!(stdout.contains("durable token"), durable, "{stdout}");
    }
}

#[test]
fn show_reports_an_unlisted_provider_as_not_found() {
    let (output, requests) = run(
        &["show", "not-listed", "--json"],
        vec![list_response(vec![row("brokered")])],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer["outcome"], "not_found");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("GET {ROWS} HTTP/1.1\r\n")));
}

#[test]
fn discover_posts_the_issuer_and_prints_the_proposal_or_reason() {
    let proposal = json!({
        "issuer": ISSUER,
        "authorizationUrl": format!("{ISSUER}/authorize"),
        "tokenUrl": format!("{ISSUER}/token"),
        "clientSetup": ["configured"],
        "tokenEndpointAuth": "client_secret_post"
    });
    for (answer, exit, expected) in [
        (
            json!({ "issuer": ISSUER, "proposal": proposal }),
            0,
            "/authorize",
        ),
        (
            json!({ "issuer": ISSUER, "reason": "issuer_mismatch" }),
            1,
            "issuer_mismatch",
        ),
    ] {
        let (output, requests) = run(
            &["discover", ISSUER, "--org", "acme"],
            vec![json_http_response("200 OK", answer)],
        );

        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stdout.contains(expected) || stderr.contains(expected),
            "{stdout}{stderr}"
        );
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with(&format!("POST {DISCOVERIES} HTTP/1.1\r\n")));
        let (_, body) = requests[0].split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({ "issuer": ISSUER })
        );
        assert!(useful_test_support::request_header(&requests[0], "idempotency-key").is_none());
    }
}

#[test]
fn discover_prints_the_github_row_as_a_success() {
    let answer = github_discovery();
    let response = json_http_response("200 OK", answer.clone());
    let (output, _) = run(&["discover", GITHUB_ISSUER], vec![response.clone()]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("/login/oauth/authorize"), "{stdout}");

    let (output, _) = run(&["discover", GITHUB_ISSUER, "--json"], vec![response]);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        answer
    );
}

#[test]
fn all_provider_reads_explain_that_a_forbidden_operation_requires_an_owner() {
    for args in [&["list"][..], &["show", "jira-acme"], &["discover", ISSUER]] {
        let response = organization::organization_problem(
            "403 Forbidden",
            403,
            "https://api.usefulmachinery.com/problems/forbidden",
        );

        let mut command = args.to_vec();
        command.push("--json");
        let (output, _) = run(&command, vec![response.clone()]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(answer["outcome"], "forbidden");

        let (output, _) = run(args, vec![response]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("Only an owner"), "{stderr}");
        assert!(stderr.contains("manage its providers"), "{stderr}");
    }
}

#[test]
fn provider_commands_refuse_a_service_key_before_sending_a_request() {
    for mut args in [
        vec!["list"],
        vec!["show", "jira-acme"],
        vec!["discover", ISSUER],
    ] {
        args.extend_from_slice(&["--api-key-file", "unused.key"]);
        let (output, requests) = run(&args, vec![]);

        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--api-key-file"));
        assert!(requests.is_empty());
    }
}

#[test]
fn add_merges_proposal_defaults_and_replays_the_same_create() {
    let (directory, mut row) = row_file();
    let path = directory.path().join("row.json");
    let (output, requests) = run(
        &["add", ISSUER, "--row", path.to_str().unwrap()],
        vec![
            discovery_response(),
            Vec::new(),
            json_http_response("201 Created", disabled_row()),
        ],
    );

    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("disabled"), "{stdout}");
    assert!(stdout.contains("test jira-acme"), "{stdout}");
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with(&format!("POST {DISCOVERIES} HTTP/1.1\r\n")));
    assert_eq!(request_body(&requests[0]), json!({ "issuer": ISSUER }));

    row["issuer"] = ISSUER.into();
    row["tokenUrl"] = format!("{ISSUER}/token").into();
    row["clientSetup"] = json!(["configured"]);
    row["tokenEndpointAuth"] = "client_secret_post".into();
    let key = header_value(&requests[1], "idempotency-key");
    assert!(!key.is_empty());
    for request in &requests[1..] {
        assert!(request.starts_with(&format!("POST {ROWS} HTTP/1.1\r\n")));
        assert_eq!(request_body(request), json!({ "row": row }));
        assert_eq!(header_value(request, "idempotency-key"), key);
    }
    assert_eq!(
        requests[1].split_once("\r\n\r\n").unwrap().1,
        requests[2].split_once("\r\n\r\n").unwrap().1
    );
}

#[test]
fn add_reads_a_configured_client_secret_from_stdin_without_printing_it() {
    const SECRET: &str = "unique-provider-client-secret";
    let (directory, _) = row_file();
    let path = directory.path().join("row.json");
    let (output, requests) = run_with_input(
        &[
            "add",
            ISSUER,
            "--row",
            path.to_str().unwrap(),
            "--client-id",
            "jira-client",
            "--client-secret-file",
            "-",
            "--json",
        ],
        vec![
            discovery_response(),
            json_http_response("201 Created", disabled_row()),
        ],
        format!("{SECRET}\r\n").as_bytes(),
    );

    assert!(output.status.success(), "{output:?}");
    assert_eq!(requests.len(), 2);
    assert_eq!(
        request_body(&requests[1])["client"],
        json!({ "clientId": "jira-client", "clientSecret": SECRET })
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(SECRET));
    }
}

#[test]
fn add_uses_the_discovered_github_row_with_optional_scope_overrides() {
    // SC-ORGPROVIDER-4
    let directory = tempfile::tempdir().unwrap();
    let overrides = json!({ "scopes": ["repo"] });
    write_row_file(&directory, &overrides);
    let path = directory.path().join("row.json");
    let discovery = github_discovery();
    let mut created = disabled_row();
    created["provider"] = "github".into();
    created["row"] = discovery["row"].clone();

    for use_overrides in [false, true] {
        let mut args = vec![
            "add",
            GITHUB_ISSUER,
            "--client-id",
            "github-client",
            "--client-secret-file",
            "-",
        ];
        let mut expected = discovery["row"].clone();
        if use_overrides {
            args.extend_from_slice(&["--row", path.to_str().unwrap()]);
            expected["scopes"] = overrides["scopes"].clone();
        }
        let (output, server) = run_against_server(
            &args,
            vec![
                json_http_response("200 OK", discovery.clone()),
                json_http_response("201 Created", created.clone()),
            ],
            b"github-secret\n",
        );

        assert!(output.status.success(), "{output:?}");
        let requests = server.finish();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with(&format!("POST {DISCOVERIES} HTTP/1.1\r\n")));
        assert_eq!(
            request_body(&requests[0]),
            json!({ "issuer": GITHUB_ISSUER })
        );
        assert!(requests[1].starts_with(&format!("POST {ROWS} HTTP/1.1\r\n")));
        assert_eq!(
            request_body(&requests[1]),
            json!({
                "row": expected,
                "client": { "clientId": "github-client", "clientSecret": "github-secret" }
            })
        );
    }
}

#[test]
fn add_requires_a_row_file_when_discovery_returns_only_a_proposal() {
    let (output, server) = run_against_server(&["add", ISSUER], vec![discovery_response()], b"");

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--row"));
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("POST {DISCOVERIES} HTTP/1.1\r\n")));
}

#[test]
fn add_refuses_an_issuer_mismatch_before_discovery() {
    let (directory, mut row) = row_file();
    row["issuer"] = "https://other.example".into();
    write_row_file(&directory, &row);
    let path = directory.path().join("row.json");
    let (output, requests) = run(&["add", ISSUER, "--row", path.to_str().unwrap()], vec![]);

    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("issuer"));
    assert!(requests.is_empty());
}

#[test]
fn add_stops_if_discovery_does_not_propose_a_row() {
    let (directory, _) = row_file();
    let path = directory.path().join("row.json");
    let (output, requests) = run(
        &["add", ISSUER, "--row", path.to_str().unwrap()],
        vec![json_http_response(
            "200 OK",
            json!({ "issuer": ISSUER, "reason": "issuer_mismatch" }),
        )],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("issuer_mismatch"));
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("POST {DISCOVERIES} HTTP/1.1\r\n")));
}

#[test]
fn update_sends_the_listed_or_explicit_revision_and_explains_a_conflict() {
    let (directory, mut row_file) = row_file();
    row_file["issuer"] = ISSUER.into();
    write_row_file(&directory, &row_file);
    let path = directory.path().join("row.json");
    let args = ["update", "jira-acme", "--row", path.to_str().unwrap()];
    let (output, requests) = run(
        &args,
        vec![
            list_response(vec![row("stored")]),
            json_http_response("200 OK", disabled_row()),
        ],
    );

    assert!(output.status.success(), "{output:?}");
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with(&format!("GET {ROWS} HTTP/1.1\r\n")));
    assert!(requests[1].starts_with(&format!("PATCH {ROWS}/jira-acme HTTP/1.1\r\n")));
    assert_eq!(
        request_body(&requests[1]),
        json!({ "revision": 7, "row": row_file })
    );

    let mut pinned = args.to_vec();
    pinned.extend_from_slice(&["--revision", "5"]);
    let (output, requests) = run(
        &pinned,
        vec![conflict("provider-row-revision-conflict", json!({}))],
    );

    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("show jira-acme"), "{stderr}");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("PATCH {ROWS}/jira-acme HTTP/1.1\r\n")));
    assert_eq!(
        request_body(&requests[0]),
        json!({ "revision": 5, "row": row_file })
    );
}

#[test]
fn remove_requires_confirmation_and_reports_the_blocking_credential_count() {
    let (output, requests) = run(&["remove", "jira-acme"], vec![]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--yes"));
    assert!(requests.is_empty());

    let (output, requests) = run(
        &["remove", "jira-acme", "--yes"],
        vec![conflict(
            "provider-row-has-credentials",
            json!({ "unrevokedCredentials": 3 }),
        )],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("3 unrevoked"), "{stderr}");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("POST {ROWS}/jira-acme/deletion HTTP/1.1\r\n")));

    let (output, _) = run(
        &["remove", "jira-acme", "--yes"],
        vec![http_response("204 No Content", None, b"")],
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("revokes nothing at the provider"),
        "{stdout}"
    );
}

#[test]
fn disable_reports_the_disabled_row() {
    let (output, requests) = run(
        &["disable", "jira-acme"],
        vec![json_http_response("200 OK", disabled_row())],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("disabled"));
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("POST {ROWS}/jira-acme/disablement HTTP/1.1\r\n")));
}

#[test]
fn provider_writes_report_oauth_credentials_are_off() {
    let (output, _) = run(
        &["disable", "jira-acme"],
        vec![conflict("provider-credentials-off", json!({}))],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("OAuth credentials are off in this deployment")
    );
}

#[test]
fn test_replays_the_keyed_begin_then_polls_until_the_same_test_passes() {
    let (output, requests) = test_command(
        &["test", "jira-acme"],
        vec![
            Vec::new(),
            start_test_response(),
            list_response(vec![test_row(pending_test())]),
            list_response(vec![row("brokered")]),
        ],
        0,
    );

    assert_eq!(requests.len(), 4);
    let key = header_value(&requests[0], "idempotency-key");
    assert!(!key.is_empty());
    for request in &requests[..2] {
        assert!(request.starts_with(&format!("POST {ROWS}/jira-acme/tests HTTP/1.1\r\n")));
        assert_eq!(header_value(request, "idempotency-key"), key);
    }
    for request in &requests[2..] {
        assert!(request.starts_with(&format!("GET {ROWS} HTTP/1.1\r\n")));
    }
    let stdout = String::from_utf8(output.stdout).unwrap();
    for value in [
        TEST_AUTHORIZATION_URL,
        "passed",
        "brokered",
        "3600s",
        "enabled",
    ] {
        assert!(stdout.contains(value), "{stdout}");
    }
}

#[test]
fn test_reports_failed_superseded_and_replaced_tests_as_failures() {
    let mut failed = pending_test();
    failed["status"] = "failed".into();
    failed["reason"] = "consent_denied".into();
    let mut superseded = pending_test();
    superseded["status"] = "superseded".into();
    let mut replacement = row("brokered")["lastTest"].clone();
    replacement["id"] = "opt_other_test".into();

    for (terminal, expected) in [
        (failed, "consent_denied"),
        (superseded, "row changed"),
        (replacement, "replaced"),
    ] {
        let (output, _) = test_command(
            &["test", "jira-acme"],
            vec![
                start_test_response(),
                list_response(vec![test_row(terminal)]),
            ],
            1,
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stdout.contains(expected) || stderr.contains(expected),
            "{stdout}{stderr}"
        );
    }
}

#[test]
fn test_no_wait_prints_the_authorization_url_and_show_command_without_polling() {
    let (output, requests) = test_command(
        &["test", "jira-acme", "--no-wait"],
        vec![start_test_response()],
        0,
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(TEST_AUTHORIZATION_URL), "{stdout}");
    assert!(
        stdout.contains("useful org provider show jira-acme --org acme"),
        "{stdout}"
    );
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("POST {ROWS}/jira-acme/tests HTTP/1.1\r\n")));
}

#[test]
fn test_names_the_reason_an_untestable_row_was_refused() {
    let (output, requests) = test_command(
        &["test", "jira-acme"],
        vec![conflict(
            "provider-row-untestable",
            json!({ "untestable": "client_unavailable" }),
        )],
        1,
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("client_unavailable"), "{stderr}");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with(&format!("POST {ROWS}/jira-acme/tests HTTP/1.1\r\n")));
}

#[test]
fn test_json_streams_one_document_for_the_start_and_one_for_the_result() {
    let (output, _) = test_command(
        &["test", "jira-acme", "--json"],
        vec![
            start_test_response(),
            list_response(vec![test_row(pending_test())]),
            list_response(vec![row("stored")]),
        ],
        0,
    );

    let stdout = String::from_utf8(output.stdout).unwrap();
    let events: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2, "{stdout}");
    assert_eq!(events[0]["outcome"], "pending");
    assert_eq!(events[0]["authorizationUrl"], TEST_AUTHORIZATION_URL);
    assert_eq!(events[1]["outcome"], "passed");
    assert_eq!(events[1]["state"], "enabled");
    assert_eq!(events[1]["test"]["custody"], "stored");
    assert_eq!(events[1]["test"]["accessTokenLifetimeSeconds"], 3600);
    for event in events {
        assert_eq!(event["provider"], "jira-acme");
        assert_eq!(event["test"]["id"], "opt_test");
    }
}
