//! An owner manages the organization's OAuth credential at a served provider.
use super::grant::{
    OAUTH_GRANT_ID, ORGANIZATION_ID, READ_SERVED, SENTINEL, TOKEN, prepared, private_file, problem,
    request_body, request_lines, stderr, stdout,
};
use super::*;
use serde_json::{Value, json};

const PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
const SESSION_ID: &str = "pgs_01k0z6r1w8f4jy2m7q9v3x5abc";
const CONSENT_URL: &str = "https://jira.example.test/consent";
const LIST_OAUTH: &str = "GET /api/v1/organizations/acme/provider-credentials?limit=200 HTTP/1.1";
const BEGIN: &str = "POST /api/v1/organizations/acme/provider-credentials HTTP/1.1";
const POLL: &str = "GET /api/v2/me/provider-credential-sessions/pgs_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 HTTP/1.1";
const LIST_TOKENS: &str = "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1";
const STORE_TOKEN: &str = "POST /api/v1/organizations/acme/token-credentials HTTP/1.1";
const STORE_CLIENT: &str = "POST /api/v1/organizations/acme/provider-client-credentials HTTP/1.1";
const CLIENT_ID: &str = "mock-jira-app";
const CLIENT_SECRET: &str = "synthetic-jira-client-secret";
const CLIENT_CREDENTIAL_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abe";

fn org(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Output {
    org_with_input(server, credential, args, b"")
}

fn org_with_input(
    server: &ScriptedServer,
    credential: &Path,
    args: &[&str],
    input: &[u8],
) -> Output {
    let mut arguments = vec!["org", "credential"];
    arguments.extend_from_slice(args);
    arguments.extend(["--org", "acme", "--allow-insecure-http"]);
    let environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential.to_str().unwrap(),
    );
    let output = run_with_stdin(&arguments, &environment, input);
    assert_no_secret_output(&output, &[SENTINEL, TOKEN, CLIENT_SECRET]);
    output
}

fn served() -> Vec<u8> {
    json_http_response(
        "200 OK",
        json!({"items": [
            {"provider": "jira", "kind": "oauth", "displayName": "Jira", "clientCredentials": true},
            {"provider": "jira-acme", "kind": "oauth", "clientCredentials": true},
            {"provider": "no-client-grant", "kind": "oauth"},
            {"provider": "example-token", "kind": "token", "displayName": "Example Token"}
        ]}),
    )
}

fn list(items: &[Value]) -> Vec<u8> {
    json_http_response("200 OK", json!({"items": items}))
}

fn oauth(audience: &str) -> Value {
    json!({
        "id": OAUTH_GRANT_ID,
        "kind": "oauth",
        "provider": "jira",
        "state": "active",
        "owner": "organization",
        "method": "consent",
        "custody": "stored",
        "audience": audience,
        "generation": 2,
        "createdAt": "2026-11-13T08:00:00Z",
        "connectedAt": "2026-11-13T08:01:00Z",
        "connectedBy": PRINCIPAL_ID,
        "subject": "jira-user",
        "scopes": ["read"],
        "material": SENTINEL
    })
}

fn session(audience: &str, complete: bool) -> Vec<u8> {
    let mut session = json!({
        "id": SESSION_ID,
        "provider": "jira",
        "status": if complete { "completed" } else { "pending" },
        "designatedOrganizationId": ORGANIZATION_ID,
        "audience": audience,
        "createdAt": "2026-11-13T08:00:00Z",
        "expiresAt": "2026-11-13T08:15:00Z",
        "accessToken": SENTINEL
    });
    if complete {
        session["completedAt"] = "2026-11-13T08:01:00Z".into();
        let mut result = oauth(audience);
        result.as_object_mut().unwrap().remove("method");
        session["resultCredential"] = result;
        json_http_response("200 OK", session)
    } else {
        session["authorizationUrl"] = CONSENT_URL.into();
        json_http_response("201 Created", session)
    }
}

fn consent_events(output: &Output) -> Vec<Value> {
    stdout(output)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn client_secret_line() -> Vec<u8> {
    format!("{CLIENT_SECRET}\n").into_bytes()
}

fn client_credential(audience: &str) -> Value {
    let mut credential = oauth(audience);
    credential["subject"] = CLIENT_ID.into();
    credential["method"] = "client_credentials".into();
    credential["custody"] = "brokered".into();
    credential
}

fn stored_client(status: &str, audience: &str) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&client_credential(audience)).unwrap(),
    )
}

fn assert_client_connected(output: &Output, server: ScriptedServer) {
    assert_eq!(output.status.code(), Some(0), "{}", stderr(output));
    assert!(stdout(output).contains(OAUTH_GRANT_ID));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [READ_SERVED, LIST_OAUTH, STORE_CLIENT]
    );
    assert!(!header_value(&requests[2], "idempotency-key").is_empty());
    assert_eq!(
        request_body(&requests[2]),
        json!({
            "provider": "jira",
            "audience": "all_runs",
            "clientId": CLIENT_ID,
            "clientSecret": CLIENT_SECRET
        })
    );
}

#[test]
fn connect_stores_client_credentials_from_stdin_without_consent() {
    // SC-PROVCRED-14: an owner connects Jira without consent using client credentials.
    for format in [&[][..], &["--json"][..]] {
        let (server, _directory, credential) = prepared(vec![
            served(),
            list(&[]),
            stored_client("201 Created", "all_runs"),
        ]);
        let mut args = vec!["connect", "jira", "--client-id", CLIENT_ID, "--runs", "all"];
        args.extend_from_slice(format);
        let output = org_with_input(&server, &credential, &args, &client_secret_line());
        assert_client_connected(&output, server);
    }
}

#[test]
fn connect_stores_client_credentials_from_a_private_file() {
    for format in [&[][..], &["--json"][..]] {
        let (server, directory, credential) = prepared(vec![
            served(),
            list(&[]),
            stored_client("201 Created", "all_runs"),
        ]);
        let file = private_file(directory.path(), "client-secret", &client_secret_line());
        let mut args = vec![
            "connect",
            "jira",
            "--client-id",
            CLIENT_ID,
            "--runs",
            "all",
            "--from-file",
            file.to_str().unwrap(),
        ];
        args.extend_from_slice(format);
        let output = org(&server, &credential, &args);
        assert_client_connected(&output, server);
    }
}

#[test]
fn connect_with_client_id_names_reconnect_when_the_credential_is_held() {
    let (server, _directory, credential) = prepared(vec![served(), list(&[oauth("app_runs")])]);
    let output = org(
        &server,
        &credential,
        &["connect", "jira", "--client-id", CLIENT_ID],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("useful org credential reconnect jira --client-id"));
    assert_eq!(request_lines(&server.finish()), [READ_SERVED, LIST_OAUTH]);
}

#[test]
fn reconnect_with_client_id_replaces_the_credential_and_keeps_its_audience() {
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[oauth("all_runs")]),
        stored_client("200 OK", "all_runs"),
    ]);
    let output = org_with_input(
        &server,
        &credential,
        &["reconnect", "jira", "--client-id", CLIENT_ID],
        &client_secret_line(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [READ_SERVED, LIST_OAUTH, STORE_CLIENT]
    );
    assert_eq!(
        request_body(&requests[2]),
        json!({
            "provider": "jira", "audience": "all_runs", "clientId": CLIENT_ID,
            "clientSecret": CLIENT_SECRET, "replace": true
        })
    );
}

#[test]
fn connect_reports_provider_refusal_of_client_credentials() {
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[]),
        problem("409 Conflict", 409, "client-credentials-refused"),
    ]);
    let output = org_with_input(
        &server,
        &credential,
        &["connect", "jira", "--client-id", CLIENT_ID],
        &client_secret_line(),
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("provider refused the client credentials"));
    assert_eq!(
        request_lines(&server.finish()),
        [READ_SERVED, LIST_OAUTH, STORE_CLIENT]
    );
}

#[test]
fn client_id_is_refused_for_incompatible_options_and_targets() {
    for (target_and_flags, reads_served) in [
        (&["no-client-grant"][..], true),
        (&["jira", "--no-wait"][..], false),
        (&["jira", "--timeout", "30s"][..], false),
        (&["example-token"][..], true),
        (&["github"][..], false),
        (&["--secret", "EXAMPLE"][..], false),
    ] {
        let responses = if reads_served { vec![served()] } else { vec![] };
        let (server, _directory, credential) = prepared(responses);
        let mut args = vec!["connect", "--client-id", CLIENT_ID];
        args.extend_from_slice(target_and_flags);
        let output = org(&server, &credential, &args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("--client-id"),
            "{args:?}: {}",
            stderr(&output)
        );
        if reads_served {
            assert!(
                stderr(&output).contains(target_and_flags[0]),
                "{args:?}: {}",
                stderr(&output)
            );
        }
        let lines = if reads_served {
            &[READ_SERVED][..]
        } else {
            &[][..]
        };
        assert_eq!(request_lines(&server.finish()), lines);
    }
}

#[test]
fn reconnect_with_client_id_stores_nothing_at_a_token_service() {
    // Without the refusal, the client secret on standard input would replace the held token.
    for held in [vec![org_integration::acme_example_token()], vec![]] {
        let (server, _directory, credential) = prepared(vec![served(), list(&held)]);
        let output = org_with_input(
            &server,
            &credential,
            &["reconnect", "example-token", "--client-id", CLIENT_ID],
            &client_secret_line(),
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("--client-id"),
            "{}",
            stderr(&output)
        );
        assert_eq!(request_lines(&server.finish()), [READ_SERVED, LIST_TOKENS]);
    }
}

#[test]
fn connect_starts_designated_consent_with_the_selected_audience() {
    for (args, audience) in [
        (&["--runs", "app"][..], "app_runs"),
        (&[][..], "app_runs"),
        (&["--runs", "all"][..], "all_runs"),
    ] {
        let (server, _directory, credential) =
            prepared(vec![served(), list(&[]), session(audience, false)]);
        let mut arguments = vec!["connect", "jira", "--no-wait", "--json"];
        arguments.extend_from_slice(args);
        let output = org(&server, &credential, &arguments);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let requests = server.finish();
        assert_eq!(request_lines(&requests), [READ_SERVED, LIST_OAUTH, BEGIN]);
        assert!(!header_value(&requests[2], "idempotency-key").is_empty());
        assert_eq!(
            request_body(&requests[2]),
            json!({"provider": "jira", "audience": audience})
        );
        let events = consent_events(&output);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "consent_required");
        assert_eq!(events[0]["authorizationUrl"], CONSENT_URL);
    }
}

#[test]
fn connect_waits_for_the_organizations_credential() {
    // SC-PROVCRED-9: Mina connects Jira as Acme's credential for app runs.
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[]),
        session("app_runs", false),
        session("app_runs", true),
    ]);
    let output = org(&server, &credential, &["connect", "jira", "--runs", "app"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        request_lines(&server.finish()),
        [READ_SERVED, LIST_OAUTH, BEGIN, POLL]
    );
    let shown = stdout(&output);
    for expected in [
        CONSENT_URL,
        OAUTH_GRANT_ID,
        "owner: organization",
        "custody: stored",
        "audience: app_runs",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
}

#[test]
fn connect_names_reconnect_where_the_organization_has_the_credential() {
    let (server, _directory, credential) = prepared(vec![served(), list(&[oauth("app_runs")])]);
    let output = org(&server, &credential, &["connect", "jira"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("useful org credential reconnect jira"));
    assert_eq!(request_lines(&server.finish()), [READ_SERVED, LIST_OAUTH]);
}

#[test]
fn reconnect_preserves_the_existing_audience_and_replaces_the_same_credential() {
    // `--timeout` bounds the wait for the consent, as it does on `connect`.
    for (args, audience) in [
        (&[][..], "all_runs"),
        (&["--runs", "app"][..], "app_runs"),
        (&["--timeout", "30s"][..], "all_runs"),
    ] {
        let (server, _directory, credential) = prepared(vec![
            served(),
            list(&[oauth("all_runs")]),
            session(audience, false),
            session(audience, true),
        ]);
        let mut arguments = vec!["reconnect", "jira", "--json"];
        arguments.extend_from_slice(args);
        let output = org(&server, &credential, &arguments);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let requests = server.finish();
        assert_eq!(
            request_lines(&requests),
            [READ_SERVED, LIST_OAUTH, BEGIN, POLL]
        );
        assert_eq!(
            request_body(&requests[2]),
            json!({"provider": "jira", "audience": audience})
        );
        let events = consent_events(&output);
        assert_eq!(events.len(), 2);
        assert_eq!(events[1]["outcome"], "completed");
        assert_eq!(events[1]["credential"]["id"], OAUTH_GRANT_ID);
        assert_eq!(events[1]["credential"]["audience"], audience);
    }
}

#[test]
fn connect_reports_owner_and_provider_refusals_from_the_begin() {
    for (status, code, slug, outcome) in [
        ("403 Forbidden", 403, "forbidden", "forbidden"),
        (
            "503 Service Unavailable",
            503,
            "provider-unavailable",
            "provider_unavailable",
        ),
    ] {
        let (server, _directory, credential) = prepared(vec![
            served(),
            list(&[]),
            problem(status, code, slug),
            served(),
            list(&[]),
            problem(status, code, slug),
        ]);
        let output = org(&server, &credential, &["connect", "jira", "--json"]);
        let exit = if code == 403 { 1 } else { 4 };
        assert_eq!(output.status.code(), Some(exit), "{}", stderr(&output));
        assert_eq!(consent_events(&output)[0]["outcome"], outcome);
        let human = org(&server, &credential, &["connect", "jira"]);
        let diagnostic = stderr(&human);
        assert_eq!(human.status.code(), Some(exit), "{diagnostic}");
        let remedy = if code == 403 {
            "owner"
        } else {
            "does not serve credentials"
        };
        assert!(diagnostic.contains(remedy), "{diagnostic}");
        assert_eq!(
            request_lines(&server.finish()),
            [
                READ_SERVED,
                LIST_OAUTH,
                BEGIN,
                READ_SERVED,
                LIST_OAUTH,
                BEGIN
            ]
        );
    }
}

#[test]
fn connect_refuses_unknown_providers_and_options_for_other_credential_kinds() {
    let (server, _directory, credential) = prepared(vec![served(), served()]);
    let output = org(&server, &credential, &["connect", "bitbucket"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    for name in ["jira", "example-token"] {
        assert!(stderr(&output).contains(name), "{}", stderr(&output));
    }
    let output = org(
        &server,
        &credential,
        &["connect", "example-token", "--runs", "app"],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("--runs"), "{}", stderr(&output));
    for provider in ["gitlab", "linear", "slack"] {
        let output = org(
            &server,
            &credential,
            &["connect", provider, "--runs", "app"],
        );
        let diagnostic = stderr(&output);
        assert_eq!(output.status.code(), Some(2), "{provider}: {diagnostic}");
        assert!(diagnostic.contains("--runs"), "{provider}: {diagnostic}");
    }
    let output = org(
        &server,
        &credential,
        &["connect", "jira", "--api-key-file", "key"],
    );
    let diagnostic = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{diagnostic}");
    assert!(diagnostic.contains("--api-key-file"), "{diagnostic}");
    assert_eq!(request_lines(&server.finish()), [READ_SERVED, READ_SERVED]);
}

#[test]
fn connect_routes_a_served_token_service_to_token_storage() {
    let answer = json!({
        "id": "itk_01k0z6r1w8f4jy2m7q9v3x5abc",
        "provider": "example-token",
        "owner": "organization",
        "state": "active",
        "custody": "stored",
        "audience": "all_runs",
        "organizationId": ORGANIZATION_ID,
        "version": 1,
        "connectedBy": PRINCIPAL_ID,
        "connectedAt": "2026-11-18T09:00:00Z",
        "createdAt": "2026-11-18T09:00:00Z"
    });
    let stored = http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&answer).unwrap(),
    );
    let (server, _directory, credential) = prepared(vec![served(), list(&[]), stored]);
    let output = org_with_input(
        &server,
        &credential,
        &["connect", "example-token", "--from-file", "-", "--json"],
        b"synthetic-example-token-value\n",
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [READ_SERVED, LIST_TOKENS, STORE_TOKEN]
    );
    assert_eq!(
        request_body(&requests[2]),
        json!({"provider": "example-token", "token": "synthetic-example-token-value"})
    );
}

const REVOKE_OAUTH: &str = "DELETE /api/v1/organizations/acme/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";

fn oauth_connected_by_another_member() -> Value {
    let mut item = oauth("app_runs");
    item["connectedBy"] = org_integration::OTHER_PRINCIPAL_ID.into();
    item
}

fn list_answers(oauth: &[Value]) -> Vec<Vec<u8>> {
    use org_integration::{acme_example_token, empty_list};

    vec![
        empty_list(),
        empty_list(),
        empty_list(),
        empty_list(),
        served(),
        list(&[acme_example_token()]),
        list(&[]),
        list(oauth),
    ]
}

#[test]
fn list_renders_the_oauth_credential_after_tokens_and_in_its_own_json_key() {
    use org_integration::{
        LIST_ACME_GITLAB, LIST_ACME_HOST_CREDENTIALS, LIST_ACME_INSTALLATIONS, LIST_ACME_LINEAR,
        LIST_ACME_SECRETS, LIST_ACME_SLACK, LIST_ACME_TOKENS, OTHER_PRINCIPAL_NAME,
        READ_ACME_DIRECTORY, directory, empty_list,
    };

    let answers = || {
        let mut client = client_credential("app_runs");
        client["id"] = CLIENT_CREDENTIAL_ID.into();
        client["provider"] = "jira-acme".into();
        let mut responses = list_answers(&[oauth_connected_by_another_member(), client]);
        responses.extend([directory(), empty_list()]);
        responses
    };
    let (server, _directory, credential) = prepared([answers(), answers()].concat());
    let human = org(&server, &credential, &["list"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let shown = stdout(&human);
    let oauth_at = shown.find(OAUTH_GRANT_ID).expect(&shown);
    assert!(
        shown.find("example-token").expect(&shown) < oauth_at,
        "{shown}"
    );
    let client_at = shown.find(CLIENT_CREDENTIAL_ID).expect(&shown);
    let oauth = &shown[oauth_at..client_at];
    for expected in [
        "jira",
        "active",
        "stored",
        "app_runs",
        OTHER_PRINCIPAL_NAME,
        "runner state: ready",
        "method: consent",
    ] {
        assert!(oauth.contains(expected), "{expected}: {shown}");
    }
    assert!(
        shown[client_at..].contains("method: client_credentials"),
        "{shown}"
    );

    let output = org(&server, &credential, &["list", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let document = grant::json_output(&output);
    assert_eq!(document["tokenCredentials"][0]["service"], "example-token");
    let oauth = &document["oauthCredentials"][0];
    assert_eq!(oauth["id"], OAUTH_GRANT_ID);
    assert_eq!(oauth["connectedByName"], OTHER_PRINCIPAL_NAME);
    assert_eq!(oauth["runnerState"], "ready");
    assert_eq!(oauth["nextAction"], "none");
    assert_eq!(oauth["method"], "consent");
    assert!(oauth.get("authorizations").is_none(), "{oauth}");
    let client = &document["oauthCredentials"][1];
    assert_eq!(client["id"], CLIENT_CREDENTIAL_ID);
    assert_eq!(client["method"], "client_credentials");

    let expected = [
        LIST_ACME_INSTALLATIONS,
        LIST_ACME_GITLAB,
        LIST_ACME_LINEAR,
        LIST_ACME_SLACK,
        READ_SERVED,
        LIST_ACME_TOKENS,
        LIST_ACME_SECRETS,
        LIST_OAUTH,
        READ_ACME_DIRECTORY,
        LIST_ACME_HOST_CREDENTIALS,
    ];
    assert_eq!(
        request_lines(&server.finish()),
        [expected, expected].concat()
    );
}

#[test]
fn show_renders_the_organizations_credential_and_explains_stored_custody() {
    use org_integration::{OTHER_PRINCIPAL_NAME, READ_ACME_DIRECTORY, directory};

    let stored = oauth_connected_by_another_member();
    let mut brokered = client_credential("app_runs");
    brokered["connectedBy"] = org_integration::OTHER_PRINCIPAL_ID.into();
    let answers = || {
        vec![
            served(),
            list(std::slice::from_ref(&stored)),
            directory(),
            served(),
            list(std::slice::from_ref(&brokered)),
            problem("403 Forbidden", 403, "forbidden"),
        ]
    };
    let (server, _directory, credential) = prepared([answers(), answers()].concat());
    let shown = org(&server, &credential, &["show", "jira"]);
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let shown = stdout(&shown);
    for expected in [
        "owner: organization",
        "custody: stored",
        "audience: app_runs",
        "connected by",
        OTHER_PRINCIPAL_NAME,
        "subject: jira-user",
        "runner state: ready",
        "durable token",
        "method: consent",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    assert!(!shown.contains(grant::RUNNER_ID), "{shown}");

    let shown = org(&server, &credential, &["show", "jira"]);
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let shown = stdout(&shown);
    assert!(
        shown.contains("custody: brokered") && !shown.contains("durable token"),
        "{shown}"
    );
    assert!(
        shown.contains(org_integration::OTHER_PRINCIPAL_ID),
        "{shown}"
    );
    assert!(shown.contains("method: client_credentials"), "{shown}");
    assert!(shown.contains("without contacting the provider"), "{shown}");

    for method in ["consent", "client_credentials"] {
        let shown = org(&server, &credential, &["show", "jira", "--json"]);
        assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
        assert_eq!(grant::json_output(&shown)["credential"]["method"], method);
    }

    let expected = [READ_SERVED, LIST_OAUTH, READ_ACME_DIRECTORY];
    assert_eq!(
        request_lines(&server.finish()),
        [expected, expected, expected, expected].concat()
    );
}

#[test]
fn list_and_show_refuse_organization_credentials_without_a_method() {
    let mut malformed = oauth("app_runs");
    malformed.as_object_mut().unwrap().remove("method");
    let malformed = [malformed];
    let (list_server, _list_dir, credential) = prepared(list_answers(&malformed));
    let listed = org(&list_server, &credential, &["list", "--json"]);
    let (show_server, _show_dir, credential) = prepared(vec![served(), list(&malformed)]);
    let shown = org(&show_server, &credential, &["show", "jira", "--json"]);
    for output in [listed, shown] {
        assert_eq!(grant::json_output(&output)["outcome"], "invalid_response");
        assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    }
    assert_eq!(
        request_lines(&list_server.finish()).last(),
        Some(&LIST_OAUTH)
    );
    assert_eq!(
        request_lines(&show_server.finish()),
        [READ_SERVED, LIST_OAUTH]
    );
}

#[test]
fn disconnect_requires_confirmation_and_explains_provider_revocation() {
    let (server, _directory, credential) =
        prepared(vec![served(), list(&[oauth("app_runs")]), grant::deleted()]);
    let output = org(&server, &credential, &["disconnect", "jira"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("--yes"), "{}", stderr(&output));
    let output = org(&server, &credential, &["disconnect", "jira", "--yes"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("only where the provider supports"),
        "{}",
        stderr(&output)
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [READ_SERVED, LIST_OAUTH, REVOKE_OAUTH]
    );
    assert!(!header_value(&requests[2], "idempotency-key").is_empty());
}

#[test]
fn disconnect_of_client_credentials_promises_no_revocation_at_the_provider() {
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[client_credential("app_runs")]),
        grant::deleted(),
    ]);
    let output = org(&server, &credential, &["disconnect", "jira", "--yes"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stated = stderr(&output);
    assert!(
        stated.contains("without contacting the provider"),
        "{stated}"
    );
    assert!(
        !stated.contains("only where the provider supports"),
        "{stated}"
    );
    assert_eq!(
        request_lines(&server.finish()),
        [READ_SERVED, LIST_OAUTH, REVOKE_OAUTH]
    );
}

#[test]
fn a_name_held_by_neither_kind_is_not_found_and_names_connect() {
    let (server, _directory, credential) = prepared(vec![served(), list(&[])]);
    let output = org(&server, &credential, &["show", "jira"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("useful org credential connect jira"),
        "{}",
        stderr(&output)
    );
    assert_eq!(request_lines(&server.finish()), [READ_SERVED, LIST_OAUTH]);
}

#[test]
fn disconnect_reports_a_403_as_forbidden() {
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[oauth("app_runs")]),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
    let output = org(
        &server,
        &credential,
        &["disconnect", "jira", "--yes", "--json"],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(grant::json_output(&output)["outcome"], "forbidden");
    assert_eq!(
        request_lines(&server.finish()),
        [READ_SERVED, LIST_OAUTH, REVOKE_OAUTH]
    );
}
