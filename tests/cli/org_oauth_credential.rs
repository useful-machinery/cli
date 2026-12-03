//! An owner manages the organization's OAuth credential at a served provider.
use super::grant::{
    OAUTH_GRANT_ID, ORGANIZATION_ID, READ_SERVED, SENTINEL, TOKEN, prepared, problem, request_body,
    request_lines, stderr, stdout,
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
    assert_no_secret_output(&output, &[SENTINEL, TOKEN]);
    output
}

fn served() -> Vec<u8> {
    json_http_response(
        "200 OK",
        json!({"items": [
            {"provider": "jira", "kind": "oauth", "displayName": "Jira"},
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
        "custody": "stored",
        "audience": audience,
        "generation": 2,
        "createdAt": "2026-11-13T08:00:00Z",
        "connectedAt": "2026-11-13T08:01:00Z",
        "connectedBy": PRINCIPAL_ID,
        "subject": "jira-user",
        "scopes": ["read"],
        "authorizations": [],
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
        session["resultCredential"] = oauth(audience);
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
    for args in [
        ["connect", "github", "--runs", "app"],
        ["connect", "jira", "--api-key-file", "key"],
    ] {
        let output = org(&server, &credential, &args);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    }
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
        "createdAt": "2026-11-18T09:00:00Z",
        "authorizations": []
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

const AUTHORIZATION_ID: &str = "pga_01k0z6r1w8f4jy2m7q9v3x5abc";
const REVOKE_OAUTH: &str = "DELETE /api/v1/organizations/acme/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const AUTHORIZE_OAUTH: &str = "POST /api/v1/organizations/acme/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
const DEAUTHORIZE_OAUTH: &str = "DELETE /api/v1/organizations/acme/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations/pga_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";

fn authorization() -> Value {
    json!({
        "id": AUTHORIZATION_ID,
        "runnerId": grant::RUNNER_ID,
        "organizationId": ORGANIZATION_ID,
        "createdAt": "2026-11-13T08:03:00Z"
    })
}

fn oauth_with_runner() -> Value {
    let mut item = oauth("app_runs");
    item["connectedBy"] = org_integration::OTHER_PRINCIPAL_ID.into();
    item["authorizations"] = json!([authorization()]);
    item
}

fn runner() -> Vec<u8> {
    grant::registrations(&[grant::registration(
        (grant::RUNNER_ID, ORGANIZATION_ID, "build-1"),
        "online",
        "enabled",
    )])
}

#[test]
fn list_renders_the_oauth_credential_after_tokens_and_in_its_own_json_key() {
    use org_integration::{
        LIST_ACME_GITLAB, LIST_ACME_HOST_CREDENTIALS, LIST_ACME_INSTALLATIONS, LIST_ACME_LINEAR,
        LIST_ACME_SECRETS, LIST_ACME_SLACK, LIST_ACME_TOKENS, OTHER_PRINCIPAL_NAME,
        READ_ACME_DIRECTORY, acme_example_token, directory, no_authorizations,
    };

    let answers = || {
        vec![
            no_authorizations(),
            no_authorizations(),
            no_authorizations(),
            no_authorizations(),
            served(),
            list(&[acme_example_token()]),
            list(&[]),
            list(&[oauth_with_runner()]),
            directory(),
            no_authorizations(),
        ]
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
    let oauth = &shown[oauth_at..];
    for expected in [
        "jira",
        "active",
        "stored",
        "app_runs",
        OTHER_PRINCIPAL_NAME,
        grant::RUNNER_ID,
    ] {
        assert!(oauth.contains(expected), "{expected}: {shown}");
    }

    let output = org(&server, &credential, &["list", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let document = grant::json_output(&output);
    assert_eq!(document["tokenCredentials"][0]["service"], "example-token");
    let oauth = &document["oauthCredentials"][0];
    assert_eq!(oauth["id"], OAUTH_GRANT_ID);
    assert_eq!(oauth["connectedByName"], OTHER_PRINCIPAL_NAME);
    assert_eq!(oauth["authorizations"][0]["runnerId"], grant::RUNNER_ID);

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

    let stored = oauth_with_runner();
    let mut brokered = stored.clone();
    brokered["custody"] = "brokered".into();
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[stored]),
        directory(),
        served(),
        list(&[brokered]),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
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
        grant::RUNNER_ID,
        "durable token",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }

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

    let expected = [READ_SERVED, LIST_OAUTH, READ_ACME_DIRECTORY];
    assert_eq!(
        request_lines(&server.finish()),
        [expected, expected].concat()
    );
}

#[test]
fn authorize_states_each_audience_and_requires_confirmation_before_writing() {
    for (audience, reach) in [
        ("app_runs", "the organization's app runs"),
        ("all_runs", "holds no credential of their own"),
    ] {
        let (server, _directory, credential) =
            prepared(vec![served(), list(&[oauth(audience)]), runner()]);
        let output = org(
            &server,
            &credential,
            &["authorize", "jira", "--runner", "build-1"],
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        let text = stderr(&output);
        assert!(text.contains(reach), "{reach}: {text}");
        assert!(text.contains("--yes"), "{text}");
        assert_eq!(
            request_lines(&server.finish()),
            [
                READ_SERVED,
                LIST_OAUTH,
                org_integration::LIST_RUNNERS_OF_ACME
            ]
        );
    }

    let accepted = http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&authorization()).unwrap(),
    );
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[oauth("all_runs")]),
        runner(),
        accepted,
        served(),
        list(&[oauth("all_runs")]),
        runner(),
        problem("409 Conflict", 409, "credential-already-authorized"),
    ]);
    let args = &[
        "authorize",
        "jira",
        "--runner",
        "build-1",
        "--yes",
        "--json",
    ];
    let output = org(&server, &credential, args);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(grant::json_output(&output)["outcome"], "authorized");
    let output = org(&server, &credential, args);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(grant::json_output(&output)["outcome"], "already_authorized");
    let output = org(
        &server,
        &credential,
        &[
            "authorize",
            "jira",
            "--runner",
            "build-1",
            "--project",
            "example",
            "--yes",
        ],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("--project"), "{}", stderr(&output));
    let expected = [
        READ_SERVED,
        LIST_OAUTH,
        org_integration::LIST_RUNNERS_OF_ACME,
        AUTHORIZE_OAUTH,
    ];
    let requests = server.finish();
    assert_eq!(request_lines(&requests), [expected, expected].concat());
    assert_eq!(
        request_body(&requests[3]),
        json!({"runnerId": grant::RUNNER_ID})
    );
    assert!(!header_value(&requests[3], "idempotency-key").is_empty());
}

#[test]
fn deauthorize_uses_the_named_runners_authorization_in_force() {
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[oauth_with_runner()]),
        runner(),
        grant::deleted(),
    ]);
    let output = org(
        &server,
        &credential,
        &[
            "deauthorize",
            "jira",
            "--runner",
            "build-1",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(grant::json_output(&output)["outcome"], "deauthorized");
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            READ_SERVED,
            LIST_OAUTH,
            grant::LIST_ACME_RUNNERS,
            DEAUTHORIZE_OAUTH
        ]
    );
    assert!(!header_value(&requests[3], "idempotency-key").is_empty());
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
fn each_owner_write_reports_a_403_as_forbidden() {
    let forbidden = || problem("403 Forbidden", 403, "forbidden");
    let (server, _directory, credential) = prepared(vec![
        served(),
        list(&[oauth("app_runs")]),
        runner(),
        forbidden(),
        served(),
        list(&[oauth_with_runner()]),
        runner(),
        forbidden(),
        served(),
        list(&[oauth("app_runs")]),
        forbidden(),
    ]);
    for args in [
        &[
            "authorize",
            "jira",
            "--runner",
            "build-1",
            "--yes",
            "--json",
        ][..],
        &[
            "deauthorize",
            "jira",
            "--runner",
            "build-1",
            "--yes",
            "--json",
        ],
        &["disconnect", "jira", "--yes", "--json"],
    ] {
        let output = org(&server, &credential, args);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_eq!(grant::json_output(&output)["outcome"], "forbidden");
    }
    assert_eq!(
        request_lines(&server.finish()),
        [
            READ_SERVED,
            LIST_OAUTH,
            org_integration::LIST_RUNNERS_OF_ACME,
            AUTHORIZE_OAUTH,
            READ_SERVED,
            LIST_OAUTH,
            grant::LIST_ACME_RUNNERS,
            DEAUTHORIZE_OAUTH,
            READ_SERVED,
            LIST_OAUTH,
            REVOKE_OAUTH,
        ]
    );
}

#[test]
fn a_pool_is_refused_for_an_oauth_credential_naming_the_runner_option() {
    let pools = || json_http_response("200 OK", super::runner_administration::pool_list_body());
    let (server, _directory, credential) = prepared(vec![
        pools(),
        served(),
        list(&[oauth_with_runner()]),
        pools(),
        served(),
        list(&[oauth_with_runner()]),
    ]);
    for leaf in ["authorize", "deauthorize"] {
        let output = org(
            &server,
            &credential,
            &[leaf, "jira", "--pool", "builders", "--yes"],
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(output.stdout.is_empty(), "{}", stdout(&output));
        assert!(stderr(&output).contains("--runner"), "{}", stderr(&output));
    }
    let pools = "GET /api/v1/organizations/acme/runner-pools?limit=200 HTTP/1.1";
    assert_eq!(
        request_lines(&server.finish()),
        [
            pools,
            READ_SERVED,
            LIST_OAUTH,
            pools,
            READ_SERVED,
            LIST_OAUTH
        ]
    );
}
