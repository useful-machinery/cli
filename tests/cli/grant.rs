use super::*;
use serde_json::json;

use super::workflow_doctor::{connection_page, held as held_grant, requirement};

pub(super) const TOKEN: &str = "unique-grant-list-session-token";
pub(super) const OAUTH_GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
const GLOBEX_OAUTH_GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abe";
pub(super) const REVOKED_OAUTH_GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abd";
pub(super) const NATIVE_GRANT_ID: &str = "agl_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const IDENTITY_ID: &str = "idn_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const ORGANIZATION_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const RUNNER_ID: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const ENDED_RUNNER_ID: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abd";
const EMAIL: &str = "ada@example.test";
// Material no fixture is meant to carry: every grant below carries it in a member no model
// names, so it stands for anything a response might wrongly add.
pub(super) const SENTINEL: &str = "private-grant-list-material-sentinel";

pub(super) fn prepared(
    responses: Vec<Vec<u8>>,
) -> (ScriptedServer, tempfile::TempDir, std::path::PathBuf) {
    let server = ScriptedServer::respond(responses);
    let directory = private_credential_directory();
    let path = directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &path,
        &server.api_url,
        &server.issuer,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    (server, directory, path)
}

pub(super) fn run_grant(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Output {
    run_grant_with_env(server, credential, args, &[])
}

fn run_grant_with_env(
    server: &ScriptedServer,
    credential: &Path,
    args: &[&str],
    extra_environment: &[(&str, &str)],
) -> Output {
    let mut arguments = vec!["account", "credential"];
    arguments.extend_from_slice(args);
    arguments.push("--allow-insecure-http");
    let mut environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential.to_str().unwrap(),
    )
    .to_vec();
    environment.extend_from_slice(extra_environment);
    let output = run_with_env(&arguments, &environment);
    assert_no_secret_output(&output, &[SENTINEL, TOKEN]);
    output
}

fn with_material(mut grant: serde_json::Value) -> serde_json::Value {
    grant["material"] = SENTINEL.into();
    grant
}

pub(super) fn page(items: &[serde_json::Value], next_cursor: Option<&str>) -> Vec<u8> {
    let items: Vec<_> = items.iter().cloned().map(with_material).collect();
    let mut body = serde_json::json!({"items": items});
    if let Some(cursor) = next_cursor {
        body["nextCursor"] = cursor.into();
    }
    json_http_response("200 OK", body)
}

pub(super) fn one(grant: &serde_json::Value) -> Vec<u8> {
    json_http_response("200 OK", with_material(grant.clone()))
}

// A member OAuth credential.
pub(super) fn oauth_grant(id: &str, provider: &str, state: &str) -> serde_json::Value {
    let mut grant = serde_json::json!({
        "id": id,
        "kind": "oauth",
        "provider": provider,
        "state": state,
        "owner": "member",
        "custody": "brokered",
        "audience": "owner_runs",
        "generation": 1,
        "createdAt": "2026-11-01T08:00:00Z",
        "identityId": IDENTITY_ID,
        "scopes": ["repo", "read:org"],
        "lastUsedAt": "2026-11-04T08:00:00Z",
        "accessExpiresAt": "2026-11-04T09:00:00Z",
        "refreshExpiresAt": "2027-05-01T08:00:00Z"
    });
    if state == "needs_attention" {
        grant["reason"] = "refused".into();
    }
    grant
}

pub(super) fn oauth_grant_unauthorized(id: &str) -> serde_json::Value {
    oauth_grant(id, "github", "active")
}

pub(super) fn identities(items: serde_json::Value) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

pub(super) fn ada() -> serde_json::Value {
    serde_json::json!([{
        "id": IDENTITY_ID,
        "kind": "oidc",
        "issuer": "https://github.com",
        "subject": "1024",
        "assertedEmail": EMAIL,
        "emailVerified": true,
        "createdAt": "2026-11-01T08:00:00Z",
        "current": false
    }])
}

pub(super) fn organization() -> Vec<u8> {
    named_organization(ORGANIZATION_ID, "acme", "Acme")
}

fn named_organization(id: &str, slug: &str, display_name: &str) -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({
            "id": id,
            "state": "active",
            "displayName": display_name,
            "slug": slug,
            "createdAt": "2026-11-01T07:00:00Z",
            "updatedAt": "2026-11-01T07:00:00Z"
        }),
    )
}

pub(super) fn problem(status: &str, code: u16, slug: &str) -> Vec<u8> {
    problem_http_response(
        status,
        serde_json::json!({
            "type": format!("https://api.usefulmachinery.com/problems/{slug}"),
            "title": "Grant result",
            "status": code
        }),
    )
}

pub(super) fn json_output(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

pub(super) fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

pub(super) fn request_lines(requests: &[String]) -> Vec<&str> {
    requests
        .iter()
        .map(|request| request.lines().next().unwrap())
        .collect()
}

/// Every request carried the member's session, and none went to the earlier agent-login
/// resource.
fn assert_member_requests(requests: &[String]) {
    for request in requests {
        assert_eq!(
            header_value(request, "authorization"),
            format!("Bearer {TOKEN}")
        );
        assert!(!request.contains("/agent-logins"), "{request}");
    }
}

fn not_connected(provider: &str) -> serde_json::Value {
    serde_json::json!({
        "provider": provider,
        "runnerState": "not_delivered",
        "nextAction": "connect"
    })
}

/// Every command a printed next action names is a `useful account credential` command or
/// `useful runner sync`, and none of the earlier commands is named anywhere in `text`.
pub(super) fn assert_next_actions_name_the_grant_commands(text: &str) {
    let mut commands = 0;
    for line in text.lines().filter(|line| line.contains("next action:")) {
        for command in line.split('`').skip(1).step_by(2) {
            commands += 1;
            assert!(
                command.starts_with("useful account credential ")
                    || command == "useful runner sync",
                "{line}"
            );
        }
    }
    assert!(commands > 0, "no next action names a command in\n{text}");
    for earlier in [
        "useful auth agent-login",
        "useful auth grant",
        "useful runner agent-login",
        "useful runner grant",
    ] {
        assert!(!text.contains(earlier), "{earlier} in\n{text}");
    }
}

// The two pages of the member's grants: an active GitHub grant, then a revoked Linear grant.
fn two_pages() -> [Vec<u8>; 2] {
    [
        page(
            &[oauth_grant(OAUTH_GRANT_ID, "github", "active")],
            Some("grants-2"),
        ),
        page(
            &[oauth_grant(REVOKED_OAUTH_GRANT_ID, "linear", "revoked")],
            None,
        ),
    ]
}

pub(super) const LIST_FIRST_PAGE: &str =
    "GET /api/v2/me/provider-credentials?kind=all&limit=200&vocabulary=2 HTTP/1.1";
const LIST_SECOND_PAGE: &str =
    "GET /api/v2/me/provider-credentials?kind=all&limit=200&cursor=grants-2&vocabulary=2 HTTP/1.1";
pub(super) const READ_IDENTITIES: &str =
    "GET /api/v1/me/identities?limit=200&vocabulary=2 HTTP/1.1";
const READ_ORGANIZATION: &str = "GET /api/v1/organizations/org_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
pub(super) const READ_ACME: &str = "GET /api/v1/organizations/acme HTTP/1.1";
const READ_USES: &str = "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc/uses?limit=20&vocabulary=2 HTTP/1.1";

#[test]
fn list_resolves_the_organization_of_a_members_oauth_credential() {
    let mut oauth = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    oauth["organizationId"] = ORGANIZATION_ID.into();
    let (server, _directory, credential) = prepared(vec![
        page(&[oauth], None),
        predating_served(),
        nothing_held(),
        sign_in_page(&[]),
        organization(),
        identities(ada()),
    ]);
    let output = run_grant(&server, &credential, &["list", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let listed = json_output(&output);
    let credentials = listed["providerCredentials"].as_array().unwrap();
    let ids: Vec<_> = credentials
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [OAUTH_GRANT_ID]);
    assert_eq!(
        request_lines(&server.finish()),
        [
            LIST_FIRST_PAGE,
            READ_SERVED,
            LIST_SECRETS,
            LIST_SIGN_INS,
            READ_ORGANIZATION,
            READ_IDENTITIES
        ]
    );
}

#[test]
fn list_prints_each_grant_with_its_account_and_status_and_names_the_rest() {
    let mut responses = Vec::new();
    for _ in 0..2 {
        responses.extend(two_pages());
        responses.push(predating_served());
        responses.push(nothing_held());
        responses.push(sign_in_page(&[]));
        responses.push(identities(ada()));
    }
    let (server, _directory, credential) = prepared(responses);
    let json = run_grant(&server, &credential, &["list", "--json"]);
    let human = run_grant(&server, &credential, &["list"]);

    assert_eq!(
        json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&json.stderr)
    );
    assert_eq!(
        json_output(&json),
        serde_json::json!({
            "schemaVersion": 1,
            "deployment": server.api_url,
            "outcome": "listed",
            "providerCredentials": [
                {
                    "id": OAUTH_GRANT_ID,
                    "provider": "github",
                    "kind": "oauth",
                    "owner": "member",
                    "custody": "brokered",
                    "audience": "owner_runs",
                    "account": {"kind": "identity", "id": IDENTITY_ID, "name": EMAIL},
                    "state": "active",
                    "generation": 1,
                    "createdAt": "2026-11-01T08:00:00Z",
                    "runnerState": "ready",
                    "nextAction": "none"
                }
            ],
            // A deployment that predates the served read serves no token service, so no token
            // list is read.
            "tokenCredentials": [],
            "secrets": [],
            "runnerSignIns": [],
            "notConnected": [
                not_connected("gitlab.com"),
                not_connected("linear"),
                not_connected("claude_code"),
                not_connected("codex")
            ]
        })
    );
    assert!(json.stderr.is_empty());

    assert_eq!(human.status.code(), Some(0));
    let text = stdout(&human);
    let (grants, rest) = text.split_once("── not connected ──").unwrap();
    assert!(!grants.lines().any(|line| line.starts_with("organization:")));
    for name in [
        OAUTH_GRANT_ID,
        "provider: github",
        "kind: oauth",
        EMAIL,
        IDENTITY_ID,
        "state: active",
        "generation: 1",
        "runner state: ready",
    ] {
        assert!(grants.contains(name), "missing {name:?} in\n{text}");
    }
    assert!(!grants.contains("authorizations:"), "{text}");
    for name in ["gitlab.com", "linear", "claude_code", "codex"] {
        assert!(rest.contains(name), "missing {name:?} in\n{text}");
    }
    assert!(!text.contains(REVOKED_OAUTH_GRANT_ID), "{text}");
    assert_next_actions_name_the_grant_commands(&text);

    let requests = server.finish();
    assert_member_requests(&requests);
    let expected = [
        LIST_FIRST_PAGE,
        LIST_SECOND_PAGE,
        READ_SERVED,
        LIST_SECRETS,
        LIST_SIGN_INS,
        READ_IDENTITIES,
    ];
    assert_eq!(request_lines(&requests[..6]), expected);
    assert_eq!(request_lines(&requests[6..]), expected);
}

#[test]
fn an_account_the_member_cannot_name_is_printed_by_its_id() {
    let (server, _directory, credential) = prepared(vec![
        page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None),
        predating_served(),
        nothing_held(),
        sign_in_page(&[]),
        identities(serde_json::json!([])),
    ]);
    let output = run_grant(&server, &credential, &["list", "--json"]);

    assert_eq!(output.status.code(), Some(0));
    let document = json_output(&output);
    assert_eq!(
        document["providerCredentials"][0]["account"],
        serde_json::json!({"kind": "identity", "id": IDENTITY_ID})
    );
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            LIST_FIRST_PAGE,
            READ_SERVED,
            LIST_SECRETS,
            LIST_SIGN_INS,
            READ_IDENTITIES
        ]
    );
}

#[test]
fn list_shows_an_active_oauth_credential_without_authorization_as_ready() {
    let (server, _directory, credential) = prepared(vec![
        page(&[oauth_grant_unauthorized(OAUTH_GRANT_ID)], None),
        predating_served(),
        nothing_held(),
        sign_in_page(&[]),
        identities(ada()),
    ]);
    let output = run_grant(&server, &credential, &["list", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let listed = &json_output(&output)["providerCredentials"][0];
    assert_eq!(listed["id"], OAUTH_GRANT_ID);
    assert_eq!(listed["runnerState"], "ready");
    assert_eq!(listed["nextAction"], "none");
    assert!(listed.get("authorizations").is_none(), "{listed}");
    assert!(listed.get("access").is_none(), "{listed}");
    server.finish();
}

#[test]
fn show_prints_an_oauth_grants_scopes_last_use_and_expiries() {
    let grant = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let (server, _directory, credential) = prepared(vec![
        one(&grant),
        uses(&[]),
        identities(ada()),
        one(&grant),
        uses(&[]),
        identities(ada()),
    ]);
    let json = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);
    let human = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID]);

    assert_eq!(json.status.code(), Some(0));
    let shown = &json_output(&json)["credential"];
    assert_eq!(shown["owner"], "member");
    assert_eq!(shown["custody"], "brokered");
    assert_eq!(shown["audience"], "owner_runs");
    assert!(shown.get("side").is_none());
    assert!(shown.get("reason").is_none());
    for member in [
        "scopes",
        "lastUsedAt",
        "accessExpiresAt",
        "refreshExpiresAt",
    ] {
        assert_eq!(shown[member], grant[member], "{member}");
    }
    assert_eq!(shown["runnerState"], "ready");
    assert!(shown.get("authorizations").is_none());
    assert!(shown.get("delivery").is_none());
    assert!(shown.get("removals").is_none());

    assert_eq!(human.status.code(), Some(0));
    let text = stdout(&human);
    for name in [
        "owner: member",
        "custody: brokered",
        "audience: owner_runs",
        "scopes: repo, read:org",
        "last used: 2026-11-04T08:00:00Z",
        "access expires: 2026-11-04T09:00:00Z",
        "refresh expires: 2027-05-01T08:00:00Z",
    ] {
        assert!(text.contains(name), "missing {name:?} in\n{text}");
    }
    assert!(!text.contains("delivered:"), "{text}");
    assert!(!text.contains("durable token"), "{text}");
    assert!(!text.lines().any(|line| line.starts_with("organization:")));

    let requests = server.finish();
    assert_member_requests(&requests);
    let read =
        "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 HTTP/1.1";
    assert_eq!(
        request_lines(&requests),
        [
            read,
            READ_USES,
            READ_IDENTITIES,
            read,
            READ_USES,
            READ_IDENTITIES
        ]
    );
}

#[test]
fn show_explains_stored_oauth_credential_custody() {
    let mut grant = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    grant["custody"] = "stored".into();
    let fields = grant.as_object_mut().unwrap();
    fields.remove("accessExpiresAt");
    fields.remove("refreshExpiresAt");
    let (server, _directory, credential) = prepared(vec![
        one(&grant),
        uses(&[]),
        identities(ada()),
        one(&grant),
        uses(&[]),
        identities(ada()),
    ]);
    let json = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);
    let human = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID]);

    assert_eq!(json.status.code(), Some(0));
    assert_eq!(json_output(&json)["credential"]["custody"], "stored");
    assert_eq!(human.status.code(), Some(0));
    let text = stdout(&human);
    assert!(text.contains("custody: stored"), "{text}");
    assert!(text.contains("durable token"), "{text}");
    server.finish();
}

#[test]
fn show_reports_why_an_oauth_credential_needs_attention() {
    let mut grant = oauth_grant(OAUTH_GRANT_ID, "github", "needs_attention");
    grant["reason"] = "expired".into();
    let (server, _directory, credential) = prepared(vec![
        one(&grant),
        uses(&[]),
        identities(ada()),
        one(&grant),
        uses(&[]),
        identities(ada()),
    ]);
    let json = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);
    let human = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID]);

    assert!(json.status.success(), "{json:?}");
    let shown = &json_output(&json)["credential"];
    assert_eq!(shown["state"], "needs_attention");
    assert_eq!(shown["reason"], "expired");
    assert!(human.status.success(), "{human:?}");
    let report = stdout(&human);
    assert!(report.contains("state: needs_attention"), "{report}");
    assert!(report.contains("reason: expired"), "{report}");
    server.finish();
}

// A failed identity read still prints the grant, its account by identity ID, and says on
// standard error that the names could not be read.
#[test]
fn show_whose_identity_read_fails_prints_the_grant_and_a_diagnostic() {
    let grant = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let unavailable = || problem("503 Service Unavailable", 503, "service-unavailable");
    let (server, _directory, credential) = prepared(vec![
        one(&grant),
        uses(&[]),
        unavailable(),
        one(&grant),
        uses(&[]),
        unavailable(),
    ]);
    let human = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID]);
    let json = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);

    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = stdout(&human);
    assert!(text.contains(OAUTH_GRANT_ID), "{text}");
    assert!(text.contains(IDENTITY_ID), "{text}");
    assert!(
        stderr(&human).starts_with("warning: "),
        "{}",
        stderr(&human)
    );

    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let document = json_output(&json);
    assert_eq!(document["outcome"], "shown");
    assert_eq!(document["credential"]["id"], OAUTH_GRANT_ID);
    assert!(stderr(&json).starts_with("warning: "), "{}", stderr(&json));

    let requests = server.finish();
    assert_member_requests(&requests);
    let read =
        "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 HTTP/1.1";
    assert_eq!(
        request_lines(&requests),
        [
            read,
            READ_USES,
            READ_IDENTITIES,
            read,
            READ_USES,
            READ_IDENTITIES
        ]
    );
}

// The tokens Cloud issued from the GitHub grant, newest first, as the uses route answers
// them.
fn three_uses() -> [serde_json::Value; 3] {
    [
        (
            "pgu_01k0z6r1w8f4jy2m7q9v3x5ab3",
            "2026-11-04T08:00:00Z",
            "ab3",
        ),
        (
            "pgu_01k0z6r1w8f4jy2m7q9v3x5ab2",
            "2026-11-03T08:00:00Z",
            "ab2",
        ),
        (
            "pgu_01k0z6r1w8f4jy2m7q9v3x5ab1",
            "2026-11-02T08:00:00Z",
            "ab1",
        ),
    ]
    .map(|(id, issued_at, suffix)| {
        serde_json::json!({
            "id": id,
            "credentialId": OAUTH_GRANT_ID,
            "runId": format!("run_01k0z6r1w8f4jy2m7q9v3x5{suffix}"),
            "assignmentId": format!("asn_01k0z6r1w8f4jy2m7q9v3x5{suffix}"),
            "organizationId": ORGANIZATION_ID,
            "provider": "github",
            "issuedAt": issued_at
        })
    })
}

fn uses(items: &[serde_json::Value]) -> Vec<u8> {
    page(items, None)
}

#[test]
fn show_lists_the_tokens_issued_from_an_oauth_grant_newest_first_as_many_as_uses_names() {
    let grant = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let issued = three_uses();
    let (server, _directory, credential) = prepared(vec![
        one(&grant),
        uses(&issued),
        identities(ada()),
        one(&grant),
        uses(&issued),
        identities(ada()),
    ]);
    let json = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);
    let human = run_grant(
        &server,
        &credential,
        &["show", OAUTH_GRANT_ID, "--uses", "50"],
    );

    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let shown: Vec<_> = issued
        .iter()
        .map(|item| {
            serde_json::json!({
                "id": item["id"],
                "runId": item["runId"],
                "assignmentId": item["assignmentId"],
                "organizationId": item["organizationId"],
                "issuedAt": item["issuedAt"]
            })
        })
        .collect();
    assert_eq!(
        json_output(&json)["credential"]["uses"],
        serde_json::json!(shown)
    );

    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = stdout(&human);
    assert!(text.contains("uses: 3"), "{text}");
    // Each use is printed, with its time, run, assignment and organization, before the one
    // issued before it.
    let starts: Vec<_> = issued
        .iter()
        .map(|item| {
            text.find(item["id"].as_str().unwrap())
                .unwrap_or_else(|| panic!("missing {} in\n{text}", item["id"]))
        })
        .chain([text.len()])
        .collect();
    assert!(starts.is_sorted(), "{text}");
    for (item, bounds) in issued.iter().zip(starts.windows(2)) {
        let printed = &text[bounds[0]..bounds[1]];
        for member in ["issuedAt", "runId", "assignmentId", "organizationId"] {
            let value = item[member].as_str().unwrap();
            assert!(printed.contains(value), "missing {value} in\n{printed}");
        }
    }

    let requests = server.finish();
    assert_member_requests(&requests);
    let read =
        "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 HTTP/1.1";
    assert_eq!(
        request_lines(&requests),
        [
            read,
            READ_USES,
            READ_IDENTITIES,
            read,
            "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc/uses?limit=50&vocabulary=2 HTTP/1.1",
            READ_IDENTITIES
        ]
    );
}

// A grant named by its provider has its uses read by its ID.
#[test]
fn a_grant_named_by_its_provider_has_its_uses_read_by_its_id() {
    let grant = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let (server, _directory, credential) = prepared(vec![
        page(&[grant], None),
        uses(&three_uses()),
        identities(ada()),
    ]);
    let output = run_grant(&server, &credential, &["show", "github", "--json"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        json_output(&output)["credential"]["uses"]
            .as_array()
            .map(Vec::len),
        Some(3)
    );
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [LIST_FIRST_PAGE, READ_USES, READ_IDENTITIES]
    );
}

fn both_github_credentials() -> Vec<u8> {
    let mut globex = oauth_grant_unauthorized(GLOBEX_OAUTH_GRANT_ID);
    globex["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    page(&[oauth_grant_unauthorized(OAUTH_GRANT_ID), globex], None)
}

#[test]
fn show_github_by_provider_selects_the_row_for_the_named_organization() {
    for (organization_id, credential_id) in [
        (GLOBEX_ORGANIZATION_ID, GLOBEX_OAUTH_GRANT_ID),
        (ORGANIZATION_ID, OAUTH_GRANT_ID),
    ] {
        let mut responses = vec![both_github_credentials(), serving_github_rows()];
        if organization_id == GLOBEX_ORGANIZATION_ID {
            responses.push(named_organization(organization_id, "globex", "Globex"));
        }
        responses.extend([uses(&[]), identities(ada())]);
        let (server, _directory, credential) = prepared(responses);
        let output = run_grant(
            &server,
            &credential,
            &["show", "github", "--org", organization_id, "--json"],
        );

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(json_output(&output)["credential"]["id"], credential_id);
        let requests = server.finish();
        let lines = request_lines(&requests);
        assert_eq!(&lines[..2], [LIST_FIRST_PAGE, READ_SERVED]);
        assert_eq!(
            lines[lines.len() - 2],
            format!(
                "GET /api/v2/me/provider-credentials/{credential_id}/uses?limit=20&vocabulary=2 HTTP/1.1"
            )
        );
    }
}

#[test]
fn show_github_by_provider_without_a_named_organization_reports_both_rows() {
    let (server, _directory, credential) = prepared(vec![both_github_credentials()]);
    let output = run_grant(&server, &credential, &["show", "github", "--json"]);

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let document = json_output(&output);
    assert_eq!(document["outcome"], "credential_ambiguous");
    assert_eq!(
        document["credentialIds"],
        serde_json::json!([OAUTH_GRANT_ID, GLOBEX_OAUTH_GRANT_ID])
    );
    assert_eq!(request_lines(&server.finish()), [LIST_FIRST_PAGE]);
}

// A failed uses read ends the command as a failed grant read does.
#[test]
fn show_whose_uses_read_fails_exits_1_as_a_failed_grant_read_does() {
    let grant = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let not_found = || problem("404 Not Found", 404, "credential-not-found");
    let (server, _directory, credential) = prepared(vec![not_found(), one(&grant), not_found()]);
    let read = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);
    let listed = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);

    assert_eq!(read.status.code(), Some(1));
    assert_eq!(json_output(&read)["outcome"], "credential_not_found");
    assert_eq!(listed.status.code(), Some(1));
    assert_eq!(json_output(&listed), json_output(&read));
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(requests.len(), 3);
}

// `show` takes a grant and at most 200 uses, and `list` takes neither.
#[test]
fn show_without_a_grant_or_with_a_uses_limit_out_of_range_exits_2_before_anything_is_sent() {
    let (server, _directory, credential) = prepared(vec![]);
    for args in [
        &["show", OAUTH_GRANT_ID, "--uses", "0"][..],
        &["show", OAUTH_GRANT_ID, "--uses", "201"],
        &["show"],
        &["show", "--json"],
        &["show", "--uses", "20"],
        &["list", OAUTH_GRANT_ID, "--json"],
        &["list", "--uses", "20"],
        &["list", "--uses", "20", "--json"],
    ] {
        let output = run_grant(&server, &credential, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(server.finish().is_empty());
}

#[test]
fn a_provider_name_resolves_to_the_members_one_unrevoked_grant_of_it() {
    let (server, _directory, credential) = prepared(vec![
        page(
            &[
                oauth_grant(OAUTH_GRANT_ID, "github", "active"),
                oauth_grant(REVOKED_OAUTH_GRANT_ID, "github", "revoked"),
            ],
            None,
        ),
        uses(&[]),
        identities(ada()),
    ]);
    let output = run_grant(&server, &credential, &["show", "github", "--json"]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document = json_output(&output);
    assert_eq!(document["outcome"], "shown");
    assert_eq!(document["credential"]["id"], OAUTH_GRANT_ID);
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [LIST_FIRST_PAGE, READ_USES, READ_IDENTITIES]
    );
}

#[test]
fn a_provider_name_with_no_grant_is_not_found_and_one_with_several_is_refused_naming_them() {
    let several_grants = page(
        &[
            oauth_grant(OAUTH_GRANT_ID, "github", "active"),
            oauth_grant(GLOBEX_OAUTH_GRANT_ID, "github", "active"),
        ],
        None,
    );
    let (server, _directory, credential) = prepared(vec![
        sign_in_page(&[]),
        several_grants.clone(),
        several_grants,
        problem("404 Not Found", 404, "credential-not-found"),
    ]);
    let none = run_grant(&server, &credential, &["show", "claude_code", "--json"]);
    let several = run_grant(&server, &credential, &["show", "github"]);
    let several_json = run_grant(&server, &credential, &["show", "github", "--json"]);
    let unknown = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);

    assert_eq!(none.status.code(), Some(1));
    assert_eq!(json_output(&none)["outcome"], "credential_not_found");
    // An unknown ID is refused by Cloud with the same outcome.
    assert_eq!(unknown.status.code(), Some(1));
    assert_eq!(json_output(&unknown)["outcome"], "credential_not_found");

    assert_eq!(several.status.code(), Some(2));
    assert!(several.stdout.is_empty());
    let stderr = String::from_utf8(several.stderr).unwrap();
    for id in [OAUTH_GRANT_ID, GLOBEX_OAUTH_GRANT_ID] {
        assert!(stderr.contains(id), "missing {id} in\n{stderr}");
    }

    assert_eq!(several_json.status.code(), Some(2));
    let document = json_output(&several_json);
    assert_eq!(document["outcome"], "credential_ambiguous");
    assert_eq!(
        document["credentialIds"],
        serde_json::json!([OAUTH_GRANT_ID, GLOBEX_OAUTH_GRANT_ID])
    );

    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(requests.len(), 4);
}

#[test]
fn a_grant_that_is_no_grant_id_nor_provider_is_refused_before_anything_is_sent() {
    let (server, _directory, credential) =
        prepared(vec![problem("403 Forbidden", 403, "forbidden")]);
    let too_long = "a".repeat(64);
    for grant in [
        "grt_01k0z6r1w8f4jy2m7q9v3x5abc",
        "pgr_",
        "agl_not-an-id",
        NATIVE_GRANT_ID,
        "GitHub",
        "bit_bucket",
        "1password",
        too_long.as_str(),
    ] {
        let output = run_grant(&server, &credential, &["show", grant, "--json"]);
        assert_eq!(output.status.code(), Some(2), "{grant}");
        assert!(output.stdout.is_empty(), "{grant}");
    }
    assert_only_list_reached_server(server, &credential);
}

fn assert_only_list_reached_server(server: ScriptedServer, credential: &Path) {
    // The fixture has one answer. Only the list probe should see it.
    let probe = run_grant(&server, credential, &["list", "--json"]);
    assert_eq!(request_lines(&server.finish()), [LIST_FIRST_PAGE]);
    assert_eq!(json_output(&probe)["outcome"], "forbidden");
}

// Any name of the provider id shape may name a provider, so one the member holds no grant of
// is read for and not found. Such a name may also name a token service, which a deployment
// that predates the served read serves none of.
#[test]
fn a_provider_the_member_holds_no_grant_of_is_not_found_after_the_grants_are_read() {
    let (server, _directory, credential) = prepared(vec![
        page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None),
        predating_served(),
    ]);
    let output = run_grant(&server, &credential, &["show", "bitbucket", "--json"]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(json_output(&output)["outcome"], "credential_not_found");
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(request_lines(&requests), [LIST_FIRST_PAGE, READ_SERVED]);
}

const EXAMPLE_GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abg";

#[test]
fn a_grant_of_any_provider_is_listed_shown_and_revoked_by_its_provider() {
    let github = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let example = oauth_grant(EXAMPLE_GRANT_ID, "example", "active");

    let grants = || page(&[github.clone(), example.clone()], None);
    let example_use = serde_json::json!({
        "id": "pgu_01k0z6r1w8f4jy2m7q9v3x5abg",
        "credentialId": EXAMPLE_GRANT_ID,
        "runId": "run_01k0z6r1w8f4jy2m7q9v3x5abg",
        "assignmentId": "asn_01k0z6r1w8f4jy2m7q9v3x5abg",
        "organizationId": ORGANIZATION_ID,
        "provider": "example",
        "issuedAt": "2026-11-04T08:00:00Z"
    });
    let (server, _directory, credential) = prepared(vec![
        grants(),
        predating_served(),
        nothing_held(),
        sign_in_page(&[]),
        identities(ada()),
        grants(),
        uses(&[example_use]),
        identities(ada()),
        grants(),
        deleted(),
    ]);
    let listed = run_grant(&server, &credential, &["list", "--json"]);
    let shown = run_grant(&server, &credential, &["show", "example", "--json"]);
    let revoked = run_grant(
        &server,
        &credential,
        &["disconnect", "example", "--yes", "--json"],
    );

    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    let document = json_output(&listed);
    let grants = document["providerCredentials"].as_array().unwrap();
    assert_eq!(
        grants
            .iter()
            .map(|grant| (
                grant["id"].as_str().unwrap(),
                grant["provider"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        [(OAUTH_GRANT_ID, "github"), (EXAMPLE_GRANT_ID, "example")]
    );
    assert_eq!(grants[1]["account"]["name"], EMAIL);

    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let document = json_output(&shown);
    assert_eq!(document["outcome"], "shown");
    assert_eq!(document["credential"]["id"], EXAMPLE_GRANT_ID);
    assert_eq!(document["credential"]["provider"], "example");
    assert_eq!(
        document["credential"]["uses"][0]["id"],
        "pgu_01k0z6r1w8f4jy2m7q9v3x5abg"
    );

    assert_eq!(revoked.status.code(), Some(0), "{}", stderr(&revoked));
    let document = json_output(&revoked);
    assert_eq!(document["outcome"], "revoked");
    assert_eq!(document["credentialId"], EXAMPLE_GRANT_ID);
    assert_eq!(document["provider"], "example");

    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            "GET /api/v2/me/provider-credentials?kind=all&limit=200&vocabulary=2 HTTP/1.1",
            READ_SERVED,
            LIST_SECRETS,
            LIST_SIGN_INS,
            "GET /api/v1/me/identities?limit=200&vocabulary=2 HTTP/1.1",
            LIST_FIRST_PAGE,
            "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abg/uses?limit=20&vocabulary=2 HTTP/1.1",
            READ_IDENTITIES,
            LIST_FIRST_PAGE,
            "DELETE /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abg HTTP/1.1",
        ]
    );
}

/// Acting as the GitHub App, the other choice `useful` names wherever the member's own GitHub
/// sign-in is missing, failed or cannot be made.
pub(super) const ACTING_AS_THE_APP: &str = "useful org credential reconnect github --runs all";

#[test]
fn list_names_acting_as_the_github_app_in_the_step_that_connects_github() {
    let (server, _directory, credential) = prepared(vec![
        nothing_held(),
        predating_served(),
        nothing_held(),
        sign_in_page(&[]),
    ]);
    let output = run_grant(&server, &credential, &["list"]);
    server.finish();

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let (_, rest) = text.split_once("── not connected ──").unwrap();
    let lines: Vec<_> = rest.lines().collect();
    let at = |provider: &str| lines.iter().position(|line| *line == provider).unwrap();
    let commands = |provider: &str| -> Vec<&str> {
        lines[at(provider) + 2]
            .split('`')
            .skip(1)
            .step_by(2)
            .collect()
    };
    assert_eq!(
        commands("github"),
        [
            "useful account credential connect github",
            ACTING_AS_THE_APP
        ],
        "{text}"
    );
    assert_eq!(
        commands("gitlab.com"),
        ["useful account credential connect gitlab.com"],
        "{text}"
    );
}

#[test]
fn list_names_each_other_oauth_provider_served_that_the_member_holds_nothing_of() {
    let github = || page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None);
    let (server, _directory, credential) = prepared(vec![
        github(),
        serving_example_early(),
        nothing_held(),
        sign_in_page(&[]),
        identities(ada()),
        github(),
        serving_example_early(),
        nothing_held(),
        sign_in_page(&[]),
        identities(ada()),
        github(),
        uses(&[]),
        identities(ada()),
    ]);
    let json = run_grant(&server, &credential, &["list", "--json"]);
    let human = run_grant(&server, &credential, &["list"]);
    let shown = run_grant(&server, &credential, &["show", "github", "--json"]);

    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    assert_eq!(
        json_output(&json)["notConnected"],
        serde_json::json!([
            not_connected("gitlab.com"),
            not_connected("linear"),
            not_connected("example"),
            not_connected("claude_code"),
            not_connected("codex")
        ])
    );
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = stdout(&human);
    let (_, rest) = text.split_once("── not connected ──").unwrap();
    let lines: Vec<_> = rest.lines().collect();
    let at = |provider: &str| lines.iter().position(|line| *line == provider).unwrap();
    assert!(
        at("linear") < at("example") && at("example") < at("claude_code"),
        "{text}"
    );
    let next_action = lines[at("example") + 2];
    assert!(
        next_action.contains("`useful account credential connect example`"),
        "{text}"
    );
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    assert_eq!(json_output(&shown)["outcome"], "shown");
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            LIST_FIRST_PAGE,
            READ_SERVED,
            LIST_SECRETS,
            LIST_SIGN_INS,
            READ_IDENTITIES,
            LIST_FIRST_PAGE,
            READ_SERVED,
            LIST_SECRETS,
            LIST_SIGN_INS,
            READ_IDENTITIES,
            LIST_FIRST_PAGE,
            READ_USES,
            READ_IDENTITIES,
        ]
    );

    // A served read that fails fails the list as a failed grant list does.
    let failed = || problem("500 Internal Server Error", 500, "internal-error");
    let (server, _directory, credential) = prepared(vec![github(), failed(), failed()]);
    let served_failed = run_grant(&server, &credential, &["list", "--json"]);
    let list_failed = run_grant(&server, &credential, &["list", "--json"]);
    assert_ne!(served_failed.status.code(), Some(0));
    assert_eq!(served_failed.status.code(), list_failed.status.code());
    assert_eq!(json_output(&served_failed), json_output(&list_failed));
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_FIRST_PAGE, READ_SERVED, LIST_FIRST_PAGE]
    );
}

#[test]
fn a_service_api_key_is_refused() {
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("service.key");
    fs::write(&key, "umsk_unused\n").unwrap();
    fs::set_permissions(&key, Permissions::from_mode(0o600)).unwrap();
    let (server, _credentials, credential) = prepared(vec![]);
    let output = run_grant(
        &server,
        &credential,
        &["list", "--api-key-file", key.to_str().unwrap(), "--json"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(server.finish().is_empty());
}

const LINEAR_GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abe";
const OTHER_ORGANIZATION_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5abd";
pub(super) const NEW_RUNNER_ID: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abe";
pub(super) fn request_body(request: &str) -> serde_json::Value {
    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
}

pub(super) fn deleted() -> Vec<u8> {
    http_response_with_headers(
        "204 No Content",
        None,
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        b"",
    )
}

pub(super) fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

// What a leaf states on standard error before it acts: the line naming the grant it acts on,
// then each statement indented under it. The wording is not a contract, so a statement is
// identified by where it is printed and compared only with the refusal that states it too.
pub(super) fn statement(output: &Output, grant_id: &str) -> Vec<String> {
    let text = stderr(output);
    let mut lines = text.lines();
    let heading = lines.next().unwrap_or_default();
    assert!(heading.contains(grant_id), "{grant_id} not in\n{text}");
    lines
        .map_while(|line| line.strip_prefix("  "))
        .map(str::to_owned)
        .collect()
}

// Runs `args` without `--yes`, which is refused with exit 2 before anything is sent or printed
// on standard output, naming the option it lacks and the leaf's command; its standard error.
fn refusal_without_yes(server: &ScriptedServer, credential: &Path, args: &[&str]) -> String {
    let output = run_grant(server, credential, args);
    assert_eq!(output.status.code(), Some(2), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    let text = stderr(&output);
    assert!(text.contains("--yes"), "{args:?}: {text}");
    assert!(
        text.contains(&format!("useful account credential {}", args[0])),
        "{args:?}: {text}"
    );
    text
}

// A statement made before acting is one the refusal without `--yes` states for both kinds,
// each on a line of its own.
pub(super) fn assert_stated_by_the_refusal(statement: &[String], refusal: &str) {
    assert!(!statement.is_empty(), "no statement before acting");
    for line in statement {
        assert_eq!(
            refusal
                .lines()
                .filter(|refused| refused.ends_with(line.as_str()))
                .count(),
            1,
            "{line:?} not in\n{refusal}"
        );
    }
}

#[test]
fn disconnect_requires_confirmation_and_a_valid_target_before_anything_is_sent() {
    let (server, _directory, credential) = prepared(vec![]);
    refusal_without_yes(&server, &credential, &["disconnect", "codex"]);
    let invalid = run_grant(&server, &credential, &["disconnect", "bit_bucket", "--yes"]);
    assert_eq!(invalid.status.code(), Some(2), "{invalid:?}");
    assert!(invalid.stdout.is_empty());
    assert!(server.finish().is_empty());
}

#[test]
fn revoke_revokes_an_oauth_grant_without_reading_it_after() {
    let (server, _directory, credential) = prepared(vec![
        one(&oauth_grant(OAUTH_GRANT_ID, "github", "active")),
        deleted(),
    ]);
    let output = run_grant(
        &server,
        &credential,
        &["disconnect", OAUTH_GRANT_ID, "--yes", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_stated_by_the_refusal(
        &statement(&output, OAUTH_GRANT_ID),
        &refusal_without_yes(&server, &credential, &["disconnect", OAUTH_GRANT_ID]),
    );
    assert_eq!(
        json_output(&output),
        serde_json::json!({
            "schemaVersion": 1,
            "deployment": server.api_url,
            "outcome": "revoked",
            "credentialId": OAUTH_GRANT_ID,
            "provider": "github",
            "kind": "oauth"
        })
    );
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 HTTP/1.1",
            "DELETE /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1"
        ]
    );
    assert!(!header_value(&requests[1], "idempotency-key").is_empty());
    assert!(requests[1].ends_with("\r\n\r\n"), "{}", requests[1]);
}

#[test]
fn disconnect_reports_a_credential_that_is_not_held() {
    let response = problem("404 Not Found", 404, "credential-not-found");
    let (server, _directory, credential) = prepared(vec![response.clone(), response]);
    let args = ["disconnect", OAUTH_GRANT_ID, "--yes"];
    let json = run_grant(&server, &credential, &[&args[..], &["--json"]].concat());
    let human = run_grant(&server, &credential, &args);

    assert_eq!(json.status.code(), Some(1));
    assert_eq!(json_output(&json)["outcome"], "credential_not_found");
    assert_eq!(human.status.code(), Some(1));
    assert!(stderr(&human).contains("useful account credential list"));
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(request_lines(&requests), [READ_OAUTH, READ_OAUTH]);
}

const GLOBEX_RUNNER_ID: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abf";
pub(super) const LIST_ACME_RUNNERS: &str = "GET /api/v1/organizations/org_01k0z6r1w8f4jy2m7q9v3x5abc/runner-registrations?limit=200 HTTP/1.1";
const LIST_GLOBEX_RUNNERS: &str = "GET /api/v1/organizations/org_01k0z6r1w8f4jy2m7q9v3x5abe/runner-registrations?limit=200 HTTP/1.1";

// A runner of `organization_id` in the pool `builders`, as the runner registrations list it.
pub(super) fn registration(
    (id, organization_id, name): (&str, &str, &str),
    connectivity: &str,
    mode: &str,
) -> serde_json::Value {
    let connectivity = if connectivity == "online" {
        serde_json::json!({"state": connectivity, "connectedAt": "2026-11-01T08:01:00Z"})
    } else {
        serde_json::json!({"state": connectivity})
    };
    serde_json::json!({
        "id": id,
        "organizationId": organization_id,
        "runnerPool": {"id": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc", "name": "builders"},
        "name": name,
        "administration": {
            "mode": mode,
            "createdAt": "2026-11-01T08:00:00Z",
            "updatedAt": "2026-11-01T08:00:00Z"
        },
        "enrollment": {"state": "credentialed", "validCredentialCount": 1},
        "connectivity": connectivity,
        "activity": {"state": "idle", "currentAssignmentCount": 0}
    })
}

pub(super) fn registrations(items: &[serde_json::Value]) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

pub(super) const ALPHA: (&str, &str, &str) = (ENDED_RUNNER_ID, ORGANIZATION_ID, "alpha");
pub(super) const BRAVO: (&str, &str, &str) = (NEW_RUNNER_ID, ORGANIZATION_ID, "bravo");

// The runners `--json` names, by ID and name, in the order it names them.
pub(super) fn offered(document: &serde_json::Value) -> Vec<(String, serde_json::Value)> {
    document["runners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|runner| {
            (
                runner["id"].as_str().unwrap().to_owned(),
                runner["name"].clone(),
            )
        })
        .collect()
}

// A runner named `build-1` in Acme, and one of the same name in Globex.
const BUILD_1: (&str, &str, &str) = (RUNNER_ID, ORGANIZATION_ID, "build-1");
const GLOBEX_BUILD_1: (&str, &str, &str) = (GLOBEX_RUNNER_ID, GLOBEX_ORGANIZATION_ID, "build-1");

// Acme's runners: an unreachable one, an online draining one, and `build-1`.
fn acme_runners_with_build_1() -> Vec<u8> {
    registrations(&[
        registration(ALPHA, "unreachable", "enabled"),
        registration(BRAVO, "online", "draining"),
        registration(BUILD_1, "online", "enabled"),
    ])
}

const READ_OAUTH: &str =
    "GET /api/v2/me/provider-credentials/pgr_01k0z6r1w8f4jy2m7q9v3x5abc?vocabulary=2 HTTP/1.1";

const SESSION_ID: &str = "pgs_01k0z6r1w8f4jy2m7q9v3x5abc";
const CONSENT_URL: &str = "https://linear.app/oauth/authorize?state=public-fixture-state";
const OPENER: &str = if cfg!(target_os = "macos") {
    "open"
} else {
    "xdg-open"
};
// Every variable the browser rule reads besides `PATH`, removed from each child so that only
// the case decides.
const BROWSER_VARIABLES: [&str; 5] = [
    "SSH_CONNECTION",
    "SSH_CLIENT",
    "SSH_TTY",
    "DISPLAY",
    "WAYLAND_DISPLAY",
];
pub(super) const LIST_OAUTH: &str =
    "GET /api/v2/me/provider-credentials?kind=oauth&limit=200&vocabulary=2 HTTP/1.1";
pub(super) const START_CONSENT: &str = "POST /api/v2/me/provider-credentials?vocabulary=2 HTTP/1.1";

/// Where `useful account credential connect` runs.
#[derive(Clone, Copy, Debug)]
pub(super) enum Place {
    /// No SSH variable, and on Linux a display.
    Desktop,
    /// A remote shell, which forwards a display on Linux.
    Remote,
    /// No SSH variable and no display.
    Headless,
}

/// A directory holding only the fake opener, which records how many arguments it was given
/// and the first, then exits with its status.
pub(super) struct Opener {
    directory: tempfile::TempDir,
}

impl Opener {
    pub(super) fn new(status: u8) -> Self {
        Self::running(&format!("exit {status}"))
    }

    /// An opener that, like `xdg-open` running a browser in the foreground, does not return
    /// until the browser quits: it records its process id in `pid` and sleeps.
    fn lingering() -> Self {
        use super::pi_installation::quote;
        Self::running(&format!(
            "PATH={}\nexport PATH\necho \"$$\" > pid\nexec sleep 600",
            quote(&std::env::var("PATH").unwrap_or_default())
        ))
    }

    // An opener that records its arguments, then runs `rest` in its directory.
    fn running(rest: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let script = directory.path().join(OPENER);
        fs::write(
            &script,
            format!(
                "#!/bin/sh\ncd '{}'\nprintf '%s %s\\n' \"$#\" \"$1\" >> opened\n{rest}\n",
                directory.path().display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, Permissions::from_mode(0o755)).unwrap();
        Self { directory }
    }

    /// Ends a lingering opener once it has recorded its process id.
    fn end(&self) {
        let record = self.directory.path().join("pid");
        let pid = poll_until(
            "the opener recording its process id",
            || fs::read_to_string(&record).unwrap_or_default(),
            |pid| pid.ends_with('\n'),
        );
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap(),
            rustix::process::Signal::KILL,
        );
    }

    /// What the openers recorded, sorted, once at least `count` have: `useful` starts an opener
    /// and goes on without it, so an opener may record after `useful` has returned.
    pub(super) fn opened(&self, count: usize) -> Vec<String> {
        let mut opened = poll_until(
            "the opener recording its arguments",
            || {
                fs::read_to_string(self.directory.path().join("opened"))
                    .map(|record| record.lines().map(str::to_owned).collect::<Vec<_>>())
                    .unwrap_or_default()
            },
            |opened| opened.len() >= count,
        );
        opened.sort();
        opened
    }
}

/// The leading words of `useful account credential connect`.
const GRANT_CREATE: &[&str] = &["account", "credential", "connect"];
/// The leading words of `useful workflow doctor`.
const WORKFLOW_DOCTOR: &[&str] = &["workflow", "doctor"];

fn create_command(
    server: &ScriptedServer,
    credential: &Path,
    opener: &Opener,
    place: Place,
    args: &[&str],
) -> Command {
    opener_command(
        server,
        credential,
        opener,
        place,
        &[GRANT_CREATE, args].concat(),
    )
}

/// `useful` with `arguments`, where `place` decides whether this machine has a browser and the
/// only opener on `PATH` is `opener`.
pub(super) fn opener_command(
    server: &ScriptedServer,
    credential: &Path,
    opener: &Opener,
    place: Place,
    arguments: &[&str],
) -> Command {
    let mut command = Command::new(crate::executable());
    command.args(arguments).arg("--allow-insecure-http");
    for variable in DEPLOYMENT_VARIABLES
        .into_iter()
        .chain(RUNNER_TELEMETRY_VARIABLES)
        .chain(BROWSER_VARIABLES)
    {
        command.env_remove(variable);
    }
    command
        .envs(deployment_environment_with_issuer(
            &server.api_url,
            &server.issuer,
            credential.to_str().unwrap(),
        ))
        .env("PATH", opener.directory.path());
    let display = cfg!(target_os = "linux").then_some(("DISPLAY", ":0"));
    match place {
        Place::Desktop => command.envs(display),
        Place::Remote => command
            .envs(display)
            .env("SSH_CONNECTION", "198.51.100.7 52000 192.0.2.10 22"),
        Place::Headless => &mut command,
    };
    command
}

/// Runs `useful account credential connect` with standard input that is not a terminal.
fn run_create(
    server: &ScriptedServer,
    credential: &Path,
    opener: &Opener,
    place: Place,
    args: &[&str],
) -> Output {
    let output = create_command(server, credential, opener, place, args)
        .stdin(Stdio::null())
        .candidate_output()
        .unwrap();
    assert_no_secret_output(&output, &[SENTINEL, TOKEN]);
    output
}

// The Linear consent as the API presents it, carrying material the CLI must drop.
fn session(status: &str) -> serde_json::Value {
    let mut session = serde_json::json!({
        "id": SESSION_ID,
        "provider": "linear",
        "status": status,
        "createdAt": "2026-11-13T08:00:00Z",
        "expiresAt": "2026-11-13T08:15:00Z",
        "accessToken": SENTINEL
    });
    match status {
        "pending" => session["authorizationUrl"] = CONSENT_URL.into(),
        "completed" => {
            session["completedAt"] = "2026-11-13T08:01:00Z".into();
            session["resultCredential"] = serde_json::json!({
                "id": OAUTH_GRANT_ID,
                "identityId": IDENTITY_ID,
                "provider": "linear",
                "scopes": ["read"],
                "state": "active",
                "owner": "member",
                "custody": "brokered",
                "audience": "owner_runs",
                "createdAt": "2026-11-13T08:01:00Z",
                "accessToken": SENTINEL
            });
        }
        _ => {}
    }
    session
}

fn started() -> Vec<u8> {
    json_http_response("201 Created", session("pending"))
}

fn polled(session: serde_json::Value) -> Vec<u8> {
    json_http_response("200 OK", session)
}

pub(super) fn nothing_held() -> Vec<u8> {
    page(&[], None)
}

fn events(output: &Output) -> Vec<serde_json::Value> {
    output
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect()
}

fn poll_line() -> String {
    format!("GET /api/v2/me/provider-credential-sessions/{SESSION_ID}?vocabulary=2 HTTP/1.1")
}

#[test]
fn create_starts_the_consent_opens_its_url_and_waits_for_the_grant() {
    // An opener that fails changes nothing: the URL is printed whatever it does.
    for (status, json) in [(0, false), (0, true), (1, false)] {
        let (server, _directory, credential) = prepared(vec![
            nothing_held(),
            started(),
            polled(session("pending")),
            polled(session("completed")),
        ]);
        let opener = Opener::new(status);
        let mut args = vec!["linear"];
        if json {
            args.push("--json");
        }
        let output = run_create(&server, &credential, &opener, Place::Desktop, &args);

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(opener.opened(1), [format!("1 {CONSENT_URL}")]);
        if json {
            let events = events(&output);
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["event"], "consent_required");
            assert_eq!(events[0]["sessionId"], SESSION_ID);
            assert_eq!(events[0]["provider"], "linear");
            assert_eq!(events[0]["authorizationUrl"], CONSENT_URL);
            assert_eq!(events[1]["event"], "consent_result");
            assert_eq!(events[1]["outcome"], "completed");
            assert_eq!(events[1]["credential"]["id"], OAUTH_GRANT_ID);
            assert_eq!(events[1]["credential"]["provider"], "linear");
        } else {
            let text = stdout(&output);
            assert!(text.contains(CONSENT_URL), "{text}");
            assert!(
                text.contains(&format!("credential: {OAUTH_GRANT_ID}")),
                "{text}"
            );
        }
        let requests = server.finish();
        assert_member_requests(&requests);
        let poll = poll_line();
        assert_eq!(
            request_lines(&requests),
            [LIST_OAUTH, START_CONSENT, poll.as_str(), poll.as_str()]
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                requests[1].split_once("\r\n\r\n").unwrap().1
            )
            .unwrap(),
            serde_json::json!({"provider": "linear"})
        );
        assert!(!header_value(&requests[1], "idempotency-key").is_empty());
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the bound on useful's return is far below the opener's own life, so real time only separates returning from waiting for the opener"
)]
fn an_opener_that_waits_for_the_browser_to_quit_does_not_keep_the_consent_waiting() {
    let mut responses = vec![predating_served(), nothing_held()];
    responses.extend(approved("github"));
    let (server, _directory, credential) = prepared(responses);
    let opener = Opener::lingering();
    let child = create_command(
        &server,
        &credential,
        &opener,
        Place::Desktop,
        &["github", "--json"],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn_buffered()
    .unwrap();

    let (exited, exit) = mpsc::channel();
    let waiter = thread::spawn(move || {
        let output = child.wait_with_output();
        exited.send(()).ok();
        output
    });
    let returned = exit.recv_timeout(Duration::from_secs(20)).is_ok();
    opener.end();
    assert!(returned, "useful waited for the opener to return");
    let output = waiter.join().unwrap().unwrap();

    assert_no_secret_output(&output, &[SENTINEL, TOKEN]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["event"], "consent_result");
    assert_eq!(events[1]["outcome"], "completed");
    assert_eq!(events[1]["credential"]["provider"], "github");
    assert_eq!(opener.opened(1), [format!("1 {}", consent_url("github"))]);
    let poll = poll_line();
    assert_eq!(
        request_lines(&server.finish()),
        [READ_SERVED, LIST_OAUTH, START_CONSENT, poll.as_str()]
    );
}

#[test]
fn create_prints_the_url_without_opening_it_where_this_machine_has_no_browser() {
    // Only Linux needs a display for a browser.
    for (place, opened) in [
        (Place::Remote, false),
        (Place::Headless, !cfg!(target_os = "linux")),
    ] {
        let (server, _directory, credential) = prepared(vec![nothing_held(), started()]);
        let opener = Opener::new(0);
        let output = run_create(
            &server,
            &credential,
            &opener,
            place,
            &["linear", "--no-wait"],
        );

        assert_eq!(output.status.code(), Some(0), "{place:?}");
        assert!(stdout(&output).contains(CONSENT_URL), "{place:?}");
        assert_eq!(
            opener.opened(usize::from(opened)).len(),
            usize::from(opened),
            "{place:?}"
        );
        assert_eq!(request_lines(&server.finish()), [LIST_OAUTH, START_CONSENT]);
    }
}

#[test]
fn wayland_alone_can_open_the_consent_url() {
    let (server, _directory, credential) = prepared(vec![nothing_held(), started()]);
    let opener = Opener::new(0);
    let output = create_command(
        &server,
        &credential,
        &opener,
        Place::Headless,
        &["linear", "--no-wait", "--json"],
    )
    .env("WAYLAND_DISPLAY", "wayland-0")
    .stdin(Stdio::null())
    .candidate_output()
    .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert_eq!(events(&output)[0]["authorizationUrl"], CONSENT_URL);
    assert_eq!(opener.opened(1), [format!("1 {CONSENT_URL}")]);
    assert_no_secret_output(&output, &[SENTINEL, TOKEN]);
    assert_eq!(request_lines(&server.finish()), [LIST_OAUTH, START_CONSENT]);
}

#[test]
fn create_without_waiting_returns_after_the_start_event() {
    let (server, _directory, credential) = prepared(vec![nothing_held(), started()]);
    let opener = Opener::new(0);
    let output = run_create(
        &server,
        &credential,
        &opener,
        Place::Desktop,
        &["linear", "--no-wait", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "consent_required");
    assert_eq!(events[0]["outcome"], "pending");
    assert_eq!(events[0]["authorizationUrl"], CONSENT_URL);
    assert_eq!(opener.opened(1), [format!("1 {CONSENT_URL}")]);
    assert_eq!(request_lines(&server.finish()), [LIST_OAUTH, START_CONSENT]);
}

#[test]
fn create_replays_its_key_once_after_a_lost_start_response() {
    let (server, _directory, credential) = prepared(vec![nothing_held(), Vec::new(), started()]);
    let opener = Opener::new(0);
    let output = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["linear", "--no-wait", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["outcome"], "pending");
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [LIST_OAUTH, START_CONSENT, START_CONSENT]
    );
    let key = header_value(&requests[1], "idempotency-key");
    assert!(!key.is_empty());
    assert_eq!(key, header_value(&requests[2], "idempotency-key"));
}

#[test]
fn create_waits_out_a_rate_limited_poll_and_then_reports_the_grant() {
    let limited = http_response_with_headers(
        "429 Too Many Requests",
        Some("application/problem+json"),
        &[("Retry-After", "1")],
        &serde_json::to_vec(&serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/rate-limit-exceeded",
            "title": "Slow down",
            "status": 429
        }))
        .unwrap(),
    );
    let (server, _directory, credential) = prepared(vec![
        nothing_held(),
        started(),
        limited,
        polled(session("completed")),
    ]);
    let opener = Opener::new(0);
    let output = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["linear", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events.last().unwrap()["outcome"], "completed");
    let poll = poll_line();
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_OAUTH, START_CONSENT, poll.as_str(), poll.as_str()]
    );
}

#[test]
fn create_reports_a_consent_that_did_not_complete_with_its_reason() {
    for (status, reason) in [("failed", "consent_denied"), ("expired", "session_expired")] {
        let mut settled = session(status);
        settled["reasonCode"] = reason.into();
        let responses = vec![nothing_held(), started(), polled(settled)];
        let (server, _directory, credential) = prepared([responses.clone(), responses].concat());
        let opener = Opener::new(0);
        let json = run_create(
            &server,
            &credential,
            &opener,
            Place::Remote,
            &["linear", "--json"],
        );
        let human = run_create(&server, &credential, &opener, Place::Remote, &["linear"]);

        assert_eq!(json.status.code(), Some(1), "{status}");
        let events = events(&json);
        assert_eq!(events.len(), 2, "{status}");
        assert_eq!(events[1]["event"], "consent_result");
        assert_eq!(events[1]["outcome"], status);
        assert_eq!(events[1]["reason"], reason);
        assert!(events[1]["credential"].is_null());
        assert_eq!(human.status.code(), Some(1), "{status}");
        assert!(
            stdout(&human).contains(&format!("reason: {reason}")),
            "{status}"
        );
        assert_eq!(server.finish().len(), 6, "{status}");
    }
}

#[test]
fn create_reports_a_refused_consent_without_polling() {
    for (slug, status, code, outcome, exit) in [
        (
            "provider-unavailable",
            "503 Service Unavailable",
            503,
            "provider_unavailable",
            4,
        ),
        (
            "credential-session-conflict",
            "409 Conflict",
            409,
            "consent_in_progress",
            1,
        ),
    ] {
        let (server, _directory, credential) =
            prepared(vec![nothing_held(), problem(status, code, slug)]);
        let opener = Opener::new(0);
        let output = run_create(
            &server,
            &credential,
            &opener,
            Place::Desktop,
            &["linear", "--json"],
        );

        assert_eq!(output.status.code(), Some(exit), "{outcome}");
        let events = events(&output);
        assert_eq!(events.len(), 1, "{outcome}");
        assert_eq!(events[0]["outcome"], outcome);
        assert!(opener.opened(0).is_empty(), "{outcome}");
        assert_eq!(
            request_lines(&server.finish()),
            [LIST_OAUTH, START_CONSENT],
            "{outcome}"
        );
    }
}

#[test]
fn a_github_consent_that_did_not_complete_names_acting_as_the_github_app() {
    let settled = |provider: &str, status: &str, reason: &str| {
        let mut session = consent_of(provider, status);
        session["reasonCode"] = reason.into();
        session
    };
    let started_for =
        |provider: &str| json_http_response("201 Created", consent_of(provider, "pending"));
    let mismatch = || polled(settled("github", "failed", "subject_mismatch"));
    let (server, _directory, credential) = prepared(vec![
        predating_served(),
        nothing_held(),
        started_for("github"),
        mismatch(),
        predating_served(),
        nothing_held(),
        started_for("github"),
        mismatch(),
    ]);
    let opener = Opener::new(0);
    let json = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["github", "--json"],
    );
    let human = run_create(&server, &credential, &opener, Place::Remote, &["github"]);
    server.finish();

    assert_eq!(json.status.code(), Some(1), "{}", stderr(&json));
    let lines = events(&json);
    assert_eq!(lines[1]["event"], "consent_result");
    assert_eq!(lines[1]["outcome"], "failed");
    assert_eq!(lines[1]["reason"], "subject_mismatch");
    assert_eq!(lines[1]["alternative"], ACTING_AS_THE_APP);
    assert!(lines[1]["credential"].is_null());
    // Consenting again as a GitHub user linked to another account cannot succeed, so the report
    // names acting as the GitHub App, and not the consent, as the step.
    assert_eq!(human.status.code(), Some(1));
    let text = stdout(&human);
    assert!(
        text.lines().any(|line| line.trim() == ACTING_AS_THE_APP),
        "{text}"
    );
    assert!(
        text.contains("linked to another Useful Machinery account"),
        "{text}"
    );
    assert!(
        !text.contains("useful account credential connect github"),
        "{text}"
    );

    // Any other GitHub consent that does not complete, and a refusal for want of GitHub, name it
    // too; another provider's names none.
    let (server, _directory, credential) = prepared(vec![
        predating_served(),
        nothing_held(),
        started_for("github"),
        polled(settled("github", "expired", "session_expired")),
        predating_served(),
        nothing_held(),
        problem("503 Service Unavailable", 503, "provider-unavailable"),
        nothing_held(),
        started_for("gitlab.com"),
        polled(settled("gitlab.com", "failed", "subject_mismatch")),
    ]);
    let expired = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["github", "--json"],
    );
    let unavailable = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["github", "--json"],
    );
    let gitlab = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["gitlab.com", "--json"],
    );
    server.finish();
    let result = |output: &Output| events(output).pop().unwrap();
    assert_eq!(expired.status.code(), Some(1), "{}", stderr(&expired));
    assert_eq!(result(&expired)["outcome"], "expired");
    assert_eq!(result(&expired)["alternative"], ACTING_AS_THE_APP);
    assert_eq!(
        unavailable.status.code(),
        Some(4),
        "{}",
        stderr(&unavailable)
    );
    assert_eq!(result(&unavailable)["outcome"], "provider_unavailable");
    assert_eq!(result(&unavailable)["alternative"], ACTING_AS_THE_APP);
    assert_eq!(gitlab.status.code(), Some(1), "{}", stderr(&gitlab));
    assert_eq!(result(&gitlab)["reason"], "subject_mismatch");
    assert!(result(&gitlab).get("alternative").is_none());
}

#[test]
fn a_consent_that_did_not_complete_names_the_command_that_started_it() {
    let mut denied = session("failed");
    denied["reasonCode"] = "consent_denied".into();
    let (server, _directory, credential) =
        prepared(vec![nothing_held(), started(), polled(denied.clone())]);
    let opener = Opener::new(0);
    let created = run_create(&server, &credential, &opener, Place::Remote, &["linear"]);

    assert_eq!(created.status.code(), Some(1), "{}", stderr(&created));
    let text = stdout(&created);
    assert!(
        text.contains("useful account credential connect linear"),
        "{text}"
    );
    server.finish();

    let (server, _directory, credential) = prepared(vec![
        one(&oauth_grant(OAUTH_GRANT_ID, "linear", "active")),
        started(),
        polled(denied),
    ]);
    let reconnected = run_reconnect_consent(&server, &credential, &["reconnect", OAUTH_GRANT_ID]);

    assert_eq!(
        reconnected.status.code(),
        Some(1),
        "{}",
        stderr(&reconnected)
    );
    let text = stdout(&reconnected);
    assert!(text.contains(&reconnect_line(OAUTH_GRANT_ID)), "{text}");
    assert!(!text.contains("grant create"), "{text}");
    server.finish();
}

/// The command line that signs in to the grant `id` again, as a refusal names it.
fn reconnect_line(id: &str) -> String {
    format!("useful account credential reconnect {id}")
}

#[test]
fn create_never_replaces_a_held_grant_and_names_the_reconnect_of_each() {
    for state in ["active", "needs_attention"] {
        let held = page(
            &[
                oauth_grant(REVOKED_OAUTH_GRANT_ID, "github", "active"),
                oauth_grant(OAUTH_GRANT_ID, "linear", state),
            ],
            None,
        );
        let (server, _directory, credential) = prepared(vec![held.clone(), held]);
        let opener = Opener::new(0);
        for args in [&["linear"][..], &["linear", "--no-wait", "--json"]] {
            let refused = run_create(&server, &credential, &opener, Place::Remote, args);

            assert_eq!(refused.status.code(), Some(2), "{state}: {args:?}");
            let text = stderr(&refused);
            assert!(
                text.contains(&reconnect_line(OAUTH_GRANT_ID)),
                "{state}: {text}"
            );
            assert!(!text.contains(REVOKED_OAUTH_GRANT_ID), "{state}: {text}");
            assert!(refused.stdout.is_empty(), "{state}");
        }
        assert!(opener.opened(0).is_empty(), "{state}");
        assert_eq!(
            request_lines(&server.finish()),
            [LIST_OAUTH, LIST_OAUTH],
            "{state}"
        );
    }
}

#[test]
fn create_does_not_hold_a_revoked_grant_or_one_of_another_provider_against_a_consent() {
    let (server, _directory, credential) = prepared(vec![
        page(
            &[
                oauth_grant(OAUTH_GRANT_ID, "github", "active"),
                oauth_grant(REVOKED_OAUTH_GRANT_ID, "linear", "revoked"),
            ],
            None,
        ),
        started(),
    ]);
    let opener = Opener::new(0);
    let output = run_create(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["linear", "--no-wait"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(request_lines(&server.finish()), [LIST_OAUTH, START_CONSENT]);
}

/// The five providers `useful account credential connect` has a built-in name for.
const BUILT_IN: [&str; 5] = ["github", "gitlab.com", "linear", "claude_code", "codex"];

/// The answer of a deployment that serves the five and `example`, an OAuth provider titled
/// `title` when one is given.
fn serving_example(title: Option<&str>) -> Vec<u8> {
    serving_titled(
        &[
            "github",
            "gitlab.com",
            "linear",
            "example",
            "claude_code",
            "codex",
        ],
        &title
            .map(|title| ("example", title))
            .into_iter()
            .collect::<Vec<_>>(),
    )
}

/// The line that says where to approve a consent at `url`: the one before the URL's.
fn approval_line(text: &str, url: &str) -> String {
    let lines: Vec<_> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.trim() == url)
        .unwrap_or_else(|| panic!("no consent URL in {text}"));
    lines[at - 1].to_owned()
}

#[test]
fn create_connects_any_oauth_provider_the_deployment_serves_titled_as_it_serves_it() {
    for (title, json) in [
        (Some("Example Cloud"), false),
        (Some("Example Cloud"), true),
        (None, false),
    ] {
        let mut responses = vec![serving_example(title), nothing_held()];
        responses.extend(approved("example"));
        let (server, _directory, credential) = prepared(responses);
        let opener = Opener::new(0);
        let mut args = vec!["example"];
        if json {
            args.push("--json");
        }
        let output = run_create(&server, &credential, &opener, Place::Desktop, &args);

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let url = consent_url("example");
        assert_eq!(opener.opened(1), [format!("1 {url}")]);
        if json {
            let events = events(&output);
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["event"], "consent_required");
            assert_eq!(events[0]["provider"], "example");
            assert_eq!(events[1]["outcome"], "completed");
            assert_eq!(events[1]["credential"]["id"], OAUTH_GRANT_ID);
            assert_eq!(events[1]["credential"]["provider"], "example");
        } else {
            let text = stdout(&output);
            let approval = approval_line(&text, &url);
            match title {
                Some(title) => assert!(approval.contains(title), "{approval}"),
                None => assert!(
                    approval.contains(" example ") && !approval.contains("Example Cloud"),
                    "{approval}"
                ),
            }
            assert!(
                text.contains(&format!("credential: {OAUTH_GRANT_ID}")),
                "{text}"
            );
        }
        let requests = server.finish();
        assert_member_requests(&requests);
        let poll = poll_line();
        assert_eq!(
            request_lines(&requests),
            [READ_SERVED, LIST_OAUTH, START_CONSENT, poll.as_str()]
        );
        assert_eq!(
            request_body(&requests[2]),
            serde_json::json!({"provider": "example"})
        );
    }
}

pub(super) fn serving_organization_providers(items: &[(&str, &str)]) -> Vec<u8> {
    let items: Vec<_> = items
        .iter()
        .map(|(provider, organization)| {
            serde_json::json!({"provider": provider, "kind": "oauth", "organizationId": organization})
        })
        .collect();
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

fn start_organization_consent(provider: &str, organization: &str) -> Vec<u8> {
    let mut pending = consent_of(provider, "pending");
    pending["organizationId"] = organization.into();
    json_http_response("201 Created", pending)
}

fn serving_github_rows() -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [
            {"provider": "github", "kind": "oauth"},
            {"provider": "github", "kind": "oauth", "organizationId": GLOBEX_ORGANIZATION_ID}
        ]}),
    )
}

#[test]
fn create_all_connects_both_github_rows_once() {
    let (server, _directory, credential) = prepared(vec![
        nothing_held(),
        serving_github_rows(),
        json_http_response("201 Created", consent_of("github", "pending")),
        problem("503 Service Unavailable", 503, "provider-unavailable"),
        problem("503 Service Unavailable", 503, "provider-unavailable"),
        start_organization_consent("github", GLOBEX_ORGANIZATION_ID),
    ]);
    let output = run_every(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        &["--all", "--no-wait", "--json"],
    );

    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_EVERY_KIND,
            READ_SERVED,
            START_CONSENT,
            START_CONSENT,
            START_CONSENT,
            START_CONSENT
        ]
    );
    assert_eq!(
        request_body(&requests[2]),
        serde_json::json!({"provider": "github"})
    );
    assert_eq!(
        request_body(&requests[5]),
        serde_json::json!({"provider": "github", "organization": GLOBEX_ORGANIZATION_ID})
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let consent_organizations: Vec<_> = events(&output)
        .into_iter()
        .filter(|event| event["event"] == "consent_required" && event["provider"] == "github")
        .map(|event| event.get("organizationId").cloned())
        .collect();
    assert_eq!(
        consent_organizations,
        [None, Some(GLOBEX_ORGANIZATION_ID.into())]
    );
}

#[test]
fn create_github_connects_the_row_of_the_organization_named_by_id() {
    let (server, _directory, credential) = prepared(vec![
        serving_github_rows(),
        nothing_held(),
        start_organization_consent("github", GLOBEX_ORGANIZATION_ID),
    ]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        &["github", "--org", GLOBEX_ORGANIZATION_ID, "--no-wait"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [READ_SERVED, LIST_OAUTH, START_CONSENT]
    );
    assert_eq!(
        request_body(&requests[2]),
        serde_json::json!({"provider": "github", "organization": GLOBEX_ORGANIZATION_ID})
    );
    let organization = format!("organization: {GLOBEX_ORGANIZATION_ID}");
    assert!(stdout(&output).lines().any(|line| line == organization));
}

#[test]
fn create_github_connects_the_row_of_the_only_active_organization() {
    let mut completed = consent_of("github", "completed");
    completed["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    completed["resultCredential"]["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    let (server, _directory, credential) = prepared(vec![
        serving_github_rows(),
        memberships(&[(GLOBEX_ORGANIZATION_ID, "globex")]),
        nothing_held(),
        start_organization_consent("github", GLOBEX_ORGANIZATION_ID),
        polled(completed),
    ]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        &["github", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            READ_SERVED,
            LIST_MEMBERSHIPS,
            LIST_OAUTH,
            START_CONSENT,
            &poll_line()
        ]
    );
    assert_eq!(
        request_body(&requests[3]),
        serde_json::json!({"provider": "github", "organization": GLOBEX_ORGANIZATION_ID})
    );
    let events = events(&output);
    assert_eq!(events[0]["event"], "consent_required");
    assert_eq!(events[0]["organizationId"], GLOBEX_ORGANIZATION_ID);
    assert_eq!(events[1]["event"], "consent_result");
    assert_eq!(events[1]["organizationId"], GLOBEX_ORGANIZATION_ID);
}

#[test]
fn create_github_refuses_org_when_that_organization_has_no_row() {
    let (server, _directory, credential) = prepared(vec![serving_github_rows()]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        &["github", "--org", ORGANIZATION_ID],
    );

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("--org"), "{}", stderr(&output));
    assert_eq!(request_lines(&server.finish()), [READ_SERVED]);
}

#[test]
fn create_github_connects_the_deployment_row_without_an_organization_in_effect() {
    let mut globex = oauth_grant_unauthorized(OAUTH_GRANT_ID);
    globex["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    for grants in [nothing_held(), page(&[globex], None)] {
        let (server, _directory, credential) = prepared(vec![
            serving_github_rows(),
            memberships(&[
                (ORGANIZATION_ID, "acme"),
                (GLOBEX_ORGANIZATION_ID, "globex"),
            ]),
            grants,
            json_http_response("201 Created", consent_of("github", "pending")),
        ]);
        let output = run_create(
            &server,
            &credential,
            &Opener::new(0),
            Place::Headless,
            &["github", "--no-wait", "--json"],
        );

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let requests = server.finish();
        assert_eq!(
            request_lines(&requests),
            [READ_SERVED, LIST_MEMBERSHIPS, LIST_OAUTH, START_CONSENT]
        );
        assert_eq!(
            request_body(&requests[3]),
            serde_json::json!({"provider": "github"})
        );
        assert!(events(&output)[0].get("organizationId").is_none());
    }
}

#[test]
fn create_connects_an_organization_provider_in_the_only_active_organization() {
    let mut completed = consent_of("jira-acme", "completed");
    completed["organizationId"] = ORGANIZATION_ID.into();
    completed["resultCredential"]["organizationId"] = ORGANIZATION_ID.into();
    let (server, _directory, credential) = prepared(vec![
        serving_organization_providers(&[("jira-acme", ORGANIZATION_ID)]),
        only_acme(),
        nothing_held(),
        start_organization_consent("jira-acme", ORGANIZATION_ID),
        polled(completed),
    ]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        &["jira-acme"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            READ_SERVED,
            LIST_MEMBERSHIPS,
            LIST_OAUTH,
            START_CONSENT,
            &poll_line()
        ]
    );
    assert_eq!(
        request_body(&requests[3]),
        serde_json::json!({"provider": "jira-acme", "organization": ORGANIZATION_ID})
    );
}

#[test]
fn create_disambiguates_an_organization_provider_by_org_slug() {
    const READ_GLOBEX: &str = "GET /api/v1/organizations/globex HTTP/1.1";
    let serving = || {
        serving_organization_providers(&[
            ("jira", ORGANIZATION_ID),
            ("jira", GLOBEX_ORGANIZATION_ID),
        ])
    };
    let organizations = || {
        memberships(&[
            (ORGANIZATION_ID, "acme"),
            (GLOBEX_ORGANIZATION_ID, "globex"),
        ])
    };
    let (server, _directory, credential) = prepared(vec![
        serving(),
        organizations(),
        serving(),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "id": GLOBEX_ORGANIZATION_ID,
                "state": "active",
                "displayName": "Globex",
                "slug": "globex",
                "createdAt": "2026-11-01T09:00:00Z",
                "updatedAt": "2026-11-01T09:00:00Z"
            }),
        ),
        nothing_held(),
        start_organization_consent("jira", GLOBEX_ORGANIZATION_ID),
    ]);
    let opener = Opener::new(0);
    let ambiguous = run_create(&server, &credential, &opener, Place::Headless, &["jira"]);
    assert_eq!(ambiguous.status.code(), Some(2), "{}", stderr(&ambiguous));
    let diagnostic = stderr(&ambiguous);
    for slug in ["acme", "globex"] {
        assert!(diagnostic.contains(slug), "{diagnostic}");
    }
    let selected = run_create(
        &server,
        &credential,
        &opener,
        Place::Headless,
        &["jira", "--org", "globex", "--no-wait"],
    );
    assert_eq!(selected.status.code(), Some(0), "{}", stderr(&selected));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            READ_SERVED,
            LIST_MEMBERSHIPS,
            READ_SERVED,
            READ_GLOBEX,
            LIST_OAUTH,
            START_CONSENT
        ]
    );
    assert_eq!(
        request_body(&requests[5]),
        serde_json::json!({"provider": "jira", "organization": GLOBEX_ORGANIZATION_ID})
    );
}

#[test]
fn create_connects_an_organization_provider_only_one_of_several_organizations_serves() {
    let (server, _directory, credential) = prepared(vec![
        serving_organization_providers(&[("jira-acme", ORGANIZATION_ID)]),
        memberships(&[
            (ORGANIZATION_ID, "acme"),
            (GLOBEX_ORGANIZATION_ID, "globex"),
        ]),
        nothing_held(),
        start_organization_consent("jira-acme", ORGANIZATION_ID),
    ]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        &["jira-acme", "--no-wait"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [READ_SERVED, LIST_MEMBERSHIPS, LIST_OAUTH, START_CONSENT]
    );
    assert_eq!(
        request_body(&requests[3]),
        serde_json::json!({"provider": "jira-acme", "organization": ORGANIZATION_ID})
    );
}

#[test]
fn create_refuses_organization_provider_scope_for_a_deployment_provider() {
    let (server, _directory, credential) = prepared(vec![serving_example(None)]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        &["example", "--org", "acme"],
    );

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert_eq!(request_lines(&server.finish()), [READ_SERVED]);
}

#[test]
fn list_and_show_name_an_organization_providers_credential() {
    let mut grant = oauth_grant(OAUTH_GRANT_ID, "jira", "active");
    grant["organizationId"] = ORGANIZATION_ID.into();
    let unavailable = || problem("503 Service Unavailable", 503, "service-unavailable");
    for (answer, name) in [(organization(), "acme"), (unavailable(), ORGANIZATION_ID)] {
        // `list` reads the member's secrets after the served providers.
        let (server, _directory, credential) = prepared(vec![
            page(std::slice::from_ref(&grant), None),
            serving_organization_providers(&[("jira", ORGANIZATION_ID)]),
            nothing_held(),
            sign_in_page(&[]),
            answer.clone(),
            identities(ada()),
            page(std::slice::from_ref(&grant), None),
            serving_organization_providers(&[("jira", ORGANIZATION_ID)]),
            nothing_held(),
            sign_in_page(&[]),
            answer.clone(),
            identities(ada()),
            one(&grant),
            answer.clone(),
            uses(&[]),
            identities(ada()),
            one(&grant),
            answer,
            uses(&[]),
            identities(ada()),
        ]);
        for args in [vec!["list"], vec!["show", OAUTH_GRANT_ID]] {
            let human = run_grant(&server, &credential, &args);
            assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
            let text = stdout(&human);
            let organization = text
                .lines()
                .find_map(|line| line.strip_prefix("organization: "));
            assert_eq!(organization, Some(name), "{text}");
            assert!(text.contains(EMAIL), "{text}");

            let mut json_args = args.clone();
            json_args.push("--json");
            let json = run_grant(&server, &credential, &json_args);
            assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
            let document = json_output(&json);
            let shown = if args == ["list"] {
                &document["providerCredentials"][0]
            } else {
                &document["credential"]
            };
            assert_eq!(shown["organizationId"], ORGANIZATION_ID);
            assert_eq!(shown["account"]["id"], IDENTITY_ID);
        }

        let requests = server.finish();
        assert_member_requests(&requests);
        assert_eq!(
            request_lines(&requests)
                .into_iter()
                .filter(|line| *line == READ_ORGANIZATION)
                .count(),
            4
        );
    }
}

#[test]
fn list_shows_the_unconnected_organization_provider_beside_a_held_one() {
    let mut grant = oauth_grant(OAUTH_GRANT_ID, "jira", "active");
    grant["organizationId"] = ORGANIZATION_ID.into();
    let mut responses = Vec::new();
    for _ in 0..2 {
        responses.extend([
            page(std::slice::from_ref(&grant), None),
            serving_organization_providers(&[
                ("jira", ORGANIZATION_ID),
                ("jira", GLOBEX_ORGANIZATION_ID),
            ]),
            nothing_held(),
            sign_in_page(&[]),
            organization(),
            named_organization(GLOBEX_ORGANIZATION_ID, "globex", "Globex"),
            identities(ada()),
        ]);
    }
    let (server, _directory, credential) = prepared(responses);
    let human = run_grant(&server, &credential, &["list"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = stdout(&human);
    assert!(
        text.contains("`useful account credential connect jira --org globex`"),
        "{text}"
    );
    assert!(
        !text.contains("`useful account credential connect jira --org acme`"),
        "{text}"
    );

    let json = run_grant(&server, &credential, &["list", "--json"]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let document = json_output(&json);
    let jira: Vec<_> = document["notConnected"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|provider| provider["provider"] == "jira")
        .collect();
    let mut expected = not_connected("jira");
    expected["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    assert_eq!(jira, [&expected]);
    assert_member_requests(&server.finish());
}

#[test]
fn list_accepts_an_organization_provider_id_served_by_two_organizations() {
    let github = page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None);
    let (server, _directory, credential) = prepared(vec![
        github,
        serving_organization_providers(&[
            ("jira", ORGANIZATION_ID),
            ("jira", GLOBEX_ORGANIZATION_ID),
        ]),
        nothing_held(),
        sign_in_page(&[]),
        organization(),
        named_organization(GLOBEX_ORGANIZATION_ID, "globex", "Globex"),
        identities(ada()),
    ]);
    let output = run_grant(&server, &credential, &["list", "--json"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        json_output(&output)["notConnected"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|provider| provider["provider"] == "jira")
            .count(),
        2
    );
    server.finish();
}

#[test]
fn a_provider_the_deployment_does_not_serve_as_oauth_is_refused_naming_those_that_can_be_given() {
    let mut with_example = BUILT_IN.to_vec();
    with_example.push("example");
    let serving_aider = json_http_response(
        "200 OK",
        serde_json::json!({"items": [
            {"provider": "github", "kind": "oauth"},
            {"provider": "aider", "kind": "native"},
        ]}),
    );
    for (provider, answer, named) in [
        (
            "bitbucket",
            serving_example(Some("Example Cloud")),
            with_example.as_slice(),
        ),
        ("bitbucket", predating_served(), BUILT_IN.as_slice()),
        ("aider", serving_aider, BUILT_IN.as_slice()),
    ] {
        let (server, _directory, credential) = prepared(vec![answer.clone(), answer]);
        let opener = Opener::new(0);
        for args in [vec![provider], vec![provider, "--json"]] {
            let output = run_create(&server, &credential, &opener, Place::Desktop, &args);

            assert_eq!(output.status.code(), Some(2), "{args:?}");
            assert!(output.stdout.is_empty(), "{args:?}");
            let diagnostic = stderr(&output);
            for name in named {
                assert!(diagnostic.contains(name), "{args:?}: {diagnostic}");
            }
        }
        assert_eq!(
            request_lines(&server.finish()),
            [READ_SERVED, READ_SERVED],
            "{provider}"
        );
    }

    // A name that is no provider id, or an option an OAuth provider does not take, is refused
    // before anything is sent.
    let (server, _directory, credential) = prepared(vec![]);
    let opener = Opener::new(0);
    let too_long = "a".repeat(64);
    for args in [
        vec!["Example"],
        vec!["exa_mple"],
        vec![too_long.as_str()],
        vec!["example", "--organization", "acme"],
    ] {
        let output = run_create(&server, &credential, &opener, Place::Desktop, &args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(server.finish().is_empty());
}

#[test]
fn a_held_grant_of_a_served_provider_is_refused_by_create_and_consented_to_by_reconnect() {
    let held = page(&[oauth_grant(EXAMPLE_GRANT_ID, "example", "active")], None);
    let (server, _directory, credential) = prepared(vec![
        serving_example(None),
        held.clone(),
        held,
        serving_example(Some("Example Cloud")),
        json_http_response("201 Created", consent_of("example", "pending")),
    ]);
    let opener = Opener::new(0);
    let refused = run_create(&server, &credential, &opener, Place::Remote, &["example"]);
    let reconnected = run_reconnect_consent(
        &server,
        &credential,
        &["reconnect", "example", "--no-wait", "--json"],
    );

    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    let text = stderr(&refused);
    assert!(text.contains(&reconnect_line(EXAMPLE_GRANT_ID)), "{text}");
    assert_eq!(
        reconnected.status.code(),
        Some(0),
        "{}",
        stderr(&reconnected)
    );
    let events = events(&reconnected);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["sessionId"], SESSION_ID);
    assert_eq!(events[0]["provider"], "example");
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            READ_SERVED,
            LIST_OAUTH,
            LIST_EVERY_KIND,
            READ_SERVED,
            START_CONSENT
        ]
    );
    assert_eq!(start_body(&requests[4]), "example");
}

/// Where `needle` first appears in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Runs `command` with a pseudo-terminal of a real size as its standard input and standard
/// error and its standard output piped. At each step it waits until the terminal shows the
/// step's text, after what the step before waited for, then types the step's keys. Returns all
/// the terminal showed until the command ended, and the command's output.
pub(super) fn on_terminal(mut command: Command, steps: &[(&str, &str)]) -> (String, Output) {
    let size = rustix::termios::Winsize {
        ws_row: 40,
        ws_col: 160,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = open_test_pty(Some(&size)).unwrap();
    command
        .stdin(Stdio::from(pty.slave.try_clone().unwrap()))
        .stderr(Stdio::from(pty.slave))
        .stdout(Stdio::piped());
    let child = command.spawn().unwrap();
    // The command holds this process's copies of the terminal's peer; once they close,
    // reading the terminal ends when the child exits.
    drop(command);
    let (sender, chunks) = mpsc::channel();
    let mut reader = fs::File::from(rustix::io::dup(&pty.master).unwrap());
    let reading = thread::spawn(move || {
        let mut buffer = [0; 512];
        while let Ok(count) = reader.read(&mut buffer) {
            if count == 0 || sender.send(buffer[..count].to_vec()).is_err() {
                break;
            }
        }
    });
    let mut shown = Vec::new();
    let mut seen = 0;
    let mut writer = fs::File::from(pty.master);
    for (text, keys) in steps {
        let at = loop {
            if let Some(at) = find_bytes(&shown[seen..], text.as_bytes()) {
                break seen + at;
            }
            let chunk = chunks.recv().unwrap_or_else(|_| {
                panic!(
                    "the terminal never showed {text:?}:\n{}",
                    String::from_utf8_lossy(&shown)
                )
            });
            shown.extend(chunk);
        };
        seen = at + text.len();
        writer.write_all(keys.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    drop(writer);
    shown.extend(chunks.iter().flatten());
    reading.join().unwrap();
    (String::from_utf8_lossy(&shown).into_owned(), output)
}

#[test]
fn create_on_a_terminal_asks_nothing_and_refuses_a_held_grant() {
    let (server, _directory, credential) = prepared(vec![page(
        &[oauth_grant(OAUTH_GRANT_ID, "linear", "active")],
        None,
    )]);
    let opener = Opener::new(0);
    let command = create_command(
        &server,
        &credential,
        &opener,
        Place::Remote,
        &["linear", "--no-wait"],
    );
    let (transcript, output) = on_terminal(command, &[]);

    assert_eq!(output.status.code(), Some(2), "{transcript}");
    assert!(!transcript.contains("[y/N]"), "{transcript}");
    assert!(
        transcript.contains(&reconnect_line(OAUTH_GRANT_ID)),
        "{transcript}"
    );
    assert!(output.stdout.is_empty());
    assert_eq!(request_lines(&server.finish()), [LIST_OAUTH]);
}

// `useful account credential reconnect CREDENTIAL` of an OAuth grant: the provider's consent, which the
// account the member consents as decides.

/// Runs `useful account credential` with `args` where this machine has no browser and standard input
/// is no terminal.
fn run_reconnect_consent(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Output {
    let opener = Opener::new(0);
    let output = opener_command(
        server,
        credential,
        &opener,
        Place::Remote,
        &[&["account", "credential"][..], args].concat(),
    )
    .stdin(Stdio::null())
    .candidate_output()
    .unwrap();
    assert_no_secret_output(&output, &[SENTINEL, TOKEN]);
    assert!(opener.opened(0).is_empty());
    output
}

/// The answers to a consent of `provider` that settles with the grant `made`.
fn approved_as(provider: &str, made: &str) -> [Vec<u8>; 2] {
    let mut completed = consent_of(provider, "completed");
    completed["resultCredential"]["id"] = made.into();
    [
        json_http_response("201 Created", consent_of(provider, "pending")),
        polled(completed),
    ]
}

#[test]
fn reconnect_consents_again_and_exits_1_when_the_consent_made_another_grant() {
    let held = || one(&oauth_grant(OAUTH_GRANT_ID, "github", "active"));
    for json in [true, false] {
        // The consent was given as the account the grant is linked to, so it renewed that grant.
        let mut responses = vec![held()];
        responses.extend(approved_as("github", OAUTH_GRANT_ID));
        // It was given as another account, which got a grant of its own.
        responses.push(held());
        responses.extend(approved_as("github", EXAMPLE_GRANT_ID));
        let (server, _directory, credential) = prepared(responses);
        let mut args = vec!["reconnect", OAUTH_GRANT_ID];
        if json {
            args.push("--json");
        }
        let reconnected = run_reconnect_consent(&server, &credential, &args);
        let other = run_reconnect_consent(&server, &credential, &args);

        assert_eq!(
            reconnected.status.code(),
            Some(0),
            "{}",
            stderr(&reconnected)
        );
        assert_eq!(other.status.code(), Some(1), "{}", stderr(&other));
        if json {
            let reconnected = events(&reconnected);
            assert_eq!(reconnected.len(), 2, "{reconnected:?}");
            assert_eq!(reconnected[1]["outcome"], "completed");
            assert_eq!(reconnected[1]["credential"]["id"], OAUTH_GRANT_ID);
            let other = events(&other);
            assert_eq!(other.len(), 3, "{other:?}");
            assert_eq!(other[1]["credential"]["id"], EXAMPLE_GRANT_ID);
            assert_eq!(other[2]["event"], "reconnect_result");
            assert_eq!(other[2]["outcome"], "not_reconnected");
            assert_eq!(other[2]["provider"], "github");
            assert_eq!(other[2]["credentialId"], OAUTH_GRANT_ID);
        } else {
            assert!(
                stdout(&reconnected).contains(&format!("credential: {OAUTH_GRANT_ID}")),
                "{}",
                stdout(&reconnected)
            );
            assert!(stderr(&reconnected).is_empty(), "{}", stderr(&reconnected));
            let text = stderr(&other);
            for fact in [OAUTH_GRANT_ID, EXAMPLE_GRANT_ID] {
                assert!(text.contains(fact), "{fact}: {text}");
            }
            // The remedy's command is a line of its own, indented as every remedy's is.
            let again = format!("  useful account credential reconnect {OAUTH_GRANT_ID}");
            assert!(text.lines().any(|line| line == again), "{text}");
        }
        let requests = server.finish();
        assert_member_requests(&requests);
        let poll = poll_line();
        assert_eq!(
            request_lines(&requests),
            [
                READ_OAUTH,
                START_CONSENT,
                poll.as_str(),
                READ_OAUTH,
                START_CONSENT,
                poll.as_str()
            ]
        );
        assert_eq!(start_body(&requests[1]), "github");
    }
}

#[test]
fn reconnect_refuses_a_revoked_grant_and_an_option_its_provider_does_not_take() {
    let (server, _directory, credential) = prepared(vec![
        one(&oauth_grant(OAUTH_GRANT_ID, "github", "revoked")),
        one(&oauth_grant(OAUTH_GRANT_ID, "github", "active")),
    ]);
    let revoked = run_grant(
        &server,
        &credential,
        &["reconnect", OAUTH_GRANT_ID, "--json"],
    );
    assert_eq!(revoked.status.code(), Some(1), "{}", stderr(&revoked));
    assert_eq!(events(&revoked)[0]["outcome"], "credential_not_found");

    let file = run_grant(
        &server,
        &credential,
        &["reconnect", OAUTH_GRANT_ID, "--from-file", "token"],
    );
    assert_eq!(file.status.code(), Some(2), "{}", stderr(&file));
    assert!(file.stdout.is_empty());
    assert_eq!(request_lines(&server.finish()), [READ_OAUTH, READ_OAUTH]);
}

const GLOBEX_ORGANIZATION_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5abe";
pub(super) const LIST_MEMBERSHIPS: &str = "GET /api/v1/me/memberships?limit=200 HTTP/1.1";
pub(super) fn memberships(organizations: &[(&str, &str)]) -> Vec<u8> {
    let mut items: Vec<_> = organizations
        .iter()
        .enumerate()
        .map(|(index, (id, slug))| {
            serde_json::json!({
                "id": format!("mem_01k0z6r1w8f4jy2m7q9v3x5ab{index}"),
                "organizationId": id,
                "organizationState": "active",
                "organizationDisplayName": slug,
                "organizationSlug": slug,
                "role": "member",
                "state": "active",
                "createdAt": "2026-11-01T08:00:00Z",
                "updatedAt": "2026-11-01T08:00:00Z"
            })
        })
        .collect();
    items.push(serde_json::json!({
        "id": "mem_01k0z6r1w8f4jy2m7q9v3x5abz",
        "organizationId": OTHER_ORGANIZATION_ID,
        "organizationState": "active",
        "role": "member",
        "state": "ended",
        "createdAt": "2026-10-01T08:00:00Z",
        "updatedAt": "2026-10-02T08:00:00Z",
        "terminalAt": "2026-10-02T08:00:00Z"
    }));
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

fn only_acme() -> Vec<u8> {
    memberships(&[(ORGANIZATION_ID, "acme")])
}

const GRANT_RECONNECT: &[&str] = &["account", "credential", "reconnect"];

fn run_runner_sign_in(
    server: &ScriptedServer,
    credential: &Path,
    home: &AmbientHome,
    place: Place,
    args: &[&str],
    input: Input<'_>,
) -> Output {
    let opener = Opener::new(0);
    run_programs(
        server,
        credential,
        home,
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        place,
        &[GRANT_CREATE, args].concat(),
        input,
    )
}

/// The opener and the fake sign-in programs on `PATH`, and the variables that choose how they
/// behave, and the checkout the command runs in, if any.
#[derive(Clone, Copy)]
struct Fakes<'a> {
    opener: &'a Opener,
    programs: &'a [&'a FakeProgram],
    environment: &'a [(&'a str, &'a str)],
    checkout: Option<Checkout<'a>>,
}

/// The directory `useful` runs in and the directory of the fake `git` it finds there.
#[derive(Clone, Copy)]
struct Checkout<'a> {
    directory: &'a Path,
    git: &'a Path,
}

/// What `useful` reads on its standard input.
#[derive(Clone, Copy)]
enum Input<'a> {
    /// Nothing: standard input is null, so it is no terminal.
    Null,
    /// These bytes on a pipe, such as a Claude Code sign-in code.
    Piped(&'a [u8]),
    /// A terminal these bytes are typed on.
    Typed(&'a [u8]),
}

/// Runs `command` with a new terminal as its standard input and its outputs piped, types
/// `typed` on the terminal and waits for it; the terminal stays open until the command ends.
fn typed_output(command: &mut Command, typed: &[u8]) -> Output {
    let pty = open_test_pty(None).unwrap();
    let child = command
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut terminal = fs::File::from(pty.master);
    terminal.write_all(typed).unwrap();
    let output = child.wait_with_output().unwrap();
    drop(terminal);
    output
}

/// Runs `useful` with `arguments`, its command's leading words first, from the member's `home` with
/// `fakes` and standard input `input`, then checks the ambient logins and output.
fn run_programs(
    server: &ScriptedServer,
    credential: &Path,
    home: &AmbientHome,
    Fakes {
        opener,
        programs,
        environment,
        checkout,
    }: Fakes<'_>,
    place: Place,
    arguments: &[&str],
    input: Input<'_>,
) -> Output {
    let path = std::env::join_paths(
        std::iter::once(opener.directory.path())
            .chain(programs.iter().map(|program| program.bin.as_path()))
            .chain(checkout.map(|checkout| checkout.git)),
    )
    .unwrap();
    let mut command = opener_command(server, credential, opener, place, arguments);
    command
        .env("PATH", path)
        .envs(home.variables())
        .envs(environment.iter().copied());
    if let Some(checkout) = checkout {
        command.current_dir(checkout.directory);
    }
    let output = match input {
        Input::Null => command.stdin(Stdio::null()).candidate_output().unwrap(),
        Input::Typed(typed) => typed_output(&mut command, typed),
        Input::Piped(input) => {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_buffered()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            child.wait_with_input(Some(input)).unwrap()
        }
    };
    assert_no_secret_output(&output, &[SENTINEL, TOKEN, AMBIENT_MARKER]);
    home.assert_untouched_and_clean();
    output
}

#[test]
fn create_of_an_oauth_provider_reads_no_organization_the_variable_names() {
    // The variable is not an option: it is neither refused nor read, valid or not.
    for variable in ["acme", "Not an organization"] {
        let (server, _directory, credential) = prepared(
            [
                vec![serving(&["github"]), nothing_held()],
                approved("github").to_vec(),
            ]
            .concat(),
        );
        let opener = Opener::new(0);
        let output = create_command(
            &server,
            &credential,
            &opener,
            Place::Remote,
            &["github", "--json"],
        )
        .env("USEFUL_ORG", variable)
        .stdin(Stdio::null())
        .candidate_output()
        .unwrap();

        assert_eq!(
            output.status.code(),
            Some(0),
            "{variable}: {}",
            stderr(&output)
        );
        let poll = poll_line();
        assert_eq!(
            request_lines(&server.finish()),
            [READ_SERVED, LIST_OAUTH, START_CONSENT, poll.as_str()],
            "{variable}"
        );
    }
}

fn sign_in_session(provider: &str, state: &str, method: &str, sso: bool) -> serde_json::Value {
    json!({
        "id": sign_in::SESSION_ID,
        "runnerId": RUNNER_ID,
        "provider": provider,
        "method": method,
        "sso": sso,
        "state": state,
        "createdAt": "2026-12-04T01:00:00Z",
        "expiresAt": "2026-12-04T01:10:00Z"
    })
}

fn sign_in_record(provider: &str) -> serde_json::Value {
    json!({
        "id": sign_in::SIGN_IN_ID,
        "runnerId": RUNNER_ID,
        "runnerName": "build-1",
        "organizationId": ORGANIZATION_ID,
        "provider": provider,
        "generation": 1,
        "state": "active",
        "owner": "member",
        "custody": "facilitated",
        "audience": "owner_runs",
        "signedInAt": "2026-12-04T01:00:30Z"
    })
}

fn sign_in_page(items: &[serde_json::Value]) -> Vec<u8> {
    polled(json!({ "items": items }))
}

fn sign_in_mutation(status: &str, body: serde_json::Value) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&body).unwrap(),
    )
}

fn completed_sign_in(
    provider: &str,
    method: &str,
    sso: bool,
    sign_in: serde_json::Value,
) -> [Vec<u8>; 4] {
    let mut awaiting = sign_in_session(provider, "awaiting_code", method, sso);
    awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
    awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
    let mut submitted = awaiting.clone();
    submitted["state"] = json!("code_submitted");
    let mut completed = sign_in_session(provider, "completed", method, sso);
    completed["signInId"] = sign_in["id"].clone();
    [
        sign_in_mutation("201 Created", awaiting),
        sign_in_mutation("200 OK", submitted),
        polled(completed),
        polled(sign_in),
    ]
}

const LIST_SIGN_INS: &str = "GET /api/v2/me/runner-sign-ins?limit=200 HTTP/1.1";
const START_SIGN_IN: &str = "POST /api/v2/me/runner-sign-in-sessions HTTP/1.1";
const SIGN_IN_CODE: &str =
    "POST /api/v2/me/runner-sign-in-sessions/rss_00000000000000000000000002/code HTTP/1.1";
const READ_SIGN_IN_SESSION: &str =
    "GET /api/v2/me/runner-sign-in-sessions/rss_00000000000000000000000002 HTTP/1.1";
const CANCEL_SIGN_IN: &str =
    "DELETE /api/v2/me/runner-sign-in-sessions/rss_00000000000000000000000002 HTTP/1.1";
const READ_SIGN_IN: &str = "GET /api/v2/me/runner-sign-ins/rsi_00000000000000000000000001 HTTP/1.1";
const END_SIGN_IN: &str =
    "DELETE /api/v2/me/runner-sign-ins/rsi_00000000000000000000000001 HTTP/1.1";
const OTHER_SIGN_IN_ID: &str = "rsi_00000000000000000000000002";
const CONFIRMED_SIGN_IN_ID: &str = "rsi_00000000000000000000000003";

fn ended_sign_in(mut sign_in: serde_json::Value, removal: &str) -> serde_json::Value {
    sign_in["state"] = json!("revoked");
    sign_in["endedAt"] = json!("2026-12-04T02:00:00Z");
    sign_in["removal"] = json!({"state": removal});
    if removal == "confirmed" {
        sign_in["removal"]["confirmedAt"] = json!("2026-12-04T02:00:01Z");
    }
    sign_in
}

#[test]
fn list_reports_runner_sign_ins_and_offers_to_connect_only_when_none_are_listed() {
    let mut needs_attention = sign_in_record("claude_code");
    needs_attention["state"] = json!("needs_attention");
    needs_attention["reason"] = json!("expired");
    needs_attention["report"] = json!({
        "state": "signed_out", "reportedAt": "2026-12-04T01:00:40Z"
    });
    let mut other = sign_in_record("claude_code");
    other["id"] = json!(OTHER_SIGN_IN_ID);
    other["runnerId"] = json!(ENDED_RUNNER_ID);
    other["runnerName"] = json!("build-2");
    let pending = ended_sign_in(other.clone(), "pending");
    other["id"] = json!(CONFIRMED_SIGN_IN_ID);
    let confirmed = ended_sign_in(other, "confirmed");
    let list = |sign_ins: &[serde_json::Value]| {
        [
            nothing_held(),
            predating_served(),
            nothing_held(),
            sign_in_page(sign_ins),
        ]
    };
    let records = [needs_attention, pending, confirmed.clone()];
    let (server, _directory, credential) = prepared(
        [
            list(&records),
            list(&records),
            list(std::slice::from_ref(&confirmed)),
            list(&[confirmed]),
        ]
        .concat(),
    );
    let document = json_output(&run_grant(&server, &credential, &["list", "--json"]));
    let sign_ins = document["runnerSignIns"].as_array().unwrap();
    assert_eq!(sign_ins.len(), 2);
    let sign_in = &sign_ins[0];
    for (field, expected) in [
        ("id", sign_in::SIGN_IN_ID),
        ("runnerId", RUNNER_ID),
        ("runnerName", "build-1"),
        ("owner", "member"),
        ("custody", "facilitated"),
        ("audience", "owner_runs"),
        ("state", "needs_attention"),
        ("reason", "expired"),
        ("runnerState", "refused"),
        ("nextAction", "reconnect"),
    ] {
        assert_eq!(sign_in[field], expected, "{field}");
    }
    assert_eq!(sign_ins[1]["id"], OTHER_SIGN_IN_ID);
    assert_eq!(sign_ins[1]["removal"]["state"], "pending");
    assert_eq!(sign_ins[1]["runnerState"], "not_delivered");
    assert_eq!(sign_ins[1]["nextAction"], "wait_for_runner");
    let human = stdout(&run_grant(&server, &credential, &["list"]));
    for line in [
        format!("runner: build-1 ({RUNNER_ID})"),
        format!("runner: build-2 ({ENDED_RUNNER_ID})"),
        "owner: member".to_owned(),
        "custody: facilitated".to_owned(),
        "audience: owner_runs".to_owned(),
        "state: needs_attention".to_owned(),
        "reason: expired".to_owned(),
        "runner state: refused".to_owned(),
        "useful account credential reconnect claude_code --runner build-1".to_owned(),
        "removal: pending".to_owned(),
    ] {
        assert!(human.contains(&line), "missing {line} in {human}");
    }
    assert!(!human.contains(CONFIRMED_SIGN_IN_ID), "{human}");
    assert!(
        !human.contains("connect claude_code --runner RUNNER"),
        "{human}"
    );
    let empty = json_output(&run_grant(&server, &credential, &["list", "--json"]));
    assert_eq!(empty["runnerSignIns"], json!([]));
    assert!(
        empty["notConnected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| {
                entry["provider"] == "claude_code" && entry["nextAction"] == "connect"
            })
    );
    let human = stdout(&run_grant(&server, &credential, &["list"]));
    assert!(human.contains("useful account credential connect claude_code --runner RUNNER"));
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_FIRST_PAGE, READ_SERVED, LIST_SECRETS, LIST_SIGN_INS,].repeat(4)
    );
}

#[test]
fn show_resolves_one_sign_in_by_id_or_runner_and_explains_other_selections() {
    let sign_in = sign_in_record("claude_code");
    let mut other = sign_in_record("claude_code");
    other["id"] = json!(OTHER_SIGN_IN_ID);
    other["runnerId"] = json!(ENDED_RUNNER_ID);
    other["runnerName"] = json!("build-2");
    let mut historical = ended_sign_in(sign_in.clone(), "confirmed");
    historical["id"] = json!(CONFIRMED_SIGN_IN_ID);
    let both = sign_in_page(&[historical.clone(), sign_in.clone(), other.clone()]);
    let mut elsewhere = ended_sign_in(other, "confirmed");
    elsewhere["id"] = json!("rsi_00000000000000000000000004");
    let (server, _directory, credential) = prepared(vec![
        polled(ended_sign_in(sign_in.clone(), "confirmed")),
        sign_in_page(&[historical.clone(), sign_in.clone()]),
        sign_in_page(&[elsewhere, historical, sign_in]),
        both.clone(),
        both.clone(),
        both,
    ]);
    let by_id = run_grant(&server, &credential, &["show", sign_in::SIGN_IN_ID]);
    assert!(by_id.status.success(), "{}", stderr(&by_id));
    assert!(stdout(&by_id).contains("removal: confirmed"));
    let named = run_grant(&server, &credential, &["show", "claude_code"]);
    assert!(named.status.success(), "{}", stderr(&named));
    assert!(stdout(&named).contains(sign_in::SIGN_IN_ID));
    // A sign-in ended on another runner is history too, and leaves the name to the current one.
    let current = run_grant(&server, &credential, &["show", "claude_code", "--json"]);
    assert!(current.status.success(), "{}", stderr(&current));
    assert_eq!(json_output(&current)["signIn"]["id"], sign_in::SIGN_IN_ID);
    let ambiguous = run_grant(&server, &credential, &["show", "claude_code"]);
    assert_eq!(ambiguous.status.code(), Some(2), "{}", stderr(&ambiguous));
    for (id, runner) in [
        (sign_in::SIGN_IN_ID, "build-1"),
        (OTHER_SIGN_IN_ID, "build-2"),
    ] {
        assert!(
            stderr(&ambiguous)
                .lines()
                .any(|line| line.contains(id) && line.contains(runner))
        );
    }
    let selected = run_grant(
        &server,
        &credential,
        &["show", "claude_code", "--runner", "build-1"],
    );
    assert!(selected.status.success(), "{}", stderr(&selected));
    assert!(stdout(&selected).contains(sign_in::SIGN_IN_ID));
    assert!(!stdout(&selected).contains(OTHER_SIGN_IN_ID));
    assert!(!stdout(&selected).contains(CONFIRMED_SIGN_IN_ID));
    let missing = run_grant(
        &server,
        &credential,
        &["show", "claude_code", "--runner", "build-3"],
    );
    assert_eq!(missing.status.code(), Some(1), "{}", stderr(&missing));
    assert!(
        stderr(&missing).contains("useful account credential connect claude_code --runner build-3")
    );
    for (command, target) in [
        ("show", sign_in::SIGN_IN_ID),
        ("reconnect", OAUTH_GRANT_ID),
        ("disconnect", "github"),
    ] {
        let refused = run_grant(
            &server,
            &credential,
            &[command, target, "--runner", "build-1"],
        );
        assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    }
    assert_eq!(
        request_lines(&server.finish()),
        [
            READ_SIGN_IN,
            LIST_SIGN_INS,
            LIST_SIGN_INS,
            LIST_SIGN_INS,
            LIST_SIGN_INS,
            LIST_SIGN_INS
        ]
    );
}

#[test]
fn reconnect_claude_code_by_runner_uses_that_sign_in() {
    let original = sign_in_record("claude_code");
    let mut renewed = original.clone();
    renewed["generation"] = json!(2);
    let mut other = original.clone();
    other["id"] = json!(OTHER_SIGN_IN_ID);
    other["runnerId"] = json!(ENDED_RUNNER_ID);
    other["runnerName"] = json!("build-2");
    let mut responses = vec![sign_in_page(&[other, original])];
    responses.extend(completed_sign_in("claude_code", "claudeai", false, renewed));
    let (server, _directory, credential) = prepared(responses);
    let opener = Opener::new(0);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Desktop,
        &[
            "account",
            "credential",
            "reconnect",
            "claude_code",
            "--runner",
            "build-1",
            "--json",
        ],
        Input::Piped(sign_in::CODE.as_bytes()),
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events.last().unwrap()["signIn"]["generation"], 2);
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_SIGN_INS,
            START_SIGN_IN,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN
        ]
    );
    assert_eq!(request_body(&requests[1])["runnerId"], RUNNER_ID);
}

// SC-SIGNIN-4
#[test]
fn a_member_connects_lists_and_disconnects_a_sign_in_then_sees_its_confirmed_removal() {
    let sign_in = sign_in_record("claude_code");
    let mut responses = vec![only_acme(), acme_runners_with_build_1(), sign_in_page(&[])];
    responses.extend(completed_sign_in(
        "claude_code",
        "claudeai",
        false,
        sign_in.clone(),
    ));
    responses.extend([
        page(&[], None),
        predating_served(),
        nothing_held(),
        sign_in_page(std::slice::from_ref(&sign_in)),
        sign_in_page(std::slice::from_ref(&sign_in)),
        deleted(),
        polled(ended_sign_in(sign_in.clone(), "pending")),
        polled(ended_sign_in(sign_in, "confirmed")),
    ]);
    let (server, _directory, credential) = prepared(responses);
    let opener = Opener::new(0);
    let connected = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Desktop,
        &[GRANT_CREATE, &["claude_code", "--runner", "build-1"]].concat(),
        Input::Piped(sign_in::CODE.as_bytes()),
    );
    assert!(connected.status.success(), "{}", stderr(&connected));
    let listed = run_grant(&server, &credential, &["list", "--json"]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    assert_eq!(
        json_output(&listed)["runnerSignIns"][0]["id"],
        sign_in::SIGN_IN_ID
    );
    let disconnected = run_grant(
        &server,
        &credential,
        &["disconnect", "claude_code", "--yes"],
    );
    assert!(disconnected.status.success(), "{}", stderr(&disconnected));
    assert!(stdout(&disconnected).contains("removal: pending"));
    assert!(stderr(&disconnected).contains("runner signs out and removes the sign-in"));
    let shown = run_grant(
        &server,
        &credential,
        &["show", sign_in::SIGN_IN_ID, "--json"],
    );
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        json_output(&shown)["signIn"]["removal"]["state"],
        "confirmed"
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests[11..]),
        [LIST_SIGN_INS, END_SIGN_IN, READ_SIGN_IN, READ_SIGN_IN]
    );
    assert!(!header_value(&requests[12], "idempotency-key").is_empty());
}

fn codex_device_session(state: &str) -> serde_json::Value {
    let mut session = sign_in_session("codex", state, "device_code", false);
    if state == "awaiting_approval" {
        session["authorizationUrl"] = json!(sign_in::DEVICE_ADDRESS);
        session["userCode"] = json!(sign_in::DEVICE_CODE);
    }
    session
}

fn completed_codex_device_sign_in() -> [Vec<u8>; 3] {
    let mut completed = codex_device_session("completed");
    completed["signInId"] = json!(sign_in::SIGN_IN_ID);
    [
        sign_in_mutation("201 Created", codex_device_session("awaiting_approval")),
        polled(completed),
        polled(sign_in_record("codex")),
    ]
}

const CONNECT_CODEX_ON_BUILD_1: &[&str] =
    &["codex", "--runner", "build-1", "--org", ORGANIZATION_ID];

#[test]
fn named_codex_sign_in_selection_shows_and_disconnects_only_codex_on_the_runner() {
    let codex = sign_in_record("codex");
    let mut other_codex = codex.clone();
    other_codex["id"] = json!(OTHER_SIGN_IN_ID);
    other_codex["runnerId"] = json!(ENDED_RUNNER_ID);
    other_codex["runnerName"] = json!("build-2");
    let mut claude = sign_in_record("claude_code");
    claude["id"] = json!(CONFIRMED_SIGN_IN_ID);
    let records = sign_in_page(&[claude, codex.clone(), other_codex]);
    let (server, _directory, credential) = prepared(vec![
        records.clone(),
        records.clone(),
        records.clone(),
        records,
        deleted(),
        polled(ended_sign_in(codex, "pending")),
    ]);
    let shown = run_grant(
        &server,
        &credential,
        &["show", "codex", "--runner", "build-1", "--json"],
    );
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let document = json_output(&shown);
    assert_eq!(document["signIn"]["id"], sign_in::SIGN_IN_ID);
    assert_eq!(document["signIn"]["provider"], "codex");

    let ambiguous = run_grant(&server, &credential, &["show", "codex", "--json"]);
    assert_eq!(ambiguous.status.code(), Some(2), "{}", stderr(&ambiguous));
    let document = json_output(&ambiguous);
    assert_eq!(document["provider"], "codex");
    assert_eq!(
        document["runnerSignIns"],
        json!([
            {"id": sign_in::SIGN_IN_ID, "runnerId": RUNNER_ID, "runnerName": "build-1"},
            {"id": OTHER_SIGN_IN_ID, "runnerId": ENDED_RUNNER_ID, "runnerName": "build-2"}
        ])
    );
    let missing = run_grant(
        &server,
        &credential,
        &["show", "codex", "--runner", "build-3"],
    );
    assert_eq!(missing.status.code(), Some(1), "{}", stderr(&missing));
    assert!(stderr(&missing).contains("useful account credential connect codex --runner build-3"));

    let disconnected = run_grant(
        &server,
        &credential,
        &[
            "disconnect",
            "codex",
            "--runner",
            "build-1",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(
        disconnected.status.code(),
        Some(0),
        "{}",
        stderr(&disconnected)
    );
    let document = json_output(&disconnected);
    assert_eq!(document["signIn"]["id"], sign_in::SIGN_IN_ID);
    assert_eq!(document["signIn"]["removal"]["state"], "pending");
    assert_eq!(
        request_lines(&server.finish()),
        [
            LIST_SIGN_INS,
            LIST_SIGN_INS,
            LIST_SIGN_INS,
            LIST_SIGN_INS,
            END_SIGN_IN,
            READ_SIGN_IN
        ]
    );
}

#[test]
fn named_codex_sign_in_reconnect_uses_device_approval_and_advances_its_generation() {
    let original = sign_in_record("codex");
    let mut renewed = original.clone();
    renewed["generation"] = json!(2);
    let mut claude = sign_in_record("claude_code");
    claude["id"] = json!(OTHER_SIGN_IN_ID);
    let mut completed = codex_device_session("completed");
    completed["signInId"] = json!(sign_in::SIGN_IN_ID);
    let (server, _directory, credential) = prepared(vec![
        sign_in_page(&[claude, original]),
        sign_in_mutation("201 Created", codex_device_session("awaiting_approval")),
        polled(completed),
        polled(renewed),
    ]);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &Opener::new(0),
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Headless,
        &[GRANT_RECONNECT, &["codex", "--runner", "build-1", "--json"]].concat(),
        Input::Null,
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    let result = &events.last().unwrap()["signIn"];
    assert_eq!(result["id"], sign_in::SIGN_IN_ID);
    assert_eq!(result["generation"], 2);
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_SIGN_INS,
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN
        ]
    );
    let request = request_body(&requests[1]);
    assert_eq!(request["runnerId"], RUNNER_ID);
    assert_eq!(request["provider"], "codex");
    assert_eq!(request["method"], "device_code");
}

#[test]
fn codex_list_status_tracks_visible_sign_ins_and_names_the_reconnect_command() {
    let mut codex = sign_in_record("codex");
    codex["state"] = json!("needs_attention");
    codex["reason"] = json!("refused");
    codex["report"] = json!({
        "state": "signed_out", "reportedAt": "2026-12-04T01:00:40Z"
    });
    let mut claude = sign_in_record("claude_code");
    claude["id"] = json!(OTHER_SIGN_IN_ID);
    let list = |sign_ins: &[serde_json::Value]| {
        [
            page(&[], None),
            predating_served(),
            nothing_held(),
            sign_in_page(sign_ins),
        ]
    };
    let records = [codex.clone(), claude.clone()];
    let (server, _directory, credential) = prepared(
        [
            list(&records),
            list(&records),
            list(&[ended_sign_in(codex, "confirmed"), claude]),
        ]
        .concat(),
    );
    let listed = json_output(&run_grant(&server, &credential, &["list", "--json"]));
    assert_eq!(listed["runnerSignIns"][0]["provider"], "codex");
    assert_eq!(listed["runnerSignIns"][0]["nextAction"], "reconnect");
    assert_eq!(listed["runnerSignIns"][1]["provider"], "claude_code");
    assert!(
        !listed["notConnected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["provider"] == "codex" || entry["provider"] == "claude_code")
    );
    let human = stdout(&run_grant(&server, &credential, &["list"]));
    assert!(human.contains("useful account credential reconnect codex --runner build-1"));

    let missing = json_output(&run_grant(&server, &credential, &["list", "--json"]));
    assert_eq!(missing["runnerSignIns"].as_array().unwrap().len(), 1);
    let missing_providers = missing["notConnected"].as_array().unwrap();
    assert!(missing_providers.contains(&not_connected("codex")));
    assert!(!missing_providers.contains(&not_connected("claude_code")));
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_FIRST_PAGE, READ_SERVED, LIST_SECRETS, LIST_SIGN_INS].repeat(3)
    );
}

// SC-SIGNIN-17
#[test]
fn connect_codex_on_a_runner_waits_for_device_approval_without_reading_a_code() {
    for json in [false, true] {
        let mut completed = codex_device_session("completed");
        completed["signInId"] = json!(sign_in::SIGN_IN_ID);
        let (server, _directory, credential) = prepared(vec![
            acme_runners_with_build_1(),
            sign_in_page(&[sign_in_record("claude_code")]),
            sign_in_mutation("201 Created", codex_device_session("starting")),
            polled(codex_device_session("awaiting_approval")),
            polled(codex_device_session("awaiting_approval")),
            polled(completed),
            polled(sign_in_record("codex")),
        ]);
        let mut args = CONNECT_CODEX_ON_BUILD_1.to_vec();
        if json {
            args.push("--json");
        }
        let output = run_create(
            &server,
            &credential,
            &Opener::new(0),
            Place::Headless,
            &args,
        );
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        if json {
            let events = events(&output);
            assert_eq!(events.len(), 2);
            assert_eq!(events[0]["outcome"], "awaiting_approval");
            assert_eq!(events[0]["authorizationUrl"], sign_in::DEVICE_ADDRESS);
            assert_eq!(events[0]["userCode"], sign_in::DEVICE_CODE);
            assert_eq!(events[0]["method"], "device_code");
            assert_eq!(events[1]["outcome"], "signed_in");
            assert_eq!(events[1]["signIn"]["provider"], "codex");
            assert_eq!(events[1]["signIn"]["runnerName"], "build-1");
        } else {
            let shown = stdout(&output);
            assert_eq!(shown.matches(sign_in::DEVICE_ADDRESS).count(), 1, "{shown}");
            assert_eq!(shown.matches(sign_in::DEVICE_CODE).count(), 1, "{shown}");
            for value in ["--paste", "Codex", "build-1", sign_in::SIGN_IN_ID] {
                assert!(shown.contains(value), "{shown}");
            }
        }
        let requests = server.finish();
        assert_eq!(
            request_lines(&requests),
            [
                LIST_ACME_RUNNERS,
                LIST_SIGN_INS,
                START_SIGN_IN,
                READ_SIGN_IN_SESSION,
                READ_SIGN_IN_SESSION,
                READ_SIGN_IN_SESSION,
                READ_SIGN_IN,
            ]
        );
        let request = request_body(&requests[2]);
        assert_eq!(request["runnerId"], RUNNER_ID);
        assert_eq!(request["provider"], "codex");
        assert_eq!(request["method"], "device_code");
    }
}

// SC-SIGNIN-18
#[test]
fn connect_codex_paste_submits_the_sealed_redirect_address() {
    use ring::{agreement, rand};

    let private =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rand::SystemRandom::new())
            .unwrap();
    let public = private.compute_public_key().unwrap();
    let awaiting = codex_browser_awaiting_code(public.as_ref());
    let mut submitted = awaiting.clone();
    submitted["state"] = json!("code_submitted");
    let mut completed = sign_in_session("codex", "completed", "browser", false);
    completed["signInId"] = json!(sign_in::SIGN_IN_ID);
    let (server, _directory, credential) = prepared(vec![
        acme_runners_with_build_1(),
        sign_in_page(&[]),
        sign_in_mutation(
            "201 Created",
            sign_in_session("codex", "starting", "browser", false),
        ),
        polled(awaiting),
        sign_in_mutation("200 OK", submitted),
        polled(completed),
        polled(sign_in_record("codex")),
    ]);

    let redirect = "http://localhost:1455/auth/callback?code=paste-fixture&state=runner-fixture";
    let input = format!("{redirect}\nunused line\n");
    let opener = Opener::new(0);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Desktop,
        &[GRANT_CREATE, CONNECT_CODEX_ON_BUILD_1, &["--paste"]].concat(),
        Input::Piped(input.as_bytes()),
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_no_secret_output(&output, &[redirect]);
    let shown = stdout(&output);
    assert_eq!(
        shown.matches(CODEX_BROWSER_AUTHORIZATION_URL).count(),
        1,
        "{shown}"
    );
    assert!(shown.contains(sign_in::SIGN_IN_ID), "{shown}");
    assert_eq!(
        opener.opened(1),
        [format!("1 {CODEX_BROWSER_AUTHORIZATION_URL}")]
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_ACME_RUNNERS,
            LIST_SIGN_INS,
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN,
        ]
    );
    let request = request_body(&requests[2]);
    assert_eq!(request["provider"], "codex");
    assert_eq!(request["method"], "browser");
    let code = request_body(&requests[4]);
    let sealed = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        code["sealedCode"].as_str().unwrap(),
    )
    .unwrap();
    let opened = sign_in::open_code(private, public.as_ref(), sign_in::SESSION_ID, sealed);
    assert_eq!(opened, redirect.as_bytes());
}

const CODEX_BROWSER_AUTHORIZATION_URL: &str =
    "https://auth.openai.com/oauth/authorize?state=runner-fixture";

fn codex_browser_awaiting_code(public_key: &[u8]) -> serde_json::Value {
    let mut session = sign_in_session("codex", "awaiting_code", "browser", false);
    session["authorizationUrl"] = json!(CODEX_BROWSER_AUTHORIZATION_URL);
    session["runnerPublicKey"] = json!(encoded(public_key));
    session
}

#[test]
fn connect_codex_paste_cancels_without_submitting_an_invalid_redirect_address() {
    for redirect in [
        "https://localhost:1455/auth/callback?code=fixture&state=fixture",
        "http://example.com:1455/auth/callback?code=fixture&state=fixture",
        "http://localhost/auth/callback?code=fixture&state=fixture",
        "http://localhost:1455/success",
    ] {
        let (server, _directory, credential) = prepared(vec![
            acme_runners_with_build_1(),
            sign_in_page(&[]),
            sign_in_mutation("201 Created", codex_browser_awaiting_code(&[9; 32])),
            sign_in_mutation(
                "200 OK",
                sign_in_session("codex", "cancelled", "browser", false),
            ),
        ]);
        let output = run_runner_sign_in(
            &server,
            &credential,
            &AmbientHome::new(),
            Place::Headless,
            &[CONNECT_CODEX_ON_BUILD_1, &["--paste", "--json"]].concat(),
            Input::Piped(redirect.as_bytes()),
        );

        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_no_secret_output(&output, &[redirect]);
        let events = events(&output);
        assert_eq!(events[0]["outcome"], "awaiting_code");
        assert_eq!(events[1]["outcome"], "address_invalid");
        assert_eq!(
            request_lines(&server.finish()),
            [
                LIST_ACME_RUNNERS,
                LIST_SIGN_INS,
                START_SIGN_IN,
                CANCEL_SIGN_IN
            ]
        );
    }
}

#[test]
fn codex_refuses_removed_import_options_before_sending_requests() {
    let (server, directory, credential) =
        prepared(vec![problem("403 Forbidden", 403, "forbidden")]);
    let file = private_file(directory.path(), "auth.json", br#"{"tokens": {}}"#);
    let file = file.to_str().unwrap();
    let attempts = [
        &["connect", "codex", "--runner", "build-1", "--login"][..],
        &["connect", "codex", "--runner", "build-1", "--device"],
        &[
            "connect",
            "codex",
            "--runner",
            "build-1",
            "--from-file",
            file,
        ],
        &[
            "reconnect",
            "codex",
            "--runner",
            "build-1",
            "--from-file",
            file,
        ],
    ];
    for args in attempts {
        let output = run_grant(&server, &credential, args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    assert_only_list_reached_server(server, &credential);
}

#[test]
fn connect_refuses_browser_sign_in_options_for_the_other_agent_before_requests() {
    for (provider, option) in [
        ("claude_code", "--paste"),
        ("codex", "--console"),
        ("codex", "--sso"),
    ] {
        let (server, _directory, credential) = prepared(vec![]);
        let output = run_grant(
            &server,
            &credential,
            &["connect", provider, "--runner", "build-1", option],
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(server.finish().is_empty());
    }
}

#[test]
fn reconnect_refuses_the_other_agents_option_for_names_and_ids() {
    for (agent, option) in [
        ("claude_code", "--paste"),
        ("codex", "--console"),
        ("codex", "--sso"),
    ] {
        let (server, _directory, credential) = prepared(vec![]);
        let output = run_grant(
            &server,
            &credential,
            &["reconnect", agent, "--runner", "build-1", option],
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains(option));
        assert!(server.finish().is_empty());

        let (server, _directory, credential) = prepared(vec![polled(sign_in_record(agent))]);
        let output = run_grant(
            &server,
            &credential,
            &["reconnect", sign_in::SIGN_IN_ID, option],
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains(option));
        assert_eq!(request_lines(&server.finish()), [READ_SIGN_IN]);
    }
}

#[test]
fn reconnect_codex_paste_selects_the_browser_method_for_a_sign_in_id() {
    let original = sign_in_record("codex");
    let awaiting = codex_browser_awaiting_code(&[9; 32]);
    let mut submitted = awaiting.clone();
    submitted["state"] = json!("code_submitted");
    let mut completed = sign_in_session("codex", "completed", "browser", false);
    completed["signInId"] = json!(sign_in::SIGN_IN_ID);
    let mut renewed = original.clone();
    renewed["generation"] = json!(2);
    let (server, _directory, credential) = prepared(vec![
        polled(original),
        sign_in_mutation("201 Created", awaiting),
        sign_in_mutation("200 OK", submitted),
        polled(completed),
        polled(renewed),
    ]);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &Opener::new(0),
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Headless,
        &[GRANT_RECONNECT, &[sign_in::SIGN_IN_ID, "--paste", "--json"]].concat(),
        Input::Piped(b"http://127.0.0.1:1455/auth/callback?code=fixture&state=fixture\n"),
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events.last().unwrap()["signIn"]["generation"], 2);
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            READ_SIGN_IN,
            START_SIGN_IN,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN
        ]
    );
    assert_eq!(request_body(&requests[1])["method"], "browser");
}

#[test]
fn connect_codex_reports_a_device_session_that_ends_without_signing_in() {
    for (state, outcome) in [
        ("failed", "sign_in_failed"),
        ("expired", "sign_in_expired"),
        ("cancelled", "sign_in_cancelled"),
    ] {
        let mut ended = codex_device_session(state);
        if state == "failed" {
            ended["failureReason"] = json!("sign_in_incomplete");
        }
        let (server, _directory, credential) = prepared(vec![
            acme_runners_with_build_1(),
            sign_in_page(&[]),
            sign_in_mutation("201 Created", codex_device_session("awaiting_approval")),
            polled(ended),
        ]);
        let output = run_create(
            &server,
            &credential,
            &Opener::new(0),
            Place::Headless,
            &[CONNECT_CODEX_ON_BUILD_1, &["--json"]].concat(),
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_eq!(events(&output).last().unwrap()["outcome"], outcome);
        assert_eq!(
            request_lines(&server.finish()),
            [
                LIST_ACME_RUNNERS,
                LIST_SIGN_INS,
                START_SIGN_IN,
                READ_SIGN_IN_SESSION
            ]
        );
    }
}

#[test]
fn connect_codex_cancels_the_device_session_on_interrupt() {
    use rustix::process::{Pid, Signal, kill_process};

    let (server, _directory, credential) = prepared(vec![
        sign_in_page(&[]),
        sign_in_mutation("201 Created", codex_device_session("awaiting_approval")),
        sign_in_mutation("200 OK", codex_device_session("cancelled")),
    ]);
    let opener = Opener::new(0);
    let mut child = create_command(
        &server,
        &credential,
        &opener,
        Place::Desktop,
        &["codex", "--runner", RUNNER_ID, "--json"],
    )
    .env_remove("USEFUL_TEST_POLL_INTERVAL_MILLISECONDS")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn_buffered()
    .unwrap();
    assert_eq!(opener.opened(1), [format!("1 {}", sign_in::DEVICE_ADDRESS)]);
    kill_process(
        Pid::from_raw(child.id().try_into().unwrap()).unwrap(),
        Signal::INT,
    )
    .unwrap();
    poll_until(
        "the interrupted device sign-in exiting",
        || child.try_wait().unwrap(),
        Option::is_some,
    );
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
    assert_eq!(events(&output).last().unwrap()["outcome"], "interrupted");
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_SIGN_INS, START_SIGN_IN, CANCEL_SIGN_IN]
    );
}

#[test]
fn connect_codex_refuses_to_replace_an_unended_codex_sign_in() {
    let (server, _directory, credential) = prepared(vec![
        acme_runners_with_build_1(),
        sign_in_page(&[sign_in_record("codex")]),
    ]);
    let output = run_create(
        &server,
        &credential,
        &Opener::new(0),
        Place::Headless,
        CONNECT_CODEX_ON_BUILD_1,
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("useful account credential reconnect codex --runner build-1"));
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_ACME_RUNNERS, LIST_SIGN_INS]
    );
}

#[test]
fn connect_claude_code_signs_in_on_a_runner_without_running_claude_locally() {
    use ring::{agreement, rand};

    let private =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rand::SystemRandom::new())
            .unwrap();
    let public = private.compute_public_key().unwrap();
    let mut awaiting = sign_in_session("claude_code", "awaiting_code", "claudeai", false);
    awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
    awaiting["runnerPublicKey"] = json!(encoded(public.as_ref()));
    let mut submitted = awaiting.clone();
    submitted["state"] = json!("code_submitted");
    let mut completed = sign_in_session("claude_code", "completed", "claudeai", false);
    completed["signInId"] = json!(sign_in::SIGN_IN_ID);
    let (server, _directory, credential) = prepared(vec![
        only_acme(),
        acme_runners_with_build_1(),
        sign_in_page(&[]),
        sign_in_mutation(
            "201 Created",
            sign_in_session("claude_code", "starting", "claudeai", false),
        ),
        polled(awaiting),
        sign_in_mutation("200 OK", submitted),
        polled(completed),
        polled(sign_in_record("claude_code")),
    ]);

    let home = AmbientHome::new();
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let fakes = Fakes {
        opener: &opener,
        programs: &[&claude],
        environment: &[],
        checkout: None,
    };
    let code = format!("{}\n", sign_in::CODE);
    let output = run_programs(
        &server,
        &credential,
        &home,
        fakes,
        Place::Desktop,
        &[GRANT_CREATE, &["claude_code", "--runner", "build-1"]].concat(),
        Input::Piped(code.as_bytes()),
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_no_secret_output(&output, &[sign_in::CODE]);
    let shown = stdout(&output);
    for value in [
        sign_in::AUTHORIZATION_URL,
        sign_in::SIGN_IN_ID,
        "build-1",
        "facilitated",
        "owner_runs",
    ] {
        assert!(shown.contains(value), "{shown}");
    }
    assert_eq!(
        opener.opened(1),
        [format!("1 {}", sign_in::AUTHORIZATION_URL)]
    );
    assert_eq!(claude.recorded("arguments"), None);
    let requests = server.finish();
    let lines = request_lines(&requests);
    assert_eq!(lines[0], LIST_MEMBERSHIPS);
    assert_eq!(lines[1], LIST_ACME_RUNNERS);
    assert_eq!(lines[2], LIST_SIGN_INS);
    assert_eq!(
        lines[3..],
        [
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN
        ]
    );
    assert_eq!(request_body(&requests[3])["runnerId"], RUNNER_ID);
    assert_eq!(request_body(&requests[3])["provider"], "claude_code");
    assert_eq!(request_body(&requests[3])["method"], "claudeai");
    assert!(!header_value(&requests[3], "idempotency-key").is_empty());
    let body = request_body(&requests[5]);
    let sealed = body["sealedCode"].as_str().unwrap();
    assert!(!sealed.contains(sign_in::CODE));
    let sealed =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sealed).unwrap();
    let opened = sign_in::open_code(private, public.as_ref(), sign_in::SESSION_ID, sealed);
    assert_eq!(opened, sign_in::CODE.as_bytes());
}

#[test]
fn connect_claude_code_reports_failed_and_expired_sessions() {
    for (state, outcome) in [("failed", "sign_in_failed"), ("expired", "sign_in_expired")] {
        let address = "https://anthropic.com.example.test/oauth/authorize";
        let mut awaiting = sign_in_session("claude_code", "awaiting_code", "console", true);
        awaiting["authorizationUrl"] = json!(address);
        awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
        let mut submitted = awaiting.clone();
        submitted["state"] = json!("code_submitted");
        let mut terminal = sign_in_session("claude_code", state, "console", true);
        if state == "failed" {
            terminal["failureReason"] = json!("code_rejected");
        }
        let (server, _directory, credential) = prepared(vec![
            sign_in_page(&[]),
            sign_in_mutation("201 Created", awaiting),
            sign_in_mutation("200 OK", submitted),
            polled(terminal),
        ]);

        let output = run_runner_sign_in(
            &server,
            &credential,
            &AmbientHome::new(),
            Place::Desktop,
            &[
                "claude_code",
                "--runner",
                RUNNER_ID,
                "--console",
                "--sso",
                "--json",
            ],
            Input::Piped(sign_in::CODE.as_bytes()),
        );

        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let events = events(&output);
        assert_eq!(events[0]["authorizationUrl"], address);
        assert_eq!(events[0]["opened"], false);
        assert_eq!(events[1]["outcome"], outcome);
        if state == "failed" {
            assert_eq!(events[1]["reason"], "code_rejected");
        }
        let requests = server.finish();
        assert_eq!(
            request_lines(&requests)[1..],
            [START_SIGN_IN, SIGN_IN_CODE, READ_SIGN_IN_SESSION]
        );
        assert_eq!(request_body(&requests[1])["method"], "console");
        assert_eq!(request_body(&requests[1])["sso"], true);
    }
}

#[test]
fn connect_claude_code_reports_a_session_that_ended_before_the_code_was_submitted() {
    for (state, outcome) in [("expired", "sign_in_expired"), ("failed", "sign_in_failed")] {
        let mut awaiting = sign_in_session("claude_code", "awaiting_code", "claudeai", false);
        awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
        awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
        let mut terminal = sign_in_session("claude_code", state, "claudeai", false);
        if state == "failed" {
            terminal["failureReason"] = json!("sign_in_incomplete");
        }
        let (server, _directory, credential) = prepared(vec![
            sign_in_page(&[]),
            sign_in_mutation("201 Created", awaiting),
            problem("409 Conflict", 409, "credential-session-conflict"),
            polled(terminal),
        ]);

        let output = run_runner_sign_in(
            &server,
            &credential,
            &AmbientHome::new(),
            Place::Headless,
            &["claude_code", "--runner", RUNNER_ID, "--json"],
            Input::Piped(sign_in::CODE.as_bytes()),
        );

        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        let events = events(&output);
        assert_eq!(events[1]["outcome"], outcome);
        if state == "failed" {
            assert_eq!(events[1]["reason"], "sign_in_incomplete");
        }
        assert_eq!(
            request_lines(&server.finish())[1..],
            [START_SIGN_IN, SIGN_IN_CODE, READ_SIGN_IN_SESSION]
        );
    }
}

#[test]
fn connect_claude_code_cancels_the_session_if_the_code_is_missing_or_malformed() {
    for input in [b"".as_slice(), b"malformed code\n"] {
        let mut awaiting = sign_in_session("claude_code", "awaiting_code", "claudeai", false);
        awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
        awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
        let (server, _directory, credential) = prepared(vec![
            sign_in_page(&[]),
            sign_in_mutation("201 Created", awaiting),
            sign_in_mutation(
                "200 OK",
                sign_in_session("claude_code", "cancelled", "claudeai", false),
            ),
        ]);
        let output = run_runner_sign_in(
            &server,
            &credential,
            &AmbientHome::new(),
            Place::Headless,
            &["claude_code", "--runner", RUNNER_ID, "--json"],
            Input::Piped(input),
        );

        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_eq!(events(&output)[1]["outcome"], "code_missing");
        let requests = server.finish();
        assert_eq!(
            request_lines(&requests)[1..],
            [START_SIGN_IN, CANCEL_SIGN_IN]
        );
        assert!(!header_value(&requests[2], "idempotency-key").is_empty());
    }
}

#[test]
fn connect_claude_code_reports_a_sign_in_completed_while_waiting_for_the_code() {
    let mut awaiting = sign_in_session("claude_code", "awaiting_code", "claudeai", false);
    awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
    awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
    let mut completed = sign_in_session("claude_code", "completed", "claudeai", false);
    completed["signInId"] = json!(sign_in::SIGN_IN_ID);
    let (server, _directory, credential) = prepared(vec![
        sign_in_page(&[]),
        sign_in_mutation("201 Created", awaiting),
        sign_in_mutation("200 OK", completed),
        polled(sign_in_record("claude_code")),
    ]);
    let output = run_runner_sign_in(
        &server,
        &credential,
        &AmbientHome::new(),
        Place::Headless,
        &["claude_code", "--runner", RUNNER_ID, "--json"],
        Input::Piped(b""),
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(events(&output).last().unwrap()["outcome"], "signed_in");
    assert_eq!(
        request_lines(&server.finish())[1..],
        [START_SIGN_IN, CANCEL_SIGN_IN, READ_SIGN_IN]
    );
}

#[test]
fn connect_claude_code_restores_terminal_echo_and_cancels_on_interrupt() {
    use rustix::process::{Pid, Signal, kill_process};
    use rustix::termios::{LocalModes, tcgetattr};

    let mut awaiting = sign_in_session("claude_code", "awaiting_code", "claudeai", false);
    awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
    awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
    let (server, _directory, credential) = prepared(vec![
        sign_in_page(&[]),
        sign_in_mutation("201 Created", awaiting),
        sign_in_mutation(
            "200 OK",
            sign_in_session("claude_code", "cancelled", "claudeai", false),
        ),
    ]);
    let pty = open_test_pty(None).unwrap();
    let original = tcgetattr(&pty.master).unwrap();
    let opener = Opener::new(0);
    let mut child = create_command(
        &server,
        &credential,
        &opener,
        Place::Headless,
        &["claude_code", "--runner", RUNNER_ID, "--json"],
    )
    .stdin(Stdio::from(pty.slave))
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn_buffered()
    .unwrap();
    let echoes = || {
        tcgetattr(&pty.master)
            .unwrap()
            .local_modes
            .contains(LocalModes::ECHO)
    };
    poll_until("the code prompt disabling echo", echoes, |echo| !*echo);
    kill_process(
        Pid::from_raw(child.id().try_into().unwrap()).unwrap(),
        Signal::INT,
    )
    .unwrap();
    poll_until(
        "the interrupted sign-in exiting",
        || child.try_wait().unwrap(),
        Option::is_some,
    );
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
    assert_eq!(
        tcgetattr(&pty.master).unwrap().local_modes,
        original.local_modes
    );
    assert_eq!(events(&output)[1]["outcome"], "interrupted");
    assert_eq!(
        request_lines(&server.finish())[1..],
        [START_SIGN_IN, CANCEL_SIGN_IN]
    );
}

#[test]
fn connect_claude_code_requires_a_runner_and_token_file_is_unknown() {
    let (server, _directory, credential) = prepared(vec![]);
    for (args, option) in [
        (&["connect", "claude_code"][..], "--runner"),
        (&["connect", "github", "--runner", "build-1"], "--runner"),
        (&["connect", "github", "--console"], "--console"),
        (&["connect", "github", "--sso"], "--sso"),
        (
            &["connect", "claude_code", "--token-file", "-"],
            "--token-file",
        ),
        (
            &["reconnect", sign_in::SIGN_IN_ID, "--token-file", "-"],
            "--token-file",
        ),
    ] {
        let output = run_grant(&server, &credential, args);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains(option), "{}", stderr(&output));
    }
    assert!(server.finish().is_empty());
}

#[test]
fn connect_claude_code_refuses_to_replace_a_sign_in() {
    let (server, _directory, credential) = prepared(vec![
        acme_runners_with_build_1(),
        sign_in_page(&[sign_in_record("claude_code")]),
    ]);
    let output = run_grant(
        &server,
        &credential,
        &[
            "connect",
            "claude_code",
            "--runner",
            "build-1",
            "--org",
            ORGANIZATION_ID,
        ],
    );

    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output)
            .contains("useful account credential reconnect claude_code --runner build-1")
    );
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_ACME_RUNNERS, LIST_SIGN_INS]
    );
}

#[test]
fn reconnect_renews_the_named_sign_in_on_its_runner() {
    let mut before = sign_in_record("claude_code");
    before["state"] = json!("needs_attention");
    before["reason"] = json!("expired");
    let mut after = sign_in_record("claude_code");
    after["generation"] = json!(2);
    let (server, _directory, credential) = prepared(
        [
            vec![polled(before)],
            completed_sign_in("claude_code", "console", true, after).to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Headless,
        &[
            GRANT_RECONNECT,
            &[sign_in::SIGN_IN_ID, "--console", "--sso", "--json"],
        ]
        .concat(),
        Input::Piped(sign_in::CODE.as_bytes()),
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    let events = events(&output);
    assert_eq!(events[1]["outcome"], "signed_in");
    assert_eq!(events[1]["signIn"]["id"], sign_in::SIGN_IN_ID);
    assert_eq!(events[1]["signIn"]["generation"], 2);
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            READ_SIGN_IN,
            START_SIGN_IN,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN
        ]
    );
    assert_eq!(
        request_body(&requests[1]),
        json!({"runnerId": RUNNER_ID, "provider": "claude_code", "method": "console", "sso": true}),
    );
}

#[test]
fn reconnect_refuses_an_ended_sign_in_and_names_a_new_connection() {
    let mut ended = sign_in_record("claude_code");
    ended["state"] = json!("revoked");
    ended["endedAt"] = json!("2026-12-04T01:01:00Z");
    ended["removal"] = json!({"state": "confirmed", "confirmedAt": "2026-12-04T01:02:00Z"});
    let (server, _directory, credential) = prepared(vec![polled(ended)]);
    let output = run_grant(&server, &credential, &["reconnect", sign_in::SIGN_IN_ID]);

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("useful account credential connect claude_code --runner"),
        "{}",
        stderr(&output)
    );
    assert_eq!(request_lines(&server.finish()), [READ_SIGN_IN]);
}

#[test]
fn reconnect_rejects_a_completed_session_with_a_different_sign_in_id() {
    let mut different = sign_in_record("claude_code");
    different["id"] = json!("rsi_00000000000000000000000003");
    let [started, submitted, completed, _] =
        completed_sign_in("claude_code", "claudeai", false, different);
    let (server, _directory, credential) = prepared(vec![
        polled(sign_in_record("claude_code")),
        started,
        submitted,
        completed,
    ]);
    let opener = Opener::new(0);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Headless,
        &[GRANT_RECONNECT, &[sign_in::SIGN_IN_ID, "--json"]].concat(),
        Input::Piped(sign_in::CODE.as_bytes()),
    );

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(events(&output)[1]["outcome"], "invalid_response");
    assert_eq!(
        request_lines(&server.finish()),
        [
            READ_SIGN_IN,
            START_SIGN_IN,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION
        ],
    );
}

// `useful account credential connect` with no provider: every provider the member lacks, one after
// another.

pub(super) const LIST_EVERY_KIND: &str = LIST_FIRST_PAGE;

// The URL a consent of `provider` asks the member to approve.
fn consent_url(provider: &str) -> String {
    format!("https://{provider}.example.test/oauth/authorize?state=public-fixture-state")
}

// The consent of `provider` as the API presents it, carrying material the CLI must drop.
pub(super) fn consent_of(provider: &str, status: &str) -> serde_json::Value {
    let mut consent = session(status);
    consent["provider"] = provider.into();
    match status {
        "pending" => consent["authorizationUrl"] = consent_url(provider).into(),
        "completed" => consent["resultCredential"]["provider"] = provider.into(),
        _ => {}
    }
    consent
}

// The answers to a consent of `provider` that the member approves.
fn approved(provider: &str) -> [Vec<u8>; 2] {
    [
        json_http_response("201 Created", consent_of(provider, "pending")),
        polled(consent_of(provider, "completed")),
    ]
}

/// One active OAuth grant for each named provider.
pub(super) fn holding(oauth: &[&str]) -> Vec<u8> {
    let grants: Vec<_> = oauth
        .iter()
        .map(|provider| oauth_grant(OAUTH_GRANT_ID, provider, "active"))
        .collect();
    page(&grants, None)
}

/// Runs `useful account credential connect` with the fake opener and programs on `PATH` and a
/// terminal as its standard input.
fn run_every(
    server: &ScriptedServer,
    credential: &Path,
    opener: &Opener,
    programs: &[&FakeProgram],
    args: &[&str],
) -> Output {
    run_in(server, credential, opener, programs, None, args)
}

/// [`run_every`] in `checkout`, when there is one, with its fake `git` on `PATH` besides.
fn run_in(
    server: &ScriptedServer,
    credential: &Path,
    opener: &Opener,
    programs: &[&FakeProgram],
    checkout: Option<Checkout<'_>>,
    args: &[&str],
) -> Output {
    run_command_in(
        server,
        credential,
        opener,
        programs,
        checkout,
        GRANT_CREATE,
        args,
    )
}

/// [`run_in`] for the command whose leading words are `command`, such as [`WORKFLOW_DOCTOR`].
fn run_command_in(
    server: &ScriptedServer,
    credential: &Path,
    opener: &Opener,
    programs: &[&FakeProgram],
    checkout: Option<Checkout<'_>>,
    command: &[&str],
    args: &[&str],
) -> Output {
    let home = AmbientHome::new();
    let fakes = Fakes {
        opener,
        programs,
        environment: &[],
        checkout,
    };
    let arguments = [command, args].concat();
    run_programs(
        server,
        credential,
        &home,
        fakes,
        Place::Desktop,
        &arguments,
        Input::Typed(b""),
    )
}

fn start_body(request: &str) -> serde_json::Value {
    request_body(request)["provider"].clone()
}

// The provider and outcome of each entry of the summary that ends the JSON output.
fn summary(events: &[serde_json::Value]) -> (String, Vec<(String, String)>) {
    let last = events.last().unwrap();
    assert_eq!(last["event"], "summary", "{events:?}");
    let providers = last["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["provider"].as_str().unwrap().to_owned(),
                entry["outcome"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    (last["outcome"].as_str().unwrap().to_owned(), providers)
}

fn outcomes(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|(provider, outcome)| ((*provider).to_owned(), (*outcome).to_owned()))
        .collect()
}

#[test]
fn create_without_a_provider_all_or_workflow_exits_2_naming_the_three() {
    let (server, _directory, credential) = prepared(vec![]);
    let opener = Opener::new(0);
    for args in [&[][..], &["--json"]] {
        let output = run_every(&server, &credential, &opener, &[], args);

        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        let text = stderr(&output);
        for named in ["PROVIDER", "--all", "--workflow"] {
            assert!(text.contains(named), "{args:?}: {named}: {text}");
        }
    }
    assert!(opener.opened(0).is_empty());
    assert!(server.finish().is_empty());
}

#[test]
fn create_all_signs_in_to_each_provider_the_member_lacks_in_order() {
    let args: &[&str] = &["--all", "--runner", RUNNER_ID];
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github"]),
                sign_in_page(&[sign_in_record("claude_code")]),
                serving_every(),
            ],
            approved("gitlab.com").to_vec(),
            approved("linear").to_vec(),
            completed_codex_device_sign_in().to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_every(&server, &credential, &opener, &[], args);

    assert_eq!(
        output.status.code(),
        Some(0),
        "{args:?}: {}",
        stderr(&output)
    );
    assert_eq!(
        opener.opened(3),
        [
            format!("1 {}", sign_in::DEVICE_ADDRESS),
            format!("1 {}", consent_url("gitlab.com")),
            format!("1 {}", consent_url("linear"))
        ],
        "{args:?}"
    );
    let text = stdout(&output);
    for fact in ["gitlab.com: created", "linear: created", "codex: created"] {
        assert!(text.contains(fact), "{args:?}: {fact}: {text}");
    }
    assert!(!text.contains("github:"), "{args:?}: {text}");
    let requests = server.finish();
    assert_member_requests(&requests);
    let poll = poll_line();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_EVERY_KIND,
            LIST_SIGN_INS,
            READ_SERVED,
            START_CONSENT,
            poll.as_str(),
            START_CONSENT,
            poll.as_str(),
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN,
        ],
        "{args:?}"
    );
    assert_eq!(start_body(&requests[3]), "gitlab.com");
    assert_eq!(start_body(&requests[5]), "linear");
    assert_eq!(request_body(&requests[7])["provider"], "codex");
}

#[test]
fn a_sign_in_that_fails_is_reported_and_the_ones_after_it_still_run() {
    let mut denied = consent_of("linear", "failed");
    denied["reasonCode"] = "consent_denied".into();
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github"]),
                sign_in_page(&[sign_in_record("claude_code")]),
                serving_every(),
            ],
            approved("gitlab.com").to_vec(),
            vec![
                json_http_response("201 Created", consent_of("linear", "pending")),
                polled(denied),
            ],
            completed_codex_device_sign_in().to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_every(
        &server,
        &credential,
        &opener,
        &[],
        &["--all", "--runner", RUNNER_ID, "--json"],
    );

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    // Each provider's own events, newline-delimited, then the summary.
    let events = events(&output);
    let names: Vec<_> = events
        .iter()
        .map(|event| event["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "consent_required",
            "consent_result",
            "consent_required",
            "consent_result",
            "runner_sign_in",
            "runner_sign_in",
            "summary"
        ]
    );
    assert_eq!(events[1]["credential"]["provider"], "gitlab.com");
    assert_eq!(events[3]["outcome"], "failed");
    assert_eq!(events[3]["reason"], "consent_denied");
    assert_eq!(events[5]["signIn"]["provider"], "codex");
    assert_eq!(
        summary(&events),
        (
            "failed".to_owned(),
            outcomes(&[
                ("gitlab.com", "created"),
                ("linear", "failed"),
                ("codex", "created")
            ])
        )
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests)[7..],
        [START_SIGN_IN, READ_SIGN_IN_SESSION, READ_SIGN_IN]
    );
}

#[test]
fn a_provider_the_deployment_does_not_serve_is_reported_and_passed_over_without_a_sign_in() {
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github"]),
                predating_served(),
                problem("503 Service Unavailable", 503, "provider-unavailable"),
            ],
            approved("linear").to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_every(&server, &credential, &opener, &[], &["--all", "--json"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(events[0]["event"], "consent_result");
    assert_eq!(events[0]["outcome"], "provider_unavailable");
    assert_eq!(
        summary(&events),
        (
            "completed".to_owned(),
            outcomes(&[
                ("gitlab.com", "provider_unavailable"),
                ("linear", "created"),
                ("claude_code", "runner_required"),
                ("codex", "runner_required")
            ])
        )
    );
    assert_eq!(opener.opened(1), [format!("1 {}", consent_url("linear"))]);
    let requests = server.finish();
    let poll = poll_line();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_EVERY_KIND,
            READ_SERVED,
            START_CONSENT,
            START_CONSENT,
            poll.as_str()
        ]
    );
    assert_eq!(start_body(&requests[2]), "gitlab.com");
    assert_eq!(start_body(&requests[3]), "linear");
}

const LIST_SECRETS: &str = "GET /api/v1/me/secrets?limit=200 HTTP/1.1";
pub(super) const READ_SERVED: &str = "GET /api/v1/me/credential-providers HTTP/1.1";

/// The deployment's answer naming the providers it serves, each with its kind.
fn serving(providers: &[&str]) -> Vec<u8> {
    serving_titled(providers, &[])
}

/// The deployment's answer naming `providers` in order, each with its kind, and each provider
/// `titles` names with that display name.
fn serving_titled(providers: &[&str], titles: &[(&str, &str)]) -> Vec<u8> {
    let items: Vec<_> = providers
        .iter()
        .map(|provider| {
            let kind = if matches!(*provider, "claude_code" | "codex") {
                "native"
            } else {
                "oauth"
            };
            let mut item = serde_json::json!({"provider": provider, "kind": kind});
            if let Some((_, title)) = titles.iter().find(|(named, _)| named == provider) {
                item["displayName"] = (*title).into();
            }
            item
        })
        .collect();
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

/// The answer of a deployment that serves every provider.
fn serving_every() -> Vec<u8> {
    serving(&["github", "gitlab.com", "linear", "claude_code", "codex"])
}

/// The answer of a deployment that predates the read of the providers it serves.
pub(super) fn predating_served() -> Vec<u8> {
    problem("404 Not Found", 404, "not-found")
}

#[test]
fn a_runner_sign_in_that_fails_does_not_stop_the_sign_in_after_it() {
    let mut failed = sign_in_session("claude_code", "failed", "claudeai", false);
    failed["failureReason"] = json!("sign_in_incomplete");
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github", "gitlab.com", "linear"]),
                sign_in_page(&[]),
                serving_every(),
                sign_in_mutation(
                    "201 Created",
                    sign_in_session("claude_code", "starting", "claudeai", false),
                ),
                polled(failed),
            ],
            completed_codex_device_sign_in().to_vec(),
        ]
        .concat(),
    );
    let output = run_every(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        &["--all", "--runner", RUNNER_ID, "--json"],
    );

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        summary(&events(&output)).1,
        outcomes(&[("claude_code", "failed"), ("codex", "created")])
    );
    assert_eq!(
        request_lines(&server.finish())[3..],
        [
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN,
        ]
    );
}

#[test]
fn a_signal_during_a_runner_sign_in_stops_the_selection_with_its_status() {
    use rustix::process::{Pid, Signal, kill_process};
    use rustix::termios::{LocalModes, tcgetattr};

    for (signal, status, outcome) in [
        (Signal::INT, 130, "interrupted"),
        (Signal::TERM, 143, "terminated"),
    ] {
        let mut awaiting = sign_in_session("claude_code", "awaiting_code", "claudeai", false);
        awaiting["authorizationUrl"] = json!(sign_in::AUTHORIZATION_URL);
        awaiting["runnerPublicKey"] = json!(encoded(&[9; 32]));
        let (server, _directory, credential) = prepared(vec![
            holding(&["github", "gitlab.com", "linear"]),
            sign_in_page(&[]),
            serving_every(),
            sign_in_mutation("201 Created", awaiting),
            sign_in_mutation(
                "200 OK",
                sign_in_session("claude_code", "cancelled", "claudeai", false),
            ),
        ]);
        let pty = open_test_pty(None).unwrap();
        let opener = Opener::new(0);
        let mut child = create_command(
            &server,
            &credential,
            &opener,
            Place::Headless,
            &["--all", "--runner", RUNNER_ID, "--json"],
        )
        .stdin(Stdio::from(pty.slave))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_buffered()
        .unwrap();
        let echoes = || {
            tcgetattr(&pty.master)
                .unwrap()
                .local_modes
                .contains(LocalModes::ECHO)
        };
        poll_until("the code prompt disabling echo", echoes, |echo| !*echo);
        kill_process(
            Pid::from_raw(child.id().try_into().unwrap()).unwrap(),
            signal,
        )
        .unwrap();
        poll_until(
            "the stopped selection exiting",
            || child.try_wait().unwrap(),
            Option::is_some,
        );
        let output = child.wait_with_output().unwrap();

        assert_eq!(
            output.status.code(),
            Some(status),
            "{outcome}: {}",
            stderr(&output)
        );
        assert_eq!(
            summary(&events(&output)),
            (outcome.to_owned(), outcomes(&[("claude_code", outcome)])),
        );
        // Codex, the agent after it, is never started.
        assert_eq!(
            request_lines(&server.finish())[3..],
            [START_SIGN_IN, CANCEL_SIGN_IN],
            "{outcome}"
        );
    }
}

#[test]
fn the_served_provider_list_does_not_limit_runner_sign_ins() {
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github", "linear"]),
                sign_in_page(&[sign_in_record("claude_code")]),
                serving(&["github", "gitlab.com", "linear", "claude_code"]),
            ],
            approved("gitlab.com").to_vec(),
            completed_codex_device_sign_in().to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_every(
        &server,
        &credential,
        &opener,
        &[],
        &["--all", "--runner", RUNNER_ID, "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(
        summary(&events).1,
        outcomes(&[("gitlab.com", "created"), ("codex", "created")])
    );
    assert_eq!(
        request_lines(&server.finish()),
        [
            LIST_EVERY_KIND,
            LIST_SIGN_INS,
            READ_SERVED,
            START_CONSENT,
            poll_line().as_str(),
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN,
        ]
    );
}

#[test]
fn a_runner_sign_in_does_not_require_the_served_providers_endpoint() {
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github", "gitlab.com", "linear"]),
                sign_in_page(&[sign_in_record("claude_code")]),
                predating_served(),
            ],
            completed_codex_device_sign_in().to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_every(
        &server,
        &credential,
        &opener,
        &[],
        &["--all", "--runner", RUNNER_ID, "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(
        summary(&events),
        ("completed".to_owned(), outcomes(&[("codex", "created")]))
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_EVERY_KIND,
            LIST_SIGN_INS,
            READ_SERVED,
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN
        ]
    );
}

/// The answer of a deployment that serves `example`, titled `Example Cloud`, between `github`
/// and `gitlab.com`: a command names the providers in its own order, not the deployment's.
fn serving_example_early() -> Vec<u8> {
    serving_titled(
        &[
            "github",
            "example",
            "gitlab.com",
            "linear",
            "claude_code",
            "codex",
        ],
        &[("example", "Example Cloud")],
    )
}

#[test]
fn create_without_a_provider_consents_to_each_other_oauth_provider_served_after_the_built_in_ones()
{
    for (held, served, consents) in [
        (
            &["github"][..],
            serving_example_early(),
            &["gitlab.com", "linear", "example"][..],
        ),
        (
            &["github", "example"],
            serving_example_early(),
            &["gitlab.com", "linear"],
        ),
        (&["github"], predating_served(), &["gitlab.com", "linear"]),
    ] {
        let mut responses = vec![holding(held), served];
        for provider in consents {
            responses.extend(approved(provider));
        }
        let (server, _directory, credential) = prepared(responses);
        let opener = Opener::new(0);
        let output = run_every(&server, &credential, &opener, &[], &["--all", "--json"]);

        assert_eq!(
            output.status.code(),
            Some(0),
            "{held:?}: {}",
            stderr(&output)
        );
        let mut created: Vec<_> = consents
            .iter()
            .map(|provider| (*provider, "created"))
            .collect();
        created.extend([
            ("claude_code", "runner_required"),
            ("codex", "runner_required"),
        ]);
        assert_eq!(
            summary(&events(&output)),
            ("completed".to_owned(), outcomes(&created)),
            "{held:?}"
        );
        let requests = server.finish();
        assert_member_requests(&requests);
        let poll = poll_line();
        let mut expected = vec![LIST_EVERY_KIND, READ_SERVED];
        for _ in consents {
            expected.extend([START_CONSENT, poll.as_str()]);
        }
        assert_eq!(request_lines(&requests), expected, "{held:?}");
        let started: Vec<_> = requests
            .iter()
            .filter(|request| request.starts_with("POST "))
            .map(|request| start_body(request))
            .collect();
        assert_eq!(started, consents, "{held:?}");
    }

    // The consent of a served provider is titled by its served display name.
    let mut responses = vec![
        holding(&["github", "gitlab.com", "linear"]),
        serving_example_early(),
    ];
    responses.extend(approved("example"));
    let (server, _directory, credential) = prepared(responses);
    let opener = Opener::new(0);
    let output = run_every(&server, &credential, &opener, &[], &["--all"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let approval = approval_line(&stdout(&output), &consent_url("example"));
    assert!(approval.contains("Example Cloud"), "{approval}");
    assert_eq!(server.finish().len(), 4);
}

/// The report that ends the human output of `useful account credential connect` without a provider, whose
/// first outcome line names `first`: its verdict line, then the lines after it.
fn summary_report<'a>(text: &'a str, first: &str) -> Vec<&'a str> {
    let lines: Vec<_> = text.lines().collect();
    let entry = lines
        .iter()
        .rposition(|line| line.starts_with(&format!("{first}: ")))
        .unwrap_or_else(|| panic!("no outcome of {first}: {text}"));
    lines[entry - 1..].to_vec()
}

/// The lines of a summary report after its data fields: its remedies.
fn remedies<'a>(report: &[&'a str]) -> Vec<&'a str> {
    let fields = report
        .iter()
        .position(|line| line.starts_with("deployment: "))
        .unwrap();
    report[fields + 1..].to_vec()
}

#[test]
fn a_summary_with_a_provider_passed_over_is_no_success_verdict_and_names_it() {
    let (server, _directory, credential) = prepared(
        [
            vec![
                holding(&["github"]),
                predating_served(),
                problem("503 Service Unavailable", 503, "provider-unavailable"),
            ],
            approved("linear").to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let output = run_every(&server, &credential, &opener, &[], &["--all"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let report = summary_report(&text, "gitlab.com");
    assert!(!report[0].starts_with('✓'), "{text}");
    assert!(
        report.contains(&"gitlab.com: provider_unavailable") && report.contains(&"linear: created"),
        "{text}"
    );
    assert!(
        remedies(&report)
            .iter()
            .any(|line| line.contains("gitlab.com")),
        "{text}"
    );
    let poll = poll_line();
    assert_eq!(
        request_lines(&server.finish()),
        [
            LIST_EVERY_KIND,
            READ_SERVED,
            START_CONSENT,
            START_CONSENT,
            poll.as_str()
        ]
    );
}

#[test]
fn a_summary_of_consents_only_started_is_no_success_verdict_and_names_where_to_see_them() {
    let (server, _directory, credential) = prepared(vec![
        holding(&["github", "gitlab.com"]),
        predating_served(),
        json_http_response("201 Created", consent_of("linear", "pending")),
    ]);
    let opener = Opener::new(0);
    let output = run_every(&server, &credential, &opener, &[], &["--all", "--no-wait"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let report = summary_report(&text, "linear");
    assert!(!report[0].starts_with('✓'), "{text}");
    assert!(report.contains(&"linear: started"), "{text}");
    assert!(
        remedies(&report)
            .iter()
            .any(|line| line.trim() == "useful account credential list"),
        "{text}"
    );
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_EVERY_KIND, READ_SERVED, START_CONSENT]
    );
}

#[test]
fn a_member_with_grants_for_every_provider_still_needs_a_runner_for_coding_agents() {
    for json in [false, true] {
        let (server, _directory, credential) = prepared(vec![
            holding(&["github", "gitlab.com", "linear"]),
            predating_served(),
        ]);
        let opener = Opener::new(0);
        let args: &[&str] = if json {
            &["--all", "--json"]
        } else {
            &["--all"]
        };
        let output = run_every(&server, &credential, &opener, &[], args);

        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        if json {
            let events = events(&output);
            assert_eq!(events.len(), 1);
            assert_eq!(
                summary(&events),
                (
                    "failed".to_owned(),
                    outcomes(&[
                        ("claude_code", "runner_required"),
                        ("codex", "runner_required")
                    ])
                )
            );
        } else {
            let shown = stdout(&output);
            assert!(shown.contains("claude_code: runner_required"), "{shown}");
            assert!(
                shown.contains("useful account credential connect claude_code --runner RUNNER"),
                "{shown}"
            );
        }
        assert!(opener.opened(0).is_empty());
        assert_eq!(
            request_lines(&server.finish()),
            [LIST_EVERY_KIND, READ_SERVED]
        );
    }
}

#[test]
fn an_option_that_needs_a_provider_or_all_with_one_exits_2_before_any_request() {
    let cases: [&[&str]; 4] = [
        &["--all", "--from-file", "token"],
        &["--workflow", "workflow.yaml", "--from-file", "token"],
        &["--all", "linear"],
        &["codex", "--all"],
    ];
    for args in cases {
        let (server, _directory, credential) = prepared(vec![]);
        let opener = Opener::new(0);
        let output = run_every(&server, &credential, &opener, &[], args);

        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(server.finish().is_empty(), "{args:?}");
    }
}

#[test]
fn a_coding_agent_refuses_the_options_that_wait_for_a_consent_which_still_apply_without_one() {
    let cases: [&[&str]; 4] = [
        &["codex", "--runner", RUNNER_ID, "--no-wait"],
        &["codex", "--runner", RUNNER_ID, "--timeout", "30s"],
        &["claude_code", "--no-wait"],
        &["claude_code", "--timeout", "30s"],
    ];
    for args in cases {
        let (server, _directory, credential) = prepared(vec![]);
        let opener = Opener::new(0);
        let output = run_every(&server, &credential, &opener, &[], args);

        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        if args[0] == "claude_code" {
            let shown = stderr(&output);
            assert!(
                shown.contains("useful account credential connect claude_code --runner RUNNER"),
                "{shown}"
            );
        }
        assert!(server.finish().is_empty(), "{args:?}");
    }

    // Without a provider, both still apply to the consents.
    let opener = Opener::new(0);
    let (server, _directory, credential) = prepared(vec![
        holding(&["github", "gitlab.com"]),
        predating_served(),
        json_http_response("201 Created", consent_of("linear", "pending")),
    ]);
    let output = run_every(
        &server,
        &credential,
        &opener,
        &[],
        &["--all", "--no-wait", "--json"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        summary(&events(&output)).1,
        outcomes(&[
            ("linear", "started"),
            ("claude_code", "runner_required"),
            ("codex", "runner_required")
        ])
    );
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_EVERY_KIND, READ_SERVED, START_CONSENT]
    );

    let (server, _directory, credential) = prepared(
        [
            vec![holding(&["github", "gitlab.com"]), predating_served()],
            approved("linear").to_vec(),
        ]
        .concat(),
    );
    let output = run_every(
        &server,
        &credential,
        &opener,
        &[],
        &["--all", "--timeout", "30s", "--json"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        summary(&events(&output)).1,
        outcomes(&[
            ("linear", "created"),
            ("claude_code", "runner_required"),
            ("codex", "runner_required")
        ])
    );
}

// A root workflow that runs `child.yaml` and forwards a Linear credential and a credential of no
// known kind.
const ROOT_WORKFLOW: &str = r#"schemaVersion: 1
environmentPassthrough: [LINEAR_API_KEY, BUILDKITE_API_TOKEN]
steps:
  stage:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
"#;

// The child workflow: a Claude Code agent step and a command step.
const CHILD_WORKFLOW: &str = r#"schemaVersion: 1
agentProfiles:
  writing:
    harness:
      kind: claude_code
      config:
        model: claude-opus-4-1
        effort: xhigh
steps:
  draft:
    kind: agent
    agent:
      profile: writing
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
  check:
    kind: cmd
    dependsOn: [draft]
    command:
      argv: ["./check"]
"#;

// A workflow that requires `glab`, which calls for the kind `gitlab`.
const GITLAB_WORKFLOW: &str = r#"schemaVersion: 1
requires:
  tools: [glab]
steps:
  build:
    kind: cmd
    command:
      argv: ["./build"]
"#;

/// A directory of workflow files, which is a Git repository, as the fake `git` finds one, when
/// it holds a `.git` marker.
struct Tree {
    _temporary: tempfile::TempDir,
    root: std::path::PathBuf,
}

impl Tree {
    fn new(files: &[(&str, &str)], repository: bool) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("source");
        fs::create_dir_all(root.join("prompts")).unwrap();
        for &(path, contents) in files {
            fs::write(root.join(path), contents).unwrap();
        }
        if repository {
            fs::create_dir(root.join(".git")).unwrap();
        }
        Self {
            _temporary: temporary,
            root,
        }
    }

    /// `root.yaml` running `child.yaml`: Linear, Claude Code, and as unknown a forwarded variable
    /// of no known kind and a command step.
    fn linear_and_claude_code(repository: bool) -> Self {
        Self::new(
            &[
                ("root.yaml", ROOT_WORKFLOW),
                ("child.yaml", CHILD_WORKFLOW),
                ("prompts/system.md", "System prompt."),
                ("prompts/message.md", "Message."),
            ],
            repository,
        )
    }

    fn gitlab() -> Self {
        Self::new(&[("gitlab.yaml", GITLAB_WORKFLOW)], true)
    }

    fn path(&self, file: &str) -> String {
        self.root.join(file).to_str().unwrap().to_owned()
    }
}

/// A fake `git` that records each invocation's arguments beside itself, answers
/// `rev-parse --show-toplevel` with the nearest directory at or above the physical working
/// directory that holds a `.git` marker, and fails anything else, so no `origin` remote is found.
/// The search stops before the suite's temporary root to exclude host markers such as `/tmp/.git`.
pub(super) struct Git(pub(super) tempfile::TempDir);

impl Git {
    pub(super) fn new() -> Self {
        Self::with_ceiling(&std::env::temp_dir().canonicalize().unwrap())
    }

    fn with_ceiling(ceiling: &Path) -> Self {
        let git = fake_git(
            r#"printf '%s\n' "$*" >> "${0%/*}/invoked"
if [ "$1 $2" = 'rev-parse --show-toplevel' ]; then
    # The suffix preserves trailing newlines in paths through command substitution.
    ceiling=$(cd -P "${0%/*}/ceiling" && pwd -P && printf '.')
    ceiling=${ceiling%??}
    directory=$(pwd -P && printf '.')
    directory=${directory%??}
    while [ -n "$directory" ] && [ "$directory" != "$ceiling" ]; do
        if [ -e "$directory/.git" ]; then
            printf '%s\n' "$directory"
            exit 0
        fi
        directory=${directory%/*}
    done
    echo 'fatal: not a git repository' >&2
    exit 128
fi
exit 1"#,
        );
        std::os::unix::fs::symlink(ceiling, git.path().join("ceiling")).unwrap();
        Self(git)
    }

    fn in_tree<'a>(&'a self, tree: &'a Tree) -> Option<Checkout<'a>> {
        Some(Checkout {
            directory: &tree.root,
            git: self.0.path(),
        })
    }

    pub(super) fn invocations(&self) -> Vec<String> {
        fs::read_to_string(self.0.path().join("invoked"))
            .map(|record| record.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }
}

#[test]
fn the_fake_git_finds_no_repository_at_or_above_its_ceiling() {
    let outer = tempfile::tempdir().unwrap();
    let below = outer.path().join("below");
    let source = below.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::create_dir(outer.path().join(".git")).unwrap();
    let git = Git::with_ceiling(&below.canonicalize().unwrap());
    let rev_parse = || {
        Command::new(git.0.path().join("git"))
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(&source)
            .output()
            .unwrap()
    };

    let outside = rev_parse();
    assert_eq!(outside.status.code(), Some(128), "{outside:?}");
    assert!(outside.stdout.is_empty(), "{outside:?}");

    fs::create_dir(source.join(".git")).unwrap();
    let inside = rev_parse();
    assert_eq!(inside.status.code(), Some(0), "{inside:?}");
    assert_eq!(
        inside.stdout.strip_suffix(b"\n"),
        Some(
            source
                .canonicalize()
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
        )
    );
}

// The entry of the tree's plan for each provider in `entries`: its name, and its origins as the
// doctor's JSON carries them.
fn planned(event: &serde_json::Value, entries: &str) -> Vec<(String, serde_json::Value)> {
    event[entries]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["provider"].as_str().unwrap().to_owned(),
                entry["origins"].clone(),
            )
        })
        .collect()
}

fn providers_of(event: &serde_json::Value, entries: &str) -> Vec<String> {
    planned(event, entries)
        .into_iter()
        .map(|(provider, _)| provider)
        .collect()
}

fn github_workflow_tree() -> Tree {
    Tree::new(
        &[(
            "root.yaml",
            &GITLAB_WORKFLOW.replace("tools: [glab]", "tools: [gh]"),
        )],
        true,
    )
}

#[test]
fn create_workflow_connects_github_in_the_organization_when_only_deployment_github_is_held() {
    let tree = github_workflow_tree();
    let mut failed = consent_of("github", "failed");
    failed["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    let (server, _directory, credential) = prepared(vec![
        holding(&["github"]),
        serving_github_rows(),
        memberships(&[(GLOBEX_ORGANIZATION_ID, "globex")]),
        start_organization_consent("github", GLOBEX_ORGANIZATION_ID),
        polled(failed),
    ]);
    let output = run_in(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        Git::new().in_tree(&tree),
        &["--workflow", "root.yaml"],
    );

    let report = stdout(&output);
    assert!(
        report.lines().any(|line| line == "sign in: github"),
        "{report}"
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_EVERY_KIND,
            READ_SERVED,
            LIST_MEMBERSHIPS,
            START_CONSENT,
            &poll_line()
        ]
    );
    assert_eq!(
        request_body(&requests[3]),
        serde_json::json!({"provider": "github", "organization": GLOBEX_ORGANIZATION_ID})
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        report.contains(&format!(
            "useful account credential connect github --org {GLOBEX_ORGANIZATION_ID}"
        )),
        "{report}"
    );
}

#[test]
fn create_workflow_keeps_github_already_held_in_the_organization() {
    let tree = github_workflow_tree();
    let mut globex = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    globex["organizationId"] = GLOBEX_ORGANIZATION_ID.into();
    let (server, _directory, credential) = prepared(vec![
        page(&[globex], None),
        serving_github_rows(),
        memberships(&[(GLOBEX_ORGANIZATION_ID, "globex")]),
    ]);
    let output = run_in(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        Git::new().in_tree(&tree),
        &["--workflow", "root.yaml", "--json"],
    );

    let events = events(&output);
    assert_eq!(providers_of(&events[0], "held"), ["github"]);
    assert_eq!(summary(&events), ("nothing_to_create".to_owned(), vec![]));
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_EVERY_KIND, READ_SERVED, LIST_MEMBERSHIPS]
    );
}

const CLAUDE_CODE_ORIGINS: &str = r#"[{"declaration": "agent_profile", "workflow": "child.yaml", "node": {"kind": "step", "id": "draft"}, "name": "writing"}]"#;
const LINEAR_ORIGINS: &str =
    r#"[{"declaration": "forwarded_variable", "workflow": "root.yaml", "name": "LINEAR_API_KEY"}]"#;

fn origins(text: &str) -> serde_json::Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn create_workflow_signs_in_to_only_the_providers_its_tree_calls_for() {
    let tree = Tree::linear_and_claude_code(true);
    let git = Git::new();
    let (server, _directory, credential) =
        prepared([vec![nothing_held()], approved("linear").to_vec()].concat());
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[&claude],
        git.in_tree(&tree),
        &["--workflow", "root.yaml"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(opener.opened(1), [format!("1 {}", consent_url("linear"))]);
    assert_eq!(claude.recorded("arguments"), None);
    let text = stdout(&output);
    for fact in [
        "root.yaml",
        "child.yaml",
        "LINEAR_API_KEY",
        "BUILDKITE_API_TOKEN",
        "linear: created",
        "claude_code: runner_required",
        "useful account credential connect claude_code --runner RUNNER",
    ] {
        assert!(text.contains(fact), "{fact}: {text}");
    }
    for absent in ["github:", "gitlab.com:", "codex:"] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
    // Deriving the workflow requirements uses the checkout, without resolving a credential organization.
    assert_eq!(
        git.invocations(),
        ["rev-parse --show-toplevel", "remote get-url origin"]
    );
    let requests = server.finish();
    assert_member_requests(&requests);
    let poll = poll_line();
    assert_eq!(
        request_lines(&requests),
        [LIST_EVERY_KIND, START_CONSENT, poll.as_str()]
    );
    assert_eq!(start_body(&requests[1]), "linear");
}

fn workflow_with_integrations(integrations: &str) -> Tree {
    Tree::new(
        &[(
            "root.yaml",
            &GITLAB_WORKFLOW.replace("tools: [glab]", &format!("integrations: {integrations}")),
        )],
        true,
    )
}

#[test]
fn create_workflow_declared_provider_starts_consent_at_the_served_row() {
    let tree = workflow_with_integrations("{jira: {}}");
    let git = Git::new();
    for organization in [None, Some(ORGANIZATION_ID)] {
        let mut responses = vec![nothing_held()];
        let mut expected = vec![LIST_EVERY_KIND, READ_SERVED];
        let mut body = json!({"provider": "jira"});
        if let Some(organization) = organization {
            responses.extend([
                serving_organization_providers(&[
                    ("jira", GLOBEX_ORGANIZATION_ID),
                    ("jira", organization),
                ]),
                memberships(&[(organization, "acme")]),
                start_organization_consent("jira", organization),
            ]);
            expected.push(LIST_MEMBERSHIPS);
            body["organization"] = organization.into();
        } else {
            responses.extend([
                json_http_response(
                    "200 OK",
                    json!({"items": [
                        {"provider": "jira", "kind": "oauth", "organizationId": ORGANIZATION_ID},
                        {"provider": "jira", "kind": "oauth"}
                    ]}),
                ),
                json_http_response("201 Created", consent_of("jira", "pending")),
            ]);
        }
        expected.push(START_CONSENT);

        let (server, _directory, credential) = prepared(responses);
        let output = run_in(
            &server,
            &credential,
            &Opener::new(0),
            &[],
            git.in_tree(&tree),
            &["--workflow", "root.yaml", "--no-wait", "--json"],
        );

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let events = events(&output);
        assert_eq!(providers_of(&events[0], "selected"), ["jira"]);
        assert!(events[0].get("unserved").is_none(), "{events:?}");
        assert_eq!(summary(&events).1, outcomes(&[("jira", "started")]));
        let requests = server.finish();
        assert_eq!(request_lines(&requests), expected);
        assert_eq!(request_body(requests.last().unwrap()), body);
    }
}

#[test]
fn create_workflow_declared_provider_passes_over_held_reconnecting_and_unserved_rows() {
    let tree = workflow_with_integrations("{jira: {}}");
    let git = Git::new();
    for (grants, providers, state, status) in [
        (holding(&["jira"]), serving(&["jira"]), "held", 0),
        (
            page(
                &[oauth_grant(OAUTH_GRANT_ID, "jira", "needs_attention")],
                None,
            ),
            serving(&["jira"]),
            "reconnect",
            1,
        ),
        (nothing_held(), serving(&["linear"]), "unserved", 0),
    ] {
        let requests = [LIST_EVERY_KIND, READ_SERVED];
        let (server, _directory, credential) =
            prepared(vec![grants.clone(), providers.clone(), grants, providers]);
        let opener = Opener::new(0);
        let json = run_in(
            &server,
            &credential,
            &opener,
            &[],
            git.in_tree(&tree),
            &["--workflow", "root.yaml", "--json"],
        );

        assert_eq!(json.status.code(), Some(status), "{}", stderr(&json));
        let events = events(&json);
        let plan = &events[0];
        assert_eq!(providers_of(plan, state), ["jira"]);
        assert!(providers_of(plan, "selected").is_empty(), "{plan}");
        if state == "unserved" {
            assert_eq!(summary(&events), ("nothing_to_create".to_owned(), vec![]));
        }

        let human = run_in(
            &server,
            &credential,
            &opener,
            &[],
            git.in_tree(&tree),
            &["--workflow", "root.yaml"],
        );
        assert_eq!(human.status.code(), Some(status), "{}", stderr(&human));
        let report = stdout(&human);
        match state {
            "reconnect" => assert!(report.contains(&reconnect_line(OAUTH_GRANT_ID)), "{report}"),
            "unserved" => assert!(report.contains("not served: jira"), "{report}"),
            _ => {}
        }
        assert_eq!(
            request_lines(&server.finish()),
            [requests, requests].concat()
        );
    }
}

#[test]
fn create_workflow_declared_provider_reports_a_success_alongside_an_unserved_provider() {
    let tree = workflow_with_integrations("{jira: {}, example: {}}");
    let mut responses = vec![nothing_held(), serving(&["jira"])];
    responses.extend(approved("jira"));
    let (server, _directory, credential) = prepared(responses);
    let output = run_in(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        Git::new().in_tree(&tree),
        &["--workflow", "root.yaml"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let report = stdout(&output);
    assert!(
        report.lines().any(|line| line == "jira: created"),
        "{report}"
    );
    assert!(
        report.lines().any(|line| line == "not served: example"),
        "{report}"
    );
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [LIST_EVERY_KIND, READ_SERVED, START_CONSENT, &poll_line()]
    );
    assert_eq!(start_body(&requests[2]), "jira");
}

#[test]
fn a_held_provider_is_passed_over_and_json_carries_the_plan_before_the_sign_ins() {
    let tree = Tree::linear_and_claude_code(true);
    let git = Git::new();
    let (server, _directory, credential) = prepared(vec![holding(&["linear"])]);
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[&claude],
        git.in_tree(&tree),
        &["--workflow", "root.yaml", "--json"],
    );

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let events = events(&output);
    let plan = &events[0];
    assert_eq!(plan["event"], "workflow_requirements", "{events:?}");
    assert_eq!(
        plan["workflows"],
        serde_json::json!(["child.yaml", "root.yaml"])
    );
    assert_eq!(
        planned(plan, "runnerRequired"),
        [("claude_code".to_owned(), origins(CLAUDE_CODE_ORIGINS))]
    );
    assert_eq!(
        planned(plan, "held"),
        [("linear".to_owned(), origins(LINEAR_ORIGINS))]
    );
    // What the declarations cannot show is listed, never guessed at.
    assert_eq!(
        plan["unknown"],
        serde_json::json!([
            {"declaration": "command", "workflow": "child.yaml", "node": {"kind": "step", "id": "check"}},
            {"declaration": "agent", "workflow": "child.yaml", "node": {"kind": "step", "id": "draft"}},
            {"declaration": "forwarded_variable", "workflow": "root.yaml", "name": "BUILDKITE_API_TOKEN"},
            {"declaration": "repository", "name": "origin"}
        ])
    );
    assert_eq!(
        summary(&events),
        (
            "failed".to_owned(),
            outcomes(&[("claude_code", "runner_required")])
        )
    );
    assert!(opener.opened(0).is_empty());
    assert_eq!(claude.recorded("arguments"), None);
    assert_eq!(request_lines(&server.finish()), [LIST_EVERY_KIND]);
}

fn needing_reconnect() -> Vec<u8> {
    page(
        &[oauth_grant(OAUTH_GRANT_ID, "linear", "needs_attention")],
        None,
    )
}

#[test]
fn create_workflow_passes_over_each_grant_that_needs_reconnecting_naming_its_reconnect() {
    let tree = Tree::linear_and_claude_code(true);
    let git = Git::new();
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let (server, _directory, credential) = prepared(vec![needing_reconnect(), needing_reconnect()]);
    let json = run_in(
        &server,
        &credential,
        &opener,
        &[&claude],
        git.in_tree(&tree),
        &["--workflow", "root.yaml", "--json"],
    );
    let human = run_in(
        &server,
        &credential,
        &opener,
        &[&claude],
        git.in_tree(&tree),
        &["--workflow", "root.yaml"],
    );

    // Linear needs reconnecting and Claude Code needs a runner, so no sign-in starts.
    assert_eq!(json.status.code(), Some(1), "{}", stderr(&json));
    let events = events(&json);
    let plan = &events[0];
    assert_eq!(plan["event"], "workflow_requirements", "{events:?}");
    assert!(providers_of(plan, "selected").is_empty(), "{plan}");
    assert!(providers_of(plan, "held").is_empty(), "{plan}");
    assert_eq!(
        planned(plan, "reconnect"),
        [("linear".to_owned(), origins(LINEAR_ORIGINS))]
    );
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        summary(&events),
        (
            "failed".to_owned(),
            outcomes(&[
                ("linear", "needs_attention"),
                ("claude_code", "runner_required")
            ])
        )
    );
    // The report names the command that signs in to each grant again.
    assert_eq!(human.status.code(), Some(1), "{}", stderr(&human));
    let report = stdout(&human);
    assert!(report.contains(&reconnect_line(OAUTH_GRANT_ID)), "{report}");
    assert!(report.contains("claude_code: runner_required"), "{report}");
    assert_eq!(claude.recorded("arguments"), None);
    assert!(opener.opened(0).is_empty());
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_EVERY_KIND, LIST_EVERY_KIND]
    );
}

#[test]
fn create_workflow_on_a_terminal_asks_nothing_and_passes_over_a_grant_that_needs_reconnecting() {
    let tree = Tree::linear_and_claude_code(true);
    let git = Git::new();
    for json in [true, false] {
        let (server, _directory, credential) = prepared(vec![page(
            &[oauth_grant(OAUTH_GRANT_ID, "linear", "needs_attention")],
            None,
        )]);
        let opener = Opener::new(0);
        let mut args = vec!["--workflow", "root.yaml"];
        if json {
            args.push("--json");
        }
        let mut command = create_command(&server, &credential, &opener, Place::Remote, &args);
        command
            .env(
                "PATH",
                std::env::join_paths([opener.directory.path(), git.0.path()]).unwrap(),
            )
            .current_dir(&tree.root);
        let (transcript, output) = on_terminal(command, &[]);

        assert_eq!(output.status.code(), Some(1), "{json}: {transcript}");
        assert!(!transcript.contains("[y/N]"), "{transcript}");
        assert!(!transcript.contains("── linear ──"), "{transcript}");
        if json {
            let events = events(&output);
            let plan = &events[0];
            assert_eq!(plan["event"], "workflow_requirements", "{events:?}");
            assert_eq!(providers_of(plan, "reconnect"), ["linear"]);
            assert_eq!(providers_of(plan, "runnerRequired"), ["claude_code"]);
            assert_eq!(
                summary(&events),
                (
                    "failed".to_owned(),
                    outcomes(&[
                        ("linear", "needs_attention"),
                        ("claude_code", "runner_required")
                    ])
                )
            );
        } else {
            let report = stdout(&output);
            assert!(report.contains("linear: needs_attention"), "{report}");
            assert!(report.contains(&reconnect_line(OAUTH_GRANT_ID)), "{report}");
        }
        assert!(opener.opened(0).is_empty());
        assert_eq!(request_lines(&server.finish()), [LIST_EVERY_KIND], "{json}");
    }
}

#[test]
fn create_workflow_holds_a_provider_with_a_healthy_grant_beside_one_that_needs_reconnecting() {
    let tree = Tree::linear_and_claude_code(true);
    let git = Git::new();
    // Linear has one working grant and one whose consent lapsed. Claude Code still needs a runner.
    let (server, _directory, credential) = prepared(vec![page(
        &[
            oauth_grant(OAUTH_GRANT_ID, "linear", "active"),
            oauth_grant(LINEAR_GRANT_ID, "linear", "needs_attention"),
        ],
        None,
    )]);
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[&claude],
        git.in_tree(&tree),
        &["--workflow", "root.yaml", "--json"],
    );

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    let events = events(&output);
    let plan = &events[0];
    assert_eq!(providers_of(plan, "runnerRequired"), ["claude_code"]);
    assert_eq!(providers_of(plan, "held"), ["linear"]);
    assert_eq!(
        summary(&events),
        (
            "failed".to_owned(),
            outcomes(&[("claude_code", "runner_required")])
        )
    );
    assert_eq!(claude.recorded("arguments"), None);
    assert!(opener.opened(0).is_empty());
    assert_eq!(request_lines(&server.finish()), [LIST_EVERY_KIND]);
}

#[test]
fn create_workflow_passes_over_codex_without_a_runner() {
    let tree = Tree::new(
        &[
            ("workflow.yaml", CODEX_CHILD_WORKFLOW),
            ("prompts/system.md", "System prompt."),
            ("prompts/message.md", "Message."),
        ],
        true,
    );
    let (server, _directory, credential) = prepared(vec![nothing_held()]);
    let git = Git::new();
    let output = run_in(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        git.in_tree(&tree),
        &["--workflow", "workflow.yaml", "--json"],
    );

    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    let events = events(&output);
    assert_eq!(providers_of(&events[0], "runnerRequired"), ["codex"]);
    assert_eq!(
        summary(&events).1,
        outcomes(&[("codex", "runner_required")])
    );
    assert_eq!(request_lines(&server.finish()), [LIST_EVERY_KIND]);
}

#[test]
fn create_workflow_runner_refuses_a_name_no_runner_or_several_have_before_the_plan() {
    let tree = Tree::linear_and_claude_code(true);
    let git = Git::new();
    let globex = || registrations(&[registration(GLOBEX_BUILD_1, "online", "enabled")]);
    let organizations = || {
        memberships(&[
            (ORGANIZATION_ID, "acme"),
            (GLOBEX_ORGANIZATION_ID, "globex"),
        ])
    };
    let (server, _directory, credential) = prepared(vec![
        organizations(),
        acme_runners_with_build_1(),
        globex(),
        organizations(),
        acme_runners_with_build_1(),
        globex(),
    ]);
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let run = |runner: &str| {
        run_in(
            &server,
            &credential,
            &opener,
            &[&claude],
            git.in_tree(&tree),
            &["--workflow", "root.yaml", "--runner", runner, "--json"],
        )
    };
    let several = run("build-1");
    let none = run("build-9");

    // Each refusal is the one event the stream holds, the summary, and no grant is read.
    assert_eq!(several.status.code(), Some(2), "{}", stderr(&several));
    let refusal = events(&several);
    assert_eq!(refusal.len(), 1, "{refusal:?}");
    assert_eq!(summary(&refusal), ("runner_required".to_owned(), vec![]));
    let mut named = offered(&refusal[0]);
    named.sort_by(|(left, _), (right, _)| left.cmp(right));
    assert_eq!(
        named,
        [
            (RUNNER_ID.to_owned(), "build-1".into()),
            (GLOBEX_RUNNER_ID.to_owned(), "build-1".into()),
        ]
    );
    assert_eq!(none.status.code(), Some(1), "{}", stderr(&none));
    let refusal = events(&none);
    assert_eq!(refusal.len(), 1, "{refusal:?}");
    assert_eq!(summary(&refusal), ("runner_not_found".to_owned(), vec![]));
    assert_eq!(claude.recorded("arguments"), None);
    assert!(opener.opened(0).is_empty());
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            LIST_MEMBERSHIPS,
            LIST_ACME_RUNNERS,
            LIST_GLOBEX_RUNNERS,
            LIST_MEMBERSHIPS,
            LIST_ACME_RUNNERS,
            LIST_GLOBEX_RUNNERS,
        ]
    );
}

const LIST_MEMBER_TOKENS: &str = "GET /api/v1/me/token-credentials?limit=200 HTTP/1.1";
const LIST_ACME_TOKENS: &str =
    "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1";
const RUNNER_SUPPLY_READS: [&str; 3] = [
    LIST_MEMBER_TOKENS,
    LIST_ACME_TOKENS,
    "GET /api/v1/organizations/acme/host-credentials?limit=200 HTTP/1.1",
];

#[test]
fn connect_workflow_runner_passes_over_a_coding_agent_an_api_key_serves() {
    let tree_of = |workflow: &str| {
        Tree::new(
            &[
                ("workflow.yaml", workflow),
                ("prompts/system.md", "System prompt."),
                ("prompts/message.md", "Message."),
            ],
            true,
        )
    };
    let declaring = tree_of(&format!(
        "{CHILD_WORKFLOW}requires:\n  integrations:\n    claude_code: {{}}\n"
    ));
    // A runner asks for a key only where the workflow declares the coding agent, so the same
    // steps without the declaration read no key and need a runner sign-in.
    let inferring = tree_of(CHILD_WORKFLOW);
    let git = Git::new();
    for (tree, reads_supply, plan_state) in [
        (&declaring, true, "served"),
        (&inferring, false, "selected"),
    ] {
        let key = serde_json::json!({
            "id": "itk_01k0z6r1w8f4jy2m7q9v3x5abc",
            "provider": "anthropic",
            "owner": "organization",
            "state": "active",
            "custody": "stored",
            "audience": "all_runs",
            "organizationId": ORGANIZATION_ID,
            "version": 1,
            "connectedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
            "connectedAt": "2026-11-18T09:00:00Z",
            "createdAt": "2026-11-18T09:00:00Z"
        });
        let mut responses = vec![nothing_held(), sign_in_page(&[])];
        let mut expected = vec![LIST_EVERY_KIND, LIST_SIGN_INS];
        if reads_supply {
            responses.extend([
                only_acme(),
                page(&[], None),
                page(&[key], None),
                page(&[], None),
            ]);
            expected.push(LIST_MEMBERSHIPS);
            expected.extend(RUNNER_SUPPLY_READS);
        }
        if plan_state == "selected" {
            responses.extend(completed_sign_in(
                "claude_code",
                "claudeai",
                false,
                sign_in_record("claude_code"),
            ));
            expected.extend([
                START_SIGN_IN,
                SIGN_IN_CODE,
                READ_SIGN_IN_SESSION,
                READ_SIGN_IN,
            ]);
        }
        let (server, _directory, credential) = prepared(responses);
        let opener = Opener::new(0);
        let output = run_programs(
            &server,
            &credential,
            &AmbientHome::new(),
            Fakes {
                opener: &opener,
                programs: &[],
                environment: &[],
                checkout: git.in_tree(tree),
            },
            Place::Headless,
            &[
                GRANT_CREATE,
                &[
                    "--workflow",
                    "workflow.yaml",
                    "--runner",
                    RUNNER_ID,
                    "--json",
                ],
            ]
            .concat(),
            Input::Piped(sign_in::CODE.as_bytes()),
        );

        let events = events(&output);
        assert_eq!(output.status.code(), Some(0), "{events:?}");
        let plan = &events[0];
        assert_eq!(plan["event"], "workflow_requirements", "{events:?}");
        assert_eq!(providers_of(plan, plan_state), ["claude_code"], "{plan}");
        let requests = server.finish();
        assert_member_requests(&requests);
        assert_eq!(request_lines(&requests), expected);
    }
}

#[test]
fn create_refuses_runner_with_oauth_and_source_root_without_a_workflow() {
    let (server, _directory, credential) = prepared(vec![]);
    let opener = Opener::new(0);
    for (args, option) in [
        (&["github", "--runner", RUNNER_ID][..], "--runner"),
        // `--source-root` bounds the `--workflow` files alone.
        (&["github", "--source-root", "."], "--workflow"),
        (&["--all", "--source-root", "."], "--workflow"),
    ] {
        let output = run_every(&server, &credential, &opener, &[], args);

        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr(&output).contains(option), "{args:?}");
    }
    assert!(opener.opened(0).is_empty());
    assert!(server.finish().is_empty());
}

#[test]
fn create_all_selects_nothing_for_a_grant_that_needs_reconnecting() {
    let (server, _directory, credential) = prepared(vec![
        page(
            &[
                oauth_grant(OAUTH_GRANT_ID, "github", "active"),
                oauth_grant(OAUTH_GRANT_ID, "gitlab.com", "active"),
                oauth_grant(LINEAR_GRANT_ID, "linear", "needs_attention"),
            ],
            None,
        ),
        predating_served(),
    ]);
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let output = run_every(
        &server,
        &credential,
        &opener,
        &[&claude],
        &["--all", "--json"],
    );

    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        summary(&events(&output)),
        (
            "failed".to_owned(),
            outcomes(&[
                ("claude_code", "runner_required"),
                ("codex", "runner_required")
            ])
        )
    );
    assert_eq!(claude.recorded("arguments"), None);
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_EVERY_KIND, READ_SERVED]
    );
}

// SC-PROVCRED-4's workflow: GitHub through the `gh` it requires, Linear through a forwarded
// variable, Claude Code through `child.yaml`'s agent step, and a forwarded variable of no
// known kind.
const CONNECTING_WORKFLOW: &str = r#"schemaVersion: 1
requires:
  tools: [gh]
environmentPassthrough: [LINEAR_API_KEY, BUILDKITE_API_TOKEN]
steps:
  stage:
    kind: workflow
    workflow: child.yaml
    on:
      succeeded: exit.succeeded
      failed: exit.failed
"#;

#[test]
fn create_workflow_signs_in_to_codex_when_only_claude_code_is_held() {
    let workflow = format!("{CODEX_CHILD_WORKFLOW}requires:\n  tools: [gh]\n");
    let tree = Tree::new(
        &[
            ("workflow.yaml", &workflow),
            ("prompts/system.md", "System prompt."),
            ("prompts/message.md", "Message."),
        ],
        true,
    );
    let (server, _directory, credential) = prepared(
        [
            vec![
                only_acme(),
                acme_runners_with_build_1(),
                holding(&["github"]),
                sign_in_page(&[sign_in_record("claude_code")]),
                serving(&["github", "claude_code"]),
            ],
            completed_codex_device_sign_in().to_vec(),
        ]
        .concat(),
    );
    let git = Git::new();
    let output = run_in(
        &server,
        &credential,
        &Opener::new(0),
        &[],
        git.in_tree(&tree),
        &[
            "--workflow",
            "workflow.yaml",
            "--runner",
            "build-1",
            "--json",
        ],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    let events = events(&output);
    assert_eq!(providers_of(&events[0], "selected"), ["codex"]);
    assert_eq!(providers_of(&events[0], "held"), ["github"]);
    assert!(providers_of(&events[0], "reconnect").is_empty());
    assert_eq!(events[1]["outcome"], "awaiting_approval");
    assert_eq!(events[1]["userCode"], sign_in::DEVICE_CODE);
    assert_eq!(summary(&events).1, outcomes(&[("codex", "created")]));
    let requests = server.finish();
    assert_eq!(
        request_lines(&requests),
        [
            LIST_MEMBERSHIPS,
            LIST_ACME_RUNNERS,
            LIST_EVERY_KIND,
            LIST_SIGN_INS,
            READ_SERVED,
            START_SIGN_IN,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN,
        ],
    );
    assert_eq!(
        request_body(&requests[5]),
        json!({"runnerId": RUNNER_ID, "provider": "codex", "method": "device_code"}),
    );
}

#[test]
fn create_workflow_with_a_runner_passes_over_held_sign_ins_and_names_repairs() {
    for (agent, workflow) in [
        ("claude_code", CHILD_WORKFLOW),
        ("codex", CODEX_CHILD_WORKFLOW),
    ] {
        let tree = Tree::new(
            &[
                ("workflow.yaml", workflow),
                ("prompts/system.md", "System prompt."),
                ("prompts/message.md", "Message."),
            ],
            true,
        );
        let git = Git::new();
        let opener = Opener::new(0);
        for (state, reason, status, plan_state) in [
            ("active", None, 0, "held"),
            ("needs_attention", Some("expired"), 1, "reconnect"),
        ] {
            let mut sign_in = sign_in_record(agent);
            sign_in["state"] = json!(state);
            if let Some(reason) = reason {
                sign_in["reason"] = json!(reason);
            }
            let reads = || {
                [
                    only_acme(),
                    acme_runners_with_build_1(),
                    nothing_held(),
                    sign_in_page(&[sign_in.clone()]),
                ]
            };
            let (server, _directory, credential) = prepared([reads(), reads()].concat());
            let args = ["--workflow", "workflow.yaml", "--runner", "build-1"];
            let json = run_in(
                &server,
                &credential,
                &opener,
                &[],
                git.in_tree(&tree),
                &[&args[..], &["--json"]].concat(),
            );
            let human = run_in(
                &server,
                &credential,
                &opener,
                &[],
                git.in_tree(&tree),
                &args,
            );

            assert_eq!(
                json.status.code(),
                Some(status),
                "{}{}",
                stdout(&json),
                stderr(&json)
            );
            assert_eq!(
                human.status.code(),
                Some(status),
                "{}{}",
                stdout(&human),
                stderr(&human)
            );
            assert_eq!(providers_of(&events(&json)[0], plan_state), [agent]);
            if reason.is_some() {
                assert!(stdout(&human).contains(&format!("needs reconnecting: {agent}")));
                assert!(stdout(&human).contains(&reconnect_line(sign_in::SIGN_IN_ID)));
            }
            assert_eq!(
                request_lines(&server.finish()),
                [
                    LIST_MEMBERSHIPS,
                    LIST_ACME_RUNNERS,
                    LIST_EVERY_KIND,
                    LIST_SIGN_INS
                ]
                .repeat(2),
            );
        }
    }
}

#[test]
fn create_all_with_a_runner_signs_in_to_claude_code() {
    let mut elsewhere = sign_in_record("claude_code");
    elsewhere["runnerId"] = json!(NEW_RUNNER_ID);
    elsewhere["runnerName"] = json!("build-2");
    let mut responses = vec![
        only_acme(),
        acme_runners_with_build_1(),
        page(
            &[
                oauth_grant(OAUTH_GRANT_ID, "github", "active"),
                oauth_grant(OAUTH_GRANT_ID, "gitlab.com", "active"),
                oauth_grant(LINEAR_GRANT_ID, "linear", "active"),
            ],
            None,
        ),
        sign_in_page(&[elsewhere, sign_in_record("codex")]),
        predating_served(),
    ];
    responses.extend(completed_sign_in(
        "claude_code",
        "console",
        true,
        sign_in_record("claude_code"),
    ));
    let (server, _directory, credential) = prepared(responses);
    let opener = Opener::new(0);
    let output = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[],
            environment: &[],
            checkout: None,
        },
        Place::Headless,
        &[
            GRANT_CREATE,
            &[
                "--all",
                "--runner",
                "build-1",
                "--console",
                "--sso",
                "--json",
            ],
        ]
        .concat(),
        Input::Piped(sign_in::CODE.as_bytes()),
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    assert_eq!(
        summary(&events(&output)),
        (
            "completed".to_owned(),
            outcomes(&[("claude_code", "created")])
        ),
    );
    let requests = server.finish();
    assert_member_requests(&requests);
    assert_eq!(
        request_lines(&requests),
        [
            LIST_MEMBERSHIPS,
            LIST_ACME_RUNNERS,
            LIST_EVERY_KIND,
            LIST_SIGN_INS,
            READ_SERVED,
            START_SIGN_IN,
            SIGN_IN_CODE,
            READ_SIGN_IN_SESSION,
            READ_SIGN_IN,
        ],
    );
    assert_eq!(
        request_body(&requests[5]),
        json!({"runnerId": RUNNER_ID, "provider": "claude_code", "method": "console", "sso": true}),
    );
}

// SC-PROVCRED-4
#[test]
fn connecting_what_a_workflow_needs_leaves_ready_credentials_and_a_sign_in() {
    let tree = Tree::new(
        &[
            ("workflow.yaml", CONNECTING_WORKFLOW),
            ("child.yaml", CHILD_WORKFLOW),
            ("prompts/system.md", "System prompt."),
            ("prompts/message.md", "Message."),
        ],
        true,
    );
    let git = Git::new();
    // Ada holds GitHub. The selection obtains Linear consent and signs in to Claude Code.
    let github = oauth_grant_unauthorized(OAUTH_GRANT_ID);
    let linear = oauth_grant(LINEAR_GRANT_ID, "linear", "active");

    let mut consented = consent_of("linear", "completed");
    consented["resultCredential"]["id"] = LINEAR_GRANT_ID.into();
    let held = [github.clone(), linear];
    let mut responses = vec![
        // useful account credential connect --workflow workflow.yaml --runner build-1
        only_acme(),
        acme_runners_with_build_1(),
        page(&[github], None),
        sign_in_page(&[]),
        serving_every(),
        json_http_response("201 Created", consent_of("linear", "pending")),
        polled(consented),
    ];
    responses.extend(completed_sign_in(
        "claude_code",
        "claudeai",
        false,
        sign_in_record("claude_code"),
    ));
    responses.extend([
        // useful account credential list
        page(&held, None),
        predating_served(),
        nothing_held(),
        sign_in_page(&[sign_in_record("claude_code")]),
        identities(ada()),
    ]);
    let (server, _directory, credential) = prepared(responses);
    let opener = Opener::new(0);
    let claude = FakeProgram::claude();
    let created = run_programs(
        &server,
        &credential,
        &AmbientHome::new(),
        Fakes {
            opener: &opener,
            programs: &[&claude],
            environment: &[],
            checkout: git.in_tree(&tree),
        },
        Place::Desktop,
        &[
            GRANT_CREATE,
            &[
                "--workflow",
                "workflow.yaml",
                "--runner",
                "build-1",
                "--json",
            ],
        ]
        .concat(),
        Input::Piped(sign_in::CODE.as_bytes()),
    );

    // GitHub is held, Linear consent completes and the sign-in runs on build-1.
    assert_eq!(created.status.code(), Some(0), "{}", stderr(&created));
    let selection_events = events(&created);
    let plan = &selection_events[0];
    assert_eq!(
        plan["event"], "workflow_requirements",
        "{selection_events:?}"
    );
    assert_eq!(providers_of(plan, "held"), ["github"]);
    assert_eq!(providers_of(plan, "selected"), ["linear", "claude_code"]);
    assert!(
        plan["unknown"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!({
                "declaration": "forwarded_variable",
                "workflow": "workflow.yaml",
                "name": "BUILDKITE_API_TOKEN"
            })),
        "{plan}"
    );
    assert_eq!(
        summary(&selection_events),
        (
            "completed".to_owned(),
            outcomes(&[("linear", "created"), ("claude_code", "created")])
        )
    );
    assert_eq!(
        opener.opened(2),
        [
            format!("1 {}", sign_in::AUTHORIZATION_URL),
            format!("1 {}", consent_url("linear"))
        ]
    );
    let signed_in = selection_events
        .iter()
        .find(|event| event["outcome"] == "signed_in")
        .unwrap();
    assert_eq!(signed_in["signIn"]["id"], sign_in::SIGN_IN_ID);
    assert_eq!(claude.recorded("arguments"), None);

    // Both OAuth credentials read ready immediately.
    let grant_ids = [OAUTH_GRANT_ID, LINEAR_GRANT_ID];
    let listed = run_grant(&server, &credential, &["list", "--json"]);
    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    let document = json_output(&listed);
    assert_eq!(document["runnerSignIns"][0]["id"], sign_in::SIGN_IN_ID);
    assert_eq!(document["runnerSignIns"][0]["runnerName"], "build-1");
    let grants = document["providerCredentials"].as_array().unwrap();
    assert_eq!(
        grants.iter().map(|grant| &grant["id"]).collect::<Vec<_>>(),
        grant_ids
    );
    for grant in grants {
        assert_oauth_ready(grant);
    }

    let requests = server.finish();
    assert_member_requests(&requests);
    let poll = poll_line();
    let list = [
        LIST_FIRST_PAGE,
        READ_SERVED,
        LIST_SECRETS,
        LIST_SIGN_INS,
        READ_IDENTITIES,
    ];
    let expected: Vec<&str> = [
        LIST_MEMBERSHIPS,
        LIST_ACME_RUNNERS,
        LIST_EVERY_KIND,
        LIST_SIGN_INS,
        READ_SERVED,
        START_CONSENT,
        poll.as_str(),
        START_SIGN_IN,
        SIGN_IN_CODE,
        READ_SIGN_IN_SESSION,
        READ_SIGN_IN,
    ]
    .into_iter()
    .chain(list)
    .collect();
    assert_eq!(request_lines(&requests), expected);
    assert_eq!(start_body(&requests[5]), "linear");
}

// The child of SC-CREDREADY-3's workflow calls for the Codex sign-in.
const CODEX_CHILD_WORKFLOW: &str = r#"schemaVersion: 1
agentProfiles:
  writing:
    harness:
      kind: codex
      config:
        model: gpt-5.4
        effort: xhigh
steps:
  draft:
    kind: agent
    agent:
      profile: writing
      systemPrompt: prompts/system.md
      message:
        text:
          - file: prompts/message.md
"#;

fn assert_oauth_ready(grant: &serde_json::Value) {
    assert_eq!(grant["runnerState"], "ready", "{grant}");
    assert_eq!(grant["nextAction"], "none", "{grant}");
    assert!(grant.get("authorizations").is_none(), "{grant}");
}

/// The state, code and what meets it of the requirement of `kind` in a doctor's `report`.
fn judged(report: &serde_json::Value, kind: &str) -> (String, String, Option<String>) {
    let requirement = requirement(report, kind);
    let text = |field: &str| requirement[field].as_str().map(str::to_owned);
    (text("state").unwrap(), text("code").unwrap(), text("metBy"))
}

fn met_by(by: &str, code: &str) -> (String, String, Option<String>) {
    ("met".to_owned(), code.to_owned(), Some(by.to_owned()))
}

fn failing(state: &str, code: &str) -> (String, String, Option<String>) {
    (state.to_owned(), code.to_owned(), None)
}

// The request lines of the doctor's reads in `acme`: the organization's GitHub installations
// and Linear connections before the member's grants.
const LIST_ACME_INSTALLATIONS: &str =
    "GET /api/v1/organizations/acme/github/installations HTTP/1.1";
const LIST_ACME_LINEAR: &str =
    "GET /api/v1/organizations/acme/integrations/linear?limit=100 HTTP/1.1";

// SC-CREDREADY-3
#[test]
fn connecting_what_a_tree_lacks_from_the_doctor_reports_the_grants_it_made_on_the_runner() {
    let tree = Tree::new(
        &[
            ("workflow.yaml", CONNECTING_WORKFLOW),
            ("child.yaml", CODEX_CHILD_WORKFLOW),
            ("prompts/system.md", "System prompt."),
            ("prompts/message.md", "Message."),
        ],
        true,
    );
    let git = Git::new();
    // Ada holds a GitHub grant and a Codex sign-in on the runner that was refused at its last
    // use. Acme has no GitHub installation or Linear connection.
    let github = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    let before = page(std::slice::from_ref(&github), None);
    let linear = oauth_grant(LINEAR_GRANT_ID, "linear", "active");

    let mut consented = consent_of("linear", "completed");
    consented["resultCredential"]["id"] = LINEAR_GRANT_ID.into();
    let connected = page(&[github, linear], None);
    let mut renewed = sign_in_record("codex");
    renewed["generation"] = json!(2);
    let mut refused = sign_in_record("codex");
    refused["state"] = json!("needs_attention");
    refused["reason"] = json!("refused");
    refused["report"] = json!({
        "state": "signed_in", "lastUse": "refused", "reportedAt": "2026-12-04T01:01:00Z"
    });
    let doctor_reads = |grants: Vec<u8>, sign_in: &serde_json::Value| {
        vec![
            connection_page(&[], None),
            connection_page(&[], None),
            organization(),
            grants,
            sign_in_page(std::slice::from_ref(sign_in)),
            predating_served(),
        ]
    };
    let [awaiting, completed, _] = completed_codex_device_sign_in();
    let (server, _directory, credential) = prepared(
        [
            // useful workflow doctor workflow.yaml --org acme --runner RUNNER
            doctor_reads(before.clone(), &refused),
            // useful account credential connect --workflow workflow.yaml --runner RUNNER
            vec![
                before,
                sign_in_page(std::slice::from_ref(&refused)),
                serving_every(),
                json_http_response("201 Created", consent_of("linear", "pending")),
                polled(consented),
            ],
            // useful workflow doctor workflow.yaml --org acme --runner RUNNER
            doctor_reads(connected.clone(), &refused),
            // useful account credential reconnect codex --runner build-1
            vec![
                sign_in_page(&[refused]),
                awaiting,
                completed,
                polled(renewed.clone()),
            ],
            // useful workflow doctor workflow.yaml --org acme --runner RUNNER
            doctor_reads(connected, &renewed),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let run = |command: &[&str], args: &[&str], status: i32| {
        let output = run_command_in(
            &server,
            &credential,
            &opener,
            &[],
            git.in_tree(&tree),
            command,
            &[args, &["--json"]].concat(),
        );
        assert_eq!(
            output.status.code(),
            Some(status),
            "{command:?} {args:?}: {}",
            stderr(&output)
        );
        output
    };
    let doctor = |status: i32| {
        json_output(&run(
            WORKFLOW_DOCTOR,
            &["workflow.yaml", "--org", "acme", "--runner", RUNNER_ID],
            status,
        ))
    };

    let report = doctor(1);

    // GitHub is met by the grant the runner can use; Linear is missing, as the organization's
    // connections show it, and the member holds no grant of it; Codex needs reconnecting on the
    // runner.
    assert_eq!(
        judged(&report, "github"),
        met_by("credential", "credential_usable")
    );
    assert_eq!(
        judged(&report, "linear"),
        failing("missing", "not_connected")
    );
    assert_eq!(
        judged(&report, "codex"),
        failing("needs_attention", "credential_needs_attention")
    );
    assert_eq!(
        requirement(&report, "linear")["credential"],
        serde_json::json!({"provider": "linear", "credentials": [], "runnerState": "not_delivered", "nextAction": "connect"})
    );
    let codex_sign_in = held_grant(&report, "codex");
    assert_eq!(codex_sign_in["runnerId"], RUNNER_ID);
    assert_eq!(codex_sign_in["runnerState"], "refused");
    assert_eq!(codex_sign_in["nextAction"], "reconnect");

    let connected = run(
        GRANT_CREATE,
        &["--workflow", "workflow.yaml", "--runner", RUNNER_ID],
        0,
    );

    // The plan names Linear to sign in, Codex as needing reconnecting and GitHub as held; the
    // Linear consent is approved and Codex is passed over, asking nothing.
    let flow = events(&connected);
    let plan = &flow[0];
    assert_eq!(plan["event"], "workflow_requirements", "{flow:?}");
    assert_eq!(providers_of(plan, "selected"), ["linear"]);
    assert_eq!(providers_of(plan, "reconnect"), ["codex"]);
    assert_eq!(providers_of(plan, "held"), ["github"]);
    assert_eq!(opener.opened(1), [format!("1 {}", consent_url("linear"))]);
    assert_eq!(
        summary(&flow),
        (
            "completed".to_owned(),
            outcomes(&[("linear", "created"), ("codex", "needs_attention")])
        )
    );

    // The newly connected Linear credential meets the requirement on this runner.
    let report = doctor(1);
    assert_eq!(
        judged(&report, "linear"),
        met_by("credential", "credential_usable")
    );
    let linear_grant = held_grant(&report, "linear");
    assert_eq!(linear_grant["id"], LINEAR_GRANT_ID);
    assert_oauth_ready(linear_grant);

    let reconnected = run(GRANT_RECONNECT, &["codex", "--runner", "build-1"], 0);
    let result = events(&reconnected).pop().unwrap();
    assert_eq!(result["signIn"]["id"], sign_in::SIGN_IN_ID);
    assert_eq!(result["signIn"]["generation"], 2);

    // Codex is pending on the runner at its next generation, which meets the need.
    let report = doctor(0);
    assert_eq!(
        judged(&report, "codex"),
        met_by("credential", "credential_usable")
    );
    let codex_sign_in = held_grant(&report, "codex");
    assert_eq!(codex_sign_in["id"], sign_in::SIGN_IN_ID);
    assert_eq!(codex_sign_in["generation"], 2);
    assert_eq!(codex_sign_in["runnerId"], RUNNER_ID);
    assert_eq!(codex_sign_in["runnerState"], "pending");
    assert_eq!(codex_sign_in["nextAction"], "wait_for_runner");

    let requests = server.finish();
    assert_member_requests(&requests);
    let poll = poll_line();
    let doctor_lines = [
        LIST_ACME_INSTALLATIONS,
        LIST_ACME_LINEAR,
        READ_ACME,
        LIST_EVERY_KIND,
        LIST_SIGN_INS,
        READ_SERVED,
    ];
    assert_eq!(
        request_lines(&requests),
        [
            &doctor_lines[..],
            &[
                LIST_EVERY_KIND,
                LIST_SIGN_INS,
                READ_SERVED,
                START_CONSENT,
                poll.as_str()
            ],
            &doctor_lines,
            &[
                LIST_SIGN_INS,
                START_SIGN_IN,
                READ_SIGN_IN_SESSION,
                READ_SIGN_IN
            ],
            &doctor_lines,
        ]
        .concat()
    );
    let start = requests
        .iter()
        .find(|request| request.starts_with(START_CONSENT))
        .unwrap();
    assert_eq!(start_body(start), "linear");
}

#[test]
fn a_tree_that_calls_for_gitlab_selects_gitlab_com() {
    let tree = Tree::gitlab();
    let git = Git::new();
    let (server, _directory, credential) =
        prepared([vec![nothing_held()], approved("gitlab.com").to_vec()].concat());
    let opener = Opener::new(0);
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[],
        git.in_tree(&tree),
        &["--workflow", "gitlab.yaml", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(
        planned(&events[0], "selected"),
        [(
            "gitlab.com".to_owned(),
            serde_json::json!([{"declaration": "required_tool", "workflow": "gitlab.yaml", "name": "glab"}])
        )]
    );
    assert_eq!(
        summary(&events),
        (
            "completed".to_owned(),
            outcomes(&[("gitlab.com", "created")])
        )
    );
    let requests = server.finish();
    let poll = poll_line();
    assert_eq!(
        request_lines(&requests),
        [LIST_EVERY_KIND, START_CONSENT, poll.as_str()]
    );
    assert_eq!(start_body(&requests[1]), "gitlab.com");
}

#[test]
fn the_plan_names_acting_as_the_github_app_beside_a_github_sign_in() {
    let tree = Tree::new(
        &[(
            "tools.yaml",
            &GITLAB_WORKFLOW.replace("tools: [glab]", "tools: [gh, glab]"),
        )],
        true,
    );
    let git = Git::new();
    let answers = || {
        [
            vec![nothing_held(), predating_served()],
            approved("github").to_vec(),
        ]
        .concat()
    };
    let (server, _directory, credential) = prepared(
        [
            answers(),
            approved("gitlab.com").to_vec(),
            answers(),
            approved("gitlab.com").to_vec(),
        ]
        .concat(),
    );
    let opener = Opener::new(0);
    let connect =
        |args: &[&str]| run_in(&server, &credential, &opener, &[], git.in_tree(&tree), args);
    let json = connect(&["--workflow", "tools.yaml", "--json"]);
    let human = connect(&["--workflow", "tools.yaml"]);
    server.finish();

    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let plan = &events(&json)[0];
    assert_eq!(providers_of(plan, "selected"), ["github", "gitlab.com"]);
    assert_eq!(
        plan["selected"][0]["alternative"], ACTING_AS_THE_APP,
        "{plan}"
    );
    assert!(plan["selected"][1].get("alternative").is_none(), "{plan}");
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    // A completed consent names no other choice, so only the plan can.
    let text = stdout(&human);
    assert!(text.contains(ACTING_AS_THE_APP), "{text}");
}

#[test]
fn a_tree_directory_is_planned_from_its_root_file() {
    // The tree's root file calls for GitLab; the directory is its own boundary, so no Git is
    // asked for a repository root.
    let tree = Tree::new(&[("workflow.yaml", GITLAB_WORKFLOW)], false);
    let git = Git::new();
    let (server, _directory, credential) =
        prepared([vec![nothing_held()], approved("gitlab.com").to_vec()].concat());
    let opener = Opener::new(0);
    let elsewhere = tempfile::tempdir().unwrap();
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[],
        Some(Checkout {
            directory: elsewhere.path(),
            git: git.0.path(),
        }),
        &["--workflow", tree.root.to_str().unwrap(), "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(
        planned(&events[0], "selected"),
        [(
            "gitlab.com".to_owned(),
            serde_json::json!([{"declaration": "required_tool", "workflow": "workflow.yaml", "name": "glab"}])
        )]
    );
    assert!(
        !git.invocations()
            .iter()
            .any(|invocation| invocation.starts_with("rev-parse")),
        "{:?}",
        git.invocations()
    );
    let requests = server.finish();
    let poll = poll_line();
    assert_eq!(
        request_lines(&requests),
        [LIST_EVERY_KIND, START_CONSENT, poll.as_str()]
    );
}

#[test]
fn a_declared_integration_changes_nothing_the_grant_flow_selects() {
    let tree = Tree::new(
        &[(
            "gitlab.yaml",
            &GITLAB_WORKFLOW.replace(
                "  tools: [glab]\n",
                "  tools: [glab]\n  integrations:\n    linear: {}\n",
            ),
        )],
        true,
    );
    let git = Git::new();
    let (server, _directory, credential) =
        prepared([vec![nothing_held()], approved("gitlab.com").to_vec()].concat());
    let opener = Opener::new(0);
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[],
        git.in_tree(&tree),
        &["--workflow", "gitlab.yaml", "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    assert_eq!(
        planned(&events[0], "selected"),
        [(
            "gitlab.com".to_owned(),
            serde_json::json!([{"declaration": "required_tool", "workflow": "gitlab.yaml", "name": "glab"}])
        )]
    );
    let command = serde_json::json!(
        {"declaration": "command", "workflow": "gitlab.yaml", "node": {"kind": "step", "id": "build"}}
    );
    assert!(
        events[0]["unknown"].as_array().unwrap().contains(&command),
        "{}",
        events[0]
    );
    let requests = server.finish();
    let poll = poll_line();
    assert_eq!(
        request_lines(&requests),
        [LIST_EVERY_KIND, START_CONSENT, poll.as_str()]
    );
    assert_eq!(start_body(&requests[1]), "gitlab.com");
}

#[test]
fn files_in_two_repositories_are_each_derived_under_their_own_root_and_merged() {
    let first = Tree::linear_and_claude_code(true);
    let second = Tree::gitlab();
    let git = Git::new();
    let (server, _directory, credential) =
        prepared([vec![holding(&["linear"])], approved("gitlab.com").to_vec()].concat());
    let opener = Opener::new(0);
    let other = second.path("gitlab.yaml");
    let output = run_in(
        &server,
        &credential,
        &opener,
        &[],
        git.in_tree(&first),
        &["--workflow", "root.yaml", "--workflow", &other, "--json"],
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let events = events(&output);
    let plan = &events[0];
    assert_eq!(
        plan["workflows"],
        serde_json::json!(["child.yaml", "root.yaml", "gitlab.yaml"])
    );
    assert_eq!(providers_of(plan, "selected"), ["gitlab.com"]);
    assert_eq!(providers_of(plan, "held"), ["linear"]);
    assert_eq!(providers_of(plan, "runnerRequired"), ["claude_code"]);
    // The two repositories' unknown `origin` remotes are one entry.
    let repositories = plan["unknown"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["declaration"] == "repository")
        .count();
    assert_eq!(repositories, 1, "{plan}");
    assert_eq!(
        git.invocations(),
        [
            "rev-parse --show-toplevel",
            "rev-parse --show-toplevel",
            "remote get-url origin",
            "remote get-url origin"
        ]
    );
    let poll = poll_line();
    assert_eq!(
        request_lines(&server.finish()),
        [LIST_EVERY_KIND, START_CONSENT, poll.as_str()]
    );
}

#[test]
fn a_named_source_root_is_used_as_given_when_the_workflow_providers_are_held() {
    for json in [false, true] {
        // No `.git` marker: only `--source-root` bounds the files.
        let tree = Tree::new(
            &[(
                "root.yaml",
                "schemaVersion: 1\nenvironmentPassthrough: [LINEAR_API_KEY]\nsteps:\n  check:\n    kind: cmd\n    command:\n      argv: [check]\n",
            )],
            false,
        );
        let git = Git::new();
        let (server, _directory, credential) = prepared(vec![holding(&["linear"])]);
        let opener = Opener::new(0);
        let root = tree.root.to_str().unwrap();
        let mut args = vec!["--workflow", "root.yaml", "--source-root", root];
        if json {
            args.push("--json");
        }
        let output = run_in(
            &server,
            &credential,
            &opener,
            &[],
            git.in_tree(&tree),
            &args,
        );

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        if json {
            let events = events(&output);
            assert_eq!(events.len(), 2, "{events:?}");
            assert_eq!(providers_of(&events[0], "selected"), Vec::<String>::new());
            assert_eq!(providers_of(&events[0], "held"), ["linear"]);
            assert_eq!(summary(&events), ("nothing_to_create".to_owned(), vec![]));
        } else {
            assert!(stdout(&output).contains("root.yaml"));
        }
        assert_eq!(git.invocations(), ["remote get-url origin"]);
        assert!(opener.opened(0).is_empty());
        assert_eq!(request_lines(&server.finish()), [LIST_EVERY_KIND]);
    }
}

#[test]
fn a_file_in_no_repository_or_that_does_not_resolve_or_with_a_provider_starts_nothing() {
    let outside = Tree::linear_and_claude_code(false);
    let inside = Tree::linear_and_claude_code(true);
    let cases: [(&Tree, &[&str], i32); 6] = [
        (&outside, &["--workflow", "root.yaml"], 2),
        (&inside, &["--workflow", "absent.yaml"], 1),
        (&inside, &["--workflow", "absent.yaml", "--json"], 1),
        (&inside, &["--workflow", "root.yaml", "linear"], 2),
        (&inside, &["--workflow", "root.yaml", "--all"], 2),
        (&inside, &["--source-root", "."], 2),
    ];
    for (tree, args, code) in cases {
        let git = Git::new();
        let (server, _directory, credential) = prepared(vec![]);
        let opener = Opener::new(0);
        let claude = FakeProgram::claude();
        let output = run_in(
            &server,
            &credential,
            &opener,
            &[&claude],
            git.in_tree(tree),
            args,
        );

        assert_eq!(
            output.status.code(),
            Some(code),
            "{args:?}: {}",
            stderr(&output)
        );
        if args[1] == "absent.yaml" {
            // The rejection is the one `useful workflow validate` prints.
            let mut validate = vec!["workflow", "validate", "--source-root", "."];
            validate.extend(&args[2..]);
            validate.push("absent.yaml");
            let validated = run_with_env_from(&validate, &[], Some(&tree.root));
            assert_eq!(validated.status.code(), Some(1), "{validated:?}");
            assert_eq!(stdout(&output), stdout(&validated), "{args:?}");
        } else {
            assert!(output.stdout.is_empty(), "{args:?}");
        }
        if std::ptr::eq(tree, &outside) {
            assert!(stderr(&output).contains("--source-root"), "{args:?}");
        }
        assert!(opener.opened(0).is_empty(), "{args:?}");
        assert_eq!(claude.recorded("arguments"), None, "{args:?}");
        assert!(server.finish().is_empty(), "{args:?}");
    }
}

#[test]
fn a_file_whose_directory_is_missing_is_rejected_as_workflow_validate_rejects_it() {
    for json in [false, true] {
        let tree = Tree::linear_and_claude_code(true);
        let git = Git::new();
        let (server, _directory, credential) = prepared(vec![]);
        let opener = Opener::new(0);
        let mut args = vec!["--workflow", "missing-dir/root.yaml"];
        if json {
            args.push("--json");
        }
        let output = run_in(
            &server,
            &credential,
            &opener,
            &[],
            git.in_tree(&tree),
            &args,
        );

        let mut validate = vec!["workflow", "validate", "--source-root", "."];
        validate.extend(&args[2..]);
        validate.push("missing-dir/root.yaml");
        let validated = run_with_env_from(&validate, &[], Some(&tree.root));
        assert_eq!(
            output.status.code(),
            validated.status.code(),
            "{json}: {}",
            stderr(&output)
        );
        assert_eq!(stdout(&output), stdout(&validated), "{json}");
        assert!(opener.opened(0).is_empty(), "{json}");
        assert!(server.finish().is_empty(), "{json}");
    }
}

#[test]
fn git_missing_from_path_or_failing_is_reported_as_that_and_starts_nothing() {
    let tree = Tree::linear_and_claude_code(true);
    let file = tree.path("root.yaml");
    let directory = tree.root.to_str().unwrap();
    // No `git` at all on `PATH`, and a `git` that fails every command in a repository.
    let missing = tempfile::tempdir().unwrap();
    let failing = fake_git("exit 128");
    for (git, code) in [(missing.path(), 1), (failing.path(), 2)] {
        let (server, _directory, credential) = prepared(vec![]);
        let opener = Opener::new(0);
        let checkout = Checkout {
            directory: &tree.root,
            git,
        };
        let output = run_in(
            &server,
            &credential,
            &opener,
            &[],
            Some(checkout),
            &["--workflow", &file],
        );

        let text = stderr(&output);
        assert_eq!(output.status.code(), Some(code), "{text}");
        assert!(output.stdout.is_empty(), "{text}");
        if code == 1 {
            assert!(text.contains("git") && text.contains("PATH"), "{text}");
        } else {
            assert!(text.contains("git rev-parse --show-toplevel"), "{text}");
            assert!(text.contains(directory), "{text}");
        }
        assert!(text.contains("--source-root"), "{text}");
        assert!(opener.opened(0).is_empty());
        assert!(server.finish().is_empty());
    }
}

// The fake coding agent programs and the member's home a sign-in `useful` runs is checked
// against.

pub(super) fn private_file(directory: &Path, name: &str, contents: &[u8]) -> std::path::PathBuf {
    let path = directory.join(name);
    fs::write(&path, contents).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
    path
}

fn encoded(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// A fake coding agent program, alone in `bin` so that it is the only program on PATH, that
// records what it saw under `record`.
struct FakeProgram {
    _directory: tempfile::TempDir,
    bin: std::path::PathBuf,
    record: std::path::PathBuf,
}

impl FakeProgram {
    // A fake `claude` that records its arguments and exits.
    fn claude() -> Self {
        Self::new("claude", "/bin/sh", |record| {
            format!("printf '%s\\n' \"$*\" > {}\nexit 0\n", record("arguments"))
        })
    }

    // Writes `bin/NAME` as a script for `interpreter` whose body `script` makes, given a
    // function that quotes the path of a record. useful runs it with only `bin` on PATH; the
    // script's own `ls`, `cp` and `sleep` come from the test's PATH, since a build sandbox
    // may have nothing under /usr/bin or /bin.
    fn new(
        name: &str,
        interpreter: &str,
        script: impl FnOnce(&dyn Fn(&str) -> String) -> String,
    ) -> Self {
        use super::pi_installation::quote;
        let directory = tempfile::tempdir().unwrap();
        let bin = directory.path().join("bin");
        let record = directory.path().join("record");
        fs::create_dir(&bin).unwrap();
        fs::create_dir(&record).unwrap();
        let tools = std::env::var("PATH").unwrap_or_default();
        let body = script(&|name| quote(record.join(name).to_str().unwrap()));
        let executable = bin.join(name);
        fs::write(
            &executable,
            format!(
                "#!{interpreter}\nPATH={tools}\nexport PATH\n{body}",
                tools = quote(&tools)
            ),
        )
        .unwrap();
        fs::set_permissions(&executable, Permissions::from_mode(0o755)).unwrap();
        Self {
            _directory: directory,
            bin,
            record,
        }
    }

    fn recorded(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.record.join(name)).ok()
    }
}

// A member's home with an ambient Codex login and an ambient Claude Code configuration, which a
// sign-in `useful` runs must neither read nor change.
struct AmbientHome {
    home: tempfile::TempDir,
    // Where the command may create its temporary Codex home or Claude Code configuration.
    temporary: tempfile::TempDir,
}

const AMBIENT_MARKER: &str = "ambient-member-login-marker";

// Each ambient login: its directory under HOME, the variable naming it and its one file.
const AMBIENT_LOGINS: [(&str, &str, &str); 2] = [
    (".codex", "CODEX_HOME", "auth.json"),
    (".claude", "CLAUDE_CONFIG_DIR", ".credentials.json"),
];

fn ambient_login() -> String {
    format!("{{\"marker\": \"{AMBIENT_MARKER}\"}}")
}

impl AmbientHome {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        for (directory, _, file) in AMBIENT_LOGINS {
            let directory = home.path().join(directory);
            fs::create_dir(&directory).unwrap();
            private_file(&directory, file, ambient_login().as_bytes());
        }
        Self {
            home,
            temporary: tempfile::tempdir().unwrap(),
        }
    }

    fn ambient_codex(&self) -> std::path::PathBuf {
        self.home.path().join(".codex")
    }

    fn ambient_claude(&self) -> std::path::PathBuf {
        self.home.path().join(".claude")
    }

    // The member's HOME, CODEX_HOME and CLAUDE_CONFIG_DIR, and the temporary directory the
    // command may use.
    fn variables(&self) -> [(&'static str, std::path::PathBuf); 4] {
        [
            ("HOME", self.home.path().to_owned()),
            ("CODEX_HOME", self.ambient_codex()),
            ("CLAUDE_CONFIG_DIR", self.ambient_claude()),
            ("TMPDIR", self.temporary.path().to_owned()),
        ]
    }

    // The member's home and ambient logins are untouched and the command left nothing in its
    // temporary directory.
    fn assert_untouched_and_clean(&self) {
        assert_eq!(
            fs::read_dir(self.home.path()).unwrap().count(),
            AMBIENT_LOGINS.len(),
            "HOME gained an entry"
        );
        for (directory, variable, file) in AMBIENT_LOGINS {
            let ambient = self.home.path().join(directory);
            assert_eq!(
                fs::read_dir(&ambient).unwrap().count(),
                1,
                "the ambient {variable} gained an entry"
            );
            assert_eq!(
                fs::read_to_string(ambient.join(file)).unwrap(),
                ambient_login()
            );
        }
        assert_eq!(
            fs::read_dir(self.temporary.path()).unwrap().count(),
            0,
            "a temporary sign-in directory was left behind"
        );
    }
}

#[test]
fn grant_classifies_malformed_credential_answers() {
    let mut malformed = oauth_grant(OAUTH_GRANT_ID, "github", "active");
    malformed["generation"] = 0.into();
    let (server, _directory, credential) = prepared(vec![one(&malformed)]);
    let output = run_grant(&server, &credential, &["show", OAUTH_GRANT_ID, "--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json_output(&output)["outcome"], "invalid_response");
    assert_eq!(request_lines(&server.finish()), [READ_OAUTH]);
}

#[test]
fn grant_classifies_a_reused_consent_key() {
    let (server, _directory, credential) = prepared(vec![
        nothing_held(),
        problem("409 Conflict", 409, "idempotency-conflict"),
    ]);
    let opener = Opener::new(0);
    let output = run_create(
        &server,
        &credential,
        &opener,
        Place::Desktop,
        &["linear", "--json"],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let documents = events(&output);
    assert_eq!(documents.len(), 1, "{documents:?}");
    assert_eq!(documents[0]["outcome"], "idempotency_conflict");
    assert!(opener.opened(0).is_empty());
    assert_eq!(request_lines(&server.finish()), [LIST_OAUTH, START_CONSENT]);
}
