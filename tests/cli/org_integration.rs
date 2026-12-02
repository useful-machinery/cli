//! `useful org credential` acting on the organization's token of a token service and on a
//! runner's authorization for one of the organization's connections in one project. The
//! connection cases themselves are in `connection`, `github` and `gitlab`.

use super::*;

use super::grant::{
    ALPHA, BRAVO, CHARLIE, ENDED_RUNNER_ID, LIST_ACME_RUNNERS, LIST_EVERY_KIND, NEW_RUNNER_ID,
    OAUTH_GRANT_ID, ORGANIZATION_ID, Opener, Place, READ_SERVED, RUNNER_ID, SENTINEL, TOKEN,
    assert_stated_by_the_refusal, deleted, json_output, oauth_grant, on_terminal, opener_command,
    organization, page, prepared, private_file, problem, registration, registrations, request_body,
    run_grant, statement, stderr,
};

const KNOWN_TOKEN: &str = "mergify-known-org-token-1c2d";
const TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abc";
const BUILDKITE_TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
const PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abd";
const OTHER_PRINCIPAL_NAME: &str = "Grace Hopper";
const PROJECT_ID: &str = "prj_01k0z6r1w8f4jy2m7q9v3x5abc";
const CONNECTION_AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abd";
const LINEAR_CONNECTION_ID: &str = "lcn_01k0z6r1w8f4jy2m7q9v3x5abc";
const NEW_AUTHORIZATION_ID: &str = "ita_01k0z6r1w8f4jy2m7q9v3x5abf";

const LIST_ACME_TOKENS: &str =
    "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1";
const STORE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/token-credentials HTTP/1.1";
const REVOKE_ACME_TOKEN: &str =
    "DELETE /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const AUTHORIZE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
const DEAUTHORIZE_ACME_TOKEN: &str = "DELETE /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations/ita_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const READ_ACME_DIRECTORY: &str = "GET /api/v1/organizations/acme/memberships?limit=200 HTTP/1.1";
const LIST_MEMBER_TOKENS: &str = "GET /api/v1/me/token-credentials?limit=200 HTTP/1.1";
const AUTHORIZE_MEMBER_TOKEN: &str =
    "POST /api/v1/me/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
const LIST_ACME_INSTALLATIONS: &str =
    "GET /api/v1/organizations/acme/github/installations HTTP/1.1";
const LIST_ACME_GITLAB: &str =
    "GET /api/v1/organizations/acme/integrations/gitlab?limit=100 HTTP/1.1";
const LIST_ACME_LINEAR: &str =
    "GET /api/v1/organizations/acme/integrations/linear?limit=100 HTTP/1.1";
const LIST_ACME_SLACK: &str =
    "GET /api/v1/organizations/acme/integrations/slack?limit=100 HTTP/1.1";
const LIST_ACME_AUTHORIZATIONS: &str =
    "GET /api/v1/organizations/acme/integration-authorizations?limit=200 HTTP/1.1";
const AUTHORIZE_ACME_CONNECTION: &str =
    "POST /api/v1/organizations/acme/integration-authorizations HTTP/1.1";
const LIST_ACME_PROJECT_AUTHORIZATIONS: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&projectId=prj_01k0z6r1w8f4jy2m7q9v3x5abc&provider=github HTTP/1.1";
const LIST_ACME_RUNNER_AUTHORIZATIONS: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&projectId=prj_01k0z6r1w8f4jy2m7q9v3x5abc&runnerId=rnr_01k0z6r1w8f4jy2m7q9v3x5abc&provider=github HTTP/1.1";
const LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&projectId=prj_01k0z6r1w8f4jy2m7q9v3x5abc&runnerId=rnr_01k0z6r1w8f4jy2m7q9v3x5abc&provider=github&integrationId=ghi_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const END_ACME_CONNECTION_AUTHORIZATION: &str = "DELETE /api/v1/organizations/acme/integration-authorizations/cna_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const LIST_RUNNERS_OF_ACME: &str =
    "GET /api/v1/organizations/acme/runner-registrations?limit=200 HTTP/1.1";
const READ_ACME: &str = "GET /api/v1/organizations/acme HTTP/1.1";

/// Runs `useful org credential args --org acme`, whose output carries no token.
fn org(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Output {
    run_with_input(server, credential, args, b"")
}

/// Runs `useful org credential args --org acme` with `input` on standard input, which is no
/// terminal.
fn run_with_input(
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
    assert_no_secret_output(&output, &[SENTINEL, TOKEN, KNOWN_TOKEN]);
    output
}

/// The request lines of the server's requests, once it is finished.
fn sent(server: ScriptedServer) -> Vec<String> {
    server
        .finish()
        .iter()
        .map(|request| request.lines().next().unwrap().to_owned())
        .collect()
}

/// The body of `request`, as JSON.
fn body(request: &str) -> serde_json::Value {
    request_body(request)
}

/// The one JSON document of a command's standard output, on one line.
fn one_document(output: &Output) -> serde_json::Value {
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    assert_eq!(text.trim_end().lines().count(), 1, "{text}");
    serde_json::from_str(&text).unwrap()
}

/// The answer of a deployment that serves GitHub and three token services.
fn serving_tokens() -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [
            {"provider": "github", "kind": "oauth"},
            {"provider": "mergify", "kind": "token", "displayName": "Mergify"},
            {"provider": "buildkite", "kind": "token", "displayName": "Buildkite"},
            {"provider": "anthropic", "kind": "token", "displayName": "Anthropic"}
        ]}),
    )
}

/// Acme's `mergify` token at `version`, authorized for charlie, carrying in a member no model
/// names what no answer may carry.
fn acme_mergify(version: i64) -> serde_json::Value {
    serde_json::json!({
        "id": TOKEN_ID,
        "provider": "mergify",
        "owner": "organization",
        "state": "active",
        "custody": "stored",
        "audience": "all_runs",
        "organizationId": ORGANIZATION_ID,
        "version": version,
        "connectedBy": PRINCIPAL_ID,
        "connectedAt": "2026-11-18T09:00:00Z",
        "createdAt": "2026-11-17T09:00:00Z",
        "authorizations": [{
            "id": "ita_01k0z6r1w8f4jy2m7q9v3x5abc",
            "runnerId": RUNNER_ID,
            "runnerName": "charlie",
            "organizationId": ORGANIZATION_ID,
            "createdAt": "2026-11-18T09:05:00Z"
        }],
        "token": SENTINEL
    })
}

/// Acme's `buildkite` token, which another member connected.
fn acme_buildkite() -> serde_json::Value {
    serde_json::json!({
        "id": BUILDKITE_TOKEN_ID,
        "provider": "buildkite",
        "owner": "organization",
        "state": "active",
        "custody": "stored",
        "audience": "all_runs",
        "organizationId": ORGANIZATION_ID,
        "version": 2,
        "connectedBy": OTHER_PRINCIPAL_ID,
        "connectedAt": "2026-11-16T09:00:00Z",
        "createdAt": "2026-11-15T09:00:00Z",
        "authorizations": [],
        "token": SENTINEL
    })
}

fn refused_anthropic() -> serde_json::Value {
    let mut token = acme_mergify(1);
    token["provider"] = serde_json::json!("anthropic");
    token["state"] = serde_json::json!("needs_attention");
    token["reason"] = serde_json::json!("refused");
    token
}

fn tokens(items: &[serde_json::Value]) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

/// The answer to a store of acme's `mergify` token, which echoes the request's key.
fn stored(status: &str, version: i64) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&acme_mergify(version)).unwrap(),
    )
}

/// Acme's directory: the member who connected its Buildkite token.
fn directory() -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [{
            "id": "mem_01k0z6r1w8f4jy2m7q9v3x5abd",
            "principalId": OTHER_PRINCIPAL_ID,
            "principalType": "human",
            "principalState": "active",
            "displayName": OTHER_PRINCIPAL_NAME,
            "state": "active",
            "role": "member"
        }]}),
    )
}

/// The authorization Cloud makes of a token for `runner_id`, which echoes the request's key.
fn token_authorized(runner_id: &str) -> Vec<u8> {
    http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&serde_json::json!({
            "id": NEW_AUTHORIZATION_ID,
            "runnerId": runner_id,
            "runnerName": "bravo",
            "organizationId": ORGANIZATION_ID,
            "createdAt": "2026-11-18T10:00:00Z"
        }))
        .unwrap(),
    )
}

const HOST_CREDENTIAL_ID: &str = "hcd_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_HOST_CREDENTIAL_ID: &str = "hcd_01k0z6r1w8f4jy2m7q9v3x5abd";
const LIST_ACME_HOST_CREDENTIALS: &str =
    "GET /api/v1/organizations/acme/host-credentials?limit=200 HTTP/1.1";
const DECLARE_ACME_HOST_CREDENTIAL: &str =
    "POST /api/v1/organizations/acme/host-credentials HTTP/1.1";
const END_ACME_HOST_CREDENTIAL: &str =
    "DELETE /api/v1/organizations/acme/host-credentials/hcd_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";

fn host_credential(id: &str, runner_id: &str, runner_name: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id,
        "codingAgent": "claude_code",
        "cloudProvider": "bedrock",
        "runnerId": runner_id,
        "runnerName": runner_name,
        "organizationId": ORGANIZATION_ID,
        "state": "active",
        "owner": "organization",
        "custody": "facilitated",
        "audience": "all_runs",
        "declaredBy": PRINCIPAL_ID,
        "declaredAt": "2026-11-18T09:00:00Z",
        "createdAt": "2026-11-18T09:00:00Z"
    })
}

fn host_credentials(items: &[serde_json::Value]) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

fn build_1_registration() -> Vec<u8> {
    registrations(&[registration(
        (RUNNER_ID, ORGANIZATION_ID, "build-1"),
        "online",
        "enabled",
    )])
}

#[test]
fn declare_states_the_audience_and_prints_the_organizations_host_credential() {
    let record = host_credential(HOST_CREDENTIAL_ID, RUNNER_ID, "build-1");
    let (server, _directory, credential) = prepared(vec![
        build_1_registration(),
        http_response_with_headers(
            "201 Created",
            Some("application/json"),
            &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
            &serde_json::to_vec(&record).unwrap(),
        ),
    ]);
    let output = org(
        &server,
        &credential,
        &["declare", "bedrock", "--runner", "build-1", "--yes"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert_eq!(requests[0].lines().next().unwrap(), LIST_RUNNERS_OF_ACME);
    assert_eq!(
        requests[1].lines().next().unwrap(),
        DECLARE_ACME_HOST_CREDENTIAL
    );
    assert_eq!(requests.len(), 2);
    assert_eq!(
        body(&requests[1]),
        serde_json::json!({"codingAgent": "claude_code", "cloudProvider": "bedrock", "runnerId": RUNNER_ID})
    );
    let statement = stderr(&output);
    for term in ["build-1", "claude_code", "org or any"] {
        assert!(statement.contains(term), "{statement}");
    }
    let text = String::from_utf8(output.stdout).unwrap();
    for term in [
        HOST_CREDENTIAL_ID,
        "build-1",
        "bedrock",
        "facilitated",
        "all_runs",
    ] {
        assert!(text.contains(term), "{text}");
    }
}

#[test]
fn only_an_owner_can_declare_a_host_credential_and_connect_names_declare() {
    let (server, _directory, credential) = prepared(vec![
        build_1_registration(),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
    let refused = org(
        &server,
        &credential,
        &[
            "declare", "bedrock", "--runner", "build-1", "--yes", "--json",
        ],
    );
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    let document = json_output(&refused);
    assert_eq!(document["outcome"], "forbidden", "{document}");
    assert_eq!(
        sent(server),
        [LIST_RUNNERS_OF_ACME, DECLARE_ACME_HOST_CREDENTIAL]
    );

    let (server, _directory, credential) = prepared(Vec::new());
    for provider in ["bedrock", "vertex", "foundry"] {
        let usage = org(&server, &credential, &["connect", provider]);
        assert_eq!(usage.status.code(), Some(2), "{}", stderr(&usage));
        assert!(stderr(&usage).contains(&format!("useful org credential declare {provider}")));
    }
    assert!(sent(server).is_empty());
}

#[test]
fn show_reads_each_runners_declaration_and_disconnect_ends_the_named_runners() {
    let first = host_credential(HOST_CREDENTIAL_ID, RUNNER_ID, "build-1");
    let second = host_credential(OTHER_HOST_CREDENTIAL_ID, NEW_RUNNER_ID, "build-2");
    let mut vertex = host_credential(
        "hcd_01k0z6r1w8f4jy2m7q9v3x5abe",
        "rnr_01k0z6r1w8f4jy2m7q9v3x5abf",
        "build-3",
    );
    vertex["cloudProvider"] = "vertex".into();
    let (server, _directory, credential) = prepared(vec![
        json_http_response(
            "200 OK",
            serde_json::json!({"items": [first, vertex], "nextCursor": "next-page"}),
        ),
        host_credentials(std::slice::from_ref(&second)),
        build_1_registration(),
        host_credentials(&[second, first]),
        deleted(),
    ]);
    let shown = org(&server, &credential, &["show", "bedrock"]);
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let text = String::from_utf8(shown.stdout).unwrap();
    for term in [
        HOST_CREDENTIAL_ID,
        OTHER_HOST_CREDENTIAL_ID,
        "build-1",
        "build-2",
    ] {
        assert!(text.contains(term), "{text}");
    }
    assert!(!text.contains("vertex"), "{text}");

    let ended = org(
        &server,
        &credential,
        &["disconnect", "bedrock", "--runner", "build-1", "--yes"],
    );
    assert_eq!(ended.status.code(), Some(0), "{}", stderr(&ended));
    assert!(
        String::from_utf8(ended.stdout)
            .unwrap()
            .contains(HOST_CREDENTIAL_ID)
    );
    assert_eq!(
        sent(server),
        [
            LIST_ACME_HOST_CREDENTIALS,
            "GET /api/v1/organizations/acme/host-credentials?limit=200&cursor=next-page HTTP/1.1",
            LIST_RUNNERS_OF_ACME,
            LIST_ACME_HOST_CREDENTIALS,
            END_ACME_HOST_CREDENTIAL,
        ]
    );
}

#[test]
fn connect_stores_the_organizations_token_and_reconnect_stores_its_next_version() {
    let directory = tempfile::tempdir().unwrap();
    let file = private_file(directory.path(), "mergify.token", KNOWN_TOKEN.as_bytes());
    let file = file.to_str().unwrap();

    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[]),
        stored("201 Created", 1),
    ]);
    let connected = org(
        &server,
        &credential,
        &["connect", "mergify", "--from-file", file, "--json"],
    );
    let requests = server.finish();
    assert_eq!(connected.status.code(), Some(0), "{}", stderr(&connected));
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [READ_SERVED, LIST_ACME_TOKENS, STORE_ACME_TOKEN]
    );
    assert_eq!(
        body(&requests[2]),
        serde_json::json!({"provider": "mergify", "token": KNOWN_TOKEN})
    );
    let document = one_document(&connected);
    assert_eq!(document["outcome"], "connected", "{document}");
    assert_eq!(
        document["credential"]["owner"], "organization",
        "{document}"
    );
    assert_eq!(
        document["credential"]["organization"],
        serde_json::json!({"id": ORGANIZATION_ID, "slug": "acme"}),
        "{document}"
    );

    // A member who is not an owner is refused by Cloud, and nothing is printed on standard
    // output.
    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[]),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
    let forbidden = org(
        &server,
        &credential,
        &["connect", "mergify", "--from-file", file],
    );
    assert_eq!(
        sent(server),
        [READ_SERVED, LIST_ACME_TOKENS, STORE_ACME_TOKEN]
    );
    assert_eq!(forbidden.status.code(), Some(1));
    assert!(forbidden.stdout.is_empty());

    // A token the organization holds is refused before any token is read, naming `reconnect`.
    let (server, _credentials, credential) =
        prepared(vec![serving_tokens(), tokens(&[acme_mergify(1)])]);
    let held = run_with_input(
        &server,
        &credential,
        &["connect", "mergify"],
        KNOWN_TOKEN.as_bytes(),
    );
    assert_eq!(sent(server), [READ_SERVED, LIST_ACME_TOKENS]);
    assert_eq!(held.status.code(), Some(2));
    assert!(held.stdout.is_empty());
    assert!(
        stderr(&held).contains("useful org credential reconnect mergify"),
        "{}",
        stderr(&held)
    );

    // `reconnect` stores the next version, which keeps the record's ID.
    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[acme_mergify(1)]),
        stored("200 OK", 2),
    ]);
    let replaced = org(
        &server,
        &credential,
        &["reconnect", "mergify", "--from-file", file, "--json"],
    );
    let requests = server.finish();
    assert_eq!(replaced.status.code(), Some(0), "{}", stderr(&replaced));
    assert_eq!(
        body(&requests[2]),
        serde_json::json!({"provider": "mergify", "token": KNOWN_TOKEN, "replace": true})
    );

    // `reconnect` makes no token: a service the organization holds none of is `connect`'s.
    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[]),
        serving_tokens(),
        tokens(&[]),
    ]);
    let not_held = org(
        &server,
        &credential,
        &["reconnect", "mergify", "--from-file", file, "--json"],
    );
    let not_held_human = org(
        &server,
        &credential,
        &["reconnect", "mergify", "--from-file", file],
    );
    assert_eq!(
        sent(server),
        [READ_SERVED, LIST_ACME_TOKENS, READ_SERVED, LIST_ACME_TOKENS]
    );
    assert_eq!(not_held.status.code(), Some(1), "{}", stderr(&not_held));
    assert_eq!(one_document(&not_held)["outcome"], "credential_not_found");
    assert_eq!(not_held_human.status.code(), Some(1));
    assert!(
        stderr(&not_held_human).contains("useful org credential connect mergify"),
        "{}",
        stderr(&not_held_human)
    );
    let document = one_document(&replaced);
    assert_eq!(document["outcome"], "replaced", "{document}");
    assert_eq!(document["credential"]["id"], TOKEN_ID, "{document}");
    assert_eq!(document["credential"]["version"], 2, "{document}");

    // A name served as no token service is refused naming those that are, once the served read
    // is made; a connection's option and a token's are refused for the other before any request.
    let (server, _credentials, credential) = prepared(vec![serving_tokens()]);
    let unserved = org(&server, &credential, &["connect", "bitbucket"]);
    assert_eq!(sent(server), [READ_SERVED]);
    assert_eq!(unserved.status.code(), Some(2));
    for name in ["github", "mergify", "buildkite"] {
        assert!(
            stderr(&unserved).contains(name),
            "{name}: {}",
            stderr(&unserved)
        );
    }
    let (server, _credentials, credential) = prepared(vec![]);
    for args in [
        &["connect", "github", "--from-file", file][..],
        &["connect", "mergify", "--installation", "713"],
        &["connect", "codex"],
        &["reconnect", "mergify", "--timeout", "30s"],
        &["reconnect", INSTALLATION_ID, "--from-file", file],
    ] {
        let output = org(&server, &credential, args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(server.finish().is_empty());
}

#[test]
fn each_leaf_acts_on_the_organizations_token_through_its_routes() {
    let held = || tokens(&[acme_mergify(1)]);
    let (server, _directory, credential) = prepared(vec![
        serving_tokens(),
        held(),
        deleted(),
        serving_tokens(),
        held(),
        token_authorized(NEW_RUNNER_ID),
        serving_tokens(),
        held(),
        deleted(),
        // No runner named: the organization's runners the token is not authorized for.
        serving_tokens(),
        held(),
        registrations(&[
            registration(ALPHA, "offline", "enabled"),
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
        // --all ranges over the organization's tokens alone.
        tokens(&[acme_buildkite()]),
        http_response_with_headers(
            "201 Created",
            Some("application/json"),
            &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
            &serde_json::to_vec(&serde_json::json!({
                "id": NEW_AUTHORIZATION_ID,
                "runnerId": NEW_RUNNER_ID,
                "runnerName": "bravo",
                "organizationId": ORGANIZATION_ID,
                "createdAt": "2026-11-18T10:00:00Z"
            }))
            .unwrap(),
        ),
        // The member's own token, whose statement is compared with the organization's.
        page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None),
        serving_tokens(),
        tokens(&[{
            let mut token = acme_mergify(1);
            token["owner"] = "member".into();
            token["audience"] = "owner_runs".into();
            token.as_object_mut().unwrap().remove("organizationId");
            token
        }]),
        token_authorized(NEW_RUNNER_ID),
    ]);
    let revoked = org(
        &server,
        &credential,
        &["disconnect", "mergify", "--yes", "--json"],
    );
    let authorized_run = org(
        &server,
        &credential,
        &["authorize", "mergify", "--runner", NEW_RUNNER_ID, "--yes"],
    );
    let deauthorized = org(
        &server,
        &credential,
        &[
            "deauthorize",
            "mergify",
            "--runner",
            RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    let offered = org(&server, &credential, &["authorize", "mergify", "--json"]);
    let every = org(
        &server,
        &credential,
        &[
            "authorize",
            "--all",
            "--runner",
            NEW_RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    let member = run_grant(
        &server,
        &credential,
        &["authorize", "mergify", "--runner", NEW_RUNNER_ID, "--yes"],
    );
    // Without --yes and with --runner, refused before anything is sent.
    let refusal = org(
        &server,
        &credential,
        &["authorize", "mergify", "--runner", NEW_RUNNER_ID],
    );
    assert_eq!(
        sent(server),
        [
            READ_SERVED,
            LIST_ACME_TOKENS,
            REVOKE_ACME_TOKEN,
            READ_SERVED,
            LIST_ACME_TOKENS,
            AUTHORIZE_ACME_TOKEN,
            READ_SERVED,
            LIST_ACME_TOKENS,
            DEAUTHORIZE_ACME_TOKEN,
            READ_SERVED,
            LIST_ACME_TOKENS,
            LIST_ACME_RUNNERS,
            LIST_ACME_TOKENS,
            "POST /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abd/authorizations HTTP/1.1",
            LIST_EVERY_KIND,
            READ_SERVED,
            LIST_MEMBER_TOKENS,
            AUTHORIZE_MEMBER_TOKEN,
        ]
    );
    assert_eq!(revoked.status.code(), Some(0), "{}", stderr(&revoked));
    let document = json_output(&revoked);
    assert_eq!(document["outcome"], "revoked", "{document}");
    assert_eq!(document["owner"], "organization", "{document}");
    assert_eq!(
        authorized_run.status.code(),
        Some(0),
        "{}",
        stderr(&authorized_run)
    );
    assert_eq!(
        deauthorized.status.code(),
        Some(0),
        "{}",
        stderr(&deauthorized)
    );
    let document = json_output(&deauthorized);
    assert_eq!(document["outcome"], "deauthorized", "{document}");
    assert_eq!(document["credentialId"], TOKEN_ID, "{document}");

    // Given no runner, the organization's runners the token is not authorized for are named.
    assert_eq!(offered.status.code(), Some(2), "{}", stderr(&offered));
    let document = json_output(&offered);
    assert_eq!(document["outcome"], "runner_required", "{document}");
    assert_eq!(document["credentialId"], TOKEN_ID, "{document}");
    let runners: Vec<_> = document["runners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|runner| runner["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(runners, [NEW_RUNNER_ID, ENDED_RUNNER_ID], "{document}");

    assert_eq!(every.status.code(), Some(0), "{}", stderr(&every));
    let document = json_output(&every);
    assert_eq!(
        document["providerCredentials"],
        serde_json::json!([]),
        "{document}"
    );
    assert_eq!(
        document["tokenCredentials"][0]["credentialId"], BUILDKITE_TOKEN_ID,
        "{document}"
    );
    assert_eq!(
        document["tokenCredentials"][0]["owner"], "organization",
        "{document}"
    );
    assert_eq!(
        document["tokenCredentials"][0]["outcome"], "authorized",
        "{document}"
    );
    assert_eq!(
        document["tokenCredentials"][0]["organizationId"], ORGANIZATION_ID,
        "{document}"
    );

    // Who can use the organization's token is stated before acting, as the refusal states it,
    // and is not who can use the member's.
    assert_eq!(refusal.status.code(), Some(2));
    assert!(refusal.stdout.is_empty());
    let org_statement = statement(&authorized_run, TOKEN_ID);
    let member_statement = statement(&member, TOKEN_ID);
    assert_stated_by_the_refusal(&org_statement, &stderr(&refusal));
    assert!(
        org_statement
            .iter()
            .all(|line| !member_statement.contains(line)),
        "{org_statement:?} {member_statement:?}"
    );
}

#[test]
fn a_refusal_ends_the_leaf_and_a_token_the_organization_lacks_is_not_found() {
    let forbidden = || problem("403 Forbidden", 403, "forbidden");
    let (server, _directory, credential) = prepared(vec![
        serving_tokens(),
        forbidden(),
        serving_tokens(),
        forbidden(),
        serving_tokens(),
        forbidden(),
        forbidden(),
        serving_tokens(),
        tokens(&[acme_mergify(1)]),
        forbidden(),
        serving_tokens(),
        tokens(&[]),
        // A name that is no token service the deployment serves is a usage error.
        serving_tokens(),
    ]);
    let refused = [
        org(&server, &credential, &["disconnect", "mergify", "--yes"]),
        org(
            &server,
            &credential,
            &["authorize", "mergify", "--runner", NEW_RUNNER_ID, "--yes"],
        ),
        org(
            &server,
            &credential,
            &["deauthorize", "mergify", "--runner", RUNNER_ID, "--yes"],
        ),
        org(
            &server,
            &credential,
            &["authorize", "--all", "--runner", NEW_RUNNER_ID, "--yes"],
        ),
        org(&server, &credential, &["disconnect", "mergify", "--yes"]),
    ];
    let missing = org(&server, &credential, &["show", "mergify", "--json"]);
    let typo = org(&server, &credential, &["show", "gihub", "--json"]);
    assert_eq!(
        sent(server),
        [
            READ_SERVED,
            LIST_ACME_TOKENS,
            READ_SERVED,
            LIST_ACME_TOKENS,
            READ_SERVED,
            LIST_ACME_TOKENS,
            LIST_ACME_TOKENS,
            READ_SERVED,
            LIST_ACME_TOKENS,
            REVOKE_ACME_TOKEN,
            READ_SERVED,
            LIST_ACME_TOKENS,
            READ_SERVED,
        ]
    );
    assert_eq!(typo.status.code(), Some(2), "{}", stderr(&typo));
    assert!(typo.stdout.is_empty());
    for name in ["github", "gitlab", "linear", "mergify", "buildkite"] {
        assert!(stderr(&typo).contains(name), "{name}: {}", stderr(&typo));
    }
    for output in &refused {
        assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
        assert!(output.stdout.is_empty(), "{}", stderr(output));
    }
    assert_eq!(missing.status.code(), Some(1), "{}", stderr(&missing));
    assert_eq!(json_output(&missing)["outcome"], "credential_not_found");
}

/// One page of acme's GitHub App installations in `states`, the first on the account `acme` and
/// the second, where there is one, on `globex`.
fn installations_in(states: &[&str]) -> Vec<u8> {
    let items: Vec<_> = states
        .iter()
        .zip([(INSTALLATION_ID, "acme"), (OTHER_INSTALLATION_ID, "globex")])
        .map(|(state, (id, account))| {
            let mut item = super::github::installation_body(state);
            item["id"] = id.into();
            item["providerAccountLogin"] = account.into();
            item
        })
        .collect();
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

/// The authorization Cloud answers of `runner_id` for acme's `provider` connection
/// `connection_id` in the project, with the installation's scope, carrying in members no model
/// names what no output may carry.
fn connection_authorization(
    runner_id: &str,
    provider: &str,
    connection_id: &str,
) -> serde_json::Value {
    serde_json::json!({
        "id": CONNECTION_AUTHORIZATION_ID,
        "organizationId": ORGANIZATION_ID,
        "provider": provider,
        "projectId": PROJECT_ID,
        "projectName": "Website",
        "runnerId": runner_id,
        "runnerName": "bravo",
        "integrationId": connection_id,
        "integrationAccount": "acme",
        "repository": "acme/website",
        "runs": "app",
        "authorizedBy": PRINCIPAL_ID,
        "createdAt": "2026-11-19T09:00:00Z",
        "scope": {
            "state": "current",
            "github": {
                "appSlug": "useful-machinery",
                "repositorySelection": "selected",
                "permissions": [
                    {"name": "contents", "access": "write"},
                    {"name": "metadata", "access": "read"}
                ],
                "token": SENTINEL
            }
        },
        "token": SENTINEL
    })
}

/// The 201 that makes [`connection_authorization`] with `members` set over it, which echoes the
/// request's key.
fn connection_authorized_as(
    runner_id: &str,
    connection_id: &str,
    members: &serde_json::Value,
) -> Vec<u8> {
    let mut authorization = connection_authorization(runner_id, "github", connection_id);
    for (name, value) in members.as_object().unwrap() {
        authorization[name] = value.clone();
    }
    http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&authorization).unwrap(),
    )
}

/// The 201 that makes [`connection_authorization`], which echoes the request's key.
fn connection_authorized(runner_id: &str, connection_id: &str) -> Vec<u8> {
    connection_authorized_as(runner_id, connection_id, &serde_json::json!({}))
}

const READ_ACME_PROJECT: &str =
    "GET /api/v1/organizations/acme/projects/prj_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const BEGIN_ACME_SETUP: &str = "POST /api/v1/organizations/acme/github/setup-sessions HTTP/1.1";
const READ_ACME_SETUP: &str =
    "GET /api/v1/organizations/acme/github/setup-sessions/ghs_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const COMPLETE_ACME_SETUP: &str = "POST /api/v1/organizations/acme/github/setup-sessions/ghs_01k0z6r1w8f4jy2m7q9v3x5abc/completion HTTP/1.1";

/// A GitHub repository of the project, `full_name`, held by the installation `binding` and in
/// `availability`, as a project read answers it.
fn github_repository(binding: &str, full_name: &str, availability: &str) -> serde_json::Value {
    serde_json::json!({
        "connectionId": "rpc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "providerKind": "github",
        "installationBindingId": binding,
        "providerRepositoryId": "123456789",
        "fullName": full_name,
        "defaultBranch": "main",
        "availability": availability
    })
}

/// The project acme's read answers, holding `repository` or none.
fn project_body(repository: Option<serde_json::Value>) -> serde_json::Value {
    let blockers = match repository.as_ref().map(|held| &held["availability"]) {
        Some(availability) if availability == "unavailable" => {
            serde_json::json!(["repository_unavailable"])
        }
        _ => serde_json::json!([]),
    };
    serde_json::json!({
        "id": PROJECT_ID,
        "organizationId": ORGANIZATION_ID,
        "name": "website",
        "runnerPool": {"id": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc", "name": "builders"},
        "repository": repository,
        "executionReadiness": {
            "ready": blockers.as_array().unwrap().is_empty(),
            "blockers": blockers
        },
        "createdAt": "2026-09-05T12:00:00Z",
        "updatedAt": "2026-09-05T12:01:00Z"
    })
}

fn project_holding(repository: Option<serde_json::Value>) -> Vec<u8> {
    json_http_response("200 OK", project_body(repository))
}

/// The project whose `active` GitHub repository `acme/website` the installation `binding` holds.
fn project_of(binding: &str) -> Vec<u8> {
    project_holding(Some(github_repository(binding, "acme/website", "active")))
}

/// The reads `authorize github` makes of a project whose repository `globex/website` acme's
/// second installation, on the account `globex`, holds, while both installations are `active`.
fn globex_reads() -> Vec<Vec<u8>> {
    vec![
        project_holding(Some(github_repository(
            OTHER_INSTALLATION_ID,
            "globex/website",
            "active",
        ))),
        installations_in(&["active", "active"]),
    ]
}

/// What Cloud answers of the authorization of acme's second installation, on `globex`.
fn globex_authorization(runs: &str) -> serde_json::Value {
    serde_json::json!({
        "integrationAccount": "globex",
        "repository": "globex/website",
        "runs": runs
    })
}

/// `useful org credential args --org acme`, to run on a terminal as the leader of a new session
/// whose controlling terminal is its standard input, from a remote shell so that no browser is
/// opened. The CLI test environment includes Python.
fn org_on_terminal(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Command {
    let mut command = Command::new("python3");
    command
        .args([
            "-c",
            "import fcntl, os, sys, termios; os.setsid(); \
             fcntl.ioctl(0, termios.TIOCSCTTY, 0); os.execv(sys.argv[1], sys.argv[1:])",
            crate::executable().to_str().unwrap(),
            "org",
            "credential",
        ])
        .args(args)
        .args(["--org", "acme", "--allow-insecure-http"]);
    for variable in DEPLOYMENT_VARIABLES
        .into_iter()
        .chain(RUNNER_TELEMETRY_VARIABLES)
    {
        command.env_remove(variable);
    }
    command
        .envs(deployment_environment_with_issuer(
            &server.api_url,
            &server.issuer,
            credential.to_str().unwrap(),
        ))
        .env("SSH_CONNECTION", "198.51.100.7 52000 192.0.2.10 22");
    command
}

/// The first line of `shown` that asks.
fn question(shown: &str) -> &str {
    shown
        .lines()
        .find(|line| line.contains("[y/N]"))
        .unwrap_or_else(|| panic!("nothing asked in\n{shown}"))
}

/// The JSON documents a command printed, in order.
fn documents(output: &Output) -> Vec<serde_json::Value> {
    super::github::documents(output)
}

/// One page of acme's connection authorizations in force: `runner_id`'s for its installation.
fn project_authorizations(runner_id: &str) -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [connection_authorization(
            runner_id,
            "github",
            INSTALLATION_ID
        )]}),
    )
}

fn no_authorizations() -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": []}))
}

/// Runs `useful org credential LEAF args --project PROJECT --org acme`.
fn in_project(leaf: &str, server: &ScriptedServer, credential: &Path, args: &[&str]) -> Output {
    org(
        server,
        credential,
        &[&[leaf], args, &["--project", PROJECT_ID]].concat(),
    )
}

#[test]
fn list_prints_connections_with_authorizations_then_tokens_and_host_credentials() {
    let answers = || {
        let mut declared = host_credential(HOST_CREDENTIAL_ID, RUNNER_ID, "build-1");
        declared["runnerReport"] = serde_json::json!({
            "state": "found",
            "lastUse": "refused",
            "lastUseAt": "2026-11-18T09:05:00Z",
            "reportedAt": "2026-11-18T09:10:00Z"
        });
        vec![
            installations_in(&["active"]),
            json_http_response(
                "200 OK",
                serde_json::json!({"items": [], "nextCursor": null}),
            ),
            json_http_response("200 OK", serde_json::json!({"items": []})),
            json_http_response("200 OK", serde_json::json!({"items": []})),
            project_authorizations(RUNNER_ID),
            serving_tokens(),
            tokens(&[acme_buildkite(), refused_anthropic()]),
            directory(),
            host_credentials(&[declared]),
        ]
    };
    let (server, _directory, credential) = prepared([answers(), answers()].concat());
    let listed = org(&server, &credential, &["list", "--json"]);
    let human = org(&server, &credential, &["list"]);
    let expected = [
        LIST_ACME_INSTALLATIONS,
        LIST_ACME_GITLAB,
        LIST_ACME_LINEAR,
        LIST_ACME_SLACK,
        LIST_ACME_AUTHORIZATIONS,
        READ_SERVED,
        LIST_ACME_TOKENS,
        READ_ACME_DIRECTORY,
        LIST_ACME_HOST_CREDENTIALS,
    ];
    assert_eq!(sent(server), [expected, expected].concat());

    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    let document = one_document(&listed);
    // The connection list keeps its own members.
    assert_eq!(document["unlisted"], serde_json::json!([]), "{document}");
    let item = &document["items"][0];
    assert_eq!(item["id"], INSTALLATION_ID, "{document}");
    let authorization = &item["authorizations"][0];
    assert_eq!(authorization["id"], CONNECTION_AUTHORIZATION_ID, "{item}");
    assert_eq!(authorization["projectId"], PROJECT_ID, "{item}");
    assert_eq!(authorization["runnerId"], RUNNER_ID, "{item}");
    assert_eq!(
        authorization["scope"]["github"]["repositorySelection"],
        "selected"
    );
    // Its runs, its repository and the App it acts as.
    assert_eq!(authorization["runs"], "app", "{item}");
    assert_eq!(authorization["repository"], "acme/website", "{item}");
    assert_eq!(
        authorization["scope"]["github"]["appSlug"],
        "useful-machinery"
    );
    let token = &document["tokenCredentials"][0];
    assert_eq!(token["id"], BUILDKITE_TOKEN_ID, "{document}");
    assert_eq!(token["owner"], "organization", "{document}");
    assert_eq!(token["connectedByName"], OTHER_PRINCIPAL_NAME, "{document}");
    assert_eq!(token["organization"]["slug"], "acme", "{document}");
    assert!(token.get("nextAction").is_none(), "{token}");
    let refused = &document["tokenCredentials"][1];
    assert_eq!(refused["service"], "anthropic", "{refused}");
    assert_eq!(refused["state"], "needs_attention", "{refused}");
    assert_eq!(refused["reason"], "refused", "{refused}");
    assert_eq!(refused["nextAction"], "reconnect", "{refused}");
    let declared = &document["hostCredentials"][0];
    assert_eq!(declared["id"], HOST_CREDENTIAL_ID, "{declared}");
    assert_eq!(declared["runnerName"], "build-1", "{declared}");
    assert_eq!(declared["runnerReport"]["state"], "found", "{declared}");
    assert_eq!(declared["runnerReport"]["lastUse"], "refused", "{declared}");

    // The report prints the authorization under its connection and then the token.
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = String::from_utf8(human.stdout).unwrap();
    let at = |needle: &str| {
        text.lines()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not in\n{text}"))
    };
    assert!(
        at(INSTALLATION_ID) < at(CONNECTION_AUTHORIZATION_ID),
        "{text}"
    );
    assert!(
        at(CONNECTION_AUTHORIZATION_ID) < at(BUILDKITE_TOKEN_ID),
        "{text}"
    );
    assert!(at(BUILDKITE_TOKEN_ID) < at(HOST_CREDENTIAL_ID), "{text}");
    assert!(text.contains("runner report: found"), "{text}");
    assert!(text.contains("last use: refused"), "{text}");
    assert!(text.contains(&format!("{OTHER_PRINCIPAL_NAME} ({OTHER_PRINCIPAL_ID})")));
    assert!(
        text.lines().any(|line| line == "state: needs_attention"),
        "{text}"
    );
    assert!(text.lines().any(|line| line == "reason: refused"), "{text}");
    let actions: Vec<_> = text
        .lines()
        .filter(|line| line.starts_with("next action:"))
        .collect();
    assert_eq!(actions.len(), 1, "{text}");
    assert!(
        actions[0].contains("useful org credential reconnect anthropic --org acme"),
        "{text}"
    );
    for field in ["acme/website", "useful-machinery"] {
        assert_eq!(
            text.lines().filter(|line| line.contains(field)).count(),
            1,
            "{field} not on one line of\n{text}"
        );
    }
    assert_eq!(
        text.lines()
            .filter(|line| line.split_whitespace().any(|word| word == "app"))
            .count(),
        1,
        "runs not on one line of\n{text}"
    );

    // An authorizations read Cloud refuses is passed over, and the connections carry none.
    let (server, _directory, credential) = prepared(vec![
        installations_in(&["active"]),
        json_http_response(
            "200 OK",
            serde_json::json!({"items": [], "nextCursor": null}),
        ),
        json_http_response("200 OK", serde_json::json!({"items": []})),
        json_http_response("200 OK", serde_json::json!({"items": []})),
        problem("403 Forbidden", 403, "forbidden"),
        serving_tokens(),
        tokens(&[]),
        host_credentials(&[]),
    ]);
    let passed_over = org(&server, &credential, &["list", "--json"]);
    server.finish();
    assert_eq!(
        passed_over.status.code(),
        Some(0),
        "{}",
        stderr(&passed_over)
    );
    let document = one_document(&passed_over);
    assert!(
        document["items"][0].get("authorizations").is_none(),
        "{document}"
    );
    assert_eq!(document["tokenCredentials"], serde_json::json!([]));
}

#[test]
fn show_names_reconnect_for_the_organizations_refused_anthropic_key() {
    let answers = || {
        vec![
            serving_tokens(),
            tokens(&[refused_anthropic()]),
            directory(),
        ]
    };
    let (server, _directory, credential) = prepared([answers(), answers()].concat());
    let human = org(&server, &credential, &["show", "anthropic"]);
    let json = org(&server, &credential, &["show", "anthropic", "--json"]);
    let expected = [READ_SERVED, LIST_ACME_TOKENS, READ_ACME_DIRECTORY];
    assert_eq!(sent(server), [expected, expected].concat());

    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        text.lines().any(|line| line == "state: needs_attention"),
        "{text}"
    );
    assert!(text.lines().any(|line| line == "reason: refused"), "{text}");
    assert!(
        text.lines()
            .any(|line| line.starts_with("next action: reconnect:")
                && line.contains("useful org credential reconnect anthropic --org acme")),
        "{text}"
    );

    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let document = json_output(&json);
    assert_eq!(
        document["credential"]["nextAction"], "reconnect",
        "{document}"
    );
}

#[test]
fn show_shows_the_organizations_token_or_a_connection_with_its_authorizations() {
    let (server, _directory, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[acme_mergify(1), acme_buildkite()]),
        directory(),
    ]);
    let shown = org(&server, &credential, &["show", "buildkite", "--json"]);
    assert_eq!(
        sent(server),
        [READ_SERVED, LIST_ACME_TOKENS, READ_ACME_DIRECTORY]
    );
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let document = json_output(&shown);
    assert_eq!(document["outcome"], "shown", "{document}");
    assert_eq!(
        document["credential"]["id"], BUILDKITE_TOKEN_ID,
        "{document}"
    );
    assert_eq!(
        document["credential"]["connectedByName"], OTHER_PRINCIPAL_NAME,
        "{document}"
    );

    // A scope the provider could not be read for, and a repository Cloud answered none of.
    let mut linear = connection_authorization(RUNNER_ID, "linear", LINEAR_CONNECTION_ID);
    linear["scope"] = serde_json::json!({"state": "unavailable"});
    linear["repository"] = serde_json::Value::Null;
    let (server, _directory, credential) = prepared(vec![
        json_http_response("200 OK", serde_json::json!({"items": [linear]})),
        json_http_response("200 OK", super::connection::connection()),
    ]);
    let connection = org(
        &server,
        &credential,
        &["show", LINEAR_CONNECTION_ID, "--json"],
    );
    assert_eq!(
        sent(server),
        [
            "GET /api/v1/organizations/acme/integration-authorizations?limit=200&integrationId=lcn_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1",
            "GET /api/v1/organizations/acme/integrations/linear/lcn_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1",
        ]
    );
    assert_eq!(connection.status.code(), Some(0), "{}", stderr(&connection));
    let document = one_document(&connection);
    assert_eq!(
        document["integrationId"], LINEAR_CONNECTION_ID,
        "{document}"
    );
    assert_eq!(
        document["authorizations"][0]["id"], CONNECTION_AUTHORIZATION_ID,
        "{document}"
    );
    assert_eq!(
        document["authorizations"][0]["scope"],
        serde_json::json!({"state": "unavailable"})
    );
    assert_eq!(
        document["authorizations"][0].get("repository"),
        Some(&serde_json::Value::Null),
        "{document}"
    );
}

#[test]
fn authorize_with_a_project_authorizes_the_installation_that_holds_the_projects_repository() {
    let authorized = |runs: &str| {
        vec![connection_authorized_as(
            NEW_RUNNER_ID,
            OTHER_INSTALLATION_ID,
            &globex_authorization(runs),
        )]
    };
    let (server, _directory, credential) = prepared(
        [
            globex_reads(),
            authorized("all"),
            globex_reads(),
            authorized("all"),
            globex_reads(),
            authorized("app"),
            // An answer of other runs than the request's.
            globex_reads(),
            authorized("app"),
        ]
        .concat(),
    );
    let all = [
        "github",
        "--runner",
        NEW_RUNNER_ID,
        "--yes",
        "--runs",
        "all",
    ];
    let json = in_project(
        "authorize",
        &server,
        &credential,
        &[&all[..], &["--json"]].concat(),
    );
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let human = in_project("authorize", &server, &credential, &all);
    let app = in_project(
        "authorize",
        &server,
        &credential,
        &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
    );
    let other_runs = in_project(
        "authorize",
        &server,
        &credential,
        &[&all[..], &["--json"]].concat(),
    );
    let requests = server.finish();

    // The project and the installations are read, and the installation that holds the project's
    // repository is authorized, though two are active.
    let one = [
        READ_ACME_PROJECT,
        LIST_ACME_INSTALLATIONS,
        AUTHORIZE_ACME_CONNECTION,
    ];
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [one; 4].concat()
    );
    for (request, runs) in [
        (&requests[2], "all"),
        (&requests[5], "all"),
        (&requests[8], "app"),
        (&requests[11], "all"),
    ] {
        assert!(!header_value(request, "idempotency-key").is_empty());
        assert_eq!(
            body(request),
            serde_json::json!({
                "projectId": PROJECT_ID,
                "runnerId": NEW_RUNNER_ID,
                "provider": "github",
                "integrationId": OTHER_INSTALLATION_ID,
                "runs": runs
            })
        );
    }

    let document = json_output(&json);
    assert_eq!(document["outcome"], "authorized", "{document}");
    assert_eq!(
        document["authorization"],
        serde_json::json!({
            "id": CONNECTION_AUTHORIZATION_ID,
            "provider": "github",
            "projectId": PROJECT_ID,
            "projectName": "Website",
            "runnerId": NEW_RUNNER_ID,
            "runnerName": "bravo",
            "integrationId": OTHER_INSTALLATION_ID,
            "integrationAccount": "globex",
            "runs": "all",
            "repository": "globex/website",
            "authorizedBy": PRINCIPAL_ID,
            "createdAt": "2026-11-19T09:00:00Z",
            "scope": {
                "state": "current",
                "github": {
                    "appSlug": "useful-machinery",
                    "repositorySelection": "selected",
                    "permissions": [
                        {"name": "contents", "access": "write"},
                        {"name": "metadata", "access": "read"}
                    ]
                }
            }
        })
    );
    assert_eq!(json_output(&app)["authorization"]["runs"], "app");
    let refused = json_output(&other_runs);
    assert_eq!(refused["outcome"], "invalid_response", "{refused}");

    // The report prints the same named fields, one line each.
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let report = String::from_utf8(human.stdout.clone()).unwrap();
    for field in [
        CONNECTION_AUTHORIZATION_ID,
        PROJECT_ID,
        OTHER_INSTALLATION_ID,
        "contents",
        "globex/website",
        "useful-machinery",
    ] {
        assert_eq!(
            report.lines().filter(|line| line.contains(field)).count(),
            1,
            "{field} not on one line of\n{report}"
        );
    }
    assert_eq!(
        report
            .lines()
            .filter(|line| line.split_whitespace().any(|word| word == "all"))
            .count(),
        1,
        "runs not on one line of\n{report}"
    );

    // What the authorization reaches is stated before acting, under a heading naming the
    // connection: the account that owns the installation and the project's repository.
    let stated = statement(&json, OTHER_INSTALLATION_ID);
    assert_eq!(stated, statement(&human, OTHER_INSTALLATION_ID));
    assert!(
        stated
            .iter()
            .any(|line| line.contains("globex") && !line.contains("globex/website")),
        "no account in {stated:?}"
    );
    assert!(
        stated.iter().any(|line| line.contains("globex/website")),
        "no repository in {stated:?}"
    );
}

#[test]
fn authorize_with_a_project_without_yes_reads_and_states_then_asks_on_a_terminal_or_refuses() {
    let (server, _directory, credential) = prepared(
        [
            globex_reads(),
            globex_reads(),
            globex_reads(),
            vec![connection_authorized_as(
                NEW_RUNNER_ID,
                OTHER_INSTALLATION_ID,
                &globex_authorization("app"),
            )],
            globex_reads(),
        ]
        .concat(),
    );
    let args = ["github", "--runner", NEW_RUNNER_ID];
    let off_terminal = in_project("authorize", &server, &credential, &args);
    let off_terminal_json = in_project(
        "authorize",
        &server,
        &credential,
        &[&args[..], &["--json"]].concat(),
    );
    let on_a_terminal = || {
        org_on_terminal(
            &server,
            &credential,
            &[&["authorize"][..], &args, &["--project", PROJECT_ID]].concat(),
        )
    };
    let (accepted_shown, accepted) = on_terminal(on_a_terminal(), &[("[y/N]", "y\n")]);
    let (declined_shown, declined) = on_terminal(on_a_terminal(), &[("[y/N]", "n\n")]);
    let requests = server.finish();

    let reads = [READ_ACME_PROJECT, LIST_ACME_INSTALLATIONS];
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [
            &reads[..],
            &reads,
            &reads,
            &[AUTHORIZE_ACME_CONNECTION],
            &reads
        ]
        .concat()
    );

    // Off a terminal the command reads, states and refuses, naming --yes, the account and the
    // repository, with nothing sent.
    for output in [&off_terminal, &off_terminal_json] {
        assert_eq!(output.status.code(), Some(2), "{}", stderr(output));
        assert!(output.stdout.is_empty(), "{}", stderr(output));
        let refusal = stderr(output);
        for named in ["--yes", "globex", "globex/website"] {
            assert!(refusal.contains(named), "{named} not in\n{refusal}");
        }
    }
    let stated = statement(&off_terminal, OTHER_INSTALLATION_ID);
    assert!(
        stated.iter().any(|line| line.contains("globex/website")),
        "{stated:?}"
    );

    // On a terminal it states, then asks; yes authorizes, and any other answer sends nothing.
    assert_eq!(accepted.status.code(), Some(0), "{accepted_shown}");
    let repository = accepted_shown
        .find("globex/website")
        .unwrap_or_else(|| panic!("the repository is not stated in\n{accepted_shown}"));
    assert!(
        repository < accepted_shown.find("[y/N]").unwrap(),
        "{accepted_shown}"
    );
    assert_eq!(body(&requests[6])["runs"], "app");
    assert_eq!(declined.status.code(), Some(2), "{declined_shown}");
}

/// One page of acme's Linear connections: the fixture's, `Research`, and, where `two`, a second
/// on the workspace `Globex`, each `active`; none where `two` is false.
fn linear_connections_in(two: bool) -> Vec<u8> {
    let first = super::connection::connection();
    let mut second = first.clone();
    second["id"] = "lcn_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    second["workspaceName"] = "Globex".into();
    let items = if two { vec![first, second] } else { vec![] };
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

#[test]
fn authorize_with_a_project_takes_the_one_active_connection_or_the_one_named() {
    // At Linear the command takes the organization's one active connection; GitHub's is the
    // project's repository's.
    let (server, _directory, credential) = prepared(vec![
        linear_connections_in(true),
        linear_connections_in(true),
        linear_connections_in(true),
        connection_authorized_as(
            NEW_RUNNER_ID,
            "lcn_01k0z6r1w8f4jy2m7q9v3x5abd",
            &serde_json::json!({"provider": "linear", "repository": null}),
        ),
        linear_connections_in(false),
        linear_connections_in(false),
    ]);
    let linear = |integration: &str, args: &[&str]| {
        in_project(
            "authorize",
            &server,
            &credential,
            &[&[integration, "--runner", NEW_RUNNER_ID, "--yes"][..], args].concat(),
        )
    };
    let several = linear("linear", &["--json"]);
    let several_human = linear("linear", &[]);
    let named = linear("lcn_01k0z6r1w8f4jy2m7q9v3x5abd", &["--json"]);
    let none_active = linear("linear", &["--json"]);
    let none_active_human = linear("linear", &[]);
    let requests = server.finish();
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [
            LIST_ACME_LINEAR,
            LIST_ACME_LINEAR,
            LIST_ACME_LINEAR,
            AUTHORIZE_ACME_CONNECTION,
            LIST_ACME_LINEAR,
            LIST_ACME_LINEAR,
        ]
    );

    assert_eq!(several.status.code(), Some(2), "{}", stderr(&several));
    let document = json_output(&several);
    assert_eq!(document["outcome"], "integration_required", "{document}");
    assert_eq!(
        document["integrations"],
        serde_json::json!([
            {"id": LINEAR_CONNECTION_ID, "account": "Research"},
            {"id": "lcn_01k0z6r1w8f4jy2m7q9v3x5abd", "account": "Globex"}
        ])
    );
    assert_eq!(several_human.status.code(), Some(2));
    assert!(several_human.stdout.is_empty());
    for named in [
        LINEAR_CONNECTION_ID,
        "lcn_01k0z6r1w8f4jy2m7q9v3x5abd",
        "Globex",
    ] {
        assert!(stderr(&several_human).contains(named), "{named}");
    }

    assert_eq!(named.status.code(), Some(0), "{}", stderr(&named));
    assert_eq!(
        body(&requests[3])["integrationId"],
        "lcn_01k0z6r1w8f4jy2m7q9v3x5abd"
    );
    assert_eq!(body(&requests[3])["runs"], "app");

    assert_eq!(
        none_active.status.code(),
        Some(1),
        "{}",
        stderr(&none_active)
    );
    assert_eq!(
        json_output(&none_active)["outcome"],
        "integration_not_found"
    );
    assert_eq!(none_active_human.status.code(), Some(1));
    assert!(
        stderr(&none_active_human).contains("useful org credential connect linear"),
        "{}",
        stderr(&none_active_human)
    );
}

#[test]
fn authorize_with_a_project_refuses_before_sending_unless_an_active_verified_installation_holds_its_repository()
 {
    let gitlab = serde_json::json!({
        "connectionId": "rpc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "providerKind": "gitlab",
        "gitlabIntegrationId": "glc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "instanceUrl": "https://gitlab.com",
        "providerRepositoryId": "123456789",
        "fullName": "acme/website",
        "defaultBranch": "main",
        "availability": "active"
    });
    let mut unverified = super::github::installation_body("active");
    unverified["id"] = INSTALLATION_ID.into();
    unverified["authorityVerifiedAt"] = serde_json::Value::Null;
    unverified["credential"] = super::github::installation_credential("active", false);
    let unverified = json_http_response("200 OK", serde_json::json!({"items": [unverified]}));
    let project_show = format!("useful project show {PROJECT_ID} --org acme");
    // The guided setup naming the installation by its GitHub ID.
    let connect = "useful org credential connect github --installation 713 --org acme";
    // The project read, the installations read, the integration named, the outcome and the
    // command the report names.
    type Case<'a> = (Vec<u8>, Vec<u8>, &'a str, &'a str, Option<&'a str>);
    let cases: [Case<'_>; 8] = [
        // The project has no repository.
        (
            project_holding(None),
            installations_in(&["active"]),
            "github",
            "repository_not_connected",
            Some(project_show.as_str()),
        ),
        // Its repository is GitLab's.
        (
            project_holding(Some(gitlab)),
            installations_in(&["active"]),
            "github",
            "repository_not_connected",
            Some(project_show.as_str()),
        ),
        // Its repository is unavailable.
        (
            project_holding(Some(github_repository(
                INSTALLATION_ID,
                "acme/website",
                "unavailable",
            ))),
            installations_in(&["active"]),
            "github",
            "repository_not_connected",
            Some(project_show.as_str()),
        ),
        // CREDENTIAL names another installation than the repository's.
        (
            project_of(INSTALLATION_ID),
            installations_in(&["active", "active"]),
            OTHER_INSTALLATION_ID,
            "repository_not_connected",
            Some(project_show.as_str()),
        ),
        // The repository's installation is not listed.
        (
            project_of(OTHER_INSTALLATION_ID),
            installations_in(&["active"]),
            "github",
            "integration_not_found",
            None,
        ),
        // It is disconnected.
        (
            project_holding(Some(github_repository(
                INSTALLATION_ID,
                "acme/website",
                "unavailable",
            ))),
            installations_in(&["disconnected"]),
            "github",
            "integration_inactive",
            Some(connect),
        ),
        // GitHub revoked it, which no setup undoes.
        (
            project_holding(Some(github_repository(
                INSTALLATION_ID,
                "acme/website",
                "unavailable",
            ))),
            installations_in(&["revoked"]),
            "github",
            "repository_not_connected",
            Some(project_show.as_str()),
        ),
        // It is active, and its authority was never verified.
        (
            project_of(INSTALLATION_ID),
            unverified,
            "github",
            "integration_unverified",
            Some(connect),
        ),
    ];
    for (project, installations, integration, outcome, remedy) in cases {
        let (server, _directory, credential) = prepared(vec![
            project.clone(),
            installations.clone(),
            project,
            installations,
        ]);
        let run = |json: &[&str]| {
            in_project(
                "authorize",
                &server,
                &credential,
                &[&[integration, "--runner", NEW_RUNNER_ID, "--yes"][..], json].concat(),
            )
        };
        let json = run(&["--json"]);
        let human = run(&[]);
        let reads = [READ_ACME_PROJECT, LIST_ACME_INSTALLATIONS];
        assert_eq!(sent(server), [reads, reads].concat(), "{outcome}");
        assert_eq!(json.status.code(), Some(1), "{outcome}: {}", stderr(&json));
        assert_eq!(json_output(&json)["outcome"], outcome);
        assert_eq!(human.status.code(), Some(1), "{outcome}");
        assert!(human.stdout.is_empty(), "{outcome}");
        if let Some(remedy) = remedy {
            let text = stderr(&human);
            assert!(text.contains(remedy), "{remedy} not in\n{text}");
        }
    }

    // A project the read does not find is the project not found, and nothing more is read.
    let (server, _directory, credential) =
        prepared(vec![problem("404 Not Found", 404, "not-found")]);
    let missing = in_project(
        "authorize",
        &server,
        &credential,
        &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
    );
    assert_eq!(sent(server), [READ_ACME_PROJECT]);
    assert_eq!(missing.status.code(), Some(1), "{}", stderr(&missing));
    assert_eq!(json_output(&missing)["outcome"], "project_not_found");
}

// `authorize github --project` where the installation that holds the project's repository is
// not active or not verified, which it offers to set up on a terminal.

/// The GitHub installation ID of acme's installation on `globex`.
const GLOBEX_GITHUB_ID: &str = "717";
const CONNECT_GLOBEX: &str = "useful org credential connect github --installation 717 --org acme";

/// Acme's installation on `globex`, GitHub installation 717, in `state`, its authority verified
/// where `proven`.
fn globex_installation(state: &str, proven: bool) -> serde_json::Value {
    let mut installation = super::github::installation_body(state);
    installation["id"] = OTHER_INSTALLATION_ID.into();
    installation["providerAccountLogin"] = "globex".into();
    installation["providerInstallationId"] = GLOBEX_GITHUB_ID.into();
    if !proven {
        installation["authorityVerifiedAt"] = serde_json::Value::Null;
        installation["credential"] = super::github::installation_credential("active", false);
    }
    installation
}

/// Acme's installations: its own, `active` and verified, and the one on `globex` as
/// [`globex_installation`] has it.
fn with_globex(state: &str, proven: bool) -> Vec<u8> {
    let mut own = super::github::installation_body("active");
    own["id"] = INSTALLATION_ID.into();
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [own, globex_installation(state, proven)]}),
    )
}

/// The reads `authorize github` makes of a project whose repository `globex/website` the
/// installation on `globex` holds, as [`globex_installation`] has it.
fn unready_reads(state: &str, proven: bool) -> Vec<Vec<u8>> {
    let availability = if state == "active" {
        "active"
    } else {
        "unavailable"
    };
    vec![
        project_holding(Some(github_repository(
            OTHER_INSTALLATION_ID,
            "globex/website",
            availability,
        ))),
        with_globex(state, proven),
    ]
}

/// `useful org credential authorize github --runner RUNNER --project PROJECT --runs all args`
/// on a terminal.
fn authorize_on_terminal(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Command {
    org_on_terminal(
        server,
        credential,
        &[
            &[
                "authorize",
                "github",
                "--runner",
                NEW_RUNNER_ID,
                "--project",
                PROJECT_ID,
                "--runs",
                "all",
            ][..],
            args,
        ]
        .concat(),
    )
}

fn setup_begun() -> Vec<u8> {
    json_http_response("201 Created", super::github::setup_session())
}

fn setup_read(state: &str, verification: serde_json::Value) -> Vec<u8> {
    json_http_response("200 OK", super::github::setup_read(state, verification))
}

/// The installation a completion `request` named.
fn completed_installation(request: &str) -> serde_json::Value {
    assert!(request.starts_with(COMPLETE_ACME_SETUP), "{request}");
    request_body(request)["providerInstallationId"].clone()
}

#[test]
fn authorize_with_a_project_on_a_terminal_sets_up_an_unready_installation_and_then_authorizes() {
    use super::github::{requests_on, unverified_read, verified};
    for (state, proven) in [("active", false), ("disconnected", true)] {
        let (server, _directory, credential) = prepared(
            [
                unready_reads(state, proven),
                vec![
                    with_globex(state, proven),
                    setup_begun(),
                    json_http_response("200 OK", unverified_read()),
                    setup_read(
                        "pending",
                        verified(&[(GLOBEX_GITHUB_ID, true)], requests_on(&[])),
                    ),
                    json_http_response("200 OK", globex_installation("active", true)),
                    connection_authorized_as(
                        NEW_RUNNER_ID,
                        OTHER_INSTALLATION_ID,
                        &globex_authorization("all"),
                    ),
                ],
            ]
            .concat(),
        );
        // Accepted, then the authorization's own question once the setup completes.
        let (shown, output) = on_terminal(
            authorize_on_terminal(&server, &credential, &[]),
            &[("[y/N]", "y\n"), ("[y/N]", "y\n")],
        );
        assert_eq!(output.status.code(), Some(0), "{state}: {shown}");
        let requests = server.finish();
        assert_eq!(
            requests
                .iter()
                .map(|request| request.lines().next().unwrap())
                .collect::<Vec<_>>(),
            [
                READ_ACME_PROJECT,
                LIST_ACME_INSTALLATIONS,
                LIST_ACME_INSTALLATIONS,
                BEGIN_ACME_SETUP,
                READ_ACME_SETUP,
                READ_ACME_SETUP,
                COMPLETE_ACME_SETUP,
                AUTHORIZE_ACME_CONNECTION
            ],
            "{state}"
        );
        assert_eq!(completed_installation(&requests[6]), GLOBEX_GITHUB_ID);
        assert_eq!(
            body(&requests[7]),
            serde_json::json!({
                "projectId": PROJECT_ID,
                "runnerId": NEW_RUNNER_ID,
                "provider": "github",
                "integrationId": OTHER_INSTALLATION_ID,
                "runs": "all"
            })
        );
        // The offer names the organization, the repository and the installation's account.
        let offer = question(&shown);
        assert!(offer.contains("acme"), "{offer}");
        assert!(offer.contains("globex/website"), "{offer}");
        assert!(
            offer.replace("globex/website", "").contains("globex"),
            "{offer}"
        );
        // The statement of what the authorization reaches comes after the setup.
        let stated = shown
            .rfind("a token reaches one repository")
            .unwrap_or_else(|| panic!("nothing stated in\n{shown}"));
        assert!(shown.find("[y/N]").unwrap() < stated, "{shown}");
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(report.contains(CONNECTION_AUTHORIZATION_ID), "{report}");
    }
}

#[test]
fn authorize_with_a_project_ends_with_the_setups_outcome_where_the_setup_does_not_complete() {
    use super::github::{requests_on, verified};
    let cases = [
        // GitHub holds the request to install the App again, which no owner has approved.
        (
            "awaiting_approval",
            "disconnected",
            true,
            setup_read("pending", verified(&[], requests_on(&["globex"]))),
        ),
        (
            "consent_denied",
            "active",
            false,
            setup_read("pending", serde_json::json!({"state": "denied"})),
        ),
    ];
    for (outcome, state, proven, ending) in cases {
        let setup = vec![with_globex(state, proven), setup_begun(), ending];
        let (server, _directory, credential) =
            prepared([unready_reads(state, proven), setup.clone()].concat());
        let (shown, output) = on_terminal(
            authorize_on_terminal(&server, &credential, &["--yes"]),
            &[("[y/N]", "y\n")],
        );
        assert_eq!(output.status.code(), Some(1), "{outcome}: {shown}");
        assert_eq!(
            sent(server),
            [
                READ_ACME_PROJECT,
                LIST_ACME_INSTALLATIONS,
                LIST_ACME_INSTALLATIONS,
                BEGIN_ACME_SETUP,
                READ_ACME_SETUP
            ],
            "{outcome}"
        );

        // The guided setup naming the installation ends with that outcome, and the command
        // reports its ending and next step as the guided setup does.
        let connect = |json: &[&str]| {
            let (server, _directory, credential) = prepared(setup.clone());
            let output = opener_command(
                &server,
                &credential,
                &Opener::new(0),
                Place::Headless,
                &[
                    &[
                        "org",
                        "credential",
                        "connect",
                        "github",
                        "--installation",
                        GLOBEX_GITHUB_ID,
                        "--org",
                        "acme",
                    ][..],
                    json,
                ]
                .concat(),
            )
            .stdin(Stdio::null())
            .candidate_output()
            .unwrap();
            server.finish();
            output
        };
        assert_eq!(documents(&connect(&["--json"]))[1]["outcome"], outcome);
        let guided = connect(&[]);
        assert_eq!(guided.status.code(), Some(1), "{outcome}");
        let reported = stderr(&guided);
        let ending = reported[reported.find("error:").unwrap()..].trim_end();
        assert!(
            shown.replace("\r\n", "\n").contains(ending),
            "{ending} not in\n{shown}"
        );
    }
}

#[test]
fn authorize_with_a_project_reports_an_unready_installation_where_the_offer_is_declined_or_not_made()
 {
    for (state, proven, outcome) in [
        ("active", false, "integration_unverified"),
        ("disconnected", true, "integration_inactive"),
    ] {
        let (server, _directory, credential) =
            prepared((0..4).flat_map(|_| unready_reads(state, proven)).collect());
        let (declined_shown, declined) = on_terminal(
            authorize_on_terminal(&server, &credential, &[]),
            &[("[y/N]", "n\n")],
        );
        let (json_shown, json_on_terminal) = on_terminal(
            authorize_on_terminal(&server, &credential, &["--json"]),
            &[],
        );
        let args = ["github", "--runner", NEW_RUNNER_ID, "--runs", "all"];
        let off_terminal = in_project("authorize", &server, &credential, &args);
        let off_terminal_json = in_project(
            "authorize",
            &server,
            &credential,
            &[&args[..], &["--json"]].concat(),
        );
        // Nothing but the reads: no setup session begins.
        let reads = [READ_ACME_PROJECT, LIST_ACME_INSTALLATIONS];
        assert_eq!(sent(server), [reads; 4].concat(), "{outcome}");

        assert!(!json_shown.contains("[y/N]"), "{json_shown}");
        for output in [
            &declined,
            &json_on_terminal,
            &off_terminal,
            &off_terminal_json,
        ] {
            assert_eq!(
                output.status.code(),
                Some(1),
                "{outcome}: {}",
                stderr(output)
            );
        }
        for output in [&json_on_terminal, &off_terminal_json] {
            assert_eq!(json_output(output)["outcome"], outcome);
        }
        for text in [declined_shown, stderr(&off_terminal)] {
            assert!(
                text.contains(CONNECT_GLOBEX),
                "{CONNECT_GLOBEX} not in\n{text}"
            );
        }
    }
}

#[test]
fn authorize_with_a_project_given_no_runner_names_those_without_an_authorization_there() {
    // Charlie holds the project's authorization, so bravo and alpha are named.
    let (server, _directory, credential) = prepared(vec![
        project_of(INSTALLATION_ID),
        installations_in(&["active"]),
        project_authorizations(RUNNER_ID),
        registrations(&[
            registration(ALPHA, "offline", "enabled"),
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
    ]);
    let refused = in_project("authorize", &server, &credential, &["github", "--json"]);
    assert_eq!(
        sent(server),
        [
            READ_ACME_PROJECT,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_PROJECT_AUTHORIZATIONS,
            LIST_RUNNERS_OF_ACME,
        ]
    );
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    let document = json_output(&refused);
    assert_eq!(document["outcome"], "runner_required", "{document}");
    assert_eq!(document["integrationId"], INSTALLATION_ID, "{document}");
    let runners: Vec<_> = document["runners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|runner| runner["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(runners, [NEW_RUNNER_ID, ENDED_RUNNER_ID], "{document}");
}

#[test]
fn authorize_with_a_project_reports_each_of_clouds_refusals_with_its_own_outcome() {
    let refusals = [
        ("403 Forbidden", 403, "forbidden", "forbidden"),
        (
            "404 Not Found",
            404,
            "integration-authorization-project-not-found",
            "project_not_found",
        ),
        (
            "404 Not Found",
            404,
            "integration-authorization-runner-not-found",
            "runner_not_found",
        ),
        (
            "404 Not Found",
            404,
            "integration-authorization-integration-not-found",
            "integration_not_found",
        ),
        (
            "409 Conflict",
            409,
            "integration-authorization-integration-inactive",
            "integration_inactive",
        ),
        (
            "409 Conflict",
            409,
            "integration-authorization-provider-ineligible",
            "provider_ineligible",
        ),
        (
            "409 Conflict",
            409,
            "integration-authorization-already-authorized",
            "already_authorized",
        ),
        (
            "409 Conflict",
            409,
            "integration-authorization-integration-unverified",
            "integration_unverified",
        ),
        // A Cloud that refuses the request's runs as malformed, as one released before runs is.
        ("400 Bad Request", 400, "bad-request", "runs_not_served"),
    ];
    for (status, code, slug, outcome) in refusals {
        let (server, _directory, credential) = prepared(vec![
            project_of(INSTALLATION_ID),
            installations_in(&["active"]),
            problem(status, code, slug),
            project_of(INSTALLATION_ID),
            installations_in(&["active"]),
            problem(status, code, slug),
        ]);
        let json = in_project(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
        );
        let human = in_project(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes"],
        );
        // Each refusal answers the one request sent, which is never sent again.
        let one = [
            READ_ACME_PROJECT,
            LIST_ACME_INSTALLATIONS,
            AUTHORIZE_ACME_CONNECTION,
        ];
        assert_eq!(sent(server), [one, one].concat(), "{outcome}");
        assert_eq!(json.status.code(), Some(1), "{outcome}: {}", stderr(&json));
        assert_eq!(json_output(&json)["outcome"], outcome);
        assert_eq!(human.status.code(), Some(1), "{outcome}");
        assert!(human.stdout.is_empty(), "{outcome}");
        let text = stderr(&human);
        assert!(!text.is_empty(), "{outcome}");
        let names = match outcome {
            // Another runs is authorized only once the one in force is
            // ended.
            "already_authorized" => Some("useful org credential deauthorize github"),
            "integration_unverified" => Some("useful org credential connect github"),
            _ => None,
        };
        if let Some(command) = names {
            assert!(text.contains(command), "{command} not in\n{text}");
        }
    }

    // The generic not-found of a deployment that routes no connection authorization is told
    // from an organization the member cannot read by one read of the organization.
    for (organization_read, outcome) in [
        (organization(), "integration_authorizations_not_served"),
        (
            problem("404 Not Found", 404, "not-found"),
            "organization_not_found",
        ),
    ] {
        let (server, _directory, credential) = prepared(vec![
            project_of(INSTALLATION_ID),
            installations_in(&["active"]),
            problem("404 Not Found", 404, "not-found"),
            organization_read,
        ]);
        let output = in_project(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
        );
        assert_eq!(
            sent(server),
            [
                READ_ACME_PROJECT,
                LIST_ACME_INSTALLATIONS,
                AUTHORIZE_ACME_CONNECTION,
                READ_ACME
            ]
        );
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        assert_eq!(json_output(&output)["outcome"], outcome);
    }
}

#[test]
fn project_is_required_for_a_connection_and_refused_for_a_token_before_any_request() {
    let (server, _directory, credential) = prepared(vec![]);
    for args in [
        &["authorize", "github", "--runner", NEW_RUNNER_ID, "--yes"][..],
        &[
            "deauthorize",
            INSTALLATION_ID,
            "--runner",
            RUNNER_ID,
            "--yes",
        ],
        &[
            "authorize",
            "mergify",
            "--runner",
            NEW_RUNNER_ID,
            "--project",
            PROJECT_ID,
            "--yes",
        ],
        &[
            "authorize",
            "--all",
            "--runner",
            NEW_RUNNER_ID,
            "--project",
            PROJECT_ID,
            "--yes",
        ],
        &[
            "authorize",
            "mergify",
            "--all",
            "--runner",
            NEW_RUNNER_ID,
            "--yes",
        ],
        // --runs without --project, and on deauthorize.
        &[
            "authorize",
            "github",
            "--runner",
            NEW_RUNNER_ID,
            "--runs",
            "all",
            "--yes",
        ],
        &[
            "deauthorize",
            "github",
            "--runner",
            RUNNER_ID,
            "--project",
            PROJECT_ID,
            "--runs",
            "all",
            "--yes",
        ],
    ] {
        let output = org(&server, &credential, args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(server.finish().is_empty());
}

#[test]
fn project_is_named_by_its_exact_name_among_the_organizations_projects() {
    let project = serde_json::json!({
        "id": PROJECT_ID,
        "organizationId": ORGANIZATION_ID,
        "name": "website",
        "runnerPool": null,
        "repository": github_repository(INSTALLATION_ID, "acme/website", "active"),
        "executionReadiness": {"ready": false, "blockers": ["runner_pool_unassigned"]},
        "createdAt": "2026-09-05T12:00:00Z",
        "updatedAt": "2026-09-05T12:01:00Z"
    });
    let projects = || json_http_response("200 OK", serde_json::json!({"items": [project.clone()]}));
    let (server, _directory, credential) = prepared(vec![
        projects(),
        project_of(INSTALLATION_ID),
        installations_in(&["active"]),
        connection_authorized(NEW_RUNNER_ID, INSTALLATION_ID),
        projects(),
    ]);
    let named = org(
        &server,
        &credential,
        &[
            "authorize",
            "github",
            "--runner",
            NEW_RUNNER_ID,
            "--project",
            "website",
            "--yes",
            "--json",
        ],
    );
    let unknown = org(
        &server,
        &credential,
        &[
            "authorize",
            "github",
            "--runner",
            NEW_RUNNER_ID,
            "--project",
            "docs",
            "--yes",
            "--json",
        ],
    );
    let requests = server.finish();
    assert!(
        requests[0].starts_with("GET /api/v1/organizations/acme/projects"),
        "{}",
        requests[0]
    );
    assert_eq!(named.status.code(), Some(0), "{}", stderr(&named));
    assert!(
        requests[1].starts_with(READ_ACME_PROJECT),
        "{}",
        requests[1]
    );
    assert_eq!(body(&requests[3])["projectId"], PROJECT_ID);
    assert_eq!(unknown.status.code(), Some(1), "{}", stderr(&unknown));
    assert_eq!(json_output(&unknown)["outcome"], "project_not_found");
    assert_eq!(requests.len(), 5);
}

#[test]
fn deauthorize_with_a_project_ends_the_runners_authorization_found_in_the_organizations_list() {
    let (server, _directory, credential) = prepared(vec![
        project_authorizations(RUNNER_ID),
        deleted(),
        project_authorizations(RUNNER_ID),
        deleted(),
        // Repeated, the list holds none.
        no_authorizations(),
        // Ended meanwhile: the route answers the authorization not found.
        project_authorizations(RUNNER_ID),
        problem("404 Not Found", 404, "integration-authorization-not-found"),
        // A connection named by its ID keeps that connection's alone.
        project_authorizations(RUNNER_ID),
        deleted(),
    ]);
    let deauthorize = |args: &[&str]| in_project("deauthorize", &server, &credential, args);
    let json = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    let human = deauthorize(&["github", "--runner", RUNNER_ID, "--yes"]);
    let repeated = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    let ended = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    let named = deauthorize(&[INSTALLATION_ID, "--runner", RUNNER_ID, "--yes", "--json"]);
    let refusal = deauthorize(&["github", "--runner", RUNNER_ID]);
    assert_eq!(
        sent(server),
        [
            LIST_ACME_RUNNER_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_RUNNER_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_RUNNER_AUTHORIZATIONS,
            LIST_ACME_RUNNER_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
        ]
    );

    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let document = json_output(&json);
    assert_eq!(document["outcome"], "deauthorized", "{document}");
    assert_eq!(
        document["authorization"],
        serde_json::json!({
            "id": CONNECTION_AUTHORIZATION_ID,
            "provider": "github",
            "projectId": PROJECT_ID,
            "projectName": "Website",
            "runnerId": RUNNER_ID,
            "runnerName": "bravo",
            "integrationId": INSTALLATION_ID,
            "integrationAccount": "acme"
        })
    );
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    assert_eq!(named.status.code(), Some(0), "{}", stderr(&named));
    for output in [&repeated, &ended] {
        assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
        assert_eq!(json_output(output)["outcome"], "authorization_not_found");
    }
    assert_eq!(refusal.status.code(), Some(2));
    let stated = statement(&json, INSTALLATION_ID);
    assert_stated_by_the_refusal(&stated, &stderr(&refusal));
}

#[test]
fn deauthorize_with_a_project_given_no_runner_names_those_that_hold_an_authorization_there() {
    let mut unregistered = connection_authorization(ENDED_RUNNER_ID, "github", INSTALLATION_ID);
    unregistered["id"] = "cna_01k0z6r1w8f4jy2m7q9v3x5abd".into();
    let held = json_http_response(
        "200 OK",
        serde_json::json!({"items": [
            connection_authorization(RUNNER_ID, "github", INSTALLATION_ID),
            unregistered
        ]}),
    );
    let (server, _directory, credential) = prepared(vec![
        held,
        registrations(&[
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
        no_authorizations(),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
    let refused = in_project("deauthorize", &server, &credential, &["github", "--json"]);
    let none = in_project("deauthorize", &server, &credential, &["github", "--json"]);
    let forbidden = in_project("deauthorize", &server, &credential, &["github", "--json"]);
    assert_eq!(
        sent(server),
        [
            LIST_ACME_PROJECT_AUTHORIZATIONS,
            LIST_ACME_RUNNERS,
            LIST_ACME_PROJECT_AUTHORIZATIONS,
            LIST_ACME_PROJECT_AUTHORIZATIONS,
        ]
    );
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    let document = json_output(&refused);
    assert_eq!(document["outcome"], "runner_required", "{document}");
    assert_eq!(document["integrationId"], INSTALLATION_ID, "{document}");
    let runners: Vec<_> = document["runners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|runner| runner["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(runners, [RUNNER_ID, ENDED_RUNNER_ID], "{document}");
    assert_eq!(none.status.code(), Some(1), "{}", stderr(&none));
    assert_eq!(json_output(&none)["outcome"], "authorization_not_found");
    assert_eq!(forbidden.status.code(), Some(1), "{}", stderr(&forbidden));
    assert_eq!(json_output(&forbidden)["outcome"], "forbidden");
}

#[test]
fn org_integration_classifies_authorization_route_problems() {
    for (slug, outcome) in [
        ("idempotency-conflict", "idempotency_conflict"),
        ("integration-authorization-not-found", "invalid_response"),
    ] {
        let (server, _directory, credential) = prepared(vec![
            project_of(INSTALLATION_ID),
            installations_in(&["active"]),
            problem("409 Conflict", 409, slug),
        ]);
        let output = in_project(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
        );
        assert_eq!(output.status.code(), Some(1), "{slug}: {output:?}");
        assert_eq!(json_output(&output)["outcome"], outcome, "{slug}");
        assert_eq!(
            sent(server),
            [
                READ_ACME_PROJECT,
                LIST_ACME_INSTALLATIONS,
                AUTHORIZE_ACME_CONNECTION
            ],
            "{slug}"
        );
    }
}

#[test]
fn org_integration_classifies_organization_not_found_on_token_routes() {
    let (server, _directory, credential) = prepared(vec![
        serving_tokens(),
        problem("404 Not Found", 404, "not-found"),
    ]);
    let output = org(&server, &credential, &["show", "mergify", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json_output(&output)["outcome"], "organization_not_found");
    assert_eq!(sent(server), [READ_SERVED, LIST_ACME_TOKENS]);
}
