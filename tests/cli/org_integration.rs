//! `useful org credential` acting on the organization's token of a token service and on a
//! runner's authorization for one of the organization's connections. The
//! connection cases themselves are in `connection`, `github` and `gitlab`.

use super::*;

use super::grant::{
    ALPHA, BRAVO, CHARLIE, ENDED_RUNNER_ID, LIST_ACME_RUNNERS, LIST_EVERY_KIND, NEW_RUNNER_ID,
    OAUTH_GRANT_ID, ORGANIZATION_ID, Opener, Place, READ_SERVED, RUNNER_ID, SENTINEL, TOKEN,
    assert_stated_by_the_refusal, deleted, json_output, oauth_grant, on_terminal, opener_command,
    organization, page, prepared, private_file, problem, registration, registrations, request_body,
    run_grant, statement, stderr,
};

use super::runner_administration::{POOL_ID, pool_list_body};

const KNOWN_TOKEN: &str = "openai-known-org-token-1c2d";
const TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abc";
const EXAMPLE_TOKEN_TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
const PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const OTHER_PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abd";
pub(super) const OTHER_PRINCIPAL_NAME: &str = "Grace Hopper";
const CONNECTION_AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abd";
const LINEAR_CONNECTION_ID: &str = "lcn_01k0z6r1w8f4jy2m7q9v3x5abc";
const NEW_AUTHORIZATION_ID: &str = "ita_01k0z6r1w8f4jy2m7q9v3x5abf";

pub(super) const LIST_ACME_TOKENS: &str =
    "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1";
/// The organization's secrets, which `list` and `authorize --all` read after its tokens.
pub(super) const LIST_ACME_SECRETS: &str =
    "GET /api/v1/organizations/acme/secrets?limit=200 HTTP/1.1";
const STORE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/token-credentials HTTP/1.1";
const REVOKE_ACME_TOKEN: &str =
    "DELETE /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const AUTHORIZE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
const DEAUTHORIZE_ACME_TOKEN: &str = "DELETE /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations/ita_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
pub(super) const READ_ACME_DIRECTORY: &str =
    "GET /api/v1/organizations/acme/memberships?limit=200 HTTP/1.1";
const LIST_MEMBER_TOKENS: &str = "GET /api/v1/me/token-credentials?limit=200 HTTP/1.1";
const AUTHORIZE_MEMBER_TOKEN: &str =
    "POST /api/v1/me/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
pub(super) const LIST_ACME_INSTALLATIONS: &str =
    "GET /api/v1/organizations/acme/github/installations HTTP/1.1";
pub(super) const LIST_ACME_GITLAB: &str =
    "GET /api/v1/organizations/acme/integrations/gitlab?limit=100 HTTP/1.1";
pub(super) const LIST_ACME_LINEAR: &str =
    "GET /api/v1/organizations/acme/integrations/linear?limit=100 HTTP/1.1";
pub(super) const LIST_ACME_SLACK: &str =
    "GET /api/v1/organizations/acme/integrations/slack?limit=100 HTTP/1.1";
const LIST_ACME_AUTHORIZATIONS: &str =
    "GET /api/v1/organizations/acme/integration-authorizations?limit=200 HTTP/1.1";
const AUTHORIZE_ACME_CONNECTION: &str =
    "POST /api/v1/organizations/acme/integration-authorizations HTTP/1.1";
const LIST_ACME_CONNECTION_AUTHORIZATIONS: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&provider=github&integrationId=ghi_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&runnerId=rnr_01k0z6r1w8f4jy2m7q9v3x5abc&provider=github&integrationId=ghi_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const END_ACME_CONNECTION_AUTHORIZATION: &str = "DELETE /api/v1/organizations/acme/integration-authorizations/cna_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
pub(super) const LIST_RUNNERS_OF_ACME: &str =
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
            {"provider": "openai", "kind": "token", "displayName": "OpenAI"},
            {"provider": "example-token", "kind": "token", "displayName": "Example Token"},
            {"provider": "anthropic", "kind": "token", "displayName": "Anthropic"}
        ]}),
    )
}

/// Acme's `openai` token at `version`, authorized for charlie, carrying in a member no model
/// names what no answer may carry.
fn acme_openai(version: i64) -> serde_json::Value {
    serde_json::json!({
        "id": TOKEN_ID,
        "provider": "openai",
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

/// Acme's `example-token` token, which another member connected.
pub(super) fn acme_example_token() -> serde_json::Value {
    serde_json::json!({
        "id": EXAMPLE_TOKEN_TOKEN_ID,
        "provider": "example-token",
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
    let mut token = acme_openai(1);
    token["provider"] = serde_json::json!("anthropic");
    token["state"] = serde_json::json!("needs_attention");
    token["reason"] = serde_json::json!("refused");
    token
}

fn tokens(items: &[serde_json::Value]) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

/// The answer to a store of acme's `openai` token, which echoes the request's key.
fn stored(status: &str, version: i64) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&acme_openai(version)).unwrap(),
    )
}

/// Acme's directory: the member who connected its Example Token token.
pub(super) fn directory() -> Vec<u8> {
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
pub(super) const LIST_ACME_HOST_CREDENTIALS: &str =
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
    let file = private_file(directory.path(), "openai.token", KNOWN_TOKEN.as_bytes());
    let file = file.to_str().unwrap();

    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[]),
        stored("201 Created", 1),
    ]);
    let connected = org(
        &server,
        &credential,
        &["connect", "openai", "--from-file", file, "--json"],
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
        serde_json::json!({"provider": "openai", "token": KNOWN_TOKEN})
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
        &["connect", "openai", "--from-file", file],
    );
    assert_eq!(
        sent(server),
        [READ_SERVED, LIST_ACME_TOKENS, STORE_ACME_TOKEN]
    );
    assert_eq!(forbidden.status.code(), Some(1));
    assert!(forbidden.stdout.is_empty());

    // A token the organization holds is refused before any token is read, naming `reconnect`.
    let (server, _credentials, credential) =
        prepared(vec![serving_tokens(), tokens(&[acme_openai(1)])]);
    let held = run_with_input(
        &server,
        &credential,
        &["connect", "openai"],
        KNOWN_TOKEN.as_bytes(),
    );
    assert_eq!(sent(server), [READ_SERVED, LIST_ACME_TOKENS]);
    assert_eq!(held.status.code(), Some(2));
    assert!(held.stdout.is_empty());
    assert!(
        stderr(&held).contains("useful org credential reconnect openai"),
        "{}",
        stderr(&held)
    );

    // `reconnect` stores the next version, which keeps the record's ID.
    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[acme_openai(1)]),
        stored("200 OK", 2),
    ]);
    let replaced = org(
        &server,
        &credential,
        &["reconnect", "openai", "--from-file", file, "--json"],
    );
    let requests = server.finish();
    assert_eq!(replaced.status.code(), Some(0), "{}", stderr(&replaced));
    assert_eq!(
        body(&requests[2]),
        serde_json::json!({"provider": "openai", "token": KNOWN_TOKEN, "replace": true})
    );

    // `reconnect` makes no token: a service the organization holds none of is `connect`'s.
    let (server, _credentials, credential) = prepared(vec![
        serving_tokens(),
        tokens(&[]),
        tokens(&[]),
        serving_tokens(),
        tokens(&[]),
        tokens(&[]),
    ]);
    let not_held = org(
        &server,
        &credential,
        &["reconnect", "openai", "--from-file", file, "--json"],
    );
    let not_held_human = org(
        &server,
        &credential,
        &["reconnect", "openai", "--from-file", file],
    );
    assert_eq!(
        sent(server),
        [
            READ_SERVED,
            LIST_ACME_TOKENS,
            "GET /api/v1/organizations/acme/provider-credentials?limit=200 HTTP/1.1",
            READ_SERVED,
            LIST_ACME_TOKENS,
            "GET /api/v1/organizations/acme/provider-credentials?limit=200 HTTP/1.1",
        ]
    );
    assert_eq!(not_held.status.code(), Some(1), "{}", stderr(&not_held));
    assert_eq!(one_document(&not_held)["outcome"], "credential_not_found");
    assert_eq!(not_held_human.status.code(), Some(1));
    assert!(
        stderr(&not_held_human).contains("useful org credential connect openai"),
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
    for name in ["github", "openai", "example-token"] {
        assert!(
            stderr(&unserved).contains(name),
            "{name}: {}",
            stderr(&unserved)
        );
    }
    let (server, _credentials, credential) = prepared(vec![]);
    for args in [
        &["connect", "github", "--from-file", file][..],
        &["connect", "openai", "--installation", "713"],
        &["connect", "codex"],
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

    // A consent's wait takes --timeout and a token has none, so the option is refused once the
    // name is read as a held token, and no token is read.
    let (server, _credentials, credential) =
        prepared(vec![serving_tokens(), tokens(&[acme_openai(1)])]);
    let output = org(
        &server,
        &credential,
        &["reconnect", "openai", "--timeout", "30s"],
    );
    assert_eq!(sent(server), [READ_SERVED, LIST_ACME_TOKENS]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("--timeout"), "{}", stderr(&output));
}

#[test]
fn each_leaf_acts_on_the_organizations_token_through_its_routes() {
    let held = || tokens(&[acme_openai(1)]);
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
            registration(ALPHA, "unreachable", "enabled"),
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
        // --all ranges over the organization's tokens and its secrets, of which it holds none.
        tokens(&[acme_example_token()]),
        tokens(&[]),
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
            let mut token = acme_openai(1);
            token["owner"] = "member".into();
            token["audience"] = "owner_runs".into();
            token.as_object_mut().unwrap().remove("organizationId");
            token
        }]),
        token_authorized(NEW_RUNNER_ID),
        serving_tokens(),
        held(),
    ]);
    let revoked = org(
        &server,
        &credential,
        &["disconnect", "openai", "--yes", "--json"],
    );
    let authorized_run = org(
        &server,
        &credential,
        &["authorize", "openai", "--runner", NEW_RUNNER_ID, "--yes"],
    );
    let deauthorized = org(
        &server,
        &credential,
        &[
            "deauthorize",
            "openai",
            "--runner",
            RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    let offered = org(&server, &credential, &["authorize", "openai", "--json"]);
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
        &["authorize", "openai", "--runner", NEW_RUNNER_ID, "--yes"],
    );
    // Without --yes and with --runner, only reads are sent.
    let refusal = org(
        &server,
        &credential,
        &["authorize", "openai", "--runner", NEW_RUNNER_ID],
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
            LIST_ACME_SECRETS,
            "POST /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abd/authorizations HTTP/1.1",
            LIST_EVERY_KIND,
            READ_SERVED,
            LIST_MEMBER_TOKENS,
            AUTHORIZE_MEMBER_TOKEN,
            READ_SERVED,
            LIST_ACME_TOKENS,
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
        document["tokenCredentials"][0]["credentialId"], EXAMPLE_TOKEN_TOKEN_ID,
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
    const LIST_ACME_OAUTH: &str =
        "GET /api/v1/organizations/acme/provider-credentials?limit=200 HTTP/1.1";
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
        tokens(&[acme_openai(1)]),
        forbidden(),
        serving_tokens(),
        tokens(&[]),
        no_authorizations(),
        // Look for an OAuth credential even for a name that is not a served token service.
        serving_tokens(),
        no_authorizations(),
    ]);
    let refused = [
        org(&server, &credential, &["disconnect", "openai", "--yes"]),
        org(
            &server,
            &credential,
            &["authorize", "openai", "--runner", NEW_RUNNER_ID, "--yes"],
        ),
        org(
            &server,
            &credential,
            &["deauthorize", "openai", "--runner", RUNNER_ID, "--yes"],
        ),
        org(
            &server,
            &credential,
            &["authorize", "--all", "--runner", NEW_RUNNER_ID, "--yes"],
        ),
        org(&server, &credential, &["disconnect", "openai", "--yes"]),
    ];
    let missing = org(&server, &credential, &["show", "openai", "--json"]);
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
            LIST_ACME_OAUTH,
            READ_SERVED,
            LIST_ACME_OAUTH,
        ]
    );
    assert_eq!(typo.status.code(), Some(1), "{}", stderr(&typo));
    assert_eq!(json_output(&typo)["outcome"], "credential_not_found");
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
/// `connection_id`, with the installation's scope, carrying in members no model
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
        "runnerId": runner_id,
        "runnerName": "bravo",
        "integrationId": connection_id,
        "integrationAccount": "acme",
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

const BEGIN_ACME_SETUP: &str = "POST /api/v1/organizations/acme/github/setup-sessions HTTP/1.1";
const READ_ACME_SETUP: &str =
    "GET /api/v1/organizations/acme/github/setup-sessions/ghs_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const COMPLETE_ACME_SETUP: &str = "POST /api/v1/organizations/acme/github/setup-sessions/ghs_01k0z6r1w8f4jy2m7q9v3x5abc/completion HTTP/1.1";

/// The sole active installation is acme's installation on `globex`.
fn globex_reads() -> Vec<Vec<u8>> {
    vec![installations_in(&["disconnected", "active"])]
}

/// What Cloud answers of the authorization of acme's second installation, on `globex`.
fn globex_authorization(runs: &str) -> serde_json::Value {
    serde_json::json!({
        "integrationAccount": "globex",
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
fn installation_authorizations(runner_id: &str) -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [connection_authorization(
            runner_id,
            "github",
            INSTALLATION_ID
        )]}),
    )
}

pub(super) fn no_authorizations() -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": []}))
}

/// Runs `useful org credential LEAF args --org acme`.
fn authorization_command(
    leaf: &str,
    server: &ScriptedServer,
    credential: &Path,
    args: &[&str],
) -> Output {
    org(server, credential, &[&[leaf], args].concat())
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
            installation_authorizations(RUNNER_ID),
            serving_tokens(),
            tokens(&[acme_example_token(), refused_anthropic()]),
            tokens(&[]),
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
        LIST_ACME_SECRETS,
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
    assert!(authorization.get("projectId").is_none(), "{item}");
    assert!(authorization.get("projectName").is_none(), "{item}");
    assert_eq!(authorization["runnerId"], RUNNER_ID, "{item}");
    assert_eq!(
        authorization["scope"]["github"]["repositorySelection"],
        "selected"
    );
    // Its runs and the App it acts as.
    assert_eq!(authorization["runs"], "app", "{item}");
    assert!(authorization.get("repository").is_none(), "{item}");
    assert_eq!(
        authorization["scope"]["github"]["appSlug"],
        "useful-machinery"
    );
    let token = &document["tokenCredentials"][0];
    assert_eq!(token["id"], EXAMPLE_TOKEN_TOKEN_ID, "{document}");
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
        at(CONNECTION_AUTHORIZATION_ID) < at(EXAMPLE_TOKEN_TOKEN_ID),
        "{text}"
    );
    assert!(
        at(EXAMPLE_TOKEN_TOKEN_ID) < at(HOST_CREDENTIAL_ID),
        "{text}"
    );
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
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("useful-machinery"))
            .count(),
        1,
        "{text}"
    );
    assert!(
        !text.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("project:") || line.starts_with("repository:")
        }),
        "{text}"
    );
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
    assert_eq!(document["secrets"], serde_json::json!([]));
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
        tokens(&[acme_openai(1), acme_example_token()]),
        directory(),
    ]);
    let shown = org(&server, &credential, &["show", "example-token", "--json"]);
    assert_eq!(
        sent(server),
        [READ_SERVED, LIST_ACME_TOKENS, READ_ACME_DIRECTORY]
    );
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let document = json_output(&shown);
    assert_eq!(document["outcome"], "shown", "{document}");
    assert_eq!(
        document["credential"]["id"], EXAMPLE_TOKEN_TOKEN_ID,
        "{document}"
    );
    assert_eq!(
        document["credential"]["connectedByName"], OTHER_PRINCIPAL_NAME,
        "{document}"
    );

    // The authorization stays visible when the provider could not be read for its scope.
    let mut linear = connection_authorization(RUNNER_ID, "linear", LINEAR_CONNECTION_ID);
    linear["scope"] = serde_json::json!({"state": "unavailable"});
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
    let authorization = &document["authorizations"][0];
    for retired in ["projectId", "projectName", "repository"] {
        assert!(authorization.get(retired).is_none(), "{authorization}");
    }
}

const LIST_ACME_POOLS: &str = "GET /api/v1/organizations/acme/runner-pools?limit=200 HTTP/1.1";
const LIST_ACME_POOL_AUTHORIZATIONS: &str = "GET /api/v1/organizations/acme/integration-authorizations?limit=200&runnerPoolId=rpl_01k0z6r1w8f4jy2m7q9v3x5abc&provider=github&integrationId=ghi_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";

fn pool_list() -> Vec<u8> {
    json_http_response("200 OK", pool_list_body())
}

fn for_builders(mut authorization: serde_json::Value) -> serde_json::Value {
    let target = authorization.as_object_mut().unwrap();
    target.remove("runnerId");
    target.remove("runnerName");
    authorization["runnerPoolId"] = POOL_ID.into();
    authorization["runnerPoolName"] = "builders".into();
    authorization["runners"] =
        serde_json::json!([{"runnerId": RUNNER_ID, "runnerName": "pool-builder-one"}]);
    authorization
}

fn builders_connection_authorization() -> serde_json::Value {
    for_builders(connection_authorization(
        RUNNER_ID,
        "github",
        INSTALLATION_ID,
    ))
}

fn created_authorization(authorization: &serde_json::Value) -> Vec<u8> {
    http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(authorization).unwrap(),
    )
}

#[test]
fn authorization_targets_a_named_pool_for_integrations_and_tokens() {
    let held = acme_openai(1);
    let mut pool_authorization = for_builders(held["authorizations"][0].clone());
    pool_authorization["id"] = NEW_AUTHORIZATION_ID.into();
    let mut authorized = held.clone();
    authorized["authorizations"]
        .as_array_mut()
        .unwrap()
        .push(pool_authorization.clone());
    let (server, _directory, credential) = prepared(vec![
        pool_list(),
        installations_in(&["active"]),
        created_authorization(&builders_connection_authorization()),
        pool_list(),
        serving_tokens(),
        tokens(std::slice::from_ref(&held)),
        created_authorization(&pool_authorization),
        pool_list(),
        installations_in(&["active"]),
        json_http_response(
            "200 OK",
            serde_json::json!({"items": [builders_connection_authorization()]}),
        ),
        deleted(),
        pool_list(),
        serving_tokens(),
        tokens(&[authorized]),
        deleted(),
    ]);
    for (leaf, service) in [
        ("authorize", "github"),
        ("authorize", "openai"),
        ("deauthorize", "github"),
        ("deauthorize", "openai"),
    ] {
        let output = authorization_command(
            leaf,
            &server,
            &credential,
            &[service, "--pool", "builders", "--yes", "--json"],
        );
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(stderr(&output).contains("builders"), "{}", stderr(&output));
        if leaf == "authorize" {
            assert!(
                stderr(&output).contains("without further approval"),
                "{}",
                stderr(&output)
            );
        }
        // A stored token leaves a running assignment at its refresh. Only an installation
        // token already issued outlives the authorization.
        assert_eq!(
            stderr(&output).contains("next refresh"),
            (leaf, service) == ("deauthorize", "openai"),
            "{}",
            stderr(&output)
        );
        assert_eq!(
            stderr(&output).contains("until it expires"),
            (leaf, service) == ("deauthorize", "github"),
            "{}",
            stderr(&output)
        );
    }
    let requests = server.finish();
    let end_pool_token = format!(
        "DELETE /api/v1/organizations/acme/token-credentials/{TOKEN_ID}/authorizations/{NEW_AUTHORIZATION_ID} HTTP/1.1"
    );
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [
            LIST_ACME_POOLS,
            LIST_ACME_INSTALLATIONS,
            AUTHORIZE_ACME_CONNECTION,
            LIST_ACME_POOLS,
            READ_SERVED,
            LIST_ACME_TOKENS,
            AUTHORIZE_ACME_TOKEN,
            LIST_ACME_POOLS,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_POOL_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_POOLS,
            READ_SERVED,
            LIST_ACME_TOKENS,
            end_pool_token.as_str(),
        ]
    );
    for index in [2, 6] {
        let request = body(&requests[index]);
        assert_eq!(request["runnerPoolId"], POOL_ID, "{request}");
        assert!(request.get("runnerId").is_none(), "{request}");
    }
}

#[test]
fn pool_authorization_requires_an_unambiguous_target_and_confirmation() {
    let (server, _directory, credential) = prepared(Vec::new());
    for args in [
        vec![
            "authorize",
            "github",
            "--pool",
            "builders",
            "--runner",
            RUNNER_ID,
            "--yes",
        ],
        vec!["authorize", "--all", "--pool", "builders", "--yes"],
        vec![
            "deauthorize",
            "github",
            "--pool",
            "builders",
            "--runner",
            RUNNER_ID,
            "--yes",
        ],
        vec!["authorize", "github", "--pool", "builders"],
        vec!["authorize", "mergify", "--pool", "builders"],
        vec!["deauthorize", "github", "--pool", "builders"],
        vec!["deauthorize", "mergify", "--pool", "builders"],
    ] {
        let output = org(&server, &credential, &args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        if args.last() == Some(&"builders") {
            assert!(stderr(&output).contains("--yes"), "{}", stderr(&output));
            assert!(stderr(&output).contains("builders"), "{}", stderr(&output));
            assert_eq!(
                stderr(&output).contains("until it expires"),
                args[..2] == ["deauthorize", "github"],
                "{}",
                stderr(&output)
            );
        }
    }
    assert!(sent(server).is_empty());
}

#[test]
fn list_and_show_include_pool_names_and_current_runners() {
    let connection_page = || {
        json_http_response(
            "200 OK",
            serde_json::json!({"items": [builders_connection_authorization()]}),
        )
    };
    let token_page = || {
        let mut token = acme_openai(1);
        token["authorizations"][0] = for_builders(token["authorizations"][0].clone());
        tokens(&[token])
    };
    let list = || {
        vec![
            installations_in(&["active"]),
            no_authorizations(),
            no_authorizations(),
            no_authorizations(),
            connection_page(),
            serving_tokens(),
            token_page(),
            tokens(&[]),
            directory(),
            host_credentials(&[]),
        ]
    };
    let show_connection = || {
        let mut installation = super::github::installation_body("active");
        installation["id"] = INSTALLATION_ID.into();
        installation["providerAccountLogin"] = "acme".into();
        vec![
            installations_in(&["active"]),
            connection_page(),
            json_http_response(
                "200 OK",
                serde_json::json!({"installation": installation, "items": []}),
            ),
        ]
    };
    let (server, _directory, credential) = prepared(
        [
            list(),
            list(),
            show_connection(),
            show_connection(),
            vec![serving_tokens(), token_page(), directory()],
            vec![serving_tokens(), token_page(), directory()],
        ]
        .concat(),
    );
    let human_list = org(&server, &credential, &["list"]);
    let json_list = org(&server, &credential, &["list", "--json"]);
    let human_connection = org(&server, &credential, &["show", "github"]);
    let json_connection = org(&server, &credential, &["show", "github", "--json"]);
    let human_token = org(&server, &credential, &["show", "openai"]);
    let json_token = org(&server, &credential, &["show", "openai", "--json"]);
    for output in [
        &human_list,
        &json_list,
        &human_connection,
        &json_connection,
        &human_token,
        &json_token,
    ] {
        assert_eq!(output.status.code(), Some(0), "{}", stderr(output));
    }
    for output in [&human_list, &human_connection, &human_token] {
        let shown = String::from_utf8_lossy(&output.stdout);
        assert!(
            shown.contains("builders") && shown.contains("pool-builder-one"),
            "{shown}"
        );
    }
    let list = one_document(&json_list);
    let connection = one_document(&json_connection);
    let token = json_output(&json_token);
    for authorization in [
        &list["items"][0]["authorizations"][0],
        &list["tokenCredentials"][0]["authorizations"][0],
        &connection["authorizations"][0],
        &token["credential"]["authorizations"][0],
    ] {
        assert_eq!(authorization["runnerPoolId"], POOL_ID, "{authorization}");
        assert!(authorization.get("runnerId").is_none(), "{authorization}");
        assert_eq!(
            authorization["runners"],
            serde_json::json!([{"runnerId": RUNNER_ID, "runnerName": "pool-builder-one"}]),
            "{authorization}"
        );
    }
    server.finish();
}

#[test]
fn authorize_github_uses_the_sole_active_installation() {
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
    let json = authorization_command(
        "authorize",
        &server,
        &credential,
        &[&all[..], &["--json"]].concat(),
    );
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    let human = authorization_command("authorize", &server, &credential, &all);
    let app = authorization_command(
        "authorize",
        &server,
        &credential,
        &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
    );
    let other_runs = authorization_command(
        "authorize",
        &server,
        &credential,
        &[&all[..], &["--json"]].concat(),
    );
    let requests = server.finish();

    // The installation list supplies the only active installation.
    let one = [LIST_ACME_INSTALLATIONS, AUTHORIZE_ACME_CONNECTION];
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [one; 4].concat()
    );
    for (request, runs) in [
        (&requests[1], "all"),
        (&requests[3], "all"),
        (&requests[5], "app"),
        (&requests[7], "all"),
    ] {
        assert!(!header_value(request, "idempotency-key").is_empty());
        assert_eq!(
            body(request),
            serde_json::json!({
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
            "runnerId": NEW_RUNNER_ID,
            "runnerName": "bravo",
            "integrationId": OTHER_INSTALLATION_ID,
            "integrationAccount": "globex",
            "runs": "all",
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
        OTHER_INSTALLATION_ID,
        "contents",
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

    assert!(
        !report.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("project:") || line.starts_with("repository:")
        }),
        "{report}"
    );

    // The statement names the account and explains the repository scope.
    let stated = statement(&json, OTHER_INSTALLATION_ID);
    assert_eq!(stated, statement(&human, OTHER_INSTALLATION_ID));
    assert!(
        stated.iter().any(|line| line.contains("globex")),
        "no account in {stated:?}"
    );
    assert!(
        stated.iter().any(|line| line.contains("source repository")),
        "no repository scope in {stated:?}"
    );
}

#[test]
fn authorize_without_yes_reads_and_states_then_asks_on_a_terminal_or_refuses() {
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
    let off_terminal = authorization_command("authorize", &server, &credential, &args);
    let off_terminal_json = authorization_command(
        "authorize",
        &server,
        &credential,
        &[&args[..], &["--json"]].concat(),
    );
    let on_a_terminal =
        || org_on_terminal(&server, &credential, &[&["authorize"][..], &args].concat());
    let (accepted_shown, accepted) = on_terminal(on_a_terminal(), &[("[y/N]", "y\n")]);
    let (declined_shown, declined) = on_terminal(on_a_terminal(), &[("[y/N]", "n\n")]);
    let requests = server.finish();

    let reads = [LIST_ACME_INSTALLATIONS];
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

    // Off a terminal the command states and refuses, naming --yes and the account.
    for output in [&off_terminal, &off_terminal_json] {
        assert_eq!(output.status.code(), Some(2), "{}", stderr(output));
        assert!(output.stdout.is_empty(), "{}", stderr(output));
        let refusal = stderr(output);
        for named in ["--yes", "globex"] {
            assert!(refusal.contains(named), "{named} not in\n{refusal}");
        }
    }
    let stated = statement(&off_terminal, OTHER_INSTALLATION_ID);
    assert!(
        stated.iter().any(|line| line.contains("source repository")),
        "{stated:?}"
    );

    // On a terminal it states, then asks; yes authorizes, and any other answer sends nothing.
    assert_eq!(accepted.status.code(), Some(0), "{accepted_shown}");
    let repository = accepted_shown
        .find("source repository")
        .unwrap_or_else(|| panic!("the repository is not stated in\n{accepted_shown}"));
    assert!(
        repository < accepted_shown.find("[y/N]").unwrap(),
        "{accepted_shown}"
    );
    assert_eq!(body(&requests[3])["runs"], "app");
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
fn authorize_takes_the_one_active_connection_or_the_one_named() {
    let (server, _directory, credential) = prepared(vec![
        linear_connections_in(true),
        linear_connections_in(true),
        linear_connections_in(true),
        connection_authorized_as(
            NEW_RUNNER_ID,
            "lcn_01k0z6r1w8f4jy2m7q9v3x5abd",
            &serde_json::json!({"provider": "linear"}),
        ),
        linear_connections_in(false),
        linear_connections_in(false),
    ]);
    let linear = |integration: &str, args: &[&str]| {
        authorization_command(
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
fn authorize_github_requires_a_choice_between_active_installations() {
    let (server, _directory, credential) = prepared(vec![
        installations_in(&["active", "active"]),
        installations_in(&["active", "active"]),
        connection_authorized_as(
            NEW_RUNNER_ID,
            OTHER_INSTALLATION_ID,
            &globex_authorization("app"),
        ),
        installations_in(&["disconnected", "revoked"]),
    ]);
    let authorize = |integration, output| {
        authorization_command(
            "authorize",
            &server,
            &credential,
            &[integration, "--runner", NEW_RUNNER_ID, "--yes", output],
        )
    };
    let required = authorize("github", "--json");
    let named = authorize(OTHER_INSTALLATION_ID, "--json");
    let none = authorize("github", "--json");
    assert_eq!(required.status.code(), Some(2), "{}", stderr(&required));
    assert_eq!(named.status.code(), Some(0), "{}", stderr(&named));
    assert_eq!(none.status.code(), Some(1), "{}", stderr(&none));
    let requests = server.finish();
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_INSTALLATIONS,
            AUTHORIZE_ACME_CONNECTION,
            LIST_ACME_INSTALLATIONS,
        ]
    );
    let document = json_output(&required);
    assert_eq!(document["outcome"], "integration_required");
    assert_eq!(
        document["integrations"],
        serde_json::json!([
            {"id": INSTALLATION_ID, "account": "acme"},
            {"id": OTHER_INSTALLATION_ID, "account": "globex"}
        ])
    );
    assert_eq!(body(&requests[2])["integrationId"], OTHER_INSTALLATION_ID);
    assert_eq!(json_output(&none)["outcome"], "integration_not_found");
}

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

/// `useful org credential authorize ghi_ID --runner RUNNER --runs all args` on a terminal.
fn authorize_on_terminal(server: &ScriptedServer, credential: &Path, args: &[&str]) -> Command {
    org_on_terminal(
        server,
        credential,
        &[
            &[
                "authorize",
                OTHER_INSTALLATION_ID,
                "--runner",
                NEW_RUNNER_ID,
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
fn authorize_on_a_terminal_sets_up_an_unready_installation_and_then_authorizes() {
    use super::github::{requests_on, unverified_read, verified};
    for (state, proven) in [("active", false), ("disconnected", true)] {
        let (server, _directory, credential) = prepared(
            [
                vec![with_globex(state, proven)],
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
        assert_eq!(completed_installation(&requests[5]), GLOBEX_GITHUB_ID);
        assert_eq!(
            body(&requests[6]),
            serde_json::json!({
                "runnerId": NEW_RUNNER_ID,
                "provider": "github",
                "integrationId": OTHER_INSTALLATION_ID,
                "runs": "all"
            })
        );
        // The offer names the organization and the installation's account.
        let offer = question(&shown);
        assert!(offer.contains("acme"), "{offer}");
        assert!(offer.contains("globex"), "{offer}");
        // The statement of what the authorization reaches comes after the setup.
        let stated = shown
            .rfind("source repository")
            .unwrap_or_else(|| panic!("nothing stated in\n{shown}"));
        assert!(shown.find("[y/N]").unwrap() < stated, "{shown}");
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(report.contains(CONNECTION_AUTHORIZATION_ID), "{report}");
    }
}

#[test]
fn authorize_ends_with_the_setups_outcome_where_the_setup_does_not_complete() {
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
            prepared([vec![with_globex(state, proven)], setup.clone()].concat());
        let (shown, output) = on_terminal(
            authorize_on_terminal(&server, &credential, &["--yes"]),
            &[("[y/N]", "y\n")],
        );
        assert_eq!(output.status.code(), Some(1), "{outcome}: {shown}");
        assert_eq!(
            sent(server),
            [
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
fn authorize_reports_an_unready_installation_where_the_offer_is_declined_or_not_made() {
    for (state, proven, outcome) in [
        ("active", false, "integration_unverified"),
        ("disconnected", true, "integration_inactive"),
    ] {
        let (server, _directory, credential) =
            prepared((0..4).map(|_| with_globex(state, proven)).collect());
        let (declined_shown, declined) = on_terminal(
            authorize_on_terminal(&server, &credential, &[]),
            &[("[y/N]", "n\n")],
        );
        let (json_shown, json_on_terminal) = on_terminal(
            authorize_on_terminal(&server, &credential, &["--json"]),
            &[],
        );
        let args = [
            OTHER_INSTALLATION_ID,
            "--runner",
            NEW_RUNNER_ID,
            "--runs",
            "all",
        ];
        let off_terminal = authorization_command("authorize", &server, &credential, &args);
        let off_terminal_json = authorization_command(
            "authorize",
            &server,
            &credential,
            &[&args[..], &["--json"]].concat(),
        );
        // Nothing but the reads: no setup session begins.
        let reads = [LIST_ACME_INSTALLATIONS];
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
fn authorize_given_no_runner_names_those_without_an_authorization_there() {
    // Charlie holds the installation's authorization, so bravo and alpha are named.
    let (server, _directory, credential) = prepared(vec![
        installations_in(&["active"]),
        installation_authorizations(RUNNER_ID),
        registrations(&[
            registration(ALPHA, "unreachable", "enabled"),
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
    ]);
    let refused = authorization_command("authorize", &server, &credential, &["github", "--json"]);
    assert_eq!(
        sent(server),
        [
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_CONNECTION_AUTHORIZATIONS,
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
fn authorize_reports_each_of_clouds_refusals_with_its_own_outcome() {
    let refusals = [
        ("403 Forbidden", 403, "forbidden", "forbidden"),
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
        // A Cloud that rejects the new request shape, as earlier deployments do.
        ("400 Bad Request", 400, "bad-request", "invalid_input"),
    ];
    for (status, code, slug, outcome) in refusals {
        let (server, _directory, credential) = prepared(vec![
            installations_in(&["active"]),
            problem(status, code, slug),
            installations_in(&["active"]),
            problem(status, code, slug),
        ]);
        let json = authorization_command(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
        );
        let human = authorization_command(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes"],
        );
        // Each refusal answers the one request sent, which is never sent again.
        let one = [LIST_ACME_INSTALLATIONS, AUTHORIZE_ACME_CONNECTION];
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
            "already_authorized" => Some("useful org credential deauthorize ghi_"),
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
            installations_in(&["active"]),
            problem("404 Not Found", 404, "not-found"),
            organization_read,
        ]);
        let output = authorization_command(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
        );
        assert_eq!(
            sent(server),
            [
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
fn authorize_and_deauthorize_reject_project_before_any_request() {
    let (server, _directory, credential) = prepared(vec![]);
    for leaf in ["authorize", "deauthorize"] {
        for target in ["github", "openai"] {
            let output = org(
                &server,
                &credential,
                &[
                    leaf,
                    target,
                    "--runner",
                    RUNNER_ID,
                    "--yes",
                    "--project",
                    "website",
                ],
            );
            assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
            assert!(stderr(&output).contains("--project"), "{}", stderr(&output));
        }
    }
    assert!(sent(server).is_empty());
}

#[test]
fn authorize_rejects_runs_for_token_credentials_before_any_request() {
    let (server, _directory, credential) = prepared(vec![]);
    for target in ["mergify", "--all"] {
        let output = org(
            &server,
            &credential,
            &[
                "authorize",
                target,
                "--runner",
                RUNNER_ID,
                "--yes",
                "--runs",
                "all",
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(stderr(&output).contains("--runs"), "{}", stderr(&output));
    }
    assert!(sent(server).is_empty());
}

#[test]
fn deauthorize_ends_the_runners_authorization_found_in_the_organizations_list() {
    let (server, _directory, credential) = prepared(vec![
        installations_in(&["active"]),
        installation_authorizations(RUNNER_ID),
        deleted(),
        installations_in(&["active"]),
        installation_authorizations(RUNNER_ID),
        deleted(),
        // Repeated, the list holds none.
        installations_in(&["active"]),
        no_authorizations(),
        // Ended meanwhile: the route answers the authorization not found.
        installations_in(&["active"]),
        installation_authorizations(RUNNER_ID),
        problem("404 Not Found", 404, "integration-authorization-not-found"),
        // A connection named by its ID keeps that connection's alone.
        installation_authorizations(RUNNER_ID),
        deleted(),
        installations_in(&["active", "active"]),
    ]);
    let deauthorize =
        |args: &[&str]| authorization_command("deauthorize", &server, &credential, args);
    let json = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    let human = deauthorize(&["github", "--runner", RUNNER_ID, "--yes"]);
    let repeated = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    let ended = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    let named = deauthorize(&[INSTALLATION_ID, "--runner", RUNNER_ID, "--yes", "--json"]);
    let refusal = deauthorize(&["github", "--runner", RUNNER_ID]);
    let ambiguous = deauthorize(&["github", "--runner", RUNNER_ID, "--yes", "--json"]);
    assert_eq!(
        sent(server),
        [
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS,
            END_ACME_CONNECTION_AUTHORIZATION,
            LIST_ACME_INSTALLATIONS,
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
            "runnerId": RUNNER_ID,
            "runnerName": "bravo",
            "integrationId": INSTALLATION_ID,
            "integrationAccount": "acme"
        })
    );
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    assert!(!String::from_utf8_lossy(&human.stdout).contains("project:"));
    assert_eq!(named.status.code(), Some(0), "{}", stderr(&named));
    for output in [&repeated, &ended] {
        assert_eq!(output.status.code(), Some(1), "{}", stderr(output));
        assert_eq!(json_output(output)["outcome"], "authorization_not_found");
    }
    assert_eq!(ambiguous.status.code(), Some(2));
    assert_eq!(json_output(&ambiguous)["outcome"], "integration_required");
    assert_eq!(refusal.status.code(), Some(2));
    let stated = statement(&json, INSTALLATION_ID);
    assert_stated_by_the_refusal(&stated, &stderr(&refusal));
}

#[test]
fn deauthorize_refuses_project_scoped_authorizations_from_an_older_deployment() {
    let mut legacy = connection_authorization(RUNNER_ID, "github", INSTALLATION_ID);
    legacy["projectId"] = "prj_01k0z6r1w8f4jy2m7q9v3x5abc".into();
    legacy["projectName"] = "website".into();
    legacy["repository"] = "acme/website".into();
    let (server, _directory, credential) = prepared(vec![json_http_response(
        "200 OK",
        serde_json::json!({"items": [legacy]}),
    )]);
    let output = org(
        &server,
        &credential,
        &[
            "deauthorize",
            INSTALLATION_ID,
            "--runner",
            RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(json_output(&output)["outcome"], "invalid_response");
    assert_eq!(sent(server), [LIST_ACME_RUNNER_CONNECTION_AUTHORIZATIONS]);
}

#[test]
fn deauthorize_given_no_runner_names_those_that_hold_an_authorization_there() {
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
        installations_in(&["active"]),
        held,
        registrations(&[
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
        installations_in(&["active"]),
        no_authorizations(),
        installations_in(&["active"]),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
    let refused = authorization_command("deauthorize", &server, &credential, &["github", "--json"]);
    let none = authorization_command("deauthorize", &server, &credential, &["github", "--json"]);
    let forbidden =
        authorization_command("deauthorize", &server, &credential, &["github", "--json"]);
    assert_eq!(
        sent(server),
        [
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_CONNECTION_AUTHORIZATIONS,
            LIST_ACME_RUNNERS,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_CONNECTION_AUTHORIZATIONS,
            LIST_ACME_INSTALLATIONS,
            LIST_ACME_CONNECTION_AUTHORIZATIONS,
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
            installations_in(&["active"]),
            problem("409 Conflict", 409, slug),
        ]);
        let output = authorization_command(
            "authorize",
            &server,
            &credential,
            &["github", "--runner", NEW_RUNNER_ID, "--yes", "--json"],
        );
        assert_eq!(output.status.code(), Some(1), "{slug}: {output:?}");
        assert_eq!(json_output(&output)["outcome"], outcome, "{slug}");
        assert_eq!(
            sent(server),
            [LIST_ACME_INSTALLATIONS, AUTHORIZE_ACME_CONNECTION],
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
    let output = org(&server, &credential, &["show", "openai", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json_output(&output)["outcome"], "organization_not_found");
    assert_eq!(sent(server), [READ_SERVED, LIST_ACME_TOKENS]);
}
