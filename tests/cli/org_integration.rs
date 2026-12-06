//! Organization token credentials and host credential declarations under `useful org credential`.

use super::*;

use super::grant::{
    NEW_RUNNER_ID, ORGANIZATION_ID, READ_SERVED, RUNNER_ID, SENTINEL, TOKEN, deleted, json_output,
    prepared, private_file, problem, registration, registrations, request_body, stderr,
};

const KNOWN_TOKEN: &str = "openai-known-org-token-1c2d";
const TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abc";
const EXAMPLE_TOKEN_TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
const PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const OTHER_PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abd";
pub(super) const OTHER_PRINCIPAL_NAME: &str = "Grace Hopper";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abd";
const LINEAR_CONNECTION_ID: &str = "lcn_01k0z6r1w8f4jy2m7q9v3x5abc";

pub(super) const LIST_ACME_TOKENS: &str =
    "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1";
/// The organization's secrets, which `list` reads after its tokens.
pub(super) const LIST_ACME_SECRETS: &str =
    "GET /api/v1/organizations/acme/secrets?limit=200 HTTP/1.1";
const STORE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/token-credentials HTTP/1.1";
const REVOKE_ACME_TOKEN: &str =
    "DELETE /api/v1/organizations/acme/token-credentials/itk_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
pub(super) const READ_ACME_DIRECTORY: &str =
    "GET /api/v1/organizations/acme/memberships?limit=200 HTTP/1.1";
pub(super) const LIST_ACME_INSTALLATIONS: &str =
    "GET /api/v1/organizations/acme/github/installations HTTP/1.1";
pub(super) const LIST_ACME_GITLAB: &str =
    "GET /api/v1/organizations/acme/integrations/gitlab?limit=100 HTTP/1.1";
pub(super) const LIST_ACME_LINEAR: &str =
    "GET /api/v1/organizations/acme/integrations/linear?limit=100 HTTP/1.1";
pub(super) const LIST_ACME_SLACK: &str =
    "GET /api/v1/organizations/acme/integrations/slack?limit=100 HTTP/1.1";
const LIST_RUNNERS_OF_ACME: &str =
    "GET /api/v1/organizations/acme/runner-registrations?limit=200 HTTP/1.1";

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
fn declare_without_yes_sends_nothing_where_it_cannot_ask() {
    for json in [false, true] {
        let (server, _directory, credential) = prepared(vec![build_1_registration()]);
        let mut args = vec!["declare", "bedrock", "--runner", "build-1"];
        if json {
            args.push("--json");
        }
        let refused = org(&server, &credential, &args);
        assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
        assert!(refused.stdout.is_empty(), "{refused:?}");
        let diagnostic = stderr(&refused);
        for term in ["--yes", RUNNER_ID] {
            assert!(diagnostic.contains(term), "{diagnostic}");
        }
        // The runner is resolved for the statement, and no declaration is sent.
        assert_eq!(sent(server), [LIST_RUNNERS_OF_ACME]);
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
fn disconnect_revokes_the_organizations_token() {
    let (server, _directory, credential) =
        prepared(vec![serving_tokens(), tokens(&[acme_openai(1)]), deleted()]);
    let output = org(
        &server,
        &credential,
        &["disconnect", "openai", "--yes", "--json"],
    );
    assert_eq!(
        sent(server),
        [READ_SERVED, LIST_ACME_TOKENS, REVOKE_ACME_TOKEN]
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let document = json_output(&output);
    assert_eq!(document["outcome"], "revoked", "{document}");
    assert_eq!(document["owner"], "organization", "{document}");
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
        tokens(&[acme_openai(1)]),
        forbidden(),
        serving_tokens(),
        tokens(&[]),
        empty_list(),
        // Look for an OAuth credential even for a name that is not a served token service.
        serving_tokens(),
        empty_list(),
    ]);
    let refused = [
        org(&server, &credential, &["disconnect", "openai", "--yes"]),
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

pub(super) fn empty_list() -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": []}))
}

fn assert_no_authorization_line(text: &str) {
    assert!(
        !text
            .lines()
            .any(|line| line.trim_start().starts_with("authorization:")),
        "{text}"
    );
}

#[test]
fn list_prints_connections_then_tokens_and_host_credentials_without_authorizations() {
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
    assert!(item.get("authorizations").is_none(), "{item}");
    let token = &document["tokenCredentials"][0];
    assert_eq!(token["id"], EXAMPLE_TOKEN_TOKEN_ID, "{document}");
    assert_eq!(token["owner"], "organization", "{document}");
    assert_eq!(token["connectedByName"], OTHER_PRINCIPAL_NAME, "{document}");
    assert_eq!(token["organization"]["slug"], "acme", "{document}");
    assert!(token.get("nextAction").is_none(), "{token}");
    assert!(token.get("authorizations").is_none(), "{token}");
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

    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let text = String::from_utf8(human.stdout).unwrap();
    let at = |needle: &str| {
        text.lines()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("{needle} not in\n{text}"))
    };
    assert!(at(INSTALLATION_ID) < at(EXAMPLE_TOKEN_TOKEN_ID), "{text}");
    assert_no_authorization_line(&text);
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
fn show_shows_the_organizations_token_or_a_connection_without_authorizations() {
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

    assert!(
        document["credential"].get("authorizations").is_none(),
        "{document}"
    );

    let linear = || json_http_response("200 OK", super::connection::connection());
    let (server, _directory, credential) = prepared(vec![linear(), linear()]);
    let json = org(
        &server,
        &credential,
        &["show", LINEAR_CONNECTION_ID, "--json"],
    );
    let human = org(&server, &credential, &["show", LINEAR_CONNECTION_ID]);
    let expected = format!(
        "GET /api/v1/organizations/acme/integrations/linear/{LINEAR_CONNECTION_ID} HTTP/1.1"
    );
    assert_eq!(sent(server), [expected.clone(), expected]);
    assert_eq!(json.status.code(), Some(0), "{}", stderr(&json));
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let document = one_document(&json);
    assert_eq!(
        document["integrationId"], LINEAR_CONNECTION_ID,
        "{document}"
    );
    assert!(document.get("authorizations").is_none(), "{document}");
    assert_no_authorization_line(&String::from_utf8(human.stdout).unwrap());
}

#[test]
fn list_and_show_omit_connection_and_token_authorizations() {
    let token_page = || tokens(&[acme_openai(1)]);
    let list = || {
        vec![
            installations_in(&["active"]),
            empty_list(),
            empty_list(),
            empty_list(),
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
    let requests = sent(server);
    assert!(
        !requests
            .iter()
            .any(|request| request.contains("/integration-authorizations")),
        "{requests:?}"
    );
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
        assert_no_authorization_line(&shown);
    }
    let list = one_document(&json_list);
    let connection = one_document(&json_connection);
    let token = json_output(&json_token);
    assert_eq!(list["items"][0]["id"], INSTALLATION_ID, "{list}");
    assert_eq!(
        connection["installation"]["id"], INSTALLATION_ID,
        "{connection}"
    );
    assert_eq!(list["tokenCredentials"][0]["id"], TOKEN_ID, "{list}");
    assert_eq!(token["credential"]["id"], TOKEN_ID, "{token}");
    for credential in [
        &list["items"][0],
        &list["tokenCredentials"][0],
        &connection,
        &token["credential"],
    ] {
        assert!(credential.get("authorizations").is_none(), "{credential}");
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
