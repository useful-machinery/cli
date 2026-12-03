//! `useful org credential` acting on the organization's secrets. Its token credentials and
//! connection authorizations are in `org_integration`.

use super::*;

use super::grant::{
    ALPHA, BRAVO, CHARLIE, ENDED_RUNNER_ID, LIST_ACME_RUNNERS, NEW_RUNNER_ID, ORGANIZATION_ID,
    READ_SERVED, RUNNER_ID, SENTINEL, TOKEN, assert_stated_by_the_refusal, deleted, json_output,
    predating_served, prepared, private_file, problem, registration, registrations, request_body,
    run_grant, statement, stderr,
};

const KNOWN_TOKEN: &str = "known-org-secret-value-1c2d";
const TOKEN_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_SECRET_ID: &str = "itk_01k0z6r1w8f4jy2m7q9v3x5abd";
const PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abd";
const OTHER_PRINCIPAL_NAME: &str = "Grace Hopper";
const PROJECT_ID: &str = "prj_01k0z6r1w8f4jy2m7q9v3x5abc";
const CONNECTION_AUTHORIZATION_ID: &str = "cna_01k0z6r1w8f4jy2m7q9v3x5abc";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abd";
const NEW_AUTHORIZATION_ID: &str = "ita_01k0z6r1w8f4jy2m7q9v3x5abf";

const LIST_ACME_TOKENS: &str = "GET /api/v1/organizations/acme/secrets?limit=200 HTTP/1.1";
/// The organization's token credentials and host credential declarations, which `list` and
/// `authorize --all` read beside its secrets.
const LIST_ACME_TOKEN_CREDENTIALS: &str =
    "GET /api/v1/organizations/acme/token-credentials?limit=200 HTTP/1.1";
const LIST_ACME_HOST_CREDENTIALS: &str =
    "GET /api/v1/organizations/acme/host-credentials?limit=200 HTTP/1.1";
const STORE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/secrets HTTP/1.1";
const REVOKE_ACME_TOKEN: &str =
    "DELETE /api/v1/organizations/acme/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const AUTHORIZE_ACME_TOKEN: &str = "POST /api/v1/organizations/acme/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
const DEAUTHORIZE_ACME_TOKEN: &str = "DELETE /api/v1/organizations/acme/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations/ita_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const READ_ACME_DIRECTORY: &str = "GET /api/v1/organizations/acme/memberships?limit=200 HTTP/1.1";
const LIST_MEMBER_TOKENS: &str = "GET /api/v1/me/secrets?limit=200 HTTP/1.1";
const AUTHORIZE_MEMBER_TOKEN: &str =
    "POST /api/v1/me/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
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

/// Acme's `DEPLOY_KEY` secret at `version`, authorized for charlie, carrying in a member no model
/// names what no answer may carry.
fn acme_secret(version: i64) -> serde_json::Value {
    serde_json::json!({
        "id": TOKEN_ID,
        "key": "DEPLOY_KEY",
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
        "value": SENTINEL
    })
}

/// Acme's `OTHER_KEY` secret, which another member connected.
fn acme_other_secret() -> serde_json::Value {
    serde_json::json!({
        "id": OTHER_SECRET_ID,
        "key": "OTHER_KEY",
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
        "value": SENTINEL
    })
}

fn tokens(items: &[serde_json::Value]) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

/// The answer to a store of acme's `DEPLOY_KEY` secret, which echoes the request's key.
fn stored(status: &str, version: i64) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&acme_secret(version)).unwrap(),
    )
}

/// Acme's directory: the member who connected its other secret.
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

#[test]
fn connect_stores_the_organizations_token_and_reconnect_stores_its_next_version() {
    let directory = tempfile::tempdir().unwrap();
    let file = private_file(
        directory.path(),
        "deploy-key.secret",
        KNOWN_TOKEN.as_bytes(),
    );
    let file = file.to_str().unwrap();

    let (server, _credentials, credential) = prepared(vec![tokens(&[]), stored("201 Created", 1)]);
    let connected = org(
        &server,
        &credential,
        &[
            "connect",
            "--secret",
            "DEPLOY_KEY",
            "--from-file",
            file,
            "--json",
        ],
    );
    let requests = server.finish();
    assert_eq!(connected.status.code(), Some(0), "{}", stderr(&connected));
    assert_eq!(
        requests
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect::<Vec<_>>(),
        [LIST_ACME_TOKENS, STORE_ACME_TOKEN]
    );
    assert_eq!(
        body(&requests[1]),
        serde_json::json!({"key": "DEPLOY_KEY", "value": KNOWN_TOKEN})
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
        tokens(&[]),
        problem("403 Forbidden", 403, "forbidden"),
    ]);
    let forbidden = org(
        &server,
        &credential,
        &["connect", "--secret", "DEPLOY_KEY", "--from-file", file],
    );
    assert_eq!(sent(server), [LIST_ACME_TOKENS, STORE_ACME_TOKEN]);
    assert_eq!(forbidden.status.code(), Some(1));
    assert!(forbidden.stdout.is_empty());

    // A token the organization holds is refused before any token is read, naming `reconnect`.
    let (server, _credentials, credential) = prepared(vec![tokens(&[acme_secret(1)])]);
    let held = run_with_input(
        &server,
        &credential,
        &["connect", "--secret", "DEPLOY_KEY"],
        KNOWN_TOKEN.as_bytes(),
    );
    assert_eq!(sent(server), [LIST_ACME_TOKENS]);
    assert_eq!(held.status.code(), Some(2));
    assert!(held.stdout.is_empty());
    assert!(
        stderr(&held).contains("useful org credential reconnect --secret DEPLOY_KEY"),
        "{}",
        stderr(&held)
    );

    // `reconnect` stores the next version, which keeps the record's ID.
    let (server, _credentials, credential) =
        prepared(vec![tokens(&[acme_secret(1)]), stored("200 OK", 2)]);
    let replaced = org(
        &server,
        &credential,
        &[
            "reconnect",
            "--secret",
            "DEPLOY_KEY",
            "--from-file",
            file,
            "--json",
        ],
    );
    let requests = server.finish();
    assert_eq!(replaced.status.code(), Some(0), "{}", stderr(&replaced));
    assert_eq!(
        body(&requests[1]),
        serde_json::json!({"key": "DEPLOY_KEY", "value": KNOWN_TOKEN, "replace": true})
    );

    // `reconnect` makes no token: a service the organization holds none of is `connect`'s.
    let (server, _credentials, credential) = prepared(vec![tokens(&[]), tokens(&[])]);
    let not_held = org(
        &server,
        &credential,
        &[
            "reconnect",
            "--secret",
            "DEPLOY_KEY",
            "--from-file",
            file,
            "--json",
        ],
    );
    let not_held_human = org(
        &server,
        &credential,
        &["reconnect", "--secret", "DEPLOY_KEY", "--from-file", file],
    );
    assert_eq!(sent(server), [LIST_ACME_TOKENS, LIST_ACME_TOKENS]);
    assert_eq!(not_held.status.code(), Some(1), "{}", stderr(&not_held));
    assert_eq!(one_document(&not_held)["outcome"], "credential_not_found");
    assert_eq!(not_held_human.status.code(), Some(1));
    assert!(
        stderr(&not_held_human).contains("useful org credential connect --secret DEPLOY_KEY"),
        "{}",
        stderr(&not_held_human)
    );
    let document = one_document(&replaced);
    assert_eq!(document["outcome"], "replaced", "{document}");
    assert_eq!(document["credential"]["id"], TOKEN_ID, "{document}");
    assert_eq!(document["credential"]["version"], 2, "{document}");

    let (server, _credentials, credential) = prepared(vec![]);
    for args in [
        &["connect", "github", "--from-file", file][..],
        &["connect", "--secret", "DEPLOY_KEY", "--installation", "713"],
        &["connect", "codex"],
        &["reconnect", "--secret", "DEPLOY_KEY", "--timeout", "30s"],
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
    let held = || tokens(&[acme_secret(1)]);
    let (server, _directory, credential) = prepared(vec![
        held(),
        deleted(),
        held(),
        token_authorized(NEW_RUNNER_ID),
        held(),
        deleted(),
        // No runner named: the organization's runners the token is not authorized for.
        held(),
        registrations(&[
            registration(ALPHA, "unreachable", "enabled"),
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
        // --all ranges over the organization's token credentials, of which it holds none, and
        // its secrets.
        tokens(&[]),
        tokens(&[acme_other_secret()]),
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
        tokens(&[{
            let mut token = acme_secret(1);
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
        &["disconnect", TOKEN_ID, "--yes", "--json"],
    );
    let authorized_run = org(
        &server,
        &credential,
        &[
            "authorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            NEW_RUNNER_ID,
            "--yes",
        ],
    );
    let deauthorized = org(
        &server,
        &credential,
        &[
            "deauthorize",
            TOKEN_ID,
            "--runner",
            RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    let offered = org(
        &server,
        &credential,
        &["authorize", "--secret", "DEPLOY_KEY", "--json"],
    );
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
        &[
            "authorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            NEW_RUNNER_ID,
            "--yes",
        ],
    );
    // Without --yes and with --runner, refused before anything is sent.
    let refusal = org(
        &server,
        &credential,
        &[
            "authorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            NEW_RUNNER_ID,
        ],
    );
    assert_eq!(
        sent(server),
        [
            LIST_ACME_TOKENS,
            REVOKE_ACME_TOKEN,
            LIST_ACME_TOKENS,
            AUTHORIZE_ACME_TOKEN,
            LIST_ACME_TOKENS,
            DEAUTHORIZE_ACME_TOKEN,
            LIST_ACME_TOKENS,
            LIST_ACME_RUNNERS,
            LIST_ACME_TOKEN_CREDENTIALS,
            LIST_ACME_TOKENS,
            "POST /api/v1/organizations/acme/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abd/authorizations HTTP/1.1",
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
        document["tokenCredentials"],
        serde_json::json!([]),
        "{document}"
    );
    assert_eq!(
        document["secrets"][0]["credentialId"], OTHER_SECRET_ID,
        "{document}"
    );
    assert_eq!(
        document["secrets"][0]["owner"], "organization",
        "{document}"
    );
    assert_eq!(
        document["secrets"][0]["outcome"], "authorized",
        "{document}"
    );
    assert_eq!(
        document["secrets"][0]["organizationId"], ORGANIZATION_ID,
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
        forbidden(),
        forbidden(),
        forbidden(),
        forbidden(),
        tokens(&[acme_secret(1)]),
        forbidden(),
        tokens(&[]),
    ]);
    let refused = [
        org(
            &server,
            &credential,
            &["disconnect", "--secret", "DEPLOY_KEY", "--yes"],
        ),
        org(
            &server,
            &credential,
            &[
                "authorize",
                "--secret",
                "DEPLOY_KEY",
                "--runner",
                NEW_RUNNER_ID,
                "--yes",
            ],
        ),
        org(
            &server,
            &credential,
            &[
                "deauthorize",
                "--secret",
                "DEPLOY_KEY",
                "--runner",
                RUNNER_ID,
                "--yes",
            ],
        ),
        org(
            &server,
            &credential,
            &["authorize", "--all", "--runner", NEW_RUNNER_ID, "--yes"],
        ),
        org(
            &server,
            &credential,
            &["disconnect", "--secret", "DEPLOY_KEY", "--yes"],
        ),
    ];
    let missing = org(
        &server,
        &credential,
        &["show", "--secret", "DEPLOY_KEY", "--json"],
    );
    assert_eq!(
        sent(server),
        [
            LIST_ACME_TOKENS,
            LIST_ACME_TOKENS,
            LIST_ACME_TOKENS,
            // `--all` reads the organization's token credentials before its secrets.
            LIST_ACME_TOKEN_CREDENTIALS,
            LIST_ACME_TOKENS,
            REVOKE_ACME_TOKEN,
            LIST_ACME_TOKENS,
        ]
    );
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
/// `connection_id`, with the installation's scope, carrying in members no model names what no
/// output may carry.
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

#[test]
fn list_prints_each_connections_authorizations_and_then_the_organizations_tokens() {
    let expired_at = "2000-01-01T00:00:00Z";
    let answers = || {
        let mut expired = acme_other_secret();
        expired["key"] = "DEPLOY_KEY".into();
        expired["state"] = "needs_attention".into();
        expired["reason"] = "expired".into();
        expired["expiresAt"] = expired_at.into();
        vec![
            installations_in(&["active"]),
            json_http_response(
                "200 OK",
                serde_json::json!({"items": [], "nextCursor": null}),
            ),
            json_http_response("200 OK", serde_json::json!({"items": []})),
            json_http_response("200 OK", serde_json::json!({"items": []})),
            project_authorizations(RUNNER_ID),
            // The deployment serves no token service, so no token credential is read.
            predating_served(),
            tokens(&[expired]),
            directory(),
            tokens(&[]),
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
    assert_eq!(authorization["runnerId"], RUNNER_ID, "{item}");
    assert_eq!(
        authorization["scope"]["github"]["repositorySelection"],
        "selected"
    );
    // Its runs and the App it acts as.
    assert_eq!(authorization["runs"], "app", "{item}");
    assert_eq!(
        authorization["scope"]["github"]["appSlug"],
        "useful-machinery"
    );
    let token = &document["secrets"][0];
    assert_eq!(token["id"], OTHER_SECRET_ID, "{document}");
    assert_eq!(token["key"], "DEPLOY_KEY", "{document}");
    assert_eq!(token["state"], "needs_attention", "{document}");
    assert_eq!(token["reason"], "expired", "{document}");
    assert_eq!(token["expiresAt"], expired_at, "{document}");
    assert_eq!(token["owner"], "organization", "{document}");
    assert_eq!(token["connectedByName"], OTHER_PRINCIPAL_NAME, "{document}");
    assert_eq!(token["organization"]["slug"], "acme", "{document}");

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
        at(CONNECTION_AUTHORIZATION_ID) < at(OTHER_SECRET_ID),
        "{text}"
    );
    for field in [
        "── secret ──",
        "key: DEPLOY_KEY",
        "state: needs_attention",
        "reason: expired",
        expired_at,
    ] {
        assert!(text.contains(field), "{field}: {text}");
    }
    assert!(text.contains(&format!("{OTHER_PRINCIPAL_NAME} ({OTHER_PRINCIPAL_ID})")));
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("useful-machinery"))
            .count(),
        1,
        "the App is not on one line of\n{text}"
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
        predating_served(),
        tokens(&[]),
        tokens(&[]),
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
    assert_eq!(document["secrets"], serde_json::json!([]));
}

#[test]
fn show_shows_the_organizations_secret_by_its_id() {
    let (server, _directory, credential) = prepared(vec![
        tokens(&[acme_secret(1), acme_other_secret()]),
        directory(),
    ]);
    let shown = org(&server, &credential, &["show", OTHER_SECRET_ID, "--json"]);
    assert_eq!(sent(server), [LIST_ACME_TOKENS, READ_ACME_DIRECTORY]);
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let document = json_output(&shown);
    assert_eq!(document["outcome"], "shown", "{document}");
    assert_eq!(document["credential"]["id"], OTHER_SECRET_ID, "{document}");
    assert_eq!(
        document["credential"]["connectedByName"], OTHER_PRINCIPAL_NAME,
        "{document}"
    );
}

#[test]
fn project_and_all_are_refused_for_a_secret_before_any_request() {
    let (server, _directory, credential) = prepared(vec![]);
    for args in [
        &[
            "authorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            NEW_RUNNER_ID,
            "--project",
            PROJECT_ID,
            "--yes",
        ][..],
        &[
            "authorize",
            "--secret",
            "DEPLOY_KEY",
            "--all",
            "--runner",
            NEW_RUNNER_ID,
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

#[expect(
    clippy::disallowed_methods,
    reason = "the mock secret endpoint sets expiry against the CLI process's wall clock"
)]
fn server_now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

#[test]
fn connect_stores_an_organization_secret_with_expiry() {
    let expires_at = (server_now() + time::Duration::days(1))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let mut record = acme_secret(1);
    record["expiresAt"] = expires_at.as_str().into();
    let stored = http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&record).unwrap(),
    );
    let (server, _directory, credential) = prepared(vec![tokens(&[]), stored]);
    let output = run_with_input(
        &server,
        &credential,
        &[
            "connect",
            "--secret",
            "DEPLOY_KEY",
            "--expires-at",
            &expires_at,
            "--json",
        ],
        KNOWN_TOKEN.as_bytes(),
    );

    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let requests = server.finish();
    assert!(requests[0].starts_with("GET /api/v1/organizations/acme/secrets?limit=200 HTTP/1.1"));
    assert!(requests[1].starts_with("POST /api/v1/organizations/acme/secrets HTTP/1.1"));
    assert_eq!(
        body(&requests[1]),
        serde_json::json!({"key": "DEPLOY_KEY", "value": KNOWN_TOKEN, "expiresAt": expires_at})
    );
    assert_eq!(one_document(&output)["credential"]["expiresAt"], expires_at);

    for expiry in ["next-week", "2000-01-01T00:00:00Z"] {
        let (server, _directory, credential) = prepared(vec![]);
        let output = run_with_input(
            &server,
            &credential,
            &["connect", "--secret", "DEPLOY_KEY", "--expires-at", expiry],
            KNOWN_TOKEN.as_bytes(),
        );
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(server.finish().is_empty());
    }

    // An expiry belongs to a secret: a provider's connection takes none, and is not started.
    let (server, _directory, credential) = prepared(vec![]);
    let output = run_with_input(
        &server,
        &credential,
        &["connect", "github", "--expires-at", "2999-01-01T00:00:00Z"],
        b"",
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(server.finish().is_empty());
}

#[test]
fn list_prints_the_integrations_of_a_deployment_that_holds_no_secrets() {
    // A deployment without the integration credential key refuses the secrets read; the
    // organization's integrations are still listed, with no secret.
    let (server, _directory, credential) = prepared(vec![
        installations_in(&["active"]),
        json_http_response(
            "200 OK",
            serde_json::json!({"items": [], "nextCursor": null}),
        ),
        json_http_response("200 OK", serde_json::json!({"items": []})),
        json_http_response("200 OK", serde_json::json!({"items": []})),
        project_authorizations(RUNNER_ID),
        predating_served(),
        problem("503 Service Unavailable", 503, "provider-unavailable"),
        tokens(&[]),
    ]);
    let listed = org(&server, &credential, &["list", "--json"]);

    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    let document = one_document(&listed);
    assert_eq!(document["items"][0]["id"], INSTALLATION_ID, "{document}");
    assert_eq!(document["secrets"], serde_json::json!([]), "{document}");
    assert_eq!(
        sent(server)[5..],
        [READ_SERVED, LIST_ACME_TOKENS, LIST_ACME_HOST_CREDENTIALS]
    );
}
