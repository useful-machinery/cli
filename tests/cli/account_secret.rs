//! End-to-end coverage for the member's stored secrets and their separation from providers.

use super::*;

use super::account_integration::{
    AUTHORIZE_GITHUB, HIDDEN, KNOWN_TOKEN, LIST_RUNNER_SIGN_INS, NEW_AUTHORIZATION_ID,
    REVOKE_GITHUB, TOKEN_ID, asked, lines, on_a_terminal, one_document, reports, run,
    run_with_input, sent,
};

use super::grant::{
    ALPHA, BRAVO, CHARLIE, ENDED_RUNNER_ID, LIST_ACME_RUNNERS, LIST_EVERY_KIND, LIST_FIRST_PAGE,
    LIST_MEMBERSHIPS, NEW_RUNNER_ID, OAUTH_GRANT_ID, ORGANIZATION_ID, READ_IDENTITIES, READ_SERVED,
    RUNNER_ID, SENTINEL, TOKEN, ada, assert_stated_by_the_refusal, authorized, deleted, holding,
    identities, json_output, memberships, named_runners, oauth_grant, oauth_grant_unauthorized,
    offered, on_terminal, page, predating_served, prepared, private_file, problem, registration,
    registrations, request_body, statement, stderr,
};

/// The token the member gives in these cases, which no output may carry.
const PRINCIPAL_ID: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
const RUNNER_NAME: &str = "build-1";
const LIST_MEMBER_TOKENS: &str = "GET /api/v1/me/secrets?limit=200 HTTP/1.1";
const STORE_MEMBER_TOKEN: &str = "POST /api/v1/me/secrets HTTP/1.1";
const REVOKE_MEMBER_TOKEN: &str =
    "DELETE /api/v1/me/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";
const AUTHORIZE_MEMBER_TOKEN: &str =
    "POST /api/v1/me/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations HTTP/1.1";
const DEAUTHORIZE_MEMBER_TOKEN: &str = "DELETE /api/v1/me/secrets/itk_01k0z6r1w8f4jy2m7q9v3x5abc/authorizations/ita_01k0z6r1w8f4jy2m7q9v3x5abc HTTP/1.1";

fn serving() -> Vec<u8> {
    json_http_response(
        "200 OK",
        serde_json::json!({"items": [
            {"provider": "github", "kind": "oauth"},
            {"provider": "gitlab.com", "kind": "oauth"},
            {"provider": "linear", "kind": "oauth"},
            {"provider": "example", "kind": "oauth"},
            {"provider": "claude_code", "kind": "native"},
            {"provider": "codex", "kind": "native"}
        ]}),
    )
}

/// The member's `DEPLOY_KEY` secret at `version`, carrying in a member no model names what no
/// answer may carry.
fn member_secret(version: i64) -> serde_json::Value {
    serde_json::json!({
        "id": TOKEN_ID,
        "key": "DEPLOY_KEY",
        "owner": "member",
        "state": "active",
        "custody": "stored",
        "audience": "owner_runs",
        "version": version,
        "connectedBy": PRINCIPAL_ID,
        "connectedAt": "2026-11-18T09:00:00Z",
        "createdAt": "2026-11-17T09:00:00Z",
        "authorizations": [],
        "value": SENTINEL
    })
}

/// The member's `DEPLOY_KEY` secret, authorized for one runner of acme.
fn authorized_secret() -> serde_json::Value {
    let mut token = member_secret(1);
    token["authorizations"] = serde_json::json!([{
        "id": "ita_01k0z6r1w8f4jy2m7q9v3x5abc",
        "runnerId": RUNNER_ID,
        "runnerName": RUNNER_NAME,
        "organizationId": ORGANIZATION_ID,
        "createdAt": "2026-11-18T09:05:00Z"
    }]);
    token
}

fn tokens(items: &[serde_json::Value]) -> Vec<u8> {
    json_http_response("200 OK", serde_json::json!({"items": items}))
}

/// The answer to a store, which echoes the request's key.
fn stored_token(status: &str, version: i64) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&member_secret(version)).unwrap(),
    )
}

fn holding_token(held: serde_json::Value) -> Vec<Vec<u8>> {
    vec![tokens(&[held])]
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

/// Runs `useful account credential args` without `--yes`, which is refused with exit 2 before
/// anything is sent or printed on standard output, naming the option; its standard error.
fn refused_without_yes(server: &ScriptedServer, credential: &Path, args: &[&str]) -> String {
    let output = run(server, credential, args);
    assert_eq!(output.status.code(), Some(2), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    let text = stderr(&output);
    assert!(text.contains("--yes"), "{args:?}: {text}");
    text
}

#[test]
fn connect_stores_a_secret_given_in_a_file_on_standard_input_or_at_a_prompt_that_does_not_echo() {
    let directory = tempfile::tempdir().unwrap();
    let file = private_file(
        directory.path(),
        "deploy-key.secret",
        format!("{KNOWN_TOKEN}\n").as_bytes(),
    );
    let file = file.to_str().unwrap();
    let typed = format!("{KNOWN_TOKEN}\n");
    let answers = || vec![tokens(&[]), stored_token("201 Created", 1)];
    let cases: [(&[&str], Option<&[u8]>); 4] = [
        (
            &["connect", "--secret", "DEPLOY_KEY", "--from-file", file],
            Some(b""),
        ),
        (
            &[
                "connect",
                "--secret",
                "DEPLOY_KEY",
                "--from-file",
                "-",
                "--json",
            ],
            Some(typed.as_bytes()),
        ),
        (
            &["connect", "--secret", "DEPLOY_KEY"],
            Some(typed.as_bytes()),
        ),
        (&["connect", "--secret", "DEPLOY_KEY", "--json"], None),
    ];
    for (args, input) in cases {
        let (server, _credentials, credential) = prepared(answers());
        let output = match input {
            Some(input) => run_with_input(&server, &credential, args, input, &[]),
            None => {
                let command = on_a_terminal(&server, &credential, args);
                let (transcript, output) = on_terminal(command, &[(HIDDEN, typed.as_str())]);
                assert!(!transcript.contains(KNOWN_TOKEN), "{transcript}");
                assert_no_secret_output(&output, &[SENTINEL, TOKEN, KNOWN_TOKEN]);
                output
            }
        };
        let requests = server.finish();

        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            stderr(&output)
        );
        let asked = asked(&requests);
        assert_eq!(
            lines(&asked),
            [LIST_MEMBER_TOKENS, STORE_MEMBER_TOKEN],
            "{args:?}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&asked[1].1).unwrap(),
            serde_json::json!({"key": "DEPLOY_KEY", "value": KNOWN_TOKEN}),
            "{args:?}"
        );
        assert!(!header_value(&requests[1], "idempotency-key").is_empty());
        if args.contains(&"--json") {
            let document = one_document(&output);
            assert_eq!(document["schemaVersion"], 1, "{document}");
            assert_eq!(document["event"], "credential_result", "{document}");
            assert_eq!(document["outcome"], "connected", "{document}");
            assert_eq!(document["credential"]["id"], TOKEN_ID, "{document}");
            assert_eq!(document["credential"]["key"], "DEPLOY_KEY", "{document}");
            assert_eq!(document["credential"]["owner"], "member", "{document}");
            assert_eq!(document["credential"]["version"], 1, "{document}");
        } else {
            assert!(reports(&output, 1), "{args:?}");
        }
    }
}

#[test]
fn connect_refuses_invalid_secret_input_and_sign_in_options() {
    // A value outside the form, or a file another user could read, is refused once the member's
    // tokens are read, and nothing is stored; a token in the environment is not read.
    let directory = tempfile::tempdir().unwrap();
    let readable = private_file(directory.path(), "readable.token", KNOWN_TOKEN.as_bytes());
    fs::set_permissions(&readable, Permissions::from_mode(0o644)).unwrap();
    let readable = readable.to_str().unwrap();
    let too_long = "a".repeat(4097);
    type Refused<'a> = (&'a [&'a str], &'a [u8], &'a [(&'a str, &'a str)]);
    let cases: [Refused; 5] = [
        (&["connect", "--secret", "DEPLOY_KEY"], b"", &[]),
        (
            &["connect", "--secret", "DEPLOY_KEY"],
            b"secret value\n",
            &[],
        ),
        (
            &["connect", "--secret", "DEPLOY_KEY"],
            too_long.as_bytes(),
            &[],
        ),
        (
            &["connect", "--secret", "DEPLOY_KEY", "--from-file", readable],
            b"",
            &[],
        ),
        (
            &["connect", "--secret", "DEPLOY_KEY"],
            b"",
            &[("DEPLOY_KEY", KNOWN_TOKEN)],
        ),
    ];
    for (args, input, variables) in cases {
        let (server, _credentials, credential) = prepared(vec![tokens(&[])]);
        let output = run_with_input(&server, &credential, args, input, variables);

        assert_no_secret_output(&output, &[too_long.as_str()]);
        assert_eq!(output.status.code(), Some(2), "{args:?} {variables:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(sent(server), [LIST_MEMBER_TOKENS], "{args:?}");
    }

    // The options of a sign-in are refused once the deployment is found to serve a token
    // service, before its tokens or the token are read.
    let token_file = private_file(directory.path(), "token", KNOWN_TOKEN.as_bytes());
    let token_file = token_file.to_str().unwrap();
    for option in [
        &["--login"][..],
        &["--device"],
        &["--token-file", token_file],
        &["--no-wait"],
        &["--timeout", "30s"],
        &["--org", "acme"],
    ] {
        let (server, _credentials, credential) = prepared(vec![]);
        let args = [&["connect", "--secret", "DEPLOY_KEY"][..], option].concat();
        let output = run_with_input(&server, &credential, &args, KNOWN_TOKEN.as_bytes(), &[]);

        assert_eq!(output.status.code(), Some(2), "{option:?}");
        assert!(output.stdout.is_empty(), "{option:?}");
        assert!(sent(server).is_empty(), "{option:?}");
    }

    for extra in [
        &["--value", KNOWN_TOKEN][..],
        &["github"],
        &["--all"],
        &["--workflow", "workflow.yml"],
    ] {
        let (server, _credentials, credential) = prepared(vec![]);
        let args = [&["connect", "--secret", "DEPLOY_KEY"][..], extra].concat();
        let output = run_with_input(&server, &credential, &args, b"", &[]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(server.finish().is_empty());
    }

    // An expiry belongs to a secret: no other selector takes one, and no sign-in is started.
    for selector in [&["github"][..], &["--all"], &["--workflow", "workflow.yml"]] {
        let (server, _credentials, credential) = prepared(vec![]);
        let args = [
            &["connect"][..],
            selector,
            &["--expires-at", "2999-01-01T00:00:00Z"],
        ]
        .concat();
        let output = run_with_input(&server, &credential, &args, b"", &[]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{selector:?} {}",
            stderr(&output)
        );
        assert!(server.finish().is_empty(), "{selector:?}");
    }

    // Signing in to each provider the member lacks selects no secret.
    let (server, _credentials, credential) = prepared(vec![
        holding(&["github", "gitlab.com", "linear", "example"], true),
        serving(),
    ]);
    let output = run(&server, &credential, &["connect", "--all", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(sent(server), [LIST_EVERY_KIND, READ_SERVED]);
    let summary = one_document(&output);
    assert_eq!(
        summary["providers"],
        serde_json::json!([{"provider": "claude_code", "outcome": "runner_required"}])
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("DEPLOY_KEY"), "{text}");
}

#[test]
fn connect_refuses_a_held_secret_naming_reconnect_which_stores_its_next_version() {
    let held = || tokens(&[member_secret(1)]);
    let input = format!("{KNOWN_TOKEN}\n");

    // `connect` of a service the member holds a token of is refused before any token is read,
    // off a terminal and on one, where nothing is asked, and names `reconnect`.
    let (server, _credentials, credential) = prepared(vec![held(), held()]);
    let refused = run_with_input(
        &server,
        &credential,
        &["connect", "--secret", "DEPLOY_KEY"],
        input.as_bytes(),
        &[],
    );
    let (transcript, on_the_terminal) = on_terminal(
        on_a_terminal(&server, &credential, &["connect", "--secret", "DEPLOY_KEY"]),
        &[],
    );
    assert_eq!(sent(server), [LIST_MEMBER_TOKENS, LIST_MEMBER_TOKENS]);
    for output in [&refused, &on_the_terminal] {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
    assert!(!transcript.contains(HIDDEN), "{transcript}");
    assert!(!transcript.contains("[y/N]"), "{transcript}");
    let refusal = stderr(&refused);
    assert!(refusal.contains(TOKEN_ID), "{refusal}");
    assert!(
        refusal.contains("useful account credential reconnect --secret DEPLOY_KEY"),
        "{refusal}"
    );

    // `reconnect` reads the token as `connect` does and stores the next version, which keeps
    // the record's ID.
    let (server, _credentials, credential) = prepared(vec![held(), stored_token("200 OK", 2)]);
    let replaced = run_with_input(
        &server,
        &credential,
        &["reconnect", "--secret", "DEPLOY_KEY", "--json"],
        input.as_bytes(),
        &[],
    );
    let requests = asked(&server.finish());
    assert_eq!(replaced.status.code(), Some(0), "{}", stderr(&replaced));
    let document = one_document(&replaced);
    assert_eq!(document["outcome"], "replaced", "{document}");
    assert_eq!(document["credential"]["id"], TOKEN_ID, "{document}");
    assert_eq!(document["credential"]["version"], 2, "{document}");
    assert_eq!(lines(&requests), [LIST_MEMBER_TOKENS, STORE_MEMBER_TOKEN]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
        serde_json::json!({"key": "DEPLOY_KEY", "value": KNOWN_TOKEN, "replace": true})
    );

    // On a terminal it prompts for the token without echoing it.
    let (server, _credentials, credential) = prepared(vec![held(), stored_token("200 OK", 2)]);
    let (transcript, replaced) = on_terminal(
        on_a_terminal(
            &server,
            &credential,
            &["reconnect", "--secret", "DEPLOY_KEY"],
        ),
        &[(HIDDEN, input.as_str())],
    );
    server.finish();
    assert_no_secret_output(&replaced, &[SENTINEL, TOKEN, KNOWN_TOKEN]);
    assert!(!transcript.contains(KNOWN_TOKEN), "{transcript}");
    assert_eq!(replaced.status.code(), Some(0), "{transcript}");
    assert!(reports(&replaced, 2));

    // The options of a sign-in are refused for a token once it is found, before it is read.
    let (server, _credentials, credential) = prepared(vec![]);
    let unsuited = run_with_input(
        &server,
        &credential,
        &["reconnect", "--secret", "DEPLOY_KEY", "--device"],
        input.as_bytes(),
        &[],
    );
    assert_eq!(unsuited.status.code(), Some(2));
    assert!(unsuited.stdout.is_empty());
    assert_eq!(sent(server), [] as [&str; 0]);
}

#[test]
fn each_refusal_of_a_token_route_is_reported_with_its_outcome_and_remedy() {
    // `connect` meets a token stored meanwhile, or one Cloud does not accept.
    for (answer, outcome) in [
        (
            problem("409 Conflict", 409, "credential-exists"),
            "credential_exists",
        ),
        (
            problem("400 Bad Request", 400, "credential-material-invalid"),
            "credential_invalid",
        ),
    ] {
        let (server, _credentials, credential) = prepared(vec![tokens(&[]), answer.clone()]);
        let json = run_with_input(
            &server,
            &credential,
            &["connect", "--secret", "DEPLOY_KEY", "--json"],
            KNOWN_TOKEN.as_bytes(),
            &[],
        );
        server.finish();
        assert_eq!(
            json.status.code(),
            Some(if outcome == "credential_exists" { 2 } else { 1 }),
            "{outcome}"
        );
        assert_eq!(one_document(&json)["outcome"], outcome);
    }
    let (server, _credentials, credential) = prepared(vec![
        tokens(&[]),
        problem("409 Conflict", 409, "credential-exists"),
    ]);
    let human = run_with_input(
        &server,
        &credential,
        &["connect", "--secret", "DEPLOY_KEY"],
        KNOWN_TOKEN.as_bytes(),
        &[],
    );
    server.finish();
    assert_eq!(human.status.code(), Some(2));
    assert!(
        stderr(&human).contains("useful account credential reconnect --secret DEPLOY_KEY"),
        "{}",
        stderr(&human)
    );

    // `authorize` meets a runner outside the member's organizations, a token authorized for
    // the runner meanwhile, and a token revoked meanwhile.
    for (answer, outcome) in [
        (
            problem("404 Not Found", 404, "credential-runner-not-found"),
            "runner_not_found",
        ),
        (
            problem("409 Conflict", 409, "credential-already-authorized"),
            "already_authorized",
        ),
        (
            problem("404 Not Found", 404, "credential-not-found"),
            "credential_not_found",
        ),
    ] {
        let mut answers = holding_token(member_secret(1));
        answers.push(answer);
        let (server, _credentials, credential) = prepared(answers);
        let output = run(
            &server,
            &credential,
            &[
                "authorize",
                "--secret",
                "DEPLOY_KEY",
                "--runner",
                NEW_RUNNER_ID,
                "--yes",
                "--json",
            ],
        );
        server.finish();
        assert_eq!(output.status.code(), Some(1), "{outcome}");
        assert_eq!(json_output(&output)["outcome"], outcome);
    }
}

#[test]
fn list_prints_the_members_tokens_after_the_grants_and_nothing_of_an_organization() {
    let answers = || {
        vec![
            page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None),
            serving(),
            tokens(&[authorized_secret()]),
            page(&[], None),
            identities(ada()),
        ]
    };
    let (server, _directory, credential) = prepared([answers(), answers()].concat());
    let listed = run(&server, &credential, &["list", "--json"]);
    let human = run(&server, &credential, &["list"]);
    let expected = [
        LIST_FIRST_PAGE,
        READ_SERVED,
        LIST_MEMBER_TOKENS,
        LIST_RUNNER_SIGN_INS,
        READ_IDENTITIES,
    ];
    assert_eq!(sent(server), [expected, expected].concat());

    assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
    let document = json_output(&listed);
    assert_eq!(document["providerCredentials"].as_array().unwrap().len(), 1);
    assert!(document.get("connections").is_none(), "{document}");
    let listed_tokens = document["secrets"].as_array().unwrap();
    assert_eq!(listed_tokens.len(), 1, "{document}");
    let token = &listed_tokens[0];
    assert_eq!(token["id"], TOKEN_ID, "{token}");
    assert_eq!(token["key"], "DEPLOY_KEY", "{token}");
    assert_eq!(token["owner"], "member", "{token}");
    assert!(token.get("organization").is_none(), "{token}");
    assert_eq!(token["version"], 1, "{token}");
    assert_eq!(token["connectedBy"], PRINCIPAL_ID, "{token}");
    assert_eq!(token["connectedAt"], "2026-11-18T09:00:00Z", "{token}");
    assert_eq!(token["authorizations"][0]["runnerId"], RUNNER_ID, "{token}");
    assert_eq!(
        token["authorizations"][0]["runnerName"], RUNNER_NAME,
        "{token}"
    );

    // The report prints the same, the token after the grant.
    assert_eq!(human.status.code(), Some(0));
    let text = String::from_utf8(human.stdout).unwrap();
    let at = |line: &str| {
        text.lines()
            .position(|candidate| candidate == line)
            .unwrap_or_else(|| panic!("{line} not in\n{text}"))
    };
    let grant = at(&format!("credential: {OAUTH_GRANT_ID}"));
    let token = at(&format!("credential: {TOKEN_ID}"));
    assert!(grant < token, "{text}");
    assert!(
        at(&format!("runner: {RUNNER_NAME} ({RUNNER_ID})")) > token,
        "{text}"
    );
}

#[test]
fn list_reads_secrets_independently_of_the_provider_directory() {
    for served in [serving(), predating_served()] {
        let (server, _directory, credential) = prepared(vec![
            page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None),
            served,
            tokens(&[]),
            page(&[], None),
            identities(ada()),
        ]);
        let listed = run(&server, &credential, &["list", "--json"]);
        assert_eq!(
            sent(server),
            [
                LIST_FIRST_PAGE,
                READ_SERVED,
                LIST_MEMBER_TOKENS,
                LIST_RUNNER_SIGN_INS,
                READ_IDENTITIES
            ]
        );
        assert_eq!(listed.status.code(), Some(0), "{}", stderr(&listed));
        assert_eq!(json_output(&listed)["secrets"], serde_json::json!([]));
    }

    // A token list that fails fails the command as a failed read of the grants does.
    let refused = || problem("403 Forbidden", 403, "forbidden");
    let (server, _directory, credential) = prepared(vec![
        page(&[oauth_grant(OAUTH_GRANT_ID, "github", "active")], None),
        serving(),
        refused(),
        refused(),
    ]);
    let failed = run(&server, &credential, &["list", "--json"]);
    let grants_failed = run(&server, &credential, &["list", "--json"]);
    assert_eq!(
        sent(server),
        [
            LIST_FIRST_PAGE,
            READ_SERVED,
            LIST_MEMBER_TOKENS,
            LIST_FIRST_PAGE
        ]
    );
    assert_ne!(failed.status.code(), Some(0));
    assert_eq!(failed.status.code(), grants_failed.status.code());
    assert_eq!(
        json_output(&failed)["outcome"],
        json_output(&grants_failed)["outcome"]
    );
}

#[test]
fn show_resolves_a_secret_by_key_or_id() {
    let (server, _directory, credential) = prepared(
        [
            holding_token(authorized_secret()),
            holding_token(authorized_secret()),
        ]
        .concat(),
    );
    let shown = run(
        &server,
        &credential,
        &["show", "--secret", "DEPLOY_KEY", "--json"],
    );
    let by_id = run(&server, &credential, &["show", TOKEN_ID, "--json"]);
    assert_eq!(by_id.status.code(), Some(0), "{}", stderr(&by_id));
    assert_eq!(json_output(&shown), json_output(&by_id));
    assert_eq!(sent(server), [LIST_MEMBER_TOKENS, LIST_MEMBER_TOKENS]);
    assert_eq!(shown.status.code(), Some(0), "{}", stderr(&shown));
    let document = json_output(&shown);
    assert_eq!(document["outcome"], "shown", "{document}");
    assert_eq!(document["credential"]["id"], TOKEN_ID, "{document}");
    assert_eq!(document["credential"]["owner"], "member", "{document}");

    // A token records no use, so `--uses` is refused for it once it is found.
    let (server, _directory, credential) = prepared(holding_token(authorized_secret()));
    let uses = run(
        &server,
        &credential,
        &["show", "--secret", "DEPLOY_KEY", "--uses", "5"],
    );
    server.finish();
    assert_eq!(uses.status.code(), Some(2), "{}", stderr(&uses));
    assert!(uses.stdout.is_empty());
}

#[test]
fn disconnect_distinguishes_a_secret_key_from_a_provider() {
    let mut record = member_secret(1);
    record["key"] = "github".into();
    let mut answers = holding_token(record);
    answers.push(deleted());
    // A GitHub grant revoked by its provider name, whose statement is a grant's.
    answers.push(page(
        &[oauth_grant(OAUTH_GRANT_ID, "github", "active")],
        None,
    ));
    answers.push(deleted());
    let (server, _directory, credential) = prepared(answers);
    let revoked = run(
        &server,
        &credential,
        &["disconnect", "--secret", "github", "--yes", "--json"],
    );
    let refusal = refused_without_yes(&server, &credential, &["disconnect", "--secret", "github"]);
    let grant_revoked = run(&server, &credential, &["disconnect", "github", "--yes"]);
    let requests = server.finish();

    assert_eq!(
        lines(&asked(&requests)),
        [
            LIST_MEMBER_TOKENS,
            REVOKE_MEMBER_TOKEN,
            LIST_EVERY_KIND,
            REVOKE_GITHUB,
        ]
    );
    assert!(!header_value(&requests[1], "idempotency-key").is_empty());
    assert_eq!(revoked.status.code(), Some(0), "{}", stderr(&revoked));
    let document = json_output(&revoked);
    assert_eq!(document["outcome"], "revoked", "{document}");
    assert_eq!(document["credentialId"], TOKEN_ID, "{document}");
    assert_eq!(document["key"], "github", "{document}");
    assert_eq!(document["owner"], "member", "{document}");

    // Before it acts it states what revoking a token does, as the refusal without --yes does,
    // and that is not what revoking a grant does.
    let token_statement = statement(&revoked, TOKEN_ID);
    let grant_statement = statement(&grant_revoked, OAUTH_GRANT_ID);
    assert_stated_by_the_refusal(&token_statement, &refusal);
    assert_stated_by_the_refusal(&grant_statement, &refusal);
    assert!(
        token_statement
            .iter()
            .all(|line| !grant_statement.contains(line)),
        "{token_statement:?} {grant_statement:?}"
    );
}

#[test]
fn authorize_and_deauthorize_act_on_the_members_secret_by_key_or_id() {
    let mut answers = holding_token(authorized_secret());
    answers.push(token_authorized(NEW_RUNNER_ID));
    answers.extend(holding_token(authorized_secret()));
    answers.push(deleted());
    // The token lists no authorization for the new runner.
    answers.extend(holding_token(authorized_secret()));
    let (server, _directory, credential) = prepared(answers);
    let authorized_run = run(
        &server,
        &credential,
        &[
            "authorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            NEW_RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    let deauthorized = run(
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
    let not_found = run(
        &server,
        &credential,
        &[
            "deauthorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            NEW_RUNNER_ID,
            "--yes",
            "--json",
        ],
    );
    // Without --yes and with --runner each is refused before anything is sent, stating the
    // token's lines.
    let authorize_refusal = refused_without_yes(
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
    let deauthorize_refusal = refused_without_yes(
        &server,
        &credential,
        &[
            "deauthorize",
            "--secret",
            "DEPLOY_KEY",
            "--runner",
            RUNNER_ID,
        ],
    );
    let requests = server.finish();

    let reads = [LIST_MEMBER_TOKENS];
    assert_eq!(
        lines(&asked(&requests)),
        [
            &reads[..],
            &[AUTHORIZE_MEMBER_TOKEN],
            &reads,
            &[DEAUTHORIZE_MEMBER_TOKEN],
            &reads
        ]
        .concat()
    );
    assert_eq!(
        request_body(&requests[1]),
        serde_json::json!({"runnerId": NEW_RUNNER_ID})
    );
    for request in [&requests[1], &requests[3]] {
        assert!(!header_value(request, "idempotency-key").is_empty());
    }

    assert_eq!(
        authorized_run.status.code(),
        Some(0),
        "{}",
        stderr(&authorized_run)
    );
    let document = json_output(&authorized_run);
    assert_eq!(document["outcome"], "authorized", "{document}");
    assert_eq!(document["credentialId"], TOKEN_ID, "{document}");
    assert!(document.get("grantId").is_none(), "{document}");
    assert!(document.get("integrationTokenId").is_none(), "{document}");
    let authorization = &document["authorization"];
    assert_eq!(authorization["id"], NEW_AUTHORIZATION_ID, "{document}");
    assert_eq!(authorization["runnerId"], NEW_RUNNER_ID, "{document}");
    assert_eq!(authorization["runnerName"], "bravo", "{document}");
    assert_eq!(
        authorization["organizationId"], ORGANIZATION_ID,
        "{document}"
    );
    assert_stated_by_the_refusal(&statement(&authorized_run, TOKEN_ID), &authorize_refusal);

    assert_eq!(
        deauthorized.status.code(),
        Some(0),
        "{}",
        stderr(&deauthorized)
    );
    let document = json_output(&deauthorized);
    assert_eq!(document["outcome"], "deauthorized", "{document}");
    assert_eq!(document["credentialId"], TOKEN_ID, "{document}");
    assert_eq!(
        document["authorizationId"], "ita_01k0z6r1w8f4jy2m7q9v3x5abc",
        "{document}"
    );
    assert_eq!(document["runnerId"], RUNNER_ID, "{document}");
    assert_stated_by_the_refusal(&statement(&deauthorized, TOKEN_ID), &deauthorize_refusal);

    assert_eq!(not_found.status.code(), Some(1));
    assert_eq!(
        json_output(&not_found)["outcome"],
        "authorization_not_found"
    );
}

#[test]
fn authorize_without_a_runner_names_the_runners_the_members_token_is_not_authorized_for() {
    let mut answers = holding_token(authorized_secret());
    answers.extend([
        memberships(&[(ORGANIZATION_ID, "acme")]),
        // The token is authorized for charlie already, so alpha and bravo are named.
        registrations(&[
            registration(ALPHA, "unreachable", "enabled"),
            registration(BRAVO, "online", "enabled"),
            registration(CHARLIE, "online", "enabled"),
        ]),
    ]);
    let (server, _directory, credential) = prepared([answers.clone(), answers].concat());
    let human = run(
        &server,
        &credential,
        &["authorize", "--secret", "DEPLOY_KEY"],
    );
    let json = run(
        &server,
        &credential,
        &["authorize", "--secret", "DEPLOY_KEY", "--json"],
    );
    let expected = [LIST_MEMBER_TOKENS, LIST_MEMBERSHIPS, LIST_ACME_RUNNERS];
    assert_eq!(sent(server), [expected, expected].concat());

    // Bravo, online and enabled, is named first, and the command line names the token by its
    // service.
    assert_eq!(human.status.code(), Some(2), "{}", stderr(&human));
    assert!(human.stdout.is_empty());
    assert_eq!(named_runners(&human, &[ALPHA, BRAVO]), ["bravo", "alpha"]);
    let text = stderr(&human);
    assert!(!text.contains("charlie"), "{text}");
    assert!(
        text.contains(&format!(
            "useful account credential authorize {TOKEN_ID} --runner {NEW_RUNNER_ID} --yes"
        )),
        "{text}"
    );

    assert_eq!(json.status.code(), Some(2));
    let document = json_output(&json);
    assert_eq!(document["outcome"], "runner_required", "{document}");
    assert_eq!(document["credentialId"], TOKEN_ID, "{document}");
    assert!(document.get("grantId").is_none(), "{document}");
    assert!(document.get("integrationTokenId").is_none(), "{document}");
    assert_eq!(
        offered(&document)
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>(),
        [NEW_RUNNER_ID, ENDED_RUNNER_ID]
    );
}

/// The outcome of each entry of `entries` of an `authorize --all` document, by `id`.
fn outcomes_by(entries: &serde_json::Value, id: &str) -> Vec<(String, String)> {
    entries
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry[id].as_str().unwrap().to_owned(),
                entry["outcome"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn authorize_all_includes_the_members_tokens() {
    let (server, _directory, credential) = prepared(vec![
        page(&[oauth_grant_unauthorized(OAUTH_GRANT_ID)], None),
        // The deployment serves no token service, so only the member's secrets are read.
        serving(),
        tokens(&[member_secret(1)]),
        authorized(OAUTH_GRANT_ID, NEW_RUNNER_ID),
        token_authorized(NEW_RUNNER_ID),
    ]);
    let every = run(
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
    assert_eq!(
        sent(server),
        [
            LIST_EVERY_KIND,
            READ_SERVED,
            LIST_MEMBER_TOKENS,
            AUTHORIZE_GITHUB,
            AUTHORIZE_MEMBER_TOKEN,
        ]
    );
    assert_eq!(every.status.code(), Some(0), "{}", stderr(&every));
    let document = json_output(&every);
    assert_eq!(document["outcome"], "authorized", "{document}");
    assert_eq!(
        outcomes_by(&document["providerCredentials"], "credentialId"),
        [(OAUTH_GRANT_ID.to_owned(), "authorized".to_owned())]
    );
    assert_eq!(
        outcomes_by(&document["secrets"], "credentialId"),
        [(TOKEN_ID.to_owned(), "authorized".to_owned())]
    );
    assert_eq!(document["secrets"][0]["key"], "DEPLOY_KEY", "{document}");
    assert_eq!(document["tokenCredentials"], serde_json::json!([]));
    assert!(
        document["secrets"][0].get("organizationId").is_none(),
        "{document}"
    );
}

#[test]
fn reconnect_reads_a_file_as_the_token_and_never_makes_one() {
    // The file is read as the token, not as a Codex auth.json.
    let directory = tempfile::tempdir().unwrap();
    let file = private_file(
        directory.path(),
        "deploy-key.secret",
        format!("{KNOWN_TOKEN}\n").as_bytes(),
    );
    let file = file.to_str().unwrap();
    let (server, _credentials, credential) =
        prepared(vec![tokens(&[member_secret(1)]), stored_token("200 OK", 2)]);
    let replaced = run(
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
    let requests = asked(&server.finish());
    assert_eq!(replaced.status.code(), Some(0), "{}", stderr(&replaced));
    assert_eq!(one_document(&replaced)["outcome"], "replaced");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&requests[1].1).unwrap(),
        serde_json::json!({"key": "DEPLOY_KEY", "value": KNOWN_TOKEN, "replace": true})
    );

    // A service the member holds no token of is `connect`'s: nothing is read or stored.
    for json in [true, false] {
        let (server, _credentials, credential) = prepared(vec![tokens(&[])]);
        let args: &[&str] = if json {
            &[
                "reconnect",
                "--secret",
                "DEPLOY_KEY",
                "--from-file",
                file,
                "--json",
            ]
        } else {
            &["reconnect", "--secret", "DEPLOY_KEY", "--from-file", file]
        };
        let output = run(&server, &credential, args);
        assert_eq!(sent(server), [LIST_MEMBER_TOKENS]);
        assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
        if json {
            assert_eq!(one_document(&output)["outcome"], "credential_not_found");
        } else {
            assert!(
                stderr(&output).contains("useful account credential connect --secret DEPLOY_KEY"),
                "{}",
                stderr(&output)
            );
        }
    }
}
