use super::*;

const TOKEN: &str = "unique-organization-audit-token-sentinel";

fn audit_page(next_cursor: Option<&str>) -> serde_json::Value {
    let mut page = serde_json::json!({
        "items": [
            {
                "id": "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
                "occurredAt": "2026-09-05T12:00:00Z",
                "retention": {
                    "identifier": "identity-tenancy-production-730d-v1",
                    "retainUntil": "2028-09-04T12:00:00Z"
                },
                "detailsStatus": "details_available",
                "actor": {
                    "kind": "principal",
                    "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
                },
                "delegatingPrincipalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abd",
                "action": "publication.branch_confirmed",
                "subject": {
                    "kind": "publication",
                    "id": "pub_01k0z6r1w8f4jy2m7q9v3x5abc"
                },
                "changes": [
                    {
                        "field": "head_oid",
                        "after": "0123456789abcdef0123456789abcdef01234567"
                    }
                ],
                "future": { "omittedFromStableOutput": true }
            },
            {
                "id": "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                "occurredAt": "2026-09-05T12:01:00Z",
                "retention": {
                    "identifier": "identity-tenancy-production-730d-v1",
                    "retainUntil": "2028-09-04T12:01:00Z"
                },
                "detailsStatus": "details_unavailable"
            }
        ],
        "warnings": [
            {
                "recordId": "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                "reason": "unknown_action"
            }
        ],
        "futurePageField": true
    });
    if let Some(next_cursor) = next_cursor {
        page["nextCursor"] = serde_json::Value::String(next_cursor.to_owned());
    }
    page
}

fn audit_success(next_cursor: Option<&str>) -> Vec<u8> {
    json_http_response("200 OK", audit_page(next_cursor))
}

#[test]
fn organization_audit_list_preserves_one_privacy_safe_page_as_stable_json() {
    let cursor = "next page /+=";
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![audit_success(Some(cursor))], TOKEN);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--limit",
            "100",
            "--cursor",
            "opaque /+=?&",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "deployment": server.api_url,
            "outcome": "listed",
            "items": [
                {
                    "id": "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
                    "occurredAt": "2026-09-05T12:00:00Z",
                    "retention": {
                        "identifier": "identity-tenancy-production-730d-v1",
                        "retainUntil": "2028-09-04T12:00:00Z"
                    },
                    "detailsStatus": "details_available",
                    "actor": {
                        "kind": "principal",
                        "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
                    },
                    "delegatingPrincipalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abd",
                    "action": "publication.branch_confirmed",
                    "subject": {
                        "kind": "publication",
                        "id": "pub_01k0z6r1w8f4jy2m7q9v3x5abc"
                    },
                    "changes": [
                        {
                            "field": "head_oid",
                            "after": "0123456789abcdef0123456789abcdef01234567"
                        }
                    ]
                },
                {
                    "id": "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                    "occurredAt": "2026-09-05T12:01:00Z",
                    "retention": {
                        "identifier": "identity-tenancy-production-730d-v1",
                        "retainUntil": "2028-09-04T12:01:00Z"
                    },
                    "detailsStatus": "details_unavailable"
                }
            ],
            "nextCursor": cursor,
            "warnings": [
                {
                    "recordId": "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                    "reason": "unknown_action"
                }
            ]
        })
    );
    assert!(output.stdout.ends_with(b"\n"));
    assert!(output.stderr.is_empty());

    let requests = server.finish();
    assert_eq!(requests.len(), 1, "the CLI must return exactly one page");
    assert!(requests[0].starts_with(
        "GET /api/v1/organizations/acme-research/audit-records?limit=100&cursor=opaque+%2F%2B%3D%3F%26&vocabulary=16 HTTP/1.1\r\n"
    ));
    assert_eq!(
        header_value(&requests[0], "authorization"),
        format!("Bearer {TOKEN}")
    );
    assert!(useful_test_support::request_header(&requests[0], "idempotency-key").is_none());
}

#[test]
fn redacted_acceptance_audit_warning_does_not_recreate_an_actor() {
    let mut page = audit_page(None);
    page["warnings"][0]["reason"] = "redacted".into();
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![json_http_response("200 OK", page)], TOKEN);
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["warnings"][0]["reason"], "redacted");
    assert_eq!(result["items"][1]["detailsStatus"], "details_unavailable");
    assert!(result["items"][1].get("actor").is_none());
    server.finish();
}

#[test]
fn human_audit_list_identifies_available_details_without_inventing_unavailable_details() {
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![audit_success(None)], TOKEN);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "time: 2026-09-05T12:00:00Z",
        "actor: principal prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "action: publication.branch_confirmed",
        "target: publication pub_01k0z6r1w8f4jy2m7q9v3x5abc",
        "retention: identity-tenancy-production-730d-v1 · retain until: 2028-09-04T12:00:00Z",
        "warning: aud_01k0z6r1w8f4jy2m7q9v3x5abd · reason: unknown_action",
    ] {
        assert!(stdout.lines().any(|line| line == expected));
    }
    let unavailable = stdout
        .split("record: aud_01k0z6r1w8f4jy2m7q9v3x5abd")
        .nth(1)
        .expect("unavailable record should be rendered");
    assert!(unavailable.contains("details: unavailable"));
    assert!(!unavailable.lines().any(|line| {
        line.starts_with("actor: ") || line.starts_with("action: ") || line.starts_with("target: ")
    }));
    assert!(output.stderr.is_empty());
    server.finish();
}

#[test]
fn organization_audit_list_reads_host_credential_records() {
    let mut page = audit_page(None);
    page["items"][0]["action"] = "host_credential.declared".into();
    page["items"][0]["subject"] = serde_json::json!({
        "kind": "host_credential",
        "id": "hcd_01k0z6r1w8f4jy2m7q9v3x5abc"
    });
    page["items"][0]["changes"] = serde_json::json!([
        {"field": "state", "after": "active"},
        {"field": "provider", "after": "bedrock"}
    ]);
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![json_http_response("200 OK", page)], TOKEN);
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("host_credential.declared"), "{text}");
    assert!(
        text.contains("host_credential hcd_01k0z6r1w8f4jy2m7q9v3x5abc"),
        "{text}"
    );
    server.finish();
}

#[test]
fn organization_audit_list_reads_runner_sign_in_records() {
    let runner_id = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";
    let mut page = audit_page(None);
    page["items"][0]["actor"] = serde_json::json!({"kind": "runner", "runnerId": runner_id});
    page["items"][0]
        .as_object_mut()
        .unwrap()
        .remove("delegatingPrincipalId");
    page["items"][0]["action"] = "runner_sign_in.signed_in".into();
    page["items"][0]["subject"] = serde_json::json!({
        "kind": "runner_sign_in",
        "id": "rsi_01k0z6r1w8f4jy2m7q9v3x5abc"
    });
    page["items"][0]["changes"] = serde_json::json!([
        {"field": "state", "after": "active"},
        {"field": "runner_id", "after": runner_id},
        {"field": "provider", "after": "claude_code"}
    ]);
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![json_http_response("200 OK", page)], TOKEN);
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("runner_sign_in.signed_in"), "{text}");
    assert!(
        text.contains("runner_sign_in rsi_01k0z6r1w8f4jy2m7q9v3x5abc"),
        "{text}"
    );
    let requests = server.finish();
    assert!(requests[0].contains("vocabulary=16"), "{}", requests[0]);
}

#[test]
fn organization_audit_rejects_invalid_filters_before_loading_deployment() {
    for args in [
        &["org", "audit", "list", "--org", "acme/research"][..],
        &["org", "audit", "list", "--org", "acme", "--limit", "0"][..],
        &["org", "audit", "list", "--org", "acme", "--limit", "101"][..],
        &["org", "audit", "list", "--org", "acme", "--cursor", ""][..],
    ] {
        let output = run_with_env(
            args,
            &[("USEFUL_API_URL", "partial-override-must-not-load")],
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn refused_organization_audit_listing_reports_outcome_and_exit_without_server_wording() {
    let problem = |status_text: &str, status: u16, kind: &str| {
        organization::organization_problem(
            status_text,
            status,
            &format!("https://api.usefulmachinery.com/problems/{kind}"),
        )
    };
    for (response, outcome, exit) in [
        (problem("404 Not Found", 404, "not-found"), "not_found", 1),
        (problem("403 Forbidden", 403, "forbidden"), "forbidden", 1),
        (
            problem("400 Bad Request", 400, "bad-request"),
            "invalid_input",
            1,
        ),
        (
            problem("401 Unauthorized", 401, "unauthorized"),
            "unauthenticated",
            3,
        ),
        (
            http_response("503 Service Unavailable", None, &[]),
            "unreachable",
            4,
        ),
    ] {
        let (server, _directory, _path, credential_path) =
            organization::prepared_organization_refresh(vec![response], TOKEN);
        let environment =
            deployment_environment_with_issuer(&server.api_url, &server.issuer, &credential_path);

        let output = run_with_env(
            &[
                "org",
                "audit",
                "list",
                "--org",
                "acme-research",
                "--json",
                "--allow-insecure-http",
            ],
            &environment,
        );

        assert_eq!(output.status.code(), Some(exit), "{outcome}");
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["outcome"], outcome);
        for wording in [
            "organization-problem-title-sentinel",
            "organization-problem-detail-sentinel",
        ] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(wording));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(wording));
        }
        server.finish();
    }
}

fn audit_item(
    record_id: &str,
    occurred_at: &str,
    actor: serde_json::Value,
    action: &str,
    subject: serde_json::Value,
    changes: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "id": record_id,
        "occurredAt": occurred_at,
        "retention": {
            "identifier": "identity-tenancy-production-730d-v1",
            "retainUntil": "2028-10-19T12:00:00Z"
        },
        "detailsStatus": "details_available",
        "actor": actor,
        "action": action,
        "subject": subject,
        "changes": changes
    })
}

fn gitlab_audit_page() -> serde_json::Value {
    let principal = serde_json::json!({
        "kind": "principal",
        "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
    });
    let connection = serde_json::json!({
        "kind": "gitlab_connection",
        "id": "glc_01k0z6r1w8f4jy2m7q9v3x5abc"
    });
    serde_json::json!({
        "items": [
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
                "2026-10-20T12:00:00Z",
                principal.clone(),
                "gitlab_repository.selection",
                connection.clone(),
                serde_json::json!([{
                    "field": "selected_repository_ids",
                    "before": "[]",
                    "after": "[\"12\",\"34\"]"
                }]),
            ),
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                "2026-10-20T12:01:00Z",
                principal,
                "gitlab_connection.disconnect",
                connection,
                serde_json::json!([{ "field": "state", "before": "active", "after": "disconnected" }]),
            ),
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abe",
                "2026-10-20T12:02:00Z",
                serde_json::json!({ "kind": "system" }),
                "gitlab_candidate.expired",
                serde_json::json!({
                    "kind": "gitlab_candidate",
                    "id": "glca_01k0z6r1w8f4jy2m7q9v3x5abc"
                }),
                serde_json::json!([{ "field": "state", "after": "expired" }]),
            ),
        ],
        "warnings": []
    })
}

#[test]
fn organization_audit_list_reads_gitlab_connection_and_candidate_records() {
    let page = gitlab_audit_page();

    let (server, _directory, _path, credential_path) = organization::prepared_organization(
        vec![json_http_response("200 OK", page.clone())],
        TOKEN,
    );
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"], page["items"]);
    let requests = server.finish();
    assert!(requests[0].starts_with(
        "GET /api/v1/organizations/acme-research/audit-records?vocabulary=16 HTTP/1.1\r\n"
    ));

    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![json_http_response("200 OK", page)], TOKEN);
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "target: gitlab_connection glc_01k0z6r1w8f4jy2m7q9v3x5abc",
        "target: gitlab_candidate glca_01k0z6r1w8f4jy2m7q9v3x5abc",
    ] {
        assert!(
            stdout.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
    server.finish();
}

#[test]
fn organization_audit_list_reads_connection_authorization_records() {
    let page = serde_json::json!({
        "items": [audit_item(
            "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
            "2026-11-18T12:00:00Z",
            serde_json::json!({
                "kind": "principal",
                "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            "connection_authorization.revoked",
            serde_json::json!({
                "kind": "connection_authorization",
                "id": "cna_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            serde_json::json!([
                { "field": "provider", "after": "github" },
                { "field": "project_id", "after": "prj_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "runner_id", "after": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "connection_id", "after": "gac_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "runs", "before": "all" },
                { "field": "state", "before": "active", "after": "revoked" }
            ]),
        ), audit_item(
            "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
            "2026-11-18T11:00:00Z",
            serde_json::json!({
                "kind": "runner",
                "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            "connection_authorization.credential_issued",
            serde_json::json!({
                "kind": "connection_authorization",
                "id": "cna_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            serde_json::json!([
                { "field": "provider", "after": "github" },
                { "field": "project_id", "after": "prj_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "runner_id", "after": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "connection_id", "after": "gac_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "repository_connection_ids", "after": r#"["rpc_01k0z6r1w8f4jy2m7q9v3x5abc","rpc_01k0z6r1w8f4jy2m7q9v3x5abd"]"# },
                { "field": "run_id", "after": "run_01k0z6r1w8f4jy2m7q9v3x5abc" },
                { "field": "permissions", "after": "contents:write,pull_requests:write" }
            ]),
        )],
        "warnings": []
    });

    let (server, _directory, _path, credential_path) = organization::prepared_organization(
        vec![json_http_response("200 OK", page.clone())],
        TOKEN,
    );
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"], page["items"]);
    server.finish();

    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![json_http_response("200 OK", page)], TOKEN);
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "action: connection_authorization.revoked",
        "target: connection_authorization cna_01k0z6r1w8f4jy2m7q9v3x5abc",
        "changes: 6",
        "action: connection_authorization.credential_issued",
        "changes: 7",
    ] {
        assert!(
            stdout.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
    server.finish();
}

#[test]
fn organization_audit_list_reads_a_workflow_definition_deletion_record() {
    let page = serde_json::json!({
        "items": [audit_item(
            "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
            "2026-11-18T12:00:00Z",
            serde_json::json!({
                "kind": "principal",
                "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            "workflow_definition.deleted",
            serde_json::json!({
                "kind": "workflow_definition",
                "id": "def_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            serde_json::json!([
                { "field": "state", "before": "archived", "after": "deleted" },
                { "field": "version", "before": "2", "after": "2" }
            ]),
        )],
        "warnings": []
    });

    let (server, _directory, _path, credential_path) = organization::prepared_organization(
        vec![json_http_response("200 OK", page.clone())],
        TOKEN,
    );
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"], page["items"]);
    server.finish();

    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![json_http_response("200 OK", page)], TOKEN);
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "action: workflow_definition.deleted",
        "target: workflow_definition def_01k0z6r1w8f4jy2m7q9v3x5abc",
        "changes: 2",
    ] {
        assert!(
            stdout.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }
    server.finish();
}

#[test]
fn organization_audit_list_reads_organization_provider_row_records() {
    let actor = serde_json::json!({
        "kind": "principal",
        "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
    });
    let subject = serde_json::json!({
        "kind": "organization_provider_row",
        "id": "opr-01k0z6r1w8f4jy2m7q9v3x5abc"
    });
    let page = serde_json::json!({
        "items": [
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
                "2026-11-19T12:00:00Z",
                actor.clone(),
                "organization_provider_row.created",
                subject.clone(),
                serde_json::json!([
                    { "field": "provider", "after": "example-oauth" },
                    { "field": "state", "after": "disabled" },
                    { "field": "revision", "after": "1" },
                    { "field": "client_stored", "after": "false" }
                ]),
            ),
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                "2026-11-19T12:01:00Z",
                actor,
                "organization_provider_row.updated",
                subject,
                serde_json::json!([
                    { "field": "provider", "after": "example-oauth" },
                    { "field": "state", "before": "disabled", "after": "disabled" },
                    { "field": "revision", "before": "1", "after": "2" },
                    { "field": "client_stored", "after": "false" },
                    { "field": "changed_members", "after": "[\"displayName\"]" },
                    { "field": "client_removed", "after": "false" },
                    { "field": "disabled", "after": "false" }
                ]),
            ),
        ],
        "warnings": []
    });
    let response = json_http_response("200 OK", page.clone());
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![response.clone(), response], TOKEN);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let mut args = vec![
        "org",
        "audit",
        "list",
        "--org",
        "acme-research",
        "--allow-insecure-http",
    ];

    let human = run_with_env(&args, &environment);
    args.push("--json");
    let json = run_with_env(&args, &environment);

    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(
            request.lines().next().unwrap(),
            "GET /api/v1/organizations/acme-research/audit-records?vocabulary=16 HTTP/1.1"
        );
    }

    assert!(human.status.success(), "{human:?}");
    let stdout = String::from_utf8(human.stdout).unwrap();
    for expected in [
        "details: available",
        "action: organization_provider_row.created",
        "action: organization_provider_row.updated",
        "target: organization_provider_row opr-01k0z6r1w8f4jy2m7q9v3x5abc",
        "changes: 4",
        "revision: 1",
        "changes: 7",
        "revision: 1 → 2",
        "changed_members: [\"displayName\"]",
    ] {
        assert!(
            stdout.lines().any(|line| line == expected),
            "missing {expected}"
        );
    }

    assert!(json.status.success(), "{json:?}");
    let document: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(document["items"], page["items"]);
}

#[test]
fn organization_audit_list_reads_organization_oauth_credential_records() {
    let principal_id = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
    let runner_id = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";
    let run_id = "run_01k0z6r1w8f4jy2m7q9v3x5abc";
    let credential_id = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
    let subject = serde_json::json!({
        "kind": "organization_provider_credential",
        "id": credential_id,
    });
    let page = serde_json::json!({
        "items": [
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
                "2026-11-19T12:00:00Z",
                serde_json::json!({"kind": "principal", "principalId": principal_id}),
                "organization_provider_credential.created",
                subject.clone(),
                serde_json::json!([
                    {"field": "provider", "after": "jira"},
                    {"field": "version", "after": "1"},
                    {"field": "state", "after": "active"},
                    {"field": "audience", "after": "app_runs"},
                ]),
            ),
            audit_item(
                "aud_01k0z6r1w8f4jy2m7q9v3x5abd",
                "2026-11-19T12:01:00Z",
                serde_json::json!({"kind": "runner", "runnerId": runner_id}),
                "organization_provider_credential.token_issued",
                subject,
                serde_json::json!([
                    {"field": "version", "after": "1"},
                    {"field": "run_id", "after": run_id},
                    {"field": "runner_id", "after": runner_id},
                ]),
            ),
        ],
        "warnings": [],
    });
    let response = json_http_response("200 OK", page.clone());
    let (server, _directory, _path, credential_path) =
        organization::prepared_organization(vec![response.clone(), response], TOKEN);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let mut args = vec![
        "org",
        "audit",
        "list",
        "--org",
        "acme-research",
        "--allow-insecure-http",
    ];

    let human = run_with_env(&args, &environment);
    args.push("--json");
    let json = run_with_env(&args, &environment);

    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(
            request.lines().next().unwrap(),
            "GET /api/v1/organizations/acme-research/audit-records?vocabulary=16 HTTP/1.1"
        );
    }

    assert!(human.status.success(), "{human:?}");
    let stdout = String::from_utf8(human.stdout).unwrap();
    let records: Vec<_> = stdout.split("record: aud_").skip(1).collect();
    assert_eq!(records.len(), 2, "{stdout}");
    for (record, item) in records.into_iter().zip(page["items"].as_array().unwrap()) {
        let actor = &item["actor"];
        let actor = match actor["kind"].as_str().unwrap() {
            "principal" => format!("principal {principal_id}"),
            "runner" => format!("runner {runner_id}"),
            kind => panic!("unexpected actor kind {kind}"),
        };
        let mut expected = vec![
            "details: available".to_owned(),
            format!("actor: {actor}"),
            format!("action: {}", item["action"].as_str().unwrap()),
            format!("target: organization_provider_credential {credential_id}"),
        ];
        expected.extend(item["changes"].as_array().unwrap().iter().map(|change| {
            format!(
                "{}: {}",
                change["field"].as_str().unwrap(),
                change["after"].as_str().unwrap()
            )
        }));
        for line in expected {
            assert!(record.lines().any(|value| value == line), "missing {line}");
        }
    }

    assert!(json.status.success(), "{json:?}");
    let document: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(document["items"], page["items"]);
}

#[test]
fn organization_audit_reads_a_secret_key_change() {
    let page = serde_json::json!({
        "items": [audit_item(
            "aud_01k0z6r1w8f4jy2m7q9v3x5abc",
            "2026-11-18T12:00:00Z",
            serde_json::json!({
                "kind": "principal",
                "principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            "integration_token.created",
            serde_json::json!({
                "kind": "integration_token",
                "id": "itk_01k0z6r1w8f4jy2m7q9v3x5abc"
            }),
            serde_json::json!([
                { "field": "key", "after": "DEPLOY_KEY" }
            ]),
        )],
        "warnings": []
    });
    let (server, _directory, _path, credential_path) = organization::prepared_organization(
        vec![json_http_response("200 OK", page.clone())],
        TOKEN,
    );
    let output = run_with_env(
        &[
            "org",
            "audit",
            "list",
            "--org",
            "acme-research",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert!(output.status.success(), "{output:?}");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["items"], page["items"]);
    let request = &server.finish()[0];
    assert!(request.contains("vocabulary=16"), "{request}");
}
