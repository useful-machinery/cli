use std::net::TcpListener;
use std::time::Duration;

use url::Url;

use super::*;
use crate::credential::test_credential;
use crate::runner_http::test_server::{self, RecordedRequest};

const AGENT_LOGIN: &str = "agl_01k0z6r1w8f4jy2m7q9v3x5abc";
const GRANT_ID: &str = "pgr_01k0z6r1w8f4jy2m7q9v3x5abc";
const INSTALLATION_ID: &str = "ghi_01k0z6r1w8f4jy2m7q9v3x5abc";
const MATERIAL: &str = r#"{"tokens":{"access_token":"sentinel-agent-login-material"}}"#;
const RUN_ACTOR_BOOT: &str = "rbt_00000000000000000000000001";
const RUN_ACTOR_ASSIGNMENT: &str = "asn_00000000000000000000000001";

fn client(endpoint: &Url) -> HttpAgentLoginCloud {
    HttpAgentLoginCloud::new(ServingTarget::new(
        runner_http::Target::new(endpoint, &test_credential()).unwrap(),
    ))
}

#[test]
fn agent_login_requests_follow_the_serving_target() {
    test_server::assert_promoted_bearer(HttpAgentLoginCloud::new, |cloud| {
        let _ = cloud.status(&status_request());
    });
}

#[test]
fn an_unauthorized_assignment_sign_in_is_treated_as_a_missing_sign_in() {
    let refusal = include_str!(
        "../../../../../tests/fixtures/runner-credential-sign-in/v1/refusal-unauthorized.json"
    );
    let (endpoint, _request, server) = test_server::respond_once(
        "409 Conflict",
        &test_server::broker_headers("", refusal),
        refusal,
    );
    let answer = client(&endpoint).assignment_sign_in("boot", "assignment");
    server.join().unwrap();
    assert!(matches!(answer, Ok(AssignmentSignInAnswer::NotSignedIn)));
}

#[test]
fn run_actor_posts_the_assignment_and_reads_member_presence() {
    let expected_request =
        include_str!("../../../../../tests/fixtures/runner-credential-run-actor/v1/request.json");
    let member = include_str!(
        "../../../../../tests/fixtures/runner-credential-run-actor/v1/response-member.json"
    );
    let no_member = include_str!(
        "../../../../../tests/fixtures/runner-credential-run-actor/v1/response-no_member.json"
    );
    for (body, expected) in [(member, true), (no_member, false)] {
        let (endpoint, request, server) =
            test_server::respond_once("200 OK", &test_server::broker_headers("", body), body);
        let answer = client(&endpoint).assignment_has_member(RUN_ACTOR_BOOT, RUN_ACTOR_ASSIGNMENT);
        assert_eq!(answer, Ok(expected));

        server.join().unwrap();
        let request = request.try_recv().unwrap();
        assert!(
            request
                .head
                .starts_with("POST /v1/runner/credentials/run-actor HTTP/1.1\r\n")
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
            serde_json::from_str::<serde_json::Value>(expected_request).unwrap()
        );
    }
}

#[test]
fn run_actor_keeps_refusals_and_invalid_success_bodies_as_failures() {
    let refusal = include_str!(
        "../../../../../tests/fixtures/runner-credential-run-actor/v1/refusal-assignment_not_current.json"
    );
    for (status, body, expected) in [
        ("409 Conflict", refusal, CloudFailure::Status(409)),
        (
            "409 Conflict",
            r#"{"schemaVersion":1,"reason":"unexpected"}"#,
            CloudFailure::InvalidResponse,
        ),
        ("404 Not Found", "", CloudFailure::Status(404)),
        (
            "200 OK",
            r#"{"schemaVersion":1,"member":false,"principalId":"unexpected"}"#,
            CloudFailure::InvalidResponse,
        ),
        (
            "200 OK",
            r#"{"schemaVersion":2,"member":false}"#,
            CloudFailure::InvalidResponse,
        ),
    ] {
        let (endpoint, _request, server) =
            test_server::respond_once(status, &test_server::broker_headers("", body), body);
        let answer = client(&endpoint).assignment_has_member(RUN_ACTOR_BOOT, RUN_ACTOR_ASSIGNMENT);

        assert_eq!(answer, Err(expected));
        server.join().unwrap();
    }
}

/// What `ask` answers of a client whose Cloud reads its one request and
/// never answers it.
fn never_answered<T>(ask: impl FnOnce(&HttpAgentLoginCloud) -> T) -> T {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = Url::parse(&format!(
        "ws://{}/v1/runner/connect",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let (release, released) = std::sync::mpsc::sync_channel::<()>(0);
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        test_server::read_request(&mut stream);
        released.recv().unwrap();
    });
    let mut cloud = client(&endpoint);
    cloud.timeout = Duration::from_millis(200);
    let answer = ask(&cloud);
    release.send(()).unwrap();
    server.join().unwrap();
    answer
}

fn header<'a>(request: &'a RecordedRequest, name: &str) -> Option<&'a str> {
    request.head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn status_request() -> StatusRequest {
    StatusRequest {
        os: OperatingSystem::Linux,
        providers: vec![AgentLoginProvider::Codex],
        installed: vec![InstalledLogin {
            agent_login_id: AGENT_LOGIN.to_owned(),
            generation: 2,
            state: AgentLoginState::Ready,
            last_use: None,
        }],
    }
}

fn delivery_request() -> DeliveryRequest {
    DeliveryRequest {
        os: OperatingSystem::Macos,
        provider: AgentLoginProvider::Codex,
        agent_login_id: AGENT_LOGIN.to_owned(),
        generation: 3,
    }
}

fn answer_status(
    status: &str,
    headers: &str,
    body: &str,
) -> Result<Vec<ProviderLogin>, CloudFailure> {
    let (endpoint, _request, server) = test_server::respond_once(status, headers, body);
    let result = client(&endpoint).status(&status_request());
    server.join().unwrap();
    result
}

fn answer_delivery(status: &str, headers: &str, body: &str) -> Result<Delivery, DeliveryFailure> {
    let (endpoint, _request, server) = test_server::respond_once(status, headers, body);
    let result = client(&endpoint).delivery(&delivery_request());
    server.join().unwrap();
    result
}

fn delivery_answer() -> String {
    let material = base64::engine::general_purpose::STANDARD.encode(MATERIAL);
    format!(
        r#"{{"schemaVersion":1,"provider":"codex","credentialId":"{AGENT_LOGIN}","generation":3,"recordSchemaVersion":1,"material":"{material}"}}"#
    )
}

#[test]
fn status_posts_the_runner_report_with_its_bearer_and_reads_each_provider() {
    let answer = format!(
        r#"{{"schemaVersion":2,"credentials":[{{"provider":"codex","state":"authorized","credentialId":"{AGENT_LOGIN}","generation":3,"recordSchemaVersion":1}}]}}"#
    );
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &answer), &answer);

    let logins = client(&endpoint).status(&status_request()).unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/status HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(header(&request, "content-type"), Some("application/json"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::json!({
            "schemaVersion": 2,
            "os": "linux",
            "providers": [{
                "provider": "codex",
                "recordSchemaVersions": [1],
            }],
            "installed": [{"credentialId": AGENT_LOGIN, "generation": 2, "state": "delivered"}],
        })
    );
    assert_eq!(
        logins,
        [ProviderLogin {
            provider: AgentLoginProvider::Codex,
            agent_login_id: AGENT_LOGIN.to_owned(),
            status: LoginStatus::Authorized {
                generation: 3,
                record_schema_version: 1,
            },
        }]
    );
}

#[test]
fn status_omits_what_the_runner_has_not_got_and_derives_the_https_base() {
    let (endpoint, request, server) = test_server::respond_once(
        "200 OK",
        &test_server::broker_headers("", "{}"),
        r#"{"schemaVersion":2,"credentials":[]}"#,
    );
    let mut report = status_request();
    report.os = OperatingSystem::Macos;
    report.installed.clear();

    assert_eq!(client(&endpoint).status(&report), Ok(Vec::new()));
    let request = request.recv().unwrap();
    server.join().unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::json!({
            "schemaVersion": 2,
            "os": "macos",
            "providers": [{"provider": "codex", "recordSchemaVersions": [1]}],
            "installed": [],
        })
    );

    let secure = client(&Url::parse("wss://cloud.example/v1/runner/connect?boot=1").unwrap());
    let secure = secure.target.current();
    assert_eq!(
        secure.url(STATUS_PATH).as_str(),
        "https://cloud.example/v1/runner/credentials/status"
    );
    assert_eq!(
        secure.url(DELIVERY_PATH).as_str(),
        "https://cloud.example/v1/runner/credentials/delivery"
    );
}

#[test]
fn status_states_the_last_use_and_its_time_only_of_a_ready_install() {
    let at = OffsetDateTime::from_unix_timestamp(1_794_450_000).unwrap();
    let used = |outcome| {
        Some(LastUse {
            outcome,
            at,
            resets_at: None,
        })
    };
    let exhausted = Some(LastUse {
        outcome: UseOutcome::Exhausted,
        at,
        resets_at: Some(at + time::Duration::hours(1)),
    });
    let at = Some("2026-11-12T02:20:00Z");
    for (state, last_use, stated, stated_at, stated_reset) in [
        (
            Some(AgentLoginState::Ready),
            used(UseOutcome::Refused),
            Some("refused"),
            at,
            None,
        ),
        (
            Some(AgentLoginState::Ready),
            used(UseOutcome::Accepted),
            Some("accepted"),
            at,
            None,
        ),
        (
            Some(AgentLoginState::Ready),
            exhausted,
            Some("exhausted"),
            at,
            Some("2026-11-12T03:20:00Z"),
        ),
        (
            Some(AgentLoginState::Ready),
            used(UseOutcome::Exhausted),
            Some("exhausted"),
            at,
            None,
        ),
        (Some(AgentLoginState::Ready), None, None, None, None),
        (
            Some(AgentLoginState::StaleGeneration),
            exhausted,
            None,
            None,
            None,
        ),
        (None, used(UseOutcome::Refused), None, None, None),
    ] {
        let (endpoint, request, server) = test_server::respond_once(
            "200 OK",
            &test_server::broker_headers("", "{}"),
            r#"{"schemaVersion":2,"credentials":[]}"#,
        );
        let report = StatusRequest {
            os: OperatingSystem::Linux,
            providers: vec![AgentLoginProvider::Codex],
            installed: state
                .into_iter()
                .map(|state| InstalledLogin {
                    agent_login_id: AGENT_LOGIN.to_owned(),
                    generation: 2,
                    state,
                    last_use,
                })
                .collect(),
        };

        assert_eq!(client(&endpoint).status(&report), Ok(Vec::new()));
        let request = request.recv().unwrap();
        server.join().unwrap();
        let body = serde_json::from_str::<serde_json::Value>(&request.body).unwrap();
        let entry = &body["installed"][0];
        assert_eq!(
            entry.get("lastUse").and_then(serde_json::Value::as_str),
            stated,
            "{entry}"
        );
        assert_eq!(
            entry.get("lastUseAt").and_then(serde_json::Value::as_str),
            stated_at,
            "{entry}"
        );
        assert_eq!(
            entry.get("resetsAt").and_then(serde_json::Value::as_str),
            stated_reset,
            "{entry}"
        );
        assert_eq!(entry.get("state").is_some(), state.is_some(), "{entry}");
    }
}

#[test]
fn status_ignores_unknown_and_legacy_providers_and_reads_each_refusal_state() {
    let answer = format!(
        r#"{{"schemaVersion":2,"credentials":[{{"provider":"future_agent","state":"authorized","credentialId":"{AGENT_LOGIN}","generation":1,"recordSchemaVersion":1}},{{"provider":"claude_code","state":"authorized","credentialId":"{AGENT_LOGIN}","generation":2,"recordSchemaVersion":1}},{{"provider":"codex","state":"revoked","credentialId":"{AGENT_LOGIN}"}}]}}"#
    );
    assert_eq!(
        answer_status("200 OK", &test_server::broker_headers("", &answer), &answer),
        Ok(vec![ProviderLogin {
            provider: AgentLoginProvider::Codex,
            agent_login_id: AGENT_LOGIN.to_owned(),
            status: LoginStatus::Revoked,
        },])
    );
    for (state, status) in [
        ("unauthorized", LoginStatus::Unauthorized),
        ("unsupported_target", LoginStatus::UnsupportedTarget),
    ] {
        let answer = format!(
            r#"{{"schemaVersion":2,"credentials":[{{"provider":"codex","state":"{state}","credentialId":"{AGENT_LOGIN}"}}]}}"#
        );
        let logins =
            answer_status("200 OK", &test_server::broker_headers("", &answer), &answer).unwrap();
        assert_eq!(logins[0].status, status);
    }
}

#[test]
fn status_refuses_an_answer_that_is_not_private_or_not_the_closed_shape() {
    let entry = format!(
        r#"{{"provider":"codex","state":"authorized","credentialId":"{AGENT_LOGIN}","generation":3,"recordSchemaVersion":1}}"#
    );
    let valid = format!(r#"{{"schemaVersion":2,"credentials":[{entry}]}}"#);
    let cases = [
        (
            "Content-Type: application/json\r\n".to_owned(),
            valid.clone(),
        ),
        (
            test_server::broker_headers("", "{}"),
            format!(r#"{{"schemaVersion":2,"credentials":[{entry}],"next":null}}"#),
        ),
        (
            test_server::broker_headers("", "{}"),
            valid.replace(
                r#""recordSchemaVersion":1"#,
                r#""recordSchemaVersion":1,"extra":1"#,
            ),
        ),
        (
            test_server::broker_headers("", "{}"),
            format!(r#"{{"schemaVersion":1,"credentials":[{entry}]}}"#),
        ),
        (
            test_server::broker_headers("", "{}"),
            valid.replace("authorized", "suspended"),
        ),
        (
            test_server::broker_headers("", "{}"),
            format!(r#"{{"schemaVersion":2,"credentials":[{entry},{entry}]}}"#),
        ),
    ];
    for (headers, body) in cases {
        assert_eq!(
            answer_status("200 OK", &headers, &body),
            Err(CloudFailure::InvalidResponse),
            "{body}"
        );
    }
}

#[test]
fn status_decodes_two_credentials_of_the_same_provider() {
    let body =
        include_str!("../../../../../tests/fixtures/runner-credential-status/v2/response.json");
    let headers = test_server::broker_headers("", body);
    let entries = answer_status("200 OK", &headers, body).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].agent_login_id, AGENT_LOGIN);
    assert_eq!(entries[1].status, LoginStatus::Revoked);
}

#[test]
fn an_assignment_login_decodes_its_answer_and_every_refusal() {
    let request =
        include_str!("../../../../../tests/fixtures/runner-credential-login/v1/request.json");
    let request: serde_json::Value = serde_json::from_str(request).unwrap();
    let ask = |status, body| {
        let (endpoint, recorded, server) =
            test_server::respond_once(status, &test_server::broker_headers("", body), body);
        let answer = client(&endpoint).assignment_login(
            request["bootId"].as_str().unwrap(),
            request["assignmentId"].as_str().unwrap(),
        );
        server.join().unwrap();
        let sent = recorded.recv().unwrap();
        assert!(sent.head.starts_with("POST /v1/runner/credentials/login "));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&sent.body).unwrap(),
            request
        );
        answer
    };
    macro_rules! fixture {
        ($file:literal) => {
            include_str!(concat!(
                "../../../../../tests/fixtures/runner-credential-login/v1/",
                $file,
                ".json"
            ))
        };
    }
    assert_eq!(
        ask("200 OK", fixture!("response")),
        Ok(AssignmentLoginAnswer::Connected(AssignmentLogin::fixture(
            AGENT_LOGIN,
            3
        )))
    );
    for (body, expected) in [
        (
            fixture!("refusal-no_member"),
            Ok(AssignmentLoginAnswer::NoMember),
        ),
        (
            fixture!("refusal-not_connected"),
            Ok(AssignmentLoginAnswer::NotConnected),
        ),
        (
            fixture!("refusal-unauthorized"),
            Ok(AssignmentLoginAnswer::NotConnected),
        ),
        (
            fixture!("refusal-assignment_not_current"),
            Err(CloudFailure::Status(409)),
        ),
    ] {
        assert_eq!(ask("409 Conflict", body), expected);
    }
}

#[test]
fn delivery_posts_the_generation_asked_for_and_yields_the_decoded_material() {
    let answer = delivery_answer();
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &answer), &answer);

    let delivery = client(&endpoint).delivery(&delivery_request()).unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/delivery HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "os": "macos",
            "provider": "codex",
            "credentialId": AGENT_LOGIN,
            "generation": 3,
        })
    );
    assert_eq!(delivery.provider, AgentLoginProvider::Codex);
    assert_eq!(delivery.agent_login_id, AGENT_LOGIN);
    assert_eq!(delivery.generation, 3);
    assert_eq!(delivery.record_schema_version, 1);
    assert_eq!(delivery.material.as_bytes(), MATERIAL.as_bytes());
}

#[test]
fn delivery_refusal_yields_exactly_the_reason_cloud_names() {
    for (reason, refusal) in [
        ("unauthorized", DeliveryRefusal::Unauthorized),
        ("revoked", DeliveryRefusal::Revoked),
        ("stale_generation", DeliveryRefusal::StaleGeneration),
        ("unsupported_target", DeliveryRefusal::UnsupportedTarget),
    ] {
        let body = format!(r#"{{"schemaVersion":1,"reason":"{reason}"}}"#);
        assert_eq!(
            answer_delivery(
                "409 Conflict",
                &test_server::broker_headers("", &body),
                &body
            )
            .unwrap_err(),
            DeliveryFailure::Refused(refusal)
        );
    }
    let unknown = r#"{"schemaVersion":1,"reason":"expired"}"#;
    assert_eq!(
        answer_delivery(
            "409 Conflict",
            &test_server::broker_headers("", unknown),
            unknown
        )
        .unwrap_err(),
        DeliveryFailure::Cloud(CloudFailure::InvalidResponse)
    );
}

/// The pinned grant-token wire of `cli/tests/fixtures/runner-credential-token/v1/`.
fn grant_token_fixture(name: &str) -> String {
    let path = format!(
        "{}/../../tests/fixtures/runner-credential-token/v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap()
}

fn grant_token_request() -> GrantTokenRequest {
    let request: serde_json::Value =
        serde_json::from_str(&grant_token_fixture("request.json")).unwrap();
    GrantTokenRequest {
        boot_id: request["bootId"].as_str().unwrap().to_owned(),
        assignment_id: request["assignmentId"].as_str().unwrap().to_owned(),
        provider: GrantProvider::try_from(AgentLoginProvider::Gitlab).unwrap(),
        side: IntegrationAs::Any,
    }
}

fn answer_grant_token(
    status: &str,
    headers: &str,
    body: &str,
) -> Result<IssuedToken, GrantTokenFailure> {
    let (endpoint, _request, server) = test_server::respond_once(status, headers, body);
    let result = client(&endpoint).grant_token(&grant_token_request());
    server.join().unwrap();
    result
}

fn secret_fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../tests/fixtures/runner-credential-secret/v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn secret_request(side: IntegrationAs) -> SecretRequest {
    let request: serde_json::Value = serde_json::from_str(&secret_fixture("request.json")).unwrap();
    SecretRequest {
        boot_id: request["bootId"].as_str().unwrap().to_owned(),
        assignment_id: request["assignmentId"].as_str().unwrap().to_owned(),
        key: "DEPLOY_KEY".to_owned(),
        side,
    }
}

fn answer_secret(
    status: &str,
    body: &str,
    side: IntegrationAs,
) -> Result<IssuedSecret, SecretFailure> {
    let (endpoint, _request, server) =
        test_server::respond_once(status, &test_server::broker_headers("", body), body);
    let answer = client(&endpoint).secret(&secret_request(side));
    server.join().unwrap();
    answer
}

#[test]
fn a_secret_request_posts_the_pinned_body_and_reads_the_issued_secret() {
    let issued = secret_fixture("issued.json");
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &issued), &issued);
    let secret = client(&endpoint)
        .secret(&secret_request(IntegrationAs::Any))
        .unwrap();
    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/secret HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::from_str::<serde_json::Value>(&secret_fixture("request.json")).unwrap(),
    );
    assert_eq!(secret.key, "DEPLOY_KEY");
    assert_eq!(secret.side, IssuedTokenSide::Member);
    assert_eq!(secret.secret_id, "itk_00000000000000000000000001");
    assert_eq!(secret.version, 2);
    assert_eq!(secret.value.as_bytes(), b"test");
    assert_eq!(
        secret.expires_at,
        OffsetDateTime::from_unix_timestamp(1_794_607_200).unwrap()
    );
    assert_eq!(secret.refresh_after, Duration::from_secs(300));
}

fn secret_route_refusal(reason: &str) -> String {
    format!(r#"{{"schemaVersion": 1, "reason": "{reason}"}}"#)
}

#[test]
fn a_secret_refusal_names_the_reason_or_refuses_an_invalid_answer() {
    let pinned = secret_fixture("refusal.json");
    assert_eq!(
        answer_secret("409 Conflict", &pinned, IntegrationAs::Any).unwrap_err(),
        SecretFailure::Refused {
            reason: SecretRefusal::NeedsAttention,
            no_member: false
        },
    );
    assert_eq!(
        answer_secret(
            "409 Conflict",
            &secret_fixture("refusal-no_member.json"),
            IntegrationAs::Member,
        )
        .unwrap_err(),
        SecretFailure::Refused {
            reason: SecretRefusal::NoMember,
            no_member: false
        },
    );
    assert_eq!(
        answer_secret(
            "409 Conflict",
            &secret_fixture("refusal-any-no_member.json"),
            IntegrationAs::Any,
        )
        .unwrap_err(),
        SecretFailure::Refused {
            reason: SecretRefusal::Unauthorized,
            no_member: true
        },
    );
    for (reason, refusal) in [
        ("unauthorized", SecretRefusal::Unauthorized),
        ("revoked", SecretRefusal::Revoked),
        (
            "assignment_not_current",
            SecretRefusal::AssignmentNotCurrent,
        ),
        ("unavailable", SecretRefusal::Unavailable),
    ] {
        assert_eq!(
            answer_secret(
                "409 Conflict",
                &secret_route_refusal(reason),
                IntegrationAs::Any
            )
            .unwrap_err(),
            SecretFailure::Refused {
                reason: refusal,
                no_member: false
            },
        );
    }
    for body in [
        secret_route_refusal("provider_unavailable"),
        // A credential reason accompanies `needs_attention` and nothing else, and a
        // secret's is `expired` alone.
        secret_route_refusal("needs_attention"),
        pinned.replace("needs_attention", "revoked"),
        pinned.replace("expired", "exhausted"),
        pinned.replace(r#""schemaVersion": 1"#, r#""schemaVersion": 2"#),
        pinned.replace(
            r#""reason": "needs_attention""#,
            r#""reason": "needs_attention", "other": true"#,
        ),
    ] {
        assert_eq!(
            answer_secret("409 Conflict", &body, IntegrationAs::Any).unwrap_err(),
            SecretFailure::Cloud(CloudFailure::InvalidResponse),
            "{body}"
        );
    }
    assert_eq!(
        answer_secret("404 Not Found", "", IntegrationAs::Any).unwrap_err(),
        SecretFailure::NoRoute
    );
}

fn provider_key_request(side: IntegrationAs) -> GrantTokenRequest {
    let request: serde_json::Value =
        serde_json::from_str(&secret_fixture("provider-key-request.json")).unwrap();
    GrantTokenRequest {
        boot_id: request["bootId"].as_str().unwrap().to_owned(),
        assignment_id: request["assignmentId"].as_str().unwrap().to_owned(),
        provider: GrantProvider::token_service("anthropic").unwrap(),
        side,
    }
}

fn answer_provider_key(
    status: &str,
    body: &str,
    side: IntegrationAs,
) -> Result<IssuedToken, GrantTokenFailure> {
    let (endpoint, _request, server) =
        test_server::respond_once(status, &test_server::broker_headers("", body), body);
    let answer = client(&endpoint).grant_token(&provider_key_request(side));
    server.join().unwrap();
    answer
}

// A coding agent's key is asked over the route that issues a secret, named by its key
// service and never by a key, and is read as that service's integration token.
#[test]
fn a_key_service_request_posts_its_provider_to_the_secret_route_and_reads_the_issued_key() {
    let issued = secret_fixture("issued-provider-key.json");
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &issued), &issued);
    let key = client(&endpoint)
        .grant_token(&provider_key_request(IntegrationAs::Any))
        .unwrap();
    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/secret HTTP/1.1\r\n")
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::from_str::<serde_json::Value>(&secret_fixture("provider-key-request.json"))
            .unwrap(),
    );
    assert_eq!(
        key.issuer,
        Issuer::IntegrationToken("itk_00000000000000000000000002".to_owned())
    );
    assert_eq!(key.side, IssuedTokenSide::Org);
    assert_eq!(key.generation, 2);
    assert_eq!(key.access_token.as_bytes(), b"test");
    assert_eq!(key.refresh_after, Duration::from_secs(300));
}

#[test]
fn a_key_service_refusal_maps_to_the_token_failure_and_names_why_a_key_needs_attention() {
    for (body, failure) in [
        (
            secret_fixture("provider-key-refusal.json"),
            GrantTokenFailure::NeedsAttention(CredentialReason::Exhausted),
        ),
        (
            secret_fixture("provider-key-refusal.json").replace("exhausted", "refused"),
            GrantTokenFailure::NeedsAttention(CredentialReason::Refused),
        ),
        (
            secret_route_refusal("unauthorized"),
            GrantTokenFailure::Refused(GrantTokenRefusal::Unauthorized),
        ),
        (
            secret_route_refusal("revoked"),
            GrantTokenFailure::Refused(GrantTokenRefusal::Revoked),
        ),
        (
            secret_route_refusal("assignment_not_current"),
            GrantTokenFailure::Refused(GrantTokenRefusal::AssignmentNotCurrent),
        ),
        (
            secret_route_refusal("unavailable"),
            GrantTokenFailure::Refused(GrantTokenRefusal::ProviderUnavailable),
        ),
        (
            secret_route_refusal("needs_attention"),
            GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
        ),
    ] {
        assert_eq!(
            answer_provider_key("409 Conflict", &body, IntegrationAs::Any).unwrap_err(),
            failure,
            "{body}"
        );
    }
    let no_member = answer_provider_key(
        "409 Conflict",
        &secret_fixture("refusal-no_member.json"),
        IntegrationAs::Member,
    )
    .unwrap_err();
    assert_eq!(
        no_member,
        GrantTokenFailure::Refused(GrantTokenRefusal::NoMember)
    );
    assert_eq!(no_member.refusal(), Some(GrantTokenRefusal::Unauthorized));
    let any_no_member = secret_fixture("refusal-any-no_member.json");
    let failure =
        answer_provider_key("409 Conflict", &any_no_member, IntegrationAs::Any).unwrap_err();
    assert_eq!(failure.refusal(), Some(GrantTokenRefusal::Unauthorized));
    assert_eq!(
        failure,
        GrantTokenFailure::RefusedWithoutMember(GrantTokenRejection::Refused(
            GrantTokenRefusal::Unauthorized
        )),
    );
    assert_eq!(
        answer_provider_key("409 Conflict", &any_no_member, IntegrationAs::Org).unwrap_err(),
        GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
    );
    let unknown_field =
        any_no_member.replace(r#""noMember": true"#, r#""noMember": true, "other": true"#);
    assert_eq!(
        answer_provider_key("409 Conflict", &unknown_field, IntegrationAs::Any).unwrap_err(),
        GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
    );
    assert_eq!(
        answer_provider_key("404 Not Found", "", IntegrationAs::Any).unwrap_err(),
        GrantTokenFailure::NoRoute
    );
}

// A secret's answer cannot satisfy a key request, nor a key's a secret request.
#[test]
fn a_secret_route_answer_must_carry_the_discriminator_that_was_asked() {
    let secret = secret_fixture("issued.json");
    let key = secret_fixture("issued-provider-key.json");
    for body in [
        secret.clone(),
        key.replace("anthropic", "openai"),
        key.replace("itk_", "pgr_"),
        key.replace(r#""version": 2"#, r#""version": 0"#),
        key.replace(r#""tokenId""#, r#""secretId""#),
    ] {
        assert_eq!(
            answer_provider_key("200 OK", &body, IntegrationAs::Any).unwrap_err(),
            GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
            "{body}"
        );
    }
    assert_eq!(
        answer_provider_key("200 OK", &key, IntegrationAs::Member).unwrap_err(),
        GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
    );
    assert_eq!(
        answer_secret("200 OK", &key, IntegrationAs::Any).unwrap_err(),
        SecretFailure::Cloud(CloudFailure::InvalidResponse),
    );
}

#[test]
fn a_secret_answer_must_match_the_requested_key_and_side_and_the_closed_schema() {
    let valid = secret_fixture("issued.json");
    for (body, side) in [
        (
            valid.replace("DEPLOY_KEY", "SIGNING_KEY"),
            IntegrationAs::Any,
        ),
        (valid.clone(), IntegrationAs::Org),
        (
            valid.replace(r#""version": 2"#, r#""version": 0"#),
            IntegrationAs::Any,
        ),
        (
            valid.replace(r#""version": 2"#, r#""version": 2, "other": true"#),
            IntegrationAs::Any,
        ),
        (valid.replace("itk_", "pgr_"), IntegrationAs::Any),
    ] {
        assert_eq!(
            answer_secret("200 OK", &body, side).unwrap_err(),
            SecretFailure::Cloud(CloudFailure::InvalidResponse),
        );
    }
}

#[test]
fn a_grant_token_request_posts_the_pinned_body_and_reads_the_issued_token() {
    let issued = grant_token_fixture("issued.json");
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &issued), &issued);

    let token = client(&endpoint)
        .grant_token(&grant_token_request())
        .unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/access-token HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(header(&request, "content-type"), Some("application/json"));
    let body: serde_json::Value = serde_json::from_str(&request.body).unwrap();
    assert_eq!(body["schemaVersion"], 2);
    assert_eq!(body["side"], "any");
    assert_eq!(
        body,
        serde_json::from_str::<serde_json::Value>(&grant_token_fixture("request.json")).unwrap()
    );
    assert_eq!(token.issuer, Issuer::Grant(GRANT_ID.to_owned()));
    assert_eq!(token.side, IssuedTokenSide::Member);
    assert_eq!(token.generation, 4);
    assert_eq!(
        token.access_token.as_bytes(),
        b"synthetic-grant-access-token"
    );
    // 2026-11-13T22:00:00Z.
    let expiry = OffsetDateTime::from_unix_timestamp(1_794_607_200).unwrap();
    assert_eq!(token.expires_at, expiry);
    assert_eq!(token.refresh_after, std::time::Duration::from_secs(5040));

    // Cloud writes the expiry with a fraction of a second when it has one.
    let fractional = issued.replace("2026-11-13T22:00:00Z", "2026-11-13T22:00:00.123456Z");
    let token = answer_grant_token(
        "200 OK",
        &test_server::broker_headers("", &fractional),
        &fractional,
    )
    .unwrap();
    assert_eq!(
        token.expires_at,
        expiry + time::Duration::microseconds(123_456)
    );
}

#[test]
fn a_grant_token_refusal_yields_exactly_the_reason_cloud_names() {
    let pinned = grant_token_fixture("refusal.json");
    assert_eq!(
        answer_grant_token(
            "409 Conflict",
            &test_server::broker_headers("", &pinned),
            &pinned
        )
        .unwrap_err(),
        GrantTokenFailure::NeedsAttention(CredentialReason::Expired)
    );
    let no_member = grant_token_fixture("refusal-no_member.json");
    assert_eq!(
        answer_grant_token(
            "409 Conflict",
            &test_server::broker_headers("", &no_member),
            &no_member,
        )
        .unwrap_err(),
        GrantTokenFailure::Refused(GrantTokenRefusal::NoMember),
    );
    let any_no_member = grant_token_fixture("refusal-any-no_member.json");
    let failure = answer_grant_token(
        "409 Conflict",
        &test_server::broker_headers("", &any_no_member),
        &any_no_member,
    )
    .unwrap_err();
    assert_eq!(failure.refusal(), Some(GrantTokenRefusal::NeedsAttention));
    assert_eq!(
        failure,
        GrantTokenFailure::RefusedWithoutMember(GrantTokenRejection::NeedsAttention(
            CredentialReason::Expired
        )),
    );
    for (reason, refusal) in [
        ("unauthorized", GrantTokenRefusal::Unauthorized),
        ("revoked", GrantTokenRefusal::Revoked),
        (
            "provider_unavailable",
            GrantTokenRefusal::ProviderUnavailable,
        ),
        (
            "assignment_not_current",
            GrantTokenRefusal::AssignmentNotCurrent,
        ),
    ] {
        let body = format!(r#"{{"schemaVersion":2,"reason":"{reason}"}}"#);
        assert_eq!(
            answer_grant_token(
                "409 Conflict",
                &test_server::broker_headers("", &body),
                &body
            )
            .unwrap_err(),
            GrantTokenFailure::Refused(refusal)
        );
    }
    for (label, reason) in [
        ("refused", CredentialReason::Refused),
        ("exhausted", CredentialReason::Exhausted),
        ("scope_missing", CredentialReason::ScopeMissing),
        (
            "unverified_authority",
            CredentialReason::UnverifiedAuthority,
        ),
    ] {
        let body = format!(
            r#"{{"schemaVersion":2,"reason":"needs_attention","credentialReason":"{label}"}}"#
        );
        let failure = answer_grant_token(
            "409 Conflict",
            &test_server::broker_headers("", &body),
            &body,
        )
        .unwrap_err();
        assert_eq!(failure, GrantTokenFailure::NeedsAttention(reason));
        assert_eq!(failure.refusal(), Some(GrantTokenRefusal::NeedsAttention));
    }
    for invalid in [
        r#"{"schemaVersion":2,"reason":"reconnect_required"}"#,
        r#"{"schemaVersion":2,"reason":"needs_attention"}"#,
        r#"{"schemaVersion":2,"reason":"needs_attention","credentialReason":"unknown"}"#,
        r#"{"schemaVersion":2,"reason":"revoked","credentialReason":"expired"}"#,
        r#"{"schemaVersion":2,"reason":"revoked","credentialReason":null}"#,
        r#"{"schemaVersion":1,"reason":"revoked"}"#,
        r#"{"schemaVersion":2,"reason":"revoked","noMember":true,"other":true}"#,
        r#"{"schemaVersion":2,"reason":"revoked","noMember":false}"#,
    ] {
        assert_eq!(
            answer_grant_token(
                "409 Conflict",
                &test_server::broker_headers("", invalid),
                invalid
            )
            .unwrap_err(),
            GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
            "{invalid}"
        );
    }
}

#[test]
fn a_cloud_without_the_grant_token_route_authorizes_nothing_and_a_failing_one_is_unavailable() {
    assert_eq!(
        answer_grant_token("404 Not Found", "", "").unwrap_err(),
        GrantTokenFailure::NoRoute
    );
    for (status, code, headers) in [
        ("401 Unauthorized", 401, ""),
        ("429 Too Many Requests", 429, "Retry-After: 7\r\n"),
        ("503 Service Unavailable", 503, ""),
    ] {
        assert_eq!(
            answer_grant_token(status, headers, "").unwrap_err(),
            GrantTokenFailure::Cloud(CloudFailure::Status(code)),
            "{status}"
        );
    }

    assert_eq!(
        never_answered(|cloud| cloud.grant_token(&grant_token_request()).unwrap_err()),
        GrantTokenFailure::Cloud(CloudFailure::Transport)
    );
}

#[test]
fn a_grant_token_answer_of_another_shape_or_an_unusable_token_is_invalid() {
    let valid = grant_token_fixture("issued.json");
    for body in [
        valid.replace(r#""provider": "gitlab.com""#, r#""provider": "gitlab""#),
        valid.replace(r#""schemaVersion": 2"#, r#""schemaVersion": 1"#),
        valid.replace(r#""generation": 4"#, r#""generation": 0"#),
        valid.replace(GRANT_ID, AGENT_LOGIN),
        valid.replace("synthetic-grant-access-token", "two words"),
        valid.replace("synthetic-grant-access-token", ""),
        valid.replace("synthetic-grant-access-token", &"t".repeat(4097)),
        valid.replace("2026-11-13T22:00:00Z", "tomorrow"),
        valid.replace(
            r#""refreshAfterSeconds": 5040"#,
            r#""refreshAfterSeconds": -1"#,
        ),
        valid.replace(
            r#""refreshAfterSeconds": 5040"#,
            r#""refreshAfterSeconds": 5040, "refreshToken": "x""#,
        ),
        "{".to_owned(),
    ] {
        assert_ne!(body, valid);
        assert_eq!(
            answer_grant_token("200 OK", &test_server::broker_headers("", &body), &body)
                .unwrap_err(),
            GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
            "{body}"
        );
    }
    // An answer that is not private is not read.
    assert_eq!(
        answer_grant_token("200 OK", "Content-Type: application/json\r\n", &valid).unwrap_err(),
        GrantTokenFailure::Cloud(CloudFailure::InvalidResponse)
    );
}

/// The pinned provider-list wire of
/// `cli/tests/fixtures/runner-credential-providers/v1/`.
fn grant_providers_fixture(name: &str) -> String {
    let path = format!(
        "{}/../../tests/fixtures/runner-credential-providers/v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap()
}

fn grant_providers_request() -> GrantProvidersRequest {
    let request: serde_json::Value =
        serde_json::from_str(&grant_providers_fixture("request.json")).unwrap();
    GrantProvidersRequest {
        boot_id: request["bootId"].as_str().unwrap().to_owned(),
        assignment_id: request["assignmentId"].as_str().unwrap().to_owned(),
    }
}

fn answer_grant_providers(
    status: &str,
    headers: &str,
    body: &str,
) -> Result<Vec<ListedProvider>, GrantProvidersFailure> {
    let (endpoint, _request, server) = test_server::respond_once(status, headers, body);
    let result = client(&endpoint).grant_providers(&grant_providers_request());
    server.join().unwrap();
    result
}

fn listed(provider: &str, token: &str, token_file: &str) -> ListedProvider {
    ListedProvider {
        provider: provider.to_owned(),
        token: token.to_owned(),
        token_file: token_file.to_owned(),
    }
}

/// A list answer of `entries`, each an entry of the closed shape.
fn providers_answer(entries: &[String]) -> String {
    format!(
        r#"{{"schemaVersion":1,"providers":[{}]}}"#,
        entries.join(",")
    )
}

fn provider_entry(provider: &str) -> String {
    format!(
        r#"{{"provider":"{provider}","environment":{{"token":"EXAMPLE_ACCESS_TOKEN","tokenFile":"EXAMPLE_ACCESS_TOKEN_FILE"}}}}"#
    )
}

#[test]
fn a_provider_list_request_posts_the_pinned_body_and_reads_each_listed_provider() {
    let pinned = grant_providers_fixture("listed.json");
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &pinned), &pinned);

    let providers = client(&endpoint)
        .grant_providers(&grant_providers_request())
        .unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/oauth-providers HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(header(&request, "content-type"), Some("application/json"));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::from_str::<serde_json::Value>(&grant_providers_fixture("request.json"))
            .unwrap()
    );
    assert_eq!(
        providers,
        [
            listed("github", "GH_TOKEN", "GH_TOKEN_FILE"),
            listed(
                "example",
                "EXAMPLE_ACCESS_TOKEN",
                "EXAMPLE_ACCESS_TOKEN_FILE"
            ),
        ]
    );

    let empty = grant_providers_fixture("empty.json");
    assert_eq!(
        answer_grant_providers("200 OK", &test_server::broker_headers("", &empty), &empty),
        Ok(Vec::new())
    );
}

#[test]
fn a_provider_list_refusal_is_assignment_not_current_and_any_other_refusal_is_invalid() {
    let pinned = grant_providers_fixture("refusal.json");
    assert_eq!(
        answer_grant_providers(
            "409 Conflict",
            &test_server::broker_headers("", &pinned),
            &pinned
        ),
        Err(GrantProvidersFailure::AssignmentNotCurrent)
    );
    for body in [
        pinned.replace("assignment_not_current", "revoked"),
        pinned.replace("assignment_not_current", "unauthorized"),
        pinned.replace(r#""schemaVersion": 1"#, r#""schemaVersion": 2"#),
    ] {
        assert_ne!(body, pinned);
        assert_eq!(
            answer_grant_providers(
                "409 Conflict",
                &test_server::broker_headers("", &body),
                &body
            ),
            Err(GrantProvidersFailure::Cloud(CloudFailure::InvalidResponse)),
            "{body}"
        );
    }
}

#[test]
fn a_cloud_without_the_provider_list_route_is_no_route_and_a_failing_one_is_unavailable() {
    assert_eq!(
        answer_grant_providers("404 Not Found", "", ""),
        Err(GrantProvidersFailure::NoRoute)
    );
    for (status, code) in [
        ("500 Internal Server Error", 500),
        ("503 Service Unavailable", 503),
    ] {
        assert_eq!(
            answer_grant_providers(status, "", ""),
            Err(GrantProvidersFailure::Cloud(CloudFailure::Status(code))),
            "{status}"
        );
    }

    assert_eq!(
        never_answered(|cloud| cloud.grant_providers(&grant_providers_request())),
        Err(GrantProvidersFailure::Cloud(CloudFailure::Transport))
    );
}

#[test]
fn a_provider_list_of_another_shape_or_with_an_unusable_id_is_invalid() {
    let valid = grant_providers_fixture("listed.json");
    let mut bodies = vec![
        valid.replace(
            r#""schemaVersion": 1,"#,
            r#""schemaVersion": 1, "nextCursor": "x","#,
        ),
        valid.replace(
            r#""provider": "example","#,
            r#""provider": "example", "grantId": "x","#,
        ),
        valid.replace(
            r#""tokenFile": "GH_TOKEN_FILE""#,
            r#""tokenFile": "GH_TOKEN_FILE", "refreshToken": "x""#,
        ),
        valid.replace(r#""schemaVersion": 1"#, r#""schemaVersion": 2"#),
        r#"{"schemaVersion":1}"#.to_owned(),
        r#"{"schemaVersion":1,"providers":null}"#.to_owned(),
        providers_answer(
            &(0..33)
                .map(|index| provider_entry(&format!("example{index}")))
                .collect::<Vec<_>>(),
        ),
        valid.replace(r#""provider": "github""#, r#""provider": "example""#),
        providers_answer(&[r#"{"provider":"example"}"#.to_owned()]),
        providers_answer(&[
            r#"{"provider":"example","environment":{"token":"EXAMPLE_ACCESS_TOKEN"}}"#.to_owned(),
        ]),
        "{".to_owned(),
    ];
    for id in ["Example", "claude_code", "", &"e".repeat(64)] {
        bodies.push(providers_answer(&[provider_entry(id)]));
    }
    for body in &bodies {
        assert_ne!(*body, valid);
        assert_eq!(
            answer_grant_providers("200 OK", &test_server::broker_headers("", body), body),
            Err(GrantProvidersFailure::Cloud(CloudFailure::InvalidResponse)),
            "{body}"
        );
    }
    // The longest id there is, and 32 entries, are a list.
    let longest = "e".repeat(63);
    let body = providers_answer(&[provider_entry(&longest)]);
    assert_eq!(
        answer_grant_providers("200 OK", &test_server::broker_headers("", &body), &body)
            .unwrap()
            .len(),
        1
    );
    let body = providers_answer(
        &(0..32)
            .map(|index| provider_entry(&format!("example{index}")))
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        answer_grant_providers("200 OK", &test_server::broker_headers("", &body), &body)
            .unwrap()
            .len(),
        32
    );
    // An answer that is not private is not read.
    assert_eq!(
        answer_grant_providers("200 OK", "Content-Type: application/json\r\n", &valid),
        Err(GrantProvidersFailure::Cloud(CloudFailure::InvalidResponse))
    );
}

#[test]
fn a_token_request_for_a_configured_provider_names_its_id_and_reads_only_its_answer() {
    let example = GrantProvider::listed("example").unwrap();
    let issued = grant_token_fixture("issued.json")
        .replace(r#""provider": "gitlab.com""#, r#""provider": "example""#);
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &issued), &issued);
    let configured = GrantTokenRequest {
        provider: example,
        ..grant_token_request()
    };

    let token = client(&endpoint).grant_token(&configured).unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    let mut expected =
        serde_json::from_str::<serde_json::Value>(&grant_token_fixture("request.json")).unwrap();
    expected["provider"] = "example".into();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        expected
    );
    assert_eq!(token.issuer, Issuer::Grant(GRANT_ID.to_owned()));

    // An answer for another provider, even one of the runner's three, is
    // not the configured provider's token.
    let other = grant_token_fixture("issued.json");
    let (endpoint, _request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &other), &other);
    assert_eq!(
        client(&endpoint).grant_token(&configured).unwrap_err(),
        GrantTokenFailure::Cloud(CloudFailure::InvalidResponse)
    );
    server.join().unwrap();

    // The runner's three are asked for as before: `gitlab.com` exactly as
    // the pinned request, and `github` under its own id.
    let (endpoint, request, server) = test_server::respond_once("404 Not Found", "", "");
    let github = GrantTokenRequest {
        provider: GrantProvider::try_from(AgentLoginProvider::Github).unwrap(),
        ..grant_token_request()
    };
    assert_eq!(
        client(&endpoint).grant_token(&github).unwrap_err(),
        GrantTokenFailure::NoRoute
    );
    let request = request.recv().unwrap();
    server.join().unwrap();
    expected["provider"] = "github".into();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        expected
    );
}

fn answer_credential_providers(
    status: &str,
    headers: &str,
    body: &str,
) -> Result<Vec<ListedProvider>, GrantProvidersFailure> {
    let (endpoint, _request, server) = test_server::respond_once(status, headers, body);
    let result = client(&endpoint).credential_providers(&grant_providers_request());
    server.join().unwrap();
    result
}

#[test]
fn a_credential_provider_list_request_posts_the_pinned_body_and_reads_every_row() {
    let pinned = grant_providers_fixture("credential-providers.json");
    let (endpoint, request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", &pinned), &pinned);

    let rows = client(&endpoint)
        .credential_providers(&grant_providers_request())
        .unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credentials/providers HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
        serde_json::from_str::<serde_json::Value>(&grant_providers_fixture("request.json"))
            .unwrap()
    );
    // Every row, the runner's three included.
    assert_eq!(
        rows,
        [
            listed("github", "GH_TOKEN", "GH_TOKEN_FILE"),
            listed("gitlab.com", "GITLAB_TOKEN", "GITLAB_TOKEN_FILE"),
            listed(
                "linear",
                "USEFUL_LINEAR_ACCESS_TOKEN",
                "USEFUL_LINEAR_ACCESS_TOKEN_FILE"
            ),
        ]
    );

    // The table holds at most 256 rows.
    let entries = |count: usize| {
        providers_answer(
            &(0..count)
                .map(|index| provider_entry(&format!("example{index}")))
                .collect::<Vec<_>>(),
        )
    };
    let full = entries(256);
    assert_eq!(
        answer_credential_providers("200 OK", &test_server::broker_headers("", &full), &full)
            .unwrap()
            .len(),
        256
    );
    let over = entries(257);
    assert_eq!(
        answer_credential_providers("200 OK", &test_server::broker_headers("", &over), &over),
        Err(GrantProvidersFailure::Cloud(CloudFailure::InvalidResponse))
    );
}

#[test]
fn a_credential_provider_list_is_no_route_assignment_not_current_or_invalid_as_cloud_answers_it() {
    assert_eq!(
        answer_credential_providers("404 Not Found", "", ""),
        Err(GrantProvidersFailure::NoRoute)
    );
    let refusal = grant_providers_fixture("refusal.json");
    assert_eq!(
        answer_credential_providers(
            "409 Conflict",
            &test_server::broker_headers("", &refusal),
            &refusal
        ),
        Err(GrantProvidersFailure::AssignmentNotCurrent)
    );
    assert_eq!(
        answer_credential_providers("503 Service Unavailable", "", ""),
        Err(GrantProvidersFailure::Cloud(CloudFailure::Status(503)))
    );

    let valid = grant_providers_fixture("credential-providers.json");
    let bodies = [
        valid.replace(r#""schemaVersion": 1"#, r#""schemaVersion": 2"#),
        // An unknown member.
        valid.replace(
            r#""provider": "github","#,
            r#""provider": "github", "kind": "oauth","#,
        ),
        // A repeated id.
        valid.replace(r#""provider": "linear""#, r#""provider": "github""#),
        // An id that is not a provider id.
        valid.replace(r#""provider": "github""#, r#""provider": "GitHub""#),
    ];
    for body in &bodies {
        assert_ne!(*body, valid);
        assert_eq!(
            answer_credential_providers("200 OK", &test_server::broker_headers("", body), body),
            Err(GrantProvidersFailure::Cloud(CloudFailure::InvalidResponse)),
            "{body}"
        );
    }
}

/// What `request` is answered with `body`.
fn answer_token_request(
    request: &GrantTokenRequest,
    body: &str,
) -> Result<IssuedToken, GrantTokenFailure> {
    let (endpoint, _request, server) =
        test_server::respond_once("200 OK", &test_server::broker_headers("", body), body);
    let result = client(&endpoint).grant_token(request);
    server.join().unwrap();
    result
}

/// The pinned answer, for the provider Cloud names `provider` and issued
/// under `id`.
fn issued_for(provider: &str, id: &str) -> String {
    grant_token_fixture("issued.json")
        .replace(
            r#""provider": "gitlab.com""#,
            &format!(r#""provider": "{provider}""#),
        )
        .replace(GRANT_ID, id)
}

#[test]
fn a_grant_token_answer_requires_a_concrete_side_matching_its_issuer() {
    let github = GrantTokenRequest {
        provider: GrantProvider::try_from(AgentLoginProvider::Github).unwrap(),
        ..grant_token_request()
    };
    let mut answer: serde_json::Value =
        serde_json::from_str(&issued_for("github", GRANT_ID)).unwrap();
    answer.as_object_mut().unwrap().remove("side");
    assert_eq!(
        answer_token_request(&github, &answer.to_string()).unwrap_err(),
        GrantTokenFailure::Cloud(CloudFailure::InvalidResponse)
    );
    for (id, side) in [
        (GRANT_ID, "any"),
        (GRANT_ID, "org"),
        (INSTALLATION_ID, "member"),
    ] {
        answer["issuerId"] = id.into();
        answer["side"] = side.into();
        assert_eq!(
            answer_token_request(&github, &answer.to_string()).unwrap_err(),
            GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
            "{id} as {side}"
        );
    }
}

#[test]
fn only_a_configured_oauth_provider_can_answer_with_an_organization_grant() {
    let issued = grant_token_fixture("issued-organization-credential.json");
    let mut request = GrantTokenRequest {
        provider: GrantProvider::listed("jira").unwrap(),
        ..grant_token_request()
    };
    let issuer_id = "pgr_01k0z6r1w8f4jy2m7q9v3x5abd";
    for side in [IntegrationAs::Any, IntegrationAs::Org] {
        request.side = side;
        let token = answer_token_request(&request, &issued).unwrap();
        assert_eq!(token.issuer, Issuer::Grant(issuer_id.to_owned()));
        assert_eq!(token.side, IssuedTokenSide::Org);
        assert_eq!(token.generation, 2);
        assert_eq!(
            token.access_token.as_bytes(),
            b"synthetic-organization-credential"
        );
    }
    request.side = IntegrationAs::Member;
    let invalid = GrantTokenFailure::Cloud(CloudFailure::InvalidResponse);
    assert_eq!(
        answer_token_request(&request, &issued).unwrap_err(),
        invalid
    );

    request.side = IntegrationAs::Any;
    let connection = issued.replace(issuer_id, INSTALLATION_ID);
    assert_eq!(
        answer_token_request(&request, &connection).unwrap_err(),
        invalid
    );
    for provider in ["github", "gitlab.com", "linear"] {
        request.provider = GrantProvider::listed(provider).unwrap();
        let answer = issued.replace(
            r#""provider": "jira""#,
            &format!(r#""provider": "{provider}""#),
        );
        assert_eq!(
            answer_token_request(&request, &answer).unwrap_err(),
            invalid,
            "{provider}"
        );
    }
}

#[test]
fn a_github_answer_is_read_as_issued_under_the_installation_or_grant_it_names() {
    let github = GrantTokenRequest {
        provider: GrantProvider::try_from(AgentLoginProvider::Github).unwrap(),
        ..grant_token_request()
    };

    let org = |id| issued_for("github", id).replace(r#""side": "member""#, r#""side": "org""#);
    let token = answer_token_request(&github, &org(INSTALLATION_ID)).unwrap();

    assert_eq!(
        token.issuer,
        Issuer::Installation(INSTALLATION_ID.to_owned())
    );
    assert_eq!(token.side, IssuedTokenSide::Org);
    assert_eq!(token.generation, 4);
    assert_eq!(
        token.access_token.as_bytes(),
        b"synthetic-grant-access-token"
    );
    assert_eq!(
        answer_token_request(&github, &issued_for("github", GRANT_ID))
            .unwrap()
            .issuer,
        Issuer::Grant(GRANT_ID.to_owned())
    );
    let invalid = GrantTokenFailure::Cloud(CloudFailure::InvalidResponse);
    assert_eq!(
        answer_token_request(&github, &issued_for("github", INSTALLATION_ID)).unwrap_err(),
        invalid
    );
    for id in [
        "itk_01k0z6r1w8f4jy2m7q9v3x5abc",
        AGENT_LOGIN,
        "ghi_short",
        "cna_01k0z6r1w8f4jy2m7q9v3x5abc",
    ] {
        assert_eq!(
            answer_token_request(&github, &org(id)).unwrap_err(),
            invalid,
            "{id}"
        );
    }
}

#[test]
fn an_installations_answer_is_invalid_for_any_provider_but_github() {
    for (provider, id) in [
        (
            GrantProvider::try_from(AgentLoginProvider::Gitlab).unwrap(),
            "gitlab.com",
        ),
        (
            GrantProvider::try_from(AgentLoginProvider::Linear).unwrap(),
            "linear",
        ),
        (GrantProvider::listed("example").unwrap(), "example"),
    ] {
        let request = GrantTokenRequest {
            provider,
            ..grant_token_request()
        };
        assert_eq!(
            answer_token_request(&request, &issued_for(id, INSTALLATION_ID)).unwrap_err(),
            GrantTokenFailure::Cloud(CloudFailure::InvalidResponse),
            "{id}"
        );
        // The same answer naming a grant is that provider's.
        assert_eq!(
            answer_token_request(&request, &issued_for(id, GRANT_ID))
                .unwrap()
                .issuer,
            Issuer::Grant(GRANT_ID.to_owned()),
            "{id}"
        );
    }
}

const BOOT: &str = "rbt_01k0z6r1w8f4jy2m7q9v3x5abe";
const ASSIGNMENT: &str = "asn_01k0z6r1w8f4jy2m7q9v3x5abc";

const CREDENTIAL_PICKS_FIXTURE: &str =
    include_str!("../../../../../tests/fixtures/runner-credential-sources/v3/request.json");

fn credential_picks_request() -> CredentialPicksRequest {
    let installation = |path: &str, requirement| CredentialPick {
        workflow_path: Some(path.to_owned()),
        kind: CredentialPickKind::Integration,
        integration: "github".to_owned(),
        replaced_integration: None,
        requirement: Some(requirement),
        ordinal: 0,
        step: None,
        source: CredentialPickSource::OrgIntegration {
            installation_id: INSTALLATION_ID.to_owned(),
        },
        reason: None,
    };
    CredentialPicksRequest {
        boot_id: BOOT.to_owned(),
        assignment_id: ASSIGNMENT.to_owned(),
        picks: vec![
            installation("build.yaml", IntegrationAs::Any),
            installation("release.yaml", IntegrationAs::Org),
            CredentialPick {
                workflow_path: Some("build.yaml".to_owned()),
                kind: CredentialPickKind::Integration,
                integration: "github".to_owned(),
                replaced_integration: None,
                requirement: Some(IntegrationAs::Any),
                ordinal: 1,
                step: Some("write".to_owned()),
                source: CredentialPickSource::Credential {
                    credential_id: Some(GRANT_ID.to_owned()),
                },
                reason: Some(CredentialPickReason::PreferredCredentialAvailable),
            },
            CredentialPick {
                workflow_path: Some("build.yaml".to_owned()),
                kind: CredentialPickKind::Secret,
                integration: "GH_TOKEN".to_owned(),
                replaced_integration: Some("github".to_owned()),
                requirement: Some(IntegrationAs::Any),
                ordinal: 0,
                step: None,
                source: CredentialPickSource::Secret {
                    credential_id: "itk_01k0z6r1w8f4jy2m7q9v3x5abc".to_owned(),
                },
                reason: None,
            },
        ],
    }
}

fn answer_credential_picks(status: &str, headers: &str) -> Result<(), CredentialPicksFailure> {
    let (endpoint, _request, server) = test_server::respond_once(status, headers, "");
    let result = client(&endpoint).credential_picks(&credential_picks_request());
    server.join().unwrap();
    result
}

#[test]
fn a_credential_source_report_posts_the_closed_body_and_a_204_records_it() {
    let (endpoint, request, server) =
        test_server::respond_once("204 No Content", "Cache-Control: private, no-store\r\n", "");

    client(&endpoint)
        .credential_picks(&credential_picks_request())
        .unwrap();

    let request = request.recv().unwrap();
    server.join().unwrap();
    assert!(
        request
            .head
            .starts_with("POST /v1/runner/credential-sources HTTP/1.1\r\n")
    );
    assert_eq!(
        header(&request, "authorization"),
        Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
    );
    assert_eq!(header(&request, "content-type"), Some("application/json"));
    let expected: serde_json::Value = serde_json::from_str(CREDENTIAL_PICKS_FIXTURE).unwrap();
    let actual: serde_json::Value = serde_json::from_str(&request.body).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn a_credential_pick_reason_uses_clouds_closed_wire_names() {
    for (reason, wire) in [
        (
            CredentialPickReason::Refused(GrantTokenRefusal::Unauthorized),
            "unauthorized",
        ),
        (
            CredentialPickReason::Refused(GrantTokenRefusal::Revoked),
            "revoked",
        ),
        (
            CredentialPickReason::Refused(GrantTokenRefusal::NeedsAttention),
            "needs_attention",
        ),
        (
            CredentialPickReason::Refused(GrantTokenRefusal::ProviderUnavailable),
            "provider_unavailable",
        ),
        (
            CredentialPickReason::Refused(GrantTokenRefusal::AssignmentNotCurrent),
            "assignment_not_current",
        ),
        (CredentialPickReason::CloudUnavailable, "cloud_unavailable"),
    ] {
        assert_eq!(serde_json::to_value(reason).unwrap(), wire);
    }
}

#[test]
fn a_cloud_without_the_credential_source_route_is_no_route_and_any_other_answer_a_failure() {
    assert_eq!(
        answer_credential_picks("404 Not Found", ""),
        Err(CredentialPicksFailure::NoRoute)
    );
    for (status, code, headers) in [
        (
            "409 Conflict",
            409,
            "Cache-Control: private, no-store\r\nContent-Type: application/json\r\n",
        ),
        ("400 Bad Request", 400, ""),
        ("401 Unauthorized", 401, ""),
        ("200 OK", 200, ""),
        ("503 Service Unavailable", 503, ""),
    ] {
        assert_eq!(
            answer_credential_picks(status, headers),
            Err(CredentialPicksFailure::Cloud(CloudFailure::Status(code))),
            "{status}"
        );
    }

    assert_eq!(
        never_answered(|cloud| cloud.credential_picks(&credential_picks_request())),
        Err(CredentialPicksFailure::Cloud(CloudFailure::Transport))
    );
}

#[test]
fn a_host_declaration_report_posts_the_pinned_body_and_decodes_the_answer() {
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/runner-credential-host-declarations/v1/request.json"
    ))
    .unwrap();
    let answer = include_str!(
        "../../../../../tests/fixtures/runner-credential-host-declarations/v1/response.json"
    );
    let report = HostDeclarationReport {
        selected: vec![ClaudeCodeCloudProvider::Bedrock],
        checks: vec![HostDeclarationCheck {
            cloud_provider: ClaudeCodeCloudProvider::Bedrock,
            outcome: UseOutcome::Refused,
            checked_at: OffsetDateTime::parse("2026-11-09T10:11:12Z", &Rfc3339).unwrap(),
        }],
    };
    for (status, body, declarations) in [
        (
            "200 OK",
            answer,
            vec![HostDeclaration {
                id: "hcd_00000000000000000000000001".to_owned(),
                cloud_provider: ClaudeCodeCloudProvider::Bedrock,
            }],
        ),
        ("404 Not Found", "", vec![]),
    ] {
        let (endpoint, received, server) =
            test_server::respond_once(status, &test_server::broker_headers("", body), body);
        assert_eq!(
            client(&endpoint).host_declarations(&report),
            Ok(declarations)
        );
        let received = received.recv().unwrap();
        server.join().unwrap();
        assert!(
            received
                .head
                .starts_with("POST /v1/runner/credentials/host-declarations HTTP/1.1\r\n")
        );
        assert_eq!(
            header(&received, "authorization"),
            Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&received.body).unwrap(),
            expected
        );
    }
}

#[test]
fn a_token_failure_report_posts_the_pinned_body_and_decodes_a_refusal() {
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../tests/fixtures/runner-credential-token-failure/v1/request.json"
    ))
    .unwrap();
    let refusal = include_str!(
        "../../../../../tests/fixtures/runner-credential-token-failure/v1/refusal.json"
    );
    let request = TokenFailureRequest {
        boot_id: BOOT.to_owned(),
        assignment_id: ASSIGNMENT.to_owned(),
        token_id: "itk_00000000000000000000000001".to_owned(),
        version: 3,
        outcome: TokenFailureOutcome::Refused,
    };
    for (reason, body) in [
        (TokenFailureRefusal::CredentialUnknown, refusal.to_owned()),
        (
            TokenFailureRefusal::AssignmentNotCurrent,
            refusal.replace("credential_unknown", "assignment_not_current"),
        ),
    ] {
        let (endpoint, received, server) = test_server::respond_once(
            "409 Conflict",
            &test_server::broker_headers("", &body),
            &body,
        );
        assert_eq!(
            client(&endpoint).token_failure(&request),
            Err(TokenFailureReportFailure::Refused(reason))
        );
        let received = received.recv().unwrap();
        server.join().unwrap();
        assert!(
            received
                .head
                .starts_with("POST /v1/runner/credentials/token-failure HTTP/1.1\r\n")
        );
        assert_eq!(
            header(&received, "authorization"),
            Some(format!("Bearer {}", test_credential().bearer_value()).as_str())
        );
        assert_eq!(header(&received, "content-type"), Some("application/json"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&received.body).unwrap(),
            expected
        );
    }

    let (endpoint, received, server) = test_server::respond_once("204 No Content", "", "");
    let report = TokenFailureRequest {
        outcome: TokenFailureOutcome::Exhausted {
            resets_at: Some(1_761_336_000),
        },
        ..request
    };
    client(&endpoint).token_failure(&report).unwrap();
    let received = received.recv().unwrap();
    server.join().unwrap();
    let body: serde_json::Value = serde_json::from_str(&received.body).unwrap();
    assert_eq!(body["outcome"], "exhausted");
    assert_eq!(body["resetsAt"], "2025-10-24T20:00:00Z");
}

#[test]
fn a_grant_access_token_never_appears_in_debug() {
    let issued = grant_token_fixture("issued.json");
    let token = answer_grant_token("200 OK", &test_server::broker_headers("", &issued), &issued);
    // The answer is shown, all but its token.
    assert!(format!("{token:?}").contains(GRANT_ID));
    for rendered in [
        format!("{token:?}"),
        format!("{token:#?}"),
        format!("{:?}", token.as_ref().unwrap().access_token),
    ] {
        assert!(
            !rendered.contains("synthetic-grant-access-token"),
            "{rendered}"
        );
    }
}

#[test]
fn delivery_refuses_an_answer_for_another_generation_or_with_unusable_material() {
    let valid = delivery_answer();
    for body in [
        valid.replace(r#""generation":3"#, r#""generation":2"#),
        valid.replace(r#""provider":"codex""#, r#""provider":"claude_code""#),
        valid.replace(r#""schemaVersion":1"#, r#""schemaVersion":2"#),
        valid.replace(
            r#""recordSchemaVersion":1"#,
            r#""recordSchemaVersion":1,"extra":1"#,
        ),
        format!(
            r#"{{"schemaVersion":1,"provider":"codex","credentialId":"{AGENT_LOGIN}","generation":3,"recordSchemaVersion":1,"material":"not base64!"}}"#
        ),
        format!(
            r#"{{"schemaVersion":1,"provider":"codex","credentialId":"{AGENT_LOGIN}","generation":3,"recordSchemaVersion":1,"material":""}}"#
        ),
    ] {
        assert_eq!(
            answer_delivery("200 OK", &test_server::broker_headers("", &body), &body).unwrap_err(),
            DeliveryFailure::Cloud(CloudFailure::InvalidResponse),
            "{body}"
        );
    }
    assert_eq!(
        answer_delivery("200 OK", "Content-Type: application/json\r\n", &valid).unwrap_err(),
        DeliveryFailure::Cloud(CloudFailure::InvalidResponse)
    );
}

#[test]
fn a_cloud_without_the_routes_or_failing_is_unavailable_with_its_status() {
    for (status, code, headers) in [
        ("404 Not Found", 404, ""),
        ("500 Internal Server Error", 500, ""),
        ("502 Bad Gateway", 502, ""),
        (
            "503 Service Unavailable",
            503,
            "Cache-Control: private, no-store\r\n",
        ),
    ] {
        let unavailable = CloudFailure::Status(code);
        assert_eq!(
            answer_status(status, headers, ""),
            Err(unavailable),
            "{status}"
        );
        assert_eq!(
            answer_delivery(status, headers, "").unwrap_err(),
            DeliveryFailure::Cloud(unavailable),
            "{status}"
        );
    }

    let unavailable = CloudFailure::Transport;

    let refused = useful_test_support::RefusedPort::hold();
    let address = refused.address();
    let endpoint = Url::parse(&format!("ws://{address}/v1/runner/connect")).unwrap();
    assert_eq!(
        client(&endpoint).status(&status_request()),
        Err(unavailable)
    );
    assert_eq!(
        client(&endpoint).delivery(&delivery_request()).unwrap_err(),
        DeliveryFailure::Cloud(unavailable)
    );
}

#[test]
fn a_request_cloud_does_not_answer_in_time_fails_in_transport() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = Url::parse(&format!(
        "ws://{}/v1/runner/connect",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let (release, released) = std::sync::mpsc::sync_channel::<()>(0);
    let server = std::thread::spawn(move || {
        let mut held = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            test_server::read_request(&mut stream);
            held.push(stream);
        }
        released.recv().unwrap();
    });
    let mut cloud = client(&endpoint);
    cloud.timeout = Duration::from_millis(200);
    let unavailable = CloudFailure::Transport;

    assert_eq!(cloud.status(&status_request()), Err(unavailable));
    assert_eq!(
        cloud.delivery(&delivery_request()).unwrap_err(),
        DeliveryFailure::Cloud(unavailable)
    );
    release.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn material_never_appears_in_debug() {
    let answer = delivery_answer();
    let encoded = base64::engine::general_purpose::STANDARD.encode(MATERIAL);
    let delivery = answer_delivery("200 OK", &test_server::broker_headers("", &answer), &answer);
    let cloud = client(&Url::parse("ws://127.0.0.1:9/v1/runner/connect").unwrap());

    for rendered in [
        format!("{delivery:?}"),
        format!("{delivery:#?}"),
        format!("{:?}", delivery.as_ref().unwrap().material),
        format!("{cloud:?}"),
    ] {
        assert!(
            !rendered.contains("sentinel-agent-login-material"),
            "{rendered}"
        );
        assert!(!rendered.contains(&encoded), "{rendered}");
        assert!(
            !rendered.contains(test_credential().bearer_value()),
            "{rendered}"
        );
    }
}
