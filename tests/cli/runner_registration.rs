//! `useful runner serve --personal` and `--pool` on a host with no enrolled
//! state: the real `useful` against a scripted API, a scripted enrollment
//! endpoint and a connection witness for the runner endpoint.

use super::*;

use std::path::PathBuf;

use super::assignment::wire_time;
use super::organization::{LIST_CURRENT_MEMBERSHIPS, OTHER_IN_EFFECT_ID, active_memberships};
use super::runner_administration::{
    ACTIVATION_ID, ACTIVATION_SECRET, MEMBER_ID, ORGANIZATION, ORGANIZATION_ID, POOL_ID, RUNNER_ID,
    TOKEN, activation_issuance_body, activation_issued_response_with, current_principal_response,
    pool_list_body, prepared_runner, registration_created_response, request_body,
};
use super::runner_enrollment::{
    ACTIVATION_ID as STATE_ACTIVATION_ID, CURRENT_CREDENTIAL_ID, CURRENT_SECRET, ConnectionWitness,
    JOIN_KEY_VARIABLE, JoinHost, NonPrivateFile, future_expiry, join_base, join_key_artifact,
    join_response_body, verifier_of, write_private_json,
};
use super::workflow_definition::schema;

const REGISTRATION_FILE: &str = ".runner-registration.json";

/// An issuance whose artifact the host can enroll with: it points at
/// `enrollment`'s activation endpoint and has not expired.
fn activation_issued_for(enrollment: &api_test_support::ScriptedHttpServer) -> Vec<u8> {
    let mut issuance = activation_issuance_body();
    issuance["activation"]["expiresAt"] = future_expiry().into();
    issuance["artifact"]["expiresAt"] = future_expiry().into();
    issuance["artifact"]["activationUrl"] = format!(
        "{}/v1/runner-enrollments/{ACTIVATION_ID}/activate",
        join_base(enrollment)
    )
    .into();
    activation_issued_response_with(&issuance)
}

/// Cloud's 201 to the registered runner's enrollment.
fn enrolled_response(connection_url: &str) -> Vec<u8> {
    let mut enrolled = join_response_body(0, connection_url);
    enrolled["runnerId"] = RUNNER_ID.into();
    json_http_response("201 Created", enrolled)
}

/// A signed-in Cloud: the API answers `before` and then the activation
/// issuance, the enrollment endpoint answers the registered runner's
/// enrollment, and the witness takes the runner's connection.
struct SignedInCloud {
    witness: ConnectionWitness,
    enrollment: api_test_support::ScriptedHttpServer,
    api: ScriptedServer,
    _credentials: tempfile::TempDir,
    credential_path: String,
}

impl SignedInCloud {
    fn new(before: Vec<Vec<u8>>) -> Self {
        Self::with_enrollment(before, |url| vec![enrolled_response(url)])
    }

    fn with_enrollment(before: Vec<Vec<u8>>, responses: impl FnOnce(&str) -> Vec<Vec<u8>>) -> Self {
        let witness = ConnectionWitness::new();
        let enrollment =
            api_test_support::ScriptedHttpServer::respond_in_sequence(responses(&witness.url));
        let mut responses = before;
        responses.push(activation_issued_for(&enrollment));
        let (api, credentials, credential_path) = prepared_runner(responses);
        Self {
            witness,
            enrollment,
            api,
            _credentials: credentials,
            credential_path,
        }
    }

    fn environment(&self) -> [(&'static str, &str); 6] {
        deployment_environment(&self.api.api_url, &self.credential_path)
    }

    /// Starts `host` with `arguments` and waits for its runner to connect;
    /// answers the connection request and the start's standard error.
    fn serve_until_connected(&self, host: &JoinHost, arguments: &[&str]) -> (String, String) {
        let mut serve = host.serve(arguments, &self.environment());
        let connection = self.witness.next_connection(&mut serve);
        let stderr = serve.stop();
        let connection = connection
            .unwrap_or_else(|| panic!("Runner Serve stopped before connecting: {stderr}"));
        (connection, stderr)
    }

    /// The API requests in the order they arrived, and the enrollment.
    fn finish(self) -> (Vec<String>, String) {
        (self.api.finish(), self.enrollment.finish_one())
    }
}

/// A host with an operator configuration and no state; its join key file
/// names a Cloud that is never contacted.
fn registration_host() -> JoinHost {
    JoinHost::new(&join_key_artifact("http://127.0.0.1:1", &future_expiry()))
}

fn record_path(host: &JoinHost) -> PathBuf {
    host.state.parent().unwrap().join(REGISTRATION_FILE)
}

fn record_document(host: &JoinHost) -> serde_json::Value {
    serde_json::from_slice(&fs::read(record_path(host)).unwrap()).unwrap()
}

/// A Cloud address that records whether anything connected to it.
struct SilentCloud {
    listener: TcpListener,
    api_url: String,
}

impl SilentCloud {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_url = format!("http://{}/api", listener.local_addr().unwrap());
        Self { listener, api_url }
    }

    fn assert_untouched(&self) {
        self.listener.set_nonblocking(true).unwrap();
        assert_eq!(
            self.listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

fn files_under(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn assert_signed_in_registration_request(request: &str) -> serde_json::Value {
    assert_signed_in_registration_request_in(request, ORGANIZATION)
}

/// The registration `request` sent under `organization`, the reference the start sends.
fn assert_signed_in_registration_request_in(
    request: &str,
    organization: &str,
) -> serde_json::Value {
    assert!(
        request.starts_with(&format!(
            "POST /api/v1/organizations/{organization}/runner-registrations HTTP/1.1\r\n"
        )),
        "{request}"
    );
    assert!(!header_value(request, "idempotency-key").is_empty());
    let body: serde_json::Value = serde_json::from_str(request_body(request)).unwrap();
    assert!(body.get("memberId").is_none(), "{body}");
    assert!(body.get("name").is_none(), "{body}");
    body
}

fn assert_activation_and_enrollment(activation: &str, enrollment: &str) {
    assert_activation_and_enrollment_in(activation, enrollment, ORGANIZATION);
}

fn assert_activation_and_enrollment_in(activation: &str, enrollment: &str, organization: &str) {
    assert!(
        activation.starts_with(&format!(
            "POST /api/v1/organizations/{organization}/runner-registrations/{RUNNER_ID}/activations HTTP/1.1\r\n"
        )),
        "{activation}"
    );
    assert!(
        enrollment.starts_with(&format!(
            "POST /v1/runner-enrollments/{ACTIVATION_ID}/activate HTTP/1.1\r\n"
        )),
        "{enrollment}"
    );
    assert_eq!(
        header_value(enrollment, "authorization"),
        format!("Bearer {ACTIVATION_ID}.{ACTIVATION_SECRET}")
    );
}

/// The host serves as the registered runner with its own credential, and
/// nothing on it or on standard error holds the activation token.
fn assert_enrolled_and_connected(host: &JoinHost, connection: &str, stderr: &str) {
    let state = host.state_document();
    assert_eq!(state["runnerId"], RUNNER_ID);
    assert_eq!(state["currentCredential"]["activationId"], ACTIVATION_ID);
    let credential_id = state["currentCredential"]["id"].as_str().unwrap();
    let secret = state["currentCredential"]["secret"].as_str().unwrap();
    assert_eq!(
        header_value(connection, "authorization"),
        format!("Bearer {credential_id}.{secret}")
    );
    assert!(stderr.contains(RUNNER_ID), "{stderr}");
    assert!(!stderr.contains(ACTIVATION_SECRET), "{stderr}");
    assert!(!stderr.contains(secret), "{stderr}");
    assert!(!host.journal.exists());
    for file in files_under(host.root.path()) {
        let bytes = fs::read(&file).unwrap();
        assert!(
            !bytes
                .windows(ACTIVATION_SECRET.len())
                .any(|part| part == ACTIVATION_SECRET.as_bytes()),
            "{} holds the activation token",
            file.display()
        );
    }
    let record = record_document(host);
    schema("runner-registration-v1.schema.json")
        .validate(&record)
        .unwrap();
    assert_eq!(record["runner"]["id"], RUNNER_ID);
    assert!(record.get("enrolledAt").is_some(), "{record}");
}

// `--org` names the organization the registration is sent under, with no request before the
// registration's own.
#[test]
fn personal_registers_enrolls_and_serves_a_host_with_no_state() {
    let cloud = SignedInCloud::new(vec![
        current_principal_response(),
        registration_created_response(),
    ]);
    let host = registration_host();

    let (connection, stderr) = cloud.serve_until_connected(
        &host,
        &["--personal", "--org", ORGANIZATION, "--allow-insecure-http"],
    );

    assert_enrolled_and_connected(&host, &connection, &stderr);
    assert_eq!(record_document(&host)["organization"], ORGANIZATION);
    let (requests, enrollment) = cloud.finish();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert!(
        requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"),
        "{}",
        requests[0]
    );
    let body = assert_signed_in_registration_request(&requests[1]);
    assert_eq!(
        header_value(&requests[1], "authorization"),
        format!("Bearer {TOKEN}")
    );
    assert!(body.get("runnerPoolId").is_none(), "{body}");
    assert_activation_and_enrollment(&requests[2], &enrollment);

    let session_tokens = [
        ("access", TOKEN),
        ("refresh", "unique-fixture-refresh-token"),
    ];
    for (destination, contents) in [
        ("the enrollment request", enrollment.as_str()),
        ("the runner connection request", connection.as_str()),
        ("standard error", stderr.as_str()),
    ] {
        for (kind, token) in session_tokens {
            assert!(
                !contents.contains(token),
                "{destination} holds the session's {kind} token"
            );
        }
    }
    for file in files_under(host.root.path()) {
        let bytes = fs::read(&file).unwrap();
        for (kind, token) in session_tokens {
            assert!(
                !bytes
                    .windows(token.len())
                    .any(|part| part == token.as_bytes()),
                "{} holds the session's {kind} token",
                file.display()
            );
        }
    }
}

// `USEFUL_ORG` names the organization when `--org` does not.
#[test]
fn pool_resolves_the_named_pool_once_and_the_host_restarts_with_org_and_pool_ids() {
    let cloud = SignedInCloud::new(vec![
        current_principal_response(),
        json_http_response("200 OK", pool_list_body()),
        registration_created_response(),
    ]);
    let host = registration_host();
    let mut environment = cloud.environment().to_vec();
    environment.push(("USEFUL_ORG", ORGANIZATION));

    let mut serve = host.serve(
        &["--pool", "builders", "--allow-insecure-http"],
        &environment,
    );
    let connection = cloud.witness.next_connection(&mut serve);
    let stderr = serve.stop();
    let connection =
        connection.unwrap_or_else(|| panic!("Runner Serve stopped before connecting: {stderr}"));

    assert_enrolled_and_connected(&host, &connection, &stderr);
    assert_eq!(record_document(&host)["organization"], ORGANIZATION);
    let files = host_files(&host);
    cloud.witness.settled();
    let restarted = host.serve(&["--pool", POOL_ID, "--org", ORGANIZATION_ID], &[]);
    assert_eq!(
        super::runner_enrollment::connection_bearer(restarted, &cloud.witness),
        header_value(&connection, "authorization")
    );
    assert_eq!(host_files(&host), files);
    let (requests, enrollment) = cloud.finish();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    assert!(requests[1].starts_with(&format!(
        "GET /api/v1/organizations/{ORGANIZATION}/runner-pools?limit=200 HTTP/1.1\r\n"
    )));
    let body = assert_signed_in_registration_request(&requests[2]);
    assert_eq!(body["runnerPoolId"], POOL_ID);
    assert_activation_and_enrollment(&requests[3], &enrollment);
}

// With no `--org` and no `USEFUL_ORG` the registration is sent in the person's only
// active organization, by its ID, which the record names.
#[test]
fn a_registration_with_no_organization_named_acts_in_the_only_membership() {
    let cloud = SignedInCloud::new(vec![
        active_memberships(&[(ORGANIZATION_ID, ORGANIZATION)]),
        current_principal_response(),
        registration_created_response(),
    ]);
    let host = registration_host();

    let (connection, stderr) =
        cloud.serve_until_connected(&host, &["--personal", "--allow-insecure-http"]);

    assert_enrolled_and_connected(&host, &connection, &stderr);
    assert_eq!(record_document(&host)["organization"], ORGANIZATION_ID);
    let (requests, enrollment) = cloud.finish();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert!(
        requests[0].starts_with(LIST_CURRENT_MEMBERSHIPS),
        "{}",
        requests[0]
    );
    assert!(requests[1].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    assert_signed_in_registration_request_in(&requests[2], ORGANIZATION_ID);
    assert_activation_and_enrollment_in(&requests[3], &enrollment, ORGANIZATION_ID);
}

// Several memberships and no organization named are a usage error after the
// membership read, naming `--org` and the person's organizations.
#[test]
fn a_registration_with_several_memberships_and_no_organization_exits_2_writing_nothing() {
    let (server, _credentials, credential_path) = prepared_runner(vec![active_memberships(&[
        (ORGANIZATION_ID, ORGANIZATION),
        (OTHER_IN_EFFECT_ID, "acme-labs"),
    ])]);
    let host = registration_host();

    let (exit, stderr) = host
        .serve(
            &["--personal", "--allow-insecure-http"],
            &deployment_environment(&server.api_url, &credential_path),
        )
        .wait_for_exit();

    assert_eq!(exit.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--org"), "{stderr}");
    assert!(stderr.contains(ORGANIZATION), "{stderr}");
    assert!(stderr.contains("acme-labs"), "{stderr}");
    assert!(!record_path(&host).exists());
    assert!(!host.state.exists());
    let requests = server.finish();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(
        requests[0].starts_with(LIST_CURRENT_MEMBERSHIPS),
        "{requests:?}"
    );
}

#[test]
fn a_start_with_no_sign_in_exits_3_having_registered_and_written_nothing() {
    let cloud = SilentCloud::new();
    let credentials = private_credential_directory();
    let credential_path = credentials
        .path()
        .join("credentials.json")
        .to_string_lossy()
        .into_owned();
    let host = registration_host();

    // With no organization named the membership read is the request the sign-in is
    // missing for.
    for arguments in [&PERSONAL[..], &["--personal", "--allow-insecure-http"][..]] {
        let (exit, stderr) = host
            .serve(
                arguments,
                &deployment_environment(&cloud.api_url, &credential_path),
            )
            .wait_for_exit();

        assert_eq!(exit.code(), Some(3), "{arguments:?}: {stderr}");
        assert!(
            stderr
                .lines()
                .any(|line| line.trim() == "useful account login"),
            "{arguments:?}: {stderr}"
        );
        assert!(!record_path(&host).exists());
        assert!(!host.state.exists());
    }
    cloud.assert_untouched();
}

// Without --allow-insecure-http the registration's requests refuse a plain-HTTP
// API address, so the sign-in is sent nowhere.
#[test]
fn a_plain_http_api_address_is_refused_without_allow_insecure_http() {
    let cloud = SignedInSilentCloud::new();
    let host = registration_host();

    let (exit, stderr) = host
        .serve(&["--personal", "--org", ORGANIZATION], &cloud.environment())
        .wait_for_exit();

    assert!(!exit.success(), "{stderr}");
    assert!(!record_path(&host).exists());
    assert!(!host.state.exists());
    cloud.cloud.assert_untouched();
}

#[test]
fn conflicting_or_incomplete_registration_modes_are_usage_errors_that_send_nothing() {
    let cloud = SilentCloud::new();
    let credentials = private_credential_directory();
    let credential_path = credentials.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &cloud.api_url,
        "unique-registration-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path = credential_path.to_string_lossy().into_owned();
    let deployment = deployment_environment(&cloud.api_url, &credential_path);
    let host = registration_host();
    let key_file = host.key_file.to_string_lossy().into_owned();
    let artifact = fs::read_to_string(&host.key_file).unwrap();
    let mut with_variable = deployment.to_vec();
    with_variable.push((JOIN_KEY_VARIABLE, &artifact));

    let personal = ["--personal", "--org", ORGANIZATION];
    let pool = ["--pool", "builders", "--org", ORGANIZATION];
    // Each case: the arguments after --config and the environment.
    type Case<'a> = (Vec<&'a str>, &'a [(&'a str, &'a str)]);
    let mut cases: Vec<Case<'_>> = vec![
        (
            vec!["--personal", "--pool", "builders", "--org", ORGANIZATION],
            &deployment,
        ),
        (vec!["--org", ORGANIZATION], &deployment),
        (vec!["--allow-insecure-http"], &deployment),
    ];
    for mode in [&personal[..], &pool[..]] {
        cases.push((
            [mode, &["--join-key-file", key_file.as_str()][..]].concat(),
            &deployment,
        ));
        cases.push(([mode, &["--join-key"][..]].concat(), &deployment));
        cases.push((mode.to_vec(), with_variable.as_slice()));
    }

    for (arguments, environment) in cases {
        let (exit, stderr) = host.serve(&arguments, environment).wait_for_exit();

        assert_eq!(exit.code(), Some(2), "{arguments:?}: {stderr}");
    }
    assert!(!host.state.parent().unwrap().exists());
    cloud.assert_untouched();
}

#[test]
fn a_host_without_a_work_root_fails_with_its_configuration_before_registering() {
    let cloud = SilentCloud::new();
    let credentials = private_credential_directory();
    let credential_path = credentials.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &cloud.api_url,
        "unique-registration-token",
        "2999-01-01T00:00:00Z",
    );
    let credential_path = credential_path.to_string_lossy().into_owned();
    let host = registration_host();
    fs::remove_dir(host.root.path().join("work")).unwrap();

    let (exit, stderr) = host
        .serve(
            &["--personal", "--org", ORGANIZATION, "--allow-insecure-http"],
            &deployment_environment(&cloud.api_url, &credential_path),
        )
        .wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert!(stderr.contains(&host.config), "{stderr}");
    assert!(!record_path(&host).exists());
    assert!(!host.state.exists());
    cloud.assert_untouched();
}

#[test]
fn an_ambiguous_registration_is_resent_with_the_same_key_and_completes() {
    let cloud = SignedInCloud::new(vec![
        current_principal_response(),
        http_response("503 Service Unavailable", None, b""),
        current_principal_response(),
        registration_created_response(),
    ]);
    let host = registration_host();
    let arguments = ["--personal", "--org", ORGANIZATION, "--allow-insecure-http"];

    let (exit, stderr) = host.serve(&arguments, &cloud.environment()).wait_for_exit();

    assert!(!exit.success(), "{stderr}");
    assert!(
        stderr.lines().any(|line| line == "code: unreachable"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&record_path(&host).display().to_string()),
        "{stderr}"
    );
    let record = record_document(&host);
    assert!(record.get("runner").is_none(), "{record}");
    assert!(!host.state.exists());

    let (connection, stderr) = cloud.serve_until_connected(&host, &arguments);

    assert_enrolled_and_connected(&host, &connection, &stderr);
    let (requests, enrollment) = cloud.finish();
    assert_eq!(requests.len(), 5, "{requests:?}");
    let first = assert_signed_in_registration_request(&requests[1]);
    let resent = assert_signed_in_registration_request(&requests[3]);
    assert_eq!(resent, first);
    assert_eq!(
        header_value(&requests[3], "idempotency-key"),
        header_value(&requests[1], "idempotency-key")
    );
    assert_eq!(
        header_value(&requests[1], "idempotency-key"),
        record["idempotencyKey"]
    );
    assert_activation_and_enrollment(&requests[4], &enrollment);
}

#[test]
fn an_unavailable_activation_issuance_retries_only_issuance_for_the_recorded_runner() {
    let cloud = SignedInCloud::new(vec![
        current_principal_response(),
        registration_created_response(),
        http_response("503 Service Unavailable", None, b""),
    ]);
    let host = registration_host();

    let (exit, stderr) = host.serve(&PERSONAL, &cloud.environment()).wait_for_exit();

    assert_eq!(exit.code(), Some(4), "{stderr}");
    assert_code(&stderr, "unreachable");
    let record = record_document(&host);
    assert_eq!(record["runner"]["id"], RUNNER_ID);
    assert!(record.get("enrolledAt").is_none(), "{record}");
    assert!(!host.journal.exists());
    assert!(!host.state.exists());

    let (connection, stderr) = cloud.serve_until_connected(&host, &PERSONAL);

    assert_enrolled_and_connected(&host, &connection, &stderr);
    let (requests, enrollment) = cloud.finish();
    assert_eq!(requests.len(), 4, "{requests:?}");
    assert_signed_in_registration_request(&requests[1]);
    assert_activation_and_enrollment(&requests[2], &enrollment);
    assert_activation_and_enrollment(&requests[3], &enrollment);
}

#[test]
fn a_staged_activation_is_resent_without_issuing_another_one() {
    let cloud = SignedInCloud::with_enrollment(
        vec![
            current_principal_response(),
            registration_created_response(),
        ],
        |url| {
            vec![
                http_response("400 Bad Request", None, b""),
                enrolled_response(url),
            ]
        },
    );
    let host = registration_host();

    let (exit, stderr) = host.serve(&PERSONAL, &cloud.environment()).wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert!(host.journal.is_file());
    assert!(!host.state.exists());

    let (connection, stderr) = cloud.serve_until_connected(&host, &PERSONAL);

    assert_enrolled_and_connected(&host, &connection, &stderr);
    let api = cloud.api.finish();
    let enrollments = cloud.enrollment.finish();
    assert_eq!(api.len(), 3, "{api:?}");
    assert_signed_in_registration_request(&api[1]);
    assert_eq!(enrollments.len(), 2, "{enrollments:?}");
    for enrollment in &enrollments {
        assert_activation_and_enrollment(&api[2], enrollment);
    }
    assert_eq!(request_body(&enrollments[0]), request_body(&enrollments[1]));
    let idempotency = header_value(&enrollments[0], "idempotency-key");
    assert!(!idempotency.is_empty());
    assert_eq!(
        header_value(&enrollments[1], "idempotency-key"),
        idempotency
    );
}

#[test]
fn a_refused_registration_exits_with_forbidden_and_leaves_nothing() {
    let (server, _credentials, credential_path) = prepared_runner(vec![
        current_principal_response(),
        forbidden_problem_response(),
    ]);
    let host = registration_host();

    let (exit, stderr) = host
        .serve(
            &["--personal", "--org", ORGANIZATION, "--allow-insecure-http"],
            &deployment_environment(&server.api_url, &credential_path),
        )
        .wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert!(
        stderr.lines().any(|line| line == "code: forbidden"),
        "{stderr}"
    );
    assert!(!record_path(&host).exists());
    assert!(!host.state.exists());
    let requests = server.finish();
    assert_eq!(requests.len(), 2, "{requests:?}");
    assert_signed_in_registration_request(&requests[1]);
}

/// A registration record for `RUNNER_ID` in the personal pool of
/// `ORGANIZATION`, complete unless `enrolled` is false.
pub(super) fn personal_record(enrolled: bool) -> serde_json::Value {
    let mut record = serde_json::json!({
        "schemaVersion": 1,
        "deployment": "https://api.usefulmachinery.com/",
        "organization": ORGANIZATION,
        "target": {"kind": "personal"},
        "principalId": MEMBER_ID,
        "idempotencyKey": "registration-idempotency",
        "stagedAt": wire_time(time::Duration::seconds(-5)),
        "runner": {"id": RUNNER_ID, "organizationId": ORGANIZATION_ID, "poolId": POOL_ID}
    });
    if enrolled {
        record["enrolledAt"] = wire_time(time::Duration::ZERO).into();
    }
    record
}

/// Writes `record` on `host`, whose state directory exists.
fn write_record(host: &JoinHost, record: &serde_json::Value) {
    write_private_json(&record_path(host), record);
}

/// A host enrolled as `RUNNER_ID`, connecting to `connection_url`, whose
/// registration record says `--personal --org ORGANIZATION` made it.
fn registered_host(connection_url: &str) -> JoinHost {
    let host = registration_host();
    host.write_enrolled_state(connection_url);
    write_record(&host, &personal_record(true));
    host
}

/// A deployment whose API records whether anything reached it, with a
/// sign-in, for starts that must not contact it.
struct SignedInSilentCloud {
    cloud: SilentCloud,
    _credentials: tempfile::TempDir,
    credential_path: String,
}

impl SignedInSilentCloud {
    fn new() -> Self {
        let cloud = SilentCloud::new();
        let credentials = private_credential_directory();
        let credential_path = credentials.path().join("credentials.json");
        write_credential_fixture(
            &credential_path,
            &cloud.api_url,
            "unique-registration-token",
            "2999-01-01T00:00:00Z",
        );
        Self {
            cloud,
            _credentials: credentials,
            credential_path: credential_path.to_string_lossy().into_owned(),
        }
    }

    fn environment(&self) -> [(&'static str, &str); 6] {
        deployment_environment(&self.cloud.api_url, &self.credential_path)
    }
}

/// The host documents a start must leave as they were: the state, the
/// registration record and the enrollment journal, each when present. The
/// service's own files beside them are not among them.
pub(super) fn host_files(host: &JoinHost) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    [host.state.clone(), record_path(host), host.journal.clone()]
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).ok();
            (path, bytes)
        })
        .collect()
}

pub(super) fn assert_code(stderr: &str, code: &str) {
    assert!(
        stderr.lines().any(|line| line == format!("code: {code}")),
        "{stderr}"
    );
}

const PERSONAL: [&str; 4] = ["--personal", "--org", ORGANIZATION, "--allow-insecure-http"];

#[test]
fn a_pending_registration_with_an_untrusted_replay_is_kept_without_resending() {
    let cloud = SignedInSilentCloud::new();
    let (api, _credentials, credential_path) = prepared_runner(vec![current_principal_response()]);
    let recent = wire_time(time::Duration::ZERO);
    let stale = wire_time(time::Duration::days(-7));
    for (principal, deployment, staged, environment) in [
        (
            "prn_01k0z6r1w8f4jy2m7q9v3x5abd",
            api.api_url.as_str(),
            &recent,
            deployment_environment(&api.api_url, &credential_path),
        ),
        (
            MEMBER_ID,
            "https://api.example.test/",
            &recent,
            cloud.environment(),
        ),
        (
            MEMBER_ID,
            cloud.cloud.api_url.as_str(),
            &stale,
            cloud.environment(),
        ),
    ] {
        let host = registration_host();
        host.prepare_state_directory();
        let mut record = personal_record(false);
        record.as_object_mut().unwrap().remove("runner");
        record["principalId"] = principal.into();
        record["deployment"] = deployment.into();
        record["stagedAt"] = staged.as_str().into();
        write_record(&host, &record);
        let files = host_files(&host);

        let (exit, stderr) = host.serve(&PERSONAL, &environment).wait_for_exit();

        assert_eq!(exit.code(), Some(1), "{record}: {stderr}");
        assert_code(&stderr, "registration_unresolved");
        assert_eq!(host_files(&host), files, "{record}");
    }
    let requests = api.finish();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].starts_with("GET /api/v1/me HTTP/1.1\r\n"));
    cloud.cloud.assert_untouched();
}

#[test]
fn a_truncated_or_nonconforming_registration_record_is_refused_and_kept() {
    let cloud = SignedInSilentCloud::new();
    let validator = schema("runner-registration-v1.schema.json");
    let mut unknown_member = personal_record(false);
    unknown_member["runnerName"] = "test-runner".into();
    let mut enrolled_without_runner = personal_record(true);
    enrolled_without_runner
        .as_object_mut()
        .unwrap()
        .remove("runner");
    let mut personal_with_pool = personal_record(false);
    personal_with_pool["target"]["pool"] = "builders".into();
    let invalid = [unknown_member, enrolled_without_runner, personal_with_pool].map(|record| {
        assert!(!validator.is_valid(&record), "{record}");
        serde_json::to_vec(&record).unwrap()
    });
    for bytes in std::iter::once(b"{\"schemaVersion\": 1,".to_vec()).chain(invalid) {
        let host = registration_host();
        host.prepare_state_directory();
        let path = record_path(&host);
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let files = host_files(&host);

        let (exit, stderr) = host.serve(&PERSONAL, &cloud.environment()).wait_for_exit();

        assert_eq!(exit.code(), Some(1), "{stderr}");
        assert!(stderr.contains(path.to_str().unwrap()), "{stderr}");
        // A record read as valid and enrolled would fail on its missing state instead.
        assert!(!stderr.contains("registration_state_missing"), "{stderr}");
        assert_eq!(host_files(&host), files, "{stderr}");
    }
    cloud.cloud.assert_untouched();
}

#[test]
fn a_shared_or_linked_registration_record_is_refused_and_kept() {
    let cloud = SignedInSilentCloud::new();
    let address = cloud.cloud.listener.local_addr().unwrap();
    let connection_url = format!("ws://{address}/v1/runner/connect");
    for access in NonPrivateFile::CASES {
        let host = registered_host(&connection_url);
        let path = record_path(&host);
        let files = host_files(&host);
        let record = fs::read(&path).unwrap();
        let alternate = access.apply(&path);

        let (exit, stderr) = host.serve(&PERSONAL, &cloud.environment()).wait_for_exit();

        assert_eq!(exit.code(), Some(1), "{access:?}: {stderr}");
        assert!(!stderr.contains(CURRENT_SECRET), "{access:?}: {stderr}");
        assert_eq!(host_files(&host), files, "{access:?}");
        if let Some(alternate) = alternate {
            assert_eq!(fs::read(alternate).unwrap(), record, "{access:?}");
        }
    }
    cloud.cloud.assert_untouched();
}

#[test]
fn a_registered_host_starts_again_with_its_options_and_no_sign_in_as_the_same_runner() {
    let cloud = SignedInCloud::new(vec![
        current_principal_response(),
        registration_created_response(),
    ]);
    let host = registration_host();
    let (first, _) = cloud.serve_until_connected(&host, &PERSONAL);
    let files = host_files(&host);

    // No credentials file and no deployment variables: the start reads no
    // human sign-in or deployment.
    let mut serve = host.serve(&PERSONAL, &[]);
    let connection = cloud.witness.next_connection(&mut serve);
    let stderr = serve.stop();
    let connection =
        connection.unwrap_or_else(|| panic!("Runner Serve stopped before connecting: {stderr}"));

    assert_eq!(
        header_value(&connection, "authorization"),
        header_value(&first, "authorization")
    );
    assert_eq!(host_files(&host), files);
    let (requests, _) = cloud.finish();
    assert_eq!(requests.len(), 3, "{requests:?}");
}

#[test]
fn a_registered_host_started_with_another_target_fails_and_sends_nothing() {
    let witness = ConnectionWitness::new();
    let host = registered_host(&witness.url);
    let files = host_files(&host);
    let cloud = SignedInSilentCloud::new();

    let signed_in = cloud.environment();
    let mut other_variable = signed_in.to_vec();
    other_variable.push(("USEFUL_ORG", "other-organization"));

    // The mode and the pool are compared always, the organization when one is named.
    for (arguments, environment) in [
        (
            &["--pool", "other", "--org", ORGANIZATION][..],
            &signed_in[..],
        ),
        (&["--pool", "other"][..], &signed_in[..]),
        (
            &["--personal", "--org", "other-organization"][..],
            &signed_in[..],
        ),
        (&["--personal"][..], other_variable.as_slice()),
    ] {
        let (exit, stderr) = host.serve(arguments, environment).wait_for_exit();

        assert_eq!(exit.code(), Some(1), "{arguments:?}: {stderr}");
        assert!(!stderr.contains(CURRENT_SECRET), "{stderr}");
        assert_code(&stderr, "registration_target_conflict");
        assert_eq!(host_files(&host), files, "{arguments:?}");
    }
    cloud.cloud.assert_untouched();
}

// A start that names no organization compares the mode and the pool alone, so it
// resolves none, reads no sign-in and sends the API nothing.
#[test]
fn a_registered_host_started_with_its_mode_and_no_organization_serves_as_the_same_runner() {
    let witness = ConnectionWitness::new();
    let host = registered_host(&witness.url);
    let files = host_files(&host);
    let cloud = SignedInSilentCloud::new();

    for environment in [&[][..], &cloud.environment()[..]] {
        let mut serve = host.serve(&["--personal"], environment);
        let connection = witness.next_connection(&mut serve);
        let stderr = serve.stop();
        let connection = connection
            .unwrap_or_else(|| panic!("Runner Serve stopped before connecting: {stderr}"));

        assert_eq!(
            header_value(&connection, "authorization"),
            format!("Bearer {CURRENT_CREDENTIAL_ID}.{CURRENT_SECRET}")
        );
        assert_eq!(host_files(&host), files);
    }
    cloud.cloud.assert_untouched();
}

#[test]
fn a_host_enrolled_with_an_activation_refuses_a_signed_in_mode() {
    let witness = ConnectionWitness::new();
    let host = registration_host();
    host.write_enrolled_state(&witness.url);
    let files = host_files(&host);
    let cloud = SignedInSilentCloud::new();

    let (exit, stderr) = host.serve(&PERSONAL, &cloud.environment()).wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert!(!stderr.contains(CURRENT_SECRET), "{stderr}");
    assert_code(&stderr, "registration_target_conflict");
    assert_eq!(host_files(&host), files);
    cloud.cloud.assert_untouched();
}

#[test]
fn a_registered_host_whose_credential_is_rejected_registers_nothing() {
    let witness = ConnectionWitness::rejecting();
    let host = registered_host(&witness.url);
    let files = host_files(&host);
    let cloud = SignedInSilentCloud::new();

    let mut serve = host.serve(&PERSONAL, &cloud.environment());
    let connection = witness.next_connection(&mut serve);
    let stderr = serve.stop();

    assert!(connection.is_some(), "{stderr}");
    assert_eq!(host_files(&host), files);
    cloud.cloud.assert_untouched();
}

#[test]
fn a_signed_in_start_beside_a_staged_join_and_a_join_beside_a_record_are_unresolved() {
    let join = SilentCloud::new();
    let join_base = join.api_url.trim_end_matches("/api").to_owned();
    let cloud = SignedInSilentCloud::new();

    let staged_join = JoinHost::new(&join_key_artifact(&join_base, &future_expiry()));
    staged_join.prepare_state_directory();
    staged_join.write_join_journal(&join_base, CURRENT_SECRET);
    let recorded = JoinHost::new(&join_key_artifact(&join_base, &future_expiry()));
    let mut pending = personal_record(false);
    pending.as_object_mut().unwrap().remove("runner");
    recorded.prepare_state_directory();
    write_record(&recorded, &pending);
    let key_file = recorded.key_file.to_string_lossy().into_owned();

    for (host, arguments, environment) in [
        (&staged_join, &PERSONAL[..], &cloud.environment()[..]),
        (
            &recorded,
            &["--join-key-file", key_file.as_str()][..],
            &[][..],
        ),
    ] {
        let files = host_files(host);

        let (exit, stderr) = host.serve(arguments, environment).wait_for_exit();

        assert_eq!(exit.code(), Some(1), "{arguments:?}: {stderr}");
        assert!(!stderr.contains(CURRENT_SECRET), "{stderr}");
        assert_code(&stderr, "registration_unresolved");
        assert_eq!(host_files(host), files, "{arguments:?}");
        assert!(!host.state.exists());
    }
    cloud.cloud.assert_untouched();
    join.assert_untouched();
}

#[test]
fn a_complete_record_without_state_fails_and_sends_nothing() {
    let host = registration_host();
    host.prepare_state_directory();
    write_record(&host, &personal_record(true));
    let files = host_files(&host);
    let cloud = SignedInSilentCloud::new();

    let (exit, stderr) = host.serve(&PERSONAL, &cloud.environment()).wait_for_exit();

    assert_eq!(exit.code(), Some(1), "{stderr}");
    assert_code(&stderr, "registration_state_missing");
    assert_eq!(host_files(&host), files);
    assert!(!host.state.exists());
    cloud.cloud.assert_untouched();
}

#[test]
fn an_enrolled_host_completes_its_record_and_removes_the_consumed_activation() {
    let witness = ConnectionWitness::new();
    let host = registration_host();
    host.write_enrolled_state(&witness.url);
    let pending = personal_record(false);
    write_record(&host, &pending);
    // The activation journal whose credential the state already holds, as an
    // interrupted registration leaves it.
    write_private_json(
        &host.journal,
        &serde_json::json!({
            "schemaVersion": 1,
            "activationArtifact": {
                "schemaVersion": 1,
                "activationUrl": format!(
                    "http://127.0.0.1:1/v1/runner-enrollments/{STATE_ACTIVATION_ID}/activate"
                ),
                "activationToken": format!("{STATE_ACTIVATION_ID}.{ACTIVATION_SECRET}"),
                "runnerId": RUNNER_ID,
                "expiresAt": future_expiry()
            },
            "credentialSecret": CURRENT_SECRET,
            "credentialSecretVerifier": verifier_of(CURRENT_SECRET),
            "idempotencyKey": "0".repeat(64),
            "replaceCredential": false,
            "stagedAt": wire_time(time::Duration::seconds(-3))
        }),
    );
    let state = fs::read(&host.state).unwrap();

    let mut serve = host.serve(&PERSONAL, &[]);
    let connection = witness.next_connection(&mut serve);
    let stderr = serve.stop();
    let connection =
        connection.unwrap_or_else(|| panic!("Runner Serve stopped before connecting: {stderr}"));

    assert_eq!(
        header_value(&connection, "authorization"),
        format!("Bearer {CURRENT_CREDENTIAL_ID}.{CURRENT_SECRET}")
    );
    assert_eq!(fs::read(&host.state).unwrap(), state);
    assert!(!host.journal.exists());
    let mut expected = pending;
    let record = record_document(&host);
    assert!(record.get("enrolledAt").is_some(), "{record}");
    expected["enrolledAt"] = record["enrolledAt"].clone();
    assert_eq!(record, expected);
}
