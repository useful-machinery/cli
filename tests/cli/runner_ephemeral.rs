use std::os::unix::fs::symlink;
use std::time::Instant;

use tokio::sync::oneshot;
use useful_test_support::watchdog::{host_scaled_duration, host_scaled_watchdog};

use super::assignment::WATCHDOG;
use super::gateway::{
    RunnerHttpReply, RunnerWelcome, accept_runner_connection_answering, welcome_runner,
};
use super::runner_enrollment::*;
use super::runner_registration::{host_files, personal_record};
use super::workflow_definition::{read_json, schema};
use super::*;

fn start(host: &JoinHost) -> ServeProcess {
    host.serve(
        &[
            "--ephemeral",
            "--join-key-file",
            host.key_file.to_str().unwrap(),
        ],
        &[],
    )
}

fn connected(witness: &ConnectionWitness, mut serve: ServeProcess) -> (ServeProcess, String) {
    match witness.next_connection(&mut serve) {
        Some(request) => (serve, header_value(&request, "authorization").to_owned()),
        None => panic!("Runner Serve stopped before connecting: {}", serve.stop()),
    }
}

fn assert_clean(host: &JoinHost) {
    let directory = host.state.parent().unwrap().join("ephemeral");
    for name in [
        "runner-state.json",
        ".runner-enrollment.json",
        ".runner-registration.json",
        ".runner-agent-login",
    ] {
        assert!(!directory.join(name).exists(), "{name}");
    }
}

#[test]
fn a_file_or_environment_key_joins_and_a_stop_retires_with_the_joined_credential() {
    for from_variable in [false, true] {
        let witness = ConnectionWitness::retiring(http_response("204 No Content", None, b""));
        let answer = join_response_body(0, &witness.url);
        let server = api_test_support::ScriptedHttpServer::respond(join_response(0, &witness.url));
        let artifact = join_key_artifact(&join_base(&server), &future_expiry());
        let host = JoinHost::new(&artifact);
        let serve = if from_variable {
            host.serve(&["--ephemeral"], &[(JOIN_KEY_VARIABLE, &artifact)])
        } else {
            start(&host)
        };
        let (serve, bearer) = connected(&witness, serve);
        let (id, secret) = bearer
            .strip_prefix("Bearer ")
            .unwrap()
            .split_once('.')
            .unwrap();
        assert_eq!(id, answer["credentialId"]);
        assert_join_request(&server.finish_one(), secret);

        let (status, stderr) = serve.terminate();

        assert_eq!(status.code(), Some(0), "{stderr}");
        let requests = witness.settled();
        let retirements: Vec<_> = requests.iter().filter(|r| r.starts_with("POST ")).collect();
        assert_eq!(retirements.len(), 1);
        let request = retirements[0];
        assert!(request.starts_with("POST /v1/runner/registration/retire HTTP/1.1\r\n"));
        assert_eq!(header_value(request, "authorization"), bearer);
        let body: serde_json::Value =
            serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"schemaVersion": 1, "runnerId": answer["runnerId"]})
        );
        assert!(!host.state.exists());
        assert_clean(&host);
    }
}

#[test]
fn serving_ephemerally_preserves_the_hosts_enrolled_identity() {
    let original = ConnectionWitness::new();
    let witness = ConnectionWitness::retiring(http_response("204 No Content", None, b""));
    let server = api_test_support::ScriptedHttpServer::respond(join_response(0, &witness.url));
    let host = JoinHost::new(&join_key_artifact(&join_base(&server), &future_expiry()));
    host.write_enrolled_state(&original.url);
    let directory = host.state.parent().unwrap();
    host.write_join_journal(&join_base(&server), CURRENT_SECRET);
    write_private_json(
        &directory.join(".runner-registration.json"),
        &personal_record(true),
    );
    let login = directory.join(".runner-agent-login");
    fs::create_dir(&login).unwrap();
    fs::set_permissions(&login, Permissions::from_mode(0o700)).unwrap();
    let codex = login.join("codex");
    fs::create_dir(&codex).unwrap();
    let auth = codex.join("auth.json");
    write_private_json(&auth, &serde_json::json!({"host": "credential-fixture"}));
    record_runner_readiness(
        directory,
        &[serde_json::json!({"provider": "github", "state": "revoked"})],
    );
    let readiness = directory.join(".runner-agent-logins.json");
    let login_files = [&auth, &readiness];
    let login_bytes = login_files.map(|path| fs::read(path).unwrap());
    let files = host_files(&host);

    let mut config = read_json(Path::new(&host.config));
    config["keptRuns"] = serde_json::json!({"maximumAgeDays": null, "maximumTotalBytes": 4096});
    config["buildCaches"] = serde_json::json!([{
        "path": host.root.path().join("cache"), "maximumBytes": 1024
    }]);
    config["minimumFreeDiskBytes"] = 123.into();
    write_private_json(Path::new(&host.config), &config);

    let (serve, bearer) = connected(&witness, start(&host));
    let ephemeral = directory.join("ephemeral");
    let derived = read_json(&ephemeral.join("runner.json"));
    schema("runner-operator-config-v1.schema.json")
        .validate(&derived)
        .unwrap();
    config["runnerStatePath"] = serde_json::json!(ephemeral.join("runner-state.json"));
    assert_eq!(derived, config);
    let (status, stderr) = serve.terminate();

    assert_eq!(status.code(), Some(0), "{stderr}");
    let (_, secret) = bearer
        .strip_prefix("Bearer ")
        .unwrap()
        .split_once('.')
        .unwrap();
    assert_join_request(&server.finish_one(), secret);
    assert_eq!(host_files(&host), files);
    assert_eq!(login_files.map(|path| fs::read(path).unwrap()), login_bytes);
    assert_eq!(
        connection_bearer(host.serve(&[], &[]), &original),
        format!("Bearer {CURRENT_CREDENTIAL_ID}.{CURRENT_SECRET}")
    );
}

#[test]
fn an_ephemeral_start_after_sigkill_discards_the_leftovers_and_joins_afresh() {
    let witness = ConnectionWitness::retiring(http_response("204 No Content", None, b""));
    let server = api_test_support::ScriptedHttpServer::respond_in_sequence(vec![
        join_response(0, &witness.url),
        join_response(1, &witness.url),
    ]);
    let host = JoinHost::new(&join_key_artifact(&join_base(&server), &future_expiry()));
    let ephemeral = host.state.parent().unwrap().join("ephemeral");
    let state = ephemeral.join("runner-state.json");
    let (mut serve, first) = connected(&witness, start(&host));
    let first_state = fs::read(&state).unwrap();
    assert!(serve.exited().is_none());
    serve.stop();
    assert_eq!(fs::read(&state).unwrap(), first_state);
    assert!(
        witness
            .settled()
            .iter()
            .all(|request| !request.starts_with("POST "))
    );

    // These are the other per-session files an interrupted start can leave.
    let journal = ephemeral.join(".runner-enrollment.json");
    let registration = ephemeral.join(".runner-registration.json");
    let login = ephemeral.join(".runner-agent-login");
    let codex = login.join("codex");
    let sign_in = login.join("sign-ins/previous-sign-in");
    fs::write(&journal, b"leftover journal").unwrap();
    fs::write(&registration, b"leftover registration").unwrap();
    fs::create_dir_all(&codex).unwrap();
    fs::create_dir_all(&sign_in).unwrap();
    fs::write(codex.join("auth.json"), b"leftover login").unwrap();
    fs::write(sign_in.join("signed-in"), b"leftover sign-in").unwrap();
    let logs = ephemeral.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let log = logs.join("earlier-runner.log");
    fs::write(&log, b"previous runner log").unwrap();

    let (serve, second) = connected(&witness, start(&host));

    for path in [journal, registration, codex, sign_in] {
        assert!(!path.exists(), "restart left {}", path.display());
    }
    let next = read_json(&state);
    let expected = join_response_body(1, &witness.url);
    assert_eq!(next["runnerId"], expected["runnerId"]);
    assert_eq!(next["currentCredential"]["id"], expected["credentialId"]);
    assert_eq!(fs::read(&log).unwrap(), b"previous runner log");
    let (status, stderr) = serve.terminate();
    assert_eq!(status.code(), Some(0), "{stderr}");
    assert_clean(&host);
    assert_eq!(fs::read(&log).unwrap(), b"previous runner log");

    let requests = server.finish();
    assert_eq!(requests.len(), 2, "{requests:?}");
    for (request, bearer) in requests.iter().zip([first, second]) {
        let (_, secret) = bearer.split_once('.').unwrap();
        assert_join_request(request, secret);
    }
    assert_ne!(
        header_value(&requests[0], "idempotency-key"),
        header_value(&requests[1], "idempotency-key")
    );
    let retirements = witness
        .settled()
        .into_iter()
        .filter(|request| request.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(retirements.len(), 1, "{retirements:?}");
}

#[test]
fn a_reserved_state_path_or_linked_ephemeral_directory_is_refused_before_creating_files() {
    let cloud = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", cloud.local_addr().unwrap());
    let host = JoinHost::new(&join_key_artifact(&base, &future_expiry()));
    let directory = host.state.parent().unwrap();
    let ephemeral = directory.join("ephemeral");
    let config_path = Path::new(&host.config);
    let mut config = read_json(config_path);
    config["runnerStatePath"] = serde_json::json!(ephemeral);
    write_private_json(config_path, &config);

    let (status, stderr) = start(&host).wait_for_exit();

    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(!directory.exists());

    let target = private_credential_directory();
    fs::create_dir(directory).unwrap();
    fs::set_permissions(directory, Permissions::from_mode(0o700)).unwrap();
    symlink(target.path(), &ephemeral).unwrap();
    config["runnerStatePath"] = serde_json::json!(host.state);
    write_private_json(config_path, &config);

    let (status, stderr) = start(&host).wait_for_exit();

    assert_eq!(status.code(), Some(1), "{stderr}");
    assert_eq!(fs::read_link(&ephemeral).unwrap(), target.path());
    assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
    assert!(fs::read_dir(target.path()).unwrap().next().is_none());
    assert_silent(&cloud);
}

#[test]
fn a_missing_retirement_endpoint_names_the_kept_runner_and_exits_successfully() {
    let witness = ConnectionWitness::retiring(http_response("404 Not Found", None, b""));
    let server = api_test_support::ScriptedHttpServer::respond(join_response(0, &witness.url));
    let host = JoinHost::new(&join_key_artifact(&join_base(&server), &future_expiry()));
    let (serve, _) = connected(&witness, start(&host));

    let (status, stderr) = serve.terminate();

    assert_eq!(status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("does not serve the retirement endpoint"),
        "{stderr}"
    );
    let runner = join_response_body(0, &witness.url);
    assert!(
        stderr.contains(&format!(
            "useful runner delete {}",
            runner["runnerId"].as_str().unwrap()
        )),
        "{stderr}"
    );
    let requests = witness.settled();
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.starts_with("POST /v1/runner/registration/retire "))
            .count(),
        1
    );
    server.finish_one();
    assert_clean(&host);
}

#[test]
fn a_refused_connection_exits_without_rejoining_or_retiring() {
    let witness = ConnectionWitness::rejecting();
    let join = ConnectionWitness::answering_every_request(join_response(0, &witness.url));
    let host = JoinHost::new(&join_key_artifact(&join.base, &future_expiry()));

    let (status, stderr) = start(&host).wait_for_exit();

    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("--ephemeral"), "{stderr}");
    assert_eq!(join.settled().len(), 1);
    let requests = witness.settled();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /v1/runner/connect "));
    assert_clean(&host);
}

#[test]
fn an_ephemeral_start_requires_a_pool_key_and_excludes_other_registration_modes() {
    let cloud = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", cloud.local_addr().unwrap());
    let host = JoinHost::new(&activation_artifact(&base, ACTIVATION_ID).to_string());
    for args in [
        vec![],
        vec!["--join-key-file", host.key_file.to_str().unwrap()],
        vec!["--personal"],
        vec!["--pool", "ci"],
        vec!["--replace-credential"],
    ] {
        let mut flags = vec!["--ephemeral"];
        flags.extend(args);
        let (status, stderr) = host.serve(&flags, &[]).wait_for_exit();
        assert_eq!(status.code(), Some(2), "{flags:?}: {stderr}");
        if flags.len() == 1 {
            assert!(stderr.contains("--join-key-file"), "{stderr}");
        }
        assert_clean(&host);
    }
    assert_silent(&cloud);
}

#[test]
fn a_second_ephemeral_start_is_refused_before_it_joins() {
    let witness = ConnectionWitness::retiring(http_response("204 No Content", None, b""));
    let join = ConnectionWitness::answering_every_request(join_response(0, &witness.url));
    let host = JoinHost::new(&join_key_artifact(&join.base, &future_expiry()));
    let (serve, _) = connected(&witness, start(&host));

    let (status, stderr) = start(&host).wait_for_exit();

    assert_eq!(status.code(), Some(1), "{stderr}");
    assert_eq!(join.settled().len(), 1);
    let (status, stderr) = serve.terminate();
    assert_eq!(status.code(), Some(0), "{stderr}");
}

#[tokio::test]
async fn an_idle_timeout_ends_ephemeral_service_and_retires_the_registration() {
    assert_ephemeral_stop_retires(
        &["--idle-timeout", "1s"],
        None,
        vec![retired_response()],
        RetirementEnding::Retired,
    )
    .await;
}

#[tokio::test]
async fn a_drained_exit_ends_ephemeral_service_and_retires_the_registration() {
    assert_ephemeral_stop_retires(
        &["--exit-when-drained"],
        Some("draining"),
        vec![retired_response()],
        RetirementEnding::Retired,
    )
    .await;
}

fn retired_response() -> RunnerHttpReply {
    http_response("204 No Content", None, b"").into()
}

fn retirement_conflict(reason: &str) -> RunnerHttpReply {
    let mut refusal: serde_json::Value = serde_json::from_str(include_str!(
        "../fixtures/runner-registration-retirement/v1/refusal.json"
    ))
    .unwrap();
    refusal["reason"] = reason.into();
    http_response_with_headers(
        "409 Conflict",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&refusal).unwrap(),
    )
    .into()
}

fn retirement_rate_limited(retry_after: &str) -> RunnerHttpReply {
    http_response_with_headers(
        "429 Too Many Requests",
        None,
        &[("Retry-After", retry_after)],
        b"",
    )
    .into()
}

#[tokio::test]
async fn ephemeral_retirement_retries_held_work_and_unavailable_cloud() {
    for reply in [
        retirement_conflict("capacity_reserved"),
        retirement_conflict("nonterminal_assignment"),
        http_response("503 Service Unavailable", None, b"").into(),
    ] {
        assert_ephemeral_stop_retires(
            &["--exit-when-drained"],
            Some("draining"),
            vec![reply, retired_response()],
            RetirementEnding::Retired,
        )
        .await;
    }
}

#[tokio::test]
async fn ephemeral_retirement_waits_at_least_the_retry_after_interval() {
    let attempts = assert_ephemeral_stop_retires(
        &["--exit-when-drained"],
        Some("draining"),
        vec![retirement_rate_limited("2"), retired_response()],
        RetirementEnding::Retired,
    )
    .await;
    assert!(attempts[1].duration_since(attempts[0]) >= Duration::from_secs(2));
}

#[tokio::test]
async fn ephemeral_retirement_retries_after_an_unanswered_request_times_out() {
    let (disconnected, closed) = oneshot::channel();
    let retirement = assert_ephemeral_stop_retires(
        &["--exit-when-drained"],
        Some("draining"),
        vec![RunnerHttpReply::Hold(disconnected), retired_response()],
        RetirementEnding::Retired,
    );
    let timed_out = async {
        host_scaled_watchdog(
            "timed-out retirement request to close",
            Duration::from_secs(35),
            closed,
        )
        .await
        .unwrap();
        monotonic_now()
    };
    let (attempts, timed_out_at) = tokio::join!(retirement, timed_out);
    assert!(timed_out_at.duration_since(attempts[0]) >= Duration::from_secs(29));
    assert!(attempts[1] >= timed_out_at);
}

#[tokio::test]
async fn ephemeral_retirement_stops_at_its_budget_with_an_unanswered_request() {
    let (disconnected, closed) = oneshot::channel();
    // Spend most of the budget on Retry-After so a full request timeout would exceed it.
    let attempts = assert_ephemeral_stop_retires(
        &["--exit-when-drained"],
        Some("draining"),
        vec![
            retirement_rate_limited("45"),
            RunnerHttpReply::Hold(disconnected),
        ],
        RetirementEnding::Kept("Cloud was unreachable"),
    )
    .await;
    let elapsed = monotonic_now().duration_since(attempts[0]);
    let latest = Duration::from_secs(60) + host_scaled_duration(Duration::from_secs(2));
    assert!(
        (Duration::from_secs(59)..=latest).contains(&elapsed),
        "retirement ended after {elapsed:?}"
    );
    host_scaled_watchdog(
        "budget-limited retirement request to close",
        WATCHDOG,
        closed,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn ephemeral_retirement_does_not_retry_a_permanent_refusal() {
    for (reply, cause) in [
        (
            http_response("400 Bad Request", None, b"").into(),
            "refused the retirement request",
        ),
        (
            http_response("401 Unauthorized", None, b"").into(),
            "refused the runner credential",
        ),
        (
            retirement_conflict("registration_not_joined"),
            "did not join with a key",
        ),
        (
            retirement_conflict("unsupported_reason"),
            "returned an unsupported retirement answer",
        ),
    ] {
        assert_ephemeral_stop_retires(
            &["--exit-when-drained"],
            Some("draining"),
            vec![reply],
            RetirementEnding::Kept(cause),
        )
        .await;
    }
}

#[tokio::test]
async fn a_second_sigterm_abandons_ephemeral_retirements_retry_wait() {
    assert_ephemeral_stop_retires(
        &[],
        None,
        vec![retirement_rate_limited("30")],
        RetirementEnding::Abandoned,
    )
    .await;
}

enum RetirementEnding {
    Retired,
    Kept(&'static str),
    Abandoned,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the child process has no async exit notification or signal for entering its retry wait"
)]
async fn assert_ephemeral_stop_retires(
    options: &[&str],
    mode: Option<&str>,
    replies: Vec<RunnerHttpReply>,
    ending: RetirementEnding,
) -> Vec<Instant> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
    let server = api_test_support::ScriptedHttpServer::respond(join_response(0, &url));
    let host = JoinHost::new(&join_key_artifact(&join_base(&server), &future_expiry()));
    let mut args = vec![
        "--ephemeral",
        "--join-key-file",
        host.key_file.to_str().unwrap(),
    ];
    args.extend_from_slice(options);
    let mut serve = host.serve(&args, &[]);
    let expected_attempts = replies.len();
    let replies = Mutex::new(replies.into_iter());
    let retirements = Mutex::new(Vec::new());
    let retirement_requested = tokio::sync::Notify::new();
    let routes = |request: &[u8]| {
        let request = String::from_utf8_lossy(request).into_owned();
        if request.starts_with("POST /v1/runner/registration/retire ") {
            retirements.lock().unwrap().push((monotonic_now(), request));
            retirement_requested.notify_one();
            replies
                .lock()
                .unwrap()
                .next()
                .expect("unexpected retirement retry")
        } else {
            http_response("404 Not Found", None, b"").into()
        }
    };
    let welcome = RunnerWelcome {
        registration_mode: mode,
        ..RunnerWelcome::default()
    };
    let (mut socket, _) = host_scaled_watchdog("ephemeral runner to connect", WATCHDOG, async {
        let stream = accept_runner_connection_answering(&listener, &routes).await;
        welcome_runner(stream, welcome).await
    })
    .await;
    let abandoned = matches!(ending, RetirementEnding::Abandoned);
    if abandoned {
        serve.signal_stop();
    }
    let cloud = async {
        while let Some(frame) = socket.receive_frame().await {
            socket.acknowledge(&frame).await.unwrap();
        }
        accept_runner_connection_answering(&listener, &routes).await
    };
    let exited = async {
        if abandoned {
            host_scaled_watchdog("retirement POST", WATCHDOG, retirement_requested.notified())
                .await;
            // The route wrote the 429. Give the local process time to enter the retry wait.
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert!(
                serve.exited().is_none(),
                "runner exited before the second signal"
            );
            serve.signal_stop();
        }
        host_scaled_watchdog(
            "ephemeral retirement to finish",
            Duration::from_secs(80),
            async {
                while serve.exited().is_none() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            },
        )
        .await;
        tokio::task::spawn_blocking(move || serve.wait_for_exit())
            .await
            .unwrap()
    };
    let (status, stderr) = tokio::select! {
        _ = cloud => panic!("the ephemeral runner reconnected"),
        exited = exited => exited,
    };

    assert_eq!(status.code(), Some(0), "{stderr}");
    let runner = join_response_body(0, &url);
    let runner_id = runner["runnerId"].as_str().unwrap();
    let kept_cause = match ending {
        RetirementEnding::Retired => {
            assert!(stderr.contains(&format!("{runner_id} retired")), "{stderr}");
            None
        }
        RetirementEnding::Kept(cause) => Some(cause),
        RetirementEnding::Abandoned => Some("abandoned retirement"),
    };
    if let Some(cause) = kept_cause {
        assert!(stderr.contains(cause), "{stderr}");
        assert!(
            stderr.contains(&format!("useful runner delete {runner_id}")),
            "{stderr}"
        );
    }
    let retirements = retirements.into_inner().unwrap();
    assert_eq!(retirements.len(), expected_attempts, "{stderr}");
    for (_, request) in &retirements {
        assert_eq!(
            header_value(request, "authorization"),
            socket.authorization.to_str().unwrap()
        );
        let body: serde_json::Value =
            serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["runnerId"], runner_id);
    }
    server.finish_one();
    assert_clean(&host);
    retirements
        .into_iter()
        .map(|(received_at, _)| received_at)
        .collect()
}
