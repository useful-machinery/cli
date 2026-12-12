use super::organization::{LIST_CURRENT_MEMBERSHIPS, active_memberships, request_lines};
use super::*;

use base64::Engine as _;
use ring::digest::{SHA256, digest};

#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt as _;
use std::process::Stdio;

pub(super) const TOKEN: &str = "unique-cloud-run-command-token-sentinel";
pub(super) const REFRESHED_TOKEN: &str = "unique-cloud-run-refreshed-token-sentinel";
pub(super) const ORGANIZATION: &str = "acme-research";
pub(super) const ORGANIZATION_ID: &str = "org_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const PROJECT_ID: &str = "prj_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const RUN_ID: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abc";
const ATTEMPT_ID: &str = "atm_01k0z6r1w8f4jy2m7q9v3x5abc";
const EXECUTION_SPEC_ID: &str = "xsp_01k0z6r1w8f4jy2m7q9v3x5abc";
const REPOSITORY_CONNECTION_ID: &str = "rpc_01k0z6r1w8f4jy2m7q9v3x5abc";
pub(super) const INPUT_SET_ID: &str = "ris_01k0z6r1w8f4jy2m7q9v3x5abc";
const WORKFLOW_PATH: &str = "workflows/build.yaml";
pub(super) const DEFINITION_ID: &str = "def_01k0z6r1w8f4jy2m7q9v3x5abc";

pub(super) mod continuation_command_tests {
    use super::*;
    use std::net::TcpListener;
    #[cfg(target_os = "linux")]
    use std::process::Stdio;
    #[cfg(target_os = "linux")]
    use std::sync::mpsc;

    const REQUEST_ID: &str = "cmd_01k0z6r1w8f4jy2m7q9v3x5abc";
    const PRIOR: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const CURRENT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn projection(state: &str) -> serde_json::Value {
        let mut run = run_body_with_state(match state {
            "changed-receipt" => "running",
            "third" => "succeeded",
            other => other,
        });
        if state == "interrupted" {
            run["interruption"]["phase"] = serde_json::json!("accepted");
            run["interruption"]["cause"] = serde_json::json!("retained_workspace_unavailable");
            run["interruption"]["stopConfirmed"] = serde_json::json!(false);
        }
        let preparation = if state == "interrupted" {
            "unavailable"
        } else if state == "running" || state == "changed-receipt" || state == "third" {
            "ready"
        } else {
            "pending"
        };
        run["workflowDefinitionSource"]["workflowSourceClosureDigest"]["value"] =
            serde_json::json!(PRIOR);
        run["continuation"] = serde_json::json!({
            "runner": "retaining",
            "request": {"fromSteps": ["build", "test"], "definition": "inherited", "expectedRunVersion": 7},
            "fromSteps": ["build", "test"], "resumedFrom": null, "reexecutedSteps": ["build", "test"],
            "inheritedSteps": [{"id":"source", "priorState":"inherited", "definitionChanged":false}],
            "definitionSource": {"kind":"inherited", "manifestDigest": {"algorithm":"sha256", "value":PRIOR},
                "priorManifestDigest":{"algorithm":"sha256", "value":PRIOR}},
            "workspace": {"executionRoot":"/work/current", "priorExecutionRoot":"/work/prior",
                "preparation":preparation, "startSnapshot":null, "priorSettlementSnapshot":null,
                "modified":"unknown", "quiescence":null}
        });
        if state == "third" {
            run["currentAttemptId"] = serde_json::json!("atm_01k0z6r1w8f4jy2m7q9v3x5abd");
            run["currentAttemptNumber"] = serde_json::json!(3);
            run["version"] = serde_json::json!(9);
            run["continuation"]["request"]["fromSteps"] = serde_json::json!(["test"]);
            run["continuation"]["fromSteps"] = serde_json::json!(["test"]);
            run["continuation"]["reexecutedSteps"] = serde_json::json!(["test"]);
            run["continuation"]["inheritedSteps"] = serde_json::json!([
                {"id":"source", "priorState":"inherited", "definitionChanged":false},
                {"id":"build", "priorState":"succeeded", "definitionChanged":false}
            ]);
            run["continuation"]["definitionSource"]["kind"] = serde_json::json!("replaced");
            run["continuation"]["definitionSource"]["manifestDigest"]["value"] =
                serde_json::json!(CURRENT);
            run["continuation"]["request"]["definition"] = serde_json::json!({"replaced":{
                "commitOid":"abcdef0123456789abcdef0123456789abcdef01",
                "workflowPath":"workflows/replacement.yaml"}});
            run["continuation"]["workspace"]["priorExecutionRoot"] =
                serde_json::json!("/work/current");
            run["continuation"]["workspace"]["executionRoot"] = serde_json::json!("/work/third");
            run["portableResult"] = serde_json::json!("available");
            run["artifactDelivery"] = serde_json::json!({"state":"succeeded", "artifactSetId":"ats_01k0z6r1w8f4jy2m7q9v3x5abc"});
        }
        if preparation == "ready" {
            run["continuation"]["workspace"]["startSnapshot"] = serde_json::json!({"algorithm":"git_worktree_sha256_v1","value":CURRENT,"takenAt":"2026-08-10T12:00:01Z"});
            run["continuation"]["workspace"]["quiescence"] = serde_json::json!({"groupsRecorded":0,"groupsTerminated":0,"groupsAbsent":0,"provenAt":"2026-08-10T12:00:01Z"});
        }
        run
    }

    fn envelope(state: &str) -> serde_json::Value {
        let run = projection(state);
        let definition = projection("preparing")["workflowDefinitionSource"].clone();
        serde_json::json!({"request":{
            "requestId":REQUEST_ID,"organizationId":ORGANIZATION_ID,"runId":RUN_ID,
            "attemptId":ATTEMPT_ID,"attemptNumber":2,"acceptedAt":"2026-08-10T12:00:00Z",
            "definitionSource":definition,"reexecutedSteps":["build","test"],
            "inheritedSteps":[{"id":"source","priorState":"inherited","definitionChanged":false}]
        },"run":run})
    }

    fn execute(steps: &[&str], args: &[&str]) -> (Output, Vec<String>) {
        if args.contains(&"--from") && !steps.is_empty() {
            execute_after_runner_read(steps, args, &[])
        } else {
            execute_with_env(steps, args, &[])
        }
    }

    /// Gives the command a connected runner before exercising the continuation itself.
    pub(crate) fn execute_after_runner_read(
        steps: &[&str],
        args: &[&str],
        environment: &[(&'static str, &str)],
    ) -> (Output, Vec<String>) {
        let mut responses = vec!["show-running"];
        responses.extend_from_slice(steps);
        let (output, mut requests) = execute_with_env(&responses, args, environment);
        assert!(requests.remove(0).starts_with("GET "));
        (output, requests)
    }

    /// Runs `useful` with `args` and `environment` against a server that answers one accepted
    /// socket per step. Each accepted socket is a scripted response barrier, not a timed race.
    /// Besides the named fixtures, `show-failed-at-build` answers a read of the run failed at
    /// `build`, `show-failed-waiting-at-build` that run with the `repair` wait it ended at still
    /// in its last progress report, `submitted` admits the POSTed request as it was sent, as Cloud
    /// admits a definition-backed run, `submitted-record` admits it with a kept record on a
    /// replacement runner, `violation:CODE` refuses it with that one admission violation,
    /// `conflict:SLUG` answers 409 with that problem type and no violation list, and
    /// `gone:SLUG` answers 410 with that problem type.
    pub(crate) fn execute_with_env(
        steps: &[&str],
        args: &[&str],
        environment: &[(&'static str, &str)],
    ) -> (Output, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let api_url = format!("http://{address}/api");
        let directory = private_credential_directory();
        let credentials = directory.path().join("credentials.json");
        write_credential_fixture(&credentials, &api_url, TOKEN, "2999-01-01T00:00:00Z");
        let steps = steps
            .iter()
            .map(|step| step.to_string())
            .collect::<Vec<_>>();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let mut admission = None;
            for step in steps {
                let (mut stream, _) = listener.accept().unwrap();
                let captured = request_text(&mut stream);
                if captured.is_empty() {
                    break;
                }
                if step == "truncated-401" {
                    stream.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/problem+json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}").unwrap();
                } else if step != "lost" {
                    let post = captured.starts_with("POST ");
                    let status = if post { "201 Created" } else { "200 OK" };
                    let location = format!(
                        "/v1/organizations/{ORGANIZATION_ID}/runs/{RUN_ID}/continuation-requests/{REQUEST_ID}"
                    );
                    let key = if post {
                        Some(header_value(&captured, "idempotency-key"))
                    } else {
                        None
                    };
                    let mut headers = vec![("Cache-Control", "private, no-store")];
                    if let Some(key) = key {
                        headers.push(("Location", &location));
                        headers.push(("Idempotency-Key", key));
                    }
                    let mut body = if step == "show-running" {
                        let mut run = projection("running");
                        run["continuation"]["resumedFrom"] = serde_json::json!(["build"]);
                        run
                    } else if step == "show-unreachable-at-build" {
                        let mut run = run_with_unreachable_runner();
                        run["workflowProgress"] = serde_json::json!({
                            "attempt": 2, "position": ["build"], "wait": null,
                            "reportedAt": "2026-08-10T12:03:01Z",
                        });
                        run
                    } else if step == "show-failed-at-build"
                        || step == "show-failed-waiting-at-build"
                    {
                        let mut run = run_body_with_state("failed");
                        run["workflowProgress"] = serde_json::json!({
                            "attempt": 1, "position": ["build"], "wait": null,
                            "reportedAt": "2026-08-10T12:03:01Z",
                        });
                        if step == "show-failed-waiting-at-build" {
                            run["workflowProgress"]["wait"] = serde_json::json!({
                                "kind": "repair", "since": "2026-08-10T12:03:00Z", "step": ["build"],
                            });
                        }
                        run
                    } else if step == "show-interrupted" {
                        projection("interrupted")
                    } else if step == "show-third" {
                        projection("third")
                    } else if step == "slack-messages" {
                        serde_json::json!({"items": []})
                    } else {
                        envelope(&step)
                    };
                    if step == "changed-receipt" {
                        body["request"]["acceptedAt"] = serde_json::json!("2026-08-11T12:00:00Z");
                    }
                    if step == "submitted" || step == "submitted-record" {
                        let submitted: serde_json::Value =
                            serde_json::from_str(captured.split("\r\n\r\n").nth(1).unwrap())
                                .unwrap();
                        let steps = submitted["fromSteps"].clone();
                        body = envelope("preparing");
                        body["request"]["reexecutedSteps"] = steps.clone();
                        body["request"]["inheritedSteps"] = serde_json::json!([]);
                        if step == "submitted-record" {
                            body["request"]["record"] = serde_json::json!({
                                "attemptNumber": 1, "sequence": 4, "storedAt": "2026-08-10T11:59:00Z"
                            });
                            body["run"]["continuation"]["runner"] =
                                serde_json::json!("replacement");
                            body["run"]["continuation"]
                                .as_object_mut()
                                .unwrap()
                                .remove("workspace");
                        }
                        body["run"]["continuation"]["request"] = submitted;
                        body["run"]["continuation"]["fromSteps"] = steps.clone();
                        body["run"]["continuation"]["reexecutedSteps"] = steps;
                        body["run"]["continuation"]["inheritedSteps"] = serde_json::json!([]);
                        admission = Some(body.clone());
                    } else if step == "submitted-succeeded" {
                        body = admission
                            .take()
                            .expect("a previously submitted continuation");
                        body["run"]["state"] = serde_json::json!("succeeded");
                        body["run"]["continuation"]["resumedFrom"] = serde_json::json!(["design"]);
                    }
                    if step == "changed-request" {
                        body["run"]["continuation"]["request"]["fromSteps"] =
                            serde_json::json!(["test", "build"]);
                    }
                    let violation_code = step.strip_prefix("violation:");
                    let response = if step == "admission-version" || violation_code.is_some() {
                        let violation = if let Some(code) = violation_code {
                            serde_json::json!({ "code": code })
                        } else {
                            serde_json::json!({"code":"expected_run_version_conflict"})
                        };
                        http_response_with_headers("409 Conflict", Some("application/problem+json"), &[],
                            &serde_json::to_vec(&serde_json::json!({"type":"https://api.usefulmachinery.com/problems/continuation-admission-invalid", "title":"Continuation admission invalid", "status":409, "continuationViolations":[violation]})).unwrap())
                    } else if step == "not-found" {
                        http_response_with_headers("404 Not Found", Some("application/problem+json"), &[],
                            br#"{"type":"https://api.usefulmachinery.com/problems/not-found","title":"Not Found","status":404}"#)
                    } else if let Some(slug) = step.strip_prefix("conflict:") {
                        http_response_with_headers("409 Conflict", Some("application/problem+json"), &[],
                            &serde_json::to_vec(&serde_json::json!({"type":format!("https://api.usefulmachinery.com/problems/{slug}"), "title":"Conflict", "status":409})).unwrap())
                    } else if let Some(slug) = step.strip_prefix("gone:") {
                        http_response_with_headers("410 Gone", Some("application/problem+json"), &[],
                            &serde_json::to_vec(&serde_json::json!({"type":format!("https://api.usefulmachinery.com/problems/{slug}"), "title":"Gone", "status":410})).unwrap())
                    } else {
                        http_response_with_headers(
                            status,
                            Some("application/json"),
                            &headers,
                            &serde_json::to_vec(&body).unwrap(),
                        )
                    };
                    stream.write_all(&response).unwrap();
                }
                requests.push(captured);
            }
            requests
        });
        let environment = deployment_environment(&api_url, credentials.to_str().unwrap())
            .into_iter()
            .chain(environment.iter().copied())
            .collect::<Vec<_>>();
        let output = run_with_env(args, &environment);
        // Unblock a remaining scripted response when the command exits without sending its request.
        drop(std::net::TcpStream::connect(address));
        (output, server.join().unwrap())
    }

    /// `useful workflow run retry RUN --org ORGANIZATION --from build --from test
    /// --expected-version 7 --json`, a Cloud run's continuation.
    fn args() -> Vec<&'static str> {
        vec![
            "workflow",
            "run",
            "retry",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--from",
            "build",
            "--from",
            "test",
            "--expected-version",
            "7",
            "--json",
            "--allow-insecure-http",
        ]
    }

    #[test]
    fn lost_201_replays_same_request_then_reports_admission_not_execution() {
        let (output, requests) = execute(&["lost", "preparing"], &args());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "accepted");
        assert_eq!(result["request"]["attemptId"], ATTEMPT_ID);
        assert_eq!(
            result["run"]["continuation"]["workspace"]["preparation"],
            "pending"
        );
        assert_eq!(requests.len(), 2);
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
        assert_eq!(
            header_value(&requests[0], "authorization"),
            header_value(&requests[1], "authorization")
        );
        assert_eq!(
            requests[0].split("\r\n\r\n").nth(1),
            requests[1].split("\r\n\r\n").nth(1)
        );
        let body: serde_json::Value =
            serde_json::from_str(requests[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"fromSteps":["build","test"],"definition":"inherited","expectedRunVersion":7})
        );
    }

    #[test]
    fn retired_replacement_pair_is_unknown_and_the_definition_is_always_inherited() {
        let (output, requests) = execute(
            &[],
            &[
                "workflow",
                "run",
                "retry",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--from",
                "build",
                "--workflow-commit",
                "abcdef0123456789abcdef0123456789abcdef01",
                "--workflow-path",
                "workflows/replacement.yaml",
                "--allow-insecure-http",
            ],
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(requests.is_empty());

        let (output, requests) = execute(
            &["submitted"],
            &[
                "workflow",
                "run",
                "retry",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--from",
                "build",
                "--expected-version",
                "3",
                "--json",
                "--allow-insecure-http",
            ],
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 1);
        assert_eq!(
            request_body(&requests[0]),
            serde_json::json!({"fromSteps":["build"],"definition":"inherited","expectedRunVersion":3})
        );
    }

    #[test]
    fn human_output_distinguishes_inheritance_and_keeps_an_earlier_replaced_definition() {
        let mut args = args();
        args.retain(|arg| *arg != "--json");
        let (output, _) = execute(&["preparing"], &args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("accepted attempt:"));
        assert!(text.contains("inherited: source"));
        assert!(text.contains("preparation: pending"));
        assert!(text.contains("portable result: absent"));
        assert!(text.contains("execution root: /work/current"));
        assert!(!text.contains("effective commit:"));

        // A receipt admitted before the replacement pair was retired keeps its replaced
        // definition, and both the waiting command and `useful workflow run show` still render it.
        args.push("--wait");
        let (waited, _) = execute(&["preparing", "third"], &args);
        let (shown, _) = execute(
            &["show-third", "slack-messages"],
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
        );
        for output in [waited, shown] {
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("effective commit: abcdef0123456789abcdef0123456789abcdef01"));
            assert!(text.contains("effective workflow: workflows/replacement.yaml"));
        }
    }

    #[test]
    fn run_show_reads_current_ready_and_boot_loss_projection_without_mutation() {
        for (state, marker, resumed_from) in [
            ("show-running", "preparation: ready", "build"),
            (
                "show-interrupted",
                "retained_workspace_unavailable",
                "not yet reported",
            ),
        ] {
            let (output, requests) = execute(
                &[state, "slack-messages"],
                &[
                    "workflow",
                    "run",
                    "show",
                    RUN_ID,
                    "--org",
                    ORGANIZATION,
                    "--allow-insecure-http",
                ],
            );
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            assert_eq!(requests.len(), 2);
            assert!(requests.iter().all(|request| request.starts_with("GET ")));
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(marker));
            assert_eq!(
                text.lines()
                    .find_map(|line| line.trim_start().strip_prefix("resumed from: ")),
                Some(resumed_from),
                "{text}"
            );
            assert!(text.contains("reexecution partition: build, test"));
            assert!(text.contains("modified: unknown"));
            assert!(text.contains("portable result: absent"));
        }
    }

    #[test]
    fn show_wait_observes_boot_loss_without_submitting_another_attempt() {
        let (output, requests) = execute(
            &["show-running", "show-interrupted", "slack-messages"],
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--wait",
                "--json",
                "--allow-insecure-http",
            ],
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            result["run"]["interruption"]["cause"],
            "retained_workspace_unavailable"
        );
        assert_eq!(result["run"]["portableResult"], "absent");
        assert!(requests.iter().all(|request| request.starts_with("GET ")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn signal_stops_receipt_observation_without_a_second_submission() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_url = format!("http://{}/api", listener.local_addr().unwrap());
        let directory = private_credential_directory();
        let credentials = directory.path().join("credentials.json");
        write_credential_fixture(&credentials, &api_url, TOKEN, "2999-01-01T00:00:00Z");
        let (ready, reached) = mpsc::sync_channel(0);
        let (release, released) = mpsc::sync_channel(0);
        let server = std::thread::spawn(move || {
            serve_runner_read(&listener);
            let (mut post, _) = listener.accept().unwrap();
            let captured = request_text(&mut post);
            let key = header_value(&captured, "idempotency-key").to_owned();
            let location = format!(
                "/v1/organizations/{ORGANIZATION_ID}/runs/{RUN_ID}/continuation-requests/{REQUEST_ID}"
            );
            post.write_all(&http_response_with_headers(
                "201 Created",
                Some("application/json"),
                &[
                    ("Idempotency-Key", &key),
                    ("Location", &location),
                    ("Cache-Control", "private, no-store"),
                ],
                &serde_json::to_vec(&envelope("preparing")).unwrap(),
            ))
            .unwrap();
            let (mut get, _) = listener.accept().unwrap();
            let observed = request_text(&mut get);
            ready.send(()).unwrap();
            released.recv().unwrap();
            drop(get);
            listener.set_nonblocking(true).unwrap();
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
            (captured, observed)
        });
        let environment = deployment_environment(&api_url, credentials.to_str().unwrap());
        let mut command = Command::new(crate::executable());
        let mut args = args();
        args.push("--wait");
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove(CREDENTIALS_FILE_VARIABLE);
        for variable in DEPLOYMENT_VARIABLES {
            command.env_remove(variable);
        }
        for (name, value) in environment {
            command.env(name, value);
        }
        let child = command.spawn().unwrap();
        reached.recv().unwrap();
        rustix::process::kill_process(
            rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
            rustix::process::Signal::TERM,
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        release.send(()).unwrap();
        let (post, get) = server.join().unwrap();
        assert_eq!(output.status.code(), Some(143), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "observation_stopped");
        assert_eq!(result["request"]["requestId"], REQUEST_ID);
        assert!(post.starts_with("POST ") && get.starts_with("GET "));
    }

    #[test]
    fn older_receipt_keeps_its_partition_when_current_attempt_and_portable_result_advance() {
        let mut args = args();
        args.push("--wait");
        let (output, requests) = execute(&["preparing", "third"], &args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["request"]["attemptNumber"], 2);
        assert_eq!(
            result["run"]["workflowDefinitionSource"]["workflowSourceClosureDigest"]["value"],
            PRIOR
        );
        assert_eq!(
            result["run"]["continuation"]["definitionSource"]["manifestDigest"]["value"],
            CURRENT
        );
        assert_eq!(
            result["request"]["reexecutedSteps"],
            serde_json::json!(["build", "test"])
        );
        assert_eq!(result["run"]["currentAttemptNumber"], 3);
        assert_eq!(
            result["run"]["continuation"]["reexecutedSteps"],
            serde_json::json!(["test"])
        );
        assert_eq!(result["run"]["portableResult"], "available");
        assert_eq!(
            result["run"]["continuation"]["inheritedSteps"][0]["priorState"],
            "inherited"
        );
        assert_eq!(requests.len(), 2);
        let (human, reads) = execute(
            &["show-third", "slack-messages"],
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
        );
        assert_eq!(human.status.code(), Some(0), "{human:?}");
        assert_eq!(reads.len(), 2);
        let text = String::from_utf8(human.stdout).unwrap();
        assert!(text.contains("reexecution partition: test"));
        assert!(text.contains("inherited: source (prior: inherited"));
        assert!(text.contains("portable result: available"));
    }

    #[test]
    fn two_lost_responses_leave_one_key_and_unknown_acceptance() {
        let (output, requests) = execute(&["lost", "lost"], &args());
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "acceptance_unknown");
        assert_eq!(
            result["idempotencyKey"],
            header_value(&requests[0], "idempotency-key")
        );
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
        assert!(result["request"].is_null());
    }

    #[test]
    fn lost_response_then_unreadable_401_cannot_refresh_or_submit_again() {
        let (output, requests) = execute(&["lost", "truncated-401"], &args());
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "acceptance_unknown");
        assert_eq!(result["code"], "acceptance_unknown");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
        assert_eq!(
            requests[0].split("\r\n\r\n").nth(1),
            requests[1].split("\r\n\r\n").nth(1)
        );
    }

    #[test]
    fn admission_violations_are_reported_by_code() {
        for (step, code) in [
            ("admission-version", "expected_run_version_conflict"),
            (
                "violation:continuation_attempt_unavailable",
                "continuation_attempt_unavailable",
            ),
            (
                "conflict:definition-run-not-continuable",
                "definition_run_not_continuable",
            ),
        ] {
            let (output, requests) = execute(&[step], &args());
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(requests.len(), 1);
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["outcome"], "error");
            assert_eq!(result["code"], "continuation_admission_invalid");
            assert_eq!(result["diagnostic"], serde_json::json!([{"code": code}]));
        }
        let mut human_args = args();
        human_args.retain(|arg| *arg != "--json");
        let (output, requests) =
            execute(&["violation:continuation_attempt_unavailable"], &human_args);
        assert_eq!(requests.len(), 1);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("continuation_attempt_unavailable"));
    }

    #[test]
    fn an_unknown_continuation_violation_is_a_generic_refusal() {
        let (output, requests) = execute(&["violation:future_admission_rule"], &args());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("POST "));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "error");
        assert_eq!(result["code"], "submission_failed");
        assert_eq!(result["diagnostic"], serde_json::Value::Null);
    }

    #[test]
    fn not_found_after_lost_response_is_not_proof_of_non_admission() {
        let (output, requests) = execute(&["lost", "not-found"], &args());
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "acceptance_unknown");
        assert!(result["request"].is_null());
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn a_path_run_retired_answer_is_reported_as_path_run_retired() {
        for (step, code) in [
            ("gone:path-run-retired", "path_run_retired"),
            ("gone:run-input-content-gone", "submission_failed"),
        ] {
            let (output, requests) = execute(&[step], &args());
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["outcome"], "error");
            assert_eq!(result["code"], code);
            assert!(result["request"].is_null());
            assert_eq!(requests.len(), 1);

            let human = args()
                .into_iter()
                .filter(|arg| *arg != "--json")
                .collect::<Vec<_>>();
            let (output, _) = execute(&[step], &human);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(&format!("code: {code}")));
        }
    }

    #[test]
    fn post_cannot_report_a_different_semantic_request_as_accepted() {
        let (output, requests) = execute(&["changed-request"], &args());
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "acceptance_unknown");
        assert!(result["request"].is_null());
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn receipt_get_must_not_rewrite_original_admission() {
        let mut args = args();
        args.push("--wait");
        let (output, requests) = execute(&["preparing", "changed-receipt"], &args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["code"], "protocol_error");
        assert_eq!(result["request"]["acceptedAt"], "2026-08-10T12:00:00Z");
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn receipt_get_observes_ready_then_boot_loss_without_claiming_portable_result() {
        let mut args = args();
        args.push("--wait");
        let (output, requests) = execute(&["preparing", "running", "interrupted"], &args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "observed");
        assert_eq!(
            result["run"]["continuation"]["workspace"]["preparation"],
            "unavailable"
        );
        assert_eq!(
            result["run"]["interruption"]["cause"],
            "retained_workspace_unavailable"
        );
        assert_eq!(result["run"]["portableResult"], "absent");
        assert!(
            requests[1..]
                .iter()
                .all(|line| line.starts_with("GET ") && line.contains(REQUEST_ID))
        );
    }
}

mod retry_command_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    const REQUEST_ID: &str = "cmd_01k0z6r1w8f4jy2m7q9v3x5abc";

    fn receipt(state: &str, rejection: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "id": REQUEST_ID, "organizationId": ORGANIZATION_ID, "runId": RUN_ID,
            "observedVersion": 7, "acceptedAt": "2026-08-10T12:00:00Z",
            "state": state, "fault": null,
            "resolvedAt": if state == "pending" { None } else { Some("2026-08-10T12:01:00Z") },
            "rejection": if state == "rejected" { rejection } else { None },
            "failure": if state == "failed" { serde_json::json!({
                "code": "coordinator_rejected",
                "diagnostic": {"errorType": rejection.unwrap_or("invariant_retry_source_missing")}
            }) } else { serde_json::Value::Null },
            "attemptId": if state == "applied" { Some(ATTEMPT_ID) } else { None },
            "attemptNumber": if state == "applied" { Some(2) } else { None },
            "runVersion": if state == "applied" { Some(8) } else { None }
        })
    }

    // A scripted TCP peer echoes the generated key, rather than predicting random input.
    // Each accepted connection is a synchronization point; an IO timeout only bounds a
    // broken fixture, never determines when an assertion is safe.
    fn execute(steps: &[(&str, Option<&str>)], args: &[&str]) -> (Output, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_url = format!("http://{}/api", listener.local_addr().unwrap());
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        write_credential_fixture(&credential_path, &api_url, TOKEN, "2999-01-01T00:00:00Z");
        let script: Vec<_> = steps
            .iter()
            .map(|(state, code)| (state.to_string(), code.map(str::to_owned)))
            .collect();
        let server = std::thread::spawn(move || {
            serve_runner_read(&listener);
            let mut requests = Vec::new();
            for (state, code) in script {
                let (mut stream, _) = listener.accept().unwrap();
                let lines = request_text(&mut stream);
                let key = useful_test_support::request_header(&lines, "idempotency-key")
                    .map(str::to_owned);
                let reply = match state.as_str() {
                    "lost" => None,
                    "pending" | "applied" | "rejected" | "failed" | "applied-post" => {
                        let post = lines.starts_with("POST ");
                        let state = if state == "applied-post" {
                            "applied"
                        } else if post {
                            "pending"
                        } else {
                            state.as_str()
                        };
                        let body = serde_json::to_vec(&receipt(state, code.as_deref())).unwrap();
                        let location = format!(
                            "/v1/organizations/{ORGANIZATION_ID}/runs/{RUN_ID}/retry-requests/{REQUEST_ID}"
                        );
                        let mut headers = vec![("Cache-Control", "private, no-store")];
                        if post {
                            headers.push(("Idempotency-Key", key.as_deref().unwrap()));
                            headers.push(("Location", location.as_str()));
                        }
                        Some(http_response_with_headers(
                            if post { "202 Accepted" } else { "200 OK" },
                            Some("application/json"),
                            &headers,
                            &body,
                        ))
                    }
                    "rate-limited-for-a-minute" => Some(http_response_with_headers(
                        "429 Too Many Requests",
                        Some("application/problem+json"),
                        &[("Retry-After", "60")],
                        br#"{"type":"https://api.usefulmachinery.com/problems/rate-limited","title":"Too Many Requests","status":429}"#,
                    )),
                    other => {
                        let (status, title) = match other {
                            "unauthorized" => ("401 Unauthorized", "Unauthorized"),
                            "forbidden" => ("403 Forbidden", "Forbidden"),
                            "not-found" => ("404 Not Found", "Not Found"),
                            "rate-limited" => ("429 Too Many Requests", "Too Many Requests"),
                            "unavailable" => ("503 Service Unavailable", "Service Unavailable"),
                            "run-input-content-gone" => ("410 Gone", "Gone"),
                            _ => ("409 Conflict", "Conflict"),
                        };
                        let status_number: u16 = status.split(' ').next().unwrap().parse().unwrap();
                        let mut body = serde_json::json!({"type":format!("https://api.usefulmachinery.com/problems/{other}"),"title":title,"status":status_number});
                        if let Some(holder) = code.as_deref() {
                            body["workflow"] = serde_json::json!({"holderRunId": holder});
                        }
                        let bytes = serde_json::to_vec(&body).unwrap();
                        Some(http_response_with_headers(
                            status,
                            Some("application/problem+json"),
                            if matches!(other, "rate-limited" | "unavailable") {
                                &[("Retry-After", "1")]
                            } else {
                                &[]
                            },
                            &bytes,
                        ))
                    }
                };
                if let Some(reply) = reply {
                    stream.write_all(&reply).unwrap();
                }
                requests.push(lines);
            }
            requests
        });
        let environment = deployment_environment(&api_url, credential_path.to_str().unwrap());
        let output = run_with_env(args, &environment);
        (output, server.join().unwrap())
    }

    /// `useful workflow run retry RUN --org ORGANIZATION --all --expected-version 7 --json`, a
    /// Cloud run's retry of every step.
    fn args() -> [&'static str; 11] {
        [
            "workflow",
            "run",
            "retry",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--all",
            "--expected-version",
            "7",
            "--json",
            "--allow-insecure-http",
        ]
    }

    #[test]
    fn lost_acceptance_replays_one_key_and_only_get_can_apply() {
        let (output, requests) = execute(
            &[("lost", None), ("pending", None), ("applied", None)],
            &args(),
        );
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "applied");
        assert_eq!(json["requestId"], REQUEST_ID);
        assert_eq!(requests.len(), 3);
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
        assert_eq!(
            requests[0].split("\r\n\r\n").nth(1),
            requests[1].split("\r\n\r\n").nth(1)
        );
        assert!(requests[2].starts_with("GET "));
        assert!(
            requests
                .iter()
                .all(|request| !request.starts_with("DELETE "))
        );
    }

    #[test]
    fn two_lost_post_responses_report_unresolved_transport_and_the_one_key() {
        let (output, requests) = execute(&[("lost", None), ("lost", None)], &args());
        assert_eq!(output.status.code(), Some(4));
        assert!(output.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "acceptance_unknown");
        assert_eq!(json["requestId"], serde_json::Value::Null);
        assert_eq!(
            json["idempotencyKey"],
            header_value(&requests[0], "idempotency-key")
        );
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
        assert!(requests.iter().all(|request| request.starts_with("POST ")));
    }

    #[test]
    fn definitive_post_rate_limit_does_not_claim_unknown_acceptance() {
        let (output, requests) = execute(&[("rate-limited", None)], &args());
        assert_eq!(output.status.code(), Some(4));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "error");
        assert_eq!(json["code"], "rate_limited");
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn rate_limited_replay_does_not_erase_ambiguous_first_post() {
        let (output, requests) = execute(&[("lost", None), ("rate-limited", None)], &args());
        assert_eq!(output.status.code(), Some(4));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "acceptance_unknown");
        assert_eq!(
            json["idempotencyKey"],
            header_value(&requests[0], "idempotency-key")
        );
        assert_eq!(json["requestId"], serde_json::Value::Null);
        assert_eq!(requests.len(), 2);
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
    }

    #[test]
    fn unauthorized_replay_cannot_erase_unresolved_acceptance() {
        let (output, requests) = execute(&[("lost", None), ("unauthorized", None)], &args());
        assert_eq!(output.status.code(), Some(4));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "acceptance_unknown");
        assert_eq!(
            json["idempotencyKey"],
            header_value(&requests[0], "idempotency-key")
        );
        assert_eq!(requests.len(), 2);
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
    }

    #[test]
    fn resolved_replay_still_requires_a_get_before_reporting_applied() {
        let (output, requests) = execute(
            &[("lost", None), ("applied-post", None), ("applied", None)],
            &args(),
        );
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["outcome"],
            "applied"
        );
        assert_eq!(requests.len(), 3);
        assert!(requests[2].starts_with("GET "));
        assert_eq!(
            header_value(&requests[0], "idempotency-key"),
            header_value(&requests[1], "idempotency-key")
        );
    }

    #[test]
    fn pending_get_is_not_application_until_a_later_get_applies() {
        let (output, requests) = execute(
            &[("pending", None), ("pending", None), ("applied", None)],
            &args(),
        );
        assert_eq!(output.status.code(), Some(0));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "applied");
        assert_eq!(json["receipt"]["attemptNumber"], 2);
        assert_eq!(requests.len(), 3);
        assert!(
            requests[1..]
                .iter()
                .all(|request| request.starts_with("GET "))
        );
    }

    #[test]
    fn rejected_receipts_preserve_every_code() {
        for code in [
            "run_not_found",
            "idempotency_conflict",
            "expected_run_version_conflict",
            "attempt_active",
            "latest_attempt_succeeded",
            "source_unavailable",
            "latest_attempt_rejected",
            "run_input_retry_unavailable",
        ] {
            let (output, requests) =
                execute(&[("pending", None), ("rejected", Some(code))], &args());
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stderr.is_empty());
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["outcome"], "rejected");
            assert_eq!(json["code"], code);
            assert_eq!(requests.len(), 2);
        }
    }

    #[test]
    fn coordinator_failure_stops_observation_and_preserves_diagnostic() {
        let (output, requests) = execute(&[("pending", None), ("failed", None)], &args());
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "failed");
        assert_eq!(json["code"], "coordinator_rejected");
        assert_eq!(
            json["receipt"]["failure"]["diagnostic"]["errorType"],
            "invariant_retry_source_missing"
        );
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("POST "));
        assert!(requests[1].starts_with("GET "));
    }

    #[test]
    fn invalid_coordinator_failure_diagnostic_is_a_protocol_error() {
        let (output, requests) = execute(
            &[("pending", None), ("failed", Some("unsafe\nreason"))],
            &args(),
        );
        assert_eq!(output.status.code(), Some(1));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "error");
        assert_eq!(json["code"], "protocol_error");
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn receipt_loss_and_authorization_loss_never_resubmit() {
        for (problem, code, exit) in [("not-found", "not_found", 1), ("forbidden", "forbidden", 1)]
        {
            let (output, requests) = execute(&[("pending", None), (problem, None)], &args());
            assert_eq!(output.status.code(), Some(exit));
            assert!(output.stderr.is_empty());
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["outcome"], "error");
            assert_eq!(json["code"], code);
            assert_eq!(json["requestId"], REQUEST_ID);
            assert!(requests[0].starts_with("POST "));
            assert!(requests[1].starts_with("GET "));
        }
    }

    #[test]
    fn replacement_login_after_unauthorized_post_never_receives_the_replay() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_url = format!("http://{}/api", listener.local_addr().unwrap());
        let directory = private_credential_directory();
        let path = directory.path().join("credentials.json");
        write_credential_fixture(&path, &api_url, TOKEN, "2999-01-01T00:00:00Z");
        let environment = deployment_environment(&api_url, path.to_str().unwrap());
        let server_api_url = api_url.clone();
        let server_path = path.clone();
        let (release, released) = mpsc::sync_channel(0);
        let server = std::thread::spawn(move || {
            serve_runner_read(&listener);
            let (mut post, _) = listener.accept().unwrap();
            let request = request_text(&mut post);
            let replacement = server_path.with_extension("replacement");
            write_credential_fixture_with_refresh_token(
                &replacement,
                &server_api_url,
                "http://auth.fixture.example/",
                "replacement-access-token",
                "2999-01-01T00:00:00Z",
                "replacement-refresh-token",
            );
            fs::rename(replacement, &server_path).unwrap();
            post.write_all(&http_response_with_headers(
                "401 Unauthorized",
                Some("application/problem+json"),
                &[],
                br#"{"type":"https://api.usefulmachinery.com/problems/unauthorized","title":"Unauthorized","status":401}"#,
            ))
            .unwrap();
            drop(post);
            released.recv().unwrap();
            listener.set_nonblocking(true).unwrap();
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
            request
        });
        let output = run_with_env(&args(), &environment);
        release.send(()).unwrap();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST "));
        assert!(header_value(&request, "authorization") == format!("Bearer {TOKEN}"));
        assert_eq!(output.status.code(), Some(3));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "error");
        assert_eq!(json["code"], "authentication_required");
        assert_eq!(
            json["idempotencyKey"],
            header_value(&request, "idempotency-key")
        );
    }

    #[test]
    fn rejected_service_identity_does_not_resubmit_after_acceptance() {
        let directory = private_credential_directory();
        let key_file = directory.path().join("key");
        fs::write(
            &key_file,
            "crd_01k0z6r1w8f4jy2m7q9v3x5abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
        )
        .unwrap();
        fs::set_permissions(&key_file, Permissions::from_mode(0o600)).unwrap();
        let mut command = args().to_vec();
        command.extend(["--api-key-file", key_file.to_str().unwrap()]);
        let (output, requests) = execute(&[("pending", None), ("unauthorized", None)], &command);
        assert_eq!(output.status.code(), Some(3));
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "error");
        assert_eq!(json["code"], "authentication_required");
        assert_eq!(json["requestId"], REQUEST_ID);
        assert!(requests[1].starts_with("GET "));
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn retry_after_does_not_resubmit_accepted_mutation() {
        for throttled in ["rate-limited", "unavailable"] {
            let (output, requests) = execute(
                &[("pending", None), (throttled, None), ("applied", None)],
                &args(),
            );
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["outcome"],
                "applied"
            );
            assert_eq!(requests.len(), 3);
            assert!(
                requests[1..]
                    .iter()
                    .all(|request| request.starts_with("GET "))
            );
        }
    }

    #[test]
    fn retry_after_beyond_the_timeout_keeps_the_last_receipt() {
        let mut command = args().to_vec();
        command.extend(["--timeout", "2s"]);
        let started = crate::monotonic_now();
        let (output, requests) = execute(
            &[("pending", None), ("rate-limited-for-a-minute", None)],
            &command,
        );
        let elapsed = crate::monotonic_now().duration_since(started);
        assert!(elapsed < std::time::Duration::from_secs(30), "{elapsed:?}");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "timed_out");
        assert_eq!(result["requestId"], REQUEST_ID);
        assert_eq!(result["receipt"], receipt("pending", None));
        assert!(matches!(requests.as_slice(), [post, get]
            if post.starts_with("POST ") && get.starts_with("GET ")));
    }

    #[test]
    fn retry_reports_an_unknown_conflict_without_replaying() {
        let (output, requests) = execute(&[("future-conflict", None)], &args());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "error");
        assert_eq!(result["code"], "submission_failed");
        assert_eq!(result["requestId"], serde_json::Value::Null);
        assert!(matches!(requests.as_slice(), [post] if post.starts_with("POST ")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interruption_preserves_the_known_request_or_unknown_key_without_resubmission() {
        for (after_acceptance, signal, exit, outcome) in [
            (
                false,
                rustix::process::Signal::INT,
                130,
                "acceptance_unknown",
            ),
            (
                true,
                rustix::process::Signal::TERM,
                143,
                "observation_stopped",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let api_url = format!("http://{}/api", listener.local_addr().unwrap());
            let credentials = private_credential_directory();
            let credentials_path = credentials.path().join("credentials.json");
            write_credential_fixture(&credentials_path, &api_url, TOKEN, "2999-01-01T00:00:00Z");
            let (ready, reached) = mpsc::sync_channel(0);
            let (release, released) = mpsc::sync_channel(0);
            let server = std::thread::spawn(move || {
                serve_runner_read(&listener);
                let (mut post, _) = listener.accept().unwrap();
                let request = request_text(&mut post);
                let key = header_value(&request, "idempotency-key").to_owned();
                let mut requests = vec![request];
                if after_acceptance {
                    let location = format!(
                        "/v1/organizations/{ORGANIZATION_ID}/runs/{RUN_ID}/retry-requests/{REQUEST_ID}"
                    );
                    let body = serde_json::to_vec(&receipt("pending", None)).unwrap();
                    let response = http_response_with_headers(
                        "202 Accepted",
                        Some("application/json"),
                        &[
                            ("Idempotency-Key", &key),
                            ("Cache-Control", "private, no-store"),
                            ("Location", &location),
                        ],
                        &body,
                    );
                    post.write_all(&response).unwrap();
                    drop(post);
                    let (mut get, _) = listener.accept().unwrap();
                    requests.push(request_text(&mut get));
                    ready.send(key.clone()).unwrap();
                    released.recv().unwrap();
                    drop(get);
                } else {
                    ready.send(key.clone()).unwrap();
                    released.recv().unwrap();
                    drop(post);
                }
                listener.set_nonblocking(true).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
                requests
            });
            let env = deployment_environment(&api_url, credentials_path.to_str().unwrap());
            let mut command = Command::new(crate::executable());
            command
                .args(args())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .env_remove(CREDENTIALS_FILE_VARIABLE);
            for variable in DEPLOYMENT_VARIABLES {
                command.env_remove(variable);
            }
            for (name, value) in env {
                command.env(name, value);
            }
            let child = command.spawn().unwrap();
            let key = reached.recv().unwrap();
            rustix::process::kill_process(
                rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
                signal,
            )
            .unwrap();
            let output = child.wait_with_output().unwrap();
            release.send(()).unwrap();
            let requests = server.join().unwrap();
            assert_eq!(output.status.code(), Some(exit));
            assert!(output.stderr.is_empty());
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["outcome"], outcome);
            if after_acceptance {
                assert_eq!(json["requestId"], REQUEST_ID);
                assert_eq!(requests.len(), 2);
                assert!(requests[1].starts_with("GET "));
            } else {
                assert_eq!(json["idempotencyKey"], key);
                assert_eq!(json["requestId"], serde_json::Value::Null);
                assert_eq!(requests.len(), 1);
            }
        }
    }

    #[test]
    fn pending_acceptance_times_out_without_claiming_application() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let api_url = format!("http://{}/api", listener.local_addr().unwrap());
        let directory = private_credential_directory();
        let path = directory.path().join("credentials.json");
        write_credential_fixture(&path, &api_url, TOKEN, "2999-01-01T00:00:00Z");
        let (release, released) = mpsc::sync_channel(0);
        let server = std::thread::spawn(move || {
            serve_runner_read(&listener);
            let (mut post, _) = listener.accept().unwrap();
            let request = request_text(&mut post);
            let key = header_value(&request, "idempotency-key");
            let location = format!(
                "/v1/organizations/{ORGANIZATION_ID}/runs/{RUN_ID}/retry-requests/{REQUEST_ID}"
            );
            let body = serde_json::to_vec(&receipt("pending", None)).unwrap();
            post.write_all(&http_response_with_headers(
                "202 Accepted",
                Some("application/json"),
                &[
                    ("Idempotency-Key", key),
                    ("Cache-Control", "private, no-store"),
                    ("Location", &location),
                ],
                &body,
            ))
            .unwrap();
            released.recv().unwrap();
            request
        });
        let environment = deployment_environment(&api_url, path.to_str().unwrap());
        let mut command = args().to_vec();
        command.extend(["--timeout", "25ms"]);
        let output = run_with_env(&command, &environment);
        release.send(()).unwrap();
        let post = server.join().unwrap();
        assert!(post.starts_with("POST "));
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "timed_out");
        assert_eq!(json["requestId"], REQUEST_ID);
        assert_eq!(json["receipt"]["state"], "pending");
    }

    #[test]
    fn retry_human_result_and_invalid_version() {
        let human = [
            "workflow",
            "run",
            "retry",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--all",
            "--allow-insecure-http",
        ];
        let (output, requests) = execute(&[("pending", None), ("applied", None)], &human);
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(String::from_utf8_lossy(&output.stdout).contains(REQUEST_ID));
        assert_eq!(requests.len(), 2);
        let (rejected, requests) = execute(
            &[("pending", None), ("rejected", Some("attempt_active"))],
            &human,
        );
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("code: attempt_active"));
        assert_eq!(requests.len(), 2);
        let invalid = run(&[
            "workflow",
            "run",
            "retry",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--all",
            "--expected-version",
            "0",
        ]);
        assert_eq!(invalid.status.code(), Some(2));
        assert!(invalid.stdout.is_empty());
        assert!(!invalid.stderr.is_empty());
    }

    #[test]
    fn conflicts_are_not_reported_as_applied() {
        let (output, requests) = execute(&[("run-retry-pending", None)], &args());
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "retry_pending");
        assert_eq!(json["code"], "retry_pending");
        assert!(json.get("holderRunId").is_none());
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn subject_refusals_name_the_holding_run() {
        const HOLDER: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abd";
        for (problem, code) in [
            ("subject-busy", "subject_busy"),
            ("subject-settled", "subject_settled"),
        ] {
            let (output, requests) = execute(&[(problem, Some(HOLDER))], &args());
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stderr.is_empty());
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["outcome"], code);
            assert_eq!(json["code"], code);
            assert_eq!(json["holderRunId"], HOLDER);
            assert!(json["receipt"].is_null());
            assert_eq!(requests.len(), 1);
            let human = [
                "workflow",
                "run",
                "retry",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--all",
                "--allow-insecure-http",
            ];
            let (output, _) = execute(&[(problem, Some(HOLDER))], &human);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(&format!("code: {code}")), "{stderr}");
            assert!(stderr.contains(HOLDER), "{stderr}");
        }
    }

    // Cloud refuses the retry of a run by workflow path 409 `path-run-retired`, which
    // the scripted peer answers as it does any conflict.
    #[test]
    fn a_path_run_retired_answer_is_reported_as_path_run_retired() {
        let (output, requests) = execute(&[("path-run-retired", None)], &args());
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["outcome"], "error");
        assert_eq!(json["code"], "path_run_retired");
        assert_eq!(requests.len(), 1);

        let human = args()
            .into_iter()
            .filter(|arg| *arg != "--json")
            .collect::<Vec<_>>();
        let (output, _) = execute(&[("path-run-retired", None)], &human);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("code: path_run_retired"));

        let (other, requests) = execute(&[("run-input-content-gone", None)], &args());
        let json: serde_json::Value = serde_json::from_slice(&other.stdout).unwrap();
        assert_eq!(other.status.code(), Some(4), "{other:?}");
        assert_eq!(json["code"], "acceptance_unknown");
        assert_eq!(requests.len(), 1);
    }
}

fn request_text(stream: &mut std::net::TcpStream) -> String {
    String::from_utf8(read_request(stream)).expect("scripted peer request should be UTF-8")
}

fn serve_runner_read(listener: &std::net::TcpListener) {
    let (mut stream, _) = listener.accept().unwrap();
    let request = request_text(&mut stream);
    assert!(
        request.starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} "
        )),
        "{request}"
    );
    stream.write_all(&unwaiting_read()).unwrap();
}

pub(super) fn prepared_run(responses: Vec<Vec<u8>>) -> (ScriptedServer, tempfile::TempDir, String) {
    let server = ScriptedServer::respond(responses);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let credential_path = credential_path.to_str().unwrap().to_owned();
    (server, credential_directory, credential_path)
}

/// The Cloud rows of a `useful workflow run list --json` document read from an empty home: the
/// items of the page Cloud returned, each with where it executes.
fn listed_cloud_rows(body: &serde_json::Value) -> serde_json::Value {
    body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let mut row = item.clone();
            row["on"] = item["poolScope"].clone();
            row
        })
        .collect()
}

#[test]
fn list_runs_filters_and_renders_text_and_json() {
    let body = serde_json::json!({
        "items": [{
            "id": RUN_ID, "displayName": "Release checks", "projectId": PROJECT_ID,
            "workflowPath": WORKFLOW_PATH, "state": "running",
            "createdAt": "2025-01-03T00:00:00Z", "updatedAt": "2025-01-03T01:00:00Z",
            "integrationContext": {"source": "linear", "linearIssue": "LIV-123"},
            "poolScope": "project",
            "placement": {"runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
                "runnerName": "build-runner", "poolId": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc",
                "poolName": "build-pool"}
        }],
        "nextCursor": "opaque-page"
    });
    let reply = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&body).unwrap(),
    );
    let (server, _directory, credential_path) = prepared_run(vec![reply.clone(), reply]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let arguments = [
        "workflow",
        "run",
        "list",
        "--org",
        ORGANIZATION,
        "--project",
        PROJECT_ID,
        "--state-group",
        "active",
        "--created-after",
        "2025-01-01T00:00:00Z",
        "--integration-context",
        "source=linear",
        "--integration-context",
        "linearIssue=LIV-123",
        "--limit",
        "1",
        "--cursor",
        "prior-page",
        "--allow-insecure-http",
    ];
    let text = run_with_env(&arguments, &environment);
    assert_eq!(
        text.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    let report = String::from_utf8(text.stdout).unwrap();
    println!("useful workflow run list --org {ORGANIZATION} [filters]:\n{report}");
    assert!(
        report.contains(RUN_ID)
            && report.contains("build-runner")
            && report.contains("LIV-123")
            && report.contains("opaque-page")
    );
    let json_args = [arguments.as_slice(), &["--json"]].concat();
    let structured = run_with_env(&json_args, &environment);
    assert_eq!(
        structured.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&structured.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&structured.stdout).unwrap();
    println!(
        "useful workflow run list --org {ORGANIZATION} [filters] --json:\n{}",
        String::from_utf8_lossy(&structured.stdout)
    );
    assert_eq!(parsed["runs"], listed_cloud_rows(&body), "{parsed}");
    assert_eq!(
        parsed["cloud"]["nextCursor"], body["nextCursor"],
        "{parsed}"
    );
    assert_eq!(parsed["cloud"]["projectId"], PROJECT_ID, "{parsed}");
    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(
            request.contains("projectId=")
                && request.contains("stateGroup=active")
                && request.contains("createdAfter=")
                && request.contains("integrationContext=source%3Dlinear")
                && request.contains("integrationContext=linearIssue%3DLIV-123")
                && request.contains("cursor=prior-page")
                && request.contains("limit=1"),
            "{request}"
        );
    }
}

#[test]
fn list_runs_accepts_full_pages_with_large_valid_contexts() {
    let context = (0..15)
        .map(|index| {
            (
                format!("key{index}"),
                serde_json::Value::String("<".repeat(1024)),
            )
        })
        .collect::<serde_json::Map<String, serde_json::Value>>();
    let item = serde_json::json!({
        "id": RUN_ID, "displayName": "Release checks", "projectId": PROJECT_ID,
        "workflowPath": WORKFLOW_PATH, "state": "running",
        "createdAt": "2025-01-03T00:00:00Z", "updatedAt": "2025-01-03T01:00:00Z",
        "integrationContext": context, "placement": null, "poolScope": "project",
    });
    // A stage path at its 64-element bound, alternating steps and items.
    let stage_path = (0..64)
        .map(|index| {
            if index % 2 == 0 {
                serde_json::json!(format!("stage{index}"))
            } else {
                serde_json::json!({"item": index})
            }
        })
        .collect::<Vec<_>>();
    let page = |workflow: bool| {
        let items = (0..100)
            .rev()
            .map(|index| {
                let mut row = item.clone();
                row["id"] = serde_json::json!(format!("run_01k0z6r1w8f4jy2m7q9v3x5{index:03}"));
                if workflow {
                    row["workflowState"] = serde_json::json!("waiting");
                    row["workflowOutcome"] = serde_json::Value::Null;
                    row["workflowProgress"] = serde_json::json!({
                        "attempt": 1, "position": stage_path, "reportedAt": "2025-01-03T01:00:00Z",
                        "wait": {
                            "kind": "answer", "since": "2025-01-03T00:59:00Z",
                            "step": stage_path, "questionCount": 2
                        }
                    });
                }
                row
            })
            .collect::<Vec<_>>();
        serde_json::json!({"items": items, "nextCursor": "next-page"})
    };
    let reply = |body: &serde_json::Value| {
        // Gateway's Go JSON encoder escapes HTML-sensitive context bytes as \u003c.
        let encoded = serde_json::to_string(body)
            .unwrap()
            .replace('<', "\\u003c")
            .into_bytes();
        assert!(encoded.len() > 8 * 1024 * 1024);
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &encoded,
        )
    };
    let earlier = page(false);
    let body = page(true);
    let empty_held = super::workflow_run_list::empty_held_page_response;
    let (server, _directory, credential_path) = prepared_run(vec![
        reply(&earlier),
        empty_held(),
        reply(&body),
        empty_held(),
        reply(&body),
        empty_held(),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let arguments = [
        "workflow",
        "run",
        "list",
        "--org",
        ORGANIZATION,
        "--limit",
        "100",
        "--allow-insecure-http",
    ];
    let earlier_text = run_with_env(&arguments, &environment);
    let text = run_with_env(&arguments, &environment);
    assert_eq!(
        text.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    let report = String::from_utf8(text.stdout).unwrap();
    assert_eq!(
        report
            .lines()
            .filter(|line| line.starts_with("project · run_"))
            .count(),
        100
    );
    assert!(report.contains("next cursor: next-page"));
    assert_eq!(report, String::from_utf8(earlier_text.stdout).unwrap());
    let json_args = [arguments.as_slice(), &["--json"]].concat();
    let structured = run_with_env(&json_args, &environment);
    assert_eq!(
        structured.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&structured.stderr)
    );
    let parsed = serde_json::from_slice::<serde_json::Value>(&structured.stdout).unwrap();
    assert_eq!(parsed["runs"], listed_cloud_rows(&body));
    assert_eq!(parsed["cloud"]["nextCursor"], "next-page");
    assert_eq!(server.finish().len(), 6);
}

fn acceptance_body(run_id: &str, replayed: bool) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "runId": run_id,
        "replayed": replayed
    }))
    .unwrap()
}

pub(super) fn acceptance_response(replayed: bool) -> Vec<u8> {
    acceptance_response_for(
        "202 Accepted",
        RUN_ID,
        replayed,
        &[
            ("Idempotency-Key", ECHO_IDEMPOTENCY_KEY),
            (
                "Location",
                "/v1/organizations/acme-research/runs/run_01k0z6r1w8f4jy2m7q9v3x5abc",
            ),
        ],
    )
}

pub(super) fn acceptance_response_for(
    status: &str,
    run_id: &str,
    replayed: bool,
    headers: &[(&str, &str)],
) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        headers,
        &acceptance_body(run_id, replayed),
    )
}

fn chunked_json_response(status: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response.extend_from_slice(b"\r\n0\r\n\r\n");
    response
}

fn run_body() -> serde_json::Value {
    run_body_with_state("running")
}

pub(super) fn run_body_with_state(state: &str) -> serde_json::Value {
    let interruption = if state == "interrupted" {
        serde_json::json!({
            "phase": "running",
            "cause": "executor_shutdown",
            "executorFault": null,
            "stopConfirmed": true
        })
    } else {
        serde_json::Value::Null
    };
    serde_json::json!({
        "id": RUN_ID,
        "organizationId": ORGANIZATION_ID,
        "projectId": PROJECT_ID,
        "displayName": "Release checks",
        "executionSpecId": EXECUTION_SPEC_ID,
        "state": state,
        "version": 7,
        "currentAttemptId": ATTEMPT_ID,
        "currentAttemptNumber": 2,
        "priority": 0,
        "sourceBranch": "release/next",
        "workspaceSource": null,
        "workspaceBranch": null,
        "workspaceMembership": null,
        "workflowDefinitionSource": {
            "repositoryConnectionId": REPOSITORY_CONNECTION_ID,
            "objectFormat": "sha1",
            "commitOid": "0123456789abcdef0123456789abcdef01234567",
            "workflowPath": WORKFLOW_PATH,
            "workflowSourceClosureDigest": {
                "algorithm": "sha256",
                "value": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            }
        },
        "primaryWorkspaceSource": {
            "kind": "connected_repository",
            "providerKind": "github",
            "repositoryConnectionId": REPOSITORY_CONNECTION_ID,
            "objectFormat": "sha1",
            "commitOid": "0123456789abcdef0123456789abcdef01234567",
            "materializationContract": "git_full_clone_v1"
        },
        "sourceDisplaySnapshot": {
            "organizationDisplayName": "Example Organization",
            "projectName": "example-project",
            "repository": {
                "providerKind": "github",
                "fullName": "example/repository"
            }
        },
        "inputs": {
            "inputSetId": INPUT_SET_ID,
            "inputCount": 2,
            "attachmentCount": 2,
            "aggregateBytes": 4096,
            "availability": "available"
        },
        "integrationContext": {
            "issueId": "issue-private-context-sentinel",
            "source": "linear"
        },
        "actor": {"kind": "app"},
        "publication": null,
        "cancellation": null,
        "interruption": interruption,
        "failure": null,
        "rejection": null,
        "artifactDelivery": null,
        "portableResult": "absent",
        "continuation": null,
        "createdAt": "2026-08-10T12:00:00Z",
        "updatedAt": "2026-08-10T12:05:00Z"
    })
}

fn automatic_publication(outcome: &str) -> serde_json::Value {
    let publication_id = "pub_01k0z6r1w8f4jy2m7q9v3x5abc";
    let pull_request = if outcome == "pull_request_already_merged" {
        serde_json::json!({
            "providerId": "123456", "number": 42,
            "url": "https://example.test/review/42",
            "disposition": "reused", "state": "merged"
        })
    } else if outcome == "pull_request_published" {
        serde_json::json!({
            "providerId": "123456", "number": 42,
            "url": "https://example.test/review/42",
            "disposition": "created", "state": "open"
        })
    } else {
        serde_json::Value::Null
    };
    let branch = if outcome == "no_changes" {
        serde_json::Value::Null
    } else {
        serde_json::json!({
            "headOid": "89abcdef0123456789abcdef0123456789abcdef",
            "disposition": if outcome == "pull_request_already_merged" { "reused" } else { "created" },
            "url": "https://example.test/review/branch"
        })
    };
    serde_json::json!({
        "id": publication_id, "organizationId": ORGANIZATION_ID,
        "projectId": PROJECT_ID, "runId": RUN_ID,
        "artifactSetId": "ats_01k0z6r1w8f4jy2m7q9v3x5abc",
        "exportName": "changes", "state": "succeeded", "version": 2,
        "providerKind": "github",
        "artifact": {
            "artifactVersion": 1, "objectFormat": "sha1",
            "baseOid": "0123456789abcdef0123456789abcdef01234567",
            "headOid": "89abcdef0123456789abcdef0123456789abcdef",
            "treeOid": "fedcba9876543210fedcba9876543210fedcba98",
            "expiresAt": "2026-10-03T18:00:00Z"
        },
        "target": {
            "repositoryConnectionId": REPOSITORY_CONNECTION_ID,
            "providerRepositoryId": "123456", "fullName": "example/repository",
            "kind": "new_change_request", "baseBranch": "main", "branchVersion": 2, "destinationBranch": format!("um/{RUN_ID}/changes")
        },
        "pullRequestMetadata": {"title": "Review", "body": "Run publication", "titleSource": "default", "descriptionSource": "default"},
        "branch": branch, "pullRequest": pull_request, "outcome": outcome,
        "failure": null,
        "actorPrincipalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "createdAt": "2026-09-03T18:00:00Z", "updatedAt": "2026-09-03T18:00:02Z",
        "startedAt": "2026-09-03T18:00:01Z", "terminalAt": "2026-09-03T18:00:02Z"
    })
}

fn automatic_handoff(state: &str) -> serde_json::Value {
    serde_json::json!({
        "exportName": "changes", "state": state,
        "publicationId": if state == "started" {
            serde_json::Value::String("pub_01k0z6r1w8f4jy2m7q9v3x5abc".into())
        } else { serde_json::Value::Null },
        "failure": null
    })
}

#[test]
fn run_show_preserves_the_bound_existing_request_in_handoff_history() {
    let mut body = run_body_with_state("succeeded");
    body["publication"] = automatic_handoff("pending");
    body["publication"]["target"] = serde_json::json!({
        "kind":"existing_change_request", "number":42, "providerChangeRequestId":"420",
        "sourceRef":"human/feature", "expectedHeadOid":"0123456789abcdef0123456789abcdef01234567"
    });
    let (output, server) = run_show_with_responses(path_run_responses(body.clone()));
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        shown["run"]["publication"]["target"],
        body["publication"]["target"]
    );
    server.finish();
    let mut invalid = body;
    invalid["publication"]["target"]["repository"] = serde_json::json!("untrusted/repo");
    let (output, server) = run_show_with_response(run_response(invalid));
    assert_eq!(output.status.code(), Some(1));
    server.finish();
}

// SC-RUN-6: `useful workflow run show` shows the run's actor, passes it through in JSON, and
// reports a run without a well-formed actor as an invalid response.
#[test]
fn run_show_reports_the_run_actor() {
    let principal = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
    for (actor, line) in [
        (
            serde_json::json!({"kind": "member", "requesterPrincipalId": principal}),
            format!("actor: member {principal}"),
        ),
        (serde_json::json!({"kind": "app"}), "actor: app".to_owned()),
    ] {
        let mut body = run_body();
        body["actor"] = actor.clone();
        let (output, server) = run_show_with_responses(path_run_responses(body.clone()));
        assert!(output.status.success());
        let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(shown["run"]["actor"], actor);
        server.finish();

        let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.lines().any(|candidate| candidate == line),
            "missing {line:?} in {stdout:?}"
        );
        server.finish();
    }
    for actor in [
        None,
        Some(serde_json::json!({"kind": "member"})),
        Some(serde_json::json!({"kind": "member", "requesterPrincipalId": "prn_short"})),
        Some(serde_json::json!({"kind": "app", "requesterPrincipalId": principal})),
    ] {
        let mut body = run_body();
        match actor {
            Some(actor) => body["actor"] = actor,
            None => {
                body.as_object_mut().unwrap().remove("actor");
            }
        }
        let (output, server) = run_show_with_response(run_response(body));
        assert_invalid_response(&output);
        server.finish();
    }
}

#[test]
fn run_show_reports_credential_picks_in_answer_order() {
    let principal = "prn_01k0z6r1w8f4jy2m7q9v3x5abd";
    let recorded_at = "2026-11-17T11:00:00Z";
    let picks = serde_json::json!([
        {
            "workflowPath": null, "kind": "integration", "integration": "linear", "replacedIntegration": null, "requirement": null, "step": null,
            "source": "host", "side": null, "principalId": null, "connectedBy": null,
            "credentialMethod": null, "tokenVersion": null, "cloudProvider": null, "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "build.yaml", "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
            "step": null, "source": "org_integration", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": null, "cloudProvider": null,
            "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "build.yaml", "kind": "integration", "integration": "github", "replacedIntegration": null, "requirement": "any",
            "step": "write", "source": "credential", "side": "member", "principalId": principal,
            "connectedBy": null, "credentialMethod": null, "tokenVersion": null, "cloudProvider": null,
            "reason": "preferred_credential_available",
            "recordedAt": "2026-11-17T11:01:00Z"
        },
        {
            "workflowPath": "build.yaml", "kind": "integration", "integration": "jira", "replacedIntegration": null, "requirement": "org",
            "step": null, "source": "credential", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": "client_credentials", "tokenVersion": null, "cloudProvider": null,
            "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "build.yaml", "kind": "integration", "integration": "jira", "replacedIntegration": null, "requirement": "org",
            "step": "publish", "source": "credential", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": "consent", "tokenVersion": null, "cloudProvider": null,
            "reason": null, "recordedAt": "2026-11-17T11:02:00Z"
        },
        {
            "workflowPath": "build.yaml", "kind": "integration", "integration": "slack", "replacedIntegration": null, "requirement": "org",
            "step": null, "source": "credential", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": null, "cloudProvider": null,
            "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "build.yaml", "kind": "secret", "integration": "GH_TOKEN", "requirement": "any",
            "step": null, "source": "secret", "side": "member", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": 3, "cloudProvider": null, "reason": null,
            "replacedIntegration": "github", "recordedAt": recorded_at
        },
        {
            "workflowPath": "release.yaml", "kind": "secret", "integration": "MERGIFY_TOKEN", "replacedIntegration": null, "requirement": "any",
            "step": null, "source": "secret", "side": "member", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": 1, "cloudProvider": null, "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "release.yaml", "kind": "secret", "integration": "MERGIFY_TOKEN", "replacedIntegration": null, "requirement": "any",
            "step": "publish", "source": "secret", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": 2, "cloudProvider": null, "reason": "revoked",
            "recordedAt": "2026-11-17T11:02:00Z"
        },
        {
            "workflowPath": "release.yaml", "kind": "integration", "integration": "claude_code", "replacedIntegration": null, "requirement": "any",
            "step": null, "source": "token", "side": "member", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": 1, "cloudProvider": null,
            "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "release.yaml", "kind": "integration", "integration": "claude_code", "replacedIntegration": null, "requirement": "any",
            "step": "publish", "source": "token", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": 2, "cloudProvider": null, "reason": "revoked",
            "recordedAt": "2026-11-17T11:02:00Z"
        },
        {
            "workflowPath": "release.yaml", "kind": "integration", "integration": "slack", "replacedIntegration": null, "requirement": "any",
            "step": null, "source": "none", "side": null, "principalId": null, "connectedBy": null,
            "credentialMethod": null, "tokenVersion": null, "cloudProvider": null, "reason": null, "recordedAt": recorded_at
        },
        {
            "workflowPath": "deploy.yaml", "kind": "integration", "integration": "claude_code", "replacedIntegration": null, "requirement": "org",
            "step": null, "source": "declared_host", "side": "org", "principalId": null,
            "connectedBy": principal, "credentialMethod": null, "tokenVersion": null, "cloudProvider": "bedrock",
            "reason": null, "recordedAt": recorded_at
        },
    ]);
    for (value, expected) in [
        (
            Some(picks),
            vec![
                "credential linear: host".to_owned(),
                format!(
                    "credential build.yaml github any: the organization's GitHub App installation, authorized by {principal}"
                ),
                format!(
                    "credential build.yaml github any: at step write, member credential of {principal} (preferred_credential_available)"
                ),
                format!(
                    "credential build.yaml jira org: the organization's client credentials, connected by {principal}"
                ),
                format!(
                    "credential build.yaml jira org: at step publish, the organization's credential, connected by {principal}"
                ),
                format!(
                    "credential build.yaml slack org: the organization's credential, connected by {principal}"
                ),
                format!(
                    "credential build.yaml secret GH_TOKEN any: member secret, version 3, stored by {principal} in place of github"
                ),
                format!(
                    "credential release.yaml secret MERGIFY_TOKEN any: member secret, version 1, stored by {principal}"
                ),
                format!(
                    "credential release.yaml secret MERGIFY_TOKEN any: at step publish, the organization's secret, version 2, stored by {principal} (revoked)"
                ),
                format!(
                    "credential release.yaml claude_code any: member token, connected by {principal}, token v1"
                ),
                format!(
                    "credential release.yaml claude_code any: at step publish, the organization's token, connected by {principal}, token v2 (revoked)"
                ),
                "credential release.yaml slack any: not provided".to_owned(),
                format!(
                    "credential deploy.yaml claude_code org: the organization's declared host credential (bedrock), declared by {principal}"
                ),
            ],
        ),
        (None, vec![]),
    ] {
        let mut body = run_body();
        body["actor"] = serde_json::json!({"kind": "app"});
        if let Some(picks) = &value {
            body["credentialPicks"] = picks.clone();
        }

        let stdout = run_show_plain(body.clone());
        let after_actor = stdout
            .lines()
            .skip_while(|line| *line != "actor: app")
            .skip(1)
            .take_while(|line| line.starts_with("credential "))
            .collect::<Vec<_>>();
        assert_eq!(after_actor, expected, "in {stdout:?}");
        assert_eq!(
            stdout
                .lines()
                .filter(|line| line.starts_with("credential "))
                .count(),
            expected.len(),
            "in {stdout:?}"
        );

        let (output, server) = run_show_with_responses(path_run_responses(body));
        assert!(output.status.success(), "{output:?}");
        let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(shown["run"].get("credentialPicks"), value.as_ref());
        server.finish();
    }
}

const REPAIR_SINCE: &str = "2026-08-10T12:03:00Z";

/// `body` with the workflow state `waiting` and a root progress report whose wait is for
/// repair at `step` since `REPAIR_SINCE`.
fn waiting_for_repair(mut body: serde_json::Value, step: serde_json::Value) -> serde_json::Value {
    body["workflowState"] = serde_json::json!("waiting");
    body["workflowProgress"] = serde_json::json!({
        "attempt": 2,
        "position": step.clone(),
        "wait": {"kind": "repair", "since": REPAIR_SINCE, "step": step},
        "reportedAt": "2026-08-10T12:03:01Z",
    });
    body
}

/// The plain `useful workflow run show` report of `body`.
fn run_show_plain(body: serde_json::Value) -> String {
    let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert!(output.status.success(), "{output:?}");
    assert!(
        !output
            .stdout
            .iter()
            .any(|byte| byte.is_ascii_control() && *byte != b'\n'),
        "{output:?}"
    );
    server.finish();
    String::from_utf8(output.stdout).unwrap()
}

/// The report's lines that name a wait: `workflow wait:` lines.
fn wait_lines(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter(|line| line.trim_start().starts_with("workflow wait:"))
        .collect()
}

// `useful workflow run show` prints the workflow state after the run's state and, while it is
// waiting, the wait's kind, step and since; a running workflow state prints no wait, a run without
// the member prints neither line, and a runner-reported step prints escaped.
#[test]
fn run_show_names_the_workflow_state_and_the_wait() {
    let report = run_show_plain(waiting_for_repair(
        run_body(),
        serde_json::json!(["design", "read"]),
    ));
    let lines = report.lines().collect::<Vec<_>>();
    let state = lines
        .iter()
        .position(|line| *line == "state: running")
        .unwrap_or_else(|| panic!("{report}"));
    assert_eq!(lines[state + 1], "workflow state: waiting", "{report}");
    let waits = wait_lines(&report);
    assert_eq!(waits.len(), 1, "{report}");
    assert!(
        waits[0].contains("repair")
            && waits[0].contains("design.read")
            && waits[0].contains(REPAIR_SINCE),
        "{report}"
    );

    let mut running = run_body();
    running["workflowState"] = serde_json::json!("running");
    running["workflowProgress"] = serde_json::json!({
        "attempt": 2, "position": ["design", "read"], "wait": null,
        "reportedAt": "2026-08-10T12:03:01Z",
    });
    let report = run_show_plain(running);
    assert!(
        report.lines().any(|line| line == "workflow state: running"),
        "{report}"
    );
    assert!(wait_lines(&report).is_empty(), "{report}");

    let report = run_show_plain(run_body());
    assert!(
        !report
            .lines()
            .any(|line| line.starts_with("workflow state:")),
        "{report}"
    );
    assert!(wait_lines(&report).is_empty(), "{report}");

    let report = run_show_plain(waiting_for_repair(
        run_body(),
        serde_json::json!(["design", "re\u{1}ad"]),
    ));
    let waits = wait_lines(&report);
    assert_eq!(waits.len(), 1, "{report}");
    assert!(
        waits[0].contains("repair") && waits[0].contains(r"design.re\x01ad"),
        "{report}"
    );
}

#[test]
fn run_show_names_a_credential_wait_and_how_to_repair_it() {
    let principal = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
    let resets_at = "2026-08-10T14:00:00Z";
    let mut body = waiting_for_repair(run_body(), serde_json::json!(["build"]));
    let wait = &mut body["workflowProgress"]["wait"];
    wait["kind"] = serde_json::json!("credential");
    wait["credential"] = serde_json::json!({
        "requirements": [{"provider": "linear", "secret": null, "state": "unmet", "reason": "missing",
                          "repairers": ["member"], "resetsAt": null}],
        "member": null, "runner": {"id": "rnr_00000000000000000000000001", "name": "build-1"},
    });
    let mut exhausted = body.clone();
    let requirement = &mut exhausted["workflowProgress"]["wait"]["credential"]["requirements"][0];
    requirement["reason"] = serde_json::json!("exhausted");
    requirement["resetsAt"] = serde_json::json!(resets_at);
    body["actor"] = serde_json::json!({"kind": "member", "requesterPrincipalId": principal});

    // The organization's command is printed only in a form `useful org credential connect`
    // accepts: GitLab by its organization name, and none for a coding agent's login.
    for (provider, org_command) in [
        ("linear", Some("`useful org credential connect linear`")),
        ("gitlab.com", Some("`useful org credential connect gitlab`")),
        ("claude_code", None),
        ("codex", None),
    ] {
        let mut either = body.clone();
        let requirement = &mut either["workflowProgress"]["wait"]["credential"]["requirements"][0];
        requirement["provider"] = serde_json::json!(provider);
        requirement["repairers"] = serde_json::json!(["member", "org"]);
        let report = run_show_plain(either);
        let member_command = match provider {
            "claude_code" | "codex" => {
                format!("useful account credential connect {provider} --runner build-1")
            }
            _ => format!("useful account credential connect {provider}"),
        };
        assert!(report.contains(&member_command), "{report}");
        assert!(!report.contains("credential authorize"), "{report}");
        match org_command {
            Some(command) => assert!(report.contains(command), "{report}"),
            None => assert!(!report.contains("useful org credential"), "{report}"),
        }
    }

    let report = run_show_plain(body);
    let progress = report.split_once("progress: attempt").unwrap().1;
    let progress = progress.split_once("exits:").unwrap().0;
    for expected in [
        "linear",
        "missing",
        principal,
        "useful account credential connect linear",
        &format!("useful workflow run retry {RUN_ID}"),
    ] {
        assert!(
            progress.contains(expected),
            "missing {expected:?} in {report}"
        );
    }
    assert!(!report.contains("credential authorize"), "{report}");

    let report = run_show_plain(exhausted);
    for expected in [
        "linear",
        "exhausted",
        "the run's member",
        resets_at,
        "resumes automatically",
    ] {
        assert!(
            report.contains(expected),
            "missing {expected:?} in {report}"
        );
    }
    assert!(
        !report.contains("useful account credential connect"),
        "{report}"
    );
}

#[test]
fn run_show_names_every_credential_requirement_and_actions_for_the_unmet_one() {
    let mut body = waiting_for_repair(run_body(), serde_json::json!(["build"]));
    let wait = &mut body["workflowProgress"]["wait"];
    wait["kind"] = serde_json::json!("credential");
    wait["credential"] = serde_json::json!({
        "requirements": [
            {"provider": "github", "secret": null, "state": "met", "reason": null,
             "repairers": [], "resetsAt": null},
            {"provider": "linear", "secret": null, "state": "unmet", "reason": "missing",
             "repairers": ["member"], "resetsAt": null},
            {"provider": null, "secret": "DEPLOY_KEY", "state": "provided", "reason": "missing",
             "repairers": ["member", "org"], "resetsAt": null},
        ],
        "member": null,
        "runner": {"id": "rnr_00000000000000000000000001", "name": "build-1"},
    });

    let report = run_show_plain(body);
    for expected in [
        "github credential met",
        "linear credential missing",
        "`DEPLOY_KEY` provided",
    ] {
        assert!(
            report.contains(expected),
            "missing {expected:?} in {report}"
        );
    }
    assert!(!report.contains("`DEPLOY_KEY` missing"), "{report}");

    let actions: Vec<_> = report
        .lines()
        .filter(|line| line.contains("useful") && line.contains(" credential "))
        .map(str::trim)
        .collect();
    assert_eq!(
        actions,
        ["useful account credential connect linear"],
        "{report}"
    );
    assert_eq!(
        report
            .matches(&format!("useful workflow run retry {RUN_ID}"))
            .count(),
        1,
        "{report}"
    );
}

#[test]
fn run_show_names_a_secret_wait_and_how_to_repair_it() {
    for (reason, action) in [("missing", "connect"), ("expired", "reconnect")] {
        let mut body = waiting_for_repair(run_body(), serde_json::json!(["build"]));
        let wait = &mut body["workflowProgress"]["wait"];
        wait["kind"] = serde_json::json!("credential");
        wait["credential"] = serde_json::json!({
            "requirements": [{"provider": null, "secret": "DEPLOY_KEY", "state": "unmet", "reason": reason,
                              "repairers": ["member", "org"], "resetsAt": null}],
            "member": null, "runner": {"id": "rnr_00000000000000000000000001", "name": "build-1"},
        });

        let report = run_show_plain(body);
        assert!(
            report
                .lines()
                .any(|line| line.trim_start().starts_with("credential:")
                    && line.contains("DEPLOY_KEY")
                    && line.contains(reason)),
            "{report}"
        );
        for owner in ["account", "org"] {
            assert!(
                report.contains(&format!(
                    "useful {owner} credential {action} --secret DEPLOY_KEY"
                )),
                "{report}"
            );
        }
        assert!(!report.contains("--runner"), "{report}");
    }
}

// SC-SIGNIN-5
#[test]
fn run_show_names_the_member_and_runner_for_a_claude_code_sign_in() {
    let principal_id = "prn_01k0z6r1w8f4jy2m7q9v3x5abc";
    let runner_id = "rnr_00000000000000000000000001";
    let mut body = waiting_for_repair(run_body(), serde_json::json!(["build"]));
    let wait = &mut body["workflowProgress"]["wait"];
    wait["kind"] = serde_json::json!("credential");
    wait["credential"] = serde_json::json!({
        "requirements": [{"provider": "claude_code", "secret": null, "state": "unmet", "reason": "missing",
                          "repairers": ["member"], "resetsAt": null}],
        "member": {"principalId": principal_id, "displayName": "Bob"},
        "runner": {"id": runner_id, "name": "build-1"},
    });

    let report = run_show_plain(body.clone());
    let progress = report.split_once("progress: attempt").unwrap().1;
    assert!(
        progress.contains("Bob") && progress.contains("build-1"),
        "{report}"
    );
    assert!(
        progress.contains("useful account credential connect claude_code --runner build-1"),
        "{report}"
    );
    assert!(!progress.contains("authorize"), "{report}");

    for reason in ["expired", "refused"] {
        body["workflowProgress"]["wait"]["credential"]["requirements"][0]["reason"] =
            serde_json::json!(reason);
        let report = run_show_plain(body.clone());
        assert!(
            report.contains("useful account credential reconnect claude_code --runner build-1"),
            "{report}"
        );
    }

    let credential = &mut body["workflowProgress"]["wait"]["credential"];
    credential["requirements"][0]["reason"] = serde_json::json!("missing");
    credential["member"]["displayName"] = serde_json::Value::Null;
    credential["runner"]["name"] = serde_json::Value::Null;
    let report = run_show_plain(body.clone());
    let progress = report.split_once("progress: attempt").unwrap().1;
    assert!(progress.contains(principal_id), "{report}");
    assert!(
        progress.contains(&format!(
            "useful account credential connect claude_code --runner {runner_id}"
        )),
        "{report}"
    );

    body["workflowProgress"]["wait"]["credential"]["runner"] = serde_json::Value::Null;
    let report = run_show_plain(body);
    assert!(
        report.contains("useful account credential connect claude_code --runner RUNNER"),
        "{report}"
    );
}

// SC-SIGNIN-19
#[test]
fn run_show_names_the_member_and_runner_for_a_codex_sign_in() {
    for (reason, action) in [
        ("missing", "connect"),
        ("expired", "reconnect"),
        ("refused", "reconnect"),
    ] {
        let mut body = waiting_for_repair(run_body(), serde_json::json!(["build"]));
        let wait = &mut body["workflowProgress"]["wait"];
        wait["kind"] = serde_json::json!("credential");
        wait["credential"] = serde_json::json!({
            "requirements": [{"provider": "codex", "secret": null, "state": "unmet", "reason": reason,
                              "repairers": ["member"], "resetsAt": null}],
            "member": {"principalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc", "displayName": "Bob"},
            "runner": {"id": "rnr_00000000000000000000000001", "name": "build-1"},
        });

        let report = run_show_plain(body);
        let progress = report.split_once("progress: attempt").unwrap().1;
        assert!(progress.contains("Bob"), "{report}");
        assert!(
            progress.contains(&format!(
                "useful account credential {action} codex --runner build-1"
            )),
            "{report}"
        );
    }
}

#[test]
fn run_show_names_the_released_state_and_wait() {
    let report = run_show_plain(released_wait());
    assert!(
        report.lines().any(|line| line == "state: waiting"),
        "{report}"
    );
    assert!(
        wait_lines(&report)
            .iter()
            .any(|line| line.contains("external at merge")),
        "{report}"
    );
    assert!(
        report.lines().any(|line| line.starts_with("release:")
            && line.split_whitespace().any(|part| part == "merge")),
        "{report}"
    );

    let mut body = released_wait();
    body["workflowProgress"]["wait"]["release"] =
        serde_json::json!({"resumesFrom": "review", "handBackResumesFrom": "prepare"});
    let report = run_show_plain(body);
    let release = report
        .lines()
        .find(|line| line.starts_with("release:"))
        .unwrap_or_else(|| panic!("{report}"));
    for step in ["review", "prepare"] {
        assert!(
            release.split_whitespace().any(|part| part == step),
            "{report}"
        );
    }

    let report = run_show_plain(waiting_for_repair(
        run_body_with_state("running"),
        serde_json::json!(["merge"]),
    ));
    assert!(
        !report.lines().any(|line| line.starts_with("release:")),
        "{report}"
    );
}

fn released_wait() -> serde_json::Value {
    let mut body = waiting_for_repair(run_body_with_state("waiting"), serde_json::json!(["merge"]));
    body["workflowProgress"]["wait"]["kind"] = serde_json::json!("external");
    body["workflowProgress"]["wait"]["release"] =
        serde_json::json!({"resumesFrom": "merge", "handBackResumesFrom": null});
    body
}

// `useful workflow run show` names a wait for the host, as it names any other kind, rather than
// refusing the run read.
#[test]
fn run_show_names_a_wait_for_the_host() {
    let mut body = waiting_for_repair(run_body(), serde_json::json!(["design", "read"]));
    body["workflowProgress"]["wait"]["kind"] = serde_json::json!("host");
    let report = run_show_plain(body);
    let waits = wait_lines(&report);
    assert_eq!(waits.len(), 1, "{report}");
    assert!(
        waits[0].contains("host")
            && waits[0].contains("design.read")
            && waits[0].contains(REPAIR_SINCE),
        "{report}"
    );
}

// `useful workflow run list` prints one wait line under a listed Cloud run whose item carries
// `workflowWait`, none under one without, and passes both through under --json.
#[test]
fn list_runs_names_a_listed_runs_wait() {
    let item = |id: &str, wait: serde_json::Value| {
        serde_json::json!({
            "id": id, "displayName": "Release checks", "projectId": PROJECT_ID,
            "workflowPath": WORKFLOW_PATH, "state": if wait.is_null() { "running" } else { "waiting" },
            "createdAt": "2025-01-03T00:00:00Z", "updatedAt": "2025-01-03T01:00:00Z",
            "integrationContext": {}, "placement": null, "poolScope": "project",
            "workflowState": if wait.is_null() { "running" } else { "waiting" },
            "workflowWait": wait,
        })
    };
    let other = "run_01k0z6r1w8f4jy2m7q9v3x5abd";
    let body = serde_json::json!({
        "items": [
            item(RUN_ID, serde_json::json!({
                "kind": "external", "since": REPAIR_SINCE, "step": ["design", "read"],
            })),
            item(other, serde_json::Value::Null),
        ],
        "nextCursor": null
    });
    let reply = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&body).unwrap(),
    );
    let empty_held = super::workflow_run_list::empty_held_page_response;
    let (server, _directory, credential_path) = prepared_run(vec![
        reply.clone(),
        empty_held(),
        reply.clone(),
        empty_held(),
        reply,
        empty_held(),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let arguments = [
        "workflow",
        "run",
        "list",
        "--org",
        ORGANIZATION,
        "--allow-insecure-http",
    ];
    let text = run_with_env(&arguments, &environment);
    assert_eq!(text.status.code(), Some(0), "{text:?}");
    let report = String::from_utf8(text.stdout).unwrap();
    let lines = report.lines().collect::<Vec<_>>();
    let waits = wait_lines(&report);
    assert_eq!(waits.len(), 1, "{report}");
    assert!(
        waits[0].contains("external")
            && waits[0].contains("design.read")
            && waits[0].contains(REPAIR_SINCE),
        "{report}"
    );
    let first = lines.iter().position(|line| line.contains(RUN_ID));
    let wait = lines.iter().position(|line| *line == waits[0]);
    let second = lines.iter().position(|line| line.contains(other));
    assert!(first < wait && wait < second && first.is_some(), "{report}");

    let filtered = run_with_env(
        &[arguments.as_slice(), &["--waiting"]].concat(),
        &environment,
    );
    assert_eq!(filtered.status.code(), Some(0), "{filtered:?}");
    let filtered = String::from_utf8(filtered.stdout).unwrap();
    assert!(
        filtered
            .lines()
            .any(|line| line.contains(RUN_ID) && line.contains("  waiting  ")),
        "{filtered}"
    );
    assert!(!filtered.contains(other), "{filtered}");

    let structured = run_with_env(&[arguments.as_slice(), &["--json"]].concat(), &environment);
    assert_eq!(structured.status.code(), Some(0), "{structured:?}");
    let parsed: serde_json::Value = serde_json::from_slice(&structured.stdout).unwrap();
    assert_eq!(parsed["runs"], listed_cloud_rows(&body), "{parsed}");
    assert_eq!(server.finish().len(), 6);
}

// `useful workflow run list` reads a listed run whose `workflowWait` and closed `workflowProgress`
// wait both name the host, and prints its one wait line.
#[test]
fn list_runs_names_a_listed_wait_for_the_host() {
    let body = serde_json::json!({
        "items": [{
            "id": RUN_ID, "displayName": "Release checks", "projectId": PROJECT_ID,
            "workflowPath": WORKFLOW_PATH, "state": "running",
            "createdAt": "2025-01-03T00:00:00Z", "updatedAt": "2025-01-03T01:00:00Z",
            "integrationContext": {}, "placement": null, "poolScope": "project",
            "workflowState": "waiting",
            "workflowWait": {"kind": "host", "since": REPAIR_SINCE, "step": ["design", "read"]},
            "workflowOutcome": null,
            "workflowProgress": {
                "attempt": 1, "position": ["design", "read"],
                "wait": {
                    "kind": "host", "since": REPAIR_SINCE, "step": ["design", "read"],
                    "questionCount": null,
                },
                "reportedAt": "2025-01-03T01:00:00Z",
            },
        }],
        "nextCursor": null
    });
    let reply = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&body).unwrap(),
    );
    let (server, _directory, credential_path) = prepared_run(vec![
        reply,
        super::workflow_run_list::empty_held_page_response(),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "list",
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = String::from_utf8(output.stdout).unwrap();
    let waits = wait_lines(&report);
    assert_eq!(waits.len(), 1, "{report}");
    assert!(waits[0].contains("host"), "{report}");
    assert_eq!(server.finish().len(), 2);
}

// `useful workflow run show --wait` of a Cloud run prints each observed state on standard
// error, naming the wait of a waiting run, keeps reading until the run is final, and prints
// one `shown` document carrying the final read's workflow members as the API returned them.
#[test]
fn show_wait_names_the_wait_and_follows_to_the_final_state() {
    let waiting = waiting_for_repair(run_body(), serde_json::json!(["design", "read"]));
    let mut finished = run_body_with_state("succeeded");
    finished["workflowState"] = serde_json::json!("exited");
    finished["workflowProgress"] = serde_json::json!({
        "attempt": 2, "position": ["land"], "wait": null,
        "reportedAt": "2026-08-10T12:09:00Z",
    });
    let (server, _directory, credential_path) = prepared_run(vec![
        run_response(waiting),
        run_response(released_wait()),
        run_response(finished.clone()),
        empty_slack_messages(),
    ]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--wait",
            "--json",
            "--timeout",
            "2m",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let observations = stderr
        .lines()
        .filter(|line| line.starts_with("Run observation:"))
        .collect::<Vec<_>>();
    assert_eq!(observations.len(), 3, "{stderr}");
    assert!(
        observations[0].contains("running")
            && observations[0].contains("repair")
            && observations[0].contains("design.read")
            && observations[0].contains(REPAIR_SINCE),
        "{stderr}"
    );
    assert!(
        observations[1].starts_with("Run observation: waiting")
            && observations[1].contains("external at merge"),
        "{stderr}"
    );
    assert!(!observations[2].contains("repair"), "{stderr}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "shown");
    assert_eq!(result["run"]["state"], "succeeded");
    assert_eq!(result["run"]["workflowState"], "exited");
    assert_eq!(
        result["run"]["workflowProgress"],
        finished["workflowProgress"]
    );
    assert_eq!(server.finish().len(), 4);
}

#[test]
fn generated_client_requests_name_the_cli_version_in_the_user_agent() {
    let (output, server) =
        run_show_with_responses(path_run_responses(run_body_with_state("succeeded")));

    assert!(output.status.success());
    let request = server.finish().remove(0);
    assert_eq!(
        header_value(&request, "user-agent"),
        format!("useful/{}", crate::version())
    );
}

fn publication_response(body: serde_json::Value) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&body).unwrap(),
    )
}

pub(super) fn run_response(body: serde_json::Value) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&body).unwrap(),
    )
}

const CANCELLATION_ID: &str = "cmd_01k0z6r1w8f4jy2m7q9v3x5abc";

/// The read `useful workflow run cancel` makes of a Cloud run before it sends anything: a
/// run whose progress carries no wait, so the command goes on to the graceful cancellation
/// request.
fn unwaiting_read() -> Vec<u8> {
    run_response(run_body())
}

fn cancellation_envelope(state: &str, mode: &str, run: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "request": {
            "id": CANCELLATION_ID,
            "organizationId": ORGANIZATION_ID,
            "runId": RUN_ID,
            "attemptId": ATTEMPT_ID,
            "mode": mode,
            "acceptedAt": "2026-08-10T12:00:00Z",
            "state": state,
            "resolution": if state == "resolved" { serde_json::json!({
                "kind": "already_terminal", "resolvedAt": "2026-08-10T12:05:00Z",
                "effectiveRequestId": null, "runVersion": 7
            }) } else { serde_json::Value::Null }
        },
        "run": run
    })
}

fn cancellation_response(status: &str, key: &str, body: serde_json::Value) -> Vec<u8> {
    http_response_with_headers(
        status,
        Some("application/json"),
        &[
            ("Idempotency-Key", key),
            ("Cache-Control", "private, no-store"),
            (
                "Location",
                "/v1/organizations/org_01k0z6r1w8f4jy2m7q9v3x5abc/runs/run_01k0z6r1w8f4jy2m7q9v3x5abc/cancellation-requests/cmd_01k0z6r1w8f4jy2m7q9v3x5abc",
            ),
        ],
        &serde_json::to_vec(&body).unwrap(),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn cancellation_signal_before_acceptance_preserves_key_and_never_observes() {
    let key = "signal-recovery-key";
    let mut server = ScriptedServer::start(
        vec![
            unwaiting_read(),
            cancellation_response(
                "202 Accepted",
                key,
                cancellation_envelope("pending", "graceful", serde_json::Value::Null),
            ),
        ],
        Some(1),
    );
    let home = tempfile::tempdir().unwrap();
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment(&server.api_url, credential_path.to_str().unwrap());
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    command.env("USEFUL_HOME", home.path());
    let child = command.spawn().unwrap();
    let read = server.next_request();
    assert!(read.starts_with(&format!(
        "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} "
    )));
    let request = server.next_request();
    assert!(request.contains("/cancellation-requests HTTP/1.1"));
    assert_eq!(header_value(&request, "idempotency-key"), key);
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    server.release_paused_response();
    assert_eq!(output.status.code(), Some(130));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "acceptance_unknown");
    assert_eq!(result["error"]["idempotencyKey"], key);
    assert_eq!(result["error"]["requestedMode"], "graceful");
    assert_eq!(result["cancellationRequest"], serde_json::Value::Null);
    assert!(server.finish().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn cancellation_signal_after_acceptance_stops_observation_without_new_post() {
    let key = "accepted-signal-key";
    let pending = cancellation_envelope("pending", "force", serde_json::Value::Null);
    let mut server = ScriptedServer::respond_with_paused_last_response(vec![
        unwaiting_read(),
        cancellation_response("202 Accepted", key, pending.clone()),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&pending).unwrap(),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment(&server.api_url, credential_path.to_str().unwrap());
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--force",
            "--idempotency-key",
            key,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    let home = tempfile::tempdir().unwrap();
    command.env("USEFUL_HOME", home.path());
    let child = command.spawn().unwrap();
    let read = server.next_request();
    assert!(read.starts_with(&format!(
        "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} "
    )));
    let first = server.next_request();
    assert!(first.contains("/cancellation-requests HTTP/1.1"));
    let second = server.next_request();
    assert!(second.contains(&format!(
        "/cancellation-requests/{CANCELLATION_ID} HTTP/1.1"
    )));
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    server.release_paused_response();
    assert_eq!(output.status.code(), Some(143));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "observation_stopped");
    assert_eq!(result["cancellationRequest"]["id"], CANCELLATION_ID);
    assert_eq!(result["error"]["idempotencyKey"], key);
    assert_eq!(result["error"]["requestedMode"], "force");
    assert!(server.finish().is_empty());
}

#[test]
fn cancellation_observation_failure_retains_reconciliation_identity_without_post_retry() {
    let key = "accepted-then-forbidden-key";
    for (json, definition) in [(true, false), (false, false), (false, true)] {
        let mut run = run_body_with_state("interrupted");
        run["interruption"]["cause"] = serde_json::json!("execution_lease_expired");
        if definition {
            run["definition"] = workflow_run_cloud::definition_run()["definition"].clone();
            run["artifactDelivery"] = serde_json::json!({
                "state": "failed", "phase": "preparation", "code": "delivery_internal_failure"
            });
        } else {
            run["artifactDelivery"] = serde_json::json!({
                "state": "failed", "phase": "upload", "code": "carrier_upload_failed"
            });
        }
        let pending = cancellation_envelope("pending", "graceful", run);
        let (server, _directory, credential_path) = prepared_run(vec![
            unwaiting_read(),
            cancellation_response("202 Accepted", key, pending),
            problem_http_response(
                "403 Forbidden",
                serde_json::json!({
                    "type":"https://api.usefulmachinery.com/problems/forbidden", "title":"Forbidden", "status":403
                }),
            ),
        ]);
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut args = vec![
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--wait",
            "--allow-insecure-http",
        ];
        if json {
            args.push("--json");
        }
        let output = run_with_env(&args, &environment);
        assert_eq!(output.status.code(), Some(1));
        if json {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["outcome"], "error");
            assert_eq!(result["error"]["code"], "forbidden");
            assert_eq!(result["error"]["idempotencyKey"], key);
            assert_eq!(result["error"]["requestedMode"], "graceful");
            assert_eq!(result["error"]["requestId"], CANCELLATION_ID);
            assert_eq!(result["cancellationRequest"]["state"], "pending");
        } else {
            assert!(output.stdout.is_empty());
            let report = String::from_utf8(output.stderr).unwrap();
            for field in [
                &format!("request: {CANCELLATION_ID}"),
                "requested mode: graceful",
                "request state: pending",
                "effective mode: not applied",
                "run state: interrupted",
                "stop confirmed: yes",
            ] {
                assert!(
                    report.lines().any(|line| line == field),
                    "missing {field} in {report}"
                );
            }
            if definition {
                assert!(!report.contains("artifact delivery: failed"), "{report}");
            } else {
                assert!(report.lines().any(
                    |line| line == "artifact delivery: failed (upload: carrier_upload_failed)"
                ));
            }
            assert!(
                report
                    .lines()
                    .any(|line| line == "interruption cause: execution_lease_expired")
            );
        }
        let requests = server.finish();
        assert_eq!(requests.len(), 3);
        assert!(requests[1].contains("/cancellation-requests HTTP/1.1"));
        assert!(requests[2].contains(&format!(
            "/cancellation-requests/{CANCELLATION_ID} HTTP/1.1"
        )));
    }
}

#[test]
fn plain_force_cancellation_unknown_retains_requested_mode() {
    let key = "unknown-force-key";
    let (server, _directory, credential_path) =
        prepared_run(vec![unwaiting_read(), Vec::new(), Vec::new()]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--force",
            "--idempotency-key",
            key,
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    let report = String::from_utf8(output.stderr).unwrap();
    assert!(report.contains("requested mode: force"));
    assert!(report.contains(&format!("idempotency key: {key}")));
    assert!(report.contains("request: not observed"));
    assert!(report.contains("run state: not observed"));
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("GET "));
    for request in &requests[1..] {
        assert_eq!(header_value(request, "idempotency-key"), key);
        assert_eq!(request_body(request)["mode"], "force");
    }
}

#[test]
fn plain_cancellation_timeout_retains_accepted_snapshot() {
    let key = "plain-timeout-key";
    let mut run = run_body_with_state("running");
    run["cancellation"] = serde_json::json!({
        "mode": "graceful", "gracefulRequestId": CANCELLATION_ID, "forceRequestId": null
    });
    let pending = cancellation_envelope("pending", "graceful", run);
    let mut server = ScriptedServer::respond_with_paused_last_response(vec![
        unwaiting_read(),
        cancellation_response("202 Accepted", key, pending.clone()),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&pending).unwrap(),
        ),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--wait",
            "--timeout",
            "2s",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, credential_path.to_str().unwrap()),
    );
    server.release_paused_response();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let report = String::from_utf8(output.stderr).unwrap();
    for field in [
        &format!("request: {CANCELLATION_ID}"),
        "requested mode: graceful",
        "request state: pending",
        "effective mode: graceful",
        "run state: running",
    ] {
        assert!(
            report.lines().any(|line| line == field),
            "missing {field} in {report}"
        );
    }
    assert!(report.contains("wait_timed_out"));
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests[1].contains("/cancellation-requests HTTP/1.1"));
    assert!(requests[2].contains(&format!(
        "/cancellation-requests/{CANCELLATION_ID} HTTP/1.1"
    )));
}

#[test]
fn cancellation_wait_ends_as_creation_rejection_without_inventing_a_run() {
    let key = "rejected-create-key";
    let pending = cancellation_envelope("pending", "graceful", serde_json::Value::Null);
    let mut rejected = cancellation_envelope("resolved", "graceful", serde_json::Value::Null);
    rejected["request"]["resolution"]["kind"] = serde_json::json!("creation_rejected");
    rejected["request"]["resolution"]["runVersion"] = serde_json::Value::Null;
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        cancellation_response("202 Accepted", key, pending),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&rejected).unwrap(),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "error");
    assert_eq!(result["error"]["code"], "creation_rejected");
    assert!(result["run"].is_null());
    assert_eq!(
        result["cancellationRequest"]["resolution"]["kind"],
        "creation_rejected"
    );
    assert_eq!(server.finish().len(), 3);
}

#[test]
fn cancellation_wait_requires_resolved_receipt_and_terminal_run() {
    let key = "resolved-wait-key";
    let pending = cancellation_envelope("pending", "force", run_body());
    let mut settled =
        cancellation_envelope("resolved", "force", run_body_with_state("interrupted"));
    settled["request"]["resolution"]["kind"] = serde_json::json!("applied");
    settled["request"]["resolution"]["effectiveRequestId"] = serde_json::json!(CANCELLATION_ID);
    settled["run"]["cancellation"] = serde_json::json!({
        "mode": "force", "gracefulRequestId": null, "forceRequestId": CANCELLATION_ID
    });
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        cancellation_response("202 Accepted", key, pending),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&settled).unwrap(),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--force",
            "--idempotency-key",
            key,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(0));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "settled");
    assert_eq!(result["run"]["state"], "interrupted");
    assert_eq!(
        result["cancellationRequest"]["resolution"]["kind"],
        "applied"
    );
    assert_eq!(result["run"]["interruption"]["cause"], "executor_shutdown");
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("GET "));
    assert!(requests[1].contains("/cancellation-requests HTTP/1.1"));
    assert!(requests[2].contains(&format!(
        "/cancellation-requests/{CANCELLATION_ID} HTTP/1.1"
    )));
}

#[test]
fn cancellation_wait_does_not_observe_a_linked_publication() {
    let key = "cancel-while-publication-started";
    let mut succeeded = run_body_with_state("succeeded");
    succeeded["publication"] = automatic_handoff("started");
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        cancellation_response(
            "202 Accepted",
            key,
            cancellation_envelope("pending", "graceful", run_body()),
        ),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&cancellation_envelope("resolved", "graceful", succeeded)).unwrap(),
        ),
    ]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(0));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "settled");
    assert_eq!(result["run"]["state"], "succeeded");
    assert_eq!(result["run"]["publication"]["state"], "started");
    assert!(result["publication"].is_null());
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("GET "));
    assert!(requests[1].starts_with("POST "));
    assert!(requests[2].contains(&format!("/cancellation-requests/{CANCELLATION_ID} ")));
}

#[test]
fn explicit_force_escalation_uses_a_separate_key_and_never_reuses_graceful_strength() {
    let normal_key = "normal-request-key";
    let force_key = "force-escalation-key";
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        cancellation_response(
            "202 Accepted",
            normal_key,
            cancellation_envelope("pending", "graceful", run_body()),
        ),
        unwaiting_read(),
        cancellation_response(
            "202 Accepted",
            force_key,
            cancellation_envelope("pending", "force", run_body()),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    for (key, force) in [(normal_key, false), (force_key, true)] {
        let mut args = vec![
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--json",
            "--allow-insecure-http",
        ];
        if force {
            args.push("--force");
        }
        let output = run_with_env(&args, &environment);
        assert_eq!(output.status.code(), Some(0));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "accepted");
        assert_eq!(
            result["cancellationRequest"]["mode"],
            if force { "force" } else { "graceful" }
        );
    }
    let requests = server.finish();
    assert_eq!(requests.len(), 4);
    assert!(requests[0].starts_with("GET "));
    assert!(requests[2].starts_with("GET "));
    assert_eq!(header_value(&requests[1], "idempotency-key"), normal_key);
    assert_eq!(header_value(&requests[3], "idempotency-key"), force_key);
    assert_eq!(request_body(&requests[1])["mode"], "graceful");
    assert_eq!(request_body(&requests[3])["mode"], "force");
}

#[test]
fn cancellation_local_authentication_failure_still_writes_one_json_result() {
    let environment = deployment_environment("http://127.0.0.1:1", "/dev/null/credentials.json");
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--force",
            "--idempotency-key",
            "never-dispatched-key",
            "--api-key-file",
            "/dev/null/api-key",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "error");
    assert_eq!(result["error"]["code"], "submission_failed");
    assert_eq!(result["error"]["idempotencyKey"], "never-dispatched-key");
}

#[test]
fn cancellation_definite_rate_limit_is_not_reported_as_unknown_acceptance() {
    let key = "rate-limit-key";
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        problem_http_response(
            "429 Too Many Requests",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/too-many-requests", "title": "Slow down", "status": 429
            }),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(4));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "error");
    assert_eq!(result["error"]["code"], "unavailable");
    assert_eq!(result["error"]["idempotencyKey"], key);
    assert_eq!(server.finish().len(), 2);
}

#[test]
fn cancellation_key_conflict_does_not_send_escalation_or_claim_acceptance() {
    let key = "same-key-mode-conflict";
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        problem_http_response(
            "409 Conflict",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/idempotency-conflict",
                "title": "Conflict", "status": 409
            }),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--force",
            "--idempotency-key",
            key,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "error");
    assert_eq!(result["error"]["code"], "idempotency_conflict");
    assert_eq!(result["error"]["idempotencyKey"], key);
    assert_eq!(result["error"]["requestedMode"], "force");
    assert!(result["cancellationRequest"].is_null());
    assert_eq!(server.finish().len(), 2);
}

#[test]
fn cancellation_retry_reuses_key_and_mode_without_a_second_control() {
    let key = "cancellation-retry-key";
    let pending = cancellation_envelope("pending", "force", serde_json::Value::Null);
    let truncated = format!(
        "HTTP/1.1 202 Accepted\r\nConnection: close\r\nContent-Type: application/json\r\nIdempotency-Key: {key}\r\nContent-Length: 4096\r\n\r\n{{"
    ).into_bytes();
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        truncated,
        cancellation_response("202 Accepted", key, pending),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--force",
            "--idempotency-key",
            key,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(0));
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["outcome"], "accepted");
    assert_eq!(document["cancellationRequest"]["state"], "pending");
    assert_eq!(document["run"], serde_json::Value::Null);
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].starts_with("GET "));
    for request in &requests[1..] {
        assert_eq!(header_value(request, "idempotency-key"), key);
        assert!(request.contains("\"mode\":\"force\""));
    }
}

#[test]
fn cancellation_terminal_noop_and_explicit_force_preserve_receipt_and_run() {
    for (mode, flag) in [("graceful", None), ("force", Some("--force"))] {
        let key = "same-key-for-reconciliation";
        let body = run_body_with_state("succeeded");
        let responses = vec![
            unwaiting_read(),
            cancellation_response(
                "200 OK",
                key,
                cancellation_envelope("resolved", mode, body.clone()),
            ),
        ];
        let (server, _directory, credential_path) = prepared_run(responses);
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut args = vec![
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--json",
            "--allow-insecure-http",
        ];
        if let Some(flag) = flag {
            args.push(flag);
        }
        let output = run_with_env(&args, &environment);
        assert_eq!(output.status.code(), Some(0));
        assert!(output.stderr.is_empty());
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["operation"], "cancel");
        assert_eq!(document["runId"], RUN_ID);
        assert_eq!(document["run"], body);
        assert_eq!(document["cancellationRequest"]["state"], "resolved");
        assert_eq!(document["cancellationRequest"]["mode"], mode);
        assert_eq!(document["replayed"], serde_json::Value::Null);
        assert_eq!(document["error"], serde_json::Value::Null);
        let requests = server.finish();
        assert_eq!(requests.len(), 2);
        let request = requests.last().unwrap();
        assert_eq!(header_value(request, "idempotency-key"), key);
        assert!(request.contains(&format!("\"mode\":\"{mode}\"")));
    }
}

#[test]
fn cancellation_rejects_slug_location_even_when_receipt_is_valid() {
    let key = "slug-location-key";
    let response = cancellation_response(
        "202 Accepted",
        key,
        cancellation_envelope("pending", "graceful", serde_json::Value::Null),
    );
    let response = String::from_utf8(response)
        .unwrap()
        .replace(
            &format!("/organizations/{ORGANIZATION_ID}/"),
            &format!("/organizations/{ORGANIZATION}/"),
        )
        .into_bytes();
    let (server, _directory, credential_path) = prepared_run(vec![unwaiting_read(), response]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(4));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "acceptance_unknown");
    assert_eq!(result["error"]["idempotencyKey"], key);
    assert_eq!(server.finish().len(), 2);
}

#[test]
fn cancellation_retry_can_observe_pending_receipt_with_prior_failed_attempt() {
    let key = "retry-pending-key";
    let mut pending = cancellation_envelope("pending", "graceful", run_body_with_state("failed"));
    pending["request"]["attemptId"] = serde_json::Value::Null;
    let mut resolved =
        cancellation_envelope("resolved", "graceful", run_body_with_state("cancelled"));
    resolved["request"]["resolution"]["kind"] = serde_json::json!("applied");
    resolved["request"]["resolution"]["effectiveRequestId"] = serde_json::json!(CANCELLATION_ID);
    let (server, _directory, credential_path) = prepared_run(vec![
        unwaiting_read(),
        cancellation_response("202 Accepted", key, pending),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&resolved).unwrap(),
        ),
    ]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--idempotency-key",
            key,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "settled");
    assert_eq!(result["run"]["state"], "cancelled");
    assert_eq!(result["cancellationRequest"]["state"], "resolved");
    let requests = server.finish();
    assert_eq!(requests.len(), 3);
    assert!(requests[2].contains(&format!(
        "/cancellation-requests/{CANCELLATION_ID} HTTP/1.1"
    )));
}

/// `useful workflow run create DEFINITION --on personal --org ORGANIZATION --project PROJECT`,
/// the command that creates a Cloud run, with a source branch and a display name.
pub(super) fn create_args(json: bool) -> Vec<&'static str> {
    let mut args = vec![
        "workflow",
        "run",
        "create",
        DEFINITION_ID,
        "--on",
        "personal",
        "--org",
        ORGANIZATION,
        "--project",
        PROJECT_ID,
        "--source-branch",
        "release/next",
        "--display-name",
        "Release checks",
    ];
    if json {
        args.push("--json");
    }
    args.push("--allow-insecure-http");
    args
}

#[test]
fn create_in_an_archived_project_is_a_definite_admission_rejection() {
    let (server, _directory, credential_path) = prepared_run(vec![problem_http_response(
        "409 Conflict",
        serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/project-archived",
            "title": "server title sentinel", "status": 409,
            "reason": "project-archived"
        }),
    )]);
    let output = run_with_env(
        &create_args(true),
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "error");
    assert_eq!(result["error"]["code"], "admission_rejected");
    assert_eq!(result["error"]["httpStatus"], 409);
    assert_eq!(
        result["error"]["problemType"],
        "https://api.usefulmachinery.com/problems/project-archived"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("server title sentinel"));
    assert_eq!(server.finish().len(), 1);
}

pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let observed = digest(&SHA256, bytes);
    let mut sha256 = [0_u8; 32];
    sha256.copy_from_slice(observed.as_ref());
    sha256
}

pub(super) fn hex_digest(bytes: &[u8]) -> String {
    sha256(bytes)
        .into_iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn scalar_manifest_digest(bytes: &[u8], kind: &str) -> String {
    let canonical = format!(
        "{{\"inputs\":{{\"request\":{{\"kind\":\"{kind}\",\"sha256\":\"{}\",\"sizeBytes\":{}}}}},\"schemaVersion\":1}}",
        hex_digest(bytes),
        bytes.len()
    );
    hex_digest(canonical.as_bytes())
}

pub(super) fn scalar_input_set_body(
    bytes: &[u8],
    kind: &str,
    state: &str,
    uploaded: bool,
    replayed: bool,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "id": INPUT_SET_ID,
        "organizationId": ORGANIZATION_ID,
        "projectId": PROJECT_ID,
        "boundsProfile": 1,
        "manifest": {
            "schemaVersion": 1,
            "inputs": {
                "request": {
                    "kind": kind,
                    "sizeBytes": bytes.len(),
                    "sha256": hex_digest(bytes)
                }
            }
        },
        "manifestDigest": {
            "algorithm": "sha256",
            "value": scalar_manifest_digest(bytes, kind)
        },
        "inputCount": 1,
        "attachmentCount": 0,
        "aggregateSizeBytes": bytes.len(),
        "state": state,
        "createdAt": "2026-08-24T01:00:00Z",
        "openDeadlineAt": "2999-08-25T01:00:00Z",
        "members": [{"memberId": "inputs/request", "uploadConfirmed": uploaded}],
        "replayed": replayed
    });
    if state == "sealed" {
        body["sealedAt"] = serde_json::json!("2026-08-24T01:02:00Z");
        body["sealedDeadlineAt"] = serde_json::json!("2026-08-25T01:02:00Z");
    }
    body
}

pub(super) fn create_scalar_input_set_response(
    bytes: &[u8],
    kind: &str,
    replayed: bool,
) -> Vec<u8> {
    http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[
            ("Idempotency-Key", ECHO_IDEMPOTENCY_KEY),
            (
                "Location",
                "/v1/organizations/acme-research/run-input-sets/ris_01k0z6r1w8f4jy2m7q9v3x5abc",
            ),
        ],
        &serde_json::to_vec(&scalar_input_set_body(bytes, kind, "open", false, replayed)).unwrap(),
    )
}

pub(super) fn create_input_set_response(bytes: &[u8], replayed: bool) -> Vec<u8> {
    create_scalar_input_set_response(bytes, "text", replayed)
}

pub(super) fn scalar_upload_capability_response(
    bytes: &[u8],
    media_type: &str,
    url: &str,
) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "inputSetId": INPUT_SET_ID,
            "capabilityExpiresAt": "2998-08-24T01:05:00Z",
            "members": [{
                "memberId": "inputs/request",
                "url": url,
                "requiredHeaders": {
                    "contentLength": bytes.len().to_string(),
                    "contentType": media_type,
                    "ifNoneMatch": "*",
                    "xAmzChecksumSha256": base64::engine::general_purpose::STANDARD.encode(sha256(bytes))
                }
            }]
        }))
        .unwrap(),
    )
}

pub(super) fn upload_capability_response(bytes: &[u8], url: &str) -> Vec<u8> {
    scalar_upload_capability_response(bytes, "text/plain; charset=utf-8", url)
}

pub(super) fn seal_scalar_input_set_response(bytes: &[u8], kind: &str, replayed: bool) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        &serde_json::to_vec(&scalar_input_set_body(
            bytes, kind, "sealed", true, replayed,
        ))
        .unwrap(),
    )
}

pub(super) fn seal_input_set_response(bytes: &[u8], replayed: bool) -> Vec<u8> {
    seal_scalar_input_set_response(bytes, "text", replayed)
}

pub(super) fn request_body(request: &str) -> serde_json::Value {
    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
}

pub(super) fn assert_invalid_response(output: &Output) {
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    if result["command"] == "useful workflow run show" {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(result["outcome"], "refused");
        assert_eq!(result["diagnostics"][0]["code"], "protocol_error");
    } else if result.get("operation").is_none() {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(result["outcome"], "invalid_response");
    } else if result["operation"] == "create" {
        assert_eq!(output.status.code(), Some(4));
        assert_eq!(result["outcome"], "acceptance_unknown");
        assert_eq!(result["error"]["code"], "acceptance_unknown");
        assert!(
            result["error"]["idempotencyKey"]
                .as_str()
                .is_some_and(|key| !key.is_empty())
        );
    } else {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(result["outcome"], "error");
        assert_eq!(result["error"]["code"], "protocol_error");
    }
}

fn path_run_responses(run: serde_json::Value) -> Vec<Vec<u8>> {
    vec![run_response(run), empty_slack_messages()]
}

fn empty_slack_messages() -> Vec<u8> {
    workflow_run_cloud::slack_messages_response(&[], false)
}

fn run_show_with_response(response: Vec<u8>) -> (Output, ScriptedServer) {
    run_show_with_responses(vec![response])
}

fn run_show_with_responses(responses: Vec<Vec<u8>>) -> (Output, ScriptedServer) {
    let (server, _directory, credential_path) = prepared_run(responses);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    (output, server)
}

#[test]
fn run_create_is_no_longer_a_command() {
    let (server, _directory, credential_path) = prepared_run(Vec::new());
    let output = run_with_env(
        &[
            "run",
            "create",
            ORGANIZATION,
            "--project-id",
            PROJECT_ID,
            "--workflow-path",
            WORKFLOW_PATH,
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(server.finish().is_empty());
}

#[test]
fn cloud_run_wait_flags_require_explicit_observation_and_bare_wait_is_absent() {
    for args in [
        vec![
            "workflow",
            "run",
            "create",
            DEFINITION_ID,
            "--on",
            "personal",
            "--org",
            ORGANIZATION,
            "--project",
            PROJECT_ID,
            "--timeout",
            "1s",
        ],
        vec![
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--timeout",
            "1s",
        ],
        vec![
            "workflow",
            "run",
            "cancel",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--timeout",
            "1s",
        ],
        vec!["run", "wait", ORGANIZATION, RUN_ID],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn show_wait_separates_failed_publication_handoff_from_execution() {
    for (json, wait) in [(true, true), (false, true), (false, false)] {
        let mut body = run_body_with_state("succeeded");
        body["publication"] = serde_json::json!({
            "exportName":"review", "state":"failed", "publicationId":null,
            "failure": {"phase":"preflight", "code":"actor_authority_lost", "retryable":false,
                "diagnostic": {"stage":"acceptance", "deliveryPhase":"artifact_upload",
                    "deliveryCode":"future_delivery_code", "errorType":"future_handoff_error"}}
        });
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body.clone()));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut arguments = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
        if json {
            arguments.push("--json");
        }
        if wait {
            arguments.push("--wait");
        }
        arguments.push("--allow-insecure-http");
        let output = run_with_env(&arguments, &environment);
        assert_eq!(output.status.code(), Some(0));
        if json {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["outcome"], "shown");
            assert_eq!(result["run"]["state"], "succeeded");
            assert_eq!(result["run"]["publication"]["state"], "failed");
            assert_eq!(result["run"]["publication"], body["publication"]);
            assert!(result["publication"].is_null());
            assert!(result["error"].is_null());
        } else {
            let report = String::from_utf8(output.stdout).unwrap();
            assert!(report.starts_with("run: "), "{report}");
            for line in [
                "state: succeeded",
                "automatic publication handoff:",
                "  state: failed",
                "  failure: actor_authority_lost",
                "  phase: preflight",
            ] {
                assert!(
                    report.lines().any(|actual| actual == line),
                    "missing {line} in {report}"
                );
            }
            let facts: Vec<_> = report
                .lines()
                .filter(|line| line.trim_start().starts_with("diagnostic "))
                .collect();
            let diagnostic = body["publication"]["failure"]["diagnostic"]
                .as_object()
                .unwrap();
            assert_eq!(facts.len(), diagnostic.len());
            for value in diagnostic.values() {
                let fact = facts
                    .iter()
                    .find(|line| line.contains(value.as_str().unwrap()))
                    .unwrap_or_else(|| panic!("missing {value} in {report}"));
                assert!(report.find("actor_authority_lost").unwrap() < report.find(*fact).unwrap());
            }
            assert!(!report.contains("publication create"), "{report}");
        }
        assert_eq!(server.finish().len(), 2);
    }
}

#[test]
fn human_run_observation_reports_failed_automatic_publication() {
    let publication_id = "pub_01k0z6r1w8f4jy2m7q9v3x5abc";
    let mut run = run_body_with_state("succeeded");
    run["publication"] = serde_json::json!({
        "exportName": "review", "state": "started", "publicationId": publication_id,
        "failure": null
    });
    let publication = serde_json::json!({
        "id": publication_id, "organizationId": ORGANIZATION_ID,
        "projectId": PROJECT_ID, "runId": RUN_ID,
        "artifactSetId": "ats_01k0z6r1w8f4jy2m7q9v3x5abc",
        "exportName": "review", "state": "failed", "version": 2,
        "providerKind": "github",
        "artifact": {
            "artifactVersion": 1, "objectFormat": "sha1",
            "baseOid": "0123456789abcdef0123456789abcdef01234567",
            "headOid": "89abcdef0123456789abcdef0123456789abcdef",
            "treeOid": "fedcba9876543210fedcba9876543210fedcba98",
            "expiresAt": "2026-10-03T18:00:00Z"
        },
        "target": {
            "repositoryConnectionId": REPOSITORY_CONNECTION_ID,
            "providerRepositoryId": "123456", "fullName": "example/repository",
            "kind": "new_change_request", "baseBranch": "main", "branchVersion": 2, "destinationBranch": format!("um/{RUN_ID}/review")
        },
        "pullRequestMetadata": { "title": "Review", "body": "Run publication", "titleSource": "default", "descriptionSource": "default" },
        "branch": null, "pullRequest": null, "outcome": null,
        "failure": { "phase": "branch", "code": "provider_unavailable", "retryable": true,
            "diagnostic": {"stage":"push", "gitResult":"future_git_result", "gitCommand":"push",
                "gitExitCode":17, "httpStatus":429, "transportError":"future_transport_error",
                "providerRequestId":"request-abc123", "retryAfter":"2026-09-03T19:00:00Z",
                "budgetResource":"future_budget_resource", "errorType":"future_error_type"} },
        "actorPrincipalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "createdAt": "2026-09-03T18:00:00Z", "updatedAt": "2026-09-03T18:00:02Z",
        "startedAt": "2026-09-03T18:00:01Z", "terminalAt": "2026-09-03T18:00:02Z"
    });
    for wait in [true, false] {
        let (server, _directory, credential_path) = prepared_run(vec![
            run_response(run.clone()),
            http_response_with_headers(
                "200 OK",
                Some("application/json"),
                &[("Cache-Control", "private, no-store")],
                &serde_json::to_vec(&publication).unwrap(),
            ),
            empty_slack_messages(),
        ]);
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut args = vec![
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ];
        if wait {
            args.insert(args.len() - 1, "--wait");
        }
        let output = run_with_env(&args, &environment);
        assert_eq!(output.status.code(), Some(0));
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.starts_with("run: "), "{report}");
        for line in [
            "state: succeeded",
            "automatic publication handoff:",
            "  state: started",
            "automatic publication:",
            "  state: failed",
            "  failure: provider_unavailable",
            "  phase: branch",
            "  retryable: true",
        ] {
            assert!(
                report.lines().any(|actual| actual == line),
                "missing {line} in {report}"
            );
        }
        assert!(report.contains(publication_id));
        let facts: Vec<_> = report
            .lines()
            .filter(|line| line.trim_start().starts_with("diagnostic "))
            .collect();
        let diagnostic = publication["failure"]["diagnostic"].as_object().unwrap();
        assert_eq!(facts.len(), diagnostic.len());
        for value in diagnostic.values() {
            let text = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            let fact = facts
                .iter()
                .find(|line| line.contains(&text))
                .unwrap_or_else(|| panic!("missing {text} in {report}"));
            assert!(report.find("provider_unavailable").unwrap() < report.find(*fact).unwrap());
        }
        assert!(report.contains(&format!(
            "useful workflow run publication show {publication_id} --run {RUN_ID}"
        )));
        assert_eq!(server.finish().len(), 3);
    }
}

#[test]
fn human_run_observation_reports_successful_automatic_publication_url() {
    let publication_id = "pub_01k0z6r1w8f4jy2m7q9v3x5abc";
    let mut run = run_body_with_state("succeeded");
    run["publication"] = serde_json::json!({
        "exportName": "review", "state": "started", "publicationId": publication_id,
        "failure": null
    });
    let mut publication = serde_json::json!({
        "id": publication_id, "organizationId": ORGANIZATION_ID,
        "projectId": PROJECT_ID, "runId": RUN_ID,
        "artifactSetId": "ats_01k0z6r1w8f4jy2m7q9v3x5abc",
        "exportName": "review", "state": "succeeded", "version": 2,
        "providerKind": "github",
        "artifact": {
            "artifactVersion": 1, "objectFormat": "sha1",
            "baseOid": "0123456789abcdef0123456789abcdef01234567",
            "headOid": "89abcdef0123456789abcdef0123456789abcdef",
            "treeOid": "fedcba9876543210fedcba9876543210fedcba98",
            "expiresAt": "2026-10-03T18:00:00Z"
        },
        "target": {
            "repositoryConnectionId": REPOSITORY_CONNECTION_ID,
            "providerRepositoryId": "123456", "fullName": "example/repository",
            "kind": "new_change_request", "baseBranch": "main", "branchVersion": 2, "destinationBranch": format!("um/{RUN_ID}/review")
        },
        "pullRequestMetadata": { "title": "Review", "body": "Run publication", "titleSource": "default", "descriptionSource": "default" },
        "branch": {
            "headOid": "89abcdef0123456789abcdef0123456789abcdef",
            "disposition": "created", "url": "https://example.test/review/branch"
        },
        "pullRequest": null, "outcome": "pull_request_published",
        "failure": null,
        "actorPrincipalId": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
        "createdAt": "2026-09-03T18:00:00Z", "updatedAt": "2026-09-03T18:00:02Z",
        "startedAt": "2026-09-03T18:00:01Z", "terminalAt": "2026-09-03T18:00:02Z"
    });
    publication["pullRequest"] = serde_json::json!({
        "providerId": "123456", "number": 42,
        "url": "https://actor:secret@example.test/review/42?token=private#fragment",
        "disposition": "created", "state": "open"
    });
    for wait in [true, false] {
        let (server, _directory, credential_path) = prepared_run(vec![
            run_response(run.clone()),
            http_response_with_headers(
                "200 OK",
                Some("application/json"),
                &[("Cache-Control", "private, no-store")],
                &serde_json::to_vec(&publication).unwrap(),
            ),
            empty_slack_messages(),
        ]);
        let mut args = vec![
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ];
        if wait {
            args.insert(args.len() - 1, "--wait");
        }
        let output = run_with_env(
            &args,
            &deployment_environment(&server.api_url, &credential_path),
        );
        assert!(output.status.success());
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.starts_with("run: "), "{report}");
        assert!(report.contains("automatic publication:"));
        assert!(report.contains("  state: succeeded"));
        assert!(report.contains("pull request url: https://example.test/review/42"));
        assert!(!report.contains("secret"));
        assert!(!report.contains("token=private"));
        assert_eq!(server.finish().len(), 3);
    }
}

#[test]
fn show_wait_tracks_automatic_attempt_through_handoff_and_publication() {
    let mut pending = run_body_with_state("succeeded");
    pending["publication"] = automatic_handoff("pending");
    let mut started = pending.clone();
    started["publication"] = automatic_handoff("started");
    let mut queued = automatic_publication("no_changes");
    queued["state"] = serde_json::json!("queued");
    queued["outcome"] = serde_json::Value::Null;
    queued["terminalAt"] = serde_json::Value::Null;
    queued["startedAt"] = serde_json::Value::Null;
    for outcome in ["no_changes", "pull_request_already_merged"] {
        let (server, _directory, credential_path) = prepared_run(vec![
            run_response(pending.clone()),
            run_response(started.clone()),
            publication_response(queued.clone()),
            run_response(started.clone()),
            publication_response(automatic_publication(outcome)),
            empty_slack_messages(),
        ]);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--json",
                "--wait",
                "--timeout",
                "2m",
                "--allow-insecure-http",
            ],
            &deployment_environment(&server.api_url, &credential_path),
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "shown");
        assert_eq!(result["run"]["state"], "succeeded");
        assert_eq!(
            result["run"]["publication"]["publicationId"],
            result["publication"]["id"]
        );
        assert_eq!(result["publication"]["outcome"], outcome);
        assert!(result["replayed"].is_null());
        assert!(result["error"].is_null());
        assert!(!output.stderr.is_empty());
        let requests = server.finish();
        assert_eq!(requests.len(), 6);
        for request in &requests {
            assert!(
                request.starts_with("GET "),
                "unexpected mutation while waiting: {request}"
            );
            if request.contains("/publications/") {
                assert!(request.contains("/publications/pub_01k0z6r1w8f4jy2m7q9v3x5abc "));
            }
        }
    }
}

#[test]
fn show_wait_keeps_successful_execution_separate_from_failed_publication() {
    let mut run = run_body_with_state("succeeded");
    run["publication"] = automatic_handoff("started");
    let mut failed = automatic_publication("no_changes");
    failed["state"] = serde_json::json!("failed");
    failed["outcome"] = serde_json::Value::Null;
    failed["failure"] = serde_json::json!({
        "phase": "branch", "code": "provider_unavailable", "retryable": true
    });
    let (server, _directory, credential_path) = prepared_run(vec![
        run_response(run),
        publication_response(failed),
        empty_slack_messages(),
    ]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--wait",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(output.status.code(), Some(0));
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["outcome"], "shown");
    assert_eq!(document["run"]["state"], "succeeded");
    assert_eq!(document["run"]["publication"]["state"], "started");
    assert_eq!(document["publication"]["state"], "failed");
    assert_eq!(
        document["publication"]["failure"]["code"],
        "provider_unavailable"
    );
    assert_eq!(document["error"], serde_json::Value::Null);
    assert_eq!(server.finish().len(), 3);
}

// Run waits preserve a terminal existing-target path-policy refusal
// independently of the successful run.
#[test]
fn run_wait_decodes_existing_target_workflow_policy_failure() {
    let mut run = run_body_with_state("succeeded");
    run["publication"] = automatic_handoff("started");
    let mut failed = automatic_publication("no_changes");
    failed["state"] = serde_json::json!("failed");
    failed["outcome"] = serde_json::Value::Null;
    failed["target"]["kind"] = serde_json::json!("existing_change_request");
    failed["target"]["number"] = serde_json::json!(42);
    failed["target"]["providerChangeRequestId"] = serde_json::json!("420");
    failed["target"]["destinationBranch"] = serde_json::json!("human/feature");
    failed["target"]["sourceRef"] = serde_json::json!("human/feature");
    failed["target"]["expectedHeadOid"] =
        serde_json::json!("0123456789abcdef0123456789abcdef01234567");
    failed["failure"] = serde_json::json!({
        "phase": "branch", "code": "workflow_file_change_unsupported",
        "retryable": false, "diagnostic": {"stage": "path_policy"}
    });
    let (server, _directory, credential_path) = prepared_run(vec![
        run_response(run),
        publication_response(failed.clone()),
        empty_slack_messages(),
    ]);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ],
        &deployment_environment(&server.api_url, &credential_path),
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["run"]["state"], "succeeded");
    assert_eq!(document["publication"]["failure"], failed["failure"]);
    server.finish();
}

// The run wait uses the same tagged failure decoder as publication show.
#[test]
fn run_wait_decodes_gitlab_merge_request_failure_phase() {
    let mut run = run_body_with_state("succeeded");
    run["publication"] = automatic_handoff("started");
    let mut failed = automatic_publication("no_changes");
    failed["providerKind"] = serde_json::json!("gitlab");
    failed["target"]["fullName"] = serde_json::json!("group/subgroup/project");
    failed["target"]["gitlabIntegrationId"] = serde_json::json!("glc_01k0z6r1w8f4jy2m7q9v3x5abc");
    failed["target"]["instanceUrl"] = serde_json::json!("https://gitlab.com");
    failed["providerActor"] = serde_json::Value::Null;
    failed["providerAuthorityGeneration"] = serde_json::Value::Null;
    let metadata = failed
        .as_object_mut()
        .unwrap()
        .remove("pullRequestMetadata")
        .unwrap();
    failed["mergeRequestMetadata"] = metadata;
    failed["mergeRequestMetadata"]["title"] = serde_json::json!("Draft: Review");
    failed.as_object_mut().unwrap().remove("pullRequest");
    failed["mergeRequest"] = serde_json::Value::Null;
    failed["state"] = serde_json::json!("failed");
    failed["outcome"] = serde_json::Value::Null;
    failed["failure"] = serde_json::json!({"phase": "merge_request", "code": "provider_unavailable", "retryable": true});
    for (phase, valid) in [("merge_request", true), ("pull_request", false)] {
        failed["failure"]["phase"] = serde_json::json!(phase);
        let mut responses = vec![
            run_response(run.clone()),
            publication_response(failed.clone()),
        ];
        if valid {
            responses.push(empty_slack_messages());
        }
        let (server, _directory, credential_path) = prepared_run(responses);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--wait",
                "--json",
                "--allow-insecure-http",
            ],
            &deployment_environment(&server.api_url, &credential_path),
        );
        if valid {
            let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(0));
            assert_eq!(document["publication"]["failure"]["phase"], "merge_request");
        } else {
            assert_invalid_response(&output);
        }
        server.finish();
    }
}

#[test]
fn run_plain_publication_outcomes_do_not_invent_a_new_pull_request() {
    for (outcome, pull_request) in [("no_changes", false), ("pull_request_already_merged", true)] {
        let mut run = run_body_with_state("succeeded");
        run["publication"] = automatic_handoff("started");
        let (server, _directory, credential_path) = prepared_run(vec![
            run_response(run),
            publication_response(automatic_publication(outcome)),
            empty_slack_messages(),
        ]);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--wait",
                "--allow-insecure-http",
            ],
            &deployment_environment(&server.api_url, &credential_path),
        );
        assert_eq!(output.status.code(), Some(0));
        let report = String::from_utf8(output.stdout).unwrap();
        assert!(report.contains(&format!("  outcome: {outcome}")));
        assert_eq!(
            report.contains("  pull request: 42 (reused, merged)"),
            pull_request
        );
        assert_eq!(report.contains("  pull request url: "), pull_request);
        assert!(!report.contains("(created, open)"));
        assert_eq!(server.finish().len(), 3);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn publication_observation_signal_stops_show_wait_and_retains_handoff() {
    let mut run = run_body_with_state("succeeded");
    run["publication"] = automatic_handoff("started");
    let mut server = ScriptedServer::respond_with_paused_last_response(vec![
        run_response(run),
        publication_response(automatic_publication("no_changes")),
    ]);
    let directory = private_credential_directory();
    let path = directory.path().join("credentials.json");
    write_credential_fixture(&path, &server.api_url, TOKEN, "2999-01-01T00:00:00Z");
    let environment = deployment_environment(&server.api_url, path.to_str().unwrap());
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--wait",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    let child = command.spawn().unwrap();
    let run_read = server.wait_for_request();
    assert!(run_read.starts_with("GET "));
    let publication_read = server.wait_for_request();
    assert!(publication_read.starts_with("GET "));
    assert!(publication_read.contains("/publications/pub_01k0z6r1w8f4jy2m7q9v3x5abc "));
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    server.release_paused_response();
    assert_eq!(output.status.code(), Some(143));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "observation_stopped");
    assert_eq!(result["runId"], RUN_ID);
    assert_eq!(result["run"]["publication"]["state"], "started");
    assert!(result["publication"].is_null());
    assert_eq!(result["diagnostics"][0]["code"], "observation_stopped");
    assert_eq!(server.finish().len(), 0);
}

fn retained_inputs_response(bytes: &[u8]) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "inputSetId": INPUT_SET_ID,
            "manifest": {
                "schemaVersion": 1,
                "inputs": {
                    "request": {
                        "kind": "text",
                        "sizeBytes": bytes.len(),
                        "sha256": hex_digest(bytes)
                    }
                }
            },
            "manifestDigest": {
                "algorithm": "sha256",
                "value": scalar_manifest_digest(bytes, "text")
            },
            "sealedAt": "2026-08-24T01:02:00Z",
            "contentExpiresAt": null,
            "inputCount": 1,
            "attachmentCount": 0,
            "aggregateSizeBytes": bytes.len(),
            "availability": "available"
        }))
        .unwrap(),
    )
}

fn download_capability_response(bytes: &[u8], url: &str) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "inputSetId": INPUT_SET_ID,
            "capabilityExpiresAt": "2998-08-24T01:05:00Z",
            "members": [{
                "memberId": "inputs/request",
                "attachmentIndex": null,
                "displayName": null,
                "mediaType": "text/plain; charset=utf-8",
                "sizeBytes": bytes.len(),
                "sha256": hex_digest(bytes),
                "url": url
            }]
        }))
        .unwrap(),
    )
}

fn retained_inputs_response_for_manifest(
    manifest: &serde_json::Value,
    input_count: usize,
    attachment_count: usize,
    aggregate_size_bytes: usize,
) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "inputSetId": INPUT_SET_ID,
            "manifest": manifest,
            "manifestDigest": {
                "algorithm": "sha256",
                "value": hex_digest(&serde_json::to_vec(manifest).unwrap())
            },
            "sealedAt": "2026-08-24T01:02:00Z",
            "contentExpiresAt": null,
            "inputCount": input_count,
            "attachmentCount": attachment_count,
            "aggregateSizeBytes": aggregate_size_bytes,
            "availability": "available"
        }))
        .unwrap(),
    )
}

fn download_capability_response_for_members(members: serde_json::Value) -> Vec<u8> {
    http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "inputSetId": INPUT_SET_ID,
            "capabilityExpiresAt": "2998-08-24T01:05:00Z",
            "members": members
        }))
        .unwrap(),
    )
}

/// Runs `workflow input-set` with `arguments` against a server that answers `responses`, and
/// returns the output and the request lines the server received.
fn run_input_set(responses: Vec<Vec<u8>>, arguments: &[&str]) -> (Output, Vec<String>) {
    let (server, _credentials, credential_path) = prepared_run(responses);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let mut args = vec!["workflow", "input-set"];
    args.extend_from_slice(arguments);
    args.extend(["--json", "--allow-insecure-http"]);
    let output = run_with_env(&args, &environment);
    (output, server.finish())
}

#[test]
fn input_set_create_acts_in_the_organization_and_project_in_effect() {
    let input_bytes = b"input in effect\n";
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("request.txt");
    fs::write(&path, input_bytes).unwrap();
    let create = |organization: Option<&'static str>| {
        let mut arguments = vec!["create", "--input-text-file", "request"];
        arguments.push(path.to_str().unwrap());
        if let Some(organization) = organization {
            arguments.extend(["--org", organization]);
        }
        arguments.extend(["--project", PROJECT_ID]);
        arguments
    };

    let (output, requests) = run_input_set(
        vec![create_input_set_response(input_bytes, false)],
        &create(Some(ORGANIZATION)),
    );
    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "created");
    assert_eq!(result["inputSet"]["id"], INPUT_SET_ID);
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with(&format!(
            "POST /api/v1/organizations/{ORGANIZATION}/run-input-sets HTTP/1.1\r\n"
        )),
        "{}",
        requests[0]
    );
    assert_eq!(request_body(&requests[0])["projectId"], PROJECT_ID);

    let created_in_the_only_organization = http_response_with_headers(
        "201 Created",
        Some("application/json"),
        &[
            ("Idempotency-Key", ECHO_IDEMPOTENCY_KEY),
            (
                "Location",
                &format!("/v1/organizations/{ORGANIZATION_ID}/run-input-sets/{INPUT_SET_ID}"),
            ),
        ],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            false,
            false,
        ))
        .unwrap(),
    );
    let (output, requests) = run_input_set(
        vec![
            active_memberships(&[(ORGANIZATION_ID, ORGANIZATION)]),
            created_in_the_only_organization,
        ],
        &create(None),
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        request_lines(&requests),
        [
            LIST_CURRENT_MEMBERSHIPS.trim_end(),
            &format!("POST /api/v1/organizations/{ORGANIZATION_ID}/run-input-sets HTTP/1.1"),
        ]
    );
    assert_eq!(request_body(&requests[1])["projectId"], PROJECT_ID);
}

#[test]
fn input_set_show_reads_the_organization_the_option_names_and_nothing_before() {
    let found = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            b"shown input\n",
            "text",
            "open",
            false,
            false,
        ))
        .unwrap(),
    );
    let (output, requests) =
        run_input_set(vec![found], &["show", INPUT_SET_ID, "--org", ORGANIZATION]);

    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "found");
    assert_eq!(result["inputSet"]["id"], INPUT_SET_ID);
    assert_eq!(
        request_lines(&requests),
        [format!(
            "GET /api/v1/organizations/{ORGANIZATION}/run-input-sets/{INPUT_SET_ID} HTTP/1.1"
        )]
    );
}

#[test]
fn explicit_input_set_flow_creates_open_then_uploads_seals_and_consumes() {
    let input_bytes = b"explicit single-use input\n";
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("request.txt");
    fs::write(&path, input_bytes).unwrap();

    let (create_server, _credentials, credential_path) =
        prepared_run(vec![create_input_set_response(input_bytes, false)]);
    let environment = deployment_environment(&create_server.api_url, &credential_path);
    let create = run_with_env(
        &[
            "workflow",
            "input-set",
            "create",
            "--input-text-file",
            "request",
            path.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--project",
            PROJECT_ID,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(
        create.status.success(),
        "{}",
        String::from_utf8_lossy(&create.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&create.stdout).unwrap();
    assert_eq!(result["outcome"], "created");
    assert_eq!(result["inputSet"]["id"], INPUT_SET_ID);
    assert_eq!(result["inputSet"]["state"], "open");
    let requests = create_server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("/run-input-sets HTTP/1.1"));
    assert!(!requests[0].contains("upload-capabilities"));
    assert!(!requests[0].contains("/seal"));

    let storage = OneShotServer::respond("204 No Content", None, b"");
    let signed_url = format!("{}/object?signature=input-set-upload", storage.api_url);
    let open_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            false,
            false,
        ))
        .unwrap(),
    );
    let (upload_server, _credentials, credential_path) = prepared_run(vec![
        open_response,
        upload_capability_response(input_bytes, &signed_url),
    ]);
    let environment = deployment_environment(&upload_server.api_url, &credential_path);
    let upload = run_with_env(
        &[
            "workflow",
            "input-set",
            "upload",
            INPUT_SET_ID,
            "--member-file",
            "inputs/request",
            path.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(upload.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&upload.stdout).unwrap()["outcome"],
        "uploaded"
    );
    let requests = upload_server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].contains("/upload-capabilities HTTP/1.1"));
    storage.finish();

    let uploaded_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            true,
            false,
        ))
        .unwrap(),
    );
    let (seal_server, _credentials, credential_path) = prepared_run(vec![
        uploaded_response,
        seal_input_set_response(input_bytes, false),
    ]);
    let environment = deployment_environment(&seal_server.api_url, &credential_path);
    let seal = run_with_env(
        &[
            "workflow",
            "input-set",
            "seal",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(seal.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&seal.stdout).unwrap()["outcome"],
        "sealed"
    );
    let requests = seal_server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].contains("/seal HTTP/1.1"));

    let (consume_server, _credentials, credential_path) =
        prepared_run(vec![acceptance_response(false)]);
    let environment = deployment_environment(&consume_server.api_url, &credential_path);
    let mut arguments = create_args(true);
    let insertion = arguments.len() - 1;
    arguments.splice(insertion..insertion, ["--input-set", INPUT_SET_ID]);
    let consume = run_with_env(&arguments, &environment);

    assert!(consume.status.success());
    let result: serde_json::Value = serde_json::from_slice(&consume.stdout).unwrap();
    assert_eq!(result["outcome"], "accepted");
    assert_eq!(result["runId"], RUN_ID);
    assert!(result["run"].is_null());
    let requests = consume_server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("/runs HTTP/1.1"));
    assert_eq!(request_body(&requests[0])["inputSetId"], INPUT_SET_ID);
}

#[test]
fn input_set_mutation_commands_upload_seal_and_delete_with_fresh_requests() {
    let input_bytes = b"selected single-use input\n";
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("request.txt");
    fs::write(&path, input_bytes).unwrap();

    let storage = OneShotServer::respond("204 No Content", None, b"");
    let signed_url = format!("{}/object?signature=input-set-upload", storage.api_url);
    let open_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            false,
            false,
        ))
        .unwrap(),
    );
    let (upload_server, _credentials, credential_path) = prepared_run(vec![
        open_response,
        upload_capability_response(input_bytes, &signed_url),
    ]);
    let environment = deployment_environment(&upload_server.api_url, &credential_path);
    let upload = run_with_env(
        &[
            "workflow",
            "input-set",
            "upload",
            INPUT_SET_ID,
            "--member-file",
            "inputs/request",
            path.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert!(upload.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&upload.stdout).unwrap()["outcome"],
        "uploaded"
    );
    let requests = upload_server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].contains(&format!("/run-input-sets/{INPUT_SET_ID} HTTP/1.1")));
    assert!(requests[1].contains(&format!(
        "/run-input-sets/{INPUT_SET_ID}/upload-capabilities HTTP/1.1"
    )));
    storage.finish();
    assert_no_secret_output(&upload, &[TOKEN, "input-set-upload"]);

    let uploaded_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            true,
            false,
        ))
        .unwrap(),
    );
    let (seal_server, _credentials, credential_path) = prepared_run(vec![
        uploaded_response,
        seal_input_set_response(input_bytes, false),
    ]);
    let environment = deployment_environment(&seal_server.api_url, &credential_path);
    let seal = run_with_env(
        &[
            "workflow",
            "input-set",
            "seal",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert!(seal.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&seal.stdout).unwrap()["outcome"],
        "sealed"
    );
    let requests = seal_server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].contains(&format!("/run-input-sets/{INPUT_SET_ID}/seal HTTP/1.1")));
    let seal_key = header_value(&requests[1], "idempotency-key");
    assert_eq!(seal_key.len(), 64);

    let unconfirmed = Command::new(crate::executable())
        .args([
            "workflow",
            "input-set",
            "delete",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
        ])
        .candidate_output()
        .unwrap();
    assert_eq!(unconfirmed.status.code(), Some(2));

    let response = http_response_with_headers(
        "204 No Content",
        None,
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        b"",
    );
    let (delete_server, _credentials, credential_path) = prepared_run(vec![response]);
    let environment = deployment_environment(&delete_server.api_url, &credential_path);
    let delete = run_with_env(
        &[
            "workflow",
            "input-set",
            "delete",
            INPUT_SET_ID,
            "--yes",
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert!(delete.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&delete.stdout).unwrap()["outcome"],
        "deleted"
    );
    let request = delete_server.finish().remove(0);
    assert!(request.starts_with(&format!(
        "DELETE /api/v1/organizations/{ORGANIZATION}/run-input-sets/{INPUT_SET_ID} HTTP/1.1"
    )));
    let delete_key = header_value(&request, "idempotency-key");
    assert_eq!(delete_key.len(), 64);
    assert_ne!(seal_key, delete_key);
}

#[test]
fn sealing_an_already_sealed_input_set_reports_a_lifecycle_conflict() {
    let input_bytes = b"already sealed";
    let sealed_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "sealed",
            true,
            false,
        ))
        .unwrap(),
    );
    let (server, _credentials, credential_path) = prepared_run(vec![sealed_response]);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "input-set",
            "seal",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["outcome"], "conflict");
    assert_eq!(receipt["inputSetId"], INPUT_SET_ID);
    let requests = server.finish();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains(&format!("/run-input-sets/{INPUT_SET_ID} HTTP/1.1")));
    assert!(!requests[0].contains("/seal HTTP/1.1"));
}

#[test]
fn input_set_upload_rejects_changed_member_bytes_before_capability_issue() {
    let expected = b"original immutable member";
    let changed = b"changed immutable member";
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("request.txt");
    fs::write(&path, changed).unwrap();
    let open_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            expected, "text", "open", false, false,
        ))
        .unwrap(),
    );
    let (server, _credentials, credential_path) = prepared_run(vec![open_response]);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "input-set",
            "upload",
            INPUT_SET_ID,
            "--member-file",
            "inputs/request",
            path.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["outcome"],
        "invalid_input"
    );
    assert_eq!(server.finish().len(), 1);
    assert_no_secret_output(
        &output,
        &[
            TOKEN,
            std::str::from_utf8(expected).unwrap(),
            std::str::from_utf8(changed).unwrap(),
        ],
    );
}

#[test]
fn input_set_upload_resumes_one_exact_attachment_member() {
    let uploaded_bytes = b"already accepted sibling";
    let selected_bytes = b"missing second attachment";
    let directory = tempfile::tempdir().unwrap();
    let selected_path = directory.path().join("second.bin");
    fs::write(&selected_path, selected_bytes).unwrap();
    let manifest = serde_json::json!({
        "schemaVersion": 1,
        "inputs": {
            "evidence": {
                "kind": "attachments",
                "items": [
                    {
                        "index": 0,
                        "displayName": "first.txt",
                        "mediaType": "text/plain",
                        "sizeBytes": uploaded_bytes.len(),
                        "sha256": hex_digest(uploaded_bytes)
                    },
                    {
                        "index": 1,
                        "displayName": "second.bin",
                        "mediaType": "application/octet-stream",
                        "sizeBytes": selected_bytes.len(),
                        "sha256": hex_digest(selected_bytes)
                    }
                ]
            }
        }
    });
    let set = serde_json::json!({
        "id": INPUT_SET_ID,
        "organizationId": ORGANIZATION_ID,
        "projectId": PROJECT_ID,
        "boundsProfile": 1,
        "manifest": manifest.clone(),
        "manifestDigest": {
            "algorithm": "sha256",
            "value": hex_digest(&serde_json::to_vec(&manifest).unwrap())
        },
        "inputCount": 1,
        "attachmentCount": 2,
        "aggregateSizeBytes": uploaded_bytes.len() + selected_bytes.len(),
        "state": "open",
        "createdAt": "2026-08-24T01:00:00Z",
        "openDeadlineAt": "2999-08-25T01:00:00Z",
        "members": [
            {"memberId": "inputs/evidence/000000", "uploadConfirmed": true},
            {"memberId": "inputs/evidence/000001", "uploadConfirmed": false}
        ],
        "replayed": false
    });
    let storage = OneShotServer::respond("204 No Content", None, b"");
    let signed_url = format!("{}/second?signature=resume", storage.api_url);
    let capabilities = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "inputSetId": INPUT_SET_ID,
            "capabilityExpiresAt": "2998-08-24T01:05:00Z",
            "members": [{
                "memberId": "inputs/evidence/000001",
                "url": signed_url,
                "requiredHeaders": {
                    "contentLength": selected_bytes.len().to_string(),
                    "contentType": "application/octet-stream",
                    "ifNoneMatch": "*",
                    "xAmzChecksumSha256": base64::engine::general_purpose::STANDARD.encode(sha256(selected_bytes))
                }
            }]
        }))
        .unwrap(),
    );
    let open_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&set).unwrap(),
    );
    let (server, _credentials, credential_path) = prepared_run(vec![open_response, capabilities]);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "input-set",
            "upload",
            INPUT_SET_ID,
            "--member-file",
            "inputs/evidence/000001",
            selected_path.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["outcome"],
        "uploaded"
    );
    let requests = server.finish();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        request_body(&requests[1]),
        serde_json::json!({"members": ["inputs/evidence/000001"]})
    );
    assert_eq!(
        storage
            .finish()
            .split_once("\r\n\r\n")
            .unwrap()
            .1
            .as_bytes(),
        selected_bytes
    );
    assert_no_secret_output(
        &output,
        &[
            TOKEN,
            "resume",
            std::str::from_utf8(selected_bytes).unwrap(),
        ],
    );
}

#[test]
fn input_set_and_retained_input_show_commands_emit_structural_json() {
    let input_bytes = b"show input";
    let input_set_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            false,
            false,
        ))
        .unwrap(),
    );
    let (input_set_server, _credentials, credential_path) = prepared_run(vec![input_set_response]);
    let environment = deployment_environment(&input_set_server.api_url, &credential_path);
    let input_set_output = run_with_env(
        &[
            "workflow",
            "input-set",
            "show",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert!(input_set_output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&input_set_output.stdout).unwrap();
    assert_eq!(result["outcome"], "found");
    assert_eq!(
        result["inputSet"]["manifest"]["inputs"]["request"]["kind"],
        "text"
    );
    input_set_server.finish();

    let (retained_server, _credentials, credential_path) =
        prepared_run(vec![retained_inputs_response(input_bytes)]);
    let environment = deployment_environment(&retained_server.api_url, &credential_path);
    let retained_output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert!(retained_output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&retained_output.stdout).unwrap();
    assert_eq!(result["outcome"], "found");
    assert_eq!(result["inventory"]["inputSetId"], INPUT_SET_ID);
    assert_eq!(
        result["inventory"]["manifest"]["inputs"]["request"]["kind"],
        "text"
    );
    assert_no_secret_output(&retained_output, &[TOKEN, "show input"]);
    retained_server.finish();
}

#[test]
fn retained_input_show_reports_counts_bytes_and_content_expiry() {
    let input_bytes = b"show expiry";
    let unscheduled = retained_inputs_response(input_bytes);
    let unscheduled_body = String::from_utf8(unscheduled.clone())
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .1
        .to_owned();
    let scheduled = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        unscheduled_body
            .replacen(
                r#""contentExpiresAt":null"#,
                r#""contentExpiresAt":"2026-09-23T01:02:00Z""#,
                1,
            )
            .as_bytes(),
    );
    assert_ne!(
        scheduled, unscheduled,
        "fixture should carry contentExpiresAt"
    );
    for (response, expiry) in [
        (scheduled, "2026-09-23T01:02:00Z"),
        (unscheduled, "not scheduled"),
    ] {
        let (server, _credentials, credential_path) = prepared_run(vec![response]);
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "input",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let facts: Vec<&str> = stdout.lines().collect();
        for fact in [
            format!("input set: {INPUT_SET_ID}"),
            "inputs: 1".to_owned(),
            "attachment members: 0".to_owned(),
            format!("bytes: {}", input_bytes.len()),
            format!("content expires: {expiry}"),
        ] {
            assert!(
                facts.contains(&fact.as_str()),
                "missing {fact:?} in {stdout}"
            );
        }
        server.finish();
    }
}

#[test]
fn run_input_http_decoders_reject_duplicate_members_before_using_success_responses() {
    let input_bytes = b"duplicate response member";
    let response_body = |response: Vec<u8>| {
        String::from_utf8(response)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap()
            .1
            .to_owned()
    };
    let duplicate = |body: String, original: &str, replacement: &str| {
        let replaced = body.replacen(original, replacement, 1);
        assert_ne!(
            replaced, body,
            "fixture member should exist exactly as encoded"
        );
        replaced
    };

    let input_set_body = serde_json::to_string(&scalar_input_set_body(
        input_bytes,
        "text",
        "open",
        false,
        false,
    ))
    .unwrap();
    let input_set_body = duplicate(
        input_set_body,
        r#""state":"open""#,
        r#""state":"open","state":"sealed""#,
    );
    let (server, _credentials, credential_path) = prepared_run(vec![http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        input_set_body.as_bytes(),
    )]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "input-set",
            "show",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_invalid_response(&output);
    assert_eq!(server.finish().len(), 1);

    let retained_body = duplicate(
        response_body(retained_inputs_response(input_bytes)),
        r#""kind":"text""#,
        r#""kind":"text","\u006bind":"text""#,
    );
    let (server, _credentials, credential_path) = prepared_run(vec![http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[("Cache-Control", "private, no-store")],
        retained_body.as_bytes(),
    )]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_invalid_response(&output);
    assert_eq!(server.finish().len(), 1);

    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("request.txt");
    fs::write(&source, input_bytes).unwrap();
    let upload_body = duplicate(
        response_body(upload_capability_response(
            input_bytes,
            "https://storage.invalid/object?signature=duplicate-upload",
        )),
        r#""contentType":"text/plain; charset=utf-8""#,
        r#""contentType":"text/plain; charset=utf-8","content\u0054ype":"text/plain; charset=utf-8""#,
    );
    let open_response = http_response_with_headers(
        "200 OK",
        Some("application/json"),
        &[],
        &serde_json::to_vec(&scalar_input_set_body(
            input_bytes,
            "text",
            "open",
            false,
            false,
        ))
        .unwrap(),
    );
    let (server, _credentials, credential_path) = prepared_run(vec![
        open_response,
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            upload_body.as_bytes(),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "input-set",
            "upload",
            INPUT_SET_ID,
            "--member-file",
            "inputs/request",
            source.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_invalid_response(&output);
    assert_eq!(server.finish().len(), 2);

    let download_body = duplicate(
        response_body(download_capability_response(
            input_bytes,
            "https://storage.invalid/object?signature=duplicate-download",
        )),
        r#""displayName":null"#,
        r#""displayName":null,"display\u004eame":null"#,
    );
    let destination = directory.path().join("duplicate-download");
    let (server, _credentials, credential_path) = prepared_run(vec![
        retained_inputs_response(input_bytes),
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            download_body.as_bytes(),
        ),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            destination.to_str().unwrap(),
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_invalid_response(&output);
    assert!(!destination.exists());
    assert_eq!(server.finish().len(), 2);
    assert_no_secret_output(&output, &[TOKEN, "duplicate-upload", "duplicate-download"]);
}

#[test]
fn retained_inputs_download_uses_inventory_bound_logical_paths() {
    let input_bytes = b"private retained input bytes\n";
    let storage = OneShotServer::respond("200 OK", Some("text/plain"), input_bytes);
    let signed_url = format!("{}/object?signature=retained-input", storage.api_url);
    let (download_server, _credentials, credential_path) = prepared_run(vec![
        retained_inputs_response(input_bytes),
        download_capability_response(input_bytes, &signed_url),
    ]);
    let environment = deployment_environment(&download_server.api_url, &credential_path);
    let destination_parent = tempfile::tempdir().unwrap();
    let destination = destination_parent.path().join("inputs-download");

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            destination.to_str().unwrap(),
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(destination.join("inputs/request")).unwrap(),
        input_bytes
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "downloaded");
    assert_eq!(result["inputSetId"], INPUT_SET_ID);
    assert_eq!(result["memberCount"], 1);
    let requests = download_server.finish();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].contains(&format!("/runs/{RUN_ID}/inputs HTTP/1.1")));
    assert_eq!(
        request_body(&requests[1]),
        serde_json::json!({"members": ["inputs/request"]})
    );
    let storage_request = storage.finish();
    assert!(storage_request.starts_with("GET /api/object?signature="));
    assert!(useful_test_support::request_header(&storage_request, "authorization").is_none());
    assert_no_secret_output(
        &output,
        &[
            TOKEN,
            "retained-input",
            std::str::from_utf8(input_bytes).unwrap(),
        ],
    );
}

#[test]
fn retained_inputs_download_selects_exact_members_only() {
    let first = b"unselected private bytes";
    let second = b"selected private bytes";
    let manifest = serde_json::json!({
        "schemaVersion": 1,
        "inputs": {
            "first": {
                "kind": "text",
                "sizeBytes": first.len(),
                "sha256": hex_digest(first)
            },
            "second": {
                "kind": "text",
                "sizeBytes": second.len(),
                "sha256": hex_digest(second)
            }
        }
    });
    let storage = OneShotServer::respond("200 OK", Some("text/plain"), second);
    let signed_url = format!(
        "{}/second?signature=unique-selected-capability-sentinel",
        storage.api_url
    );
    let capabilities = download_capability_response_for_members(serde_json::json!([{
        "memberId": "inputs/second",
        "attachmentIndex": null,
        "displayName": null,
        "mediaType": "text/plain; charset=utf-8",
        "sizeBytes": second.len(),
        "sha256": hex_digest(second),
        "url": signed_url
    }]));
    let (server, _credentials, credential_path) = prepared_run(vec![
        retained_inputs_response_for_manifest(&manifest, 2, 0, first.len() + second.len()),
        capabilities,
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let destination_parent = tempfile::tempdir().unwrap();
    let destination = destination_parent.path().join("selected-inputs");

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            destination.to_str().unwrap(),
            "--member",
            "inputs/second",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(destination.join("inputs/second")).unwrap(), second);
    assert!(!destination.join("inputs/first").exists());
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["memberCount"], 1);
    assert_eq!(receipt["totalSizeBytes"], second.len());
    let requests = server.finish();
    assert_eq!(
        request_body(&requests[1]),
        serde_json::json!({"members": ["inputs/second"]})
    );
    storage.finish();
    assert_no_secret_output(
        &output,
        &[
            TOKEN,
            "unique-selected-capability-sentinel",
            std::str::from_utf8(first).unwrap(),
            std::str::from_utf8(second).unwrap(),
        ],
    );
}

#[test]
fn retained_inputs_download_accepts_a_relative_destination() {
    let input_bytes = b"relative destination bytes";
    let storage = OneShotServer::respond("200 OK", Some("text/plain"), input_bytes);
    let signed_url = format!("{}/object?signature=relative", storage.api_url);
    let (server, _credentials, credential_path) = prepared_run(vec![
        retained_inputs_response(input_bytes),
        download_capability_response(input_bytes, &signed_url),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let current_directory = tempfile::tempdir().unwrap();
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            "retained-inputs",
            "--json",
            "--allow-insecure-http",
        ])
        .current_dir(current_directory.path())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }

    let output = command.candidate_output().unwrap();

    assert!(output.status.success());
    assert_eq!(
        fs::read(
            current_directory
                .path()
                .join("retained-inputs/inputs/request")
        )
        .unwrap(),
        input_bytes
    );
    server.finish();
    storage.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn retained_inputs_json_download_rejects_an_unrepresentable_destination_before_transfer() {
    let (server, _credentials, credential_path) = prepared_run(Vec::new());
    let environment = deployment_environment(&server.api_url, &credential_path);
    let destination_parent = tempfile::tempdir().unwrap();
    let destination = destination_parent
        .path()
        .join(std::ffi::OsString::from_vec(b"download-\xff".to_vec()));
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
        ])
        .arg(&destination)
        .args(["--json", "--allow-insecure-http"])
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }

    let output = command.candidate_output().unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!destination.exists());
    assert!(server.finish().is_empty());
}

#[test]
fn retained_input_integrity_failure_leaves_no_destination() {
    let expected = b"expected retained bytes";
    let storage = OneShotServer::respond("200 OK", Some("text/plain"), b"different retained bytes");
    let signed_url = format!("{}/object?signature=integrity-mismatch", storage.api_url);
    let (server, _credentials, credential_path) = prepared_run(vec![
        retained_inputs_response(expected),
        download_capability_response(expected, &signed_url),
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let destination_parent = tempfile::tempdir().unwrap();
    let destination = destination_parent.path().join("must-not-exist");

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            destination.to_str().unwrap(),
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(!destination.exists());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "integrity_mismatch");
    assert_no_secret_output(&output, &[TOKEN, "integrity-mismatch"]);
    server.finish();
    storage.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_retained_input_download_removes_verified_private_staging() {
    let first = b"already downloaded private input\n";
    let second = b"paused private input\n";
    let manifest = serde_json::json!({
        "schemaVersion": 1,
        "inputs": {
            "first": {
                "kind": "text",
                "sizeBytes": first.len(),
                "sha256": hex_digest(first)
            },
            "second": {
                "kind": "text",
                "sizeBytes": second.len(),
                "sha256": hex_digest(second)
            }
        }
    });
    let first_storage = OneShotServer::respond("200 OK", Some("text/plain"), first);
    let mut second_storage =
        ScriptedServer::respond_with_paused_first_response(vec![http_response_with_headers(
            "200 OK",
            Some("text/plain"),
            &[],
            second,
        )]);
    let first_url = format!("{}/first?signature=first-private", first_storage.api_url);
    let second_url = format!(
        "{}/second?signature=interrupted-retained-input",
        second_storage.api_url
    );
    let capabilities = download_capability_response_for_members(serde_json::json!([
        {
            "memberId": "inputs/first",
            "attachmentIndex": null,
            "displayName": null,
            "mediaType": "text/plain; charset=utf-8",
            "sizeBytes": first.len(),
            "sha256": hex_digest(first),
            "url": first_url
        },
        {
            "memberId": "inputs/second",
            "attachmentIndex": null,
            "displayName": null,
            "mediaType": "text/plain; charset=utf-8",
            "sizeBytes": second.len(),
            "sha256": hex_digest(second),
            "url": second_url
        }
    ]));
    let (server, _credentials, credential_path) = prepared_run(vec![
        retained_inputs_response_for_manifest(&manifest, 2, 0, first.len() + second.len()),
        capabilities,
    ]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let destination_parent = tempfile::tempdir().unwrap();
    let destination = destination_parent.path().join("must-not-be-committed");
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "run",
            "input",
            "download",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--output",
            destination.to_str().unwrap(),
            "--json",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    let child = command.spawn().unwrap();
    let request = second_storage.next_request();
    assert!(request.starts_with("GET /api/second?signature="));

    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    second_storage.release_paused_response();

    assert_eq!(output.status.code(), Some(130));
    assert!(output.stderr.is_empty());
    assert!(!destination.exists());
    assert!(
        fs::read_dir(destination_parent.path())
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".scherzo-input-download-"))
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "interrupted");
    assert_eq!(result["runId"], RUN_ID);
    assert_no_secret_output(
        &output,
        &[
            TOKEN,
            "first-private",
            "interrupted-retained-input",
            std::str::from_utf8(first).unwrap(),
            std::str::from_utf8(second).unwrap(),
        ],
    );
    assert_eq!(server.finish().len(), 2);
    first_storage.finish();
    second_storage.finish();
}

#[test]
fn retained_input_deletion_requires_confirmation_and_sends_one_idempotent_request() {
    let unconfirmed = Command::new(crate::executable())
        .args([
            "workflow",
            "run",
            "input",
            "delete",
            RUN_ID,
            "--org",
            ORGANIZATION,
        ])
        .candidate_output()
        .unwrap();
    assert_eq!(unconfirmed.status.code(), Some(2));

    let response = http_response_with_headers(
        "204 No Content",
        None,
        &[("Idempotency-Key", ECHO_IDEMPOTENCY_KEY)],
        b"",
    );
    let (server, _credentials, credential_path) = prepared_run(vec![response]);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "input",
            "delete",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--yes",
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["outcome"],
        "deleted"
    );
    let request = server.finish().remove(0);
    assert!(request.starts_with(&format!(
        "DELETE /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/inputs HTTP/1.1"
    )));
    assert_eq!(header_value(&request, "idempotency-key").len(), 64);
}

#[test]
fn run_show_reports_the_complete_projection_in_plain_and_json_modes() {
    for json in [false, true] {
        let mut body = run_body();
        body["observation"] = serde_json::json!({
            "observedAt": "2026-08-03T12:00:00Z",
            "placement": {"runnerId": "runner-b", "runnerName": "second",
                "poolId": "pool-b", "poolName": "work"},
            "assignment": {"id": "assignment-b", "state": "active", "runnerId": "runner-b",
                "bootId": "boot-b", "presenceGeneration": 2,
                "runnerConnectivity": if json {
                    serde_json::json!({
                        "state": "unreachable",
                        "unreachableSince": "2026-08-03T12:00:00Z"
                    })
                } else {
                    serde_json::json!({"state": "online", "connectedAt": "2026-08-03T11:00:00Z"})
                }},
            "lastTransition": {"attemptId": "attempt-a", "eventSequence": 3,
                "transitionSequence": 2, "recordedAt": "2026-08-03T11:00:00Z",
                "kind": "step_state_changed", "stepId": "build", "targetState": "running"},
            "lastDecline": null
        });
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body.clone()));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut args = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
        if json {
            args.push("--json");
        }
        args.push("--allow-insecure-http");

        let output = run_with_env(&args, &environment);

        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        if json {
            // A run by `workflowPath` carries none of a definition-backed run's observed
            // fields, which the document reports as null.
            let mut run = body.clone();
            for field in [
                "definition",
                "subjectClaim",
                "workflowState",
                "workflowOutcome",
                "workflowProgress",
                "exits",
            ] {
                run[field] = serde_json::Value::Null;
            }
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
                serde_json::json!({
                    "schemaVersion": 1,
                    "command": "useful workflow run show",
                    "outcome": "shown",
                    "exitStatus": 0,
                    "on": "project",
                    "deployment": server.api_url,
                    "organizationRef": ORGANIZATION,
                    "runId": RUN_ID,
                    "run": run,
                    "publication": null,
                    "deliveries": null,
                    "moreDeliveries": false,
                    "controls": null,
                    "moreControls": false,
                    "slackMessages": [],
                    "moreSlackMessages": false
                })
            );
        } else {
            let stdout = String::from_utf8(output.stdout).unwrap();
            let issue_context = stdout
                .find("issueId: issue-private-context-sentinel")
                .expect("plain projection should expose the complete integration context");
            let source_context = stdout
                .find("source: linear")
                .expect("plain projection should expose the complete integration context");
            assert!(
                issue_context < source_context,
                "integration context should be sorted"
            );
            for field in [
                format!("run: {RUN_ID}"),
                "state: running".to_owned(),
                "version: 7".to_owned(),
                format!("attempt: {ATTEMPT_ID} (number 2)"),
                "source branch: release/next".to_owned(),
                "  workflow: workflows/build.yaml".to_owned(),
                "  provider: github".to_owned(),
                format!("  input set: {INPUT_SET_ID}"),
                "  availability: available".to_owned(),
                "created: 2026-08-10T12:00:00Z".to_owned(),
                "updated: 2026-08-10T12:05:00Z".to_owned(),
                "  runner: second (runner-b)".to_owned(),
                "  assignment: assignment-b (active)".to_owned(),
                "  matching runner: online".to_owned(),
                "  recorded: 2026-08-03T11:00:00Z (attempt attempt-a)".to_owned(),
            ] {
                assert!(
                    stdout.lines().any(|line| line == field),
                    "missing {field:?} in {stdout:?}"
                );
            }
        }
        let request = server.finish().remove(0);
        assert!(request.starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} HTTP/1.1\r\n"
        )));
    }
}

#[test]
fn run_show_reports_when_its_unreachable_runner_lost_contact() {
    let mut body = run_body();
    body["observation"] = observation_held_with_two_runs();
    let unreachable_since = "2026-08-03T12:00:00Z";
    body["observation"]["assignment"]["runnerConnectivity"] = serde_json::json!({
        "state": "unreachable",
        "unreachableSince": unreachable_since
    });
    let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.lines().any(|line| {
            line.trim_start().starts_with("matching runner:")
                && line.contains("unreachable")
                && line.contains(unreachable_since)
        }),
        "{stdout}"
    );
    server.finish();
}

#[test]
fn run_show_of_a_run_with_no_source_prints_source_none_and_its_definition() {
    let mut body = run_body();
    let source_fields = [
        "sourceBranch",
        "workflowDefinitionSource",
        "primaryWorkspaceSource",
    ];
    for field in source_fields {
        body[field] = serde_json::Value::Null;
    }
    body["sourceDisplaySnapshot"]["repository"] = serde_json::Value::Null;
    body["definition"] = workflow_run_cloud::definition_run()["definition"].take();

    for json in [false, true] {
        let (server, _directory, credential_path) = prepared_run(vec![
            run_response(body.clone()),
            workflow_run_cloud::controls_response(&[], false),
            empty_slack_messages(),
        ]);
        let env = deployment_environment(&server.api_url, &credential_path);
        let mut args = vec![
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ];
        if json {
            args.push("--json");
        }
        let output = run_with_env(&args, &env);
        assert!(output.status.success(), "{output:?}");
        if json {
            let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            for field in source_fields {
                assert_eq!(document["run"].get(field), Some(&serde_json::Value::Null));
            }
        } else {
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.lines().any(|line| line == "source: none"));
            assert!(stdout.lines().any(|line| line == "workflow: workflow.yaml"));
            assert!(!stdout.contains("source branch:"));
            assert!(!stdout.contains("workflow source:"));
            assert!(!stdout.contains("primary workspace source:"));
        }
        server.finish();
    }
}

const HELD_WORKING_RUN: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abd";
const HELD_WAITING_RUN: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abe";

/// A running run's observation whose runner also holds one working and one waiting run.
fn observation_held_with_two_runs() -> serde_json::Value {
    serde_json::json!({
        "observedAt": "2026-08-03T12:00:00Z",
        "placement": {"runnerId": "runner-b", "runnerName": "second",
            "poolId": "pool-b", "poolName": "work"},
        "assignment": {"id": "assignment-b", "state": "active", "runnerId": "runner-b",
            "bootId": "boot-b", "presenceGeneration": 2,
            "runnerConnectivity": {"state": "online", "connectedAt": "2026-08-03T11:00:00Z"}},
        "lastTransition": null,
        "lastDecline": null,
        "heldWith": [
            {"runId": HELD_WORKING_RUN, "state": "working"},
            {"runId": HELD_WAITING_RUN, "state": "waiting"}
        ]
    })
}

pub(super) const RUNNER_UNREACHABLE_SINCE: &str = "2026-08-03T12:00:00Z";

fn run_with_unreachable_runner() -> serde_json::Value {
    let mut run = run_body();
    run["observation"] = observation_held_with_two_runs();
    run["observation"]["assignment"]["runnerConnectivity"] = serde_json::json!({
        "state": "unreachable",
        "unreachableSince": RUNNER_UNREACHABLE_SINCE
    });
    run
}

/// The plain report's list of the other runs the run's runner holds, in Cloud's order, or
/// `None` when it printed none.
fn reported_held_runs(text: &str) -> Option<Vec<&str>> {
    let mut lines = text
        .lines()
        .skip_while(|line| *line != "runner also holds:");
    lines.next()?;
    Some(
        lines
            .take_while(|line| line.starts_with("  "))
            .map(str::trim_start)
            .collect(),
    )
}

/// Asserts the plain report lists each run of `observation_held_with_two_runs` with its state.
fn assert_reports_held_runs(text: &str) {
    assert_eq!(
        reported_held_runs(text),
        Some(vec![
            format!("{HELD_WORKING_RUN}: working").as_str(),
            format!("{HELD_WAITING_RUN}: waiting").as_str(),
        ]),
        "{text}"
    );
}

// `useful run show` lists the other runs the run's runner holds, each with whether it
// is working or waiting, and carries `heldWith` under --json as received.
#[test]
fn run_show_lists_the_other_runs_its_runner_holds() {
    for json in [false, true] {
        let mut body = run_body();
        body["observation"] = observation_held_with_two_runs();
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body.clone()));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut args = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
        if json {
            args.push("--json");
        }
        args.push("--allow-insecure-http");

        let output = run_with_env(&args, &environment);

        assert!(output.status.success(), "{output:?}");
        if json {
            let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                document["run"]["observation"]["heldWith"],
                body["observation"]["heldWith"]
            );
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert_reports_held_runs(&text);
        }
        server.finish();
    }
}

const LIFECYCLE_TRIGGER_ID: &str = "trg_01k0z6r1w8f4jy2m7q9v3x5abc";
const LIFECYCLE_CONNECTION_ID: &str = "lcn_01k0z6r1w8f4jy2m7q9v3x5abc";
const LIFECYCLE_WORKSPACE_ID: &str = "a3b2c1d0-1111-4222-8333-944455556666";
const LIFECYCLE_ISSUE_ID: &str = "b4c3d2e1-2222-4333-8444-955566667777";

fn linear_lifecycle_body(state: &str, code: Option<&str>) -> serde_json::Value {
    let mut view = serde_json::json!({
        "triggerId": LIFECYCLE_TRIGGER_ID,
        "configurationVersion": 1,
        "integrationId": LIFECYCLE_CONNECTION_ID,
        "workspaceId": LIFECYCLE_WORKSPACE_ID,
        "issueId": LIFECYCLE_ISSUE_ID,
        "ownershipState": state,
    });
    if let Some(code) = code {
        view["reasonCode"] = serde_json::json!(code);
    }
    view
}

fn linear_lifecycle_command(responses: Vec<Vec<u8>>, args: &[&str]) -> (Output, ScriptedServer) {
    let (server, _directory, credential_path) = prepared_run(responses);
    let environment = deployment_environment(&server.api_url, &credential_path);
    let mut command = vec!["workflow", "run", "linear"];
    command.extend_from_slice(args);
    command.push("--allow-insecure-http");
    (run_with_env(&command, &environment), server)
}

/// `useful workflow run show RUN --org ORGANIZATION` of a run whose read carries `view` as its
/// Linear lifecycle binding, or none.
fn linear_lifecycle_show(view: Option<serde_json::Value>, json: bool) -> (Output, ScriptedServer) {
    let mut body = run_body();
    if let Some(view) = view {
        body["linearLifecycle"] = view;
    }
    let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
    let environment = deployment_environment(&server.api_url, &credential_path);
    let mut args = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
    if json {
        args.push("--json");
    }
    args.push("--allow-insecure-http");
    (run_with_env(&args, &environment), server)
}

fn lifecycle_identity_lines(indent: &str) -> Vec<String> {
    vec![
        format!("{indent}trigger: {LIFECYCLE_TRIGGER_ID}"),
        format!("{indent}configuration version: 1"),
        format!("{indent}integration: {LIFECYCLE_CONNECTION_ID}"),
        format!("{indent}workspace: {LIFECYCLE_WORKSPACE_ID}"),
        format!("{indent}issue: {LIFECYCLE_ISSUE_ID}"),
    ]
}

#[test]
fn linear_lifecycle_show_writes_the_view_unchanged_and_one_line_per_member() {
    for (state, reason) in [
        ("skipped", "team_unmapped"),
        ("stopped", "integration_disconnected"),
        ("stopped", "integration_deleted"),
        ("stopped", "integration_revoked"),
        ("stopped", "integration_needs_attention"),
    ] {
        let view = linear_lifecycle_body(state, Some(reason));
        let (output, server) = linear_lifecycle_show(Some(view.clone()), true);
        assert!(output.status.success(), "{reason}: {output:?}");
        assert!(output.stderr.is_empty());
        let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(shown["command"], "useful workflow run show");
        assert_eq!(shown["outcome"], "shown");
        assert_eq!(shown["run"]["linearLifecycle"], view);
        let request = server.finish().remove(0);
        assert!(request.starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} HTTP/1.1\r\n"
        )));
    }

    let (output, server) =
        linear_lifecycle_show(Some(linear_lifecycle_body("awaiting_event", None)), false);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut expected = vec!["linear lifecycle:".to_owned()];
    expected.extend(lifecycle_identity_lines("  "));
    expected.push("  ownership state: awaiting_event".to_owned());
    for field in expected {
        assert!(
            stdout.lines().any(|line| line == field),
            "missing {field:?} in {stdout:?}"
        );
    }
    assert!(!stdout.contains("reason code"), "{stdout:?}");
    server.finish();
}

#[test]
fn linear_lifecycle_show_writes_the_latest_update_under_the_view() {
    let mut view = linear_lifecycle_body("awaiting_event", None);
    view["latestUpdate"] = serde_json::json!({
        "id": "llu_01k0z6r1w8f4jy2m7q9v3x5abd",
        "attemptId": "atm_01k0z6r1w8f4jy2m7q9v3x5abc",
        "attemptNumber": 2,
        "eventId": "evt-7",
        "eventType": "step.failed",
        "eventSequence": 7,
        "eventOccurredAt": "2026-10-26T12:07:00Z",
        "node": {"scope": ["deploy"], "role": "step", "id": "build"},
        "createdAt": "2026-10-26T12:07:01Z",
        "updatedAt": "2026-10-26T12:08:00Z",
        "state": "retry_waiting",
        "reasonCode": "outcome_unresolved",
        "cycleNumber": 1,
        "cycleDeadline": "2026-10-27T12:07:00Z",
        "requestCount": 1,
        "retryable": true,
        "desiredStateId": "state-blocked",
        "observedStateId": "state-progress",
        "nextAttemptAt": "2026-10-26T12:09:00Z",
        "blockingUpdate": {
            "runId": "run_01k0z6r1w8f4jy2m7q9v3x5abe",
            "updateId": "llu_01k0z6r1w8f4jy2m7q9v3x5abf"
        }
    });
    let (output, server) = linear_lifecycle_show(Some(view.clone()), true);
    assert!(output.status.success(), "{output:?}");
    let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(shown["run"]["linearLifecycle"], view);
    server.finish();

    let (output, server) = linear_lifecycle_show(Some(view), false);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    let block = lines
        .iter()
        .position(|line| *line == "  latest update:")
        .unwrap_or_else(|| panic!("no latest update block in {stdout:?}"));
    for field in [
        "    id: llu_01k0z6r1w8f4jy2m7q9v3x5abd",
        "    attempt: atm_01k0z6r1w8f4jy2m7q9v3x5abc",
        "    attempt number: 2",
        "    event: evt-7",
        "    event type: step.failed",
        "    event sequence: 7",
        "    event occurred: 2026-10-26T12:07:00Z",
        "    node: step deploy/build",
        "    created: 2026-10-26T12:07:01Z",
        "    updated: 2026-10-26T12:08:00Z",
        "    state: retry_waiting",
        "    reason code: outcome_unresolved",
        "    cycle number: 1",
        "    cycle deadline: 2026-10-27T12:07:00Z",
        "    request count: 1",
        "    retryable: true",
        "    desired state: state-blocked",
        "    observed state: state-progress",
        "    next attempt: 2026-10-26T12:09:00Z",
        "    blocking update: llu_01k0z6r1w8f4jy2m7q9v3x5abf (run run_01k0z6r1w8f4jy2m7q9v3x5abe)",
    ] {
        assert!(
            lines[block + 1..].contains(&field),
            "missing {field:?} under the latest update in {stdout:?}"
        );
    }
    assert!(!stdout.contains("confirmed state"), "{stdout:?}");
    server.finish();

    for reason in [
        "integration_disconnected",
        "integration_deleted",
        "integration_revoked",
        "integration_needs_attention",
    ] {
        let mut view = linear_lifecycle_body("awaiting_event", None);
        view["latestUpdate"] = lifecycle_update(LIFECYCLE_UPDATE_ID, "stopped", Some(reason));
        let (output, server) = linear_lifecycle_show(Some(view), true);
        assert!(output.status.success(), "{reason}: {output:?}");
        let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            shown["run"]["linearLifecycle"]["latestUpdate"]["reasonCode"],
            reason
        );
        server.finish();
    }
}

#[test]
fn linear_lifecycle_show_reports_absence_and_refuses_a_wrong_pair() {
    let (output, server) = linear_lifecycle_show(None, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "shown");
    assert!(result["run"]["linearLifecycle"].is_null(), "{result}");
    server.finish();

    let (output, server) = linear_lifecycle_show(None, false);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("linear lifecycle:")
    );
    server.finish();

    let mut invalid = run_body();
    invalid["linearLifecycle"] = linear_lifecycle_body("awaiting_event", Some("team_unmapped"));
    let (output, server) = run_show_with_response(run_response(invalid));
    assert_invalid_response(&output);
    server.finish();
}

const LIFECYCLE_UPDATE_ID: &str = "llu_01k0z6r1w8f4jy2m7q9v3x5abd";
const LIFECYCLE_OLDER_UPDATE_ID: &str = "llu_01k0z6r1w8f4jy2m7q9v3x5abe";

fn lifecycle_update(id: &str, state: &str, code: Option<&str>) -> serde_json::Value {
    let mut update = serde_json::json!({
        "id": id,
        "attemptId": ATTEMPT_ID,
        "attemptNumber": 1,
        "eventId": "evt-9",
        "eventType": "run.succeeded",
        "eventSequence": 9,
        "eventOccurredAt": "2026-10-26T12:09:00Z",
        "createdAt": "2026-10-26T12:09:01Z",
        "updatedAt": "2026-10-27T12:09:00Z",
        "state": state,
        "cycleNumber": 1,
        "cycleDeadline": "2026-10-27T12:09:00Z",
        "requestCount": 3,
        "retryable": false,
        "desiredStateId": "state-done"
    });
    if let Some(code) = code {
        update["reasonCode"] = serde_json::json!(code);
    }
    update
}

fn lifecycle_list_page() -> serde_json::Value {
    let mut exhausted = lifecycle_update(LIFECYCLE_UPDATE_ID, "failed", Some("retry_exhausted"));
    exhausted["retryable"] = serde_json::json!(true);
    exhausted["diagnostic"] =
        serde_json::json!({"cause": "provider_unavailable", "providerStatus": 503});
    serde_json::json!({
        "items": [exhausted, lifecycle_update(LIFECYCLE_OLDER_UPDATE_ID, "applied", None)],
        "nextCursor": "page-3"
    })
}

fn lifecycle_problem(status: &str, problem: &str) -> Vec<u8> {
    let number: u16 = status.split(' ').next().unwrap().parse().unwrap();
    problem_http_response(
        status,
        serde_json::json!({
            "type": format!("https://api.usefulmachinery.com/problems/{problem}"),
            "title": "Problem",
            "status": number
        }),
    )
}

#[test]
fn linear_lifecycle_list_writes_the_page_unchanged_and_each_update_as_show_does() {
    let page = lifecycle_list_page();
    let (output, server) = linear_lifecycle_command(
        vec![run_response(page.clone())],
        &[
            "list",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--limit",
            "2",
            "--cursor",
            "page-2",
            "--json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        serde_json::json!({
            "schemaVersion": 1,
            "operation": "list",
            "deployment": server.api_url,
            "organizationRef": ORGANIZATION,
            "runId": RUN_ID,
            "outcome": "found",
            "updates": page,
            "error": null
        })
    );
    let request = server.finish().pop().unwrap();
    assert!(
        request.starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/linear-lifecycle/updates?limit=2&cursor=page-2 HTTP/1.1\r\n"
        )),
        "{request:?}"
    );

    let (output, server) = linear_lifecycle_command(
        vec![run_response(page)],
        &["list", RUN_ID, "--org", ORGANIZATION],
    );
    assert!(output.status.success(), "{output:?}");
    let request = server.finish().pop().unwrap();
    assert!(request.starts_with(&format!(
        "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/linear-lifecycle/updates HTTP/1.1\r\n"
    )));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let blocks: Vec<Vec<&str>> = stdout
        .split("\n\n")
        .map(|block| block.lines().collect())
        .collect();
    assert_eq!(blocks.len(), 3, "{stdout:?}");
    for field in [
        format!("id: {LIFECYCLE_UPDATE_ID}"),
        "state: failed".to_owned(),
        "reason code: retry_exhausted".to_owned(),
        "retryable: true".to_owned(),
        "diagnostic: cause provider_unavailable, provider status 503".to_owned(),
    ] {
        assert!(
            blocks[0].contains(&field.as_str()),
            "{field:?} in {stdout:?}"
        );
    }
    for field in [
        format!("id: {LIFECYCLE_OLDER_UPDATE_ID}"),
        "state: applied".to_owned(),
        "request count: 3".to_owned(),
    ] {
        assert!(
            blocks[1].contains(&field.as_str()),
            "{field:?} in {stdout:?}"
        );
    }
    assert_eq!(blocks[2], ["next cursor: page-3"]);

    let mut last = lifecycle_list_page();
    last.as_object_mut().unwrap().remove("nextCursor");
    last["items"].as_array_mut().unwrap().truncate(1);
    let (output, server) = linear_lifecycle_command(
        vec![run_response(last)],
        &["list", RUN_ID, "--org", ORGANIZATION],
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("next cursor"), "{stdout:?}");
    assert!(!stdout.contains("\n\n"), "{stdout:?}");
    server.finish();
}

#[test]
fn linear_lifecycle_list_reports_absence_and_refuses_invalid_updates() {
    let (output, server) = linear_lifecycle_command(
        vec![lifecycle_problem("404 Not Found", "not-found")],
        &["list", RUN_ID, "--org", ORGANIZATION, "--json"],
    );
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["operation"], "list");
    assert_eq!(result["outcome"], "not_found");
    assert_eq!(result["error"]["code"], "not_found");
    assert!(result["updates"].is_null());
    server.finish();

    let wrong_pair = |page: &mut serde_json::Value| {
        page["items"][1]["reasonCode"] = serde_json::json!("retry_exhausted");
    };
    let empty_diagnostic = |page: &mut serde_json::Value| {
        page["items"][0]["diagnostic"] = serde_json::json!({});
    };
    for change in [
        &wrong_pair as &dyn Fn(&mut serde_json::Value),
        &empty_diagnostic,
    ] {
        let mut page = lifecycle_list_page();
        change(&mut page);
        let (output, server) = linear_lifecycle_command(
            vec![run_response(page)],
            &["list", RUN_ID, "--org", ORGANIZATION, "--json"],
        );
        assert_invalid_response(&output);
        server.finish();
    }

    for limit in ["0", "101"] {
        let output = run(&[
            "workflow",
            "run",
            "linear",
            "list",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--limit",
            limit,
        ]);
        assert_eq!(output.status.code(), Some(2), "--limit {limit}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn run_show_carries_the_linear_lifecycle_binding_only_when_present() {
    let mut body = run_body();
    body["linearLifecycle"] = linear_lifecycle_body("awaiting_event", None);
    let (output, server) = run_show_with_responses(path_run_responses(body.clone()));
    assert!(output.status.success());
    let shown: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(shown["outcome"], "shown");
    for (member, value) in body.as_object().unwrap() {
        assert_eq!(&shown["run"][member], value, "{member}");
    }
    server.finish();

    for with_binding in [true, false] {
        let mut body = run_body();
        if with_binding {
            body["linearLifecycle"] = linear_lifecycle_body("awaiting_event", None);
        }
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            stdout.lines().any(|line| line == "linear lifecycle:"),
            with_binding,
            "{stdout:?}"
        );
        if with_binding {
            let mut expected = lifecycle_identity_lines("  ");
            expected.push("  ownership state: awaiting_event".to_owned());
            for field in expected {
                assert!(
                    stdout.lines().any(|line| line == field),
                    "missing {field:?} in {stdout:?}"
                );
            }
        }
        server.finish();
    }
}

#[test]
fn run_show_displays_terminal_failure_and_rejection() {
    for (state, field, evidence, expected) in [
        (
            "failed",
            "failure",
            serde_json::json!({
                "node": {"id": "build", "role": "step"}, "state": "failed",
                "detail": {"code": "command_exit", "exitCode": 23, "input": {"name": "source"}, "output": {"name": "result"}}
            }),
            "command_exit",
        ),
        (
            "rejected",
            "rejection",
            serde_json::json!({"reason": "source_commit_unavailable"}),
            "source_commit_unavailable",
        ),
    ] {
        let mut body = run_body_with_state(state);
        body[field] = evidence;
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(expected), "{text}");
        assert_eq!(server.finish().len(), 2);
    }
}

#[test]
fn run_show_json_keeps_harness_failure_and_input_size_diagnostic() {
    let mut body = run_body_with_state("failed");
    body["failure"] = serde_json::json!({
        "node": {"id": "agent", "role": "step"}, "state": "failed",
        "detail": {"phase": "start", "code": "harness_input_too_large"},
        "diagnostic": {"harnessFailure": "diagnostic_failure_member",
            "harnessInput": "diagnostic_input_member", "limitBytes": 1048576,
            "observedBytes": 1048577}
    });
    for json in [true, false] {
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body.clone()));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut arguments = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
        if json {
            arguments.push("--json");
        }
        arguments.push("--allow-insecure-http");
        let output = run_with_env(&arguments, &environment);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if json {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["run"]["failure"], body["failure"]);
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains("harness_input_too_large"), "{text}");
            for member in ["diagnostic_", "1048576", "1048577"] {
                assert!(
                    !text.contains(member),
                    "runner diagnostic rendered in {text}"
                );
            }
        }
        assert_eq!(server.finish().len(), 2);
    }
}

/// A run a runner rejected because its `useful` refused the run's workflow tree, its
/// diagnostic holding the refusal's validation facts.
fn workflow_validation_rejection() -> serde_json::Value {
    serde_json::json!({
        "reason": "workflow_source_invalid",
        "diagnostic": {"stage": "workflow_tree_publication",
            "declineCause": "workflow_tree_publication_refused",
            "validationCode": "child_workflow_nested", "validationLocation": "step_workflow",
            "validationPath": "workflow.yaml", "validationStep": "\u{1b}[2Jparts"}
    })
}

/// The validation facts of `workflow_validation_rejection` as a human report labels them.
const WORKFLOW_VALIDATION_FACTS: [(&str, &str); 4] = [
    ("validation code", "child_workflow_nested"),
    ("validation location", "step_workflow"),
    ("validation path", "workflow.yaml"),
    ("validation step", r"\x1b[2Jparts"),
];

#[test]
fn run_show_json_keeps_workflow_validation_diagnostic() {
    let mut body = run_body_with_state("rejected");
    let rejection = workflow_validation_rejection();
    body["rejection"] = rejection.clone();
    body["rejection"]["recoveryReason"] = serde_json::json!("workspace_not_found");
    for json in [true, false] {
        let (server, _directory, credential_path) = prepared_run(path_run_responses(body.clone()));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let mut arguments = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
        if json {
            arguments.push("--json");
        }
        arguments.push("--allow-insecure-http");
        let output = run_with_env(&arguments, &environment);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if json {
            let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["run"]["rejection"], rejection);
        } else {
            let text = String::from_utf8(output.stdout).unwrap();
            for (label, value) in WORKFLOW_VALIDATION_FACTS {
                assert!(
                    text.lines()
                        .any(|line| line.trim_start() == format!("{label}: {value}")),
                    "missing {label} in {text}"
                );
            }
            assert!(
                !text.contains("workflow_tree_publication"),
                "runner diagnostic rendered in {text}"
            );
            assert!(!text.contains("workspace_not_found"), "{text}");
            assert!(!text.contains('\u{1b}'), "{text:?}");
        }
        assert_eq!(server.finish().len(), 2);
    }
}

/// A run a `cloud` runner rejected because it lacks a grant, its diagnostic naming the
/// missing providers when `providers` is given.
fn grant_required_rejection(providers: Option<&[&str]>) -> serde_json::Value {
    let mut diagnostic =
        serde_json::json!({"stage": "credential_check", "declineCause": "grant_missing"});
    if let Some(providers) = providers {
        diagnostic["providers"] = serde_json::json!(providers);
    }
    serde_json::json!({"reason": "grant_required", "diagnostic": diagnostic})
}

/// The output of `useful run show` for a rejected run whose rejection is `rejection`, with
/// `--json` when `json` is set.
fn shown_rejection(rejection: &serde_json::Value, json: bool) -> Output {
    let mut body = run_body_with_state("rejected");
    body["rejection"] = rejection.clone();
    let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
    let environment = deployment_environment(&server.api_url, &credential_path);
    let mut arguments = vec!["workflow", "run", "show", RUN_ID, "--org", ORGANIZATION];
    if json {
        arguments.push("--json");
    }
    arguments.push("--allow-insecure-http");
    let output = run_with_env(&arguments, &environment);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(server.finish().len(), 2);
    output
}

/// The trimmed lines of a human report after its `reason: grant_required` line.
fn lines_under_grant_required(text: &str) -> Vec<&str> {
    let mut lines = text.lines().map(str::trim);
    assert!(
        lines.any(|line| line == "reason: grant_required"),
        "missing reason in {text}"
    );
    lines.collect()
}

#[test]
fn run_show_prints_grant_required_providers_with_their_commands() {
    let rejection = grant_required_rejection(Some(&["gitlab.com", "claude_code"]));
    let output = shown_rejection(&rejection, true);
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["run"]["rejection"], rejection);

    let text = String::from_utf8(shown_rejection(&rejection, false).stdout).unwrap();
    let under = lines_under_grant_required(&text);
    let commands: Vec<&str> = under
        .iter()
        .copied()
        .filter(|line| line.starts_with("useful "))
        .collect();
    assert_eq!(
        commands,
        [
            "useful account credential connect gitlab.com",
            "useful account credential connect claude_code --runner RUNNER",
        ],
        "{text}"
    );
    for (id, command) in ["gitlab.com", "claude_code"].into_iter().zip(commands) {
        let connect = under.iter().position(|line| *line == command).unwrap();
        assert!(
            connect > 0 && under[connect - 1].ends_with(id),
            "{id} not named before its commands in {text}"
        );
    }

    let text =
        String::from_utf8(shown_rejection(&grant_required_rejection(None), false).stdout).unwrap();
    lines_under_grant_required(&text);
    assert!(!text.contains("useful integration"), "{text}");

    let hostile = grant_required_rejection(Some(&["gitlab\u{1b}[2J.com"]));
    let output = shown_rejection(&hostile, false);
    assert!(!output.stdout.contains(&0x1b), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        lines_under_grant_required(&text)
            .contains(&"useful account credential connect gitlab\\x1b[2J.com"),
        "{text}"
    );
}

fn pending_run_creation() -> Vec<u8> {
    let location = format!("/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}");
    http_response_with_headers(
        "202 Accepted",
        Some("application/json"),
        &[
            ("Cache-Control", "private, no-store"),
            ("Location", &location),
        ],
        &serde_json::to_vec(&serde_json::json!({"runId": RUN_ID})).unwrap(),
    )
}

#[test]
fn run_show_distinguishes_pending_creation_and_creation_rejection() {
    let (output, server) = run_show_with_response(pending_run_creation());
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let pending: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(pending["outcome"], "pending");
    assert!(pending["run"].is_null());
    assert_eq!(pending["organizationRef"], ORGANIZATION);
    assert_eq!(pending["runId"], RUN_ID);
    server.finish();

    let rejected_response = http_response_with_headers(
        "409 Conflict",
        Some("application/problem+json"),
        &[("Cache-Control", "private, no-store")],
        &serde_json::to_vec(&serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/run-creation-rejected",
            "title": "Run creation rejected",
            "status": 409
        }))
        .unwrap(),
    );
    let (output, server) = run_show_with_response(rejected_response);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let rejected: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rejected["outcome"], "refused");
    assert_eq!(rejected["diagnostics"][0]["code"], "creation_rejected");
    assert_eq!(rejected["runId"], RUN_ID);
    server.finish();
}

#[test]
fn run_show_renders_the_latest_placement_decline() {
    for cause in [Some("disk\u{1b}[2Jlow"), None] {
        let mut decline = serde_json::json!({
            "code": "runner_unable", "reason": "source_service_unavailable",
            "runnerId": "rnr_01k0z6r1w8f4jy2m7q9v3x5abc",
            "declinedAt": "2026-08-10T12:04:00Z",
            "diagnostic": {"stage": "decline_stage_sentinel", "transportError": "decline_transport_sentinel"}
        });
        if let Some(cause) = cause {
            decline["diagnostic"]["declineCause"] = serde_json::json!(cause);
        }
        let mut run = run_body_with_state("queued");
        run["observation"] = serde_json::json!({
            "observedAt": "2026-08-10T12:05:00Z", "placement": null,
            "assignment": null, "lastTransition": null, "lastDecline": decline,
        });
        let plain = run_show_plain(run.clone());
        let section = plain
            .lines()
            .skip_while(|line| *line != "last placement decline:")
            .skip(1)
            .take_while(|line| line.starts_with("  "))
            .collect::<Vec<_>>();
        assert!(
            section.starts_with(&[
                "  code: runner_unable",
                "  reason: source_service_unavailable"
            ]),
            "{plain}"
        );
        assert_eq!(
            section
                .iter()
                .find_map(|line| line.strip_prefix("  cause: ")),
            cause.map(|_| r"disk\x1b[2Jlow"),
            "{plain}"
        );
        assert!(!plain.contains("decline_stage_sentinel"), "{plain}");
        assert!(!plain.contains("decline_transport_sentinel"), "{plain}");

        let (output, server) = run_show_with_responses(path_run_responses(run));
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["run"]["observation"]["lastDecline"], decline);
        assert_eq!(server.finish().len(), 2);
    }
}

#[test]
fn run_show_renders_cancellation_interruption_and_artifact_delivery() {
    let mut body = run_body_with_state("interrupted");
    body["cancellation"] = serde_json::json!({
        "mode": "force",
        "gracefulRequestId": "cmd_01k0z6r1w8f4jy2m7q9v3x5abc",
        "forceRequestId": "cmd_01k0z6r1w8f4jy2m7q9v3x5abd"
    });
    body["interruption"] = serde_json::json!({
        "phase": "running",
        "cause": "executor_fault",
        "executorFault": "runner_internal_failure",
        "stopConfirmed": true
    });
    body["artifactDelivery"] = serde_json::json!({
        "state": "failed",
        "phase": "upload",
        "code": "carrier_upload_failed"
    });
    let (server, _directory, credential_path) = prepared_run(path_run_responses(body));
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    for field in [
        "  mode: force",
        "  force request: cmd_01k0z6r1w8f4jy2m7q9v3x5abd",
        "  cause: executor_fault",
        "  executor fault: runner_internal_failure",
        "  stop confirmed: yes",
        "  phase: upload",
        "  code: carrier_upload_failed",
    ] {
        assert!(
            stdout.lines().any(|line| line == field),
            "missing {field:?} in {stdout:?}"
        );
    }
    server.finish();
}

#[test]
fn run_show_reports_a_force_taken_run_with_an_unconfirmed_stop() {
    let mut run = run_body_with_state("cancelled");
    run["cancellation"] = serde_json::json!({
        "mode": "force", "gracefulRequestId": null, "forceRequestId": CANCELLATION_ID
    });
    run["interruption"] = serde_json::json!({
        "phase": "running", "cause": "runner_taken", "executorFault": null, "stopConfirmed": false
    });

    let text = run_show_plain(run);
    assert!(text.contains("state: cancelled"), "{text}");
    assert!(text.contains("cause: runner_taken"), "{text}");
    assert!(text.contains("stop confirmed: no"), "{text}");
}

#[test]
fn show_wait_emits_terminal_json_for_every_execution_outcome() {
    for state in [
        "succeeded",
        "failed",
        "cancelled",
        "interrupted",
        "rejected",
    ] {
        let (server, _directory, credential_path) =
            prepared_run(path_run_responses(run_body_with_state(state)));
        let environment = deployment_environment(&server.api_url, &credential_path);

        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--wait",
                "--json",
                "--allow-insecure-http",
            ],
            &environment,
        );

        assert_eq!(output.status.code(), Some(0));
        assert!(!output.stderr.is_empty());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["schemaVersion"], 1);
        assert_eq!(result["deployment"], server.api_url);
        assert_eq!(result["command"], "useful workflow run show");
        assert_eq!(result["outcome"], "shown");
        assert_eq!(result["run"]["id"], RUN_ID);
        assert_eq!(result["run"]["state"], state);
        let requests = server.finish();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} HTTP/1.1\r\n"
        )));
    }
}

#[test]
fn show_wait_polls_each_nonterminal_state_and_a_pending_creation() {
    let mut responses = vec![pending_run_creation()];
    responses.extend(
        ["queued", "assigning", "preparing", "assigned", "running"]
            .map(|state| run_response(run_body_with_state(state))),
    );
    responses.push(run_response(released_wait()));
    let mut cancelling = run_body_with_state("cancelling");
    cancelling["cancellation"] = serde_json::json!({
        "mode": "graceful", "gracefulRequestId": CANCELLATION_ID, "forceRequestId": null,
    });
    responses.push(run_response(cancelling));
    responses.extend(path_run_responses(run_body_with_state("succeeded")));
    let home = tempfile::tempdir().unwrap();
    let (output, requests) = workflow_run_cloud::show_in_cloud(
        RUN_ID,
        &["--wait", "--timeout", "10s", "--json"],
        responses,
        home.path(),
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let result = workflow_run_cloud::document(&output);
    assert_eq!(result["outcome"], "shown");
    assert_eq!(result["run"]["state"], "succeeded");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let observations = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("Run observation: "))
        .map(|line| line.split(" · ").next().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        observations,
        [
            "creation pending",
            "queued",
            "assigning",
            "preparing",
            "assigned",
            "running",
            "waiting",
            "cancelling",
            "succeeded",
        ]
    );
    let read = format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}");
    let routes: Vec<_> = requests
        .iter()
        .map(|request| workflow_run_cloud::route(request))
        .collect();
    assert_eq!(routes.len(), observations.len() + 1);
    assert!(
        routes[..observations.len()]
            .iter()
            .all(|route| *route == read)
    );
    assert!(
        routes
            .last()
            .unwrap()
            .starts_with(&format!("{read}/slack-messages"))
    );
}

#[test]
fn show_wait_emits_the_terminal_plain_projection() {
    let (server, _directory, credential_path) =
        prepared_run(path_run_responses(run_body_with_state("failed")));
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--wait",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(0));
    assert!(!output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.lines().any(|line| line == format!("run: {RUN_ID}")));
    assert!(stdout.lines().any(|line| line == "state: failed"));
    server.finish();
}

#[test]
fn show_wait_bounds_expiring_and_rejected_credential_refresh() {
    for expiring in [true, false] {
        let refresh = json_http_response(
            "200 OK",
            serde_json::json!({
                "access_token": REFRESHED_TOKEN,
                "refresh_token": "unique-bounded-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        );
        let responses = if expiring {
            vec![refresh]
        } else {
            vec![
                problem_http_response(
                    "401 Unauthorized",
                    serde_json::json!({
                        "type": "https://api.usefulmachinery.com/problems/unauthorized",
                        "title": "Unauthorized",
                        "status": 401
                    }),
                ),
                refresh,
            ]
        };
        let mut server = ScriptedServer::respond_with_paused_last_response(responses);
        let directory = private_credential_directory();
        let path = directory.path().join("credentials.json");
        write_credential_fixture_with_refresh_token(
            &path,
            &server.api_url,
            &server.issuer,
            TOKEN,
            if expiring {
                "2000-01-01T00:00:00Z"
            } else {
                "2999-01-01T00:00:00Z"
            },
            "unique-original-refresh-token",
        );
        let api_url = server.api_url.clone();
        let issuer = server.issuer.clone();
        let environment =
            deployment_environment_with_issuer(&api_url, &issuer, path.to_str().unwrap());
        let (output, requests) = std::thread::scope(|scope| {
            let invocation = scope.spawn(|| {
                run_with_env(
                    &[
                        "workflow",
                        "run",
                        "show",
                        RUN_ID,
                        "--org",
                        ORGANIZATION,
                        "--wait",
                        "--json",
                        "--timeout",
                        "1s",
                        "--allow-insecure-http",
                    ],
                    &environment,
                )
            });
            let mut requests = Vec::new();
            if !expiring {
                requests.push(server.wait_for_request());
            }
            // The request is the synchronization point; a wall-clock receive
            // deadline can race the child scheduler before it reaches the
            // refresh endpoint.
            requests.push(server.wait_for_request());
            (invocation.join().unwrap(), requests)
        });
        server.release_paused_response();
        assert_eq!(output.status.code(), Some(1));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "timed_out");
        assert_eq!(result["diagnostics"][0]["code"], "wait_timed_out");
        assert_no_secret_output(&output, &[TOKEN, REFRESHED_TOKEN]);
        assert!(server.finish().is_empty());
        assert_eq!(requests.len(), if expiring { 1 } else { 2 });
        assert!(
            requests
                .last()
                .unwrap()
                .starts_with("POST /auth/oauth/token HTTP/1.1")
        );
    }
}

#[test]
fn show_wait_refreshes_authentication_and_recovers_from_one_server_failure() {
    let server = ScriptedServer::respond(vec![
        problem_http_response(
            "401 Unauthorized",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/unauthorized",
                "title": "Unauthorized",
                "status": 401
            }),
        ),
        json_http_response(
            "200 OK",
            serde_json::json!({
                "access_token": REFRESHED_TOKEN,
                "refresh_token": "unique-cloud-run-observation-refreshed-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600
            }),
        ),
        problem_http_response(
            "500 Internal Server Error",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/internal-server-error",
                "title": "Internal Server Error",
                "status": 500
            }),
        ),
        run_response(run_body_with_state("succeeded")),
        empty_slack_messages(),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture_for_deployment(
        &credential_path,
        &server.api_url,
        &server.issuer,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment_with_issuer(
        &server.api_url,
        &server.issuer,
        credential_path.to_str().unwrap(),
    );

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--wait",
            "--json",
            "--timeout",
            "10s",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert!(output.status.success());
    assert!(!output.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "shown");
    assert_eq!(result["run"]["id"], RUN_ID);
    assert_no_secret_output(&output, &[TOKEN, REFRESHED_TOKEN]);
    let requests = server.finish();
    assert_eq!(requests.len(), 5);
    assert!(requests[0].starts_with("GET /api/v1/organizations/"));
    assert!(requests[1].starts_with("POST /auth/oauth/token HTTP/1.1\r\n"));
    assert!(requests[2].starts_with("GET /api/v1/organizations/"));
    assert!(requests[3].starts_with("GET /api/v1/organizations/"));
    assert_eq!(
        header_value(&requests[3], "authorization"),
        format!("Bearer {REFRESHED_TOKEN}")
    );
}

#[test]
fn show_wait_preserves_fatal_response_classifications() {
    let unauthenticated = run(&[
        "workflow",
        "run",
        "show",
        RUN_ID,
        "--org",
        ORGANIZATION,
        "--wait",
        "--json",
    ]);
    // Nobody is signed in, so Cloud is not asked and the run is not found.
    assert_eq!(unauthenticated.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&unauthenticated.stdout).unwrap()["error"]["code"],
        "run_not_found"
    );

    let cases = [
        (
            problem_http_response(
                "403 Forbidden",
                serde_json::json!({
                    "type": "https://api.usefulmachinery.com/problems/forbidden",
                    "title": "Forbidden",
                    "status": 403
                }),
            ),
            "forbidden",
        ),
        (
            problem_http_response(
                "404 Not Found",
                serde_json::json!({
                    "type": "https://api.usefulmachinery.com/problems/not-found",
                    "title": "Not Found",
                    "status": 404
                }),
            ),
            "run_not_found",
        ),
        (
            json_http_response("200 OK", serde_json::json!({"state": "running"})),
            "protocol_error",
        ),
    ];

    for (response, expected) in cases {
        let (server, _directory, credential_path) = prepared_run(vec![response]);
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--wait",
                "--json",
                "--allow-insecure-http",
            ],
            &environment,
        );

        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if expected == "run_not_found" {
            assert_eq!(result["outcome"], "error");
            assert_eq!(result["error"]["code"], expected);
        } else {
            assert_eq!(result["outcome"], "refused");
            assert_eq!(result["diagnostics"][0]["code"], expected);
            assert_eq!(result["runId"], RUN_ID);
        }
        server.finish();
    }
}

#[test]
fn run_show_rejects_a_projection_for_a_different_run() {
    let mut response_body = run_body();
    response_body["id"] = serde_json::json!("run_01k0z6r1w8f4jy2m7q9v3x5abd");

    let (output, server) = run_show_with_response(run_response(response_body));

    assert_invalid_response(&output);
    server.finish();
}

#[test]
fn pre_dispatch_refresh_outage_is_not_run_acceptance_unknown() {
    for operation in ["create", "cancel"] {
        for json in [false, true] {
            let server =
                ScriptedServer::respond(vec![http_response("503 Service Unavailable", None, &[])]);
            let credential_directory = private_credential_directory();
            let credential_path = credential_directory.path().join("credentials.json");
            write_credential_fixture_with_refresh_token(
                &credential_path,
                &server.api_url,
                &server.issuer,
                TOKEN,
                "2000-01-01T00:00:00Z",
                "unique-run-refresh-token",
            );
            let environment = deployment_environment_with_issuer(
                &server.api_url,
                &server.issuer,
                credential_path.to_str().unwrap(),
            );
            let mut args = if operation == "create" {
                create_args(json)
            } else {
                let mut args = vec![
                    "workflow",
                    "run",
                    "cancel",
                    RUN_ID,
                    "--org",
                    ORGANIZATION,
                    "--force",
                    "--idempotency-key",
                    "pre-refresh-key",
                    "--allow-insecure-http",
                ];
                if json {
                    args.push("--json");
                }
                args
            };
            if operation == "create" && !json {
                args.retain(|arg| *arg != "--json");
            }
            let output = run_with_env(&args, &environment);
            assert_eq!(output.status.code(), Some(4));
            if json {
                let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(result["outcome"], "error");
                assert_eq!(result["error"]["code"], "unavailable");
            } else {
                assert!(!String::from_utf8_lossy(&output.stderr).contains("acceptance_unknown"));
            }
            let requests = server.finish();
            assert_eq!(requests.len(), 1);
            assert!(requests[0].starts_with("POST /auth/oauth/token HTTP/1.1"));
        }
    }
}

#[test]
fn run_operations_reject_responses_larger_than_the_api_limit() {
    let mut create_body = acceptance_body(RUN_ID, false);
    create_body.extend(std::iter::repeat_n(b' ', 1024 * 1024));
    let create_response = http_response_with_headers(
        "202 Accepted",
        Some("application/json"),
        &[
            ("Idempotency-Key", ECHO_IDEMPOTENCY_KEY),
            (
                "Location",
                "/v1/organizations/acme-research/runs/run_01k0z6r1w8f4jy2m7q9v3x5abc",
            ),
        ],
        &create_body,
    );
    let (server, _directory, credential_path) = prepared_run(vec![create_response]);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(&create_args(true), &environment);

    assert_invalid_response(&output);
    server.finish();

    let mut show_body = serde_json::to_vec(&run_body()).unwrap();
    show_body.extend(std::iter::repeat_n(b' ', 1024 * 1024));
    let show_response = chunked_json_response("200 OK", &show_body);
    let (output, server) = run_show_with_response(show_response);

    assert_invalid_response(&output);
    server.finish();
}

#[test]
fn run_show_requires_confirmed_stops_for_contained_interruptions() {
    for (cause, executor_fault) in [
        ("executor_shutdown", serde_json::Value::Null),
        (
            "executor_fault",
            serde_json::json!("runner_internal_failure"),
        ),
    ] {
        let mut body = run_body_with_state("interrupted");
        body["interruption"] = serde_json::json!({
            "phase": "running",
            "cause": cause,
            "executorFault": executor_fault,
            "stopConfirmed": false
        });

        let (output, server) = run_show_with_response(run_response(body));

        assert_invalid_response(&output);
        server.finish();
    }
}

#[test]
fn run_show_accepts_historical_lease_expiry_with_either_stop_confirmation() {
    for stop_confirmed in [false, true] {
        let mut body = run_body_with_state("interrupted");
        body["interruption"] = serde_json::json!({
            "phase": "running",
            "cause": "execution_lease_expired",
            "executorFault": null,
            "stopConfirmed": stop_confirmed
        });

        let (output, server) = run_show_with_responses(path_run_responses(body));

        assert!(output.status.success());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "shown");
        assert_eq!(
            result["run"]["interruption"]["cause"],
            "execution_lease_expired"
        );
        assert_eq!(
            result["run"]["interruption"]["stopConfirmed"],
            stop_confirmed
        );
        server.finish();
    }
}

#[test]
fn run_semantic_response_validation_rejects_contract_invalid_values() {
    let invalid_run_id = "run_invalid";
    let create_response = acceptance_response_for(
        "202 Accepted",
        invalid_run_id,
        false,
        &[
            ("Idempotency-Key", ECHO_IDEMPOTENCY_KEY),
            (
                "Location",
                "/v1/organizations/acme-research/runs/run_invalid",
            ),
        ],
    );
    let (server, _directory, credential_path) = prepared_run(vec![create_response]);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(&create_args(true), &environment);

    assert_invalid_response(&output);
    server.finish();

    let mut invalid_projection = run_body();
    invalid_projection["updatedAt"] = serde_json::json!("not-a-timestamp");
    let (output, server) = run_show_with_response(run_response(invalid_projection));

    assert_invalid_response(&output);
    server.finish();
}

#[test]
fn run_failures_use_registered_outcomes_without_exposing_secrets() {
    let unauthenticated = run(&[
        "workflow",
        "run",
        "show",
        RUN_ID,
        "--org",
        ORGANIZATION,
        "--json",
    ]);
    assert_eq!(unauthenticated.status.code(), Some(1));
    let diagnostic: serde_json::Value = serde_json::from_slice(&unauthenticated.stdout).unwrap();
    assert_eq!(diagnostic["outcome"], "error");
    assert_eq!(diagnostic["error"]["code"], "run_not_found");
    assert_no_secret_output(&unauthenticated, &[TOKEN]);

    let cases = [
        (
            "403 Forbidden",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/forbidden",
                "title": "Forbidden",
                "status": 403,
                "detail": "unique-response-capability-material"
            }),
            "forbidden",
        ),
        (
            "404 Not Found",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/not-found",
                "title": "Not found",
                "status": 404
            }),
            "run_not_found",
        ),
    ];
    for (status, problem, expected) in cases {
        let (server, _directory, credential_path) =
            prepared_run(vec![problem_http_response(status, problem)]);
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--json",
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert_eq!(output.status.code(), Some(1));
        let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if expected == "run_not_found" {
            assert_eq!(diagnostic["outcome"], "error");
            assert_eq!(diagnostic["error"]["code"], expected);
        } else {
            assert_eq!(diagnostic["outcome"], "refused");
            assert_eq!(diagnostic["diagnostics"][0]["code"], expected);
        }
        assert_no_secret_output(&output, &[TOKEN, "unique-response-capability-material"]);
        server.finish();
    }

    let (conflict, _directory, credential_path) = prepared_run(vec![problem_http_response(
        "409 Conflict",
        serde_json::json!({
            "type": "https://api.usefulmachinery.com/problems/a-conflict-from-a-later-release",
            "title": "Refused",
            "status": 409
        }),
    )]);
    let environment = deployment_environment(&conflict.api_url, &credential_path);
    let output = run_with_env(&create_args(true), &environment);
    assert_eq!(output.status.code(), Some(1));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(diagnostic["outcome"], "error");
    assert_eq!(diagnostic["error"]["code"], "submission_failed");
    assert_no_secret_output(&output, &[TOKEN]);
    conflict.finish();

    let (malformed, _directory, credential_path) = prepared_run(vec![json_http_response(
        "200 OK",
        serde_json::json!({"state": "running"}),
    )]);
    let environment = deployment_environment(&malformed.api_url, &credential_path);
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(1));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(diagnostic["outcome"], "refused");
    assert_eq!(diagnostic["diagnostics"][0]["code"], "protocol_error");
    assert_no_secret_output(&output, &[TOKEN]);
    malformed.finish();

    let refused = api_test_support::RefusedPort::hold();
    let api_url = format!("http://{}/api", refused.address());
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(&credential_path, &api_url, TOKEN, "2999-01-01T00:00:00Z");
    let environment = deployment_environment(&api_url, credential_path.to_str().unwrap());
    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ],
        &environment,
    );
    assert_eq!(output.status.code(), Some(4));
    let diagnostic: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(diagnostic["outcome"], "refused");
    assert_eq!(diagnostic["diagnostics"][0]["code"], "unavailable");
    assert_no_secret_output(&output, &[TOKEN]);
}

#[test]
fn show_wait_bounds_transport_retries_and_emits_one_unavailable_result() {
    let (server, _directory, credential_path) = prepared_run(vec![Vec::new(), Vec::new()]);
    let environment = deployment_environment(&server.api_url, &credential_path);

    let output = run_with_env(
        &[
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--wait",
            "--json",
            "--timeout",
            "10s",
            "--allow-insecure-http",
        ],
        &environment,
    );

    assert_eq!(output.status.code(), Some(4));
    assert!(output.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["outcome"], "refused");
    assert_eq!(result["diagnostics"][0]["code"], "observation_failed");
    assert_eq!(result["runId"], RUN_ID);
    assert_eq!(server.finish().len(), 2);
}

#[test]
fn signals_stop_only_active_cloud_run_show_observation() {
    for (signal, expected_exit) in [
        (rustix::process::Signal::INT, 130),
        (rustix::process::Signal::TERM, 143),
    ] {
        let mut server =
            ScriptedServer::respond_with_paused_first_response(vec![run_response(run_body())]);
        let credential_directory = private_credential_directory();
        let credential_path = credential_directory.path().join("credentials.json");
        write_credential_fixture(
            &credential_path,
            &server.api_url,
            TOKEN,
            "2999-01-01T00:00:00Z",
        );
        let environment =
            deployment_environment(&server.api_url, credential_path.to_str().unwrap());
        let args = [
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--wait",
            "--json",
            "--allow-insecure-http",
        ];
        let mut command = Command::new(crate::executable());
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove(CREDENTIALS_FILE_VARIABLE);
        for variable in DEPLOYMENT_VARIABLES {
            command.env_remove(variable);
        }
        for (name, value) in environment {
            command.env(name, value);
        }
        let child = command.spawn().unwrap();
        let request = server.wait_for_request();
        assert!(request.starts_with(&format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID} HTTP/1.1\r\n"
        )));

        rustix::process::kill_process(
            rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
            signal,
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        server.release_paused_response();

        assert_eq!(output.status.code(), Some(expected_exit));
        assert!(output.stderr.is_empty());
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["outcome"], "observation_stopped");
        assert_eq!(result["diagnostics"][0]["code"], "observation_stopped");
        assert_eq!(result["organizationRef"], ORGANIZATION);
        assert_eq!(result["runId"], RUN_ID);
        assert_no_secret_output(&output, &[TOKEN]);
        assert!(server.finish().is_empty());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn signalled_input_set_create_reports_unknown_without_an_invented_id() {
    let input_text = "input set interrupted before its identifier is known";
    let input_bytes = input_text.as_bytes();
    let input_directory = tempfile::tempdir().unwrap();
    let input_path = input_directory.path().join("request.txt");
    fs::write(&input_path, input_bytes).unwrap();
    let mut server =
        ScriptedServer::respond_with_paused_first_response(vec![create_input_set_response(
            input_bytes,
            false,
        )]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment(&server.api_url, credential_path.to_str().unwrap());
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "input-set",
            "create",
            "--input-text-file",
            "request",
            input_path.to_str().unwrap(),
            "--org",
            ORGANIZATION,
            "--project",
            PROJECT_ID,
            "--json",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    let child = command.spawn().unwrap();
    assert!(server.next_request().contains("/run-input-sets HTTP/1.1"));

    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    server.release_paused_response();

    assert_eq!(output.status.code(), Some(130));
    assert!(output.stderr.is_empty());
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["outcome"], "unknown");
    assert_eq!(receipt["commitment"], "unknown");
    assert_eq!(receipt["organizationRef"], ORGANIZATION);
    assert_eq!(receipt["resourceKind"], "input set");
    assert!(receipt.get("resourceId").is_none());
    assert_no_secret_output(&output, &[TOKEN, input_text]);
    assert!(server.finish().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn signalled_input_set_seal_reports_one_unknown_receipt() {
    let input_bytes = b"sealed input";
    let mut server = ScriptedServer::respond_with_paused_last_response(vec![
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[("Cache-Control", "private, no-store")],
            &serde_json::to_vec(&scalar_input_set_body(
                input_bytes,
                "text",
                "open",
                true,
                false,
            ))
            .unwrap(),
        ),
        seal_input_set_response(input_bytes, false),
    ]);
    let credential_directory = private_credential_directory();
    let credential_path = credential_directory.path().join("credentials.json");
    write_credential_fixture(
        &credential_path,
        &server.api_url,
        TOKEN,
        "2999-01-01T00:00:00Z",
    );
    let environment = deployment_environment(&server.api_url, credential_path.to_str().unwrap());
    let mut command = Command::new(crate::executable());
    command
        .args([
            "workflow",
            "input-set",
            "seal",
            INPUT_SET_ID,
            "--org",
            ORGANIZATION,
            "--json",
            "--allow-insecure-http",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove(CREDENTIALS_FILE_VARIABLE);
    for variable in DEPLOYMENT_VARIABLES {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }
    let child = command.spawn().unwrap();
    assert!(
        server
            .next_request()
            .contains(&format!("/run-input-sets/{INPUT_SET_ID} HTTP/1.1"))
    );
    assert!(
        server
            .next_request()
            .contains(&format!("/run-input-sets/{INPUT_SET_ID}/seal HTTP/1.1"))
    );

    rustix::process::kill_process(
        rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap(),
        rustix::process::Signal::INT,
    )
    .unwrap();
    let output = child.wait_with_output().unwrap();
    server.release_paused_response();

    assert_eq!(output.status.code(), Some(130));
    assert!(output.stderr.is_empty());
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(receipt["outcome"], "unknown");
    assert_eq!(receipt["commitment"], "unknown");
    assert_eq!(receipt["resourceKind"], "input set");
    assert_eq!(receipt["resourceId"], INPUT_SET_ID);
    assert!(server.finish().is_empty());
}

/// `useful workflow run show RUN` finding `RUN` in Cloud when the home holds no such run
/// and reading it there.
pub(crate) mod workflow_run_show {
    use super::workflow_run_cloud::{
        controls_response, definition_run, deliveries_response, document, route, show_in_cloud,
    };
    use super::*;

    const SUBJECT: &str = "AUTO-12";
    const OTHER_DEFINITION: &str = "def_01k0z6r1w8f4jy2m7q9v3x5abd";
    const OLDER_RUN: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abd";
    const OTHER_RUN: &str = "run_01k0z6r1w8f4jy2m7q9v3x5abe";

    /// A row of the runs listing of a run of `definition` whose claim names `subject`.
    pub(crate) fn row(id: &str, definition: &str, subject: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id, "displayName": null, "projectId": PROJECT_ID,
            "workflowPath": "workflow.yaml", "state": "running",
            "createdAt": "2026-08-10T12:00:00Z", "updatedAt": "2026-08-10T12:05:00Z",
            "integrationContext": {}, "placement": null, "poolScope": "project",
            "definition": {"definitionId": definition, "revision": 3,
                "treeDigest": "sha256:89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567",
                "workflowPath": "workflow.yaml"},
            "subjectClaim": {"claimId": "wsc_01k0z6r1w8f4jy2m7q9v3x5abc", "subject": subject,
                "state": "held", "releaseCause": null},
            "owner": null, "workflowState": "running", "workflowWait": null,
        })
    }

    /// A page of the runs listing holding `rows`, with a next cursor when `next` names one.
    pub(crate) fn page(rows: &[serde_json::Value], next: Option<&str>) -> Vec<u8> {
        run_response(serde_json::json!({"items": rows, "nextCursor": next}))
    }

    pub(crate) fn listing_route(group: &str, cursor: Option<&str>) -> String {
        let cursor = cursor.map_or_else(String::new, |cursor| format!("&cursor={cursor}"));
        format!(
            "GET /api/v1/organizations/{ORGANIZATION}/runs?limit=100{cursor}&stateGroup={group}"
        )
    }

    fn routes(requests: &[String]) -> Vec<&str> {
        requests.iter().map(|request| route(request)).collect()
    }

    // An ID the home lacks, with nobody signed in, is `run_not_found` naming the home and
    // saying Cloud was not asked because nobody is signed in; nothing is sent.
    #[test]
    fn show_of_an_id_signed_out_names_the_home_and_sends_nothing() {
        let home = tempfile::tempdir().unwrap();
        let server = ScriptedServer::respond(Vec::new());
        let credentials = private_credential_directory();
        let credential_path = credentials.path().join("credentials.json");
        let mut environment =
            deployment_environment(&server.api_url, credential_path.to_str().unwrap()).to_vec();
        environment.push(("USEFUL_HOME", home.path().to_str().unwrap()));
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--json",
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let missed = document(&output);
        assert_eq!(missed["outcome"], "error", "{missed}");
        assert_eq!(missed["error"]["code"], "run_not_found", "{missed}");
        let message = missed["error"]["message"].as_str().unwrap();
        assert!(message.contains(home.path().to_str().unwrap()), "{message}");
        assert!(message.contains("nobody is signed in"), "{message}");
        assert!(server.finish().is_empty());
    }

    // A subject no run under the home holds is the one live Cloud run whose claim names it,
    // found in the `active` page of the runs listing and then read; `on` is `personal` for a
    // run with an owner.
    #[test]
    fn show_of_a_subject_reads_the_live_cloud_run_that_claims_it() {
        let home = tempfile::tempdir().unwrap();
        let mut owned = definition_run();
        owned["owner"] = serde_json::json!("prn_01k0z6r1w8f4jy2m7q9v3x5abd");
        let (output, requests) = show_in_cloud(
            SUBJECT,
            &["--json"],
            vec![
                page(
                    &[
                        row(OTHER_RUN, OTHER_DEFINITION, "AUTO-13"),
                        row(RUN_ID, DEFINITION_ID, SUBJECT),
                    ],
                    None,
                ),
                run_response(owned),
                deliveries_response(false),
                controls_response(&[], false),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            routes(&requests)[..2],
            [
                listing_route("active", None),
                format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}"),
            ]
        );
        let shown = document(&output);
        assert_eq!(shown["outcome"], "shown", "{shown}");
        assert_eq!(shown["runId"], RUN_ID);
        assert_eq!(shown["on"], "personal", "{shown}");
    }

    // With no live run of the subject, the `terminal` page is read and the newest of the
    // subject's runs is the run.
    #[test]
    fn show_of_a_subject_with_no_live_run_reads_its_newest_ended_run() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = show_in_cloud(
            SUBJECT,
            &["--json"],
            vec![
                page(&[row(OTHER_RUN, OTHER_DEFINITION, "AUTO-13")], None),
                page(
                    &[
                        row(RUN_ID, DEFINITION_ID, SUBJECT),
                        row(OLDER_RUN, DEFINITION_ID, SUBJECT),
                    ],
                    None,
                ),
                run_response(definition_run()),
                deliveries_response(false),
                controls_response(&[], false),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            routes(&requests)[..3],
            [
                listing_route("active", None),
                listing_route("terminal", None),
                format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}"),
            ]
        );
        assert_eq!(document(&output)["runId"], RUN_ID);
    }

    // Runs of two definitions whose claims name the subject are refused
    // `subject_ambiguous` with both IDs, and neither is read.
    #[test]
    fn show_of_a_subject_two_definitions_claim_is_ambiguous() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = show_in_cloud(
            SUBJECT,
            &["--json"],
            vec![page(
                &[
                    row(RUN_ID, DEFINITION_ID, SUBJECT),
                    row(OTHER_RUN, OTHER_DEFINITION, SUBJECT),
                ],
                None,
            )],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        let refused = document(&output);
        assert_eq!(refused["error"]["code"], "subject_ambiguous", "{refused}");
        let message = refused["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(RUN_ID) && message.contains(OTHER_RUN),
            "{message}"
        );
    }

    // A state group read to its bound, five pages, with no run of the subject is `run_not_found`,
    // saying the bound was reached and that the run's ID finds an older run. Live runs read to the
    // bound end the lookup: an ended run is not the answer while a live one may lie past the bound,
    // so the ended runs are not read.
    #[test]
    fn show_of_a_subject_past_the_bound_says_the_bound_was_reached() {
        let cursors = ["c1", "c2", "c3", "c4", "c5"];
        let other = || row(OTHER_RUN, OTHER_DEFINITION, "AUTO-13");
        let bounded = |group: &str| {
            let mut routes = vec![listing_route(group, None)];
            routes.extend(
                cursors[..4]
                    .iter()
                    .map(|cursor| listing_route(group, Some(cursor))),
            );
            routes
        };
        let pages = || {
            cursors
                .map(|cursor| page(&[other()], Some(cursor)))
                .to_vec()
        };
        let live = ("500 newest live runs", "500 newest ended runs");
        let ended = (live.1, live.0);
        for (responses, expected, (named, unnamed)) in [
            (pages(), bounded("active"), live),
            (
                [vec![page(&[other()], None)], pages()].concat(),
                [vec![listing_route("active", None)], bounded("terminal")].concat(),
                ended,
            ),
        ] {
            let home = tempfile::tempdir().unwrap();
            let (output, requests) = show_in_cloud(SUBJECT, &["--json"], responses, home.path());
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(routes(&requests), expected);
            let missed = document(&output);
            assert_eq!(missed["error"]["code"], "run_not_found", "{missed}");
            let message = missed["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(named) && !message.contains(unnamed) && message.contains("ID"),
                "{message}"
            );
        }
    }

    // `--attempt` reads a run under the home, so a Cloud run refuses it with exit 2 once it is
    // found, before any read.
    #[test]
    fn show_of_a_cloud_run_refuses_attempt() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) =
            show_in_cloud(RUN_ID, &["--attempt", "1"], Vec::new(), home.path());
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--attempt"),
            "{output:?}"
        );
        assert!(requests.is_empty());
    }

    #[test]
    fn show_checks_attempt_and_timeout_usage_before_run_lookup() {
        let base = [
            "workflow",
            "run",
            "show",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
        ];
        for invalid in ["0", "+1", "-1", "1.0", "18446744073709551616", ""] {
            let output = run(&[&base[..], &["--attempt", invalid]].concat());
            assert_eq!(
                output.status.code(),
                Some(2),
                "--attempt {invalid:?}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{output:?}");
        }
        for invalid in ["0s", "0", "1.5s", "abc"] {
            let output = run(&[&base[..], &["--wait", "--timeout", invalid]].concat());
            assert_eq!(
                output.status.code(),
                Some(2),
                "--timeout {invalid:?}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{output:?}");
        }
    }
}

/// `useful workflow run input` of a Cloud run, which `RUN` names in Cloud alone: an ID is sent as
/// given and a subject is found in the runs listing, and nothing under the `useful` home is read.
mod workflow_run_input {
    use super::workflow_run_cloud::{document, route};
    use super::workflow_run_show::{listing_route, page, row};
    use super::*;

    const DEFINITION_ID: &str = "def_01k0z6r1w8f4jy2m7q9v3x5abc";

    /// `useful workflow run input show RUN --org ORGANIZATION --json --allow-insecure-http`
    /// against a Gateway answering `responses` in order, with `USEFUL_HOME` at `home`: the
    /// output and the requests served.
    fn show(run: &str, responses: Vec<Vec<u8>>, home: &std::path::Path) -> (Output, Vec<String>) {
        let (server, _directory, credential_path) = prepared_run(responses);
        let mut environment = deployment_environment(&server.api_url, &credential_path).to_vec();
        environment.push(("USEFUL_HOME", home.to_str().unwrap()));
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "input",
                "show",
                run,
                "--org",
                ORGANIZATION,
                "--json",
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert_no_secret_output(&output, &[TOKEN]);
        (output, server.finish())
    }

    // An ID is the Cloud run of that ID even when the home holds a run of it, which is
    // neither read nor changed; the inventory read is the first request, and the document is
    // the inventory document the earlier spelling printed.
    #[test]
    fn input_show_of_an_id_reads_the_cloud_run_and_not_the_homes() {
        let published = super::super::workflow_run_control::PublishedWaitTree::new();
        let (directory, id, _) = published.run("blocked");
        let before = std::fs::read(directory.join("run.json")).unwrap();
        let (output, requests) = show(
            &id,
            vec![retained_inputs_response(b"retained")],
            std::path::Path::new(published.home.path()),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            requests
                .iter()
                .map(|request| route(request))
                .collect::<Vec<_>>(),
            [format!(
                "GET /api/v1/organizations/{ORGANIZATION}/runs/{id}/inputs"
            )]
        );
        let shown = document(&output);
        assert_eq!(shown["schemaVersion"], 1, "{shown}");
        assert_eq!(shown["outcome"], "found", "{shown}");
        assert_eq!(shown["inventory"]["inputSetId"], INPUT_SET_ID, "{shown}");
        assert!(shown["deployment"].is_string(), "{shown}");
        assert_eq!(std::fs::read(directory.join("run.json")).unwrap(), before);
    }

    // A subject is the run the runs listing names for it, whose inventory is then read.
    #[test]
    fn input_show_of_a_subject_finds_the_run_in_the_runs_listing() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = show(
            "AUTO-12",
            vec![
                page(&[row(RUN_ID, DEFINITION_ID, "AUTO-12")], None),
                retained_inputs_response(b"retained"),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            requests
                .iter()
                .map(|request| route(request))
                .collect::<Vec<_>>(),
            [
                listing_route("active", None),
                format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/inputs"),
            ]
        );
        assert_eq!(document(&output)["outcome"], "found");
    }
}

/// `useful workflow run show RUN`, `release` and the control leaves given a Cloud run, against
/// the scripted Gateway this file's Cloud tests of `workflow run` use: `RUN` is a Cloud run id or
/// subject the home lacks, and nothing under the `useful` home is read or written.
mod workflow_run_cloud {
    use super::*;

    const DEFINITION_ID: &str = "def_01k0z6r1w8f4jy2m7q9v3x5abc";
    const CLAIM_ID: &str = "wsc_01k0z6r1w8f4jy2m7q9v3x5abc";
    const APPLIED_DELIVERY: &str = "wtd_01k0z6r1w8f4jy2m7q9v3x5abd";
    const SKIPPED_DELIVERY: &str = "wtd_01k0z6r1w8f4jy2m7q9v3x5abc";
    const TREE_DIGEST: &str =
        "sha256:89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567";

    /// A definition-backed run whose current attempt exited `planned` after it waited on an
    /// answer, holding its subject's claim.
    pub(super) fn definition_run() -> serde_json::Value {
        let mut run = run_body_with_state("succeeded");
        run["definition"] = serde_json::json!({
            "definitionId": DEFINITION_ID, "revision": 3,
            "treeDigest": TREE_DIGEST, "workflowPath": "workflow.yaml",
        });
        run["subjectClaim"] = serde_json::json!({
            "claimId": CLAIM_ID, "subject": "AUTO-7", "state": "held", "releaseCause": null,
        });
        run["workflowState"] = serde_json::json!("exited");
        run["workflowOutcome"] = serde_json::json!("planned");
        run["workflowProgress"] = serde_json::json!({
            "attempt": 2,
            "position": ["design", {"item": 1}, "review"],
            "wait": {"kind": "answer", "since": "2026-08-10T12:03:00Z", "step": ["design", {"item": 1}, "review"]},
            "reportedAt": "2026-08-10T12:03:01Z",
        });
        run["exits"] = serde_json::json!([{
            "attemptNumber": 2,
            "workflowOutcome": "planned",
            "mirror": [
                {"hook": "outcome", "at": "2026-08-10T12:04:00Z", "issue": "AUTO-7",
                 "action": {"kind": "comment", "body": "Planned"}, "outcome": "written"},
                {"hook": "outcome", "at": "2026-08-10T12:04:01Z", "issue": "AUTO-7",
                 "action": {"kind": "state", "state": "Planned", "binding": "plannedState"},
                 "outcome": "failed", "code": "mirror_write_rejected"},
            ],
            "claimRelease": false,
        }]);
        run
    }

    fn delivery(id: &str, state: &str) -> serde_json::Value {
        let applied = state == "applied";
        serde_json::json!({
            "id": id, "definitionId": DEFINITION_ID, "revision": 3,
            "triggerName": if applied { "cancel-on-close" } else { "withdraw-on-hold" },
            "integrationId": "lnc_01k0z6r1w8f4jy2m7q9v3x5abc",
            "eventName": "issue.state_entered",
            "event": {
                "issue": {"id": "issue-7", "identifier": "AUTO-7"},
                "issueUpdatedAt": "2026-08-10T12:04:30Z", "team": "team-1",
                "state": "state-closed", "actor": null, "at": "2026-08-10T12:04:30Z",
            },
            "claim": {"claimId": CLAIM_ID, "issueId": "issue-7",
                      "observation": {"teamId": "team-1", "stateId": "state-todo", "updatedAt": null}},
            "state": state,
            "action": if applied { serde_json::json!("cancel") } else { serde_json::Value::Null },
            "reason": if applied { serde_json::Value::Null } else { serde_json::json!("run_exited") },
            "observation": null,
            "acceptedAt": "2026-08-10T12:04:31Z",
            "deliveredAt": "2026-08-10T12:04:32Z",
            "settledAt": "2026-08-10T12:04:33Z",
        })
    }

    pub(super) fn deliveries_response(more: bool) -> Vec<u8> {
        let mut page = serde_json::json!({
            "items": [delivery(APPLIED_DELIVERY, "applied"), delivery(SKIPPED_DELIVERY, "skipped")],
        });
        if more {
            page["nextCursor"] = serde_json::json!("older-deliveries");
        }
        run_response(page)
    }

    /// A control of `kind` in `state` accepted for attempt 2 of the run, with the command's
    /// `actionOutcome` or the runtime's `code` when it has one.
    fn run_control(
        id: &str,
        kind: &str,
        state: &str,
        action_outcome: Option<&str>,
        code: Option<&str>,
    ) -> serde_json::Value {
        serde_json::json!({
            "id": id, "runId": RUN_ID, "attemptNumber": 2, "kind": kind, "wait": null,
            "answers": null, "notes": null, "before": null, "reason": null, "state": state,
            "code": code, "actionOutcome": action_outcome,
            "requestedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
            "acceptedAt": "2026-08-10T12:05:00Z", "deliveredAt": null, "settledAt": null,
        })
    }

    /// A page of the run's controls holding `items`, with a cursor when `more` remain.
    pub(super) fn controls_response(items: &[serde_json::Value], more: bool) -> Vec<u8> {
        let mut page = serde_json::json!({"items": items});
        if more {
            page["nextCursor"] = serde_json::json!("older-controls");
        }
        run_response(page)
    }

    pub(super) fn slack_messages_response(items: &[serde_json::Value], more: bool) -> Vec<u8> {
        let mut page = serde_json::json!({"items": items});
        if more {
            page["nextCursor"] = serde_json::json!("newer-messages");
        }
        run_response(page)
    }

    fn slack_messages_route() -> String {
        format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/slack-messages?limit=100")
    }

    fn slack_messages(outcome: &str, state: &str, reason: Option<&str>) -> [serde_json::Value; 2] {
        [
            serde_json::json!({
                "id": "slm_01k0z6r1w8f4jy2m7q9v3x5abc", "kind": "run_started",
                "attempt": 1, "outcome": null, "state": "posted", "reason": null,
                "step": null, "transition": null, "status": null,
                "createdAt": "2026-08-10T12:04:00Z", "updatedAt": "2026-08-10T12:04:01Z"
            }),
            serde_json::json!({
                "id": "slm_01k0z6r1w8f4jy2m7q9v3x5abd", "kind": "run_settled",
                "attempt": 1, "outcome": outcome, "state": state, "reason": reason,
                "step": null, "transition": null, "status": null,
                "createdAt": "2026-08-10T12:05:00Z", "updatedAt": "2026-08-10T12:05:01Z"
            }),
        ]
    }

    fn slack_status(
        id: &str,
        status: &str,
        state: &str,
        reason: Option<&str>,
        at: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "id": id, "kind": "run_status",
            "attempt": 1, "outcome": null, "state": state, "reason": reason,
            "step": null, "transition": null, "status": status,
            "createdAt": at, "updatedAt": at,
        })
    }

    #[test]
    fn cloud_show_reports_slack_messages_in_event_order_with_their_delivery_result() {
        let home = tempfile::tempdir().unwrap();
        let items = slack_messages("failed", "failed", Some("slack_unavailable"));
        let mut run = definition_run();
        run["state"] = serde_json::json!("failed");
        for json in [true, false] {
            let (output, requests) = show_in_cloud(
                RUN_ID,
                if json { &["--json"] } else { &[] },
                vec![
                    run_response(run.clone()),
                    deliveries_response(false),
                    controls_response(&[], false),
                    slack_messages_response(&items, !json),
                ],
                home.path(),
            );
            assert!(output.status.success(), "{output:?}");
            assert_eq!(route(requests.last().unwrap()), slack_messages_route());
            if json {
                let shown = document(&output);
                assert_eq!(shown["slackMessages"], serde_json::json!(items));
                assert_eq!(shown["moreSlackMessages"], false);
            } else {
                let text = String::from_utf8(output.stdout).unwrap();
                let (_, lines) = reported_list(&text, "slack messages").unwrap();
                assert_eq!(
                    lines,
                    [
                        "run_started · attempt 1 · posted",
                        "run_settled · attempt 1 · outcome failed · failed slack_unavailable",
                    ]
                );
                assert!(text.contains("newer slack messages: not shown"), "{text}");
            }
        }
    }

    #[test]
    fn cloud_show_reports_the_status_of_the_opening_and_edits() {
        let home = tempfile::tempdir().unwrap();
        let [mut opening, settlement] = slack_messages("succeeded", "posted", None);
        opening["status"] = serde_json::json!("queued");
        let items = [
            opening,
            slack_status(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abe",
                "running",
                "posted",
                None,
                "2026-08-10T12:04:10Z",
            ),
            settlement,
        ];
        let (output, _) = show_in_cloud(
            RUN_ID,
            &[],
            vec![
                run_response(run_body_with_state("succeeded")),
                slack_messages_response(&items, false),
            ],
            home.path(),
        );
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let (_, lines) = reported_list(&text, "slack messages").unwrap();
        assert_eq!(
            lines,
            [
                "run_started · attempt 1 · status queued · posted",
                "run_status · attempt 1 · status running · posted",
                "run_settled · attempt 1 · outcome succeeded · posted",
            ]
        );
    }

    // SC-SLACKHOOK-2
    #[test]
    fn cloud_show_reports_slack_messages_for_step_hooks_between_run_messages() {
        let home = tempfile::tempdir().unwrap();
        let [mut opening, settlement] = slack_messages("succeeded", "posted", None);
        opening["status"] = serde_json::json!("queued");
        let hook = |id, transition, created_at, updated_at| {
            serde_json::json!({
                "id": id, "kind": "step_hook", "attempt": 1, "outcome": null, "status": null,
                "step": "deploy", "transition": transition, "state": "posted", "reason": null,
                "createdAt": created_at, "updatedAt": updated_at,
            })
        };
        let items = [
            opening,
            slack_status(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abg",
                "running",
                "posted",
                None,
                "2026-08-10T12:04:05Z",
            ),
            hook(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abe",
                "started",
                "2026-08-10T12:04:10Z",
                "2026-08-10T12:04:11Z",
            ),
            hook(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abf",
                "succeeded",
                "2026-08-10T12:04:20Z",
                "2026-08-10T12:04:21Z",
            ),
            slack_status(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abh",
                "succeeded",
                "posted",
                None,
                "2026-08-10T12:05:00Z",
            ),
            settlement,
        ];
        for json in [true, false] {
            let (output, _) = show_in_cloud(
                RUN_ID,
                if json { &["--json"] } else { &[] },
                vec![
                    run_response(run_body_with_state("succeeded")),
                    slack_messages_response(&items, false),
                ],
                home.path(),
            );
            assert!(output.status.success(), "{output:?}");
            if json {
                assert_eq!(document(&output)["slackMessages"], serde_json::json!(items));
            } else {
                let text = String::from_utf8(output.stdout).unwrap();
                let (_, lines) = reported_list(&text, "slack messages").unwrap();
                assert_eq!(
                    lines,
                    [
                        "run_started · attempt 1 · status queued · posted",
                        "run_status · attempt 1 · status running · posted",
                        "step_hook · attempt 1 · deploy started · posted",
                        "step_hook · attempt 1 · deploy succeeded · posted",
                        "run_status · attempt 1 · status succeeded · posted",
                        "run_settled · attempt 1 · outcome succeeded · posted",
                    ]
                );
            }
        }
    }

    #[test]
    fn cloud_show_reports_runner_unreachable_slack_message() {
        let home = tempfile::tempdir().unwrap();
        let [opening, mut alert] = slack_messages("succeeded", "pending", None);
        alert["kind"] = serde_json::json!("runner_unreachable");
        alert["outcome"] = serde_json::Value::Null;
        let items = [opening, alert];
        for json in [true, false] {
            let (output, _) = show_in_cloud(
                RUN_ID,
                if json { &["--json"] } else { &[] },
                vec![
                    run_response(run_body_with_state("running")),
                    slack_messages_response(&items, false),
                ],
                home.path(),
            );
            assert!(output.status.success(), "{output:?}");
            if json {
                assert_eq!(document(&output)["slackMessages"], serde_json::json!(items));
            } else {
                let text = String::from_utf8(output.stdout).unwrap();
                let (_, lines) = reported_list(&text, "slack messages").unwrap();
                assert_eq!(
                    lines,
                    [
                        "run_started · attempt 1 · posted",
                        "runner_unreachable · attempt 1 · pending",
                    ]
                );
            }
        }
    }

    // SC-SLACKTHREAD-5
    #[test]
    fn cloud_show_explains_skipped_slack_messages_when_the_run_has_no_member() {
        let home = tempfile::tempdir().unwrap();
        let [mut opening, settlement] = slack_messages("succeeded", "skipped", Some("no_member"));
        opening["status"] = serde_json::json!("queued");
        opening["state"] = serde_json::json!("skipped");
        opening["reason"] = serde_json::json!("no_member");
        let items = [
            opening,
            slack_status(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abe",
                "running",
                "skipped",
                Some("no_member"),
                "2026-08-10T12:04:10Z",
            ),
            slack_status(
                "slm_01k0z6r1w8f4jy2m7q9v3x5abf",
                "succeeded",
                "skipped",
                Some("no_member"),
                "2026-08-10T12:05:00Z",
            ),
            settlement,
        ];
        let (output, _) = show_in_cloud(
            RUN_ID,
            &[],
            vec![
                run_response(run_body_with_state("succeeded")),
                slack_messages_response(&items, false),
            ],
            home.path(),
        );
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let (_, lines) = reported_list(&text, "slack messages").unwrap();
        assert_eq!(
            lines,
            [
                "run_started · attempt 1 · status queued · skipped no_member",
                "run_status · attempt 1 · status running · skipped no_member",
                "run_status · attempt 1 · status succeeded · skipped no_member",
                "run_settled · attempt 1 · outcome succeeded · skipped no_member",
            ]
        );
    }

    fn released_claim() -> Vec<u8> {
        http_response_with_headers(
            "200 OK",
            Some("application/json"),
            &[
                ("Cache-Control", "private, no-store"),
                (
                    "Idempotency-Key",
                    api_test_support::REQUEST_IDEMPOTENCY_KEY_ECHO,
                ),
            ],
            &serde_json::to_vec(&serde_json::json!({
                "claimId": CLAIM_ID, "subject": "AUTO-7", "state": "released",
                "releaseCause": "owner",
            }))
            .unwrap(),
        )
    }

    fn conflict(slug: &str) -> Vec<u8> {
        problem_http_response(
            "409 Conflict",
            serde_json::json!({
                "type": format!("https://api.usefulmachinery.com/problems/{slug}"),
                "title": "Conflict", "status": 409,
            }),
        )
    }

    /// `useful workflow run show RUN --org ORGANIZATION ARGS --allow-insecure-http`, as
    /// [`in_cloud`] runs it.
    pub(super) fn show_in_cloud(
        run: &str,
        args: &[&str],
        responses: Vec<Vec<u8>>,
        home: &std::path::Path,
    ) -> (Output, Vec<String>) {
        in_cloud("show", run, args, responses, home)
    }

    /// `useful workflow run LEAF RUN --org ORGANIZATION ARGS --allow-insecure-http`, the leaf
    /// finding `RUN` under the home and then in Cloud, against a Gateway answering
    /// `responses` in order, with `USEFUL_HOME` at `home`: the output and the requests
    /// served. `--org` costs no request, so the Gateway sees the leaf's own.
    fn in_cloud(
        leaf: &str,
        run: &str,
        args: &[&str],
        responses: Vec<Vec<u8>>,
        home: &std::path::Path,
    ) -> (Output, Vec<String>) {
        let (server, _directory, credential_path) = prepared_run(responses);
        let mut environment = deployment_environment(&server.api_url, &credential_path).to_vec();
        environment.push(("USEFUL_HOME", home.to_str().unwrap()));
        let mut all = vec!["workflow", "run", leaf, run, "--org", ORGANIZATION];
        all.extend_from_slice(args);
        all.push("--allow-insecure-http");
        let output = run_with_env(&all, &environment);
        assert_no_secret_output(&output, &[TOKEN]);
        (output, server.finish())
    }

    pub(super) fn document(output: &Output) -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"))
    }

    pub(super) fn route(request: &str) -> &str {
        request
            .lines()
            .next()
            .unwrap()
            .trim_end_matches(" HTTP/1.1")
    }

    // `show` of an ID the home lacks reads the Cloud run first, then the newest page of its
    // deliveries and of its controls, and reports where it executes, the deployment, the
    // definition identity, claim, workflow state and outcome, progress, exits and deliveries.
    #[test]
    fn cloud_show_reports_a_definition_runs_identity_observations_and_deliveries() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = show_in_cloud(
            RUN_ID,
            &["--json"],
            vec![
                run_response(definition_run()),
                deliveries_response(true),
                controls_response(&[], false),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            requests
                .iter()
                .map(|request| route(request))
                .collect::<Vec<_>>(),
            [
                format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}"),
                format!(
                    "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/trigger-deliveries?limit=100"
                ),
                format!(
                    "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/controls?limit=100"
                ),
                slack_messages_route(),
            ]
        );
        let shown = document(&output);
        assert_eq!(shown["command"], "useful workflow run show");
        assert_eq!(shown["outcome"], "shown");
        assert_eq!(shown["exitStatus"], 0);
        assert_eq!(shown["on"], "project", "{shown}");
        assert!(
            shown["deployment"]
                .as_str()
                .is_some_and(|deployment| deployment.ends_with("/api")),
            "{shown}"
        );
        assert_eq!(shown["organizationRef"], ORGANIZATION);
        assert!(shown.get("runDirectory").is_none(), "{shown}");
        let fixture = definition_run();
        let run = &shown["run"];
        assert_eq!(run["id"], RUN_ID);
        assert_eq!(run["state"], "succeeded");
        for field in [
            "definition",
            "subjectClaim",
            "workflowState",
            "workflowOutcome",
            "workflowProgress",
            "exits",
        ] {
            assert_eq!(run[field], fixture[field], "{field}");
        }
        let deliveries = shown["deliveries"].as_array().unwrap();
        assert_eq!(
            deliveries
                .iter()
                .map(|delivery| (&delivery["id"], &delivery["state"], &delivery["action"]))
                .collect::<Vec<_>>(),
            [
                (
                    &serde_json::json!(APPLIED_DELIVERY),
                    &serde_json::json!("applied"),
                    &serde_json::json!("cancel")
                ),
                (
                    &serde_json::json!(SKIPPED_DELIVERY),
                    &serde_json::json!("skipped"),
                    &serde_json::Value::Null
                ),
            ]
        );
        assert_eq!(shown["moreDeliveries"], true);
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);

        let (output, _) = show_in_cloud(
            RUN_ID,
            &[],
            vec![
                run_response(definition_run()),
                deliveries_response(false),
                controls_response(&[], false),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        for fact in [
            RUN_ID,
            DEFINITION_ID,
            TREE_DIGEST,
            "workflow.yaml",
            CLAIM_ID,
            "AUTO-7",
            "held",
            "exited",
            "planned",
            "answer",
            "design.1.review",
            "mirror_write_rejected",
            APPLIED_DELIVERY,
            "cancel-on-close",
            "cancel",
            SKIPPED_DELIVERY,
            "run_exited",
            "2026-08-10T12:04:31Z",
        ] {
            assert!(text.contains(fact), "{fact} missing from {text}");
        }
    }

    /// `definition_run()` waiting on a wait of `kind` whose `questions` is `questions`, or
    /// that omits the member when it is `None`.
    fn run_asking(kind: &str, questions: Option<serde_json::Value>) -> serde_json::Value {
        let mut run = definition_run();
        let wait = &mut run["workflowProgress"]["wait"];
        wait["kind"] = serde_json::json!(kind);
        if let Some(questions) = questions {
            wait["questions"] = questions;
        }
        run
    }

    /// Cloud show of `run` with `args`: its successful output.
    fn shown(run: serde_json::Value, args: &[&str]) -> Output {
        let home = tempfile::tempdir().unwrap();
        let (output, _) = show_in_cloud(
            RUN_ID,
            args,
            vec![
                run_response(run),
                deliveries_response(false),
                controls_response(&[], false),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        output
    }

    #[test]
    fn cloud_show_tells_a_definition_run_where_its_output_is() {
        let runner_id = "rnr_01k0z6r1w8f4jy2m7q9v3x5abc";
        let runner_name = "build-runner";
        let execution_root = "/var/lib/useful-runner/work/rbt_01k0z6r1w8f4jy2m7q9v3x5abc/asn_01k0z6r1w8f4jy2m7q9v3x5abc";
        let reported_at = "2026-08-10T12:05:00Z";
        let mut run = definition_run();
        run["artifactDelivery"] = serde_json::json!({
            "state": "failed", "phase": "preparation", "code": "delivery_internal_failure"
        });
        run["keptWorkspace"] = serde_json::json!({
            "runnerId": runner_id, "executionRoot": execution_root, "reportedAt": reported_at,
        });
        run["observation"] = serde_json::json!({
            "observedAt": reported_at,
            "placement": {
                "runnerId": runner_id, "runnerName": runner_name,
                "poolId": "rpl_01k0z6r1w8f4jy2m7q9v3x5abc", "poolName": "build",
            },
            "assignment": null, "lastTransition": null, "lastDecline": null,
        });

        let text = String::from_utf8(shown(run.clone(), &[]).stdout).unwrap();
        for detail in [
            "state: failed",
            "phase: preparation",
            "delivery_internal_failure",
        ] {
            assert!(!text.contains(detail), "{detail} in {text}");
        }
        let (_, delivery) = reported_list(&text, "artifact delivery").unwrap();
        assert!(
            delivery.iter().any(|line| line.contains("no artifact set")),
            "{text}"
        );
        let workspace = reported(&text, "kept workspace").unwrap();
        for fact in [execution_root, runner_name, runner_id] {
            assert!(workspace.contains(fact), "{fact} missing from {workspace}");
        }
        assert!(
            reported(&text, "reported at")
                .unwrap()
                .contains(reported_at)
        );
        let command = format!("useful workflow run record download {RUN_ID} --output DIRECTORY");
        assert!(reported(&text, "record").unwrap().contains(&command));

        let output = shown(run.clone(), &["--json"]);
        let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        for field in ["keptWorkspace", "artifactDelivery"] {
            assert_eq!(document["run"][field], run[field]);
        }

        run["observation"]["placement"]["runnerId"] =
            serde_json::json!("rnr_01k0z6r1w8f4jy2m7q9v3x5abd");
        let text = String::from_utf8(shown(run.clone(), &[]).stdout).unwrap();
        let workspace = reported(&text, "kept workspace").unwrap();
        assert!(workspace.contains(runner_id), "{workspace}");
        assert!(!workspace.contains(runner_name), "{workspace}");

        run["keptWorkspace"] = serde_json::Value::Null;
        let text = String::from_utf8(shown(run, &[]).stdout).unwrap();
        assert!(text.contains("no kept workspace was reported"), "{text}");
        assert!(reported(&text, "record").unwrap().contains(&command));
    }

    /// The value of the human report's `questions:` line and the indented lines after it,
    /// if it printed one.
    fn reported_questions(text: &str) -> Option<(&str, Vec<&str>)> {
        reported_list(text, "questions")
    }

    /// The value of the human report's `LABEL:` line and the indented lines after it, if it
    /// printed one.
    fn reported_list<'a>(text: &'a str, label: &str) -> Option<(&'a str, Vec<&'a str>)> {
        let label = format!("{label}:");
        let mut lines = text.lines().skip_while(|line| !line.starts_with(&label));
        let value = lines.next()?.strip_prefix(&label)?.trim_start();
        let questions = lines
            .take_while(|line| line.starts_with("  "))
            .map(str::trim_start)
            .collect();
        Some((value, questions))
    }

    // Cloud show prints an answer wait's questions in order, each by its id and text, a
    // question without text by its id alone, every one on its own line with control
    // characters escaped; it says when the questions are unknown or none, prints none for a
    // wait of another kind, and passes them through under --json as received.
    #[test]
    fn cloud_show_prints_the_questions_of_a_run_waiting_on_an_answer() {
        let asked = serde_json::json!([
            {"id": "scope", "text": "Which packages?"},
            {"id": "2", "text": null},
        ]);
        let output = shown(run_asking("answer", Some(asked.clone())), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            reported_questions(&text),
            Some(("", vec!["scope: Which packages?", "2"])),
            "{text}"
        );

        let hostile = serde_json::json!([
            {"id": "\u{1b}[31mscope", "text": "\u{1b}[2Jcleared\nsecond line"},
        ]);
        let output = shown(run_asking("answer", Some(hostile)), &[]);
        assert!(!output.stdout.contains(&0x1b), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let (value, questions) = reported_questions(&text).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(value, "", "{text}");
        assert_eq!(questions.len(), 1, "{text}");
        assert!(
            questions[0].contains("scope: ")
                && questions[0].contains("cleared")
                && questions[0].contains("second line"),
            "{text}"
        );

        for questions in [Some(serde_json::Value::Null), None] {
            let output = shown(run_asking("answer", questions), &[]);
            let text = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                reported_questions(&text),
                Some(("unknown", vec![])),
                "{text}"
            );
        }

        let output = shown(run_asking("answer", Some(serde_json::json!([]))), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported_questions(&text), Some(("none", vec![])), "{text}");

        let output = shown(run_asking("external", Some(serde_json::Value::Null)), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported_questions(&text), None, "{text}");

        for questions in [asked, serde_json::Value::Null] {
            let output = shown(run_asking("answer", Some(questions.clone())), &["--json"]);
            assert_eq!(
                document(&output)["run"]["workflowProgress"]["wait"]["questions"],
                questions
            );
        }
    }

    /// `definition_run()` waiting on a wait of `kind` whose `failedChild` is `failed_child`,
    /// or that omits the member when it is `None`.
    fn run_failed_at_stage(
        kind: &str,
        failed_child: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut run = run_asking(kind, None);
        if let Some(failed_child) = failed_child {
            run["workflowProgress"]["wait"]["failedChild"] = failed_child;
        }
        run
    }

    /// The values of the human report's lines that start with the key `failed stage:`.
    fn reported_failed_stages(text: &str) -> Vec<&str> {
        text.lines()
            .filter_map(|line| line.strip_prefix("failed stage:"))
            .map(str::trim_start)
            .collect()
    }

    // Cloud show prints a waiting run's failed stage on one line, the stage's path, the
    // outcome and the failing node by its path with its state, phase and code when each is
    // reported; a null or absent failed child prints no such line; every value is escaped
    // so the line stays one line; an answer wait's questions still print whole; and --json
    // passes the member through as received.
    #[test]
    fn cloud_show_prints_the_failed_stage_of_a_waiting_run() {
        let failed = serde_json::json!({
            "outcome": "failed",
            "node": {"id": "draftPr", "role": "step"},
            "state": "failed",
            "phase": "execution",
            "code": "command_exit",
        });
        let output = shown(run_failed_at_stage("repair", Some(failed.clone())), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        let stages = reported_failed_stages(&text);
        assert_eq!(stages.len(), 1, "{text}");
        for fact in [
            "design.1.review",
            "failed",
            "design.1.review.draftPr",
            "execution",
            "command_exit",
        ] {
            assert!(stages[0].contains(fact), "{fact} missing from {text}");
        }

        let blocked = serde_json::json!({
            "outcome": "blocked",
            "node": {"id": "draftPr", "role": "step"},
            "state": "blocked",
            "phase": null,
            "code": null,
        });
        let output = shown(run_failed_at_stage("repair", Some(blocked)), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        let stages = reported_failed_stages(&text);
        assert_eq!(stages.len(), 1, "{text}");
        assert!(
            stages[0].contains("blocked") && stages[0].contains("design.1.review.draftPr"),
            "{text}"
        );
        assert!(
            !stages[0].contains("execution") && !stages[0].contains("command_exit"),
            "{text}"
        );

        for failed_child in [Some(serde_json::Value::Null), None] {
            let output = shown(run_failed_at_stage("repair", failed_child), &[]);
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(reported_failed_stages(&text).is_empty(), "{text}");
        }

        let mut hostile = failed.clone();
        hostile["outcome"] = serde_json::json!("\u{1b}[2Jcleared\nsecond line");
        let output = shown(run_failed_at_stage("repair", Some(hostile)), &[]);
        assert!(!output.stdout.contains(&0x1b), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let stages = reported_failed_stages(&text);
        assert_eq!(stages.len(), 1, "{text}");
        assert!(
            stages[0].contains("cleared")
                && stages[0].contains("second line")
                && stages[0].contains("design.1.review.draftPr"),
            "{text}"
        );

        let mut asking = run_failed_at_stage("answer", Some(failed.clone()));
        asking["workflowProgress"]["wait"]["questions"] =
            serde_json::json!([{"id": "scope", "text": "Which packages?"}]);
        let output = shown(asking, &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported_failed_stages(&text).len(), 1, "{text}");
        assert_eq!(
            reported_questions(&text),
            Some(("", vec!["scope: Which packages?"])),
            "{text}"
        );

        for failed_child in [failed, serde_json::Value::Null] {
            let output = shown(
                run_failed_at_stage("repair", Some(failed_child.clone())),
                &["--json"],
            );
            assert_eq!(
                document(&output)["run"]["workflowProgress"]["wait"]["failedChild"],
                failed_child
            );
        }
    }

    // Cloud show prints a rejected run's reason and validation facts beside its workflow
    // state, passes the rejection through under --json as received, and prints no
    // rejection for a run without one.
    #[test]
    fn cloud_show_prints_a_rejected_runs_reason_and_validation_facts() {
        let mut rejected = definition_run();
        rejected["state"] = serde_json::json!("rejected");
        rejected["rejection"] = workflow_validation_rejection();
        rejected["workflowState"] = serde_json::json!("exited");
        let output = shown(rejected.clone(), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported(&text, "workflow state"), Some("exited"), "{text}");
        assert_eq!(
            reported(&text, "reason"),
            Some("workflow_source_invalid"),
            "{text}"
        );
        for (label, value) in WORKFLOW_VALIDATION_FACTS {
            assert_eq!(reported(&text, label), Some(value), "{text}");
        }
        assert!(!text.contains("workflow_tree_publication"), "{text}");

        let output = shown(rejected.clone(), &["--json"]);
        assert_eq!(document(&output)["run"]["rejection"], rejected["rejection"]);

        let output = shown(definition_run(), &[]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            !text.lines().any(|line| line.starts_with("rejection")),
            "{text}"
        );
    }

    // Cloud show of an exited run whose claim is still held names the subject, the
    // `subject-settled` refusal a start for it reads, and the release command with the
    // run's ID, which finds the run itself; a released claim or a live run adds no release
    // command.
    #[test]
    fn cloud_show_says_how_to_release_an_exited_runs_held_claim() {
        let release = format!("useful workflow run release {RUN_ID}\n");
        let text = String::from_utf8(shown(definition_run(), &[]).stdout).unwrap();
        for fact in ["AUTO-7", "subject-settled", release.as_str()] {
            assert!(text.contains(fact), "{fact} missing from {text}");
        }

        let mut released = definition_run();
        released["subjectClaim"]["state"] = serde_json::json!("released");
        released["subjectClaim"]["releaseCause"] = serde_json::json!("exit");
        let mut running = definition_run();
        running["workflowState"] = serde_json::json!("running");
        for run in [released, running] {
            let text = String::from_utf8(shown(run, &[]).stdout).unwrap();
            assert!(!text.contains("workflow run release"), "{text}");
            assert!(!text.contains("subject-settled"), "{text}");
        }
    }

    const OWNER: &str = "prn_01k0z6r1w8f4jy2m7q9v3x5abd";
    const PERSONAL_POOL: &str = "rpl_01k0z6r1w8f4jy2m7q9v3x5abd";
    const LAST_SEEN: &str = "2026-08-10T11:40:00Z";

    /// A queued run its owner's trigger started, routed to her personal pool, whose only
    /// runner Cloud last saw at `LAST_SEEN`.
    fn queued_owned_run(waiting: serde_json::Value) -> serde_json::Value {
        let mut run = run_body_with_state("queued");
        run["owner"] = serde_json::json!(OWNER);
        run["routing"] = serde_json::json!({
            "policyVersion": 1, "rule": "owner_personal_pool",
            "pools": [{"id": PERSONAL_POOL, "name": "ada-laptop"}],
        });
        run["observation"] = serde_json::json!({
            "observedAt": "2026-08-10T12:05:00Z", "placement": null, "assignment": null,
            "lastTransition": null, "lastDecline": null, "waiting": waiting,
        });
        run
    }

    fn offline_since_last_seen() -> serde_json::Value {
        serde_json::json!({"reason": "runners_offline", "since": LAST_SEEN})
    }

    /// The value of the human report's `key: value` line, if it printed one.
    fn reported<'a>(text: &'a str, key: &str) -> Option<&'a str> {
        text.lines()
            .find_map(|line| line.trim_start().strip_prefix(key)?.strip_prefix(": "))
    }

    /// Asserts the report names the queued owned run's owner, rule, pool and, in words,
    /// that its runners are offline since `LAST_SEEN`.
    fn assert_reports_owned_route(text: &str) {
        assert_eq!(reported(text, "owner"), Some(OWNER), "{text}");
        let routing = reported(text, "routing").unwrap_or_else(|| panic!("{text}"));
        assert!(routing.contains("owner_personal_pool"), "{text}");
        let pools = reported(text, "pools").unwrap_or_else(|| panic!("{text}"));
        assert!(
            pools.contains(PERSONAL_POOL) && pools.contains("ada-laptop"),
            "{text}"
        );
        let waiting = reported(text, "waiting").unwrap_or_else(|| panic!("{text}"));
        assert!(waiting.contains(LAST_SEEN), "{text}");
        assert!(!waiting.contains("runners_offline"), "{text}");
    }

    #[test]
    fn cloud_show_reports_zero_and_nonzero_priorities() {
        let home = tempfile::tempdir().unwrap();
        let mut run = queued_owned_run(offline_since_last_seen());
        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(run.clone()), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported(&text, "priority"), Some("0"), "{text}");

        run["priority"] = serde_json::json!(3);
        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(run), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported(&text, "priority"), Some("3"), "{text}");
    }

    // SC-PLACEMENT-2: Cloud show names a run's owner, the rule that routed it, the pools it may
    // use and, while it is queued, what it waits for in words; it says when a run has no
    // owner or route, shows an unrecognized reason as given, and passes all three through
    // under --json as received.
    #[test]
    fn cloud_show_reports_a_runs_owner_route_and_what_it_waits_for() {
        let home = tempfile::tempdir().unwrap();
        let fixture = queued_owned_run(offline_since_last_seen());
        let (output, _) = show_in_cloud(
            RUN_ID,
            &["--json"],
            path_run_responses(fixture.clone()),
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let run = &document(&output)["run"];
        assert_eq!(run["owner"], fixture["owner"]);
        assert_eq!(run["routing"], fixture["routing"]);
        assert_eq!(
            run["observation"]["waiting"],
            fixture["observation"]["waiting"]
        );

        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(fixture), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_reports_owned_route(&String::from_utf8(output.stdout).unwrap());

        let mut unowned = queued_owned_run(serde_json::Value::Null);
        unowned["owner"] = serde_json::Value::Null;
        unowned["routing"] = serde_json::Value::Null;
        let (output, _) = show_in_cloud(
            RUN_ID,
            &["--json"],
            path_run_responses(unowned.clone()),
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let run = &document(&output)["run"];
        for field in ["owner", "routing"] {
            assert_eq!(run.get(field), Some(&serde_json::Value::Null), "{field}");
        }
        assert_eq!(
            run["observation"].get("waiting"),
            Some(&serde_json::Value::Null)
        );
        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(unowned), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported(&text, "owner"), Some("none"), "{text}");
        assert_eq!(reported(&text, "routing"), Some("none"), "{text}");
        assert_eq!(reported(&text, "waiting"), None, "{text}");

        let unrecognized = queued_owned_run(serde_json::json!({"reason": "runners_asleep"}));
        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(unrecognized), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported(&text, "waiting"), Some("runners_asleep"), "{text}");

        let cloud_busy = queued_owned_run(serde_json::json!({"reason": "cloud_busy"}));
        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(cloud_busy), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let waiting = reported(&text, "waiting").unwrap_or_else(|| panic!("{text}"));
        assert!(!waiting.contains("cloud_busy"), "{text}");
    }

    // Cloud show lists the other runs the run's runner holds, each with whether it is
    // working or waiting, and its JSON document carries `heldWith` as received; a run whose
    // observation has no `heldWith` lists none.
    #[test]
    fn cloud_show_lists_the_other_runs_its_runner_holds() {
        let home = tempfile::tempdir().unwrap();
        let mut held = run_body_with_state("running");
        held["observation"] = observation_held_with_two_runs();
        let (output, _) = show_in_cloud(
            RUN_ID,
            &["--json"],
            path_run_responses(held.clone()),
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            document(&output)["run"]["observation"]["heldWith"],
            held["observation"]["heldWith"]
        );

        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(held), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_reports_held_runs(&String::from_utf8(output.stdout).unwrap());

        let (output, _) = show_in_cloud(
            RUN_ID,
            &[],
            path_run_responses(queued_owned_run(offline_since_last_seen())),
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(reported_held_runs(&text), None, "{text}");
    }

    // `useful workflow run show` names the same owner, route and waiting reason.
    #[test]
    fn run_show_reports_a_runs_owner_route_and_what_it_waits_for() {
        let (server, _directory, credential_path) = prepared_run(path_run_responses(
            queued_owned_run(offline_since_last_seen()),
        ));
        let environment = deployment_environment(&server.api_url, &credential_path);
        let output = run_with_env(
            &[
                "workflow",
                "run",
                "show",
                RUN_ID,
                "--org",
                ORGANIZATION,
                "--allow-insecure-http",
            ],
            &environment,
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_reports_owned_route(&String::from_utf8(output.stdout).unwrap());
        server.finish();
    }

    // A run by `workflowPath` reads no deliveries and no controls, and the observations its
    // read leaves out are null, not absent.
    #[test]
    fn cloud_show_of_a_path_run_reads_no_deliveries_and_reports_unknown_fields_as_null() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = show_in_cloud(
            RUN_ID,
            &["--json"],
            path_run_responses(run_body()),
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            route(&requests[0]),
            format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
        );
        assert_eq!(route(&requests[1]), slack_messages_route());
        let shown = document(&output);
        for field in [
            "definition",
            "subjectClaim",
            "workflowState",
            "workflowOutcome",
            "workflowProgress",
            "exits",
        ] {
            let value = shown["run"].get(field);
            assert_eq!(value, Some(&serde_json::Value::Null), "{field}: {shown}");
        }
        assert_eq!(shown["deliveries"], serde_json::Value::Null);
        assert_eq!(shown["moreDeliveries"], false);
        assert_eq!(shown["controls"], serde_json::Value::Null);
        assert_eq!(shown["moreControls"], false);
        assert_eq!(shown["slackMessages"], serde_json::json!([]));
        assert_eq!(shown["moreSlackMessages"], false);

        let (output, _) = show_in_cloud(RUN_ID, &[], path_run_responses(run_body()), home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(RUN_ID));
        assert!(reported_list(&text, "slack messages").is_none(), "{text}");
    }

    /// The definition-backed run its runner withdrew: its attempt exited `withdrawn` with the
    /// outcome's state write and a confirmed claim release. The runner reports that exit as a
    /// `cancelled` finish Cloud did not ask for, so this fixture still reads `running`.
    fn withdrawn_run() -> serde_json::Value {
        let mut run = definition_run();
        run["state"] = serde_json::json!("running");
        run["workflowState"] = serde_json::json!("exited");
        run["workflowOutcome"] = serde_json::json!("withdrawn");
        run["exits"] = serde_json::json!([{
            "attemptNumber": 2,
            "workflowOutcome": "withdrawn",
            "mirror": [
                {"hook": "outcome", "at": "2026-08-10T12:05:02Z", "issue": "AUTO-7",
                 "action": {"kind": "state", "state": "Backlog", "binding": "withdrawnState"},
                 "outcome": "written"},
            ],
            "claimRelease": true,
        }]);
        run
    }

    fn server_error() -> Vec<u8> {
        problem_http_response(
            "500 Internal Server Error",
            serde_json::json!({
                "type": "https://api.usefulmachinery.com/problems/internal-server-error",
                "title": "Internal Server Error", "status": 500,
            }),
        )
    }

    // Cloud show of a definition-backed run reads the newest 100 of its controls after its
    // deliveries and passes them through under --json as Cloud sent them, a kind and state
    // this release does not name included, saying when older ones remain; it prints each
    // control's id, kind, state and outcome or code, says when there are none, prints a run's
    // cancellation mode, and is refused when the controls read fails, as when the deliveries
    // read does.
    #[test]
    fn cloud_show_lists_a_runs_controls_and_its_cancellation() {
        let home = tempfile::tempdir().unwrap();
        let controls = [
            run_control(
                "rct_01k0z6r1w8f4jy2m7q9v3x5abe",
                "pause",
                "queued",
                None,
                None,
            ),
            run_control(
                "rct_01k0z6r1w8f4jy2m7q9v3x5abd",
                "stop",
                "refused",
                None,
                Some("run_exited"),
            ),
            run_control(
                "rct_01k0z6r1w8f4jy2m7q9v3x5abc",
                "withdraw",
                "applied",
                Some("withdrawn"),
                None,
            ),
        ];
        let (output, requests) = show_in_cloud(
            RUN_ID,
            &["--json"],
            vec![
                run_response(withdrawn_run()),
                deliveries_response(false),
                controls_response(&controls, true),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(
            requests.get(2).map(|request| route(request)),
            Some(
                format!(
                    "GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/controls?limit=100"
                )
                .as_str()
            )
        );
        let listed = document(&output);
        assert_eq!(listed["run"]["state"], "running");
        assert_eq!(listed["run"]["workflowOutcome"], "withdrawn");
        assert_eq!(listed["run"]["exits"][0]["claimRelease"], true);
        assert_eq!(listed["controls"], serde_json::json!(controls));
        assert_eq!(listed["moreControls"], true);

        let (output, _) = show_in_cloud(
            RUN_ID,
            &[],
            vec![
                run_response(withdrawn_run()),
                deliveries_response(false),
                controls_response(&controls, true),
                empty_slack_messages(),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let (value, listed) = reported_list(&text, "controls").unwrap_or_else(|| panic!("{text}"));
        assert_eq!(value, "", "{text}");
        assert_eq!(listed.len(), 3, "{text}");
        for (line, facts) in listed.iter().zip([
            ["rct_01k0z6r1w8f4jy2m7q9v3x5abe", "pause", "queued"],
            [
                "rct_01k0z6r1w8f4jy2m7q9v3x5abd",
                "stop",
                "refused run_exited",
            ],
            [
                "rct_01k0z6r1w8f4jy2m7q9v3x5abc",
                "withdraw",
                "applied withdrawn",
            ],
        ]) {
            for fact in facts {
                assert!(line.contains(fact), "{fact} missing from {line}");
            }
        }
        assert_eq!(
            reported(&text, "older controls"),
            Some("not shown"),
            "{text}"
        );
        assert_eq!(
            reported_list(&text, "cancellation"),
            Some(("", vec!["none"])),
            "{text}"
        );
        let position = |label: &str| text.lines().position(|line| line.starts_with(label));
        assert!(position("exits:") < position("controls:"), "{text}");
        assert!(position("controls:") < position("deliveries:"), "{text}");

        let mut cancelling = definition_run();
        cancelling["state"] = serde_json::json!("cancelling");
        cancelling["cancellation"] = serde_json::json!({
            "mode": "graceful", "gracefulRequestId": CANCELLATION_ID, "forceRequestId": null,
        });
        let text = String::from_utf8(shown(cancelling, &[]).stdout).unwrap();
        assert_eq!(
            reported_list(&text, "cancellation"),
            Some((
                "",
                vec![
                    "mode: graceful",
                    &*format!("graceful request: {CANCELLATION_ID}"),
                    "force request: none",
                ]
            )),
            "{text}"
        );
        assert_eq!(
            reported_list(&text, "controls"),
            Some(("none", vec![])),
            "{text}"
        );
        let none = document(&shown(definition_run(), &["--json"]));
        assert_eq!(none["controls"], serde_json::json!([]));
        assert_eq!(none["moreControls"], false);

        let failed_deliveries = show_in_cloud(
            RUN_ID,
            &["--json"],
            vec![run_response(withdrawn_run()), server_error()],
            home.path(),
        )
        .0;
        let (failed_controls, _) = show_in_cloud(
            RUN_ID,
            &["--json"],
            vec![
                run_response(withdrawn_run()),
                deliveries_response(false),
                server_error(),
            ],
            home.path(),
        );
        let (failed_slack, _) = show_in_cloud(
            RUN_ID,
            &["--json"],
            vec![
                run_response(withdrawn_run()),
                deliveries_response(false),
                controls_response(&[], false),
                server_error(),
            ],
            home.path(),
        );
        assert_eq!(failed_slack.status.code(), failed_controls.status.code());
        let slack_refusal = document(&failed_slack);
        assert_eq!(slack_refusal["outcome"], "refused");
        assert_eq!(
            slack_refusal["diagnostics"],
            document(&failed_controls)["diagnostics"]
        );
        assert_eq!(
            slack_refusal.get("slackMessages"),
            Some(&serde_json::Value::Null)
        );
        let refused = document(&failed_controls);
        assert_eq!(refused["outcome"], "refused", "{refused}");
        assert!(refused["controls"].is_null(), "{refused}");
        assert_eq!(
            (
                failed_controls.status.code(),
                &refused["diagnostics"][0]["code"]
            ),
            (
                failed_deliveries.status.code(),
                &document(&failed_deliveries)["diagnostics"][0]["code"]
            )
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // An ID the home lacks is read in Cloud, and a run Cloud does not find is `run_not_found`,
    // naming the home and the organization, with no local run read.
    #[test]
    fn show_of_an_id_cloud_does_not_find_names_where_it_looked() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = show_in_cloud(
            RUN_ID,
            &["--json"],
            vec![problem_http_response(
                "404 Not Found",
                serde_json::json!({"type": "https://api.usefulmachinery.com/problems/not-found", "title": "Not Found", "status": 404}),
            )],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(
            route(&requests[0]),
            format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
        );
        let missed = document(&output);
        assert_eq!(missed["command"], "useful workflow run show", "{missed}");
        assert_eq!(missed["outcome"], "error", "{missed}");
        assert_eq!(missed["exitStatus"], 1);
        assert_eq!(missed["error"]["code"], "run_not_found", "{missed}");
        let message = missed["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(home.path().to_str().unwrap()) && message.contains(ORGANIZATION),
            "{message}"
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // Cloud release asks Cloud to release the run's current claim under one fresh key, sent
    // again when the response is lost, and reports the released claim.
    #[test]
    fn cloud_release_sends_one_keyed_claim_release_and_reports_the_claim() {
        let home = tempfile::tempdir().unwrap();
        let (output, requests) = in_cloud(
            "release",
            RUN_ID,
            &["--json"],
            vec![Vec::new(), released_claim()],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_eq!(
                route(request),
                format!("POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/claim-release")
            );
            assert_eq!(request.split("\r\n\r\n").nth(1), Some("{}"));
        }
        let key = header_value(&requests[0], "idempotency-key");
        assert!(!key.is_empty());
        assert_eq!(header_value(&requests[1], "idempotency-key"), key);
        let released = document(&output);
        assert_eq!(released["command"], "useful workflow run release");
        assert_eq!(released["outcome"], "released");
        assert_eq!(released["exitStatus"], 0);
        assert_eq!(released["runId"], RUN_ID);
        assert_eq!(released["claim"]["claimId"], CLAIM_ID);
        assert_eq!(released["claim"]["state"], "released");
        assert_eq!(released["claim"]["releaseCause"], "owner");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);

        let (output, requests) =
            in_cloud("release", RUN_ID, &[], vec![released_claim()], home.path());
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 1);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(CLAIM_ID) && text.contains("owner"), "{text}");
    }

    // A live run's claim, a changed claim, a reused key and a member's release are refused with
    // exit 1, and release without a session exits 3.
    #[test]
    fn cloud_release_refusals_name_their_cause() {
        let home = tempfile::tempdir().unwrap();
        for (response, code) in [
            (conflict("claim-live"), "claim_live"),
            (conflict("claim-changed"), "claim_changed"),
            (conflict("idempotency-conflict"), "idempotency_conflict"),
            (
                problem_http_response(
                    "403 Forbidden",
                    serde_json::json!({"type": "https://api.usefulmachinery.com/problems/forbidden", "title": "Forbidden", "status": 403}),
                ),
                "forbidden",
            ),
        ] {
            let (output, requests) = in_cloud(
                "release",
                RUN_ID,
                &["--json"],
                vec![response.clone()],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
            assert_eq!(requests.len(), 1);
            let refused = document(&output);
            assert_eq!(refused["outcome"], "refused", "{refused}");
            assert_eq!(refused["exitStatus"], 1);
            assert_eq!(refused["diagnostics"][0]["code"], code, "{refused}");

            let (output, _) = in_cloud("release", RUN_ID, &[], vec![response], home.path());
            assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
            assert!(output.stdout.is_empty());
            assert!(String::from_utf8(output.stderr).unwrap().contains(code));
        }
        let output = run(&[
            "workflow",
            "run",
            "release",
            RUN_ID,
            "--org",
            ORGANIZATION,
            "--json",
        ]);
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert_eq!(
            document(&output)["diagnostics"][0]["code"],
            "authentication_required"
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    const CONTROL_ID: &str = "rct_01k0z6r1w8f4jy2m7q9v3x5abc";
    const WAIT_SINCE: &str = "2026-08-10T12:03:00Z";

    /// The definition-backed run above while its current attempt waits on a `kind` wait, or
    /// runs without one for `None`.
    fn waiting_run(kind: Option<&str>) -> serde_json::Value {
        let mut run = definition_run();
        run["state"] = serde_json::json!("running");
        run["workflowState"] =
            serde_json::json!(if kind.is_some() { "waiting" } else { "running" });
        run["workflowOutcome"] = serde_json::Value::Null;
        run["exits"] = serde_json::json!([]);
        run["workflowProgress"]["wait"] = kind.map_or(serde_json::Value::Null, |kind| {
            serde_json::json!({"kind": kind, "since": WAIT_SINCE, "step": ["design", {"item": 1}, "review"]})
        });
        run
    }

    /// Cloud's `202` for an accepted control of `kind` carrying the request's members.
    fn accepted_control(kind: &str, request: &serde_json::Value) -> Vec<u8> {
        let member = |name: &str| {
            request
                .get(name)
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        };
        http_response_with_headers(
            "202 Accepted",
            Some("application/json"),
            &[
                ("Cache-Control", "private, no-store"),
                (
                    "Idempotency-Key",
                    api_test_support::REQUEST_IDEMPOTENCY_KEY_ECHO,
                ),
            ],
            &serde_json::to_vec(&serde_json::json!({
                "id": CONTROL_ID, "runId": RUN_ID, "attemptNumber": 2, "kind": kind,
                "wait": member("wait"), "answers": member("answers"), "notes": member("notes"),
                "before": member("before"), "reason": member("reason"),
                "state": "accepted", "code": null, "actionOutcome": null,
                "requestedBy": "prn_01k0z6r1w8f4jy2m7q9v3x5abc",
                "acceptedAt": "2026-08-10T12:05:00Z",
                "deliveredAt": null, "settledAt": null,
            }))
            .unwrap(),
        )
    }

    fn body(request: &str) -> serde_json::Value {
        serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap())
            .unwrap_or_else(|_| panic!("{request}"))
    }

    fn controls_route() -> String {
        format!("POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/controls")
    }

    // Answer of a run the home lacks reads the Cloud run, sends one control naming the run's
    // current wait under one fresh key, sent again when the response is lost, and reports the
    // accepted control; nothing under the `useful` home is read or written.
    #[test]
    fn cloud_answer_sends_the_runs_current_wait_under_one_key_and_reports_the_control() {
        let home = tempfile::tempdir().unwrap();
        let request = serde_json::json!({
            "kind": "answer",
            "wait": {"kind": "answer", "since": WAIT_SINCE},
            "answers": [{"question": "scope", "text": "Only the API"}],
        });
        let (output, requests) = in_cloud(
            "answer",
            RUN_ID,
            &["--question", "scope", "--text", "Only the API", "--json"],
            vec![
                run_response(waiting_run(Some("answer"))),
                Vec::new(),
                accepted_control("answer", &request),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 3);
        assert_eq!(
            route(&requests[0]),
            format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
        );
        for request_sent in &requests[1..] {
            assert_eq!(route(request_sent), controls_route());
            assert_eq!(body(request_sent), request);
        }
        let key = header_value(&requests[1], "idempotency-key");
        assert!(!key.is_empty());
        assert_eq!(header_value(&requests[2], "idempotency-key"), key);
        let accepted = document(&output);
        assert_eq!(accepted["command"], "useful workflow run answer");
        assert_eq!(accepted["outcome"], "accepted");
        assert_eq!(accepted["exitStatus"], 0);
        assert_eq!(accepted["organizationRef"], ORGANIZATION);
        assert_eq!(accepted["runId"], RUN_ID);
        assert_eq!(accepted["control"]["id"], CONTROL_ID);
        assert_eq!(accepted["control"]["state"], "accepted");
        assert_eq!(accepted["control"]["wait"], request["wait"]);
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);

        let (output, requests) = in_cloud(
            "answer",
            RUN_ID,
            &["--question", "scope", "--text", "Only the API"],
            vec![
                run_response(waiting_run(Some("answer"))),
                accepted_control("answer", &request),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 2);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains(CONTROL_ID) && text.contains("accepted"),
            "{text}"
        );
    }

    /// A run waiting on an answer whose wait lists `questions`.
    fn asking_run(questions: serde_json::Value) -> serde_json::Value {
        let mut run = waiting_run(Some("answer"));
        run["workflowProgress"]["wait"]["questions"] = questions;
        run
    }

    // Answer with no `--question` takes the one question the run read's wait lists, and sends `1`
    // when it lists none; with several listed it is refused `question_ambiguous` and sends nothing,
    // and `--record-only` is a usage error once the run is read.
    #[test]
    fn cloud_answer_without_a_question_takes_the_one_the_wait_lists() {
        let home = tempfile::tempdir().unwrap();
        let question = |id: &str| serde_json::json!({"id": id, "text": "Which scope?"});
        for (questions, sent) in [
            (serde_json::json!([question("scope")]), "scope"),
            (serde_json::Value::Null, "1"),
            (serde_json::json!([]), "1"),
        ] {
            let request = serde_json::json!({
                "kind": "answer",
                "wait": {"kind": "answer", "since": WAIT_SINCE},
                "answers": [{"question": sent, "text": "x"}],
            });
            let (output, requests) = in_cloud(
                "answer",
                RUN_ID,
                &["--text", "x", "--json"],
                vec![
                    run_response(asking_run(questions)),
                    accepted_control("answer", &request),
                ],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(0), "{sent}: {output:?}");
            assert_eq!(requests.len(), 2, "{sent}");
            assert_eq!(body(&requests[1]), request, "{sent}");
            assert_eq!(document(&output)["outcome"], "accepted");
        }

        let (output, requests) = in_cloud(
            "answer",
            RUN_ID,
            &["--text", "x", "--json"],
            vec![run_response(asking_run(serde_json::json!([
                question("scope"),
                question("name")
            ])))],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        let refused = document(&output);
        assert_eq!(refused["command"], "useful workflow run answer");
        assert_eq!(refused["outcome"], "refused", "{refused}");
        assert_eq!(refused["diagnostics"][0]["code"], "question_ambiguous");
        let message = refused["diagnostics"][0]["message"].as_str().unwrap();
        assert!(
            message.contains("scope") && message.contains("name"),
            "{message}"
        );

        let (output, requests) = in_cloud(
            "answer",
            RUN_ID,
            &["--text", "x", "--record-only"],
            vec![run_response(asking_run(serde_json::json!([question(
                "scope"
            )])))],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(requests.len(), 1);
        assert!(output.stdout.is_empty());
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // `cancel` of a Cloud run whose read carries a wait sends one `withdraw` control naming no wait
    // under one fresh key, sent again when the response is lost, and reports the accepted control;
    // with `--wait` it then reads the run until it is final and reports it under `run`. Nothing
    // under the `useful` home is read or written.
    #[test]
    fn cloud_cancel_of_a_waiting_run_sends_one_withdrawal_under_one_key() {
        let home = tempfile::tempdir().unwrap();
        let request = serde_json::json!({"kind": "withdraw"});
        let (output, requests) = in_cloud(
            "cancel",
            RUN_ID,
            &["--json"],
            vec![
                run_response(waiting_run(Some("answer"))),
                Vec::new(),
                accepted_control("withdraw", &request),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 3);
        assert_eq!(
            route(&requests[0]),
            format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
        );
        for request_sent in &requests[1..] {
            assert_eq!(route(request_sent), controls_route());
            assert_eq!(body(request_sent), request);
        }
        let key = header_value(&requests[1], "idempotency-key");
        assert!(!key.is_empty());
        assert_eq!(header_value(&requests[2], "idempotency-key"), key);
        let accepted = document(&output);
        assert_eq!(accepted["command"], "useful workflow run cancel");
        assert_eq!(accepted["outcome"], "accepted");
        assert_eq!(accepted["exitStatus"], 0);
        assert_eq!(accepted["organizationRef"], ORGANIZATION);
        assert_eq!(accepted["runId"], RUN_ID);
        assert_eq!(accepted["control"]["id"], CONTROL_ID);
        assert_eq!(accepted["control"]["kind"], "withdraw");
        assert_eq!(accepted["control"]["wait"], serde_json::Value::Null);
        assert!(accepted.get("run").is_none(), "{accepted}");

        let mut ended = waiting_run(None);
        ended["workflowState"] = serde_json::json!("exited");
        ended["workflowOutcome"] = serde_json::json!("withdrawn");
        ended["state"] = serde_json::json!("succeeded");
        let (output, requests) = in_cloud(
            "cancel",
            RUN_ID,
            &["--wait", "--idempotency-key", "withdraw-key", "--json"],
            vec![
                run_response(waiting_run(Some("answer"))),
                accepted_control("withdraw", &request),
                run_response(ended),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 3);
        assert_eq!(route(&requests[1]), controls_route());
        assert_eq!(
            header_value(&requests[1], "idempotency-key"),
            "withdraw-key"
        );
        assert_eq!(
            route(&requests[2]),
            format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
        );
        let accepted = document(&output);
        assert_eq!(accepted["command"], "useful workflow run cancel");
        assert_eq!(accepted["outcome"], "accepted", "{accepted}");
        assert_eq!(accepted["control"]["kind"], "withdraw");
        assert_eq!(accepted["run"]["state"], "succeeded", "{accepted}");
        assert_eq!(
            accepted["run"]["workflowOutcome"], "withdrawn",
            "{accepted}"
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // Approve, hand-back, retry (of a repair, host or credential wait) and unpause of a stop wait
    // name the current wait. Pause and unpause send `stop` and `lift`. A pause, an unpause without
    // a stop wait and a cancel that withdraws a waiting run name no wait. Pause skips the run read.
    #[test]
    fn cloud_control_leaves_send_their_kinds() {
        let home = tempfile::tempdir().unwrap();
        let wait = |kind: &str| serde_json::json!({"kind": kind, "since": WAIT_SINCE});
        for (leaf, args, waiting, request) in [
            (
                "approve",
                &[][..],
                Some("approval"),
                serde_json::json!({"kind": "approve", "wait": wait("approval")}),
            ),
            (
                "hand-back",
                &["--notes", "Split the migration"][..],
                Some("approval"),
                serde_json::json!({"kind": "hand_back", "wait": wait("approval"), "notes": "Split the migration"}),
            ),
            (
                "retry",
                &[][..],
                Some("repair"),
                serde_json::json!({"kind": "retry", "wait": wait("repair")}),
            ),
            (
                "retry",
                &[][..],
                Some("host"),
                serde_json::json!({"kind": "retry", "wait": wait("host")}),
            ),
            (
                "retry",
                &[][..],
                Some("credential"),
                serde_json::json!({"kind": "retry", "wait": wait("credential")}),
            ),
            (
                "unpause",
                &["--before", "review"][..],
                Some("stop"),
                serde_json::json!({"kind": "lift", "wait": wait("stop"), "before": "review"}),
            ),
            (
                "unpause",
                &[][..],
                None,
                serde_json::json!({"kind": "lift"}),
            ),
            (
                "pause",
                &["--before", "review", "--reason", "hold"][..],
                None,
                serde_json::json!({"kind": "stop", "before": "review", "reason": "hold"}),
            ),
            (
                "cancel",
                &[][..],
                Some("answer"),
                serde_json::json!({"kind": "withdraw"}),
            ),
        ] {
            let kind = request["kind"].as_str().unwrap();
            let unread = leaf == "pause";
            let mut responses = Vec::new();
            if !unread {
                responses.push(run_response(waiting_run(waiting)));
            }
            responses.push(accepted_control(kind, &request));
            let mut all = args.to_vec();
            all.push("--json");
            // Every control leaf finds its run under the home and then in Cloud.
            let (output, requests) = in_cloud(leaf, RUN_ID, &all, responses, home.path());
            assert_eq!(output.status.code(), Some(0), "{leaf}: {output:?}");
            let posted = requests.last().unwrap();
            assert_eq!(requests.len(), if unread { 1 } else { 2 }, "{leaf}");
            assert_eq!(route(posted), controls_route(), "{leaf}");
            assert_eq!(body(posted), request, "{leaf}");
            let accepted = document(&output);
            assert_eq!(accepted["command"], format!("useful workflow run {leaf}"));
            assert_eq!(accepted["outcome"], "accepted", "{leaf}");
            assert_eq!(accepted["control"]["kind"], kind, "{leaf}");
        }
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // Cloud's refusals exit 1 with their slugs, a run that does not wait on the leaf's kind is
    // refused before any control is sent, and an `approve` nobody is signed in to send finds no
    // run.
    #[test]
    fn cloud_control_refusals_name_their_cause() {
        let home = tempfile::tempdir().unwrap();
        let answer = ["--question", "scope", "--text", "Only the API", "--json"];
        for (response, code) in [
            (conflict("wait-not-current"), "wait_not_current"),
            (conflict("run-not-live"), "run_not_live"),
            (conflict("idempotency-conflict"), "idempotency_conflict"),
            (
                problem_http_response(
                    "422 Unprocessable Entity",
                    serde_json::json!({"type": "https://api.usefulmachinery.com/problems/control-too-large", "title": "Unprocessable Entity", "status": 422}),
                ),
                "control_too_large",
            ),
            (
                problem_http_response(
                    "404 Not Found",
                    serde_json::json!({"type": "https://api.usefulmachinery.com/problems/not-found", "title": "Not Found", "status": 404}),
                ),
                "not_found",
            ),
            (
                problem_http_response(
                    "410 Gone",
                    serde_json::json!({"type": "https://api.usefulmachinery.com/problems/a-retired-control", "title": "Gone", "status": 410}),
                ),
                "protocol_error",
            ),
        ] {
            let (output, requests) = in_cloud(
                "answer",
                RUN_ID,
                &answer,
                vec![run_response(waiting_run(Some("answer"))), response],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
            assert_eq!(requests.len(), 2, "{code}");
            assert_eq!(route(&requests[1]), controls_route());
            let refused = document(&output);
            assert_eq!(refused["outcome"], "refused", "{refused}");
            assert_eq!(refused["exitStatus"], 1);
            assert_eq!(refused["diagnostics"][0]["code"], code, "{refused}");
        }
        // A withdrawal Cloud refuses because no runner executes the run or its runner's
        // `useful` does not apply one is followed by the graceful cancellation request
        // under the same key, reported as that request is.
        let echo = api_test_support::REQUEST_IDEMPOTENCY_KEY_ECHO;
        for slug in ["control-unsupported", "run-not-live"] {
            let (output, requests) = in_cloud(
                "cancel",
                RUN_ID,
                &["--json"],
                vec![
                    run_response(waiting_run(Some("answer"))),
                    conflict(slug),
                    cancellation_response(
                        "202 Accepted",
                        echo,
                        cancellation_envelope("pending", "graceful", serde_json::Value::Null),
                    ),
                ],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(0), "{slug}: {output:?}");
            assert_eq!(requests.len(), 3, "{slug}");
            assert_eq!(route(&requests[1]), controls_route(), "{slug}");
            assert_eq!(
                route(&requests[2]),
                format!(
                    "POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/cancellation-requests"
                )
            );
            assert_eq!(body(&requests[2]), serde_json::json!({"mode": "graceful"}));
            assert_eq!(
                header_value(&requests[2], "idempotency-key"),
                header_value(&requests[1], "idempotency-key"),
                "{slug}"
            );
            let accepted = document(&output);
            assert_eq!(accepted["operation"], "cancel", "{accepted}");
            assert_eq!(accepted["outcome"], "accepted", "{accepted}");
            assert_eq!(accepted["cancellationRequest"]["id"], CANCELLATION_ID);
        }
        let (output, requests) = in_cloud(
            "cancel",
            RUN_ID,
            &["--json"],
            vec![
                run_response(waiting_run(Some("answer"))),
                conflict("idempotency-conflict"),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 2);
        let refused = document(&output);
        assert_eq!(refused["command"], "useful workflow run cancel");
        assert_eq!(refused["outcome"], "refused", "{refused}");
        assert_eq!(refused["exitStatus"], 1);
        assert_eq!(
            refused["diagnostics"][0]["code"], "idempotency_conflict",
            "{refused}"
        );
        for (waiting, code) in [
            (Some("approval"), "wait_kind_mismatch"),
            (None, "run_not_waiting"),
        ] {
            let (output, requests) = in_cloud(
                "answer",
                RUN_ID,
                &answer,
                vec![run_response(waiting_run(waiting))],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{code}: {output:?}");
            assert_eq!(requests.len(), 1, "{code}");
            assert_eq!(document(&output)["diagnostics"][0]["code"], code);
        }
        let (output, _) = in_cloud(
            "approve",
            RUN_ID,
            &[],
            vec![run_response(waiting_run(Some("answer")))],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("wait_kind_mismatch")
        );
        // With nobody signed in, Cloud is not asked and the run is not found, for a leaf
        // that reads the run and for `pause`, which sends its control unread.
        for (leaf, args) in [
            ("approve", &[][..]),
            ("pause", &["--before", "review", "--reason", "hold"][..]),
        ] {
            let server = ScriptedServer::respond(Vec::new());
            let credentials = private_credential_directory();
            let credential_path = credentials.path().join("credentials.json");
            let mut environment =
                deployment_environment(&server.api_url, credential_path.to_str().unwrap()).to_vec();
            environment.push(("USEFUL_HOME", home.path().to_str().unwrap()));
            let mut all = vec!["workflow", "run", leaf, RUN_ID, "--org", ORGANIZATION];
            all.extend_from_slice(args);
            all.extend(["--json", "--allow-insecure-http"]);
            let output = run_with_env(&all, &environment);
            assert_eq!(output.status.code(), Some(1), "{leaf}: {output:?}");
            let missed = document(&output);
            assert_eq!(missed["command"], format!("useful workflow run {leaf}"));
            assert_eq!(missed["outcome"], "refused", "{missed}");
            assert_eq!(missed["diagnostics"][0]["code"], "run_not_found");
            assert!(server.finish().is_empty(), "{leaf}");
        }
        // A `pause` whose control Cloud answers 404 is the lookup's miss.
        let (output, requests) = in_cloud(
            "pause",
            RUN_ID,
            &["--before", "review", "--reason", "hold", "--json"],
            vec![problem_http_response(
                "404 Not Found",
                serde_json::json!({"type": "https://api.usefulmachinery.com/problems/not-found", "title": "Not Found", "status": 404}),
            )],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(route(&requests[0]), controls_route());
        let missed = document(&output);
        assert_eq!(
            missed["diagnostics"][0]["code"], "run_not_found",
            "{missed}"
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    #[test]
    fn cloud_control_leaves_report_unnamed_conflicts_without_replaying() {
        let home = tempfile::tempdir().unwrap();
        let run_read = format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}");
        let release_route =
            format!("POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/claim-release");
        let control_route = controls_route();
        for (leaf, args, waiting, mutation) in [
            (
                "answer",
                &["--question", "scope", "--text", "Only the API"][..],
                Some("answer"),
                &control_route,
            ),
            ("approve", &[][..], Some("approval"), &control_route),
            (
                "hand-back",
                &["--notes", "Split the migration"][..],
                Some("approval"),
                &control_route,
            ),
            ("retry", &[][..], Some("repair"), &control_route),
            ("unpause", &[][..], Some("stop"), &control_route),
            (
                "pause",
                &["--before", "review", "--reason", "hold"][..],
                None,
                &control_route,
            ),
            ("cancel", &[][..], Some("answer"), &control_route),
            ("release", &[][..], None, &release_route),
        ] {
            let mut responses = Vec::new();
            let mut expected_routes = Vec::new();
            if let Some(waiting) = waiting {
                responses.push(run_response(waiting_run(Some(waiting))));
                expected_routes.push(run_read.as_str());
            }
            responses.push(conflict("future-conflict"));
            expected_routes.push(mutation.as_str());
            let (output, requests) = in_cloud(
                leaf,
                RUN_ID,
                &[args, &["--json"]].concat(),
                responses,
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{leaf}: {output:?}");
            let result = document(&output);
            assert_eq!(result["command"], format!("useful workflow run {leaf}"));
            assert_eq!(result["outcome"], "refused", "{leaf}: {result}");
            assert_eq!(
                result["diagnostics"][0]["code"], "conflict",
                "{leaf}: {result}"
            );
            assert_eq!(
                requests
                    .iter()
                    .map(|request| route(request))
                    .collect::<Vec<_>>(),
                expected_routes,
                "{leaf}"
            );
        }
    }

    // `cancel` of a Cloud run whose read carries no wait sends one graceful cancellation request
    // and prints the document of the cancellation; an accepted request and one Cloud resolved
    // `already_terminal` are each reported with the receipt, a run Cloud does not have is the
    // lookup's miss, and nothing under the `useful` home is read or written.
    #[test]
    fn cloud_cancel_of_a_run_that_does_not_wait_sends_one_graceful_request() {
        let home = tempfile::tempdir().unwrap();
        let echo = api_test_support::REQUEST_IDEMPOTENCY_KEY_ECHO;
        for (status, envelope) in [
            (
                "202 Accepted",
                cancellation_envelope("pending", "graceful", serde_json::Value::Null),
            ),
            (
                "200 OK",
                cancellation_envelope("resolved", "graceful", run_body_with_state("succeeded")),
            ),
        ] {
            let (output, requests) = in_cloud(
                "cancel",
                RUN_ID,
                &["--json"],
                vec![
                    run_response(waiting_run(None)),
                    cancellation_response(status, echo, envelope.clone()),
                ],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(0), "{status}: {output:?}");
            assert_eq!(requests.len(), 2, "{status}");
            assert_eq!(
                route(&requests[0]),
                format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
            );
            assert_eq!(
                route(&requests[1]),
                format!(
                    "POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/cancellation-requests"
                )
            );
            assert_eq!(body(&requests[1]), serde_json::json!({"mode": "graceful"}));
            assert!(!header_value(&requests[1], "idempotency-key").is_empty());
            let accepted = document(&output);
            assert_eq!(accepted["operation"], "cancel", "{accepted}");
            assert_eq!(accepted["outcome"], "accepted", "{accepted}");
            assert_eq!(accepted["organizationRef"], ORGANIZATION);
            assert_eq!(accepted["runId"], RUN_ID);
            assert_eq!(accepted["cancellationRequest"]["id"], CANCELLATION_ID);
            assert_eq!(
                accepted["cancellationRequest"]["state"],
                envelope["request"]["state"]
            );
            assert_eq!(accepted["error"], serde_json::Value::Null);
        }

        let (output, requests) = in_cloud(
            "cancel",
            RUN_ID,
            &["--json"],
            vec![problem_http_response(
                "404 Not Found",
                serde_json::json!({"type": "https://api.usefulmachinery.com/problems/not-found", "title": "Not Found", "status": 404}),
            )],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        let missed = document(&output);
        assert_eq!(missed["command"], "useful workflow run cancel");
        assert_eq!(missed["outcome"], "refused", "{missed}");
        assert_eq!(missed["diagnostics"][0]["code"], "run_not_found");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    #[test]
    fn cloud_cancel_with_force_warns_about_the_unreachable_runner_before_requesting() {
        let home = tempfile::tempdir().unwrap();
        let key = "force-key";
        let (output, requests) = in_cloud(
            "cancel",
            RUN_ID,
            &["--force", "--idempotency-key", key, "--json"],
            vec![
                run_response(run_with_unreachable_runner()),
                cancellation_response(
                    "202 Accepted",
                    key,
                    cancellation_envelope("pending", "force", serde_json::Value::Null),
                ),
            ],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(requests.len(), 2);
        assert_eq!(
            route(&requests[0]),
            format!("GET /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}")
        );
        assert_eq!(
            route(&requests[1]),
            format!(
                "POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/cancellation-requests"
            )
        );
        assert_eq!(body(&requests[1]), serde_json::json!({"mode": "force"}));
        assert_eq!(header_value(&requests[1], "idempotency-key"), key);
        let warning = String::from_utf8_lossy(&output.stderr);
        assert!(
            warning.lines().any(|line| {
                line.contains("runner-b")
                    && line.contains("unreachable")
                    && line.contains(RUNNER_UNREACHABLE_SINCE)
            }),
            "{warning}"
        );
        let accepted = document(&output);
        assert_eq!(accepted["operation"], "cancel", "{accepted}");
        assert_eq!(accepted["outcome"], "accepted", "{accepted}");
        assert_eq!(accepted["cancellationRequest"]["mode"], "force");

        let not_found = || {
            problem_http_response(
                "404 Not Found",
                serde_json::json!({"type": "https://api.usefulmachinery.com/problems/not-found", "title": "Not Found", "status": 404}),
            )
        };
        for read in [not_found(), Vec::new()] {
            let (output, requests) = in_cloud(
                "cancel",
                RUN_ID,
                &["--force", "--json"],
                vec![read, not_found()],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert_eq!(requests.len(), 2);
            assert_eq!(body(&requests[1]), serde_json::json!({"mode": "force"}));
            let missed = document(&output);
            assert_eq!(missed["command"], "useful workflow run cancel");
            assert_eq!(
                missed["diagnostics"][0]["code"], "run_not_found",
                "{missed}"
            );
        }
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // A leaf that reads a run whose creation Cloud refused reports `creation_rejected`,
    // and a control leaf sends no control for it.
    #[test]
    fn cloud_leaves_report_a_refused_creation_as_creation_rejected() {
        let home = tempfile::tempdir().unwrap();
        for leaf in ["show", "answer"] {
            let rejected = http_response_with_headers(
                "409 Conflict",
                Some("application/problem+json"),
                &[("Cache-Control", "private, no-store")],
                &serde_json::to_vec(&serde_json::json!({
                    "type": "https://api.usefulmachinery.com/problems/run-creation-rejected",
                    "title": "Run creation rejected",
                    "status": 409
                }))
                .unwrap(),
            );
            let (output, requests) = if leaf == "show" {
                show_in_cloud(RUN_ID, &["--json"], vec![rejected], home.path())
            } else {
                in_cloud(
                    leaf,
                    RUN_ID,
                    &["--question", "scope", "--text", "Only the API", "--json"],
                    vec![rejected],
                    home.path(),
                )
            };
            assert_eq!(output.status.code(), Some(1), "{leaf}: {output:?}");
            assert_eq!(requests.len(), 1, "{leaf}");
            let refused = document(&output);
            assert_eq!(refused["outcome"], "refused", "{leaf}: {refused}");
            assert_eq!(refused["exitStatus"], 1, "{leaf}");
            assert_eq!(
                refused["diagnostics"][0]["code"], "creation_rejected",
                "{leaf}: {refused}"
            );
        }
    }

    // Default retry continues an ended run or takes a running run from its unreachable runner.
    #[test]
    fn cloud_retry_continues_an_ended_run_from_its_position_or_refuses() {
        let home = tempfile::tempdir().unwrap();
        let ended = |state: &str, position: serde_json::Value| {
            let mut run = definition_run();
            run["state"] = serde_json::json!(state);
            run["workflowProgress"]["position"] = position;
            run["workflowProgress"]["wait"] = serde_json::Value::Null;
            run_response(run)
        };
        for (state, position, code) in [
            (
                "failed",
                serde_json::json!([]),
                "continuation_step_required",
            ),
            (
                "succeeded",
                serde_json::json!(["build"]),
                "latest_attempt_succeeded",
            ),
        ] {
            let (output, requests) = in_cloud(
                "retry",
                RUN_ID,
                &["--json"],
                vec![ended(state, position)],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{state}: {output:?}");
            assert_eq!(requests.len(), 1, "{state}");
            let refused = document(&output);
            assert_eq!(refused["command"], "useful workflow run retry", "{refused}");
            assert_eq!(refused["diagnostics"][0]["code"], code, "{refused}");
        }
        let mut connected = waiting_run(None);
        connected["observation"] = observation_held_with_two_runs();
        let (output, requests) = in_cloud(
            "retry",
            RUN_ID,
            &["--json"],
            vec![run_response(connected)],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        assert_eq!(
            document(&output)["diagnostics"][0]["code"],
            "run_not_waiting"
        );

        // A run whose runner never reported the end of its wait, the runner lost or the run
        // ended by Cloud, still reads that wait in its last progress report; it is an ended
        // run all the same, continued from its position with no control sent.
        for read in [
            "show-failed-at-build",
            "show-failed-waiting-at-build",
            "show-unreachable-at-build",
        ] {
            let (output, requests) = super::continuation_command_tests::execute_with_env(
                &[read, "submitted"],
                &[
                    "workflow",
                    "run",
                    "retry",
                    RUN_ID,
                    "--org",
                    ORGANIZATION,
                    "--json",
                    "--allow-insecure-http",
                ],
                &[("USEFUL_HOME", home.path().to_str().unwrap())],
            );
            assert_eq!(output.status.code(), Some(0), "{read}: {output:?}");
            assert_eq!(requests.len(), 2, "{read}");
            assert_eq!(
                route(&requests[1]),
                format!(
                    "POST /api/v1/organizations/{ORGANIZATION}/runs/{RUN_ID}/continuation-requests"
                ),
                "{read}"
            );
            assert_eq!(
                body(&requests[1]),
                serde_json::json!({"fromSteps": ["build"], "definition": "inherited"}),
                "{read}"
            );
            let accepted = document(&output);
            assert_eq!(accepted["operation"], "continue", "{read}: {accepted}");
            assert_eq!(accepted["outcome"], "accepted", "{read}: {accepted}");
        }

        for local in [
            &["--execution-root", "."][..],
            &["--agent-profiles", "profiles.json"][..],
            &["--from", "build", "--workflow", "repair.yaml"][..],
        ] {
            let (output, requests) = in_cloud("retry", RUN_ID, local, Vec::new(), home.path());
            assert_eq!(output.status.code(), Some(2), "{local:?}: {output:?}");
            assert!(output.stdout.is_empty(), "{local:?}");
            assert!(requests.is_empty(), "{local:?}");
        }
        // `resume` of a Cloud run continues it under its own definition, so a replacement
        // workflow or another execution root is refused, never dropped.
        for local in [
            &["--workflow", "repair.yaml"][..],
            &["--execution-root", "."][..],
        ] {
            let (output, requests) = in_cloud("resume", RUN_ID, local, Vec::new(), home.path());
            assert_eq!(output.status.code(), Some(2), "{local:?}: {output:?}");
            assert!(output.stdout.is_empty(), "{local:?}");
            assert!(requests.is_empty(), "{local:?}");
        }
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    // `show` and `release` of an ID the home holds read and change the local run and send nothing,
    // with `--org` given and a session stored: `release` refuses the waiting run `run_live`, naming
    // the verbs its state takes, and records `control.release` once the run has ended.
    #[test]
    fn show_and_release_act_on_a_run_the_home_holds_and_ask_no_cloud() {
        let published = super::super::workflow_run_control::PublishedWaitTree::new();
        let (directory, id, terminal) = published.run("blocked");
        assert_eq!(terminal["wait"]["kind"], "answer", "{terminal}");
        let before = std::fs::read(directory.join("run.json")).unwrap();
        let controls = |directory: &std::path::Path| {
            std::fs::read_dir(directory.join("controls")).map_or(0, |entries| entries.count())
        };
        let controls_before = controls(&directory);
        let home = std::path::Path::new(published.home.path());

        let (output, requests) = show_in_cloud(&id, &["--json"], Vec::new(), home);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(requests.is_empty(), "{requests:?}");
        let shown = document(&output);
        assert_eq!(shown["command"], "useful workflow run show", "{shown}");
        assert_eq!(shown["outcome"], "shown", "{shown}");
        assert_eq!(shown["runDirectory"], directory.to_str().unwrap());
        assert_eq!(shown["record"]["id"], id.as_str());
        assert!(shown.get("deployment").is_none(), "{shown}");

        let (output, requests) = in_cloud("release", &id, &["--json"], Vec::new(), home);
        assert!(requests.is_empty(), "{requests:?}");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let refused = document(&output);
        assert_eq!(refused["command"], "useful workflow run release");
        assert_eq!(refused["diagnostics"][0]["code"], "run_live", "{refused}");
        assert_eq!(refused["runDirectory"], directory.to_str().unwrap());
        let message = refused["diagnostics"][0]["message"].as_str().unwrap();
        for verb in ["answer", "cancel"] {
            assert!(message.contains(verb), "{verb} missing from {message}");
        }
        assert_eq!(std::fs::read(directory.join("run.json")).unwrap(), before);
        assert_eq!(controls(&directory), controls_before);

        let home_arg = Some(&published.home);
        assert_eq!(
            super::super::workflow_run_control::run_control(home_arg, "cancel", &id, &[])
                .status
                .code(),
            Some(0)
        );
        let (output, requests) = in_cloud("release", &id, &["--json"], Vec::new(), home);
        assert!(requests.is_empty(), "{requests:?}");
        let released = super::super::workflow_run_control::recorded_as(
            &output, "release", "recorded", &directory,
        );
        assert_eq!(
            released["control"]["event"], "control.release",
            "{released}"
        );
    }

    // A control verb given a Cloud run in a state it does not apply in is refused before
    // anything is sent, keeping its code, with a message naming the verbs the run's state
    // takes there.
    #[test]
    fn cloud_control_refused_for_the_runs_state_names_the_verbs_that_apply() {
        let home = tempfile::tempdir().unwrap();
        for (leaf, args, waiting, code, verbs) in [
            (
                "answer",
                &["--text", "x", "--json"][..],
                Some("approval"),
                "wait_kind_mismatch",
                &["approve", "hand-back"][..],
            ),
            (
                "approve",
                &["--json"][..],
                None,
                "run_not_waiting",
                &["pause", "cancel"][..],
            ),
        ] {
            let (output, requests) = in_cloud(
                leaf,
                RUN_ID,
                args,
                vec![run_response(waiting_run(waiting))],
                home.path(),
            );
            assert_eq!(output.status.code(), Some(1), "{leaf}: {output:?}");
            assert_eq!(requests.len(), 1, "{leaf}");
            let refused = document(&output);
            assert_eq!(refused["command"], format!("useful workflow run {leaf}"));
            assert_eq!(refused["diagnostics"][0]["code"], code, "{refused}");
            let message = refused["diagnostics"][0]["message"].as_str().unwrap();
            for verb in verbs {
                assert!(
                    message.contains(verb),
                    "{leaf}: {verb} missing from {message}"
                );
            }
            assert!(!message.contains("interrupt"), "{leaf}: {message}");
        }
        // A run that ended at a wait whose end no runner reported still reads the wait in its
        // last progress report: it has ended, and no control is sent for that wait.
        let mut ended = definition_run();
        ended["state"] = serde_json::json!("failed");
        ended["workflowProgress"]["wait"]["kind"] = serde_json::json!("approval");
        let (output, requests) = in_cloud(
            "approve",
            RUN_ID,
            &["--json"],
            vec![run_response(ended)],
            home.path(),
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(requests.len(), 1);
        let refused = document(&output);
        assert_eq!(
            refused["diagnostics"][0]["code"], "run_not_waiting",
            "{refused}"
        );
        let message = refused["diagnostics"][0]["message"].as_str().unwrap();
        assert!(message.contains("release"), "{message}");
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }
}
