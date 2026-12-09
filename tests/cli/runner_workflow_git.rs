use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{FileTypeExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::sync::oneshot;
use useful_test_support::split_request;
use useful_test_support::watchdog::host_scaled_watchdog;

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, cloud_frame, source_response,
    wait_for_step_pid, wire_time,
};
use super::gateway::{GIT_SOURCE_TOKEN, GitSourceServer, RunnerHttpReply};
use super::poll_until;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_source::serve;
use super::runner_tree_handover::{apply_wait_event_numbered, assignment_numbered};
use super::runner_tree_wait::wait_for_wait;
use super::runner_work_root::{
    ATTEMPT, assignment_directory, finish_single_with_delivered_artifact, retained_workspace_report,
};
use super::workflow_run::git;

const ISSUE: &[u8] = b"/v1/runner/workflow-git-credentials";
const REVOKE: &[u8] = b"/v1/runner/workflow-git-credentials/revoke";
const CANONICAL_GITLAB: &str = "https://gitlab.com/group/sub/project.git";
const HELPER: &str = "workflow-git-credential";
const SOCKET: &str = "workflow-git.sock";
const TOKEN_PREFIX: &str = "fixture-workflow-token-";

const GIT_FILL: &str = r#"
    set -eu
    origin=$(git remote get-url origin)
    protocol=${origin%%:*}
    host=${origin#*://}
    host=${host%%/*}
    path=${origin#*://}
    path=${path#*/}
    export GIT_TERMINAL_PROMPT=0
    fill() {
        printf 'protocol=%s\nhost=%s\npath=%s\n\n' "$protocol" "$host" "$1" |
            git credential fill
    }
"#;

const CONTINUATION_STEP: &str = r#"
    set -eu
    git remote get-url origin >> "$3"
    if test -f edit.txt; then
        test "$(cat edit.txt)" = retained
        printf continued >> edit.txt
        exit 0
    fi
    printf retained > edit.txt
    exit 75
"#;

#[derive(Clone, Copy)]
enum Provider {
    GitHub,
    GitLab,
}

#[derive(Clone)]
struct Broker {
    origin: String,
    provider: Provider,
    lifetime: time::Duration,
    refuse_revocation: bool,
    requests: Arc<Mutex<Requests>>,
}

#[derive(Default)]
struct Requests {
    issues: Vec<Issuance>,
    revokes: Vec<Value>,
}

struct Issuance {
    request: Value,
    token: String,
    expires_at: String,
}

impl Broker {
    fn new(server: &GitSourceServer, provider: Provider) -> Self {
        Self {
            origin: server.url("/workflow.git"),
            provider,
            lifetime: time::Duration::hours(1),
            refuse_revocation: false,
            requests: Arc::new(Mutex::new(Requests::default())),
        }
    }

    fn credential(&self, assignment: &Value, token: &str, expires_at: &str) -> Vec<u8> {
        let mut answer = json!({
            "schemaVersion": 1,
            "repositoryUrl": self.origin,
            "token": token,
            "expiresAt": expires_at,
        });
        if let Provider::GitLab = self.provider {
            let path = relay_path(assignment);
            answer["repositoryUrl"] = CANONICAL_GITLAB.into();
            answer["readUrl"] = format!(
                "{}{path}",
                self.origin.strip_suffix("/workflow.git").unwrap()
            )
            .into();
        }
        source_response("200 OK", answer)
    }

    fn answer(&self, route: &[u8], request: &[u8]) -> Option<RunnerHttpReply> {
        let (_, body) = split_request(request).unwrap();
        let body = || serde_json::from_slice::<Value>(body).unwrap();
        let answer = match route {
            b"/v1/runner/source-credentials" => self.credential(
                &body()["assignmentId"],
                GIT_SOURCE_TOKEN,
                &wire_time(time::Duration::hours(1)),
            ),
            b"/v1/runner/source-credentials/revoke" => {
                source_response("204 No Content", Value::Null)
            }
            ISSUE => {
                let request = body();
                let mut requests = self.requests.lock().unwrap();
                let number = requests.issues.len() + 1;
                let token = match self.provider {
                    Provider::GitHub => format!("{TOKEN_PREFIX}{number}"),
                    Provider::GitLab => format!("grg_fixture-workflow-token-{number}"),
                };
                let expires_at = wire_time(self.lifetime);
                let answer = self.credential(&request["assignmentId"], &token, &expires_at);
                requests.issues.push(Issuance {
                    request,
                    token,
                    expires_at,
                });
                answer
            }
            REVOKE => {
                let mut requests = self.requests.lock().unwrap();
                let revoke = body();
                let (index, issuance) = requests
                    .issues
                    .iter()
                    .enumerate()
                    .find(|(_, issue)| {
                        revoke["assignmentId"] == issue.request["assignmentId"]
                            && revoke["token"] == issue.token
                    })
                    .unwrap();
                let number = index + 1;
                let answer = match (self.provider, self.refuse_revocation) {
                    (_, true) => source_response("503 Service Unavailable", Value::Null),
                    (Provider::GitLab, false) => source_response("204 No Content", Value::Null),
                    (Provider::GitHub, false) => source_response(
                        "200 OK",
                        json!({
                            "schemaVersion": 1,
                            "issuanceId": format!("gti_{number:026}"),
                            "outcome": "revoked",
                            "providerExpiresAt": issuance.expires_at,
                        }),
                    ),
                };
                requests.revokes.push(revoke);
                answer
            }
            _ => return None,
        };
        Some(answer.into())
    }

    async fn connect(&self) -> AssignmentSession {
        let broker = self.clone();
        AssignmentSession::connect(
            None,
            None,
            move |route, request| broker.answer(route, request),
            &[],
        )
        .await
    }

    fn assert_requests(&self, boot_id: &Value, assignments: &[&Value]) {
        let requests = self.requests.lock().unwrap();
        assert_eq!(requests.issues.len(), assignments.len());
        assert_eq!(requests.revokes.len(), assignments.len());
        let actual: BTreeSet<_> = requests
            .revokes
            .iter()
            .map(|request| {
                assert_eq!(request["bootId"], *boot_id, "{request}");
                (
                    request["assignmentId"].as_str().unwrap(),
                    request["token"].as_str().unwrap(),
                )
            })
            .collect();
        let expected: BTreeSet<_> = requests
            .issues
            .iter()
            .zip(assignments)
            .map(|(issuance, assignment)| {
                let request = &issuance.request;
                assert_eq!(request["bootId"], *boot_id, "{request}");
                assert_eq!(request["assignmentId"], **assignment, "{request}");
                (assignment.as_str().unwrap(), issuance.token.as_str())
            })
            .collect();
        assert_eq!(actual, expected);
    }
}

fn assignment(offer: &Value) -> &Value {
    &offer["payload"]["assignmentId"]
}

fn relay_path(assignment: &Value) -> String {
    format!(
        "/v1/runner/git-read/{}/repository.git",
        assignment.as_str().unwrap()
    )
}

fn socket_alias_for(private: &Path) -> PathBuf {
    let helper = fs::read_to_string(private.join(HELPER)).unwrap();
    let aliases: Vec<_> = fs::read_dir("/tmp")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .as_encoded_bytes()
                .starts_with(b".szg-")
                && fs::read_link(path.join("private")).is_ok_and(|target| target == private)
                && helper.contains(path.join("private").join(SOCKET).to_str().unwrap())
        })
        .collect();
    let [alias] = aliases.as_slice() else {
        panic!("expected one alias for {private:?}: {aliases:?}")
    };
    alias.clone()
}

async fn retained(
    session: &mut AssignmentSession,
    offer: &Value,
    reason: &str,
) -> (Value, PathBuf) {
    let (report, workspace) = retained_workspace_report(session, offer).await;
    assert!(workspace.is_dir(), "{report}");
    let marker = fs::read_to_string(assignment_directory(session, offer).join(ATTEMPT)).unwrap();
    assert!(
        marker
            .lines()
            .any(|line| line == format!("disposition={reason}")),
        "{marker}"
    );
    (report, workspace)
}

fn assert_password(output: &str, token: &str) {
    assert!(
        output
            .lines()
            .any(|line| line.strip_prefix("password=") == Some(token)),
        "the fill did not return the assignment's fixture token"
    );
}

#[tokio::test]
async fn each_assignment_fills_only_its_origin_and_destroys_its_git_credentials() {
    let fixture = AssignmentFixture::with_command_step(
        true,
        Source::Available,
        &format!(
            r#"{GIT_FILL}
            fill "$path" > "$3"
            if fill "$path.other" > "$3.wrong"; then exit 61; fi
            if printf 'protocol=%s\nhost=%s\npath=%s\nmalformed\n\n' "$protocol" "$host" "$path" |
                git credential fill > "$3.extra"; then exit 62; fi
            helper=$(git config --local --get "credential.$origin.helper")
            printf 'protocol=%s\nhost=%s\npath=%s\npath=%s\n\n' "$protocol" "$host" "$path" "$path" |
                sh -c "${{helper#!}} get" > "$3.duplicate"
            printf '%s\n' "$$" > "$1"
            read -r release < "$2"
        "#
        ),
    );
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    let mut next = assignment_numbered(&fixture.offer, 20);
    next["payload"]["runId"] = "run_00000000000000000000000020".into();

    for (index, (offer, prepare)) in [(&fixture.offer, 1), (&next, 21)].into_iter().enumerate() {
        session
            .prepare_numbered(offer, time::Duration::minutes(15), prepare)
            .await;
        session.expect(offer, "assignment_accepted").await;
        let directory = assignment_directory(&session, offer);
        let private = directory.join("private");
        let helper = private.join(HELPER);
        let socket = private.join(SOCKET);
        let token = format!("{TOKEN_PREFIX}{}", index + 1);
        assert!(!socket.exists());
        let alias = socket_alias_for(&private);
        assert_eq!(broker.requests.lock().unwrap().issues.len(), index);
        session.authorize_start(offer, prepare + 1).await;
        let pid_witness = fixture.step_pids.clone();
        tokio::task::spawn_blocking(move || super::assignment::wait_for_step_pid(&pid_witness))
            .await
            .unwrap();
        assert!(
            fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert_password(&fs::read_to_string(&fixture.written).unwrap(), &token);
        // The token is issued and the step still holds it: neither file may carry it.
        for file in [directory.join("workspace/.git/config"), helper.clone()] {
            assert!(
                !fs::read_to_string(&file).unwrap().contains(&token),
                "{file:?} contains the token"
            );
        }
        assert_eq!(
            fs::read(fixture.written.with_extension("wrong")).unwrap(),
            b""
        );
        assert_eq!(
            fs::read(fixture.written.with_extension("extra")).unwrap(),
            b""
        );
        assert_eq!(
            fs::read(fixture.written.with_extension("duplicate")).unwrap(),
            b""
        );
        fixture.release_step();
        session.finish(offer, "succeeded").await;
        session.wait_for_idle().await;
        for path in [&helper, &socket, &alias] {
            assert!(!path.exists(), "{path:?} survived teardown");
        }
        fs::remove_file(&fixture.step_pids).unwrap();
    }

    broker.assert_requests(
        &session.hello["bootId"],
        &[assignment(&fixture.offer), assignment(&next)],
    );
}

fn live_git_paths(session: &AssignmentSession, offer: &Value) -> [PathBuf; 3] {
    let private = assignment_directory(session, offer).join("private");
    let helper = private.join(HELPER);
    let socket = private.join(SOCKET);
    assert!(helper.is_file(), "expected a helper at {helper:?}");
    assert!(
        fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket()
    );
    let alias = socket_alias_for(&private);
    [helper, socket, alias]
}

async fn finish_workflow_git_wait(
    session: &mut AssignmentSession,
    offer: &Value,
    wait: &Value,
    number: u64,
) {
    apply_wait_event_numbered(session, offer, wait, number).await;
    let finished = session.finish_tree(offer, "succeeded").await;
    assert_eq!(finished["payload"]["chosenOutcome"], "landed", "{finished}");
    let retained = session.expect(offer, "workspace_retention_report").await;
    assert_eq!(retained["payload"]["state"], "retained", "{retained}");
}

#[tokio::test]
async fn ending_one_assignment_preserves_another_held_assignments_git_credentials() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let root = br#"schemaVersion: 1
name: heldWorkflowGit
environmentPassthrough: [WORKFLOW_GIT_TEST_OUTPUT]
outcomes: [landed, failed]
steps:
  prepare:
    kind: workflow
    workflow: fill.yaml
    on:
      succeeded:
        wait: external
        then: finish
        rule: {source: cloud, event: run.ended, where: 'event.runId == "run_01k0z6r1w8f4jy2m7q9v3x5abt" and event.outcome == "succeeded"'}
      failed: exit.failed
  finish:
    kind: workflow
    workflow: fill.yaml
    on: {succeeded: exit.landed, failed: exit.failed}
"#;
    let fill = json!({
        "schemaVersion": 1,
        "environmentPassthrough": ["WORKFLOW_GIT_TEST_OUTPUT"],
        "steps": {"check": {
            "kind": "cmd",
            "command": {"argv": ["sh", "-c", format!(r#"{GIT_FILL}
                fill "$path" > "$WORKFLOW_GIT_TEST_OUTPUT"
            "#)]}
        }}
    })
    .to_string();
    let records = RunRecordStore::start(&[
        TreeFile {
            path: "workflow.yaml",
            bytes: root,
            executable: false,
        },
        TreeFile {
            path: "fill.yaml",
            bytes: fill.as_bytes(),
            executable: false,
        },
    ])
    .await;
    let first = records.offer("workflow.yaml", &fixture);
    let mut second = assignment_numbered(&first, 20);
    let second_run = "run_00000000000000000000000020";
    second["payload"]["runId"] = second_run.into();
    second["payload"]["executionSpec"]["workflowTree"]["runUrl"] =
        format!("https://usefulmachinery.com/acme/runs/{second_run}").into();
    assert_ne!(assignment(&first), assignment(&second));
    let records_routes = records.routes();
    let routes = broker.clone();
    let mut session = AssignmentSession::connect(
        None,
        None,
        move |route, request| {
            routes
                .answer(route, request)
                .or_else(|| records_routes(route, request))
        },
        &[("WORKFLOW_GIT_TEST_OUTPUT", fixture.written.as_os_str())],
    )
    .await;
    let first_token = format!("{TOKEN_PREFIX}1");
    let second_token = format!("{TOKEN_PREFIX}2");
    let fill_output = || fs::read_to_string(&fixture.written).unwrap();

    session.start(&first).await;
    let first_wait = wait_for_wait(&mut session, &first, "external").await;
    let first_paths = live_git_paths(&session, &first);
    assert_password(&fill_output(), &first_token);

    session.start_numbered(&second, 21).await;
    let second_wait = wait_for_wait(&mut session, &second, "external").await;
    let second_paths = live_git_paths(&session, &second);
    assert_password(&fill_output(), &second_token);
    finish_workflow_git_wait(&mut session, &second, &second_wait, 24).await;
    for path in second_paths {
        assert!(!path.exists(), "{path:?} survived teardown");
    }
    {
        let requests = broker.requests.lock().unwrap();
        assert_eq!(requests.revokes.len(), 1);
        assert_eq!(requests.revokes[0]["assignmentId"], *assignment(&second));
        assert_eq!(requests.revokes[0]["token"], second_token);
    }
    assert_eq!(live_git_paths(&session, &first), first_paths);
    assert_password(&fill_output(), &second_token);

    finish_workflow_git_wait(&mut session, &first, &first_wait, 4).await;
    assert_password(&fill_output(), &first_token);
    broker.assert_requests(
        &session.hello["bootId"],
        &[assignment(&first), assignment(&second)],
    );
}

#[tokio::test]
async fn releasing_the_assignment_fences_a_step_blocked_on_credential_fill() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        &format!(
            r#"{GIT_FILL}
            # Keep Git running through the initial interruption signal.
            trap '' INT
            printf '%s\n' "$$" > "$1"
            fill "$path" > "$3"
            printf accepted > "$3.accepted"
        "#
        ),
    );
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let (held, issuance) = oneshot::channel();
    let held = Mutex::new(Some(held));
    let (send_reply, reply) = oneshot::channel();
    let reply = Mutex::new(Some(reply));
    let mut session = AssignmentSession::connect(
        None,
        None,
        move |route, request| {
            let answer = broker.answer(route, request);
            if route != ISSUE {
                return answer;
            }
            let Some(RunnerHttpReply::Immediate(answer)) = answer else {
                panic!("the broker did not issue a credential");
            };
            let (_, body) = split_request(request).unwrap();
            let body: Value = serde_json::from_slice(body).unwrap();
            held.lock()
                .unwrap()
                .take()
                .unwrap()
                .send((body, answer))
                .unwrap();
            Some(RunnerHttpReply::Deferred(
                reply.lock().unwrap().take().unwrap(),
            ))
        },
        &[],
    )
    .await;

    let offer = &fixture.offer;
    session.start(offer).await;
    let (request, answer) =
        host_scaled_watchdog("step to request its credential", WATCHDOG, issuance)
            .await
            .unwrap();
    assert_eq!(request["assignmentId"], *assignment(offer));
    let pid_witness = fixture.step_pids.clone();
    let pid = tokio::task::spawn_blocking(move || wait_for_step_pid(&pid_witness))
        .await
        .unwrap();

    session
        .socket
        .send_frame(&cloud_frame(
            "authority_withdrawn",
            4,
            json!({"reason": "registration_disabled"}),
        ))
        .await;
    // The pong confirms the runner handled the withdrawal on this session.
    session.flush_observations().await;
    send_reply.send(answer).unwrap();
    let interrupted = |frame: &Value| {
        frame["type"] == "execution_interrupted"
            && frame["payload"]["assignmentId"] == *assignment(offer)
    };
    if !session.observed.iter().any(interrupted) {
        session.until("execution interrupted", interrupted).await;
    }
    session.wait_for_idle().await;
    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "linux")]
        let _ = poll_until(
            "fenced step process to exit",
            || super::workflow_run::process_is_live(pid),
            |live| !live,
        );
        #[cfg(not(target_os = "linux"))]
        let _ = poll_until(
            "fenced step process to exit",
            || rustix::process::test_kill_process(pid),
            |state| *state == Err(rustix::io::Errno::SRCH),
        );
    })
    .await
    .unwrap();
    assert_eq!(fs::read(&fixture.written).unwrap(), b"");
    assert!(!fixture.written.with_extension("accepted").exists());
}

#[tokio::test]
async fn a_short_lived_credential_is_replaced_and_both_issuances_are_revoked() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        &format!(
            r#"{GIT_FILL}
            fill "$path" > "$3"
            sleep 2
            fill "$path" > "$3.next"
        "#
        ),
    );
    let server = serve(&fixture).await;
    let mut broker = Broker::new(&server, Provider::GitHub);
    broker.lifetime = time::Duration::seconds(31);
    let mut session = broker.connect().await;
    let offer = &fixture.offer;
    session.start(offer).await;
    session.finish(offer, "succeeded").await;
    session.wait_for_idle().await;
    assert_password(
        &fs::read_to_string(&fixture.written).unwrap(),
        &format!("{TOKEN_PREFIX}1"),
    );
    assert_password(
        &fs::read_to_string(fixture.written.with_extension("next")).unwrap(),
        &format!("{TOKEN_PREFIX}2"),
    );
    broker.assert_requests(
        &session.hello["bootId"],
        &[assignment(offer), assignment(offer)],
    );
}

#[tokio::test]
async fn failed_revocation_keeps_a_successful_single_workflow() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        &format!(r#"{GIT_FILL} fill "$path" > "$3""#),
    );
    let server = serve(&fixture).await;
    let mut broker = Broker::new(&server, Provider::GitHub);
    broker.refuse_revocation = true;
    let mut session = broker.connect().await;
    session.withhold_artifact_responses();
    let offer = &fixture.offer;
    session.start(offer).await;
    finish_single_with_delivered_artifact(&mut session, offer).await;
    retained(&mut session, offer, "credential_teardown_failed").await;
    broker.assert_requests(&session.hello["bootId"], &[assignment(offer)]);
}

#[tokio::test]
async fn replacing_the_scoped_helper_keeps_a_successful_single_workflow() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        r#"
            set -eu
            origin=$(git remote get-url origin)
            git config --local "credential.$origin.helper" replacement
        "#,
    );
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    session.withhold_artifact_responses();
    let offer = &fixture.offer;
    session.start(offer).await;
    finish_single_with_delivered_artifact(&mut session, offer).await;
    let (_, workspace) = retained(&mut session, offer, "credential_teardown_failed").await;
    assert_eq!(
        git(
            &workspace,
            &[
                "config",
                "--local",
                "--get",
                &format!("credential.{}.helper", broker.origin)
            ]
        )
        .trim(),
        "replacement",
    );
    broker.assert_requests(&session.hello["bootId"], &[]);
}

#[tokio::test]
async fn a_github_tree_resets_the_global_helper_and_records_revocation_failure_when_kept() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let server = serve(&fixture).await;
    let home = tempfile::tempdir().unwrap();
    let marker = home.path().join("global-helper-ran");
    fs::write(
        home.path().join(".gitconfig"),
        format!(
            "[credential]\n\thelper = !printf invoked > {}\n",
            marker.display(),
        ),
    )
    .unwrap();
    let global_home = home.path().as_os_str();
    let output = &fixture.written;
    let workflow = json!({
        "schemaVersion": 1,
        "name": "treeWorkflowGit",
        "environmentPassthrough": ["WORKFLOW_GIT_TEST_HOME", "WORKFLOW_GIT_TEST_OUTPUT"],
        "steps": {"check": {
            "kind": "cmd",
            "command": {"argv": ["sh", "-c", format!(r#"{GIT_FILL}
                HOME="$WORKFLOW_GIT_TEST_HOME"
                export HOME
                unset GIT_CONFIG_GLOBAL XDG_CONFIG_HOME
                git config --global --get credential.helper >/dev/null
                git config --local --get-regexp '^credential\.' > "$WORKFLOW_GIT_TEST_OUTPUT.config"
                fill "$path" > "$WORKFLOW_GIT_TEST_OUTPUT"
            "#)]}
        }}
    })
    .to_string();
    for (refuse, reason) in [(false, "succeeded"), (true, "credential_teardown_failed")] {
        let records = RunRecordStore::start(&[TreeFile {
            path: "workflow.yaml",
            bytes: workflow.as_bytes(),
            executable: false,
        }])
        .await;
        let offer = records.offer("workflow.yaml", &fixture);
        let mut broker = Broker::new(&server, Provider::GitHub);
        broker.refuse_revocation = refuse;
        let routes = broker.clone();
        let records_routes = records.routes();
        let mut session = AssignmentSession::connect(
            None,
            None,
            move |route, request| {
                routes
                    .answer(route, request)
                    .or_else(|| records_routes(route, request))
            },
            &[
                ("WORKFLOW_GIT_TEST_HOME", global_home),
                ("WORKFLOW_GIT_TEST_OUTPUT", output.as_os_str()),
            ],
        )
        .await;
        session.start(&offer).await;
        session.finish_tree(&offer, "succeeded").await;
        let (_, workspace) = retained(&mut session, &offer, reason).await;
        assert!(!marker.exists(), "the global credential helper ran");
        let observed = fs::read_to_string(output.with_extension("config")).unwrap();
        let configured = observed.lines().collect::<Vec<_>>();
        assert_eq!(configured.len(), 3, "{observed}");
        assert!(configured.contains(&"credential.helper "));
        assert!(configured.contains(&"credential.usehttppath true"));
        let scoped = format!("credential.{}.helper ", broker.origin);
        assert!(
            configured.iter().any(|entry| entry
                .strip_prefix(&scoped)
                .is_some_and(|value| !value.is_empty())),
            "{observed}"
        );
        assert!(
            !git(&workspace, &["config", "--local", "--name-only", "--list"])
                .lines()
                .any(|name| name.starts_with("credential."))
        );
        assert_password(
            &fs::read_to_string(output).unwrap(),
            &format!("{TOKEN_PREFIX}1"),
        );
        broker.assert_requests(&session.hello["bootId"], &[assignment(&offer)]);
    }
}

fn continuation_offer(prior: &Value, report: &Value) -> Value {
    let mut next = assignment_numbered(prior, 20);
    let prior = &prior["payload"];
    let spec = &prior["executionSpec"];
    next["payload"]["attemptNumber"] = 2.into();
    next["payload"]["continuation"] = json!({
        "priorAssignmentId": prior["assignmentId"],
        "priorAttemptId": prior["attemptId"],
        "requiredRunnerBootId": report["bootId"],
        "executionRoot": report["payload"]["executionRoot"],
        "definitionSource": spec["workflowDefinitionSource"],
        "effectiveCapacity": spec["capacity"],
        "priorManifestDigest": spec["workflowDefinitionSource"]["workflowSourceClosureDigest"],
        "request": {"fromSteps": ["check"], "definition": "inherited"},
        "reexecutedSteps": ["check"],
        "inheritedSteps": [],
        "priorSettlementSnapshot": null,
    });
    next
}

fn schema_three_offer(fixture: &AssignmentFixture) -> Value {
    let mut offer = fixture.offer.clone();
    let root = fixture.source_project_root();
    let checkout = root.join("checkout");
    fs::write(checkout.join("workflow.yaml"), "not: a workflow\n").unwrap();
    git(&checkout, &["add", "workflow.yaml"]);
    git(
        &checkout,
        &["commit", "--quiet", "-m", "separate workspace revision"],
    );
    let commit = git(&checkout, &["rev-parse", "HEAD"]);
    let reference = git(&checkout, &["symbolic-ref", "HEAD"]);
    let reference = reference.trim();
    git(
        &checkout,
        &[
            "push",
            "--quiet",
            root.join("workflow.git").to_str().unwrap(),
            reference,
        ],
    );
    let spec = &mut offer["payload"]["executionSpec"];
    spec["schemaVersion"] = 3.into();
    spec["primaryWorkspaceSource"]["commitOid"] = commit.trim().into();
    spec["sourceDisplaySnapshot"] = json!({
        "organizationDisplayName": "Fixture Organization",
        "projectName": "fixture-project",
        "repository": {"providerKind": "github", "fullName": "example/repository"}
    });
    spec["workspaceBranch"] = reference.strip_prefix("refs/heads/").unwrap().into();
    spec["workspaceMembership"] = json!({
        "repositoryConnectionId": spec["primaryWorkspaceSource"]["repositoryConnectionId"],
        "providerKind": "github",
        "providerRepositoryId": "1",
        "objectFormat": "sha1",
        "workspaceCommitOid": commit.trim(),
        "witness": {
            "ref": reference,
            "tipOid": commit.trim(),
            "relationship": "equal",
            "observedAt": wire_time(time::Duration::ZERO),
        },
    });
    offer
}

async fn continue_successfully(
    session: &mut AssignmentSession,
    fixture: &AssignmentFixture,
    offer: &Value,
    report: &Value,
    workspace: &Path,
) {
    assert_eq!(fs::read(workspace.join("edit.txt")).unwrap(), b"retained");
    let next = continuation_offer(offer, report);
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    let ready = session.expect(&next, "continuation_ready").await;
    assert_eq!(ready["bootId"], report["bootId"]);
    session.start_prepared(&next, 22).await;
    session.finish(&next, "succeeded").await;
    let (_, continued) = retained(session, &next, "artifact_delivery_failed").await;
    assert_eq!(continued, workspace);
    assert_eq!(
        fs::read(continued.join("edit.txt")).unwrap(),
        b"retainedcontinued"
    );
    assert_eq!(
        fs::read_to_string(&fixture.written)
            .unwrap()
            .lines()
            .count(),
        2
    );
}

#[tokio::test]
async fn a_failed_single_workflow_continues_in_its_edited_workspace_at_schema_one_and_three() {
    for version in [1, 3] {
        let fixture =
            AssignmentFixture::with_command_step(false, Source::Available, CONTINUATION_STEP);
        let offer = if version == 3 {
            schema_three_offer(&fixture)
        } else {
            fixture.offer.clone()
        };
        let server = serve(&fixture).await;
        let broker = Broker::new(&server, Provider::GitHub);
        let mut session = broker.connect().await;
        session.start(&offer).await;
        session.finish(&offer, "failed").await;
        let (report, workspace) = retained(&mut session, &offer, "failed").await;
        continue_successfully(&mut session, &fixture, &offer, &report, &workspace).await;
    }
}

const INHERITING_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  a:
    kind: cmd
    command: {argv: [sh, -ec, 'echo a >> calls; printf retained > value.txt']}
    outputs:
      value: {kind: text, from: path, path: value.txt}
  b:
    kind: cmd
    inputs:
      value: {ref: outputs.a.value}
    command:
      argv: [sh, -ec, 'echo b >> calls; test -f ready; cp "$USEFUL_STEP_INPUTS/values/value" seen']
"#;

/// The continuation of `INHERITING_WORKFLOW`'s failed attempt that runs `b` again and
/// inherits `a` as settled in `prior_state`.
fn inheriting_offer(offer: &Value, report: &Value, prior_state: &str) -> Value {
    let mut next = continuation_offer(offer, report);
    let continuation = &mut next["payload"]["continuation"];
    continuation["request"]["fromSteps"] = json!(["b"]);
    continuation["reexecutedSteps"] = json!(["b"]);
    continuation["inheritedSteps"] =
        json!([{"id": "a", "priorState": prior_state, "definitionChanged": false}]);
    next
}

#[tokio::test]
async fn a_continuation_inherits_a_settled_steps_retained_value() {
    let fixture = AssignmentFixture::two_invocation_workflow(INHERITING_WORKFLOW, false);
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    let offer = &fixture.offer;
    session.start(offer).await;
    session.finish(offer, "failed").await;
    let (report, workspace) = retained(&mut session, offer, "failed").await;
    let calls = workspace.join("calls");
    let seen = workspace.join("seen");
    assert_eq!(fs::read(&calls).unwrap(), b"a\nb\n");
    fs::remove_file(workspace.join("value.txt")).unwrap();
    fs::write(workspace.join("ready"), b"").unwrap();

    let next = inheriting_offer(offer, &report, "succeeded");
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    session.expect(&next, "continuation_ready").await;
    session.start_prepared(&next, 22).await;
    session.finish(&next, "succeeded").await;
    assert_eq!(fs::read(&calls).unwrap(), b"a\nb\nb\n");
    assert_eq!(fs::read(&seen).unwrap(), b"retained");
}

#[tokio::test]
async fn a_continuation_runs_no_step_when_an_inherited_step_contradicts_the_prior_record() {
    let fixture = AssignmentFixture::two_invocation_workflow(INHERITING_WORKFLOW, false);
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    let offer = &fixture.offer;
    session.start(offer).await;
    session.finish(offer, "failed").await;
    let (report, workspace) = retained(&mut session, offer, "failed").await;
    fs::write(workspace.join("ready"), b"").unwrap();

    // The prior attempt recorded `a` as succeeded, not skipped.
    let next = inheriting_offer(offer, &report, "skipped");
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    session.expect(&next, "continuation_ready").await;
    session.start_prepared(&next, 22).await;
    let aborted = session.expect(&next, "execution_aborted").await;
    assert_eq!(
        aborted["payload"]["reason"], "execution_environment_lost",
        "{aborted}"
    );
    assert_eq!(
        aborted["payload"]["lastExecutionEventSequence"], 0,
        "{aborted}"
    );
    assert_eq!(fs::read(workspace.join("calls")).unwrap(), b"a\nb\n");
    assert!(!workspace.join("seen").exists());
}

#[tokio::test]
async fn a_continuation_refuses_retained_evidence_behind_a_linked_ancestor() {
    let fixture = AssignmentFixture::two_invocation_workflow(INHERITING_WORKFLOW, false);
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    let offer = &fixture.offer;
    session.start(offer).await;
    session.finish(offer, "failed").await;
    let (report, workspace) = retained(&mut session, offer, "failed").await;
    fs::remove_file(workspace.join("value.txt")).unwrap();
    fs::write(workspace.join("ready"), b"").unwrap();

    let next = inheriting_offer(offer, &report, "succeeded");
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    session.expect(&next, "continuation_ready").await;

    let private = assignment_directory(&session, offer).join("private");
    let relocated = private.with_file_name("private-relocated");
    fs::rename(&private, &relocated).unwrap();
    symlink(&relocated, &private).unwrap();
    assert!(private.join("cloud-retained-v1").is_dir());

    session.start_prepared(&next, 22).await;
    let aborted = session.expect(&next, "execution_aborted").await;
    assert_eq!(
        aborted["payload"]["reason"], "execution_environment_lost",
        "{aborted}"
    );
    assert_eq!(
        aborted["payload"]["lastExecutionEventSequence"], 0,
        "{aborted}"
    );
    assert_eq!(fs::read(workspace.join("calls")).unwrap(), b"a\nb\n");
    assert!(!workspace.join("seen").exists());
}

#[tokio::test]
async fn a_gitlab_continuation_rewires_its_origin_for_the_attempt_then_restores_it() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        &format!(
            r#"{GIT_FILL}
            fill "$path" >> "$3.credentials"
            {CONTINUATION_STEP}
        "#
        ),
    );
    let mut offer = fixture.offer.clone();
    let spec = &mut offer["payload"]["executionSpec"];
    spec["schemaVersion"] = 2.into();
    spec["primaryWorkspaceSource"]["providerKind"] = "gitlab".into();
    spec["sourceDisplaySnapshot"] = json!({
        "organizationDisplayName": "Fixture Organization",
        "projectName": "fixture-project",
        "repository": {"providerKind": "gitlab", "instanceUrl": "https://gitlab.com", "fullName": "group/sub/project"}
    });
    let next = assignment_numbered(&offer, 20);
    let paths = [
        relay_path(assignment(&offer)),
        relay_path(assignment(&next)),
    ];
    let root = fixture.source_project_root();
    for path in &paths {
        let relay = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(relay.parent().unwrap()).unwrap();
        symlink(root.join("workflow.git"), relay).unwrap();
    }
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitLab);
    let mut session = broker.connect().await;
    session.start(&offer).await;
    session.finish(&offer, "failed").await;
    let (report, workspace) = retained(&mut session, &offer, "failed").await;
    assert_eq!(
        git(&workspace, &["remote", "get-url", "origin"]).trim(),
        CANONICAL_GITLAB
    );

    continue_successfully(&mut session, &fixture, &offer, &report, &workspace).await;
    let credentials = fs::read_to_string(fixture.written.with_extension("credentials")).unwrap();
    assert_password(&credentials, "grg_fixture-workflow-token-1");
    assert_password(&credentials, "grg_fixture-workflow-token-2");
    broker.assert_requests(
        &session.hello["bootId"],
        &[assignment(&offer), assignment(&next)],
    );
    let origins = fs::read_to_string(&fixture.written).unwrap();
    assert_eq!(
        origins.lines().collect::<Vec<_>>(),
        paths
            .iter()
            .map(|path| server.url(path))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        git(&workspace, &["remote", "get-url", "origin"]).trim(),
        CANONICAL_GITLAB
    );
    let requests = server.requests();
    for path in paths {
        assert!(
            requests.iter().any(|request| request.starts_with(&path)),
            "{requests:?}"
        );
    }
}

#[tokio::test]
async fn a_continuation_refuses_a_workspace_with_an_extra_remote() {
    let fixture = AssignmentFixture::with_command_step(false, Source::Available, CONTINUATION_STEP);
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    let offer = &fixture.offer;
    session.start(offer).await;
    session.finish(offer, "failed").await;
    let (report, workspace) = retained(&mut session, offer, "failed").await;
    git(&workspace, &["remote", "add", "unexpected", &broker.origin]);

    let next = continuation_offer(offer, &report);
    session
        .prepare_numbered(&next, time::Duration::minutes(15), 21)
        .await;
    let declined = session.expect(&next, "assignment_rejected").await;
    assert_eq!(
        declined["payload"]["decline"]["type"], "runner_unable",
        "{declined}"
    );
    assert_eq!(
        declined["payload"]["decline"]["reason"], "execution_environment_unavailable",
        "{declined}"
    );
    assert_eq!(fs::read(workspace.join("edit.txt")).unwrap(), b"retained");
}

#[tokio::test]
async fn a_blocked_workflow_git_socket_aborts_execution() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let server = serve(&fixture).await;
    let broker = Broker::new(&server, Provider::GitHub);
    let mut session = broker.connect().await;
    let offer = &fixture.offer;
    session
        .offer_and_prepare(offer, time::Duration::minutes(15))
        .await;
    session.expect(offer, "assignment_accepted").await;
    let socket = assignment_directory(&session, offer)
        .join("private")
        .join(SOCKET);
    fs::write(socket, b"not a socket").unwrap();

    session.authorize_start(offer, 2).await;
    let aborted = session.expect(offer, "execution_aborted").await;
    assert_eq!(
        aborted["payload"]["reason"], "execution_environment_lost",
        "{aborted}"
    );
    assert_eq!(
        aborted["payload"]["lastExecutionEventSequence"], 0,
        "{aborted}"
    );
    retained(&mut session, offer, "failed").await;
    assert!(!fixture.written.exists());
}
