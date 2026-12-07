use std::fs;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::{Message, protocol::frame::coding::CloseCode};
use useful_test_support::split_request;
use useful_test_support::watchdog::{host_scaled_duration, host_scaled_watchdog};

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, complete_records, effect,
    source_response, wire_time,
};
use super::gateway::{
    GIT_SOURCE_TOKEN, GitSourceServer, RunnerHttpReply, RunnerMessage, serve_git_source,
};
use super::run_command::hex_digest;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_work_root::{assignment_directory, retained_workspace};
use super::workflow_run::git;
use super::{http_response_with_headers, monotonic_now, poll_until};

const WORKFLOW: &str = "workflow.yaml";
const CREDENTIALS: &[u8] = b"/v1/runner/source-credentials";
const AVAILABILITY: &[u8] = b"/v1/runner/source-commit-availability";
const REVOKE: &[u8] = b"/v1/runner/source-credentials/revoke";
const WORKFLOW_CREDENTIALS: &[u8] = b"/v1/runner/workflow-git-credentials";
const WORKFLOW_REVOKE: &[u8] = b"/v1/runner/workflow-git-credentials/revoke";
const CANONICAL_GITLAB_URL: &str = "https://gitlab.com/group/sub/project.git";
const OTHER_OID: &str = "0123456789abcdef0123456789abcdef01234567";

#[derive(Clone, Debug)]
struct BrokerRequest {
    route: Vec<u8>,
    body: Value,
    wire_body: Vec<u8>,
    received: Instant,
}

#[derive(Default)]
struct SourceBroker {
    requests: Arc<Mutex<Vec<BrokerRequest>>>,
}

impl SourceBroker {
    async fn connect(
        &self,
        answer: impl Fn(&[u8], usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> AssignmentSession {
        AssignmentSession::connect(None, None, self.routes(answer), &[]).await
    }

    fn routes<F>(
        &self,
        answer: F,
    ) -> impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + use<F>
    where
        F: Fn(&[u8], usize) -> Vec<u8> + Send + Sync + 'static,
    {
        let observed = self.requests.clone();
        move |route, request| {
            if ![
                CREDENTIALS,
                AVAILABILITY,
                REVOKE,
                WORKFLOW_CREDENTIALS,
                WORKFLOW_REVOKE,
            ]
            .contains(&route)
            {
                return None;
            }
            let (_, body) = split_request(request).unwrap();
            let payload: Value = serde_json::from_slice(body).unwrap();
            let mut observed = observed.lock().unwrap();
            let index = observed.iter().filter(|item| item.route == route).count();
            assert!(payload.get("commitOid").is_none(), "{payload}");
            assert!(payload.get("repositoryConnectionId").is_none(), "{payload}");
            observed.push(BrokerRequest {
                route: route.to_vec(),
                body: payload,
                wire_body: body.to_vec(),
                received: monotonic_now(),
            });
            Some(answer(route, index).into())
        }
    }

    fn requests(&self, route: &[u8]) -> Vec<BrokerRequest> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.route == route)
            .cloned()
            .collect()
    }

    fn assert_assignment(&self, session: &AssignmentSession, offer: &Value) {
        for request in self.requests.lock().unwrap().iter() {
            assert_eq!(request.body["schemaVersion"], 1, "{request:?}");
            assert_eq!(
                request.body["bootId"], session.hello["bootId"],
                "{request:?}"
            );
            assert_eq!(
                request.body["assignmentId"], offer["payload"]["assignmentId"],
                "{request:?}"
            );
        }
    }
}

fn unavailable() -> Vec<u8> {
    source_response("404 Not Found", Value::Null)
}

fn credential(url: &str, token: &str) -> Value {
    json!({
        "schemaVersion": 1,
        "repositoryUrl": url,
        "token": token,
        "expiresAt": wire_time(time::Duration::hours(1))
    })
}

fn answer_source(url: &str, route: &[u8], availability: &str) -> Vec<u8> {
    match route {
        CREDENTIALS => source_response("200 OK", credential(url, GIT_SOURCE_TOKEN)),
        AVAILABILITY => source_response(
            "200 OK",
            json!({"schemaVersion": 1, "availability": availability}),
        ),
        _ => unavailable(),
    }
}

pub(super) async fn serve(fixture: &AssignmentFixture) -> GitSourceServer {
    serve_git_source(fixture.source_project_root().to_owned(), None).await
}

async fn rejection(session: &mut AssignmentSession, offer: &Value, preparation: bool) -> Value {
    if preparation {
        session
            .offer_and_prepare(offer, time::Duration::minutes(15))
            .await;
    } else {
        session.socket.send_frame(offer).await;
    }
    let frame = session.expect(offer, "assignment_rejected").await;
    session.flush_observations().await;
    session.assert_never_accepted(offer);
    frame["payload"]["decline"].clone()
}

fn assert_source_unavailable(decline: Value, cause: &str) {
    assert_eq!(
        decline,
        json!({
            "type": "runner_unable",
            "reason": "source_service_unavailable",
            "diagnostic": {"stage": "source_materialization", "declineCause": cause},
        })
    );
}

fn assert_spec_invalid(decline: &Value, reason: &str) {
    assert_eq!(decline["type"], "execution_spec_invalid", "{decline}");
    assert_eq!(decline["reason"], reason, "{decline}");
}

fn source_oid(offer: &Value) -> &str {
    offer["payload"]["executionSpec"]["primaryWorkspaceSource"]["commitOid"]
        .as_str()
        .unwrap()
}

fn set_source_oid(offer: &mut Value, oid: &str) {
    let spec = &mut offer["payload"]["executionSpec"];
    spec["primaryWorkspaceSource"]["commitOid"] = oid.into();
    spec["workflowDefinitionSource"]["commitOid"] = oid.into();
}

fn commit_changes(fixture: &AssignmentFixture, publish: bool) -> String {
    let root = fixture.source_project_root();
    let checkout = root.join("checkout");
    git(&checkout, &["add", "--all"]);
    git(&checkout, &["commit", "--quiet", "-m", "change source"]);
    let oid = git(&checkout, &["rev-parse", "HEAD"]).trim().to_owned();
    let remote = root.join("workflow.git");
    // Copy all objects without publishing a branch for the hidden-commit case.
    let reference = if publish {
        git(&remote, &["symbolic-ref", "HEAD"]).trim().to_owned()
    } else {
        "refs/fixture/hidden".to_owned()
    };
    git(
        &checkout,
        &[
            "push",
            "--quiet",
            remote.to_str().unwrap(),
            &format!("HEAD:{reference}"),
        ],
    );
    if !publish {
        git(&remote, &["update-ref", "-d", &reference]);
    }
    oid
}

fn assert_no_file_contains_token(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            assert_no_file_contains_token(&entry.path());
        } else if kind.is_file() {
            let bytes = fs::read(entry.path()).unwrap();
            assert!(
                !bytes
                    .windows(GIT_SOURCE_TOKEN.len())
                    .any(|part| part == GIT_SOURCE_TOKEN.as_bytes()),
                "source token persisted in {}",
                entry.path().display()
            );
        }
    }
}

fn askpass_entries(private: &Path) -> Vec<PathBuf> {
    match fs::read_dir(private) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                ["source-askpass-", "source-token-", "source-ack-"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
            })
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("read {}: {error}", private.display()),
    }
}

fn assert_private_askpass(private: &Path) {
    let entries = askpass_entries(private);
    assert_eq!(entries.len(), 3, "{entries:?}");
    for (prefix, mode, fifo) in [
        ("source-askpass-", 0o500, false),
        ("source-token-", 0o600, true),
        ("source-ack-", 0o600, true),
    ] {
        let path = entries
            .iter()
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(prefix)
            })
            .unwrap();
        let metadata = fs::symlink_metadata(path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, mode, "{path:?}");
        assert_eq!(metadata.file_type().is_fifo(), fifo, "{path:?}");
        assert_eq!(metadata.is_file(), !fifo, "{path:?}");
    }
    // Never open the live FIFOs. Their payload is a rendezvous, and only
    // ordinary files could retain the token.
    assert_no_file_contains_token(private);
}

#[tokio::test]
async fn askpass_is_private_during_git_and_removed_after_a_retained_run() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: b"schemaVersion: 1\nname: sourceCheckout\nsteps:\n  check: {kind: cmd, command: {argv: ['true']}}\n",
        executable: false,
    }])
    .await;
    let offer = records.offer(WORKFLOW, &fixture);
    let (hold, held) = oneshot::channel();
    let server = serve_git_source(fixture.source_project_root().to_owned(), Some(hold)).await;
    let broker = SourceBroker::default();
    let url = server.url("/workflow.git");
    let source = broker.routes(move |route, _| answer_source(&url, route, "commit_available"));
    let tree = records.routes();
    let mut session = AssignmentSession::connect(
        None,
        None,
        move |route, request| source(route, request).or_else(|| tree(route, request)),
        &[],
    )
    .await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    let request = host_scaled_watchdog("authenticated source request", WATCHDOG, held)
        .await
        .unwrap();
    let private = assignment_directory(&session, &offer).join("private");
    assert_private_askpass(&private);
    request.release().await;
    session.start_prepared(&offer, 2).await;
    session.finish_tree(&offer, "succeeded").await;
    retained_workspace(&mut session, &offer).await;
    assert!(private.join("home").is_dir());
    assert!(askpass_entries(&private).is_empty());
    assert_no_file_contains_token(&session.work_root());
    assert_eq!(broker.requests(CREDENTIALS).len(), 1);
    broker.assert_assignment(&session, &offer);
}

#[tokio::test]
async fn fencing_a_held_fetch_removes_askpass_material() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let (hold, held) = oneshot::channel();
    let mut session = fixture.connect(Some(hold)).await;
    let offer = &fixture.offer;
    session
        .offer_and_prepare(offer, time::Duration::minutes(15))
        .await;
    let request = host_scaled_watchdog("authenticated source request", WATCHDOG, held)
        .await
        .unwrap();
    let private = assignment_directory(&session, offer).join("private");
    assert_private_askpass(&private);
    let release = effect(
        offer,
        "assignment_release",
        4,
        json!({"reason": "target_presence_lost"}),
    );
    session.socket.send_frame(&release).await;
    session
        .until("fence receipt", |frame| {
            frame["type"] == "effect_acknowledged"
                && frame["payload"]["effectId"] == release["payload"]["effectId"]
        })
        .await;
    session.wait_for_idle().await;
    request.release().await;
    session.flush_observations().await;
    session.assert_never_accepted(offer);
    assert!(!fixture.written.exists());
    assert!(askpass_entries(&private).is_empty());
    assert_no_file_contains_token(&session.work_root());
}

#[tokio::test]
async fn a_git_server_rejecting_the_issued_token_declines_preparation() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let server = serve(&fixture).await;
    let url = server.url("/workflow.git");
    let broker = SourceBroker::default();
    let mut session = broker
        .connect(move |route, _| match route {
            CREDENTIALS => source_response("200 OK", credential(&url, "rejected-source-token")),
            _ => unavailable(),
        })
        .await;
    let decline = rejection(&mut session, &fixture.offer, true).await;
    assert_source_unavailable(decline, "source_provider_unavailable");
    assert_eq!(broker.requests(CREDENTIALS).len(), 1);
    assert!(!server.requests().is_empty());
    let private = assignment_directory(&session, &fixture.offer).join("private");
    assert!(askpass_entries(&private).is_empty());
    assert_no_file_contains_token(&session.work_root());
}

const LFS_POINTER: &[u8] = b"version https://git-lfs.github.com/spec/v1\noid sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsize 42\n";

#[tokio::test]
async fn a_step_sees_the_full_detached_checkout() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        // The step reads the checkout alone. A host whose system configuration requires
        // the LFS filter, as GitHub's runner images do, otherwise fails `git status` on
        // the pointer when `git-lfs` is not on the step's PATH.
        r#"set -eu
           export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
           printf '%s\n' "$(git rev-parse HEAD)" "$(git remote get-url origin)" \
              "$(git config --get remote.origin.fetch)" "$(git branch --show-current)" \
              "$(git rev-parse --is-shallow-repository)" > "$3"
           git config --local --get-regexp '^(http\..*extraheader|.*\.promisor|extensions\.partialclone|.*sparse.*|filter\.lfs)' \
               >> "$3" || test "$?" -eq 1
           git status --porcelain >> "$3"
        "#,
    );
    let checkout = fixture.source_project_root().join("checkout");
    fs::write(checkout.join("large.bin"), LFS_POINTER).unwrap();
    fs::write(checkout.join(".gitattributes"), "large.bin filter=lfs\n").unwrap();
    fs::write(
        checkout.join(".gitmodules"),
        "[submodule \"submodule\"]\n\tpath = submodule\n\turl = https://example.invalid/unavailable.git\n",
    )
    .unwrap();
    fs::create_dir(checkout.join("submodule")).unwrap();
    git(
        &checkout,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},submodule", source_oid(&fixture.offer)),
        ],
    );
    let oid = commit_changes(&fixture, true);
    assert!(
        git(&checkout, &["ls-tree", &oid, "submodule"]).starts_with("160000 commit "),
        "the source commit must include a gitlink"
    );
    let mut offer = fixture.offer.clone();
    set_source_oid(&mut offer, &oid);
    let server = serve(&fixture).await;
    let url = server.url("/workflow.git");
    let answer_url = url.clone();
    let broker = SourceBroker::default();
    let mut session = broker
        .connect(move |route, _| answer_source(&answer_url, route, "commit_available"))
        .await;
    session.start(&offer).await;
    session.finish(&offer, "succeeded").await;
    let workspace = retained_workspace(&mut session, &offer).await;
    assert_eq!(
        fs::read_to_string(&fixture.written).unwrap(),
        format!("{oid}\n{url}\n+refs/heads/*:refs/remotes/origin/*\n\nfalse\n")
    );
    for path in [
        ".git/info/sparse-checkout",
        ".git/modules",
        "submodule/.git",
        "submodule/tracked.txt",
    ] {
        assert!(!workspace.join(path).exists(), "{path} should be absent");
    }
    assert!(
        fs::read_dir(workspace.join(".git/objects/pack"))
            .unwrap()
            .all(|entry| {
                entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_none_or(|ext| ext != "promisor")
            })
    );
    assert_eq!(fs::read(workspace.join("large.bin")).unwrap(), LFS_POINTER);
    assert_eq!(broker.requests(CREDENTIALS).len(), 1);
    assert!(broker.requests(AVAILABILITY).is_empty());
    broker.assert_assignment(&session, &offer);
}

fn source_display(repository: Value) -> Value {
    json!({
        "organizationDisplayName": "Fixture Organization",
        "projectName": "fixture-project",
        "repository": repository,
    })
}

fn selected_workspace_offer(fixture: &AssignmentFixture, workspace_oid: &str) -> Value {
    let mut offer = fixture.offer.clone();
    let remote = fixture.source_project_root().join("workflow.git");
    let reference = git(&remote, &["symbolic-ref", "HEAD"]);
    let reference = reference.trim();
    let spec = &mut offer["payload"]["executionSpec"];
    spec["schemaVersion"] = 3.into();
    spec["primaryWorkspaceSource"]["commitOid"] = workspace_oid.into();
    spec["sourceDisplaySnapshot"] =
        source_display(json!({"providerKind": "github", "fullName": "example/repository"}));
    spec["workspaceBranch"] = reference.strip_prefix("refs/heads/").unwrap().into();
    spec["workspaceMembership"] = json!({
        "repositoryConnectionId": spec["primaryWorkspaceSource"]["repositoryConnectionId"],
        "providerKind": "github",
        "providerRepositoryId": "1",
        "objectFormat": "sha1",
        "workspaceCommitOid": workspace_oid,
        "witness": {
            "ref": reference,
            "tipOid": workspace_oid,
            "relationship": "equal",
            "observedAt": wire_time(time::Duration::ZERO),
        },
    });
    offer
}

#[tokio::test]
async fn a_separate_definition_runs_against_the_selected_workspace() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        r#"set -eu; cat tracked.txt > "$3""#,
    );
    let checkout = fixture.source_project_root().join("checkout");
    fs::write(checkout.join("tracked.txt"), b"selected workspace\n").unwrap();
    // A different file at the same path distinguishes the offered workflow
    // definition from the content checked out for the step.
    fs::write(checkout.join(WORKFLOW), b"not a workflow\n").unwrap();
    let oid = commit_changes(&fixture, true);
    let offer = selected_workspace_offer(&fixture, &oid);
    let server = serve(&fixture).await;
    let url = server.url("/workflow.git");
    let broker = SourceBroker::default();
    let mut session = broker
        .connect(move |route, _| answer_source(&url, route, "commit_available"))
        .await;
    session.start(&offer).await;
    session.finish(&offer, "succeeded").await;
    let workspace = retained_workspace(&mut session, &offer).await;
    assert_eq!(git(&workspace, &["rev-parse", "HEAD"]).trim(), oid);
    assert_eq!(fs::read(&fixture.written).unwrap(), b"selected workspace\n");
    assert_eq!(broker.requests(CREDENTIALS).len(), 2);
    assert!(broker.requests(AVAILABILITY).is_empty());
    broker.assert_assignment(&session, &offer);
}

#[tokio::test]
async fn a_missing_definition_commit_queries_availability_with_the_definition_role() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut offer = selected_workspace_offer(&fixture, source_oid(&fixture.offer));
    offer["payload"]["executionSpec"]["workflowDefinitionSource"]["commitOid"] = OTHER_OID.into();
    let server = serve(&fixture).await;
    let url = server.url("/workflow.git");
    let broker = SourceBroker::default();
    let mut session = broker
        .connect(move |route, _| answer_source(&url, route, "commit_unavailable"))
        .await;
    let decline = rejection(&mut session, &offer, true).await;
    assert_spec_invalid(&decline, "source_commit_unavailable");
    let requests = broker.requests(AVAILABILITY);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].body["sourceRole"], "definition");
    broker.assert_assignment(&session, &offer);
}

#[tokio::test]
async fn an_unfetchable_commit_still_reported_available_declines_as_provider_unavailable() {
    let fixture = AssignmentFixture::new(false, Source::CommitUnavailable);
    let server = serve(&fixture).await;
    let url = server.url("/workflow.git");
    let broker = SourceBroker::default();
    let mut session = broker
        .connect(move |route, _| answer_source(&url, route, "commit_available"))
        .await;
    let decline = rejection(&mut session, &fixture.offer, true).await;
    assert_source_unavailable(decline, "source_provider_unavailable");
    let requests = broker.requests(AVAILABILITY);
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].body.get("sourceRole").is_none());
    broker.assert_assignment(&session, &fixture.offer);
}

#[tokio::test]
async fn repository_unavailability_is_reported_for_both_broker_answers() {
    for credential_unavailable in [false, true] {
        let fixture = AssignmentFixture::new(false, Source::CommitUnavailable);
        let server = serve(&fixture).await;
        let url = server.url("/workflow.git");
        let broker = SourceBroker::default();
        let mut session = broker
            .connect(move |route, _| {
                if credential_unavailable && route == CREDENTIALS {
                    return source_response(
                        "424 Failed Dependency",
                        json!({"schemaVersion": 1, "reason": "repository_unavailable"}),
                    );
                }
                answer_source(&url, route, "repository_unavailable")
            })
            .await;
        let decline = rejection(&mut session, &fixture.offer, true).await;
        assert_source_unavailable(decline, "source_repository_unavailable");
        let log = session.log_path();
        tokio::task::spawn_blocking(move || {
            poll_until(
                "source authority record",
                || {
                    complete_records(&fs::read(&log).unwrap()).any(|record| {
                        record["event.name"] == "runner.source_authority"
                            && record["error.type"] == "source_repository_unavailable"
                    })
                },
                |found| *found,
            );
        })
        .await
        .unwrap();
        assert_eq!(broker.requests(CREDENTIALS).len(), 1);
        assert_eq!(
            broker.requests(AVAILABILITY).len(),
            usize::from(!credential_unavailable)
        );
        assert_eq!(server.requests().is_empty(), credential_unavailable);
        broker.assert_assignment(&session, &fixture.offer);
    }
}

#[tokio::test]
async fn an_oid_for_a_blob_cannot_be_used_as_the_source_commit() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let blob = git(
        &fixture.source_project_root().join("checkout"),
        &["rev-parse", "HEAD:tracked.txt"],
    );
    let mut offer = fixture.offer.clone();
    set_source_oid(&mut offer, blob.trim());
    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &offer, true).await;
    assert_spec_invalid(&decline, "source_commit_mismatch");
}

#[tokio::test]
async fn a_sha256_remote_is_refused_without_leaving_private_git_files() {
    let probe = tempfile::tempdir().unwrap();
    git(probe.path(), &["init", "--quiet", "--object-format=sha256"]);
    git(probe.path(), &["config", "user.name", "Fixture"]);
    git(
        probe.path(),
        &["config", "user.email", "fixture@example.invalid"],
    );
    git(
        probe.path(),
        &["commit", "--quiet", "--allow-empty", "-m", "sha256"],
    );
    let fixture = AssignmentFixture::new(false, Source::Available);
    let remote = fixture.source_project_root().join("workflow.git");
    fs::remove_dir_all(&remote).unwrap();
    git(
        probe.path(),
        &["clone", "--quiet", "--bare", ".", remote.to_str().unwrap()],
    );
    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &fixture.offer, true).await;
    assert_spec_invalid(&decline, "unsupported_source_object_format");
    session.wait_for_idle().await;
    let private = assignment_directory(&session, &fixture.offer).join("private");
    match fs::read_dir(&private) {
        Ok(mut entries) => assert!(entries.next().is_none(), "{private:?}"),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{private:?}"),
    }
    assert_no_file_contains_token(&session.work_root());
}

#[tokio::test]
async fn fetches_an_unadvertised_commit_by_oid_without_querying_availability() {
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        r#"set -eu; cat tracked.txt > "$3""#,
    );
    let root = fixture.source_project_root();
    fs::write(root.join("checkout/tracked.txt"), b"unadvertised\n").unwrap();
    let oid = commit_changes(&fixture, false);
    assert!(!git(&root.join("workflow.git"), &["show-ref"]).contains(&oid));
    let mut offer = fixture.offer.clone();
    set_source_oid(&mut offer, &oid);
    let server = serve(&fixture).await;
    let url = server.url("/workflow.git");
    let broker = SourceBroker::default();
    let mut session = broker
        .connect(move |route, _| answer_source(&url, route, "commit_unavailable"))
        .await;
    session.start(&offer).await;
    session.finish(&offer, "succeeded").await;
    assert_eq!(fs::read(&fixture.written).unwrap(), b"unadvertised\n");
    assert!(broker.requests(AVAILABILITY).is_empty());
    assert_eq!(broker.requests(CREDENTIALS).len(), 1);
    broker.assert_assignment(&session, &offer);
}

#[tokio::test]
async fn retries_the_same_credential_request_after_the_provider_delay() {
    for status in ["503 Service Unavailable", "429 Too Many Requests"] {
        let fixture = AssignmentFixture::new(false, Source::Available);
        let server = serve(&fixture).await;
        let url = server.url("/workflow.git");
        let broker = SourceBroker::default();
        let mut session = broker
            .connect(move |route, index| {
                if route == CREDENTIALS && index == 0 {
                    return http_response_with_headers(
                        status,
                        None,
                        &[("Cache-Control", "private, no-store"), ("Retry-After", "1")],
                        b"",
                    );
                }
                answer_source(&url, route, "commit_available")
            })
            .await;
        session.start(&fixture.offer).await;
        session.finish(&fixture.offer, "succeeded").await;
        let requests = broker.requests(CREDENTIALS);
        let [initial, retry] = requests.as_slice() else {
            panic!("expected one refused request and one issuance for {status}: {requests:?}");
        };
        assert_eq!(initial.wire_body, retry.wire_body, "{status}");
        let elapsed = retry.received.duration_since(initial.received);
        assert!(
            (Duration::from_secs(1)..host_scaled_duration(Duration::from_secs(4)))
                .contains(&elapsed),
            "{status} retry took {elapsed:?}"
        );
        broker.assert_assignment(&session, &fixture.offer);
    }
}

#[tokio::test]
async fn rejects_zero_retry_delay_and_non_private_broker_answers() {
    for zero_delay in [true, false] {
        let fixture = AssignmentFixture::new(false, Source::Available);
        let server = serve(&fixture).await;
        let url = server.url("/workflow.git");
        let broker = SourceBroker::default();
        let mut session = broker
            .connect(move |route, _| {
                if route != CREDENTIALS {
                    return unavailable();
                }
                if zero_delay {
                    return http_response_with_headers(
                        "503 Service Unavailable",
                        None,
                        &[("Cache-Control", "private, no-store"), ("Retry-After", "0")],
                        b"",
                    );
                }
                http_response_with_headers(
                    "200 OK",
                    Some("application/json"),
                    &[("Cache-Control", "private")],
                    credential(&url, GIT_SOURCE_TOKEN).to_string().as_bytes(),
                )
            })
            .await;
        let decline = rejection(&mut session, &fixture.offer, true).await;
        assert_source_unavailable(decline, "source_provider_unavailable");
        assert_eq!(broker.requests(CREDENTIALS).len(), 1);
        assert!(server.requests().is_empty());
        broker.assert_assignment(&session, &fixture.offer);
    }
}

#[tokio::test]
async fn an_absent_source_credential_has_a_materialization_diagnostic() {
    let fixture = AssignmentFixture::new(false, Source::NoCredential);
    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &fixture.offer, true).await;
    assert_source_unavailable(decline, "source_provider_unavailable");
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn refuses_source_projections_whose_digests_or_commits_disagree() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut changed_commit = fixture.offer.clone();
    changed_commit["payload"]["executionSpec"]["primaryWorkspaceSource"]["commitOid"] =
        OTHER_OID.into();
    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &changed_commit, false).await;
    assert_spec_invalid(&decline, "invalid_source_projection");

    let records = RunRecordStore::start(&[TreeFile {
        path: WORKFLOW,
        bytes: b"schemaVersion: 1\nsteps:\n  check: {kind: cmd, command: {argv: ['true']}}\n",
        executable: false,
    }])
    .await;
    let mut offer = records.offer_without_source(WORKFLOW);
    let digest = offer["payload"]["executionSpec"]["capacity"]["sourceClosureDigest"]["value"]
        .as_str()
        .unwrap();
    let first = if digest.starts_with('0') { "1" } else { "0" };
    offer["payload"]["executionSpec"]["capacity"]["sourceClosureDigest"]["value"] =
        format!("{first}{}", &digest[1..]).into();
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    let decline = rejection(&mut session, &offer, false).await;
    assert_spec_invalid(&decline, "invalid_source_projection");
    assert!(records.tree_downloads().is_empty());
}

#[tokio::test]
async fn refuses_a_capacity_whose_invocation_count_disagrees_with_the_workflow() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut offer = fixture.offer.clone();
    let invocations = &mut offer["payload"]["executionSpec"]["capacity"]["maximumInvocations"];
    *invocations = (invocations.as_u64().unwrap() + 1).into();

    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &offer, true).await;
    assert_spec_invalid(&decline, "workflow_admission_invalid");
}

#[tokio::test]
async fn refuses_an_inconsistent_encoded_outbox_reservation() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut offer = fixture.offer.clone();
    let outbox_bytes = &mut offer["payload"]["executionSpec"]["capacity"]["encodedOutboxBytes"];
    *outbox_bytes = (outbox_bytes.as_u64().unwrap() + 1).into();

    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &offer, false).await;
    assert_spec_invalid(&decline, "invalid_source_projection");
}

#[tokio::test]
async fn refuses_parallelism_outside_the_execution_limits() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    for maximum in [0, 257] {
        let mut offer = fixture.offer.clone();
        offer["payload"]["executionSpec"]["executionLimits"]["maximumParallelSteps"] =
            maximum.into();
        let mut session = fixture.connect(None).await;
        let decline = rejection(&mut session, &offer, false).await;
        assert_spec_invalid(&decline, "invalid_execution_limits");
    }
}

#[tokio::test]
async fn closes_the_session_for_an_offer_with_invalid_cancellation_grace() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    for grace in [0, 301] {
        let mut offer = fixture.offer.clone();
        offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"] =
            grace.into();
        let mut session = fixture.connect(None).await;
        // The mock Gateway's send_frame checks the same schema as the candidate.
        session
            .socket
            .send(Message::Text(offer.to_string().into()))
            .await
            .unwrap();
        let close = host_scaled_watchdog("invalid offer protocol close", WATCHDOG, async {
            loop {
                match session.socket.receive().await {
                    Some(Ok(RunnerMessage::Control(Message::Close(close)))) => break close,
                    Some(Ok(RunnerMessage::Control(_))) => {}
                    message => panic!("cancellation grace {grace}: unexpected {message:?}"),
                }
            }
        })
        .await;
        assert_eq!(
            close.map(|frame| frame.code),
            Some(CloseCode::Protocol),
            "cancellation grace {grace}"
        );
        assert!(!session.wait_for_exit().await.success());
    }
}

#[tokio::test]
async fn refuses_a_workflow_whose_step_count_exceeds_the_source_limit() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let steps: serde_json::Map<_, _> = (1..=257)
        .map(|step| {
            (
                format!("step{step}"),
                json!({"kind": "cmd", "command": {"argv": ["true"]}}),
            )
        })
        .collect();
    let workflow = json!({"schemaVersion": 1, "steps": steps}).to_string();
    fs::write(
        fixture
            .source_project_root()
            .join("checkout")
            .join(WORKFLOW),
        &workflow,
    )
    .unwrap();
    let oid = commit_changes(&fixture, true);

    // The CLI validator rightly refuses this workflow. Frame its single-file
    // closure directly so the offer can still carry the bytes' actual digest.
    let mut closure = b"scherzo.workflow.content-closure.v1\0".to_vec();
    closure.extend_from_slice(&1_u64.to_be_bytes());
    for member in [WORKFLOW.as_bytes(), workflow.as_bytes()] {
        closure.extend_from_slice(&u64::try_from(member.len()).unwrap().to_be_bytes());
        closure.extend_from_slice(member);
    }
    let digest = hex_digest(&closure);
    let mut offer = fixture.offer.clone();
    set_source_oid(&mut offer, &oid);
    let spec = &mut offer["payload"]["executionSpec"];
    spec["workflowDefinitionSource"]["workflowSourceClosureDigest"]["value"] =
        digest.clone().into();
    spec["capacity"]["sourceClosureDigest"]["value"] = digest.into();
    let mut session = fixture.connect(None).await;
    let decline = rejection(&mut session, &offer, true).await;
    assert_spec_invalid(&decline, "workflow_source_invalid");
}

fn gitlab_offer(fixture: &AssignmentFixture) -> Value {
    let mut offer = fixture.offer.clone();
    let spec = &mut offer["payload"]["executionSpec"];
    spec["schemaVersion"] = 2.into();
    spec["primaryWorkspaceSource"]["providerKind"] = "gitlab".into();
    spec["sourceDisplaySnapshot"] = source_display(json!({
        "providerKind": "gitlab", "instanceUrl": "https://gitlab.com", "fullName": "group/sub/project",
    }));
    offer
}

fn gitlab_read_path(assignment: &str) -> String {
    format!("/v1/runner/git-read/{assignment}/repository.git")
}

fn gitlab_credential(read_url: &str) -> Vec<u8> {
    let mut answer = credential(CANONICAL_GITLAB_URL, GIT_SOURCE_TOKEN);
    answer["readUrl"] = read_url.into();
    source_response("200 OK", answer)
}

async fn connect_gitlab_source(
    fixture: &AssignmentFixture,
    relay: &str,
) -> (AssignmentSession, GitSourceServer, SourceBroker) {
    let root = fixture.source_project_root();
    let path = root.join(relay.trim_start_matches('/'));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    symlink(root.join("workflow.git"), path).unwrap();
    let server = serve(fixture).await;
    let read_url = server.url(relay);
    let broker = SourceBroker::default();
    let session = broker
        .connect(move |route, _| match route {
            CREDENTIALS => gitlab_credential(&read_url),
            REVOKE => source_response("204 No Content", Value::Null),
            _ => unavailable(),
        })
        .await;
    (session, server, broker)
}

#[tokio::test]
async fn gitlab_preparation_uses_the_relay_and_restores_origin_in_kept_workspaces() {
    for outcome in ["succeeded", "failed"] {
        let script = if outcome == "succeeded" {
            r#"set -eu; git remote get-url origin > "$3"; printf retained > edit.txt"#
        } else {
            r#"set -eu; git remote get-url origin > "$3"; printf retained > edit.txt; exit 23"#
        };
        let fixture = AssignmentFixture::with_command_step(false, Source::Available, script);
        let offer = gitlab_offer(&fixture);
        let assignment = offer["payload"]["assignmentId"].as_str().unwrap();
        let relay = gitlab_read_path(assignment);
        let (mut session, server, broker) = connect_gitlab_source(&fixture, &relay).await;
        let read_url = server.url(&relay);
        session.start(&offer).await;
        session.finish(&offer, outcome).await;
        let kept = retained_workspace(&mut session, &offer).await;
        assert_eq!(
            fs::read_to_string(&fixture.written).unwrap().trim(),
            read_url
        );
        assert_eq!(fs::read(kept.join("edit.txt")).unwrap(), b"retained");
        assert_eq!(
            git(&kept, &["remote", "get-url", "origin"]).trim(),
            CANONICAL_GITLAB_URL
        );
        assert!(
            git(&kept, &["config", "--local", "--name-only", "--list"])
                .lines()
                .all(|name| !name.starts_with("credential.") || !name.ends_with("helper"))
        );
        let requests = server.requests();
        assert!(
            requests
                .iter()
                .any(|path| path == &format!("{relay}/git-upload-pack"))
        );
        assert!(
            requests.iter().all(|path| path.starts_with(&relay)),
            "{requests:?}"
        );
        let issuances = broker.requests(CREDENTIALS);
        let revocations = broker.requests(REVOKE);
        assert_eq!(issuances.len(), 1);
        assert_eq!(revocations.len(), issuances.len());
        assert_eq!(revocations[0].body["token"], GIT_SOURCE_TOKEN);
        assert!(broker.requests(AVAILABILITY).is_empty());
        broker.assert_assignment(&session, &offer);
    }
}

#[tokio::test]
async fn gitlab_teardown_preserves_an_origin_changed_by_the_step() {
    let changed_origin = "https://example.invalid/step.git";
    let fixture = AssignmentFixture::with_command_step(
        false,
        Source::Available,
        &format!(
            r#"set -eu; git remote get-url origin > "$3"; git remote set-url origin {changed_origin}"#
        ),
    );
    let offer = gitlab_offer(&fixture);
    let relay = gitlab_read_path(offer["payload"]["assignmentId"].as_str().unwrap());
    let (mut session, server, broker) = connect_gitlab_source(&fixture, &relay).await;

    session.start(&offer).await;
    session.finish(&offer, "succeeded").await;
    let kept = retained_workspace(&mut session, &offer).await;

    assert_eq!(
        fs::read_to_string(&fixture.written).unwrap().trim(),
        server.url(&relay)
    );
    assert_eq!(
        git(&kept, &["remote", "get-url", "origin"]).trim(),
        changed_origin
    );
    let revocations = broker.requests(REVOKE);
    assert_eq!(revocations.len(), 1);
    assert_eq!(revocations[0].body["token"], GIT_SOURCE_TOKEN);
}

#[tokio::test]
async fn gitlab_refuses_a_relay_scoped_to_another_assignment_and_does_not_retry_a_missing_grant() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let offer = gitlab_offer(&fixture);
    let server = serve(&fixture).await;
    for wrong_assignment in [true, false] {
        let other = gitlab_read_path("asn_01k0z6r1w8f4jy2m7q9v3x5ad1");
        let url = server.url(&other);
        let broker = SourceBroker::default();
        let mut session = broker
            .connect(move |route, _| {
                if wrong_assignment && route == CREDENTIALS {
                    gitlab_credential(&url)
                } else {
                    unavailable()
                }
            })
            .await;
        let decline = rejection(&mut session, &offer, true).await;
        assert_source_unavailable(decline, "source_provider_unavailable");
        assert_eq!(broker.requests(CREDENTIALS).len(), 1);
        assert!(broker.requests(AVAILABILITY).is_empty());
        assert!(broker.requests(WORKFLOW_CREDENTIALS).is_empty());
        assert!(broker.requests(WORKFLOW_REVOKE).is_empty());
        assert!(server.requests().is_empty());
        broker.assert_assignment(&session, &offer);
    }
}
