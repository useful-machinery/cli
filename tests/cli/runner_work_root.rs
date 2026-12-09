use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustix::{io::Errno, process::test_kill_process};
use serde_json::{Value, json};

use super::OneShotServer;
#[cfg(target_os = "linux")]
use super::assignment::wait_for_step_pid;
use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, cloud_frame, complete_records, wire_time,
};
use super::poll_until;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_enrollment::{ConnectionWitness, ServeProcess, StandardInput, serve_command};
use super::runner_prune::prune;
use super::runner_status::ServeStatusFixture;
use super::runner_tree_handover::{assignment_numbered, terminal_for};

const LOCK: &str = ".useful-runner-serve.lock";
const CHILDREN: &str = ".useful-runner-children";
const STEP_FENCE: &str = ".useful-runner-step-fence";
pub(super) const OWNER: &str = ".useful-runner-serve-owner-v1";
const OBSERVATION_QUEUE: &str = ".useful-runner-observation-queue";
pub(super) const ATTEMPT: &str = ".useful-runner-serve-attempt-v1";
const RECOVERY_ROOT: &str = ".useful-recovery-root-v1.json";

pub(super) fn private_directory(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

pub(super) fn private_record(path: &Path, contents: impl AsRef<[u8]>) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
}

pub(super) fn update_config(path: &str, update: impl FnOnce(&mut Value)) {
    let mut config = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    update(&mut config);
    fs::write(path, serde_json::to_vec(&config).unwrap()).unwrap();
}

fn serve(fixture: &ServeStatusFixture) -> ServeProcess {
    ServeProcess::start(
        serve_command(&["--config", &fixture.config]),
        StandardInput::Null,
    )
}

#[test]
fn refuses_a_work_root_writable_by_its_group_before_creating_a_lock() {
    let fixture = ServeStatusFixture::new("ws://127.0.0.1:1/v1/runner/connect");
    let work = fixture.work_root();
    fs::set_permissions(&work, Permissions::from_mode(0o770)).unwrap();

    let (exit, stderr) = serve(&fixture).wait_for_exit();

    assert_eq!(exit.code(), Some(5), "{stderr}");
    assert!(
        complete_records(&fs::read(fixture.state_directory().join("logs/runner.log")).unwrap())
            .any(|record| record["event.name"] == "runner.work_root"
                && record["error.type"] == "unsafe_work_root"),
        "{stderr}"
    );
    assert!(!work.join(LOCK).exists());
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
}

#[test]
fn refuses_a_link_at_the_lock_without_touching_its_target() {
    let fixture = ServeStatusFixture::new("ws://127.0.0.1:1/v1/runner/connect");
    let work = fixture.work_root();
    let target = work.with_file_name("operator-file");
    private_record(&target, b"operator data");
    let lock = work.join(LOCK);
    symlink(&target, &lock).unwrap();

    let (exit, stderr) = serve(&fixture).wait_for_exit();

    assert_eq!(exit.code(), Some(5), "{stderr}");
    assert_eq!(fs::read(&target).unwrap(), b"operator data");
    assert_eq!(fs::read_link(&lock).unwrap(), target);
}

#[test]
fn unlinking_the_lock_does_not_let_another_config_serve_on_the_same_work_root() {
    let witness = ConnectionWitness::new();
    let first = ServeStatusFixture::new(&witness.url);
    let second = ServeStatusFixture::new(&witness.url);
    let work = first.work_root();
    update_config(&second.config, |config| config["workRoot"] = json!(work));
    let mut running = serve(&first);
    assert!(witness.next_connection(&mut running).is_some());
    let boot = fs::read_dir(&work)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    let marker = fs::read(boot.join(OWNER)).unwrap();
    fs::remove_file(work.join(LOCK)).unwrap();

    let (exit, stderr) = serve(&second).wait_for_exit();

    assert_eq!(exit.code(), Some(5), "{stderr}");
    assert_eq!(fs::read(boot.join(OWNER)).unwrap(), marker);
    let mut owned: Vec<_> = fs::read_dir(&boot)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    owned.sort();
    assert_eq!(owned, [boot.join(OBSERVATION_QUEUE), boot.join(OWNER)]);
    let mut entries: Vec<_> = fs::read_dir(&work)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    assert_eq!(entries, [work.join(CHILDREN), work.join(STEP_FENCE), boot]);
    assert!(running.exited().is_none());
}

fn assert_no_recovery_in_hello(hello: &Value) {
    for field in ["workspaceRecoveryVersion", "workspaceRecoveryRoot"] {
        assert!(hello["payload"].get(field).is_none(), "{hello}");
    }
}

#[tokio::test]
async fn restart_reports_each_retained_root_preserves_legacy_bytes_and_admits_new_work() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut session = fixture.connect(None).await;
    let work = session.work_root();
    let unknown = work.join("rbt_00000000000000000000000001");
    let legacy = work.join("rbt_00000000000000000000000002");
    let assignment = legacy.join("asn_00000000000000000000000002");
    let workspace = assignment.join("workspace");
    for directory in [&unknown, &legacy, &assignment, &workspace] {
        private_directory(directory);
    }
    let planted = [
        (unknown.join("keep"), "unmarked work"),
        (
            legacy.join(".scherzo-runner-serve-owner-v1"),
            "scherzo-runner-serve/boot-root/v1\n",
        ),
        (
            assignment.join(".scherzo-runner-serve-owner-v1"),
            "scherzo-runner-serve/assignment-root/v1\n",
        ),
        (
            assignment.join(".scherzo-runner-serve-attempt-v1"),
            "scherzo-runner-serve/attempt/v1\nassignment-id=asn_00000000000000000000000002\nrun-id=run_00000000000000000000000002\nattempt-id=atm_00000000000000000000000002\ndisposition=failed\n",
        ),
        (workspace.join("keep"), "legacy dirty bytes"),
        (
            work.join(RECOVERY_ROOT),
            r#"{"schemaVersion":1,"runnerId":"rnr_00000000000000000000000002"}"#,
        ),
    ];
    for (path, contents) in &planted {
        private_record(path, contents);
    }

    assert_no_recovery_in_hello(&session.hello);
    session.flush_observations().await;
    session.restart().await;
    assert_no_recovery_in_hello(&session.hello);
    session.flush_observations().await;
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != "workspace_inventory")
    );
    let bytes = fs::read(session.log_path()).unwrap();
    let records = complete_records(&bytes)
        .filter(|record| record["event.name"] == "runner.workspace_retained")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2, "{records:?}");
    for (path, reason) in [(&unknown, "outcome_unknown"), (&workspace, "failed")] {
        assert!(
            records.iter().any(|record| {
                record["um.workspace.path"] == path.to_str().unwrap()
                    && record["um.workspace.retention_reason"] == reason
            }),
            "{records:?}"
        );
    }
    session.start(&fixture.offer).await;
    session.finish(&fixture.offer, "succeeded").await;
    session.wait_for_idle().await;
    for (path, contents) in &planted {
        assert_eq!(fs::read(path).unwrap(), contents.as_bytes(), "{path:?}");
    }
    assert!(!assignment.join(OWNER).exists());
}

fn boot_directory(session: &AssignmentSession) -> PathBuf {
    session
        .work_root()
        .join(session.hello["bootId"].as_str().unwrap())
}

pub(super) fn assignment_directory(session: &AssignmentSession, offer: &Value) -> PathBuf {
    boot_directory(session).join(offer["payload"]["assignmentId"].as_str().unwrap())
}

#[tokio::test]
async fn a_drop_answer_stops_the_running_step_and_removes_its_workspace() {
    let fixture = AssignmentFixture::new(true, Source::Available);
    let offer = fixture.offer.clone();
    let mut session = fixture.connect(None).await;
    session.start(&offer).await;
    let pid = fixture.step_pid();
    let workspace = assignment_directory(&session, &offer).join("workspace");
    assert!(workspace.is_dir(), "{}", workspace.display());

    session.reconnect_answering("drop").await;
    tokio::task::spawn_blocking(move || {
        let _ = poll_until(
            "dropped step to exit",
            || test_kill_process(pid),
            |status| *status == Err(Errno::SRCH),
        );
    })
    .await
    .unwrap();
    session.wait_for_idle().await;
    session.flush_observations().await;
    assert!(!workspace.exists(), "{}", workspace.display());

    let mut second = assignment_numbered(&offer, 100);
    second["payload"]["runId"] = "run_00000000000000000000000100".into();
    session.start_numbered(&second, 101).await;
    // The step writes into the fixture's directory, so the fixture outlives the release.
    fixture.release_step();
    session.finish(&second, "succeeded").await;
    session.flush_observations().await;

    for frame in &session.observed {
        assert!(!terminal_for(&offer, frame), "{frame}");
        assert!(
            frame["type"] != "workspace_retention_report"
                || frame["payload"]["assignmentId"] != offer["payload"]["assignmentId"],
            "{frame}"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_runner_restarted_after_sigkill_serves_a_new_boot_and_replays_nothing_of_the_old_one() {
    let files = tempfile::tempdir().unwrap();
    let pid_file = files.path().join("pid");
    let gate = files.path().join("hold");
    nix::unistd::mkfifo(&gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let workflow = json!({
        "schemaVersion": 1,
        "steps": {
            "first": {"kind": "cmd", "command": {"argv": ["true"]}},
            "hold": {
                "kind": "cmd",
                "dependsOn": ["first"],
                "command": {"argv": [
                    "sh", "-c", "printf '%s\\n' \"$$\" > \"$1\"; read -r release < \"$2\"",
                    "hold", pid_file, gate
                ]}
            }
        }
    });
    let fixture = AssignmentFixture::two_invocation_workflow(&workflow.to_string(), false);
    let offer = &fixture.offer;
    let assignment_id = &offer["payload"]["assignmentId"];
    let mut session = fixture.connect(None).await;
    session.withhold_observation_acknowledgements();
    session.start(offer).await;
    let pid = tokio::task::spawn_blocking(move || wait_for_step_pid(&pid_file))
        .await
        .unwrap();
    session.flush_observations().await;
    let workspace = assignment_directory(&session, offer).join("workspace");
    let old_boot = session.hello["bootId"].clone();
    let old_observations = session.observed.len();

    session.kill_and_restart().await;
    assert_ne!(session.hello["bootId"], old_boot);
    assert_eq!(session.hello["payload"]["heldAssignments"], json!([]));
    assert_eq!(test_kill_process(pid), Err(Errno::SRCH));
    session.flush_observations().await;
    for frame in &session.observed[old_observations..] {
        assert_ne!(&frame["payload"]["assignmentId"], assignment_id, "{frame}");
    }
    assert!(workspace.is_dir(), "{}", workspace.display());
    let bytes = fs::read(session.log_path()).unwrap();
    assert!(complete_records(&bytes).any(|record| {
        record["event.name"] == "runner.workspace_retained"
            && &record["um.assignment.id"] == assignment_id
    }));
}

#[tokio::test]
async fn releases_a_successful_single_workflow_without_following_its_links() {
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("keep");
    fs::write(&target, b"operator data").unwrap();
    fs::set_permissions(&target, Permissions::from_mode(0o400)).unwrap();
    let fixture = AssignmentFixture::with_command_step(
        true,
        Source::Available,
        r#"
        set -e
        mkdir -p readonly/nested
        printf inside > readonly/nested/file
        ln -s "$(cat "$1.target")" readonly/linked-file
        chmod 0500 readonly readonly/nested
        printf '%s\n' "$$" >> "$1"
        read -r release < "$2"
    "#,
    );
    fs::write(
        fixture.step_pids.with_extension("target"),
        target.as_os_str().as_encoded_bytes(),
    )
    .unwrap();
    let mut session = fixture.connect(None).await;
    session.withhold_artifact_responses();
    session.start(&fixture.offer).await;
    fixture.step_pid();
    let directory = assignment_directory(&session, &fixture.offer);
    let private = directory.join("private");
    assert!(private.join("process-guards-v1.json").is_file());
    for absent in [
        private.join("process-guards-v2.json"),
        private.join(".useful-recovery-manifest-v1.json"),
        session.work_root().join(RECOVERY_ROOT),
    ] {
        assert_eq!(
            fs::symlink_metadata(&absent).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    assert_eq!(
        fs::read_link(directory.join("workspace/readonly/linked-file")).unwrap(),
        target
    );
    assert_eq!(
        fs::metadata(directory.join("workspace/readonly/nested"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o500
    );
    fixture.release_step();
    finish_single_with_delivered_artifact(&mut session, &fixture.offer).await;

    session.wait_for_idle().await;
    assert!(!directory.exists(), "{directory:?}");
    assert_eq!(fs::read(&target).unwrap(), b"operator data");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o400
    );
    let boot = boot_directory(&session);
    assert!(boot.is_dir());
    session.signal_stop();
    assert!(session.wait_for_exit().await.success());
    assert!(!boot.exists());
    assert!(session.work_root().join(LOCK).is_file());
}

pub(super) async fn finish_single_with_delivered_artifact(
    session: &mut AssignmentSession,
    offer: &Value,
) {
    let upload = OneShotServer::respond("204 No Content", None, b"");
    let register = session
        .until_before_ack("artifact result registration", |frame| {
            frame["type"] == "artifact_result_register"
        })
        .await;
    let payload = &register["payload"];
    let hex = payload["sha256"].as_str().unwrap().as_bytes();
    let checksum = hex
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let artifact_set = "ats_01k0z6r1w8f4jy2m7q9v3x5ac0";
    let registered = cloud_frame(
        "artifact_result_registration",
        100,
        json!({
            "requestMessageId": register["messageId"],
            "outcome": "succeeded",
            "artifactSetId": artifact_set,
            "finalizationDeadline": wire_time(time::Duration::minutes(15)),
            "uploadCapability": {
                "url": format!("{}/result.json", upload.api_url),
                "headers": {
                    "Content-Length": payload["sizeBytes"].to_string(),
                    "Content-Type": "application/json",
                    "If-None-Match": "*",
                    "X-Amz-Checksum-Sha256": STANDARD.encode(checksum),
                },
                "expiresAt": wire_time(time::Duration::minutes(5)),
            },
        }),
    );
    session.answer_artifact_request(register, &registered).await;
    let confirm = session
        .until_before_ack("artifact result confirmation", |frame| {
            frame["type"] == "artifact_result_confirm"
        })
        .await;
    assert_eq!(
        upload.finish().lines().next(),
        Some("PUT /api/result.json HTTP/1.1")
    );
    let confirmed = cloud_frame(
        "artifact_result_confirmation",
        101,
        json!({
            "requestMessageId": confirm["messageId"],
            "outcome": "confirmed",
            "artifactSetId": artifact_set,
        }),
    );
    session.answer_artifact_request(confirm, &confirmed).await;
    let finish = session.expect(offer, "execution_finished").await;
    assert_eq!(
        finish["payload"]["outcome"]["outcome"], "succeeded",
        "{finish}"
    );
    assert_eq!(
        finish["payload"]["artifactDelivery"],
        json!({"outcome":"prepared","artifactSetId":artifact_set}),
        "{finish}"
    );
}

#[tokio::test]
async fn a_succeeded_tree_keeps_its_workspace_and_private_home_through_idle_shutdown() {
    let (records, offer) = tree_fixture(
        b"schemaVersion: 1\nname: keptTree\nsteps:\n  work:\n    kind: cmd\n    command: {argv: ['true']}\n",
    )
    .await;
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    session.start(&offer).await;
    session.finish_tree(&offer, "succeeded").await;
    let workspace = retained_workspace(&mut session, &offer).await;
    let directory = assignment_directory(&session, &offer);
    assert_eq!(workspace, directory.join("workspace"));
    assert!(workspace.is_dir());
    assert!(directory.join("private/home").is_dir());
    let marker = fs::read_to_string(directory.join(ATTEMPT)).unwrap();
    assert!(marker.lines().any(|line| line == "disposition=succeeded"));
    let report = prune(session.config_path(), &["--json"]);
    let [kept] = report["kept"]["workspaces"].as_array().unwrap().as_slice() else {
        panic!("expected one kept run: {report}");
    };
    assert_eq!(kept["reason"], "succeeded");
    assert_eq!(kept["directories"], json!([directory]));

    session.signal_stop();
    assert!(session.wait_for_exit().await.success());
    assert!(directory.join("private/home").is_dir());
    assert!(session.work_root().join(LOCK).is_file());
}

async fn tree_fixture(workflow: &[u8]) -> (RunRecordStore, Value) {
    let workflow_path = "workflow.yaml";
    let records = RunRecordStore::start(&[TreeFile {
        path: workflow_path,
        bytes: workflow,
        executable: false,
    }])
    .await;
    let offer = records.offer_without_source(workflow_path);
    (records, offer)
}

pub(super) async fn retained_workspace(session: &mut AssignmentSession, offer: &Value) -> PathBuf {
    retained_workspace_report(session, offer).await.1
}

pub(super) async fn retained_workspace_report(
    session: &mut AssignmentSession,
    offer: &Value,
) -> (Value, PathBuf) {
    let observed = session.observed.iter().find(|frame| {
        frame["type"] == "workspace_retention_report"
            && frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
    });
    let report = match observed {
        Some(report) => report.clone(),
        None => session.expect(offer, "workspace_retention_report").await,
    };
    assert_eq!(
        report["payload"]["attemptId"],
        offer["payload"]["attemptId"]
    );
    assert_eq!(report["payload"]["state"], "retained");
    session.wait_for_idle().await;
    let workspace = PathBuf::from(report["payload"]["executionRoot"].as_str().unwrap());
    (report, workspace)
}

#[tokio::test]
async fn a_continuation_refuses_an_absent_unproven_path_and_a_missing_workspace() {
    let (records, offer) = tree_fixture(b"schemaVersion: 1\nname: failedTree\nsteps:\n  work:\n    kind: cmd\n    command: {argv: [sh, -c, 'exit 13']}\n").await;
    let mut session = AssignmentSession::connect(None, None, records.routes(), &[]).await;
    session.start(&offer).await;
    session.finish_tree(&offer, "failed").await;
    let workspace = retained_workspace(&mut session, &offer).await;
    let commit = records
        .commits()
        .into_iter()
        .rev()
        .find(|commit| commit["attemptId"] == offer["payload"]["attemptId"])
        .unwrap();
    let example: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/cloud-assignment-offer-tree-continuation.json"
    ))
    .unwrap();
    let mut continuation = example["payload"]["continuation"].clone();
    continuation
        .as_object_mut()
        .unwrap()
        .remove("definitionSource");
    continuation["requiredRunnerBootId"] = session.hello["bootId"].clone();
    continuation["priorAssignmentId"] = offer["payload"]["assignmentId"].clone();
    continuation["priorAttemptId"] = offer["payload"]["attemptId"].clone();
    continuation["effectiveCapacity"] = offer["payload"]["executionSpec"]["capacity"].clone();
    continuation["priorManifestDigest"]["value"] = commit["manifest"]["sha256"].clone();
    continuation["request"]["fromSteps"] = json!(["work"]);
    continuation["reexecutedSteps"] = json!(["work"]);

    // A recorded root that is not an assignment's workspace directory is unproven even
    // when nothing exists there; only the proven root that has gone is unavailable.
    for (number, path, reason) in [
        (
            20,
            workspace.with_file_name("elsewhere"),
            "ownership_unproven",
        ),
        (30, workspace.clone(), "retained_workspace_unavailable"),
    ] {
        if path == workspace {
            fs::remove_dir_all(&workspace).unwrap();
        }
        continuation["executionRoot"] = json!(path);
        let mut next = records.numbered_offer_without_source("workflow.yaml", number);
        next["payload"]["runId"] = offer["payload"]["runId"].clone();
        next["payload"]["executionSpec"]["workflowTree"]["runUrl"] =
            offer["payload"]["executionSpec"]["workflowTree"]["runUrl"].clone();
        next["payload"]["executionSpec"]["executionSpecId"] = format!("xsp_{number:026}").into();
        next["payload"]["attemptNumber"] = 2.into();
        next["payload"]["continuation"] = continuation.clone();
        session
            .prepare_numbered(&next, time::Duration::minutes(15), number + 1)
            .await;
        let rejection = session.expect(&next, "assignment_rejected").await;
        assert_eq!(
            rejection["payload"]["decline"]["type"], "runner_unable",
            "{rejection}"
        );
        assert_eq!(
            rejection["payload"]["decline"]["reason"], reason,
            "{rejection}"
        );
        session.wait_for_idle().await;
        session.assert_never_accepted(&next);
        assert!(workspace.parent().unwrap().join(ATTEMPT).is_file());
        assert_eq!(workspace.exists(), reason == "ownership_unproven");
    }
}
